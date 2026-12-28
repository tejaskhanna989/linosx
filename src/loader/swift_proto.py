"""Swift 5 metadata parsing / conformance lookup / witness-table access.

Read-only ABI decoding. No fabricated entries. Works on raw Mach-O bytes
(file layout) and can be used with runtime-mapped bytes.
"""

import struct

# Conformance descriptor flags (Swift ABI)
TYPE_REF_KIND_MASK = 0x7 << 3  # bits 3..6 in some ABIs? we'll decode conservatively
# Swift 5 conformance flags layout (Swift ABI MetadataValues.h):
# bits 0-2: unused/historical
# bits 3-5: type reference kind
#   0 = direct type descriptor
#   1 = indirect type descriptor
#   2 = direct objc class name
#   3 = indirect objc class
# bit 6: isRetroactive
# bit 7: isSynthesizedNonUnique
# bits 8-15: numConditionalRequirements
# bit 16: hasResilientWitnesses
# bit 17: hasGenericWitnessTable
# bit 18: isConformanceOfProtocol
# bit 19: hasGlobalActorIsolation
# bits 24-31: numConditionalPackShapeDescriptors

TYPE_REF_KIND_DIRECT = 0
TYPE_REF_KIND_INDIRECT = 1
TYPE_REF_KIND_DIRECT_OBJC = 2
TYPE_REF_KIND_INDIRECT_OBJC = 3

def type_reference_kind(kind):
    """Encode a type reference kind into flags bit position."""
    return (kind & 0x7) << 3


def _u8(b, o):
    if o < 0 or o >= len(b):
        return None
    return b[o]


def _u16(b, o):
    if o < 0 or o + 2 > len(b):
        return None
    return struct.unpack_from('<H', b, o)[0]


def _u32(b, o):
    if o < 0 or o + 4 > len(b):
        return None
    return struct.unpack_from('<I', b, o)[0]


def _i32(b, o):
    if o < 0 or o + 4 > len(b):
        return None
    return struct.unpack_from('<i', b, o)[0]


def _u64(b, o):
    if o < 0 or o + 8 > len(b):
        return None
    return struct.unpack_from('<Q', b, o)[0]


def _read_cstr(data, off, limit=256):
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b'\x00', off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    try:
        return data[off:end].decode('utf-8', errors='ignore')
    except Exception:
        return None


def read_relptr(data, off):
    """Signed 32-bit relative pointer. Returns target offset or None."""
    rel = _i32(data, off)
    if rel is None or rel == 0:
        return None
    target = off + rel
    if target < 0 or target >= len(data):
        return None
    return target


def read_indirectable_relptr(data, off):
    """Indirectable relative pointer (low bit indicates indirection).

    Returns (target_off, indirect, raw_rel). target_off is the resolved
    location (pointer slot if indirect, direct target if not), or None.
    """
    rel = _i32(data, off)
    if rel is None:
        return None, False, None
    if rel == 0:
        return None, False, 0
    indirect = bool(rel & 1)
    target = off + (rel & ~1)
    if target < 0 or target >= len(data):
        return None, indirect, rel
    return target, indirect, rel


def decode_conformance_flags(flags):
    """Decode Swift TargetProtocolConformanceDescriptor flags.

    ABI (Swift MetadataValues.h ConformanceFlags):
      bits 0-2: unused/historical
      bits 3-5: type reference kind
      bit 6: isRetroactive
      bit 7: isSynthesizedNonUnique
      bits 8-15: numConditionalRequirements
      bit 16: hasResilientWitnesses
      bit 17: hasGenericWitnessTable
      bit 18: isConformanceOfProtocol
      bit 19: hasGlobalActorIsolation
      bits 24-31: numConditionalPackShapeDescriptors
    """
    if flags is None:
        return None
    type_ref_kind = (flags >> 3) & 0x7
    return {
        'raw': flags,
        'type_reference_kind': type_ref_kind,
        'is_retroactive': bool(flags & (1 << 6)),
        'is_synthesized_nonunique': bool(flags & (1 << 7)),
        'num_conditional_requirements': (flags >> 8) & 0xFF,
        'has_resilient_witnesses': bool(flags & (1 << 16)),
        'has_generic_witness_table': bool(flags & (1 << 17)),
        'is_conformance_of_protocol': bool(flags & (1 << 18)),
        'has_global_actor_isolation': bool(flags & (1 << 19)),
        'num_conditional_pack_shape_descriptors': (flags >> 24) & 0xFF,
    }


def read_nominal_type_name(data, type_desc_off):
    """Best-effort name from a nominal type descriptor."""
    if type_desc_off is None or type_desc_off < 0 or type_desc_off + 16 > len(data):
        return None
    # nominal type descriptor: flags (u32), parent (i32 rel), name (i32 rel), ...
    name_off = read_relptr(data, type_desc_off + 8)
    return _read_cstr(data, name_off) if name_off is not None else None


def read_type_context_descriptor_flags(data, off):
    flags = _u32(data, off)
    if flags is None:
        return None
    return {
        'raw': flags,
        'kind': flags & 0x1F,
        'is_generic': bool(flags & 0x80),
        'version': (flags >> 8) & 0xFF,
        'kind_specific': (flags >> 16) & 0xFFFF,
    }


def read_protocol_name(data, proto_desc_off):
    """Best-effort protocol descriptor name.

    Protocol descriptor layout (TargetProtocolDescriptor): flags, parent, name, ...
    """
    if proto_desc_off is None or proto_desc_off < 0 or proto_desc_off + 16 > len(data):
        return None
    flags = _u32(data, proto_desc_off)
    if flags is None:
        return None
    # protocol kind check is loose; still try to read name
    name_off = read_relptr(data, proto_desc_off + 8)
    return _read_cstr(data, name_off) if name_off is not None else None


class ConformanceDescriptor:
    def __init__(self, data, desc_off, section_name='__swift5_proto'):
        self.data = data
        self.desc_off = desc_off
        self.section_name = section_name
        self.valid = False
        self.error = None
        self.protocol_target = None
        self.protocol_indirect = False
        self.protocol_raw = None
        self.type_target = None
        self.type_indirect = False
        self.type_raw = None
        self.witness_table_off = None
        self.witness_table_raw = None
        self.flags = None
        self.flags_decoded = None
        self.type_name = None
        self.protocol_name = None
        # trailing objects
        self.retroactive_context = None
        self.conditional_requirements = []
        self.conditional_pack_shape_descriptors = []
        self.resilient_witnesses_header = None
        self.resilient_witnesses = []
        self.generic_witness_table = None
        self.global_actor_reference = None
        self._decode()

    def _decode(self):
        d = self.data
        o = self.desc_off
        if o is None or o < 0 or o + 16 > len(d):
            self.error = 'out_of_bounds'
            return
        proto_target, proto_indirect, proto_raw = read_indirectable_relptr(d, o)
        type_target, type_indirect, type_raw = read_indirectable_relptr(d, o + 4)
        wt_raw = _i32(d, o + 8)
        flags = _u32(d, o + 12)
        if proto_raw is None or type_raw is None or wt_raw is None or flags is None:
            self.error = 'truncated'
            return
        self.protocol_target = proto_target
        self.protocol_indirect = proto_indirect
        self.protocol_raw = proto_raw
        self.type_target = type_target
        self.type_indirect = type_indirect
        self.type_raw = type_raw
        self.witness_table_raw = wt_raw
        self.flags = flags
        self.flags_decoded = decode_conformance_flags(flags)
        # witness table: relative pointer; 0 means absent / has generic witness table accessor
        if wt_raw != 0:
            wt_off = o + 8 + wt_raw
            if 0 <= wt_off < len(d):
                self.witness_table_off = wt_off
            else:
                self.witness_table_off = None
        # resolve direct type name
        fd = self.flags_decoded
        if fd and fd['type_reference_kind'] == TYPE_REF_KIND_DIRECT and self.type_target is not None:
            self.type_name = read_nominal_type_name(d, self.type_target)
        elif fd and fd['type_reference_kind'] == TYPE_REF_KIND_INDIRECT and self.type_target is not None:
            # indirect: target is a pointer slot to type descriptor; in file bytes we may not have runtime ptr
            self.type_name = None
        # protocol name: only if direct (not indirect slot) - rare; usually indirect/external
        if not self.protocol_indirect and self.protocol_target is not None:
            self.protocol_name = read_protocol_name(d, self.protocol_target)
        # trailing objects (Swift ABI TargetProtocolConformanceDescriptor)
        self._decode_trailing_objects()
        self.valid = True

    def _decode_trailing_objects(self):
        d = self.data
        o = self.desc_off
        fd = self.flags_decoded or {}
        # base size = 16 bytes
        off = o + 16
        # retroactive context: TargetRelativeContextPointer (indirectable relptr), 4 bytes
        if fd.get('is_retroactive'):
            if off + 4 > len(d):
                return
            ctx_target, ctx_indirect, ctx_raw = read_indirectable_relptr(d, off)
            self.retroactive_context = {
                'off': off,
                'target': ctx_target,
                'indirect': ctx_indirect,
                'raw': ctx_raw,
            }
            off += 4
        # conditional requirements: count * 12 bytes (GenericRequirementDescriptor: flags u32, param i32 rel, type i32 rel)
        nreq = fd.get('num_conditional_requirements') or 0
        for i in range(nreq):
            if off + 12 > len(d):
                return
            self.conditional_requirements.append({
                'off': off,
                'flags': _u32(d, off),
                'param_rel': _i32(d, off + 4),
                'type_rel': _i32(d, off + 8),
            })
            off += 12
        # conditional pack shape descriptors: count * 8 bytes (GenericPackShapeDescriptor)
        nps = fd.get('num_conditional_pack_shape_descriptors') or 0
        for i in range(nps):
            if off + 8 > len(d):
                return
            self.conditional_pack_shape_descriptors.append({
                'off': off,
                'kind': _u16(d, off),
                'index': _u16(d, off + 2),
                'shape_class_rel': _i32(d, off + 4),
            })
            off += 8
        # resilient witnesses header + entries
        if fd.get('has_resilient_witnesses'):
            if off + 4 > len(d):
                return
            num_witnesses = _u32(d, off)
            self.resilient_witnesses_header = {'off': off, 'num_witnesses': num_witnesses}
            off += 4
            for i in range(num_witnesses):
                if off + 8 > len(d):
                    return
                req_raw = _i32(d, off)
                impl_raw = _i32(d, off + 4)
                req_indirect = bool((req_raw or 0) & 1)
                req_target = (off + (req_raw & ~1)) if req_raw not in (None, 0) else (off if req_raw == 0 else None)
                # rel==0 means null in Swift relative pointers
                if req_raw == 0:
                    req_target = None
                    req_indirect = False
                impl_target = (off + 4 + impl_raw) if impl_raw is not None else None
                if impl_raw == 0:
                    # null relative pointer
                    impl_target = None
                self.resilient_witnesses.append({
                    'index': i,
                    'off': off,
                    'requirement_raw': req_raw,
                    'requirement_indirect': req_indirect,
                    'requirement_target': req_target,
                    'impl_raw': impl_raw,
                    'impl_target': impl_target,
                })
                off += 8
        # generic witness table
        if fd.get('has_generic_witness_table'):
            if off + 12 > len(d):
                return
            size_words = _u16(d, off)
            priv_inst = _u16(d, off + 2)
            inst_rel = _i32(d, off + 4)
            priv_rel = _i32(d, off + 8)
            inst_target = (off + 4 + inst_rel) if (inst_rel is not None and inst_rel != 0) else None
            priv_target = (off + 8 + priv_rel) if (priv_rel is not None and priv_rel != 0) else None
            self.generic_witness_table = {
                'off': off,
                'witness_table_size_in_words': size_words,
                'private_size_in_words_and_requires_instantiation': priv_inst,
                'private_size_in_words': (priv_inst >> 1) if priv_inst is not None else None,
                'requires_instantiation': bool(priv_inst & 1) if priv_inst is not None else None,
                'instantiator_rel': inst_rel,
                'instantiator_target': inst_target,
                'private_data_rel': priv_rel,
                'private_data_target': priv_target,
            }
            off += 12
        # global actor reference (if present): type (relative direct ptr to mangled name) + conformance (indirectable relptr)
        if fd.get('has_global_actor_isolation'):
            if off + 8 > len(d):
                return
            type_rel = _i32(d, off)
            conf_rel = _i32(d, off + 4)
            type_target = (off + type_rel) if type_rel not in (None, 0) else None
            conf_target, conf_indirect, _ = read_indirectable_relptr(d, off + 4)
            self.global_actor_reference = {
                'off': off,
                'type_rel': type_rel,
                'type_target': type_target,
                'conformance_rel': conf_rel,
                'conformance_target': conf_target,
                'conformance_indirect': conf_indirect,
            }
            off += 8

    def to_dict(self):
        return {
            'desc_off': self.desc_off,
            'protocol_target': self.protocol_target,
            'protocol_indirect': self.protocol_indirect,
            'protocol_raw': self.protocol_raw,
            'type_target': self.type_target,
            'type_indirect': self.type_indirect,
            'type_raw': self.type_raw,
            'witness_table_off': self.witness_table_off,
            'witness_table_raw': self.witness_table_raw,
            'flags': self.flags,
            'flags_decoded': self.flags_decoded,
            'type_name': self.type_name,
            'protocol_name': self.protocol_name,
            'retroactive_context': self.retroactive_context,
            'conditional_requirements': self.conditional_requirements,
            'conditional_pack_shape_descriptors': self.conditional_pack_shape_descriptors,
            'resilient_witnesses_header': self.resilient_witnesses_header,
            'resilient_witnesses': self.resilient_witnesses,
            'generic_witness_table': self.generic_witness_table,
            'global_actor_reference': self.global_actor_reference,
            'valid': self.valid,
            'error': self.error,
        }


def parse_protocol_conformances(data, proto_sect_off, proto_sect_size):
    """Return list of ConformanceDescriptor (best-effort, bounds-checked)."""
    out = []
    if proto_sect_off is None or proto_sect_size is None:
        return out
    if proto_sect_off < 0 or proto_sect_size < 0:
        return out
    if proto_sect_off + proto_sect_size > len(data):
        # clamp
        proto_sect_size = max(0, len(data) - proto_sect_off)
    count = proto_sect_size // 4
    for i in range(count):
        entry_off = proto_sect_off + i * 4
        desc_off = read_relptr(data, entry_off)
        if desc_off is None:
            continue
        out.append(ConformanceDescriptor(data, desc_off))
    return out


def find_sections(data):
    """Return (sections_dict, normalized_data).

    sections_dict: name -> (fileoff, size, vmaddr)
    Handles fat Mach-O by selecting x86_64 slice.
    """
    if len(data) < 32:
        return {}, data
    magic = struct.unpack_from('<I', data, 0)[0]
    # fat / fat64
    if magic in (0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca):
        nfat = struct.unpack_from('>I', data, 4)[0]
        off = 8
        is64 = magic in (0xcafebabf, 0xbfbafeca)
        stride = 32 if is64 else 20
        for i in range(nfat):
            if is64:
                cputype, cpusub, offset, size, align, _ = struct.unpack_from('>IIQQII', data, off)
            else:
                cputype, cpusub, offset, size, align = struct.unpack_from('>IIIII', data, off)
            if cputype == 0x01000007:  # CPU_TYPE_X86_64
                data = data[offset:offset + size]
                break
            off += stride
        if len(data) < 32:
            return {}, data
        magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xfeedfacf:
        return {}, data
    ncmds = struct.unpack_from('<I', data, 16)[0]
    sizeofcmds = struct.unpack_from('<I', data, 20)[0]
    off = 32
    sects = {}
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        body = data[off:off + cmdsize]
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack_from('<I', body, 64)[0]
            soff = 72
            for _j in range(nsects):
                if soff + 80 > len(body):
                    break
                sectname = body[soff:soff + 16].split(b'\x00', 1)[0].decode(errors='ignore')
                saddr, ssize, sfoff = struct.unpack_from('<QQI', body, soff + 32)
                sects[sectname] = (sfoff, ssize, saddr)
                soff += 80
        off += cmdsize
    return sects, data


def read_witness_table_entries(data, wt_off, max_entries=64):
    """Read witness table pointer-sized entries until bounds/end.

    Returns list of u64 values. This is a raw read (no semantic labeling)
    because witness layout depends on protocol; caller must know the ABI.
    """
    out = []
    if wt_off is None or wt_off < 0:
        return out
    for i in range(max_entries):
        o = wt_off + i * 8
        v = _u64(data, o)
        if v is None:
            break
        out.append(v)
    return out


def witness_table_entry(data, wt_off, index):
    """Return the u64 entry at witness table index, or None if out of bounds."""
    if wt_off is None or index is None or index < 0:
        return None
    o = wt_off + index * 8
    return _u64(data, o)


def segments_from_macho(data):
    """Return list of (vmaddr,vmsize,fileoff,filesize) for x86_64 slice."""
    _sects, data2 = find_sections(data)
    if len(data2) < 32:
        return []
    magic = struct.unpack_from('<I', data2, 0)[0]
    if magic != 0xfeedfacf:
        return []
    ncmds = struct.unpack_from('<I', data2, 16)[0]
    off = 32
    segs = []
    for _ in range(ncmds):
        if off + 8 > len(data2):
            break
        cmd, cmdsize = struct.unpack_from('<II', data2, off)
        if cmdsize < 8 or off + cmdsize > len(data2):
            break
        body = data2[off:off + cmdsize]
        if cmd == 0x19 and cmdsize >= 72:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', body, 24)
            segs.append((vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs


def vm_to_fileoff(segs, vmaddr):
    if vmaddr is None:
        return None
    for vm, vs, fo, fs in segs:
        if vm <= vmaddr < vm + vs:
            d = vmaddr - vm
            if d < fs:
                return fo + d
    return None


def resolve_indirectable_pointer_to_fileoff(data, field_off, segs=None):
    """Resolve an indirectable relative pointer.

    Returns dict: {target_off, indirect, raw, vmaddr, resolved_fileoff}
    """
    target, indirect, raw = read_indirectable_relptr(data, field_off)
    r = {
        'target_off': target,
        'indirect': indirect,
        'raw': raw,
        'vmaddr': None,
        'resolved_fileoff': None,
    }
    if target is None:
        return r
    if not indirect:
        r['resolved_fileoff'] = target
        return r
    vmaddr = _u64(data, target)
    r['vmaddr'] = vmaddr
    if vmaddr is not None and segs:
        r['resolved_fileoff'] = vm_to_fileoff(segs, vmaddr)
    return r




def _find_load_command(data, cmd_id):
    """Return (cmd_body_bytes, fileoff) for first matching load command."""
    if len(data) < 32:
        return None, None
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xfeedfacf:
        return None, None
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == cmd_id:
            return data[off:off + cmdsize], off
        off += cmdsize
    return None, None


def parse_chained_fixups(data):
    """Parse LC_DYLD_CHAINED_FIXUPS (basic). Returns dict or None.

    Supports imports_format == 1 (DYLD_CHAINED_IMPORT).
    """
    body, _ = _find_load_command(data, 0x80000034)
    if body is None or len(body) < 16:
        return None
    dataoff, datasize = struct.unpack_from('<II', body, 8)
    if dataoff <= 0 or datasize <= 0 or dataoff + datasize > len(data):
        return None
    blob = data[dataoff:dataoff + datasize]
    if len(blob) < 28:
        return None
    (fixups_version, starts_offset, imports_offset, symbols_offset,
     imports_count, imports_format, symbols_format) = struct.unpack_from('<IIIIIII', blob, 0)
    if imports_format != 1:
        return {
            'fixups_version': fixups_version,
            'imports_count': imports_count,
            'imports_format': imports_format,
            'symbols_format': symbols_format,
            'imports': [],
        }
    imports = []
    for i in range(imports_count):
        ent_off = imports_offset + i * 4
        if ent_off + 4 > len(blob):
            break
        v = struct.unpack_from('<I', blob, ent_off)[0]
        lib_ordinal = v & 0xFF
        if lib_ordinal >= 128:
            lib_ordinal = lib_ordinal - 256
        weak = (v >> 8) & 1
        name_offset = (v >> 9) & 0x7FFFFF
        s_off = symbols_offset + name_offset
        name = _read_cstr(blob, s_off, limit=512) if s_off < len(blob) else None
        imports.append({'lib_ordinal': lib_ordinal, 'weak': weak, 'name': name})
    return {
        'fixups_version': fixups_version,
        'starts_offset': starts_offset,
        'imports_offset': imports_offset,
        'symbols_offset': symbols_offset,
        'imports_count': imports_count,
        'imports_format': imports_format,
        'symbols_format': symbols_format,
        'imports': imports,
    }


def decode_chained_ptr_64_bind(value):
    """Decode DYLD_CHAINED_PTR_64 bind value (pointer_format 6 bind case)."""
    bind = (value >> 63) & 1
    if not bind:
        return {'bind': 0}
    ordinal = value & 0xFFFFFF
    addend = (value >> 24) & 0xFF
    reserved = (value >> 32) & ((1 << 19) - 1)
    next_ = (value >> 51) & 0xFFF
    return {
        'bind': 1,
        'ordinal': ordinal,
        'addend': addend,
        'reserved': reserved,
        'next': next_,
    }


def _fileoff_to_vmaddr(segs, fileoff):
    if fileoff is None:
        return None
    for vm, vs, fo, fs in (segs or []):
        if fo <= fileoff < fo + fs:
            return vm + (fileoff - fo)
    return None


def lookup_verified_conformance(data, *, type_name, protocol_symbol, image_name=None, fixups=None, segs=None):
    """Read-only lookup of a Swift conformance by proven identities.

    Matches only when:
      - type_name matches a direct nominal type descriptor name
      - protocol resolves via chained-fixup bind symbol to protocol_symbol
      - result is unique (no ambiguity)
      - required metadata is present and bounds-checked

    Returns dict with status ok/error and evidence. No witness tables are
    created or installed; no methods invoked.
    """
    if not data or not type_name or not protocol_symbol:
        return {'ok': False, 'error': 'missing_input'}
    sects, ndata = find_sections(data)
    if '__swift5_proto' not in sects:
        return {'ok': False, 'error': 'no_swift5_proto'}
    sfoff, ssize, _ = sects['__swift5_proto']
    descs = parse_protocol_conformances(ndata, sfoff, ssize)
    if fixups is None:
        fixups = parse_chained_fixups(ndata)
    if segs is None:
        segs = segments_from_macho(ndata)

    matches = []
    for d in descs:
        if not d.valid:
            continue
        if d.type_name != type_name:
            continue
        proto_sym = None
        proto_bind = None
        # protocol must be indirect bind-resolved to the expected symbol
        if d.protocol_indirect and d.protocol_target is not None:
            proto_bind = resolve_bind_symbol(ndata, d.protocol_target, fixups=fixups)
            if proto_bind and proto_bind.get('bind') == 1:
                proto_sym = proto_bind.get('symbol')
        elif (not d.protocol_indirect) and d.protocol_target is not None:
            # direct protocol descriptor name (local)
            proto_sym = read_protocol_name(ndata, d.protocol_target)
            proto_bind = {'fileoff': d.protocol_target, 'bind': 0, 'symbol': proto_sym}
        else:
            continue
        if proto_sym != protocol_symbol:
            continue
        matches.append((d, proto_bind))

    if not matches:
        return {'ok': False, 'error': 'not_found'}
    if len(matches) > 1:
        return {'ok': False, 'error': 'ambiguous', 'count': len(matches)}

    d, proto_bind = matches[0]
    # require resolved resilient witnesses
    rws = resolve_resilient_witness_requirements(ndata, d, fixups=fixups)
    if not rws:
        return {'ok': False, 'error': 'no_resilient_witnesses'}
    entries = {}
    for r in rws:
        sym = r.get('requirement_symbol')
        if not sym:
            return {'ok': False, 'error': 'unresolved_requirement_symbol', 'index': r.get('index')}
        if sym in entries:
            return {'ok': False, 'error': 'ambiguous_requirement_symbol', 'symbol': sym}
        impl_fileoff = r.get('impl_target')
        entries[sym] = {
            'index': r.get('index'),
            'requirement_symbol': sym,
            'requirement_lib_ordinal': r.get('requirement_lib_ordinal'),
            'requirement_vmaddr': r.get('requirement_vmaddr'),
            'requirement_target': r.get('requirement_target'),
            'requirement_indirect': r.get('requirement_indirect'),
            'impl_fileoff': impl_fileoff,
            'impl_vmaddr': _fileoff_to_vmaddr(segs, impl_fileoff),
            'impl_raw': r.get('impl_raw'),
        }

    return {
        'ok': True,
        'image': image_name,
        'type_name': d.type_name,
        'protocol_symbol': proto_bind.get('symbol'),
        'protocol_bind': proto_bind,
        'descriptor_fileoff': d.desc_off,
        'descriptor_vmaddr': _fileoff_to_vmaddr(segs, d.desc_off),
        'type_descriptor_fileoff': d.type_target,
        'type_descriptor_vmaddr': _fileoff_to_vmaddr(segs, d.type_target),
        'flags': d.flags,
        'flags_decoded': d.flags_decoded,
        'witness_table_off': d.witness_table_off,
        'witness_table_raw': d.witness_table_raw,
        'resilient_witnesses_header': d.resilient_witnesses_header,
        'generic_witness_table': d.generic_witness_table,
        'witness_count': len(entries),
        'witnesses': entries,
    }

def resolve_resilient_witness_requirements(data, conformance_desc, fixups=None):
    """Resolve resilient witness requirement/impl entries for a parsed conformance.

    Returns a new list of dicts with symbol info when resolvable.
    """
    if fixups is None:
        fixups = parse_chained_fixups(data)
    out = []
    for rw in (conformance_desc.resilient_witnesses or []):
        entry = dict(rw)
        entry['requirement_symbol'] = None
        entry['requirement_lib_ordinal'] = None
        entry['requirement_vmaddr'] = None
        # requirement is a relative indirectable pointer
        if rw.get('requirement_target') is not None and rw.get('requirement_indirect'):
            slot_off = rw['requirement_target']
            sym = resolve_bind_symbol(data, slot_off, fixups=fixups)
            if sym:
                entry['requirement_symbol'] = sym.get('symbol')
                entry['requirement_lib_ordinal'] = sym.get('lib_ordinal')
                entry['requirement_vmaddr'] = _u64(data, slot_off)
                entry['requirement_bind'] = sym
        # impl is a relative pointer to code/data
        out.append(entry)
    return out


def resolve_bind_symbol(data, fileoff, fixups=None):
    """Resolve a bind pointer at fileoff to a symbol name using chained fixups."""
    value = _u64(data, fileoff)
    if value is None:
        return None
    dec = decode_chained_ptr_64_bind(value)
    out = {'fileoff': fileoff, 'value': value, **dec, 'symbol': None, 'lib_ordinal': None}
    if not dec.get('bind'):
        return out
    if fixups is None:
        fixups = parse_chained_fixups(data)
    if not fixups:
        return out
    imports = fixups.get('imports') or []
    ordinal = dec.get('ordinal')
    if ordinal is not None and 0 <= ordinal < len(imports):
        ent = imports[ordinal]
        out['symbol'] = ent.get('name')
        out['lib_ordinal'] = ent.get('lib_ordinal')
        out['weak'] = ent.get('weak')
    return out

def decode_type_reference(data, desc_off, segs=None):
    """Decode conformance type reference field."""
    fd = _u32(data, desc_off + 12)
    decoded = decode_conformance_flags(fd)
    kind = decoded['type_reference_kind'] if decoded else None
    type_target, type_indirect, type_raw = read_indirectable_relptr(data, desc_off + 4)
    result = {
        'kind': kind,
        'raw': type_raw,
        'indirect': type_indirect,
        'field_off': desc_off + 4,
        'target_off': type_target,
        'resolved_fileoff': None,
        'vmaddr': None,
        'name': None,
    }
    if type_target is None:
        return result
    if kind == TYPE_REF_KIND_DIRECT:
        result['resolved_fileoff'] = type_target
        result['name'] = read_nominal_type_name(data, type_target)
    elif kind == TYPE_REF_KIND_INDIRECT:
        vmaddr = _u64(data, type_target)
        result['vmaddr'] = vmaddr
        if vmaddr is not None and segs:
            fo = vm_to_fileoff(segs, vmaddr)
            result['resolved_fileoff'] = fo
            if fo is not None:
                result['name'] = read_nominal_type_name(data, fo)
    elif kind == TYPE_REF_KIND_DIRECT_OBJC:
        result['resolved_fileoff'] = type_target
        result['name'] = _read_cstr(data, type_target)
    elif kind == TYPE_REF_KIND_INDIRECT_OBJC:
        vmaddr = _u64(data, type_target)
        result['vmaddr'] = vmaddr
    return result


def decode_protocol_reference(data, desc_off, segs=None):
    """Decode conformance protocol reference field."""
    proto_target, proto_indirect, proto_raw = read_indirectable_relptr(data, desc_off)
    result = {
        'raw': proto_raw,
        'indirect': proto_indirect,
        'field_off': desc_off,
        'target_off': proto_target,
        'resolved_fileoff': None,
        'vmaddr': None,
        'name': None,
    }
    if proto_target is None:
        return result
    if proto_indirect:
        vmaddr = _u64(data, proto_target)
        result['vmaddr'] = vmaddr
        if vmaddr is not None and segs:
            fo = vm_to_fileoff(segs, vmaddr)
            result['resolved_fileoff'] = fo
            if fo is not None:
                result['name'] = read_protocol_name(data, fo)
    else:
        result['resolved_fileoff'] = proto_target
        result['name'] = read_protocol_name(data, proto_target)
    return result


def scan_macho(data):
    """Scan a Mach-O image (bytes) for Swift protocol conformance descriptors."""
    sects, data = find_sections(data)
    result = {
        'sections': list(sects.keys()),
        'protocol_conformances': [],
        'type_descriptors': [],
        'protocol_descriptors': [],
    }
    if '__swift5_proto' in sects:
        sfoff, ssize, _ = sects['__swift5_proto']
        descs = parse_protocol_conformances(data, sfoff, ssize)
        result['protocol_conformances'] = [d.to_dict() for d in descs]
    if '__swift5_types' in sects:
        sfoff, ssize, _ = sects['__swift5_types']
        count = ssize // 4
        for i in range(count):
            off = read_relptr(data, sfoff + i * 4)
            if off is None:
                continue
            name = read_nominal_type_name(data, off)
            flags = read_type_context_descriptor_flags(data, off)
            result['type_descriptors'].append({
                'off': off,
                'name': name,
                'flags': flags,
            })
    if '__swift5_protos' in sects:
        sfoff, ssize, _ = sects['__swift5_protos']
        count = ssize // 4
        for i in range(count):
            off = read_relptr(data, sfoff + i * 4)
            if off is None:
                continue
            name = read_protocol_name(data, off)
            result['protocol_descriptors'].append({
                'off': off,
                'name': name,
            })
    return result


class ConformanceRegistry:
    """Runtime registry of parsed conformances from loaded image bytes."""

    def __init__(self):
        self.images = []  # list of dicts

    def register_image(self, name, data):
        scan = scan_macho(data)
        self.images.append({'name': name, 'scan': scan, 'data': data})
        return scan

    def find_by_type_name(self, type_name):
        out = []
        for img in self.images:
            for c in img['scan'].get('protocol_conformances', []):
                if c.get('type_name') == type_name:
                    out.append({'image': img['name'], **c})
        return out

    def find_by_protocol_name(self, protocol_name):
        out = []
        for img in self.images:
            for c in img['scan'].get('protocol_conformances', []):
                if c.get('protocol_name') == protocol_name:
                    out.append({'image': img['name'], **c})
        return out

    def lookup(self, type_name=None, protocol_name=None):
        out = []
        for img in self.images:
            for c in img['scan'].get('protocol_conformances', []):
                if type_name is not None and c.get('type_name') != type_name:
                    continue
                if protocol_name is not None and c.get('protocol_name') != protocol_name:
                    continue
                out.append({'image': img['name'], **c})
        return out


def resolve_witness(data, wt_off, index):
    """Resolve witness table entry to a function pointer value (u64)."""
    return witness_table_entry(data, wt_off, index)


WITNESS_TABLE_FIRST_REQUIREMENT_OFFSET = 1


def witness_table_requires_instantiation(generic_witness_table):
    if not generic_witness_table:
        return False
    v = generic_witness_table.get('private_size_in_words_and_requires_instantiation')
    if v is None:
        return False
    return bool(v & 1)


def compute_witness_table_size_bytes(private_size_in_words, protocol_num_requirements, pointer_size=8):
    if private_size_in_words is None or protocol_num_requirements is None:
        return None
    if private_size_in_words < 0 or protocol_num_requirements < 0:
        return None
    num_words = private_size_in_words + WITNESS_TABLE_FIRST_REQUIREMENT_OFFSET + protocol_num_requirements
    return num_words * pointer_size


def build_generic_witness_table(
    *,
    conformance_desc_ptr,
    generic_witness_table,
    protocol_requirements,
    resilient_witnesses,
    pattern_words=None,
    conditional_args=None,
    pointer_size=8,
):
    """Build a witness table buffer using Swift ABI instantiation algorithm.

    Fully established behavior implemented:
    - zeroed allocation of (privateSize + 1 + numRequirements) words
    - table base advanced by privateSize words
    - if pattern present: copy numPatternWitnesses words (descriptor/base slots copied directly)
    - if no pattern: assert numPatternWitnesses == 0 and set table[0] = conformance_desc_ptr
    - copy conditional requirement instantiation args into private area (bounds-checked)
    - place resilient witnesses by matching requirement pointer to protocol requirements array
    - no instantiator call here (caller must handle only when proven safe)

    Returns dict {ok, table_words, table_base_index, error,...}.
    Does not invoke code.
    """
    if generic_witness_table is None:
        return {'ok': False, 'error': 'missing_generic_witness_table'}
    if conformance_desc_ptr is None:
        return {'ok': False, 'error': 'missing_conformance_desc_ptr'}
    if protocol_requirements is None:
        return {'ok': False, 'error': 'missing_protocol_requirements'}
    if resilient_witnesses is None:
        resilient_witnesses = []

    private_size = generic_witness_table.get('private_size_in_words')
    num_pattern = generic_witness_table.get('witness_table_size_in_words')
    if private_size is None or num_pattern is None:
        return {'ok': False, 'error': 'malformed_generic_witness_table'}
    if private_size < 0 or num_pattern < 0:
        return {'ok': False, 'error': 'negative_size'}

    num_requirements = len(protocol_requirements)
    total_words = private_size + WITNESS_TABLE_FIRST_REQUIREMENT_OFFSET + num_requirements
    if total_words > 1 << 20:
        return {'ok': False, 'error': 'table_too_large'}

    table_full = [0] * total_words
    base = private_size

    # pattern / descriptor slot
    if pattern_words:
        if len(pattern_words) < num_pattern:
            return {'ok': False, 'error': 'pattern_too_small'}
        for i in range(num_pattern):
            table_full[base + i] = pattern_words[i]
    else:
        if num_pattern != 0:
            return {'ok': False, 'error': 'missing_pattern'}
        table_full[base + 0] = conformance_desc_ptr

    # conditional args (only count those with key argument in ABI; caller provides already-filtered list)
    conditional_args = conditional_args or []
    for i, arg in enumerate(conditional_args):
        slot = base - 1 - i
        if slot < 0 or slot >= base:
            return {'ok': False, 'error': 'conditional_arg_out_of_bounds', 'index': i}
        table_full[slot] = arg

    # resilient witnesses
    req_index = {}
    for i, req in enumerate(protocol_requirements):
        # identity by pointer/address
        addr = req.get('address')
        if addr is not None:
            req_index[addr] = i
    for w in resilient_witnesses:
        req_addr = w.get('requirement_address')
        if req_addr is None:
            # unresolved requirement reference; cannot place safely
            return {'ok': False, 'error': 'unresolved_requirement_address', 'witness': w}
        if req_addr not in req_index:
            # could be future-version requirement (NULL in ABI means skip), but unresolved address != NULL
            return {'ok': False, 'error': 'requirement_not_in_protocol', 'requirement_address': req_addr}
        witness_index = req_index[req_addr] + WITNESS_TABLE_FIRST_REQUIREMENT_OFFSET
        slot = base + witness_index
        if slot < 0 or slot >= len(table_full):
            return {'ok': False, 'error': 'witness_slot_out_of_bounds', 'slot': slot}
        impl = w.get('impl')
        if impl is None:
            return {'ok': False, 'error': 'missing_witness_impl', 'requirement_address': req_addr}
        table_full[slot] = impl

    # default requirements / instantiator are caller responsibilities when proven.
    return {
        'ok': True,
        'table_words': table_full,
        'table_base_index': base,
        'table_address_point_index': base,
        'private_size_in_words': private_size,
        'num_pattern_words': num_pattern,
        'num_requirements': num_requirements,
        'instantiator_present': bool(generic_witness_table.get('instantiator_target')),
        'requires_instantiation': witness_table_requires_instantiation(generic_witness_table),
    }


def dispatch_witness(invoker, data, wt_off, index, *args):
    """Resolve and dispatch a witness table entry.

    invoker must be callable as invoker(fn_ptr, *args) and perform the
    actual ABI call. Returns (fn_ptr, result). Raises ValueError if missing.
    """
    fn = resolve_witness(data, wt_off, index)
    if fn is None:
        raise ValueError(f'missing witness entry index={index} wt_off={wt_off}')
    if fn == 0:
        raise ValueError(f'null witness entry index={index} wt_off={wt_off}')
    return fn, invoker(fn, *args)
