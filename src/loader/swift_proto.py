"""Swift 5 metadata parsing / conformance lookup / witness-table access.

Read-only ABI decoding. No fabricated entries. Works on raw Mach-O bytes
(file layout) and can be used with runtime-mapped bytes.
"""

import struct

# Conformance descriptor flags (Swift ABI)
TYPE_REF_KIND_MASK = 0x7 << 3  # bits 3..6 in some ABIs? we'll decode conservatively
# Swift 5 conformance flags layout (from ABI):
# lower 16 bits: type reference kind (low 3 bits) + flags
#   typeReferenceKind = flags & 0x7
#     0 = direct type descriptor
#     1 = indirect type descriptor
#     2 = direct objc class name
#     3 = indirect objc class
#   isRetroactive = flags & 0x8
#   isSynthesizedNonUnique = flags & 0x10
#   numConditionalRequirements = (flags >> 8) & 0xff
#   hasResilientWitnesses = flags & (1<<16)
#   hasGenericWitnessTable = flags & (1<<17)

TYPE_REF_KIND_DIRECT = 0
TYPE_REF_KIND_INDIRECT = 1
TYPE_REF_KIND_DIRECT_OBJC = 2
TYPE_REF_KIND_INDIRECT_OBJC = 3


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
    if flags is None:
        return None
    type_ref_kind = flags & 0x7
    return {
        'raw': flags,
        'type_reference_kind': type_ref_kind,
        'is_retroactive': bool(flags & 0x8),
        'is_synthesized_nonunique': bool(flags & 0x10),
        'num_conditional_requirements': (flags >> 8) & 0xFF,
        'has_resilient_witnesses': bool(flags & (1 << 16)),
        'has_generic_witness_table': bool(flags & (1 << 17)),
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
        self.valid = True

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
