"""Swift 5 protocol conformance scanner (read-only, from mapped image bytes).

Parses __swift5_proto / __swift5_types relative-pointer lists and
conformance descriptors. No fabrication; returns what the binary contains.
"""

import struct

def _u32(b, o):
    return struct.unpack_from('<I', b, o)[0]

def _i32(b, o):
    return struct.unpack_from('<i', b, o)[0]

def _u64(b, o):
    return struct.unpack_from('<Q', b, o)[0]

def _read_relptr(data, sect_off, entry_index):
    # relative pointer (signed 32) at sect_off + entry_index*4
    off = sect_off + entry_index * 4
    rel = _i32(data, off)
    if rel == 0:
        return 0
    return off + rel

def _read_cstr(data, off, limit=256):
    if off <= 0 or off >= len(data):
        return None
    end = data.find(b'\x00', off, off + limit)
    if end < 0:
        end = min(len(data), off + limit)
    try:
        return data[off:end].decode('utf-8', errors='ignore')
    except Exception:
        return None

def _read_indirect_relptr(data, off):
    # Some fields are indirectable relative pointers (low bit = indirect)
    rel = _i32(data, off)
    if rel == 0:
        return 0, False
    indirect = bool(rel & 1)
    target = off + (rel & ~1)
    return target, indirect

def _read_mangled_name(data, off):
    # may be a relative pointer to a string, or direct
    if off <= 0 or off >= len(data):
        return None
    # try direct string
    s = _read_cstr(data, off)
    if s and s.startswith(('$s', '_$s')):
        return s
    return s

def parse_protocol_conformances(data, proto_sect_off, proto_sect_size):
    """Return list of conformance descriptor dicts (best-effort)."""
    out = []
    count = proto_sect_size // 4
    for i in range(count):
        desc_off = _read_relptr(data, proto_sect_off, i)
        if desc_off <= 0 or desc_off + 16 > len(data):
            continue
        # conformance descriptor: protocol (relptr), type (relptr), witnessTable (relptr), flags (u32)
        proto_rel = _i32(data, desc_off)
        type_rel = _i32(data, desc_off + 4)
        wt_rel = _i32(data, desc_off + 8)
        flags = _u32(data, desc_off + 12)
        # protocol
        proto_off, proto_indirect = _read_indirect_relptr(data, desc_off)
        type_off, type_indirect = _read_indirect_relptr(data, desc_off + 4)
        wt_off = (desc_off + 8 + wt_rel) if wt_rel != 0 else 0
        proto_name = None
        if proto_off > 0 and proto_off < len(data):
            # protocol descriptor pointer may point to a descriptor; name often not directly readable here
            proto_name = None
        out.append({
            'desc_off': desc_off,
            'protocol_off': proto_off,
            'protocol_indirect': proto_indirect,
            'type_off': type_off,
            'type_indirect': type_indirect,
            'witness_table_off': wt_off,
            'flags': flags,
        })
    return out

def find_sections(data):
    """Return dict of section name -> (fileoff, size, vmaddr)."""
    if len(data) < 32:
        return {}, data
    magic = struct.unpack_from('<I', data, 0)[0]
    # handle fat
    if magic in (0xcafebabe, 0xbebafeca):
        nfat = struct.unpack_from('>I', data, 4)[0]
        off = 8
        for i in range(nfat):
            cputype, cpusub, offset, size, align = struct.unpack_from('>IIIII', data, off)
            if cputype == 0x01000007:
                data = data[offset:offset+size]
                break
            off += 20
        magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xfeedfacf:
        return {}, data
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    sects = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        body = data[off:off+cmdsize]
        if cmd == 0x19:
            nsects = struct.unpack_from('<I', body, 64)[0]
            soff = 72
            for _j in range(nsects):
                sectname = body[soff:soff+16].split(b'\x00', 1)[0].decode(errors='ignore')
                saddr, ssize, sfoff = struct.unpack_from('<QQI', body, soff + 32)
                sects[sectname] = (sfoff, ssize, saddr)
                soff += 80
        off += cmdsize
    return sects, data

def scan_macho(data):
    sects, data = find_sections(data)
    result = {'sections': list(sects.keys()), 'protocol_conformances': []}
    if '__swift5_proto' in sects:
        sfoff, ssize, _ = sects['__swift5_proto']
        result['protocol_conformances'] = parse_protocol_conformances(data, sfoff, ssize)
    return result
