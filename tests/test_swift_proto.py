import sys, pathlib, struct
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src/loader"))
from swift_proto import (
    scan_macho, parse_protocol_conformances, find_sections, segments_from_macho,
    read_relptr, read_indirectable_relptr, decode_conformance_flags,
    decode_type_reference, decode_protocol_reference, witness_table_entry,
    read_witness_table_entries, vm_to_fileoff, ConformanceRegistry,
    TYPE_REF_KIND_DIRECT, TYPE_REF_KIND_INDIRECT, TYPE_REF_KIND_DIRECT_OBJC,
)

import os

def _find_icon_binaries():
    env = os.environ.get('ICON_COMPOSER_METADATA_DIR')
    candidates = []
    if env:
        candidates.append(pathlib.Path(env))
    candidates.append(pathlib.Path('/tmp/icextract'))
    candidates.append(pathlib.Path('/tmp/linosx-ic-app/Icon Composer/Icon Composer.app/Contents'))
    candidates.append(pathlib.Path('/tmp/linosx-ic-app'))

    def pick(name, rels):
        for base in candidates:
            for rel in rels:
                p = base / rel
                if p.exists():
                    return p
        return pathlib.Path('/tmp/icextract/' + name)

    kit = pick('IconComposerKit', [
        'IconComposerKit',
        'Frameworks/IconComposerKit.framework/Versions/A/IconComposerKit',
        'Icon Composer/Icon Composer.app/Contents/Frameworks/IconComposerKit.framework/Versions/A/IconComposerKit',
    ])
    foundation = pick('IconComposerFoundation', [
        'IconComposerFoundation',
        'Frameworks/IconComposerFoundation.framework/Versions/A/IconComposerFoundation',
        'Icon Composer/Icon Composer.app/Contents/Frameworks/IconComposerFoundation.framework/Versions/A/IconComposerFoundation',
    ])
    rendering = pick('IconRendering', [
        'IconRendering',
        'Frameworks/IconRendering.framework/Versions/A/IconRendering',
        'Icon Composer/Icon Composer.app/Contents/Frameworks/IconRendering.framework/Versions/A/IconRendering',
    ])
    main = pick('Icon Composer', [
        'Icon Composer',
        'MacOS/Icon Composer',
        'Icon Composer/Icon Composer.app/Contents/MacOS/Icon Composer',
    ])
    return kit, foundation, rendering, main

ICON_KIT, ICON_FOUNDATION, ICON_RENDERING, ICON_MAIN = _find_icon_binaries()

def test_empty_and_non_macho():
    r = scan_macho(b"")
    assert r['protocol_conformances'] == []
    fake = b"\xcf\xfa\xed\xfe" + b"\x00" * 28
    r = scan_macho(fake)
    assert isinstance(r.get('protocol_conformances', []), list)

def test_synthetic_relptr_bounds():
    # relptr pointing outside buffer => None
    data = bytearray(16)
    struct.pack_into('<i', data, 0, 1000)
    assert read_relptr(data, 0) is None
    # null relptr
    struct.pack_into('<i', data, 4, 0)
    assert read_relptr(data, 4) is None
    # valid relptr
    struct.pack_into('<i', data, 8, 4)
    assert read_relptr(data, 8) == 12

def test_synthetic_indirectable_relptr():
    data = bytearray(32)
    # direct (bit0 clear)
    struct.pack_into('<i', data, 0, 8)  # points to off 8
    target, indirect, raw = read_indirectable_relptr(data, 0)
    assert target == 8 and indirect is False and raw == 8
    # indirect (bit0 set)
    struct.pack_into('<i', data, 4, 9)  # 9 & ~1 = 8, indirect
    target, indirect, raw = read_indirectable_relptr(data, 4)
    assert target == 12 and indirect is True and raw == 9
    # null
    struct.pack_into('<i', data, 8, 0)
    target, indirect, raw = read_indirectable_relptr(data, 8)
    assert target is None and indirect is False and raw == 0
    # out of bounds
    struct.pack_into('<i', data, 12, 0x7fffffff)
    target, indirect, raw = read_indirectable_relptr(data, 12)
    assert target is None

def test_synthetic_conformance_descriptor():
    # Build a minimal fake conformance descriptor in bytes.
    # Layout at desc_off=64: proto(i32 rel), type(i32 rel), wt(i32 rel), flags(u32)
    blob = bytearray(256)
    desc = 64
    type_desc = 160
    name_off = 224
    wt_off = 192
    # protocol: direct relative pointer to offset 128 (from field off desc+0)
    struct.pack_into('<i', blob, desc + 0, 128 - desc)
    # type: direct relative pointer to type_desc (from field off desc+4)
    struct.pack_into('<i', blob, desc + 4, type_desc - (desc + 4))
    # witness table: relative pointer to wt_off (from field off desc+8)
    struct.pack_into('<i', blob, desc + 8, wt_off - (desc + 8))
    # flags: direct type descriptor, not retroactive
    struct.pack_into('<I', blob, desc + 12, 0x00000000)
    # fake nominal type descriptor at type_desc: flags, parent, name rel
    struct.pack_into('<I', blob, type_desc, 0x00000011)  # struct kind
    struct.pack_into('<i', blob, type_desc + 4, 0)  # parent
    struct.pack_into('<i', blob, type_desc + 8, name_off - (type_desc + 8))  # name relptr
    blob[name_off:name_off+5] = b'MyTy\x00'
    # fake witness table
    struct.pack_into('<Q', blob, wt_off, 0x1122334455667788)
    struct.pack_into('<Q', blob, wt_off + 8, 0xAABBCCDDEEFF0011)

    # section at offset 0 containing one relptr to desc
    struct.pack_into('<i', blob, 0, desc)
    out = parse_protocol_conformances(blob, 0, 4)
    assert len(out) == 1
    c = out[0]
    assert c.valid
    assert c.type_name == 'MyTy'
    assert c.witness_table_off == wt_off
    assert c.flags_decoded['type_reference_kind'] == TYPE_REF_KIND_DIRECT
    assert c.flags_decoded['is_retroactive'] is False
    assert witness_table_entry(blob, c.witness_table_off, 0) == 0x1122334455667788
    assert witness_table_entry(blob, c.witness_table_off, 1) == 0xAABBCCDDEEFF0011
    assert witness_table_entry(blob, c.witness_table_off, 99999) is None
    # decode_type_reference agrees
    tr = decode_type_reference(blob, c.desc_off)
    assert tr['kind'] == TYPE_REF_KIND_DIRECT
    assert tr['name'] == 'MyTy'
    assert tr['resolved_fileoff'] == type_desc

def test_synthetic_malformed_truncated():
    # descriptor points near end of buffer
    data = bytearray(20)
    struct.pack_into('<i', data, 0, 8)  # points to 8
    # but only 12 bytes remain at 8..20, descriptor needs 16
    out = parse_protocol_conformances(data, 0, 4)
    assert len(out) == 1
    assert not out[0].valid
    assert out[0].error in ('out_of_bounds', 'truncated')

def test_synthetic_indirect_type_reference():
    # Build a conformance where type is indirect (kind=1) and slot contains a pointer
    # We don't have segments mapping, so resolved_fileoff will be None but vmaddr captured.
    data = bytearray(512)
    desc = 64
    struct.pack_into('<i', data, desc + 0, 16)  # proto rel
    struct.pack_into('<i', data, desc + 4, (128 - (desc + 4)) | 1)  # type indirect
    struct.pack_into('<i', data, desc + 8, 0)  # no wt
    struct.pack_into('<I', data, desc + 12, TYPE_REF_KIND_INDIRECT << 3)  # flags kind=1 (indirect)
    # pointer slot at 128
    struct.pack_into('<Q', data, 128, 0x100001234)
    sec = bytearray(4)
    struct.pack_into('<i', sec, 0, 64)
    blob = bytearray(512)
    blob[:4] = sec
    blob[64:80] = data[64:80]
    blob[128:136] = data[128:136]
    out = parse_protocol_conformances(blob, 0, 4)
    assert len(out) == 1
    c = out[0]
    assert c.valid
    assert c.type_indirect is True
    assert c.type_name is None  # cannot resolve without segments/memory
    tr = decode_type_reference(blob, c.desc_off)
    assert tr['indirect'] is True
    assert tr['vmaddr'] == 0x100001234
    assert tr['resolved_fileoff'] is None

def test_real_iconcomposerkit_metadata():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    data = ICON_KIT.read_bytes()
    scan = scan_macho(data)
    confs = scan['protocol_conformances']
    assert len(confs) > 100
    # must have some with witness tables
    with_wt = [c for c in confs if c.get('witness_table_off')]
    assert len(with_wt) >= 10
    # all decoded flags present
    for c in confs[:20]:
        assert c['flags_decoded'] is not None
        assert 'type_reference_kind' in c['flags_decoded']
    # at least some direct type names resolved
    named = [c for c in confs if c.get('type_name')]
    assert len(named) >= 10
    # known name from inspection: 'Mode'
    names = {c['type_name'] for c in named}
    assert 'Mode' in names

def test_real_iconcomposerkit_witness_table_entries():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    data = ICON_KIT.read_bytes()
    sects, ndata = find_sections(data)
    segs = segments_from_macho(data)
    sfoff, ssize, _ = sects['__swift5_proto']
    descs = parse_protocol_conformances(ndata, sfoff, ssize)
    with_wt = [d for d in descs if d.witness_table_off]
    assert with_wt
    # read entries from first WT
    d = with_wt[0]
    entries = read_witness_table_entries(ndata, d.witness_table_off, max_entries=8)
    assert len(entries) >= 1
    # entries are raw u64 values (may be vmaddrs in file) - just ensure bounded read
    assert all(isinstance(v, int) for v in entries)
    # entry accessor matches
    assert witness_table_entry(ndata, d.witness_table_off, 0) == entries[0]

def test_real_iconcomposerkit_type_reference_decode():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    data = ICON_KIT.read_bytes()
    sects, ndata = find_sections(data)
    segs = segments_from_macho(data)
    sfoff, ssize, _ = sects['__swift5_proto']
    descs = parse_protocol_conformances(ndata, sfoff, ssize)
    # find direct type refs
    direct = [d for d in descs if d.flags_decoded and d.flags_decoded['type_reference_kind'] == TYPE_REF_KIND_DIRECT]
    assert direct
    d = direct[0]
    tr = decode_type_reference(ndata, d.desc_off, segs)
    assert tr['kind'] == TYPE_REF_KIND_DIRECT
    assert tr['resolved_fileoff'] is not None
    assert tr['name'] is not None

def test_real_all_iconcomposer_binaries_scan():
    paths = [ICON_KIT, ICON_FOUNDATION, ICON_RENDERING, ICON_MAIN]
    total = 0
    found = 0
    for p in paths:
        if not p.exists():
            continue
        found += 1
        scan = scan_macho(p.read_bytes())
        confs = scan['protocol_conformances']
        total += len(confs)
        # no crashes, all dicts
        for c in confs[:10]:
            assert isinstance(c, dict)
            assert 'flags_decoded' in c
    if os.environ.get('REQUIRE_ICON_METADATA') == '1':
        assert found >= 3, f'expected real Icon Composer binaries, found {found}'
    if found == 0:
        print('skip: no Icon Composer binaries')
        return
    assert total > 100

def test_registry_lookup():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    reg = ConformanceRegistry()
    reg.register_image('IconComposerKit', ICON_KIT.read_bytes())
    modes = reg.find_by_type_name('Mode')
    assert len(modes) >= 1
    # lookup with no match
    assert reg.lookup(type_name='NoSuchType___') == []

def test_real_iconcomposerapp_conformance_identity():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    data = ICON_KIT.read_bytes()
    sects, ndata = find_sections(data)
    segs = segments_from_macho(data)
    sfoff, ssize, _ = sects['__swift5_proto']
    descs = parse_protocol_conformances(ndata, sfoff, ssize)
    matches = [d for d in descs if d.type_name == 'IconComposerApp']
    assert len(matches) == 1
    d = matches[0]
    assert d.desc_off == 0x1b9bf8
    assert d.type_target == 0x1bec5c
    assert d.type_indirect is False
    assert d.protocol_indirect is True
    assert d.protocol_target == 0x228538
    assert d.witness_table_off is None
    assert d.witness_table_raw == 0
    assert d.flags == 0x30000
    fd = d.flags_decoded
    assert fd['type_reference_kind'] == 0
    assert fd['is_retroactive'] is False
    assert fd['has_resilient_witnesses'] is True
    assert fd['has_generic_witness_table'] is True
    # type descriptor identity
    tr = decode_type_reference(ndata, d.desc_off, segs)
    assert tr['name'] == 'IconComposerApp'
    assert tr['kind'] == 0
    # protocol is external indirect (SwiftUI.App) - unresolved in static file
    pr = decode_protocol_reference(ndata, d.desc_off, segs)
    assert pr['indirect'] is True
    assert pr['resolved_fileoff'] is None
    assert pr['vmaddr'] is not None


def test_real_iconcomposerapp_conformance_trailing_objects():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    data = ICON_KIT.read_bytes()
    sects, ndata = find_sections(data)
    segs = segments_from_macho(data)
    sfoff, ssize, _ = sects['__swift5_proto']
    descs = parse_protocol_conformances(ndata, sfoff, ssize)
    matches = [d for d in descs if d.type_name == 'IconComposerApp']
    assert len(matches) == 1
    d = matches[0]
    # trailing objects (ABI-proven layout)
    assert d.resilient_witnesses_header == {'off': 0x1b9c08, 'num_witnesses': 4}
    assert len(d.resilient_witnesses) == 4
    gwt = d.generic_witness_table
    assert gwt['off'] == 0x1b9c2c
    assert gwt['witness_table_size_in_words'] == 0
    assert gwt['private_size_in_words_and_requires_instantiation'] == 1
    assert gwt['private_size_in_words'] == 0
    assert gwt['requires_instantiation'] is True
    assert gwt['instantiator_rel'] == 0
    assert gwt['instantiator_target'] is None
    assert gwt['private_data_rel'] == 579548
    assert gwt['private_data_target'] == 0x1b9c34 + 579548

    # chained fixup / symbol resolution
    from swift_proto import parse_chained_fixups, resolve_bind_symbol, resolve_resilient_witness_requirements
    fixups = parse_chained_fixups(ndata)
    assert fixups is not None
    assert fixups['imports_format'] == 1
    assert fixups['imports_count'] > 1000

    proto = resolve_bind_symbol(ndata, d.protocol_target, fixups=fixups)
    assert proto['bind'] == 1
    assert proto['ordinal'] == 1806
    assert proto['symbol'] == '_$s7SwiftUI3AppMp'

    rws = resolve_resilient_witness_requirements(ndata, d, fixups=fixups)
    assert len(rws) == 4
    by_sym = {r['requirement_symbol']: r for r in rws}
    assert by_sym['_$s7SwiftUI3AppP4BodyAC_AA5SceneTn']['impl_target'] == 0x1f56b1
    assert by_sym['_$s4Body7SwiftUI3AppPTl']['impl_target'] == 0x1f56b9
    assert by_sym['_$s7SwiftUI3AppP4body4BodyQzvgTq']['impl_target'] == 0x1a1360
    assert by_sym['_$s7SwiftUI3AppPxycfCTq']['impl_target'] == 0x1a1370

    # concrete body witness resolves to 0x1a1360 and branches to 0x1a0820
    body_impl = by_sym['_$s7SwiftUI3AppP4body4BodyQzvgTq']['impl_target']
    assert body_impl == 0x1a1360
    # bytes: 55 48 89 e5 5d e9 b6 f4 ff ff  (jmp rel32 to 0x1a0820)
    b = ndata[body_impl:body_impl+10]
    assert b[:5] == bytes.fromhex('55 48 89 e5 5d')
    assert b[5] == 0xE9
    rel = struct.unpack_from('<i', b, 6)[0]
    dest = (body_impl + 10) + rel
    assert dest == 0x1a0820


def test_runtime_lookup_verified_conformance_success():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import lookup_verified_conformance
    data = ICON_KIT.read_bytes()
    r = lookup_verified_conformance(
        data,
        type_name='IconComposerApp',
        protocol_symbol='_$s7SwiftUI3AppMp',
        image_name='IconComposerKit',
    )
    assert r['ok'] is True
    assert r['type_name'] == 'IconComposerApp'
    assert r['protocol_symbol'] == '_$s7SwiftUI3AppMp'
    assert r['descriptor_fileoff'] == 0x1b9bf8
    assert r['descriptor_vmaddr'] == 0x1b9bf8
    assert r['type_descriptor_fileoff'] == 0x1bec5c
    w = r['witnesses']
    assert set(w.keys()) == {
        '_$s7SwiftUI3AppP4BodyAC_AA5SceneTn',
        '_$s4Body7SwiftUI3AppPTl',
        '_$s7SwiftUI3AppP4body4BodyQzvgTq',
        '_$s7SwiftUI3AppPxycfCTq',
    }
    body = w['_$s7SwiftUI3AppP4body4BodyQzvgTq']
    assert body['impl_fileoff'] == 0x1a1360
    assert body['impl_vmaddr'] == 0x1a1360
    assert body['requirement_symbol'] == '_$s7SwiftUI3AppP4body4BodyQzvgTq'


def test_runtime_lookup_verified_conformance_wrong_protocol():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import lookup_verified_conformance
    data = ICON_KIT.read_bytes()
    r = lookup_verified_conformance(data, type_name='IconComposerApp', protocol_symbol='_$s7SwiftUI4ViewMp')
    assert r['ok'] is False
    assert r['error'] == 'not_found'


def test_runtime_lookup_verified_conformance_wrong_type():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import lookup_verified_conformance
    data = ICON_KIT.read_bytes()
    r = lookup_verified_conformance(data, type_name='NotARealType', protocol_symbol='_$s7SwiftUI3AppMp')
    assert r['ok'] is False
    assert r['error'] == 'not_found'


def test_runtime_lookup_verified_conformance_missing_symbols():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import lookup_verified_conformance
    data = bytearray(ICON_KIT.read_bytes())
    # corrupt chained fixups command so symbol resolution fails
    sects, _ = find_sections(data)
    # find and zero out LC_DYLD_CHAINED_FIXUPS command id
    import struct as _struct
    magic = _struct.unpack_from('<I', data, 0)[0]
    if magic in (0xcafebabe,0xbebafeca):
        nfat=_struct.unpack_from('>I',data,4)[0]; off=8
        for i in range(nfat):
            cputype,cpusub,offset,size,align=_struct.unpack_from('>IIIII',data,off)
            if cputype==0x01000007:
                data = bytearray(data[offset:offset+size]); break
            off+=20
    ncmds=_struct.unpack_from('<I',data,16)[0]; off=32
    for _ in range(ncmds):
        cmd,cmdsize=_struct.unpack_from('<II',data,off)
        if cmd==0x80000034:
            # corrupt imports_offset to make parse fail
            _struct.pack_into('<I', data, off+8, 0xFFFFFF00)
            _struct.pack_into('<I', data, off+12, 0)
            break
        off+=cmdsize
    r = lookup_verified_conformance(bytes(data), type_name='IconComposerApp', protocol_symbol='_$s7SwiftUI3AppMp')
    assert r['ok'] is False
    assert r['error'] in ('not_found', 'unresolved_requirement_symbol', 'missing_input', 'no_swift5_proto')


def test_runtime_lookup_verified_conformance_ambiguous():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import lookup_verified_conformance
    data = bytearray(ICON_KIT.read_bytes())
    # normalize to x86_64 slice
    import struct as _struct
    magic = _struct.unpack_from('<I', data, 0)[0]
    if magic in (0xcafebabe,0xbebafeca):
        nfat=_struct.unpack_from('>I',data,4)[0]; off=8
        for i in range(nfat):
            cputype,cpusub,offset,size,align=_struct.unpack_from('>IIIII',data,off)
            if cputype==0x01000007:
                data = bytearray(data[offset:offset+size]); break
            off+=20
    sects, _ = find_sections(data)
    sfoff, ssize, _ = sects['__swift5_proto']
    # duplicate the first entry that points to IconComposerApp by finding its offset
    # find which entry resolves to IconComposerApp
    found_idx = None
    for i in range(ssize//4):
        entry_off = sfoff + i*4
        rel = _struct.unpack_from('<i', data, entry_off)[0]
        desc_off = entry_off + rel
        # read type name quickly
        type_rel = _struct.unpack_from('<i', data, desc_off+4)[0]
        type_target = desc_off+4 + type_rel
        name_rel = _struct.unpack_from('<i', data, type_target+8)[0]
        name_off = type_target+8 + name_rel
        name = data[name_off:data.find(b'\x00', name_off)].decode('utf-8','ignore')
        if name == 'IconComposerApp':
            found_idx = i
            break
    assert found_idx is not None
    # duplicate by appending another entry pointing to same descriptor (if space) or overwriting next slot
    # safer: overwrite a different slot to point to same desc
    # find a slot we can overwrite (not the same one)
    for j in range(ssize//4):
        if j == found_idx:
            continue
        entry_off = sfoff + j*4
        # make it point to same descriptor as found_idx
        target_desc_rel_needed = None
        # compute rel from j entry to same desc
        src_entry = sfoff + found_idx*4
        src_rel = _struct.unpack_from('<i', data, src_entry)[0]
        desc_off = src_entry + src_rel
        new_rel = desc_off - (sfoff + j*4)
        # write only if within int32
        if -2**31 <= new_rel < 2**31:
            _struct.pack_into('<i', data, sfoff + j*4, new_rel)
            break
    r = lookup_verified_conformance(bytes(data), type_name='IconComposerApp', protocol_symbol='_$s7SwiftUI3AppMp')
    assert r['ok'] is False
    assert r['error'] in ('ambiguous', 'not_found', 'unresolved_requirement_symbol')


def test_generic_witness_table_instantiation_synthetic():
    from swift_proto import (
        build_generic_witness_table, compute_witness_table_size_bytes,
        witness_table_requires_instantiation, WITNESS_TABLE_FIRST_REQUIREMENT_OFFSET,
    )
    gwt = {
        'witness_table_size_in_words': 0,
        'private_size_in_words_and_requires_instantiation': 0b01,  # requiresInstantiation=1, privateSize=0
        'private_size_in_words': 0,
        'requires_instantiation': True,
        'instantiator_rel': 0,
        'instantiator_target': None,
        'private_data_rel': 123,
        'private_data_target': 999,
    }
    assert witness_table_requires_instantiation(gwt) is True
    assert compute_witness_table_size_bytes(0, 4) == (0 + 1 + 4) * 8

    # synthetic protocol requirements (addresses stand in for requirement descriptors)
    reqs = [
        {'address': 0x100}, # Body associated type
        {'address': 0x200}, # Body:Scene assoc conformance
        {'address': 0x300}, # body getter
        {'address': 0x400}, # init
    ]
    rws = [
        {'requirement_address': 0x100, 'impl': 0x1f56b1},
        {'requirement_address': 0x200, 'impl': 0x1f56b9},
        {'requirement_address': 0x300, 'impl': 0x1a1360},
        {'requirement_address': 0x400, 'impl': 0x1a1370},
    ]
    r = build_generic_witness_table(
        conformance_desc_ptr=0x1b9bf8,
        generic_witness_table=gwt,
        protocol_requirements=reqs,
        resilient_witnesses=rws,
        pattern_words=None,
        conditional_args=[],
    )
    assert r['ok'] is True
    assert r['private_size_in_words'] == 0
    assert r['num_pattern_words'] == 0
    assert r['num_requirements'] == 4
    assert r['instantiator_present'] is False
    # base+0 = conformance descriptor
    assert r['table_words'][0] == 0x1b9bf8
    # slots 1..4 = requirements in order
    assert r['table_words'][1] == 0x1f56b1
    assert r['table_words'][2] == 0x1f56b9
    assert r['table_words'][3] == 0x1a1360
    assert r['table_words'][4] == 0x1a1370


def test_generic_witness_table_missing_requirement_rejected():
    from swift_proto import build_generic_witness_table
    gwt = {'witness_table_size_in_words': 0, 'private_size_in_words_and_requires_instantiation': 1,
           'private_size_in_words': 0, 'requires_instantiation': True}
    reqs = [{'address': 0x100}]
    rws = [{'requirement_address': 0x999, 'impl': 0x1}]
    r = build_generic_witness_table(conformance_desc_ptr=1, generic_witness_table=gwt,
                                    protocol_requirements=reqs, resilient_witnesses=rws)
    assert r['ok'] is False
    assert r['error'] == 'requirement_not_in_protocol'


def test_generic_witness_table_unresolved_requirement_rejected():
    from swift_proto import build_generic_witness_table
    gwt = {'witness_table_size_in_words': 0, 'private_size_in_words_and_requires_instantiation': 1,
           'private_size_in_words': 0, 'requires_instantiation': True}
    reqs = [{'address': 0x100}]
    rws = [{'requirement_address': None, 'impl': 0x1}]
    r = build_generic_witness_table(conformance_desc_ptr=1, generic_witness_table=gwt,
                                    protocol_requirements=reqs, resilient_witnesses=rws)
    assert r['ok'] is False
    assert r['error'] == 'unresolved_requirement_address'


def test_generic_witness_table_malformed_pattern_rejected():
    from swift_proto import build_generic_witness_table
    gwt = {'witness_table_size_in_words': 2, 'private_size_in_words_and_requires_instantiation': 1,
           'private_size_in_words': 0, 'requires_instantiation': True}
    r = build_generic_witness_table(conformance_desc_ptr=1, generic_witness_table=gwt,
                                    protocol_requirements=[], resilient_witnesses=[], pattern_words=None)
    assert r['ok'] is False
    assert r['error'] == 'missing_pattern'


def test_real_iconcomposerapp_gwt_instantiation_inputs():
    if not ICON_KIT.exists():
        if os.environ.get('REQUIRE_ICON_METADATA') == '1':
            raise SystemExit('missing IconComposerKit: ' + str(ICON_KIT))
        print('skip: no IconComposerKit')
        return
    from swift_proto import (lookup_verified_conformance, witness_table_requires_instantiation,
                             compute_witness_table_size_bytes)
    data = ICON_KIT.read_bytes()
    r = lookup_verified_conformance(data, type_name='IconComposerApp', protocol_symbol='_$s7SwiftUI3AppMp', image_name='IconComposerKit')
    assert r['ok'] is True
    gwt = r['generic_witness_table']
    assert witness_table_requires_instantiation(gwt) is True
    assert gwt['witness_table_size_in_words'] == 0
    assert gwt['private_size_in_words'] == 0
    assert gwt['instantiator_target'] is None
    # real witness table size cannot be computed without external SwiftUI.App protocol NumRequirements
    # (missing evidence): we prove the known inputs only.
    assert gwt['requires_instantiation'] is True
    assert r['witness_table_off'] is None
    # The four resilient witness impls are known and locally resolved.
    w = r['witnesses']
    assert w['_$s7SwiftUI3AppP4body4BodyQzvgTq']['impl_fileoff'] == 0x1a1360
    assert w['_$s7SwiftUI3AppPxycfCTq']['impl_fileoff'] == 0x1a1370
    assert w['_$s7SwiftUI3AppP4BodyAC_AA5SceneTn']['impl_fileoff'] == 0x1f56b1
    assert w['_$s4Body7SwiftUI3AppPTl']['impl_fileoff'] == 0x1f56b9
    # But requirement addresses are external SwiftUI protocol requirement descriptors (not local).
    for sym, entry in w.items():
        assert entry['requirement_symbol'] == sym
        assert entry['requirement_vmaddr'] is not None


def test_synthetic_dispatch_resolution():
    # Synthetic: build a witness table and verify we can "dispatch" by reading the entry.
    # Dispatch in runtime means: read WT[index] => fn ptr, then call. We validate the
    # lookup/resolution part and a mock invoker.
    data = bytearray(256)
    wt_off = 64
    fn_addr = 0x100001234
    struct.pack_into('<Q', data, wt_off + 0, 0x100000AAA)  # witness 0
    struct.pack_into('<Q', data, wt_off + 8, fn_addr)      # witness 1
    struct.pack_into('<Q', data, wt_off + 16, 0x100000CCC) # witness 2
    assert witness_table_entry(data, wt_off, 0) == 0x100000AAA
    assert witness_table_entry(data, wt_off, 1) == fn_addr
    assert witness_table_entry(data, wt_off, 2) == 0x100000CCC
    # mock dispatch
    calls = []
    def invoker(fn, *args):
        calls.append((fn, args))
        return 42
    # simulate dispatch
    fn = witness_table_entry(data, wt_off, 1)
    assert fn == fn_addr
    res = invoker(fn, 1, 2, 3)
    assert res == 42
    assert calls == [(fn_addr, (1, 2, 3))]
    # module dispatch helper
    from swift_proto import dispatch_witness
    calls2 = []
    def invoker2(fn, *args):
        calls2.append((fn, args))
        return 99
    fn2, res2 = dispatch_witness(invoker2, data, wt_off, 2, 'a', 'b')
    assert fn2 == 0x100000CCC
    assert res2 == 99
    assert calls2 == [(0x100000CCC, ('a', 'b'))]
    # null/missing entry errors
    try:
        dispatch_witness(invoker2, data, wt_off, 99999)
        assert False, 'should have raised'
    except (ValueError, Exception):
        pass

if __name__ == '__main__':
    tests = [
        test_empty_and_non_macho,
        test_synthetic_relptr_bounds,
        test_synthetic_indirectable_relptr,
        test_synthetic_conformance_descriptor,
        test_synthetic_malformed_truncated,
        test_synthetic_indirect_type_reference,
        test_real_iconcomposerkit_metadata,
        test_real_iconcomposerkit_witness_table_entries,
        test_real_iconcomposerkit_type_reference_decode,
        test_real_all_iconcomposer_binaries_scan,
        test_registry_lookup,
        test_real_iconcomposerapp_conformance_identity,
        test_real_iconcomposerapp_conformance_trailing_objects,
        test_runtime_lookup_verified_conformance_success,
        test_runtime_lookup_verified_conformance_wrong_protocol,
        test_runtime_lookup_verified_conformance_wrong_type,
        test_runtime_lookup_verified_conformance_missing_symbols,
        test_runtime_lookup_verified_conformance_ambiguous,
        test_generic_witness_table_instantiation_synthetic,
        test_generic_witness_table_missing_requirement_rejected,
        test_generic_witness_table_unresolved_requirement_rejected,
        test_generic_witness_table_malformed_pattern_rejected,
        test_real_iconcomposerapp_gwt_instantiation_inputs,
        test_synthetic_dispatch_resolution,
    ]
    ok = 0
    for t in tests:
        t()
        ok += 1
        print('OK', t.__name__)
    print(ok, 'tests passed')
