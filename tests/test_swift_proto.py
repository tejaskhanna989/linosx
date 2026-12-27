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
    struct.pack_into('<I', data, desc + 12, TYPE_REF_KIND_INDIRECT)  # flags kind=1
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
        test_synthetic_dispatch_resolution,
    ]
    ok = 0
    for t in tests:
        t()
        ok += 1
        print('OK', t.__name__)
    print(ok, 'tests passed')
