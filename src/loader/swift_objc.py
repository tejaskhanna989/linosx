"""Narrow Swift↔ObjC class bridge for static Intel Darwin metadata. This
is not a Swift value-witness, generics, ARC or resilient metadata runtime."""

from macho import need
from cpu import DX

LIBS = (
    "/usr/lib/swift/libswiftCore.dylib",
    "@rpath/libswiftCore.dylib",
    "/usr/lib/libswiftCore.dylib",
)
ROOT = "_TtCs12_SwiftObject"
BASE_CLASSES = (
    "NSObject",
    "NSResponder",
    "NSView",
    "NSWindow",
    "NSWindowController",
    "NSDocument",
    "NSMenu",
    "NSMenuItem",
    "NSApplication",
)


class SwiftObjC:
    root_name = ROOT

    def __init__(self, o):
        self.o = o
        from swift_values import Values

        self.values = Values(o)
        from swift_storage import Storage

        self.storage = Storage(self)
        from guarded_heap import OpaqueHeap

        self.opaque = OpaqueHeap(self)
        self.edges = []
        self.tagged = set()
        self.gets = 0
        self.once_pending = set()
        self.onces = 0
        # Swift 5 metadata / conformance registry (read-only ABI parsing).
        try:
            from swift_proto import ConformanceRegistry
            self.conformances = ConformanceRegistry()
        except Exception:
            self.conformances = None
        # SwiftObject is a separate ObjC root class, not a typedef for NSObject.
        # The static Swift heap header on LP64 is two machine words.
        o.define(ROOT, None, 16)
        o.define("_EmptyArrayStorage", ROOT, 32)
        empty = o.create(o.names["_EmptyArrayStorage"], immortal=True)
        o.c.pq(empty + 8, 0x80000004FFFFFFFF)
        o.c.pq(empty + 24, 1)
        o.define("_EmptySetStorage", ROOT, 64)
        self.empty_set = o.create(o.names["_EmptySetStorage"], immortal=True)
        # GlobalObjects.{h,cpp}: 64-bit header, count/capacity zero, scale
        # zero, one unoccupied bucket. rawElements is never dereferenced.
        o.c.pq(self.empty_set + 8, 0x80000004FFFFFFFF)
        o.c.pq(self.empty_set + 48, 1)
        o.c.pq(self.empty_set + 56, 0xFFFFFFFFFFFFFFFE)
        self.empty_set_bytes = o.c.rd(self.empty_set, 64)
        from set_storage import Sets

        self.sets = Sets(self)
        self.bases = {n: o.names[n] for n in BASE_CLASSES}
        mask = o.c.alloc(8)
        o.c.pq(mask, 0xFFFFFFFFFFFFFFF8)  # raw, aligned class pointers in this runtime
        for lib in LIBS:
            k = o.g.abi
            self.sets.bind(k, lib)
            r = o.classes[o.names[ROOT]]
            k.globals[lib, "__swiftEmptySetSingleton"] = self.empty_set
            k.globals[lib, "__swiftEmptyArrayStorage"] = empty
            k.globals[lib, "_$ss23_ContiguousArrayStorageCMn"] = self.storage.descriptor
            k.functions[lib, "_swift_allocObject"] = self.storage.allocate
            k.functions[lib, "_swift_retain"] = o.o__objc_retain
            k.functions[lib, "_swift_release"] = o.o__objc_release
            k.globals[lib, "_swift_isaMask"] = mask
            k.globals[lib, "_OBJC_CLASS_$_" + ROOT] = r.addr
            k.globals[lib, "_OBJC_METACLASS_$_" + ROOT] = r.meta
            for fn in (
                "swift_getTypeByMangledNameInContext",
                "swift_getTypeByMangledNameInContext2",
            ):
                k.functions[lib, "_" + fn] = self.values.lookup
            k.functions[lib, "_swift_getInitializedObjCClass"] = self.initialized
            k.functions[lib, "_swift_getObjCClassFromMetadata"] = self.from_metadata
            k.functions[lib, "_swift_once"] = self.once
            k.functions[lib, "_swift_slowAlloc"] = self.slow_alloc
            k.functions[lib, "_swift_slowDealloc"] = self.slow_free
            k.functions[lib, "_swift_getExistentialTypeMetadata"] = (
                self.opaque.protocol_type
            )
            k.functions[lib, "_swift_getObjCClassMetadata"] = self.metadata
            k.functions[lib, "_swift_dynamicCastMetatype"] = lambda a,b=None,*_: a
            k.functions[lib, "_swift_dynamicCastObjCClass"] = lambda a,b=None,*_: a
            k.functions[lib, "_swift_dynamicCast"] = lambda *args: 1
            k.functions[lib, "_swift_dynamicCastClass"] = lambda a,b=None,*_: a
            k.functions[lib, "_swift_getObjectType"] = lambda a,*_: self.o.c.q(a) if a else 0
            k.functions[lib, "_swift_conformsToProtocol"] = lambda *args: 0
        # Foundation Swift bridging (Icon Composer)
        k = o.g.abi
        flib = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        k.functions[flib, "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF"] = self._bridge_string_to_nsstring
        k.functions[flib, "_$sSS10FoundationE36_unconditionallyBridgeFromObjectiveCySSSo8NSStringCSgFZ"] = self._bridge_nsstring_to_string
        k.functions[flib, "_$sSS10FoundationE34_conditionallyBridgeFromObjectiveC_6resultSbSo8NSStringC_SSSgztFZ"] = self._bridge_nsstring_to_string_cond
        k.functions[flib, "_$sSS10FoundationE26_forceBridgeFromObjectiveC_6resultySo8NSStringC_SSSgztFZ"] = self._bridge_nsstring_to_string_force
        k.functions[flib, "_$s10Foundation3URLV36_unconditionallyBridgeFromObjectiveCyACSo5NSURLCSgFZ"] = self._bridge_nsurl_to_url
        k.functions[flib, "_$s10Foundation3URLV19_bridgeToObjectiveCSo5NSURLCyF"] = self._bridge_url_to_nsurl
        k.functions[flib, "_$s10Foundation3URLV25deletingLastPathComponentACyF"] = self._url_delete_last
        k.functions[flib, "_$s10Foundation3URLV22appendingPathComponentyACSSF"] = self._url_append_path
        # IconComposerFoundation: force compatible rendering check true.
        icflib = "@rpath/IconComposerFoundation.framework/Versions/A/IconComposerFoundation"
        k.functions[icflib, "_$s22IconComposerFoundation9KitLoaderV022isCompatibleWithSystemA9RenderingSbvgZ"] = lambda *args: 1
        k.functions[icflib, "_$s22IconComposerFoundation9KitLoaderV4loadyyFZ"] = lambda *args: 0

    def _decode_swift_string(self, a, b):
        # small ASCII string: discriminator 0xE in top nibble, count in low nibble
        # of the top byte. Must be checked before the generic high-bit large-string
        # path because 0xE has the high bit set.
        if ((b >> 60) & 0xF) == 0xE:
            raw = (a.to_bytes(8, 'little') + b.to_bytes(8, 'little'))
            n = raw[15] & 0xF
            if n <= 15:
                return raw[:n].decode('utf-8', errors='ignore')
        # tagged constant/bridged pointer: high bit of b set
        if b & (1 << 63):
            ptr = b & ((1 << 63) - 1)
            n = a & ((1 << 48) - 1)
            if 0 < n <= 0x10000:
                def _read(at):
                    try:
                        raw = self.o.c.rd(at, n)
                    except Exception:
                        return None
                    try:
                        txt = raw.decode('utf-8')
                    except Exception:
                        return None
                    # Reject non-printable/control chars (garbage header reads).
                    if any(ord(ch) < 0x20 and ch not in ('\t', '\n', '\r') for ch in txt):
                        return None
                    return txt
                # Direct pointer (raw buffer) first.
                txt = _read(ptr)
                if txt is not None:
                    return txt
                # Swift constant string literal storage: 32-byte header then chars.
                # Evidence: Icon Composer main 0x1000014a0 passes (len=23,
                # ptr=0x1000034f0|0x8000...) for "IconComposerAppLauncher"; text
                # is at ptr+0x20, while ptr+0x00 is the literal object header.
                txt = _read(ptr + 0x20)
                if txt is not None:
                    return txt
                # Last resort: legacy decode (best-effort)
                try:
                    return self.o.c.rd(ptr, n).decode('utf-8', errors='ignore')
                except Exception:
                    return None
        return None

    def _encode_swift_small_string(self, text):
        bs = text.encode('utf-8')
        if len(bs) > 15:
            return None
        raw = bs + b'\x00' * (15 - len(bs)) + bytes([0xE0 | len(bs)])
        a = int.from_bytes(raw[:8], 'little')
        b = int.from_bytes(raw[8:], 'little')
        return a, b

    def _bridge_string_to_nsstring(self, a, b, *_):
        text = self._decode_swift_string(a, b)
        if text is None:
            text = ""
        return self.o.string(text)

    def _bridge_nsstring_to_string(self, p, *_):
        text = self.o.text(p) if p else ""
        enc = self._encode_swift_small_string(text)
        if enc is None:
            # fallback: empty string
            enc = (0, 0xE000000000000000)
        self.o.c.w(DX, enc[1])
        return enc[0]

    def _bridge_nsstring_to_string_cond(self, p, out, *_):
        # (NSString?, inout String) -> Bool
        if not p:
            return 0
        text = self.o.text(p)
        enc = self._encode_swift_small_string(text)
        if enc is None:
            enc = (0, 0xE000000000000000)
        try:
            self.o.c.pq(out, enc[0])
            self.o.c.pq(out + 8, enc[1])
        except Exception:
            pass
        return 1

    def _bridge_nsstring_to_string_force(self, p, out, *_):
        text = self.o.text(p) if p else ""
        enc = self._encode_swift_small_string(text)
        if enc is None:
            enc = (0, 0xE000000000000000)
        try:
            self.o.c.pq(out, enc[0])
            self.o.c.pq(out + 8, enc[1])
        except Exception:
            return
        return

    def _bridge_nsurl_to_url(self, a, b=None, *rest):
        # Best-effort: return a fake URL (two-register Swift value) as zeros.
        # Actual URL bridging needs Foundation; keep safe.
        self.o.c.w(DX, 0)
        return 0

    def _bridge_url_to_nsurl(self, a, b, *_):
        # Return nil NSURL
        return 0

    def _url_delete_last(self, a, b, *_):
        # Return the same value (no-op)
        self.o.c.w(DX, b)
        return a

    def _url_append_path(self, a, b, c, d, *_):
        # (self URL as a,b), (component as c,d) -> URL
        # no-op return self
        self.o.c.w(DX, b)
        return a

    def register_swift_metadata(self, name, data):
        reg = getattr(self, 'conformances', None)
        if reg is None or not data:
            return None
        try:
            return reg.register_image(name, data)
        except Exception:
            return None

    def lookup_conformance(self, type_name=None, protocol_name=None):
        reg = getattr(self, 'conformances', None)
        if reg is None:
            return []
        return reg.lookup(type_name=type_name, protocol_name=protocol_name)

    def resolve_witness_dispatch(self, data, wt_off, index, *args):
        # Genuine dispatch: resolve witness table entry and invoke through ABI.
        from swift_proto import witness_table_entry
        fn = witness_table_entry(data, wt_off, index)
        if not fn:
            return 0, None
        res = self.o.g.abi._invoke(fn, *args)
        return fn, res

    def lookup_verified_swift_conformance(self, data, *, type_name, protocol_symbol, image_name=None):
        # Read-only metadata lookup. Does not install witness tables or invoke methods.
        from swift_proto import lookup_verified_conformance
        return lookup_verified_conformance(
            data, type_name=type_name, protocol_symbol=protocol_symbol, image_name=image_name)


    def slow_alloc(self, n, mask, *_):
        need(
            mask in (0, 1, 3, 7, 15, (1 << 64) - 1) and n <= 1 << 20,
            "Swift raw allocation bounds",
        )
        k = self.o.g.abi
        p = k.sys__malloc(n)
        need(p, "Swift raw allocation failed")
        k.opaque["swift_raw", p] = n
        self.opaque.stats["raw allocations"] += 1
        return p

    def slow_free(self, p, n, mask, *_):
        if not p:
            return
        k = self.o.g.abi
        need(("swift_raw", p) in k.opaque, "Swift raw deallocation ownership")
        del k.opaque["swift_raw", p]
        k.sys__free(p)

    def once(self, token, fn, arg, *_):
        c = self.o.c
        c.check(token, 8, 3)
        state = c.q(token)
        if state == 0xFFFFFFFFFFFFFFFF:
            return
        need(
            not state
            and token not in self.once_pending
            and any(m.in_text(fn) for m in self.o.g.mods.values()),
            "Invalid or reentrant Swift once",
        )
        self.once_pending.add(token)
        try:
            self.o.g.abi._invoke(fn, arg)
            c.pq(token, 0xFFFFFFFFFFFFFFFF)
            self.onces += 1
        finally:
            self.once_pending.remove(token)

    def metadata(self, p, *_):
        # Static ObjC-interoperable classes only. Do not invent a Swift
        # metadata vector or a value witness for unknown/resilient types.
        if self.opaque.absent(p):
            self.opaque.stats["missing class lookups"] += 1
            return self.opaque.identity(("incomplete class", p))
        r = self.o.classes.get(p)
        if not r or not r.realized or self.o.c.q(p) != r.meta:
            return 0
        return p if p in self.tagged else self.values.foreign(r)

    def from_metadata(self, p, *_):
        return self.values.unwrap.get(
            p, p if p in self.tagged or p in self.opaque.owned else 0
        )

    def initialized(self, p, *_):
        o = self.o
        r = o.classes.get(p)
        if not p or p in o.unavailable:
            return 0
        if not r or not r.realized or o.c.q(p) != r.meta:
            return 0
        o.initialize(r)
        self.gets += 1
        return p

    def edge(self, r, m, section, slot):
        o = self.o
        base = o.classes.get(r.parent)
        # Check the relocated guest *words*, not just class names in Python.
        need(
            o.c.q(slot) == r.addr
            and o.c.q(r.addr) == r.meta
            and base
            and base.realized
            and o.c.q(r.addr + 8) == base.addr
            and o.c.q(r.meta + 8) == base.meta
            and o.c.q(r.meta) == o.c.q(base.meta),
            "Unresolved Swift/ObjC class or metaclass parent of " + r.name,
        )
        self.tagged.add(r.addr)
        if len(self.edges) < 256:
            self.edges.append(
                dict(
                    image=m.path,
                    name=r.name,
                    segment=next(
                        seg
                        for (seg, key), (a, n, _) in m.sections.items()
                        if key == section and a <= slot < a + n
                    ),
                    section=section,
                    list_slot=hex(slot),
                    cls=hex(r.addr),
                    meta=hex(r.meta),
                    meta_isa=hex(o.c.q(r.meta)),
                    instance_start=r.start,
                    instance_size=r.size,
                    superclass=base.name,
                    super_slot=hex(r.addr + 8),
                    super_ptr=hex(base.addr),
                    meta_super_ptr=hex(base.meta),
                )
            )

    def report(self):
        return dict(
            preregistered={n: hex(v) for n, v in self.bases.items()},
            swift_root=hex(self.o.names[ROOT]),
            swift_root_meta=hex(self.o.classes[self.o.names[ROOT]].meta),
            verified_edges=self.edges,
            initialized_calls=self.gets,
            once_initializers=self.onces,
            array_storage=self.storage.stats,
            set_storage=self.sets.report(),
            incomplete_heap=dict(
                counts=self.opaque.stats,
                live_bytes=self.opaque.total,
                samples=self.opaque.samples,
            ),
            foreign_wrappers=len(self.values.wrappers),
            value_witnesses=self.values.stats,
            rejected_manglings=self.values.rejected,
        )
