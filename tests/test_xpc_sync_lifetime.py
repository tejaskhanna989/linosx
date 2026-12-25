import os, sys, types

# Minimal fake cocoa/cpu environment so we can unit-test xpc_sync without unicorn.
ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "runtime"))
sys.path.insert(0, os.path.join(ROOT, "src", "loader"))

# stub macho.need
macho = types.ModuleType("macho")
macho.need = lambda cond, msg="": (_ for _ in ()).throw(RuntimeError(msg)) if not cond else None
macho.SYS = "/usr/lib/libSystem.B.dylib"
sys.modules.setdefault("macho", macho)

# stub session_services.port_rpc
ss = types.ModuleType("session_services")
ss_port = types.ModuleType("session_services.port_rpc")
ss.port_rpc = ss_port
sys.modules.setdefault("session_services", ss)
sys.modules.setdefault("session_services.port_rpc", ss_port)

from xpc_sync import Sync

class FakeC:
    def alloc(self, n):
        # return unique pointer-like ints
        self._n = getattr(self, "_n", 0x700000) + 0x10
        return self._n
    def string(self, p, n):
        return "com.apple.test"
    def txt(self, s):
        return 0x900000

class FakeObj:
    def __init__(self):
        self.obj = {}  # objc object table
        self.names = {"NSObject": 1}
        self.c = FakeC()
        self.g = types.SimpleNamespace()
        self.g.abi = types.SimpleNamespace(globals={}, functions={})
    def create(self, *a, **k):
        raise AssertionError("xpc_sync must not create objc-backed objects")

o = FakeObj()
s = Sync(o)

# objects must be opaque handles, not objc objects
p = s.api_dictionary_create_empty()
assert p in s._objs
assert p not in o.obj
assert s._get(p)["xpc"] == "dictionary"

# retain/release must not touch objc table and must not crash
p2 = s.api_retain(p)
assert p2 == p
assert s._objs[p]["refs"] == 2
s.api_release(p)
assert s._objs[p]["refs"] == 1
# release to zero should not delete (leak-on-zero safety) and must not crash
s.api_release(p)
assert p in s._objs

# type lookup works
assert s.api_get_type(p) == s.types["dictionary"]

# connection create should not use objc table
conn = s.make("connection", active=False, name="com.apple.WebKit.WebContent", kind="service")
assert conn in s._objs
assert conn not in o.obj
s.api_retain(conn)
s.api_release(conn)

print("ok")
