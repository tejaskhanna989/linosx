"""Public, synchronous libxpc subset for bounded LinOSX service dictionaries.
Do not hand a guest a host descriptor or permit arbitrary peer addresses.
Unsupported operations return an error object/code, never a trust assertion.
"""

import os
from session_services import port_rpc
from macho import need, SYS


class Sync:
    def __init__(self, o):
        self.o = o
        self.c = o.c
        self.k = o.g.abi
        self.stats = {}
        self.socks = {}
        self.types = {}
        libs = (SYS, "/usr/lib/system/libxpc.dylib")
        self.error = self.make("error", immortal=True)
        for lib in libs:
            for n in ("dictionary", "connection", "error"):
                if n not in self.types:
                    self.types[n] = self.c.alloc(16)
                self.k.globals[lib, "__xpc_type_" + n] = self.types[n]
            self.k.globals[lib, "__xpc_error_connection_invalid"] = self.error
            for n in dir(self):
                if n.startswith("api_"):
                    self.k.functions[lib, "_xpc_" + n[4:]] = getattr(self, n)

    def make(self, t, **kw):
        return self.o.create(self.o.names["NSObject"], xpc=t, **kw)

    def d(self, p):
        v = self.o.obj.get(p, {})
        need(v.get("xpc") == "dictionary", "Expected XPC dictionary")
        return v["fields"]

    def api_get_type(self, p, *_):
        return self.types.get(self.o.obj.get(p, {}).get("xpc"), 0)

    def api_dictionary_create_empty(self, *_):
        return self.make("dictionary", fields={})

    def api_dictionary_create(self, keys, vals, n, *_):
        if n:
            return 0  # creating from arbitrary XPC objects isn't modeled
        return self.api_dictionary_create_empty()

    def key(self, p):
        return self.c.string(p, 49)

    def put(self, p, key, v):
        d = self.d(p)
        k = self.key(key)
        need(k in d or len(d) < 24, "XPC field limit")
        d[k] = v

    def api_dictionary_set_string(self, p, key, v, *_):
        self.put(p, key, self.c.string(v, 1025))

    def api_dictionary_set_int64(self, p, key, v, *_):
        self.put(p, key, (v + (1 << 63)) % (1 << 64) - (1 << 63))

    def api_dictionary_set_bool(self, p, key, v, *_):
        self.put(p, key, int(bool(v & 255)))

    def api_dictionary_get_int64(self, p, key, *_):
        v = self.d(p).get(self.key(key))
        return v if type(v) is int else 0

    api_dictionary_get_bool = api_dictionary_get_int64

    def api_dictionary_get_string(self, p, key, *_):
        v = self.d(p).get(self.key(key))
        return self.c.txt(v) if isinstance(v, str) else 0

    def api_dictionary_get_count(self, p, *_):
        return len(self.d(p))

    def api_dictionary_create_reply(self, msg, *_):
        if msg not in self.o.obj:
            return 0
        return self.make("dictionary", fields={})

    def api_dictionary_set_mach_send(self, p, key, port, *_):
        self.put(p, key, {"mach_send": port})

    def api_dictionary_set_fd(self, p, key, fd, *_):
        self.put(p, key, {"fd": fd})

    def api_dictionary_set_connection(self, p, key, conn, *_):
        self.put(p, key, {"connection": conn})

    def api_dictionary_set_value(self, p, key, val, *_):
        # store opaque reference
        self.put(p, key, {"value": val})

    def api_dictionary_set_uint64(self, p, key, v, *_):
        self.put(p, key, int(v & ((1 << 64) - 1)))

    def api_dictionary_set_data(self, p, key, data, length, *_):
        try:
            b = bytes(self.c.u.mem_read(data, min(int(length), 4096)))
        except Exception:
            b = b""
        self.put(p, key, b)

    def api_dictionary_get_value(self, p, key, *_):
        v = self.d(p).get(self.key(key))
        if isinstance(v, dict) and "xpc" in v:
            return v
        return 0

    def api_dictionary_get_remote_connection(self, p, *_):
        # for messages, remote connection is not modeled
        return 0

    def api_connection_get_name(self, p, *_):
        v = self.o.obj.get(p, {})
        name = v.get("name", "") if v.get("xpc") == "connection" else ""
        return self.c.txt(name) if name else 0

    def _webkit_service_exe(self, name):
        roots = []
        for attr in ("app_root", "bundle_path", "app_path", "app"):
            v = getattr(self.o.g, attr, None)
            if isinstance(v, str) and v:
                roots.append(v)
        try:
            main = getattr(self.o.g.main, "path", "") or ""
        except Exception:
            main = ""
        if main:
            for m in (main, os.path.realpath(main)):
                roots.append(os.path.dirname(os.path.dirname(os.path.dirname(m))))
                roots.append(os.path.dirname(m))
        # common CI/probe location
        roots.append("/tmp/linosx-stp-app/Applications/Safari Technology Preview.app")
        out = []
        for root in roots:
            if root and root not in out:
                out.append(root)
        # exact candidates
        for root in out:
            for suffix in (".xpc", ".Development.xpc", ""):
                exe_name = name + (".Development" if suffix == ".Development.xpc" else "")
                p = os.path.join(root, "Contents/Frameworks/WebKit.framework/Versions/A/XPCServices",
                                 name + suffix, "Contents/MacOS", exe_name)
                if os.path.exists(p):
                    return p
        # fuzzy search
        for root in out:
            xpcdir = os.path.join(root, "Contents/Frameworks/WebKit.framework/Versions/A/XPCServices")
            if not os.path.isdir(xpcdir):
                continue
            try:
                for ent in os.listdir(xpcdir):
                    if "WebContent" in ent and ent.endswith(".xpc"):
                        mac = os.path.join(xpcdir, ent, "Contents/MacOS")
                        if os.path.isdir(mac):
                            for b in os.listdir(mac):
                                if "WebContent" in b:
                                    return os.path.join(mac, b)
            except Exception:
                pass
        try:
            os.write(2, ("LINOSX-DBG xpc exe not found name=%r roots=%r\n" % (name, out[:3])).encode())
        except Exception:
            pass
        return None

    def api_connection_create(self, name, queue, *_):
        n = ""
        if name:
            try:
                n = self.c.string(name, 256)
            except Exception:
                n = ""
        if not n:
            return 0
        p = self.make("connection", active=False, name=n, kind="named")
        exe = self._webkit_service_exe(n) if n.startswith("com.apple.WebKit.") else None
        self.o.obj[p]["exe"] = exe
        self.o.obj[p]["pending"] = []
        self.stats.setdefault("xpc_create_names", [])
        if n not in self.stats["xpc_create_names"]:
            self.stats["xpc_create_names"].append(n)
        try:
            os.write(2, ("LINOSX-DBG xpc_sync create name=%r exe=%r\n" % (n, exe)).encode())
        except Exception:
            pass
        return p

    def api_connection_create_mach_service(self, name, queue, flags, *_):
        n = ""
        try:
            n = self.c.string(name, 256)
        except Exception:
            n = ""
        if n.startswith("com.apple.WebKit."):
            p = self.make("connection", active=False, name=n, kind="mach")
            exe = self._webkit_service_exe(n)
            self.o.obj[p]["exe"] = exe
            self.o.obj[p]["pending"] = []
            self.stats.setdefault("xpc_create_names", [])
            if n not in self.stats["xpc_create_names"]:
                self.stats["xpc_create_names"].append(n)
            try:
                os.write(2, ("LINOSX-DBG xpc_sync mach_service name=%r exe=%r flags=%s q=%s\n" % (n, exe, hex(flags), hex(queue))).encode())
            except Exception:
                pass
            return p
        if flags or queue or len(self.socks) >= 32:
            return 0
        if n not in (
            "com.apple.cfprefsd.xpc.agent",
            "com.apple.cfprefsd.agent",
            "com.apple.cfprefsd.daemon",
            "com.apple.cfprefsd.xpc.daemon",
            "com.apple.notifyd",
            "com.apple.system.notification_center",
            "com.apple.distnoted",
            "com.apple.distnoted.xpc.agent",
            "com.apple.distnoted.xpc.daemon",
            "com.apple.runningboardd",
            "com.apple.securityd",
            "com.apple.SecurityServer",
        ):
            return 0
        code, sock = self.k.ports.client.call("L", n)
        if code:
            return 0
        p = self.make("connection", active=False, name=n, kind="mach")
        self.socks[p] = sock
        return p

    def _launch_webkit_service(self, v):
        exe = v.get("exe")
        name = v.get("name")
        if not exe or v.get("launched"):
            return v.get("launched")
        import subprocess, shutil
        linosx = os.environ.get("LINOSX_BIN", "")
        cmd = None
        if linosx:
            cand = os.path.join(linosx, "linosx")
            if os.path.exists(cand):
                cmd = [cand, exe]
        if cmd is None:
            # fallback: try to run linosx from PATH
            which = shutil.which("linosx")
            if which:
                cmd = [which, exe]
        if cmd is None:
            try:
                os.write(2, ("LINOSX-DBG xpc launch skipped name=%r exe=%r\n" % (name, exe)).encode())
            except Exception:
                pass
            return None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    start_new_session=True)
            v["launched"] = {"pid": proc.pid, "cmd": cmd}
            try:
                os.write(2, ("LINOSX-DBG xpc launch name=%r pid=%s cmd=%r\n" % (name, proc.pid, cmd)).encode())
            except Exception:
                pass
            return v["launched"]
        except Exception as e:
            try:
                os.write(2, ("LINOSX-DBG xpc launch failed name=%r err=%r\n" % (name, e)).encode())
            except Exception:
                pass
            return None

    def api_connection_activate(self, p, *_):
        v = self.o.obj.get(p, {})
        if p in self.socks or v.get("xpc") == "connection":
            v["active"] = True
            if v.get("name", "").startswith("com.apple.WebKit."):
                self._launch_webkit_service(v)

    api_connection_resume = api_connection_activate

    def api_connection_set_event_handler(self, *_):
        return 0

    def api_connection_set_target_queue(self, *_):
        return 0

    def api_connection_set_bootstrap(self, *_):
        return 0

    def api_connection_set_oneshot_instance(self, *_):
        return 0

    def api_connection_send_message(self, p, msg, *_):
        v = self.o.obj.get(p, {})
        if v.get("xpc") == "connection":
            v.setdefault("pending", []).append(("send", msg))
        return 0

    def api_connection_send_message_with_reply(self, p, msg, queue, handler, *_):
        v = self.o.obj.get(p, {})
        if v.get("xpc") == "connection":
            v.setdefault("pending", []).append(("send_reply", msg))
        # no async transport; handler not invoked (would need real XPC transport)
        return 0

    def api_connection_cancel(self, p, *_):
        s = self.socks.pop(p, None)
        if s:
            s.close()

    def api_connection_send_message_with_reply_sync(self, p, msg, *_):
        v = self.o.obj.get(p, {})
        if v.get("xpc") != "connection" or not v.get("active"):
            return self.error
        d = self.d(msg) if msg in self.o.obj else {}
        if p in self.socks:
            if not isinstance(d.get("op"), str):
                return self.make("dictionary", fields={"code": 45})
            r = port_rpc(self.socks[p], d)
            n = v["name"]
            self.stats[n] = self.stats.get(n, 0) + 1
            return self.make("dictionary", fields=r)
        # WebKit service: no transport yet; record and return structured error.
        v.setdefault("pending", []).append(("sync", d))
        n = v.get("name", "")
        self.stats[n] = self.stats.get(n, 0) + 1
        try:
            os.write(2, ("LINOSX-DBG xpc_sync no-transport name=%r msg_keys=%r\n" % (n, list(d.keys())[:8])).encode())
        except Exception:
            pass
        return self.make("dictionary", fields={"code": 5, "error": "no-xpc-transport"})

    def api_retain(self, p, *_):
        return self.o.o__objc_retain(p)

    def api_release(self, p, *_):
        self.o.o__objc_release(p)

    def close(self):
        for s in self.socks.values():
            s.close()
        self.socks.clear()
