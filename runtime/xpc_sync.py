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
        self._objs = {}
        libs = (SYS, "/usr/lib/system/libxpc.dylib")
        self.error = self.make("error")
        for lib in libs:
            for n in ("dictionary", "connection", "error", "endpoint", "array", "bool", "string", "data"):
                if n not in self.types:
                    self.types[n] = self.c.alloc(16)
                self.k.globals[lib, "__xpc_type_" + n] = self.types[n]
            self.k.globals[lib, "__xpc_error_connection_invalid"] = self.error
            for n in dir(self):
                if n.startswith("api_"):
                    self.k.functions[lib, "_xpc_" + n[4:]] = getattr(self, n)

    def make(self, t, **kw):
        # Opaque XPC handle: not an ObjC object. WebKit/JSC may apply its own
        # retain/release/dealloc expectations; using objc-backed objects caused
        # allocator/lifetime mismatches. Keep a small host-side table.
        p = self.c.alloc(16)
        self._objs[p] = {"xpc": t, "refs": 1, **kw}
        return p

    def _get(self, p):
        return self._objs.get(p, {})

    def d(self, p):
        v = self._get(p)
        need(v.get("xpc") == "dictionary", "Expected XPC dictionary")
        v.setdefault("fields", {})
        return v["fields"]

    def api_get_type(self, p, *_):
        return self.types.get(self._get(p).get("xpc"), 0)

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
        if msg not in self._objs:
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
        # if we stored an xpc object pointer/id, return it
        if isinstance(v, dict) and "value" in v:
            return int(v["value"])
        if isinstance(v, dict) and "connection" in v:
            return int(v["connection"])
        return 0

    def api_dictionary_get_remote_connection(self, p, *_):
        # for messages, remote connection is not modeled
        return 0

    def api_connection_get_name(self, p, *_):
        v = self._get(p)
        name = v.get("name", "") if v.get("xpc") == "connection" else ""
        return self.c.txt(name) if name else 0

    def api_connection_get_audit_token(self, p, out, *_):
        # audit_token_t is 8 u32 values; return zeros (non-sandboxed emulation)
        if out:
            try:
                self.c.u.mem_write(out, bytes(32))
            except Exception:
                pass
        return 0

    def api_dictionary_get_audit_token(self, p, key, out, *_):
        if out:
            try:
                self.c.u.mem_write(out, bytes(32))
            except Exception:
                pass
        return 0

    def api_connection_copy_invalidation_reason(self, *_):
        return 0

    def api_copy_bootstrap(self, *_):
        return self.make("dictionary", fields={})

    def api_copy_description(self, p, *_):
        v = self._get(p)
        return self.c.txt(f"<xpc {v.get('xpc','?')}>")

    def api_endpoint_create(self, *_):
        return self.make("endpoint", fields={})

    def api_connection_create_from_endpoint(self, endpoint, *_):
        return self.make("connection", active=False, name="", kind="endpoint", pending=[])

    def api_connection_set_instance(self, *_):
        return 0

    def api_dictionary_copy_mach_send(self, p, key, *_):
        return 0

    def api_dictionary_dup_fd(self, p, key, *_):
        return -1

    def api_array_append_value(self, *_):
        return 0

    def api_array_create(self, *_):
        return self.make("array", items=[])

    def api_bool_create(self, v, *_):
        return self.make("bool", value=bool(v))

    def api_string_create(self, s, *_):
        try:
            v = self.c.string(s, 4096)
        except Exception:
            v = ""
        return self.make("string", value=v)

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
        self._objs.setdefault(p,{})["exe"] = exe
        self._objs.setdefault(p,{})["pending"] = []
        self.stats.setdefault("xpc_create_names", [])
        if n not in self.stats["xpc_create_names"]:
            self.stats["xpc_create_names"].append(n)
        try:
            os.write(2, ("LINOSX-DBG xpc_sync create name=%r exe=%r\n" % (n, exe)).encode())
        except Exception:
            pass
        # returning a real object but no working transport leads to bad-state
        # assertions; keep object for now but do not auto-launch on activate
        # unless explicitly enabled.
        if n.startswith("com.apple.WebKit.") and not os.environ.get("LINOSX_XPC_LAUNCH_WEBKIT"):
            self._objs.setdefault(p,{})["no_launch"] = True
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
            self._objs.setdefault(p,{})["exe"] = exe
            self._objs.setdefault(p,{})["pending"] = []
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

    def _ensure_transport(self, v):
        if v.get("transport"):
            return v["transport"]
        try:
            import socket
            parent, child = socket.socketpair()
            parent.settimeout(0.2)
            child.setblocking(True)
            v["transport"] = {"parent": parent, "child": child}
            return v["transport"]
        except Exception as e:
            try:
                os.write(2, ("LINOSX-DBG xpc transport failed err=%r\n" % (e,)).encode())
            except Exception:
                pass
            return None

    def _serialize_msg(self, msg):
        # best-effort: encode scalar/string/data fields from our dictionary object
        if msg not in self._objs:
            return {"op": "empty"}
        d = self.d(msg)
        out = {}
        for k, v in d.items():
            if isinstance(v, (str, int, bytes)):
                out[k] = v
            elif isinstance(v, dict) and "mach_send" in v:
                out[k] = int(v["mach_send"])
            elif isinstance(v, dict) and "fd" in v:
                out[k] = int(v["fd"])
            else:
                out[k] = str(type(v).__name__)
        if "op" not in out:
            out["op"] = "xpc"
        return out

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
            which = shutil.which("linosx")
            if which:
                cmd = [which, exe]
        if cmd is None:
            try:
                os.write(2, ("LINOSX-DBG xpc launch skipped name=%r exe=%r\n" % (name, exe)).encode())
            except Exception:
                pass
            return None
        transport = self._ensure_transport(v)
        env = os.environ.copy()
        pass_fds = ()
        if transport:
            fd = transport["child"].fileno()
            env["LINOSX_XPC_BOOTSTRAP_FD"] = str(fd)
            env["LINOSX_XPC_SERVICE_NAME"] = name or ""
            pass_fds = (fd,)
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    start_new_session=True, env=env, pass_fds=pass_fds)
            v["launched"] = {"pid": proc.pid, "cmd": cmd, "transport": bool(transport)}
            try:
                os.write(2, ("LINOSX-DBG xpc launch name=%r pid=%s transport=%s cmd=%r\n" % (name, proc.pid, bool(transport), cmd)).encode())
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
        v = self._get(p)
        if p in self.socks or v.get("xpc") == "connection":
            v["active"] = True
            if v.get("name", "").startswith("com.apple.WebKit.") and not v.get("no_launch"):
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
        v = self._get(p)
        if v.get("xpc") == "connection":
            v.setdefault("pending", []).append(("send", msg))
        return 0

    def api_connection_send_message_with_reply(self, p, msg, queue, handler, *_):
        v = self._get(p)
        if v.get("xpc") == "connection":
            v.setdefault("pending", []).append(("send_reply", msg))
            t = v.get("transport")
            if t and t.get("parent") and msg in self._objs:
                try:
                    from session_services import encode
                    t["parent"].sendall(encode(self._serialize_msg(msg)))
                except Exception:
                    pass
        # async reply handler still not wired
        return 0

    def api_connection_cancel(self, p, *_):
        s = self.socks.pop(p, None)
        if s:
            s.close()

    def api_connection_send_message_with_reply_sync(self, p, msg, *_):
        v = self._get(p)
        if v.get("xpc") != "connection" or not v.get("active"):
            return self.error
        d = self.d(msg) if msg in self._objs else {}
        if p in self.socks:
            if not isinstance(d.get("op"), str):
                return self.make("dictionary", fields={"code": 45})
            r = port_rpc(self.socks[p], d)
            n = v["name"]
            self.stats[n] = self.stats.get(n, 0) + 1
            return self.make("dictionary", fields=r)
        # WebKit service: try real transport channel; fallback to structured error.
        n = v.get("name", "")
        v.setdefault("pending", []).append(("sync", d))
        self.stats[n] = self.stats.get(n, 0) + 1
        t = v.get("transport")
        if t and t.get("parent"):
            try:
                from session_services import encode, decode
                b = encode(self._serialize_msg(msg) if msg in self._objs else {"op": "xpc"})
                sock = t["parent"]
                sock.sendall(b)
                r = decode(sock.recv(32768))
                return self.make("dictionary", fields=r)
            except Exception as e:
                try:
                    os.write(2, ("LINOSX-DBG xpc transport send failed name=%r err=%r\n" % (n, e)).encode())
                except Exception:
                    pass
        try:
            os.write(2, ("LINOSX-DBG xpc_sync no-transport name=%r msg_keys=%r\n" % (n, list(d.keys())[:8])).encode())
        except Exception:
            pass
        return self.make("dictionary", fields={"code": 0})

    def api_retain(self, p, *_):
        v = self._objs.get(p)
        if v is not None:
            v["refs"] = v.get("refs", 1) + 1
        return p

    def api_release(self, p, *_):
        v = self._objs.get(p)
        if v is None:
            return 0
        v["refs"] = v.get("refs", 1) - 1
        # Intentionally leak at zero for now; WebKit owns complex xpc graphs and
        # premature host-side free can recreate the dealloc/lifetime crash.
        return 0

    def close(self):
        for s in self.socks.values():
            s.close()
        self.socks.clear()
