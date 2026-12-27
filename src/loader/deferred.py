"""First-use imports: addresses are stable at bind time, but no pages are
installed merely because a symbol appears in an image. Never load a Linux
library for a guest install name. No writable executable pages.
"""

import fcntl, json, os, stat
from pathlib import Path
from macho import need

BASE, STRIDE, MAX = 0x38000000000, 65536, 4096


def record(lib, sym):
    # Canonical JSON lines: an install name/symbol containing a tab, newline,
    # or non-ASCII bytes cannot inject an extra record. One record per session
    # directory, including concurrent independent supervisors and helpers.
    line = (
        json.dumps([lib, sym], ensure_ascii=True, separators=(",", ":")) + "\n"
    ).encode()
    directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "linosx"
    fd = os.open(
        directory / "missing_symbols.log",
        os.O_APPEND
        | os.O_CREAT
        | os.O_RDWR
        | os.O_NONBLOCK
        | os.O_CLOEXEC
        | os.O_NOFOLLOW,
        0o600,
    )
    try:
        st = os.fstat(fd)
        need(
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and not st.st_mode & 0o077
            and st.st_nlink == 1,
            "Unsafe missing-import log",
        )
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        if size + len(line) > 16 << 20:
            return False
        if line[:-1] not in os.pread(fd, size, 0).splitlines():
            need(os.write(fd, line) == len(line), "Short missing-import record")
        return True
    finally:
        os.close(fd)


def permits_scalar(lib, sym):
    return not (
        (
            lib.endswith("/libswiftCore.dylib")
            and sym in ("_swift_getObjCClassMetadata", "_swift_getInitializedObjCClass")
        )
        or "Security.framework/" in lib
        or "LocalAuthentication.framework/" in lib
        or lib.endswith("libsystem_sandbox.dylib")
        or sym.startswith(
            (
                "_Sec",
                "_Authorization",
                "_sandbox_",
                "_xpc_",
                "___cxa_throw",
                "___cxa_rethrow",
                "__Unwind_",
                "___stack_chk_fail",
                "_abort",
                "_longjmp",
                "_execve",
                "_execv",
                "_execl",
                "_posix_spawn",
                "_vfork",
                "_fork",
            )
        )
    )


class Deferred:
    def __init__(self):
        self.by_name, self.by_addr, self.used = {}, {}, {}
        self.log_full = False

    def address(self, lib, sym):
        pair = lib, sym
        if pair not in self.by_name:
            need(len(self.by_name) < MAX, "Too many external imports")
            addr = BASE + len(self.by_name) * STRIDE
            self.by_name[pair] = addr
            self.by_addr[addr] = pair
        return self.by_name[pair]

    def fault(self, c, access, addr, abi=None):
        base = addr & -STRIDE
        pair = self.by_addr.get(base)
        if not pair:
            return False
        lib, sym = pair
        if base not in self.used:
            self.log_full |= not record(*pair)
            self.used[base] = {
                "library": lib,
                "symbol": sym,
                "first_access": {1: "read", 2: "write", 4: "call"}.get(access, "other"),
                "pc": hex(c.r(16)),
            }
        # A datum is not a function: only materialize a small read-only zero
        # cell, never execute its contents or guess the size of a writable global.
        if base in c.u.maps:
            return False
        if access == 1 and addr - base < 4096:
            c.map(base, 4096, 1)
            self.used[base]["result"] = "read-only zero storage"
            return True
        if access != 4 or addr != base:
            return False
        # No C prototypes in either dyld format. The public fallback convention
        # is scalar integer/pointer zero only; never touch RSI/RDI, errno,
        # flags, FP state, output pointers or a guessed hidden sret buffer.
        # Never infer successful authorization, non-returning control flow or
        # C++ unwinding from an unspecified scalar result.
        if not permits_scalar(lib, sym):
            self.used[base]["result"] = "no untyped fallback for this contract"
            return False
        c.map(base, 4096, 5)
        # Swift metadata/value-witness accessors return 0 on scalar fallback,
        # which crashes on the common `mov reg,[rax-8]` pattern. Return a
        # pointer to a self-referential readable page so pointer chasing stays
        # within mapped zero-safe memory (best-effort; not full Swift metadata).
        _swift_meta = (
            sym.startswith("_$s") and sym.endswith(("Ma", "ML", "Mp", "MR", "Md"))
        ) or sym in ("_swift_getOpaqueTypeMetadata2", "_swift_getOpaqueTypeConformance2")
        def _ensure_swift_meta():
            meta = getattr(self, '_swift_meta_page', None)
            if meta is not None:
                return meta
            data = 0x37000010000
            code = 0x37000011000
            try:
                if data not in c.u.maps:
                    c.map(data, 4096, 3)
                if code not in c.u.maps:
                    c.map(code, 4096, 5)
                # code page: ret0 stub at +0x100, and a "metadata-kind=0" area
                stub = b"\x31\xc0\xc3"  # xor eax,eax; ret
                c.u.mem_write(code + 0x100, stub)
                # data page: filled with pointers to code stub (safe as fn ptr / readable data)
                pval = (code + 0x100).to_bytes(8, 'little')
                c.u.mem_write(data, pval * 512)
                # make returned metadata pointer be data+0x800; its -8 is data+0x7f8 (readable)
                # and [*(data+0x800 + off)] reads give code+0x100 which is callable ret0.
            except Exception:
                pass
            self._swift_meta_page = data
            self._swift_meta_code = code
            return data
        if abi is None:
            if _swift_meta:
                meta = _ensure_swift_meta()
                ret = meta + 0x800
                c.u.mem_write(base, b"\x48\xb8" + ret.to_bytes(8,'little') + b"\xc3" + b"\xcc" * (4096-11))
                self.used[base]["result"] = "swift-metadata-fake-ptr"
            else:
                c.u.mem_write(base, b"\xb8\0\0\0\0\xc3" + b"\xcc" * 4090)
                self.used[base]["result"] = "RAX=0"
        else:
            name = "deferred " + lib + "!" + sym
            c.calls[base] = name
            if _swift_meta:
                meta = _ensure_swift_meta()
                retv = meta + 0x800
                abi.binds[name] = lambda *_, _r=retv: _r
                self.used[base]["result"] = "swift-metadata-fake-ptr"
            else:
                abi.binds[name] = lambda *_: 0
                self.used[base]["result"] = "RAX=0"
            c.u.mem_write(base, b"\xcc" * 4096)
        return True
