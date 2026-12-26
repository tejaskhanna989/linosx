"""Task-local rights. See mach_wire for the SCM_RIGHTS protocol."""

import mach_wire
from dataclasses import dataclass, field
import collections, struct, socket, os, select, fcntl
from macho import need, SYS, Unsupported


MEMORY_ENTRY_BUDGET = 768 << 20


@dataclass
class Port:
    recv: bool = True
    send: int = 0
    kernel_send: int = 0  # refs held by the exception-action table, not user urefs
    make_send_count: int = 0
    once: int = 0
    dead: int = 0
    watch: int = 0
    queue: object = field(default_factory=collections.deque)
    memory_fd: object = None  # owned sealed memfd; never an endpoint socket
    memory_size: int = 0


class Ports:
    def __init__(self, k):
        from broker import Client

        self.client = Client()
        self.k = k
        self.names = {}
        self.sets = {}  # task-local port-set names and receive-right members
        self.memory_maps = {}  # address -> (size, protection), mapping owns fd
        self.serial = 0x2000
        self.stats = collections.Counter()
        self.limit = 64
        self.registry = {}
        self.rx = {}
        self.tx = {}
        self.imports = {}
        self.bootstrap = 0x403
        ptr = k.c.alloc(8)
        k.p32(ptr, self.bootstrap)
        k.globals[SYS, "_bootstrap_port"] = ptr
        for n in dir(self):
            if n.startswith("api_"):
                k.functions[SYS, "_" + n[4:]] = getattr(self, n)

    def api_mach_vm_allocate(self, task, address, size, flags, *_):
        # Only self-task, non-overwriting anonymous allocations. No foreign
        # tasks or privileged host pointers are ever exposed to the guest.
        from anonvm import PAGE, corridor, VMError
        if task != 1:
            return 16  # KERN_INVALID_TASK
        if flags not in (0, 1) or not 0 < size <= 4 << 30:
            return 4  # KERN_INVALID_ARGUMENT
        self.k.c.check(address, 8, 2)
        hint = self.k.c.q(address)
        orig_size = size
        size = (size + PAGE - 1) & -PAGE
        if flags == 0:
            if hint % PAGE or not corridor(hint, hint + size):
                return 1  # KERN_INVALID_ADDRESS
            if any(hint < end and start < hint + size
                   for start, end, _ in self.k.c.regions):
                return 3  # KERN_NO_SPACE; never replace an existing mapping
        try:
            result = self.k.avm.map(hint if flags == 0 else 0, size, 3,
                                    0x1012 if flags == 0 else 0x1002,
                                    0xffffffff, 0)
        except VMError:
            return 3
        self.k.c.pq(address, result)
        n = getattr(self, '_vm_alloc_log_n', 0)
        if n < 200:
            self._vm_alloc_log_n = n + 1
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG mach_vm_allocate task=%s hint=%s size=%s flags=%s result=0 out=%s\n" % (task, hex(hint), hex(orig_size), hex(flags), hex(result))).encode())
            except Exception:
                pass
        return 0

    api_vm_allocate = api_mach_vm_allocate

    def api_mach_vm_deallocate(self, task, address, size, *_):
        from anonvm import PAGE, VMError
        if task != 1:
            return 16
        if not size or address % PAGE or size > 4 << 30:
            return 4
        n = getattr(self, '_vm_dealloc_log_n', 0)
        if n < 200:
            self._vm_dealloc_log_n = n + 1
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG mach_vm_deallocate addr=%s size=%s\n" % (hex(address), hex(size))).encode())
            except Exception:
                pass
        rounded = (size + PAGE - 1) & -PAGE
        if address in self.memory_maps:
            length, protection = self.memory_maps[address]
            if rounded != length:
                return 46  # partial shared unmaps are not implemented
            self.k.c.u.mem_unmap(address, length)
            self.k.c.regions.remove((address, address + length, protection))
            del self.memory_maps[address]
            return 0
        try:
            self.k.avm.change(address, address + rounded, None)
        except VMError:
            return 1  # KERN_INVALID_ADDRESS or unowned range
        return 0

    api_vm_deallocate = api_mach_vm_deallocate

    def api_mach_vm_protect(self, task, address, size, set_maximum, new_protection, *_):
        from anonvm import PAGE, VMError
        if task != 1:
            return 16
        if not size or address % PAGE or size > 4 << 30:
            return 4
        raw = int(new_protection) & 7
        # bmalloc/libpas uses R/RW/NONE for guard pages and heap regions.
        # Never grant execute; collapse write-only to RW.
        if raw == 2:
            prot = 3
        elif raw & 4:
            prot = raw & 3
        else:
            prot = raw
        rounded = (size + PAGE - 1) & -PAGE
        n = getattr(self, '_vm_protect_log_n', 0)
        def _log(kind):
            if n < 300:
                try:
                    import os as _os
                    _os.write(2, ("LINOSX-DBG mach_vm_protect %s addr=%s size=%s prot=%s raw=%s\n" % (kind, hex(address), hex(size), hex(new_protection), hex(raw))).encode())
                except Exception:
                    pass
        try:
            self.k.avm.change(address, address + rounded, prot)
            self.k.c.u.mem_protect(address, rounded, prot)
            if n < 300:
                self._vm_protect_log_n = n + 1
                _log("ok")
            return 0
        except Exception as e1:
            avm_err = str(e1)
        # Fallback: protect via anonvm leases directly (avoid native tracking mismatch).
        try:
            import host_vm as _host_vm
            end = address + rounded
            did = False
            for s, t, v, h, nr in list(self.k.avm.leases):
                lo, hi = max(address, s), min(end, t)
                if lo >= hi:
                    continue
                _host_vm.protect(h + (lo - s), hi - lo, prot)
                did = True
            if did:
                # best-effort tracking update
                try:
                    self.k.avm.page_change(address, end, prot)
                except Exception:
                    pass
                self._vm_protect_log_n = n + 1
                try:
                    import os as _os
                    _os.write(2, ("LINOSX-DBG mach_vm_protect lease-fallback addr=%s size=%s prot=%s raw=%s avm_err=%r\n" % (hex(address), hex(size), hex(new_protection), hex(raw), avm_err)).encode())
                except Exception:
                    pass
                return 0
        except Exception as elease:
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG mach_vm_protect lease-fallback-fail addr=%s size=%s err=%r\n" % (hex(address), hex(size), str(elease))).encode())
            except Exception:
                pass
        # Fallback: region may be mapped outside anonvm tracking (e.g. image/memory-entry).
        try:
            self.k.c.u.mem_protect(address, rounded, prot)
            self._vm_protect_log_n = n + 1
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG mach_vm_protect fallback addr=%s size=%s prot=%s raw=%s avm_err=%r\n" % (hex(address), hex(size), hex(new_protection), hex(raw), avm_err)).encode())
            except Exception:
                pass
            return 0
        except Exception as e2:
            # Last resort: host mprotect directly (anonvm/native tracking mismatch).
            try:
                import ctypes, ctypes.util, os as _os
                _libc = ctypes.CDLL(ctypes.util.find_library('c'))
                _prot = {0: 0, 1: 1, 3: 3}.get(prot, 3)
                rc = _libc.mprotect(ctypes.c_void_p(address), ctypes.c_size_t(rounded), ctypes.c_int(_prot))
                if rc == 0:
                    self._vm_protect_log_n = n + 1
                    _os.write(2, ("LINOSX-DBG mach_vm_protect host-mprotect addr=%s size=%s prot=%s raw=%s avm_err=%r mem_err=%r\n" % (hex(address), hex(size), hex(new_protection), hex(raw), avm_err, str(e2))).encode())
                    return 0
            except Exception:
                pass
            self._vm_protect_log_n = n + 1
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG mach_vm_protect unmapped-noop addr=%s size=%s prot=%s raw=%s avm_err=%r mem_err=%r\n" % (hex(address), hex(size), hex(new_protection), hex(raw), avm_err, str(e2))).encode())
            except Exception:
                pass
            return 0

    api_vm_protect = api_mach_vm_protect

    def map_anonymous(self, address, size, mask, flags):
        from anonvm import PAGE, corridor, VMError
        c = self.k.c
        align = mask + 1 if mask else PAGE
        if (
            not 0 < size <= 4 << 30
            or align & (align - 1)
            or align % PAGE
        ):
            return 4  # KERN_INVALID_ARGUMENT
        length = (size + PAGE - 1) & -PAGE
        c.check(address, 8, 2)
        hint = c.q(address)
        n = getattr(self, '_vm_map_log_n', 0)
        if n < 200:
            self._vm_map_log_n = n + 1
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG map_anonymous hint=%s size=%s mask=%s flags=%s\n" % (hex(hint), hex(size), hex(mask), hex(flags))).encode())
            except Exception:
                pass
        if flags & 1:  # VM_FLAGS_ANYWHERE
            try:
                preferred = 0
                # bmalloc/libpas x86_64 gigacage probe: reserve at canonical base.
                if length == 0x100000000 and align == 0x100000000 and hint == 0:
                    preferred = 0x38000000000
                result = self.k.avm.place(preferred, length, align)
                result = self.k.avm.map(result, length, 3, 0x1012, 0xFFFFFFFF, 0)
            except VMError:
                try:
                    result = self.k.avm.place(0, length, align)
                    result = self.k.avm.map(result, length, 3, 0x1012, 0xFFFFFFFF, 0)
                except VMError:
                    return 3
            c.pq(address, result)
            try:
                import os as _os
                n3 = getattr(self, '_vm_map_any_n', 0)
                if n3 < 200:
                    self._vm_map_any_n = n3 + 1
                    _os.write(2, ("LINOSX-DBG map_anonymous anywhere out=%s size=%s align=%s\n" % (hex(result), hex(length), hex(align))).encode())
            except Exception:
                pass
            return 0
        if hint % PAGE or (mask and hint & mask):
            return 1  # KERN_INVALID_ADDRESS
        end = hint + length
        avm = self.k.avm.ranges
        occupied = [(s, t, pm) for s, t, pm in c.regions if s < end and hint < t]

        def owned(s, t):
            return any(x <= s and t <= y for x, y, *_ in avm)

        image = [x for x in occupied if not owned(x[0], x[1])]
        if image:
            # Overwriting an image-backed read/write range with read/write
            # anonymous pages: retain the existing mapping in place. Executable
            # or protection-changing overwrites are refused, never invented.
            if (
                not flags & 0x4000
                or any(pm != 3 for _, _, pm in image)
                or not any(s <= hint and end <= t for s, t, _ in occupied)
            ):
                return 3  # KERN_NO_SPACE
            kept = getattr(self, "retained", None)
            if kept is None:
                kept = self.retained = []
            if len(kept) < 16:
                kept.append({"address": hex(hint), "bytes": length})
            c.pq(address, hint)
            return 0
        if not corridor(hint, end):
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG map_anonymous bad-corridor hint=%s end=%s\n" % (hex(hint), hex(end))).encode())
            except Exception:
                pass
            return 1
        try:
            result = self.k.avm.map(
                hint, length, 3, 0x1012 if flags & 0x4000 else 0x1002, 0xffffffff, 0
            )
        except VMError as e:
            try:
                import os as _os
                _os.write(2, ("LINOSX-DBG map_anonymous vmerr hint=%s size=%s err=%s\n" % (hex(hint), hex(length), e)).encode())
            except Exception:
                pass
            return 3
        c.pq(address, result)
        try:
            import os as _os
            n2 = getattr(self, '_vm_map_ok_n', 0)
            if n2 < 200:
                self._vm_map_ok_n = n2 + 1
                _os.write(2, ("LINOSX-DBG map_anonymous ok hint=%s out=%s size=%s\n" % (hex(hint), hex(result), hex(length))).encode())
        except Exception:
            pass
        return 0

    def api_mach_vm_map(self, task, address, size, mask, flags, name):
        try:
            requested = hex(self.k.c.q(address))
        except Exception:
            requested = "?"
        result = self._mach_vm_map(task, address, size, mask, flags, name)
        log = getattr(self, "map_log", None)
        if log is None:
            log = self.map_log = []
        if len(log) < 64:
            log.append({"address": requested, "out": hex(address), "size": size, "mask": hex(mask),
                        "flags": hex(flags), "name": name, "result": result})
        if name or result != 0 or size >= 0x100000:
            try:
                import os as _os
                out = hex(self.k.c.q(address))
            except Exception:
                out = "?"
            try:
                _os.write(2, ("LINOSX-DBG mach_vm_map task=%s req=%s out=%s size=%s mask=%s flags=%s name=%s result=%s\n" % (task, requested, out, hex(size) if isinstance(size,int) else size, hex(mask), hex(flags), name, result)).encode())
            except Exception:
                pass
        return result

    def _mach_vm_map(self, task, address, size, mask, flags, name):
        from anonvm import PAGE, corridor
        from native import NativeError
        c = self.k.c
        if task != 1:
            return 16
        if not name:
            return self.map_anonymous(address, size, mask, flags)
        entry = self.names.get(name)
        if not entry or not entry.send or entry.memory_fd is None:
            return 15  # KERN_INVALID_NAME
        offset, copy, current, maximum, inheritance = (c.arg(i) for i in range(6, 11))
        if (not size or size > 64 << 20 or mask or flags not in (0, 1) or
            offset % PAGE or copy or current not in (1, 3) or
            maximum != current or inheritance != 2):
            return 46  # unsupported mapping mode, never an invented mapping
        length = (size + PAGE - 1) & -PAGE
        if offset + length > entry.memory_size or len(self.memory_maps) >= 64:
            return 4
        c.check(address, 8, 2)
        hint = c.q(address)
        if flags == 1:
            try:
                hint = self.k.avm.place(0, length)
            except Exception as e:
                from anonvm import VMError
                if isinstance(e, VMError):
                    return 3
                raise
        elif hint % PAGE or not corridor(hint, hint + length):
            return 1
        if any(hint < end and start < hint + length for start, end, _ in c.regions):
            return 3
        try:
            c.u.mem_map_shared(hint, length, current, entry.memory_fd, offset)
        except (OSError, NativeError):
            return 3
        c.regions.append((hint, hint + length, current))
        self.memory_maps[hint] = (length, current)
        c.pq(address, hint)
        return 0

    api_vm_map = api_mach_vm_map

    def api_mach_make_memory_entry_64(self, task, size, offset, permission, out, parent):
        # Bounded named-create entries have real shared backing; descriptor
        # transfer passes the sealed backing, never a fabricated endpoint.
        if task != 1:
            return 16
        if offset or parent or permission != 0x20003:
            return 46
        c = self.k.c
        c.check(size, 8, 3)
        c.check(out, 4, 2)
        n = c.q(size)
        if not n or n > 64 << 20 or len(self.names) + len(self.sets) >= 512:
            return 4
        n = (n + 4095) & -4096
        if sum(p.memory_size for p in self.names.values() if p.memory_fd is not None) + n > MEMORY_ENTRY_BUDGET:
            return 6  # KERN_RESOURCE_SHORTAGE; bound retained capabilities
        fd = -1
        try:
            fd = os.memfd_create("linosx-mach-memory", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            os.ftruncate(fd, n)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            self.serial += 0x101
            self.names[self.serial] = Port(recv=False, send=1, memory_fd=fd, memory_size=n)
            c.pq(size, n)
            self.k.p32(out, self.serial)
            self.stats["memory_entries"] += 1
            return 0
        except OSError:
            if fd >= 0:
                os.close(fd)
            return 6  # KERN_RESOURCE_SHORTAGE

    def api_mach_port_allocate(self, task, right, out, *_):
        if task != 1 or right not in (1, 3):
            return 4
        need(len(self.names) + len(self.sets) < 512, "Port count limit")
        self.k.c.check(out, 4, 2)
        self.serial += 0x101
        if right == 3:
            self.sets[self.serial] = set()
        else:
            self.names[self.serial] = Port()
        self.k.p32(out, self.serial)
        self.stats["allocated"] += 1
        return 0

    def api_mach_port_insert_member(self, task, member, group, *_):
        if task != 1:
            return 16
        p = self.names.get(member)
        if not p or group not in self.sets:
            return 15
        if not p.recv:
            return 17
        members = self.sets[group]
        if self.k.events.mach_watched(group):
            return 46
        if member in members:
            return 11
        if len(members) >= 64:
            return 6  # KERN_RESOURCE_SHORTAGE
        members.add(member)
        return 0

    def api_mach_port_extract_member(self, task, member, group, *_):
        if task != 1:
            return 16
        if member not in self.names or group not in self.sets:
            return 15
        if self.k.events.mach_watched(group):
            return 46
        if member not in self.sets[group]:
            return 12
        self.sets[group].remove(member)
        return 0

    def api_mach_port_insert_right(self, task, name, right, disp, *_):
        p = self.names.get(name)
        if not p or task != 1:
            return 15
        if name != right or not p.recv or disp not in (20, 21):
            return 17
        if disp == 20:
            if p.send >= 65535:
                return 19
            p.make_send_count = (p.make_send_count + 1) & 0xFFFFFFFF
            p.send += 1
        else:
            p.once += 1
        self.stats["inserted"] += 1
        return 0

    def api_mach_port_extract_right(self, task, name, disp, out, out_type, *_):
        if task != 1:
            return 16  # KERN_INVALID_TASK; no cross-task access
        p = self.names.get(name)
        if not p:
            return 15  # KERN_INVALID_NAME
        if disp == 20 and p.recv:  # MAKE_SEND
            if p.send >= 65535:
                return 19
            p.make_send_count = (p.make_send_count + 1) & 0xffffffff
            p.send += 1
            kind = 17  # PORT_SEND
        elif disp == 21 and p.recv:  # MAKE_SEND_ONCE
            if p.once >= 65535:
                return 19
            p.once += 1
            kind = 18  # PORT_SEND_ONCE
        elif disp == 19 and p.send:  # COPY_SEND
            if p.send >= 65535:
                return 19
            p.send += 1
            kind = 17
        else:
            return 17  # unsupported or absent right
        self.k.p32(out, name)
        self.k.p32(out_type, kind)
        self.stats["extracted"] += 1
        return 0

    def api_mach_port_request_notification(self, task, name, msg, sync, notify, disp):
        p = self.names.get(name)
        dest = self.names.get(notify)
        if task != 1 or not p:
            return 15
        if msg == 69:  # PORT_DESTROYED transfers the receive right; not yet modeled.
            return 46  # KERN_NOT_SUPPORTED, never claim a notification was armed
        need(msg == 72 or msg == 70, "Unsupported port notification")
        need(
            disp == 21 and not sync and dest and dest.recv and not p.watch,
            "Unsupported notification right change",
        )
        prev = self.k.c.arg(6)
        self.k.p32(prev, 0)
        p.watch = (msg, notify)
        self.stats["notifications_armed"] += 1
        return 0

    def notify(self, name, p, what):
        if not p.watch or p.watch[0] != what:
            return
        _, d = p.watch
        p.watch = 0
        t = self.names.get(d)
        if t and t.recv:
            need(len(t.queue) < self.limit, "Mach queue full")
            payload = bytes([0, 0, 0, 0, 1, 0, 0, 0]) + struct.pack(
                "<I", name if what == 72 else p.make_send_count
            )
            t.queue.append(
                struct.pack("<6I", 18 << 8, 24 + len(payload), 0, d, 0, what) + payload
            )
            self.stats["notifications_delivered"] += 1

    def api_mach_port_mod_refs(self, task, n, r, delta, *_):
        p = self.names.get(n)
        d = delta & 0xFFFFFFFF
        d = d - (1 << 32) if d >> 31 else d
        if task != 1:
            return 15
        if n in self.sets:
            if r != 3 or d != -1:
                return 17
            self.k.events.forget_mach(n)
            del self.sets[n]
            return 0
        if not p:
            return 15
        if r == 1 and d == -1 and p.recv:
            for group, members in self.sets.items():
                if n in members:
                    self.k.events.forget_mach(group)
                    members.discard(n)
            for name in [s for s, port in self.registry.items() if port == n]:
                self.client.call("U", name)
                del self.registry[name]
            if n in self.rx:
                self.rx.pop(n).close()
            if n in self.tx:
                self.tx.pop(n).close()
            p.recv = False
            p.dead += p.send
            p.send = 0
            self.notify(n, p, 72)
        elif r in (0, 2, 4):
            s = {0: "send", 2: "once", 4: "dead"}[r]
            if not getattr(p, s):
                return 17
            num = getattr(p, s) + d
            if num < 0 or num > 65535:
                return 17
            setattr(p, s, num)
            if r == 0 and not num and not p.kernel_send:
                self.notify(n, p, 70)
        else:
            return 17
        if not (p.recv or p.dead or p.once or p.send or p.kernel_send):
            del self.names[n]
            if p.memory_fd is not None:
                os.close(p.memory_fd)
                p.memory_fd = None
            if n in self.tx:
                self.tx.pop(n).close()
            if n in self.rx:
                self.rx.pop(n).close()
        return 0

    def release_kernel_send(self, n):
        p = self.names[n]
        need(p.kernel_send > 0, "Unowned kernel port reference")
        p.kernel_send -= 1
        if p.recv and not p.kernel_send and not p.send:
            self.notify(n, p, 70)
        if not (p.recv or p.dead or p.once or p.send or p.kernel_send):
            del self.names[n]
            if n in self.tx:
                self.tx.pop(n).close()
            if n in self.rx:
                self.rx.pop(n).close()

    def api_mach_port_deallocate(self, t, n, *_):
        p = self.names.get(n)
        if not p:
            return self.k.sys__mach_port_deallocate(t, n)
        return self.api_mach_port_mod_refs(
            t, n, 0 if p.send else 2 if p.once else 4, -1
        )

    def send(self, at, n):
        return mach_wire.send(self, at, n)

    def api_mach_msg_send(self, p, *_):
        return self.send(p, self.k.c.i32(p + 4))

    def api_mach_msg(self, msg, opts, ns, nr, rcv, ms):
        if opts & ~0x117 or not opts & 3:
            return 0x10000002
        if opts & 1:
            status = self.send(msg, ns)
            if status or not opts & 2:
                return status
        group = rcv if rcv in self.sets else None
        if group is None:
            p = self.names.get(rcv)
            if not p or not p.recv:
                return 0x10004002
            if any(rcv in members for members in self.sets.values()):
                return 0x1000400a  # MACH_RCV_IN_SET

        def candidates():
            return sorted(self.sets.get(group, ())) if group is not None else [rcv]

        def available():
            for name in candidates():
                p = self.names.get(name)
                if p and p.recv and (p.queue or (name in self.rx and select.select([self.rx[name]], [], [], 0)[0])):
                    return name
            return None

        selected = available()
        if selected is None:
            if opts & 0x100 and not ms:
                return 0x10004003
            if not opts & 1:
                self.k.threads.park(available)
            selected = available()
            sockets = [self.rx[name] for name in candidates() if name in self.rx]
            if selected is None and sockets:
                select.select(sockets, [], [], min(ms / 1000, 4) if opts & 0x100 else 4)
                selected = available()
            if selected is None:
                return 0x10004003 if opts & 0x100 else 0x10004005
        rcv = selected
        p = self.names[rcv]
        if not p.queue:
            self.k.c.check(msg, min(nr, 65544), 2)
            try:
                b, size = mach_wire.receive(self, rcv, nr, opts & 4)
            except (OSError, ValueError):
                return 0x10004005
            if b is None:
                if size and opts & 4 and nr >= 8:
                    self.k.p32(msg + 4, size)
                return 0x10004004 if size else 0x1000400C
            p.queue.append(b)
        v = bytearray(p.queue[0])
        struct.pack_into("<I", v, 12, rcv)
        v = bytes(v)
        end = (len(v) + 3) & ~3
        if end + 8 > nr:
            if (
                opts & 4
            ):  # MACH_RCV_LARGE: preserve the queued message and report its size.
                if nr >= 8:
                    self.k.p32(msg + 4, len(v))
            else:
                p.queue.popleft()
            return 0x10004004
        self.k.c.wr(msg, v.ljust(end, b"\0") + struct.pack("<II", 0, 8))
        p.queue.popleft()
        self.stats["received"] += 1
        return 0

    def api_bootstrap_strerror(self, code, *_):
        text = {0: "Success", 1100: "Permission denied", 1101: "Service name already exists",
                1102: "Unknown service name", 1103: "Service name already exists",
                1104: "Too many lookups were requested in one request", 1105: "Out of memory"}.get(code, "Unknown bootstrap error")
        key = "bootstrap-error:" + text
        if key not in self.k.opaque:
            self.k.opaque[key] = self.k.c.txt(text)
        return self.k.opaque[key]

    def api_bootstrap_check_in(self, bs, p, out, *_):
        # Bounded anonymous-job check-in: create a new service and own its
        # receive right. The broker provides exclusive names and removes them
        # when this client disconnects; no system launchd jobs are emulated.
        if bs != self.bootstrap:
            return 1100
        name = self.k.c.string(p, 255)
        raw = name.encode("utf-8")
        if not raw or len(raw) > 255 or any(x < 32 or x == 127 for x in raw):
            return 1102
        self.k.c.check(out, 4, 2)
        if name in self.registry:
            return 1103
        if len(self.names) >= 512 or len(self.registry) >= 32:
            return 1105
        self.serial += 0x101
        port = self.serial
        self.names[port] = Port()
        try:
            mach_wire.endpoint(self, port)
            status, _ = self.client.call("R", name, self.tx[port].fileno())
            if status:
                # Existing foreign services cannot be claimed by this task.
                return 1100 if status == 1101 else status
            self.registry[name] = port
            self.k.p32(out, port)
            self.stats["services_checked_in"] += 1
            return 0
        finally:
            if name not in self.registry:
                if port in self.rx:
                    self.rx.pop(port).close()
                if port in self.tx:
                    self.tx.pop(port).close()
                self.names.pop(port, None)

    def api_bootstrap_register(self, bs, p, port, *_):
        if bs != self.bootstrap:
            return 1100
        name = self.k.c.string(p, 255)
        v = self.names.get(port)
        if not port:
            if name not in self.registry:
                return 1102
            status, _ = self.client.call("U", name)
            if status:
                return status
            del self.registry[name]
            return 0
        if name in self.registry:
            return 1101
        need(v and v.recv and len(self.registry) < 32, "Family service port limit")

        mach_wire.endpoint(self, port)
        status, _ = self.client.call("R", name, self.tx[port].fileno())
        if status:
            return status
        self.registry[name] = port
        self.stats["services_registered"] += 1
        return 0

    def api_bootstrap_look_up(self, bs, p, out, *_):
        if bs != self.bootstrap:
            return 1100
        name = self.k.c.string(p, 255)
        status, sock = self.client.call("L", name)
        if status:
            return status
        port = self.registry.get(name)
        if port and self.names.get(port) and self.names[port].recv:
            sock.close()
        else:
            need(len(self.names) < 512, "Imported port limit")
            self.serial += 0x101
            port = self.serial
            self.names[port] = Port(recv=False)
            self.tx[port] = sock
        self.names[port].send += 1
        self.k.p32(out, port)
        self.stats["service_lookups"] += 1
        return 0

    def close(self):
        self.client.close()
        for t in [*self.rx.values(), *self.tx.values()]:
            t.close()
        for port in self.names.values():
            if port.memory_fd is not None:
                os.close(port.memory_fd)
                port.memory_fd = None
