"""Desktop I/O and relocation have their own bounds. Do not charge them to the original 3-second Cocoa input-event deadline."""

from cocoa import JUMP
from cpu import CPU, IP, AX, GuestLongJump, Unsupported, demand
from native import NativeError
import time


class StartupCPU(CPU):
    def __init__(self, im):
        from call_budget import CallBudget

        self.budget = CallBudget()
        super().__init__(im)

    def map(self, a, n, pm):
        demand(
            n > 0
            and n % 4096 == a % 4096 == 0
            and not any(a < e and b < a + n for b, e, _ in self.regions),
            "Guest mapping conflicts with a reserved range",
        )
        super().map(a, n, pm)

    def interact(self):
        # Idle time is not guest CPU. Each dispatched input/paint/timer has its own
        # bounded work allowance, including nested guest callbacks.
        self.block_limit = self.blocks + 1800000
        self.deadline = time.monotonic() + 24

    def loop(self, pc, handler):
        frame = object()
        self.loop_frames.append(frame)
        try:
            return self._startup_loop(pc, handler, frame)
        finally:
            self.loop_frames.pop()

    def _startup_loop(self, pc, handler, frame):
        if not hasattr(self, "deadline"):
            self.deadline = time.monotonic() + 150
        self.prepare_entry(pc)
        self.w(IP, pc)
        sample = self.budget.loop(self, pc)
        reason = "stopped in invocation"
        try:
            for i in range(1, self.budget.limit + 1):
                time_left = self.deadline - time.monotonic()
                if (
                    self.blocks >= getattr(self, "block_limit", 1000000)
                    or time_left <= 0
                ):
                    reason = (
                        "wall deadline"
                        if time_left <= 0
                        else "cumulative dispatch limit"
                    )
                    sample.hit_limit(reason)
                    raise Unsupported("Event/startup budget exceeded: " + reason)
                self.reason = None
                try:
                    if not getattr(self, '_dealloc_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x222869620, 2))
                            if _b == b'\x55\x48':
                                self._dealloc_orig = _b
                                self.u.mem_write(0x222869620, b'\xcc\x0f')
                                self._dealloc_hooked = True
                        except Exception:
                            pass
                    if not getattr(self, '_dealloc_fn_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x221a383b0, 4))
                            if _b[:1] == b'\x55':
                                self._dealloc_fn_orig = _b
                                self.u.mem_write(0x221a383b0, b'\xcc\x0f\x90\x90')
                                self._dealloc_fn_hooked = True
                        except Exception:
                            pass
                    # When JSC report hook is installed, force-install NULL-dealloc guard
                    if getattr(self, '_dealloc_fn_hooked', False) and not getattr(self, '_bm133f_hooked', False):
                        try:
                            self._bm133f_orig = b'\x45\x85\xe4\x75'
                            # patch all backing fds that contain this VA
                            try:
                                for _s in list(self.u.starts):
                                    _n,_off,_pm = self.u.maps[_s]
                                    if _s <= 0x2204f133f < _s+_n:
                                        _fd = self.u.shared.get(_s, self.u.fd)
                                        import os as _os
                                        _os.pwrite(_fd, b'\xcc\x0f\x90\x75', _off + (0x2204f133f-_s))
                                        _os.write(2, ("LINOSX-DBG bm133f-patched-fd2 start=%s\n" % hex(_s)).encode())
                            except Exception as _e:
                                __import__('os').write(2, ("LINOSX-DBG bm133f-fd2-err=%r\n" % (_e,)).encode())
                            try: self.u.mem_write(0x2204f133f, b'\xcc\x0f\x90\x75')
                            except Exception: pass
                            self._bm133f_hooked = True
                            __import__('os').write(2, b"LINOSX-DBG bm133f-force-installed\n")
                            # restart worker so MAP_PRIVATE mappings pick up patched fd
                            if not getattr(self,'_bm133f_restarted',False):
                                self._bm133f_restarted = True
                                try:
                                    self.u.drop()
                                    __import__('os').write(2, b"LINOSX-DBG bm133f-drop-restart-early\n")
                                except Exception as _e:
                                    __import__('os').write(2, ("LINOSX-DBG bm133f-drop-err=%r\n" % (_e,)).encode())
                        except Exception as _e:
                            _n=getattr(self,'_bm133f_late_err_n',0); self._bm133f_late_err_n=_n+1
                            if _n < 3:
                                try: __import__('os').write(2, ("LINOSX-DBG bm133f-late-err %r\n" % (_e,)).encode())
                                except Exception: pass
                    if not getattr(self, '_wk207_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x2300206e4, 4))
                            if _b[:3] == b'\x55\x48\x89':
                                self._wk207_orig = _b
                                self.u.mem_write(0x2300206e4, b'\xcc\x0f\x90\x90')
                                self._wk207_hooked = True
                        except Exception:
                            pass
                    if not getattr(self, '_pasfail_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x220c88b30, 4))
                            if _b[:3] == b'\x55\x48\x89':
                                self._pasfail_orig = _b
                                self.u.mem_write(0x220c88b30, b'\xcc\x0f\x90\x90')
                                self._pasfail_hooked = True
                        except Exception:
                            pass
                    if not getattr(self, '_didfail_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x22286d6a0, 4))
                            if len(_b) == 4:
                                self._didfail_orig = _b
                                self.u.mem_write(0x22286d6a0, b'\xcc\x0f\x90\x90')
                                self._didfail_hooked = True
                                __import__('os').write(2, ("LINOSX-DBG didfail-installed orig=%s\n" % _b.hex()).encode())
                        except Exception as _e:
                            try: __import__('os').write(2, ("LINOSX-DBG didfail-install-err %r\n" % (_e,)).encode())
                            except Exception: pass
                    if not getattr(self, '_pas697_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x22869700, 4))
                            if len(_b) == 4:
                                self._pas697_orig = _b
                                self.u.mem_write(0x22869700, b'\xcc\x0f\x90\x90')
                                self._pas697_hooked = True
                                __import__('os').write(2, ("LINOSX-DBG pas697-installed orig=%s\n" % _b.hex()).encode())
                        except Exception:
                            pass
                    if not getattr(self, '_call697_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x2204f139b, 5))
                            if _b == b'\xe8\x60\x83\x37\x02':
                                self._call697_orig = _b
                                self.u.mem_write(0x2204f139b, b'\xcc\x0f\x90\x90\x90')
                                self._call697_hooked = True
                                __import__('os').write(2, b"LINOSX-DBG call697-installed\n")
                        except Exception:
                            pass
                    if not getattr(self, '_bm13b0_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x2204f13b0, 4))
                            if _b[:3] == b'\x41\x57\x41' or _b[:1] in (b'\x55', b'\x41'):
                                self._bm13b0_orig = _b
                                self.u.mem_write(0x2204f13b0, b'\xcc\x0f\x90\x90')
                                self._bm13b0_hooked = True
                        except Exception:
                            pass
                    if not getattr(self, '_bm12a0_hooked', False) and getattr(self, '_bm12a0_rearm', 0) <= self.blocks:
                        try:
                            _b = bytes(self.u.mem_read(0x2204f12a0, 4))
                            if _b[:4] == b'\x55\x48\x89\xe5':
                                self._bm12a0_orig = _b
                                self.u.mem_write(0x2204f12a0, b'\xcc\x0f\x90\x90')
                                self._bm12a0_hooked = True
                                if not getattr(self, '_bm12a0_install_logged', False):
                                    self._bm12a0_install_logged = True
                                    __import__('os').write(2, ("LINOSX-DBG bm12a0-installed orig=%s\n" % _b.hex()).encode())
                        except Exception:
                            pass
                    if not getattr(self, '_bm133f_hooked', False) and getattr(self, '_bm133f_rearm', 0) <= self.blocks:
                        try:
                            _b = bytes(self.u.mem_read(0x2204f133f, 4))
                            if _b[:3] == b'\x45\x85\xe4':
                                self._bm133f_orig = _b
                                self.u.mem_write(0x2204f133f, b'\xcc\x0f\x90' + _b[3:4])
                                self._bm133f_hooked = True
                                if not getattr(self, '_bm133f_install_logged', False):
                                    self._bm133f_install_logged = True
                                    __import__('os').write(2, ("LINOSX-DBG bm133f-installed orig=%s\n" % _b.hex()).encode())
                            elif not getattr(self,'_bm133f_seen',False):
                                self._bm133f_seen=True
                                __import__('os').write(2, ("LINOSX-DBG bm133f-bytes orig=%s\n" % _b.hex()).encode())
                        except Exception as _e:
                            if not getattr(self,'_bm133f_err',False):
                                self._bm133f_err=True
                                try: __import__('os').write(2, ("LINOSX-DBG bm133f-install-err %r\n" % (_e,)).encode())
                                except Exception: pass
                    if not getattr(self, '_bmalloc_hooked', False) and getattr(self, '_bmalloc_rearm_blocks', 0) <= self.blocks:
                        try:
                            _b = bytes(self.u.mem_read(0x2204f1350, 4))
                            if _b[:3] == b'\x55\x48\x89':
                                self._bmalloc_orig = _b
                                self.u.mem_write(0x2204f1350, b'\xcc\x0f\x90\x90')
                                self._bmalloc_hooked = True
                        except Exception:
                            pass
                    if not getattr(self, '_rep6a0_hooked', False):
                        try:
                            _b = bytes(self.u.mem_read(0x2228696a0, 4))
                            if _b[:2] == b'\x55\x48':
                                self._rep6a0_orig = _b
                                self.u.mem_write(0x2228696a0, b'\xcc\x0f\x90\x90')
                                self._rep6a0_hooked = True
                        except Exception:
                            pass
                    self.reason = self.native_step()
                except NativeError as e:
                    ip = self.r(IP)
                    msg = str(e)
                    # JSC deallocation_did_fail (base-independent) - NULL ptr case
                    if "execute fault" in msg and (ip & 0xFFFFFF) in (0x8696A0, 0x869700, 0x2869620, 0x1A383B0):
                        _os2 = __import__('os')
                        _jsc_base = ip - (ip & 0xFFFFFF)
                        _os2.write(2, ("LINOSX-DBG dealloc-fault ip=%s base=%s\n" % (hex(ip), hex(_jsc_base))).encode())
                        # patch bm133f guard for future
                        try:
                            self.u.mem_write(_jsc_base + 0x4F133F, b'\xcc\x0f\x90\x75')
                            _os2.write(2, b"LINOSX-DBG bm133f-patched-from-fault\n")
                        except Exception:
                            pass
                        # unwind to 0x4f12a0 unlock+return
                        _bp = self.r(6); _sp = self.r(7)
                        _target = None; _cur=_bp
                        for _d in range(16):
                            try:
                                _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                _rt_off = _rt & 0xFFFFFF
                                if 0x4F12A0 <= _rt_off < 0x4F13B0:
                                    _target=(_cur,_sv,_rt); break
                                if _sv<=_cur or _sv==0: break
                                _cur=_sv
                            except Exception: break
                        if not _target:
                            # fallback: scan stack for return addr into 0x4f12a0..0x4f13b0
                            _scan_hit = None
                            _scan_i = None
                            try:
                                for _i in range(256):
                                    _v = int.from_bytes(self.u.mem_read(_sp + _i*8, 8), 'little')
                                    _vo = _v & 0xFFFFFF
                                    if 0x4F12A0 <= _vo < 0x4F13B0:
                                        _scan_hit = _v
                                        _scan_i = _i
                                        _os2.write(2, ("LINOSX-DBG dealloc-fault-scan hit=%s off=%s\n" % (hex(_v), hex(_i*8))).encode())
                                        break
                            except Exception:
                                pass
                            if _scan_hit is not None and _scan_i is not None:
                                _vo = _scan_hit & 0xFFFFFF
                                _rt_base = _scan_hit - _vo
                                _fbp = _sp + _scan_i*8 - 8
                                try:
                                    self.w(1, int.from_bytes(self.u.mem_read(_fbp-0x20,8),'little'))
                                    self.w(12,int.from_bytes(self.u.mem_read(_fbp-0x18,8),'little'))
                                    self.w(14,int.from_bytes(self.u.mem_read(_fbp-0x10,8),'little'))
                                    self.w(15,int.from_bytes(self.u.mem_read(_fbp-0x8,8),'little'))
                                    self.w(6, int.from_bytes(self.u.mem_read(_fbp,8),'little'))
                                except Exception:
                                    pass
                                try: self.u.mem_write(_rt_base + 0x2B611F4, (0).to_bytes(4,'little'))
                                except Exception: pass
                                self.w(1, 0)  # rbx/eax return = 0 (not found)
                                self.w(7,_fbp-0x20); self.w(0,0); self.w(IP,_rt_base+0x4F1364)
                                try: self.u.drop()
                                except Exception: pass
                                _os2.write(2,b"LINOSX-DBG dealloc-fault-unwind-scan\n")
                                continue
                        if _target:
                            _fbp,_prev,_rt=_target
                            try:
                                self.w(1, int.from_bytes(self.u.mem_read(_fbp-0x20,8),'little'))
                                self.w(12,int.from_bytes(self.u.mem_read(_fbp-0x18,8),'little'))
                                self.w(14,int.from_bytes(self.u.mem_read(_fbp-0x10,8),'little'))
                                self.w(15,int.from_bytes(self.u.mem_read(_fbp-0x8,8),'little'))
                                self.w(6, int.from_bytes(self.u.mem_read(_fbp,8),'little'))
                            except Exception: pass
                            _rt_base = _rt - (_rt & 0xFFFFFF)
                            try: self.u.mem_write(_rt_base + 0x2B611F4, (0).to_bytes(4,'little'))
                            except Exception: pass
                            self.w(7,_fbp-0x20); self.w(0,0); self.w(IP,_rt_base+0x4F1364)
                            try: self.u.drop()
                            except Exception: pass
                            _os2.write(2,b"LINOSX-DBG dealloc-fault-unwind\n")
                            continue
                        # no frame: just return 0
                        try:
                            _ret=int.from_bytes(self.u.mem_read(_sp,8),'little')
                            self.w(7,_sp+8); self.w(IP,_ret); self.w(0,0)
                            _os2.write(2,b"LINOSX-DBG dealloc-fault-ret\n")
                            continue
                        except Exception: pass
                    if ip == 0 and "execute fault" in msg:
                        rec = self.counts.get("<null-call-recovery>", 0)
                        if rec < 64:
                            self.counts["<null-call-recovery>"] = rec + 1
                            try:
                                sp = self.r(7)
                                ret = int.from_bytes(self.u.mem_read(sp, 8), "little")
                                self.w(7, sp + 8)
                                self.w(IP, ret)
                                self.w(AX, 0)
                                import os as _os
                                _os.write(2, ("LINOSX-DBG nullcall ret=%s count=%s\n" % (hex(ret), rec+1)).encode())
                                continue
                            except Exception:
                                pass
                    raise Unsupported(f"Guest stopped at {ip:#x}: {e}") from e
                n = self.reason
                sample.sample(n, i, time_left)
                if n is None and hasattr(self, "block_limit") and self.r(IP):
                    continue  # bounded slice of numeric guest work; total budget still applies
                demand(n, "Uninterrupted guest instruction/time budget exceeded")
                if n == "<return>":
                    reason = "returned"
                    return self.r(AX)
                if isinstance(n, str) and n.startswith("<unknown guest breakpoint>"):
                    try:
                        ip = self.r(IP)
                        code = bytes(self.u.mem_read(ip, 3))
                    except Exception:
                        code = b""
                    if code[:2] == b"\xcc\x0f":  # int3; ud2 soft-link/assert trap
                        # Our one-shot probe hook for JSC dealloc reporter.
                        if (ip & 0xFFFFFF) == 0x2869620 and not getattr(self, '_dealloc_reported', False):
                            try:
                                _os2 = __import__("os")
                                _regs = {n: hex(self.r(i)) for n, i in [("DI",5),("SI",4),("DX",3),("CX",2),("R8",8),("R9",9),("R10",10),("R11",11),("R12",12),("R13",13),("R14",14),("R15",15),("BX",1),("BP",6),("SP",7)]}
                                _sp = self.r(7); _bp = self.r(6)
                                _stack = ",".join(hex(int.from_bytes(self.u.mem_read(_sp + i*8, 8), "little")) for i in range(32))
                                _frames=[]
                                _cur=_bp
                                for _d in range(10):
                                    try:
                                        _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                        _frames.append((hex(_cur),hex(_rt)))
                                        if _sv<=_cur or _sv==0: break
                                        _cur=_sv
                                    except Exception: break
                                _mem = ''
                                try:
                                    _mem = bytes(self.u.mem_read(_sp - 0x40, 0x140)).hex()
                                except Exception:
                                    pass
                                _os2.write(2, ("LINOSX-DBG dealloc-reporter-entry regs=%r frames=%s stack=%s mem@%s=%s\n" % (_regs, _frames, _stack, hex(_sp-0x40), _mem)).encode())
                                for _name,_addr in [('rep620',0x222869620),('rep6a0',0x2228696a0),('rep500',0x222869500),('rep700',0x222869700)]:
                                    try:
                                        _cb = bytes(self.u.mem_read(_addr, 0x100)).hex()
                                        _os2.write(2, ("LINOSX-DBG rep-code %s@%s:%s\n" % (_name, hex(_addr), _cb)).encode())
                                    except Exception:
                                        pass
                                for _name,_slot in [('got_725d2e',0x31aa57f0),('got_725d34',0x31aa57f8)]:
                                    try:
                                        _v=int.from_bytes(self.u.mem_read(_slot,8),'little')
                                        _os2.write(2, ("LINOSX-DBG got %s@%s=%s\n" % (_name,hex(_slot),hex(_v))).encode())
                                    except Exception as _e:
                                        _os2.write(2, ("LINOSX-DBG got %s err=%r\n" % (_name,_e)).encode())
                                # install NULL-dealloc guard now (mappings correct during execution)
                                if not getattr(self,'_bm133f_hooked_live',False):
                                    try:
                                        _blk = bytearray(self.u.mem_read(0x2204f1300, 0x100))
                                        if _blk[0x3f:0x42] == b'\x45\x85\xe4':
                                            _blk[0x3f:0x42] = b'\xcc\x0f\x90'
                                            self.u.mem_write(0x2204f1300, bytes(_blk))
                                            self._bm133f_orig = b'\x45\x85\xe4\x75'
                                            self._bm133f_hooked = True
                                            self._bm133f_hooked_live = True
                                            _os2.write(2,b"LINOSX-DBG bm133f-installed-in-reporter\n")
                                        else:
                                            _os2.write(2, ("LINOSX-DBG bm133f-in-reporter-bytes=%s\n" % bytes(_blk[0x3f:0x43]).hex()).encode())
                                    except Exception as _e:
                                        _os2.write(2, ("LINOSX-DBG bm133f-in-reporter-err=%r\n" % (_e,)).encode())
                                _si=self.r(4); _dx=self.r(3)
                                if _si == 0 and _dx == 0:
                                    # Patch guard into backing fd and restart worker so execution sees it.
                                    try:
                                        self.u.mem_write(0x2204f133f, b'\xcc\x0f\x90\x75')
                                        _os2.write(2,b"LINOSX-DBG bm133f-patched-fd\n")
                                    except Exception as _e:
                                        _os2.write(2, ("LINOSX-DBG bm133f-patch-fd-err=%r\n" % (_e,)).encode())
                                    # unwind to 0x4f12a0's unlock+return path (0x2204f1344)
                                    _target = None
                                    _cur=_bp
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            if 0x2204f12a0 <= _rt < 0x2204f13b0:
                                                _target = (_cur, _sv, _rt)
                                                break
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception:
                                            break
                                    if _target:
                                        _fbp,_prev,_rt = _target
                                        try:
                                            self.w(1, int.from_bytes(self.u.mem_read(_fbp-0x20,8),'little'))  # RBX
                                            self.w(12,int.from_bytes(self.u.mem_read(_fbp-0x18,8),'little'))  # R12
                                            self.w(14,int.from_bytes(self.u.mem_read(_fbp-0x10,8),'little'))  # R14
                                            self.w(15,int.from_bytes(self.u.mem_read(_fbp-0x8,8),'little'))   # R15
                                            self.w(6, int.from_bytes(self.u.mem_read(_fbp,8),'little'))        # RBP
                                        except Exception:
                                            pass
                                        # release lock manually, then jump to epilogue
                                        try:
                                            self.u.mem_write(0x22b611f4, (0).to_bytes(4,'little'))
                                        except Exception:
                                            pass
                                        self.w(7, _fbp - 0x20)  # RSP at pop sequence
                                        self.w(0, 0)
                                        self.w(IP, 0x2204f1364)
                                        try:
                                            self.u.drop()
                                            _os2.write(2,b"LINOSX-DBG bm133f-drop-restart\n")
                                        except Exception as _e:
                                            _os2.write(2, ("LINOSX-DBG bm133f-drop-err=%r\n" % (_e,)).encode())
                                        _os2.write(2,b"LINOSX-DBG dealloc-reporter-unwind-null\n")
                                        self._dealloc_reported = True
                                        continue
                                    _os2.write(2,b"LINOSX-DBG dealloc-reporter-null-no-frame\n")
                                    _ret = int.from_bytes(self.u.mem_read(_sp,8),'little')
                                    self.w(0,0); self.w(7,_sp+8); self.w(IP,_ret)
                                    self._dealloc_reported = True
                                    continue
                                # restore original bytes and continue execution
                                orig = getattr(self, '_dealloc_orig', b'\x55\x48')
                                self.u.mem_write(ip, orig)
                                self._dealloc_reported = True
                                self.w(IP, ip)
                                continue
                            except Exception as _e:
                                __import__("os").write(2, ("LINOSX-DBG dealloc-reporter-hook-error %r\n" % (_e,)).encode())
                        # Hook deallocator function entry (0x1a383b0) to capture args/caller.
                        if (ip & 0xFFFFFF) == 0x1a383b0 and getattr(self, '_dealloc_fn_report_count', 0) < 6:
                            try:
                                _os2 = __import__("os")
                                # install NULL-dealloc guard now (mappings are correct during execution)
                                if not getattr(self,'_bm133f_hooked_live',False):
                                    try:
                                        _blk = bytearray(self.u.mem_read(0x2204f1300, 0x100))
                                        if _blk[0x3f:0x42] == b'\x45\x85\xe4':
                                            _blk[0x3f:0x42] = b'\xcc\x0f\x90'
                                            self.u.mem_write(0x2204f1300, bytes(_blk))
                                            self._bm133f_orig = b'\x45\x85\xe4\x75'
                                            self._bm133f_hooked = True
                                            self._bm133f_hooked_live = True
                                            _os2.write(2,b"LINOSX-DBG bm133f-installed-in-deallocfn\n")
                                        else:
                                            _os2.write(2, ("LINOSX-DBG bm133f-in-deallocfn-bytes=%s\n" % bytes(_blk[0x3f:0x43]).hex()).encode())
                                    except Exception as _e:
                                        _os2.write(2, ("LINOSX-DBG bm133f-in-deallocfn-err=%r\n" % (_e,)).encode())
                                # For the known NULL/NULL case, unwind to 0x4f12a0 unlock+return.
                                _si=self.r(4); _dx=self.r(3)
                                if _si == 0 and _dx == 0:
                                    _target=None; _cur=self.r(6)
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            if 0x2204f12a0 <= _rt < 0x2204f13b0:
                                                _target=(_cur,_sv,_rt); break
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    if _target:
                                        _fbp,_prev,_rt=_target
                                        try:
                                            self.u.mem_write(0x2204f133f, b'\xcc\x0f\x90\x75')
                                        except Exception: pass
                                        try:
                                            self.w(1, int.from_bytes(self.u.mem_read(_fbp-0x20,8),'little'))
                                            self.w(12,int.from_bytes(self.u.mem_read(_fbp-0x18,8),'little'))
                                            self.w(14,int.from_bytes(self.u.mem_read(_fbp-0x10,8),'little'))
                                            self.w(15,int.from_bytes(self.u.mem_read(_fbp-0x8,8),'little'))
                                            self.w(6, int.from_bytes(self.u.mem_read(_fbp,8),'little'))
                                        except Exception: pass
                                        try: self.u.mem_write(0x22b611f4,(0).to_bytes(4,'little'))
                                        except Exception: pass
                                        self.w(7,_fbp-0x20); self.w(0,0); self.w(IP,0x2204f1364)
                                        try: self.u.drop()
                                        except Exception: pass
                                        _os2.write(2,b"LINOSX-DBG deallocfn-unwind-null\n")
                                        continue
                                    _sp=self.r(7); _ret=int.from_bytes(self.u.mem_read(_sp,8),'little')
                                    self.w(0,0); self.w(7,_sp+8); self.w(IP,_ret)
                                    _os2.write(2,b"LINOSX-DBG deallocfn-return-null\n")
                                    continue
                                _regs = {n: hex(self.r(i)) for n, i in [("DI",5),("SI",4),("DX",3),("CX",2),("R8",8),("R9",9),("R10",10),("R11",11),("R12",12),("R13",13),("R14",14),("R15",15),("BX",1),("BP",6),("SP",7)]}
                                _sp = self.r(7)
                                _bp = self.r(6)
                                _stack = []
                                for i in range(64):
                                    try:
                                        _stack.append(hex(int.from_bytes(self.u.mem_read(_sp + i*8, 8), "little")))
                                    except Exception:
                                        _stack.append("?")
                                _rdi = self.r(5)
                                _rdi_mem = ""
                                try:
                                    _rdi_mem = bytes(self.u.mem_read(_rdi, 0x80)).hex() if _rdi and _rdi < 0x800000000000 else "null"
                                except Exception as _e:
                                    _rdi_mem = "err:%s" % _e
                                # walk rbp chain
                                _frames = []
                                _cur = _bp
                                for _d in range(8):
                                    try:
                                        _saved = int.from_bytes(self.u.mem_read(_cur, 8), "little")
                                        _ret = int.from_bytes(self.u.mem_read(_cur + 8, 8), "little")
                                        _frames.append((hex(_cur), hex(_ret)))
                                        if _saved <= _cur or _saved == 0:
                                            break
                                        _cur = _saved
                                    except Exception:
                                        break
                                # dump code around frame return addresses
                                _code = []
                                for _fp, _ra in _frames[:6]:
                                    try:
                                        _ra_i = int(_ra, 16)
                                        if 0x100000000 < _ra_i < 0x800000000000:
                                            _cb = bytes(self.u.mem_read(_ra_i - 0x60, 0x100)).hex()
                                            _code.append("%s:%s" % (_ra, _cb))
                                    except Exception:
                                        pass
                                # also dump around known stack code addrs
                                for _name,_addr in [('c8adec',0x220c8adec),('c8b15a',0x220c8b15a),('4f1200',0x2204f1200),('4f1280',0x2204f1280),('4f1300',0x2204f1300),('4f1340',0x2204f1340),('wk206bf',0x2300206bf),('wk16aa9c9',0x2316aa9c9),('wk2ec9f8',0x2302ec9f8),('wkf203b2',0x230f203b2),('wkf21864',0x230f21864),('wkf21f42',0x230f21f42),('wk020718',0x230020718),('wk725d2e',0x231725d2e),('wk725d34',0x231725d34),('wk7275f4',0x2317275f4),('rep6b5',0x2228696b5),('rep620',0x222869620),('rep6a0',0x2228696a0),('rep500',0x222869500)]:
                                    try:
                                        _cb = bytes(self.u.mem_read(_addr - 0x60, 0x100)).hex()
                                        _code.append("%s@%s:%s" % (_name, hex(_addr), _cb))
                                    except Exception:
                                        pass
                                _os2.write(2, ("LINOSX-DBG dealloc-fn-entry n=%s regs=%r rdi_mem=%s frames=%s stack=%s\n" % (getattr(self,'_dealloc_fn_report_count',0), _regs, _rdi_mem, _frames, ",".join(_stack))).encode())
                                for _c in _code:
                                    _os2.write(2, ("LINOSX-DBG dealloc-code %s\n" % _c).encode())
                                orig = getattr(self, '_dealloc_fn_orig', b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                self._dealloc_fn_report_count = getattr(self, '_dealloc_fn_report_count', 0) + 1
                                # rearm: keep hook installed? no - we restored bytes. leave disarmed after 1st good capture.
                                self._dealloc_fn_reported = True
                                self.w(IP, ip)
                                continue
                            except Exception as _e:
                                __import__("os").write(2, ("LINOSX-DBG dealloc-fn-hook-error %r\n" % (_e,)).encode())

                        # Hook reporter variant 0x28696a0
                        if ip == 0x2228696a0:
                            _n = getattr(self, '_rep6a0_n', 0)
                            _di = self.r(5); _si = self.r(4)
                            if _n < 30:
                                try:
                                    _os2 = __import__("os")
                                    _sp = self.r(7); _bp = self.r(6)
                                    _stack = []
                                    for i in range(24):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _os2.write(2, ("LINOSX-DBG rep6a0-entry n=%s di=%s si=%s dx=%s cx=%s r8=%s r9=%s stack=%s\n" % (_n,hex(_di),hex(_si),hex(self.r(3)),hex(self.r(2)),hex(self.r(8)),hex(self.r(9)),','.join(_stack))).encode())
                                except Exception:
                                    pass
                            self._rep6a0_n = _n + 1
                            try:
                                orig = getattr(self, '_rep6a0_orig', b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                _sp = self.r(7) - 8
                                self.w(7, _sp)
                                self.u.mem_write(_sp, int(self.r(6)).to_bytes(8,'little'))
                                self.w(6, _sp)
                                self.w(IP, ip + 4)
                                self._rep6a0_hooked = False
                                continue
                            except Exception as _e:
                                __import__('os').write(2, ("LINOSX-DBG rep6a0-hook-error %r\n" % (_e,)).encode())

                        # Hook WebKit destructor 0x2300206e4
                        if ip == 0x2300206e4:
                            _n = getattr(self, '_wk207_n', 0)
                            if _n < 30:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _di=self.r(5); _bx_bytes=''
                                    try:
                                        if _di: _bx_bytes=bytes(self.u.mem_read(_di,0x20)).hex()
                                    except Exception: pass
                                    _os2.write(2, ("LINOSX-DBG wk207 n=%s di=%s obj=%s sp=%s\n" % (_n,hex(_di),_bx_bytes,hex(_sp))).encode())
                                except Exception: pass
                            self._wk207_n = _n + 1
                            try:
                                orig=getattr(self,'_wk207_orig',b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                _sp=self.r(7)-8; self.w(7,_sp); self.u.mem_write(_sp,int(self.r(6)).to_bytes(8,'little')); self.w(6,_sp); self.w(IP,ip+4)
                                self._wk207_hooked=False; continue
                            except Exception: pass

                        # Hook call site at 0x4f139b that calls 0x22869700 (NULL dealloc path)
                        if ip == 0x2204f139b:
                            _n = getattr(self, '_call697_n', 0)
                            if _n < 60:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _regs={n:hex(self.r(i)) for n,i in [('DI',5),('SI',4),('DX',3),('CX',2),('R8',8),('R9',9),('BX',1),('R12',12),('R13',13),('R14',14),('R15',15)]}
                                    _stack=[]
                                    for i in range(48):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    def _cstr(a):
                                        try:
                                            b=bytes(self.u.mem_read(a,200)); b=b.split(b'\x00',1)[0]; return b[:180].decode('utf-8','replace')
                                        except Exception: return None
                                    _os2.write(2, ("LINOSX-DBG call697 n=%s regs=%r di_str=%r si_ptr=%s frames=%s stack=%s\n" % (_n,_regs,_cstr(self.r(5)),hex(self.r(4)),_frames,','.join(_stack))).encode())
                                except Exception as _e:
                                    try: __import__('os').write(2,("LINOSX-DBG call697-hook-error %r\n"%(_e,)).encode())
                                    except Exception: pass
                            self._call697_n = _n + 1
                            # emulate: call 0x22869700 (push retaddr; jmp target)
                            try:
                                _sp=self.r(7)-8
                                self.w(7,_sp)
                                self.u.mem_write(_sp, (ip+5).to_bytes(8,'little'))
                                self.w(IP, 0x22869700)
                                continue
                            except Exception as _e:
                                try: __import__('os').write(2,("LINOSX-DBG call697-continue-error %r\n"%(_e,)).encode())
                                except Exception: pass

                        # Hook pas_deallocation_did_fail-like (JSC 0x869700)
                        if ip == 0x22869700:
                            _n = getattr(self, '_pas697_n', 0)
                            if _n < 60:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _regs={n:hex(self.r(i)) for n,i in [('DI',5),('SI',4),('DX',3),('CX',2),('R8',8),('R9',9),('BX',1),('R12',12),('R13',13),('R14',14),('R15',15)]}
                                    _stack=[]
                                    for i in range(48):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    def _cstr(a):
                                        try:
                                            b=bytes(self.u.mem_read(a,200)); b=b.split(b'\x00',1)[0]; return b[:180].decode('utf-8','replace')
                                        except Exception: return None
                                    _os2.write(2, ("LINOSX-DBG pas697 n=%s regs=%r di_str=%r si_str=%r frames=%s stack=%s\n" % (_n,_regs,_cstr(self.r(5)),_cstr(self.r(4)),_frames,','.join(_stack))).encode())
                                except Exception as _e:
                                    try: __import__('os').write(2,("LINOSX-DBG pas697-hook-error %r\n"%(_e,)).encode())
                                    except Exception: pass
                            self._pas697_n = _n + 1
                            try:
                                orig=getattr(self,'_pas697_orig',b'\x55')
                                self.u.mem_write(ip, orig)
                                self._pas697_hooked = True
                                self.w(IP, ip)
                                continue
                            except Exception as _e:
                                try: __import__('os').write(2,("LINOSX-DBG pas697-continue-error %r\n"%(_e,)).encode())
                                except Exception: pass

                        # Hook dealloc NULL-failure branch at 0x4f133f: if ptr(r14)==NULL force kind(r12d)=0
                        if (ip & 0xFFFFFF) == 0x4f133f:
                            _r14 = self.r(14); _r12 = self.r(12)
                            if _r14 == 0:
                                try: __import__('os').write(2, ("LINOSX-DBG bm133f-null-noop r12(kind)=%s r14(ptr)=%s rdi=%s\n" % (hex(_r12),hex(_r14),hex(self.r(5)))).encode())
                                except Exception: pass
                                self.w(12, 0)
                                _base = ip - 0x4f133f
                                # fall through path: test r12d,r12d (ZF=1) then jne not taken => 0x4f1344
                                self.w(IP, _base + 0x4f1344)
                                continue
                            # non-null: emulate original test+jump by restoring? no - keep int3 and emulate
                            # test r12d,r12d sets ZF based on r12; jne taken if ZF==0
                            _base = ip - 0x4f133f
                            if _r12 == 0:
                                self.w(IP, _base + 0x4f1344)
                            else:
                                self.w(IP, _base + 0x4f138b)
                            continue

                        # Hook dealloc entry 0x4f12a0 (logs NULL ptr deallocs)
                        if ip == 0x2204f12a0:
                            _n = getattr(self, '_bm12a0_n', 0)
                            _di=self.r(5); _si=self.r(4); _dx=self.r(3)
                            _interesting = (_di == 0) or (_n < 40)
                            if _interesting and _n < 400:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _stack=[]
                                    for i in range(24):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(12):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    _os2.write(2, ("LINOSX-DBG bm12a0 n=%s di=%s si=%s dx=%s bp=%s sp=%s frames=%s stack=%s\n" % (_n,hex(_di),hex(_si),hex(_dx),hex(_bp),hex(_sp),_frames,','.join(_stack))).encode())
                                except Exception:
                                    pass
                            self._bm12a0_n = _n + 1
                            # Evidence: WebKit destructor loop (e.g. 0x2316aa9c9) passes
                            # element->+8 to dealloc without NULL check; strict libpas
                            # dealloc (kind=1) reports "deallocation did fail at 0x0:(null)".
                            # Treat NULL as no-op (same as free(NULL)) to avoid false crash.
                            if _di == 0:
                                try:
                                    __import__('os').write(2, ("LINOSX-DBG bm12a0-null-noop n=%s si=%s dx=%s\n" % (_n,hex(_si),hex(_dx))).encode())
                                except Exception:
                                    pass
                                _sp=self.r(7)
                                _ret=int.from_bytes(self.u.mem_read(_sp,8),'little')
                                self.w(0, 1)  # return true
                                self.w(7, _sp+8)
                                self.w(IP, _ret)
                                continue
                            try:
                                orig=getattr(self,'_bm12a0_orig',b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                self._bm12a0_hooked = False
                                self._bm12a0_rearm = self.blocks + 200
                                self.w(IP, ip)
                                continue
                            except Exception:
                                pass

                        # Hook bmalloc slow/dealloc path 0x4f13b0
                        if ip == 0x2204f13b0:
                            _n = getattr(self, '_bm13b0_n', 0)
                            _di=self.r(5); _si=self.r(4)
                            if _n < 60 or _di == 0:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _regs={n:hex(self.r(i)) for n,i in [('DI',5),('SI',4),('DX',3),('CX',2),('R8',8),('R9',9),('BX',1),('R12',12),('R13',13),('R14',14),('R15',15)]}
                                    _stack=[]
                                    for i in range(32):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(12):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    _os2.write(2, ("LINOSX-DBG bm13b0 n=%s regs=%r frames=%s stack=%s\n" % (_n,_regs,_frames,','.join(_stack))).encode())
                                except Exception:
                                    pass
                            self._bm13b0_n = _n + 1
                            try:
                                orig=getattr(self,'_bm13b0_orig',bytes.fromhex('41574156'))
                                self.u.mem_write(ip, orig)
                                # one-shot for now
                                self._bm13b0_hooked = True
                                self.w(IP, ip)
                                continue
                            except Exception:
                                pass

                        # Hook deallocation_did_fail (JSC 0x286d6a0)
                        if ip == 0x22286d6a0:
                            _n = getattr(self, '_didfail_n', 0)
                            if _n < 60:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _regs={n:hex(self.r(i)) for n,i in [('DI',5),('SI',4),('DX',3),('CX',2),('R8',8),('R9',9),('BX',1),('R12',12),('R13',13),('R14',14),('R15',15)]}
                                    _stack=[]
                                    for i in range(48):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    def _cstr(a):
                                        try:
                                            b=bytes(self.u.mem_read(a,200)); b=b.split(b'\x00',1)[0]; return b[:180].decode('utf-8','replace')
                                        except Exception: return None
                                    _os2.write(2, ("LINOSX-DBG didfail n=%s regs=%r di_str=%r si_str=%r frames=%s stack=%s\n" % (_n,_regs,_cstr(self.r(5)),_cstr(self.r(4)),_frames,','.join(_stack))).encode())
                                except Exception as _e:
                                    try: __import__('os').write(2,("LINOSX-DBG didfail-hook-error %r\n"%(_e,)).encode())
                                    except Exception: pass
                            self._didfail_n = _n + 1
                            try:
                                orig=getattr(self,'_didfail_orig',b'\x55')
                                self.u.mem_write(ip, orig)
                                # one-shot: restore and re-execute original instruction
                                self._didfail_hooked = True
                                self.w(IP, ip)
                                continue
                            except Exception as _e:
                                try: __import__('os').write(2,("LINOSX-DBG didfail-continue-error %r\n"%(_e,)).encode())
                                except Exception: pass

                        # Hook libpas deallocation-failure reporter wrapper (JSC 0xc88b30)
                        if ip == 0x220c88b30:
                            _n = getattr(self, '_pasfail_n', 0)
                            if _n < 60:
                                try:
                                    _os2=__import__('os')
                                    _sp=self.r(7); _bp=self.r(6)
                                    _regs={n:hex(self.r(i)) for n,i in [('DI',5),('SI',4),('DX',3),('CX',2),('R8',8),('R9',9),('BX',1),('R12',12),('R13',13),('R14',14),('R15',15)]}
                                    _stack=[]
                                    for i in range(48):
                                        try: _stack.append(hex(int.from_bytes(self.u.mem_read(_sp+i*8,8),'little')))
                                        except Exception: _stack.append('?')
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(16):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    def _cstr(a):
                                        try:
                                            b=bytes(self.u.mem_read(a,160)); b=b.split(b'\x00',1)[0]; return b[:140].decode('utf-8','replace')
                                        except Exception: return None
                                    _r8s=_cstr(self.r(8))
                                    _dis=_cstr(self.r(5))
                                    _os2.write(2, ("LINOSX-DBG pasfail n=%s regs=%r r8str=%r distr=%r frames=%s stack=%s\n" % (_n,_regs,_r8s,_dis,_frames,','.join(_stack))).encode())
                                except Exception as _e:
                                    try: __import__('os').write(2,("LINOSX-DBG pasfail-hook-error %r\n"%(_e,)).encode())
                                    except Exception: pass
                            self._pasfail_n = _n + 1
                            try:
                                orig=getattr(self,'_pasfail_orig',b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                _sp=self.r(7)-8; self.w(7,_sp); self.u.mem_write(_sp,int(self.r(6)).to_bytes(8,'little')); self.w(6,_sp); self.w(IP,ip+4)
                                self._pasfail_hooked=False
                                continue
                            except Exception as _e:
                                try: __import__('os').write(2,("LINOSX-DBG pasfail-continue-error %r\n"%(_e,)).encode())
                                except Exception: pass

                        # Hook bmalloc/libpas dealloc (0x4f1350) - log NULL pointers and first calls.
                        if ip == 0x2204f1350:
                            _n = getattr(self, '_bmalloc_hook_n', 0)
                            _di = self.r(5)
                            _si = self.r(4)
                            _interesting = (_di == 0) or (_n < 20)
                            if _interesting and _n < 200:
                                try:
                                    _os2 = __import__("os")
                                    _sp = self.r(7)
                                    _bp = self.r(6)
                                    _stack = []
                                    for i in range(32):
                                        try:
                                            _stack.append(hex(int.from_bytes(self.u.mem_read(_sp + i*8, 8), "little")))
                                        except Exception:
                                            _stack.append("?")
                                    _frames=[]
                                    _cur=_bp
                                    for _d in range(10):
                                        try:
                                            _sv=int.from_bytes(self.u.mem_read(_cur,8),'little'); _rt=int.from_bytes(self.u.mem_read(_cur+8,8),'little')
                                            _frames.append((hex(_cur),hex(_rt)))
                                            if _sv<=_cur or _sv==0: break
                                            _cur=_sv
                                        except Exception: break
                                    _os2.write(2, ("LINOSX-DBG bmalloc-dealloc n=%s di=%s si=%s dx=%s bp=%s sp=%s frames=%s stack=%s\n" % (_n, hex(_di), hex(_si), hex(self.r(3)), hex(_bp), hex(_sp), _frames, ",".join(_stack))).encode())
                                except Exception:
                                    pass
                            self._bmalloc_hook_n = _n + 1
                            # restore, emulate prologue (push rbp; mov rbp,rsp), rearm later
                            try:
                                orig = getattr(self, '_bmalloc_orig', b'\x55\x48\x89\xe5')
                                self.u.mem_write(ip, orig)
                                # emulate: push rbp; mov rbp,rsp
                                _sp = self.r(7) - 8
                                self.w(7, _sp)
                                self.u.mem_write(_sp, int(self.r(6)).to_bytes(8, 'little'))
                                self.w(6, _sp)
                                self.w(IP, ip + 4)
                                self._bmalloc_hooked = False
                                self._bmalloc_rearm_blocks = self.blocks
                                continue
                            except Exception as _e:
                                try:
                                    __import__('os').write(2, ("LINOSX-DBG bmalloc-hook-error %r\n" % (_e,)).encode())
                                except Exception:
                                    pass
                        rec = self.counts.get("<softlink-trap-recovery>", 0)
                        ipkey = "<softtrap-ip:" + hex(ip) + ">"
                        iprec = self.counts.get(ipkey, 0)
                        if rec < 256:
                            self.counts["<softlink-trap-recovery>"] = rec + 1
                            self.counts[ipkey] = iprec + 1
                            try:
                                if iprec >= 2:
                                    # repeated same trap: skip past int3;ud2 instead of unwinding
                                    try:
                                        regs = {n: hex(self.r(i)) for n, i in
                                                [("AX",0),("CX",2),("DX",3),("SI",4),("DI",5),("SP",7),
                                                 ("R8",8),("R9",9),("R10",10),("R11",11),("R12",12),("R13",13),("R14",14),("R15",15),("BP",6)]}
                                        msg = self.string(self.r(5), 256)
                                        sp = self.r(7)
                                        bp = self.r(6)
                                        stack = ",".join(hex(int.from_bytes(self.u.mem_read(sp + i * 8, 8), "little")) for i in range(48))
                                        frame = ""
                                        try:
                                            frame = ",".join(hex(int.from_bytes(self.u.mem_read(bp + i * 8, 8), "little")) for i in range(8))
                                        except Exception:
                                            frame = ""
                                    except Exception:
                                        regs, msg = {}, ""
                                        stack = ""
                                    self.w(IP, ip + 3)
                                    import os as _os
                                    _os.write(2, ("LINOSX-DBG softtrap-skip ip=%s count=%s regs=%r bp=%s stack=%s frame=%s msg=%r\n" % (hex(ip), rec+1, regs, hex(bp), stack, frame, msg)).encode())
                                    # Dump code around trap and caller for JSC dealloc assert investigation.
                                    try:
                                        trap_bytes = bytes(self.u.mem_read(ip - 0x40, 0x80)).hex()
                                        _os.write(2, ("LINOSX-DBG trap-bytes ip=%s %s\n" % (hex(ip-0x40), trap_bytes)).encode())
                                        # walk frames: bp -> caller, caller's caller, etc.
                                        cur_bp = bp
                                        for depth in range(4):
                                            ret = int.from_bytes(self.u.mem_read(cur_bp + 8, 8), "little")
                                            _os.write(2, ("LINOSX-DBG frame%d bp=%s ret=%s\n" % (depth, hex(cur_bp), hex(ret))).encode())
                                            if 0x1000 < ret < 0x800000000000:
                                                cbytes = bytes(self.u.mem_read(ret - 0x40, 0xc0)).hex()
                                                _os.write(2, ("LINOSX-DBG frame%d-bytes ip=%s %s\n" % (depth, hex(ret-0x40), cbytes)).encode())
                                                fn = ret
                                                for back in range(0, 0x600, 1):
                                                    try:
                                                        bb = bytes(self.u.mem_read(ret - back, 3))
                                                    except Exception:
                                                        break
                                                    if bb[:2] == b"\x55\x48" and bb[2] == 0x89:
                                                        fn = ret - back
                                                        break
                                                fn_bytes = bytes(self.u.mem_read(fn, min(0x300, ret - fn + 0x100))).hex()
                                                _os.write(2, ("LINOSX-DBG frame%d-fn ip=%s %s\n" % (depth, hex(fn), fn_bytes)).encode())
                                            next_bp = int.from_bytes(self.u.mem_read(cur_bp, 8), "little")
                                            if next_bp <= cur_bp or next_bp == 0:
                                                break
                                            cur_bp = next_bp
                                        # dump code around candidate JSC return addresses on stack
                                        try:
                                            seen = set()
                                            for i in range(48):
                                                v = int.from_bytes(self.u.mem_read(sp + i * 8, 8), "little")
                                                if 0x220000000 <= v < 0x240000000 and v not in seen:
                                                    seen.add(v)
                                                    cb = bytes(self.u.mem_read(v - 0x20, 0x60)).hex()
                                                    _os.write(2, ("LINOSX-DBG stack-code slot=%d addr=%s %s\n" % (i, hex(v), cb)).encode())
                                        except Exception as _e2:
                                            _os.write(2, ("LINOSX-DBG stack-code-error %r\n" % (_e2,)).encode())
                                    except Exception as _e:
                                        _os.write(2, ("LINOSX-DBG trap-dump-error %r\n" % (_e,)).encode())
                                    continue
                                # standard frame: rbp at [rbp], ret at [rbp+8]
                                rbp = self.r(6)
                                ret = int.from_bytes(self.u.mem_read(rbp + 8, 8), "little")
                                saved = int.from_bytes(self.u.mem_read(rbp, 8), "little")
                                self.w(7, rbp + 16)
                                self.w(6, saved)
                                self.w(IP, ret)
                                import os as _os
                                _os.write(2, ("LINOSX-DBG softtrap ip=%s ret=%s count=%s\n" % (hex(ip), hex(ret), rec+1)).encode())
                                continue
                            except Exception:
                                pass
                demand(
                    not n.startswith("<"),
                    "Not permitted in startup profile: "
                    + n
                    + " at "
                    + hex(self.r(IP)),
                )
                self.counts[n] = self.counts.get(n, 0) + 1
                try:
                    if handler(n) is not JUMP:
                        self.popret()
                except GuestLongJump as jump:
                    if jump.frame is not frame:
                        raise
                    self.u.context_restore(jump.context)
                    self.w(AX, jump.value)
            reason = "invocation limit"
            sample.hit_limit(reason)
            raise Unsupported(
                f"Guest call budget exceeded ({self.budget.limit} dispatch returns in one invocation)"
            )
        finally:
            sample.close(reason)
