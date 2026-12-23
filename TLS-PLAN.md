# Darwin GS-based TLS on Linux: phases and Phase 1 evidence

Darwin x86-64 keeps the thread pointer in **GS**; Linux/glibc keeps it in
**FS**. Guest code therefore cannot do thread-local access until LinOSX
provides a Darwin thread pointer and switches the GS base around guest
execution.

## Phase 1 evidence (2026-12-23)

- Fault: `65 48 8b 04 25 f0 02 00 00` = `mov %gs:0x2f0,%rax` in
  `WTF::fastMalloc` (JavaScriptCore `+0x27d2c47`), fault address `0x2f0`.
  The effective address equals the displacement, so GS.base was 0.
- A scan of all 53 Intel Mach-O slices in Safari Technology Preview for the
  `WRGSBASE`/`RDGSBASE` family (`f3 0f ae`) found **no occurrences**: the
  guest images never install the GS base themselves.
- `src/loader/worker.cpp`, `src/ipc/` and `runtime/` contain no
  `arch_prctl`, `wrgsbase`, `swapgs` or segment-base setup.
- Conclusion: GS.base = 0 is the normal Linux user-space state; the Darwin
  thread pointer has to be supplied by the compatibility runtime.

## Phases

1. **Establish the mechanism** (done): faulting instruction, GS base,
   absence of guest-side installation.
2. **Model the thread pointer in the ABI**: per-guest-thread thread pointer
   in `runtime/threads.py`, agree with `pthread_self`, TSD and `tls()`;
   Intel guest contracts for install/read/isolation/invalid values.
3. **Static TLS layout for images**: bounded layout of each image's
   `__thread_data` / `__thread_vars` / `__thread_bss` at the offsets the
   compiled code expects, reported in the launch report, overlap rejected.
4. **GS-base virtualization in the native worker**: save the host GS base,
   switch to the guest thread pointer around guest execution, restore it
   around every runtime callback. Negative contract: host TLS intact after
   callbacks.
5. **Safari probe**: re-run the STP probe; no earlier stop may regress and no
   window is claimed without a mapped, rendered window.
6. **Hardening**: fork/exec and multi-thread interaction, budgets, roadmap
   update.

Phases 2-3 are guest-state work validated through CI. Phase 4 is the
safety-critical native change.

## Phase 2 status

- Each guest thread now owns a bounded, zeroed 64 KiB TLS block and the
  launch report exposes its `thread_pointer` (`runtime/threads.py`,
  `src/loader/startup.py`).
- Validated by the full Arch CI suite (GCC and Clang 11/11 CTests, X11
  fixtures); publisher and Firefox baseline keep their pre-existing failures.

## Phase 4 status

- The worker protocol carries the GS base; the worker installs it with
  `ARCH_SET_GS` (seccomp allows only `ARCH_SET_GS`) and verifies the initial
  install before entering the sandbox. Cooperative thread switches update the
  per-thread pointer.
- Root cause of the repeated `gs:0x2f0` fault despite "GS installed": the worker
  trap reply did not carry GS back, so Python echoed `gs=0` on the next RUN and
  the worker installed GS base 0. Fixed by preserving/reporting `current_gs` in
  the worker reply and restoring it on every resume.
- The observed `%gs:0x2f0` access is libc++/WTF's own thread-local malloc cache,
  which initializes when it reads zero; the zeroed TLS block is therefore the
  first payload to try before per-image static TLS offsets.
- Safari probe is the runtime proof point (no window claim without a mapped,
  rendered window).
