# Safari on LinOSX - 20 Phases (measured)

Goal: run real Safari Technology Preview (STP) on LinOSX with a mapped, rendered
window and basic navigation. No phase is "done" without probe/CI evidence.
Current media: STP DMG `05753d5f23bacf2d81dfb9383907f99422b4672f17ee8e0a1345eb2e5188d452`.

## Phase map

1. **Baseline harness (STARTED)**
   - Exit: CI probe runs STP (`--info` + bounded launch), uploads `safari-launch.json`/logs/window pngs, and records a measured stop point.
   - Evidence: `.github/workflows/safari-probe.yml` green artifact run.
2. **Loader/ABI bring-up to NSApplicationMain (COMPLETE)**
   - Exit: probe reaches `AppKit:_NSApplicationMain` / WebKit init without loader/reloc/symbol faults.
   - Evidence: probes reach `AppKit:_NSApplicationMain` (e.g. call seq 1346 in 51360715329+ artifacts) and continue into WebKit/Safari framework init; latest stops are WebKit runtime/state issues, not loader/reloc/symbol faults.
3. **CoreFoundation/ObjC runtime compatibility (COMPLETE for measured startup path)**
   - Exit: no crashes in CF string/number/collection/objc dispatch for startup path (measured by advancing past current class/selector stops).
   - Evidence/fixes: constant NSNumber/CFBoolean/CF string encoding, nil NSArray/dictionary handling, class/selector/ivar recovery, keybag manager singleton, SoftLinking stubs, addObject:nil tolerance. Startup advances through Safari os_log (History/StartPage/Automation/WebDriver) with no current CF/ObjC selector/collection fault; latest stop is WebKit process-context state (Phase 6+ territory).
4. **Process/bootstrap prerequisites (COMPLETE for measured startup path)**
   - Exit: `task_info`, mach ports/bootstrap, dyld path queries, prefs/users defaults paths behave enough for app startup.
   - Evidence: `task_info`/mach_vm/dyld path/mach time fixes landed; startup reaches WebKit process-context creation without bootstrap/task_info/dyld-path hard stop.
5. **Filesystem/preferences/profile plumbing (COMPLETE for measured startup path)**
   - Exit: Safari reads/writes expected profile/preferences paths under guest home without invalid-path hard stops.
   - Evidence: empty-path nil mapping added; Safari emits StartPage/Automation/WebDriver os_log (prefs/profile code paths active), no invalid-path hard stop in latest probes.
6. **XPC bootstrap for single-process bring-up (IN PROGRESS / BLOCKED)**
   - Exit: minimal xpc/bootstrap calls used during startup return safe modeled results (no hard crash).
   - Blocker: WebKit process-context creation crashes inside WebKit (`0x2316a9430` null-range) when initializing process context; likely requires real WebKit process/XPC service model (Phase 10/11) rather than a simple bootstrap stub.
7. **AppKit app lifecycle/window creation**
   - Exit: NSApplication finishes launch and creates a native window object; no crash before window mapping.
8. **WindowServer/X11 surface mapping**
   - Exit: a real X11 window is mapped for Safari (visible in probe window list/screenshot evidence).
9. **View/graphics stack bring-up**
   - Exit: CoreAnimation/CG/Metal fallback paths produce a non-empty rendered frame (screenshot evidence).
10. **WebKit process model decision point**
    - Exit: measured choice documented: single-process fallback mode or real WebContent/Network/GPU helper launch; required XPC services enumerated.
11. **WebContent helper launch**
    - Exit: WebContent XPC service process starts (or equivalent in-process mode chosen) with bootstrap handshake evidence.
12. **Network helper launch**
    - Exit: Networking XPC service starts/handshakes; no crash on initial network stack init.
13. **GPU/helper or in-process compositing path**
    - Exit: GPU process or in-process compositing path initialized; rendering commands reach surface path.
14. **JIT/WX memory policy (measured, bounded)**
    - Exit: JSC/WK JIT-required memory transitions work under explicit policy (no silent RX bypass), with tests.
15. **IPC message fidelity**
    - Exit: required XPC/Mach messages for load/navigation/render handshake implemented (evidence: message trace).
16. **First page load (`about:blank`/data URL)**
    - Exit: load a local/data page and observe rendered DOM content/screenshot change.
17. **Input/navigation**
    - Exit: URL/navigation + basic keyboard/mouse input events reach page/view (evidence: screenshot/log).
18. **Stability & crash triage loop**
    - Exit: 3 consecutive CI probe runs reach same milestone without new fatal stops.
19. **Real-site smoke (bounded)**
    - Exit: load a simple HTTPS page under controlled network policy; capture evidence/limits.
20. **"Safari runs" acceptance gate**
    - Exit: reproducible CI evidence of mapped rendered Safari window, successful basic navigation, and documented limits; only then claim "Safari runs (basic)".

## Current measured status (2026-12-24, `safari-loadcmd`)

- Phase 1: **complete (harness/evidence baseline)** (probe + artifacts + stop summary + running stop table).
- Phase 2: **complete** (reaches NSApplicationMain/WebKit init; no loader/reloc/symbol fault at current stop).
- Phase 3: **complete (measured startup path)** (no current CF/ObjC dispatch fault; reached Automation/WebDriver logs).
- Phase 4: **complete for measured startup path**.
- Phase 5: **complete for measured startup path**.
- Phase 6: **in progress / blocked**. CI evidence now reaches `WebProcessProxy::constructor` and `xpc_connection_create("com.apple.WebKit.WebContent")`; `xpc_sync` resolves/launches the WebContent XPC helper and has socketpair/bootstrap transport plumbing, but WebKit-compatible XPC/Mach handshake+object semantics are incomplete (parent hits CF/JSC assert+null-read). Not finished.
- Phase 6+: **not started/blocked** by WebKit process/context + window/compositor + JIT/WX gaps.
- Latest measured stop: `WebKit 0x2300ff0c0` native read fault at `0x0` in exchange-null helper called by `0x2316a9430` (broken begin==0/end!=0 range) during process-context creation.

## Phase 1 execution checklist

- [x] STP media hashed and staged from release asset in CI.
- [x] `safari-probe.yml` runs info + bounded launch on Xvfb.
- [x] Probe uploads `safari-launch.json`, `launch.txt`, `xvfb.log`, window screenshot.
- [x] Add explicit "phase/stop" summary fields to probe summary output (`phase-summary.txt`).
- [x] Keep a running stop table in `BROWSER-ROADMAP.md` for each probe.
