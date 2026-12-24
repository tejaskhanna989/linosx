# Safari and Finder: honest scope and staged path

This document records what "make Safari work" would actually require from LinOSX.
It is a plan, not a result. No Safari or Finder pass is claimed, and none of the
gates below are met today.

## Why Finder is not a launchable target

Finder is not an application bundle you can feed to `linosx`. It is a session
agent: `/System/Library/CoreServices/Finder.app` runs inside a logged-in macOS
session and talks to WindowServer, Dock, LaunchServices, the pasteboard server,
FSEvents and the rest of `launchd`'s user domain. It has no self-contained
runtime, no installer, and no distribution channel outside a macOS install.

LinOSX launches one guest application bundle against a modeled userland
(`src/cli/launch.cpp`, `src/loader/startup.py`). A Finder-shaped goal therefore
means emulating a macOS login session, not porting an app. That is a different
project. A tractable substitute is an ordinary Cocoa file-manager app run as a
guest, which exercises the same NSFileManager / NSWorkspace / table-view code.

## Safari is a thin shell over a system framework

Safari.app contains almost no engine code. It loads `WebKit.framework` from the
OS and drives it. WebKit then spawns **separate XPC processes**:

- `com.apple.WebKit.WebContent` -- the renderer, sandboxed, JIT-enabled
- `com.apple.WebKit.Networking` -- network process
- `com.apple.WebKit.GPU` -- graphics process, Metal/CoreAnimation

The JavaScriptCore JIT needs writable-then-executable memory
(`MAP_JIT`, `pthread_jit_write_protect_np`). The helpers are launched by launchd
with sandbox profiles, bootstrap namespaces and rich XPC messages.

Safari Technology Preview is the only realistically obtainable build: it is a
DMG that bundles its own WebKit frameworks. Even then the engine, helpers and
system services remain macOS-dependent, and Apple distributes it for macOS only.

## What LinOSX already has that maps onto this

- Mach ports / bootstrap subset: `runtime/machports.py`, `src/ipc/broker.py`
- Synchronous libxpc dictionary subset: `runtime/xpc_sync.py`
- Mach-service RPC and distributed notifications: `src/ipc/`, `runtime/distributed.py`
- Objective-C runtime, Foundation subset: `runtime/objc.py`, `src/loader/cocoa.py`
- AppKit window suite over X11: `runtime/windows.py`, `runtime/menukit.py`
- Metal-to-Vulkan / EGL / CPU drawing: `src/metal/`, `runtime/drawing.py`
- CoreFoundation/CoreGraphics subset: `src/libsystem/cfservices.py`, `runtime/platform_cf.py`
- Restricted fork and same-bundle exec: `src/ipc/fork_guest.py`, `src/loader/run.py`

That is a real base, but it is a userland compatibility layer, not a kernel.

## Hard gaps, verified in the current tree

1. **No executable guest memory / JIT.** `src/libsystem/system_abi.py`
   (`sys__mprotect`) refuses executable protection through the anonymous-VM
   policy (`src/libsystem/host_vm.py`: no executable mappings). WebKit and
   Gecko both require W^X JIT pages. This needs a designed, bounded JIT policy,
   not a bypass.
2. **No launchd jobs.** `runtime/machports.py` states that no system launchd
   jobs are emulated. The WebKit helper processes are launchd services.
3. **XPC is a narrow synchronous dictionary subset** (`runtime/xpc_sync.py`):
   no arbitrary peer addresses, no complex object graphs, no async reply ports.
4. **No Seatbelt.** `sandbox_init` returns `ENOTSUP`
   (`src/libsystem/system_abi.py`). WebKit helpers expect a sandboxed
   environment; whether they fail closed or open on refusal must be measured,
   never assumed.
5. **Fork/exec are deliberately restricted** to quiescent single-threaded
   guests and same-bundle image replacement (`src/ipc/fork_guest.py`,
   `src/loader/run.py`). Multi-process browser startup does not fit that yet.
6. **No macOS system frameworks.** WebKit is not in the app bundle for Safari.

## Staged plan (each stage must produce evidence before the next)

- **M0 -- Input and provenance.** Obtain a Safari Technology Preview DMG (or a
  Safari.app from a macOS install the user owns) and record its SHA-256. Without
  this, no stage can run. Inspect its frameworks, XPC services and Mach-O load
  commands with `linosx --info` / `linosx-mount` in CI.
- **M1 -- Static dependency census.** Enumerate every dylib, XPC service and
  private framework the app loads; classify each as bundled, modeled, or
  missing. Publish the list. Expect this alone to be very large.
- **M2 -- Launcher shell to a window.** Get the Safari shell process to map a
  real owned window with no renderer, using existing AppKit paths. No web
  content claim.
- **M3 -- Helper process spawn.** Extend the XPC/Mach-service broker to launch a
  bundled XPC service as a guest child with its own bootstrap namespace. Prove
  it with a synthetic fixture before touching Safari.
- **M4 -- Renderer handshake and local HTML.** WebContent answers the initial
  XPC handshake and renders a `data:`/file URL into the guest window. This is the
  Safari equivalent of the existing Firefox positive gate
  (`tests/firefox_gui.py`) and must be equally strict.
- **M5 -- JIT.** Only after a measured need, design a bounded executable-memory
  policy with W^X transitions, page ownership and cleanup, plus positive and
  negative guest contracts. Do not silently enable RX.
- **M6 -- Navigation, input, resize, clipboard.** The same interaction gates the
  X11 fixture suite already applies.

## M0 census of the user's Safari Technology Preview media (2026-12-23)

Input: `~/Downloads/SafariTechnologyPreview.dmg`
SHA-256 `05753d5f23bacf2d81dfb9383907f99422b4672f17ee8e0a1345eb2e5188d452`,
225,043,968 bytes. This hash is of the file the user supplied; it is not an
Apple-published digest.

Measured by streaming the image with `7z`, `bsdtar`/`gzip`/`cpio` and a
read-only Mach-O header census. Nothing was extracted to permanent storage and
nothing was launched.

- The DMG is **APFS** (`Safari Technology Preview.apfs`) and holds a single
  **`Safari Technology Preview.pkg`**. LinOSX's DMG reader handles HFS images and
  no package installer, so this media cannot be staged by `linosx-mount` today.
- The pkg's Payload is gzip-compressed cpio (odc format), 622,363,989 bytes
  uncompressed, containing `Safari Technology Preview.app` (1,197 entries).
- The app **bundles its own WebKit.framework, JavaScriptCore.framework,
  WebInspectorUI.framework and the Safari* frameworks**, including
  `com.apple.WebKit.GPU`, `.Networking`, `.WebContent.*` XPC services and the
  WebKit sandbox profiles. That is more self-contained than retail Safari.
- Main executable and WebKit/JSC are **universal x86_64 + arm64(e)**, so an
  Intel slice exists. The main executable is tiny and depends on the system
  `Safari.framework` plus `libSystem.B.dylib`.
- WebKit.framework alone links roughly seventy system libraries and
  frameworks, including `Metal`, `SwiftUI`, `CoreML`, `NaturalLanguage`,
  `NetworkExtension`, `AuthKit`, `RunningBoardServices`, `CryptoTokenKit`,
  `UniformTypeIdentifiers`, `QuartzCore`, many Swift runtime dylibs, and
  `libwebrtc.dylib` from the bundle. JavaScriptCore additionally needs
  `BrowserEngineCore` and `libicucore`.
- These are dependencies of the engine, before any helper process runs. Every
  one must be modeled, bundled, or deliberately stubbed with measured
  consequences; none of that exists yet.

Implication: the realistic first CI milestone is to cache the extracted
`.app` (not the DMG) as a workflow artifact, run `linosx --info` on it, then a
single launch attempt whose report identifies the first missing dependency.
That is evidence, not a Safari pass.

## Measured launch chain (2026-12-23)

Each line is a real stop from a CI probe of the staged app, followed by a
general loader fix; none of these is a Safari pass.

| Stop | Fix |
| --- | --- |
| `Unimplemented load command 0x1e` (`LC_SEGMENT_SPLIT_INFO`) | tolerate split info, code-sign DRs and linker optimization hints |
| `Unimplemented load command 0x14` (`LC_SUB_CLIENT`) | tolerate umbrella/prebinding metadata commands |
| `Unsupported segment layout` (JavaScriptCore) | accept `__DATA_DIRTY` like `__DATA` |
| `Non-bundle re-export not implemented` (libobjc re-exporting libc++ `std::__1::ignore`) | defer non-module re-exports to the ABI binding path |
| `Too many external imports` | bounded deferred-import table raised 4096 to 8192 |
| `_SafariMain` returned 0 without a window | honor `LC_DYLD_ENVIRONMENT` framework/library paths inside the bundle |
| macOS-compatibility alert instead of a window | `LINOSX_GUEST_VERSION` declared-version override (26.4 for this probe only) |
| `Invalid C string pointer 0x0` in `_strtoul` | pending: `+[NSBundle bundleWithIdentifier:]`, `-[NSProcessInfo arguments]` and `_os_signpost_enabled` are not modeled |

The version override is a declaration, not support: LinOSX still implements a
10.15-era ABI, and the report records the app's own `LSMinimumSystemVersion`.
Nothing is claimed to work merely because the alert is bypassed.

The launch now loads the bundled Safari, SafariShared and JavaScriptCore
frameworks. The window, renderer and JIT gates remain far away.

A full Intel-slice scan of the 53 Mach-O files in the app shows 245 unique
direct dependencies: 223 external system libraries/frameworks, 18 satisfied by
frameworks bundled in the app, and 2 `@loader_path` dylibs. It also completes
the load-command picture: every command
they use is now either modeled or explicitly tolerated (the remaining frequent
ones are `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`,
`LC_DYLD_INFO_ONLY`, `LC_DYLD_EXPORTS_TRIE`, `LC_DYLD_CHAINED_FIXUPS`,
`LC_DYLD_ENVIRONMENT`, `LC_RPATH`, `LC_MAIN` and the metadata commands). The one
nonstandard segment was `__DATA_DIRTY`.

## Nearer milestones that share the same machinery

The documented big-app stops are the practical stepping stones toward any
browser:

- Firefox browser gate (`tests/firefox_gui.py`): mapped window, renderer IPC,
  rendered and navigable local HTML.
- Drawpile: null-adjacent write in `QBasicMutex::unlockInternal` after
  `pthread_create` -- real bounded thread interleaving.
- Audacity: null read in libc++ `__put_character_sequence` -- correct bounded
  stream/locale path (`src/libsystem/cxx_locale.py`).
- HandBrake: cumulative dispatch budget exhausted during startup.

Finishing these strengthens exactly the subsystems Safari would need.

## Current status (2026-12-24, `safari-loadcmd`)

Safari probe (`safari-probe.yml`) now reaches real STP startup (os_log: History, StartPage, Automation/WebDriver) but **no mapped/rendered window**.

Phase plan: see `SAFARI-PHASES.md` (20 phases). Phase 1 harness is active; phases 2-5 partially advanced; phases 6+ blocked by WebKit process/XPC/launchd, JIT/WX, and window-server/AppKit gaps.

### Measured stop table (running)

| Probe (run) | Result | Measured stop | Notes |
| --- | --- | --- | --- |
| 51346807412 | success | `Native guest read fault at 0x2f0` (`%gs:0x2f0`) | JSC fastMalloc; fixed by GS/TLS round-trip |
| 51358553621 | success | `cannot use 'cocoa.Class' as a dict key` | Python-side objc hash bug; fixed |
| 51360715329 | success | `Native guest write fault at 0x0` in WebKit | `class_createInstance` returned 0; fixed |
| 51367163778 | success | bad indirect target `0x7700000002` in WebKit dealloc | invalid vptr; guarded |
| 51375733165 | success | `Unmodeled Objective-C receiver 0x40001beb0 isa=0x40001be90` | untracked heap object; recovered/fallback |
| 51513319798 | success | `Native guest read fault at 0x10` in `___WBSEnsureSecureDefaults_block_invoke.6` | nil keybag manager + nil block capture |
| 51517270434 | success | `Module` object has no attribute `base` | probe workaround bug; fixed |
| 51517711885 | success | `strlen(NULL)` from deferred `_dyld_image_path_containing_address` | binding name fix needed |
| 51518593177 | success | `nil NSArray element` | tolerated nil elements |
| 51519100542 | success | `Native guest signal 4` in `SocialLayerLibrary.cold.1` | SoftLinking `_sl_dlopen` returned 0 |
| 51519407046 | success | `Native guest signal 4` in `___getSLAttributionViewClass_block_invoke.cold.1` | missing SLAttributionView class |
| 51564321139 (`e82086e`) | success | `LINOSX-DBG exnull ... begin=0x0 end=0x80800` recovered; new stop: `Not permitted in startup profile: <unknown guest breakpoint>` (int3;ud2) at `WebKit 0x2304b09d1` (`NetworkLibrary(bool)` soft-link: `/System/Library/Frameworks/Network.framework/Network` missing, block returns trap) | exchange-null corrupted `Vector<String>` destruct loop escaped; now blocked on required Network.framework soft-link |
| 51566119224 (`9a462cb`) | success | soft-trap unwind fired (`ip=0x2304b09d1 ret=0x500000000 count=1`); new stop `Unsupported dlsym scope` for `dlsym(NULL, "nw_parameters_create_webtransport_http")` after failed Network.framework dlopen | soft-link trap escaped; null-handle dlsym needed |
| 51566636090 (`b95f735`) | success | dlsym(NULL) returned NULL; new stop `Guest stopped at 0x380090b0000: Native guest execute fault` (`_sandbox_check`, libSystem) | missing sandbox_check stub |
| 51567380078 (`bdd613b`) | success | sandbox_check fixed; 2 more soft-link traps unwound (`TCCLibrary` at `0x4df7ab`, `initTCCTCCAccessPreflight` at `0x4df9ff`); new stop `execute fault at 0x0` from `checkUsageDescriptionStringForType` calling NULL `softLinkTCCTCCAccessPreflightE` | missing soft-link function pointer after unwound TCC trap |
| 51568096124 (`66799f9`) | success | null-call recovery fired (TCCAccessPreflight->0, ret 0x2309c0039); 5 more softtrap unwinds; WebKit log `WebProcessCache::updateCapacity...`; new stop `WebCore 0x23c8492b5` write fault at 0x0 in `PAL::registerNotifyCallback` | `malloc_type_malloc` returned NULL (unimplemented) |
| 51569049499 (`94fcaab`) | success | malloc_type_* fixed; advanced to WebProcess prewarm/`WebProcessProxy::constructor` logs; new stop execute fault `_xpc_connection_create` (libSystem stub missing) | Phase 6 boundary: WebKit process-model XPC connection creation |
| 51570486164 / 51570999373 (`9e59f5c`/`bf4814f`) | success | after fake xpc_connection_create, next missing symbols `_xpc_connection_set_oneshot_instance` then `_xpc_connection_set_bootstrap` | Phase 6 confirmed: WebProcessProxy XPC bootstrap chain (multiprocess/launchd boundary) |
| 51577642101 (`8ee64f7`) | success | `xpc_connection_create("com.apple.WebKit.WebContent")` observed; next missing `_xpc_dictionary_set_mach_send` | Phase 6 service name confirmed |
| 51587255676 (`e2500b1`) | success | xpc_sync owned XPC; resolved WebContent XPC exe and launched it (`pid=1478`) as separate linosx process; parent still loops at CF `0x221a383a0` (no XPC transport) | Option 2 steps (1)(2) evidenced; (3) transport still missing |
| 51591146548 (`80d6596`) | success | transport skeleton active: socketpair created, bootstrap fd/env passed, WebContent helper launched (`pid=1468 transport=True`), child bootstrap listener started; parent still loops at CF `0x221a383a0` | Option 2 (3) plumbing started (~60% plumbing, protocol/handshake still missing) |
