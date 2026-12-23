#!/usr/bin/env bash
# Only run this harness in a disposable desktop environment; never targets an existing display.
set -euo pipefail
: "${LINOSX_WORK:?choose a private empty directory on disk}";: "${LINOSX_OUT:?choose new evidence directory}"
export HOME="$LINOSX_WORK/home" XDG_RUNTIME_DIR="$LINOSX_WORK/run" DISPLAY=:93 XAUTHORITY="$LINOSX_WORK/auth";mkdir -m700 -p "$HOME" "$XDG_RUNTIME_DIR" "$LINOSX_OUT";unset XDG_DATA_HOME
export LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
umask 077;: > "$XAUTHORITY";xauth add "$DISPLAY" . "$(python3 -c 'import secrets;print(secrets.token_hex(16))')"
if test -e /tmp/.X11-unix/X93;then echo 'Refusing to use an existing display' >&2;exit 1;fi
Xvfb "$DISPLAY" -auth "$XAUTHORITY" -nolisten tcp -noreset -screen 0 1024x768x24 >"$LINOSX_WORK/x.log" 2>&1 & xv=$!;wm=;broker=;trap 'test -z "$broker" || kill "$broker" 2>/dev/null || :; test -z "$wm" || kill "$wm" 2>/dev/null || :; kill "$xv" 2>/dev/null || :' EXIT
for i in {1..100};do xprop -root >/dev/null 2>&1 && break;sleep .04;done
openbox >"$LINOSX_WORK/wm.log" 2>&1 & wm=$!;for i in {1..100};do xprop -root _NET_SUPPORTING_WM_CHECK|grep -q 'window id' && break;sleep .04;done
xprop -root _NET_SUPPORTING_WM_CHECK|grep 'window id'
"$LINOSX_BIN/linosxd" >"$LINOSX_OUT/broker.log" 2>&1 & broker=$!
python3 -uIB tests/tier1.py "$LINOSX_BIN/linosx" "$LINOSX_OUT" "$LINOSX_WORK/input"
if test -n "${LINOSX_SURFACE:-}";then python3 -uIB tests/session_ipc.py "$LINOSX_SURFACE" "$LINOSX_OUT" "$LINOSX_BIN/linosx";fi
if test -n "${LINOSX_EXTRA_GUI:-}";then
    if [[ ${LINOSX_VALIDATE_VK:-0} == 1 ]];then
        VK_INSTANCE_LAYERS=VK_LAYER_KHRONOS_validation VK_LAYER_VALIDATE_SYNC=1 LINOSX_EXPECT_PRESENT=vulkan python3 -uIB tests/heavy_x11.py 2>&1 | tee "$LINOSX_OUT/vulkan-validation.log"
        if grep -Ei 'VUID-|Validation Error|Validation Warning|SYNC-HAZARD' "$LINOSX_OUT/vulkan-validation.log";then echo 'Vulkan validation finding' >&2;exit 2;fi
    else LINOSX_EXPECT_PRESENT=vulkan python3 -uIB tests/heavy_x11.py;fi
    mkdir "$LINOSX_OUT/no-icd" "$LINOSX_OUT/cpu"
    VK_DRIVER_FILES=/nonexistent/linosx-no-driver.json VK_ICD_FILENAMES=/nonexistent/linosx-no-driver.json LINOSX_EXPECT_PRESENT=egl LINOSX_OUT="$LINOSX_OUT/no-icd" python3 -uIB tests/heavy_x11.py
    LINOSX_METAL_BACKEND=cpu LINOSX_EXPECT_PRESENT=cpu LINOSX_OUT="$LINOSX_OUT/cpu" python3 -uIB tests/heavy_x11.py
    python3 -uIB tests/paper_x11.py
    python3 -uIB tests/recovery_x11.py
    if test -n "${LINOSX_UTILITY_A:-}" && test -n "${LINOSX_UTILITY_B:-}";then
        utilities=("$LINOSX_UTILITY_A" "$LINOSX_UTILITY_B")
        [[ -z ${LINOSX_UTILITY_C:-} ]] || utilities+=("$LINOSX_UTILITY_C")
        [[ -z ${LINOSX_UTILITY_D:-} ]] || utilities+=("$LINOSX_UTILITY_D")
        [[ -z ${LINOSX_UTILITY_E:-} ]] || utilities+=("$LINOSX_UTILITY_E")
        [[ -z ${LINOSX_UTILITY_F:-} ]] || utilities+=("$LINOSX_UTILITY_F")
        python3 -uIB tests/utility_x11.py "${utilities[@]}"
    fi
fi
if test -n "${LINOSX_FIREFOX:-}";then
  echo "18f398ada9ba9faa5458dc01c2a68fc7df35517283be2e7a421a0867c5f47f83  $LINOSX_FIREFOX"|sha256sum -c -
  status=0;python3 -uIB tests/firefox_gui.py || status=$?
  if [[ ${LINOSX_BLOCKER_GATE:-0} == 1 ]];then
    python3 -IB tests/blocker_gate.py "$LINOSX_OUT"
    if [[ -n ${LINOSX_UTILITY_D:-} && -n ${LINOSX_UTILITY_E:-} && -n ${LINOSX_UTILITY_F:-} ]];then python3 -IB tests/growth_gate.py "$LINOSX_OUT";python3 -IB tests/abi_site_gate.py "$LINOSX_OUT";python3 -IB tests/progress_gate.py "$LINOSX_OUT";fi
  fi
  exit "$status"
fi
