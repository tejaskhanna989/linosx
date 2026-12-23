#!/usr/bin/env bash
# Full ordered validation, in a fresh Xvfb/Openbox session. Run as your normal Arch user.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd);cd "$root"
if (( EUID == 0 ));then echo 'Run as an unprivileged user' >&2;exit 1;fi
umask 077;dest=${LINOSX_EVIDENCE_DIR:-$PWD/proofs/$(date +%Y%m%d-%H%M%S)};mkdir -p "$(dirname "$dest")";mkdir "$dest";dest=$(cd "$dest" && pwd)
# Keep HFS scratch and extracted app files on disk, not inside a small tmpfs.
export LINOSX_OUT="$dest" LINOSX_WORK=$(mktemp -d "$root/.linosx-test-XXXXXX") LINOSX_SURFACE="$root/tests/fixtures/Surface.app";trap 'rm -rf -- "$LINOSX_WORK"' EXIT
if [[ $# != 0 && $# != 1 && $# != 3 && $# != 5 && $# != 7 ]];then echo 'usage: scripts/verify.sh [Firefox-161.0.dmg [Bean.app Hex-Fiend.dmg [Sloth.app Clipy.dmg [HandBrake.dmg Drawpile.dmg]]]]' >&2;exit 64;fi
if (( $# ));then LINOSX_FIREFOX=$(realpath "$1");export LINOSX_FIREFOX;fi
if [[ $# -ge 3 ]];then LINOSX_UTILITY_A=$(realpath "$2");LINOSX_UTILITY_B=$(realpath "$3");export LINOSX_UTILITY_A LINOSX_UTILITY_B LINOSX_EXTRA_GUI=1 LINOSX_BLOCKER_GATE=1;fi
if [[ $# -ge 5 ]];then LINOSX_UTILITY_C=$(realpath "$4");LINOSX_UTILITY_D=$(realpath "$5");export LINOSX_UTILITY_C LINOSX_UTILITY_D;fi
if [[ $# == 7 ]];then LINOSX_UTILITY_E=$(realpath "$6");LINOSX_UTILITY_F=$(realpath "$7");export LINOSX_UTILITY_E LINOSX_UTILITY_F;fi
export LINOSX_CTEST_PROOFS="$dest"
(
  uname -srmo;id;cmake --version|head -1
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
  cmake --build build --parallel 1
  ctest --test-dir build --verbose --output-on-failure
  cmake --install build --prefix "$LINOSX_WORK/install"
  export LINOSX_BIN="$LINOSX_WORK/install/bin"
  rc=0;bash tests/x11-session.sh || rc=$?
  for f in missing_symbols.log runtime.log write_faults.jsonl;do [[ ! -f "$LINOSX_WORK/run/linosx/$f" ]] || cp "$LINOSX_WORK/run/linosx/$f" "$dest/";done;exit "$rc"
) 2>&1 | tee "$dest/verification.log"
