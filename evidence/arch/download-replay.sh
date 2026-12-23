#!/usr/bin/env bash
# Verification of the exact delivered bytes, not another build or a developer tree.
set -euo pipefail
umask 077;t=$(mktemp -d /qa/archive100.XXXXXX);trap 'rm -rf -- "$t"' EXIT
id;uname -srmo;test -f /etc/arch-release
cd "$t";sha256sum /qa/YunX-0.10.0-arch-x86_64.tar.gz;tar -xzf /qa/YunX-0.10.0-arch-x86_64.tar.gz;cd YunX-0.10.0
sha256sum -c --status SHA256SUMS;echo "Exact download: $(wc -l < SHA256SUMS) packaged checksums matched."
sha256sum -c --status evidence/arch/source.sha256;(cd arch-x86_64 && sha256sum -c --status ../evidence/arch/install.sha256);echo 'Packaged sources and installed binaries/runtime match frozen Arch build.'
(cd /qa/general-inputs && sha256sum -c --status "$t/YunX-0.10.0/evidence/arch/utility-inputs.sha256"); ./linosx --version
export LINOSX_BIN=$PWD/arch-x86_64/bin LINOSX_WORK="$t/work" LINOSX_OUT=/qa/proofs/linosx-100-replay LINOSX_SURFACE="$PWD/tests/fixtures/Surface.app" LINOSX_VALIDATE_VK=1 LINOSX_EXTRA_GUI=1 LINOSX_BLOCKER_GATE=1 LINOSX_UTILITY_A=/qa/general-inputs/Bean.app LINOSX_UTILITY_B=/qa/general-inputs/Hex-Fiend.dmg LINOSX_UTILITY_C=/qa/general-inputs-040/Sloth.app LINOSX_UTILITY_D=/qa/general-inputs-040/Clipy.dmg LINOSX_UTILITY_E=/qa/heavy-050/HandBrake-1.8.2.dmg LINOSX_UTILITY_F=/qa/heavy-050/Drawpile-2.2.2-Qt5-x86_64.dmg LINOSX_FIREFOX=/qa/Firefox-161.0.dmg
check_new_inputs() { (cd /qa/general-inputs-040 && { find Sloth.zip Sloth.app Clipy.dmg -type f ! -name '*.pyc' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum;find Sloth.app -type l -printf 'LINK %p -> %l\n'|LC_ALL=C sort; })|cmp - "$t/YunX-0.10.0/evidence/arch/new-inputs.txt"; }
(cd /qa/heavy-050 && sha256sum -c --status "$t/YunX-0.10.0/evidence/arch/heavy-inputs.sha256");check_new_inputs
mkdir "$LINOSX_OUT" "$t/drivers";export LINOSX_CTEST_PROOFS=$LINOSX_OUT
# The CTest driver's host-side RPC client imports from BINDIR/runtime. Point it
# to the installed bytes outside the archive tree, leaving the download intact.
ln -s "$LINOSX_BIN"/* "$t/drivers/";ln -s "$PWD/arch-x86_64/share/linosx/runtime" "$t/drivers/runtime"
ln -s "$PWD/arch-x86_64/lib/linosx/"*.so "$t/drivers/"
for mode in media links kernel fat services bridge general heavy guards metal;do python3 -IB tests/conformance.py "$t/drivers" "$mode";echo "Exact download: guest-$mode passed.";done
export LINOSX_BIN=$PWD;set +e;bash tests/x11-session.sh;rc=$?;set -e
for name in missing_symbols.log runtime.log write_faults.jsonl;do test ! -f "$LINOSX_WORK/run/linosx/$name" || cp "$LINOSX_WORK/run/linosx/$name" "$LINOSX_OUT/";done
(cd /qa/heavy-050 && sha256sum -c --status "$t/YunX-0.10.0/evidence/arch/heavy-inputs.sha256");check_new_inputs;sha256sum -c --status SHA256SUMS;(cd /qa/general-inputs && sha256sum -c --status "$t/YunX-0.10.0/evidence/arch/utility-inputs.sha256");echo "Final packaged checksum and publisher-utility checks matched; X11 suite exit $rc";exit "$rc"
