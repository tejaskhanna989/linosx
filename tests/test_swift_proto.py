import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src/loader"))
from swift_proto import scan_macho

# empty / non-macho
r = scan_macho(b"")
assert r['protocol_conformances'] == []

# synthetic minimal 64-bit macho with no swift sections
# (just validate it doesn't crash)
fake = b"\xcf\xfa\xed\xfe" + b"\x00" * 28
r = scan_macho(fake)
assert isinstance(r.get('protocol_conformances', []), list)
print('ok')
