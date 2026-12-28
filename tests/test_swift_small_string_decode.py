# Regression: Swift small-string count is the low nibble of the discriminator
# byte (raw[15] & 0xF), not (b >> 48) & 0xF.
# Evidence (Icon Composer 27.3): "launch" bridged as Swift small string
# (a=0x68636e75616c, b=0xe600000000000000) decoded to empty string, causing
# NSSelectorFromString("") -> sel() Invalid selector.
import os, re

_here = os.path.dirname(os.path.abspath(__file__))
_src = os.path.join(_here, '..', 'src', 'loader', 'swift_objc.py')
src = open(_src).read()
m = re.search(r"(    def _decode_swift_string\(self, a, b\):.*?)(\n    def _encode_swift_small_string)", src, re.S)
assert m, 'method not found'
# Build a callable from the real source.
local = {}
exec('def _decode_swift_string(self, a, b):\n' + m.group(1).split('def _decode_swift_string(self, a, b):', 1)[1], {}, local)

class _C:
    def rd(self, ptr, n):
        return b'\x00' * n
class _O:
    c = _C()
    def string(self, t):
        return t
class _S:
    o = _O()
_s = _S()
_s._decode_swift_string = local['_decode_swift_string'].__get__(_s, _S)

# "launch" (6 chars) - the failing Icon Composer case
assert _s._decode_swift_string(0x000068636e75616c, 0xe600000000000000) == 'launch'
# 1-char
assert _s._decode_swift_string(0x0000000000000041, 0xe100000000000000) == 'A'
# empty
assert _s._decode_swift_string(0x0, 0xe000000000000000) == ''
# 15-char max: "0123456789:;<=>"
assert _s._decode_swift_string(0x3736353433323130, 0xef3e3d3c3b3a3938) == '0123456789:;<=>'
print('ok')
