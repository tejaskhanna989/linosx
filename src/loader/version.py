import os

VERSION = "0.1.1"
RELEASE_CHANNEL = "BETA"

# Declared guest ABI version. This is a compatibility declaration, not a
# claim that the corresponding macOS APIs exist. An application that refuses
# to start on an older declared version can be given a newer one with
# LINOSX_GUEST_VERSION, which is recorded as a declaration, never as support.
_DEFAULT = (10, 15, 7)
# macOS product major -> Darwin kernel major.
_DARWIN = {10: 19, 11: 20, 12: 21, 13: 22, 14: 23, 15: 24, 26: 25}


def _declared():
    raw = os.environ.get("LINOSX_GUEST_VERSION", "")
    try:
        parts = [int(x) for x in raw.split(".")]
    except ValueError:
        return _DEFAULT
    if not 1 <= len(parts) <= 3 or any(not 0 <= x < 100 for x in parts):
        return _DEFAULT
    v = tuple(parts + [0] * (3 - len(parts)))
    if v < _DEFAULT or v[0] not in _DARWIN:
        return _DEFAULT
    return v


GUEST_PRODUCT_VERSION = _declared()
GUEST_KERNEL = (
    b"19.6.0"
    if GUEST_PRODUCT_VERSION == _DEFAULT
    else ("%d.0.0" % _DARWIN[GUEST_PRODUCT_VERSION[0]]).encode()
)
