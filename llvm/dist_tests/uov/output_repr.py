#!/usr/bin/env python3
"""output_repr.py -- how a UOV output buffer's bytes map to elements, and
what "difference" means for each element.

UOV works over GF(2^8): every field element is one byte and the field
addition (hence the "difference" y1 - y2) is bitwise XOR. There is no prime
modulus, so -- unlike QR-UOV's q = 127 F_q -- every kind here differences by
XOR. What varies between outputs is only how the bytes are grouped, written
as comma-separated segments KIND:COUNT (COUNT is a number of elements, or
"*" for the rest of the buffer, only in the last segment):

    gf256  one GF(256) element per byte             difference y1 xor y2
    bytes  plain bytes (hash/PRG output, seeds,      difference y1 xor y2
           salt, sk/pk/signature strings)
    i32    little-endian int32 (solver indices)      difference y1 xor y2

(gf256 and bytes are byte-for-byte identical; both exist only so an
output-repr can document intent. The GF(16) parameter set would pack two
nibbles per byte, which is not needed for the GF(256) default base IR.)

Positions reported by the tests are element indices in this decoded list.

Default: "bytes:*" (one GF(256) element per byte, XOR difference) for every
function, since the whole default base IR is GF(256). An output that needs a
different grouping is named in uov.json:

    "some_func": {..., "output-repr": {"sig": "bytes:16,gf256:*"}}

("output-repr" may also be a single string for every output.)

CLI: output_repr.py <func> <out_buf>  -> prints the representation
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "setup"))
from distributions_unicorn import field_mod_for  # noqa: E402

# uov.json at the UOV repo root (<root>/llvm/dist_tests/uov/)
CONFIG = os.path.abspath(os.path.join(HERE, "..", "..", "..", "uov.json"))

KINDS = ("gf256", "bytes", "i32")
# GF(256) is a binary field: every kind differences by XOR, none by a prime
# modulus. Kept (empty) so early_stop_sweep_unicorn.py's `kind in MOD_Q_KINDS`
# label check stays valid and always prints "xor alpha".
MOD_Q_KINDS = ()


def resolve(func, out_buf, config=CONFIG):
    """The representation of output `out_buf` of `func`."""
    entry = {}
    if os.path.isfile(config):
        with open(config) as f:
            entry = json.load(f).get(func) or {}
    repr_ = entry.get("output-repr")
    if isinstance(repr_, dict):
        repr_ = repr_.get(out_buf)
    if repr_:
        parse(repr_)                    # validate
        return repr_
    # Whole base IR is GF(256): one field element per byte, XOR difference.
    return "bytes:*"


def parse(repr_):
    segments = []
    parts = [p.strip() for p in repr_.split(",") if p.strip()]
    for i, part in enumerate(parts):
        kind, _, count = part.partition(":")
        if kind not in KINDS:
            raise ValueError(f"unknown representation {kind!r} in {repr_!r}")
        if count == "*":
            if i != len(parts) - 1:
                raise ValueError(f"'*' only in the last segment: {repr_!r}")
            n = None
        else:
            n = int(count)
        segments.append((kind, n))
    if not segments:
        raise ValueError(f"empty representation {repr_!r}")
    return segments


def decode(repr_, raw):
    """(values, kinds): one entry per element of `raw` (a list of bytes).
    A segment the buffer is too short for is decoded as far as it goes."""
    raw = bytes(v & 0xFF for v in raw)
    values, kinds = [], []
    pos = 0                             # byte offset
    for kind, n in parse(repr_):
        width = {"gf256": 1, "bytes": 1, "i32": 4}[kind]
        k = 0
        while (n is None or k < n) and pos + width <= len(raw):
            chunk = raw[pos:pos + width]
            values.append(int.from_bytes(chunk, "little", signed=(kind == "i32")))
            kinds.append(kind)
            pos += width
            k += 1
    return values, kinds


def difference(kind, y1, y2):
    """alpha such that y1 = y2 + alpha in the element's own group. GF(256)
    addition is XOR, and solver indices differ bitwise, so every kind is XOR."""
    if kind == "i32":
        return (y1 ^ y2) & 0xFFFFFFFF
    return y1 ^ y2


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: output_repr.py <func> <out_buf>", file=sys.stderr)
        sys.exit(2)
    print(resolve(sys.argv[1], sys.argv[2]))
