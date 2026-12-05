#!/usr/bin/env python3
"""distributions_unicorn.py (uov) -- input domains for the UOV
(reference, GF(256) parameter sets) Unicorn sweeps.

UOV's field is GF(2^8): every element is one byte and the field addition is
XOR (there is no prime modulus like QR-UOV's q = 127). So the sweep domain
is simply the full byte range:

  256  GF(256) elements, one per byte: the oil space O, the secret matrix
       S, the vinegar, the public maps, the GF(256) BLAS, the linear
       solver, the hash/PRG byte strings and the sk/pk/signature buffers.

(The GF(16) parameter set OV(16,160,64) would use 16 instead, one nibble
per element; the default base IR here is OV(256,119,45), so 256 is used.)

A handful of inputs can be structural rather than data (a permutation / a
pivot list a uniform fill would turn into out-of-range indices); such an
input is given a "distribution" by the witness (see DISTRIBUTIONS) and a
fixed scalar a realistic value (FIXED_SCALAR_INIT). Functions whose input
cannot be built from an argument fill are listed in UNSUPPORTED with the
reason.

CLI (used by the shell scripts):
    distributions_unicorn.py field-mod <func>     -> 256 (or 16)
    distributions_unicorn.py unsupported <func>   -> reason, exit 0; or exit 1
"""

import struct
import sys

# GF(256): element order (also the number of secret values to sweep). Binary
# field, so differences are XOR, not mod q -- see output_repr.difference().
UOV_Q = 256

# Oil variables / linear-system dimension of the default set OV(256,119,45).
UOV_m = 45

# default field_mod; kept under the name collect_dist_unicorn.py imports
UOV_FIELD_MOD = UOV_Q

# Per-function field modulus override (e.g. a GF(16) function in a mixed
# build). Empty for the all-GF(256) default base IR.
_FIELD_MOD_OVERRIDE = {}


def field_mod_for(func):
    if func in _FIELD_MOD_OVERRIDE:
        return _FIELD_MOD_OVERRIDE[func]
    return UOV_FIELD_MOD


# (function, parameter) -> distribution name, for structural inputs the
# linear solver passes as index/permutation arrays rather than field data.
# None configured for the current function set (the GF(256) BLAS / hash
# leaves all take plain byte buffers).
DISTRIBUTIONS = {}

# (function, fixed scalar) -> value, where the call-site constant the driver
# traced is not usable (e.g. a runtime rank). None configured yet.
FIXED_SCALAR_INIT = {}

# Functions the argument sweep cannot test (no sweepable input buffer).
UNSUPPORTED = {}


def random_fill(rng, field_mod, length):
    return [rng.randrange(field_mod) for _ in range(length)]


def _int32_words(words, length):
    data = b"".join(struct.pack("<i", w) for w in words)
    data = data[:length] + bytes(max(0, length - len(data)))
    return list(data)


def sample_for_distribution(dist_name, length, rng, field_mod):
    """Fill `length` bytes for a buffer with the given witness
    "distribution" (None: uniform in [0, field_mod))."""
    if dist_name == "perm":
        perm = list(range(UOV_m))
        rng.shuffle(perm)
        return _int32_words(perm, length)
    if dist_name == "pivots":
        return _int32_words(range(UOV_m), length)
    return random_fill(rng, field_mod, length)


def main(argv):
    if len(argv) != 3 or argv[1] not in ("field-mod", "unsupported"):
        print(__doc__.split("CLI (used by the shell scripts):")[1],
              file=sys.stderr)
        return 2
    func = argv[2]
    if argv[1] == "field-mod":
        print(field_mod_for(func))
        return 0
    if func in UNSUPPORTED:
        print(UNSUPPORTED[func])
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
