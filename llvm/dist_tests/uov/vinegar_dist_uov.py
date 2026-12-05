#!/usr/bin/env python3
"""vinegar_dist_uov.py — secret-dependence *distribution* test on the UOV
signing vinegar, run in-process via Unicorn (dist_tests/common/machine.py)
against a pair of gated whole-program UOV ELFs (a correct build and a faulty
build). Same statistic as vinegar_dist_mayo.py / vinegar_dist_qruov.py; the one
difference is WHAT keys the vinegar and the field it lives in.

Why the swept variable is sk_seed (the SECRET), not an ephemeral nonce
----------------------------------------------------------------------
UOV signing is DETERMINISTIC in the secret seed. In ov_sign_core (src/ov.c):

    randombytes(salt, _SALT_BYTE);                 // per-signature salt
    hash_init/update(h, message, salt);            // H(M || salt ...
    hash_update(h, sk->sk_seed, LEN_SKSEED);       // ... || sk_seed ...
    for ctr = 0, 1, ...:
        vinegar = hash_final_digest(_V_BYTE,
                      H(M || salt || sk_seed || ctr));

so the vinegar V = H(M || salt || sk_seed || ctr) is keyed by the 32-byte
long-term secret seed sk->sk_seed (the MAYO/SNOVA model, NOT QR-UOV's ephemeral
seed_y). Any fault that stops sk_seed from entering this hash leaves V
attacker-recomputable from public data (M, salt), and V stops depending on the
secret -- the oil space then leaks exactly as a known vinegar would.

The per-signature `salt` would mask the sk_seed dependence, so the session
snapshots at the sign entry BEFORE `salt = randombytes(...)` runs: every trial
restores that snapshot, so the DRBG reproduces the SAME salt and only sk_seed
varies between trials.

Both an honest V and a secret-free V are UNIFORM over GF(256), so a frequency
test on the value histogram cannot tell them apart. What changes is the
*conditional* distribution V | sk_seed:

    correct : as sk_seed varies, V varies   -> each vinegar byte carries high
              entropy w.r.t. the secret sweep
    faulty  : as sk_seed varies, V is frozen -> ~0 bits of entropy

    leak_fraction = #collapsed / #live-in-correct
      == 1  -> FULL collapse  (vinegar wholly secret-independent)
      0<..<1-> PARTIAL collapse
      == 0  -> no collapse

The vinegar
-----------
V is _V_BYTE = 74 vinegar variables of GF(256), stored one field element per
byte (OV_Ip: n=119, m=45, v=n-m=74). Entropy is measured PER BYTE over an
alphabet of 256 (vs GF(16) nibbles in MAYO/SNOVA, GF(127) bytes in QR-UOV).

How the vinegar is captured
---------------------------
ov_sign_core(signature, sk, message, mlen) has sk as its 2nd argument (r1); we
record that pointer at the sign entry, snapshot, and overwrite sk->sk_seed (the
first LEN_SKSEED=32 bytes of the sk_t struct) per swept seed. The vinegar is
read at hash_final_digest(out, outlen, ctx) -- identified robustly as the call
whose outlen == _V_BYTE (74), unique among sign's digests (the H(M||salt)
digest y is _PUB_M_BYTE = 45 bytes). Its gated <...>__faulted clone is hooked
too when present (the occurrence-gated build may dispatch the call to it).

Usage
-----
    python3 dist_tests/uov/vinegar_dist_uov.py \\
      --correct-elf build/test_uov/pqov_uov_Ip_ref_ov_sign/full_uov_gated/gated_pqov_uov_Ip_ref_ov_sign.elf \\
      --faulty-elf  build/test_uov/.../full_uov_gated/gated_..._<fault>.elf \\
      --n-seeds 64
"""

import argparse
import collections
import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from dist_tests.common.machine import Machine, EmulationError  # noqa: E402

DEFAULT_ENTRY = "ov_sign_core"       # the signing core; sk is its 2nd arg (r1)
HASH = "pqov_uov_Ip_ref_hash_final_digest"   # vinegar = hash_final_digest(..., _V_BYTE)
SK_REG = "r1"                        # ov_sign_core's 2nd arg = const sk_t *sk
SEED_OFF = 0                         # sk->sk_seed is the FIRST field of sk_t
SEED_LEN = 32                        # LEN_SKSEED
OUTLEN_REG = "r1"                    # hash_final_digest(out=r0, outlen=r1, ctx=r2)
DEST_REG = "r0"                      # hash_final_digest's out buffer
VINEGAR_LEN = 74                     # _V_BYTE for OV_Ip; uniquely identifies the
                                     # vinegar digest (the y digest is 45 bytes)
ALPHABET = 256                       # GF(256): per-byte entropy up to log2(256)=8
RUN_TIMEOUT_US = 300_000_000         # the one-time boot runs the full keygen then
                                     # reaches sign; needs a generous wall-clock cap

# Entropy thresholds, as fractions of the max observable per-position entropy
# Hmax = min(log2(ALPHABET), log2(N)). A byte position is "live" above
# LIVE_FRAC*Hmax and "frozen" below FROZEN_FRAC*Hmax; the wide gap makes the
# verdict robust to finite-sample entropy bias.
LIVE_FRAC = 0.50
FROZEN_FRAC = 0.15


class VinegarSession:
    """Boots one gated UOV ELF to the ov_sign_core entry, snapshots there (before
    the per-signature salt is drawn, so it is reproduced identically each trial),
    and captures the per-call vinegar block for an arbitrary sk_seed by hooking
    hash_final_digest (and its gated __faulted clone) and reading the output of
    the call whose outlen is VINEGAR_LEN."""

    def __init__(self, elf_path, entry=DEFAULT_ENTRY, vinegar_len=VINEGAR_LEN):
        self.entry = entry
        self.vinegar_len = vinegar_len
        m = Machine.from_elf(elf_path)
        self.m = m
        self.elf_path = elf_path
        m.run_until("main")
        main_pc = m.reg("pc") | 1
        self.main_ret = m.reg("lr") & ~1

        addrs = {}
        for name in (entry, f"{entry}__faulted"):
            try:
                addrs[name] = m.addr_of(name)
            except KeyError:
                continue
        if entry not in addrs:
            raise EmulationError(f"{elf_path}: no symbol named {entry!r}")
        # hash_final_digest and its gated clone -- the occurrence-gated build may
        # dispatch the vinegar digest to the __faulted clone, so hook both.
        self.hash_addrs = []
        for name in (HASH, f"{HASH}__faulted"):
            try:
                self.hash_addrs.append(m.addr_of(name))
            except KeyError:
                continue
        if not self.hash_addrs:
            raise EmulationError(f"{elf_path}: no symbol named {HASH!r}")

        hit = {}

        def sign_hook(machine, address, size):
            if "sk" not in hit:
                hit["sk"] = machine.reg(SK_REG)              # const sk_t *sk
                hit["pc"] = address
                hit["ret"] = machine.reg("lr") & ~1
                machine.uc.emu_stop()

        handles = [m.hook_code(sign_hook, begin=a, end=a, precise=False)
                   for a in addrs.values()]
        try:
            m._emu_start(main_pc, self.main_ret, timeout=RUN_TIMEOUT_US)
        finally:
            for h in handles:
                m.unhook(h)
        if "sk" not in hit:
            raise EmulationError(f"{elf_path}: {entry} never reached from main")

        self.sk_ptr = hit["sk"]
        self.sign_pc = hit["pc"]
        self.sign_ret = hit["ret"]
        self.snap = m.snapshot()

    def vinegar(self, seed_bytes):
        """Return the vinegar block for a given SEED_LEN-byte sk_seed.

        Overwrite sk->sk_seed at the snapshot, run the sign body, and read the
        vinegar at the hash_final_digest call whose outlen == self.vinegar_len.
        """
        m = self.m
        m.restore(self.snap)
        m.write(self.sk_ptr + SEED_OFF, bytes(seed_bytes))
        cap = {}

        def sh(machine, address, size):
            # hash_final_digest(out=r0, outlen=r1, ctx=r2) -- the vinegar digest
            # is the one with outlen == VINEGAR_LEN (unique among sign's digests).
            if machine.reg(OUTLEN_REG) == self.vinegar_len and "dest" not in cap:
                cap["dest"] = machine.reg(DEST_REG)
                cap["len"] = machine.reg(OUTLEN_REG)
                cap["ret"] = machine.reg("lr") & ~1
                cap["entry"] = address
                machine.uc.emu_stop()

        hs = [m.hook_code(sh, begin=a, end=a, precise=False)
              for a in self.hash_addrs]
        try:
            m._emu_start(self.sign_pc | 1, self.sign_ret, timeout=RUN_TIMEOUT_US)
            if "dest" not in cap:
                raise EmulationError(
                    f"{self.elf_path}: vinegar hash_final_digest "
                    f"(outlen={self.vinegar_len}) not reached")
            # Run the hash_final_digest body to completion, then read its output.
            m._emu_start(cap["entry"] | 1, cap["ret"], timeout=RUN_TIMEOUT_US)
            return bytes(m.read(cap["dest"], cap["len"]))
        finally:
            for h in hs:
                m.unhook(h)


# --------------------------------------------------------------------------
# distribution statistics  (per BYTE, alphabet = GF(256))
# --------------------------------------------------------------------------

def _entropy_bits(values):
    if not values:
        return 0.0
    n = len(values)
    h = 0.0
    for cnt in collections.Counter(values).values():
        p = cnt / n
        h -= p * math.log2(p)
    return h


def _position_entropies(blocks):
    npos = len(blocks[0])
    return [_entropy_bits([b[p] for b in blocks]) for p in range(npos)]


def _hist_str(blocks):
    c = collections.Counter()
    for b in blocks:
        c.update(b)
    total = sum(c.values()) or 1
    top = sorted(c.items(), key=lambda kv: -kv[1])[:8]
    return " ".join(f"{v}:{100 * cnt / total:.0f}%" for v, cnt in sorted(top))


def _collision_rate(blocks):
    n = len(blocks)
    if n < 2:
        return 0.0
    pairs = n * (n - 1) // 2
    same = sum(c * (c - 1) // 2 for c in collections.Counter(blocks).values())
    return same / pairs


def collect(label, elf_path, seeds, entry=DEFAULT_ENTRY, vinegar_len=VINEGAR_LEN):
    sess = VinegarSession(elf_path, entry=entry, vinegar_len=vinegar_len)
    vs = [sess.vinegar(s) for s in seeds]
    ent = _position_entropies(vs)
    res = {
        "label": label.strip(), "elf": elf_path,
        "n_seeds": len(seeds), "block_len": len(vs[0]),
        "distinct": len(set(vs)),
        "collision_rate": _collision_rate(vs),
        "mean_pos_entropy": sum(ent) / len(ent),
        "pos_entropy": ent,
        "byte_hist": _hist_str(vs),
        "blocks_hex": [v.hex() for v in vs],
    }
    print(f"[i] {label}: {len(seeds)} seeds -> {res['distinct']} distinct block(s), "
          f"collision rate {res['collision_rate']:.3f}, "
          f"mean per-position entropy {res['mean_pos_entropy']:.2f} bits")
    print(f"[i] {label}: byte histogram (top values): {res['byte_hist']}")
    return res


def compare(res_c, res_f, n_seeds):
    hmax = min(math.log2(ALPHABET), math.log2(n_seeds)) if n_seeds > 1 else 0.0
    live_t = LIVE_FRAC * hmax
    frozen_t = FROZEN_FRAC * hmax

    hc, hf = res_c["pos_entropy"], res_f["pos_entropy"]
    live = [p for p in range(len(hc)) if hc[p] >= live_t]
    collapsed = [p for p in live if hf[p] <= frozen_t]
    leak_fraction = (len(collapsed) / len(live)) if live else 0.0
    return {
        "hmax_bits": hmax, "live_threshold": live_t, "frozen_threshold": frozen_t,
        "n_positions": len(hc), "n_live_in_correct": len(live),
        "n_collapsed": len(collapsed), "leak_fraction": leak_fraction,
        "collapsed_positions": collapsed,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--correct-elf", required=True)
    ap.add_argument("--faulty-elf", required=True)
    ap.add_argument("--func", default=DEFAULT_ENTRY,
                    help="fixed observation point: the signing entry symbol whose "
                         "vinegar is captured (default %(default)s). The faulty ELF's "
                         "injected fault may live anywhere in the call tree; this only "
                         "names where the sk pointer is read, and is the SAME for every "
                         "gated ELF pair.")
    ap.add_argument("--vinegar-len", type=int, default=VINEGAR_LEN,
                    help="byte length of the vinegar hash_final_digest output used "
                         "to identify it (default %(default)s = _V_BYTE for OV_Ip).")
    ap.add_argument("--n-seeds", type=int, default=64,
                    help="number of random sk_seed values swept (default 64).")
    ap.add_argument("--seed", type=int, default=1, help="RNG seed for the swept seeds.")
    ap.add_argument("--report", default=None)
    args = ap.parse_args()

    for lbl, p in (("correct", args.correct_elf), ("faulty", args.faulty_elf)):
        if not os.path.isfile(p):
            print(f"[!] {lbl} ELF not found: {p}", file=sys.stderr)
            sys.exit(1)
    if args.n_seeds < 2:
        print("[!] --n-seeds must be >= 2 for a distribution comparison", file=sys.stderr)
        sys.exit(1)

    rng = random.Random(args.seed)
    seeds = [bytes(rng.randrange(256) for _ in range(SEED_LEN)) for _ in range(args.n_seeds)]

    print("=" * 74)
    print("UOV vinegar secret-dependence DISTRIBUTION test (sk_seed sweep, correct vs faulty)")
    print("=" * 74)

    try:
        res_c = collect("correct", args.correct_elf, seeds, entry=args.func,
                        vinegar_len=args.vinegar_len)
        res_f = collect("faulty ", args.faulty_elf, seeds, entry=args.func,
                        vinegar_len=args.vinegar_len)
    except EmulationError as e:
        print(f"[!] emulation failed: {e}", file=sys.stderr)
        sys.exit(2)

    cmp = compare(res_c, res_f, args.n_seeds)

    print()
    print("=" * 74)
    print("Verdict")
    print("=" * 74)
    print(f"[i] max observable per-position entropy Hmax = {cmp['hmax_bits']:.2f} bits "
          f"(live > {cmp['live_threshold']:.2f}, frozen < {cmp['frozen_threshold']:.2f})")
    print(f"[i] correct: mean per-position entropy {res_c['mean_pos_entropy']:.2f} bits "
          f"({cmp['n_live_in_correct']}/{cmp['n_positions']} positions secret-dependent)")
    print(f"[i] faulty : mean per-position entropy {res_f['mean_pos_entropy']:.2f} bits")
    print(f"[i] leak: {cmp['n_collapsed']}/{cmp['n_live_in_correct']} secret-dependent "
          f"positions FROZEN in the faulty build (leak fraction {cmp['leak_fraction']:.2f})")

    lf = cmp["leak_fraction"]
    if lf >= 0.999:
        verdict = "full"
        print("[!] FULL COLLAPSE: every secret-dependent position of the vinegar is "
              "frozen in the faulty build -- sk_seed no longer enters the vinegar hash, "
              "so the vinegar is attacker-recomputable from public data (M, salt).")
        exit_code = 1
    elif lf > 0.0:
        verdict = "partial"
        print(f"[!] PARTIAL COLLAPSE: {cmp['n_collapsed']} of {cmp['n_live_in_correct']} "
              "secret-dependent vinegar positions are frozen in the faulty build. "
              f"Collapsed byte positions: {cmp['collapsed_positions']}")
        exit_code = 1
    else:
        verdict = "none"
        print("[i] NO COLLAPSE: the faulty build's vinegar depends on the secret seed "
              "as strongly as the correct build's.")
        exit_code = 0

    if args.report:
        with open(args.report, "w") as f:
            json.dump({"correct": res_c, "faulty": res_f,
                       "comparison": cmp, "verdict": verdict,
                       "collapse_detected": exit_code == 1}, f, indent=2)
        print(f"[i] report written to {args.report}")

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
