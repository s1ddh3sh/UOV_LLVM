#!/usr/bin/env python3
"""weak_system_compute_P3.py (uov) — generic equation-based "quadratic-to-linear
collapse" oracle, run in-process via Unicorn (dist_tests/common/machine.py),
against a pair of gated whole-program UOV ELFs. Adapted from the MAYO
compute_P3 probe; the only differences are the field (GF(256) instead of
GF(16), one field element per byte, no nibble slicing) and the probe target
(UOV's calculate_F2_P3 instead of MAYO's compute_P3).

Two independent things, decoupled
-----------------------------------
1. The PROBE function (--func): whichever function's inputs/output we actually
   hook and read. Fixed by what we want to check the algebraic degree of --
   here calculate_F2_P3, because P3 is the object whose quadratic-vs-affine
   dependence on the secret oil matrix O we care about.

2. The FAULT location: wherever inside that probe function's call tree a
   `<name>`/`<name>__faulted` gate pair lives -- it may be calculate_F2_P3
   itself, or a level deeper (batch_trimat_madd, batch_upper_matTr_x_mat, ...).
   The black-box test never hooks the fault-gated symbol; it only hooks the
   stable outer probe function and reads its P3 output, so the SAME --func /
   secret-arg / output-arg work for every fault site that changes what
   calculate_F2_P3 returns. A `<func>__faulted` twin is hooked too when it
   exists, but that is redundant with the fault's own effect on the output.

What the test checks
-----------------------
UOV keygen's calculate_F2_P3(S, P3, P1, P2, sk_O) computes (src/
ov_keypair_computation.c)

    S  := P1 * O + P2                  (linear in O)
    P3 := Upper( O^T * S )             (uses O again -> QUADRATIC in O)

so P3 is a genuine degree-2 function of the secret oil matrix O = sk_O (P1, P2
public). A fault that drops the O^T*(...) contribution -- wherever in the call
tree it happens -- turns P3 into an honestly AFFINE (degree <=1) function of O.
That is exactly the "UOV public key is no longer genuinely multivariate
quadratic in the oil variables" weakness: an attacker who can tell P3 depends
affinely rather than quadratically on O recovers O with linear algebra instead
of solving the OV/MQ problem.

How the test detects it, as a black box
------------------------------------------
UOV's P1/P2/P3 and O buffers are plain one-GF(256)-element-per-byte matrices,
so the test treats the SECRET argument (O) and the OUTPUT argument (P3) as raw
byte vectors of GF(256) elements -- no format decoding is needed.

Any GF(256)-linear F has the form F(X) = A*X. Restricting X to a set of O byte
positions (all other O bytes forced to 0 at the probe function's entry hook, so
F(0) = 0): (1) query the standard basis e_i (O[pos_i] = 1) to get C_i = F(e_i),
the columns of the candidate matrix A; (2) for random extra inputs X predict
F_pred(X) = sum_i x_i*C_i in GF(256); (3) query the real system at X and
compare. Any differing output byte proves F is not GF(256)-linear:

    healthy (quadratic in O) : bytes differ from the linear prediction
    collapsed (linear in O)  : all bytes match, A is a valid model

Not every function is a valid target for THIS test
------------------------------------------------------
Only functions genuinely quadratic in the swept secret make sense here.
calculate_F2_P3 (and anything that calls it, observed at the P3 output)
qualifies -- it is the one place in UOV keygen where O legitimately appears
quadratically. Plain linear building blocks (batch_trimat_madd,
gf256mat_prod, ...) are affine in their secret input already, so this test
would show residual 0 in BOTH builds for them (a true negative, not evidence
of anything).

Usage
-------
    python3 dist_tests/uov/weak_system_compute_P3.py \\
        --func pqov_uov_Ip_ref_calculate_F2_P3 \\
        --correct-elf build/test_uov/pqov_uov_Ip_ref_calculate_F2_P3/full_uov_gated/gated_pqov_uov_Ip_ref_calculate_F2_P3.elf \\
        --faulty-elf  build/test_uov/pqov_uov_Ip_ref_calculate_F2_P3/loopOrFuncSkip/full_uov_gated/gated_..._fnSkip_..._line0.elf
"""

import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from dist_tests.common.machine import Machine, EmulationError  # noqa: E402

_PROBE = "pqov_uov_Ip_ref_calculate_F2_P3"
DEFAULT_CORRECT_ELF = f"build/test_uov/{_PROBE}/full_uov_gated/gated_{_PROBE}.elf"
# The clean collapse is the fault that drops the INNER P1*O term (so S stays
# = P2 and P3 = Upper(O^T*P2), linear THROUGH THE ORIGIN in O). Skipping the
# outer batch_upper_matTr_x_mat instead leaves P3 an untouched constant
# (affine, not linear-through-origin), which this test correctly does NOT flag.
DEFAULT_FAULTY_ELF = (
    f"build/test_uov/{_PROBE}/loopOrFuncSkip/full_uov_gated/"
    f"gated_{_PROBE}_fnSkip_pqov_uov_Ip_ref_batch_trimat_madd_gf256_line4.elf"
)

# Convenience defaults, keyed by probe function name. Each entry describes that
# function's formal-parameter layout (0-based declaration order; every pointer
# parameter is one 32-bit word, so declaration index IS the AAPCS slot: r0-r3
# for slots 0-3, incoming-stack word sp + 4*(slot-4) beyond that):
#   secret_arg / secret_len : the pointer argument to perturb (one GF(256)
#       element per byte) and its buffer length in bytes.
#   output_arg / output_len : the pointer argument whose bytes are degree-tested
#       (one GF(256) element per byte) and its buffer length in bytes.
KNOWN_FUNCS = {
    # calculate_F2_P3(ptr S, ptr P3, ptr P1, ptr P2, ptr sk_O) for OV_Ip
    # (OV(256,119,45): _V=74, _O=45, _O_BYTE=45).
    _PROBE: {
        "secret_arg": 4,              # sk_O: the secret oil matrix O
        "secret_len": 74 * 45,        # _V * _O_BYTE = 3330 bytes
        "output_arg": 1,              # P3
        "output_len": 46575,          # _PK_P3_BYTE
    },
}

RUN_TIMEOUT_US = 300_000_000

# -- GF(256) = F2[x]/(x^8 + x^4 + x^3 + x + 1)  (0x11b, the AES field) --------

_GF256_RED = 0x1B      # reduction tail for x^8 = x^4 + x^3 + x + 1


def gf256_mul(a, b):
    a &= 0xFF
    b &= 0xFF
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= _GF256_RED
        b >>= 1
    return p & 0xFF


assert gf256_mul(1, 7) == 7 and gf256_mul(0, 9) == 0 and gf256_mul(0x53, 0xCA) == 0x01, (
    "gf256_mul sanity check failed"
)


def _read_arg_ptr(machine, arg_index):
    """AAPCS slot `arg_index` (0-based, across ALL declared params) at the
    exact PC of a not-yet-executed function entry: r0-r3 for slots 0-3, or
    the incoming stack for slot >= 4."""
    if arg_index < 4:
        return machine.reg(f"r{arg_index}")
    sp = machine.reg("sp")
    return machine.read_u32(sp + 4 * (arg_index - 4))


class ProbeSession:
    """A machine parked right at the entry of the target `func` call, with a
    snapshot taken there, so many trials (one per basis vector / random test)
    replay cheaply: restore the snapshot, patch the secret bytes, run only from
    the call's entry to its own return -- instead of rebooting the ELF and
    replaying the whole example_uov() round trip per trial."""

    def __init__(self, machine, snap, secret_ptr, output_ptr, entry_pc, ret_addr,
                 secret_len, output_len):
        self.machine = machine
        self.snap = snap
        self.secret_ptr = secret_ptr
        self.output_ptr = output_ptr
        self.entry_pc = entry_pc
        self.ret_addr = ret_addr
        self.secret_len = secret_len
        self.output_len = output_len

    def query(self, values):
        """values: {pos: gf256 value}; every other secret byte is forced to 0,
        so the probe sees exactly X (F(0) = 0). Returns the output bytes."""
        m = self.machine
        m.restore(self.snap)

        new_secret = [0] * self.secret_len
        for pos, value in values.items():
            if not (0 <= pos < self.secret_len):
                raise ValueError(f"override pos {pos} out of range (secret_len={self.secret_len})")
            new_secret[pos] = value & 0xFF
        m.write(self.secret_ptr, bytes(new_secret))

        m._emu_start(self.entry_pc | 1, self.ret_addr, timeout=RUN_TIMEOUT_US)
        return list(m.read(self.output_ptr, self.output_len))


def open_probe_session(elf_path, func, secret_arg, secret_len, output_arg, output_len, call_index):
    """Boot elf_path to main(), hook every call to `func` (and, if present in
    this ELF, `func`__faulted), run the example_uov() round trip only up through
    the call_index'th such call's entry, snapshot there, and return a
    ProbeSession ready for repeated cheap trials against that one call."""
    m = Machine.from_elf(elf_path)
    m.run_until("main")
    main_entry_pc = m.reg("pc") | 1
    return_addr = m.reg("lr") & ~1

    addrs = {}
    for name in (func, f"{func}__faulted"):
        try:
            addrs[name] = m.addr_of(name)
        except KeyError:
            continue
    if func not in addrs:
        raise EmulationError(f"{elf_path}: no symbol named {func!r}")

    count = 0
    hit = {}

    def entry_hook(machine, address, size):
        nonlocal count
        count += 1
        if count == call_index:
            hit["secret_ptr"] = _read_arg_ptr(machine, secret_arg)
            hit["output_ptr"] = _read_arg_ptr(machine, output_arg)
            hit["ret_addr"] = machine.reg("lr") & ~1
            hit["pc"] = address
            machine.uc.emu_stop()

    entry_handles = [
        m.hook_code(entry_hook, begin=addr, end=addr, precise=False) for addr in addrs.values()
    ]
    try:
        m._emu_start(main_entry_pc, return_addr, timeout=RUN_TIMEOUT_US)
    finally:
        for h in entry_handles:
            m.unhook(h)

    if "pc" not in hit:
        raise EmulationError(
            f"{elf_path}: {func} call_index {call_index} never reached (only {count} call(s) seen)"
        )

    snap = m.snapshot()
    return ProbeSession(
        m, snap, hit["secret_ptr"], hit["output_ptr"], hit["pc"], hit["ret_addr"],
        secret_len, output_len,
    )


def _elems(byte_list):
    """One GF(256) element per byte -- the identity, kept as a named hook so the
    degree logic reads the same as the GF(16) original (which split nibbles)."""
    return list(byte_list)


def quick_nonlinearity(session, positions, n_checks, rng):
    """Cheap randomized GF(256)-linearity pre-check (BLR-style): for random X, Y
    over `positions` and a random scalar c != 0, 1, compare
        F(X ^ Y)  against  F(X) ^ F(Y)     (additivity)
        F(c*X)    against  c * F(X)        (GF(256) homogeneity)
    Any exactly GF(256)-linear F passes every check with 0 mismatches, so a
    nonzero count proves non-linearity with 4 queries per check. Returns the
    largest number of mismatching output bytes seen in any single check."""
    worst = 0
    for _ in range(n_checks):
        x = {p: rng.randrange(0, 256) for p in positions}
        y = {p: rng.randrange(0, 256) for p in positions}
        c = rng.randrange(2, 256)
        fx = _elems(session.query(x))
        fy = _elems(session.query(y))
        fxy = _elems(session.query({p: x[p] ^ y[p] for p in positions}))
        fcx = _elems(session.query({p: gf256_mul(c, x[p]) for p in positions}))
        add_m = sum(1 for a, b, s in zip(fx, fy, fxy) if (a ^ b) != s)
        hom_m = sum(1 for a, s in zip(fx, fcx) if gf256_mul(c, a) != s)
        worst = max(worst, add_m, hom_m)
        if worst:
            break
    return worst


def linearity_probe(elf_path, func, secret_arg, secret_len, output_arg, output_len,
                    call_index, positions, n_tests, seed, label,
                    quick_checks=0, quick_decides_at=None):
    """GF(256)-linearity test via the standard basis.

    Any GF(256)-linear F has the form F(X) = A*X. Restricting X to the
    coordinates in `positions` (all others held at 0):
      1. query F(e_i) = C_i for each basis vector e_i (secret[pos_i] = 1);
      2. for random X = (x_1..x_n), predict F_pred(X) = sum_i x_i * C_i;
      3. query the black box at X and compare. Any differing output byte proves
         F is not GF(256)-linear.
    Returns the number of mismatching bytes summed over all test inputs.

    One ProbeSession (one boot + one run up to the target call) is reused for
    all len(positions) + n_tests trials.

    With quick_checks > 0, quick_nonlinearity() runs first; if it already finds
    >= quick_decides_at mismatching bytes, F is provably non-linear and that
    count is returned without the full basis sweep."""
    session = open_probe_session(elf_path, func, secret_arg, secret_len,
                                  output_arg, output_len, call_index)

    if quick_checks > 0 and quick_decides_at is not None:
        q = quick_nonlinearity(session, positions, quick_checks, random.Random(seed ^ 0x5EED))
        n_out = session.output_len
        print(f"[i] {label}: quick pre-check ({quick_checks} randomized additivity/homogeneity "
              f"check(s)) -> {q}/{n_out} bytes break linearity")
        if q >= quick_decides_at:
            print(f"[i] {label}: provably non-linear (>= {quick_decides_at}); full basis sweep skipped")
            return {"n_bytes": n_out, "n_tests": 0, "failing_tests": 0,
                    "nonzero_residual": q, "method": "quick"}

    rng = random.Random(seed)
    cols = {}
    for pos in positions:
        cols[pos] = _elems(session.query({pos: 1}))
    n = len(cols[positions[0]])

    nonzero = 0
    failing_tests = 0
    for t in range(n_tests):
        x = {pos: rng.randrange(1, 256) for pos in positions}
        actual = _elems(session.query(x))
        predicted = [0] * n
        for pos, xi in x.items():
            c = cols[pos]
            for i in range(n):
                predicted[i] ^= gf256_mul(xi, c[i])
        mism = sum(1 for i in range(n) if predicted[i] != actual[i])
        nonzero += mism
        failing_tests += mism != 0
        print(f"[i] {label}: test {t + 1}/{n_tests} X={x} -> {mism}/{n} bytes differ from sum x_i*C_i")

    print(
        f"[i] {label}: linearity probe over {len(positions)} basis vectors, {n_tests} tests, "
        f"{n} output bytes -> {nonzero} mismatching bytes, {failing_tests}/{n_tests} tests failed"
    )
    return {"n_bytes": n, "n_tests": n_tests,
            "failing_tests": failing_tests, "nonzero_residual": nonzero, "method": "basis"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--func", default=_PROBE,
                     help="probe function name: whose secret-argument input and "
                          "output are hooked/checked. Independent of where the "
                          "actual <name>__faulted fault gate lives in the call tree.")
    ap.add_argument("--correct-elf", default=DEFAULT_CORRECT_ELF)
    ap.add_argument("--faulty-elf", default=DEFAULT_FAULTY_ELF)
    ap.add_argument("--secret-arg", type=int, default=None,
                     help="0-based declaration-order index of the secret pointer "
                          "argument (default: looked up in KNOWN_FUNCS for --func).")
    ap.add_argument("--secret-len", type=int, default=None,
                     help="secret buffer length in bytes (one GF(256) element/byte).")
    ap.add_argument("--output-arg", type=int, default=None,
                     help="0-based declaration-order index of the output pointer "
                          "argument to degree-test.")
    ap.add_argument("--output-len", type=int, default=None,
                     help="output buffer length in bytes.")
    ap.add_argument("--call-index", type=int, default=1,
                     help="1-based call index of --func the probe targets.")
    ap.add_argument("--positions", default="0,1",
                     help="secret[] byte positions forming the basis e_i "
                          "(comma-separated, ranges like 0-7 allowed, or 'all' "
                          "for the full n=secret_len basis).")
    ap.add_argument("--n-tests", type=int, default=4,
                     help="number of random extra inputs X compared against the "
                          "prediction sum x_i*C_i.")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument(
        "--min-nonzero", type=int, default=1,
        help="minimum absolute nonzero-residual count for a 'correct' probe to "
             "count as genuinely quadratic in the secret. Sweeping a single "
             "coordinate only exposes ITS OWN diagonal self-product term "
             "(confined to a small slice of the output), so the healthy count "
             "is naturally small -- what matters is that it is clearly nonzero.",
    )
    ap.add_argument(
        "--max-nonzero-faulty", type=int, default=0,
        help="maximum absolute nonzero-residual count still counted as "
             "'collapsed' for the faulty probe (0 is the clean expectation; a "
             "small allowance guards against incidental coincidences).",
    )
    ap.add_argument(
        "--quick-checks", type=int, default=4,
        help="randomized additivity/homogeneity checks run before the full "
             "basis sweep (4 queries each). A check that breaks linearity "
             "decides the probe at once. An exactly linear F always passes, so "
             "a real collapse still gets the full sweep. 0 = always full sweep.",
    )
    ap.add_argument("--report", default=None)
    args = ap.parse_args()

    defaults = KNOWN_FUNCS.get(args.func, {})
    secret_arg = args.secret_arg if args.secret_arg is not None else defaults.get("secret_arg")
    secret_len = args.secret_len if args.secret_len is not None else defaults.get("secret_len")
    output_arg = args.output_arg if args.output_arg is not None else defaults.get("output_arg")
    output_len = args.output_len if args.output_len is not None else defaults.get("output_len")

    missing = [
        n for n, v in (
            ("--secret-arg", secret_arg), ("--secret-len", secret_len),
            ("--output-arg", output_arg), ("--output-len", output_len),
        ) if v is None
    ]
    if missing:
        print(
            f"[!] --func {args.func!r} has no built-in defaults; "
            f"missing required argument(s): {', '.join(missing)}",
            file=sys.stderr,
        )
        sys.exit(1)

    for label, path in (("correct ELF", args.correct_elf), ("faulty ELF", args.faulty_elf)):
        if not os.path.isfile(path):
            print(f"[!] {label} not found: {path}", file=sys.stderr)
            sys.exit(1)

    if args.positions.strip() == "all":
        positions = list(range(secret_len))
    else:
        positions = []
        for tok in args.positions.split(","):
            tok = tok.strip()
            if not tok:
                continue
            lo, _, hi = tok.partition("-")
            positions.extend(range(int(lo), int(hi or lo) + 1))

    print("=" * 70)
    print(f"{args.func} degree-collapse probe: is the output still nonlinear in the secret?")
    print("=" * 70)

    results = {"correct": [], "faulty": []}
    try:
        results["correct"].append(
            linearity_probe(args.correct_elf, args.func, secret_arg, secret_len,
                            output_arg, output_len, args.call_index, positions,
                            args.n_tests, args.seed, "correct",
                            args.quick_checks, args.min_nonzero)
        )
        results["faulty"].append(
            linearity_probe(args.faulty_elf, args.func, secret_arg, secret_len,
                            output_arg, output_len, args.call_index, positions,
                            args.n_tests, args.seed, "faulty ",
                            args.quick_checks, args.max_nonzero_faulty + 1)
        )
    except EmulationError as e:
        print(f"[!] emulation failed: {e}", file=sys.stderr)
        sys.exit(2)

    print()
    print("=" * 70)
    print("Verdict")
    print("=" * 70)

    correct_healthy = all(
        r["nonzero_residual"] >= args.min_nonzero for r in results["correct"]
    )
    faulty_collapsed = all(
        r["nonzero_residual"] <= args.max_nonzero_faulty for r in results["faulty"]
    )
    weak_system_detected = correct_healthy and faulty_collapsed

    if weak_system_detected:
        print(
            f"[!] WEAK SYSTEM DETECTED: over the probed secret coordinates "
            f"({positions}), {args.func}'s output is a GF(256)-nonlinear "
            f"function of the secret in the correct binary but is exactly "
            f"GF(256)-linear (F(X)=AX) in the faulty binary."
        )
        exit_code = 1
    else:
        print("[i] no quadratic-to-linear collapse detected with these parameters.")
        exit_code = 0

    if args.report:
        with open(args.report, "w") as f:
            json.dump(
                {
                    "func": args.func,
                    "correct_elf": args.correct_elf,
                    "faulty_elf": args.faulty_elf,
                    "secret_arg": secret_arg, "secret_len": secret_len,
                    "output_arg": output_arg, "output_len": output_len,
                    "results": results,
                    "weak_system_detected": weak_system_detected,
                },
                f,
                indent=2,
            )
        print(f"[i] report written to {args.report}")

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
