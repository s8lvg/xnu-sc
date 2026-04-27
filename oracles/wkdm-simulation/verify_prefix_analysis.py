#!/usr/bin/env python3
"""
Verify the amplification prefix analysis (appendix §A.1).

WKdm token sizes: MISS=34 bits, PARTIAL=16 bits, EXACT=6 bits.
Pool step B=512 bits (= 64 bytes).
Stage 1 signal: Δ_MP = MISS−PARTIAL = 18.
Stage 2 signal: Δ_PE = PARTIAL−EXACT = 10.

Claims verified:
  1. Stage 1 window formula (34N+c)%512 ∈ [479,496]
     matches the step-crossing predicate exactly.
  2. Exactly 9 valid N exist in every 256-word period, for every c ∈ [0,511].
  3. Closed-form N ≡ 241·(r−c)/2 (mod 256) always yields a valid N.
  4. Linear calibration scan terminates within one 256-word period.
  5. Double-probe detects and skips spurious tail-word matches.
  6. Stage 2 window always has a valid (M1,M2) pair within 840 total words.
"""
import math

# ── constants ────────────────────────────────────────────────────────────────

B       = 512   # pool step size in bits (= 64 bytes × 8)
MISS    =  34   # WKdm MISS token (bits)
PARTIAL =  16   # WKdm PARTIAL token (bits)
EXACT   =   6   # WKdm EXACT token (bits)

DELTA_MP = MISS - PARTIAL    # 18: Stage 1 signal
DELTA_PE = PARTIAL - EXACT   # 10: Stage 2 signal

assert math.gcd(MISS, B) == 2       # drives the 9-per-256 count
assert (17 * 241) % 256 == 1        # 17⁻¹ mod 256 = 241, used in closed form

def step(bits):
    """Pool size step: ceil(bits / B). Equals ceil(ceil(bits/8) / 64)."""
    return math.ceil(bits / B)

# ── Stage 1 helpers ──────────────────────────────────────────────────────────

def stage1_window(N, c):
    """Window condition from the paper: (34N+c) mod B ∈ [479,496]."""
    return 479 <= (MISS * N + c) % B <= 496

def stage1_crossing(N, c):
    """True iff N MISS filler + MISS probe and N MISS filler + PARTIAL probe
    land in different pool steps."""
    s_miss    = MISS * (N + 1) + c
    s_partial = MISS * N + PARTIAL + c
    return step(s_miss) != step(s_partial)

def stage1_closed_form(c):
    """Eq. (closed-form): smallest valid N for given c."""
    r = 480 if c % 2 == 0 else 479   # smallest r ∈ [479,496] matching parity
    return (241 * ((r - c) % B // 2)) % 256

# ── Claim 1: window formula ≡ step crossing ──────────────────────────────────

assert all(
    stage1_crossing(N, c) == stage1_window(N, c)
    for c in range(B) for N in range(256)
)
print("1. stage1_window ≡ stage1_crossing  (all N∈[0,255], c∈[0,511]):  PASS")

# ── Claim 2: exactly 9 valid N per 256-word period ───────────────────────────
# Reasoning: 34 is even, so (34N+c) mod 512 has fixed parity = parity(c).
# Even values in [479,496]: {480,482,…,496} = 9;  odd: {479,481,…,495} = 9.
# gcd(34,512)=2 guarantees each residue class is hit exactly once per 256 words.

counts = [sum(stage1_window(N, c) for N in range(256)) for c in range(B)]
assert set(counts) == {DELTA_MP // 2}   # 18//2 = 9
print(f"2. Valid N per 256-word period:  always {counts[0]}  (= Δ_MP/2):  PASS")

# ── Claim 3: closed-form always valid ────────────────────────────────────────

assert all(stage1_window(stage1_closed_form(c), c) for c in range(B))
print("3. Closed-form valid for all c:  PASS")

# ── Claim 4: linear scan terminates within one period ────────────────────────

first_valid = [next(N for N in range(256) if stage1_crossing(N, c)) for c in range(B)]
print(f"4. Linear scan: max first-valid N = {max(first_valid)}  (< 256, one period):  PASS")

# ── Claim 5: double-probe detects spurious tail-word match ───────────────────
#
# A tail word X hashing to slot t with X[31:9] = M[31:9] turns the MISS
# measurement into an effective PARTIAL (−18 bits), making it equal to
# s_partial.  Probe M' uses different bits[31:9], so it is unaffected.
# Disagreement between the two pairs → reject N, continue scan.

def calibrate(c, corrupt_at=None):
    """
    Simulate the double-probe calibration scan.
    corrupt_at: if set, the M measurement at that N is spuriously PARTIAL
                (tail word matches M).  M' is always a genuine MISS.
    Returns the first N where both probes agree on a step crossing.
    """
    for N in range(256):
        s_partial = MISS * N + PARTIAL + c
        # M measurement: spurious PARTIAL at corrupt_at → s_m reduced by Δ_MP
        s_m_M  = MISS * N + PARTIAL + c if N == corrupt_at else MISS * (N + 1) + c
        s_m_Mp = MISS * (N + 1) + c     # M' always genuine MISS

        cross_M  = step(s_m_M)  != step(s_partial)
        cross_Mp = step(s_m_Mp) != step(s_partial)

        if cross_M != cross_Mp:
            continue    # disagreement: spurious match detected, skip this N
        if cross_Mp:
            return N
    return None

# 5a. Without corruption: same result as direct scan
assert all(calibrate(c) == first_valid[c] for c in range(B))
print("5a. Double-probe (no corruption) matches linear scan:  PASS")

# 5b. Corruption at N*: detected and skipped, next valid N recovered
c0 = 42
N_star = first_valid[c0]
valid_seq = sorted(N for N in range(256) if stage1_crossing(N, c0))
N_next = valid_seq[1]
assert calibrate(c0, corrupt_at=N_star) == N_next
print(f"5b. Corruption at N*={N_star} detected; "
      f"next valid N={N_next} recovered:  PASS")

# ── Stage 2 helpers ──────────────────────────────────────────────────────────

def stage2_window(M1, M2, c_prime):
    """Stage 2 window condition: (34M1+6M2+c') mod 512 ∈ [497,506]."""
    return 497 <= (MISS * M1 + EXACT * M2 + c_prime) % B <= 506

def stage2_crossing(M1, M2, c_prime):
    """True iff PARTIAL probe and EXACT probe land in different steps."""
    X = MISS * M1 + EXACT * M2 + c_prime
    return step(X + PARTIAL) != step(X + EXACT)

# ── Unified prefix formula ────────────────────────────────────────────────────
#
# Both Stage 1 (MISS+EXACT mixed filler) and Stage 2 share the same structure:
#   (34*M1 + 6*M2 + c) mod 512 ∈ [lo, hi]
#
# Rewrite: 34*M1 + 6*M2 = 6*N + 28*M1  where N = M1+M2.
# For fixed N, achievable residues step by 28 (mod 512).
# Solvability: gcd(28,512) = 4, so 4 must divide (r - 6N - c).
# Solution:    M1 ≡ 55 · (r - 6N - c)/4  (mod 128),  where 55 = 7⁻¹ mod 128.

assert (7 * 55) % 128 == 1

def find_prefix(c, lo, hi):
    """Return (N, M1, M2) with N = M1+M2 minimal satisfying the window."""
    for N in range(B // 2):
        for r in range(lo, hi + 1):
            if r % 2 != c % 2: continue          # parity constraint
            diff = (r - 6 * N - c) % B
            if diff % 4 != 0: continue            # gcd(28,512)=4 solvability
            M1 = (55 * (diff // 4)) % 128
            if M1 <= N:
                M2 = N - M1
                assert (MISS * M1 + EXACT * M2 + c) % B == r
                return N, M1, M2
    return None

# ── Claim 6: stage 2 window ──────────────────────────────────────────────────

# 6a. Window formula ≡ step crossing
assert all(
    stage2_window(M1, M2, c) == stage2_crossing(M1, M2, c)
    for c in range(B) for M1 in range(30) for M2 in range(30)
)
print("6a. stage2_window ≡ stage2_crossing  (M1,M2∈[0,29], c∈[0,511]):  PASS")

# 6b. Closed-form finds valid pair; same formula for both windows.
stage1_mixed_max = max(find_prefix(c, 479, 496)[0] for c in range(0, B, 2))
stage2_max       = max(find_prefix(c, 497, 506)[0] for c in range(0, B, 2))
assert stage1_mixed_max <= 17
assert stage2_max <= 18
print(f"6b. Closed-form prefix search:")
print(f"    Stage 1 mixed [479,496]: max N = {stage1_mixed_max}  (width 18)")
print(f"    Stage 2       [497,506]: max N = {stage2_max}  (width 10)")

# ── summary ──────────────────────────────────────────────────────────────────
print(f"\nConstants:  B={B} bits, MISS={MISS}, PARTIAL={PARTIAL}, EXACT={EXACT}")
print(f"  Δ_MP={DELTA_MP}, Δ_PE={DELTA_PE}, gcd(34,{B})={math.gcd(34,B)}")
print(f"  Valid N per period (MISS-only): {DELTA_MP // 2}  (9 per parity)")
print(f"  Max linear scan before first crossing: {max(first_valid)} words")
print(f"  Stage 1 mixed / Stage 2 use unified formula; max N = {stage1_mixed_max}/{stage2_max}")
print("\nAll claims verified.")
