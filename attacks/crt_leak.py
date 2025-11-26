"""
Attacks using leaked CRT components (dp, dq, qinv).
"""

import sys
sys.path.insert(0, '..')
from utils.math_utils import gcd, modinv, isqrt


def dp_leak_attack(e, n, dp):
    """
    Recover p when dp = d mod (p-1) is known.
    
    We know: e * dp ≡ 1 (mod p-1)
    So: e * dp = 1 + k*(p-1) for some k
    Also: k < e (since dp < p-1 < p < n)
    
    For each candidate k, compute p and check if it divides n.
    """
    print("[*] Trying dp leak attack...")
    
    # e * dp - 1 = k * (p - 1)
    # p - 1 = (e * dp - 1) / k
    # p = (e * dp - 1) / k + 1
    
    for k in range(1, e + 1):
        if (e * dp - 1) % k == 0:
            p_candidate = (e * dp - 1) // k + 1
            
            if p_candidate > 1 and n % p_candidate == 0:
                q = n // p_candidate
                if p_candidate * q == n:
                    print(f"[+] dp leak: Found p with k={k}")
                    return p_candidate, q
    
    print("[*] dp leak attack failed")
    return None


def dq_leak_attack(e, n, dq):
    """
    Recover q when dq = d mod (q-1) is known.
    Same approach as dp leak but for q.
    """
    print("[*] Trying dq leak attack...")
    
    for k in range(1, e + 1):
        if (e * dq - 1) % k == 0:
            q_candidate = (e * dq - 1) // k + 1
            
            if q_candidate > 1 and n % q_candidate == 0:
                p = n // q_candidate
                if p * q_candidate == n:
                    print(f"[+] dq leak: Found q with k={k}")
                    return p, q_candidate
    
    print("[*] dq leak attack failed")
    return None


def dp_dq_leak_attack(e, n, dp, dq):
    """
    Recover p and q when both dp and dq are known.
    Try both attacks and verify.
    """
    print("[*] Trying combined dp/dq leak attack...")
    
    # Try dp first
    result = dp_leak_attack(e, n, dp)
    if result:
        return result
    
    # Try dq
    result = dq_leak_attack(e, n, dq)
    if result:
        return result
    
    return None


def decrypt_with_crt_components(c, n, p, q, dp, dq, qinv=None):
    """
    Decrypt using CRT components for faster decryption.
    """
    print("[*] Decrypting with CRT optimization...")
    
    if qinv is None:
        qinv = modinv(q, p)
    
    # CRT decryption
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    
    h = (qinv * (m1 - m2)) % p
    m = m2 + h * q
    
    return m


def partial_dp_dq_recovery(e, n, dp_bits=None, dq_bits=None, known_dp_msb=None, known_dq_msb=None):
    """
    When partial bits of dp or dq are known.
    
    Note: Requires lattice methods for full recovery.
    """
    print("[*] Partial dp/dq recovery requires lattice reduction")
    print("[*] Consider using specialized tools")
    return None


def decrypt_with_qinv_only(c, n, e, qinv, p_bits_hint=None):
    """
    Attack when only qinv = q^(-1) mod p is leaked.
    
    From qinv, we know: q * qinv ≡ 1 (mod p)
    So: q * qinv = 1 + k*p for some k
    Also: q * qinv - 1 = k * p
    And: n = p * q
    
    We can try to find p by:
    For various small values of k: p = (q * qinv - 1) / k
    But we don't know q directly...
    
    Alternative: bruteforce if we have hints about size
    """
    print("[*] qinv-only attack is complex and requires additional hints")
    return None


def related_dp_dq(e, n, dp1, dp2, delta):
    """
    Attack when we have two related dp values.
    dp2 = dp1 + delta (or similar relation)
    
    Useful in fault attacks.
    """
    print("[*] Trying related dp values attack...")
    
    # If dp2 - dp1 = delta, and both are valid for same p
    # Then e*(dp2 - dp1) = e*delta ≡ 0 (mod p-1)
    # So (p-1) | e*delta
    
    candidate = e * delta
    
    # p - 1 is a divisor of candidate
    # Try small divisors
    
    for divisor in factorize_small(candidate):
        p_candidate = divisor + 1
        if p_candidate > 1 and n % p_candidate == 0:
            q = n // p_candidate
            print(f"[+] Found p from related dp values")
            return p_candidate, q
    
    print("[*] Related dp attack failed")
    return None


def factorize_small(n, limit=100000):
    """Helper to find small factors."""
    factors = []
    
    d = 2
    while d * d <= n and d < limit:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1
    
    if n > 1:
        factors.append(n)
    
    # Generate all divisors from factors
    divisors = [1]
    for f in factors:
        new_divisors = []
        for d in divisors:
            new_divisors.append(d * f)
        divisors.extend(new_divisors)
    
    return sorted(set(divisors))
