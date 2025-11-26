"""
Attacks for when the private exponent d is small.
"""

import sys
sys.path.insert(0, '..')
from utils.math_utils import continued_fraction, convergents, isqrt, gcd


def wiener_attack(e, n):
    """
    Wiener's attack for small private exponent.
    Works when d < (1/3) * n^(1/4).
    
    Uses continued fractions to find d from e/n.
    """
    print("[*] Trying Wiener's attack...")
    
    # Generate continued fraction expansion of e/n
    cf = continued_fraction(e, n)
    
    # Try each convergent as a candidate for k/d
    for k, d in convergents(cf):
        if k == 0:
            continue
        
        # Check if this d is valid
        # We have e*d = 1 + k*phi(n)
        # So phi(n) = (e*d - 1) / k
        
        if (e * d - 1) % k != 0:
            continue
        
        phi = (e * d - 1) // k
        
        # Now check if phi is valid
        # phi(n) = n - p - q + 1 = n - (p + q) + 1
        # So p + q = n - phi + 1
        
        s = n - phi + 1  # p + q
        
        # p and q are roots of: x^2 - s*x + n = 0
        # discriminant = s^2 - 4n
        
        discriminant = s * s - 4 * n
        
        if discriminant < 0:
            continue
        
        sqrt_disc = isqrt(discriminant)
        
        if sqrt_disc * sqrt_disc != discriminant:
            continue
        
        p = (s + sqrt_disc) // 2
        q = (s - sqrt_disc) // 2
        
        if p * q == n:
            print(f"[+] Wiener's attack succeeded!")
            print(f"[+] Found d = {d}")
            return d, p, q
    
    print("[*] Wiener's attack failed (d may be too large)")
    return None


def boneh_durfee(e, n):
    """
    Boneh-Durfee attack for small d.
    Works for d < n^0.292 (better bound than Wiener).
    
    Note: Requires lattice reduction (LLL) - full implementation needs SageMath.
    """
    print("[*] Boneh-Durfee attack requires SageMath for lattice reduction")
    print("[*] Consider using: github.com/mimoo/RSA-and-LLL-attacks")
    
    # First try Wiener as it doesn't require LLL
    result = wiener_attack(e, n)
    if result:
        return result
    
    return None


def small_d_from_crt_fault(n, e, c, faulty_signature, message):
    """
    Bellcore attack: recover d from a faulty CRT signature.
    When the device computes signature with CRT and one computation is faulty.
    
    If sig_faulty was computed with error in either sp or sq:
    gcd(sig_faulty^e - m, n) gives p or q
    """
    print("[*] Trying Bellcore fault attack...")
    
    # Compute sig^e mod n
    computed = pow(faulty_signature, e, n)
    
    # gcd(sig^e - m, n) should give a factor if sig was faulty
    diff = (computed - message) % n
    
    factor = gcd(diff, n)
    
    if factor != 1 and factor != n:
        p = factor
        q = n // p
        print(f"[+] Bellcore attack succeeded!")
        return p, q
    
    print("[*] Bellcore attack failed (signature may be correct)")
    return None
