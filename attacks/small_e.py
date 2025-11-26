"""
Attacks for when the public exponent e is small.
"""

import sys
sys.path.insert(0, '..')
from utils.math_utils import iroot, gcd, crt


def small_e_attack(c, e, n):
    """
    Small exponent attack (e-th root attack).
    Works when m^e < n, meaning the ciphertext didn't wrap around.
    """
    print(f"[*] Trying small e attack (e={e})...")
    
    # Try plain e-th root first
    m, is_perfect = iroot(c, e)
    if is_perfect:
        print(f"[+] Small e attack: Direct e-th root succeeded!")
        return m
    
    # Try with small k values where c + k*n is a perfect e-th power
    print("[*] Trying c + k*n for small k values...")
    for k in range(100000):
        m, is_perfect = iroot(c + k * n, e)
        if is_perfect:
            print(f"[+] Small e attack: Found with k={k}")
            return m
        
        if k % 10000 == 0 and k > 0:
            print(f"[*] Tried k up to {k}...")
    
    print("[*] Small e attack: Failed")
    return None


def hastad_broadcast(ciphertexts, moduli, e):
    """
    Hastad's broadcast attack.
    When the same message is encrypted with the same small e
    but different moduli, we can use CRT to recover.
    
    Requires len(ciphertexts) >= e
    """
    print(f"[*] Trying Hastad broadcast attack (e={e}, {len(ciphertexts)} ciphertexts)...")
    
    if len(ciphertexts) < e:
        print(f"[!] Need at least e={e} ciphertext/moduli pairs")
        return None
    
    # Check moduli are coprime
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            if gcd(moduli[i], moduli[j]) != 1:
                print(f"[!] Moduli {i} and {j} share a factor")
                return None
    
    # Use CRT to combine
    # We have c_i ≡ m^e (mod n_i) for each i
    # CRT gives us m^e (mod N) where N = product of all n_i
    
    c_list = ciphertexts[:e]
    n_list = moduli[:e]
    
    try:
        m_e = crt(c_list, n_list)
        m, is_perfect = iroot(m_e, e)
        
        if is_perfect:
            print(f"[+] Hastad broadcast attack succeeded!")
            return m
    except Exception as ex:
        print(f"[!] CRT failed: {ex}")
    
    print("[*] Hastad broadcast attack failed")
    return None


def franklin_reiter_related_message(c1, c2, e, n, a=1, b=None):
    """
    Franklin-Reiter related message attack.
    When m2 = a*m1 + b for known a, b and we have both ciphertexts.
    
    Commonly: m2 = m1 + 1 (a=1, b=1)
    
    Note: Requires polynomial GCD which needs sympy or sage for large values.
    """
    print("[*] Trying Franklin-Reiter related message attack...")
    
    if b is None:
        print("[!] Need value of b (the difference between messages)")
        return None
    
    try:
        from sympy import symbols, gcd as poly_gcd, Poly, ZZ
        
        x = symbols('x')
        
        # f1(x) = x^e - c1
        # f2(x) = (ax + b)^e - c2
        
        # We work in Z_n[x]
        f1 = Poly(x**e - c1, x, domain=ZZ)
        f2 = Poly((a*x + b)**e - c2, x, domain=ZZ)
        
        # Compute GCD modulo n
        # This is tricky - sympy's polynomial GCD doesn't work well over Z_n
        # For CTF purposes, let's try a simpler approach for e=3
        
        if e == 3:
            # For e=3, we can solve directly using resultant
            # m^3 = c1
            # (m+b)^3 = c2
            # Expanding: m^3 + 3m^2*b + 3m*b^2 + b^3 = c2
            # c1 + 3m^2*b + 3m*b^2 + b^3 = c2
            # 3b*m^2 + 3b^2*m + (b^3 + c1 - c2) = 0
            
            # Quadratic formula approach
            A = 3 * b
            B = 3 * b * b
            C = (b**3 + c1 - c2) % n
            
            # We need modular square root which is complex
            # Fall back to sage-like computation
            print("[*] Franklin-Reiter: Attempting polynomial GCD (may be slow)...")
        
        print("[*] Franklin-Reiter: Full implementation requires SageMath")
        print("[*] Consider using: github.com/Ganapati/RsaCtfTool")
        return None
        
    except ImportError:
        print("[!] sympy not installed for polynomial operations")
        return None


def coppersmith_short_pad(c1, c2, e, n):
    """
    Coppersmith short padding attack.
    When two messages differ only in padding and padding is short.
    
    Note: Full implementation requires lattice reduction (LLL).
    """
    print("[*] Coppersmith short padding attack requires SageMath/LLL")
    print("[*] Consider using: github.com/Ganapati/RsaCtfTool")
    return None


def partial_m_coppersmith(c, e, n, m_high_bits=None, m_low_bits=None, unknown_bits=None):
    """
    Coppersmith's attack for partial plaintext recovery.
    When some bits of the plaintext are known.
    
    Note: Requires lattice reduction.
    """
    print("[*] Coppersmith partial plaintext attack requires SageMath")
    print("[*] Consider using: github.com/Ganapati/RsaCtfTool")
    return None
