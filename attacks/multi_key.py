"""
Attacks involving multiple RSA keys or ciphertexts.
"""

import sys
sys.path.insert(0, '..')
from utils.math_utils import gcd, egcd, modinv


def common_modulus_attack(n, e1, e2, c1, c2):
    """
    Common modulus attack.
    When the same message is encrypted with different public exponents
    but the same modulus.
    
    Requirements:
    - gcd(e1, e2) = 1 (coprime exponents)
    - c1 = m^e1 mod n
    - c2 = m^e2 mod n
    
    We find a, b such that: a*e1 + b*e2 = 1
    Then: m = c1^a * c2^b mod n
    """
    print("[*] Trying common modulus attack...")
    
    g = gcd(e1, e2)
    if g != 1:
        print(f"[!] e1 and e2 are not coprime (gcd={g})")
        print("[*] Attack may still work if we can extract gcd-th root")
        
        # e1 and e2 share a factor
        # We can still recover m^g
        e1_red = e1 // g
        e2_red = e2 // g
        
        # Continue with reduced exponents to get m^g
        g_new, a, b = egcd(e1_red, e2_red)
        
        if g_new != 1:
            print("[!] Reduced exponents still not coprime")
            return None
    else:
        g_new, a, b = egcd(e1, e2)
    
    # Handle negative exponents by using modular inverse
    if a < 0:
        c1 = modinv(c1, n)
        a = -a
    if b < 0:
        c2 = modinv(c2, n)
        b = -b
    
    # m = c1^a * c2^b mod n
    m = (pow(c1, a, n) * pow(c2, b, n)) % n
    
    if g != 1:
        # We have m^g, need to take g-th root
        from utils.math_utils import iroot
        m_root, is_perfect = iroot(m, g)
        if is_perfect:
            print(f"[+] Common modulus attack succeeded! (with {g}-th root)")
            return m_root
        else:
            print(f"[*] Got m^{g}, but root is not perfect")
            return m  # Return what we have
    
    print("[+] Common modulus attack succeeded!")
    return m


def batch_gcd(n_list):
    """
    Efficient batch GCD to find shared factors among many moduli.
    Much faster than pairwise GCD for large lists.
    
    Algorithm: Product tree + remainder tree approach.
    """
    print(f"[*] Running batch GCD on {len(n_list)} moduli...")
    
    if len(n_list) < 2:
        return {}
    
    # For small lists, just do pairwise
    if len(n_list) < 100:
        from attacks.factorization import gcd_attack
        return gcd_attack(n_list)
    
    # Build product tree
    def product_tree(values):
        tree = [values]
        while len(tree[-1]) > 1:
            level = tree[-1]
            next_level = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    next_level.append(level[i] * level[i+1])
                else:
                    next_level.append(level[i])
            tree.append(next_level)
        return tree
    
    # Build remainder tree
    def remainder_tree(product_tree, n_list):
        m = product_tree[-1][0]
        tree = [[m % (ni * ni) for ni in n_list]]
        for i, level in enumerate(product_tree[:-1]):
            remainders = tree[-1]
            tree.append([remainders[j] % (level[j] * level[j]) for j in range(len(level))])
        return tree[-1]
    
    try:
        ptree = product_tree(n_list)
        remainders = remainder_tree(ptree, n_list)
        
        results = {}
        for i, (r, n) in enumerate(zip(remainders, n_list)):
            g = gcd(r // n, n)
            if g != 1 and g != n:
                p = g
                q = n // p
                results[i] = (p, q)
                print(f"[+] Found factors for n[{i}]")
        
        return results
        
    except Exception as e:
        print(f"[!] Batch GCD error: {e}")
        print("[*] Falling back to pairwise GCD")
        from attacks.factorization import gcd_attack
        return gcd_attack(n_list)


def same_plaintext_attack(ciphertexts, moduli, e):
    """
    Attack when same message encrypted with same e to different moduli.
    This is Hastad's broadcast attack.
    """
    from attacks.small_e import hastad_broadcast
    return hastad_broadcast(ciphertexts, moduli, e)


def related_message_attack(c1, c2, e, n, relation='linear', a=1, b=1):
    """
    Attack when messages are related: m2 = f(m1)
    
    Common relations:
    - m2 = m1 + b (incrementing counter/padding)
    - m2 = a * m1 (scaling)
    - m2 = a * m1 + b (affine)
    
    Note: Requires polynomial GCD, implemented in small_e module.
    """
    from attacks.small_e import franklin_reiter_related_message
    return franklin_reiter_related_message(c1, c2, e, n, a, b)


def lsb_oracle_attack(n, e, c, oracle_func, max_iterations=None):
    """
    Bleichenbacher's attack using an LSB (least significant bit) oracle.
    
    oracle_func(c) should return True if decrypt(c) is odd, False if even.
    
    This allows recovering the plaintext bit by bit.
    """
    print("[*] Starting LSB oracle attack...")
    
    if max_iterations is None:
        max_iterations = n.bit_length()
    
    # Multiplicative property: decrypt(c * 2^e mod n) = 2*m mod n
    multiplier = pow(2, e, n)
    
    lo = 0
    hi = n
    
    c_current = c
    
    for i in range(max_iterations):
        c_current = (c_current * multiplier) % n
        
        # Query oracle
        is_odd = oracle_func(c_current)
        
        mid = (lo + hi) // 2
        
        if is_odd:
            # 2^i * m mod n is odd -> upper half
            lo = mid
        else:
            # 2^i * m mod n is even -> lower half  
            hi = mid
        
        if hi - lo <= 1:
            break
        
        if i % 100 == 0:
            print(f"[*] LSB oracle: {i}/{max_iterations} iterations")
    
    # The plaintext is approximately hi
    m = hi
    
    # Verify
    if pow(m, e, n) == c:
        print("[+] LSB oracle attack succeeded!")
        return m
    
    # Try nearby values
    for delta in range(-10, 11):
        candidate = m + delta
        if pow(candidate, e, n) == c:
            print("[+] LSB oracle attack succeeded!")
            return candidate
    
    print("[*] LSB oracle attack: approximate value found, verification failed")
    return m
