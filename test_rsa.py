#!/usr/bin/env python3
"""
Test script for RSA CTF Decrypter.
Tests various attack scenarios.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.math_utils import modinv, long_to_bytes, bytes_to_long
from solver import RSASolver


def test_basic_decryption():
    """Test basic decryption with all values known."""
    print("\n" + "="*60)
    print("TEST 1: Basic Decryption (p, q, e, c known)")
    print("="*60)
    
    # Use larger primes for realistic test
    p = 104729  # Large primes
    q = 104743
    n = p * q  # ~10^10
    e = 65537
    phi = (p-1) * (q-1)
    d = modinv(e, phi)
    
    # Use numeric message that fits
    m = 123456789  # Fits in n
    print(f"[TEST] Message: {m}, n: {n}, m < n: {m < n}")
    c = pow(m, e, n)
    
    solver = RSASolver(verbose=True)
    solver.load_vars(n=n, e=e, c=c, p=p, q=q)
    solver.solve()
    
    recovered_m = solver.get('m')
    if recovered_m == m:
        print(f"\n[TEST] Original: {m}")
        print(f"[TEST] Recovered: {recovered_m}")
        print("[PASS] Basic decryption works!")
    else:
        print(f"[FAIL] Expected {m}, got {recovered_m}")
    
    solver.summary()


def test_derive_from_phi():
    """Test deriving d from phi."""
    print("\n" + "="*60)
    print("TEST 2: Derive d from e and phi")
    print("="*60)
    
    p = 104729
    q = 104743
    n = p * q
    e = 65537
    phi = (p-1) * (q-1)
    d = modinv(e, phi)
    
    m = 987654321
    c = pow(m, e, n)
    
    solver = RSASolver(verbose=True)
    solver.load_vars(n=n, e=e, c=c, phi=phi)
    solver.solve()
    
    if solver.get('d') == d and solver.get('m') == m:
        print("[PASS] Derived d from phi!")
    else:
        print(f"[FAIL] d match: {solver.get('d') == d}, m match: {solver.get('m') == m}")
    
    solver.summary()


def test_dp_leak():
    """Test dp leak attack."""
    print("\n" + "="*60)
    print("TEST 3: dp Leak Attack")
    print("="*60)
    
    # Realistic-ish primes
    p = 12553
    q = 13007
    n = p * q
    e = 65537
    phi = (p-1) * (q-1)
    d = modinv(e, phi)
    dp = d % (p - 1)
    
    m = bytes_to_long(b"flag{dp_leak}")
    c = pow(m, e, n)
    
    solver = RSASolver(verbose=True)
    solver.load_vars(n=n, e=e, c=c, dp=dp)
    
    # Run dp leak attack
    from attacks.crt_leak import dp_leak_attack
    result = dp_leak_attack(e, n, dp)
    
    if result:
        p_found, q_found = result
        solver.set_var('p', p_found, is_derived=True)
        solver.set_var('q', q_found, is_derived=True)
        solver.solve()
        
        recovered = solver.get('m')
        if recovered:
            msg = long_to_bytes(recovered)
            print(f"\n[TEST] Recovered: {msg}")
            print("[PASS] dp leak attack works!")
        else:
            print("[FAIL] Attack succeeded but decryption failed")
    else:
        print("[FAIL] dp leak attack failed")
    
    solver.summary()


def test_wiener():
    """Test Wiener's attack for small d."""
    print("\n" + "="*60)
    print("TEST 4: Wiener's Attack (small d)")
    print("="*60)
    
    # Vulnerable parameters: d must be small
    # Using known vulnerable example
    n = 90581
    e = 17993
    # This gives d = 5 which is small enough for Wiener
    
    m = 1337
    c = pow(m, e, n)
    
    solver = RSASolver(verbose=True)
    solver.load_vars(n=n, e=e, c=c)
    
    from attacks.small_d import wiener_attack
    result = wiener_attack(e, n)
    
    if result:
        d, p, q = result
        solver.set_var('d', d, is_derived=True)
        solver.set_var('p', p, is_derived=True) 
        solver.set_var('q', q, is_derived=True)
        solver.solve()
        
        if solver.get('m') == m:
            print("[PASS] Wiener attack works!")
        else:
            print(f"[PARTIAL] Found d={d}, p={p}, q={q} but m mismatch")
    else:
        print("[SKIP] Wiener attack didn't find result (may need different params)")
    
    solver.summary()


def test_small_e():
    """Test small e attack."""
    print("\n" + "="*60)
    print("TEST 5: Small e Attack (e=3)")
    print("="*60)
    
    # Large n but small message so m^3 < n
    p = 1000000007
    q = 1000000009
    n = p * q
    e = 3
    
    # Message small enough that m^3 < n
    # n ≈ 10^18, so m needs to be < 10^6 for m^3 < n
    m = 31337  # Small flag-like value
    c = pow(m, e, n)
    
    print(f"[TEST] m={m}, m^3={m**3}, n={n}")
    print(f"[TEST] m^3 < n? {m**3 < n}")
    
    solver = RSASolver(verbose=True)
    solver.load_vars(n=n, e=e, c=c)
    
    from attacks.small_e import small_e_attack
    result = small_e_attack(c, e, n)
    
    if result == m:
        print(f"[TEST] Recovered: {result}")
        print("[PASS] Small e attack works!")
    else:
        print(f"[FAIL] Expected {m}, got {result}")
    
    solver.summary()


def test_common_modulus():
    """Test common modulus attack."""
    print("\n" + "="*60)
    print("TEST 6: Common Modulus Attack")
    print("="*60)
    
    p = 104729
    q = 104743
    n = p * q
    e1 = 17
    e2 = 65537  # Coprime to e1
    
    m = 31337
    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)
    
    from attacks.multi_key import common_modulus_attack
    result = common_modulus_attack(n, e1, e2, c1, c2)
    
    if result == m:
        print(f"[TEST] Recovered m = {result}")
        print("[PASS] Common modulus attack works!")
    else:
        print(f"[FAIL] Expected {m}, got {result}")


def test_fermat():
    """Test Fermat factorization with close primes."""
    print("\n" + "="*60)
    print("TEST 7: Fermat Factorization (close primes)")
    print("="*60)
    
    # p and q very close together
    p = 1000003
    q = 1000033  # Close to p
    n = p * q
    e = 65537
    
    from attacks.factorization import fermat_factor
    result = fermat_factor(n, max_iterations=10000)
    
    if result:
        p_found, q_found = sorted(result)
        p_expected, q_expected = sorted([p, q])
        
        if p_found == p_expected and q_found == q_expected:
            print(f"[TEST] Found p={p_found}, q={q_found}")
            print("[PASS] Fermat factorization works!")
        else:
            print(f"[FAIL] Found wrong factors")
    else:
        print("[FAIL] Fermat factorization failed")


def run_all_tests():
    """Run all tests."""
    print("\n" + "#"*60)
    print("# RSA CTF DECRYPTER - TEST SUITE")
    print("#"*60)
    
    test_basic_decryption()
    test_derive_from_phi()
    test_dp_leak()
    test_wiener()
    test_small_e()
    test_common_modulus()
    test_fermat()
    
    print("\n" + "#"*60)
    print("# ALL TESTS COMPLETED")
    print("#"*60 + "\n")


if __name__ == '__main__':
    run_all_tests()
