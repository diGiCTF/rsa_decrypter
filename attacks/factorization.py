"""
Factorization attacks for RSA.
"""

import sys
import random
sys.path.insert(0, '..')
from utils.math_utils import gcd, isqrt, is_prime


def factordb_lookup(n, timeout=10):
    """
    Query FactorDB for known factorizations.
    Returns list of factors if found, None otherwise.
    """
    try:
        import requests
    except ImportError:
        print("[!] requests not installed, skipping FactorDB lookup")
        return None
    
    try:
        url = f"http://factordb.com/api?query={n}"
        response = requests.get(url, timeout=timeout)
        data = response.json()
        
        status = data.get('status')
        # Status: FF = fully factored, CF = composite but not fully factored
        # P = prime, U = unknown
        
        if status in ['FF', 'P']:
            factors = []
            for factor_entry in data.get('factors', []):
                factor = int(factor_entry[0])
                exponent = int(factor_entry[1])
                factors.extend([factor] * exponent)
            
            if len(factors) >= 2:
                # Verify
                product = 1
                for f in factors:
                    product *= f
                if product == n:
                    print(f"[+] FactorDB: Found {len(factors)} factors!")
                    return factors
        
        print(f"[*] FactorDB status: {status} (not fully factored)")
        return None
        
    except Exception as e:
        print(f"[!] FactorDB error: {e}")
        return None


def fermat_factor(n, max_iterations=1000000):
    """
    Fermat's factorization method.
    Works well when p and q are close together.
    """
    print("[*] Trying Fermat factorization...")
    
    if n % 2 == 0:
        return 2, n // 2
    
    a = isqrt(n)
    if a * a == n:
        return a, a
    
    a += 1
    b2 = a * a - n
    
    for i in range(max_iterations):
        b = isqrt(b2)
        if b * b == b2:
            p = a + b
            q = a - b
            if p * q == n:
                print(f"[+] Fermat: Found factors after {i+1} iterations")
                return p, q
        
        a += 1
        b2 = a * a - n
        
        if i % 100000 == 0 and i > 0:
            print(f"[*] Fermat: {i} iterations...")
    
    print("[*] Fermat: No factors found within iteration limit")
    return None


def pollard_rho(n, max_iterations=1000000):
    """
    Pollard's rho algorithm for factorization.
    General purpose factorization for finding small factors.
    """
    print("[*] Trying Pollard's rho...")
    
    if n % 2 == 0:
        return 2, n // 2
    
    if is_prime(n):
        print("[*] n is prime")
        return None
    
    def f(x, c, n):
        return (x * x + c) % n
    
    for c in [1, 2, 3, 5, 7, 11]:
        x = 2
        y = 2
        d = 1
        
        iterations = 0
        while d == 1 and iterations < max_iterations:
            x = f(x, c, n)
            y = f(f(y, c, n), c, n)
            d = gcd(abs(x - y), n)
            iterations += 1
            
            if iterations % 100000 == 0:
                print(f"[*] Pollard rho (c={c}): {iterations} iterations...")
        
        if d != 1 and d != n:
            p = d
            q = n // d
            print(f"[+] Pollard rho: Found factors with c={c}")
            return p, q
    
    print("[*] Pollard rho: No factors found")
    return None


def pollard_p_minus_1(n, B1=100000, B2=1000000):
    """
    Pollard's p-1 algorithm.
    Works when p-1 has only small prime factors (smooth).
    """
    print(f"[*] Trying Pollard p-1 (B1={B1}, B2={B2})...")
    
    if n % 2 == 0:
        return 2, n // 2
    
    # Stage 1
    a = 2
    for p in small_primes(B1):
        pp = p
        while pp <= B1:
            a = pow(a, p, n)
            pp *= p
        
        g = gcd(a - 1, n)
        if g != 1 and g != n:
            q = n // g
            print(f"[+] Pollard p-1 Stage 1: Found factor at prime {p}")
            return g, q
    
    # Stage 2
    print("[*] Pollard p-1: Starting stage 2...")
    primes = list(small_primes_range(B1, B2))
    
    for p in primes:
        a = pow(a, p, n)
        g = gcd(a - 1, n)
        if g != 1 and g != n:
            q = n // g
            print(f"[+] Pollard p-1 Stage 2: Found factor at prime {p}")
            return g, q
    
    print("[*] Pollard p-1: No factors found")
    return None


def small_primes(limit):
    """Generate primes up to limit using sieve."""
    if limit < 2:
        return
    
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    
    for i in range(2, isqrt(limit) + 1):
        if sieve[i]:
            for j in range(i * i, limit + 1, i):
                sieve[j] = False
    
    for i in range(2, limit + 1):
        if sieve[i]:
            yield i


def small_primes_range(start, end):
    """Generate primes in range [start, end]."""
    for p in small_primes(end):
        if p >= start:
            yield p


def trial_division(n, limit=100000):
    """
    Simple trial division.
    Finds small prime factors.
    """
    print(f"[*] Trying trial division up to {limit}...")
    
    factors = []
    
    # Check 2
    while n % 2 == 0:
        factors.append(2)
        n //= 2
    
    # Check odd numbers
    for i in range(3, min(limit, isqrt(n) + 1), 2):
        while n % i == 0:
            factors.append(i)
            n //= i
        
        if n == 1:
            break
    
    if n > 1:
        factors.append(n)
    
    if len(factors) > 1:
        print(f"[+] Trial division: Found {len(factors)} factors")
        return factors
    
    print("[*] Trial division: No small factors found")
    return None


def gcd_attack(n_list):
    """
    GCD attack on multiple moduli.
    If two moduli share a prime factor, we can factor both.
    """
    print(f"[*] Trying GCD attack on {len(n_list)} moduli...")
    
    results = {}
    
    for i in range(len(n_list)):
        for j in range(i + 1, len(n_list)):
            g = gcd(n_list[i], n_list[j])
            if g != 1 and g != n_list[i] and g != n_list[j]:
                print(f"[+] GCD attack: Found shared factor between n[{i}] and n[{j}]")
                p = g
                q1 = n_list[i] // p
                q2 = n_list[j] // p
                results[i] = (p, q1)
                results[j] = (p, q2)
    
    if results:
        return results
    
    print("[*] GCD attack: No shared factors found")
    return None
