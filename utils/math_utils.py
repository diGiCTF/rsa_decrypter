"""
Mathematical utilities for RSA operations.
"""

import math
from functools import reduce


def gcd(a, b):
    """Compute greatest common divisor."""
    while b:
        a, b = b, a % b
    return a


def lcm(a, b):
    """Compute least common multiple."""
    return abs(a * b) // gcd(a, b)


def egcd(a, b):
    """Extended Euclidean Algorithm. Returns (gcd, x, y) where ax + by = gcd."""
    if a == 0:
        return b, 0, 1
    g, x, y = egcd(b % a, a)
    return g, y - (b // a) * x, x


def modinv(a, m):
    """Compute modular inverse of a mod m."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist (gcd={g})")
    return x % m


def isqrt(n):
    """Integer square root using Newton's method."""
    if n < 0:
        raise ValueError("Square root of negative number")
    if n == 0:
        return 0
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


def iroot(n, k):
    """Compute integer k-th root of n. Returns (root, is_perfect)."""
    if n < 0:
        raise ValueError("Cannot compute root of negative number")
    if n == 0:
        return 0, True
    if k == 1:
        return n, True
    if k == 2:
        r = isqrt(n)
        return r, r * r == n
    
    # Newton's method for k-th root
    u = n
    s = n + 1
    while u < s:
        s = u
        t = (k - 1) * s + n // pow(s, k - 1)
        u = t // k
    return s, pow(s, k) == n


def is_perfect_power(n):
    """Check if n is a perfect power. Returns (base, exp) or None."""
    if n <= 1:
        return None
    
    for b in range(2, n.bit_length() + 1):
        root, is_perfect = iroot(n, b)
        if is_perfect and root > 1:
            return root, b
    return None


def is_prime(n, rounds=40):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    if n < 9:
        return True
    if n % 3 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Deterministic bases for n < 2^64
    bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    
    for a in bases:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def continued_fraction(num, denom):
    """Generate continued fraction expansion of num/denom."""
    while denom:
        q = num // denom
        yield q
        num, denom = denom, num - q * denom


def convergents(cf):
    """Generate convergents from continued fraction expansion."""
    n0, d0 = 0, 1
    n1, d1 = 1, 0
    for q in cf:
        n2 = q * n1 + n0
        d2 = q * d1 + d0
        yield n2, d2
        n0, d0 = n1, d1
        n1, d1 = n2, d2


def crt(remainders, moduli):
    """Chinese Remainder Theorem. Solve x ≡ r_i (mod m_i)."""
    if len(remainders) != len(moduli):
        raise ValueError("Mismatched lengths")
    
    M = reduce(lambda a, b: a * b, moduli)
    x = 0
    for r, m in zip(remainders, moduli):
        Mi = M // m
        yi = modinv(Mi, m)
        x += r * Mi * yi
    return x % M


def bytes_to_long(b):
    """Convert bytes to integer."""
    return int.from_bytes(b, 'big')


def long_to_bytes(n, length=None):
    """Convert integer to bytes."""
    if n == 0:
        return b'\x00' * (length or 1)
    
    byte_len = (n.bit_length() + 7) // 8
    if length and length > byte_len:
        byte_len = length
    return n.to_bytes(byte_len, 'big')
