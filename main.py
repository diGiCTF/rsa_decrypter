#!/usr/bin/env python3
"""
RSA CTF Decrypter
Ultimate tool for solving RSA challenges in CTFs.

Author: Jeff's CTF Toolkit
"""

import sys
import os
import json
import argparse

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.convert import parse_number, try_decode_plaintext, export_results
from utils.math_utils import long_to_bytes
from solver import RSASolver


BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║                    RSA CTF DECRYPTER                          ║
║              Ultimate RSA Challenge Solver                    ║
╚═══════════════════════════════════════════════════════════════╝
"""

VARIABLES = [
    ('n', 'Modulus (n = p * q)'),
    ('e', 'Public exponent'),
    ('d', 'Private exponent'),
    ('c', 'Ciphertext'),
    ('p', 'Prime factor p'),
    ('q', 'Prime factor q'),
    ('phi', 'Totient φ(n) = (p-1)(q-1)'),
    ('dp', 'CRT exponent dp = d mod (p-1)'),
    ('dq', 'CRT exponent dq = d mod (q-1)'),
    ('qinv', 'CRT coefficient q^(-1) mod p'),
]


def get_input(prompt, default=None):
    """Get user input with support for multiline values."""
    try:
        value = input(prompt).strip()
        if not value:
            return default
        return value
    except EOFError:
        return default


def collect_variables():
    """Interactively collect RSA variables from user."""
    print("\n[*] Enter RSA values (press Enter to skip unknown values)")
    print("[*] Accepts: decimal, hex (0x...), or base64\n")
    
    values = {}
    
    for var_name, description in VARIABLES:
        prompt = f"  {var_name:6} ({description}): "
        raw = get_input(prompt)
        
        if raw:
            value = parse_number(raw)
            if value is not None:
                values[var_name] = value
                print(f"         └─ Parsed: {value.bit_length()} bits")
            else:
                print(f"         └─ [!] Could not parse value")
    
    return values


def select_attacks(solver):
    """Select appropriate attacks based on known variables."""
    attacks = []
    known = solver.known()
    
    # Factorization attacks (when we have n but not p, q)
    if 'n' in known and 'p' not in known and 'q' not in known:
        from attacks.factorization import (
            factordb_lookup, fermat_factor, pollard_rho, 
            pollard_p_minus_1, trial_division
        )
        
        attacks.append(('FactorDB Lookup', lambda: factordb_lookup(solver.get('n'))))
        attacks.append(('Trial Division', lambda: trial_division(solver.get('n'))))
        attacks.append(('Fermat Factorization', lambda: fermat_factor(solver.get('n'))))
        attacks.append(('Pollard Rho', lambda: pollard_rho(solver.get('n'))))
        attacks.append(('Pollard p-1', lambda: pollard_p_minus_1(solver.get('n'))))
    
    # dp/dq leak attacks
    if 'e' in known and 'n' in known:
        if 'dp' in known and 'p' not in known:
            from attacks.crt_leak import dp_leak_attack
            attacks.append(('dp Leak Attack', 
                          lambda: dp_leak_attack(solver.get('e'), solver.get('n'), solver.get('dp'))))
        
        if 'dq' in known and 'q' not in known:
            from attacks.crt_leak import dq_leak_attack
            attacks.append(('dq Leak Attack',
                          lambda: dq_leak_attack(solver.get('e'), solver.get('n'), solver.get('dq'))))
    
    # Wiener's attack (small d)
    if 'e' in known and 'n' in known and 'd' not in known:
        from attacks.small_d import wiener_attack
        attacks.append(('Wiener Attack (small d)',
                       lambda: wiener_attack(solver.get('e'), solver.get('n'))))
    
    # Small e attack
    if 'c' in known and 'e' in known and 'n' in known:
        e = solver.get('e')
        if e and e <= 17:
            from attacks.small_e import small_e_attack
            attacks.append((f'Small e Attack (e={e})',
                           lambda: small_e_attack(solver.get('c'), solver.get('e'), solver.get('n'))))
    
    return attacks


def run_attacks(solver, attacks):
    """Run selected attacks and update solver with results."""
    print(f"\n[*] Running {len(attacks)} applicable attacks...\n")
    
    for name, attack_func in attacks:
        print(f"\n{'='*50}")
        print(f"[*] Attack: {name}")
        print('='*50)
        
        try:
            result = attack_func()
            
            if result is not None:
                # Handle different result types
                if isinstance(result, tuple) and len(result) == 2:
                    # Likely (p, q) from factorization
                    p, q = result
                    if p and q:
                        # Verify
                        n = solver.get('n')
                        if n and p * q == n:
                            solver.set_var('p', p, is_derived=True)
                            solver.set_var('q', q, is_derived=True)
                            print(f"[+] SUCCESS! Found p and q")
                            solver.solve()  # Derive more vars
                            
                            if solver.can_decrypt():
                                return True
                        else:
                            solver.set_var('p', p, is_derived=True)
                            solver.set_var('q', q, is_derived=True)
                            solver.solve()
                            return True
                            
                elif isinstance(result, tuple) and len(result) == 3:
                    # Likely (d, p, q) from Wiener
                    d, p, q = result
                    solver.set_var('d', d, is_derived=True)
                    solver.set_var('p', p, is_derived=True)
                    solver.set_var('q', q, is_derived=True)
                    print(f"[+] SUCCESS! Found d, p, and q")
                    solver.solve()
                    return True
                    
                elif isinstance(result, int):
                    # Likely plaintext m from small e attack
                    solver.set_var('m', result, is_derived=True)
                    print(f"[+] SUCCESS! Found plaintext")
                    return True
                    
                elif isinstance(result, list):
                    # Multiple factors
                    if len(result) == 2:
                        solver.set_var('p', result[0], is_derived=True)
                        solver.set_var('q', result[1], is_derived=True)
                        solver.solve()
                        return True
                        
        except Exception as e:
            print(f"[!] Attack error: {e}")
            import traceback
            traceback.print_exc()
    
    return False


def decrypt_and_display(solver):
    """Decrypt and display the plaintext."""
    m = solver.get('m')
    
    if m is None:
        print("\n[!] Could not recover plaintext")
        return
    
    print("\n" + "=" * 60)
    print("DECRYPTION RESULT")
    print("=" * 60)
    
    # Display as integer
    print(f"\n[+] Plaintext (integer):")
    if m.bit_length() > 256:
        print(f"    {hex(m)[:50]}... ({m.bit_length()} bits)")
    else:
        print(f"    {m}")
        print(f"    {hex(m)}")
    
    # Try to decode as text
    decoded, fmt = try_decode_plaintext(m)
    
    if decoded:
        print(f"\n[+] Plaintext ({fmt}):")
        print("-" * 40)
        
        if fmt == 'hex':
            # Show as hex bytes
            print(f"    {decoded}")
            # Also try to show partial ASCII
            try:
                raw = long_to_bytes(m)
                printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
                print(f"\n[+] Printable characters:")
                print(f"    {printable}")
            except:
                pass
        else:
            # Show decoded text
            for line in decoded.split('\n'):
                print(f"    {line}")
        
        print("-" * 40)
    
    # Check for flag patterns
    flag_patterns = ['flag{', 'FLAG{', 'ctf{', 'CTF{', 'picoCTF{', 'HTB{', 'DUCTF{']
    if decoded and any(p in decoded for p in flag_patterns):
        print("\n[!] 🚩 FLAG DETECTED! 🚩")


def load_from_file(filepath):
    """Load variables from JSON file."""
    try:
        with open(filepath, 'r') as f:
            data = json.load(f)
        
        values = {}
        for key, value in data.items():
            if isinstance(value, str):
                values[key] = parse_number(value)
            elif isinstance(value, int):
                values[key] = value
        
        return values
    except Exception as e:
        print(f"[!] Error loading file: {e}")
        return {}


def main():
    parser = argparse.ArgumentParser(description='RSA CTF Decrypter')
    parser.add_argument('-f', '--file', help='Load variables from JSON file')
    parser.add_argument('-o', '--output', help='Export results to JSON file')
    parser.add_argument('-q', '--quiet', action='store_true', help='Less verbose output')
    parser.add_argument('--no-attacks', action='store_true', help='Skip automatic attacks')
    args = parser.parse_args()
    
    print(BANNER)
    
    # Collect variables
    if args.file:
        print(f"[*] Loading from {args.file}...")
        values = load_from_file(args.file)
    else:
        values = collect_variables()
    
    if not values:
        print("\n[!] No values provided. Exiting.")
        return
    
    # Create solver and load values
    solver = RSASolver(verbose=not args.quiet)
    solver.load_vars(**values)
    
    # Show what we have
    print(f"\n[*] Variables provided: {', '.join(solver.known())}")
    
    # First pass: derive what we can directly
    solver.solve()
    
    # Check if we can already decrypt
    if solver.get('m'):
        decrypt_and_display(solver)
        solver.summary()
        
        if args.output:
            export_results(solver.vars, args.output)
            print(f"\n[*] Results exported to {args.output}")
        return
    
    # Run attacks if needed
    if not args.no_attacks:
        attacks = select_attacks(solver)
        
        if attacks:
            print(f"\n[*] {len(attacks)} attacks available based on known variables")
            
            proceed = get_input("\n[?] Run attacks? (Y/n): ", 'y')
            
            if proceed.lower() != 'n':
                success = run_attacks(solver, attacks)
                
                # Final solve pass
                solver.solve()
    
    # Final decryption attempt
    if solver.get('m') or solver.can_decrypt():
        if not solver.get('m'):
            solver.solve()
        decrypt_and_display(solver)
    else:
        print("\n[!] Could not decrypt with available information")
        print("[*] Missing variables or attacks needed:")
        
        if solver.needs_factorization():
            print("    - Need to factor n (try: yafu, msieve, or FactorDB)")
        if not solver.get('d') and not solver.get('phi'):
            print("    - Need d or φ(n) to decrypt")
        if not solver.get('e'):
            print("    - Need public exponent e")
    
    # Show summary
    solver.summary()
    
    # Export if requested
    if args.output:
        export_results(solver.vars, args.output)
        print(f"\n[*] Results exported to {args.output}")


if __name__ == '__main__':
    main()
