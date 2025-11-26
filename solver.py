"""
RSA relationship solver.
Automatically derives missing variables from known ones.
"""

import sys
sys.path.insert(0, '.')
from utils.math_utils import modinv, gcd


class RSASolver:
    """Solver that automatically derives RSA variables from known values."""
    
    def __init__(self, verbose=True):
        self.verbose = verbose
        self.vars = {
            'n': None,      # Modulus
            'e': None,      # Public exponent
            'd': None,      # Private exponent
            'c': None,      # Ciphertext
            'p': None,      # Prime factor 1
            'q': None,      # Prime factor 2
            'phi': None,    # Totient φ(n)
            'dp': None,     # d mod (p-1)
            'dq': None,     # d mod (q-1)
            'qinv': None,   # q^(-1) mod p
            'm': None,      # Plaintext
        }
        self.derived = set()  # Track which vars we derived
    
    def log(self, msg):
        """Print if verbose mode."""
        if self.verbose:
            print(msg)
    
    def set_var(self, name, value, is_derived=False):
        """Set a variable value."""
        if value is not None and self.vars.get(name) is None:
            self.vars[name] = value
            if is_derived:
                self.derived.add(name)
                self.log(f"[+] Derived {name}")
            return True
        return False
    
    def get(self, name):
        """Get a variable value."""
        return self.vars.get(name)
    
    def known(self):
        """Return set of known variable names."""
        return {k for k, v in self.vars.items() if v is not None}
    
    def missing(self):
        """Return set of missing variable names."""
        return {k for k, v in self.vars.items() if v is None}
    
    def load_vars(self, **kwargs):
        """Load multiple variables at once."""
        for name, value in kwargs.items():
            if name in self.vars and value is not None:
                self.vars[name] = value
    
    def solve(self, max_iterations=10):
        """
        Iteratively derive as many variables as possible.
        Returns True if we derived something new, False otherwise.
        """
        self.log("\n[*] Solving RSA relationships...")
        
        derived_any = False
        
        for _ in range(max_iterations):
            derived_this_round = False
            
            # Derive n from p and q
            if self.get('p') and self.get('q') and not self.get('n'):
                n = self.get('p') * self.get('q')
                derived_this_round |= self.set_var('n', n, is_derived=True)
            
            # Derive p from n and q
            if self.get('n') and self.get('q') and not self.get('p'):
                if self.get('n') % self.get('q') == 0:
                    p = self.get('n') // self.get('q')
                    derived_this_round |= self.set_var('p', p, is_derived=True)
            
            # Derive q from n and p
            if self.get('n') and self.get('p') and not self.get('q'):
                if self.get('n') % self.get('p') == 0:
                    q = self.get('n') // self.get('p')
                    derived_this_round |= self.set_var('q', q, is_derived=True)
            
            # Derive phi from p and q
            if self.get('p') and self.get('q') and not self.get('phi'):
                phi = (self.get('p') - 1) * (self.get('q') - 1)
                derived_this_round |= self.set_var('phi', phi, is_derived=True)
            
            # Derive phi from n, e, d
            # e*d ≡ 1 (mod phi), so e*d - 1 is a multiple of phi
            if self.get('e') and self.get('d') and not self.get('phi'):
                # e*d - 1 = k*phi for some k
                # We can't directly get phi, but we can use it to factor n
                pass
            
            # Derive d from e and phi
            if self.get('e') and self.get('phi') and not self.get('d'):
                try:
                    if gcd(self.get('e'), self.get('phi')) == 1:
                        d = modinv(self.get('e'), self.get('phi'))
                        derived_this_round |= self.set_var('d', d, is_derived=True)
                except ValueError:
                    pass
            
            # Derive e from d and phi (less common, but possible)
            if self.get('d') and self.get('phi') and not self.get('e'):
                try:
                    if gcd(self.get('d'), self.get('phi')) == 1:
                        e = modinv(self.get('d'), self.get('phi'))
                        derived_this_round |= self.set_var('e', e, is_derived=True)
                except ValueError:
                    pass
            
            # Derive dp from d and p
            if self.get('d') and self.get('p') and not self.get('dp'):
                dp = self.get('d') % (self.get('p') - 1)
                derived_this_round |= self.set_var('dp', dp, is_derived=True)
            
            # Derive dq from d and q
            if self.get('d') and self.get('q') and not self.get('dq'):
                dq = self.get('d') % (self.get('q') - 1)
                derived_this_round |= self.set_var('dq', dq, is_derived=True)
            
            # Derive qinv from p and q
            if self.get('p') and self.get('q') and not self.get('qinv'):
                try:
                    qinv = modinv(self.get('q'), self.get('p'))
                    derived_this_round |= self.set_var('qinv', qinv, is_derived=True)
                except ValueError:
                    pass
            
            # Decrypt: derive m from c, d, n
            if self.get('c') and self.get('d') and self.get('n') and not self.get('m'):
                m = pow(self.get('c'), self.get('d'), self.get('n'))
                derived_this_round |= self.set_var('m', m, is_derived=True)
            
            # Decrypt with CRT: derive m from c, dp, dq, p, q
            if (self.get('c') and self.get('dp') and self.get('dq') and 
                self.get('p') and self.get('q') and not self.get('m')):
                
                c, dp, dq, p, q = (self.get('c'), self.get('dp'), 
                                   self.get('dq'), self.get('p'), self.get('q'))
                
                m1 = pow(c, dp, p)
                m2 = pow(c, dq, q)
                
                qinv = self.get('qinv')
                if qinv is None:
                    try:
                        qinv = modinv(q, p)
                    except ValueError:
                        qinv = None
                
                if qinv is not None:
                    h = (qinv * (m1 - m2)) % p
                    m = m2 + h * q
                    derived_this_round |= self.set_var('m', m, is_derived=True)
            
            # Encrypt: derive c from m, e, n (for verification)
            if self.get('m') and self.get('e') and self.get('n') and not self.get('c'):
                c = pow(self.get('m'), self.get('e'), self.get('n'))
                derived_this_round |= self.set_var('c', c, is_derived=True)
            
            derived_any |= derived_this_round
            
            if not derived_this_round:
                break
        
        return derived_any
    
    def can_decrypt(self):
        """Check if we have enough info to decrypt."""
        # Method 1: Standard decryption
        if self.get('c') and self.get('d') and self.get('n'):
            return True
        
        # Method 2: CRT decryption
        if (self.get('c') and self.get('dp') and self.get('dq') and 
            self.get('p') and self.get('q')):
            return True
        
        return False
    
    def can_factor(self):
        """Check if we can factor n."""
        return bool(self.get('p') and self.get('q'))
    
    def needs_factorization(self):
        """Check if we need to factor n to proceed."""
        if self.get('n') and not self.get('p') and not self.get('q'):
            return True
        return False
    
    def summary(self):
        """Print summary of known and derived variables."""
        print("\n" + "=" * 50)
        print("RSA Variable Summary")
        print("=" * 50)
        
        for name in ['n', 'e', 'd', 'c', 'p', 'q', 'phi', 'dp', 'dq', 'qinv', 'm']:
            value = self.get(name)
            if value is not None:
                # Truncate display for large numbers
                if value.bit_length() > 64:
                    display = f"0x{hex(value)[2:18]}...({value.bit_length()} bits)"
                else:
                    display = str(value)
                
                status = "[DERIVED]" if name in self.derived else "[INPUT]"
                print(f"  {name:6} = {display} {status}")
            else:
                print(f"  {name:6} = (unknown)")
        
        print("=" * 50)
