<p align="center">
  <img src="https://img.shields.io/badge/python-3.8+-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs Welcome">
  <img src="https://img.shields.io/badge/CTF-Tool-red.svg" alt="CTF Tool">
</p>

<h1 align="center">🔐 RSA CTF Decrypter</h1>

<p align="center">
  <strong>The ultimate RSA challenge solver for CTF competitions</strong><br>
  Automatically determines attacks based on available variables and recovers plaintext
</p>

---

## ✨ Features

- 🧠 **Smart Variable Derivation** — Automatically computes missing RSA variables from known ones
- ⚔️ **10+ Attack Vectors** — Factorization, small exponent, CRT leaks, and multi-key attacks
- 🔄 **Multiple Input Formats** — Accepts decimal, hex (`0x...`), and base64 encoded values
- 🌐 **FactorDB Integration** — Automatically checks if `n` is already factored online
- 🚩 **Flag Detection** — Highlights when decrypted plaintext contains CTF flag patterns
- 📁 **JSON Support** — Load challenges from files, export results

---

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/rsa-ctf-decrypter.git
cd rsa-ctf-decrypter

# Install dependencies (optional but recommended)
pip install requests sympy

# Run interactive mode
python3 main.py
```

---

## 📖 Usage

### Interactive Mode

```bash
python3 main.py
```

```
╔═══════════════════════════════════════════════════════════════╗
║                    RSA CTF DECRYPTER                          ║
║              Ultimate RSA Challenge Solver                    ║
╚═══════════════════════════════════════════════════════════════╝

[*] Enter RSA values (press Enter to skip unknown values)
[*] Accepts: decimal, hex (0x...), or base64

  n      (Modulus): 90581
  e      (Public exponent): 17993
  d      (Private exponent): 
  c      (Ciphertext): 32834
  ...

[*] Variables provided: n, e, c
[*] 6 attacks available based on known variables

[?] Run attacks? (Y/n): y

[*] Attack: Wiener Attack (small d)
[+] Wiener's attack succeeded!
[+] Found d = 5

============================================================
DECRYPTION RESULT
============================================================

[+] Plaintext (integer): 1337
[+] Plaintext (hex): 0x539
```

### Load from JSON File

```bash
python3 main.py -f challenge.json
```

**challenge.json:**
```json
{
  "n": "0x9c3e8a2b...",
  "e": 65537,
  "c": "0x4a2f1b3c...",
  "dp": "0x1a3b5c7d..."
}
```

### Export Results

```bash
python3 main.py -f challenge.json -o results.json
```

### Command Line Options

| Flag | Description |
|------|-------------|
| `-f, --file` | Load variables from JSON file |
| `-o, --output` | Export all variables to JSON file |
| `-q, --quiet` | Less verbose output |
| `--no-attacks` | Skip automatic attacks (only derive variables) |

---

## 📊 Supported Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `n` | Modulus (p × q) | `0x9c3e8a2b...` |
| `e` | Public exponent | `65537` |
| `d` | Private exponent | — |
| `c` | Ciphertext | `0x4a2f1b3c...` |
| `p` | First prime factor | — |
| `q` | Second prime factor | — |
| `phi` | Totient φ(n) = (p-1)(q-1) | — |
| `dp` | CRT exponent: d mod (p-1) | `0x1a3b...` |
| `dq` | CRT exponent: d mod (q-1) | `0x2b4c...` |
| `qinv` | CRT coefficient: q⁻¹ mod p | — |

---

## ⚔️ Included Attacks

### 🔢 Factorization Attacks

| Attack | When It Works | Complexity |
|--------|---------------|------------|
| **FactorDB Lookup** | n is already factored online | O(1) |
| **Trial Division** | n has small prime factors | O(√n) |
| **Fermat Factorization** | p and q are close together | Fast |
| **Pollard's Rho** | n has medium-sized factors | O(n¼) |
| **Pollard's p-1** | p-1 or q-1 is B-smooth | O(B log n) |

### 🔑 Key Recovery Attacks

| Attack | When It Works |
|--------|---------------|
| **Wiener's Attack** | d < n^0.25 (unusually small private exponent) |
| **dp Leak Attack** | dp = d mod (p-1) is known |
| **dq Leak Attack** | dq = d mod (q-1) is known |

### 📉 Small Exponent Attacks

| Attack | When It Works |
|--------|---------------|
| **e-th Root Attack** | e is small (3, 5, 7...) and m^e < n |
| **Hastad Broadcast** | Same message encrypted with same small e to multiple moduli |

### 🔗 Multi-Key Attacks

| Attack | When It Works |
|--------|---------------|
| **Common Modulus** | Same n, different e values, same plaintext |
| **GCD Attack** | Multiple moduli share a prime factor |

---

## 🗂️ Project Structure

```
rsa_decrypter/
├── main.py                 # 🚀 Main entry point & CLI
├── solver.py               # 🧠 Variable relationship solver
├── attacks/
│   ├── __init__.py
│   ├── factorization.py    # Fermat, Pollard, FactorDB, Trial Division
│   ├── small_e.py          # Cube root, Hastad broadcast
│   ├── small_d.py          # Wiener's attack
│   ├── crt_leak.py         # dp/dq leak attacks
│   └── multi_key.py        # Common modulus, GCD, LSB oracle
├── utils/
│   ├── __init__.py
│   ├── math_utils.py       # GCD, modinv, iroot, Miller-Rabin, CRT
│   └── convert.py          # Hex/decimal/base64 conversion
├── test_rsa.py             # ✅ Test suite
├── requirements.txt        # 📦 Dependencies
└── README.md
```

---

## 🧪 Running Tests

```bash
python3 test_rsa.py
```

```
############################################################
# RSA CTF DECRYPTER - TEST SUITE
############################################################

TEST 1: Basic Decryption (p, q, e, c known)
[PASS] Basic decryption works!

TEST 2: Derive d from e and phi
[PASS] Derived d from phi!

TEST 3: dp Leak Attack
[PASS] dp leak attack works!

TEST 4: Wiener's Attack (small d)
[PASS] Wiener attack works!

TEST 5: Small e Attack (e=3)
[PASS] Small e attack works!

TEST 6: Common Modulus Attack
[PASS] Common modulus attack works!

TEST 7: Fermat Factorization (close primes)
[PASS] Fermat factorization works!

############################################################
# ALL TESTS COMPLETED
############################################################
```

---

## 💡 CTF Tips & Tricks

### 🔍 What to Look For

| Clue | Suggested Attack |
|------|------------------|
| Small n (< 512 bits) | Trial division, Fermat, or online factorization |
| e = 3 | Cube root attack |
| Very large e | Wiener's attack (small d) |
| dp or dq provided | CRT component leak attack |
| Multiple ciphertexts, same n | Common modulus attack |
| Multiple moduli | GCD attack (shared prime) |
| p ≈ q | Fermat factorization |

### 🎯 Attack Priority

1. **Always try FactorDB first** — Many CTFs use known factored numbers
2. **Check variable sizes** — They often hint at the intended attack
3. **Look for leaked CRT components** — dp/dq leaks are common
4. **Try Wiener if e looks suspicious** — Large e often means small d

---

## 🔧 Advanced Usage

### Extending with SageMath

For lattice-based attacks (Coppersmith, Boneh-Durfee), the tool will suggest using external tools:

```python
# For Coppersmith's attack on partial plaintext
# Use: https://github.com/mimoo/RSA-and-LLL-attacks

# For comprehensive RSA attacks
# Use: https://github.com/Ganapati/RsaCtfTool
```

### Programmatic Usage

```python
from solver import RSASolver
from attacks.factorization import fermat_factor
from attacks.small_d import wiener_attack

# Create solver and load variables
solver = RSASolver(verbose=True)
solver.load_vars(n=90581, e=17993, c=32834)

# Try Wiener's attack
result = wiener_attack(solver.get('e'), solver.get('n'))
if result:
    d, p, q = result
    solver.set_var('d', d, is_derived=True)
    solver.set_var('p', p, is_derived=True)
    solver.set_var('q', q, is_derived=True)

# Derive remaining variables and decrypt
solver.solve()
print(f"Plaintext: {solver.get('m')}")
```

---

## 📦 Dependencies

| Package | Purpose | Required |
|---------|---------|----------|
| Python 3.8+ | Runtime | ✅ Yes |
| `requests` | FactorDB API | ⭕ Optional |
| `sympy` | Advanced factorization | ⭕ Optional |
| `gmpy2` | Faster arithmetic | ⭕ Optional |

```bash
# Install all optional dependencies
pip install requests sympy gmpy2
```

---

## 🤝 Contributing

Contributions are welcome! Here are some ways you can help:

- 🐛 Report bugs and issues
- 💡 Suggest new attacks or features
- 📝 Improve documentation
- 🔧 Submit pull requests

### Adding a New Attack

1. Create your attack function in the appropriate module under `attacks/`
2. Add it to `attacks/__init__.py`
3. Update the attack selection logic in `main.py`
4. Add a test case in `test_rsa.py`

---

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- Inspired by [RsaCtfTool](https://github.com/Ganapati/RsaCtfTool)
- Mathematical foundations from various cryptography resources
- The CTF community for endless challenges to solve

---

<p align="center">
  <strong>Built for the CTF community</strong> 🏴‍☠️<br>
  <sub>Happy hacking!</sub>
</p>
