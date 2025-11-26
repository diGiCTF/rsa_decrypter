"""
Conversion utilities for handling different input/output formats.
"""

import base64
import re
from .math_utils import long_to_bytes, bytes_to_long


def parse_number(s):
    """
    Parse a number from various formats:
    - Decimal: 12345
    - Hex: 0x1a2b or 1a2b (if contains a-f)
    - Base64: SGVsbG8= (if contains = or looks like base64)
    """
    if not s or not s.strip():
        return None
    
    s = s.strip()
    
    # Remove any whitespace/newlines (for multiline values)
    s = re.sub(r'\s+', '', s)
    
    # Hex format with prefix
    if s.lower().startswith('0x'):
        try:
            return int(s, 16)
        except ValueError:
            pass
    
    # Try decimal first
    try:
        return int(s)
    except ValueError:
        pass
    
    # Check if it looks like hex (contains only hex chars)
    if re.match(r'^[0-9a-fA-F]+$', s) and re.search(r'[a-fA-F]', s):
        try:
            return int(s, 16)
        except ValueError:
            pass
    
    # Try base64
    try:
        # Add padding if needed
        padded = s + '=' * (4 - len(s) % 4) if len(s) % 4 else s
        decoded = base64.b64decode(padded)
        return bytes_to_long(decoded)
    except Exception:
        pass
    
    # Try as raw bytes/string
    try:
        return bytes_to_long(s.encode())
    except Exception:
        pass
    
    return None


def format_number(n, fmt='auto'):
    """Format a number for display."""
    if n is None:
        return "None"
    
    if fmt == 'decimal':
        return str(n)
    elif fmt == 'hex':
        return hex(n)
    elif fmt == 'auto':
        # Use hex for large numbers
        if n.bit_length() > 64:
            return hex(n)
        return str(n)
    return str(n)


def try_decode_plaintext(m):
    """
    Try to decode plaintext integer to readable format.
    Returns (decoded_string, format_type) or (hex_string, 'hex').
    """
    if m is None:
        return None, None
    
    try:
        plaintext_bytes = long_to_bytes(m)
        
        # Try UTF-8 decode
        try:
            decoded = plaintext_bytes.decode('utf-8')
            # Check if mostly printable
            printable_ratio = sum(1 for c in decoded if c.isprintable() or c in '\n\r\t') / len(decoded)
            if printable_ratio > 0.85:
                return decoded, 'ascii'
        except UnicodeDecodeError:
            pass
        
        # Try latin-1 (always succeeds)
        decoded = plaintext_bytes.decode('latin-1')
        printable_ratio = sum(1 for c in decoded if c.isprintable() or c in '\n\r\t') / len(decoded)
        if printable_ratio > 0.85:
            return decoded, 'latin-1'
        
        # Return as hex
        return plaintext_bytes.hex(), 'hex'
        
    except Exception:
        return hex(m), 'hex'


def read_from_file(filepath):
    """Read a number from a file."""
    try:
        with open(filepath, 'r') as f:
            content = f.read()
        return parse_number(content)
    except Exception as e:
        print(f"[!] Error reading file: {e}")
        return None


def export_results(results, filepath):
    """Export results to JSON file."""
    import json
    
    # Convert large integers to hex strings for JSON
    output = {}
    for key, value in results.items():
        if isinstance(value, int) and value.bit_length() > 53:
            output[key] = hex(value)
        else:
            output[key] = value
    
    with open(filepath, 'w') as f:
        json.dump(output, f, indent=2)
    
    return filepath
