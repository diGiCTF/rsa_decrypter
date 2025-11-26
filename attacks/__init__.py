"""
RSA attack modules.
"""

from .factorization import (
    factordb_lookup,
    fermat_factor,
    pollard_rho,
    pollard_p_minus_1,
    trial_division,
    gcd_attack
)

from .small_e import (
    small_e_attack,
    hastad_broadcast,
    franklin_reiter_related_message
)

from .small_d import (
    wiener_attack,
    boneh_durfee
)

from .crt_leak import (
    dp_leak_attack,
    dq_leak_attack,
    dp_dq_leak_attack,
    decrypt_with_crt_components
)

from .multi_key import (
    common_modulus_attack,
    batch_gcd,
    lsb_oracle_attack
)

__all__ = [
    # Factorization
    'factordb_lookup', 'fermat_factor', 'pollard_rho', 
    'pollard_p_minus_1', 'trial_division', 'gcd_attack',
    
    # Small e
    'small_e_attack', 'hastad_broadcast', 'franklin_reiter_related_message',
    
    # Small d
    'wiener_attack', 'boneh_durfee',
    
    # CRT leaks
    'dp_leak_attack', 'dq_leak_attack', 'dp_dq_leak_attack',
    'decrypt_with_crt_components',
    
    # Multi-key
    'common_modulus_attack', 'batch_gcd', 'lsb_oracle_attack'
]
