"""
Layer 1: Kyber-1024 KEM (Post-Quantum Key Encapsulation)

NIST ML-KEM standard for quantum-resistant key exchange.
Uses pqcrypto or fallback pure-Python implementation.

Security: 256-bit classical, 128-bit post-quantum
"""

import os
import hashlib
from dataclasses import dataclass
from typing import Tuple, Optional

# Try to import pqcrypto for real Kyber implementation
# Supports both old API (kyber1024) and new NIST API (ml_kem_1024)
KYBER_AVAILABLE = False
KYBER_API_VERSION = None
kyber_module = None

try:
    # Try old API first (pqcrypto < 0.3)
    from pqcrypto.kem import kyber1024 as kyber_module
    KYBER_AVAILABLE = True
    KYBER_API_VERSION = "old"  # Uses encapsulate/decapsulate
except ImportError:
    try:
        # Try new NIST API (pqcrypto >= 0.3)
        from pqcrypto.kem import ml_kem_1024 as kyber_module
        KYBER_AVAILABLE = True
        KYBER_API_VERSION = "new"  # Uses encrypt/decrypt
    except ImportError:
        print("Warning: pqcrypto not available, using simulated Kyber (NOT SECURE)")


# Key sizes for Kyber-1024 (NIST ML-KEM-1024)
KYBER_PUBLIC_KEY_SIZE = 1568
KYBER_PRIVATE_KEY_SIZE = 3168
KYBER_CIPHERTEXT_SIZE = 1568
KYBER_SHARED_SECRET_SIZE = 32


@dataclass
class KyberPublicKey:
    """Kyber-1024 public key for encapsulation."""
    key_bytes: bytes  # 1568 bytes
    
    def __post_init__(self):
        if len(self.key_bytes) != KYBER_PUBLIC_KEY_SIZE and KYBER_AVAILABLE:
            # Only validate if real Kyber is available
            raise ValueError(f"Public key must be {KYBER_PUBLIC_KEY_SIZE} bytes")
    
    def to_bytes(self) -> bytes:
        return self.key_bytes
    
    @classmethod
    def from_bytes(cls, data: bytes) -> "KyberPublicKey":
        return cls(key_bytes=data)


@dataclass  
class KyberPrivateKey:
    """Kyber-1024 private key for decapsulation."""
    key_bytes: bytes  # 3168 bytes
    public_key: Optional[KyberPublicKey] = None
    
    def __post_init__(self):
        if len(self.key_bytes) != KYBER_PRIVATE_KEY_SIZE and KYBER_AVAILABLE:
            # Only validate if real Kyber is available
            raise ValueError(f"Private key must be {KYBER_PRIVATE_KEY_SIZE} bytes")
    
    def to_bytes(self) -> bytes:
        return self.key_bytes
    
    @classmethod
    def from_bytes(cls, data: bytes, public_key: Optional[KyberPublicKey] = None) -> "KyberPrivateKey":
        return cls(key_bytes=data, public_key=public_key)


def generate_keypair() -> Tuple[KyberPublicKey, KyberPrivateKey]:
    """
    Generate a Kyber-1024 key pair.
    
    Returns:
        Tuple of (public_key, private_key)
    """
    if KYBER_AVAILABLE:
        # Use real Kyber-1024 (works with both API versions)
        public_bytes, private_bytes = kyber_module.generate_keypair()
        public_key = KyberPublicKey(key_bytes=public_bytes)
        private_key = KyberPrivateKey(key_bytes=private_bytes, public_key=public_key)
    else:
        # Simulated fallback (NOT SECURE - for testing only)
        # Uses random bytes + hashing to simulate key structure
        seed = os.urandom(32)
        
        # Derive "public key" - deterministically from seed
        public_bytes = _derive_simulated_key(seed, KYBER_PUBLIC_KEY_SIZE, b"public")
        
        # "Private key" contains seed + public key info
        private_bytes = _derive_simulated_key(seed, KYBER_PRIVATE_KEY_SIZE, b"private")
        
        public_key = KyberPublicKey(key_bytes=public_bytes)
        private_key = KyberPrivateKey(key_bytes=private_bytes, public_key=public_key)
    
    return public_key, private_key


def encapsulate(public_key: KyberPublicKey) -> Tuple[bytes, bytes]:
    """
    Encapsulate: Generate shared secret using recipient's public key.
    
    Args:
        public_key: Recipient's Kyber public key
    
    Returns:
        Tuple of (kem_ciphertext, shared_secret)
        - kem_ciphertext: 1568 bytes, sent with encrypted message
        - shared_secret: 32 bytes, never transmitted
    """
    if KYBER_AVAILABLE:
        # Both APIs use same pattern but different function names
        if KYBER_API_VERSION == "old":
            ciphertext, shared_secret = kyber_module.encapsulate(public_key.key_bytes)
        else:  # new API
            ciphertext, shared_secret = kyber_module.encrypt(public_key.key_bytes)
    else:
        # Simulated fallback (NOT SECURE - for testing only)
        # Generate ephemeral random bytes
        ephemeral_random = os.urandom(32)
        
        # Embed ephemeral XOR'd with public key (simple obfuscation)
        # In real Kyber, ephemeral is encrypted with public key
        xor_mask = hashlib.sha256(public_key.key_bytes[:32]).digest()
        embedded = bytes(a ^ b for a, b in zip(ephemeral_random, xor_mask))
        
        # Build ciphertext: embedded ephemeral + padding
        padding = _derive_simulated_key(
            embedded + public_key.key_bytes[:32], 
            KYBER_CIPHERTEXT_SIZE - 32,
            b"ciphertext_pad"
        )
        ciphertext = embedded + padding
        
        # Shared secret derived from ephemeral + public key
        shared_secret = hashlib.sha256(
            ephemeral_random + public_key.key_bytes[:64]
        ).digest()
    
    return ciphertext, shared_secret


def decapsulate(ciphertext: bytes, private_key: KyberPrivateKey) -> bytes:
    """
    Decapsulate: Recover shared secret using private key.
    
    Args:
        ciphertext: KEM ciphertext from encapsulate (1568 bytes)
        private_key: Owner's Kyber private key
    
    Returns:
        32-byte shared secret (same as encapsulate produced)
    """
    if KYBER_AVAILABLE:
        # Both APIs use same pattern but different function names
        if KYBER_API_VERSION == "old":
            shared_secret = kyber_module.decapsulate(ciphertext, private_key.key_bytes)
        else:  # new API - NOTE: parameter order is (secret_key, ciphertext)
            shared_secret = kyber_module.decrypt(private_key.key_bytes, ciphertext)
    else:
        # Simulated fallback (NOT SECURE - for testing only)
        # Extract embedded ephemeral from ciphertext
        embedded = ciphertext[:32]
        
        # Recover ephemeral by XOR with mask
        # Use public key from private key if available
        if private_key.public_key:
            public_bytes = private_key.public_key.key_bytes
        else:
            # Derive public from private (simulated relationship)
            public_bytes = _derive_simulated_key(
                private_key.key_bytes[:32], 
                KYBER_PUBLIC_KEY_SIZE, 
                b"public"
            )
        
        xor_mask = hashlib.sha256(public_bytes[:32]).digest()
        ephemeral_random = bytes(a ^ b for a, b in zip(embedded, xor_mask))
        
        # Derive same shared secret
        shared_secret = hashlib.sha256(
            ephemeral_random + public_bytes[:64]
        ).digest()
    
    return shared_secret


def _derive_simulated_key(seed: bytes, length: int, domain: bytes) -> bytes:
    """
    Derive simulated key bytes using SHAKE256.
    For fallback simulation only - NOT SECURE.
    """
    import hashlib
    
    # Use SHA-256 in counter mode for simplicity
    result = b''
    counter = 0
    
    while len(result) < length:
        counter_bytes = counter.to_bytes(4, byteorder='big')
        block = hashlib.sha256(seed + domain + counter_bytes).digest()
        result += block
        counter += 1
    
    return result[:length]


# Utility functions
def get_key_sizes() -> dict:
    """Get Kyber-1024 key sizes."""
    return {
        "public_key": KYBER_PUBLIC_KEY_SIZE,
        "private_key": KYBER_PRIVATE_KEY_SIZE,
        "ciphertext": KYBER_CIPHERTEXT_SIZE,
        "shared_secret": KYBER_SHARED_SECRET_SIZE,
        "real_kyber_available": KYBER_AVAILABLE
    }


def validate_ciphertext(ciphertext: bytes) -> bool:
    """Validate KEM ciphertext length."""
    return len(ciphertext) == KYBER_CIPHERTEXT_SIZE or not KYBER_AVAILABLE
