"""
Dilithium-3 Digital Signatures (NIST ML-DSA-65)

Provides sender authentication for encrypted messages.
Quantum-resistant signature scheme based on lattice problems.

Security: 128-bit post-quantum security
"""

import os
import hashlib
from dataclasses import dataclass
from typing import Tuple, Optional

# Try to import pqcrypto for real Dilithium/ML-DSA implementation
# Supports both old API (dilithium3) and new NIST API (ml_dsa_65)
DILITHIUM_AVAILABLE = False
DILITHIUM_API_VERSION = None
dilithium_module = None

try:
    # Try new NIST API first (pqcrypto >= 0.3)
    from pqcrypto.sign import ml_dsa_65 as dilithium_module
    DILITHIUM_AVAILABLE = True
    DILITHIUM_API_VERSION = "new"  # Uses sign(secret_key, message)
    # ML-DSA-65 key sizes
    DILITHIUM_PUBLIC_KEY_SIZE = 1952
    DILITHIUM_PRIVATE_KEY_SIZE = 4032
    DILITHIUM_SIGNATURE_SIZE = 3309
except ImportError:
    try:
        # Try old API (pqcrypto < 0.3)
        from pqcrypto.sign import dilithium3 as dilithium_module
        DILITHIUM_AVAILABLE = True
        DILITHIUM_API_VERSION = "old"
        # Old Dilithium-3 key sizes
        DILITHIUM_PUBLIC_KEY_SIZE = 2592
        DILITHIUM_PRIVATE_KEY_SIZE = 4864
        DILITHIUM_SIGNATURE_SIZE = 3293
    except ImportError:
        # Fallback to simulated
        DILITHIUM_PUBLIC_KEY_SIZE = 1952
        DILITHIUM_PRIVATE_KEY_SIZE = 4032
        DILITHIUM_SIGNATURE_SIZE = 3309
        print("Warning: pqcrypto.sign not available, using simulated Dilithium (NOT SECURE)")


@dataclass
class DilithiumPublicKey:
    """Dilithium-3 public key for signature verification."""
    key_bytes: bytes  # 2592 bytes
    
    def to_bytes(self) -> bytes:
        return self.key_bytes
    
    @classmethod
    def from_bytes(cls, data: bytes) -> "DilithiumPublicKey":
        return cls(key_bytes=data)


@dataclass
class DilithiumPrivateKey:
    """Dilithium-3 private key for signing."""
    key_bytes: bytes  # 4864 bytes
    public_key: Optional[DilithiumPublicKey] = None
    
    def to_bytes(self) -> bytes:
        return self.key_bytes
    
    @classmethod
    def from_bytes(cls, data: bytes, public_key: Optional[DilithiumPublicKey] = None) -> "DilithiumPrivateKey":
        return cls(key_bytes=data, public_key=public_key)


@dataclass
class Signature:
    """Digital signature container."""
    algorithm: str
    signature_bytes: bytes
    message_hash: bytes
    signer_fingerprint: str
    timestamp: int
    
    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "signature": self.signature_bytes.hex(),
            "message_hash": self.message_hash.hex(),
            "signer_fingerprint": self.signer_fingerprint,
            "timestamp": self.timestamp
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "Signature":
        return cls(
            algorithm=data["algorithm"],
            signature_bytes=bytes.fromhex(data["signature"]),
            message_hash=bytes.fromhex(data["message_hash"]),
            signer_fingerprint=data["signer_fingerprint"],
            timestamp=data["timestamp"]
        )


def generate_keypair() -> Tuple[DilithiumPublicKey, DilithiumPrivateKey]:
    """
    Generate a Dilithium-3 key pair for signing.
    
    Returns:
        Tuple of (public_key, private_key)
    """
    if DILITHIUM_AVAILABLE:
        public_bytes, private_bytes = dilithium_module.generate_keypair()
        public_key = DilithiumPublicKey(key_bytes=public_bytes)
        private_key = DilithiumPrivateKey(key_bytes=private_bytes, public_key=public_key)
    else:
        # Simulated fallback (NOT SECURE - for testing only)
        seed = os.urandom(32)
        
        public_bytes = _derive_simulated_key(seed, DILITHIUM_PUBLIC_KEY_SIZE, b"dil_pub")
        private_bytes = _derive_simulated_key(seed, DILITHIUM_PRIVATE_KEY_SIZE, b"dil_priv")
        
        public_key = DilithiumPublicKey(key_bytes=public_bytes)
        private_key = DilithiumPrivateKey(key_bytes=private_bytes, public_key=public_key)
    
    return public_key, private_key


def sign(
    message: bytes,
    private_key: DilithiumPrivateKey,
    signer_fingerprint: str = "",
    timestamp: int = 0
) -> Signature:
    """
    Sign a message with Dilithium-3.
    
    Args:
        message: Message to sign
        private_key: Signer's Dilithium private key
        signer_fingerprint: Optional key fingerprint for identification
        timestamp: Optional Unix timestamp
    
    Returns:
        Signature object
    """
    import time
    
    if timestamp == 0:
        timestamp = int(time.time())
    
    message_hash = hashlib.sha256(message).digest()
    
    if DILITHIUM_AVAILABLE:
        signature_bytes = dilithium_module.sign(private_key.key_bytes, message)
    else:
        # Simulated fallback (NOT SECURE)
        # Real Dilithium produces ~3293 byte signatures
        signature_bytes = _simulate_sign(message, private_key.key_bytes)
    
    return Signature(
        algorithm="ML-DSA-65" if DILITHIUM_AVAILABLE else "Simulated-Dilithium",
        signature_bytes=signature_bytes,
        message_hash=message_hash,
        signer_fingerprint=signer_fingerprint,
        timestamp=timestamp
    )


def verify(
    message: bytes,
    signature: Signature,
    public_key: DilithiumPublicKey
) -> bool:
    """
    Verify a Dilithium-3 signature.
    
    Args:
        message: Original message
        signature: Signature to verify
        public_key: Signer's Dilithium public key
    
    Returns:
        True if signature is valid, False otherwise
    """
    # First verify message hash matches
    expected_hash = hashlib.sha256(message).digest()
    if expected_hash != signature.message_hash:
        return False
    
    if DILITHIUM_AVAILABLE:
        try:
            dilithium_module.verify(public_key.key_bytes, message, signature.signature_bytes)
            return True
        except Exception:
            return False
    else:
        # Simulated fallback (NOT SECURE)
        return _simulate_verify(message, signature.signature_bytes, public_key.key_bytes)


def _derive_simulated_key(seed: bytes, length: int, domain: bytes) -> bytes:
    """Derive simulated key bytes - NOT SECURE."""
    result = b''
    counter = 0
    
    while len(result) < length:
        counter_bytes = counter.to_bytes(4, byteorder='big')
        block = hashlib.sha256(seed + domain + counter_bytes).digest()
        result += block
        counter += 1
    
    return result[:length]


def _simulate_sign(message: bytes, private_key: bytes) -> bytes:
    """Simulated signing - NOT SECURE, for testing only."""
    # Create a deterministic "signature" from message + private key
    combined = hashlib.sha256(message + private_key[:64]).digest()
    
    # Expand to expected signature size
    return _derive_simulated_key(combined, DILITHIUM_SIGNATURE_SIZE, b"sig")


def _simulate_verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Simulated verification - NOT SECURE, for testing only."""
    # In simulation, we can't truly verify without private key
    # This is a placeholder that always returns True for valid-looking signatures
    # Real implementation MUST use actual Dilithium
    
    # Basic sanity check: signature should be non-empty
    return len(signature) > 0 and len(public_key) > 0


def get_key_sizes() -> dict:
    """Get Dilithium-3 key sizes."""
    return {
        "public_key": DILITHIUM_PUBLIC_KEY_SIZE,
        "private_key": DILITHIUM_PRIVATE_KEY_SIZE,
        "signature": DILITHIUM_SIGNATURE_SIZE,
        "real_dilithium_available": DILITHIUM_AVAILABLE
    }
