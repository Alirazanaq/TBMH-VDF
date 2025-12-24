"""
TBMH-VDF: Quantum-Resistant Asymmetric Encryption System

A production-ready implementation combining:
- Kyber-1024 KEM (Post-Quantum Key Encapsulation)
- Salted HKDF (Defense-in-Depth Seed Derivation)
- 2^64 Path Space (128-bit post-quantum security per fragment)
- VDF Time-Lock (Sequential SHA-256 hash chains)
- AES-256-GCM (Authenticated Encryption)
- Dilithium-3 (Digital Signatures for sender authentication)

Author: Syed Ali Raza Naqvi
Version: 2.0-PQC
"""

from .core import TBMHVDF
from .keys import PublicKey, PrivateKey, Ciphertext, Signature

__version__ = "2.0.0"
__all__ = [
    "TBMHVDF",
    "PublicKey", 
    "PrivateKey",
    "Ciphertext",
    "Signature",
]
