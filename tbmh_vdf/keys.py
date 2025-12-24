"""
Key structures for TBMH-VDF encryption system.

Contains PublicKey, PrivateKey, Ciphertext, EncryptedFragment data structures
with serialization support for JSON and PEM formats.
"""

import os
import json
import time
import base64
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any

from .kyber import (
    KyberPublicKey, KyberPrivateKey,
    generate_keypair as kyber_generate_keypair,
    KYBER_PUBLIC_KEY_SIZE, KYBER_PRIVATE_KEY_SIZE
)
from .signatures import (
    DilithiumPublicKey, DilithiumPrivateKey,
    generate_keypair as dilithium_generate_keypair,
    Signature,
    DILITHIUM_PUBLIC_KEY_SIZE, DILITHIUM_PRIVATE_KEY_SIZE
)
from .aes_gcm import AESEncryptedData


# Version identifier for ciphertext format
CIPHERTEXT_VERSION = "TBMH-VDF-2.0-PQC"


@dataclass
class VDFParams:
    """VDF configuration parameters."""
    k: int = 4          # Number of fragments
    d: int = 10000      # VDF depth (iterations per step)
    steps: int = 6      # Timeline steps per fragment
    branches: int = 7   # Branches per step


@dataclass
class EncryptedFragment:
    """Container for an encrypted message fragment."""
    nonce: bytes                    # 12 bytes - AES-GCM nonce
    ciphertext: bytes               # Variable - AES-GCM encrypted data + tag
    final_hashes: List[bytes]       # 6 × 32 bytes - VDF chain endpoints
    
    def to_dict(self) -> dict:
        return {
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex(),
            "final_hashes": [h.hex() for h in self.final_hashes]
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedFragment":
        return cls(
            nonce=bytes.fromhex(data["nonce"]),
            ciphertext=bytes.fromhex(data["ciphertext"]),
            final_hashes=[bytes.fromhex(h) for h in data["final_hashes"]]
        )


@dataclass
class PublicKey:
    """
    TBMH-VDF Public Key for encryption and signature verification.
    
    Components:
    - kyber_public: Kyber-1024 encapsulation key (1568 bytes)
    - dilithium_public: Dilithium-3 verification key (2592 bytes)
    - fingerprint: Base64 key identifier
    - vdf_params: Default VDF parameters
    """
    kyber_public: KyberPublicKey
    dilithium_public: DilithiumPublicKey
    fingerprint: str
    vdf_params: VDFParams = field(default_factory=VDFParams)
    version: str = CIPHERTEXT_VERSION
    created_at: int = 0
    
    def __post_init__(self):
        if self.created_at == 0:
            self.created_at = int(time.time())
    
    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "fingerprint": self.fingerprint,
            "kyber_public": self.kyber_public.key_bytes.hex(),
            "dilithium_public": self.dilithium_public.key_bytes.hex(),
            "vdf_params": {
                "k": self.vdf_params.k,
                "d": self.vdf_params.d,
                "steps": self.vdf_params.steps,
                "branches": self.vdf_params.branches
            },
            "created_at": self.created_at
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "PublicKey":
        return cls(
            kyber_public=KyberPublicKey(bytes.fromhex(data["kyber_public"])),
            dilithium_public=DilithiumPublicKey(bytes.fromhex(data["dilithium_public"])),
            fingerprint=data["fingerprint"],
            vdf_params=VDFParams(**data.get("vdf_params", {})),
            version=data.get("version", CIPHERTEXT_VERSION),
            created_at=data.get("created_at", 0)
        )
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
    
    @classmethod
    def from_json(cls, json_str: str) -> "PublicKey":
        return cls.from_dict(json.loads(json_str))
    
    def to_pem(self) -> str:
        """Export as PEM-formatted string."""
        key_bytes = self.kyber_public.key_bytes + self.dilithium_public.key_bytes
        b64 = base64.b64encode(key_bytes).decode('utf-8')
        
        # Split into 64-char lines
        lines = [b64[i:i+64] for i in range(0, len(b64), 64)]
        
        return (
            f"-----BEGIN TBMH-VDF PUBLIC KEY-----\n"
            f"Fingerprint: {self.fingerprint}\n"
            f"Version: {self.version}\n"
            f"\n".join(lines) + "\n"
            f"-----END TBMH-VDF PUBLIC KEY-----\n"
        )


@dataclass
class PrivateKey:
    """
    TBMH-VDF Private Key for decryption and signing.
    
    Components:
    - kyber_private: Kyber-1024 decapsulation key (3168 bytes)
    - dilithium_private: Dilithium-3 signing key (4864 bytes)
    - master_seed: Additional entropy (32 bytes)
    - public_key: Corresponding public key
    """
    kyber_private: KyberPrivateKey
    dilithium_private: DilithiumPrivateKey
    master_seed: bytes
    public_key: PublicKey
    created_at: int = 0
    
    def __post_init__(self):
        if self.created_at == 0:
            self.created_at = int(time.time())
    
    @property
    def fingerprint(self) -> str:
        return self.public_key.fingerprint
    
    def to_dict(self, include_private: bool = True) -> dict:
        """Convert to dictionary. Set include_private=False for safe logging."""
        result = {
            "fingerprint": self.fingerprint,
            "public_key": self.public_key.to_dict(),
            "created_at": self.created_at
        }
        
        if include_private:
            result.update({
                "kyber_private": self.kyber_private.key_bytes.hex(),
                "dilithium_private": self.dilithium_private.key_bytes.hex(),
                "master_seed": self.master_seed.hex()
            })
        
        return result
    
    @classmethod
    def from_dict(cls, data: dict) -> "PrivateKey":
        public_key = PublicKey.from_dict(data["public_key"])
        
        return cls(
            kyber_private=KyberPrivateKey(
                bytes.fromhex(data["kyber_private"]),
                public_key=public_key.kyber_public
            ),
            dilithium_private=DilithiumPrivateKey(
                bytes.fromhex(data["dilithium_private"]),
                public_key=public_key.dilithium_public
            ),
            master_seed=bytes.fromhex(data["master_seed"]),
            public_key=public_key,
            created_at=data.get("created_at", 0)
        )
    
    def to_json(self, include_private: bool = True) -> str:
        return json.dumps(self.to_dict(include_private), indent=2)
    
    @classmethod
    def from_json(cls, json_str: str) -> "PrivateKey":
        return cls.from_dict(json.loads(json_str))


@dataclass
class Ciphertext:
    """
    TBMH-VDF Ciphertext structure.
    
    Contains all information needed for decryption:
    - kem_ciphertext: Kyber-1024 KEM ciphertext
    - salt: Random salt for HKDF
    - encrypted_fragments: Shuffled encrypted message fragments
    - Metadata: version, params, timestamps
    """
    version: str
    kem_ciphertext: bytes           # 1568 bytes
    salt: bytes                     # 32 bytes
    num_fragments: int
    vdf_depth: int
    encrypted_fragments: List[EncryptedFragment]
    timestamp: int
    sender_fingerprint: Optional[str] = None
    signature: Optional[Signature] = None
    
    def to_dict(self) -> dict:
        result = {
            "version": self.version,
            "kem_ciphertext": self.kem_ciphertext.hex(),
            "salt": self.salt.hex(),
            "num_fragments": self.num_fragments,
            "vdf_depth": self.vdf_depth,
            "encrypted_fragments": [ef.to_dict() for ef in self.encrypted_fragments],
            "timestamp": self.timestamp
        }
        
        if self.sender_fingerprint:
            result["sender_fingerprint"] = self.sender_fingerprint
        
        if self.signature:
            result["signature"] = self.signature.to_dict()
        
        return result
    
    @classmethod
    def from_dict(cls, data: dict) -> "Ciphertext":
        signature = None
        if "signature" in data:
            signature = Signature.from_dict(data["signature"])
        
        return cls(
            version=data["version"],
            kem_ciphertext=bytes.fromhex(data["kem_ciphertext"]),
            salt=bytes.fromhex(data["salt"]),
            num_fragments=data["num_fragments"],
            vdf_depth=data["vdf_depth"],
            encrypted_fragments=[
                EncryptedFragment.from_dict(ef) for ef in data["encrypted_fragments"]
            ],
            timestamp=data["timestamp"],
            sender_fingerprint=data.get("sender_fingerprint"),
            signature=signature
        )
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
    
    @classmethod
    def from_json(cls, json_str: str) -> "Ciphertext":
        return cls.from_dict(json.loads(json_str))
    
    def get_size(self) -> int:
        """Calculate approximate ciphertext size in bytes."""
        base_size = len(self.kem_ciphertext) + len(self.salt)
        fragment_size = sum(
            len(ef.nonce) + len(ef.ciphertext) + sum(len(h) for h in ef.final_hashes)
            for ef in self.encrypted_fragments
        )
        return base_size + fragment_size


def generate_keypair(vdf_params: Optional[VDFParams] = None) -> tuple:
    """
    Generate a complete TBMH-VDF key pair.
    
    Args:
        vdf_params: Optional VDF parameters for the public key
    
    Returns:
        Tuple of (PublicKey, PrivateKey)
    """
    if vdf_params is None:
        vdf_params = VDFParams()
    
    # Generate Kyber-1024 key pair
    kyber_public, kyber_private = kyber_generate_keypair()
    
    # Generate Dilithium-3 key pair
    dilithium_public, dilithium_private = dilithium_generate_keypair()
    
    # Generate master seed
    master_seed = os.urandom(32)
    
    # Compute fingerprint
    combined = kyber_public.key_bytes + dilithium_public.key_bytes
    fingerprint = base64.b64encode(hashlib.sha256(combined).digest()[:12]).decode('utf-8')
    
    # Create public key
    public_key = PublicKey(
        kyber_public=kyber_public,
        dilithium_public=dilithium_public,
        fingerprint=fingerprint,
        vdf_params=vdf_params
    )
    
    # Create private key
    private_key = PrivateKey(
        kyber_private=kyber_private,
        dilithium_private=dilithium_private,
        master_seed=master_seed,
        public_key=public_key
    )
    
    return public_key, private_key
