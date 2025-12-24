"""
Layer 5: AES-256-GCM Authenticated Encryption

Provides confidentiality AND integrity protection for message fragments.
Authentication tag ensures tampering is detected during decryption.
"""

import os
from dataclasses import dataclass
from typing import Tuple

# Use cryptography library for AES-GCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Constants
AES_KEY_SIZE = 32       # 256 bits
AES_NONCE_SIZE = 12     # 96 bits (standard for GCM)
AES_TAG_SIZE = 16       # 128 bits authentication tag


@dataclass
class AESEncryptedData:
    """Container for AES-GCM encrypted data."""
    nonce: bytes        # 12 bytes
    ciphertext: bytes   # Variable length
    # Note: auth_tag is appended to ciphertext by AESGCM
    
    def to_dict(self) -> dict:
        return {
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex()
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "AESEncryptedData":
        return cls(
            nonce=bytes.fromhex(data["nonce"]),
            ciphertext=bytes.fromhex(data["ciphertext"])
        )


def encrypt_aes_gcm(
    key: bytes,
    plaintext: bytes,
    aad: bytes = None
) -> AESEncryptedData:
    """
    Encrypt data with AES-256-GCM.
    
    Args:
        key: 32-byte AES-256 key
        plaintext: Data to encrypt
        aad: Additional Authenticated Data (optional, not encrypted but authenticated)
    
    Returns:
        AESEncryptedData containing nonce and ciphertext (with appended auth tag)
    
    Raises:
        ValueError: If key is wrong size
    """
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"AES key must be {AES_KEY_SIZE} bytes, got {len(key)}")
    
    # Generate random nonce (never reuse with same key!)
    nonce = os.urandom(AES_NONCE_SIZE)
    
    # Create cipher and encrypt
    aesgcm = AESGCM(key)
    
    # AESGCM.encrypt() appends the auth tag to the ciphertext
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
    
    return AESEncryptedData(
        nonce=nonce,
        ciphertext=ciphertext_with_tag
    )


def decrypt_aes_gcm(
    key: bytes,
    encrypted_data: AESEncryptedData,
    aad: bytes = None
) -> bytes:
    """
    Decrypt data with AES-256-GCM.
    
    Args:
        key: 32-byte AES-256 key
        encrypted_data: AESEncryptedData from encrypt_aes_gcm
        aad: Additional Authenticated Data (must match encryption)
    
    Returns:
        Decrypted plaintext
    
    Raises:
        ValueError: If key is wrong size
        cryptography.exceptions.InvalidTag: If authentication fails (tampering detected)
    """
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"AES key must be {AES_KEY_SIZE} bytes, got {len(key)}")
    
    aesgcm = AESGCM(key)
    
    # decrypt() verifies auth tag and raises InvalidTag if tampered
    plaintext = aesgcm.decrypt(
        encrypted_data.nonce,
        encrypted_data.ciphertext,
        aad
    )
    
    return plaintext


def encrypt_fragment(
    key: bytes,
    fragment: bytes,
    fragment_index: int
) -> AESEncryptedData:
    """
    Encrypt a message fragment with fragment-specific AAD.
    
    Args:
        key: 32-byte AES-256 key (derived from VDF output)
        fragment: Fragment plaintext
        fragment_index: Index of this fragment (used in AAD)
    
    Returns:
        AESEncryptedData for this fragment
    """
    aad = f"TBMH-VDF-v2|fragment:{fragment_index}".encode('utf-8')
    return encrypt_aes_gcm(key, fragment, aad)


def decrypt_fragment(
    key: bytes,
    encrypted_data: AESEncryptedData,
    fragment_index: int
) -> bytes:
    """
    Decrypt a message fragment with fragment-specific AAD.
    
    Args:
        key: 32-byte AES-256 key (derived from VDF output)
        encrypted_data: AESEncryptedData for this fragment
        fragment_index: Index of this fragment (must match encryption)
    
    Returns:
        Decrypted fragment plaintext
    
    Raises:
        cryptography.exceptions.InvalidTag: If authentication fails
    """
    aad = f"TBMH-VDF-v2|fragment:{fragment_index}".encode('utf-8')
    return decrypt_aes_gcm(key, encrypted_data, aad)
