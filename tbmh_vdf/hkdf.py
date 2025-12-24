"""
Layer 2: Salted HKDF (HMAC-based Key Derivation Function)

Defense-in-depth seed derivation that prevents precomputation attacks.
Uses random salt + shared secret to derive VDF seeds and AES keys.
"""

import hashlib
import hmac
from typing import List, Tuple


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """
    HKDF Extract step: PRK = HMAC-SHA256(salt, IKM)
    
    Args:
        salt: Random salt (should be 32 bytes, can be empty)
        ikm: Input keying material (shared secret)
    
    Returns:
        32-byte pseudorandom key (PRK)
    """
    if not salt:
        salt = b'\x00' * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """
    HKDF Expand step: Derive output keying material.
    
    Args:
        prk: Pseudorandom key from extract step
        info: Context/application-specific info
        length: Desired output length in bytes
    
    Returns:
        Derived key material of specified length
    """
    hash_len = 32  # SHA-256 output length
    n_blocks = (length + hash_len - 1) // hash_len
    
    if n_blocks > 255:
        raise ValueError("Cannot derive more than 255 * 32 = 8160 bytes")
    
    okm = b''
    t = b''
    
    for i in range(1, n_blocks + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    
    return okm[:length]


def hkdf(
    ikm: bytes, 
    salt: bytes, 
    info: bytes, 
    length: int = 32
) -> bytes:
    """
    Full HKDF: Extract-then-Expand.
    
    Args:
        ikm: Input keying material (e.g., shared secret from Kyber)
        salt: Random salt for this encryption
        info: Context string (e.g., "TBMH-VDF-v2|path|fragment:0")
        length: Desired output length
    
    Returns:
        Derived key material
    """
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


def derive_path_id(
    shared_secret: bytes, 
    salt: bytes, 
    fragment_index: int,
    path_space: int = 2**64
) -> int:
    """
    Derive path ID for a fragment from shared secret.
    
    Uses HKDF to deterministically derive path ID that only
    the private key holder can reproduce.
    
    Args:
        shared_secret: 32-byte shared secret from Kyber KEM
        salt: 32-byte random salt
        fragment_index: Index of the fragment (0 to k-1)
        path_space: Total path space (default: 2^64)
    
    Returns:
        Path ID in range [0, path_space)
    """
    info = f"TBMH-VDF-v2|path|fragment:{fragment_index}".encode('utf-8')
    derived = hkdf(shared_secret, salt, info, 8)  # 8 bytes = 64 bits
    path_id = int.from_bytes(derived, byteorder='big') % path_space
    return path_id


def derive_vdf_seed(
    shared_secret: bytes,
    salt: bytes,
    fragment_index: int,
    path_id: int
) -> bytes:
    """
    Derive VDF seed for a fragment.
    
    Args:
        shared_secret: 32-byte shared secret from Kyber KEM
        salt: 32-byte random salt
        fragment_index: Index of the fragment
        path_id: Assigned path ID for this fragment
    
    Returns:
        32-byte seed for VDF computation
    """
    info = f"TBMH-VDF-v2|seed|fragment:{fragment_index}|path:{path_id}".encode('utf-8')
    return hkdf(shared_secret, salt, info, 32)


def derive_aes_key(vdf_final_hash: bytes, salt: bytes) -> bytes:
    """
    Derive AES-256 key from VDF output.
    
    Args:
        vdf_final_hash: Final hash from VDF chain (32 bytes)
        salt: Original encryption salt
    
    Returns:
        32-byte AES-256 key
    """
    info = b"TBMH-VDF-v2|AES-256-GCM-KEY"
    return hkdf(vdf_final_hash, salt, info, 32)


def derive_all_fragment_seeds(
    shared_secret: bytes,
    salt: bytes,
    num_fragments: int
) -> Tuple[List[int], List[bytes]]:
    """
    Derive path IDs and VDF seeds for all fragments.
    
    Args:
        shared_secret: 32-byte shared secret from Kyber KEM
        salt: 32-byte random salt
        num_fragments: Number of message fragments (k)
    
    Returns:
        Tuple of (path_ids, vdf_seeds) lists
    """
    path_ids = []
    vdf_seeds = []
    
    for i in range(num_fragments):
        path_id = derive_path_id(shared_secret, salt, i)
        path_ids.append(path_id)
        
        seed = derive_vdf_seed(shared_secret, salt, i, path_id)
        vdf_seeds.append(seed)
    
    return path_ids, vdf_seeds
