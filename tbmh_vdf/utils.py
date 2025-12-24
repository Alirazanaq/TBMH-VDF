"""
Utility functions for TBMH-VDF encryption system.
Handles serialization, random generation, and helper functions.
"""

import os
import json
import base64
import hashlib
from typing import Any, Dict, List, Union
from dataclasses import dataclass, asdict


def generate_random_bytes(n: int) -> bytes:
    """Generate cryptographically secure random bytes."""
    return os.urandom(n)


def bytes_to_hex(data: bytes) -> str:
    """Convert bytes to hexadecimal string."""
    return data.hex()


def hex_to_bytes(hex_str: str) -> bytes:
    """Convert hexadecimal string to bytes."""
    return bytes.fromhex(hex_str)


def bytes_to_base64(data: bytes) -> str:
    """Convert bytes to base64 string."""
    return base64.b64encode(data).decode('utf-8')


def base64_to_bytes(b64_str: str) -> bytes:
    """Convert base64 string to bytes."""
    return base64.b64decode(b64_str.encode('utf-8'))


def compute_fingerprint(data: bytes, length: int = 12) -> str:
    """Compute a base64 fingerprint of data."""
    hash_bytes = hashlib.sha256(data).digest()[:length]
    return base64.b64encode(hash_bytes).decode('utf-8')


def int_to_bytes(value: int, length: int = 8) -> bytes:
    """Convert integer to bytes (big-endian)."""
    return value.to_bytes(length, byteorder='big')


def bytes_to_int(data: bytes) -> int:
    """Convert bytes to integer (big-endian)."""
    return int.from_bytes(data, byteorder='big')


def pad_message(message: bytes, block_size: int = 16) -> bytes:
    """PKCS7 padding for message alignment."""
    padding_length = block_size - (len(message) % block_size)
    return message + bytes([padding_length] * padding_length)


def unpad_message(padded: bytes) -> bytes:
    """Remove PKCS7 padding from message."""
    padding_length = padded[-1]
    return padded[:-padding_length]


def split_into_chunks(data: bytes, num_chunks: int) -> List[bytes]:
    """Split data into approximately equal chunks."""
    if num_chunks <= 0:
        raise ValueError("Number of chunks must be positive")
    
    chunk_size = (len(data) + num_chunks - 1) // num_chunks
    chunks = []
    
    for i in range(num_chunks):
        start = i * chunk_size
        end = min(start + chunk_size, len(data))
        if start < len(data):
            chunks.append(data[start:end])
    
    return chunks


def join_chunks(chunks: List[bytes]) -> bytes:
    """Join chunks back into original data."""
    return b''.join(chunks)


class JSONEncoder(json.JSONEncoder):
    """Custom JSON encoder for bytes and dataclasses."""
    
    def default(self, obj: Any) -> Any:
        if isinstance(obj, bytes):
            return {"__bytes__": bytes_to_base64(obj)}
        if hasattr(obj, '__dataclass_fields__'):
            return asdict(obj)
        return super().default(obj)


def json_decoder_hook(obj: Dict) -> Any:
    """Custom JSON decoder for bytes."""
    if "__bytes__" in obj:
        return base64_to_bytes(obj["__bytes__"])
    return obj


def serialize_to_json(data: Any) -> str:
    """Serialize data to JSON string."""
    return json.dumps(data, cls=JSONEncoder, indent=2)


def deserialize_from_json(json_str: str) -> Any:
    """Deserialize JSON string to data."""
    return json.loads(json_str, object_hook=json_decoder_hook)


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


def zeroize(data: bytearray) -> None:
    """Securely zeroize sensitive data in memory."""
    for i in range(len(data)):
        data[i] = 0
