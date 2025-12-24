"""
File Encryption Example for TBMH-VDF

Demonstrates encrypting and decrypting files with quantum-resistant encryption.
"""

import os
import sys
import time
import argparse
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from tbmh_vdf import TBMHVDF, PublicKey, PrivateKey


def encrypt_file(
    input_path: str,
    output_path: str,
    recipient_public_key: PublicKey,
    sender_private_key: PrivateKey = None,
    vdf_depth: int = 10000
):
    """
    Encrypt a file with TBMH-VDF.
    
    Args:
        input_path: Path to file to encrypt
        output_path: Path for encrypted output
        recipient_public_key: Recipient's public key
        sender_private_key: Optional sender's private key for signing
        vdf_depth: VDF depth parameter
    """
    print(f"Encrypting: {input_path}")
    
    # Read input file
    with open(input_path, 'rb') as f:
        plaintext = f.read()
    
    print(f"  File size: {len(plaintext)} bytes")
    
    # Determine fragment count based on file size
    if len(plaintext) < 1024:
        k = 2
    elif len(plaintext) < 10240:
        k = 4
    else:
        k = 8
    
    # Create crypto instance
    crypto = TBMHVDF(k=k, d=vdf_depth)
    
    # Encrypt
    start = time.perf_counter()
    ciphertext = crypto.encrypt(plaintext, recipient_public_key, sender_private_key)
    elapsed = time.perf_counter() - start
    
    # Save encrypted file
    with open(output_path, 'w') as f:
        f.write(ciphertext.to_json())
    
    output_size = os.path.getsize(output_path)
    print(f"  Encrypted to: {output_path}")
    print(f"  Encrypted size: {output_size} bytes")
    print(f"  Expansion: {output_size / len(plaintext):.2f}x")
    print(f"  Time: {elapsed*1000:.2f} ms")
    print(f"  Fragments: {k}, VDF depth: {vdf_depth}")
    
    if sender_private_key:
        print(f"  Signed by: {ciphertext.sender_fingerprint}")


def decrypt_file(
    input_path: str,
    output_path: str,
    private_key: PrivateKey,
    sender_public_key: PublicKey = None
):
    """
    Decrypt a file encrypted with TBMH-VDF.
    
    Args:
        input_path: Path to encrypted file
        output_path: Path for decrypted output
        private_key: Recipient's private key
        sender_public_key: Optional sender's public key for verification
    """
    print(f"Decrypting: {input_path}")
    
    # Read encrypted file
    with open(input_path, 'r') as f:
        ciphertext_json = f.read()
    
    from tbmh_vdf.keys import Ciphertext
    ciphertext = Ciphertext.from_json(ciphertext_json)
    
    print(f"  Fragments: {ciphertext.num_fragments}")
    print(f"  VDF depth: {ciphertext.vdf_depth}")
    
    # Create crypto instance
    crypto = TBMHVDF()
    
    # Decrypt
    start = time.perf_counter()
    
    if sender_public_key and ciphertext.signature:
        plaintext, sig_valid = crypto.decrypt_and_verify(
            ciphertext, private_key, sender_public_key
        )
        print(f"  Signature valid: {sig_valid}")
    else:
        plaintext = crypto.decrypt(ciphertext, private_key)
    
    elapsed = time.perf_counter() - start
    
    # Save decrypted file
    with open(output_path, 'wb') as f:
        f.write(plaintext)
    
    print(f"  Decrypted to: {output_path}")
    print(f"  File size: {len(plaintext)} bytes")
    print(f"  Time: {elapsed*1000:.2f} ms")


def demo():
    """Run a demo with a test file."""
    print("=" * 60)
    print("TBMH-VDF File Encryption Demo")
    print("=" * 60)
    print()
    
    # Generate keys
    print("[1] Generating keys...")
    alice_pub, alice_priv = TBMHVDF.generate_keypair(k=4, d=1000)
    bob_pub, bob_priv = TBMHVDF.generate_keypair(k=4, d=1000)
    print(f"    Alice: {alice_pub.fingerprint}")
    print(f"    Bob: {bob_pub.fingerprint}")
    print()
    
    # Create test file
    test_file = "test_document.txt"
    test_content = b"""
    CONFIDENTIAL DOCUMENT
    =====================
    
    This is a test document for TBMH-VDF encryption.
    It contains sensitive information that should be
    protected with quantum-resistant encryption.
    
    The quick brown fox jumps over the lazy dog.
    Pack my box with five dozen liquor jugs.
    
    -- End of Document --
    """
    
    with open(test_file, 'wb') as f:
        f.write(test_content)
    
    print(f"[2] Created test file: {test_file}")
    print()
    
    # Encrypt
    print("[3] Encrypting file (Alice -> Bob)...")
    encrypted_file = "test_document.txt.tbmh"
    encrypt_file(test_file, encrypted_file, bob_pub, alice_priv, vdf_depth=1000)
    print()
    
    # Decrypt
    print("[4] Decrypting file (Bob)...")
    decrypted_file = "test_document_decrypted.txt"
    decrypt_file(encrypted_file, decrypted_file, bob_priv, alice_pub)
    print()
    
    # Verify
    print("[5] Verifying...")
    with open(decrypted_file, 'rb') as f:
        decrypted_content = f.read()
    
    if decrypted_content == test_content:
        print("    ✓ Decrypted content matches original!")
    else:
        print("    ✗ Content mismatch!")
    print()
    
    # Cleanup
    os.remove(test_file)
    os.remove(encrypted_file)
    os.remove(decrypted_file)
    print("[6] Cleaned up test files.")
    print()
    
    print("=" * 60)
    print("File encryption demo complete!")
    print("=" * 60)


if __name__ == "__main__":
    demo()
