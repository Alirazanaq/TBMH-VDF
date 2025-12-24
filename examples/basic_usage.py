"""
Basic Usage Example for TBMH-VDF Encryption System

Demonstrates:
1. Key generation
2. Encryption with public key
3. Decryption with private key
4. Digital signatures for sender authentication
"""

import sys
from pathlib import Path

# Add parent directory for local development
sys.path.insert(0, str(Path(__file__).parent.parent))

import time
from tbmh_vdf import TBMHVDF, PublicKey, PrivateKey


def main():
    print("=" * 60)
    print("TBMH-VDF Quantum-Resistant Encryption Demo")
    print("=" * 60)
    print()
    
    # Initialize with lower VDF depth for demo speed
    crypto = TBMHVDF(k=4, d=1000)  # d=1000 for quick demo
    
    # ========================================
    # Step 1: Key Generation
    # ========================================
    print("[1] Generating key pairs...")
    start = time.perf_counter()
    
    alice_pub, alice_priv = TBMHVDF.generate_keypair(k=4, d=1000)
    bob_pub, bob_priv = TBMHVDF.generate_keypair(k=4, d=1000)
    
    keygen_time = time.perf_counter() - start
    print(f"    Alice's fingerprint: {alice_pub.fingerprint}")
    print(f"    Bob's fingerprint: {bob_pub.fingerprint}")
    print(f"    Key generation time: {keygen_time*1000:.2f} ms")
    print()
    
    # ========================================
    # Step 2: Encryption (Alice -> Bob)
    # ========================================
    message = b"This is a top-secret quantum-resistant message from Alice to Bob!"
    
    print("[2] Alice encrypts message to Bob...")
    print(f"    Original message: {message.decode('utf-8')}")
    print(f"    Message size: {len(message)} bytes")
    
    start = time.perf_counter()
    ciphertext = crypto.encrypt(message, bob_pub, sender_private_key=alice_priv)
    encrypt_time = time.perf_counter() - start
    
    print(f"    Encryption time: {encrypt_time*1000:.2f} ms")
    print(f"    Ciphertext size: {ciphertext.get_size()} bytes")
    print(f"    Fragments: {ciphertext.num_fragments}")
    print(f"    VDF depth: {ciphertext.vdf_depth}")
    print(f"    Signed by: {ciphertext.sender_fingerprint}")
    print()
    
    # ========================================
    # Step 3: Decryption (Bob)
    # ========================================
    print("[3] Bob decrypts the message...")
    
    start = time.perf_counter()
    decrypted, signature_valid = crypto.decrypt_and_verify(
        ciphertext, 
        bob_priv,
        sender_public_key=alice_pub
    )
    decrypt_time = time.perf_counter() - start
    
    print(f"    Decrypted message: {decrypted.decode('utf-8')}")
    print(f"    Decryption time: {decrypt_time*1000:.2f} ms")
    print(f"    Signature valid: {signature_valid}")
    print(f"    Message matches: {decrypted == message}")
    print()
    
    # ========================================
    # Step 4: Wrong Key Test
    # ========================================
    print("[4] Testing wrong key rejection...")
    try:
        # Try to decrypt with Alice's key instead of Bob's
        wrong_decrypt = crypto.decrypt(ciphertext, alice_priv)
        print("    ERROR: Should have failed!")
    except Exception as e:
        print(f"    Correctly rejected: {type(e).__name__}")
    print()
    
    # ========================================
    # Step 5: Standalone Signatures
    # ========================================
    print("[5] Testing standalone signatures...")
    
    document = b"Important document that needs authentication"
    signature = crypto.sign(document, alice_priv)
    
    is_valid = crypto.verify(document, signature, alice_pub)
    print(f"    Document: {document.decode('utf-8')}")
    print(f"    Signature algorithm: {signature.algorithm}")
    print(f"    Signature valid: {is_valid}")
    print()
    
    # ========================================
    # Step 6: Benchmark VDF
    # ========================================
    print("[6] VDF Benchmark...")
    benchmark = TBMHVDF.benchmark(depths=[100, 1000, 10000])
    for depth, stats in benchmark.items():
        print(f"    d={depth}: {stats['time_seconds']*1000:.2f} ms "
              f"({stats['hashes_per_second']/1e6:.2f} M hashes/sec)")
    print()
    
    # ========================================
    # Step 7: Key Serialization
    # ========================================
    print("[7] Key Serialization...")
    
    # Export to JSON
    pub_json = alice_pub.to_json()
    print(f"    Public key JSON length: {len(pub_json)} chars")
    
    # Import from JSON
    restored_pub = PublicKey.from_json(pub_json)
    print(f"    Restored fingerprint: {restored_pub.fingerprint}")
    print(f"    Keys match: {restored_pub.fingerprint == alice_pub.fingerprint}")
    print()
    
    # ========================================
    # Step 8: Self Test
    # ========================================
    print("[8] Running self-test...")
    passed = TBMHVDF.self_test()
    print(f"    Self-test passed: {passed}")
    print()
    
    print("=" * 60)
    print("Demo complete! TBMH-VDF is working correctly.")
    print("=" * 60)


if __name__ == "__main__":
    main()
