"""
TBMH-VDF Core: Main Encryption/Decryption Class

Integrates all 5 security layers:
1. Kyber-1024 KEM - Post-quantum key encapsulation
2. Salted HKDF - Defense-in-depth seed derivation
3. 2^64 Path Space - Fragment path assignment
4. VDF Time-Lock - Sequential hash chains
5. AES-256-GCM - Authenticated encryption

Plus Dilithium-3 signatures for sender authentication.
"""

import os
import time
from typing import Optional, Tuple, List
from dataclasses import dataclass

# Import all layer modules
from .keys import (
    PublicKey, PrivateKey, Ciphertext, EncryptedFragment,
    VDFParams, generate_keypair, CIPHERTEXT_VERSION
)
from .kyber import encapsulate, decapsulate
from .hkdf import derive_all_fragment_seeds, derive_aes_key
from .vdf import (
    compute_fragment_vdf_chain, compute_fragment_vdf_chains_parallel,
    extract_final_hashes, VDFProof
)
from .path_space import (
    fragment_message, reassemble_message,
    generate_shuffle_order, shuffle_fragments
)
from .aes_gcm import encrypt_fragment, decrypt_fragment, AESEncryptedData
from .signatures import (
    sign as dilithium_sign,
    verify as dilithium_verify,
    Signature
)


class TBMHVDF:
    """
    TBMH-VDF Quantum-Resistant Asymmetric Encryption System.
    
    Provides:
    - Public key encryption (anyone can encrypt, only owner decrypts)
    - Digital signatures (sender authentication)
    - Defense-in-depth with 5 security layers
    
    Example:
        >>> crypto = TBMHVDF()
        >>> alice_pub, alice_priv = TBMHVDF.generate_keypair()
        >>> bob_pub, bob_priv = TBMHVDF.generate_keypair()
        >>> 
        >>> # Alice encrypts to Bob
        >>> ciphertext = crypto.encrypt(b"Secret message", bob_pub)
        >>> 
        >>> # Bob decrypts
        >>> plaintext = crypto.decrypt(ciphertext, bob_priv)
    """
    
    def __init__(
        self,
        k: int = 4,
        d: int = 10000,
        parallel: bool = True
    ):
        """
        Initialize TBMH-VDF encryption system.
        
        Args:
            k: Number of message fragments (default: 4)
            d: VDF depth - iterations per step (default: 10000)
            parallel: Use parallel VDF computation for fragments (default: True)
        """
        self.k = k
        self.d = d
        self.parallel = parallel
        self.steps = 6      # Timeline steps per fragment
        self.branches = 7   # Branches per step
    
    @staticmethod
    def generate_keypair(
        k: int = 4,
        d: int = 10000
    ) -> Tuple[PublicKey, PrivateKey]:
        """
        Generate a new TBMH-VDF key pair.
        
        Args:
            k: Default fragment count for encryption
            d: Default VDF depth for encryption
        
        Returns:
            Tuple of (PublicKey, PrivateKey)
        """
        vdf_params = VDFParams(k=k, d=d)
        return generate_keypair(vdf_params)
    
    def encrypt(
        self,
        message: bytes,
        recipient_public_key: PublicKey,
        sender_private_key: Optional[PrivateKey] = None
    ) -> Ciphertext:
        """
        Encrypt a message to a recipient using their public key.
        
        Args:
            message: Message bytes to encrypt
            recipient_public_key: Recipient's TBMH-VDF public key
            sender_private_key: Optional sender's private key for signing
        
        Returns:
            Ciphertext object containing all encrypted data
        
        Process:
            1. Kyber encapsulation → shared secret
            2. Generate random salt
            3. Derive VDF seeds via HKDF
            4. Fragment message
            5. Compute VDF chains (optionally parallel)
            6. Encrypt fragments with AES-256-GCM
            7. Shuffle fragment order
            8. Optionally sign the ciphertext
        """
        # Step 1: Kyber key encapsulation
        kem_ciphertext, shared_secret = encapsulate(recipient_public_key.kyber_public)
        
        # Step 2: Generate random salt
        salt = os.urandom(32)
        
        # Step 3: Derive path IDs and VDF seeds
        path_ids, vdf_seeds = derive_all_fragment_seeds(
            shared_secret, salt, self.k
        )
        
        # Step 4: Fragment message
        fragments = fragment_message(message, self.k)
        
        # Ensure we have k fragments (pad with empty if needed)
        while len(fragments) < self.k:
            fragments.append(b'')
        
        # Step 5: Compute VDF chains
        if self.parallel and self.k > 1:
            all_vdf_proofs = compute_fragment_vdf_chains_parallel(
                vdf_seeds, self.d, self.steps
            )
        else:
            all_vdf_proofs = [
                compute_fragment_vdf_chain(seed, self.d, self.steps)
                for seed in vdf_seeds
            ]
        
        # Step 6: Encrypt fragments with AES-256-GCM
        encrypted_fragments = []
        
        for i, (fragment, vdf_proofs) in enumerate(zip(fragments, all_vdf_proofs)):
            # Derive AES key from last VDF proof
            aes_key = derive_aes_key(vdf_proofs[-1].final, salt)
            
            # Encrypt fragment
            encrypted_data = encrypt_fragment(aes_key, fragment, i)
            
            # Extract final hashes for verification during decryption
            final_hashes = extract_final_hashes(vdf_proofs)
            
            encrypted_fragments.append(EncryptedFragment(
                nonce=encrypted_data.nonce,
                ciphertext=encrypted_data.ciphertext,
                final_hashes=final_hashes
            ))
        
        # Step 7: Shuffle fragment order
        shuffle_order = generate_shuffle_order(self.k)
        shuffled_fragments = shuffle_fragments(encrypted_fragments, shuffle_order)
        
        # Create ciphertext
        ciphertext = Ciphertext(
            version=CIPHERTEXT_VERSION,
            kem_ciphertext=kem_ciphertext,
            salt=salt,
            num_fragments=self.k,
            vdf_depth=self.d,
            encrypted_fragments=shuffled_fragments,
            timestamp=int(time.time()),
            sender_fingerprint=sender_private_key.fingerprint if sender_private_key else None
        )
        
        # Step 8: Sign if sender key provided
        if sender_private_key:
            # Sign the ciphertext (excluding signature field)
            message_to_sign = ciphertext.to_json().encode('utf-8')
            signature = dilithium_sign(
                message_to_sign,
                sender_private_key.dilithium_private,
                sender_private_key.fingerprint
            )
            ciphertext.signature = signature
        
        # Zeroize sensitive data
        del shared_secret
        
        return ciphertext
    
    def decrypt(
        self,
        ciphertext: Ciphertext,
        private_key: PrivateKey,
        verify_signature: bool = True,
        sender_public_key: Optional[PublicKey] = None
    ) -> bytes:
        """
        Decrypt a ciphertext using the owner's private key.
        
        Args:
            ciphertext: TBMH-VDF ciphertext to decrypt
            private_key: Owner's private key
            verify_signature: Whether to verify sender signature if present
            sender_public_key: Sender's public key for signature verification
        
        Returns:
            Decrypted message bytes
        
        Raises:
            ValueError: If decryption fails or ciphertext is corrupted
            cryptography.exceptions.InvalidTag: If tampering detected
        
        Process:
            1. Verify signature if present
            2. Kyber decapsulation → shared secret
            3. Derive VDF seeds via HKDF
            4. Recompute VDF chains
            5. Match encrypted fragments by VDF hashes
            6. Decrypt fragments with AES-256-GCM
            7. Reassemble message
        """
        # Step 1: Verify signature if present and requested
        if verify_signature and ciphertext.signature and sender_public_key:
            # Temporarily remove signature for verification
            signature = ciphertext.signature
            ciphertext.signature = None
            
            message_to_verify = ciphertext.to_json().encode('utf-8')
            
            if not dilithium_verify(
                message_to_verify,
                signature,
                sender_public_key.dilithium_public
            ):
                raise ValueError("Signature verification failed - message may be forged")
            
            ciphertext.signature = signature
        
        # Step 2: Kyber decapsulation
        shared_secret = decapsulate(
            ciphertext.kem_ciphertext,
            private_key.kyber_private
        )
        
        # Step 3: Derive path IDs and VDF seeds
        path_ids, vdf_seeds = derive_all_fragment_seeds(
            shared_secret, ciphertext.salt, ciphertext.num_fragments
        )
        
        # Step 4: Recompute VDF chains
        if self.parallel and ciphertext.num_fragments > 1:
            all_vdf_proofs = compute_fragment_vdf_chains_parallel(
                vdf_seeds, ciphertext.vdf_depth, self.steps
            )
        else:
            all_vdf_proofs = [
                compute_fragment_vdf_chain(seed, ciphertext.vdf_depth, self.steps)
                for seed in vdf_seeds
            ]
        
        # Step 5 & 6: Match and decrypt fragments
        decrypted_fragments = [None] * ciphertext.num_fragments
        used_encrypted_indices = set()
        
        for frag_idx, vdf_proofs in enumerate(all_vdf_proofs):
            expected_final_hashes = extract_final_hashes(vdf_proofs)
            
            # Find matching encrypted fragment
            matched = False
            for enc_idx, ef in enumerate(ciphertext.encrypted_fragments):
                if enc_idx in used_encrypted_indices:
                    continue
                
                if ef.final_hashes == expected_final_hashes:
                    # Found match! Decrypt this fragment
                    aes_key = derive_aes_key(vdf_proofs[-1].final, ciphertext.salt)
                    
                    encrypted_data = AESEncryptedData(
                        nonce=ef.nonce,
                        ciphertext=ef.ciphertext
                    )
                    
                    try:
                        plaintext_fragment = decrypt_fragment(
                            aes_key, encrypted_data, frag_idx
                        )
                        decrypted_fragments[frag_idx] = plaintext_fragment
                        used_encrypted_indices.add(enc_idx)
                        matched = True
                        break
                    except Exception as e:
                        raise ValueError(f"Decryption failed for fragment {frag_idx}: {e}")
            
            if not matched:
                raise ValueError(f"Could not find matching encrypted fragment for fragment {frag_idx}")
        
        # Step 7: Reassemble message
        message = reassemble_message(decrypted_fragments)
        
        # Zeroize sensitive data
        del shared_secret
        
        return message
    
    def sign(
        self,
        message: bytes,
        private_key: PrivateKey
    ) -> Signature:
        """
        Sign a message with Dilithium-3.
        
        Args:
            message: Message to sign
            private_key: Signer's private key
        
        Returns:
            Signature object
        """
        return dilithium_sign(
            message,
            private_key.dilithium_private,
            private_key.fingerprint
        )
    
    def verify(
        self,
        message: bytes,
        signature: Signature,
        public_key: PublicKey
    ) -> bool:
        """
        Verify a Dilithium-3 signature.
        
        Args:
            message: Original message
            signature: Signature to verify
            public_key: Signer's public key
        
        Returns:
            True if valid, False otherwise
        """
        return dilithium_verify(
            message,
            signature,
            public_key.dilithium_public
        )
    
    def encrypt_and_sign(
        self,
        message: bytes,
        recipient_public_key: PublicKey,
        sender_private_key: PrivateKey
    ) -> Ciphertext:
        """
        Convenience method: Encrypt message to recipient AND sign it.
        
        Args:
            message: Message to encrypt
            recipient_public_key: Recipient's public key
            sender_private_key: Sender's private key for signing
        
        Returns:
            Signed ciphertext
        """
        return self.encrypt(message, recipient_public_key, sender_private_key)
    
    def decrypt_and_verify(
        self,
        ciphertext: Ciphertext,
        private_key: PrivateKey,
        sender_public_key: PublicKey
    ) -> Tuple[bytes, bool]:
        """
        Convenience method: Decrypt AND verify sender signature.
        
        Args:
            ciphertext: Ciphertext to decrypt
            private_key: Recipient's private key
            sender_public_key: Sender's public key for verification
        
        Returns:
            Tuple of (decrypted_message, signature_valid)
        """
        try:
            message = self.decrypt(
                ciphertext, private_key,
                verify_signature=True,
                sender_public_key=sender_public_key
            )
            return message, True
        except ValueError as e:
            if "Signature" in str(e):
                # Try decrypting without signature verification
                message = self.decrypt(
                    ciphertext, private_key,
                    verify_signature=False
                )
                return message, False
            raise
    
    def set_parameters(self, k: int = None, d: int = None) -> None:
        """Update encryption parameters."""
        if k is not None:
            self.k = k
        if d is not None:
            self.d = d
    
    @staticmethod
    def benchmark(depths: List[int] = None) -> dict:
        """
        Benchmark VDF computation.
        
        Args:
            depths: List of VDF depths to test
        
        Returns:
            Timing statistics
        """
        from .vdf import benchmark_vdf
        return benchmark_vdf(depths)
    
    @staticmethod
    def self_test() -> bool:
        """
        Run self-test to verify system is working.
        
        Returns:
            True if all tests pass
        """
        try:
            # Generate key pair
            pub, priv = TBMHVDF.generate_keypair(k=2, d=100)
            
            # Create crypto instance
            crypto = TBMHVDF(k=2, d=100)
            
            # Test encryption/decryption
            message = b"Self-test message for TBMH-VDF"
            ciphertext = crypto.encrypt(message, pub)
            decrypted = crypto.decrypt(ciphertext, priv)
            
            if decrypted != message:
                return False
            
            # Test signing/verification
            signature = crypto.sign(message, priv)
            if not crypto.verify(message, signature, pub):
                return False
            
            return True
        except Exception as e:
            print(f"Self-test failed: {e}")
            return False


# Convenience functions at module level
def encrypt(
    message: bytes,
    recipient_public_key: PublicKey,
    k: int = 4,
    d: int = 10000
) -> Ciphertext:
    """Quick encryption function."""
    crypto = TBMHVDF(k=k, d=d)
    return crypto.encrypt(message, recipient_public_key)


def decrypt(
    ciphertext: Ciphertext,
    private_key: PrivateKey
) -> bytes:
    """Quick decryption function."""
    crypto = TBMHVDF()
    return crypto.decrypt(ciphertext, private_key)
