#!/usr/bin/env python3
"""
TBMH-VDF CLI - Quantum-Resistant File Encryption Tool

Encrypt any file (PDF, Image, Text, etc.) with post-quantum security.

Usage:
    tbmh-vdf keygen                    Generate new key pair
    tbmh-vdf encrypt <file> -k <key>   Encrypt a file
    tbmh-vdf decrypt <file> -k <key>   Decrypt a file
    tbmh-vdf sign <file> -k <key>      Sign a file
    tbmh-vdf verify <file> -k <key>    Verify signature
"""

import argparse
import sys
import os
import json
import time
from pathlib import Path

# Add parent directory for imports when running directly
sys.path.insert(0, str(Path(__file__).parent))

from tbmh_vdf import TBMHVDF, PublicKey, PrivateKey
from tbmh_vdf.keys import Ciphertext


# ANSI Colors for terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    END = '\033[0m'


def print_banner():
    """Print the TBMH-VDF banner."""
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════╗
║  {Colors.BOLD}TBMH-VDF{Colors.END}{Colors.CYAN} - Quantum-Resistant File Encryption             ║
║  ML-KEM-1024 + ML-DSA-65 + VDF Time-Lock + AES-256-GCM   ║
╚══════════════════════════════════════════════════════════╝{Colors.END}
"""
    print(banner)


def cmd_keygen(args):
    """Generate a new key pair."""
    print_banner()
    print(f"{Colors.BLUE}[*] Generating quantum-resistant key pair...{Colors.END}")
    
    start = time.perf_counter()
    pub, priv = TBMHVDF.generate_keypair(k=args.fragments, d=args.depth)
    elapsed = time.perf_counter() - start
    
    # Determine output paths
    name = args.name or "tbmh_key"
    pub_path = f"{name}.pub"
    priv_path = f"{name}.key"
    
    # Save public key
    with open(pub_path, 'w') as f:
        f.write(pub.to_json())
    
    # Save private key
    with open(priv_path, 'w') as f:
        f.write(priv.to_json())
    
    print(f"{Colors.GREEN}[✓] Keys generated in {elapsed*1000:.1f}ms{Colors.END}")
    print(f"    Fingerprint: {Colors.BOLD}{pub.fingerprint}{Colors.END}")
    print(f"    Public key:  {pub_path}")
    print(f"    Private key: {priv_path}")
    print(f"\n{Colors.YELLOW}⚠ Keep your private key (.key) safe!{Colors.END}")
    
    return 0


def cmd_encrypt(args):
    """Encrypt a file."""
    print_banner()
    
    input_file = args.file
    if not os.path.exists(input_file):
        print(f"{Colors.RED}[✗] File not found: {input_file}{Colors.END}")
        return 1
    
    # Load recipient's public key
    print(f"{Colors.BLUE}[*] Loading public key...{Colors.END}")
    try:
        with open(args.key, 'r') as f:
            pub = PublicKey.from_json(f.read())
    except Exception as e:
        print(f"{Colors.RED}[✗] Failed to load public key: {e}{Colors.END}")
        return 1
    
    # Load sender's private key for signing (optional)
    sender_priv = None
    if args.sign:
        try:
            with open(args.sign, 'r') as f:
                sender_priv = PrivateKey.from_json(f.read())
            print(f"    Signing with: {sender_priv.fingerprint}")
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Could not load signing key: {e}{Colors.END}")
    
    # Read input file
    print(f"{Colors.BLUE}[*] Reading file: {input_file}{Colors.END}")
    file_size = os.path.getsize(input_file)
    with open(input_file, 'rb') as f:
        plaintext = f.read()
    print(f"    Size: {file_size:,} bytes ({file_size/1024:.1f} KB)")
    
    # Determine fragment count based on file size
    if file_size < 1024:
        k = 2
    elif file_size < 10 * 1024:
        k = 4
    elif file_size < 100 * 1024:
        k = 6
    else:
        k = 8
    
    # Create crypto instance
    crypto = TBMHVDF(k=k, d=args.depth)
    
    # Encrypt
    print(f"{Colors.BLUE}[*] Encrypting with {k} fragments, d={args.depth}...{Colors.END}")
    start = time.perf_counter()
    ciphertext = crypto.encrypt(plaintext, pub, sender_private_key=sender_priv)
    elapsed = time.perf_counter() - start
    
    # Save encrypted file
    output_file = args.output or f"{input_file}.tbmh"
    with open(output_file, 'w') as f:
        f.write(ciphertext.to_json())
    
    output_size = os.path.getsize(output_file)
    
    print(f"{Colors.GREEN}[✓] Encryption complete in {elapsed*1000:.1f}ms{Colors.END}")
    print(f"    Output: {output_file}")
    print(f"    Encrypted size: {output_size:,} bytes")
    print(f"    Expansion: {output_size/file_size:.2f}x")
    
    if sender_priv:
        print(f"    Signed: Yes (by {sender_priv.fingerprint})")
    
    return 0


def cmd_decrypt(args):
    """Decrypt a file."""
    print_banner()
    
    input_file = args.file
    if not os.path.exists(input_file):
        print(f"{Colors.RED}[✗] File not found: {input_file}{Colors.END}")
        return 1
    
    # Load private key
    print(f"{Colors.BLUE}[*] Loading private key...{Colors.END}")
    try:
        with open(args.key, 'r') as f:
            priv = PrivateKey.from_json(f.read())
        print(f"    Fingerprint: {priv.fingerprint}")
    except Exception as e:
        print(f"{Colors.RED}[✗] Failed to load private key: {e}{Colors.END}")
        return 1
    
    # Load sender's public key for verification (optional)
    sender_pub = None
    if args.verify:
        try:
            with open(args.verify, 'r') as f:
                sender_pub = PublicKey.from_json(f.read())
            print(f"    Verifying with: {sender_pub.fingerprint}")
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Could not load sender's public key: {e}{Colors.END}")
    
    # Read encrypted file
    print(f"{Colors.BLUE}[*] Reading encrypted file...{Colors.END}")
    with open(input_file, 'r') as f:
        ciphertext = Ciphertext.from_json(f.read())
    
    print(f"    Fragments: {ciphertext.num_fragments}")
    print(f"    VDF depth: {ciphertext.vdf_depth}")
    if ciphertext.sender_fingerprint:
        print(f"    Signed by: {ciphertext.sender_fingerprint}")
    
    # Create crypto instance
    crypto = TBMHVDF()
    
    # Decrypt
    print(f"{Colors.BLUE}[*] Decrypting...{Colors.END}")
    start = time.perf_counter()
    
    try:
        if sender_pub and ciphertext.signature:
            plaintext, sig_valid = crypto.decrypt_and_verify(
                ciphertext, priv, sender_pub
            )
            sig_status = f"{Colors.GREEN}✓ Valid{Colors.END}" if sig_valid else f"{Colors.RED}✗ Invalid{Colors.END}"
            print(f"    Signature: {sig_status}")
        else:
            plaintext = crypto.decrypt(ciphertext, priv)
    except Exception as e:
        print(f"{Colors.RED}[✗] Decryption failed: {e}{Colors.END}")
        return 1
    
    elapsed = time.perf_counter() - start
    
    # Determine output filename
    if args.output:
        output_file = args.output
    elif input_file.endswith('.tbmh'):
        output_file = input_file[:-5]  # Remove .tbmh
    else:
        output_file = f"{input_file}.decrypted"
    
    # Save decrypted file
    with open(output_file, 'wb') as f:
        f.write(plaintext)
    
    print(f"{Colors.GREEN}[✓] Decryption complete in {elapsed*1000:.1f}ms{Colors.END}")
    print(f"    Output: {output_file}")
    print(f"    Size: {len(plaintext):,} bytes")
    
    return 0


def cmd_sign(args):
    """Sign a file."""
    print_banner()
    
    input_file = args.file
    if not os.path.exists(input_file):
        print(f"{Colors.RED}[✗] File not found: {input_file}{Colors.END}")
        return 1
    
    # Load private key
    print(f"{Colors.BLUE}[*] Loading private key...{Colors.END}")
    try:
        with open(args.key, 'r') as f:
            priv = PrivateKey.from_json(f.read())
        print(f"    Fingerprint: {priv.fingerprint}")
    except Exception as e:
        print(f"{Colors.RED}[✗] Failed to load private key: {e}{Colors.END}")
        return 1
    
    # Read file
    with open(input_file, 'rb') as f:
        data = f.read()
    
    # Sign
    crypto = TBMHVDF()
    print(f"{Colors.BLUE}[*] Signing {len(data):,} bytes...{Colors.END}")
    
    start = time.perf_counter()
    signature = crypto.sign(data, priv)
    elapsed = time.perf_counter() - start
    
    # Save signature
    sig_file = args.output or f"{input_file}.sig"
    with open(sig_file, 'w') as f:
        json.dump(signature.to_dict(), f, indent=2)
    
    print(f"{Colors.GREEN}[✓] Signed in {elapsed*1000:.1f}ms{Colors.END}")
    print(f"    Algorithm: {signature.algorithm}")
    print(f"    Signature: {sig_file}")
    
    return 0


def cmd_verify(args):
    """Verify a file signature."""
    print_banner()
    
    input_file = args.file
    sig_file = args.signature or f"{input_file}.sig"
    
    if not os.path.exists(input_file):
        print(f"{Colors.RED}[✗] File not found: {input_file}{Colors.END}")
        return 1
    
    if not os.path.exists(sig_file):
        print(f"{Colors.RED}[✗] Signature not found: {sig_file}{Colors.END}")
        return 1
    
    # Load public key
    print(f"{Colors.BLUE}[*] Loading public key...{Colors.END}")
    try:
        with open(args.key, 'r') as f:
            pub = PublicKey.from_json(f.read())
        print(f"    Fingerprint: {pub.fingerprint}")
    except Exception as e:
        print(f"{Colors.RED}[✗] Failed to load public key: {e}{Colors.END}")
        return 1
    
    # Read file and signature
    with open(input_file, 'rb') as f:
        data = f.read()
    
    from tbmh_vdf.signatures import Signature
    with open(sig_file, 'r') as f:
        signature = Signature.from_dict(json.load(f))
    
    # Verify
    crypto = TBMHVDF()
    print(f"{Colors.BLUE}[*] Verifying signature...{Colors.END}")
    
    is_valid = crypto.verify(data, signature, pub)
    
    if is_valid:
        print(f"{Colors.GREEN}[✓] Signature is VALID{Colors.END}")
        print(f"    Algorithm: {signature.algorithm}")
        print(f"    Signer: {signature.signer_fingerprint}")
        return 0
    else:
        print(f"{Colors.RED}[✗] Signature is INVALID{Colors.END}")
        return 1


def cmd_info(args):
    """Show info about an encrypted file."""
    print_banner()
    
    input_file = args.file
    if not os.path.exists(input_file):
        print(f"{Colors.RED}[✗] File not found: {input_file}{Colors.END}")
        return 1
    
    try:
        with open(input_file, 'r') as f:
            ciphertext = Ciphertext.from_json(f.read())
    except Exception as e:
        print(f"{Colors.RED}[✗] Not a valid TBMH-VDF file: {e}{Colors.END}")
        return 1
    
    print(f"{Colors.CYAN}File Information:{Colors.END}")
    print(f"  Version: {ciphertext.version}")
    print(f"  Fragments: {ciphertext.num_fragments}")
    print(f"  VDF Depth: {ciphertext.vdf_depth:,}")
    print(f"  Timestamp: {time.ctime(ciphertext.timestamp)}")
    print(f"  Estimated size: {ciphertext.get_size():,} bytes")
    
    if ciphertext.sender_fingerprint:
        print(f"  Signed by: {ciphertext.sender_fingerprint}")
    if ciphertext.signature:
        print(f"  Signature: Yes ({ciphertext.signature.algorithm})")
    
    return 0


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='TBMH-VDF: Quantum-Resistant File Encryption',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s keygen -n mykey                    Generate key pair
  %(prog)s encrypt secret.pdf -k bob.pub      Encrypt file
  %(prog)s decrypt secret.pdf.tbmh -k bob.key Decrypt file
  %(prog)s sign document.pdf -k alice.key     Sign a file
  %(prog)s verify document.pdf -k alice.pub   Verify signature
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # keygen command
    keygen_parser = subparsers.add_parser('keygen', help='Generate new key pair')
    keygen_parser.add_argument('-n', '--name', help='Key pair name (default: tbmh_key)')
    keygen_parser.add_argument('-d', '--depth', type=int, default=10000,
                               help='VDF depth (default: 10000)')
    keygen_parser.add_argument('-f', '--fragments', type=int, default=4,
                               help='Fragment count (default: 4)')
    
    # encrypt command
    encrypt_parser = subparsers.add_parser('encrypt', help='Encrypt a file')
    encrypt_parser.add_argument('file', help='File to encrypt')
    encrypt_parser.add_argument('-k', '--key', required=True,
                                help='Recipient public key file (.pub)')
    encrypt_parser.add_argument('-o', '--output', help='Output file (default: <file>.tbmh)')
    encrypt_parser.add_argument('-s', '--sign', help='Your private key to sign with')
    encrypt_parser.add_argument('-d', '--depth', type=int, default=10000,
                                help='VDF depth (default: 10000)')
    
    # decrypt command
    decrypt_parser = subparsers.add_parser('decrypt', help='Decrypt a file')
    decrypt_parser.add_argument('file', help='Encrypted file (.tbmh)')
    decrypt_parser.add_argument('-k', '--key', required=True,
                                help='Your private key file (.key)')
    decrypt_parser.add_argument('-o', '--output', help='Output file')
    decrypt_parser.add_argument('-v', '--verify', help='Sender public key to verify signature')
    
    # sign command
    sign_parser = subparsers.add_parser('sign', help='Sign a file')
    sign_parser.add_argument('file', help='File to sign')
    sign_parser.add_argument('-k', '--key', required=True,
                             help='Your private key file (.key)')
    sign_parser.add_argument('-o', '--output', help='Signature file (default: <file>.sig)')
    
    # verify command
    verify_parser = subparsers.add_parser('verify', help='Verify a signature')
    verify_parser.add_argument('file', help='File to verify')
    verify_parser.add_argument('-k', '--key', required=True,
                               help='Signer public key file (.pub)')
    verify_parser.add_argument('-s', '--signature', help='Signature file (default: <file>.sig)')
    
    # info command
    info_parser = subparsers.add_parser('info', help='Show encrypted file info')
    info_parser.add_argument('file', help='Encrypted file (.tbmh)')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 0
    
    # Route to command handler
    commands = {
        'keygen': cmd_keygen,
        'encrypt': cmd_encrypt,
        'decrypt': cmd_decrypt,
        'sign': cmd_sign,
        'verify': cmd_verify,
        'info': cmd_info,
    }
    
    return commands[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
