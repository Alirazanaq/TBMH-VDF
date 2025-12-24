# TBMH-VDF 🔐

**Quantum-Resistant File Encryption Tool**

A production-ready encryption system using NIST post-quantum standards (ML-KEM-1024, ML-DSA-65) with VDF time-locks.

[![Security: A+](https://img.shields.io/badge/Security-A+-green)]()
[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)]()

> 📄 **Technical Paper**: See [TBMH-VDF.md](TBMH-VDF.md) for complete mathematical proofs, security analysis, and theoretical foundations.

## Features

- 🛡️ **5-Layer Security**: ML-KEM-1024 → HKDF → Path Space → VDF → AES-256-GCM
- ✍️ **Digital Signatures**: ML-DSA-65 (Dilithium-3) for sender authentication
- ⏱️ **VDF Time-Lock**: Quantum-immune sequential computation
- 🐳 **Docker Ready**: Works out of the box

## Quick Start

### Docker (Recommended)
```bash
# Build
docker build -t tbmh-vdf .

# Generate keys
docker run --rm -v ${PWD}:/data -w /data tbmh-vdf tbmh-vdf keygen -n mykey

# Encrypt
docker run --rm -v ${PWD}:/data -w /data tbmh-vdf tbmh-vdf encrypt secret.pdf -k recipient.pub

# Decrypt
docker run --rm -v ${PWD}:/data -w /data tbmh-vdf tbmh-vdf decrypt secret.pdf.tbmh -k mykey.key
```

### Python API
```python
from tbmh_vdf import TBMHVDF

crypto = TBMHVDF(k=4, d=10000)
pub, priv = TBMHVDF.generate_keypair()

# Encrypt + Sign
ct = crypto.encrypt(b"Secret", pub, sender_private_key=priv)

# Decrypt + Verify
msg, valid = crypto.decrypt_and_verify(ct, priv, pub)
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `tbmh-vdf keygen -n alice` | Generate key pair |
| `tbmh-vdf encrypt file.pdf -k bob.pub` | Encrypt file |
| `tbmh-vdf decrypt file.pdf.tbmh -k bob.key` | Decrypt file |
| `tbmh-vdf sign doc.pdf -k alice.key` | Sign file |
| `tbmh-vdf verify doc.pdf -k alice.pub` | Verify signature |


## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  Layer 1: ML-KEM-1024 (Post-Quantum Key Encapsulation)  │
├─────────────────────────────────────────────────────────┤
│  Layer 2: Salted HKDF (Defense-in-Depth)                │
├─────────────────────────────────────────────────────────┤
│  Layer 3: 2^64 Path Space (128-bit PQ Security)         │
├─────────────────────────────────────────────────────────┤
│  Layer 4: VDF Time-Lock (Quantum-Immune)                │
├─────────────────────────────────────────────────────────┤
│  Layer 5: AES-256-GCM (Authenticated Encryption)        │
└─────────────────────────────────────────────────────────┘
              + ML-DSA-65 Signatures
```

## Performance

| Operation | Time |
|-----------|------|
| Key Generation | ~3ms |
| Encrypt (4 frags, d=1000) | ~20ms |
| Decrypt | ~18ms |
| VDF Speed | 2.5M hashes/sec |

## Project Structure

```
tbmh_vdf/
├── cli.py          # Command-line tool
├── core.py         # Main TBMHVDF class
├── kyber.py        # ML-KEM-1024
├── signatures.py   # ML-DSA-65
├── vdf.py          # VDF time-lock
├── hkdf.py         # Key derivation
├── aes_gcm.py      # AES-256-GCM
├── path_space.py   # Fragmentation
└── keys.py         # Key structures
```

## Requirements

- Python 3.8+
- Docker (recommended) or:
  - `pqcrypto>=0.3.0` (for real ML-KEM/ML-DSA)
  - `cryptography>=41.0.0`

## Author

**Syed Ali Raza Naqvi**

Based on: Directional Time Vector Hypothesis (DTVH) & Timeline Branching and Merging Hypothesis (TBMH)

## License

MIT License
