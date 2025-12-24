"""
Layer 4: VDF (Verifiable Delay Function) Time-Lock

This module implements sequential SHA-256 hash chains that are
immune to quantum speedup - attackers must compute every iteration.

Security: O(d) sequential operations regardless of computational power.
"""

import hashlib
from dataclasses import dataclass
from typing import List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed


@dataclass
class VDFProof:
    """Proof of VDF computation."""
    initial: bytes      # 32 bytes - starting seed
    final: bytes        # 32 bytes - final hash after d iterations
    iterations: int     # Number of sequential SHA-256 operations
    
    def to_dict(self) -> dict:
        return {
            "initial": self.initial.hex(),
            "final": self.final.hex(),
            "iterations": self.iterations
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "VDFProof":
        return cls(
            initial=bytes.fromhex(data["initial"]),
            final=bytes.fromhex(data["final"]),
            iterations=data["iterations"]
        )


def compute_vdf(seed: bytes, iterations: int) -> VDFProof:
    """
    Compute VDF: d sequential SHA-256 hash operations.
    
    This is the core time-lock mechanism. Each iteration MUST
    be computed sequentially - no parallel speedup possible.
    
    Args:
        seed: 32-byte initial value
        iterations: Number of sequential hash operations (d)
    
    Returns:
        VDFProof with initial seed, final hash, and iteration count
    """
    if len(seed) != 32:
        raise ValueError("Seed must be 32 bytes")
    if iterations < 1:
        raise ValueError("Iterations must be at least 1")
    
    current = seed
    for _ in range(iterations):
        current = hashlib.sha256(current).digest()
    
    return VDFProof(
        initial=seed,
        final=current,
        iterations=iterations
    )


def verify_vdf(proof: VDFProof) -> bool:
    """
    Verify VDF proof by recomputing the hash chain.
    
    Verification requires O(d) sequential operations - same as computation.
    In practice, this is used by the recipient who has the private key
    and knows the correct seeds.
    
    Args:
        proof: VDFProof to verify
    
    Returns:
        True if proof is valid, False otherwise
    """
    try:
        recomputed = compute_vdf(proof.initial, proof.iterations)
        return recomputed.final == proof.final
    except Exception:
        return False


def compute_step_seed(base_seed: bytes, step_index: int) -> bytes:
    """
    Derive seed for a specific VDF step.
    
    Args:
        base_seed: Base seed for the fragment
        step_index: Step number (0 to 5 for 6 timeline steps)
    
    Returns:
        32-byte derived seed for this step
    """
    step_bytes = step_index.to_bytes(4, byteorder='big')
    return hashlib.sha256(base_seed + step_bytes).digest()


def compute_fragment_vdf_chain(
    seed: bytes, 
    depth: int, 
    steps: int = 6
) -> List[VDFProof]:
    """
    Compute VDF chain for a message fragment.
    
    Each fragment has 'steps' VDF proofs, creating a timeline path.
    The final hash of each step determines the branch index (0-6).
    
    Args:
        seed: 32-byte seed for this fragment
        depth: VDF depth (iterations per step)
        steps: Number of timeline steps (default: 6)
    
    Returns:
        List of VDFProof objects for each step
    """
    proofs = []
    
    for step in range(steps):
        step_seed = compute_step_seed(seed, step)
        proof = compute_vdf(step_seed, depth)
        proofs.append(proof)
    
    return proofs


def compute_fragment_vdf_chains_parallel(
    seeds: List[bytes],
    depth: int,
    steps: int = 6,
    max_workers: Optional[int] = None
) -> List[List[VDFProof]]:
    """
    Compute VDF chains for multiple fragments in parallel.
    
    Each fragment's chain is computed in its own thread.
    This provides speedup = min(num_fragments, num_cores).
    
    Args:
        seeds: List of 32-byte seeds (one per fragment)
        depth: VDF depth (iterations per step)
        steps: Number of timeline steps per fragment
        max_workers: Maximum parallel workers (default: auto)
    
    Returns:
        List of VDFProof lists (one per fragment)
    """
    results = [None] * len(seeds)
    
    def compute_for_fragment(index: int, seed: bytes) -> tuple:
        return index, compute_fragment_vdf_chain(seed, depth, steps)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(compute_for_fragment, i, seed)
            for i, seed in enumerate(seeds)
        ]
        
        for future in as_completed(futures):
            index, proofs = future.result()
            results[index] = proofs
    
    return results


def get_branch_index(vdf_final: bytes, num_branches: int = 7) -> int:
    """
    Determine branch index from VDF final hash.
    
    Uses first 8 bytes of final hash to get branch (0 to num_branches-1).
    This creates the "timeline path" from TBMH theory.
    
    Args:
        vdf_final: 32-byte final VDF hash
        num_branches: Number of possible branches (default: 7)
    
    Returns:
        Branch index (0 to num_branches-1)
    """
    # Use first 8 bytes as 64-bit integer
    value = int.from_bytes(vdf_final[:8], byteorder='big')
    return value % num_branches


def get_timeline_path(proofs: List[VDFProof], num_branches: int = 7) -> List[int]:
    """
    Extract timeline path (branch indices) from VDF proofs.
    
    Args:
        proofs: List of VDFProof objects
        num_branches: Number of branches per step
    
    Returns:
        List of branch indices forming the timeline path
    """
    return [get_branch_index(proof.final, num_branches) for proof in proofs]


def extract_final_hashes(proofs: List[VDFProof]) -> List[bytes]:
    """
    Extract final hashes from VDF proofs for ciphertext.
    
    Args:
        proofs: List of VDFProof objects
    
    Returns:
        List of 32-byte final hashes
    """
    return [proof.final for proof in proofs]


# Performance benchmark function
def benchmark_vdf(depths: List[int] = None) -> dict:
    """
    Benchmark VDF computation at various depths.
    
    Returns timing information for performance tuning.
    """
    import time
    
    if depths is None:
        depths = [100, 1000, 10000]
    
    results = {}
    test_seed = hashlib.sha256(b"benchmark_seed").digest()
    
    for depth in depths:
        start = time.perf_counter()
        compute_vdf(test_seed, depth)
        elapsed = time.perf_counter() - start
        
        results[depth] = {
            "time_seconds": elapsed,
            "hashes_per_second": depth / elapsed if elapsed > 0 else 0
        }
    
    return results
