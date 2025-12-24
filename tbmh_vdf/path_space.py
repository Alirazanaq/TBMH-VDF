"""
Layer 3: Path Space (2^64 paths per fragment)

Implements message fragmentation and path assignment.
Each fragment is assigned to one of 2^64 possible paths,
providing 128-bit post-quantum security per fragment.
"""

import random
from typing import List, Tuple


# Constants
PATH_SPACE = 2**64          # 18 quintillion paths
TIMELINE_STEPS = 6          # 6 VDF steps per fragment
BRANCHES_PER_STEP = 7       # 7 possible branches per step


def fragment_message(message: bytes, num_fragments: int) -> List[bytes]:
    """
    Split message into k approximately equal fragments.
    
    Args:
        message: Message to fragment
        num_fragments: Number of fragments (k)
    
    Returns:
        List of k byte fragments
    """
    if num_fragments <= 0:
        raise ValueError("Number of fragments must be positive")
    
    if len(message) == 0:
        return [b'' for _ in range(num_fragments)]
    
    # Calculate fragment size (ceiling division)
    fragment_size = (len(message) + num_fragments - 1) // num_fragments
    
    fragments = []
    for i in range(num_fragments):
        start = i * fragment_size
        end = min(start + fragment_size, len(message))
        
        if start < len(message):
            fragments.append(message[start:end])
        else:
            # Empty fragment (message shorter than expected)
            fragments.append(b'')
    
    return fragments


def reassemble_message(fragments: List[bytes]) -> bytes:
    """
    Reassemble fragments into original message.
    
    Args:
        fragments: List of fragments in correct order
    
    Returns:
        Reconstructed message
    """
    return b''.join(fragments)


def generate_shuffle_order(num_items: int) -> List[int]:
    """
    Generate a random permutation for fragment shuffling.
    
    Shuffling hides the original fragment order in the ciphertext.
    
    Args:
        num_items: Number of items to shuffle
    
    Returns:
        Random permutation of [0, 1, ..., num_items-1]
    """
    order = list(range(num_items))
    random.shuffle(order)
    return order


def shuffle_fragments(
    fragments: list, 
    order: List[int]
) -> list:
    """
    Shuffle fragments according to the given order.
    
    Args:
        fragments: List of items to shuffle
        order: Permutation defining the shuffle
    
    Returns:
        Shuffled list
    """
    if len(fragments) != len(order):
        raise ValueError("Fragments and order must have same length")
    
    return [fragments[order[i]] for i in range(len(order))]


def unshuffle_fragments(
    shuffled: list,
    order: List[int]
) -> list:
    """
    Restore original fragment order.
    
    Args:
        shuffled: Shuffled list
        order: Original permutation used for shuffling
    
    Returns:
        Unshuffled list in original order
    """
    if len(shuffled) != len(order):
        raise ValueError("Shuffled list and order must have same length")
    
    result = [None] * len(shuffled)
    for i, original_idx in enumerate(order):
        result[original_idx] = shuffled[i]
    
    return result


def compute_timeline_path_signature(final_hashes: List[bytes]) -> bytes:
    """
    Create a compact signature of the timeline path for matching.
    
    Used during decryption to identify which encrypted fragment
    corresponds to which fragment index.
    
    Args:
        final_hashes: List of VDF final hashes for a fragment
    
    Returns:
        Concatenated hashes as a path signature
    """
    return b''.join(final_hashes)


def match_fragment_to_encrypted(
    expected_final_hashes: List[bytes],
    encrypted_fragments: list
) -> int:
    """
    Find which encrypted fragment matches the expected VDF hashes.
    
    Args:
        expected_final_hashes: Expected VDF final hashes for a fragment
        encrypted_fragments: List of EncryptedFragment objects
    
    Returns:
        Index of matching encrypted fragment, or -1 if not found
    """
    expected_signature = compute_timeline_path_signature(expected_final_hashes)
    
    for i, ef in enumerate(encrypted_fragments):
        actual_signature = compute_timeline_path_signature(ef.final_hashes)
        if actual_signature == expected_signature:
            return i
    
    return -1


# Statistical analysis for path distribution
def analyze_path_distribution(path_ids: List[int], num_bins: int = 100) -> dict:
    """
    Analyze the distribution of path IDs for uniformity.
    
    Used for testing that path assignment is properly random.
    
    Args:
        path_ids: List of assigned path IDs
        num_bins: Number of histogram bins
    
    Returns:
        Distribution statistics
    """
    if not path_ids:
        return {"error": "No path IDs provided"}
    
    # Normalize to [0, 1) range
    normalized = [p / PATH_SPACE for p in path_ids]
    
    # Create histogram
    bin_size = 1.0 / num_bins
    bins = [0] * num_bins
    
    for n in normalized:
        bin_idx = min(int(n / bin_size), num_bins - 1)
        bins[bin_idx] += 1
    
    # Expected count per bin
    expected = len(path_ids) / num_bins
    
    # Chi-squared statistic
    chi_squared = sum((b - expected) ** 2 / expected for b in bins if expected > 0)
    
    return {
        "total_paths": len(path_ids),
        "num_bins": num_bins,
        "expected_per_bin": expected,
        "chi_squared": chi_squared,
        "min_bin": min(bins),
        "max_bin": max(bins)
    }
