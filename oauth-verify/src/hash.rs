/// Blake2b-256 for all internal protocol commitments.
///
/// To use the Jolt Blake2b inline for ~5x speedup, replace body with:
///   jolt_inlines_blake2::Blake2b256::digest(data)
pub fn internal_hash(data: &[u8]) -> [u8; 32] {
    use blake2::Blake2b512;
    use sha2::Digest;
    let full = Blake2b512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Hash multiple length-prefixed slices (domain separation prevents collisions).
pub fn internal_hash_multi(slices: &[&[u8]]) -> [u8; 32] {
    let mut preimage = Vec::new();
    for s in slices {
        preimage.extend_from_slice(&(s.len() as u32).to_le_bytes());
        preimage.extend_from_slice(s);
    }
    internal_hash(&preimage)
}
