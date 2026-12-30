use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Constant-time byte slice equality.
#[inline]
pub fn fixed_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Hash function with domain separation for the four MMR hashing roles:
/// Leaf, Internal, Bag (folding two peaks), and Root (binding the MMR size).
pub trait MmrHasher: Send + Sync {
    /// Digest length in bytes.
    fn hash_size(&self) -> usize;

    /// Computes the hash for a leaf at the given 1-based position.
    fn hash_leaf(&self, position: i64, data: &[u8]) -> Vec<u8>;

    /// Computes the hash for an internal node at the given 1-based position.
    fn hash_internal(&self, position: i64, left: &[u8], right: &[u8]) -> Vec<u8>;

    /// Computes the hash when folding two peaks during bagging.
    fn hash_bag(&self, mmr_size: i64, left: &[u8], right: &[u8]) -> Vec<u8>;

    /// Finalizes the bagged peak hash into the MMR root, binding the size.
    fn hash_root(&self, mmr_size: i64, bagged: &[u8]) -> Vec<u8>;
}

const LEAF_TAG: u8 = 0x00;
const INTERNAL_TAG: u8 = 0x01;
const BAG_TAG: u8 = 0x02;
const ROOT_TAG: u8 = 0x03;
const SHA256_SIZE: usize = 32;

/// SHA-256 based hasher with 4-tag domain separation.
/// Tags: 0x00 Leaf, 0x01 Internal, 0x02 Bag, 0x03 Root.
/// Positions and sizes are serialized as 8-byte Big-Endian signed integers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256MmrHasher;

impl MmrHasher for Sha256MmrHasher {
    fn hash_size(&self) -> usize {
        SHA256_SIZE
    }

    fn hash_leaf(&self, position: i64, data: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update([LEAF_TAG]);
        h.update(position.to_be_bytes());
        h.update(data);
        h.finalize().to_vec()
    }

    fn hash_internal(&self, position: i64, left: &[u8], right: &[u8]) -> Vec<u8> {
        assert_eq!(left.len(), SHA256_SIZE, "left has wrong size");
        assert_eq!(right.len(), SHA256_SIZE, "right has wrong size");

        let mut buf = [0u8; 1 + 8 + SHA256_SIZE + SHA256_SIZE];
        buf[0] = INTERNAL_TAG;
        buf[1..9].copy_from_slice(&position.to_be_bytes());
        buf[9..9 + SHA256_SIZE].copy_from_slice(left);
        buf[9 + SHA256_SIZE..].copy_from_slice(right);
        Sha256::digest(buf).to_vec()
    }

    fn hash_bag(&self, mmr_size: i64, left: &[u8], right: &[u8]) -> Vec<u8> {
        assert_eq!(left.len(), SHA256_SIZE, "left has wrong size");
        assert_eq!(right.len(), SHA256_SIZE, "right has wrong size");

        let mut buf = [0u8; 1 + 8 + SHA256_SIZE + SHA256_SIZE];
        buf[0] = BAG_TAG;
        buf[1..9].copy_from_slice(&mmr_size.to_be_bytes());
        buf[9..9 + SHA256_SIZE].copy_from_slice(left);
        buf[9 + SHA256_SIZE..].copy_from_slice(right);
        Sha256::digest(buf).to_vec()
    }

    fn hash_root(&self, mmr_size: i64, bagged: &[u8]) -> Vec<u8> {
        let mut buf = [0u8; 1 + 8 + SHA256_SIZE];
        buf[0] = ROOT_TAG;
        buf[1..9].copy_from_slice(&mmr_size.to_be_bytes());
        if bagged.is_empty() {
            return Sha256::digest(&buf[..9]).to_vec();
        }
        assert_eq!(bagged.len(), SHA256_SIZE, "bagged has wrong size");
        buf[9..].copy_from_slice(bagged);
        Sha256::digest(buf).to_vec()
    }
}
