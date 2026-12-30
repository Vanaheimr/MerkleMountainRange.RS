use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::core::hasher::{MmrHasher, fixed_time_eq};
use crate::core::position::MmrPosition;
use crate::core::proofs::{AppendResult, MmrConsistencyProof, MmrInclusionProof};
use crate::core::store::MmrStore;
use crate::error::{MmrError, Result};

struct MmrInner {
    store: Box<dyn MmrStore>,
    leaf_count: i64,
}

/// Append-only Merkle Mountain Range with inclusion and consistency proofs.
pub struct MerkleMountainRange {
    hasher: Arc<dyn MmrHasher>,
    inner: Mutex<MmrInner>,
}

impl MerkleMountainRange {
    pub fn new(store: Box<dyn MmrStore>, hasher: Arc<dyn MmrHasher>) -> Result<Self> {
        if store.hash_size() != hasher.hash_size() {
            return Err(MmrError::InvalidArgument(format!(
                "Hasher hash size {} != store hash size {}.",
                hasher.hash_size(),
                store.hash_size()
            )));
        }
        let size = store.size();
        if !MmrPosition::is_valid_size(size) {
            return Err(MmrError::InvalidData(format!(
                "MMR store size {size} is not a valid MMR size (incomplete rollup?)."
            )));
        }
        let leaf_count = MmrPosition::size_to_leaf_count(size)?;
        Ok(Self {
            hasher,
            inner: Mutex::new(MmrInner { store, leaf_count }),
        })
    }

    pub fn size(&self) -> i64 {
        self.inner.lock().unwrap().store.size()
    }

    pub fn leaf_count(&self) -> i64 {
        self.inner.lock().unwrap().leaf_count
    }

    pub fn hasher(&self) -> Arc<dyn MmrHasher> {
        Arc::clone(&self.hasher)
    }

    /// Appends a leaf and merges all adjacent peaks of equal height.
    pub fn append(&self, data: &[u8]) -> Result<AppendResult> {
        let mut guard = self.inner.lock().unwrap();
        let leaf_index = guard.leaf_count;
        let leaf_pos = MmrPosition::leaf_index_to_position(leaf_index)?;

        let leaf_hash = self.hasher.hash_leaf(leaf_pos, data);
        guard.store.append(&leaf_hash)?;

        let mut current_pos = leaf_pos;
        let mut current_height = 0u32;
        let mut current_hash = leaf_hash.clone();

        loop {
            let next_height = MmrPosition::height(current_pos + 1)?;
            if next_height != current_height + 1 {
                break;
            }
            let left_sibling_pos = current_pos - ((1i64 << (current_height + 1)) - 1);
            let left_hash = guard.store.get(left_sibling_pos)?;

            let parent_pos = current_pos + 1;
            let parent_hash = self
                .hasher
                .hash_internal(parent_pos, &left_hash, &current_hash);
            guard.store.append(&parent_hash)?;

            current_pos = parent_pos;
            current_height += 1;
            current_hash = parent_hash;
        }

        guard.leaf_count += 1;
        let new_size = guard.store.size();
        let root = self.compute_root_locked(&guard, new_size)?;
        Ok(AppendResult {
            leaf_index,
            leaf_position: leaf_pos,
            leaf_hash,
            new_size,
            root,
        })
    }

    pub fn get_leaf_hash(&self, leaf_index: i64) -> Result<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        let pos = MmrPosition::leaf_index_to_position(leaf_index)?;
        if pos > guard.store.size() {
            return Err(MmrError::OutOfRange(format!(
                "Leaf {leaf_index} out of range."
            )));
        }
        guard.store.get(pos)
    }

    pub fn compute_root(&self) -> Result<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        self.compute_root_locked(&guard, guard.store.size())
    }

    pub fn compute_root_at(&self, mmr_size: i64) -> Result<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        if mmr_size < 0 || mmr_size > guard.store.size() || !MmrPosition::is_valid_size(mmr_size) {
            return Err(MmrError::OutOfRange(format!(
                "Invalid mmr_size {mmr_size}."
            )));
        }
        self.compute_root_locked(&guard, mmr_size)
    }

    fn compute_root_locked(&self, guard: &MmrInner, mmr_size: i64) -> Result<Vec<u8>> {
        let peak_positions = MmrPosition::peaks(mmr_size);
        let mut peak_hashes = Vec::with_capacity(peak_positions.len());
        for p in peak_positions {
            peak_hashes.push(guard.store.get(p)?);
        }
        Ok(Self::bag_peaks(
            self.hasher.as_ref(),
            mmr_size,
            &peak_hashes,
        ))
    }

    pub fn get_peaks(&self) -> Result<Vec<Vec<u8>>> {
        let guard = self.inner.lock().unwrap();
        self.get_peaks_locked(&guard, guard.store.size())
    }

    pub fn get_peaks_at(&self, mmr_size: i64) -> Result<Vec<Vec<u8>>> {
        let guard = self.inner.lock().unwrap();
        if mmr_size < 0 || mmr_size > guard.store.size() || !MmrPosition::is_valid_size(mmr_size) {
            return Err(MmrError::OutOfRange(format!(
                "Invalid mmr_size {mmr_size}."
            )));
        }
        self.get_peaks_locked(&guard, mmr_size)
    }

    fn get_peaks_locked(&self, guard: &MmrInner, mmr_size: i64) -> Result<Vec<Vec<u8>>> {
        let peak_positions = MmrPosition::peaks(mmr_size);
        let mut hashes = Vec::with_capacity(peak_positions.len());
        for p in peak_positions {
            hashes.push(guard.store.get(p)?);
        }
        Ok(hashes)
    }

    /// Re-hashes every internal node from its children and compares against stored hashes.
    pub fn verify_internal_consistency(&self) -> Result<bool> {
        let guard = self.inner.lock().unwrap();
        let size = guard.store.size();
        if !MmrPosition::is_valid_size(size) {
            return Ok(false);
        }
        let hs = guard.store.hash_size();
        let mut left_buf = vec![0u8; hs];
        let mut right_buf = vec![0u8; hs];

        for pos in 1..=size {
            let h = MmrPosition::height(pos)?;
            if h == 0 {
                continue;
            }
            let left_pos = pos - (1i64 << h);
            let right_pos = pos - 1;
            guard.store.get_into(left_pos, &mut left_buf)?;
            guard.store.get_into(right_pos, &mut right_buf)?;

            let expected = self.hasher.hash_internal(pos, &left_buf, &right_buf);
            let actual = guard.store.get(pos)?;
            if !fixed_time_eq(&expected, &actual) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ---------------- Inclusion Proofs ----------------

    pub fn create_inclusion_proof(&self, leaf_index: i64) -> Result<MmrInclusionProof> {
        let guard = self.inner.lock().unwrap();
        self.create_inclusion_proof_locked(&guard, leaf_index, guard.store.size())
    }

    pub fn create_inclusion_proof_at(
        &self,
        leaf_index: i64,
        mmr_size: i64,
    ) -> Result<MmrInclusionProof> {
        let guard = self.inner.lock().unwrap();
        self.create_inclusion_proof_locked(&guard, leaf_index, mmr_size)
    }

    fn create_inclusion_proof_locked(
        &self,
        guard: &MmrInner,
        leaf_index: i64,
        mmr_size: i64,
    ) -> Result<MmrInclusionProof> {
        if mmr_size < 0 || mmr_size > guard.store.size() || !MmrPosition::is_valid_size(mmr_size) {
            return Err(MmrError::OutOfRange(format!(
                "Invalid mmr_size {mmr_size}."
            )));
        }

        let leaf_pos = MmrPosition::leaf_index_to_position(leaf_index)?;
        if leaf_pos > mmr_size {
            return Err(MmrError::OutOfRange(format!(
                "Leaf {leaf_index} (pos {leaf_pos}) not in MMR of size {mmr_size}."
            )));
        }

        let leaf_hash = guard.store.get(leaf_pos)?;
        let peak_positions = MmrPosition::peaks(mmr_size);
        let peak_index = peak_positions
            .iter()
            .position(|&p| p >= leaf_pos)
            .ok_or_else(|| MmrError::InvalidData("Could not find enclosing peak.".into()))?;

        let target_peak_pos = peak_positions[peak_index];
        let mut path = Vec::new();
        let mut pos = leaf_pos;
        let mut height = 0u32;

        while pos != target_peak_pos {
            let (sibling_pos, is_left) = MmrPosition::sibling(pos, height)?;
            path.push(guard.store.get(sibling_pos)?);
            pos = MmrPosition::parent(pos, height, is_left);
            height += 1;
        }

        let mut peaks = Vec::with_capacity(peak_positions.len());
        for p in peak_positions {
            peaks.push(guard.store.get(p)?);
        }

        Ok(MmrInclusionProof {
            leaf_index,
            leaf_position: leaf_pos,
            mmr_size,
            leaf_hash,
            path,
            peaks,
            peak_index,
        })
    }

    pub fn verify_inclusion_proof(
        hasher: &dyn MmrHasher,
        proof: &MmrInclusionProof,
        expected_root: &[u8],
    ) -> bool {
        if proof.mmr_size <= 0 || !MmrPosition::is_valid_size(proof.mmr_size) {
            return false;
        }
        if proof.leaf_index < 0 {
            return false;
        }
        let Ok(expected_pos) = MmrPosition::leaf_index_to_position(proof.leaf_index) else {
            return false;
        };
        if proof.leaf_position != expected_pos || proof.leaf_position > proof.mmr_size {
            return false;
        }
        if proof.leaf_hash.len() != hasher.hash_size() {
            return false;
        }

        let peak_positions = MmrPosition::peaks(proof.mmr_size);
        if peak_positions.len() != proof.peaks.len() || proof.peak_index >= peak_positions.len() {
            return false;
        }
        if proof.peaks.iter().any(|p| p.len() != hasher.hash_size()) {
            return false;
        }

        let target_peak_pos = peak_positions[proof.peak_index];
        let prev_peak_pos = if proof.peak_index > 0 {
            peak_positions[proof.peak_index - 1]
        } else {
            0
        };
        if proof.leaf_position <= prev_peak_pos || proof.leaf_position > target_peak_pos {
            return false;
        }

        let mut pos = proof.leaf_position;
        let mut height = 0u32;
        let mut current_hash = proof.leaf_hash.clone();
        let mut path_idx = 0usize;

        while pos != target_peak_pos {
            if path_idx >= proof.path.len() {
                return false;
            }
            let sibling_hash = &proof.path[path_idx];
            path_idx += 1;
            if sibling_hash.len() != hasher.hash_size() {
                return false;
            }
            let Ok((_, is_left)) = MmrPosition::sibling(pos, height) else {
                return false;
            };
            let parent_pos = MmrPosition::parent(pos, height, is_left);
            if parent_pos > target_peak_pos {
                return false;
            }
            current_hash = if is_left {
                hasher.hash_internal(parent_pos, &current_hash, sibling_hash)
            } else {
                hasher.hash_internal(parent_pos, sibling_hash, &current_hash)
            };
            pos = parent_pos;
            height += 1;
        }

        if path_idx != proof.path.len() {
            return false;
        }
        if !fixed_time_eq(&current_hash, &proof.peaks[proof.peak_index]) {
            return false;
        }

        let computed_root = Self::bag_peaks(hasher, proof.mmr_size, &proof.peaks);
        fixed_time_eq(&computed_root, expected_root)
    }

    // ---------------- Consistency Proofs ----------------

    pub fn create_consistency_proof(&self, old_size: i64) -> Result<MmrConsistencyProof> {
        let guard = self.inner.lock().unwrap();
        self.create_consistency_proof_locked(&guard, old_size, guard.store.size())
    }

    pub fn create_consistency_proof_between(
        &self,
        old_size: i64,
        new_size: i64,
    ) -> Result<MmrConsistencyProof> {
        let guard = self.inner.lock().unwrap();
        self.create_consistency_proof_locked(&guard, old_size, new_size)
    }

    fn create_consistency_proof_locked(
        &self,
        guard: &MmrInner,
        old_size: i64,
        new_size: i64,
    ) -> Result<MmrConsistencyProof> {
        if old_size < 0 || old_size > guard.store.size() || !MmrPosition::is_valid_size(old_size) {
            return Err(MmrError::OutOfRange(format!(
                "Invalid old_size {old_size}."
            )));
        }
        if new_size < old_size
            || new_size > guard.store.size()
            || !MmrPosition::is_valid_size(new_size)
        {
            return Err(MmrError::OutOfRange(format!(
                "Invalid new_size {new_size}."
            )));
        }

        let old_peak_positions = MmrPosition::peaks(old_size);
        let new_peak_positions = MmrPosition::peaks(new_size);
        let new_peak_set: HashSet<i64> = new_peak_positions.iter().copied().collect();

        let mut old_peaks = Vec::with_capacity(old_peak_positions.len());
        for &p in &old_peak_positions {
            old_peaks.push(guard.store.get(p)?);
        }
        let mut new_peaks = Vec::with_capacity(new_peak_positions.len());
        for &p in &new_peak_positions {
            new_peaks.push(guard.store.get(p)?);
        }

        let mut climb_hashes = Vec::new();
        for &old_peak_pos in &old_peak_positions {
            let mut pos = old_peak_pos;
            let mut height = MmrPosition::height(pos)?;
            while !new_peak_set.contains(&pos) {
                let (sibling_pos, is_left) = MmrPosition::sibling(pos, height)?;
                climb_hashes.push(guard.store.get(sibling_pos)?);
                pos = MmrPosition::parent(pos, height, is_left);
                height += 1;
            }
        }

        Ok(MmrConsistencyProof {
            old_size,
            new_size,
            old_peaks,
            new_peaks,
            climb_hashes,
        })
    }

    pub fn verify_consistency_proof(
        hasher: &dyn MmrHasher,
        proof: &MmrConsistencyProof,
        old_root: &[u8],
        new_root: &[u8],
    ) -> bool {
        if proof.old_size < 0 || proof.new_size < proof.old_size {
            return false;
        }
        if !MmrPosition::is_valid_size(proof.old_size)
            || !MmrPosition::is_valid_size(proof.new_size)
        {
            return false;
        }

        let old_peak_positions = MmrPosition::peaks(proof.old_size);
        let new_peak_positions = MmrPosition::peaks(proof.new_size);

        if proof.old_peaks.len() != old_peak_positions.len()
            || proof.new_peaks.len() != new_peak_positions.len()
        {
            return false;
        }
        if proof
            .old_peaks
            .iter()
            .any(|p| p.len() != hasher.hash_size())
            || proof
                .new_peaks
                .iter()
                .any(|p| p.len() != hasher.hash_size())
        {
            return false;
        }

        let computed_old_root = Self::bag_peaks(hasher, proof.old_size, &proof.old_peaks);
        if !fixed_time_eq(&computed_old_root, old_root) {
            return false;
        }

        let mut new_peak_by_pos: HashMap<i64, &[u8]> =
            HashMap::with_capacity(new_peak_positions.len());
        for (i, &pos) in new_peak_positions.iter().enumerate() {
            new_peak_by_pos.insert(pos, proof.new_peaks[i].as_slice());
        }

        let mut climb_idx = 0usize;
        for (i, &start_pos) in old_peak_positions.iter().enumerate() {
            let mut pos = start_pos;
            let Ok(mut height) = MmrPosition::height(pos) else {
                return false;
            };
            let mut current_hash = proof.old_peaks[i].clone();

            while !new_peak_by_pos.contains_key(&pos) {
                if climb_idx >= proof.climb_hashes.len() {
                    return false;
                }
                let sibling_hash = &proof.climb_hashes[climb_idx];
                climb_idx += 1;
                if sibling_hash.len() != hasher.hash_size() {
                    return false;
                }
                let Ok((_, is_left)) = MmrPosition::sibling(pos, height) else {
                    return false;
                };
                let parent_pos = MmrPosition::parent(pos, height, is_left);
                if parent_pos > proof.new_size {
                    return false;
                }
                current_hash = if is_left {
                    hasher.hash_internal(parent_pos, &current_hash, sibling_hash)
                } else {
                    hasher.hash_internal(parent_pos, sibling_hash, &current_hash)
                };
                pos = parent_pos;
                height += 1;
            }

            if !fixed_time_eq(&current_hash, new_peak_by_pos[&pos]) {
                return false;
            }
        }

        if climb_idx != proof.climb_hashes.len() {
            return false;
        }

        let computed_new_root = Self::bag_peaks(hasher, proof.new_size, &proof.new_peaks);
        fixed_time_eq(&computed_new_root, new_root)
    }

    /// Right-to-left fold of peak hashes, finalized by `hash_root` binding the MMR size.
    pub fn bag_peaks(hasher: &dyn MmrHasher, mmr_size: i64, peak_hashes: &[Vec<u8>]) -> Vec<u8> {
        if peak_hashes.is_empty() {
            return hasher.hash_root(mmr_size, &[]);
        }
        let mut bagged = peak_hashes[peak_hashes.len() - 1].clone();
        for i in (0..peak_hashes.len() - 1).rev() {
            bagged = hasher.hash_bag(mmr_size, &peak_hashes[i], &bagged);
        }
        hasher.hash_root(mmr_size, &bagged)
    }

    pub fn flush(&self) -> Result<()> {
        self.inner.lock().unwrap().store.flush()
    }
}
