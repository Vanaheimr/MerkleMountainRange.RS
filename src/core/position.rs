use crate::error::{MmrError, Result};

/// Maximum node height representable in signed 64-bit MMR positions (`2^63 - 1` nodes).
const MAX_HEIGHT: u32 = 62;

/// Pure position math for 1-based canonical MMR indexing.
pub struct MmrPosition;

impl MmrPosition {
    /// Returns the height of the node at 1-based `position`. Leaves have height 0.
    pub fn height(position: i64) -> Result<u32> {
        if position <= 0 {
            return Err(MmrError::OutOfRange(format!(
                "position must be > 0, got {position}"
            )));
        }

        let mut p = position as u64;
        while !is_all_ones_u64(p) {
            let bits = bit_length_u64(p);
            let jump = (1u64 << (bits - 1)) - 1;
            p -= jump;
        }
        Ok(bit_length_u64(p) - 1)
    }

    /// True when `n` has the form 2^k - 1 (`n > 0`).
    #[inline]
    pub fn is_all_ones(n: i64) -> bool {
        n > 0 && is_all_ones_u64(n as u64)
    }

    /// Number of significant bits in `n` (0 if `n <= 0`).
    #[inline]
    pub fn bit_length(n: i64) -> u32 {
        if n <= 0 { 0 } else { bit_length_u64(n as u64) }
    }

    /// Returns the MMR size (total node count) for the given leaf count.
    pub fn leaf_count_to_size(leaf_count: i64) -> Result<i64> {
        if leaf_count < 0 {
            return Err(MmrError::OutOfRange(format!(
                "leaf_count must be >= 0, got {leaf_count}"
            )));
        }
        if leaf_count == 0 {
            return Ok(0);
        }
        let sz_u128 = (leaf_count as u128) * 2 - (leaf_count as u64).count_ones() as u128;
        i64::try_from(sz_u128).map_err(|_| {
            MmrError::OutOfRange(format!("leaf_count {leaf_count} overflows i64 MMR size"))
        })
    }

    /// Returns the 1-based position of the leaf with the given 0-based leaf index.
    pub fn leaf_index_to_position(leaf_index: i64) -> Result<i64> {
        if leaf_index < 0 {
            return Err(MmrError::OutOfRange(format!(
                "leaf_index must be >= 0, got {leaf_index}"
            )));
        }
        let pos_u128 = (leaf_index as u128) * 2 + 1 - (leaf_index as u64).count_ones() as u128;
        i64::try_from(pos_u128).map_err(|_| {
            MmrError::OutOfRange(format!("leaf_index {leaf_index} overflows i64 position"))
        })
    }

    /// Returns peak positions in left-to-right (descending height) order.
    pub fn peaks(mmr_size: i64) -> Vec<i64> {
        let mut peaks = Vec::new();
        if mmr_size <= 0 {
            return peaks;
        }

        let mut pos = 0u64;
        let mut remaining = mmr_size as u64;
        let mut height = (bit_length_u64(remaining + 1) as i32 - 1).min(MAX_HEIGHT as i32);

        while remaining > 0 && height >= 0 {
            let peak_size = (1u64 << (height as u32 + 1)) - 1;
            if peak_size <= remaining {
                pos += peak_size;
                peaks.push(pos as i64);
                remaining -= peak_size;
            }
            height -= 1;
        }

        peaks
    }

    /// Returns `(sibling_pos, is_left_child)`.
    pub fn sibling(position: i64, height: u32) -> Result<(i64, bool)> {
        if position <= 0 {
            return Err(MmrError::OutOfRange(format!(
                "position must be > 0, got {position}"
            )));
        }
        if height >= MAX_HEIGHT {
            return Err(MmrError::OutOfRange(format!(
                "height {height} overflows sibling offset"
            )));
        }
        let shift = 1i64
            .checked_shl(height + 1)
            .ok_or_else(|| MmrError::OutOfRange(format!("height {height} overflows shift")))?;
        let offset = shift - 1;
        let next_pos = position
            .checked_add(1)
            .ok_or_else(|| MmrError::OutOfRange(format!("position {position} overflows")))?;
        if Self::height(next_pos)? > height {
            let sib = position
                .checked_sub(offset)
                .filter(|&p| p >= 1)
                .ok_or_else(|| MmrError::OutOfRange("sibling position underflow".into()))?;
            Ok((sib, false))
        } else {
            let sib = position
                .checked_add(offset)
                .ok_or_else(|| MmrError::OutOfRange("sibling position overflow".into()))?;
            Ok((sib, true))
        }
    }

    /// Returns the position of the parent node.
    #[inline]
    pub fn parent(position: i64, height: u32, is_left_child: bool) -> i64 {
        if is_left_child {
            let step = 1i64
                .checked_shl(height.saturating_add(1))
                .unwrap_or(i64::MAX);
            position.saturating_add(step)
        } else {
            position.saturating_add(1)
        }
    }

    /// Computes the leaf count from a valid MMR size.
    pub fn size_to_leaf_count(mmr_size: i64) -> Result<i64> {
        if mmr_size < 0 {
            return Err(MmrError::OutOfRange(format!(
                "mmr_size must be >= 0, got {mmr_size}"
            )));
        }
        if mmr_size == 0 {
            return Ok(0);
        }
        let mut leaf_count = 0i64;
        for peak_pos in Self::peaks(mmr_size) {
            let h = Self::height(peak_pos)?;
            let leaves_in_peak = 1i64
                .checked_shl(h)
                .ok_or_else(|| MmrError::OutOfRange(format!("peak height {h} overflows")))?;
            leaf_count = leaf_count
                .checked_add(leaves_in_peak)
                .ok_or_else(|| MmrError::OutOfRange("leaf_count overflow".into()))?;
        }
        Ok(leaf_count)
    }

    /// Checks whether `mmr_size` is a valid MMR size.
    pub fn is_valid_size(mmr_size: i64) -> bool {
        mmr_size >= 0 && Self::largest_valid_size_at_or_below(mmr_size).ok() == Some(mmr_size)
    }

    /// Returns the largest valid MMR size <= `mmr_size`.
    pub fn largest_valid_size_at_or_below(mmr_size: i64) -> Result<i64> {
        if mmr_size < 0 {
            return Err(MmrError::OutOfRange(format!(
                "mmr_size must be >= 0, got {mmr_size}"
            )));
        }
        if mmr_size == 0 {
            return Ok(0);
        }

        let mut valid_size = 0u64;
        let mut remaining = mmr_size as u64;
        let mut height = (bit_length_u64(remaining + 1) as i32 - 1).min(MAX_HEIGHT as i32);

        while remaining > 0 && height >= 0 {
            let peak_size = (1u64 << (height as u32 + 1)) - 1;
            if peak_size <= remaining {
                valid_size += peak_size;
                remaining -= peak_size;
            }
            height -= 1;
        }

        Ok(valid_size as i64)
    }
}

#[inline]
fn is_all_ones_u64(n: u64) -> bool {
    n > 0 && (n.wrapping_add(1) & n) == 0
}

#[inline]
fn bit_length_u64(n: u64) -> u32 {
    if n == 0 { 0 } else { 64 - n.leading_zeros() }
}
