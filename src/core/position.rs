use crate::error::{MmrError, Result};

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

        let mut p = position;
        while !Self::is_all_ones(p) {
            let bits = Self::bit_length(p);
            let jump = (1i64 << (bits - 1)) - 1;
            p -= jump;
        }
        Ok(Self::bit_length(p) - 1)
    }

    /// True when `n` has the form 2^k - 1 (`n > 0`).
    #[inline]
    pub fn is_all_ones(n: i64) -> bool {
        n > 0 && ((n + 1) & n) == 0
    }

    /// Number of significant bits in `n` (0 if `n <= 0`).
    #[inline]
    pub fn bit_length(n: i64) -> u32 {
        if n <= 0 {
            0
        } else {
            64 - (n as u64).leading_zeros()
        }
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
        Ok(2 * leaf_count - (leaf_count as u64).count_ones() as i64)
    }

    /// Returns the 1-based position of the leaf with the given 0-based leaf index.
    pub fn leaf_index_to_position(leaf_index: i64) -> Result<i64> {
        if leaf_index < 0 {
            return Err(MmrError::OutOfRange(format!(
                "leaf_index must be >= 0, got {leaf_index}"
            )));
        }
        Ok(2 * leaf_index + 1 - (leaf_index as u64).count_ones() as i64)
    }

    /// Returns peak positions in left-to-right (descending height) order.
    pub fn peaks(mmr_size: i64) -> Vec<i64> {
        let mut peaks = Vec::new();
        if mmr_size <= 0 {
            return peaks;
        }

        let mut pos = 0i64;
        let mut remaining = mmr_size;
        let mut height = Self::bit_length(remaining + 1) as i32 - 1;

        while remaining > 0 && height >= 0 {
            let peak_size = (1i64 << (height + 1)) - 1;
            if peak_size <= remaining {
                pos += peak_size;
                peaks.push(pos);
                remaining -= peak_size;
            }
            height -= 1;
        }

        peaks
    }

    /// Returns `(sibling_pos, is_left_child)`.
    pub fn sibling(position: i64, height: u32) -> Result<(i64, bool)> {
        let offset = (1i64 << (height + 1)) - 1;
        if Self::height(position + 1)? > height {
            Ok((position - offset, false))
        } else {
            Ok((position + offset, true))
        }
    }

    /// Returns the position of the parent node.
    #[inline]
    pub fn parent(position: i64, height: u32, is_left_child: bool) -> i64 {
        if is_left_child {
            position + (1i64 << (height + 1))
        } else {
            position + 1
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
            leaf_count += 1i64 << h;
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

        let mut valid_size = 0i64;
        let mut remaining = mmr_size;
        let mut height = Self::bit_length(remaining + 1) as i32 - 1;

        while remaining > 0 && height >= 0 {
            let peak_size = (1i64 << (height + 1)) - 1;
            if peak_size <= remaining {
                valid_size += peak_size;
                remaining -= peak_size;
            }
            height -= 1;
        }

        Ok(valid_size)
    }
}
