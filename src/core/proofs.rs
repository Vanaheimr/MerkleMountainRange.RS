/// Result of an append operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendResult {
    pub leaf_index: i64,
    pub leaf_position: i64,
    pub leaf_hash: Vec<u8>,
    pub new_size: i64,
    pub root: Vec<u8>,
}

/// Optional replay-protection parameters for an append operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppendOptions {
    pub producer_id: Option<String>,
    pub producer_sequence: i64,
}

impl AppendOptions {
    pub fn with_producer(producer_id: impl Into<String>, producer_sequence: i64) -> Self {
        Self {
            producer_id: Some(producer_id.into()),
            producer_sequence,
        }
    }
}

/// Inclusion proof for a single leaf in an MMR of size `mmr_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrInclusionProof {
    pub leaf_index: i64,
    pub leaf_position: i64,
    pub mmr_size: i64,
    pub leaf_hash: Vec<u8>,
    pub path: Vec<Vec<u8>>,
    pub peaks: Vec<Vec<u8>>,
    pub peak_index: usize,
}

/// Consistency proof showing an MMR of `new_size` is append-only consistent with `old_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrConsistencyProof {
    pub old_size: i64,
    pub new_size: i64,
    pub old_peaks: Vec<Vec<u8>>,
    pub new_peaks: Vec<Vec<u8>>,
    pub climb_hashes: Vec<Vec<u8>>,
}
