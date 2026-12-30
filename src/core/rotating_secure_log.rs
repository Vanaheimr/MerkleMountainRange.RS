use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::core::frame_format::FrameFormat;
use crate::core::hasher::{MmrHasher, Sha256MmrHasher, fixed_time_eq};
use crate::core::proofs::{AppendOptions, AppendResult};
use crate::core::secure_log::{SecureLog, SecureLogOptions, Snapshot, TimestampSource};
use crate::error::{MmrError, Result};

const GENESIS_MAGIC: &[u8; 8] = b"VHRSEG01";
const SEGMENT_PREFIX: &str = "seg-";

#[derive(Debug, Clone)]
pub struct RotationPolicy {
    pub max_entries_per_segment: i64,
    pub max_bytes_per_segment: u64,
    pub max_retained_segments: Option<usize>,
    pub max_replay_entries_per_segment: usize,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            max_entries_per_segment: 100_000,
            max_bytes_per_segment: 64 * 1024 * 1024,
            max_retained_segments: None,
            max_replay_entries_per_segment: 100_000,
        }
    }
}

/// Cryptographic genesis anchor written as entry 0 of each new segment.
/// Wire format: `[Magic "VHRSEG01" 8B][prevSegId:4 BE][prevMmrSize:8 BE][prevLeafCount:8 BE][rootLen:4 BE][prevRoot]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentGenesisAnchor {
    pub previous_segment_id: i32,
    pub previous_mmr_size: i64,
    pub previous_leaf_count: i64,
    pub previous_root: Vec<u8>,
}

impl SegmentGenesisAnchor {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + self.previous_root.len());
        buf.extend_from_slice(GENESIS_MAGIC);
        buf.extend_from_slice(&self.previous_segment_id.to_be_bytes());
        buf.extend_from_slice(&self.previous_mmr_size.to_be_bytes());
        buf.extend_from_slice(&self.previous_leaf_count.to_be_bytes());
        buf.extend_from_slice(&(self.previous_root.len() as i32).to_be_bytes());
        buf.extend_from_slice(&self.previous_root);
        buf
    }

    pub fn try_parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 32 || &bytes[..8] != GENESIS_MAGIC {
            return None;
        }
        let prev_seg_id = i32::from_be_bytes(bytes[8..12].try_into().ok()?);
        let prev_mmr_size = i64::from_be_bytes(bytes[12..20].try_into().ok()?);
        let prev_leaf_count = i64::from_be_bytes(bytes[20..28].try_into().ok()?);
        let root_len = i32::from_be_bytes(bytes[28..32].try_into().ok()?);
        if root_len < 0 || root_len as usize != bytes.len() - 32 {
            return None;
        }
        Some(Self {
            previous_segment_id: prev_seg_id,
            previous_mmr_size: prev_mmr_size,
            previous_leaf_count: prev_leaf_count,
            previous_root: bytes[32..].to_vec(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct RotatingAppendResult {
    pub segment_id: i32,
    pub entry: AppendResult,
}

pub type OnSegmentSealed = Arc<dyn Fn(i32, Snapshot) + Send + Sync>;

#[derive(Default)]
pub struct RotatingSecureLogOptions {
    pub policy: Option<RotationPolicy>,
    pub hasher: Option<Arc<dyn MmrHasher>>,
    pub timestamp_source: Option<TimestampSource>,
    pub frame_format: Option<Arc<dyn FrameFormat>>,
    pub on_segment_sealed: Option<OnSegmentSealed>,
}

struct ActiveSegment {
    id: i32,
    log: Option<SecureLog>,
}

/// Segmented, rotating `SecureLog` with `VHRSEG01` genesis anchors and retention pruning.
pub struct RotatingSecureLog {
    root_directory: PathBuf,
    policy: RotationPolicy,
    hasher: Arc<dyn MmrHasher>,
    timestamp_source: Option<TimestampSource>,
    frame_format: Option<Arc<dyn FrameFormat>>,
    on_segment_sealed: Option<OnSegmentSealed>,
    active: Mutex<ActiveSegment>,
}

impl RotatingSecureLog {
    pub fn open<P: AsRef<Path>>(
        root_directory: P,
        options: RotatingSecureLogOptions,
    ) -> Result<Self> {
        let policy = options.policy.unwrap_or_default();
        if policy.max_entries_per_segment < 2 {
            return Err(MmrError::OutOfRange(
                "max_entries_per_segment must be >= 2.".into(),
            ));
        }
        if policy.max_bytes_per_segment == 0 {
            return Err(MmrError::OutOfRange(
                "max_bytes_per_segment must be > 0.".into(),
            ));
        }
        if matches!(policy.max_retained_segments, Some(0)) {
            return Err(MmrError::OutOfRange(
                "max_retained_segments must be None or >= 1.".into(),
            ));
        }

        let root_dir = root_directory.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir)?;

        let actual_hasher: Arc<dyn MmrHasher> =
            options.hasher.unwrap_or_else(|| Arc::new(Sha256MmrHasher));
        let existing = discover_segment_ids(&root_dir);
        let active_id = existing.last().copied().unwrap_or(0);

        let active_log = SecureLog::open_with_options(
            segment_dir(&root_dir, active_id),
            SecureLogOptions {
                hasher: Some(Arc::clone(&actual_hasher)),
                timestamp_source: options.timestamp_source.clone(),
                frame_format: options.frame_format.clone(),
                max_replay_entries: policy.max_replay_entries_per_segment,
            },
        )?;

        Ok(Self {
            root_directory: root_dir,
            policy,
            hasher: actual_hasher,
            timestamp_source: options.timestamp_source,
            frame_format: options.frame_format,
            on_segment_sealed: options.on_segment_sealed,
            active: Mutex::new(ActiveSegment {
                id: active_id,
                log: Some(active_log),
            }),
        })
    }

    pub fn current_segment_id(&self) -> i32 {
        self.active.lock().unwrap().id
    }

    pub fn policy(&self) -> &RotationPolicy {
        &self.policy
    }

    pub fn root_directory(&self) -> &Path {
        &self.root_directory
    }

    pub fn get_segment_ids(&self) -> Vec<i32> {
        let _guard = self.active.lock().unwrap();
        discover_segment_ids(&self.root_directory)
    }

    pub fn current_snapshot(&self) -> Result<Snapshot> {
        let guard = self.active.lock().unwrap();
        guard
            .log
            .as_ref()
            .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?
            .current_snapshot()
    }

    pub fn append(
        &self,
        payload: &[u8],
        options: Option<&AppendOptions>,
    ) -> Result<RotatingAppendResult> {
        let mut guard = self.active.lock().unwrap();
        let active_log = guard
            .log
            .as_ref()
            .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?;
        if self.needs_rotation(active_log, payload.len()) {
            self.rotate_locked(&mut guard)?;
        }
        let entry = guard
            .log
            .as_ref()
            .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?
            .append(payload, options)?;
        Ok(RotatingAppendResult {
            segment_id: guard.id,
            entry,
        })
    }

    pub fn append_str(
        &self,
        text: &str,
        options: Option<&AppendOptions>,
    ) -> Result<RotatingAppendResult> {
        self.append(text.as_bytes(), options)
    }

    pub fn rotate_now(&self) -> Result<i32> {
        let mut guard = self.active.lock().unwrap();
        self.rotate_locked(&mut guard)?;
        Ok(guard.id)
    }

    pub fn open_segment(&self, segment_id: i32) -> Result<SecureLog> {
        let dir = segment_dir(&self.root_directory, segment_id);
        if !dir.exists() {
            return Err(MmrError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Segment {segment_id} does not exist."),
            )));
        }
        SecureLog::open_with_options(
            dir,
            SecureLogOptions {
                hasher: Some(Arc::clone(&self.hasher)),
                timestamp_source: self.timestamp_source.clone(),
                frame_format: self.frame_format.clone(),
                max_replay_entries: self.policy.max_replay_entries_per_segment,
            },
        )
    }

    /// Verifies the full chain of retained segments, enforcing strict contiguity
    /// (`seg_id == prev_seg_id + 1`) and `VHRSEG01` genesis anchor integrity.
    pub fn verify_chain(&self) -> Result<bool> {
        let guard = self.active.lock().unwrap();
        let active_log = guard
            .log
            .as_ref()
            .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?;
        active_log.flush()?;

        let seg_ids = discover_segment_ids(&self.root_directory);
        if seg_ids.is_empty() {
            return Ok(true);
        }

        let mut prev_seg_id: Option<i32> = None;
        let mut prev_snap: Option<Snapshot> = None;

        for seg_id in seg_ids {
            if let Some(p_id) = prev_seg_id
                && seg_id != p_id + 1
            {
                return Ok(false);
            }

            let owned_seg;
            let seg: &SecureLog = if seg_id == guard.id {
                active_log
            } else {
                owned_seg = match SecureLog::open_read_only(
                    segment_dir(&self.root_directory, seg_id),
                    SecureLogOptions {
                        hasher: Some(Arc::clone(&self.hasher)),
                        timestamp_source: self.timestamp_source.clone(),
                        frame_format: self.frame_format.clone(),
                        max_replay_entries: self.policy.max_replay_entries_per_segment,
                    },
                ) {
                    Ok(s) => s,
                    Err(MmrError::InvalidData(_)) => return Ok(false),
                    Err(MmrError::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        return Ok(false);
                    }
                    Err(e) => return Err(e),
                };
                &owned_seg
            };

            if !verify_segment_and_anchor(seg, seg_id, prev_seg_id, prev_snap.as_ref())? {
                return Ok(false);
            }

            prev_seg_id = Some(seg_id);
            prev_snap = Some(seg.current_snapshot()?);
        }

        Ok(true)
    }

    /// Read-only chain verification of a `RotatingSecureLog` root directory.
    /// Does not create directories or mutate any files; returns `Err` if `root_directory`
    /// does not exist.
    pub fn verify_chain_read_only<P: AsRef<Path>>(root_directory: P) -> Result<bool> {
        let (verified, _) = Self::verify_chain_read_only_detailed(root_directory)?;
        Ok(verified)
    }

    /// Read-only chain verification returning `(verified, segment_count)`.
    /// Does not create directories or mutate any files; returns `Err` if `root_directory`
    /// does not exist.
    pub fn verify_chain_read_only_detailed<P: AsRef<Path>>(
        root_directory: P,
    ) -> Result<(bool, usize)> {
        let root_dir = root_directory.as_ref();
        if !root_dir.is_dir() {
            return Err(MmrError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "RotatingSecureLog directory '{}' does not exist.",
                    root_dir.display()
                ),
            )));
        }

        let seg_ids = discover_segment_ids(root_dir);
        let segment_count = seg_ids.len();
        if seg_ids.is_empty() {
            return Ok((true, 0));
        }

        let hasher: Arc<dyn MmrHasher> = Arc::new(Sha256MmrHasher);
        let mut prev_seg_id: Option<i32> = None;
        let mut prev_snap: Option<Snapshot> = None;

        for seg_id in seg_ids {
            if let Some(p_id) = prev_seg_id
                && seg_id != p_id + 1
            {
                return Ok((false, segment_count));
            }

            let seg = match SecureLog::open_read_only(
                segment_dir(root_dir, seg_id),
                SecureLogOptions {
                    hasher: Some(Arc::clone(&hasher)),
                    ..Default::default()
                },
            ) {
                Ok(s) => s,
                Err(MmrError::InvalidData(_)) => return Ok((false, segment_count)),
                Err(MmrError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    return Ok((false, segment_count));
                }
                Err(e) => return Err(e),
            };

            if !verify_segment_and_anchor(&seg, seg_id, prev_seg_id, prev_snap.as_ref())? {
                return Ok((false, segment_count));
            }

            prev_seg_id = Some(seg_id);
            prev_snap = Some(seg.current_snapshot()?);
        }

        Ok((true, segment_count))
    }

    pub fn flush(&self) -> Result<()> {
        self.active
            .lock()
            .unwrap()
            .log
            .as_ref()
            .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?
            .flush()
    }

    fn needs_rotation(&self, current: &SecureLog, incoming_payload_bytes: usize) -> bool {
        if current.entry_count() == 0 {
            return false;
        }
        if current.entry_count() >= self.policy.max_entries_per_segment {
            return true;
        }
        let projected = current
            .log_file_length()
            .saturating_add(current.frame_format().header_size() as u64)
            .saturating_add(incoming_payload_bytes as u64);
        projected > self.policy.max_bytes_per_segment
    }

    fn rotate_locked(&self, guard: &mut ActiveSegment) -> Result<()> {
        let sealed_id = guard.id;
        let sealed_snap = {
            let cur = guard
                .log
                .as_ref()
                .ok_or_else(|| MmrError::InvalidData("No active segment.".into()))?;
            cur.flush()?;
            cur.current_snapshot()?
        };

        let next_id = sealed_id
            .checked_add(1)
            .ok_or_else(|| MmrError::OutOfRange("Segment ID overflow.".into()))?;

        // Build the new segment and durably write its genesis anchor BEFORE
        // swapping out `guard.log`, so on any failure the active segment remains usable.
        let next_log = SecureLog::open_with_options(
            segment_dir(&self.root_directory, next_id),
            SecureLogOptions {
                hasher: Some(Arc::clone(&self.hasher)),
                timestamp_source: self.timestamp_source.clone(),
                frame_format: self.frame_format.clone(),
                max_replay_entries: self.policy.max_replay_entries_per_segment,
            },
        )?;

        let anchor = SegmentGenesisAnchor {
            previous_segment_id: sealed_id,
            previous_mmr_size: sealed_snap.mmr_size,
            previous_leaf_count: sealed_snap.leaf_count,
            previous_root: sealed_snap.root.clone(),
        };
        next_log.append(&anchor.to_bytes(), None)?;

        // Atomically swap active segment; the old SecureLog is dropped and closed here.
        guard.id = next_id;
        guard.log = Some(next_log);

        if let Some(ref cb) = self.on_segment_sealed {
            cb(sealed_id, sealed_snap);
        }

        self.prune_old_segments(next_id);
        Ok(())
    }

    fn prune_old_segments(&self, current_id: i32) {
        let Some(max_keep) = self.policy.max_retained_segments else {
            return;
        };
        let seg_ids = discover_segment_ids(&self.root_directory);
        if seg_ids.len() <= max_keep {
            return;
        }
        let to_delete = seg_ids.len() - max_keep;
        for &old_id in &seg_ids[..to_delete] {
            if old_id == current_id {
                continue;
            }
            let _ = fs::remove_dir_all(segment_dir(&self.root_directory, old_id));
        }
    }
}

fn verify_segment_and_anchor(
    seg: &SecureLog,
    seg_id: i32,
    prev_seg_id: Option<i32>,
    prev_snap: Option<&Snapshot>,
) -> Result<bool> {
    if !seg.verify_internal_consistency()? {
        return Ok(false);
    }
    let count = seg.entry_count();
    for i in 0..count {
        if !seg.verify_entry(i)? {
            return Ok(false);
        }
    }

    if let (Some(p_id), Some(p_snap)) = (prev_seg_id, prev_snap) {
        if seg_id != p_id + 1 || count == 0 {
            return Ok(false);
        }
        let genesis = seg.read(0)?;
        let Some(anchor) = SegmentGenesisAnchor::try_parse(&genesis.payload) else {
            return Ok(false);
        };
        if anchor.previous_segment_id != p_id
            || anchor.previous_mmr_size != p_snap.mmr_size
            || anchor.previous_leaf_count != p_snap.leaf_count
            || !fixed_time_eq(&anchor.previous_root, &p_snap.root)
        {
            return Ok(false);
        }
    }

    Ok(true)
}

fn segment_dir(root_dir: &Path, segment_id: i32) -> PathBuf {
    root_dir.join(format!("{SEGMENT_PREFIX}{segment_id:06}"))
}

fn discover_segment_ids(root_dir: &Path) -> Vec<i32> {
    let mut ids = Vec::new();
    let Ok(entries) = fs::read_dir(root_dir) else {
        return ids;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix(SEGMENT_PREFIX)
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
            && let Ok(id) = rest.parse::<i32>()
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids
}
