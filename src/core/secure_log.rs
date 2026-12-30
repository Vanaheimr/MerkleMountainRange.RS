use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::frame_format::{DefaultFrameFormat, FrameFormat, frame_format_by_id};
use crate::core::hasher::{MmrHasher, Sha256MmrHasher, fixed_time_eq};
use crate::core::mmr::MerkleMountainRange;
use crate::core::position::MmrPosition;
use crate::core::proofs::{AppendOptions, AppendResult, MmrConsistencyProof, MmrInclusionProof};
use crate::core::replay_protection::ReplayProtectionStore;
use crate::core::store::{FileMmrStore, MmrStore};
use crate::error::{MmrError, Result};

const LOG_MAGIC: &[u8; 8] = b"VHRLOG01";
const PREAMBLE_SIZE: u64 = 16;
const WRITER_LOCK_FILE: &str = ".vmmr.lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub index: i64,
    pub file_offset: i64,
    pub timestamp: i64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub mmr_size: i64,
    pub leaf_count: i64,
    pub root: Vec<u8>,
}

pub type TimestampSource = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Default)]
pub struct SecureLogOptions {
    pub hasher: Option<Arc<dyn MmrHasher>>,
    pub timestamp_source: Option<TimestampSource>,
    pub frame_format: Option<Arc<dyn FrameFormat>>,
    pub max_replay_entries: usize,
}

struct SecureLogIo {
    log_file: File,
    idx_file: File,
    log_len: u64,
    idx_len: u64,
    replay: Option<ReplayProtectionStore>,
    pending_replay: VecDeque<(Option<AppendOptions>, i64)>,
    pending_replay_index: HashMap<(String, i64), i64>,
}

struct WriterLockGuard {
    file: Option<File>,
    path: PathBuf,
}

impl Drop for WriterLockGuard {
    fn drop(&mut self) {
        // Release the OS file handle first (required on Windows before removing the file).
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

/// Tamper-evident append-only log backed by `log.dat`, `log.idx`, `mmr.dat`,
/// and optional `producers.idx` with full 3-file power-loss recovery.
pub struct SecureLog {
    io: Mutex<SecureLogIo>,
    mmr: MerkleMountainRange,
    timestamp_source: TimestampSource,
    frame_format: Arc<dyn FrameFormat>,
    first_frame_offset: u64,
    producers_idx_path: PathBuf,
    max_replay_entries: usize,
    read_only: bool,
    // Declared last so `io` and `mmr` flush & close before the OS writer lock is released on Drop.
    _writer_lock: Option<WriterLockGuard>,
}

impl SecureLog {
    pub fn open<P: AsRef<Path>>(directory: P) -> Result<Self> {
        Self::open_with_options(directory, SecureLogOptions::default())
    }

    pub fn open_with_options<P: AsRef<Path>>(
        directory: P,
        options: SecureLogOptions,
    ) -> Result<Self> {
        let dir = directory.as_ref();
        fs::create_dir_all(dir)?;

        // Acquire a non-blocking exclusive OS file lock on a dedicated `.vmmr.lock` file so
        // concurrent read-write openers fail immediately while `open_read_only()` readers can
        // still read `mmr.dat`, `log.dat`, and `log.idx` cleanly on Windows, Linux, and macOS.
        // We also write JSON `{ "pid": ... }` for cross-implementation stale-lock interop with
        // Node.js/TypeScript and remove the file cleanly on Drop.
        let lock_path = dir.join(WRITER_LOCK_FILE);
        let mut lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(MmrError::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!(
                        "SecureLog directory '{}' is already locked by another writer.",
                        dir.display()
                    ),
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(MmrError::Io(e)),
        }
        let _ = lock_file.set_len(0);
        let _ = lock_file.seek(SeekFrom::Start(0));
        let _ = writeln!(
            lock_file,
            "{{\"pid\":{},\"impl\":\"rust\"}}",
            std::process::id()
        );
        let _ = lock_file.flush();
        let writer_lock = WriterLockGuard {
            file: Some(lock_file),
            path: lock_path,
        };

        let actual_hasher: Arc<dyn MmrHasher> =
            options.hasher.unwrap_or_else(|| Arc::new(Sha256MmrHasher));
        let store = FileMmrStore::open(dir.join("mmr.dat"), actual_hasher.hash_size())?;

        let mut log_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("log.dat"))?;
        let mut idx_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("log.idx"))?;

        let (actual_format, first_frame_offset) =
            init_or_detect_format(&mut log_file, options.frame_format)?;
        let producers_idx_path = dir.join("producers.idx");

        // 3-file power-loss recovery across log.dat, log.idx, mmr.dat (+ producers.idx)
        let mmr_leaf_count = MmrPosition::size_to_leaf_count(store.size())?;
        let mut idx_bytes = idx_file.metadata()?.len();
        let idx_rem = idx_bytes % 8;
        if idx_rem != 0 {
            let aligned = idx_bytes - idx_rem;
            idx_file.set_len(aligned)?;
            idx_file.sync_data()?;
            idx_bytes = aligned;
        }

        let idx_leaf_count = (idx_bytes / 8) as i64;
        let mut consistent_count = mmr_leaf_count.min(idx_leaf_count);
        let mut log_len = log_file.metadata()?.len();
        let header_size = actual_format.header_size() as u64;

        let mut offset_buf = [0u8; 8];
        let mut hdr = vec![0u8; actual_format.header_size()];
        let mut expected_log_end = first_frame_offset;

        while consistent_count > 0 {
            idx_file.seek(SeekFrom::Start(((consistent_count - 1) * 8) as u64))?;
            idx_file.read_exact(&mut offset_buf)?;
            let last_offset = i64::from_be_bytes(offset_buf);
            if last_offset >= first_frame_offset as i64 {
                let offset_u64 = last_offset as u64;
                if let Some(after_hdr) = offset_u64.checked_add(header_size)
                    && after_hdr <= log_len
                {
                    log_file.seek(SeekFrom::Start(offset_u64))?;
                    if log_file.read_exact(&mut hdr).is_ok()
                        && let Ok((_, last_payload_len)) = actual_format.decode_header(&hdr)
                        && last_payload_len >= 0
                        && let Some(frame_end) = after_hdr.checked_add(last_payload_len as u64)
                        && frame_end <= log_len
                    {
                        expected_log_end = frame_end;
                        break;
                    }
                }
            }
            consistent_count -= 1;
        }

        if consistent_count == 0 {
            expected_log_end = first_frame_offset;
        }

        let rolled_back = consistent_count < mmr_leaf_count || consistent_count < idx_leaf_count;

        if consistent_count < mmr_leaf_count {
            let target_mmr_size = MmrPosition::leaf_count_to_size(consistent_count)?;
            store.truncate(target_mmr_size)?;
        }

        let expected_idx_len = (consistent_count as u64) * 8;
        if idx_bytes != expected_idx_len {
            idx_file.set_len(expected_idx_len)?;
            idx_file.sync_data()?;
            idx_bytes = expected_idx_len;
        }

        if log_len > expected_log_end {
            log_file.set_len(expected_log_end)?;
            log_file.sync_data()?;
            log_len = expected_log_end;
        }

        if rolled_back && producers_idx_path.exists() {
            let replay_cleanup =
                ReplayProtectionStore::open(&producers_idx_path, options.max_replay_entries)?;
            replay_cleanup.prune_leaf_indices_at_or_above(consistent_count)?;
        }

        let mmr = MerkleMountainRange::new(Box::new(store), actual_hasher)?;
        let timestamp_source = default_or_custom_timestamp(options.timestamp_source);

        Ok(Self {
            io: Mutex::new(SecureLogIo {
                log_file,
                idx_file,
                log_len,
                idx_len: idx_bytes,
                replay: None,
                pending_replay: VecDeque::new(),
                pending_replay_index: HashMap::new(),
            }),
            mmr,
            timestamp_source,
            frame_format: actual_format,
            first_frame_offset,
            producers_idx_path,
            max_replay_entries: options.max_replay_entries,
            read_only: false,
            _writer_lock: Some(writer_lock),
        })
    }

    /// Opens an existing `SecureLog` directory strictly read-only.
    /// Fails if the directory or required files do not exist; never creates or mutates any files.
    pub fn open_read_only<P: AsRef<Path>>(directory: P, options: SecureLogOptions) -> Result<Self> {
        let dir = directory.as_ref();
        if !dir.is_dir() {
            return Err(MmrError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("SecureLog directory '{}' does not exist.", dir.display()),
            )));
        }

        let actual_hasher: Arc<dyn MmrHasher> =
            options.hasher.unwrap_or_else(|| Arc::new(Sha256MmrHasher));
        let store = FileMmrStore::open_read_only(dir.join("mmr.dat"), actual_hasher.hash_size())?;
        let mut log_file = File::open(dir.join("log.dat"))?;
        let idx_file = File::open(dir.join("log.idx"))?;

        let (actual_format, first_frame_offset) =
            detect_format_read_only(&mut log_file, options.frame_format)?;

        let mmr_leaf_count = MmrPosition::size_to_leaf_count(store.size())?;
        let idx_bytes = idx_file.metadata()?.len();
        if idx_bytes % 8 != 0 {
            return Err(MmrError::InvalidData(format!(
                "log.idx length {idx_bytes} is not a multiple of 8 (run recovery)."
            )));
        }
        let idx_leaf_count = (idx_bytes / 8) as i64;
        if idx_leaf_count != mmr_leaf_count {
            return Err(MmrError::InvalidData(format!(
                "Unrecovered SecureLog: mmr.dat has {mmr_leaf_count} leaves while log.idx has {idx_leaf_count} entries."
            )));
        }

        let log_len = log_file.metadata()?.len();
        let mmr = MerkleMountainRange::new(Box::new(store), actual_hasher)?;
        let timestamp_source = default_or_custom_timestamp(options.timestamp_source);

        Ok(Self {
            io: Mutex::new(SecureLogIo {
                log_file,
                idx_file,
                log_len,
                idx_len: idx_bytes,
                replay: None,
                pending_replay: VecDeque::new(),
                pending_replay_index: HashMap::new(),
            }),
            mmr,
            timestamp_source,
            frame_format: actual_format,
            first_frame_offset,
            producers_idx_path: dir.join("producers.idx"),
            max_replay_entries: options.max_replay_entries,
            read_only: true,
            _writer_lock: None,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn entry_count(&self) -> i64 {
        self.mmr.leaf_count()
    }

    pub fn mmr_size(&self) -> i64 {
        self.mmr.size()
    }

    pub fn hasher(&self) -> Arc<dyn MmrHasher> {
        self.mmr.hasher()
    }

    pub fn frame_format(&self) -> Arc<dyn FrameFormat> {
        Arc::clone(&self.frame_format)
    }

    pub fn log_file_length(&self) -> u64 {
        self.io.lock().unwrap().log_len
    }

    pub fn verify_internal_consistency(&self) -> Result<bool> {
        self.mmr.verify_internal_consistency()
    }

    pub fn append(&self, payload: &[u8], options: Option<&AppendOptions>) -> Result<AppendResult> {
        if self.read_only {
            return Err(MmrError::NotSupported(
                "SecureLog is opened read-only.".into(),
            ));
        }
        let mut io = self.io.lock().unwrap();
        if let Some(existing) = self.try_find_replayed(&mut io, options)? {
            return Ok(existing);
        }
        let r = self.append_no_flush_locked(&mut io, payload)?;
        self.flush_locked(&mut io)?;
        self.record_replay_protection(&mut io, options, r.leaf_index)?;
        Ok(r)
    }

    pub fn append_str(&self, text: &str, options: Option<&AppendOptions>) -> Result<AppendResult> {
        self.append(text.as_bytes(), options)
    }

    pub fn append_no_flush(
        &self,
        payload: &[u8],
        options: Option<&AppendOptions>,
    ) -> Result<AppendResult> {
        if self.read_only {
            return Err(MmrError::NotSupported(
                "SecureLog is opened read-only.".into(),
            ));
        }
        let mut io = self.io.lock().unwrap();
        if let Some(existing) = self.try_find_replayed(&mut io, options)? {
            return Ok(existing);
        }
        let r = self.append_no_flush_locked(&mut io, payload)?;
        track_pending_replay(&mut io, options, r.leaf_index);
        Ok(r)
    }

    pub fn append_batch(
        &self,
        entries: &[(Vec<u8>, Option<AppendOptions>)],
    ) -> Result<Vec<AppendResult>> {
        if self.read_only {
            return Err(MmrError::NotSupported(
                "SecureLog is opened read-only.".into(),
            ));
        }
        let mut io = self.io.lock().unwrap();
        let mut results = Vec::with_capacity(entries.len());
        for (payload, opts) in entries {
            if let Some(existing) = self.try_find_replayed(&mut io, opts.as_ref())? {
                results.push(existing);
                continue;
            }
            let r = self.append_no_flush_locked(&mut io, payload)?;
            track_pending_replay(&mut io, opts.as_ref(), r.leaf_index);
            results.push(r);
        }
        self.flush_locked(&mut io)?;
        Ok(results)
    }

    pub fn flush(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let mut io = self.io.lock().unwrap();
        self.flush_locked(&mut io)
    }

    pub fn read(&self, index: i64) -> Result<LogEntry> {
        let mut io = self.io.lock().unwrap();
        self.read_locked(&mut io, index)
    }

    fn read_locked(&self, io: &mut SecureLogIo, index: i64) -> Result<LogEntry> {
        if index < 0 || index >= self.mmr.leaf_count() {
            return Err(MmrError::OutOfRange(format!(
                "Entry index {index} out of range."
            )));
        }

        let mut offset_buf = [0u8; 8];
        io.idx_file.seek(SeekFrom::Start((index as u64) * 8))?;
        io.idx_file.read_exact(&mut offset_buf)?;
        let offset = i64::from_be_bytes(offset_buf);

        let header_size = self.frame_format.header_size();
        if offset < self.first_frame_offset as i64
            || (offset as u64)
                .checked_add(header_size as u64)
                .is_none_or(|end| end > io.log_len)
        {
            return Err(MmrError::InvalidData(format!(
                "Invalid frame offset {offset} for entry {index} (log length {}).",
                io.log_len
            )));
        }

        let mut header = vec![0u8; header_size];
        io.log_file.seek(SeekFrom::Start(offset as u64))?;
        io.log_file.read_exact(&mut header)?;
        let (timestamp, payload_len) = self.frame_format.decode_header(&header)?;

        let remaining = io.log_len - ((offset as u64) + (header_size as u64));
        if payload_len < 0 || (payload_len as u64) > remaining {
            return Err(MmrError::InvalidData(format!(
                "Invalid frame payload length {payload_len} for entry {index} (remaining {remaining} bytes)."
            )));
        }

        let mut payload = vec![0u8; payload_len as usize];
        if !payload.is_empty() {
            io.log_file.read_exact(&mut payload)?;
        }

        Ok(LogEntry {
            index,
            file_offset: offset,
            timestamp,
            payload,
        })
    }

    pub fn verify_entry(&self, index: i64) -> Result<bool> {
        let mut io = self.io.lock().unwrap();
        let entry = match self.read_locked(&mut io, index) {
            Ok(e) => e,
            Err(MmrError::InvalidData(_)) => return Ok(false),
            Err(MmrError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        let header_size = self.frame_format.header_size();
        let mut frame = vec![0u8; header_size + entry.payload.len()];
        self.frame_format.encode_header(
            &mut frame[..header_size],
            entry.timestamp,
            entry.payload.len() as i32,
        )?;
        frame[header_size..].copy_from_slice(&entry.payload);

        let pos = MmrPosition::leaf_index_to_position(index)?;
        let expected_hash = self.mmr.hasher().hash_leaf(pos, &frame);
        let stored_hash = self.mmr.get_leaf_hash(index)?;
        Ok(fixed_time_eq(&expected_hash, &stored_hash))
    }

    pub fn create_inclusion_proof(&self, index: i64) -> Result<MmrInclusionProof> {
        self.mmr.create_inclusion_proof(index)
    }

    pub fn create_inclusion_proof_at(
        &self,
        index: i64,
        mmr_size: i64,
    ) -> Result<MmrInclusionProof> {
        self.mmr.create_inclusion_proof_at(index, mmr_size)
    }

    pub fn create_consistency_proof(&self, old_size: i64) -> Result<MmrConsistencyProof> {
        self.mmr.create_consistency_proof(old_size)
    }

    pub fn create_consistency_proof_between(
        &self,
        old_size: i64,
        new_size: i64,
    ) -> Result<MmrConsistencyProof> {
        self.mmr
            .create_consistency_proof_between(old_size, new_size)
    }

    pub fn compute_root(&self) -> Result<Vec<u8>> {
        self.mmr.compute_root()
    }

    pub fn compute_root_at(&self, mmr_size: i64) -> Result<Vec<u8>> {
        self.mmr.compute_root_at(mmr_size)
    }

    pub fn current_snapshot(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            mmr_size: self.mmr.size(),
            leaf_count: self.mmr.leaf_count(),
            root: self.mmr.compute_root()?,
        })
    }

    fn try_find_replayed(
        &self,
        io: &mut SecureLogIo,
        options: Option<&AppendOptions>,
    ) -> Result<Option<AppendResult>> {
        let Some(opts) = options else {
            return Ok(None);
        };
        let Some(pid) = opts.producer_id.as_deref() else {
            return Ok(None);
        };

        let existing_idx = if let Some(&idx) = io
            .pending_replay_index
            .get(&(pid.to_string(), opts.producer_sequence))
        {
            idx
        } else {
            if io.replay.is_none() && self.producers_idx_path.exists() {
                io.replay = Some(ReplayProtectionStore::open(
                    &self.producers_idx_path,
                    self.max_replay_entries,
                )?);
            }
            let Some(ref store) = io.replay else {
                return Ok(None);
            };
            match store.try_get(pid, opts.producer_sequence) {
                Some(idx) => idx,
                None => return Ok(None),
            }
        };

        let pos = MmrPosition::leaf_index_to_position(existing_idx)?;
        let leaf_hash = self.mmr.get_leaf_hash(existing_idx)?;
        Ok(Some(AppendResult {
            leaf_index: existing_idx,
            leaf_position: pos,
            leaf_hash,
            new_size: self.mmr.size(),
            root: self.mmr.compute_root()?,
        }))
    }

    fn record_replay_protection(
        &self,
        io: &mut SecureLogIo,
        options: Option<&AppendOptions>,
        leaf_index: i64,
    ) -> Result<()> {
        let Some(opts) = options else {
            return Ok(());
        };
        let Some(pid) = opts.producer_id.as_deref() else {
            return Ok(());
        };
        if io.replay.is_none() {
            io.replay = Some(ReplayProtectionStore::open(
                &self.producers_idx_path,
                self.max_replay_entries,
            )?);
        }
        io.replay
            .as_ref()
            .unwrap()
            .add(pid, opts.producer_sequence, leaf_index)
    }

    fn append_no_flush_locked(&self, io: &mut SecureLogIo, payload: &[u8]) -> Result<AppendResult> {
        if payload.len() > i32::MAX as usize {
            return Err(MmrError::InvalidArgument("payload too large.".into()));
        }

        let timestamp = (self.timestamp_source)();
        let header_size = self.frame_format.header_size();
        let mut frame = vec![0u8; header_size + payload.len()];
        self.frame_format.encode_header(
            &mut frame[..header_size],
            timestamp,
            payload.len() as i32,
        )?;
        frame[header_size..].copy_from_slice(payload);

        let entry_offset = io.log_len;
        io.log_file.seek(SeekFrom::Start(entry_offset))?;
        io.log_file.write_all(&frame)?;
        io.log_len += frame.len() as u64;

        let mmr_res = self.mmr.append(&frame)?;

        io.idx_file.seek(SeekFrom::Start(io.idx_len))?;
        io.idx_file
            .write_all(&(entry_offset as i64).to_be_bytes())?;
        io.idx_len += 8;

        Ok(mmr_res)
    }

    fn flush_locked(&self, io: &mut SecureLogIo) -> Result<()> {
        io.log_file.sync_data()?;
        io.idx_file.sync_data()?;
        self.mmr.flush()?;

        while let Some((opts, leaf_index)) = io.pending_replay.pop_front() {
            if let Some(ref o) = opts
                && let Some(ref pid) = o.producer_id
            {
                if io.replay.is_none() {
                    io.replay = Some(ReplayProtectionStore::open(
                        &self.producers_idx_path,
                        self.max_replay_entries,
                    )?);
                }
                io.replay
                    .as_ref()
                    .unwrap()
                    .add(pid, o.producer_sequence, leaf_index)?;
            }
        }
        io.pending_replay_index.clear();
        Ok(())
    }
}

fn default_or_custom_timestamp(src: Option<TimestampSource>) -> TimestampSource {
    src.unwrap_or_else(|| {
        Arc::new(|| {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            ms * 1000
        })
    })
}

fn track_pending_replay(io: &mut SecureLogIo, options: Option<&AppendOptions>, leaf_index: i64) {
    io.pending_replay.push_back((options.cloned(), leaf_index));
    if let Some(o) = options
        && let Some(ref pid) = o.producer_id
    {
        io.pending_replay_index
            .entry((pid.clone(), o.producer_sequence))
            .or_insert(leaf_index);
    }
}

fn init_or_detect_format(
    log_file: &mut File,
    requested: Option<Arc<dyn FrameFormat>>,
) -> Result<(Arc<dyn FrameFormat>, u64)> {
    let len = log_file.metadata()?.len();
    if len == 0 {
        return write_preamble(log_file, requested);
    }

    let mut peek = [0u8; 16];
    let to_read = (len as usize).min(16);
    log_file.seek(SeekFrom::Start(0))?;
    log_file.read_exact(&mut peek[..to_read])?;

    if len >= PREAMBLE_SIZE && &peek[..8] == LOG_MAGIC {
        let format_id = peek[8];
        let file_fmt = frame_format_by_id(format_id)?;
        if let Some(req) = requested
            && req.format_id() != format_id
        {
            return Err(MmrError::InvalidArgument(format!(
                "Requested frame format {} (id {}) does not match file's format id {format_id}.",
                req.name(),
                req.format_id()
            )));
        }
        return Ok((file_fmt, PREAMBLE_SIZE));
    }

    // Handle truncated VHRLOG01 preamble or truncated < 8B file safely without corrupting offsets
    if len < PREAMBLE_SIZE {
        let prefix_len = to_read.min(8);
        if peek[..prefix_len] == LOG_MAGIC[..prefix_len] || len < 8 {
            log_file.set_len(0)?;
            return write_preamble(log_file, requested);
        }
    }

    if let Some(req) = requested
        && req.format_id() != DefaultFrameFormat::ID
    {
        return Err(MmrError::InvalidArgument(
            "Legacy log.dat without preamble detected; only DefaultFrameFormat is supported here."
                .into(),
        ));
    }
    Ok((DefaultFrameFormat::instance(), 0))
}

fn write_preamble(
    log_file: &mut File,
    requested: Option<Arc<dyn FrameFormat>>,
) -> Result<(Arc<dyn FrameFormat>, u64)> {
    let fmt = requested.unwrap_or_else(DefaultFrameFormat::instance);
    let mut preamble = [0u8; 16];
    preamble[..8].copy_from_slice(LOG_MAGIC);
    preamble[8] = fmt.format_id();
    log_file.seek(SeekFrom::Start(0))?;
    log_file.write_all(&preamble)?;
    log_file.sync_data()?;
    Ok((fmt, PREAMBLE_SIZE))
}

fn detect_format_read_only(
    log_file: &mut File,
    requested: Option<Arc<dyn FrameFormat>>,
) -> Result<(Arc<dyn FrameFormat>, u64)> {
    let len = log_file.metadata()?.len();
    if len == 0 {
        let fmt = requested.unwrap_or_else(DefaultFrameFormat::instance);
        return Ok((fmt, 0));
    }

    let mut peek = [0u8; 16];
    let to_read = (len as usize).min(16);
    log_file.seek(SeekFrom::Start(0))?;
    log_file.read_exact(&mut peek[..to_read])?;

    if len >= PREAMBLE_SIZE && &peek[..8] == LOG_MAGIC {
        let format_id = peek[8];
        let file_fmt = frame_format_by_id(format_id)?;
        if let Some(req) = requested
            && req.format_id() != format_id
        {
            return Err(MmrError::InvalidArgument(format!(
                "Requested frame format {} (id {}) does not match file's format id {format_id}.",
                req.name(),
                req.format_id()
            )));
        }
        return Ok((file_fmt, PREAMBLE_SIZE));
    }

    if len < PREAMBLE_SIZE {
        let prefix_len = to_read.min(8);
        if peek[..prefix_len] == LOG_MAGIC[..prefix_len] || len < 8 {
            return Err(MmrError::InvalidData(
                "Truncated log.dat preamble (run recovery).".into(),
            ));
        }
    }

    if let Some(req) = requested
        && req.format_id() != DefaultFrameFormat::ID
    {
        return Err(MmrError::InvalidArgument(
            "Legacy log.dat without preamble detected; only DefaultFrameFormat is supported here."
                .into(),
        ));
    }
    Ok((DefaultFrameFormat::instance(), 0))
}
