use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{MmrError, Result};

const MAX_PRODUCER_ID_LEN: usize = 1024;

struct ReplayState {
    file: Option<File>,
    map: HashMap<(String, i64), i64>,
    eviction_order: VecDeque<(String, i64)>,
}

/// Sidecar store for replay protection mapping `(producer_id, producer_seq) -> leaf_index`.
///
/// File layout: `[producerIdLen:2 BE][producerId UTF-8][producerSeq:8 BE][leafIndex:8 BE]`.
pub struct ReplayProtectionStore {
    path: PathBuf,
    max_entries: usize,
    state: Mutex<ReplayState>,
}

impl ReplayProtectionStore {
    pub fn open<P: AsRef<Path>>(path: P, max_entries: usize) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path_buf)?;

        let mut st = ReplayState {
            file: Some(file),
            map: HashMap::new(),
            eviction_order: VecDeque::new(),
        };
        Self::replay(&mut st, max_entries)?;

        Ok(Self {
            path: path_buf,
            max_entries,
            state: Mutex::new(st),
        })
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn count(&self) -> usize {
        self.state.lock().unwrap().map.len()
    }

    pub fn try_get(&self, producer_id: &str, producer_seq: i64) -> Option<i64> {
        self.state
            .lock()
            .unwrap()
            .map
            .get(&(producer_id.to_string(), producer_seq))
            .copied()
    }

    pub fn add(&self, producer_id: &str, producer_seq: i64, leaf_index: i64) -> Result<()> {
        let id_bytes = producer_id.as_bytes();
        if id_bytes.is_empty() || id_bytes.len() > MAX_PRODUCER_ID_LEN {
            return Err(MmrError::InvalidArgument(format!(
                "producer_id length must be in 1..={MAX_PRODUCER_ID_LEN}, got {}.",
                id_bytes.len()
            )));
        }

        let mut st = self.state.lock().unwrap();
        let key = (producer_id.to_string(), producer_seq);
        if st.map.contains_key(&key) {
            return Ok(());
        }

        let record = encode_record(id_bytes, producer_seq, leaf_index);
        let file = st
            .file
            .as_mut()
            .ok_or_else(|| MmrError::InvalidData("Replay store file handle unavailable.".into()))?;
        file.seek(SeekFrom::End(0))?;
        file.write_all(&record)?;
        file.sync_data()?;

        insert_in_memory(&mut st, self.max_entries, key, leaf_index);
        Ok(())
    }

    /// Removes all entries with `leaf_index >= valid_leaf_count` and compacts atomically on disk.
    pub fn prune_leaf_indices_at_or_above(&self, valid_leaf_count: i64) -> Result<usize> {
        if valid_leaf_count < 0 {
            return Err(MmrError::OutOfRange("valid_leaf_count must be >= 0".into()));
        }

        let mut st = self.state.lock().unwrap();
        let mut removed = 0usize;
        let mut kept: Vec<((String, i64), i64)> = Vec::with_capacity(st.map.len());

        if self.max_entries > 0 {
            while let Some(key) = st.eviction_order.pop_front() {
                if let Some(&leaf_idx) = st.map.get(&key) {
                    if leaf_idx >= valid_leaf_count {
                        st.map.remove(&key);
                        removed += 1;
                    } else {
                        kept.push((key, leaf_idx));
                    }
                }
            }
            for (k, _) in &kept {
                st.eviction_order.push_back(k.clone());
            }
        } else {
            for (k, &v) in &st.map {
                if v >= valid_leaf_count {
                    removed += 1;
                } else {
                    kept.push((k.clone(), v));
                }
            }
            if removed > 0 {
                st.map.clear();
                for (k, v) in &kept {
                    st.map.insert(k.clone(), *v);
                }
            }
        }

        if removed > 0 {
            rewrite_file_atomic(&self.path, &mut st, &kept)?;
        }

        Ok(removed)
    }

    pub fn compact(&self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let mut entries: Vec<((String, i64), i64)> = Vec::with_capacity(st.map.len());
        if self.max_entries > 0 {
            for key in &st.eviction_order {
                if let Some(&leaf_idx) = st.map.get(key) {
                    entries.push((key.clone(), leaf_idx));
                }
            }
        } else {
            for (k, &v) in &st.map {
                entries.push((k.clone(), v));
            }
        }
        rewrite_file_atomic(&self.path, &mut st, &entries)
    }

    fn replay(st: &mut ReplayState, max_entries: usize) -> Result<()> {
        let file = st
            .file
            .as_mut()
            .ok_or_else(|| MmrError::InvalidData("Replay store file handle unavailable.".into()))?;
        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut pos = 0u64;
        let mut len_buf = [0u8; 2];
        let mut num_buf = [0u8; 8];
        let mut records = Vec::new();

        while pos < file_len {
            let record_start = pos;
            if !read_exact_or_false(file, &mut len_buf)? {
                truncate_tail(file, record_start)?;
                break;
            }
            pos += 2;
            let id_len = u16::from_be_bytes(len_buf) as usize;
            if id_len == 0 || id_len > MAX_PRODUCER_ID_LEN {
                truncate_tail(file, record_start)?;
                break;
            }

            let mut id_bytes = vec![0u8; id_len];
            if !read_exact_or_false(file, &mut id_bytes)? {
                truncate_tail(file, record_start)?;
                break;
            }
            pos += id_len as u64;

            if !read_exact_or_false(file, &mut num_buf)? {
                truncate_tail(file, record_start)?;
                break;
            }
            pos += 8;
            let producer_seq = i64::from_be_bytes(num_buf);

            if !read_exact_or_false(file, &mut num_buf)? {
                truncate_tail(file, record_start)?;
                break;
            }
            pos += 8;
            let leaf_index = i64::from_be_bytes(num_buf);

            let producer_id = String::from_utf8_lossy(&id_bytes).into_owned();
            records.push(((producer_id, producer_seq), leaf_index));
        }

        for (key, leaf_index) in records {
            insert_in_memory(st, max_entries, key, leaf_index);
        }

        Ok(())
    }
}

fn insert_in_memory(st: &mut ReplayState, max_entries: usize, key: (String, i64), leaf_index: i64) {
    if st.map.contains_key(&key) {
        return;
    }
    st.map.insert(key.clone(), leaf_index);
    if max_entries > 0 {
        st.eviction_order.push_back(key);
        while st.map.len() > max_entries {
            if let Some(oldest) = st.eviction_order.pop_front() {
                st.map.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

fn encode_record(id_bytes: &[u8], producer_seq: i64, leaf_index: i64) -> Vec<u8> {
    let mut rec = Vec::with_capacity(2 + id_bytes.len() + 16);
    rec.extend_from_slice(&(id_bytes.len() as u16).to_be_bytes());
    rec.extend_from_slice(id_bytes);
    rec.extend_from_slice(&producer_seq.to_be_bytes());
    rec.extend_from_slice(&leaf_index.to_be_bytes());
    rec
}

fn temp_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

/// Atomically rewrites `target` via temp file + `sync_data()` + rename.
/// Drops the open handle to `target` before renaming so Windows `MoveFileExW` succeeds.
fn rewrite_file_atomic(
    target: &Path,
    st: &mut ReplayState,
    entries: &[((String, i64), i64)],
) -> Result<()> {
    let tmp_path = temp_path_for(target);
    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        for ((pid, seq), leaf_idx) in entries {
            tmp_file.write_all(&encode_record(pid.as_bytes(), *seq, *leaf_idx))?;
        }
        tmp_file.sync_data()?;
    }

    // Release our handle before replacing `target` (required on Windows).
    st.file.take();
    let rename_res = fs::rename(&tmp_path, target);
    if let Err(err) = rename_res {
        let _ = fs::remove_file(&tmp_path);
        // Best-effort restore of the original file handle so the store stays usable.
        if let Ok(reopened) = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(target)
        {
            st.file = Some(reopened);
        }
        return Err(MmrError::Io(err));
    }

    let reopened = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(target)?;
    st.file = Some(reopened);
    Ok(())
}

fn read_exact_or_false(file: &mut File, buf: &mut [u8]) -> Result<bool> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            return Ok(false);
        }
        total += n;
    }
    Ok(true)
}

fn truncate_tail(file: &mut File, valid_end: u64) -> Result<()> {
    file.set_len(valid_end)?;
    file.seek(SeekFrom::Start(valid_end))?;
    file.sync_data()?;
    Ok(())
}
