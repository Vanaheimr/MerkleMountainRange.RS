use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::core::position::MmrPosition;
use crate::error::{MmrError, Result};

/// Append-only storage for MMR node hashes, indexed by 1-based position.
pub trait MmrStore: Send + Sync {
    fn hash_size(&self) -> usize;
    fn size(&self) -> i64;
    fn append(&self, hash: &[u8]) -> Result<()>;
    fn get(&self, position: i64) -> Result<Vec<u8>>;
    fn get_into(&self, position: i64, destination: &mut [u8]) -> Result<()>;
    fn flush(&self) -> Result<()>;
    fn truncate(&self, new_size: i64) -> Result<()>;
}

/// In-memory store for tests and embedded scenarios.
pub struct InMemoryMmrStore {
    hash_size: usize,
    hashes: Mutex<Vec<Vec<u8>>>,
}

impl InMemoryMmrStore {
    pub fn new(hash_size: usize) -> Result<Self> {
        if hash_size == 0 {
            return Err(MmrError::OutOfRange("hash_size must be positive".into()));
        }
        Ok(Self {
            hash_size,
            hashes: Mutex::new(Vec::new()),
        })
    }
}

impl MmrStore for InMemoryMmrStore {
    fn hash_size(&self) -> usize {
        self.hash_size
    }

    fn size(&self) -> i64 {
        self.hashes.lock().unwrap().len() as i64
    }

    fn append(&self, hash: &[u8]) -> Result<()> {
        if hash.len() != self.hash_size {
            return Err(MmrError::InvalidArgument(format!(
                "Expected {} bytes, got {}.",
                self.hash_size,
                hash.len()
            )));
        }
        self.hashes.lock().unwrap().push(hash.to_vec());
        Ok(())
    }

    fn get(&self, position: i64) -> Result<Vec<u8>> {
        let guard = self.hashes.lock().unwrap();
        if position < 1 || position > guard.len() as i64 {
            return Err(MmrError::OutOfRange(format!(
                "Position {position} not in range [1..{}].",
                guard.len()
            )));
        }
        Ok(guard[(position - 1) as usize].clone())
    }

    fn get_into(&self, position: i64, destination: &mut [u8]) -> Result<()> {
        if destination.len() < self.hash_size {
            return Err(MmrError::InvalidArgument("Destination too small.".into()));
        }
        let guard = self.hashes.lock().unwrap();
        if position < 1 || position > guard.len() as i64 {
            return Err(MmrError::OutOfRange(format!(
                "Position {position} not in range [1..{}].",
                guard.len()
            )));
        }
        destination[..self.hash_size].copy_from_slice(&guard[(position - 1) as usize]);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }

    fn truncate(&self, new_size: i64) -> Result<()> {
        let mut guard = self.hashes.lock().unwrap();
        if new_size < 0 || new_size > guard.len() as i64 {
            return Err(MmrError::OutOfRange(format!(
                "Invalid truncate size {new_size}."
            )));
        }
        guard.truncate(new_size as usize);
        Ok(())
    }
}

const MMR_HEADER_SIZE: u64 = 16;
const MMR_MAGIC: &[u8; 8] = b"VHRMMR01";
const MMR_VERSION: i32 = 1;

struct FileState {
    file: File,
    size: i64,
}

/// Persistent, append-only file-backed store.
/// Layout: `[magic 8B "VHRMMR01"][version 4B BE][hashSize 4B BE]` followed by flat hashes.
/// Truncated trailing hashes or incomplete peak rollups are truncated on open in read-write mode.
pub struct FileMmrStore {
    hash_size: usize,
    path: PathBuf,
    read_only: bool,
    state: Mutex<FileState>,
}

impl FileMmrStore {
    pub fn open<P: AsRef<Path>>(path: P, hash_size: usize) -> Result<Self> {
        if hash_size == 0 {
            return Err(MmrError::OutOfRange("Hash size must be positive.".into()));
        }
        let path_buf = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path_buf)?;

        let file_len = file.metadata()?.len();
        if file_len == 0 {
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(MMR_MAGIC);
            header[8..12].copy_from_slice(&MMR_VERSION.to_be_bytes());
            header[12..16].copy_from_slice(&(hash_size as i32).to_be_bytes());
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&header)?;
            file.sync_data()?;
            return Ok(Self {
                hash_size,
                path: path_buf,
                read_only: false,
                state: Mutex::new(FileState { file, size: 0 }),
            });
        }

        let (mut count, extra, valid_count) =
            validate_existing_header(&mut file, &path_buf, file_len, hash_size)?;

        if extra != 0 || valid_count != count {
            let hs = hash_size as u64;
            file.set_len(MMR_HEADER_SIZE + (valid_count as u64) * hs)?;
            file.sync_data()?;
            count = valid_count;
        }

        Ok(Self {
            hash_size,
            path: path_buf,
            read_only: false,
            state: Mutex::new(FileState { file, size: count }),
        })
    }

    /// Opens an existing `mmr.dat` strictly read-only. Never creates or truncates the file.
    pub fn open_read_only<P: AsRef<Path>>(path: P, expected_hash_size: usize) -> Result<Self> {
        if expected_hash_size == 0 {
            return Err(MmrError::OutOfRange("Hash size must be positive.".into()));
        }
        let path_buf = path.as_ref().to_path_buf();
        let mut file = File::open(&path_buf)?;
        let file_len = file.metadata()?.len();

        let (count, extra, valid_count) =
            validate_existing_header(&mut file, &path_buf, file_len, expected_hash_size)?;

        if extra != 0 || valid_count != count {
            return Err(MmrError::InvalidData(format!(
                "MMR file '{}' has unrecovered trailing data ({extra} extra bytes, size {count} vs valid {valid_count}).",
                path_buf.display()
            )));
        }

        Ok(Self {
            hash_size: expected_hash_size,
            path: path_buf,
            read_only: true,
            state: Mutex::new(FileState { file, size: count }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}

fn validate_existing_header(
    file: &mut File,
    path: &Path,
    file_len: u64,
    expected_hash_size: usize,
) -> Result<(i64, u64, i64)> {
    if file_len < MMR_HEADER_SIZE {
        return Err(MmrError::InvalidData(format!(
            "File '{}' too small for MMR header.",
            path.display()
        )));
    }

    let mut header_buf = [0u8; 16];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header_buf)?;
    if &header_buf[..8] != MMR_MAGIC {
        return Err(MmrError::InvalidData(format!(
            "File '{}' has bad magic.",
            path.display()
        )));
    }

    let version = i32::from_be_bytes(header_buf[8..12].try_into().unwrap());
    let stored_hash_size = i32::from_be_bytes(header_buf[12..16].try_into().unwrap());
    if version != MMR_VERSION {
        return Err(MmrError::InvalidData(format!(
            "Unsupported MMR file version {version}."
        )));
    }
    if stored_hash_size != expected_hash_size as i32 {
        return Err(MmrError::InvalidData(format!(
            "Hash size mismatch: stored {stored_hash_size}, requested {expected_hash_size}."
        )));
    }

    let body_len = file_len - MMR_HEADER_SIZE;
    let hs = expected_hash_size as u64;
    let count = (body_len / hs) as i64;
    let extra = body_len % hs;
    let valid_count = MmrPosition::largest_valid_size_at_or_below(count)?;
    Ok((count, extra, valid_count))
}

impl MmrStore for FileMmrStore {
    fn hash_size(&self) -> usize {
        self.hash_size
    }

    fn size(&self) -> i64 {
        self.state.lock().unwrap().size
    }

    fn append(&self, hash: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(MmrError::NotSupported(
                "FileMmrStore is opened read-only.".into(),
            ));
        }
        if hash.len() != self.hash_size {
            return Err(MmrError::InvalidArgument(format!(
                "Expected {} bytes, got {}.",
                self.hash_size,
                hash.len()
            )));
        }
        let mut st = self.state.lock().unwrap();
        let offset = MMR_HEADER_SIZE + (st.size as u64) * (self.hash_size as u64);
        st.file.seek(SeekFrom::Start(offset))?;
        st.file.write_all(hash)?;
        st.size += 1;
        Ok(())
    }

    fn get(&self, position: i64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.hash_size];
        self.get_into(position, &mut buf)?;
        Ok(buf)
    }

    fn get_into(&self, position: i64, destination: &mut [u8]) -> Result<()> {
        if destination.len() < self.hash_size {
            return Err(MmrError::InvalidArgument("Destination too small.".into()));
        }
        let mut st = self.state.lock().unwrap();
        if position < 1 || position > st.size {
            return Err(MmrError::OutOfRange(format!(
                "Position {position} not in range [1..{}].",
                st.size
            )));
        }
        let offset = MMR_HEADER_SIZE + ((position - 1) as u64) * (self.hash_size as u64);
        st.file.seek(SeekFrom::Start(offset))?;
        st.file.read_exact(&mut destination[..self.hash_size])?;
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let st = self.state.lock().unwrap();
        st.file.sync_data()?;
        Ok(())
    }

    fn truncate(&self, new_size: i64) -> Result<()> {
        if self.read_only {
            return Err(MmrError::NotSupported(
                "FileMmrStore is opened read-only.".into(),
            ));
        }
        if new_size < 0 || !MmrPosition::is_valid_size(new_size) {
            return Err(MmrError::OutOfRange(format!(
                "Truncate target {new_size} must be a non-negative valid MMR size."
            )));
        }
        let mut st = self.state.lock().unwrap();
        if new_size > st.size {
            return Err(MmrError::OutOfRange(format!(
                "Cannot truncate from {} to larger size {new_size}.",
                st.size
            )));
        }
        if new_size == st.size {
            return Ok(());
        }
        let target_len = MMR_HEADER_SIZE + (new_size as u64) * (self.hash_size as u64);
        st.file.set_len(target_len)?;
        st.file.sync_data()?;
        st.size = new_size;
        Ok(())
    }
}

impl Drop for FileMmrStore {
    fn drop(&mut self) {
        if !self.read_only
            && let Ok(st) = self.state.get_mut()
        {
            let _ = st.file.sync_data();
        }
    }
}
