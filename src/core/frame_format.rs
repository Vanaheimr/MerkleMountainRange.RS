use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use crate::error::{MmrError, Result};

/// Frame format for SecureLog entries.
pub trait FrameFormat: Send + Sync {
    /// 1-byte format ID written into the `log.dat` preamble.
    fn format_id(&self) -> u8;

    /// Human-readable format name.
    fn name(&self) -> &str;

    /// Header size in bytes (total frame size = header_size + payload_len).
    fn header_size(&self) -> usize;

    /// Writes the header into `dest` (`dest.len() >= header_size()`).
    fn encode_header(&self, dest: &mut [u8], timestamp: i64, payload_len: i32) -> Result<()>;

    /// Reads `(timestamp, payload_len)` from `src`.
    fn decode_header(&self, src: &[u8]) -> Result<(i64, i32)>;
}

/// Default format: 12-byte header `[ts:8 BE][len:4 BE]`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultFrameFormat;

impl DefaultFrameFormat {
    pub const ID: u8 = 0;

    pub fn instance() -> Arc<dyn FrameFormat> {
        static INST: OnceLock<Arc<dyn FrameFormat>> = OnceLock::new();
        Arc::clone(INST.get_or_init(|| Arc::new(DefaultFrameFormat)))
    }
}

impl FrameFormat for DefaultFrameFormat {
    fn format_id(&self) -> u8 {
        Self::ID
    }

    fn name(&self) -> &str {
        "default"
    }

    fn header_size(&self) -> usize {
        12
    }

    fn encode_header(&self, dest: &mut [u8], timestamp: i64, payload_len: i32) -> Result<()> {
        if dest.len() < 12 {
            return Err(MmrError::InvalidArgument("dest too small".into()));
        }
        dest[..8].copy_from_slice(&timestamp.to_be_bytes());
        dest[8..12].copy_from_slice(&payload_len.to_be_bytes());
        Ok(())
    }

    fn decode_header(&self, src: &[u8]) -> Result<(i64, i32)> {
        if src.len() < 12 {
            return Err(MmrError::InvalidArgument("src too small".into()));
        }
        let ts = i64::from_be_bytes(src[..8].try_into().unwrap());
        let len = i32::from_be_bytes(src[8..12].try_into().unwrap());
        Ok((ts, len))
    }
}

fn registry() -> &'static RwLock<HashMap<u8, Arc<dyn FrameFormat>>> {
    static REG: OnceLock<RwLock<HashMap<u8, Arc<dyn FrameFormat>>>> = OnceLock::new();
    REG.get_or_init(|| {
        let mut map = HashMap::new();
        map.insert(DefaultFrameFormat::ID, DefaultFrameFormat::instance());
        RwLock::new(map)
    })
}

/// Registers a custom `FrameFormat` under its `format_id`.
/// ID 0 (`DefaultFrameFormat`) is reserved and cannot be overwritten.
pub fn register_frame_format(format: Arc<dyn FrameFormat>) -> Result<()> {
    let id = format.format_id();
    if id == DefaultFrameFormat::ID && !Arc::ptr_eq(&format, &DefaultFrameFormat::instance()) {
        return Err(MmrError::InvalidArgument(
            "Frame format id 0 is reserved for DefaultFrameFormat.".into(),
        ));
    }
    if format.header_size() == 0 {
        return Err(MmrError::OutOfRange("header_size must be positive.".into()));
    }
    registry().write().unwrap().insert(id, format);
    Ok(())
}

pub fn try_get_frame_format(id: u8) -> Option<Arc<dyn FrameFormat>> {
    registry().read().unwrap().get(&id).cloned()
}

pub fn frame_format_by_id(id: u8) -> Result<Arc<dyn FrameFormat>> {
    try_get_frame_format(id)
        .ok_or_else(|| MmrError::NotSupported(format!("Unknown frame format id {id}")))
}

pub fn registered_frame_formats() -> Vec<Arc<dyn FrameFormat>> {
    registry().read().unwrap().values().cloned().collect()
}
