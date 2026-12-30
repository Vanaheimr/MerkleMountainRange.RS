use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use crate::error::{MmrError, Result};

const MAGIC_V1: &[u8; 8] = b"VHRSNAP1";
const MAGIC_V2: &[u8; 8] = b"VHRSNAP2";

/// Canonical, signable snapshot of an MMR state.
///
/// Always writes V2 (`VHRSNAP2`) with attributes sorted in UTF-16 ordinal order
/// (matching .NET `StringComparer.Ordinal`). Accepts both V1 (`VHRSNAP1`) and V2 on read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub mmr_size: i64,
    pub leaf_count: i64,
    pub hash_algorithm_id: i32,
    pub root: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub nonce: Vec<u8>,
    pub signer_id: String,
    pub attributes: Option<BTreeMap<String, String>>,
}

impl SnapshotRecord {
    pub const HASH_ALG_SHA256: i32 = 1;
    pub const HASH_ALG_SHA384: i32 = 2;
    pub const HASH_ALG_SHA512: i32 = 3;

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let signer_id_bytes = self.signer_id.as_bytes();
        let attr_block = match &self.attributes {
            Some(attrs) => encode_attributes(attrs)?,
            None => Vec::new(),
        };

        let len = MAGIC_V2.len()
            + 8
            + 8
            + 4
            + 4
            + self.root.len()
            + 8
            + 4
            + self.nonce.len()
            + 4
            + signer_id_bytes.len()
            + 4
            + attr_block.len();

        let mut buf = Vec::with_capacity(len);
        buf.extend_from_slice(MAGIC_V2);
        buf.extend_from_slice(&self.mmr_size.to_be_bytes());
        buf.extend_from_slice(&self.leaf_count.to_be_bytes());
        buf.extend_from_slice(&self.hash_algorithm_id.to_be_bytes());
        buf.extend_from_slice(&(self.root.len() as i32).to_be_bytes());
        buf.extend_from_slice(&self.root);

        buf.extend_from_slice(&self.created_at.timestamp_millis().to_be_bytes());
        buf.extend_from_slice(&(self.nonce.len() as i32).to_be_bytes());
        buf.extend_from_slice(&self.nonce);

        buf.extend_from_slice(&(signer_id_bytes.len() as i32).to_be_bytes());
        buf.extend_from_slice(signer_id_bytes);

        buf.extend_from_slice(&(attr_block.len() as i32).to_be_bytes());
        buf.extend_from_slice(&attr_block);

        Ok(buf)
    }

    pub fn parse_canonical(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(MmrError::InvalidData("Snapshot too short.".into()));
        }
        if &bytes[..8] == MAGIC_V2 {
            return parse_v2(&bytes[8..]);
        }
        if &bytes[..8] == MAGIC_V1 {
            return parse_v1(&bytes[8..]);
        }
        Err(MmrError::InvalidData("Bad snapshot magic.".into()))
    }
}

fn parse_v2(s: &[u8]) -> Result<SnapshotRecord> {
    let (mut common, rest) = parse_common_prefix(s)?;
    if rest.len() < 4 {
        return Err(MmrError::InvalidData("V2 missing attrs len.".into()));
    }
    let attr_len = i32::from_be_bytes(rest[..4].try_into().unwrap());
    let after_len = &rest[4..];
    if attr_len < 0 || attr_len as usize > after_len.len() {
        return Err(MmrError::InvalidData("Bad attribute length.".into()));
    }
    if attr_len as usize != after_len.len() {
        return Err(MmrError::InvalidData(
            "Unexpected trailing bytes after V2 attributes.".into(),
        ));
    }
    let attrs = decode_attributes(&after_len[..attr_len as usize])?;
    common.attributes = Some(attrs);
    Ok(common)
}

fn parse_v1(s: &[u8]) -> Result<SnapshotRecord> {
    let (common, rest) = parse_common_prefix(s)?;
    if !rest.is_empty() {
        return Err(MmrError::InvalidData(
            "Unexpected trailing bytes in V1 snapshot.".into(),
        ));
    }
    Ok(common)
}

fn parse_common_prefix(s: &[u8]) -> Result<(SnapshotRecord, &[u8])> {
    if s.len() < 24 {
        return Err(MmrError::InvalidData(
            "Snapshot truncated before root header.".into(),
        ));
    }
    let mmr_size = i64::from_be_bytes(s[0..8].try_into().unwrap());
    let leaf_count = i64::from_be_bytes(s[8..16].try_into().unwrap());
    let hash_algorithm_id = i32::from_be_bytes(s[16..20].try_into().unwrap());
    let root_len = i32::from_be_bytes(s[20..24].try_into().unwrap());
    let mut s = &s[24..];

    if !(0..=256).contains(&root_len) || root_len as usize > s.len() {
        return Err(MmrError::InvalidData("Bad root length.".into()));
    }
    let root = s[..root_len as usize].to_vec();
    s = &s[root_len as usize..];

    if s.len() < 12 {
        return Err(MmrError::InvalidData(
            "Snapshot truncated before timestamp/nonce header.".into(),
        ));
    }
    let created_ms = i64::from_be_bytes(s[0..8].try_into().unwrap());
    let nonce_len = i32::from_be_bytes(s[8..12].try_into().unwrap());
    s = &s[12..];

    if !(0..=256).contains(&nonce_len) || nonce_len as usize > s.len() {
        return Err(MmrError::InvalidData("Bad nonce length.".into()));
    }
    let nonce = s[..nonce_len as usize].to_vec();
    s = &s[nonce_len as usize..];

    if s.len() < 4 {
        return Err(MmrError::InvalidData(
            "Snapshot truncated before signerId length.".into(),
        ));
    }
    let signer_id_len = i32::from_be_bytes(s[0..4].try_into().unwrap());
    s = &s[4..];
    if !(0..=1024).contains(&signer_id_len) || signer_id_len as usize > s.len() {
        return Err(MmrError::InvalidData("Bad signerId length.".into()));
    }
    let signer_id = std::str::from_utf8(&s[..signer_id_len as usize])
        .map_err(|_| MmrError::InvalidData("Invalid UTF-8 signerId.".into()))?
        .to_string();
    let rest = &s[signer_id_len as usize..];

    let created_at = DateTime::<Utc>::from_timestamp_millis(created_ms).ok_or_else(|| {
        MmrError::InvalidData(format!("Invalid CreatedAt timestamp {created_ms}."))
    })?;

    Ok((
        SnapshotRecord {
            mmr_size,
            leaf_count,
            hash_algorithm_id,
            root,
            created_at,
            nonce,
            signer_id,
            attributes: None,
        },
        rest,
    ))
}

fn encode_attributes(attrs: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    if attrs.is_empty() {
        return Ok(Vec::new());
    }
    if attrs.len() > u16::MAX as usize {
        return Err(MmrError::InvalidArgument("too many attributes".into()));
    }

    // Sort by UTF-16 code units to match C# StringComparer.Ordinal identically
    let mut pairs: Vec<(&String, &String)> = attrs.iter().collect();
    pairs.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

    let mut total = 2usize;
    for (k, v) in &pairs {
        total += 2 + k.len() + 4 + v.len();
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(pairs.len() as u16).to_be_bytes());
    for (k, v) in pairs {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        if kb.len() > u16::MAX as usize {
            return Err(MmrError::InvalidArgument("attribute key too long".into()));
        }
        buf.extend_from_slice(&(kb.len() as u16).to_be_bytes());
        buf.extend_from_slice(kb);
        buf.extend_from_slice(&(vb.len() as i32).to_be_bytes());
        buf.extend_from_slice(vb);
    }
    Ok(buf)
}

fn decode_attributes(mut raw: &[u8]) -> Result<BTreeMap<String, String>> {
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    if raw.len() < 2 {
        return Err(MmrError::InvalidData("attrs truncated".into()));
    }
    let count = u16::from_be_bytes(raw[..2].try_into().unwrap()) as usize;
    raw = &raw[2..];

    let mut map = BTreeMap::new();
    for _ in 0..count {
        if raw.len() < 2 {
            return Err(MmrError::InvalidData("attrs truncated".into()));
        }
        let k_len = u16::from_be_bytes(raw[..2].try_into().unwrap()) as usize;
        raw = &raw[2..];
        if raw.len() < k_len {
            return Err(MmrError::InvalidData("attrs truncated".into()));
        }
        let k = std::str::from_utf8(&raw[..k_len])
            .map_err(|_| MmrError::InvalidData("invalid utf8 attr key".into()))?
            .to_string();
        raw = &raw[k_len..];

        if raw.len() < 4 {
            return Err(MmrError::InvalidData("attrs truncated".into()));
        }
        let v_len = i32::from_be_bytes(raw[..4].try_into().unwrap());
        raw = &raw[4..];
        if v_len < 0 || raw.len() < v_len as usize {
            return Err(MmrError::InvalidData("attrs truncated".into()));
        }
        let v = std::str::from_utf8(&raw[..v_len as usize])
            .map_err(|_| MmrError::InvalidData("invalid utf8 attr value".into()))?
            .to_string();
        raw = &raw[v_len as usize..];

        map.insert(k, v);
    }
    if !raw.is_empty() {
        return Err(MmrError::InvalidData(
            "Unexpected trailing bytes in attributes.".into(),
        ));
    }
    Ok(map)
}
