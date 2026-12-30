use std::fs;
use std::path::Path;

use crate::error::{MmrError, Result};
use crate::signing::snapshot_record::SnapshotRecord;

const SIGNED_MAGIC: &[u8; 8] = b"VHRSGN01";

/// Snapshot with local signature and optional RFC 3161 timestamp token.
/// Wire format: Big-Endian, length-prefixed, magic "VHRSGN01".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    pub record: SnapshotRecord,
    pub rfc3161_token: Option<Vec<u8>>,
    pub local_signature_algorithm_oid: String,
    pub local_signature: Vec<u8>,
    pub signer_certificate_der: Option<Vec<u8>>,
}

impl SignedSnapshot {
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let record = self.record.to_canonical_bytes()?;
        let alg_bytes = self.local_signature_algorithm_oid.as_bytes();
        let tsa = self.rfc3161_token.as_deref().unwrap_or(&[]);
        let cert = self.signer_certificate_der.as_deref().unwrap_or(&[]);

        let len = SIGNED_MAGIC.len()
            + 4
            + record.len()
            + 4
            + tsa.len()
            + 4
            + alg_bytes.len()
            + 4
            + self.local_signature.len()
            + 4
            + cert.len();

        let mut buf = Vec::with_capacity(len);
        buf.extend_from_slice(SIGNED_MAGIC);
        write_lp(&mut buf, &record);
        write_lp(&mut buf, tsa);
        write_lp(&mut buf, alg_bytes);
        write_lp(&mut buf, &self.local_signature);
        write_lp(&mut buf, cert);
        Ok(buf)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SIGNED_MAGIC.len() || &bytes[..SIGNED_MAGIC.len()] != SIGNED_MAGIC {
            return Err(MmrError::InvalidData("Bad signed-snapshot magic.".into()));
        }
        let s = &bytes[SIGNED_MAGIC.len()..];
        let (record_bytes, s) = read_lp(s)?;
        let (tsa_bytes, s) = read_lp(s)?;
        let (alg_bytes, s) = read_lp(s)?;
        let (sig_bytes, s) = read_lp(s)?;
        let (cert_bytes, s) = read_lp(s)?;
        if !s.is_empty() {
            return Err(MmrError::InvalidData(
                "Unexpected trailing bytes in signed snapshot.".into(),
            ));
        }

        let alg_oid = std::str::from_utf8(alg_bytes)
            .map_err(|_| MmrError::InvalidData("Invalid ASCII algorithm OID.".into()))?
            .to_string();

        Ok(Self {
            record: SnapshotRecord::parse_canonical(record_bytes)?,
            rfc3161_token: if tsa_bytes.is_empty() {
                None
            } else {
                Some(tsa_bytes.to_vec())
            },
            local_signature_algorithm_oid: alg_oid,
            local_signature: sig_bytes.to_vec(),
            signer_certificate_der: if cert_bytes.is_empty() {
                None
            } else {
                Some(cert_bytes.to_vec())
            },
        })
    }

    pub fn read_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes)
    }

    pub fn write_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let bytes = self.serialize()?;
        fs::write(path, bytes)?;
        Ok(())
    }
}

fn write_lp(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as i32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn read_lp(src: &[u8]) -> Result<(&[u8], &[u8])> {
    if src.len() < 4 {
        return Err(MmrError::InvalidData("Truncated.".into()));
    }
    let len = i32::from_be_bytes(src[..4].try_into().unwrap());
    if len < 0 || (len as usize) > src.len() - 4 {
        return Err(MmrError::InvalidData(format!("Bad length {len}.")));
    }
    let end = 4 + len as usize;
    Ok((&src[4..end], &src[end..]))
}
