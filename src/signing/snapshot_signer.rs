use std::collections::BTreeMap;

use chrono::Utc;

use crate::core::secure_log::Snapshot;
use crate::error::{MmrError, Result};
use crate::signing::algorithm::HashAlgorithm;
use crate::signing::local_signer::LocalSigner;
use crate::signing::rfc3161::Rfc3161TimestampClient;
use crate::signing::signed_snapshot::SignedSnapshot;
use crate::signing::snapshot_record::SnapshotRecord;

pub struct SnapshotSigner<'a> {
    signer: &'a dyn LocalSigner,
    #[cfg_attr(not(feature = "http"), allow(dead_code))]
    tsa: Option<&'a Rfc3161TimestampClient>,
    #[cfg_attr(not(feature = "http"), allow(dead_code))]
    tsa_hash_alg: HashAlgorithm,
}

impl<'a> SnapshotSigner<'a> {
    pub fn new(
        signer: &'a dyn LocalSigner,
        tsa: Option<&'a Rfc3161TimestampClient>,
        tsa_hash_alg: HashAlgorithm,
    ) -> Self {
        Self {
            signer,
            tsa,
            tsa_hash_alg,
        }
    }

    /// Synchronously signs a snapshot locally (without contacting a remote TSA).
    pub fn sign_local(
        &self,
        snapshot: &Snapshot,
        signer_id: impl Into<String>,
        attributes: Option<BTreeMap<String, String>>,
        hash_algorithm_id: i32,
    ) -> Result<SignedSnapshot> {
        let mut nonce = vec![0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| MmrError::Crypto(e.to_string()))?;

        let record = SnapshotRecord {
            mmr_size: snapshot.mmr_size,
            leaf_count: snapshot.leaf_count,
            hash_algorithm_id,
            root: snapshot.root.clone(),
            created_at: Utc::now(),
            nonce,
            signer_id: signer_id.into(),
            attributes,
        };

        let canonical = record.to_canonical_bytes()?;
        let local_sig = self.signer.sign(&canonical)?;

        Ok(SignedSnapshot {
            record,
            raw_record_bytes: canonical,
            rfc3161_token: None,
            local_signature_algorithm_oid: self.signer.algorithm_oid().to_string(),
            local_signature: local_sig,
            signer_certificate_der: self.signer.certificate_der().map(|b| b.to_vec()),
        })
    }

    #[cfg(feature = "http")]
    pub async fn sign(
        &self,
        snapshot: &Snapshot,
        signer_id: impl Into<String>,
        attributes: Option<BTreeMap<String, String>>,
        hash_algorithm_id: i32,
    ) -> Result<SignedSnapshot> {
        let mut signed = self.sign_local(snapshot, signer_id, attributes, hash_algorithm_id)?;
        if let Some(tsa) = self.tsa {
            signed.rfc3161_token = Some(
                tsa.request_token(&signed.raw_record_bytes, self.tsa_hash_alg, true, None)
                    .await?,
            );
        }
        Ok(signed)
    }

    pub fn standard_attributes(
        operator_id: Option<&str>,
        build_hash: Option<&str>,
        custom_tool: Option<&str>,
    ) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let host = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".into());
        map.insert("host".into(), host);
        map.insert("process_id".into(), std::process::id().to_string());
        map.insert(
            "tool_version".into(),
            custom_tool
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vanaheimr-mmr {}", env!("CARGO_PKG_VERSION"))),
        );
        map.insert("os".into(), std::env::consts::OS.to_string());
        if let Some(op) = operator_id {
            map.insert("operator".into(), op.to_string());
        }
        if let Some(bh) = build_hash {
            map.insert("build_hash".into(), bh.to_string());
        }
        map
    }
}
