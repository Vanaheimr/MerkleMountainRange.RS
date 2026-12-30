use std::collections::HashSet;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};

use crate::core::hasher::fixed_time_eq;
use crate::error::{MmrError, Result};
use crate::signing::algorithm::HashAlgorithm;
use crate::signing::asn1::{
    DerNode, MAX_UNTRUSTED_FILE_BYTES, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    decode_integer_i64, decode_oid, der_algorithm_identifier, der_context_tag, der_integer_u64,
    der_octet_string, der_sequence, parse_der, read_file_bounded, validate_der_depth,
};
use crate::signing::rfc3161::Rfc3161TimestampClient;
use crate::signing::signed_snapshot::SignedSnapshot;

/// A reduced hash tree (`SEQUENCE OF PartialHashtree`, where each `PartialHashtree` is a list of digests).
pub type ReducedHashTree = Vec<Vec<Vec<u8>>>;

/// Single ArchiveTimeStamp per RFC 4998 §4.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimeStamp {
    pub time_stamp_token: Vec<u8>,
    pub digest_algorithm_oid: Option<String>,
    pub reduced_hashtree: Option<ReducedHashTree>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimeStampChain {
    pub archive_time_stamps: Vec<ArchiveTimeStamp>,
}

#[derive(Debug, Clone, Default)]
pub struct ErsVerifyOptions {
    pub trust_anchors_der: Vec<Vec<u8>>,
    pub extra_candidates_der: Vec<Vec<u8>>,
    pub check_revocation: bool,
}

#[derive(Debug, Clone)]
pub struct ErsVerificationDetail {
    pub chain_index: usize,
    pub ats_index: usize,
    pub timestamp: Option<DateTime<Utc>>,
    pub valid: bool,
    pub warnings: Vec<String>,
}

/// Standards-compliant RFC 4998 Evidence Record for long-term validation.
#[derive(Debug, Clone)]
pub struct EvidenceRecord {
    chains: Vec<ArchiveTimeStampChain>,
    digest_algorithm_oids: Vec<String>,
}

impl EvidenceRecord {
    pub fn new(
        chains: Vec<ArchiveTimeStampChain>,
        digest_algorithm_oids: Vec<String>,
    ) -> Result<Self> {
        if chains.is_empty() {
            return Err(MmrError::InvalidArgument(
                "Evidence record must contain at least one chain.".into(),
            ));
        }
        if chains.len() != digest_algorithm_oids.len() {
            return Err(MmrError::InvalidArgument(
                "chains.len() must match digest_algorithm_oids.len().".into(),
            ));
        }
        for (i, c) in chains.iter().enumerate() {
            if c.archive_time_stamps.is_empty() {
                return Err(MmrError::InvalidArgument(format!(
                    "Evidence record chain {i} must contain at least one ATS."
                )));
            }
            let expected_oid = &digest_algorithm_oids[i];
            for (j, ats) in c.archive_time_stamps.iter().enumerate() {
                if let Some(ref oid) = ats.digest_algorithm_oid
                    && oid != expected_oid
                {
                    return Err(MmrError::InvalidData(format!(
                        "Chain {i} ATS {j} digestAlgorithm {oid} does not match chain algorithm {expected_oid}."
                    )));
                }
            }
        }
        Ok(Self {
            chains,
            digest_algorithm_oids,
        })
    }

    pub fn chains(&self) -> &[ArchiveTimeStampChain] {
        &self.chains
    }

    pub fn digest_algorithm_oids(&self) -> &[String] {
        &self.digest_algorithm_oids
    }

    pub fn from_signed_snapshot(
        signed: &SignedSnapshot,
        chain_hash_alg: HashAlgorithm,
    ) -> Result<Self> {
        let tst = signed.rfc3161_token.as_ref().ok_or_else(|| {
            MmrError::InvalidArgument("Signed snapshot has no RFC 3161 token to promote.".into())
        })?;
        let oid = chain_hash_alg.oid().to_string();
        let ats = ArchiveTimeStamp {
            time_stamp_token: tst.clone(),
            digest_algorithm_oid: Some(oid.clone()),
            reduced_hashtree: None,
        };
        Self::new(
            vec![ArchiveTimeStampChain {
                archive_time_stamps: vec![ats],
            }],
            vec![oid],
        )
    }

    #[cfg(feature = "http")]
    pub async fn create(
        original_data: &[u8],
        tsa: &Rfc3161TimestampClient,
        hash_alg: HashAlgorithm,
    ) -> Result<Self> {
        let tst = tsa
            .request_token(original_data, hash_alg, true, None)
            .await?;
        let oid = hash_alg.oid().to_string();
        let ats = ArchiveTimeStamp {
            time_stamp_token: tst,
            digest_algorithm_oid: Some(oid.clone()),
            reduced_hashtree: None,
        };
        Self::new(
            vec![ArchiveTimeStampChain {
                archive_time_stamps: vec![ats],
            }],
            vec![oid],
        )
    }

    // ---------------- Renewal ----------------

    #[cfg(feature = "http")]
    pub async fn renew_timestamp(&self, tsa: &Rfc3161TimestampClient) -> Result<Self> {
        let last_chain = self
            .chains
            .last()
            .ok_or_else(|| MmrError::InvalidData("Evidence record has no chains.".into()))?;
        let last_ats = last_chain
            .archive_time_stamps
            .last()
            .ok_or_else(|| MmrError::InvalidData("Evidence record chain is empty.".into()))?;
        let oid = self
            .digest_algorithm_oids
            .last()
            .ok_or_else(|| MmrError::InvalidData("Missing chain digest OID.".into()))?;
        let hash_alg = HashAlgorithm::from_oid(oid)
            .ok_or_else(|| MmrError::NotSupported(format!("Unsupported digest OID {oid}")))?;
        let new_tst = tsa
            .request_token(&last_ats.time_stamp_token, hash_alg, true, None)
            .await?;
        self.append_timestamp_renewal(new_tst)
    }

    pub fn append_timestamp_renewal(&self, new_tst_der: Vec<u8>) -> Result<Self> {
        let oid = self
            .digest_algorithm_oids
            .last()
            .ok_or_else(|| MmrError::InvalidData("Missing chain digest OID.".into()))?
            .clone();
        let mut new_chains = self.chains.clone();
        let last_chain = new_chains
            .last_mut()
            .ok_or_else(|| MmrError::InvalidData("Evidence record has no chains.".into()))?;
        last_chain.archive_time_stamps.push(ArchiveTimeStamp {
            time_stamp_token: new_tst_der,
            digest_algorithm_oid: Some(oid),
            reduced_hashtree: None,
        });
        Self::new(new_chains, self.digest_algorithm_oids.clone())
    }

    pub fn prepare_hash_tree_renewal(
        &self,
        original_data: &[u8],
        new_hash_alg: HashAlgorithm,
    ) -> Result<(Vec<u8>, ReducedHashTree)> {
        let prev_seq_der = encode_ats_sequence(&self.chains, self.chains.len())?;
        let h_seq = new_hash_alg.hash(&prev_seq_der);
        let h_data = new_hash_alg.hash(original_data);

        let mut first_level = vec![h_data, h_seq];
        first_level.sort();
        let root_hash = hash_concatenated(&first_level, new_hash_alg);
        Ok((root_hash, vec![first_level]))
    }

    #[cfg(feature = "http")]
    pub async fn renew_hash_algorithm(
        &self,
        original_data: &[u8],
        new_hash_alg: HashAlgorithm,
        tsa: &Rfc3161TimestampClient,
    ) -> Result<Self> {
        let (root_hash, tree) = self.prepare_hash_tree_renewal(original_data, new_hash_alg)?;
        let new_tst = tsa
            .request_token_for_hash(&root_hash, new_hash_alg, true, None)
            .await?;
        self.append_hash_tree_renewal(new_tst, new_hash_alg, tree)
    }

    pub fn append_hash_tree_renewal(
        &self,
        new_tst_der: Vec<u8>,
        new_hash_alg: HashAlgorithm,
        reduced_hashtree: ReducedHashTree,
    ) -> Result<Self> {
        let new_oid = new_hash_alg.oid().to_string();
        let mut new_chains = self.chains.clone();
        new_chains.push(ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: new_tst_der,
                digest_algorithm_oid: Some(new_oid.clone()),
                reduced_hashtree: Some(reduced_hashtree),
            }],
        });
        let mut new_oids = self.digest_algorithm_oids.clone();
        new_oids.push(new_oid);
        Self::new(new_chains, new_oids)
    }

    // ---------------- Verification ----------------

    pub fn verify(
        &self,
        original_data: &[u8],
        options: &ErsVerifyOptions,
    ) -> (bool, Vec<ErsVerificationDetail>) {
        if options.check_revocation {
            return (
                false,
                vec![ErsVerificationDetail {
                    chain_index: 0,
                    ats_index: 0,
                    timestamp: None,
                    valid: false,
                    warnings: vec![
                        "Online CRL/OCSP revocation checking is not supported (failing closed)."
                            .into(),
                    ],
                }],
            );
        }

        let mut details = Vec::new();
        let mut prev_ts: Option<DateTime<Utc>> = None;
        let mut prev_not_after: Option<DateTime<Utc>> = None;

        for (i, chain) in self.chains.iter().enumerate() {
            let chain_oid = &self.digest_algorithm_oids[i];
            let Some(chain_hash_alg) = HashAlgorithm::from_oid(chain_oid) else {
                details.push(ErsVerificationDetail {
                    chain_index: i,
                    ats_index: 0,
                    timestamp: None,
                    valid: false,
                    warnings: vec![format!("Unsupported chain OID {chain_oid}")],
                });
                return (false, details);
            };

            for (j, ats) in chain.archive_time_stamps.iter().enumerate() {
                let mut ats_warnings = Vec::new();
                if let Some(ref oid) = ats.digest_algorithm_oid
                    && oid != chain_oid
                {
                    ats_warnings.push(format!(
                        "ATS digest algorithm OID {oid} differs from chain digest algorithm OID {chain_oid}."
                    ));
                    details.push(ErsVerificationDetail {
                        chain_index: i,
                        ats_index: j,
                        timestamp: None,
                        valid: false,
                        warnings: ats_warnings,
                    });
                    return (false, details);
                }

                // Also verify the embedded TSA token's MessageImprint hash algorithm matches chain_oid
                if let Some(info) =
                    Rfc3161TimestampClient::try_read_token_info(&ats.time_stamp_token)
                    && info.hash_algorithm_oid != *chain_oid
                {
                    ats_warnings.push(format!(
                        "TSA token hash algorithm OID {} differs from chain digest algorithm OID {chain_oid}.",
                        info.hash_algorithm_oid
                    ));
                    details.push(ErsVerificationDetail {
                        chain_index: i,
                        ats_index: j,
                        timestamp: None,
                        valid: false,
                        warnings: ats_warnings,
                    });
                    return (false, details);
                }

                let ats_hash_alg = chain_hash_alg;

                let expected_root = if i == 0 && j == 0 {
                    let h_data = ats_hash_alg.hash(original_data);
                    reduce_hash_tree(
                        &h_data,
                        ats.reduced_hashtree.as_deref(),
                        ats_hash_alg,
                        &mut ats_warnings,
                    )
                } else if j == 0 {
                    let Ok(prev_seq_der) = encode_ats_sequence(&self.chains, i) else {
                        ats_warnings
                            .push("Failed to encode previous ArchiveTimeStampSequence.".into());
                        details.push(ErsVerificationDetail {
                            chain_index: i,
                            ats_index: j,
                            timestamp: None,
                            valid: false,
                            warnings: ats_warnings,
                        });
                        return (false, details);
                    };
                    let h_seq = ats_hash_alg.hash(&prev_seq_der);
                    let h_data = ats_hash_alg.hash(original_data);

                    match ats.reduced_hashtree.as_deref() {
                        None | Some([]) => {
                            ats_warnings.push(
                                "RFC 4998 §5.2 hash-tree renewal requires a reducedHashtree."
                                    .into(),
                            );
                            None
                        }
                        Some(tree) => {
                            let root = reduce_hash_tree(
                                &h_data,
                                Some(tree),
                                ats_hash_alg,
                                &mut ats_warnings,
                            );
                            if root.is_some() && !contains_hash_in_tree(tree, &h_seq) {
                                ats_warnings.push(
                                    "Hash of previous ArchiveTimeStampSequence is missing from reducedHashtree."
                                        .into(),
                                );
                                None
                            } else {
                                root
                            }
                        }
                    }
                } else {
                    let prev_tst = &chain.archive_time_stamps[j - 1].time_stamp_token;
                    let h_prev = ats_hash_alg.hash(prev_tst);
                    reduce_hash_tree(
                        &h_prev,
                        ats.reduced_hashtree.as_deref(),
                        ats_hash_alg,
                        &mut ats_warnings,
                    )
                };

                let Some(expected_root_hash) = expected_root else {
                    details.push(ErsVerificationDetail {
                        chain_index: i,
                        ats_index: j,
                        timestamp: None,
                        valid: false,
                        warnings: ats_warnings,
                    });
                    return (false, details);
                };

                let anchors = if options.trust_anchors_der.is_empty() {
                    None
                } else {
                    Some(options.trust_anchors_der.as_slice())
                };
                let extras = if options.extra_candidates_der.is_empty() {
                    None
                } else {
                    Some(options.extra_candidates_der.as_slice())
                };

                let tsa_res = Rfc3161TimestampClient::verify_token_for_hash(
                    &ats.time_stamp_token,
                    &expected_root_hash,
                    Some(ats_hash_alg),
                    anchors,
                    extras,
                );
                ats_warnings.extend(tsa_res.warnings);

                let mut ok = tsa_res.valid;
                let ts = tsa_res.timestamp;

                if ok
                    && let (Some(t), Some(pt)) = (ts, prev_ts)
                    && t < pt
                {
                    ats_warnings.push(format!(
                        "ATS timestamp {} precedes previous timestamp {}.",
                        t.to_rfc3339(),
                        pt.to_rfc3339()
                    ));
                    ok = false;
                }
                if ok && prev_ts.is_some() {
                    match (ts, prev_not_after) {
                        (Some(t), Some(exp)) => {
                            if t > exp {
                                ats_warnings.push(format!(
                                    "Renewal timestamp {} is after expiration of previous TSA certificate ({}).",
                                    t.to_rfc3339(),
                                    exp.to_rfc3339()
                                ));
                                ok = false;
                            }
                        }
                        (_, None) => {
                            ats_warnings.push(
                                "Cannot verify renewal-before-expiry: previous TSA certificate expiry is missing."
                                    .into(),
                            );
                            ok = false;
                        }
                        _ => {}
                    }
                }

                details.push(ErsVerificationDetail {
                    chain_index: i,
                    ats_index: j,
                    timestamp: ts,
                    valid: ok,
                    warnings: ats_warnings,
                });
                if !ok {
                    return (false, details);
                }

                prev_ts = ts;
                prev_not_after = tsa_res.signer_not_after;
            }
        }

        (true, details)
    }

    // ---------------- ASN.1 DER I/O ----------------

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut seen = HashSet::new();
        let mut alg_ids = Vec::new();
        for oid in &self.digest_algorithm_oids {
            if seen.insert(oid.as_str()) {
                alg_ids.push(der_algorithm_identifier(oid, false)?);
            }
        }
        let ats_seq = encode_ats_sequence(&self.chains, self.chains.len())?;
        Ok(der_sequence(&[
            der_integer_u64(1),
            der_sequence(&alg_ids),
            ats_seq,
        ]))
    }

    pub fn decode(der: &[u8]) -> Result<Self> {
        validate_der_depth(der)?;
        let seq = parse_der(der)?;
        if seq.tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData(
                "EvidenceRecord is not a SEQUENCE.".into(),
            ));
        }
        let items = seq.children()?;
        if items.len() < 3 || items[0].tag != TAG_INTEGER {
            return Err(MmrError::InvalidData(
                "EvidenceRecord SEQUENCE too short.".into(),
            ));
        }
        let version = decode_integer_i64(items[0].content)?;
        if version != 1 {
            return Err(MmrError::InvalidData(format!(
                "Unsupported EvidenceRecord version {version}."
            )));
        }
        if items[1].tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData(
                "EvidenceRecord missing digestAlgorithms SEQUENCE.".into(),
            ));
        }

        let mut top_level_oids = Vec::new();
        for alg_node in items[1].children()? {
            let alg_children = alg_node.children()?;
            let oid_node = alg_children
                .first()
                .filter(|n| n.tag == TAG_OID)
                .ok_or_else(|| {
                    MmrError::InvalidData("EvidenceRecord invalid digestAlgorithm entry.".into())
                })?;
            top_level_oids.push(decode_oid(oid_node.content)?);
        }

        let mut ats_seq_idx = None;
        for (idx, item) in items.iter().enumerate().skip(2) {
            if item.tag_class == 2 {
                continue;
            }
            ats_seq_idx = Some(idx);
            break;
        }
        let ats_idx = ats_seq_idx
            .ok_or_else(|| MmrError::InvalidData("Missing archiveTimeStampSequence.".into()))?;
        // Reject unexpected trailing elements after archiveTimeStampSequence
        if ats_idx + 1 != items.len() {
            return Err(MmrError::InvalidData(
                "Unexpected trailing elements in EvidenceRecord.".into(),
            ));
        }
        let ats_seq = &items[ats_idx];
        if ats_seq.tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData(
                "archiveTimeStampSequence is not a SEQUENCE.".into(),
            ));
        }
        let chain_nodes = ats_seq.children()?;
        if chain_nodes.is_empty() {
            return Err(MmrError::InvalidData(
                "archiveTimeStampSequence must not be empty.".into(),
            ));
        }

        let mut chains = Vec::with_capacity(chain_nodes.len());
        let mut chain_oids = Vec::with_capacity(chain_nodes.len());

        for (c_idx, chain_seq) in chain_nodes.iter().enumerate() {
            if chain_seq.tag != TAG_SEQUENCE {
                return Err(MmrError::InvalidData(
                    "ArchiveTimeStampChain is not a SEQUENCE.".into(),
                ));
            }
            let ats_nodes = chain_seq.children()?;
            if ats_nodes.is_empty() {
                return Err(MmrError::InvalidData(
                    "ArchiveTimeStampChain must not be empty.".into(),
                ));
            }

            let mut ats_list = Vec::with_capacity(ats_nodes.len());
            let mut chain_oid: Option<String> = None;

            for ats_node in ats_nodes {
                if ats_node.tag != TAG_SEQUENCE {
                    return Err(MmrError::InvalidData(
                        "ArchiveTimeStamp is not a SEQUENCE.".into(),
                    ));
                }
                let mut ats_digest_oid = None;
                let mut reduced_tree = None;
                let mut tst_der = None;

                let ats_fields = ats_node.children()?;
                for (f_idx, field) in ats_fields.iter().enumerate() {
                    if field.tag_class == 2 {
                        if tst_der.is_some() {
                            return Err(MmrError::InvalidData(
                                "Unexpected trailing element in ArchiveTimeStamp.".into(),
                            ));
                        }
                        match field.tag_number {
                            0 => {
                                let alg_parts = field.children()?;
                                let oid_node = alg_parts
                                    .first()
                                    .filter(|n| n.tag == TAG_OID)
                                    .ok_or_else(|| {
                                        MmrError::InvalidData(
                                            "ATS [0] digestAlgorithm missing OID.".into(),
                                        )
                                    })?;
                                ats_digest_oid = Some(decode_oid(oid_node.content)?);
                            }
                            1 => {}
                            2 => {
                                reduced_tree = Some(decode_reduced_hashtree(field)?);
                            }
                            _ => {
                                return Err(MmrError::InvalidData(format!(
                                    "Unexpected context tag [{}] in ArchiveTimeStamp.",
                                    field.tag_number
                                )));
                            }
                        }
                        continue;
                    }
                    if f_idx + 1 != ats_fields.len() {
                        return Err(MmrError::InvalidData(
                            "Unexpected trailing element after ATS timeStamp.".into(),
                        ));
                    }
                    tst_der = Some(field.raw.to_vec());
                }

                let tst = tst_der.ok_or_else(|| {
                    MmrError::InvalidData("ATS without timestamp ContentInfo.".into())
                })?;

                let derived_oid = ats_digest_oid.clone().or_else(|| {
                    Rfc3161TimestampClient::try_read_token_info(&tst)
                        .map(|info| info.hash_algorithm_oid)
                });
                if let Some(ref d_oid) = derived_oid {
                    if let Some(ref existing) = chain_oid {
                        if existing != d_oid {
                            return Err(MmrError::InvalidData(format!(
                                "Inconsistent digestAlgorithm in ArchiveTimeStampChain {c_idx}: {d_oid} != {existing}."
                            )));
                        }
                    } else {
                        chain_oid = Some(d_oid.clone());
                    }
                }

                ats_list.push(ArchiveTimeStamp {
                    time_stamp_token: tst,
                    digest_algorithm_oid: ats_digest_oid,
                    reduced_hashtree: reduced_tree,
                });
            }

            let resolved_oid = chain_oid
                .or_else(|| top_level_oids.get(c_idx).cloned())
                .or_else(|| {
                    if top_level_oids.len() == 1 {
                        Some(top_level_oids[0].clone())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    MmrError::InvalidData(format!(
                        "Cannot determine digestAlgorithm for chain {c_idx}."
                    ))
                })?;

            chains.push(ArchiveTimeStampChain {
                archive_time_stamps: ats_list,
            });
            chain_oids.push(resolved_oid);
        }

        Self::new(chains, chain_oids)
    }

    pub fn write_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        fs::write(path, self.encode()?)?;
        Ok(())
    }

    pub fn read_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let der = read_file_bounded(path, MAX_UNTRUSTED_FILE_BYTES)?;
        Self::decode(&der)
    }
}

fn encode_ats_sequence(chains: &[ArchiveTimeStampChain], count: usize) -> Result<Vec<u8>> {
    let mut encoded_chains = Vec::with_capacity(count);
    for chain in &chains[..count] {
        let mut encoded_ats = Vec::with_capacity(chain.archive_time_stamps.len());
        for ats in &chain.archive_time_stamps {
            let mut fields = Vec::new();
            if let Some(ref oid) = ats.digest_algorithm_oid {
                let alg_der = der_algorithm_identifier(oid, false)?;
                let inner = parse_der(&alg_der)?.content.to_vec();
                fields.push(der_context_tag(0, true, &inner));
            }
            if let Some(ref tree) = ats.reduced_hashtree
                && !tree.is_empty()
            {
                let mut partials = Vec::new();
                for partial in tree {
                    let octets: Vec<Vec<u8>> =
                        partial.iter().map(|h| der_octet_string(h)).collect();
                    partials.push(der_sequence(&octets));
                }
                let total: usize = partials.iter().map(|p| p.len()).sum();
                let mut content = Vec::with_capacity(total);
                for p in partials {
                    content.extend_from_slice(&p);
                }
                fields.push(der_context_tag(2, true, &content));
            }
            fields.push(ats.time_stamp_token.clone());
            encoded_ats.push(der_sequence(&fields));
        }
        encoded_chains.push(der_sequence(&encoded_ats));
    }
    Ok(der_sequence(&encoded_chains))
}

fn decode_reduced_hashtree(node: &DerNode<'_>) -> Result<ReducedHashTree> {
    let mut levels = Vec::new();
    for level_node in node.children()? {
        if level_node.tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData(
                "PartialHashtree is not a SEQUENCE.".into(),
            ));
        }
        let mut hashes = Vec::new();
        for h_node in level_node.children()? {
            if h_node.tag != TAG_OCTET_STRING {
                return Err(MmrError::InvalidData(
                    "PartialHashtree entry is not an OCTET STRING.".into(),
                ));
            }
            hashes.push(h_node.content.to_vec());
        }
        levels.push(hashes);
    }
    Ok(levels)
}

fn reduce_hash_tree(
    leaf_hash: &[u8],
    tree: Option<&[Vec<Vec<u8>>]>,
    hash_alg: HashAlgorithm,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let Some(levels) = tree else {
        return Some(leaf_hash.to_vec());
    };
    if levels.is_empty() {
        return Some(leaf_hash.to_vec());
    }

    let mut current = leaf_hash.to_vec();
    for (level, partial) in levels.iter().enumerate() {
        if partial.is_empty() {
            warnings.push(format!("PartialHashtree at level {level} is empty."));
            return None;
        }
        if level == 0 {
            if !partial.iter().any(|h| fixed_time_eq(h, &current)) {
                warnings.push("Data object hash is not present in PartialHashtree[0].".into());
                return None;
            }
            // RFC 4998 §4.2: a 1-element PartialHashtree[0] passes h_data through unchanged.
            if partial.len() == 1 {
                continue;
            }
            let mut sorted = partial.clone();
            sorted.sort();
            current = hash_concatenated(&sorted, hash_alg);
        } else {
            let mut combined = partial.clone();
            if !combined.iter().any(|h| fixed_time_eq(h, &current)) {
                combined.push(current);
            }
            combined.sort();
            current = hash_concatenated(&combined, hash_alg);
        }
    }
    Some(current)
}

fn contains_hash_in_tree(tree: &[Vec<Vec<u8>>], target: &[u8]) -> bool {
    tree.iter()
        .any(|level| level.iter().any(|h| fixed_time_eq(h, target)))
}

fn hash_concatenated(sorted_hashes: &[Vec<u8>], hash_alg: HashAlgorithm) -> Vec<u8> {
    let total: usize = sorted_hashes.iter().map(|h| h.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for h in sorted_hashes {
        buf.extend_from_slice(h);
    }
    hash_alg.hash(&buf)
}
