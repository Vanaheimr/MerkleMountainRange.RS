use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use pkcs8::DecodePublicKey;
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1v15::VerifyingKey as RsaPkcs1v15Vk;
use rsa::pss::VerifyingKey as RsaPssVk;
use signature::Verifier;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::core::hasher::fixed_time_eq;
use crate::error::{MmrError, Result};
use crate::signing::algorithm::HashAlgorithm;
use crate::signing::asn1::{
    DerNode, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
    decode_generalized_time, decode_integer_i64, decode_oid, der_algorithm_identifier,
    der_boolean, der_integer_u64, der_integer_unsigned_bytes, der_octet_string, der_oid,
    der_sequence, der_wrap, parse_der, parse_pem_blocks,
};
use crate::signing::local_signer::{LocalVerifier, SoftwareLocalVerifier};

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_RSA: &str = "1.2.840.113549.1.1.13";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_EXT_SKI: &str = "2.5.29.14";

#[derive(Debug, Clone)]
pub struct TsaVerifyResult {
    pub valid: bool,
    pub timestamp: Option<DateTime<Utc>>,
    pub signer_certificate_der: Option<Vec<u8>>,
    pub signer_subject: Option<String>,
    pub signer_not_after: Option<DateTime<Utc>>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TsaTokenInfoSummary {
    pub hash_algorithm_oid: String,
    pub timestamp: DateTime<Utc>,
    pub signer_certificate_der: Option<Vec<u8>>,
}

struct ParsedSignerInfo {
    sid_issuer_der: Option<Vec<u8>>,
    sid_serial: Option<Vec<u8>>,
    sid_ski: Option<Vec<u8>>,
    digest_alg_oid: String,
    signed_attrs_raw: Option<Vec<u8>>,
    sig_alg_oid: String,
    signature: Vec<u8>,
}

struct ParsedTst {
    hash_alg_oid: String,
    hashed_message: Vec<u8>,
    timestamp: DateTime<Utc>,
    nonce: Option<Vec<u8>>,
    tst_info_der: Vec<u8>,
    certs_der: Vec<Vec<u8>>,
    signer_cert_der: Option<Vec<u8>>,
    signer_info: Option<ParsedSignerInfo>,
}

/// Validates an X.509 certificate chain from `leaf_der` to one of `trust_anchors_der` at `at_time`.
pub fn validate_certificate_chain(
    leaf_der: &[u8],
    at_time: DateTime<Utc>,
    trust_anchors_der: &[Vec<u8>],
    extra_candidates_der: &[Vec<u8>],
    warnings: &mut Vec<String>,
) -> bool {
    if trust_anchors_der.is_empty() {
        return true;
    }

    let Ok((_, leaf)) = X509Certificate::from_der(leaf_der) else {
        warnings.push("Failed to parse leaf X.509 certificate.".into());
        return false;
    };

    if !cert_valid_at(&leaf, at_time) {
        warnings.push(format!(
            "Certificate '{}' is not valid at {}.",
            leaf.subject(),
            at_time.to_rfc3339()
        ));
        return false;
    }

    let mut visited: Vec<Vec<u8>> = Vec::new();
    let mut current_der = leaf_der.to_vec();

    for _depth in 0..10 {
        if visited.iter().any(|v| v == &current_der) {
            break;
        }
        visited.push(current_der.clone());

        let Ok((_, current)) = X509Certificate::from_der(&current_der) else {
            return false;
        };

        // Direct match with trust anchor
        for anchor_der in trust_anchors_der {
            if anchor_der == &current_der {
                if let Ok((_, anchor)) = X509Certificate::from_der(anchor_der) {
                    if !cert_valid_at(&anchor, at_time) {
                        warnings.push(format!(
                            "Trust anchor '{}' not valid at {}.",
                            anchor.subject(),
                            at_time.to_rfc3339()
                        ));
                        return false;
                    }
                    return true;
                }
            }
        }

        // Issued directly by a trust anchor
        for anchor_der in trust_anchors_der {
            if let Ok((_, anchor)) = X509Certificate::from_der(anchor_der) {
                if current.issuer() == anchor.subject()
                    && verify_x509_signature(&current_der, anchor.public_key().raw)
                {
                    if !cert_valid_at(&anchor, at_time) {
                        warnings.push(format!(
                            "Trust anchor '{}' not valid at {}.",
                            anchor.subject(),
                            at_time.to_rfc3339()
                        ));
                        return false;
                    }
                    return true;
                }
            }
        }

        // Intermediate CA step
        let mut next: Option<Vec<u8>> = None;
        for cand_der in extra_candidates_der {
            if visited.iter().any(|v| v == cand_der) {
                continue;
            }
            if let Ok((_, cand)) = X509Certificate::from_der(cand_der) {
                let is_ca = cand
                    .basic_constraints()
                    .ok()
                    .flatten()
                    .map(|bc| bc.value.ca)
                    .unwrap_or(false);
                if is_ca
                    && current.issuer() == cand.subject()
                    && verify_x509_signature(&current_der, cand.public_key().raw)
                {
                    if !cert_valid_at(&cand, at_time) {
                        warnings.push(format!(
                            "Intermediate CA '{}' not valid at {}.",
                            cand.subject(),
                            at_time.to_rfc3339()
                        ));
                        return false;
                    }
                    next = Some(cand_der.clone());
                    break;
                }
            }
        }

        match next {
            Some(n) => current_der = n,
            None => break,
        }
    }

    warnings.push(format!(
        "Certificate '{}' could not be chained to any provided trust anchor.",
        leaf.subject()
    ));
    false
}

pub fn cert_validity_bounds(cert_der: &[u8]) -> Result<(DateTime<Utc>, DateTime<Utc>, String)> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| MmrError::InvalidData(format!("Invalid X.509 certificate: {e}")))?;
    let nb = DateTime::<Utc>::from_timestamp(cert.validity().not_before.timestamp(), 0)
        .ok_or_else(|| MmrError::InvalidData("Invalid cert NotBefore.".into()))?;
    let na = DateTime::<Utc>::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or_else(|| MmrError::InvalidData("Invalid cert NotAfter.".into()))?;
    Ok((nb, na, cert.subject().to_string()))
}

fn cert_valid_at(cert: &X509Certificate<'_>, at: DateTime<Utc>) -> bool {
    let ts = at.timestamp();
    ts >= cert.validity().not_before.timestamp() && ts <= cert.validity().not_after.timestamp()
}

fn verify_x509_signature(cert_der: &[u8], issuer_spki_der: &[u8]) -> bool {
    let Ok(root) = parse_der(cert_der) else {
        return false;
    };
    let Ok(fields) = root.children() else {
        return false;
    };
    if fields.len() != 3 {
        return false;
    }
    let tbs_raw = fields[0].raw;
    let Ok(sig_alg_fields) = fields[1].children() else {
        return false;
    };
    let Ok(sig_alg_oid) = decode_oid(sig_alg_fields[0].content) else {
        return false;
    };
    let bit_str = fields[2].content;
    if bit_str.is_empty() || bit_str[0] != 0 {
        return false;
    }
    let sig_bytes = &bit_str[1..];
    verify_signature_by_oid(issuer_spki_der, &sig_alg_oid, None, tbs_raw, sig_bytes)
}

/// HTTP client and offline verifier for RFC 3161 Timestamp Authorities.
pub struct Rfc3161TimestampClient {
    tsa_url: String,
    http: reqwest::Client,
}

impl Rfc3161TimestampClient {
    pub fn new(tsa_url: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| MmrError::Http(e.to_string()))?;
        Ok(Self {
            tsa_url: tsa_url.into(),
            http,
        })
    }

    pub async fn request_token(
        &self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        request_signer_certs: bool,
        requested_policy_oid: Option<&str>,
    ) -> Result<Vec<u8>> {
        let hash = hash_alg.hash(data);
        self.request_token_for_hash(&hash, hash_alg, request_signer_certs, requested_policy_oid)
            .await
    }

    pub async fn request_token_for_hash(
        &self,
        hash: &[u8],
        hash_alg: HashAlgorithm,
        request_signer_certs: bool,
        requested_policy_oid: Option<&str>,
    ) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| MmrError::Crypto(e.to_string()))?;
        nonce[0] &= 0x7f;
        if nonce.iter().all(|&b| b == 0) {
            nonce[7] = 1;
        }

        let msg_imprint = der_sequence(&[
            der_algorithm_identifier(hash_alg.oid(), true)?,
            der_octet_string(hash),
        ]);
        let mut req_fields = vec![der_integer_u64(1), msg_imprint];
        if let Some(policy) = requested_policy_oid {
            req_fields.push(der_oid(policy)?);
        }
        req_fields.push(der_integer_unsigned_bytes(&nonce));
        if request_signer_certs {
            req_fields.push(der_boolean(true));
        }
        let req_der = der_sequence(&req_fields);

        let resp = self
            .http
            .post(&self.tsa_url)
            .header("Content-Type", "application/timestamp-query")
            .body(req_der)
            .send()
            .await
            .map_err(|e| MmrError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(MmrError::Http(format!("TSA returned HTTP {}", resp.status())));
        }
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
        if ct.as_deref() != Some("application/timestamp-reply") {
            return Err(MmrError::InvalidData(format!(
                "TSA returned wrong content-type: {ct:?}"
            )));
        }

        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| MmrError::Http(e.to_string()))?;
        extract_token_from_resp(&resp_bytes, &nonce)
    }

    pub fn verify_token(
        token_der: &[u8],
        original_data: &[u8],
        hash_alg: Option<HashAlgorithm>,
        trust_anchors_der: Option<&[Vec<u8>]>,
        extra_candidates_der: Option<&[Vec<u8>]>,
    ) -> TsaVerifyResult {
        let mut warnings = Vec::new();
        let extras = extra_candidates_der.unwrap_or(&[]);
        let Some(parsed) = parse_timestamp_token(token_der, extras, &mut warnings) else {
            return TsaVerifyResult {
                valid: false,
                timestamp: None,
                signer_certificate_der: None,
                signer_subject: None,
                signer_not_after: None,
                warnings,
            };
        };

        let Some(effective_hash) = resolve_hash_alg(&parsed.hash_alg_oid, hash_alg, &mut warnings)
        else {
            return TsaVerifyResult {
                valid: false,
                timestamp: None,
                signer_certificate_der: None,
                signer_subject: None,
                signer_not_after: None,
                warnings,
            };
        };

        let data_hash = effective_hash.hash(original_data);
        verify_parsed_token_for_hash(parsed, &data_hash, trust_anchors_der, extras, warnings)
    }

    pub fn verify_token_for_hash(
        token_der: &[u8],
        expected_hash: &[u8],
        hash_alg: Option<HashAlgorithm>,
        trust_anchors_der: Option<&[Vec<u8>]>,
        extra_candidates_der: Option<&[Vec<u8>]>,
    ) -> TsaVerifyResult {
        let mut warnings = Vec::new();
        let extras = extra_candidates_der.unwrap_or(&[]);
        let Some(parsed) = parse_timestamp_token(token_der, extras, &mut warnings) else {
            return TsaVerifyResult {
                valid: false,
                timestamp: None,
                signer_certificate_der: None,
                signer_subject: None,
                signer_not_after: None,
                warnings,
            };
        };

        if resolve_hash_alg(&parsed.hash_alg_oid, hash_alg, &mut warnings).is_none() {
            return TsaVerifyResult {
                valid: false,
                timestamp: None,
                signer_certificate_der: None,
                signer_subject: None,
                signer_not_after: None,
                warnings,
            };
        }

        verify_parsed_token_for_hash(parsed, expected_hash, trust_anchors_der, extras, warnings)
    }

    pub fn try_read_token_info(token_der: &[u8]) -> Option<TsaTokenInfoSummary> {
        let mut warnings = Vec::new();
        let parsed = parse_timestamp_token(token_der, &[], &mut warnings)?;
        Some(TsaTokenInfoSummary {
            hash_algorithm_oid: parsed.hash_alg_oid,
            timestamp: parsed.timestamp,
            signer_certificate_der: parsed.signer_cert_der,
        })
    }

    pub fn load_trust_anchors_from_pem<P: AsRef<Path>>(path: P) -> Result<Vec<Vec<u8>>> {
        let pem = fs::read_to_string(path)?;
        let blocks = parse_pem_blocks(&pem)?;
        Ok(blocks
            .into_iter()
            .filter(|(t, _)| t == "CERTIFICATE" || t == "X509 CERTIFICATE")
            .map(|(_, d)| d)
            .collect())
    }
}

fn resolve_hash_alg(
    token_hash_oid: &str,
    explicit: Option<HashAlgorithm>,
    warnings: &mut Vec<String>,
) -> Option<HashAlgorithm> {
    if let Some(a) = explicit {
        return Some(a);
    }
    if let Some(mapped) = HashAlgorithm::from_oid(token_hash_oid) {
        return Some(mapped);
    }
    warnings.push(format!("Unsupported hash algorithm in TSA token: {token_hash_oid}"));
    None
}

fn extract_token_from_resp(resp_bytes: &[u8], expected_nonce: &[u8; 8]) -> Result<Vec<u8>> {
    let root = parse_der(resp_bytes)?;
    if root.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("TimeStampResp is not a SEQUENCE.".into()));
    }
    let items = root.children()?;
    if items.is_empty() {
        return Err(MmrError::InvalidData("Empty TimeStampResp.".into()));
    }
    let pki_status = items[0].children()?;
    if pki_status.is_empty() || pki_status[0].tag != TAG_INTEGER {
        return Err(MmrError::InvalidData("Invalid PKIStatusInfo.".into()));
    }
    let status = decode_integer_i64(pki_status[0].content)?;
    if status != 0 && status != 1 {
        return Err(MmrError::InvalidData(format!(
            "TSA rejected request with PKIStatus {status}."
        )));
    }
    if items.len() < 2 {
        return Err(MmrError::InvalidData(
            "TimeStampResp missing timeStampToken.".into(),
        ));
    }
    let token_der = items[1].raw.to_vec();
    let mut w = Vec::new();
    let parsed = parse_timestamp_token(&token_der, &[], &mut w)
        .ok_or_else(|| MmrError::InvalidData(format!("Invalid timeStampToken: {}", w.join("; "))))?;
    if let Some(ref resp_nonce) = parsed.nonce {
        if normalize_uint(resp_nonce) != normalize_uint(expected_nonce) {
            return Err(MmrError::InvalidData("TSA response nonce mismatch.".into()));
        }
    }
    Ok(token_der)
}

fn parse_timestamp_token(
    token_der: &[u8],
    extra_candidates: &[Vec<u8>],
    warnings: &mut Vec<String>,
) -> Option<ParsedTst> {
    match parse_timestamp_token_inner(token_der, extra_candidates) {
        Ok(p) => Some(p),
        Err(e) => {
            warnings.push(format!("Token decoding failed: {e}"));
            None
        }
    }
}

fn parse_timestamp_token_inner(
    token_der: &[u8],
    extra_candidates: &[Vec<u8>],
) -> Result<ParsedTst> {
    let ci = parse_der(token_der)?;
    if ci.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Not a ContentInfo SEQUENCE.".into()));
    }
    let ci_fields = ci.children()?;
    if ci_fields.len() < 2 || ci_fields[0].tag != TAG_OID {
        return Err(MmrError::InvalidData("Invalid ContentInfo.".into()));
    }
    let ct = decode_oid(ci_fields[0].content)?;
    if ct != OID_SIGNED_DATA {
        return Err(MmrError::InvalidData(format!("Expected SignedData OID, got {ct}.")));
    }
    let sd = parse_der(ci_fields[1].content)?;
    let sd_fields = sd.children()?;
    if sd_fields.len() < 4 {
        return Err(MmrError::InvalidData("SignedData too short.".into()));
    }

    let encap = sd_fields[2].children()?;
    if encap.len() < 2 || decode_oid(encap[0].content)? != OID_TST_INFO {
        return Err(MmrError::InvalidData("Expected TSTInfo encapContentInfo.".into()));
    }
    let econtent = encap[1].children()?;
    if econtent.is_empty() || econtent[0].tag != TAG_OCTET_STRING {
        return Err(MmrError::InvalidData("Missing TSTInfo OCTET STRING.".into()));
    }
    let tst_info_der = econtent[0].content.to_vec();

    let tst_node = parse_der(&tst_info_der)?;
    let tst_fields = tst_node.children()?;
    if tst_fields.len() < 5 {
        return Err(MmrError::InvalidData("TSTInfo too short.".into()));
    }
    let msg_imprint = tst_fields[2].children()?;
    if msg_imprint.len() != 2 || msg_imprint[1].tag != TAG_OCTET_STRING {
        return Err(MmrError::InvalidData("Invalid MessageImprint.".into()));
    }
    let hash_alg_oid = decode_oid(msg_imprint[0].children()?[0].content)?;
    let hashed_message = msg_imprint[1].content.to_vec();
    let timestamp = decode_generalized_time(tst_fields[4].content)?;

    let mut nonce = None;
    for f in &tst_fields[5..] {
        if f.tag == TAG_INTEGER {
            nonce = Some(f.content.to_vec());
            break;
        }
    }

    let mut certs_der = Vec::new();
    let mut signer_info = None;
    for f in &sd_fields[3..] {
        if f.tag_class == 2 && f.tag_number == 0 {
            for cert_node in f.children()? {
                certs_der.push(cert_node.raw.to_vec());
            }
        } else if f.tag == TAG_SET {
            let sis = f.children()?;
            if !sis.is_empty() {
                signer_info = Some(parse_signer_info(&sis[0])?);
            }
        }
    }

    let mut all_certs = certs_der.clone();
    all_certs.extend_from_slice(extra_candidates);
    let signer_cert_der = signer_info
        .as_ref()
        .and_then(|si| match_signer_cert(si, &all_certs));

    Ok(ParsedTst {
        hash_alg_oid,
        hashed_message,
        timestamp,
        nonce,
        tst_info_der,
        certs_der,
        signer_cert_der,
        signer_info,
    })
}

fn parse_signer_info(node: &DerNode<'_>) -> Result<ParsedSignerInfo> {
    let fields = node.children()?;
    if fields.len() < 5 {
        return Err(MmrError::InvalidData("SignerInfo too short.".into()));
    }
    let mut idx = 1usize; // skip version
    let sid = &fields[idx];
    idx += 1;

    let (sid_issuer_der, sid_serial, sid_ski) = if sid.tag == TAG_SEQUENCE {
        let parts = sid.children()?;
        (
            Some(parts[0].raw.to_vec()),
            Some(parts[1].content.to_vec()),
            None,
        )
    } else if sid.tag_class == 2 && sid.tag_number == 0 {
        (None, None, Some(sid.content.to_vec()))
    } else {
        return Err(MmrError::InvalidData("Unsupported SignerIdentifier.".into()));
    };

    let digest_alg_oid = decode_oid(fields[idx].children()?[0].content)?;
    idx += 1;

    let signed_attrs_raw =
        if idx < fields.len() && fields[idx].tag_class == 2 && fields[idx].tag_number == 0 {
            let raw = fields[idx].content.to_vec();
            idx += 1;
            Some(raw)
        } else {
            None
        };

    let sig_alg_oid = decode_oid(fields[idx].children()?[0].content)?;
    idx += 1;
    let signature = fields[idx].content.to_vec();

    Ok(ParsedSignerInfo {
        sid_issuer_der,
        sid_serial,
        sid_ski,
        digest_alg_oid,
        signed_attrs_raw,
        sig_alg_oid,
        signature,
    })
}

fn match_signer_cert(si: &ParsedSignerInfo, certs: &[Vec<u8>]) -> Option<Vec<u8>> {
    for cert_der in certs {
        let Ok(root) = parse_der(cert_der) else {
            continue;
        };
        let Ok(root_fields) = root.children() else {
            continue;
        };
        let Ok(tbs) = root_fields[0].children() else {
            continue;
        };
        let mut idx = 0usize;
        if tbs[0].tag_class == 2 && tbs[0].tag_number == 0 {
            idx += 1;
        }
        let cert_serial = tbs[idx].content;
        idx += 2; // serial + sigAlg
        let cert_issuer = tbs[idx].raw;

        if let (Some(issuer), Some(serial)) = (&si.sid_issuer_der, &si.sid_serial) {
            if cert_issuer == issuer.as_slice()
                && normalize_uint(cert_serial) == normalize_uint(serial)
            {
                return Some(cert_der.clone());
            }
        } else if let Some(ref ski) = si.sid_ski {
            for f in &tbs {
                if f.tag_class == 2 && f.tag_number == 3 {
                    if let Ok(ext_wrap) = f.children() {
                        if let Ok(exts) = ext_wrap[0].children() {
                            for ext in exts {
                                if let Ok(ef) = ext.children() {
                                    if decode_oid(ef[0].content).ok().as_deref() == Some(OID_EXT_SKI)
                                    {
                                        if let Ok(ski_node) = parse_der(ef[ef.len() - 1].content) {
                                            if ski_node.content == ski.as_slice() {
                                                return Some(cert_der.clone());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if certs.len() == 1 {
        Some(certs[0].clone())
    } else {
        None
    }
}

fn normalize_uint(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

fn verify_parsed_token_for_hash(
    parsed: ParsedTst,
    expected_hash: &[u8],
    trust_anchors_der: Option<&[Vec<u8>]>,
    extra_candidates_der: &[Vec<u8>],
    mut warnings: Vec<String>,
) -> TsaVerifyResult {
    let fail = |warnings: Vec<String>| TsaVerifyResult {
        valid: false,
        timestamp: None,
        signer_certificate_der: None,
        signer_subject: None,
        signer_not_after: None,
        warnings,
    };

    if !fixed_time_eq(&parsed.hashed_message, expected_hash) {
        warnings.push("Token signature verification against data hash failed (messageImprint mismatch).".into());
        return fail(warnings);
    }

    let Some(ref si) = parsed.signer_info else {
        warnings.push("Token has no SignerInfo.".into());
        return fail(warnings);
    };

    let Some(ref cert_der) = parsed.signer_cert_der else {
        warnings.push("Token signature verification failed: signer certificate not found.".into());
        return fail(warnings);
    };

    let Some(digest_alg) = HashAlgorithm::from_oid(&si.digest_alg_oid) else {
        warnings.push(format!("Unsupported CMS digest algorithm OID: {}", si.digest_alg_oid));
        return fail(warnings);
    };

    let data_to_verify = if let Some(ref attrs_raw) = si.signed_attrs_raw {
        let computed = digest_alg.hash(&parsed.tst_info_der);
        let Ok(attr_nodes) = crate::signing::asn1::parse_der_children(attrs_raw) else {
            warnings.push("Malformed CMS signedAttrs.".into());
            return fail(warnings);
        };
        let mut found_md = false;
        for attr in attr_nodes {
            if let Ok(parts) = attr.children() {
                if parts.len() >= 2
                    && decode_oid(parts[0].content).ok().as_deref() == Some(OID_MESSAGE_DIGEST)
                {
                    if let Ok(vals) = parts[1].children() {
                        if !vals.is_empty() && vals[0].tag == TAG_OCTET_STRING {
                            if !fixed_time_eq(vals[0].content, &computed) {
                                warnings.push("CMS signedAttrs messageDigest mismatch.".into());
                                return fail(warnings);
                            }
                            found_md = true;
                            break;
                        }
                    }
                }
            }
        }
        if !found_md {
            warnings.push("CMS signedAttrs missing messageDigest attribute.".into());
            return fail(warnings);
        }
        der_wrap(TAG_SET, attrs_raw)
    } else {
        parsed.tst_info_der.clone()
    };

    let Ok((_, x509_cert)) = X509Certificate::from_der(cert_der) else {
        warnings.push("Failed to parse TSA signer certificate.".into());
        return fail(warnings);
    };

    let sig_ok = verify_signature_by_oid(
        x509_cert.public_key().raw,
        &si.sig_alg_oid,
        Some(digest_alg),
        &data_to_verify,
        &si.signature,
    );
    if !sig_ok {
        warnings.push("Token signature verification against data hash failed.".into());
        return fail(warnings);
    }

    if !cert_valid_at(&x509_cert, parsed.timestamp) {
        warnings.push(format!(
            "TSA signer certificate not valid at timestamp {}.",
            parsed.timestamp.to_rfc3339()
        ));
        return fail(warnings);
    }

    if let Some(anchors) = trust_anchors_der {
        if !anchors.is_empty() {
            let mut all_extras = parsed.certs_der.clone();
            all_extras.extend_from_slice(extra_candidates_der);
            if !validate_certificate_chain(
                cert_der,
                parsed.timestamp,
                anchors,
                &all_extras,
                &mut warnings,
            ) {
                return fail(warnings);
            }
        }
    }

    let subject = x509_cert.subject().to_string();
    let not_after = DateTime::<Utc>::from_timestamp(x509_cert.validity().not_after.timestamp(), 0);

    TsaVerifyResult {
        valid: true,
        timestamp: Some(parsed.timestamp),
        signer_certificate_der: Some(cert_der.clone()),
        signer_subject: Some(subject),
        signer_not_after: not_after,
        warnings,
    }
}

pub fn verify_signature_by_oid(
    spki_der: &[u8],
    sig_alg_oid: &str,
    cms_digest_alg: Option<HashAlgorithm>,
    data: &[u8],
    signature: &[u8],
) -> bool {
    match sig_alg_oid {
        OID_ECDSA_SHA256 | OID_ECDSA_SHA384 | OID_ECDSA_SHA512 | OID_ED25519 | OID_ED448 => {
            SoftwareLocalVerifier::from_spki_der(spki_der, Some(sig_alg_oid))
                .map(|v| v.verify(data, signature))
                .unwrap_or(false)
        }
        OID_EC_PUBLIC_KEY => SoftwareLocalVerifier::from_spki_der(spki_der, None)
            .map(|v| v.verify(data, signature))
            .unwrap_or(false),
        oid if oid.starts_with("2.16.840.1.101.3.4.3.") => {
            SoftwareLocalVerifier::from_spki_der(spki_der, Some(oid))
                .map(|v| v.verify(data, signature))
                .unwrap_or(false)
        }
        OID_SHA256_RSA | OID_SHA384_RSA | OID_SHA512_RSA | OID_RSA_ENCRYPTION => {
            let Ok(pub_key) = RsaPublicKey::from_public_key_der(spki_der) else {
                return false;
            };
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return false;
            };
            let h = match sig_alg_oid {
                OID_SHA256_RSA => HashAlgorithm::Sha256,
                OID_SHA384_RSA => HashAlgorithm::Sha384,
                OID_SHA512_RSA => HashAlgorithm::Sha512,
                _ => cms_digest_alg.unwrap_or(HashAlgorithm::Sha256),
            };
            match h {
                HashAlgorithm::Sha256 => {
                    RsaPkcs1v15Vk::<sha2::Sha256>::new(pub_key).verify(data, &sig).is_ok()
                }
                HashAlgorithm::Sha384 => {
                    RsaPkcs1v15Vk::<sha2::Sha384>::new(pub_key).verify(data, &sig).is_ok()
                }
                HashAlgorithm::Sha512 => {
                    RsaPkcs1v15Vk::<sha2::Sha512>::new(pub_key).verify(data, &sig).is_ok()
                }
                _ => false,
            }
        }
        OID_RSA_PSS => {
            let Ok(pub_key) = RsaPublicKey::from_public_key_der(spki_der) else {
                return false;
            };
            let Ok(sig) = rsa::pss::Signature::try_from(signature) else {
                return false;
            };
            match cms_digest_alg.unwrap_or(HashAlgorithm::Sha256) {
                HashAlgorithm::Sha256 => {
                    RsaPssVk::<sha2::Sha256>::new(pub_key).verify(data, &sig).is_ok()
                }
                HashAlgorithm::Sha384 => {
                    RsaPssVk::<sha2::Sha384>::new(pub_key).verify(data, &sig).is_ok()
                }
                HashAlgorithm::Sha512 => {
                    RsaPssVk::<sha2::Sha512>::new(pub_key).verify(data, &sig).is_ok()
                }
                _ => false,
            }
        }
        _ => SoftwareLocalVerifier::from_spki_der(spki_der, None)
            .map(|v| v.verify(data, signature))
            .unwrap_or(false),
    }
}
