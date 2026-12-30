use std::path::Path;
#[cfg(feature = "http")]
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
use crate::signing::algorithm::{HashAlgorithm, SignatureAlgorithm};
use crate::signing::asn1::{
    DerNode, MAX_UNTRUSTED_FILE_BYTES, TAG_BIT_STRING, TAG_GENERALIZED_TIME, TAG_INTEGER,
    TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET, decode_generalized_time, decode_integer_i64,
    decode_oid, der_wrap, parse_der, parse_der_children, parse_pem_blocks, read_file_bounded,
    validate_der_depth,
};
#[cfg(feature = "http")]
use crate::signing::asn1::{
    der_algorithm_identifier, der_boolean, der_integer_u64, der_integer_unsigned_bytes,
    der_octet_string, der_oid, der_sequence,
};
use crate::signing::local_signer::{LocalVerifier, SoftwareLocalVerifier};

/// Maximum permitted HTTP response body size from a TSA (4 MiB).
pub const MAX_TSA_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_RSA: &str = "1.2.840.113549.1.1.13";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_EXT_SKI: &str = "2.5.29.14";
const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_SAN: &str = "2.5.29.17";
const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_EXT_AKI: &str = "2.5.29.35";
const OID_EXT_EKU: &str = "2.5.29.37";
const OID_KP_TIMESTAMPING: &str = "1.3.6.1.5.5.7.3.8";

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
    sig_alg_raw: Vec<u8>,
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
    validate_certificate_chain_inner(
        leaf_der,
        at_time,
        trust_anchors_der,
        extra_candidates_der,
        false,
        warnings,
    )
}

fn validate_certificate_chain_inner(
    leaf_der: &[u8],
    at_time: DateTime<Utc>,
    trust_anchors_der: &[Vec<u8>],
    extra_candidates_der: &[Vec<u8>],
    require_tsa_eku: bool,
    warnings: &mut Vec<String>,
) -> bool {
    if trust_anchors_der.is_empty() {
        return true;
    }

    if validate_der_depth(leaf_der).is_err() {
        warnings.push("Leaf X.509 certificate exceeds ASN.1 depth limit or is malformed.".into());
        return false;
    }
    let Ok((rem, leaf)) = X509Certificate::from_der(leaf_der) else {
        warnings.push("Failed to parse leaf X.509 certificate.".into());
        return false;
    };
    if !rem.is_empty() {
        warnings.push("Leaf X.509 certificate has unexpected trailing bytes.".into());
        return false;
    }

    if !cert_valid_at(&leaf, at_time) {
        warnings.push(format!(
            "Certificate '{}' is not valid at {}.",
            leaf.subject(),
            at_time.to_rfc3339()
        ));
        return false;
    }

    if !validate_leaf_extensions(&leaf, require_tsa_eku, warnings) {
        return false;
    }

    let mut visited: Vec<Vec<u8>> = Vec::new();
    let mut current_der = leaf_der.to_vec();
    // Number of non-self-issued intermediate CAs traversed beneath the next issuer CA.
    let mut intermediate_ca_count: u32 = 0;

    for depth in 0..10 {
        if visited.iter().any(|v| v == &current_der) {
            break;
        }
        visited.push(current_der.clone());

        let Ok((_, current)) = X509Certificate::from_der(&current_der) else {
            return false;
        };

        // Direct match with trust anchor
        for anchor_der in trust_anchors_der {
            if anchor_der == &current_der
                && let Ok((a_rem, anchor)) = X509Certificate::from_der(anchor_der)
                && a_rem.is_empty()
            {
                if !cert_valid_at(&anchor, at_time) {
                    warnings.push(format!(
                        "Trust anchor '{}' not valid at {}.",
                        anchor.subject(),
                        at_time.to_rfc3339()
                    ));
                    return false;
                }
                if depth > 0
                    && !validate_ca_extensions(&anchor, intermediate_ca_count, true, warnings)
                {
                    return false;
                }
                return true;
            }
        }

        // Issued directly by a trust anchor
        for anchor_der in trust_anchors_der {
            if validate_der_depth(anchor_der).is_err() {
                continue;
            }
            if let Ok((a_rem, anchor)) = X509Certificate::from_der(anchor_der)
                && a_rem.is_empty()
                && current.issuer() == anchor.subject()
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
                if !validate_ca_extensions(&anchor, intermediate_ca_count, true, warnings) {
                    return false;
                }
                return true;
            }
        }

        // Intermediate CA step
        let mut next: Option<Vec<u8>> = None;
        for cand_der in extra_candidates_der {
            if visited.iter().any(|v| v == cand_der) {
                continue;
            }
            if validate_der_depth(cand_der).is_err() {
                continue;
            }
            if let Ok((c_rem, cand)) = X509Certificate::from_der(cand_der)
                && c_rem.is_empty()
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
                if !validate_ca_extensions(&cand, intermediate_ca_count, false, warnings) {
                    return false;
                }
                if cand.subject() != cand.issuer() {
                    intermediate_ca_count = intermediate_ca_count.saturating_add(1);
                }
                next = Some(cand_der.clone());
                break;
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

fn check_critical_extensions(cert: &X509Certificate<'_>, warnings: &mut Vec<String>) -> bool {
    for ext in cert.extensions() {
        if !ext.critical {
            continue;
        }
        let oid = ext.oid.to_id_string();
        if !matches!(
            oid.as_str(),
            OID_EXT_KEY_USAGE
                | OID_EXT_BASIC_CONSTRAINTS
                | OID_EXT_EKU
                | OID_EXT_SKI
                | OID_EXT_AKI
                | OID_EXT_SAN
        ) {
            warnings.push(format!(
                "Certificate '{}' contains unrecognized critical extension {oid}.",
                cert.subject()
            ));
            return false;
        }
    }
    true
}

fn has_tsa_eku(cert: &X509Certificate<'_>) -> bool {
    match cert.extended_key_usage() {
        Ok(Some(eku)) => {
            eku.value.time_stamping
                || eku
                    .value
                    .other
                    .iter()
                    .any(|o| o.to_id_string() == OID_KP_TIMESTAMPING)
        }
        _ => false,
    }
}

fn validate_leaf_extensions(
    leaf: &X509Certificate<'_>,
    require_tsa_eku: bool,
    warnings: &mut Vec<String>,
) -> bool {
    if !check_critical_extensions(leaf, warnings) {
        return false;
    }

    if let Ok(Some(ku)) = leaf.key_usage()
        && !ku.value.digital_signature()
    {
        warnings.push(format!(
            "Leaf certificate '{}' KeyUsage does not include digitalSignature.",
            leaf.subject()
        ));
        return false;
    }

    if require_tsa_eku && !has_tsa_eku(leaf) {
        warnings.push(format!(
            "TSA certificate '{}' is missing required ExtendedKeyUsage id-kp-timeStamping ({OID_KP_TIMESTAMPING}).",
            leaf.subject()
        ));
        return false;
    }

    true
}

fn validate_ca_extensions(
    ca: &X509Certificate<'_>,
    intermediate_ca_count: u32,
    is_trust_anchor: bool,
    warnings: &mut Vec<String>,
) -> bool {
    if !check_critical_extensions(ca, warnings) {
        return false;
    }

    match ca.basic_constraints() {
        Ok(Some(bc)) => {
            if !bc.value.ca {
                warnings.push(format!(
                    "Issuer certificate '{}' BasicConstraints.cA is false.",
                    ca.subject()
                ));
                return false;
            }
            if let Some(max_len) = bc.value.path_len_constraint
                && intermediate_ca_count > max_len
            {
                warnings.push(format!(
                    "Issuer certificate '{}' pathLenConstraint ({max_len}) violated ({intermediate_ca_count} intermediate CAs).",
                    ca.subject()
                ));
                return false;
            }
        }
        Ok(None) => {
            if !is_trust_anchor {
                warnings.push(format!(
                    "Intermediate CA '{}' is missing BasicConstraints extension.",
                    ca.subject()
                ));
                return false;
            }
        }
        Err(_) => {
            warnings.push(format!(
                "Issuer certificate '{}' has malformed BasicConstraints.",
                ca.subject()
            ));
            return false;
        }
    }

    if let Ok(Some(ku)) = ca.key_usage()
        && !ku.value.key_cert_sign()
    {
        warnings.push(format!(
            "CA certificate '{}' KeyUsage does not include keyCertSign.",
            ca.subject()
        ));
        return false;
    }

    true
}

pub fn cert_validity_bounds(cert_der: &[u8]) -> Result<(DateTime<Utc>, DateTime<Utc>, String)> {
    validate_der_depth(cert_der)?;
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| MmrError::InvalidData(format!("Invalid X.509 certificate: {e}")))?;
    if !rem.is_empty() {
        return Err(MmrError::InvalidData(
            "X.509 certificate has trailing bytes.".into(),
        ));
    }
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
    if root.tag != TAG_SEQUENCE {
        return false;
    }
    let Ok(fields) = root.children() else {
        return false;
    };
    if fields.len() != 3 || fields[2].tag != TAG_BIT_STRING {
        return false;
    }
    let tbs_raw = fields[0].raw;
    let Ok(sig_alg_fields) = fields[1].children() else {
        return false;
    };
    let Some(sig_alg_oid_node) = sig_alg_fields.first().filter(|n| n.tag == TAG_OID) else {
        return false;
    };
    let Ok(sig_alg_oid) = decode_oid(sig_alg_oid_node.content) else {
        return false;
    };
    let bit_str = fields[2].content;
    if bit_str.is_empty() || bit_str[0] != 0 {
        return false;
    }
    let sig_bytes = &bit_str[1..];
    verify_signature_by_oid_with_params(
        issuer_spki_der,
        &sig_alg_oid,
        Some(fields[1].raw),
        None,
        tbs_raw,
        sig_bytes,
    )
}

/// HTTP client and offline verifier for RFC 3161 Timestamp Authorities.
pub struct Rfc3161TimestampClient {
    #[cfg(feature = "http")]
    tsa_url: String,
    #[cfg(feature = "http")]
    http: reqwest::Client,
}

impl Rfc3161TimestampClient {
    #[cfg(feature = "http")]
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

    #[cfg(feature = "http")]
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

    #[cfg(feature = "http")]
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

        let mut resp = self
            .http
            .post(&self.tsa_url)
            .header("Content-Type", "application/timestamp-query")
            .body(req_der)
            .send()
            .await
            .map_err(|e| MmrError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(MmrError::Http(format!(
                "TSA returned HTTP {}",
                resp.status()
            )));
        }
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            });
        if ct.as_deref() != Some("application/timestamp-reply") {
            return Err(MmrError::InvalidData(format!(
                "TSA returned wrong content-type: {ct:?}"
            )));
        }

        if let Some(cl) = resp.content_length()
            && cl > MAX_TSA_RESPONSE_BYTES as u64
        {
            return Err(MmrError::InvalidData(format!(
                "TSA response Content-Length {cl} exceeds limit {MAX_TSA_RESPONSE_BYTES}."
            )));
        }

        let mut resp_bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| MmrError::Http(e.to_string()))?
        {
            if resp_bytes.len().saturating_add(chunk.len()) > MAX_TSA_RESPONSE_BYTES {
                return Err(MmrError::InvalidData(format!(
                    "TSA response exceeds maximum allowed {MAX_TSA_RESPONSE_BYTES} bytes."
                )));
            }
            resp_bytes.extend_from_slice(&chunk);
        }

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
        let bytes = read_file_bounded(path, MAX_UNTRUSTED_FILE_BYTES)?;
        let pem = String::from_utf8(bytes)
            .map_err(|_| MmrError::InvalidData("Trust anchor PEM is not valid UTF-8.".into()))?;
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
    warnings.push(format!(
        "Unsupported hash algorithm in TSA token: {token_hash_oid}"
    ));
    None
}

/// Validates a DER-encoded RFC 3161 `TimeStampResp` and enforces exact nonce matching
/// (rejecting responses that omit the nonce per RFC 3161 §2.4.1).
pub fn extract_token_from_resp(resp_bytes: &[u8], expected_nonce: &[u8]) -> Result<Vec<u8>> {
    if resp_bytes.len() > MAX_TSA_RESPONSE_BYTES {
        return Err(MmrError::InvalidData(format!(
            "TimeStampResp size {} exceeds limit {MAX_TSA_RESPONSE_BYTES}.",
            resp_bytes.len()
        )));
    }
    let root = parse_der(resp_bytes)?;
    if root.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "TimeStampResp is not a SEQUENCE.".into(),
        ));
    }
    let items = root.children()?;
    let status_info = items
        .first()
        .ok_or_else(|| MmrError::InvalidData("Empty TimeStampResp.".into()))?;
    let pki_status = status_info.children()?;
    let status_node = pki_status
        .first()
        .filter(|n| n.tag == TAG_INTEGER)
        .ok_or_else(|| MmrError::InvalidData("Invalid PKIStatusInfo.".into()))?;
    let status = decode_integer_i64(status_node.content)?;
    if status != 0 && status != 1 {
        return Err(MmrError::InvalidData(format!(
            "TSA rejected request with PKIStatus {status}."
        )));
    }
    let token_node = items
        .get(1)
        .ok_or_else(|| MmrError::InvalidData("TimeStampResp missing timeStampToken.".into()))?;
    let token_der = token_node.raw.to_vec();
    let mut w = Vec::new();
    let parsed = parse_timestamp_token(&token_der, &[], &mut w).ok_or_else(|| {
        MmrError::InvalidData(format!("Invalid timeStampToken: {}", w.join("; ")))
    })?;
    let resp_nonce = parsed
        .nonce
        .as_deref()
        .ok_or_else(|| MmrError::InvalidData("TSA response omitted required nonce.".into()))?;
    if normalize_uint(resp_nonce) != normalize_uint(expected_nonce) {
        return Err(MmrError::InvalidData("TSA response nonce mismatch.".into()));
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
    validate_der_depth(token_der)?;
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
        return Err(MmrError::InvalidData(format!(
            "Expected SignedData OID, got {ct}."
        )));
    }
    let sd = parse_der(ci_fields[1].content)?;
    if sd.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "SignedData is not a SEQUENCE.".into(),
        ));
    }
    let sd_fields = sd.children()?;
    if sd_fields.len() < 4 {
        return Err(MmrError::InvalidData("SignedData too short.".into()));
    }

    let encap = sd_fields[2].children()?;
    if encap.len() < 2 || encap[0].tag != TAG_OID || decode_oid(encap[0].content)? != OID_TST_INFO {
        return Err(MmrError::InvalidData(
            "Expected TSTInfo encapContentInfo.".into(),
        ));
    }
    let econtent = encap[1].children()?;
    let econtent_oct = econtent
        .first()
        .filter(|n| n.tag == TAG_OCTET_STRING)
        .ok_or_else(|| MmrError::InvalidData("Missing TSTInfo OCTET STRING.".into()))?;
    let tst_info_der = econtent_oct.content.to_vec();

    validate_der_depth(&tst_info_der)?;
    let tst_node = parse_der(&tst_info_der)?;
    if tst_node.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("TSTInfo is not a SEQUENCE.".into()));
    }
    let tst_fields = tst_node.children()?;
    if tst_fields.len() < 5 {
        return Err(MmrError::InvalidData("TSTInfo too short.".into()));
    }
    let msg_imprint = tst_fields[2].children()?;
    if msg_imprint.len() != 2 || msg_imprint[1].tag != TAG_OCTET_STRING {
        return Err(MmrError::InvalidData("Invalid MessageImprint.".into()));
    }
    let hash_alg_children = msg_imprint[0].children()?;
    let hash_alg_oid_node = hash_alg_children
        .first()
        .filter(|n| n.tag == TAG_OID)
        .ok_or_else(|| MmrError::InvalidData("MessageImprint missing hashAlgorithm OID.".into()))?;
    let hash_alg_oid = decode_oid(hash_alg_oid_node.content)?;
    let hashed_message = msg_imprint[1].content.to_vec();
    if tst_fields[4].tag != TAG_GENERALIZED_TIME {
        return Err(MmrError::InvalidData(
            "TSTInfo genTime is not GeneralizedTime.".into(),
        ));
    }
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
            if let Some(first_si) = sis.first() {
                signer_info = Some(parse_signer_info(first_si)?);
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
    if node.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "SignerInfo is not a SEQUENCE.".into(),
        ));
    }
    let fields = node.children()?;
    if fields.len() < 5 {
        return Err(MmrError::InvalidData("SignerInfo too short.".into()));
    }
    let mut idx = 1usize; // skip version
    let sid = fields
        .get(idx)
        .ok_or_else(|| MmrError::InvalidData("SignerInfo missing sid.".into()))?;
    idx += 1;

    let (sid_issuer_der, sid_serial, sid_ski) = if sid.tag == TAG_SEQUENCE {
        let parts = sid.children()?;
        if parts.len() < 2 {
            return Err(MmrError::InvalidData(
                "IssuerAndSerialNumber too short.".into(),
            ));
        }
        (
            Some(parts[0].raw.to_vec()),
            Some(parts[1].content.to_vec()),
            None,
        )
    } else if sid.tag_class == 2 && sid.tag_number == 0 {
        (None, None, Some(sid.content.to_vec()))
    } else {
        return Err(MmrError::InvalidData(
            "Unsupported SignerIdentifier.".into(),
        ));
    };

    let digest_alg_node = fields
        .get(idx)
        .ok_or_else(|| MmrError::InvalidData("SignerInfo missing digestAlgorithm.".into()))?;
    let digest_alg_children = digest_alg_node.children()?;
    let digest_oid_node = digest_alg_children
        .first()
        .filter(|n| n.tag == TAG_OID)
        .ok_or_else(|| MmrError::InvalidData("SignerInfo invalid digestAlgorithm.".into()))?;
    let digest_alg_oid = decode_oid(digest_oid_node.content)?;
    idx += 1;

    let signed_attrs_raw = match fields.get(idx) {
        Some(f) if f.tag_class == 2 && f.tag_number == 0 => {
            idx += 1;
            Some(f.content.to_vec())
        }
        _ => None,
    };

    let sig_alg_node = fields
        .get(idx)
        .ok_or_else(|| MmrError::InvalidData("SignerInfo missing signatureAlgorithm.".into()))?;
    let sig_alg_children = sig_alg_node.children()?;
    let sig_alg_oid_node = sig_alg_children
        .first()
        .filter(|n| n.tag == TAG_OID)
        .ok_or_else(|| MmrError::InvalidData("SignerInfo invalid signatureAlgorithm.".into()))?;
    let sig_alg_oid = decode_oid(sig_alg_oid_node.content)?;
    let sig_alg_raw = sig_alg_node.raw.to_vec();
    idx += 1;

    let sig_node = fields
        .get(idx)
        .filter(|n| n.tag == TAG_OCTET_STRING)
        .ok_or_else(|| {
            MmrError::InvalidData("SignerInfo missing signature OCTET STRING.".into())
        })?;
    let signature = sig_node.content.to_vec();

    Ok(ParsedSignerInfo {
        sid_issuer_der,
        sid_serial,
        sid_ski,
        digest_alg_oid,
        signed_attrs_raw,
        sig_alg_oid,
        sig_alg_raw,
        signature,
    })
}

fn match_signer_cert(si: &ParsedSignerInfo, certs: &[Vec<u8>]) -> Option<Vec<u8>> {
    for cert_der in certs {
        let Ok(root) = parse_der(cert_der) else {
            continue;
        };
        if root.tag != TAG_SEQUENCE {
            continue;
        }
        let Ok(root_fields) = root.children() else {
            continue;
        };
        let Some(tbs_node) = root_fields.first() else {
            continue;
        };
        let Ok(tbs) = tbs_node.children() else {
            continue;
        };
        let mut idx = 0usize;
        if tbs
            .first()
            .is_some_and(|n| n.tag_class == 2 && n.tag_number == 0)
        {
            idx += 1;
        }
        let Some(serial_node) = tbs.get(idx) else {
            continue;
        };
        let cert_serial = serial_node.content;
        let Some(issuer_node) = tbs.get(idx + 2) else {
            continue;
        };
        let cert_issuer = issuer_node.raw;

        if let (Some(issuer), Some(serial)) = (&si.sid_issuer_der, &si.sid_serial) {
            if cert_issuer == issuer.as_slice()
                && normalize_uint(cert_serial) == normalize_uint(serial)
            {
                return Some(cert_der.clone());
            }
        } else if let Some(ref ski) = si.sid_ski {
            for f in &tbs {
                if f.tag_class == 2
                    && f.tag_number == 3
                    && let Ok(ext_wrap) = f.children()
                    && let Some(ext_seq) = ext_wrap.first()
                    && let Ok(exts) = ext_seq.children()
                {
                    for ext in exts {
                        if let Ok(ef) = ext.children()
                            && ef.len() >= 2
                            && let Some(oid_node) = ef.first()
                            && decode_oid(oid_node.content).ok().as_deref() == Some(OID_EXT_SKI)
                            && let Some(val_node) = ef.last()
                            && let Ok(ski_node) = parse_der(val_node.content)
                            && ski_node.tag == TAG_OCTET_STRING
                            && ski_node.content == ski.as_slice()
                        {
                            return Some(cert_der.clone());
                        }
                    }
                }
            }
        }
    }
    // No blind fallback to certs[0] — SignerIdentifier MUST match.
    None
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
        warnings.push(
            "Token signature verification against data hash failed (messageImprint mismatch)."
                .into(),
        );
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
        warnings.push(format!(
            "Unsupported CMS digest algorithm OID: {}",
            si.digest_alg_oid
        ));
        return fail(warnings);
    };

    let data_to_verify = if let Some(ref attrs_raw) = si.signed_attrs_raw {
        let computed = digest_alg.hash(&parsed.tst_info_der);
        let Ok(attr_nodes) = parse_der_children(attrs_raw) else {
            warnings.push("Malformed CMS signedAttrs.".into());
            return fail(warnings);
        };
        let mut found_md = false;
        let mut found_ct = false;
        for attr in attr_nodes {
            if let Ok(parts) = attr.children()
                && parts.len() >= 2
                && parts[0].tag == TAG_OID
                && let Ok(attr_oid) = decode_oid(parts[0].content)
                && let Ok(vals) = parts[1].children()
                && let Some(first_val) = vals.first()
            {
                if attr_oid == OID_MESSAGE_DIGEST && first_val.tag == TAG_OCTET_STRING {
                    if !fixed_time_eq(first_val.content, &computed) {
                        warnings.push("CMS signedAttrs messageDigest mismatch.".into());
                        return fail(warnings);
                    }
                    found_md = true;
                } else if attr_oid == OID_CONTENT_TYPE && first_val.tag == TAG_OID {
                    if decode_oid(first_val.content).ok().as_deref() != Some(OID_TST_INFO) {
                        warnings.push(
                            "CMS signedAttrs contentType does not match id-ct-TSTInfo.".into(),
                        );
                        return fail(warnings);
                    }
                    found_ct = true;
                }
            }
        }
        if !found_md {
            warnings.push("CMS signedAttrs missing messageDigest attribute.".into());
            return fail(warnings);
        }
        if !found_ct {
            warnings.push("CMS signedAttrs missing mandatory contentType attribute.".into());
            return fail(warnings);
        }
        der_wrap(TAG_SET, attrs_raw)
    } else {
        parsed.tst_info_der.clone()
    };

    let Ok((rem, x509_cert)) = X509Certificate::from_der(cert_der) else {
        warnings.push("Failed to parse TSA signer certificate.".into());
        return fail(warnings);
    };
    if !rem.is_empty() {
        warnings.push("TSA signer certificate has trailing bytes.".into());
        return fail(warnings);
    }

    let sig_ok = verify_signature_by_oid_with_params(
        x509_cert.public_key().raw,
        &si.sig_alg_oid,
        Some(&si.sig_alg_raw),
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

    if let Some(anchors) = trust_anchors_der
        && !anchors.is_empty()
    {
        let mut all_extras = parsed.certs_der.clone();
        all_extras.extend_from_slice(extra_candidates_der);
        if !validate_certificate_chain_inner(
            cert_der,
            parsed.timestamp,
            anchors,
            &all_extras,
            true,
            &mut warnings,
        ) {
            return fail(warnings);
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

struct ParsedRsaPssParams {
    hash_alg: HashAlgorithm,
    salt_len: usize,
}

fn parse_rsa_pss_params(alg_id_raw: &[u8]) -> Option<ParsedRsaPssParams> {
    let seq = parse_der(alg_id_raw).ok()?;
    if seq.tag != TAG_SEQUENCE {
        return None;
    }
    let fields = seq.children().ok()?;
    let params_node = fields.get(1)?;
    if params_node.tag != TAG_SEQUENCE {
        return None;
    }

    let mut hash_oid: Option<String> = None;
    let mut mgf1_hash_oid: Option<String> = None;
    let mut salt_len: Option<usize> = None;

    for field in params_node.children().ok()? {
        if field.tag_class != 2 {
            return None;
        }
        match field.tag_number {
            0 => {
                // [0] EXPLICIT HashAlgorithm (AlgorithmIdentifier)
                let inner = field.children().ok()?;
                let alg_id = inner.first()?;
                let alg_parts = alg_id.children().ok()?;
                let oid_node = alg_parts.first().filter(|n| n.tag == TAG_OID)?;
                hash_oid = Some(decode_oid(oid_node.content).ok()?);
            }
            1 => {
                // [1] EXPLICIT MaskGenAlgorithm (id-mgf1 + HashAlgorithm)
                let inner = field.children().ok()?;
                let alg_id = inner.first()?;
                let alg_parts = alg_id.children().ok()?;
                let mgf_oid = decode_oid(alg_parts.first()?.content).ok()?;
                if mgf_oid != OID_MGF1 {
                    return None;
                }
                let mgf_param = alg_parts.get(1)?;
                let mgf_hash_parts = mgf_param.children().ok()?;
                mgf1_hash_oid = Some(decode_oid(mgf_hash_parts.first()?.content).ok()?);
            }
            2 => {
                // [2] EXPLICIT INTEGER (saltLength)
                let inner = field.children().ok()?;
                let int_node = inner.first().filter(|n| n.tag == TAG_INTEGER)?;
                let val = decode_integer_i64(int_node.content).ok()?;
                if !(0..=512).contains(&val) {
                    return None;
                }
                salt_len = Some(val as usize);
            }
            3 => {
                // [3] EXPLICIT INTEGER (trailerField == 1)
                let inner = field.children().ok()?;
                let int_node = inner.first().filter(|n| n.tag == TAG_INTEGER)?;
                if decode_integer_i64(int_node.content).ok()? != 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }

    // RFC 4055 defaults are SHA-1 (which we reject as weak); require explicit SHA-256/384/512.
    let hash_alg = HashAlgorithm::from_oid(hash_oid.as_deref()?)?;
    if let Some(ref m_oid) = mgf1_hash_oid
        && m_oid != hash_alg.oid()
    {
        return None;
    }

    let default_salt = match hash_alg {
        HashAlgorithm::Sha256 => 32,
        HashAlgorithm::Sha384 => 48,
        HashAlgorithm::Sha512 => 64,
        _ => return None,
    };

    Some(ParsedRsaPssParams {
        hash_alg,
        salt_len: salt_len.unwrap_or(default_salt),
    })
}

pub fn verify_signature_by_oid(
    spki_der: &[u8],
    sig_alg_oid: &str,
    cms_digest_alg: Option<HashAlgorithm>,
    data: &[u8],
    signature: &[u8],
) -> bool {
    verify_signature_by_oid_with_params(
        spki_der,
        sig_alg_oid,
        None,
        cms_digest_alg,
        data,
        signature,
    )
}

fn verify_signature_by_oid_with_params(
    spki_der: &[u8],
    sig_alg_oid: &str,
    sig_alg_raw: Option<&[u8]>,
    cms_digest_alg: Option<HashAlgorithm>,
    data: &[u8],
    signature: &[u8],
) -> bool {
    if SignatureAlgorithm::from_oid(sig_alg_oid).is_some() {
        return SoftwareLocalVerifier::from_spki_der(spki_der, Some(sig_alg_oid))
            .map(|v| v.verify(data, signature))
            .unwrap_or(false);
    }

    match sig_alg_oid {
        OID_EC_PUBLIC_KEY => SoftwareLocalVerifier::from_spki_der(spki_der, None)
            .ok()
            .filter(|v| v.algorithm().is_ecdsa())
            .is_some_and(|v| v.verify(data, signature)),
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
                _ => match cms_digest_alg {
                    Some(alg) => alg,
                    None => return false,
                },
            };
            match h {
                HashAlgorithm::Sha256 => RsaPkcs1v15Vk::<sha2::Sha256>::new(pub_key)
                    .verify(data, &sig)
                    .is_ok(),
                HashAlgorithm::Sha384 => RsaPkcs1v15Vk::<sha2::Sha384>::new(pub_key)
                    .verify(data, &sig)
                    .is_ok(),
                HashAlgorithm::Sha512 => RsaPkcs1v15Vk::<sha2::Sha512>::new(pub_key)
                    .verify(data, &sig)
                    .is_ok(),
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
            let Some(pss_params) = sig_alg_raw.and_then(parse_rsa_pss_params) else {
                return false;
            };
            match pss_params.hash_alg {
                HashAlgorithm::Sha256 => {
                    RsaPssVk::<sha2::Sha256>::new_with_salt_len(pub_key, pss_params.salt_len)
                        .verify(data, &sig)
                        .is_ok()
                }
                HashAlgorithm::Sha384 => {
                    RsaPssVk::<sha2::Sha384>::new_with_salt_len(pub_key, pss_params.salt_len)
                        .verify(data, &sig)
                        .is_ok()
                }
                HashAlgorithm::Sha512 => {
                    RsaPssVk::<sha2::Sha512>::new_with_salt_len(pub_key, pss_params.salt_len)
                        .verify(data, &sig)
                        .is_ok()
                }
                _ => false,
            }
        }
        // Unknown signature algorithm OID: fail closed (no wildcard fallback).
        _ => false,
    }
}
