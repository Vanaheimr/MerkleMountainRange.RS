//! Hybrid (Classical + Post-Quantum) composite signature wire format and key encoding (`VHRHYB01`).

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::error::{MmrError, Result};
use crate::signing::algorithm::SignatureAlgorithm;
use crate::signing::asn1::{
    TAG_BIT_STRING, TAG_OCTET_STRING, TAG_SEQUENCE, der_algorithm_identifier, der_bit_string,
    der_integer_u64, der_octet_string, der_sequence, parse_der,
};

/// Domain-separation and wire-format magic for hybrid signatures.
pub const HYBRID_MAGIC: &[u8; 8] = b"VHRHYB01";

/// Computes the domain-separated pre-image `M'` signed by both hybrid components:
/// `ASCII("VHRHYB01") || uint16_be(len(hybridOid)) || ASCII(hybridOid) || SHA-512(message)`.
pub fn compute_hybrid_preimage(hybrid_oid: &str, message: &[u8]) -> Result<Vec<u8>> {
    let oid_bytes = hybrid_oid.as_bytes();
    if oid_bytes.is_empty() || oid_bytes.len() > u16::MAX as usize {
        return Err(MmrError::InvalidArgument(format!(
            "Invalid hybrid OID length: {}",
            oid_bytes.len()
        )));
    }
    let digest = Sha512::digest(message);
    let mut preimage = Vec::with_capacity(HYBRID_MAGIC.len() + 2 + oid_bytes.len() + digest.len());
    preimage.extend_from_slice(HYBRID_MAGIC);
    preimage.extend_from_slice(&(oid_bytes.len() as u16).to_be_bytes());
    preimage.extend_from_slice(oid_bytes);
    preimage.extend_from_slice(&digest);
    Ok(preimage)
}

/// Encodes a hybrid signature as:
/// `[8B "VHRHYB01"][4B BE classicalLen][classicalSig][4B BE pqcLen][pqcSig]`.
pub fn encode_hybrid_signature(classical_sig: &[u8], pqc_sig: &[u8]) -> Result<Vec<u8>> {
    let c_len = u32::try_from(classical_sig.len())
        .map_err(|_| MmrError::InvalidArgument("Classical signature too large.".into()))?;
    let p_len = u32::try_from(pqc_sig.len())
        .map_err(|_| MmrError::InvalidArgument("PQC signature too large.".into()))?;

    let mut out =
        Vec::with_capacity(HYBRID_MAGIC.len() + 4 + classical_sig.len() + 4 + pqc_sig.len());
    out.extend_from_slice(HYBRID_MAGIC);
    out.extend_from_slice(&c_len.to_be_bytes());
    out.extend_from_slice(classical_sig);
    out.extend_from_slice(&p_len.to_be_bytes());
    out.extend_from_slice(pqc_sig);
    Ok(out)
}

/// Decodes a `VHRHYB01` hybrid signature into `(classical_sig, pqc_sig)`.
/// Rejects invalid magic, truncated lengths, empty component signatures, and trailing bytes.
pub fn decode_hybrid_signature(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    if bytes.len() < 16 || &bytes[..8] != HYBRID_MAGIC {
        return Err(MmrError::InvalidData(
            "Invalid or truncated VHRHYB01 hybrid signature.".into(),
        ));
    }

    let c_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if c_len == 0 {
        return Err(MmrError::InvalidData(
            "Hybrid signature has empty classical component.".into(),
        ));
    }
    let Some(c_end) = 12usize.checked_add(c_len) else {
        return Err(MmrError::InvalidData(
            "Hybrid classical signature length overflow.".into(),
        ));
    };
    let Some(p_len_end) = c_end.checked_add(4) else {
        return Err(MmrError::InvalidData(
            "Hybrid signature truncated before PQC length.".into(),
        ));
    };
    if p_len_end > bytes.len() {
        return Err(MmrError::InvalidData(
            "Hybrid signature truncated before PQC signature.".into(),
        ));
    }

    let p_len = u32::from_be_bytes([
        bytes[c_end],
        bytes[c_end + 1],
        bytes[c_end + 2],
        bytes[c_end + 3],
    ]) as usize;
    if p_len == 0 {
        return Err(MmrError::InvalidData(
            "Hybrid signature has empty PQC component.".into(),
        ));
    }
    let Some(p_end) = p_len_end.checked_add(p_len) else {
        return Err(MmrError::InvalidData(
            "Hybrid PQC signature length overflow.".into(),
        ));
    };
    if p_end != bytes.len() {
        return Err(MmrError::InvalidData(
            "Hybrid signature length mismatch or trailing bytes.".into(),
        ));
    }

    Ok((&bytes[12..c_end], &bytes[p_len_end..p_end]))
}

/// Encodes a hybrid `PrivateKeyInfo` DER wrapping `CompositePrivateKey ::= SEQUENCE { OCTET STRING, OCTET STRING }`.
pub fn encode_hybrid_pkcs8_der(
    alg: SignatureAlgorithm,
    classical_pkcs8_der: &[u8],
    pqc_pkcs8_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if !alg.is_hybrid() {
        return Err(MmrError::InvalidArgument(format!(
            "{alg:?} is not a hybrid algorithm."
        )));
    }
    let composite = Zeroizing::new(der_sequence(&[
        der_octet_string(classical_pkcs8_der),
        der_octet_string(pqc_pkcs8_der),
    ]));
    let pkcs8 = der_sequence(&[
        der_integer_u64(0),
        der_algorithm_identifier(alg.oid(), false)?,
        der_octet_string(&composite),
    ]);
    Ok(Zeroizing::new(pkcs8))
}

/// Extracts `(classical_pkcs8_der, pqc_pkcs8_der)` from a hybrid `PrivateKeyInfo` DER.
pub fn decode_hybrid_pkcs8_components(der: &[u8]) -> Result<(&[u8], &[u8])> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid hybrid PKCS#8 DER.".into()));
    }
    let fields = seq.children()?;
    let pk_field = fields
        .get(2)
        .filter(|n| n.tag == TAG_OCTET_STRING)
        .ok_or_else(|| {
            MmrError::InvalidData("Hybrid PKCS#8 missing privateKey OCTET STRING.".into())
        })?;

    let composite = parse_der(pk_field.content)?;
    if composite.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "Hybrid CompositePrivateKey is not a SEQUENCE.".into(),
        ));
    }
    let parts = composite.children()?;
    if parts.len() != 2 || parts[0].tag != TAG_OCTET_STRING || parts[1].tag != TAG_OCTET_STRING {
        return Err(MmrError::InvalidData(
            "Hybrid CompositePrivateKey must contain exactly 2 OCTET STRINGs.".into(),
        ));
    }
    Ok((parts[0].content, parts[1].content))
}

/// Encodes a hybrid `SubjectPublicKeyInfo` DER wrapping `CompositePublicKey ::= SEQUENCE { OCTET STRING, OCTET STRING }`.
pub fn encode_hybrid_spki_der(
    alg: SignatureAlgorithm,
    classical_spki_der: &[u8],
    pqc_spki_der: &[u8],
) -> Result<Vec<u8>> {
    if !alg.is_hybrid() {
        return Err(MmrError::InvalidArgument(format!(
            "{alg:?} is not a hybrid algorithm."
        )));
    }
    let composite = der_sequence(&[
        der_octet_string(classical_spki_der),
        der_octet_string(pqc_spki_der),
    ]);
    Ok(der_sequence(&[
        der_algorithm_identifier(alg.oid(), false)?,
        der_bit_string(&composite),
    ]))
}

/// Extracts `(classical_spki_der, pqc_spki_der)` from a hybrid `SubjectPublicKeyInfo` DER.
pub fn decode_hybrid_spki_components(der: &[u8]) -> Result<(&[u8], &[u8])> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid hybrid SPKI DER.".into()));
    }
    let fields = seq.children()?;
    if fields.len() != 2 || fields[1].tag != TAG_BIT_STRING {
        return Err(MmrError::InvalidData(
            "Hybrid SPKI must contain AlgorithmIdentifier and BIT STRING.".into(),
        ));
    }
    let bit_content = fields[1].content;
    if bit_content.first() != Some(&0) {
        return Err(MmrError::InvalidData(
            "Hybrid SPKI BIT STRING must have 0 unused bits.".into(),
        ));
    }

    let composite = parse_der(&bit_content[1..])?;
    if composite.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "Hybrid CompositePublicKey is not a SEQUENCE.".into(),
        ));
    }
    let parts = composite.children()?;
    if parts.len() != 2 || parts[0].tag != TAG_OCTET_STRING || parts[1].tag != TAG_OCTET_STRING {
        return Err(MmrError::InvalidData(
            "Hybrid CompositePublicKey must contain exactly 2 OCTET STRINGs.".into(),
        ));
    }
    Ok((parts[0].content, parts[1].content))
}
