use chrono::{DateTime, Utc};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::signing::algorithm::HashAlgorithm;
use crate::signing::local_signer::LocalVerifier;
use crate::signing::rfc3161::{
    Rfc3161TimestampClient, cert_validity_bounds, validate_certificate_chain,
    verify_signature_by_oid,
};
use crate::signing::signed_snapshot::SignedSnapshot;

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub tsa_hash_algorithm: Option<HashAlgorithm>,
    pub tsa_trust_anchors_der: Vec<Vec<u8>>,
    pub tsa_extra_candidates_der: Vec<Vec<u8>>,
    pub signer_trust_anchors_der: Vec<Vec<u8>>,
    pub signer_extra_candidates_der: Vec<Vec<u8>>,
    pub check_revocation: bool,
}

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub local_signature_valid: bool,
    pub rfc3161_token_present: bool,
    pub rfc3161_token_valid: bool,
    pub rfc3161_timestamp: Option<DateTime<Utc>>,
    pub rfc3161_signer_subject: Option<String>,
    pub signer_certificate_present: bool,
    pub signer_certificate_valid_at_sign_time: bool,
    pub signer_certificate_trusted: bool,
    pub signer_certificate_not_before: Option<DateTime<Utc>>,
    pub signer_certificate_not_after: Option<DateTime<Utc>>,
    pub warnings: Vec<String>,
}

impl VerificationResult {
    pub fn overall_valid(&self) -> bool {
        self.local_signature_valid
            && (!self.rfc3161_token_present || self.rfc3161_token_valid)
            && (!self.signer_certificate_present || self.signer_certificate_valid_at_sign_time)
            && self.signer_certificate_trusted
    }
}

pub struct SnapshotVerifier;

impl SnapshotVerifier {
    pub fn verify(
        signed: &SignedSnapshot,
        verifier: &dyn LocalVerifier,
        options: &VerifyOptions,
    ) -> VerificationResult {
        let mut warnings = Vec::new();

        if options.check_revocation {
            warnings.push(
                "Online CRL/OCSP revocation checking is not supported (failing closed).".into(),
            );
            return VerificationResult {
                local_signature_valid: false,
                rfc3161_token_present: signed.rfc3161_token.is_some(),
                rfc3161_token_valid: false,
                rfc3161_timestamp: None,
                rfc3161_signer_subject: None,
                signer_certificate_present: signed.signer_certificate_der.is_some(),
                signer_certificate_valid_at_sign_time: false,
                signer_certificate_trusted: false,
                signer_certificate_not_before: None,
                signer_certificate_not_after: None,
                warnings,
            };
        }

        let oid_matches = verifier.algorithm_oid() == signed.local_signature_algorithm_oid;
        if !oid_matches {
            warnings.push(format!(
                "Verifier OID {} differs from snapshot OID {}.",
                verifier.algorithm_oid(),
                signed.local_signature_algorithm_oid
            ));
        }

        let Ok(canonical) = signed.record_bytes() else {
            warnings.push("Failed to serialize SnapshotRecord.".into());
            return VerificationResult {
                local_signature_valid: false,
                rfc3161_token_present: signed.rfc3161_token.is_some(),
                rfc3161_token_valid: false,
                rfc3161_timestamp: None,
                rfc3161_signer_subject: None,
                signer_certificate_present: signed.signer_certificate_der.is_some(),
                signer_certificate_valid_at_sign_time: false,
                signer_certificate_trusted: false,
                signer_certificate_not_before: None,
                signer_certificate_not_after: None,
                warnings,
            };
        };

        let local_ok = oid_matches && verifier.verify(&canonical, &signed.local_signature);

        // RFC 3161
        let tsa_present = signed.rfc3161_token.as_ref().is_some_and(|t| !t.is_empty());
        let mut tsa_ok = false;
        let mut tsa_time = None;
        let mut tsa_subject = None;

        if let Some(ref token_der) = signed.rfc3161_token
            && !token_der.is_empty()
        {
            let anchors = if options.tsa_trust_anchors_der.is_empty() {
                None
            } else {
                Some(options.tsa_trust_anchors_der.as_slice())
            };
            let extras = if options.tsa_extra_candidates_der.is_empty() {
                None
            } else {
                Some(options.tsa_extra_candidates_der.as_slice())
            };
            let res = Rfc3161TimestampClient::verify_token(
                token_der,
                &canonical,
                options.tsa_hash_algorithm,
                anchors,
                extras,
            );
            warnings.extend(res.warnings);
            tsa_ok = res.valid;
            if tsa_ok {
                tsa_time = res.timestamp;
                tsa_subject = res.signer_subject;
            }
        }

        // Signer certificate lifetime, public-key binding, and trust-anchor chain
        let cert_present = signed
            .signer_certificate_der
            .as_ref()
            .is_some_and(|c| !c.is_empty());
        let mut cert_valid_at_sign = true;
        let mut cert_trusted = true;
        let mut not_before = None;
        let mut not_after = None;
        let require_signer_trust = !options.signer_trust_anchors_der.is_empty();

        if let Some(ref cert_der) = signed.signer_certificate_der {
            if !cert_der.is_empty() {
                match cert_validity_bounds(cert_der) {
                    Ok((nb, na, _)) => {
                        not_before = Some(nb);
                        not_after = Some(na);
                        let sign_time = tsa_time.unwrap_or(signed.record.created_at);
                        let lifetime_ok = sign_time >= nb && sign_time <= na;
                        if !lifetime_ok {
                            warnings.push(format!(
                                "Signer cert NotBefore={} NotAfter={} does not cover signing time {}.",
                                nb.to_rfc3339(),
                                na.to_rfc3339(),
                                sign_time.to_rfc3339()
                            ));
                        }

                        let key_matches =
                            X509Certificate::from_der(cert_der)
                                .ok()
                                .is_some_and(|(_, cert)| {
                                    verify_signature_by_oid(
                                        cert.public_key().raw,
                                        &signed.local_signature_algorithm_oid,
                                        None,
                                        &canonical,
                                        &signed.local_signature,
                                    )
                                });
                        if !key_matches {
                            warnings.push(
                                "Embedded signer certificate public key does not match the local signature."
                                    .into(),
                            );
                        }

                        cert_valid_at_sign = lifetime_ok && key_matches;

                        if require_signer_trust {
                            cert_trusted = validate_certificate_chain(
                                cert_der,
                                sign_time,
                                &options.signer_trust_anchors_der,
                                &options.signer_extra_candidates_der,
                                &mut warnings,
                            );
                        }
                    }
                    Err(e) => {
                        warnings.push(format!("Failed to parse signer certificate: {e}"));
                        cert_valid_at_sign = false;
                        if require_signer_trust {
                            cert_trusted = false;
                        }
                    }
                }
            }
        } else if require_signer_trust {
            warnings.push(
                "Signer trust anchors were provided, but snapshot contains no signer certificate."
                    .into(),
            );
            cert_trusted = false;
        }

        VerificationResult {
            local_signature_valid: local_ok,
            rfc3161_token_present: tsa_present,
            rfc3161_token_valid: tsa_ok,
            rfc3161_timestamp: tsa_time,
            rfc3161_signer_subject: tsa_subject,
            signer_certificate_present: cert_present,
            signer_certificate_valid_at_sign_time: cert_valid_at_sign,
            signer_certificate_trusted: cert_trusted,
            signer_certificate_not_before: not_before,
            signer_certificate_not_after: not_after,
            warnings,
        }
    }
}
