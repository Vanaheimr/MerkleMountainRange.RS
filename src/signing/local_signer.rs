use std::path::Path;
use std::sync::Arc;

use ed448_goldilocks_plus as ed448;
use ml_dsa::{
    ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, SigningKey as MlSigningKey,
    VerifyingKey as MlVerifyingKey,
};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use signature::{Keypair, Signer, Verifier};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{MmrError, Result};
use crate::signing::algorithm::{OID_ED448, SignatureAlgorithm};
use crate::signing::asn1::{
    MAX_UNTRUSTED_FILE_BYTES, TAG_BIT_STRING, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, decode_oid,
    der_algorithm_identifier, der_bit_string, der_integer_u64, der_octet_string, der_sequence,
    encode_pem, parse_der, parse_pem_blocks, read_file_bounded,
};
use crate::signing::hybrid::{
    compute_hybrid_preimage, decode_hybrid_pkcs8_components, decode_hybrid_signature,
    decode_hybrid_spki_components, encode_hybrid_pkcs8_der, encode_hybrid_signature,
    encode_hybrid_spki_der,
};
use crate::signing::slh_dsa::{SlhDsaKeyPair, SlhDsaPublicKey};

/// Pluggable local verifier — counterpart to `LocalSigner`.
pub trait LocalVerifier: Send + Sync {
    fn algorithm_oid(&self) -> &str;
    fn verify(&self, data: &[u8], signature: &[u8]) -> bool;
}

/// Pluggable local signer (software keys, HSM, TPM, PKCS#11, or cloud KMS).
pub trait LocalSigner: Send + Sync {
    fn algorithm_oid(&self) -> &str;
    fn certificate_der(&self) -> Option<&[u8]>;
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>>;
    fn to_verifier(&self) -> Box<dyn LocalVerifier>;
}

enum VerifierKey {
    EcdsaP256(p256::ecdsa::VerifyingKey),
    EcdsaP384(p384::ecdsa::VerifyingKey),
    EcdsaP521(p521::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Ed448(ed448::VerifyingKey),
    MlDsa44(Box<MlVerifyingKey<MlDsa44>>),
    MlDsa65(Box<MlVerifyingKey<MlDsa65>>),
    MlDsa87(Box<MlVerifyingKey<MlDsa87>>),
    SlhDsa(SlhDsaPublicKey),
    Hybrid {
        classical: Box<SoftwareLocalVerifier>,
        pqc: Box<SoftwareLocalVerifier>,
    },
}

enum SignerKey {
    EcdsaP256(p256::ecdsa::SigningKey),
    EcdsaP384(p384::ecdsa::SigningKey),
    EcdsaP521(p521::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    Ed448(Box<ed448::SigningKey>),
    MlDsa44(Box<MlSigningKey<MlDsa44>>),
    MlDsa65(Box<MlSigningKey<MlDsa65>>),
    MlDsa87(Box<MlSigningKey<MlDsa87>>),
    MlDsa44Expanded(Box<ExpandedSigningKey<MlDsa44>>, Zeroizing<Vec<u8>>),
    MlDsa65Expanded(Box<ExpandedSigningKey<MlDsa65>>, Zeroizing<Vec<u8>>),
    MlDsa87Expanded(Box<ExpandedSigningKey<MlDsa87>>, Zeroizing<Vec<u8>>),
    SlhDsa(SlhDsaKeyPair),
    Hybrid {
        classical: Box<SoftwareLocalSigner>,
        pqc: Box<SoftwareLocalSigner>,
    },
}

pub struct SoftwareLocalVerifier {
    algorithm: SignatureAlgorithm,
    key: VerifierKey,
}

impl SoftwareLocalVerifier {
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub fn load_from_pem_file<P: AsRef<Path>>(
        pem_path: P,
        expected_oid: Option<&str>,
    ) -> Result<Self> {
        let bytes = read_file_bounded(pem_path, MAX_UNTRUSTED_FILE_BYTES)?;
        let pem = String::from_utf8(bytes)
            .map_err(|_| MmrError::InvalidData("PEM file is not valid UTF-8.".into()))?;
        Self::from_spki_pem(&pem, expected_oid)
    }

    pub fn from_spki_pem(pem: &str, expected_oid: Option<&str>) -> Result<Self> {
        let blocks = parse_pem_blocks(pem)?;
        let (_, der) = blocks
            .into_iter()
            .find(|(t, _)| t == "PUBLIC KEY")
            .ok_or_else(|| MmrError::InvalidData("Missing PUBLIC KEY PEM block.".into()))?;
        Self::from_spki_der(&der, expected_oid)
    }

    pub fn from_spki_der(der: &[u8], expected_oid: Option<&str>) -> Result<Self> {
        let detected = detect_spki_algorithm(der)?;
        let alg = match expected_oid {
            Some(oid) => {
                let exp = SignatureAlgorithm::from_oid(oid).ok_or_else(|| {
                    MmrError::NotSupported(format!("Unknown signature OID: {oid}"))
                })?;
                if exp != detected && !(exp.is_ecdsa() && detected.is_ecdsa()) {
                    return Err(MmrError::InvalidData(format!(
                        "SPKI key algorithm {detected:?} does not match expected {exp:?}."
                    )));
                }
                exp
            }
            None => detected,
        };

        let key = match alg {
            SignatureAlgorithm::EcdsaP256Sha256 => VerifierKey::EcdsaP256(
                p256::ecdsa::VerifyingKey::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-256 SPKI error: {e}")))?,
            ),
            SignatureAlgorithm::EcdsaP384Sha384 => VerifierKey::EcdsaP384(
                p384::ecdsa::VerifyingKey::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-384 SPKI error: {e}")))?,
            ),
            SignatureAlgorithm::EcdsaP521Sha512 => VerifierKey::EcdsaP521(
                p521::ecdsa::VerifyingKey::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-521 SPKI error: {e}")))?,
            ),
            SignatureAlgorithm::Ed25519 => VerifierKey::Ed25519(
                ed25519_dalek::VerifyingKey::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("Ed25519 SPKI error: {e}")))?,
            ),
            SignatureAlgorithm::Ed448 => VerifierKey::Ed448(parse_ed448_spki_der(der)?),
            SignatureAlgorithm::MlDsa44 => VerifierKey::MlDsa44(Box::new(
                MlVerifyingKey::<MlDsa44>::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("ML-DSA-44 SPKI error: {e}")))?,
            )),
            SignatureAlgorithm::MlDsa65 => VerifierKey::MlDsa65(Box::new(
                MlVerifyingKey::<MlDsa65>::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("ML-DSA-65 SPKI error: {e}")))?,
            )),
            SignatureAlgorithm::MlDsa87 => VerifierKey::MlDsa87(Box::new(
                MlVerifyingKey::<MlDsa87>::from_public_key_der(der)
                    .map_err(|e| MmrError::Crypto(format!("ML-DSA-87 SPKI error: {e}")))?,
            )),
            _ if alg.is_slh_dsa() => VerifierKey::SlhDsa(SlhDsaPublicKey::from_spki_der(der)?),
            _ if alg.is_hybrid() => {
                let (classical_alg, pqc_alg) = alg.hybrid_components().unwrap();
                let (c_spki, p_spki) = decode_hybrid_spki_components(der)?;
                let classical =
                    SoftwareLocalVerifier::from_spki_der(c_spki, Some(classical_alg.oid()))?;
                let pqc = SoftwareLocalVerifier::from_spki_der(p_spki, Some(pqc_alg.oid()))?;
                VerifierKey::Hybrid {
                    classical: Box::new(classical),
                    pqc: Box::new(pqc),
                }
            }
            _ => unreachable!(),
        };

        Ok(Self {
            algorithm: alg,
            key,
        })
    }
}

impl LocalVerifier for SoftwareLocalVerifier {
    fn algorithm_oid(&self) -> &str {
        self.algorithm.oid()
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        match &self.key {
            VerifierKey::EcdsaP256(vk) => p256::ecdsa::DerSignature::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::EcdsaP384(vk) => p384::ecdsa::DerSignature::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::EcdsaP521(vk) => p521::ecdsa::DerSignature::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::Ed25519(vk) => ed25519_dalek::Signature::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::Ed448(vk) => ed448::Signature::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify_raw(&sig, data).is_ok()),
            VerifierKey::MlDsa44(vk) => ml_dsa::Signature::<MlDsa44>::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::MlDsa65(vk) => ml_dsa::Signature::<MlDsa65>::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::MlDsa87(vk) => ml_dsa::Signature::<MlDsa87>::try_from(signature)
                .ok()
                .is_some_and(|sig| vk.verify(data, &sig).is_ok()),
            VerifierKey::SlhDsa(vk) => vk.verify(data, signature),
            VerifierKey::Hybrid { classical, pqc } => {
                let Ok((c_sig, p_sig)) = decode_hybrid_signature(signature) else {
                    return false;
                };
                let Ok(preimage) = compute_hybrid_preimage(self.algorithm.oid(), data) else {
                    return false;
                };
                let c_ok = classical.verify(&preimage, c_sig);
                let p_ok = pqc.verify(&preimage, p_sig);
                c_ok && p_ok
            }
        }
    }
}

pub struct SoftwareLocalSigner {
    algorithm: SignatureAlgorithm,
    key: SignerKey,
    certificate_der: Option<Vec<u8>>,
}

impl SoftwareLocalSigner {
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub fn with_certificate_der(mut self, cert_der: Vec<u8>) -> Self {
        self.certificate_der = Some(cert_der);
        self
    }

    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self> {
        let key = match algorithm {
            SignatureAlgorithm::EcdsaP256Sha256 => {
                use p256::elliptic_curve::Generate;
                SignerKey::EcdsaP256(p256::ecdsa::SigningKey::generate())
            }
            SignatureAlgorithm::EcdsaP384Sha384 => {
                use p384::elliptic_curve::Generate;
                SignerKey::EcdsaP384(p384::ecdsa::SigningKey::generate())
            }
            SignatureAlgorithm::EcdsaP521Sha512 => {
                use p521::elliptic_curve::Generate;
                SignerKey::EcdsaP521(p521::ecdsa::SigningKey::generate())
            }
            SignatureAlgorithm::Ed25519 => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed)
                    .map_err(|e| MmrError::Crypto(format!("CSPRNG failed: {e}")))?;
                let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
                seed.zeroize();
                SignerKey::Ed25519(sk)
            }
            SignatureAlgorithm::Ed448 => {
                let mut seed = [0u8; 57];
                getrandom::fill(&mut seed)
                    .map_err(|e| MmrError::Crypto(format!("CSPRNG failed: {e}")))?;
                let sk = ed448::SigningKey::from_bytes((&seed).into());
                seed.zeroize();
                SignerKey::Ed448(Box::new(sk))
            }
            SignatureAlgorithm::MlDsa44 => {
                use ml_dsa::Generate;
                SignerKey::MlDsa44(Box::new(MlSigningKey::<MlDsa44>::generate()))
            }
            SignatureAlgorithm::MlDsa65 => {
                use ml_dsa::Generate;
                SignerKey::MlDsa65(Box::new(MlSigningKey::<MlDsa65>::generate()))
            }
            SignatureAlgorithm::MlDsa87 => {
                use ml_dsa::Generate;
                SignerKey::MlDsa87(Box::new(MlSigningKey::<MlDsa87>::generate()))
            }
            _ if algorithm.is_slh_dsa() => SignerKey::SlhDsa(SlhDsaKeyPair::generate(algorithm)?),
            _ if algorithm.is_hybrid() => {
                let (classical_alg, pqc_alg) = algorithm.hybrid_components().unwrap();
                let classical = SoftwareLocalSigner::generate(classical_alg)?;
                let pqc = SoftwareLocalSigner::generate(pqc_alg)?;
                SignerKey::Hybrid {
                    classical: Box::new(classical),
                    pqc: Box::new(pqc),
                }
            }
            _ => unreachable!(),
        };

        Ok(Self {
            algorithm,
            key,
            certificate_der: None,
        })
    }

    pub fn load_from_pem_file<P: AsRef<Path>>(
        private_pem_path: P,
        cert_pem_path: Option<&Path>,
        expected_alg: Option<SignatureAlgorithm>,
    ) -> Result<Self> {
        let bytes = read_file_bounded(private_pem_path, MAX_UNTRUSTED_FILE_BYTES)?;
        let pem = Zeroizing::new(
            String::from_utf8(bytes)
                .map_err(|_| MmrError::InvalidData("PEM file is not valid UTF-8.".into()))?,
        );
        let cert_der = match cert_pem_path {
            Some(cp) => Some(load_first_cert_der_from_pem_file(cp)?),
            None => None,
        };
        let mut signer = Self::from_pkcs8_pem(&pem, expected_alg)?;
        signer.certificate_der = cert_der;
        Ok(signer)
    }

    pub fn from_pkcs8_pem(pem: &str, expected_alg: Option<SignatureAlgorithm>) -> Result<Self> {
        let blocks = parse_pem_blocks(pem)?;
        let (_, der) = blocks
            .into_iter()
            .find(|(t, _)| t == "PRIVATE KEY")
            .ok_or_else(|| MmrError::InvalidData("Missing PRIVATE KEY PEM block.".into()))?;
        let der = Zeroizing::new(der);
        Self::from_pkcs8_der(&der, expected_alg)
    }

    pub fn from_pkcs8_der(der: &[u8], expected_alg: Option<SignatureAlgorithm>) -> Result<Self> {
        let detected = detect_pkcs8_algorithm(der)?;
        let alg = match expected_alg {
            Some(exp) => {
                if exp != detected && !(exp.is_ecdsa() && detected.is_ecdsa()) {
                    return Err(MmrError::InvalidData(format!(
                        "PEM key algorithm {detected:?} does not match expected {exp:?}."
                    )));
                }
                exp
            }
            None => detected,
        };

        let key = match alg {
            SignatureAlgorithm::EcdsaP256Sha256 => SignerKey::EcdsaP256(
                p256::ecdsa::SigningKey::from_pkcs8_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-256 PKCS#8 error: {e}")))?,
            ),
            SignatureAlgorithm::EcdsaP384Sha384 => SignerKey::EcdsaP384(
                p384::ecdsa::SigningKey::from_pkcs8_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-384 PKCS#8 error: {e}")))?,
            ),
            SignatureAlgorithm::EcdsaP521Sha512 => SignerKey::EcdsaP521(
                p521::ecdsa::SigningKey::from_pkcs8_der(der)
                    .map_err(|e| MmrError::Crypto(format!("P-521 PKCS#8 error: {e}")))?,
            ),
            SignatureAlgorithm::Ed25519 => SignerKey::Ed25519(
                ed25519_dalek::SigningKey::from_pkcs8_der(der)
                    .map_err(|e| MmrError::Crypto(format!("Ed25519 PKCS#8 error: {e}")))?,
            ),
            SignatureAlgorithm::Ed448 => SignerKey::Ed448(Box::new(parse_ed448_pkcs8_der(der)?)),
            SignatureAlgorithm::MlDsa44 => {
                if let Ok(sk) = MlSigningKey::<MlDsa44>::from_pkcs8_der(der) {
                    SignerKey::MlDsa44(Box::new(sk))
                } else if let Some(norm) = normalize_ml_dsa_seed_pkcs8(der)
                    && let Ok(sk) = MlSigningKey::<MlDsa44>::from_pkcs8_der(&norm)
                {
                    SignerKey::MlDsa44(Box::new(sk))
                } else {
                    let esk = ExpandedSigningKey::<MlDsa44>::from_pkcs8_der(der)
                        .map_err(|e| MmrError::Crypto(format!("ML-DSA-44 PKCS#8 error: {e}")))?;
                    SignerKey::MlDsa44Expanded(Box::new(esk), Zeroizing::new(der.to_vec()))
                }
            }
            SignatureAlgorithm::MlDsa65 => {
                if let Ok(sk) = MlSigningKey::<MlDsa65>::from_pkcs8_der(der) {
                    SignerKey::MlDsa65(Box::new(sk))
                } else if let Some(norm) = normalize_ml_dsa_seed_pkcs8(der)
                    && let Ok(sk) = MlSigningKey::<MlDsa65>::from_pkcs8_der(&norm)
                {
                    SignerKey::MlDsa65(Box::new(sk))
                } else {
                    let esk = ExpandedSigningKey::<MlDsa65>::from_pkcs8_der(der)
                        .map_err(|e| MmrError::Crypto(format!("ML-DSA-65 PKCS#8 error: {e}")))?;
                    SignerKey::MlDsa65Expanded(Box::new(esk), Zeroizing::new(der.to_vec()))
                }
            }
            SignatureAlgorithm::MlDsa87 => {
                if let Ok(sk) = MlSigningKey::<MlDsa87>::from_pkcs8_der(der) {
                    SignerKey::MlDsa87(Box::new(sk))
                } else if let Some(norm) = normalize_ml_dsa_seed_pkcs8(der)
                    && let Ok(sk) = MlSigningKey::<MlDsa87>::from_pkcs8_der(&norm)
                {
                    SignerKey::MlDsa87(Box::new(sk))
                } else {
                    let esk = ExpandedSigningKey::<MlDsa87>::from_pkcs8_der(der)
                        .map_err(|e| MmrError::Crypto(format!("ML-DSA-87 PKCS#8 error: {e}")))?;
                    SignerKey::MlDsa87Expanded(Box::new(esk), Zeroizing::new(der.to_vec()))
                }
            }
            _ if alg.is_slh_dsa() => SignerKey::SlhDsa(SlhDsaKeyPair::from_pkcs8_der(der)?),
            _ if alg.is_hybrid() => {
                let (classical_alg, pqc_alg) = alg.hybrid_components().unwrap();
                let (c_der, p_der) = decode_hybrid_pkcs8_components(der)?;
                let classical = SoftwareLocalSigner::from_pkcs8_der(c_der, Some(classical_alg))?;
                let pqc = SoftwareLocalSigner::from_pkcs8_der(p_der, Some(pqc_alg))?;
                SignerKey::Hybrid {
                    classical: Box::new(classical),
                    pqc: Box::new(pqc),
                }
            }
            _ => unreachable!(),
        };

        Ok(Self {
            algorithm: alg,
            key,
            certificate_der: None,
        })
    }

    pub fn export_private_key_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.key {
            SignerKey::EcdsaP256(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::EcdsaP384(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::EcdsaP521(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::Ed25519(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::Ed448(sk) => encode_ed448_pkcs8_der(sk),
            SignerKey::MlDsa44(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa65(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa87(sk) => sk
                .to_pkcs8_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa44Expanded(_, der)
            | SignerKey::MlDsa65Expanded(_, der)
            | SignerKey::MlDsa87Expanded(_, der) => Ok(Zeroizing::new(der.to_vec())),
            SignerKey::SlhDsa(kp) => Ok(Zeroizing::new(kp.to_pkcs8_der()?)),
            SignerKey::Hybrid { classical, pqc } => {
                let c_der = classical.export_private_key_der()?;
                let p_der = pqc.export_private_key_der()?;
                encode_hybrid_pkcs8_der(self.algorithm, &c_der, &p_der)
            }
        }
    }

    pub fn export_public_key_der(&self) -> Result<Vec<u8>> {
        match &self.key {
            SignerKey::EcdsaP256(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::EcdsaP384(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::EcdsaP521(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::Ed25519(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::Ed448(sk) => encode_ed448_spki_der(&sk.verifying_key()),
            SignerKey::MlDsa44(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa65(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa87(sk) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa44Expanded(sk, _) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa65Expanded(sk, _) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::MlDsa87Expanded(sk, _) => sk
                .verifying_key()
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| MmrError::Crypto(e.to_string())),
            SignerKey::SlhDsa(kp) => kp.public_key().to_spki_der(),
            SignerKey::Hybrid { classical, pqc } => {
                let c_der = classical.export_public_key_der()?;
                let p_der = pqc.export_public_key_der()?;
                encode_hybrid_spki_der(self.algorithm, &c_der, &p_der)
            }
        }
    }

    pub fn export_private_key_pem(&self) -> Result<String> {
        let der = self.export_private_key_der()?;
        Ok(encode_pem("PRIVATE KEY", &der))
    }

    pub fn export_public_key_pem(&self) -> Result<String> {
        let der = self.export_public_key_der()?;
        Ok(encode_pem("PUBLIC KEY", &der))
    }

    fn to_software_verifier(&self) -> SoftwareLocalVerifier {
        let vk = match &self.key {
            SignerKey::EcdsaP256(sk) => VerifierKey::EcdsaP256(*sk.verifying_key()),
            SignerKey::EcdsaP384(sk) => VerifierKey::EcdsaP384(*sk.verifying_key()),
            SignerKey::EcdsaP521(sk) => VerifierKey::EcdsaP521(*sk.verifying_key()),
            SignerKey::Ed25519(sk) => VerifierKey::Ed25519(sk.verifying_key()),
            SignerKey::Ed448(sk) => VerifierKey::Ed448(sk.verifying_key()),
            SignerKey::MlDsa44(sk) => VerifierKey::MlDsa44(Box::new(sk.verifying_key())),
            SignerKey::MlDsa65(sk) => VerifierKey::MlDsa65(Box::new(sk.verifying_key())),
            SignerKey::MlDsa87(sk) => VerifierKey::MlDsa87(Box::new(sk.verifying_key())),
            SignerKey::MlDsa44Expanded(sk, _) => VerifierKey::MlDsa44(Box::new(sk.verifying_key())),
            SignerKey::MlDsa65Expanded(sk, _) => VerifierKey::MlDsa65(Box::new(sk.verifying_key())),
            SignerKey::MlDsa87Expanded(sk, _) => VerifierKey::MlDsa87(Box::new(sk.verifying_key())),
            SignerKey::SlhDsa(kp) => VerifierKey::SlhDsa(kp.public_key()),
            SignerKey::Hybrid { classical, pqc } => VerifierKey::Hybrid {
                classical: Box::new(classical.to_software_verifier()),
                pqc: Box::new(pqc.to_software_verifier()),
            },
        };
        SoftwareLocalVerifier {
            algorithm: self.algorithm,
            key: vk,
        }
    }
}

impl LocalSigner for SoftwareLocalSigner {
    fn algorithm_oid(&self) -> &str {
        self.algorithm.oid()
    }

    fn certificate_der(&self) -> Option<&[u8]> {
        self.certificate_der.as_deref()
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        match &self.key {
            SignerKey::EcdsaP256(sk) => {
                let sig: p256::ecdsa::DerSignature = sk.sign(data);
                Ok(sig.as_bytes().to_vec())
            }
            SignerKey::EcdsaP384(sk) => {
                let sig: p384::ecdsa::DerSignature = sk.sign(data);
                Ok(sig.as_bytes().to_vec())
            }
            SignerKey::EcdsaP521(sk) => {
                let sig: p521::ecdsa::DerSignature = sk.sign(data);
                Ok(sig.as_bytes().to_vec())
            }
            SignerKey::Ed25519(sk) => {
                let sig: ed25519_dalek::Signature = sk.sign(data);
                Ok(sig.to_bytes().to_vec())
            }
            SignerKey::Ed448(sk) => Ok(sk.sign_raw(data).to_bytes().to_vec()),
            SignerKey::MlDsa44(sk) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::MlDsa65(sk) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::MlDsa87(sk) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::MlDsa44Expanded(sk, _) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::MlDsa65Expanded(sk, _) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::MlDsa87Expanded(sk, _) => Ok(sk.sign(data).encode().as_slice().to_vec()),
            SignerKey::SlhDsa(kp) => kp.sign(data),
            SignerKey::Hybrid { classical, pqc } => {
                let preimage = compute_hybrid_preimage(self.algorithm.oid(), data)?;
                let c_sig = classical.sign(&preimage)?;
                let p_sig = pqc.sign(&preimage)?;
                encode_hybrid_signature(&c_sig, &p_sig)
            }
        }
    }

    fn to_verifier(&self) -> Box<dyn LocalVerifier> {
        Box::new(self.to_software_verifier())
    }
}

impl<T: LocalSigner + ?Sized> LocalSigner for Arc<T> {
    fn algorithm_oid(&self) -> &str {
        (**self).algorithm_oid()
    }
    fn certificate_der(&self) -> Option<&[u8]> {
        (**self).certificate_der()
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(data)
    }
    fn to_verifier(&self) -> Box<dyn LocalVerifier> {
        (**self).to_verifier()
    }
}

// ---------------- Helpers ----------------

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_SECP521R1: &str = "1.3.132.0.35";

fn alg_from_alg_id_node(
    alg_id_node: &crate::signing::asn1::DerNode<'_>,
) -> Result<SignatureAlgorithm> {
    if alg_id_node.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData(
            "AlgorithmIdentifier is not a SEQUENCE.".into(),
        ));
    }
    let fields = alg_id_node.children()?;
    let oid_node = fields
        .first()
        .filter(|n| n.tag == TAG_OID)
        .ok_or_else(|| MmrError::InvalidData("Empty or invalid AlgorithmIdentifier.".into()))?;
    let oid = decode_oid(oid_node.content)?;
    if oid == OID_EC_PUBLIC_KEY {
        let curve_node = fields
            .get(1)
            .filter(|n| n.tag == TAG_OID)
            .ok_or_else(|| MmrError::InvalidData("EC key missing namedCurve OID.".into()))?;
        let curve_oid = decode_oid(curve_node.content)?;
        return match curve_oid.as_str() {
            OID_SECP256R1 => Ok(SignatureAlgorithm::EcdsaP256Sha256),
            OID_SECP384R1 => Ok(SignatureAlgorithm::EcdsaP384Sha384),
            OID_SECP521R1 => Ok(SignatureAlgorithm::EcdsaP521Sha512),
            _ => Err(MmrError::NotSupported(format!(
                "Unsupported EC curve OID: {curve_oid}"
            ))),
        };
    }
    SignatureAlgorithm::from_oid(&oid)
        .ok_or_else(|| MmrError::NotSupported(format!("Unsupported key OID: {oid}")))
}

fn detect_pkcs8_algorithm(der: &[u8]) -> Result<SignatureAlgorithm> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid PKCS#8 DER.".into()));
    }
    let fields = seq.children()?;
    let alg_node = fields
        .get(1)
        .ok_or_else(|| MmrError::InvalidData("PKCS#8 SEQUENCE too short.".into()))?;
    if fields.len() < 3 {
        return Err(MmrError::InvalidData("PKCS#8 SEQUENCE too short.".into()));
    }
    alg_from_alg_id_node(alg_node)
}

fn detect_spki_algorithm(der: &[u8]) -> Result<SignatureAlgorithm> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid SPKI DER.".into()));
    }
    let fields = seq.children()?;
    if fields.len() < 2 {
        return Err(MmrError::InvalidData("SPKI SEQUENCE too short.".into()));
    }
    alg_from_alg_id_node(&fields[0])
}

fn parse_ed448_pkcs8_der(der: &[u8]) -> Result<ed448::SigningKey> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid Ed448 PKCS#8.".into()));
    }
    let fields = seq.children()?;
    let pk_field = fields
        .get(2)
        .filter(|n| n.tag == TAG_OCTET_STRING)
        .ok_or_else(|| MmrError::InvalidData("Invalid Ed448 PKCS#8.".into()))?;
    let outer = pk_field.content;
    let raw = if outer.len() == 57 {
        outer
    } else {
        let inner = parse_der(outer)?;
        if inner.tag != TAG_OCTET_STRING || inner.content.len() != 57 {
            return Err(MmrError::InvalidData(
                "Invalid Ed448 secret key length.".into(),
            ));
        }
        inner.content
    };
    let mut arr: [u8; 57] = raw
        .try_into()
        .map_err(|_| MmrError::InvalidData("Invalid Ed448 secret key length.".into()))?;
    let sk = ed448::SigningKey::from_bytes((&arr).into());
    arr.zeroize();
    Ok(sk)
}

fn encode_ed448_pkcs8_der(sk: &ed448::SigningKey) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw_bytes = sk.to_bytes();
    let inner = Zeroizing::new(der_octet_string(&raw_bytes));
    raw_bytes.zeroize();
    let der = der_sequence(&[
        der_integer_u64(0),
        der_algorithm_identifier(OID_ED448, false)?,
        der_octet_string(&inner),
    ]);
    Ok(Zeroizing::new(der))
}

fn parse_ed448_spki_der(der: &[u8]) -> Result<ed448::VerifyingKey> {
    let seq = parse_der(der)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(MmrError::InvalidData("Invalid Ed448 SPKI.".into()));
    }
    let fields = seq.children()?;
    if fields.len() != 2 || fields[1].tag != TAG_BIT_STRING || fields[1].content.len() != 58 {
        return Err(MmrError::InvalidData("Invalid Ed448 SPKI.".into()));
    }
    if fields[1].content[0] != 0 {
        return Err(MmrError::InvalidData(
            "Invalid Ed448 SPKI BIT STRING unused bits.".into(),
        ));
    }
    let arr: [u8; 57] = fields[1].content[1..]
        .try_into()
        .map_err(|_| MmrError::InvalidData("Invalid Ed448 SPKI key length.".into()))?;
    ed448::VerifyingKey::from_bytes(&arr)
        .map_err(|e| MmrError::Crypto(format!("Invalid Ed448 public key: {e:?}")))
}

fn encode_ed448_spki_der(vk: &ed448::VerifyingKey) -> Result<Vec<u8>> {
    Ok(der_sequence(&[
        der_algorithm_identifier(OID_ED448, false)?,
        der_bit_string(vk.as_ref()),
    ]))
}

/// Normalizes RFC 9881 `both` (`SEQUENCE { seed OCTET STRING(32B), expandedKey OCTET STRING }`)
/// or raw 32-byte ML-DSA PKCS#8 keys (e.g., exported by BouncyCastle 2.7 on macOS/.NET) into
/// the compact RFC 9881 `[0] IMPLICIT` seed-only PKCS#8 DER accepted by `ml_dsa::SigningKey`.
fn normalize_ml_dsa_seed_pkcs8(der: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let root = parse_der(der).ok()?;
    let fields = root.children().ok()?;
    if fields.len() < 3 || fields[2].tag != TAG_OCTET_STRING {
        return None;
    }
    let alg_id_raw = fields[1].raw.to_vec();
    let inner = fields[2].content;

    let seed: &[u8] = if inner.len() == 32 {
        inner
    } else if let Ok(node) = parse_der(inner) {
        if node.tag == TAG_SEQUENCE {
            let parts = node.children().ok()?;
            let first = parts.first()?;
            if first.tag == TAG_OCTET_STRING && first.content.len() == 32 {
                first.content
            } else {
                return None;
            }
        } else {
            return None;
        }
    } else {
        return None;
    };

    let mut seed_tagged = Zeroizing::new(Vec::with_capacity(34));
    seed_tagged.push(0x80); // [0] IMPLICIT OCTET STRING
    seed_tagged.push(32);
    seed_tagged.extend_from_slice(seed);

    Some(Zeroizing::new(der_sequence(&[
        der_integer_u64(0),
        alg_id_raw,
        der_octet_string(&seed_tagged),
    ])))
}

pub fn load_first_cert_der_from_pem_file<P: AsRef<Path>>(path: P) -> Result<Vec<u8>> {
    let bytes = read_file_bounded(path, MAX_UNTRUSTED_FILE_BYTES)?;
    let pem = String::from_utf8(bytes)
        .map_err(|_| MmrError::InvalidData("Certificate PEM file is not valid UTF-8.".into()))?;
    let blocks = parse_pem_blocks(&pem)?;
    blocks
        .into_iter()
        .find(|(t, _)| t == "CERTIFICATE" || t == "X509 CERTIFICATE")
        .map(|(_, d)| d)
        .ok_or_else(|| MmrError::InvalidData("No CERTIFICATE block in PEM file.".into()))
}
