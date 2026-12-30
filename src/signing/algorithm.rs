use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};

use crate::error::{MmrError, Result};

/// Supported signature algorithms with canonical names and OIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP521Sha512,
    Ed25519,
    Ed448,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_128f,
    SlhDsaSha2_192s,
    SlhDsaSha2_192f,
    SlhDsaSha2_256s,
    SlhDsaSha2_256f,
    HybridEd25519MlDsa44,
    HybridEcdsaP256MlDsa44,
    HybridEd25519MlDsa65,
    HybridEcdsaP384MlDsa65,
    HybridEd448MlDsa87,
    HybridEcdsaP521MlDsa87,
    HybridEd25519SlhDsaSha2_128f,
    HybridEcdsaP256SlhDsaSha2_128f,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcBackend {
    Auto,
    Native,
    BouncyCastle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

pub const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
pub const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
pub const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_ED448: &str = "1.3.101.113";
pub const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
pub const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
pub const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
pub const OID_SLH_DSA_SHA2_128S: &str = "2.16.840.1.101.3.4.3.20";
pub const OID_SLH_DSA_SHA2_128F: &str = "2.16.840.1.101.3.4.3.21";
pub const OID_SLH_DSA_SHA2_192S: &str = "2.16.840.1.101.3.4.3.22";
pub const OID_SLH_DSA_SHA2_192F: &str = "2.16.840.1.101.3.4.3.23";
pub const OID_SLH_DSA_SHA2_256S: &str = "2.16.840.1.101.3.4.3.24";
pub const OID_SLH_DSA_SHA2_256F: &str = "2.16.840.1.101.3.4.3.25";

pub const OID_HYBRID_ED25519_ML_DSA_44: &str = "1.3.6.1.4.1.62850.1.1";
pub const OID_HYBRID_ECDSA_P256_ML_DSA_44: &str = "1.3.6.1.4.1.62850.1.2";
pub const OID_HYBRID_ED25519_ML_DSA_65: &str = "1.3.6.1.4.1.62850.1.3";
pub const OID_HYBRID_ECDSA_P384_ML_DSA_65: &str = "1.3.6.1.4.1.62850.1.4";
pub const OID_HYBRID_ED448_ML_DSA_87: &str = "1.3.6.1.4.1.62850.1.5";
pub const OID_HYBRID_ECDSA_P521_ML_DSA_87: &str = "1.3.6.1.4.1.62850.1.6";
pub const OID_HYBRID_ED25519_SLH_DSA_SHA2_128F: &str = "1.3.6.1.4.1.62850.1.7";
pub const OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F: &str = "1.3.6.1.4.1.62850.1.8";

pub const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const OID_SHA3_256: &str = "2.16.840.1.101.3.4.2.8";
pub const OID_SHA3_384: &str = "2.16.840.1.101.3.4.2.9";
pub const OID_SHA3_512: &str = "2.16.840.1.101.3.4.2.10";

impl SignatureAlgorithm {
    pub fn oid(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => OID_ECDSA_WITH_SHA256,
            Self::EcdsaP384Sha384 => OID_ECDSA_WITH_SHA384,
            Self::EcdsaP521Sha512 => OID_ECDSA_WITH_SHA512,
            Self::Ed25519 => OID_ED25519,
            Self::Ed448 => OID_ED448,
            Self::MlDsa44 => OID_ML_DSA_44,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
            Self::SlhDsaSha2_128s => OID_SLH_DSA_SHA2_128S,
            Self::SlhDsaSha2_128f => OID_SLH_DSA_SHA2_128F,
            Self::SlhDsaSha2_192s => OID_SLH_DSA_SHA2_192S,
            Self::SlhDsaSha2_192f => OID_SLH_DSA_SHA2_192F,
            Self::SlhDsaSha2_256s => OID_SLH_DSA_SHA2_256S,
            Self::SlhDsaSha2_256f => OID_SLH_DSA_SHA2_256F,
            Self::HybridEd25519MlDsa44 => OID_HYBRID_ED25519_ML_DSA_44,
            Self::HybridEcdsaP256MlDsa44 => OID_HYBRID_ECDSA_P256_ML_DSA_44,
            Self::HybridEd25519MlDsa65 => OID_HYBRID_ED25519_ML_DSA_65,
            Self::HybridEcdsaP384MlDsa65 => OID_HYBRID_ECDSA_P384_ML_DSA_65,
            Self::HybridEd448MlDsa87 => OID_HYBRID_ED448_ML_DSA_87,
            Self::HybridEcdsaP521MlDsa87 => OID_HYBRID_ECDSA_P521_ML_DSA_87,
            Self::HybridEd25519SlhDsaSha2_128f => OID_HYBRID_ED25519_SLH_DSA_SHA2_128F,
            Self::HybridEcdsaP256SlhDsaSha2_128f => OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F,
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_ECDSA_WITH_SHA256 => Some(Self::EcdsaP256Sha256),
            OID_ECDSA_WITH_SHA384 => Some(Self::EcdsaP384Sha384),
            OID_ECDSA_WITH_SHA512 => Some(Self::EcdsaP521Sha512),
            OID_ED25519 => Some(Self::Ed25519),
            OID_ED448 => Some(Self::Ed448),
            OID_ML_DSA_44 => Some(Self::MlDsa44),
            OID_ML_DSA_65 => Some(Self::MlDsa65),
            OID_ML_DSA_87 => Some(Self::MlDsa87),
            OID_SLH_DSA_SHA2_128S => Some(Self::SlhDsaSha2_128s),
            OID_SLH_DSA_SHA2_128F => Some(Self::SlhDsaSha2_128f),
            OID_SLH_DSA_SHA2_192S => Some(Self::SlhDsaSha2_192s),
            OID_SLH_DSA_SHA2_192F => Some(Self::SlhDsaSha2_192f),
            OID_SLH_DSA_SHA2_256S => Some(Self::SlhDsaSha2_256s),
            OID_SLH_DSA_SHA2_256F => Some(Self::SlhDsaSha2_256f),
            OID_HYBRID_ED25519_ML_DSA_44 => Some(Self::HybridEd25519MlDsa44),
            OID_HYBRID_ECDSA_P256_ML_DSA_44 => Some(Self::HybridEcdsaP256MlDsa44),
            OID_HYBRID_ED25519_ML_DSA_65 => Some(Self::HybridEd25519MlDsa65),
            OID_HYBRID_ECDSA_P384_ML_DSA_65 => Some(Self::HybridEcdsaP384MlDsa65),
            OID_HYBRID_ED448_ML_DSA_87 => Some(Self::HybridEd448MlDsa87),
            OID_HYBRID_ECDSA_P521_ML_DSA_87 => Some(Self::HybridEcdsaP521MlDsa87),
            OID_HYBRID_ED25519_SLH_DSA_SHA2_128F => Some(Self::HybridEd25519SlhDsaSha2_128f),
            OID_HYBRID_ECDSA_P256_SLH_DSA_SHA2_128F => Some(Self::HybridEcdsaP256SlhDsaSha2_128f),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => "EcdsaP256Sha256",
            Self::EcdsaP384Sha384 => "EcdsaP384Sha384",
            Self::EcdsaP521Sha512 => "EcdsaP521Sha512",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::MlDsa44 => "MlDsa44",
            Self::MlDsa65 => "MlDsa65",
            Self::MlDsa87 => "MlDsa87",
            Self::SlhDsaSha2_128s => "SlhDsaSha2_128s",
            Self::SlhDsaSha2_128f => "SlhDsaSha2_128f",
            Self::SlhDsaSha2_192s => "SlhDsaSha2_192s",
            Self::SlhDsaSha2_192f => "SlhDsaSha2_192f",
            Self::SlhDsaSha2_256s => "SlhDsaSha2_256s",
            Self::SlhDsaSha2_256f => "SlhDsaSha2_256f",
            Self::HybridEd25519MlDsa44 => "HybridEd25519MlDsa44",
            Self::HybridEcdsaP256MlDsa44 => "HybridEcdsaP256MlDsa44",
            Self::HybridEd25519MlDsa65 => "HybridEd25519MlDsa65",
            Self::HybridEcdsaP384MlDsa65 => "HybridEcdsaP384MlDsa65",
            Self::HybridEd448MlDsa87 => "HybridEd448MlDsa87",
            Self::HybridEcdsaP521MlDsa87 => "HybridEcdsaP521MlDsa87",
            Self::HybridEd25519SlhDsaSha2_128f => "HybridEd25519SlhDsaSha2_128f",
            Self::HybridEcdsaP256SlhDsaSha2_128f => "HybridEcdsaP256SlhDsaSha2_128f",
        }
    }

    pub fn parse_name(name: &str) -> Result<Self> {
        let norm = name.replace('_', "-").to_ascii_lowercase();
        match norm.as_str() {
            "ecdsa-p256" | "ecdsa-p256-sha256" => Ok(Self::EcdsaP256Sha256),
            "ecdsa-p384" | "ecdsa-p384-sha384" => Ok(Self::EcdsaP384Sha384),
            "ecdsa-p521" | "ecdsa-p521-sha512" => Ok(Self::EcdsaP521Sha512),
            "ed25519" => Ok(Self::Ed25519),
            "ed448" => Ok(Self::Ed448),
            "ml-dsa-44" | "mldsa44" | "dilithium2" => Ok(Self::MlDsa44),
            "ml-dsa-65" | "mldsa65" | "dilithium3" => Ok(Self::MlDsa65),
            "ml-dsa-87" | "mldsa87" | "dilithium5" => Ok(Self::MlDsa87),
            "slh-dsa-sha2-128s" | "sphincs-sha2-128s" => Ok(Self::SlhDsaSha2_128s),
            "slh-dsa-sha2-128f" | "sphincs-sha2-128f" => Ok(Self::SlhDsaSha2_128f),
            "slh-dsa-sha2-192s" | "sphincs-sha2-192s" => Ok(Self::SlhDsaSha2_192s),
            "slh-dsa-sha2-192f" | "sphincs-sha2-192f" => Ok(Self::SlhDsaSha2_192f),
            "slh-dsa-sha2-256s" | "sphincs-sha2-256s" => Ok(Self::SlhDsaSha2_256s),
            "slh-dsa-sha2-256f" | "sphincs-sha2-256f" => Ok(Self::SlhDsaSha2_256f),
            "hybrid-ed25519-ml-dsa-44" => Ok(Self::HybridEd25519MlDsa44),
            "hybrid-ecdsa-p256-ml-dsa-44" => Ok(Self::HybridEcdsaP256MlDsa44),
            "hybrid-ed25519-ml-dsa-65" => Ok(Self::HybridEd25519MlDsa65),
            "hybrid-ecdsa-p384-ml-dsa-65" => Ok(Self::HybridEcdsaP384MlDsa65),
            "hybrid-ed448-ml-dsa-87" => Ok(Self::HybridEd448MlDsa87),
            "hybrid-ecdsa-p521-ml-dsa-87" => Ok(Self::HybridEcdsaP521MlDsa87),
            "hybrid-ed25519-slh-dsa-sha2-128f" => Ok(Self::HybridEd25519SlhDsaSha2_128f),
            "hybrid-ecdsa-p256-slh-dsa-sha2-128f" => Ok(Self::HybridEcdsaP256SlhDsaSha2_128f),
            _ => Err(MmrError::InvalidArgument(format!(
                "Unknown signature algorithm: {name}"
            ))),
        }
    }

    pub fn is_ecdsa(self) -> bool {
        matches!(
            self,
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 | Self::EcdsaP521Sha512
        )
    }

    pub fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    pub fn is_slh_dsa(self) -> bool {
        matches!(
            self,
            Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_192f
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaSha2_256f
        )
    }

    pub fn is_pqc(self) -> bool {
        self.is_ml_dsa() || self.is_slh_dsa()
    }

    pub fn is_hybrid(self) -> bool {
        self.hybrid_components().is_some()
    }

    /// Returns `(classical_component, pqc_component)` for hybrid algorithms, or `None` for standalone algorithms.
    pub fn hybrid_components(self) -> Option<(SignatureAlgorithm, SignatureAlgorithm)> {
        match self {
            Self::HybridEd25519MlDsa44 => Some((Self::Ed25519, Self::MlDsa44)),
            Self::HybridEcdsaP256MlDsa44 => Some((Self::EcdsaP256Sha256, Self::MlDsa44)),
            Self::HybridEd25519MlDsa65 => Some((Self::Ed25519, Self::MlDsa65)),
            Self::HybridEcdsaP384MlDsa65 => Some((Self::EcdsaP384Sha384, Self::MlDsa65)),
            Self::HybridEd448MlDsa87 => Some((Self::Ed448, Self::MlDsa87)),
            Self::HybridEcdsaP521MlDsa87 => Some((Self::EcdsaP521Sha512, Self::MlDsa87)),
            Self::HybridEd25519SlhDsaSha2_128f => Some((Self::Ed25519, Self::SlhDsaSha2_128f)),
            Self::HybridEcdsaP256SlhDsaSha2_128f => {
                Some((Self::EcdsaP256Sha256, Self::SlhDsaSha2_128f))
            }
            _ => None,
        }
    }
}

impl PqcBackend {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "native" | "rust" => Ok(Self::Native),
            "bc" | "bouncycastle" => Ok(Self::BouncyCastle),
            _ => Err(MmrError::InvalidArgument(format!(
                "Unknown PQC backend: {name} (expected: auto | native | bouncycastle)"
            ))),
        }
    }
}

impl HashAlgorithm {
    pub fn oid(self) -> &'static str {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
            Self::Sha3_256 => OID_SHA3_256,
            Self::Sha3_384 => OID_SHA3_384,
            Self::Sha3_512 => OID_SHA3_512,
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_SHA256 => Some(Self::Sha256),
            OID_SHA384 => Some(Self::Sha384),
            OID_SHA512 => Some(Self::Sha512),
            OID_SHA3_256 => Some(Self::Sha3_256),
            OID_SHA3_384 => Some(Self::Sha3_384),
            OID_SHA3_512 => Some(Self::Sha3_512),
            _ => None,
        }
    }

    pub fn parse_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Ok(Self::Sha256),
            "sha384" | "sha-384" => Ok(Self::Sha384),
            "sha512" | "sha-512" => Ok(Self::Sha512),
            "sha3-256" | "sha3256" => Ok(Self::Sha3_256),
            "sha3-384" | "sha3384" => Ok(Self::Sha3_384),
            "sha3-512" | "sha3512" => Ok(Self::Sha3_512),
            _ => Err(MmrError::InvalidArgument(format!(
                "Unsupported hash: {name}"
            ))),
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
            Self::Sha3_256 => Sha3_256::digest(data).to_vec(),
            Self::Sha3_384 => Sha3_384::digest(data).to_vec(),
            Self::Sha3_512 => Sha3_512::digest(data).to_vec(),
        }
    }
}
