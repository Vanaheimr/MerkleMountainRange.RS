#[cfg(feature = "async")]
pub mod async_log;
pub mod core;
pub mod error;
pub mod signing;

#[cfg(feature = "async")]
pub use async_log::AsyncSecureLog;
pub use core::frame_format::{
    DefaultFrameFormat, FrameFormat, frame_format_by_id, register_frame_format,
    registered_frame_formats, try_get_frame_format,
};
pub use core::hasher::{MmrHasher, Sha256MmrHasher, fixed_time_eq};
pub use core::mmr::MerkleMountainRange;
pub use core::position::MmrPosition;
pub use core::proofs::{AppendOptions, AppendResult, MmrConsistencyProof, MmrInclusionProof};
pub use core::replay_protection::ReplayProtectionStore;
pub use core::rotating_secure_log::{
    RotatingAppendResult, RotatingSecureLog, RotatingSecureLogOptions, RotationPolicy,
    SegmentGenesisAnchor,
};
pub use core::secure_log::{LogEntry, SecureLog, SecureLogOptions, Snapshot};
pub use core::store::{FileMmrStore, InMemoryMmrStore, MmrStore};
pub use error::{MmrError, Result};
pub use signing::algorithm::{HashAlgorithm, PqcBackend, SignatureAlgorithm};
pub use signing::ers::{
    ArchiveTimeStamp, ArchiveTimeStampChain, ErsVerificationDetail, ErsVerifyOptions,
    EvidenceRecord,
};
pub use signing::hybrid::{
    HYBRID_MAGIC, compute_hybrid_preimage, decode_hybrid_signature, encode_hybrid_signature,
};
pub use signing::local_signer::{
    LocalSigner, LocalVerifier, SoftwareLocalSigner, SoftwareLocalVerifier,
};
pub use signing::rfc3161::{Rfc3161TimestampClient, TsaVerifyResult, validate_certificate_chain};
pub use signing::signed_snapshot::SignedSnapshot;
pub use signing::slh_dsa::{SlhDsaKeyPair, SlhDsaParams, SlhDsaPublicKey};
pub use signing::snapshot_record::SnapshotRecord;
pub use signing::snapshot_signer::SnapshotSigner;
pub use signing::snapshot_verifier::{SnapshotVerifier, VerificationResult, VerifyOptions};
