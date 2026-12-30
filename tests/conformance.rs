use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use p256::elliptic_curve::Generate;
use pkcs8::EncodePublicKey;
use signature::Signer;
use tempfile::TempDir;

use vanaheimr_mmr::signing::algorithm::{HashAlgorithm, SignatureAlgorithm};
use vanaheimr_mmr::signing::asn1::{
    TAG_BIT_STRING, TAG_GENERALIZED_TIME, TAG_SEQUENCE, TAG_UTF8_STRING, decode_oid,
    der_algorithm_identifier, der_bit_string, der_boolean, der_context_tag, der_integer_u64,
    der_octet_string, der_oid, der_sequence, der_set, der_wrap, parse_der, validate_der_depth,
};
use vanaheimr_mmr::signing::rfc3161::extract_token_from_resp;
use vanaheimr_mmr::{
    AppendOptions, ArchiveTimeStamp, ArchiveTimeStampChain, AsyncSecureLog, DefaultFrameFormat,
    ErsVerifyOptions, EvidenceRecord, FileMmrStore, FrameFormat, InMemoryMmrStore, LocalSigner,
    MerkleMountainRange, MmrError, MmrHasher, MmrPosition, ReplayProtectionStore,
    Rfc3161TimestampClient, RotatingSecureLog, RotatingSecureLogOptions, RotationPolicy, SecureLog,
    SecureLogOptions, SegmentGenesisAnchor, Sha256MmrHasher, SignedSnapshot, Snapshot,
    SnapshotRecord, SnapshotSigner, SnapshotVerifier, SoftwareLocalSigner, SoftwareLocalVerifier,
    VerifyOptions, decode_hybrid_signature, frame_format_by_id, register_frame_format,
    validate_certificate_chain,
};

#[test]
fn position_math_sanity_and_checked_arithmetic() {
    let cases = [
        (1, 0),
        (2, 0),
        (3, 1),
        (4, 0),
        (5, 0),
        (6, 1),
        (7, 2),
        (15, 3),
    ];
    for (pos, h) in cases {
        assert_eq!(MmrPosition::height(pos).unwrap(), h);
    }
    let sizes = [0, 1, 3, 4, 7, 8, 10, 11, 15, 16, 18, 19, 22];
    for (leaves, &sz) in sizes.iter().enumerate() {
        assert_eq!(MmrPosition::leaf_count_to_size(leaves as i64).unwrap(), sz);
    }
    assert_eq!(MmrPosition::peaks(11), vec![7, 10, 11]);
    for li in 0..200 {
        assert!(
            MmrPosition::leaf_index_to_position(li).unwrap()
                <= MmrPosition::leaf_count_to_size(li + 1).unwrap()
        );
    }
    assert!(MmrPosition::is_valid_size(11));
    assert!(!MmrPosition::is_valid_size(12));
    assert_eq!(MmrPosition::largest_valid_size_at_or_below(14).unwrap(), 11);

    // Checked overflow behavior near i64::MAX (zero panics / zero wraparound)
    assert!(MmrPosition::leaf_count_to_size(i64::MAX).is_err());
    assert!(MmrPosition::leaf_count_to_size((i64::MAX / 2) + 2).is_err());
    assert!(MmrPosition::leaf_index_to_position(i64::MAX).is_err());
    assert!(MmrPosition::sibling(1, 62).is_err());
    assert!(MmrPosition::sibling(i64::MAX, 0).is_err());
    assert!(MmrPosition::is_all_ones(i64::MAX));
    assert_eq!(MmrPosition::height(i64::MAX).unwrap(), 62);
    assert_eq!(MmrPosition::peaks(i64::MAX), vec![i64::MAX]);
    assert!(MmrPosition::is_valid_size(i64::MAX));
    assert_eq!(
        MmrPosition::largest_valid_size_at_or_below(i64::MAX).unwrap(),
        i64::MAX
    );
}

#[test]
fn mmr_inclusion_consistency_and_rollup_recovery() {
    let hasher = Arc::new(Sha256MmrHasher);
    let store = Box::new(InMemoryMmrStore::new(hasher.hash_size()).unwrap());
    let mmr = MerkleMountainRange::new(store, hasher.clone()).unwrap();
    let empty_root = mmr.compute_root().unwrap();

    let mut roots = BTreeMap::new();
    for i in 0..23 {
        let r = mmr.append(format!("c-{i}").as_bytes()).unwrap();
        roots.insert(r.new_size, r.root);
    }

    let final_root = mmr.compute_root().unwrap();
    assert!(mmr.verify_internal_consistency().unwrap());

    for li in 0..23 {
        let proof = mmr.create_inclusion_proof(li).unwrap();
        assert!(MerkleMountainRange::verify_inclusion_proof(
            hasher.as_ref(),
            &proof,
            &final_root
        ));
    }

    // Tampered leaf_index rejected
    let mut bad = mmr.create_inclusion_proof(3).unwrap();
    bad.leaf_index = 4;
    assert!(!MerkleMountainRange::verify_inclusion_proof(
        hasher.as_ref(),
        &bad,
        &final_root
    ));

    // Historical inclusion proof
    let hist_size = MmrPosition::leaf_count_to_size(9).unwrap();
    let hist_proof = mmr.create_inclusion_proof_at(4, hist_size).unwrap();
    assert!(MerkleMountainRange::verify_inclusion_proof(
        hasher.as_ref(),
        &hist_proof,
        &roots[&hist_size]
    ));
    assert!(!MerkleMountainRange::verify_inclusion_proof(
        hasher.as_ref(),
        &hist_proof,
        &final_root
    ));

    // Consistency from 0 and all pairs
    let from_zero = mmr.create_consistency_proof_between(0, mmr.size()).unwrap();
    assert!(MerkleMountainRange::verify_consistency_proof(
        hasher.as_ref(),
        &from_zero,
        &empty_root,
        &final_root
    ));
    let sizes: Vec<i64> = roots.keys().copied().collect();
    for (i, &s1) in sizes.iter().enumerate() {
        for &s2 in &sizes[i..] {
            let cp = mmr.create_consistency_proof_between(s1, s2).unwrap();
            assert!(MerkleMountainRange::verify_consistency_proof(
                hasher.as_ref(),
                &cp,
                &roots[&s1],
                &roots[&s2]
            ));
        }
    }

    // FileMmrStore incomplete rollup truncation + read-only behavior
    let tmp = TempDir::new().unwrap();
    let missing_file = tmp.path().join("does-not-exist.dat");
    assert!(FileMmrStore::open_read_only(&missing_file, 32).is_err());
    assert!(!missing_file.exists());

    let file = tmp.path().join("mmr.dat");
    let root3 = {
        let s = Box::new(FileMmrStore::open(&file, hasher.hash_size()).unwrap());
        let m = MerkleMountainRange::new(s, hasher.clone()).unwrap();
        for i in 0..3 {
            m.append(format!("e-{i}").as_bytes()).unwrap();
        }
        assert_eq!(m.size(), 4);
        m.compute_root().unwrap()
    };
    {
        // Append unrolled nodes (corrupt trailing data)
        let mut f = fs::OpenOptions::new().append(true).open(&file).unwrap();
        f.write_all(&vec![0u8; hasher.hash_size() * 2]).unwrap();
    }
    // Read-only open rejects unrecovered trailing data without mutating disk
    let len_before = fs::metadata(&file).unwrap().len();
    assert!(FileMmrStore::open_read_only(&file, hasher.hash_size()).is_err());
    assert_eq!(fs::metadata(&file).unwrap().len(), len_before);

    // Read-write open truncates back to valid size
    {
        let s = Box::new(FileMmrStore::open(&file, hasher.hash_size()).unwrap());
        let m = MerkleMountainRange::new(s, hasher.clone()).unwrap();
        assert_eq!(m.size(), 4);
        assert_eq!(m.leaf_count(), 3);
        assert_eq!(m.compute_root().unwrap(), root3);
        m.append(b"e-3").unwrap();
        assert_eq!(m.size(), 7);
        assert!(m.verify_internal_consistency().unwrap());
    }

    // Read-only open succeeds on clean file and rejects mutations
    {
        let ro = FileMmrStore::open_read_only(&file, hasher.hash_size()).unwrap();
        assert!(ro.is_read_only());
        assert_eq!(ro.size(), 7);
        use vanaheimr_mmr::MmrStore;
        assert!(ro.append(&[0u8; 32]).is_err());
        assert!(ro.truncate(4).is_err());
    }
}

struct TestExtendedFormat;
impl FrameFormat for TestExtendedFormat {
    fn format_id(&self) -> u8 {
        42
    }
    fn name(&self) -> &str {
        "test-v1"
    }
    fn header_size(&self) -> usize {
        16
    }
    fn encode_header(&self, dest: &mut [u8], ts: i64, len: i32) -> vanaheimr_mmr::Result<()> {
        dest[..8].copy_from_slice(&ts.to_be_bytes());
        dest[8..12].copy_from_slice(&len.to_be_bytes());
        dest[12..16].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        Ok(())
    }
    fn decode_header(&self, src: &[u8]) -> vanaheimr_mmr::Result<(i64, i32)> {
        let ts = i64::from_be_bytes(src[..8].try_into().unwrap());
        let len = i32::from_be_bytes(src[8..12].try_into().unwrap());
        let tag = u32::from_be_bytes(src[12..16].try_into().unwrap());
        if tag != 0xcafebabe {
            return Err(MmrError::InvalidData("Bad extended frame tag.".into()));
        }
        Ok((ts, len))
    }
}

#[test]
fn secure_log_power_loss_mid_payload_read_only_and_atomic_replay() {
    // 0. Read-only open on missing dir must fail and NEVER create directory
    let tmp_ro = TempDir::new().unwrap();
    let missing_dir = tmp_ro.path().join("never-created");
    assert!(SecureLog::open_read_only(&missing_dir, SecureLogOptions::default()).is_err());
    assert!(!missing_dir.exists());

    // 1. Power-loss recovery reconciling mmr ahead of log.idx & pruning producers.idx
    let tmp = TempDir::new().unwrap();
    let root_at_3 = {
        let log = SecureLog::open(tmp.path()).unwrap();
        for i in 0..3 {
            log.append_str(
                &format!("ok-{i}"),
                Some(&AppendOptions::with_producer("cp1", i)),
            )
            .unwrap();
        }
        let r = log.compute_root().unwrap();
        log.append_str(
            "uncommitted-4",
            Some(&AppendOptions::with_producer("cp1", 3)),
        )
        .unwrap();
        r
    };
    {
        let idx = fs::OpenOptions::new()
            .write(true)
            .open(tmp.path().join("log.idx"))
            .unwrap();
        idx.set_len(3 * 8 + 3).unwrap();
    }
    // Read-only refuses unrecovered log
    assert!(SecureLog::open_read_only(tmp.path(), SecureLogOptions::default()).is_err());
    {
        let rec = SecureLog::open(tmp.path()).unwrap();
        assert_eq!(rec.entry_count(), 3);
        assert_eq!(rec.compute_root().unwrap(), root_at_3);
        assert!(rec.verify_internal_consistency().unwrap());
        let retry = rec
            .append_str("retried-4", Some(&AppendOptions::with_producer("cp1", 3)))
            .unwrap();
        assert_eq!(retry.leaf_index, 3);
        assert_eq!(rec.entry_count(), 4);
        assert!(rec.verify_entry(3).unwrap());
    }

    // 1b. Mid-payload truncation recovery (header of entry 3 intact, payload truncated!)
    let tmp_mid = TempDir::new().unwrap();
    let root_mid_3 = {
        let log = SecureLog::open(tmp_mid.path()).unwrap();
        for i in 0..3 {
            log.append_str(
                &format!("full-entry-{i}"),
                Some(&AppendOptions::with_producer("p-mid", i)),
            )
            .unwrap();
        }
        let r = log.compute_root().unwrap();
        log.append_str(
            "this-payload-will-be-truncated-in-the-middle-of-its-bytes",
            Some(&AppendOptions::with_producer("p-mid", 3)),
        )
        .unwrap();
        r
    };
    {
        // Truncate last 20 bytes of log.dat so entry 3's 12-byte header is intact,
        // but payload is incomplete!
        let log_path = tmp_mid.path().join("log.dat");
        let len = fs::metadata(&log_path).unwrap().len();
        let f = fs::OpenOptions::new().write(true).open(&log_path).unwrap();
        f.set_len(len - 20).unwrap();
    }
    {
        // Read-only sees entry 3 fail verification without mutating disk
        let ro = SecureLog::open_read_only(tmp_mid.path(), SecureLogOptions::default()).unwrap();
        assert!(ro.is_read_only());
        assert_eq!(ro.entry_count(), 4);
        assert!(!ro.verify_entry(3).unwrap());
        assert!(ro.append_str("nope", None).is_err());
    }
    {
        // Read-write recovery MUST detect truncated payload and roll back to 3 entries
        let rec = SecureLog::open(tmp_mid.path()).unwrap();
        assert_eq!(rec.entry_count(), 3);
        assert_eq!(rec.compute_root().unwrap(), root_mid_3);
        assert!(rec.verify_internal_consistency().unwrap());
        for i in 0..3 {
            assert!(rec.verify_entry(i).unwrap());
        }
        // Producer seq 3 was pruned so retry succeeds as leaf 3
        let retry = rec
            .append_str(
                "clean-retry-3",
                Some(&AppendOptions::with_producer("p-mid", 3)),
            )
            .unwrap();
        assert_eq!(retry.leaf_index, 3);
        assert!(rec.verify_entry(3).unwrap());
    }

    // 2. Legacy log without preamble
    let tmp_legacy = TempDir::new().unwrap();
    let hasher = Arc::new(Sha256MmrHasher);
    let payload0 = b"legacy-entry-0";
    let mut frame0 = vec![0u8; 12 + payload0.len()];
    DefaultFrameFormat
        .encode_header(
            &mut frame0[..12],
            1_700_000_000_000_000,
            payload0.len() as i32,
        )
        .unwrap();
    frame0[12..].copy_from_slice(payload0);
    fs::write(tmp_legacy.path().join("log.dat"), &frame0).unwrap();
    fs::write(tmp_legacy.path().join("log.idx"), [0u8; 8]).unwrap();
    {
        let s = Box::new(FileMmrStore::open(tmp_legacy.path().join("mmr.dat"), 32).unwrap());
        let m = MerkleMountainRange::new(s, hasher).unwrap();
        m.append(&frame0).unwrap();
    }
    {
        let log = SecureLog::open(tmp_legacy.path()).unwrap();
        assert_eq!(log.entry_count(), 1);
        assert!(log.verify_entry(0).unwrap());
        assert_eq!(log.read(0).unwrap().payload, payload0);
        log.append_str("new-entry-1", None).unwrap();
        assert_eq!(log.entry_count(), 2);
        assert!(log.verify_entry(1).unwrap());
    }

    // 3. Atomic ReplayProtectionStore compaction + pruning + tail truncation
    let tmp_rp = TempDir::new().unwrap();
    let rp_path = tmp_rp.path().join("producers.idx");
    let rp_tmp = tmp_rp.path().join("producers.idx.tmp");
    {
        let rp = ReplayProtectionStore::open(&rp_path, 3).unwrap();
        for i in 0..10 {
            rp.add("cp1", i, i).unwrap();
        }
        assert_eq!(rp.count(), 3);
        assert_eq!(rp.try_get("cp1", 0), None);
        assert_eq!(rp.try_get("cp1", 7), Some(7));
        let before = fs::metadata(&rp_path).unwrap().len();
        rp.compact().unwrap();
        assert!(
            !rp_tmp.exists(),
            "temp file must be atomically renamed away"
        );
        assert!(fs::metadata(&rp_path).unwrap().len() < before);
        // Verify adding after atomic rewrite works cleanly (file handle restored)
        rp.add("cp1", 10, 10).unwrap();
        assert_eq!(rp.try_get("cp1", 10), Some(10));
    }
    {
        let mut f = fs::OpenOptions::new().append(true).open(&rp_path).unwrap();
        f.write_all(&[0x00, 0x04, b'c', b'p']).unwrap();
    }
    {
        let rp = ReplayProtectionStore::open(&rp_path, 3).unwrap();
        assert_eq!(rp.count(), 3);
        assert_eq!(rp.try_get("cp1", 10), Some(10));
    }

    // 4. Custom FrameFormat registration & auto-detection
    let custom = Arc::new(TestExtendedFormat);
    register_frame_format(custom.clone()).unwrap();
    assert_eq!(frame_format_by_id(42).unwrap().name(), "test-v1");
    let tmp_fmt = TempDir::new().unwrap();
    {
        let log = SecureLog::open_with_options(
            tmp_fmt.path(),
            SecureLogOptions {
                frame_format: Some(custom),
                ..Default::default()
            },
        )
        .unwrap();
        log.append_str("custom-payload", None).unwrap();
    }
    {
        let log = SecureLog::open_read_only(tmp_fmt.path(), SecureLogOptions::default()).unwrap();
        assert_eq!(log.frame_format().format_id(), 42);
        assert!(log.verify_entry(0).unwrap());
    }
}

#[test]
fn rotating_secure_log_middle_deletion_pruning_bytes_and_rotate_now() {
    // 1. Basic rotation, rotate_now(), and middle-segment deletion rejection
    let tmp = TempDir::new().unwrap();
    let sealed: Arc<Mutex<Vec<(i32, Snapshot)>>> = Arc::new(Mutex::new(Vec::new()));
    let sealed_cb = sealed.clone();

    let policy = RotationPolicy {
        max_entries_per_segment: 5,
        max_bytes_per_segment: 1024 * 1024,
        max_retained_segments: None,
        max_replay_entries_per_segment: 1000,
    };

    {
        let rlog = RotatingSecureLog::open(
            tmp.path(),
            RotatingSecureLogOptions {
                policy: Some(policy.clone()),
                on_segment_sealed: Some(Arc::new(move |id, snap| {
                    sealed_cb.lock().unwrap().push((id, snap));
                })),
                ..Default::default()
            },
        )
        .unwrap();

        for i in 0..14 {
            rlog.append_str(&format!("charge-{i}"), None).unwrap();
        }
        let next_id = rlog.rotate_now().unwrap();
        assert!(next_id >= 3);
        rlog.append_str("after-rotate-now", None).unwrap();
        assert!(rlog.verify_chain().unwrap());

        let seg1 = rlog.open_segment(1).unwrap();
        let anchor = SegmentGenesisAnchor::try_parse(&seg1.read(0).unwrap().payload).unwrap();
        let sealed_vec = sealed.lock().unwrap();
        assert_eq!(anchor.previous_segment_id, 0);
        assert_eq!(anchor.previous_root, sealed_vec[0].1.root);
    }

    // Read-only verification succeeds without creating/mutating anything
    assert!(RotatingSecureLog::verify_chain_read_only(tmp.path()).unwrap());

    // Delete a MIDDLE segment (seg-000001) -> MUST return Ok(false)!
    fs::remove_dir_all(tmp.path().join("seg-000001")).unwrap();
    assert!(!RotatingSecureLog::verify_chain_read_only(tmp.path()).unwrap());

    let reopened = RotatingSecureLog::open(
        tmp.path(),
        RotatingSecureLogOptions {
            policy: Some(policy),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!reopened.verify_chain().unwrap());

    // verify_chain_read_only on nonexistent dir returns Err and does NOT create dir
    let missing = tmp.path().join("does-not-exist-chain");
    assert!(RotatingSecureLog::verify_chain_read_only(&missing).is_err());
    assert!(!missing.exists());

    // 2. max_retained_segments pruning (deletes oldest from front; chain remains contiguous & valid)
    let tmp_prune = TempDir::new().unwrap();
    let rlog_prune = RotatingSecureLog::open(
        tmp_prune.path(),
        RotatingSecureLogOptions {
            policy: Some(RotationPolicy {
                max_entries_per_segment: 3,
                max_bytes_per_segment: 1024 * 1024,
                max_retained_segments: Some(2),
                max_replay_entries_per_segment: 100,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    for i in 0..12 {
        rlog_prune.append_str(&format!("prune-{i}"), None).unwrap();
    }
    let ids = rlog_prune.get_segment_ids();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[1], ids[0] + 1);
    assert!(rlog_prune.verify_chain().unwrap());
    assert!(RotatingSecureLog::verify_chain_read_only(tmp_prune.path()).unwrap());

    // 3. max_bytes_per_segment rotation trigger
    let tmp_bytes = TempDir::new().unwrap();
    let rlog_bytes = RotatingSecureLog::open(
        tmp_bytes.path(),
        RotatingSecureLogOptions {
            policy: Some(RotationPolicy {
                max_entries_per_segment: 1000,
                max_bytes_per_segment: 120,
                max_retained_segments: None,
                max_replay_entries_per_segment: 100,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    for i in 0..6 {
        rlog_bytes.append(&[b'A' + (i as u8); 40], None).unwrap();
    }
    assert!(rlog_bytes.current_segment_id() >= 2);
    assert!(rlog_bytes.verify_chain().unwrap());
}

#[tokio::test]
async fn async_secure_log_batches_and_flushes() {
    let tmp = TempDir::new().unwrap();
    let alog = AsyncSecureLog::open(tmp.path(), SecureLogOptions::default(), 128, 32).unwrap();
    let mut handles = Vec::new();
    let alog = Arc::new(alog);
    for i in 0..300 {
        let a = alog.clone();
        handles.push(tokio::spawn(async move {
            a.enqueue(format!("async-{i}").into_bytes(), None).await
        }));
    }
    let mut last_root = Vec::new();
    for h in handles {
        let r = h.await.unwrap().unwrap();
        if r.leaf_index == 299 {
            last_root = r.root;
        }
    }
    alog.flush().await.unwrap();
    assert_eq!(alog.entry_count(), 300);
    alog.close().await.unwrap();

    let slog = SecureLog::open_read_only(tmp.path(), SecureLogOptions::default()).unwrap();
    assert_eq!(slog.entry_count(), 300);
    assert_eq!(slog.compute_root().unwrap(), last_root);
}

#[tokio::test]
async fn snapshot_record_and_all_22_signature_algorithms() {
    // SnapshotRecord canonical ordering & truncation checks
    let mut a1 = BTreeMap::new();
    a1.insert("b".into(), "2".into());
    a1.insert("a".into(), "1".into());
    let rec = SnapshotRecord {
        mmr_size: 42,
        leaf_count: 7,
        hash_algorithm_id: SnapshotRecord::HASH_ALG_SHA256,
        root: vec![0u8; 32],
        created_at: DateTime::<Utc>::from_timestamp_millis(3_600_000).unwrap(),
        nonce: vec![1, 2, 3],
        signer_id: "test-signer".into(),
        attributes: Some(a1),
    };
    let canonical = rec.to_canonical_bytes().unwrap();
    let rt = SnapshotRecord::parse_canonical(&canonical).unwrap();
    assert_eq!(rt, rec);

    for len in 0..canonical.len() {
        assert!(SnapshotRecord::parse_canonical(&canonical[..len]).is_err());
    }

    // All 14 standalone + all 8 hybrid = 22 algorithms (including SlhDsaSha2_192s & SlhDsaSha2_256s)
    let all_algs = [
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::EcdsaP521Sha512,
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Ed448,
        SignatureAlgorithm::MlDsa44,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::SlhDsaSha2_128s,
        SignatureAlgorithm::SlhDsaSha2_128f,
        SignatureAlgorithm::SlhDsaSha2_192s,
        SignatureAlgorithm::SlhDsaSha2_192f,
        SignatureAlgorithm::SlhDsaSha2_256s,
        SignatureAlgorithm::SlhDsaSha2_256f,
        SignatureAlgorithm::HybridEd25519MlDsa44,
        SignatureAlgorithm::HybridEcdsaP256MlDsa44,
        SignatureAlgorithm::HybridEd25519MlDsa65,
        SignatureAlgorithm::HybridEcdsaP384MlDsa65,
        SignatureAlgorithm::HybridEd448MlDsa87,
        SignatureAlgorithm::HybridEcdsaP521MlDsa87,
        SignatureAlgorithm::HybridEd25519SlhDsaSha2_128f,
        SignatureAlgorithm::HybridEcdsaP256SlhDsaSha2_128f,
    ];

    let snap = Snapshot {
        mmr_size: 7,
        leaf_count: 4,
        root: vec![0x5a; 32],
    };

    for alg in all_algs {
        let signer = SoftwareLocalSigner::generate(alg).unwrap();
        let priv_pem = signer.export_private_key_pem().unwrap();
        let pub_pem = signer.export_public_key_pem().unwrap();

        // Auto-detect on PEM reload (both private and public)
        let reloaded = SoftwareLocalSigner::from_pkcs8_pem(&priv_pem, None).unwrap();
        assert_eq!(reloaded.algorithm(), alg);
        let auto_verifier = SoftwareLocalVerifier::from_spki_pem(&pub_pem, None).unwrap();
        assert_eq!(auto_verifier.algorithm(), alg);

        let ss = SnapshotSigner::new(&reloaded, None, HashAlgorithm::Sha256);
        let mut attrs = BTreeMap::new();
        attrs.insert("operator".into(), "alice".into());
        let signed = ss
            .sign(
                &snap,
                "rs-test",
                Some(attrs),
                SnapshotRecord::HASH_ALG_SHA256,
            )
            .await
            .unwrap();

        let parsed = SignedSnapshot::parse(&signed.serialize().unwrap()).unwrap();
        let verifier = SoftwareLocalVerifier::from_spki_pem(
            &pub_pem,
            Some(&parsed.local_signature_algorithm_oid),
        )
        .unwrap();
        let v = SnapshotVerifier::verify(&parsed, &verifier, &VerifyOptions::default());
        assert!(v.overall_valid(), "{alg:?} failed: {:?}", v.warnings);

        let mut bad = parsed.clone();
        let last = bad.local_signature.len() - 1;
        bad.local_signature[last] ^= 0xff;
        assert!(
            !SnapshotVerifier::verify(&bad, &verifier, &VerifyOptions::default())
                .local_signature_valid
        );
    }
}

#[test]
fn hybrid_tamper_cross_algorithm_and_vhrsnap1_preservation() {
    // 1. Hybrid component-specific tamper tests
    let signer = SoftwareLocalSigner::generate(SignatureAlgorithm::HybridEd25519MlDsa65).unwrap();
    let other_alg =
        SoftwareLocalSigner::generate(SignatureAlgorithm::HybridEd25519MlDsa44).unwrap();
    let standalone = SoftwareLocalSigner::generate(SignatureAlgorithm::Ed25519).unwrap();

    let msg = b"hybrid-tamper-test-payload";
    let sig = signer.sign(msg).unwrap();
    let verifier = signer.to_verifier();
    assert!(verifier.verify(msg, &sig));

    let (c_sig, p_sig) = decode_hybrid_signature(&sig).unwrap();
    assert!(!c_sig.is_empty() && !p_sig.is_empty());

    // Flip classical signature byte -> must fail
    let mut bad_classical = sig.clone();
    bad_classical[12] ^= 0x01;
    assert!(!verifier.verify(msg, &bad_classical));

    // Flip PQC signature byte -> must fail
    let mut bad_pqc = sig.clone();
    let pqc_offset = 12 + c_sig.len() + 4;
    bad_pqc[pqc_offset] ^= 0x01;
    assert!(!verifier.verify(msg, &bad_pqc));

    // Trailing byte -> must fail
    let mut trailing = sig.clone();
    trailing.push(0x00);
    assert!(decode_hybrid_signature(&trailing).is_err());
    assert!(!verifier.verify(msg, &trailing));

    // Cross-algorithm rejection
    assert!(!other_alg.to_verifier().verify(msg, &sig));
    assert!(!standalone.to_verifier().verify(msg, &sig));

    // 2. VHRSNAP1 raw_record_bytes preservation & OID mismatch rejection
    let mut v1_bytes = Vec::new();
    v1_bytes.extend_from_slice(b"VHRSNAP1");
    v1_bytes.extend_from_slice(&7i64.to_be_bytes()); // mmr_size
    v1_bytes.extend_from_slice(&4i64.to_be_bytes()); // leaf_count
    v1_bytes.extend_from_slice(&1i32.to_be_bytes()); // SHA-256
    v1_bytes.extend_from_slice(&32i32.to_be_bytes());
    v1_bytes.extend_from_slice(&[0x33u8; 32]); // root
    v1_bytes.extend_from_slice(&1_700_000_000_000i64.to_be_bytes()); // created_at ms
    v1_bytes.extend_from_slice(&4i32.to_be_bytes());
    v1_bytes.extend_from_slice(&[1, 2, 3, 4]); // nonce
    let sid = b"legacy-v1-signer";
    v1_bytes.extend_from_slice(&(sid.len() as i32).to_be_bytes());
    v1_bytes.extend_from_slice(sid);

    let v1_sig = standalone.sign(&v1_bytes).unwrap();
    let v1_signed = SignedSnapshot {
        record: SnapshotRecord::parse_canonical(&v1_bytes).unwrap(),
        raw_record_bytes: v1_bytes.clone(),
        rfc3161_token: None,
        local_signature_algorithm_oid: standalone.algorithm_oid().to_string(),
        local_signature: v1_sig,
        signer_certificate_der: None,
    };

    let wire = v1_signed.serialize().unwrap();
    let parsed = SignedSnapshot::parse(&wire).unwrap();
    assert_eq!(&parsed.raw_record_bytes[..8], b"VHRSNAP1");
    assert_eq!(parsed.raw_record_bytes, v1_bytes);

    let v = SnapshotVerifier::verify(
        &parsed,
        standalone.to_verifier().as_ref(),
        &VerifyOptions::default(),
    );
    assert!(
        v.overall_valid(),
        "VHRSNAP1 verify failed: {:?}",
        v.warnings
    );

    // OID mismatch MUST fail verification (not warn-only!)
    let mut wrong_oid = parsed.clone();
    wrong_oid.local_signature_algorithm_oid = SignatureAlgorithm::Ed448.oid().to_string();
    let v_bad_oid = SnapshotVerifier::verify(
        &wrong_oid,
        standalone.to_verifier().as_ref(),
        &VerifyOptions::default(),
    );
    assert!(!v_bad_oid.local_signature_valid);
    assert!(!v_bad_oid.overall_valid());

    // check_revocation MUST fail closed
    let v_rev = SnapshotVerifier::verify(
        &parsed,
        standalone.to_verifier().as_ref(),
        &VerifyOptions {
            check_revocation: true,
            ..Default::default()
        },
    );
    assert!(!v_rev.overall_valid());
}

#[test]
fn asn1_high_arc_oid_and_max_depth() {
    // ITU-T X.690: 2.x where x >= 48 requires base-128 multi-byte first subidentifier
    for oid in ["2.48", "2.48.1.2", "2.999.1.2.3.4", "1.3.6.1.4.1.62850.1.8"] {
        let der = der_oid(oid).unwrap();
        let node = parse_der(&der).unwrap();
        assert_eq!(decode_oid(node.content).unwrap(), oid);
    }
    assert!(der_oid("3.1.2").is_err());
    assert!(der_oid("1.40.1").is_err());

    // Nesting depth > 64 rejected cleanly
    let mut nested = der_integer_u64(1);
    for _ in 0..70 {
        nested = der_wrap(TAG_SEQUENCE, &nested);
    }
    assert!(validate_der_depth(&nested).is_err());
}

// ---- Mock RFC 3161 TSA for offline RFC 3161 / X.509 / RFC 4998 tests ----

fn encode_gen_time(dt: DateTime<Utc>) -> Vec<u8> {
    let s = dt.format("%Y%m%d%H%M%SZ").to_string();
    der_wrap(TAG_GENERALIZED_TIME, s.as_bytes())
}

struct MockTsa {
    key: p256::ecdsa::SigningKey,
    cert_der: Vec<u8>,
    issuer_der: Vec<u8>,
    cert_serial: u64,
    next_serial: u64,
}

impl MockTsa {
    fn create(cn: &str, not_before: DateTime<Utc>, not_after: DateTime<Utc>) -> Self {
        Self::create_with_eku(cn, not_before, not_after, true, false)
    }

    fn create_with_eku(
        cn: &str,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        include_tsa_eku: bool,
        include_unknown_critical_ext: bool,
    ) -> Self {
        let key = p256::ecdsa::SigningKey::generate();
        let spki_der = key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let cert_serial = 12345u64;

        let rdn = der_set(&[der_sequence(&[
            der_oid("2.5.4.3").unwrap(),
            der_wrap(TAG_UTF8_STRING, cn.as_bytes()),
        ])]);
        let name = der_sequence(&[rdn]);
        let sig_alg = der_algorithm_identifier("1.2.840.10045.4.3.2", false).unwrap();
        let validity = der_sequence(&[encode_gen_time(not_before), encode_gen_time(not_after)]);

        let mut exts = vec![
            der_sequence(&[
                der_oid("2.5.29.19").unwrap(), // BasicConstraints CA:FALSE
                der_boolean(true),
                der_octet_string(&der_sequence(&[])),
            ]),
            der_sequence(&[
                der_oid("2.5.29.15").unwrap(), // KeyUsage digitalSignature
                der_boolean(true),
                der_octet_string(&der_wrap(TAG_BIT_STRING, &[7, 0x80])),
            ]),
        ];
        if include_tsa_eku {
            exts.push(der_sequence(&[
                der_oid("2.5.29.37").unwrap(), // ExtendedKeyUsage id-kp-timeStamping
                der_boolean(true),
                der_octet_string(&der_sequence(&[der_oid("1.3.6.1.5.5.7.3.8").unwrap()])),
            ]));
        }
        if include_unknown_critical_ext {
            exts.push(der_sequence(&[
                der_oid("1.3.6.1.4.1.99999.99").unwrap(),
                der_boolean(true),
                der_octet_string(&[0x05, 0x00]),
            ]));
        }

        let tbs = der_sequence(&[
            der_context_tag(0, true, &der_integer_u64(2)),
            der_integer_u64(cert_serial),
            sig_alg.clone(),
            name.clone(),
            validity,
            name.clone(),
            spki_der,
            der_context_tag(3, true, &der_sequence(&exts)),
        ]);
        let sig: p256::ecdsa::DerSignature = key.sign(&tbs);
        let cert_der = der_sequence(&[tbs, sig_alg, der_bit_string(sig.as_bytes())]);

        Self {
            key,
            cert_der,
            issuer_der: name,
            cert_serial,
            next_serial: 1,
        }
    }

    fn issue_for_data(
        &mut self,
        data: &[u8],
        alg: HashAlgorithm,
        gen_time: DateTime<Utc>,
    ) -> Vec<u8> {
        self.issue_for_hash(&alg.hash(data), alg, gen_time)
    }

    fn issue_for_hash(
        &mut self,
        hash: &[u8],
        alg: HashAlgorithm,
        gen_time: DateTime<Utc>,
    ) -> Vec<u8> {
        self.issue_custom(hash, alg, gen_time, true, true, None)
    }

    fn issue_custom(
        &mut self,
        hash: &[u8],
        alg: HashAlgorithm,
        gen_time: DateTime<Utc>,
        include_content_type: bool,
        match_serial: bool,
        nonce: Option<u64>,
    ) -> Vec<u8> {
        let serial = self.next_serial;
        self.next_serial += 1;
        let mut tst_fields = vec![
            der_integer_u64(1),
            der_oid("1.2.3.4.5.6.7").unwrap(),
            der_sequence(&[
                der_algorithm_identifier(alg.oid(), false).unwrap(),
                der_octet_string(hash),
            ]),
            der_integer_u64(serial),
            encode_gen_time(gen_time),
        ];
        if let Some(n) = nonce {
            tst_fields.push(der_integer_u64(n));
        }
        let tst_info = der_sequence(&tst_fields);

        let tst_digest = HashAlgorithm::Sha256.hash(&tst_info);
        let mut attrs = Vec::new();
        if include_content_type {
            attrs.push(der_sequence(&[
                der_oid("1.2.840.113549.1.9.3").unwrap(),
                der_set(&[der_oid("1.2.840.113549.1.9.16.1.4").unwrap()]),
            ]));
        }
        attrs.push(der_sequence(&[
            der_oid("1.2.840.113549.1.9.4").unwrap(),
            der_set(&[der_octet_string(&tst_digest)]),
        ]));
        let signed_attrs_set = der_set(&attrs);
        let signed_attrs_content = parse_der(&signed_attrs_set).unwrap().content.to_vec();
        let sig: p256::ecdsa::DerSignature = self.key.sign(&signed_attrs_set);

        let sid_serial = if match_serial {
            self.cert_serial
        } else {
            self.cert_serial + 999
        };
        let signer_info = der_sequence(&[
            der_integer_u64(1),
            der_sequence(&[self.issuer_der.clone(), der_integer_u64(sid_serial)]),
            der_algorithm_identifier(HashAlgorithm::Sha256.oid(), false).unwrap(),
            der_context_tag(0, true, &signed_attrs_content),
            der_algorithm_identifier("1.2.840.10045.4.3.2", false).unwrap(),
            der_octet_string(sig.as_bytes()),
        ]);

        let encap = der_sequence(&[
            der_oid("1.2.840.113549.1.9.16.1.4").unwrap(),
            der_context_tag(0, true, &der_octet_string(&tst_info)),
        ]);
        let sd = der_sequence(&[
            der_integer_u64(3),
            der_set(&[der_algorithm_identifier(HashAlgorithm::Sha256.oid(), false).unwrap()]),
            encap,
            der_context_tag(0, true, &self.cert_der),
            der_set(&[signer_info]),
        ]);
        der_sequence(&[
            der_oid("1.2.840.113549.1.7.2").unwrap(),
            der_context_tag(0, true, &sd),
        ])
    }
}

#[test]
fn rfc3161_and_x509_strictness_checks() {
    let now = Utc::now();
    let mut tsa_ok = MockTsa::create(
        "Good TSA",
        now - Duration::days(1),
        now + Duration::days(30),
    );
    let mut tsa_no_eku = MockTsa::create_with_eku(
        "No EKU TSA",
        now - Duration::days(1),
        now + Duration::days(30),
        false,
        false,
    );
    let tsa_crit_ext = MockTsa::create_with_eku(
        "Unknown Crit Ext",
        now - Duration::days(1),
        now + Duration::days(30),
        true,
        true,
    );

    let data = b"rfc3161-strict-test";
    let h = HashAlgorithm::Sha256.hash(data);

    // 1. Omitted nonce in TimeStampResp MUST be rejected
    let tok_no_nonce = tsa_ok.issue_custom(&h, HashAlgorithm::Sha256, now, true, true, None);
    let resp_no_nonce = der_sequence(&[der_sequence(&[der_integer_u64(0)]), tok_no_nonce]);
    assert!(extract_token_from_resp(&resp_no_nonce, &[1, 2, 3, 4, 5, 6, 7, 8]).is_err());

    // Matching nonce succeeds
    let tok_with_nonce = tsa_ok.issue_custom(&h, HashAlgorithm::Sha256, now, true, true, Some(42));
    let resp_ok = der_sequence(&[der_sequence(&[der_integer_u64(0)]), tok_with_nonce]);
    assert!(extract_token_from_resp(&resp_ok, &[42]).is_ok());

    // 2. Missing CMS contentType attribute MUST fail
    let tok_no_ct = tsa_ok.issue_custom(&h, HashAlgorithm::Sha256, now, false, true, None);
    let res_no_ct = Rfc3161TimestampClient::verify_token(&tok_no_ct, data, None, None, None);
    assert!(!res_no_ct.valid);

    // 3. Unmatched signer serial MUST fail (no blind fallback to certs[0])
    let tok_bad_sid = tsa_ok.issue_custom(&h, HashAlgorithm::Sha256, now, true, false, None);
    let res_bad_sid = Rfc3161TimestampClient::verify_token(&tok_bad_sid, data, None, None, None);
    assert!(!res_bad_sid.valid);

    // 4. TSA cert without id-kp-timeStamping EKU MUST fail when trust anchor is validated
    let tok_no_eku = tsa_no_eku.issue_for_data(data, HashAlgorithm::Sha256, now);
    let anchors = vec![tsa_no_eku.cert_der.clone()];
    let res_no_eku =
        Rfc3161TimestampClient::verify_token(&tok_no_eku, data, None, Some(&anchors), None);
    assert!(!res_no_eku.valid);

    // 5. Certificate with unrecognized critical extension MUST fail chain validation
    let mut warnings = Vec::new();
    assert!(!validate_certificate_chain(
        &tsa_crit_ext.cert_der,
        now,
        std::slice::from_ref(&tsa_crit_ext.cert_der),
        &[],
        &mut warnings
    ));
}

#[test]
fn rfc4998_full_lifecycle_passthrough_and_tamper_detection() {
    let now = Utc::now();
    let mut tsa1 = MockTsa::create(
        "Mock TSA 1",
        now - Duration::days(10),
        now + Duration::days(30),
    );
    let mut tsa2 = MockTsa::create(
        "Mock TSA 2",
        now - Duration::days(5),
        now + Duration::days(60),
    );

    let data = b"canonical-snapshot-payload-v2";
    let tst0 = tsa1.issue_for_data(data, HashAlgorithm::Sha256, now - Duration::minutes(30));

    // RFC 4998 §4.2: 1-element PartialHashtree[0] = [h_data] MUST pass h_data through unchanged
    let h_data = HashAlgorithm::Sha256.hash(data);
    let er_single = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: tst0.clone(),
                digest_algorithm_oid: Some(HashAlgorithm::Sha256.oid().into()),
                reduced_hashtree: Some(vec![vec![h_data]]),
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().into()],
    )
    .unwrap();
    let opts = ErsVerifyOptions {
        trust_anchors_der: vec![tsa1.cert_der.clone(), tsa2.cert_der.clone()],
        ..Default::default()
    };
    let (ok_single, det_single) = er_single.verify(data, &opts);
    assert!(
        ok_single,
        "1-element PartialHashtree[0] pass-through failed: {det_single:?}"
    );

    // Per-chain digest algorithm mismatch rejected
    assert!(
        EvidenceRecord::new(
            vec![ArchiveTimeStampChain {
                archive_time_stamps: vec![ArchiveTimeStamp {
                    time_stamp_token: tst0.clone(),
                    digest_algorithm_oid: Some(HashAlgorithm::Sha512.oid().into()),
                    reduced_hashtree: None,
                }],
            }],
            vec![HashAlgorithm::Sha256.oid().into()],
        )
        .is_err()
    );

    // Full multi-chain lifecycle
    let er = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: tst0.clone(),
                digest_algorithm_oid: Some(HashAlgorithm::Sha256.oid().into()),
                reduced_hashtree: None,
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().into()],
    )
    .unwrap();

    // §5.1 time-stamp renewal
    let tst1 = tsa1.issue_for_data(&tst0, HashAlgorithm::Sha256, now - Duration::minutes(20));
    let er = er.append_timestamp_renewal(tst1).unwrap();

    // §5.2 hash-tree renewal to SHA-512
    let (root1, tree1) = er
        .prepare_hash_tree_renewal(data, HashAlgorithm::Sha512)
        .unwrap();
    let tst2 = tsa2.issue_for_hash(&root1, HashAlgorithm::Sha512, now - Duration::minutes(10));
    let er = er
        .append_hash_tree_renewal(tst2, HashAlgorithm::Sha512, tree1)
        .unwrap();

    // Second §5.2 renewal to SHA-384
    let (root2, tree2) = er
        .prepare_hash_tree_renewal(data, HashAlgorithm::Sha384)
        .unwrap();
    let tst3 = tsa2.issue_for_hash(&root2, HashAlgorithm::Sha384, now - Duration::minutes(5));
    let er = er
        .append_hash_tree_renewal(tst3, HashAlgorithm::Sha384, tree2)
        .unwrap();

    let encoded = er.encode().unwrap();
    // Trailing DER bytes rejected
    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    assert!(EvidenceRecord::decode(&with_trailing).is_err());

    let decoded = EvidenceRecord::decode(&encoded).unwrap();
    let (ok, details) = decoded.verify(data, &opts);
    assert!(ok, "ERS verify failed: {details:?}");
    assert_eq!(details.len(), 4);

    // check_revocation fails closed
    let rev_opts = ErsVerifyOptions {
        check_revocation: true,
        ..opts.clone()
    };
    assert!(!decoded.verify(data, &rev_opts).0);

    // Tampered original data fails
    let mut bad_data = data.to_vec();
    bad_data[0] ^= 0xff;
    assert!(!decoded.verify(&bad_data, &opts).0);

    // Non-monotonic rejection
    let tst_older = tsa1.issue_for_data(&tst0, HashAlgorithm::Sha256, now - Duration::minutes(40));
    let er_mono = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: tst0,
                digest_algorithm_oid: Some(HashAlgorithm::Sha256.oid().into()),
                reduced_hashtree: None,
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().into()],
    )
    .unwrap()
    .append_timestamp_renewal(tst_older)
    .unwrap();
    assert!(!er_mono.verify(data, &ErsVerifyOptions::default()).0);
}

#[test]
fn secure_log_writer_lock_prevents_concurrent_writers_and_allows_readers() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // 1. Open writer and append initial entries
    let writer = SecureLog::open(dir).unwrap();
    writer.append_str("entry-0", None).unwrap();
    writer.append_str("entry-1", None).unwrap();

    // 2. Second SecureLog::open on same directory MUST fail immediately with WouldBlock
    match SecureLog::open(dir) {
        Err(MmrError::Io(e)) => {
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::WouldBlock,
                "expected WouldBlock, got: {e}"
            );
        }
        Err(other) => panic!("expected Io(WouldBlock), got: {other:?}"),
        Ok(_) => panic!("second concurrent SecureLog::open unexpectedly succeeded!"),
    }

    // 3. Read-only open MUST succeed while writer holds the exclusive lock!
    {
        let reader = SecureLog::open_read_only(dir, SecureLogOptions::default()).unwrap();
        assert!(reader.is_read_only());
        assert_eq!(reader.entry_count(), 2);
        assert!(reader.verify_entry(0).unwrap());
        assert!(reader.verify_entry(1).unwrap());
        assert!(reader.verify_internal_consistency().unwrap());
    }

    // 4. Cross-process lock contention: spawning `vmmr append` fails cleanly while
    //    `vmmr info` and `vmmr verify` succeed!
    #[cfg(feature = "cli")]
    {
        let vmmr_bin = env!("CARGO_BIN_EXE_vmmr");
        let dir_s = dir.to_str().unwrap();

        let append_out = std::process::Command::new(vmmr_bin)
            .args(["append", dir_s, "--data", "blocked-by-lock"])
            .output()
            .expect("spawn vmmr append");
        assert_ne!(
            append_out.status.code(),
            Some(0),
            "vmmr append must fail while parent holds writer lock"
        );
        let stderr = String::from_utf8_lossy(&append_out.stderr);
        assert!(
            stderr.to_lowercase().contains("lock"),
            "expected lock error message, got stderr: {stderr}"
        );

        let info_out = std::process::Command::new(vmmr_bin)
            .args(["info", dir_s, "--json"])
            .output()
            .expect("spawn vmmr info");
        assert_eq!(
            info_out.status.code(),
            Some(0),
            "vmmr info must succeed while writer holds lock: {}",
            String::from_utf8_lossy(&info_out.stderr)
        );

        let verify_out = std::process::Command::new(vmmr_bin)
            .args(["verify", dir_s, "--json"])
            .output()
            .expect("spawn vmmr verify");
        assert_eq!(
            verify_out.status.code(),
            Some(0),
            "vmmr verify must succeed while writer holds lock: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
    }

    // 5. Dropping the writer releases the OS lock so a new SecureLog::open succeeds!
    drop(writer);
    let writer2 = SecureLog::open(dir).unwrap();
    assert_eq!(writer2.entry_count(), 2);
    writer2.append_str("entry-2-after-unlock", None).unwrap();
    assert_eq!(writer2.entry_count(), 3);
}
