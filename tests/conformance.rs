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
    TAG_GENERALIZED_TIME, TAG_UTF8_STRING, der_algorithm_identifier, der_bit_string,
    der_context_tag, der_integer_u64, der_octet_string, der_oid, der_sequence, der_set, der_wrap,
    parse_der,
};
use vanaheimr_mmr::{
    AppendOptions, ArchiveTimeStamp, ArchiveTimeStampChain, AsyncSecureLog, DefaultFrameFormat,
    ErsVerifyOptions, EvidenceRecord, FileMmrStore, FrameFormat, InMemoryMmrStore,
    MerkleMountainRange, MmrError, MmrHasher, MmrPosition, ReplayProtectionStore,
    RotatingSecureLog, RotatingSecureLogOptions, RotationPolicy, SecureLog, SecureLogOptions,
    SegmentGenesisAnchor, Sha256MmrHasher, SignedSnapshot, Snapshot, SnapshotRecord,
    SnapshotSigner, SnapshotVerifier, SoftwareLocalSigner, SoftwareLocalVerifier, VerifyOptions,
    frame_format_by_id, register_frame_format,
};

#[test]
fn position_math_sanity() {
    let cases = [(1, 0), (2, 0), (3, 1), (4, 0), (5, 0), (6, 1), (7, 2), (15, 3)];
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

    // FileMmrStore incomplete rollup truncation
    let tmp = TempDir::new().unwrap();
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
        let mut f = fs::OpenOptions::new().append(true).open(&file).unwrap();
        f.write_all(&vec![0u8; hasher.hash_size() * 2]).unwrap();
    }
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
fn secure_log_power_loss_legacy_replay_and_custom_format() {
    // 1. Power-loss recovery reconciling mmr ahead of log.idx & pruning producers.idx
    let tmp = TempDir::new().unwrap();
    let root_at_3 = {
        let log = SecureLog::open(tmp.path()).unwrap();
        for i in 0..3 {
            log.append_str(&format!("ok-{i}"), Some(&AppendOptions::with_producer("cp1", i)))
                .unwrap();
        }
        let r = log.compute_root().unwrap();
        log.append_str("uncommitted-4", Some(&AppendOptions::with_producer("cp1", 3)))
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

    // 2. Legacy log without preamble
    let tmp_legacy = TempDir::new().unwrap();
    let hasher = Arc::new(Sha256MmrHasher);
    let payload0 = b"legacy-entry-0";
    let mut frame0 = vec![0u8; 12 + payload0.len()];
    DefaultFrameFormat
        .encode_header(&mut frame0[..12], 1_700_000_000_000_000, payload0.len() as i32)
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

    // 3. Bounded ReplayProtectionStore + compaction + tail truncation
    let tmp_rp = TempDir::new().unwrap();
    let rp_path = tmp_rp.path().join("producers.idx");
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
        assert!(fs::metadata(&rp_path).unwrap().len() < before);
    }
    {
        let mut f = fs::OpenOptions::new().append(true).open(&rp_path).unwrap();
        f.write_all(&[0x00, 0x04, b'c', b'p']).unwrap();
    }
    {
        let rp = ReplayProtectionStore::open(&rp_path, 3).unwrap();
        assert_eq!(rp.count(), 3);
        assert_eq!(rp.try_get("cp1", 8), Some(8));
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
        let log = SecureLog::open(tmp_fmt.path()).unwrap();
        assert_eq!(log.frame_format().format_id(), 42);
        assert!(log.verify_entry(0).unwrap());
    }
}

#[test]
fn rotating_secure_log_anchors_and_prunes() {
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
        assert!(rlog.current_segment_id() >= 2);
        assert!(rlog.verify_chain().unwrap());

        let seg1 = rlog.open_segment(1).unwrap();
        let anchor = SegmentGenesisAnchor::try_parse(&seg1.read(0).unwrap().payload).unwrap();
        let sealed_vec = sealed.lock().unwrap();
        assert_eq!(anchor.previous_segment_id, 0);
        assert_eq!(anchor.previous_root, sealed_vec[0].1.root);
    }

    // Tamper segment 0 -> verify_chain returns false
    let seg0_log = tmp.path().join("seg-000000").join("log.dat");
    let mut raw = fs::read(&seg0_log).unwrap();
    *raw.last_mut().unwrap() ^= 0xff;
    fs::write(&seg0_log, &raw).unwrap();

    let reopened = RotatingSecureLog::open(
        tmp.path(),
        RotatingSecureLogOptions {
            policy: Some(policy),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!reopened.verify_chain().unwrap());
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

    let slog = SecureLog::open(tmp.path()).unwrap();
    assert_eq!(slog.entry_count(), 300);
    assert_eq!(slog.compute_root().unwrap(), last_root);
}

#[tokio::test]
async fn snapshot_record_and_all_14_signature_algorithms() {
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

    // All 14 algorithms: generate -> PEM export -> reload from PEM -> sign -> serialize -> verify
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
        SignatureAlgorithm::SlhDsaSha2_192f,
        SignatureAlgorithm::SlhDsaSha2_256f,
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

        let reloaded = SoftwareLocalSigner::from_pkcs8_pem(&priv_pem, None).unwrap();
        assert_eq!(reloaded.algorithm(), alg);

        let ss = SnapshotSigner::new(&reloaded, None, HashAlgorithm::Sha256);
        let mut attrs = BTreeMap::new();
        attrs.insert("operator".into(), "alice".into());
        let signed = ss
            .sign(&snap, "rs-test", Some(attrs), SnapshotRecord::HASH_ALG_SHA256)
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
        bad.local_signature[0] ^= 0xff;
        assert!(!SnapshotVerifier::verify(&bad, &verifier, &VerifyOptions::default()).local_signature_valid);
    }
}

// ---- Mock RFC 3161 TSA for offline RFC 4998 tests ----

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
        let key = p256::ecdsa::SigningKey::generate();
        let spki_der = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let cert_serial = 12345u64;

        let rdn = der_set(&[der_sequence(&[
            der_oid("2.5.4.3").unwrap(),
            der_wrap(TAG_UTF8_STRING, cn.as_bytes()),
        ])]);
        let name = der_sequence(&[rdn]);
        let sig_alg = der_algorithm_identifier("1.2.840.10045.4.3.2", false).unwrap();
        let validity = der_sequence(&[encode_gen_time(not_before), encode_gen_time(not_after)]);
        let tbs = der_sequence(&[
            der_context_tag(0, true, &der_integer_u64(2)),
            der_integer_u64(cert_serial),
            sig_alg.clone(),
            name.clone(),
            validity,
            name.clone(),
            spki_der,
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

    fn issue_for_data(&mut self, data: &[u8], alg: HashAlgorithm, gen_time: DateTime<Utc>) -> Vec<u8> {
        self.issue_for_hash(&alg.hash(data), alg, gen_time)
    }

    fn issue_for_hash(&mut self, hash: &[u8], alg: HashAlgorithm, gen_time: DateTime<Utc>) -> Vec<u8> {
        let serial = self.next_serial;
        self.next_serial += 1;
        let tst_info = der_sequence(&[
            der_integer_u64(1),
            der_oid("1.2.3.4.5.6.7").unwrap(),
            der_sequence(&[
                der_algorithm_identifier(alg.oid(), false).unwrap(),
                der_octet_string(hash),
            ]),
            der_integer_u64(serial),
            encode_gen_time(gen_time),
        ]);

        let tst_digest = HashAlgorithm::Sha256.hash(&tst_info);
        let attr_ct = der_sequence(&[
            der_oid("1.2.840.113549.1.9.3").unwrap(),
            der_set(&[der_oid("1.2.840.113549.1.9.16.1.4").unwrap()]),
        ]);
        let attr_md = der_sequence(&[
            der_oid("1.2.840.113549.1.9.4").unwrap(),
            der_set(&[der_octet_string(&tst_digest)]),
        ]);
        let signed_attrs_set = der_set(&[attr_ct, attr_md]);
        let signed_attrs_content = parse_der(&signed_attrs_set).unwrap().content.to_vec();
        let sig: p256::ecdsa::DerSignature = self.key.sign(&signed_attrs_set);

        let signer_info = der_sequence(&[
            der_integer_u64(1),
            der_sequence(&[self.issuer_der.clone(), der_integer_u64(self.cert_serial)]),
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
fn rfc4998_full_lifecycle_and_tamper_detection() {
    let now = Utc::now();
    let mut tsa1 = MockTsa::create("Mock TSA 1", now - Duration::days(10), now + Duration::days(30));
    let mut tsa2 = MockTsa::create("Mock TSA 2", now - Duration::days(5), now + Duration::days(60));

    let data = b"canonical-snapshot-payload-v2";
    let tst0 = tsa1.issue_for_data(data, HashAlgorithm::Sha256, now - Duration::minutes(30));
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
    let (root1, tree1) = er.prepare_hash_tree_renewal(data, HashAlgorithm::Sha512).unwrap();
    let tst2 = tsa2.issue_for_hash(&root1, HashAlgorithm::Sha512, now - Duration::minutes(10));
    let er = er.append_hash_tree_renewal(tst2, HashAlgorithm::Sha512, tree1).unwrap();

    // Second §5.2 renewal to SHA-384
    let (root2, tree2) = er.prepare_hash_tree_renewal(data, HashAlgorithm::Sha384).unwrap();
    let tst3 = tsa2.issue_for_hash(&root2, HashAlgorithm::Sha384, now - Duration::minutes(5));
    let er = er.append_hash_tree_renewal(tst3, HashAlgorithm::Sha384, tree2).unwrap();

    let decoded = EvidenceRecord::decode(&er.encode().unwrap()).unwrap();
    let opts = ErsVerifyOptions {
        trust_anchors_der: vec![tsa1.cert_der.clone(), tsa2.cert_der.clone()],
        extra_candidates_der: Vec::new(),
    };
    let (ok, details) = decoded.verify(data, &opts);
    assert!(ok, "ERS verify failed: {details:?}");
    assert_eq!(details.len(), 4);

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
