use std::fs;
use std::path::PathBuf;
use std::process::Command;

use chrono::{Duration, Utc};
use p256::elliptic_curve::Generate;
use pkcs8::EncodePublicKey;
use serde_json::Value;
use signature::Signer;
use tempfile::TempDir;

use vanaheimr_mmr::signing::algorithm::HashAlgorithm;
use vanaheimr_mmr::signing::asn1::{
    TAG_BIT_STRING, TAG_GENERALIZED_TIME, TAG_UTF8_STRING, der_algorithm_identifier,
    der_bit_string, der_boolean, der_context_tag, der_integer_u64, der_octet_string, der_oid,
    der_sequence, der_set, der_wrap, encode_pem, parse_der,
};
use vanaheimr_mmr::{
    ArchiveTimeStamp, ArchiveTimeStampChain, EvidenceRecord, RotatingSecureLog,
    RotatingSecureLogOptions, RotationPolicy, SignedSnapshot, SnapshotRecord,
};

fn vmmr() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vmmr"))
}

fn run_vmmr(args: &[&str]) -> (i32, String, String) {
    let out = vmmr().args(args).output().expect("failed to execute vmmr");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_read_only_info_verify_append_and_recover() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("nonexistent-dir");
    let missing_s = missing.to_str().unwrap();

    // info & verify on nonexistent dir MUST fail with exit 1 and NOT create the directory
    let (rc_info, _, _) = run_vmmr(&["info", missing_s]);
    assert_eq!(rc_info, 1);
    assert!(!missing.exists(), "vmmr info must NOT create directory");

    let (rc_ver, _, _) = run_vmmr(&["verify", missing_s]);
    assert_eq!(rc_ver, 1);
    assert!(!missing.exists(), "vmmr verify must NOT create directory");

    // append creates log and appends entries (with replay protection)
    let log_dir = tmp.path().join("mylog");
    let log_s = log_dir.to_str().unwrap();
    let (rc, out, err) = run_vmmr(&[
        "append",
        log_s,
        "--data",
        "hello-world",
        "--producer",
        "cp1",
        "--seq",
        "1",
        "--json",
    ]);
    assert_eq!(rc, 0, "append failed: {err}");
    let j: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["Command"], "append");
    assert_eq!(j["LeafIndex"], 0);
    assert_eq!(j["LeafPosition"], 1);
    assert_eq!(j["MmrSize"], 1);
    assert_eq!(j["LeafCount"], 1);

    // Duplicate producer+seq returns same LeafIndex
    let (rc_dup, out_dup, _) = run_vmmr(&[
        "--json",
        "append",
        log_s,
        "--data",
        "duplicate",
        "--producer",
        "cp1",
        "--seq",
        "1",
    ]);
    assert_eq!(rc_dup, 0);
    let j_dup: Value = serde_json::from_str(&out_dup).unwrap();
    assert_eq!(j_dup["LeafIndex"], 0);
    assert_eq!(j_dup["LeafCount"], 1);

    // Append second entry
    let (rc2, _, _) = run_vmmr(&[
        "append",
        log_s,
        "--data",
        "second-entry-long-payload-1234567890",
    ]);
    assert_eq!(rc2, 0);

    // info --json
    let (rc_i, out_i, _) = run_vmmr(&["info", log_s, "--json"]);
    assert_eq!(rc_i, 0);
    let ji: Value = serde_json::from_str(&out_i).unwrap();
    assert_eq!(ji["Command"], "info");
    assert_eq!(ji["Entries"], 2);

    // Truncate log.dat mid-payload of entry 1
    let log_dat = log_dir.join("log.dat");
    let orig_len = fs::metadata(&log_dat).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&log_dat)
        .unwrap()
        .set_len(orig_len - 10)
        .unwrap();

    // Default read-only verify MUST fail without mutating log.dat
    let (rc_ro, out_ro, _) = run_vmmr(&["verify", log_s, "--json"]);
    assert_eq!(rc_ro, 1);
    let j_ro: Value = serde_json::from_str(&out_ro).unwrap();
    assert_eq!(j_ro["Verified"], false);
    assert_eq!(fs::metadata(&log_dat).unwrap().len(), orig_len - 10);

    // verify --recover MUST recover back to entry 0 and succeed
    let (rc_rec, out_rec, err_rec) = run_vmmr(&["verify", log_s, "--recover", "--json"]);
    assert_eq!(rc_rec, 0, "verify --recover failed: {err_rec}");
    let j_rec: Value = serde_json::from_str(&out_rec).unwrap();
    assert_eq!(j_rec["Verified"], true);
    assert_eq!(j_rec["EntriesChecked"], 1);
}

#[test]
fn cli_verify_chain_and_check_vectors() {
    let tmp = TempDir::new().unwrap();
    let chain_dir = tmp.path().join("chain");
    {
        let rlog = RotatingSecureLog::open(
            &chain_dir,
            RotatingSecureLogOptions {
                policy: Some(RotationPolicy {
                    max_entries_per_segment: 3,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
        for i in 0..8 {
            rlog.append_str(&format!("seg-item-{i}"), None).unwrap();
        }
    }

    let chain_s = chain_dir.to_str().unwrap();
    let (rc, out, err) = run_vmmr(&["verify-chain", chain_s, "--json"]);
    assert_eq!(rc, 0, "verify-chain failed: {err}");
    let j: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["Command"], "verify-chain");
    assert_eq!(j["Verified"], true);
    assert!(j["SegmentCount"].as_u64().unwrap() >= 3);

    // Delete middle segment -> verify-chain MUST exit 1 with Verified: false
    fs::remove_dir_all(chain_dir.join("seg-000001")).unwrap();
    let (rc_bad, out_bad, _) = run_vmmr(&["--json", "verify-chain", chain_s]);
    assert_eq!(rc_bad, 1);
    let j_bad: Value = serde_json::from_str(&out_bad).unwrap();
    assert_eq!(j_bad["Verified"], false);

    // Missing dir -> exit 1, must NOT create dir
    let missing = tmp.path().join("no-chain-dir");
    let (rc_miss, _, _) = run_vmmr(&["verify-chain", missing.to_str().unwrap()]);
    assert_eq!(rc_miss, 1);
    assert!(!missing.exists());

    // check-vectors against frozen golden-vectors.json (if present in parent conformance repo)
    let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
        .join("golden-vectors.json");
    if vectors_path.exists() {
        let (rc_vec, out_vec, err_vec) =
            run_vmmr(&["--json", "check-vectors", vectors_path.to_str().unwrap()]);
        assert_eq!(rc_vec, 0, "check-vectors failed:\n{out_vec}\n{err_vec}");
        let jv: Value = serde_json::from_str(&out_vec).unwrap();
        assert_eq!(jv["Command"], "check-vectors");
        assert_eq!(jv["Verified"], true);
        assert!(jv["ChecksRun"].as_u64().unwrap() > 50);
        assert_eq!(jv["Failures"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn cli_hybrid_keygen_sign_verify_and_ers_json_flag_order_and_revocation() {
    let tmp = TempDir::new().unwrap();
    let log_dir = tmp.path().join("log");
    let log_s = log_dir.to_str().unwrap();
    assert_eq!(run_vmmr(&["append", log_s, "--data", "entry-0"]).0, 0);
    assert_eq!(run_vmmr(&["append", log_s, "--data", "entry-1"]).0, 0);

    // Hybrid keygen -> sign -> verify-snapshot -> verify
    for alg in [
        "hybrid-ed25519-ml-dsa-65",
        "hybrid-ecdsa-p256-slh-dsa-sha2-128f",
    ] {
        let priv_p = tmp.path().join(format!("{alg}.priv.pem"));
        let pub_p = tmp.path().join(format!("{alg}.pub.pem"));
        let snap_p = tmp.path().join(format!("{alg}.snap"));

        let (rc_kg, _, err_kg) = run_vmmr(&[
            "keygen",
            "--algorithm",
            alg,
            "--out",
            priv_p.to_str().unwrap(),
            "--pub",
            pub_p.to_str().unwrap(),
        ]);
        assert_eq!(rc_kg, 0, "keygen {alg} failed: {err_kg}");

        let (rc_s, _, err_s) = run_vmmr(&[
            "sign",
            log_s,
            "--algorithm",
            alg,
            "--key",
            priv_p.to_str().unwrap(),
            "--out",
            snap_p.to_str().unwrap(),
            "--operator",
            "tester",
        ]);
        assert_eq!(rc_s, 0, "sign {alg} failed: {err_s}");

        let (rc_vs, out_vs, err_vs) = run_vmmr(&[
            "--json",
            "verify-snapshot",
            snap_p.to_str().unwrap(),
            "--public-key",
            pub_p.to_str().unwrap(),
        ]);
        assert_eq!(rc_vs, 0, "verify-snapshot {alg} failed: {err_vs}");
        let jvs: Value = serde_json::from_str(&out_vs).unwrap();
        assert_eq!(jvs["Verified"], true);
        assert_eq!(jvs["LocalSignatureValid"], true);

        let (rc_v, out_v, err_v) = run_vmmr(&[
            "verify",
            log_s,
            "--snapshot",
            snap_p.to_str().unwrap(),
            "--public-key",
            pub_p.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(rc_v, 0, "verify {alg} failed: {err_v}");
        let jv: Value = serde_json::from_str(&out_v).unwrap();
        assert_eq!(jv["Verified"], true);

        // --check-revocation MUST fail closed with exit code 2
        let (rc_rev1, _, _) = run_vmmr(&[
            "verify-snapshot",
            snap_p.to_str().unwrap(),
            "--public-key",
            pub_p.to_str().unwrap(),
            "--check-revocation",
        ]);
        assert_eq!(rc_rev1, 2);

        let (rc_rev2, _, _) = run_vmmr(&[
            "verify",
            log_s,
            "--snapshot",
            snap_p.to_str().unwrap(),
            "--public-key",
            pub_p.to_str().unwrap(),
            "--check-revocation",
        ]);
        assert_eq!(rc_rev2, 2);
    }

    // Build a valid mock ERS + snapshot to test `--json ers verify ...` and `--check-revocation`
    let now = Utc::now();
    let tsa_key = p256::ecdsa::SigningKey::generate();
    let spki_der = tsa_key
        .verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    let rdn = der_set(&[der_sequence(&[
        der_oid("2.5.4.3").unwrap(),
        der_wrap(TAG_UTF8_STRING, b"CLI Mock TSA"),
    ])]);
    let name = der_sequence(&[rdn]);
    let sig_alg = der_algorithm_identifier("1.2.840.10045.4.3.2", false).unwrap();
    let fmt_t = |dt: chrono::DateTime<Utc>| {
        der_wrap(
            TAG_GENERALIZED_TIME,
            dt.format("%Y%m%d%H%M%SZ").to_string().as_bytes(),
        )
    };
    let validity = der_sequence(&[
        fmt_t(now - Duration::days(1)),
        fmt_t(now + Duration::days(30)),
    ]);
    let exts = vec![
        der_sequence(&[
            der_oid("2.5.29.19").unwrap(),
            der_boolean(true),
            der_octet_string(&der_sequence(&[])),
        ]),
        der_sequence(&[
            der_oid("2.5.29.15").unwrap(),
            der_boolean(true),
            der_octet_string(&der_wrap(TAG_BIT_STRING, &[7, 0x80])),
        ]),
        der_sequence(&[
            der_oid("2.5.29.37").unwrap(),
            der_boolean(true),
            der_octet_string(&der_sequence(&[der_oid("1.3.6.1.5.5.7.3.8").unwrap()])),
        ]),
    ];
    let tbs = der_sequence(&[
        der_context_tag(0, true, &der_integer_u64(2)),
        der_integer_u64(777),
        sig_alg.clone(),
        name.clone(),
        validity,
        name.clone(),
        spki_der,
        der_context_tag(3, true, &der_sequence(&exts)),
    ]);
    let cert_sig: p256::ecdsa::DerSignature = tsa_key.sign(&tbs);
    let cert_der = der_sequence(&[tbs, sig_alg, der_bit_string(cert_sig.as_bytes())]);

    let rec = SnapshotRecord {
        mmr_size: 3,
        leaf_count: 2,
        hash_algorithm_id: SnapshotRecord::HASH_ALG_SHA256,
        root: vec![0x11; 32],
        created_at: now,
        nonce: vec![1, 2, 3, 4],
        signer_id: "cli-ers".into(),
        attributes: None,
    };
    let canonical = rec.to_canonical_bytes().unwrap();
    let hash = HashAlgorithm::Sha256.hash(&canonical);
    let tst_info = der_sequence(&[
        der_integer_u64(1),
        der_oid("1.2.3.4").unwrap(),
        der_sequence(&[
            der_algorithm_identifier(HashAlgorithm::Sha256.oid(), false).unwrap(),
            der_octet_string(&hash),
        ]),
        der_integer_u64(1),
        fmt_t(now),
    ]);
    let tst_digest = HashAlgorithm::Sha256.hash(&tst_info);
    let signed_attrs_set = der_set(&[
        der_sequence(&[
            der_oid("1.2.840.113549.1.9.3").unwrap(),
            der_set(&[der_oid("1.2.840.113549.1.9.16.1.4").unwrap()]),
        ]),
        der_sequence(&[
            der_oid("1.2.840.113549.1.9.4").unwrap(),
            der_set(&[der_octet_string(&tst_digest)]),
        ]),
    ]);
    let signed_attrs_content = parse_der(&signed_attrs_set).unwrap().content.to_vec();
    let tsa_sig: p256::ecdsa::DerSignature = tsa_key.sign(&signed_attrs_set);
    let signer_info = der_sequence(&[
        der_integer_u64(1),
        der_sequence(&[name, der_integer_u64(777)]),
        der_algorithm_identifier(HashAlgorithm::Sha256.oid(), false).unwrap(),
        der_context_tag(0, true, &signed_attrs_content),
        der_algorithm_identifier("1.2.840.10045.4.3.2", false).unwrap(),
        der_octet_string(tsa_sig.as_bytes()),
    ]);
    let tst_token = der_sequence(&[
        der_oid("1.2.840.113549.1.7.2").unwrap(),
        der_context_tag(
            0,
            true,
            &der_sequence(&[
                der_integer_u64(3),
                der_set(&[der_algorithm_identifier(HashAlgorithm::Sha256.oid(), false).unwrap()]),
                der_sequence(&[
                    der_oid("1.2.840.113549.1.9.16.1.4").unwrap(),
                    der_context_tag(0, true, &der_octet_string(&tst_info)),
                ]),
                der_context_tag(0, true, &cert_der),
                der_set(&[signer_info]),
            ]),
        ),
    ]);

    let signed_snap = SignedSnapshot {
        record: rec,
        raw_record_bytes: canonical,
        rfc3161_token: Some(tst_token.clone()),
        local_signature_algorithm_oid: "1.3.101.112".into(),
        local_signature: vec![0u8; 64],
        signer_certificate_der: None,
    };
    let er = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: tst_token,
                digest_algorithm_oid: Some(HashAlgorithm::Sha256.oid().into()),
                reduced_hashtree: None,
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().into()],
    )
    .unwrap();

    let snap_p = tmp.path().join("ers.snap");
    let er_p = tmp.path().join("evidence.ers");
    let trust_p = tmp.path().join("tsa-trust.pem");
    signed_snap.write_to_file(&snap_p).unwrap();
    er.write_to_file(&er_p).unwrap();
    fs::write(&trust_p, encode_pem("CERTIFICATE", &cert_der)).unwrap();

    // Global --json BEFORE `ers` subcommand MUST work!
    let (rc_ers, out_ers, err_ers) = run_vmmr(&[
        "--json",
        "ers",
        "verify",
        er_p.to_str().unwrap(),
        "--data",
        snap_p.to_str().unwrap(),
        "--tsa-trust",
        trust_p.to_str().unwrap(),
    ]);
    assert_eq!(rc_ers, 0, "--json ers verify failed:\n{out_ers}\n{err_ers}");
    let j_ers: Value = serde_json::from_str(&out_ers).unwrap();
    assert_eq!(j_ers["Command"], "ers verify");
    assert_eq!(j_ers["Verified"], true);

    // ers verify --check-revocation MUST fail closed with exit code 2
    let (rc_ers_rev, _, _) = run_vmmr(&[
        "ers",
        "verify",
        er_p.to_str().unwrap(),
        "--data",
        snap_p.to_str().unwrap(),
        "--check-revocation",
    ]);
    assert_eq!(rc_ers_rev, 2);
}

#[test]
fn cli_prove_and_verify_proof_vhrprf01() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("missing-log");
    let (rc_missing, _, _) = run_vmmr(&["prove", missing.to_str().unwrap(), "--leaf", "0"]);
    assert_eq!(rc_missing, 1);
    assert!(!missing.exists(), "vmmr prove must open strictly read-only");

    let log_dir = tmp.path().join("prooflog");
    let log_s = log_dir.to_str().unwrap();
    let mut roots_by_size = std::collections::BTreeMap::new();
    for i in 0..7 {
        let (rc, out, err) = run_vmmr(&[
            "append",
            log_s,
            "--data",
            &format!("proof-entry-{i}"),
            "--json",
        ]);
        assert_eq!(rc, 0, "append {i} failed: {err}");
        let j: Value = serde_json::from_str(&out).unwrap();
        roots_by_size.insert(
            j["MmrSize"].as_i64().unwrap(),
            j["Root"].as_str().unwrap().to_string(),
        );
    }
    let final_size = *roots_by_size.keys().last().unwrap();
    let final_root = roots_by_size[&final_size].clone();
    let hist_size = 4i64; // 3 leaves -> MMR size 4
    let hist_root = roots_by_size[&hist_size].clone();

    // 1. Inclusion proof (current size) -> file -> offline verify-proof
    let inc_path = tmp.path().join("inc-3.json");
    let (rc, out, err) = run_vmmr(&[
        "prove",
        log_s,
        "--leaf",
        "3",
        "--out",
        inc_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rc, 0, "prove inclusion failed: {err}");
    let inc_json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(inc_json["Format"], "VHRPRF01");
    assert_eq!(inc_json["Type"], "inclusion");
    assert_eq!(inc_json["LeafIndex"], 3);
    assert_eq!(inc_json["LeafPosition"], 5);
    assert_eq!(inc_json["MmrSize"], final_size);
    assert_eq!(inc_json["Root"], final_root);

    let (rc_v, out_v, err_v) = run_vmmr(&[
        "--json",
        "verify-proof",
        inc_path.to_str().unwrap(),
        "--root",
        &final_root,
    ]);
    assert_eq!(rc_v, 0, "verify-proof inclusion failed: {err_v}");
    let jv: Value = serde_json::from_str(&out_v).unwrap();
    assert_eq!(jv["Command"], "verify-proof");
    assert_eq!(jv["Type"], "inclusion");
    assert_eq!(jv["Verified"], true);
    assert_eq!(jv["LeafIndex"], 3);
    assert_eq!(jv["LeafPosition"], 5);
    assert_eq!(jv["MmrSize"], final_size);
    assert_eq!(jv["ExpectedRoot"], final_root);

    // Wrong --root MUST fail with exit code 1
    let wrong_root = "00".repeat(32);
    let (rc_bad_root, out_bad_root, _) = run_vmmr(&[
        "verify-proof",
        inc_path.to_str().unwrap(),
        "--root",
        &wrong_root,
        "--json",
    ]);
    assert_eq!(rc_bad_root, 1);
    let j_bad: Value = serde_json::from_str(&out_bad_root).unwrap();
    assert_eq!(j_bad["Verified"], false);

    // Tampered proof file MUST fail with exit code 1
    let mut tampered = inc_json.clone();
    tampered["LeafHash"] = Value::String("FF".repeat(32));
    let tampered_path = tmp.path().join("inc-tampered.json");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let (rc_tamp, _, _) = run_vmmr(&["verify-proof", tampered_path.to_str().unwrap(), "--json"]);
    assert_eq!(rc_tamp, 1);

    // 2. Historical inclusion proof (--at-size)
    let hist_inc_path = tmp.path().join("inc-hist.json");
    let (rc_h, _, err_h) = run_vmmr(&[
        "prove",
        log_s,
        "--leaf",
        "1",
        "--at-size",
        &hist_size.to_string(),
        "--out",
        hist_inc_path.to_str().unwrap(),
    ]);
    assert_eq!(rc_h, 0, "prove historical failed: {err_h}");
    let (rc_hv, out_hv, _) = run_vmmr(&[
        "verify-proof",
        hist_inc_path.to_str().unwrap(),
        "--root",
        &hist_root,
        "--json",
    ]);
    assert_eq!(rc_hv, 0);
    let jhv: Value = serde_json::from_str(&out_hv).unwrap();
    assert_eq!(jhv["Verified"], true);
    assert_eq!(jhv["MmrSize"], hist_size);

    // 3. Consistency proof (--consistency --from-size ... --to-size ...)
    let cons_path = tmp.path().join("cons.json");
    let (rc_c, out_c, err_c) = run_vmmr(&[
        "prove",
        log_s,
        "--consistency",
        "--from-size",
        &hist_size.to_string(),
        "--to-size",
        &final_size.to_string(),
        "--out",
        cons_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rc_c, 0, "prove consistency failed: {err_c}");
    let cons_json: Value = serde_json::from_str(&out_c).unwrap();
    assert_eq!(cons_json["Format"], "VHRPRF01");
    assert_eq!(cons_json["Type"], "consistency");
    assert_eq!(cons_json["OldSize"], hist_size);
    assert_eq!(cons_json["NewSize"], final_size);
    assert_eq!(cons_json["OldRoot"], hist_root);
    assert_eq!(cons_json["NewRoot"], final_root);

    let (rc_cv, out_cv, err_cv) = run_vmmr(&[
        "verify-proof",
        cons_path.to_str().unwrap(),
        "--old-root",
        &hist_root,
        "--new-root",
        &final_root,
        "--json",
    ]);
    assert_eq!(rc_cv, 0, "verify-proof consistency failed: {err_cv}");
    let jcv: Value = serde_json::from_str(&out_cv).unwrap();
    assert_eq!(jcv["Command"], "verify-proof");
    assert_eq!(jcv["Type"], "consistency");
    assert_eq!(jcv["Verified"], true);
    assert_eq!(jcv["OldSize"], hist_size);
    assert_eq!(jcv["NewSize"], final_size);
    assert_eq!(jcv["OldRoot"], hist_root);
    assert_eq!(jcv["NewRoot"], final_root);

    // Wrong --new-root MUST fail with exit code 1
    let (rc_cbad, _, _) = run_vmmr(&[
        "verify-proof",
        cons_path.to_str().unwrap(),
        "--old-root",
        &hist_root,
        "--new-root",
        &wrong_root,
    ]);
    assert_eq!(rc_cbad, 1);

    // Invalid hex for --root MUST exit 2
    let (rc_bad_hex, _, _) = run_vmmr(&[
        "verify-proof",
        inc_path.to_str().unwrap(),
        "--root",
        "not-valid-hex!",
    ]);
    assert_eq!(rc_bad_hex, 2);
}
