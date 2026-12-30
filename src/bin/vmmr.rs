use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde::Serialize;

use vanaheimr_mmr::signing::algorithm::{HashAlgorithm, PqcBackend, SignatureAlgorithm};
use vanaheimr_mmr::{
    AppendOptions, ArchiveTimeStamp, ArchiveTimeStampChain, AsyncSecureLog, DefaultFrameFormat,
    ErsVerifyOptions, EvidenceRecord, FileMmrStore, InMemoryMmrStore, LocalSigner,
    MerkleMountainRange, MmrError, MmrHasher, MmrPosition, Rfc3161TimestampClient, SecureLog,
    SecureLogOptions, Sha256MmrHasher, SignedSnapshot, Snapshot, SnapshotRecord, SnapshotSigner,
    SnapshotVerifier, SoftwareLocalSigner, SoftwareLocalVerifier, VerifyOptions, fixed_time_eq,
};

const USAGE: &str = r#"Vanaheimr.Mmr (Rust) — secure log tool

Global flags (passed anywhere):
  --json                   structured JSON output on stdout (info/verify commands)
  --quiet                  warnings and errors only
  --verbose                debug-level logging

Subcommands:
  selftest                 run all built-in self tests

  info DIR [--json]        print MMR size, leaf count, current root

  verify DIR [--snapshot FILE] [--public-key PEM]
             [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
             [--pqc-backend auto|native|bouncycastle]
                           verify entire log; optionally cross-check against
                           a signed snapshot, with optional TSA/signer trust anchors

  sign DIR --key PEM [--cert PEM] [--signer-id ID]
           [--algorithm NAME] [--pqc-backend auto|native|bouncycastle]
           [--tsa URL] [--out FILE]
           [--attr KEY=VALUE]*   audit-trail attributes
                           create a signed snapshot of the log root

  verify-snapshot FILE --public-key PEM
                  [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
                  [--pqc-backend auto|native|bouncycastle]
                           verify a signed snapshot in isolation

  keygen --algorithm NAME --out PRIV.pem [--pub PUB.pem]
         [--pqc-backend auto|native|bouncycastle]
           NAME: ecdsa-p256 | ecdsa-p384 | ecdsa-p521 |
                 ed25519 | ed448 |
                 ml-dsa-44 | ml-dsa-65 | ml-dsa-87 |
                 slh-dsa-sha2-128s | slh-dsa-sha2-128f |
                 slh-dsa-sha2-192s | slh-dsa-sha2-192f |
                 slh-dsa-sha2-256s | slh-dsa-sha2-256f

  ers create   SNAPSHOT --tsa URL --out ER_FILE [--hash sha256]
  ers renew-ts ER_FILE  --tsa URL --out ER_FILE
  ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
  ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation]
                           RFC 4998 Evidence Record long-term validation
"#;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct InfoJsonResult {
    command: String,
    directory: String,
    entries: i64,
    mmr_size: i64,
    leaf_count: i64,
    frame_format: String,
    root: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SnapshotCheckJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    root_matches: bool,
    local_signature_valid: bool,
    local_signature_algorithm_oid: String,
    rfc3161_token_present: bool,
    rfc3161_token_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rfc3161_timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rfc3161_signer_subject: Option<String>,
    signer_certificate_present: bool,
    signer_certificate_valid_at_sign_time: bool,
    signer_certificate_trusted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_certificate_not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_certificate_not_after: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct VerifyJsonResult {
    command: String,
    directory: String,
    entries_checked: i64,
    entries_failed: i64,
    internal_consistency: bool,
    recomputed_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_check: Option<SnapshotCheckJson>,
    verified: bool,
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct VerifySnapshotJsonResult {
    command: String,
    file: String,
    signer_id: String,
    created_at: String,
    mmr_size: i64,
    leaf_count: i64,
    root: String,
    local_signature_algorithm_oid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_signature_algorithm_name: Option<String>,
    local_signature_valid: bool,
    rfc3161_token_present: bool,
    rfc3161_token_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rfc3161_timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rfc3161_signer_subject: Option<String>,
    signer_certificate_present: bool,
    signer_certificate_valid_at_sign_time: bool,
    signer_certificate_trusted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_certificate_not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_certificate_not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attributes: Option<BTreeMap<String, String>>,
    verified: bool,
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ErsAtsJson {
    chain_index: usize,
    ats_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<String>,
    valid: bool,
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ErsVerifyJsonResult {
    command: String,
    file: String,
    data: String,
    chain_count: usize,
    digest_algorithm_oids: Vec<String>,
    archive_time_stamps: Vec<ErsAtsJson>,
    verified: bool,
}

fn is_bool_flag(s: &str) -> bool {
    matches!(
        s,
        "--json"
            | "--quiet"
            | "--verbose"
            | "--check-revocation"
            | "--standard-attrs"
            | "--help"
            | "-h"
    )
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn get_opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == name {
            return Some(&args[i + 1]);
        }
    }
    None
}

fn req_opt<'a>(args: &'a [String], name: &str) -> Result<&'a str, MmrError> {
    get_opt(args, name).ok_or_else(|| MmrError::InvalidArgument(format!("Missing required {name}")))
}

fn positional<'a>(args: &'a [String], index: usize) -> Option<&'a str> {
    let mut seen = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        if args[i].starts_with('-') {
            if !is_bool_flag(&args[i]) {
                i += 1;
            }
            i += 1;
            continue;
        }
        if seen == index {
            return Some(&args[i]);
        }
        seen += 1;
        i += 1;
    }
    None
}

fn extract_command(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut cmd_idx = None;
    for (i, a) in args.iter().enumerate() {
        if matches!(a.as_str(), "--json" | "--quiet" | "--verbose") {
            continue;
        }
        cmd_idx = Some(i);
        break;
    }
    let Some(idx) = cmd_idx else {
        return (None, Vec::new());
    };
    let cmd = args[idx].clone();
    let mut rest = Vec::with_capacity(args.len() - 1);
    rest.extend_from_slice(&args[..idx]);
    rest.extend_from_slice(&args[idx + 1..]);
    (Some(cmd), rest)
}

fn main() -> ExitCode {
    // Use an 8 MiB stack on Windows/POSIX so PQC (ML-DSA/SLH-DSA) and P-521
    // operations never overflow the 1 MiB default Windows main-thread stack in debug builds.
    let handle = std::thread::Builder::new()
        .name("vmmr-main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
                .expect("failed to build tokio runtime");
            rt.block_on(async_main())
        })
        .expect("failed to spawn main thread");
    handle.join().unwrap_or(ExitCode::from(1))
}

async fn async_main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let (cmd_opt, sub_args) = extract_command(&args);
    let Some(cmd) = cmd_opt else {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    };

    let res = match cmd.as_str() {
        "selftest" => run_selftest().await,
        "info" => run_info(&sub_args),
        "verify" => run_verify(&sub_args),
        "sign" => run_sign(&sub_args).await,
        "verify-snapshot" => run_verify_snapshot(&sub_args),
        "keygen" => run_keygen(&sub_args),
        "ers" => run_ers(&sub_args).await,
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(0)
        }
        other => {
            eprintln!("Unknown command: {other}");
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Error: {e}");
            match e {
                MmrError::InvalidArgument(_)
                | MmrError::OutOfRange(_)
                | MmrError::NotSupported(_) => ExitCode::from(2),
                _ => ExitCode::from(1),
            }
        }
    }
}

fn run_info(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!("Usage: vmmr info DIR [--json]");
        return Ok(2);
    };
    let json = has_flag(args, "--json");
    let log = SecureLog::open(dir)?;
    let snap = log.current_snapshot()?;
    let root_hex = hex::encode_upper(&snap.root);

    if json {
        let out = InfoJsonResult {
            command: "info".into(),
            directory: dir.into(),
            entries: log.entry_count(),
            mmr_size: snap.mmr_size,
            leaf_count: snap.leaf_count,
            frame_format: log.frame_format().name().into(),
            root: root_hex,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("Directory  : {dir}");
        println!("Entries    : {}", log.entry_count());
        println!("MMR size   : {}", snap.mmr_size);
        println!("Leaf count : {}", snap.leaf_count);
        println!("Root       : {root_hex}");
    }
    Ok(0)
}

fn run_verify(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!("Usage: vmmr verify DIR [--snapshot FILE] [--public-key PEM] [--tsa-trust PEM] [--signer-trust PEM] [--json]");
        return Ok(2);
    };
    let snapshot_path = get_opt(args, "--snapshot");
    let pub_key_path = get_opt(args, "--public-key");
    let tsa_trust_path = get_opt(args, "--tsa-trust");
    let signer_trust_path = get_opt(args, "--signer-trust");
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;
    let json = has_flag(args, "--json");

    let log = SecureLog::open(dir)?;
    let mut warnings = Vec::new();
    let total = log.entry_count();
    let mut bad = 0i64;
    for i in 0..total {
        if !log.verify_entry(i)? {
            warnings.push(format!("leaf {i}: hash mismatch"));
            bad += 1;
        }
    }
    let internal_ok = log.verify_internal_consistency()?;
    if !internal_ok {
        warnings.push("internal node hash mismatch in mmr.dat".into());
    }
    let local_root = log.compute_root()?;

    let mut snap_json = None;
    let mut snap_ok = true;
    if let Some(sp) = snapshot_path {
        let signed = SignedSnapshot::read_from_file(sp)?;
        let root_match = signed.record.mmr_size == log.mmr_size()
            && fixed_time_eq(&signed.record.root, &local_root);
        if !root_match {
            warnings.push("snapshot root/size mismatch".into());
            snap_ok = false;
        }

        let mut v_opt = None;
        if let Some(pkp) = pub_key_path {
            let verifier = SoftwareLocalVerifier::load_from_pem_file(
                pkp,
                Some(&signed.local_signature_algorithm_oid),
            )?;
            let mut opts = VerifyOptions::default();
            if let Some(tp) = tsa_trust_path {
                opts.tsa_trust_anchors_der = Rfc3161TimestampClient::load_trust_anchors_from_pem(tp)?;
            }
            if let Some(stp) = signer_trust_path {
                opts.signer_trust_anchors_der =
                    Rfc3161TimestampClient::load_trust_anchors_from_pem(stp)?;
            }
            let v = SnapshotVerifier::verify(&signed, &verifier, &opts);
            warnings.extend(v.warnings.clone());
            snap_ok &= v.overall_valid();
            v_opt = Some(v);
        } else {
            warnings.push("no --public-key given; signature not checked".into());
        }

        snap_json = Some(SnapshotCheckJson {
            file: Some(sp.into()),
            root_matches: root_match,
            local_signature_valid: v_opt.as_ref().is_some_and(|v| v.local_signature_valid),
            local_signature_algorithm_oid: signed.local_signature_algorithm_oid.clone(),
            rfc3161_token_present: v_opt
                .as_ref()
                .map(|v| v.rfc3161_token_present)
                .unwrap_or(signed.rfc3161_token.is_some()),
            rfc3161_token_valid: v_opt.as_ref().is_some_and(|v| v.rfc3161_token_valid),
            rfc3161_timestamp: v_opt
                .as_ref()
                .and_then(|v| v.rfc3161_timestamp.map(|t| t.to_rfc3339())),
            rfc3161_signer_subject: v_opt.as_ref().and_then(|v| v.rfc3161_signer_subject.clone()),
            signer_certificate_present: v_opt.as_ref().is_some_and(|v| v.signer_certificate_present),
            signer_certificate_valid_at_sign_time: v_opt
                .as_ref()
                .map(|v| v.signer_certificate_valid_at_sign_time)
                .unwrap_or(true),
            signer_certificate_trusted: v_opt
                .as_ref()
                .map(|v| v.signer_certificate_trusted)
                .unwrap_or(true),
            signer_certificate_not_before: v_opt
                .as_ref()
                .and_then(|v| v.signer_certificate_not_before.map(|t| t.to_rfc3339())),
            signer_certificate_not_after: v_opt
                .as_ref()
                .and_then(|v| v.signer_certificate_not_after.map(|t| t.to_rfc3339())),
        });
    }

    let overall_ok = bad == 0 && internal_ok && snap_ok;
    if json {
        let out = VerifyJsonResult {
            command: "verify".into(),
            directory: dir.into(),
            entries_checked: total,
            entries_failed: bad,
            internal_consistency: internal_ok,
            recomputed_root: hex::encode_upper(&local_root),
            snapshot_check: snap_json,
            verified: overall_ok,
            warnings,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !has_flag(args, "--quiet") {
        eprintln!("Per-leaf check: {}/{} ok", total - bad, total);
        eprintln!("Internal node check: {}", if internal_ok { "ok" } else { "FAIL" });
        eprintln!("Recomputed root: {}", hex::encode_upper(&local_root));
        for w in &warnings {
            eprintln!("WARN: {w}");
        }
        eprintln!("{}", if overall_ok { "VERIFIED OK" } else { "VERIFICATION FAILED" });
    }
    Ok(if overall_ok { 0 } else { 1 })
}

async fn run_sign(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!("Usage: vmmr sign DIR --key PEM [--cert PEM] [--signer-id ID] [--algorithm NAME] [--tsa URL] [--out FILE]");
        return Ok(2);
    };
    let key_path = req_opt(args, "--key")?;
    let cert_path = get_opt(args, "--cert");
    let signer_id = get_opt(args, "--signer-id")
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "unknown".into())
        });
    let alg_name = get_opt(args, "--algorithm");
    let tsa_url = get_opt(args, "--tsa");
    let default_out = Path::new(dir).join("snapshot.bin");
    let out_path = get_opt(args, "--out")
        .map(|s| s.to_string())
        .unwrap_or_else(|| default_out.to_string_lossy().into_owned());
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;

    let std_attrs = has_flag(args, "--standard-attrs");
    let op_id = get_opt(args, "--operator");
    let bh = get_opt(args, "--build-hash");
    let attrs = build_attributes(args, std_attrs, op_id, bh)?;

    let log = SecureLog::open(dir)?;
    let snap = log.current_snapshot()?;

    let parsed_alg = match alg_name {
        Some(n) => Some(SignatureAlgorithm::parse_name(n)?),
        None => None,
    };
    let signer = SoftwareLocalSigner::load_from_pem_file(
        key_path,
        cert_path.map(Path::new),
        parsed_alg,
    )?;

    let tsa = match tsa_url {
        Some(u) => Some(Rfc3161TimestampClient::new(u)?),
        None => None,
    };

    let ss = SnapshotSigner::new(&signer, tsa.as_ref(), HashAlgorithm::Sha256);
    let signed = ss
        .sign(&snap, signer_id, attrs, SnapshotRecord::HASH_ALG_SHA256)
        .await?;
    signed.write_to_file(&out_path)?;
    if !has_flag(args, "--quiet") {
        eprintln!(
            "Wrote signed snapshot to {out_path} ({} bytes)",
            fs::metadata(&out_path)?.len()
        );
    }
    Ok(0)
}

fn build_attributes(
    args: &[String],
    std_attrs: bool,
    op_id: Option<&str>,
    build_hash: Option<&str>,
) -> Result<Option<BTreeMap<String, String>>, MmrError> {
    let mut map = if std_attrs {
        SnapshotSigner::standard_attributes(op_id, build_hash, None)
    } else {
        let mut m = BTreeMap::new();
        if let Some(op) = op_id {
            m.insert("operator".into(), op.into());
        }
        if let Some(bh) = build_hash {
            m.insert("build_hash".into(), bh.into());
        }
        m
    };

    for i in 0..args.len().saturating_sub(1) {
        if args[i] == "--attr" {
            let spec = &args[i + 1];
            let Some((k, v)) = spec.split_once('=') else {
                return Err(MmrError::InvalidArgument(format!(
                    "--attr must be KEY=VALUE, got '{spec}'"
                )));
            };
            if k.is_empty() {
                return Err(MmrError::InvalidArgument(format!(
                    "--attr must be KEY=VALUE, got '{spec}'"
                )));
            }
            map.insert(k.into(), v.into());
        }
    }
    Ok(if map.is_empty() { None } else { Some(map) })
}

fn run_verify_snapshot(args: &[String]) -> Result<u8, MmrError> {
    let Some(path) = positional(args, 0) else {
        eprintln!("Usage: vmmr verify-snapshot FILE --public-key PEM [--tsa-trust PEM] [--signer-trust PEM] [--json]");
        return Ok(2);
    };
    let pub_key_path = req_opt(args, "--public-key")?;
    let tsa_trust_path = get_opt(args, "--tsa-trust");
    let signer_trust_path = get_opt(args, "--signer-trust");
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;
    let json = has_flag(args, "--json");

    let signed = SignedSnapshot::read_from_file(path)?;
    let verifier = SoftwareLocalVerifier::load_from_pem_file(
        pub_key_path,
        Some(&signed.local_signature_algorithm_oid),
    )?;
    let mut opts = VerifyOptions::default();
    if let Some(tp) = tsa_trust_path {
        opts.tsa_trust_anchors_der = Rfc3161TimestampClient::load_trust_anchors_from_pem(tp)?;
    }
    if let Some(stp) = signer_trust_path {
        opts.signer_trust_anchors_der = Rfc3161TimestampClient::load_trust_anchors_from_pem(stp)?;
    }

    let v = SnapshotVerifier::verify(&signed, &verifier, &opts);
    let overall = v.overall_valid();
    let alg_name = SignatureAlgorithm::from_oid(&signed.local_signature_algorithm_oid)
        .map(|a| a.canonical_name().to_string());

    if json {
        let out = VerifySnapshotJsonResult {
            command: "verify-snapshot".into(),
            file: path.into(),
            signer_id: signed.record.signer_id.clone(),
            created_at: signed.record.created_at.to_rfc3339(),
            mmr_size: signed.record.mmr_size,
            leaf_count: signed.record.leaf_count,
            root: hex::encode_upper(&signed.record.root),
            local_signature_algorithm_oid: signed.local_signature_algorithm_oid.clone(),
            local_signature_algorithm_name: alg_name,
            local_signature_valid: v.local_signature_valid,
            rfc3161_token_present: v.rfc3161_token_present,
            rfc3161_token_valid: v.rfc3161_token_valid,
            rfc3161_timestamp: v.rfc3161_timestamp.map(|t| t.to_rfc3339()),
            rfc3161_signer_subject: v.rfc3161_signer_subject.clone(),
            signer_certificate_present: v.signer_certificate_present,
            signer_certificate_valid_at_sign_time: v.signer_certificate_valid_at_sign_time,
            signer_certificate_trusted: v.signer_certificate_trusted,
            signer_certificate_not_before: v.signer_certificate_not_before.map(|t| t.to_rfc3339()),
            signer_certificate_not_after: v.signer_certificate_not_after.map(|t| t.to_rfc3339()),
            attributes: signed.record.attributes.clone(),
            verified: overall,
            warnings: v.warnings.clone(),
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !has_flag(args, "--quiet") {
        eprintln!("Snapshot signer  : {}", signed.record.signer_id);
        eprintln!("Created at       : {}", signed.record.created_at.to_rfc3339());
        eprintln!(
            "MMR size / leaves: {} / {}",
            signed.record.mmr_size, signed.record.leaf_count
        );
        eprintln!("Root             : {}", hex::encode_upper(&signed.record.root));
        eprintln!(
            "Local signature  : {}",
            if v.local_signature_valid { "OK" } else { "FAIL" }
        );
        for w in &v.warnings {
            eprintln!("WARN: {w}");
        }
        eprintln!("{}", if overall { "VERIFIED OK" } else { "VERIFICATION FAILED" });
    }
    Ok(if overall { 0 } else { 1 })
}

fn run_keygen(args: &[String]) -> Result<u8, MmrError> {
    let priv_path = req_opt(args, "--out")?;
    let pub_path = get_opt(args, "--pub");
    let alg_name = get_opt(args, "--algorithm").unwrap_or("ecdsa-p256");
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;

    let alg = SignatureAlgorithm::parse_name(alg_name)?;
    let signer = SoftwareLocalSigner::generate(alg)?;
    println!("Generating {alg:?} keypair (SoftwareLocalSigner) ...");
    fs::write(priv_path, signer.export_private_key_pem()?)?;
    println!("Wrote private key to {priv_path}");
    if let Some(pp) = pub_path {
        fs::write(pp, signer.export_public_key_pem()?)?;
        println!("Wrote public  key to {pp}");
    }
    Ok(0)
}

async fn run_ers(args: &[String]) -> Result<u8, MmrError> {
    if args.is_empty() {
        eprintln!("Usage: vmmr ers <create|renew-ts|renew-hash|verify> ...");
        return Ok(2);
    }
    let sub = &args[0];
    let rest = &args[1..];
    match sub.as_str() {
        "create" => {
            let Some(snap_path) = positional(rest, 0) else {
                return Ok(2);
            };
            let out_path = req_opt(rest, "--out")?;
            let tsa_url = get_opt(rest, "--tsa");
            let hash_alg = HashAlgorithm::parse_name(get_opt(rest, "--hash").unwrap_or("sha256"))?;
            let signed = SignedSnapshot::read_from_file(snap_path)?;
            let er = if signed.rfc3161_token.is_some() && tsa_url.is_none() {
                EvidenceRecord::from_signed_snapshot(&signed, hash_alg)?
            } else {
                let Some(url) = tsa_url else {
                    eprintln!("Snapshot has no embedded RFC 3161 token; pass --tsa URL.");
                    return Ok(2);
                };
                let tsa = Rfc3161TimestampClient::new(url)?;
                EvidenceRecord::create(&signed.record.to_canonical_bytes()?, &tsa, hash_alg).await?
            };
            er.write_to_file(out_path)?;
            Ok(0)
        }
        "renew-ts" => {
            let Some(er_path) = positional(rest, 0) else {
                return Ok(2);
            };
            let tsa_url = req_opt(rest, "--tsa")?;
            let out_path = req_opt(rest, "--out")?;
            let er = EvidenceRecord::read_from_file(er_path)?;
            let tsa = Rfc3161TimestampClient::new(tsa_url)?;
            let renewed = er.renew_timestamp(&tsa).await?;
            renewed.write_to_file(out_path)?;
            Ok(0)
        }
        "renew-hash" => {
            let Some(er_path) = positional(rest, 0) else {
                return Ok(2);
            };
            let tsa_url = req_opt(rest, "--tsa")?;
            let hash_alg = HashAlgorithm::parse_name(req_opt(rest, "--hash")?)?;
            let data_path = req_opt(rest, "--data")?;
            let out_path = req_opt(rest, "--out")?;
            let er = EvidenceRecord::read_from_file(er_path)?;
            let signed = SignedSnapshot::read_from_file(data_path)?;
            let tsa = Rfc3161TimestampClient::new(tsa_url)?;
            let renewed = er
                .renew_hash_algorithm(&signed.record.to_canonical_bytes()?, hash_alg, &tsa)
                .await?;
            renewed.write_to_file(out_path)?;
            Ok(0)
        }
        "verify" => {
            let Some(er_path) = positional(rest, 0) else {
                return Ok(2);
            };
            let data_path = req_opt(rest, "--data")?;
            let tsa_trust_path = get_opt(rest, "--tsa-trust");
            let json = has_flag(rest, "--json");

            let er = EvidenceRecord::read_from_file(er_path)?;
            let signed = SignedSnapshot::read_from_file(data_path)?;
            let mut opts = ErsVerifyOptions::default();
            if let Some(tp) = tsa_trust_path {
                opts.trust_anchors_der = Rfc3161TimestampClient::load_trust_anchors_from_pem(tp)?;
            }
            let (valid, details) = er.verify(&signed.record.to_canonical_bytes()?, &opts);
            if json {
                let out = ErsVerifyJsonResult {
                    command: "ers verify".into(),
                    file: er_path.into(),
                    data: data_path.into(),
                    chain_count: er.chains().len(),
                    digest_algorithm_oids: er.digest_algorithm_oids().to_vec(),
                    archive_time_stamps: details
                        .into_iter()
                        .map(|d| ErsAtsJson {
                            chain_index: d.chain_index,
                            ats_index: d.ats_index,
                            timestamp: d.timestamp.map(|t| t.to_rfc3339()),
                            valid: d.valid,
                            warnings: d.warnings,
                        })
                        .collect(),
                    verified: valid,
                };
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else {
                eprintln!("{}", if valid { "VERIFIED OK" } else { "VERIFICATION FAILED" });
            }
            Ok(if valid { 0 } else { 1 })
        }
        _ => {
            eprintln!("Unknown ers subcommand: {sub}");
            Ok(2)
        }
    }
}

async fn run_selftest() -> Result<u8, MmrError> {
    println!("[1] Position math");
    let expected_h = [0, 0, 1, 0, 0, 1, 2, 0, 0, 1, 0, 0, 1, 2, 3];
    for (i, &h) in expected_h.iter().enumerate() {
        assert_eq!(MmrPosition::height((i + 1) as i64)?, h);
    }
    assert_eq!(MmrPosition::peaks(11), vec![7, 10, 11]);

    println!("[2] Basic MMR, inclusion & consistency proofs");
    let hasher = Arc::new(Sha256MmrHasher);
    let store = Box::new(InMemoryMmrStore::new(hasher.hash_size())?);
    let mmr = MerkleMountainRange::new(store, hasher.clone())?;
    let mut roots = BTreeMap::new();
    for i in 0..19 {
        let r = mmr.append(format!("item-{i}").as_bytes())?;
        roots.insert(r.new_size, r.root);
    }
    let root = mmr.compute_root()?;
    for li in 0..19 {
        let p = mmr.create_inclusion_proof(li)?;
        assert!(MerkleMountainRange::verify_inclusion_proof(
            hasher.as_ref(),
            &p,
            &root
        ));
    }
    let sizes: Vec<i64> = roots.keys().copied().collect();
    for (i, &s1) in sizes.iter().enumerate() {
        for &s2 in &sizes[i..] {
            let cp = mmr.create_consistency_proof_between(s1, s2)?;
            assert!(MerkleMountainRange::verify_consistency_proof(
                hasher.as_ref(),
                &cp,
                &roots[&s1],
                &roots[&s2]
            ));
        }
    }

    println!("[3] File persistence & crash recovery");
    let tmp = std::env::temp_dir().join(format!("vmmr-rs-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let mmr_file = tmp.join("mmr.dat");
    let root1 = {
        let s = Box::new(FileMmrStore::open(&mmr_file, hasher.hash_size())?);
        let m = MerkleMountainRange::new(s, hasher.clone())?;
        for i in 0..11 {
            m.append(format!("persist-{i}").as_bytes())?;
        }
        m.compute_root()?
    };
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&mmr_file)?;
        f.write_all(&[0x42])?;
    }
    {
        let s = Box::new(FileMmrStore::open(&mmr_file, hasher.hash_size())?);
        let m = MerkleMountainRange::new(s, hasher.clone())?;
        assert_eq!(m.leaf_count(), 11);
        assert_eq!(m.compute_root()?, root1);
    }

    println!("[4] SecureLog, AsyncSecureLog & ReplayProtection");
    let slog_dir = tmp.join("slog");
    {
        let alog = AsyncSecureLog::open(&slog_dir, SecureLogOptions::default(), 256, 64)?;
        let mut last_root = Vec::new();
        for i in 0..200 {
            let r = alog.enqueue(format!("async-{i}").into_bytes(), None).await?;
            last_root = r.root;
        }
        alog.flush().await?;
        assert_eq!(alog.entry_count(), 200);
        alog.close().await?;

        let slog = SecureLog::open(&slog_dir)?;
        assert_eq!(slog.entry_count(), 200);
        assert_eq!(slog.compute_root()?, last_root);
        assert_eq!(slog.frame_format().format_id(), DefaultFrameFormat::ID);
        let opts = AppendOptions::with_producer("cp42", 100);
        let r1 = slog.append(b"first", Some(&opts))?;
        let r2 = slog.append(b"retry", Some(&opts))?;
        assert_eq!(r1.leaf_index, r2.leaf_index);
        assert_eq!(slog.entry_count(), 201);
    }
    let _ = fs::remove_dir_all(&tmp);

    println!("[5] Snapshot signing (ECDSA, Ed25519, Ed448, ML-DSA-65, SLH-DSA-SHA2-128f)");
    let snap = Snapshot {
        mmr_size: 7,
        leaf_count: 4,
        root: vec![0xab; 32],
    };
    for alg in [
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Ed448,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::SlhDsaSha2_128f,
    ] {
        let signer = SoftwareLocalSigner::generate(alg)?;
        let ss = SnapshotSigner::new(&signer, None, HashAlgorithm::Sha256);
        let mut attrs = BTreeMap::new();
        attrs.insert("operator".into(), "alice".into());
        let signed = ss
            .sign(&snap, "selftest@vanaheimr", Some(attrs), SnapshotRecord::HASH_ALG_SHA256)
            .await?;
        let parsed = SignedSnapshot::parse(&signed.serialize()?)?;
        let verifier = signer.to_verifier();
        let v = SnapshotVerifier::verify(&parsed, verifier.as_ref(), &VerifyOptions::default());
        assert!(v.overall_valid(), "{alg:?} verify failed");
    }

    println!("[6] ERS encoding roundtrip");
    let fake_token = vec![0x04, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let er = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: fake_token.clone(),
                digest_algorithm_oid: None,
                reduced_hashtree: None,
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().to_string()],
    )?;
    let rt = EvidenceRecord::decode(&er.encode()?)?;
    assert_eq!(rt.chains().len(), 1);
    assert_eq!(rt.chains()[0].archive_time_stamps[0].time_stamp_token, fake_token);

    println!("\nAll tests passed.");
    Ok(0)
}
