use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use vanaheimr_mmr::signing::algorithm::{HashAlgorithm, PqcBackend, SignatureAlgorithm};
use vanaheimr_mmr::signing::asn1::{MAX_UNTRUSTED_FILE_BYTES, read_file_bounded};
use vanaheimr_mmr::{
    AppendOptions, ArchiveTimeStamp, ArchiveTimeStampChain, AsyncSecureLog, DefaultFrameFormat,
    ErsVerifyOptions, EvidenceRecord, FileMmrStore, InMemoryMmrStore, LocalSigner, LocalVerifier,
    MerkleMountainRange, MmrConsistencyProof, MmrError, MmrHasher, MmrInclusionProof, MmrPosition,
    Rfc3161TimestampClient, RotatingSecureLog, SecureLog, SecureLogOptions, SegmentGenesisAnchor,
    Sha256MmrHasher, SignedSnapshot, Snapshot, SnapshotRecord, SnapshotSigner, SnapshotVerifier,
    SoftwareLocalSigner, SoftwareLocalVerifier, VerifyOptions, compute_hybrid_preimage,
    fixed_time_eq,
};

const USAGE: &str = r#"Vanaheimr.Mmr (Rust) — secure log tool

Global flags (passed anywhere):
  --json                   structured JSON output on stdout
  --quiet                  warnings and errors only
  --verbose                debug-level logging

Subcommands:
  selftest                 run all built-in self tests

  info DIR [--json]        print MMR size, leaf count, current root (read-only)

  append DIR --data UTF8 [--producer ID --seq INT64] [--json]
                           append an entry to a SecureLog directory

  prove DIR --leaf INDEX [--at-size SIZE] [--out FILE] [--json]
                           generate an interchangeable VHRPRF01 inclusion proof (read-only)

  prove DIR --consistency --from-size OLD_SIZE [--to-size NEW_SIZE] [--out FILE] [--json]
                           generate an interchangeable VHRPRF01 consistency proof (read-only)

  verify-proof PROOF.json [--root HEX] [--old-root HEX] [--new-root HEX] [--json]
                           offline verification of a VHRPRF01 inclusion or consistency proof

  verify DIR [--recover] [--snapshot FILE] [--public-key PEM]
             [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
             [--pqc-backend auto|native|bouncycastle] [--json]
                           verify entire log (read-only by default; --recover runs
                           3-file crash recovery before verifying)

  verify-chain ROOT_DIR [--json]
                           read-only RotatingSecureLog chain verification

  sign DIR --key PEM [--cert PEM] [--signer-id ID]
           [--algorithm NAME] [--pqc-backend auto|native|bouncycastle]
           [--tsa URL] [--tsa-hash HASH] [--out FILE]
           [--operator OP] [--build-hash HASH] [--standard-attrs]
           [--attr KEY=VALUE]*   audit-trail attributes
                           create a signed snapshot of the log root

  verify-snapshot FILE --public-key PEM
                  [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
                  [--pqc-backend auto|native|bouncycastle] [--json]
                           verify a signed snapshot in isolation

  keygen --algorithm NAME --out PRIV.pem [--pub PUB.pem]
         [--pqc-backend auto|native|bouncycastle]
           NAME: ecdsa-p256 | ecdsa-p384 | ecdsa-p521 |
                 ed25519 | ed448 |
                 ml-dsa-44 | ml-dsa-65 | ml-dsa-87 |
                 slh-dsa-sha2-128s | slh-dsa-sha2-128f |
                 slh-dsa-sha2-192s | slh-dsa-sha2-192f |
                 slh-dsa-sha2-256s | slh-dsa-sha2-256f |
                 hybrid-ed25519-ml-dsa-44 | hybrid-ecdsa-p256-ml-dsa-44 |
                 hybrid-ed25519-ml-dsa-65 | hybrid-ecdsa-p384-ml-dsa-65 |
                 hybrid-ed448-ml-dsa-87 | hybrid-ecdsa-p521-ml-dsa-87 |
                 hybrid-ed25519-slh-dsa-sha2-128f | hybrid-ecdsa-p256-slh-dsa-sha2-128f

  ers create     SNAPSHOT --tsa URL --out ER_FILE [--hash sha256]
  ers renew-ts   ER_FILE  --tsa URL --out ER_FILE
  ers renew-hash ER_FILE  --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
  ers verify     ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]
                           RFC 4998 Evidence Record long-term validation

  check-vectors VECTORS_JSON [--json]
                           verify frozen golden conformance test vectors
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
struct AppendJsonResult {
    command: String,
    directory: String,
    leaf_index: i64,
    leaf_position: i64,
    mmr_size: i64,
    leaf_count: i64,
    root: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct InclusionProofJson {
    format: String,
    #[serde(rename = "Type")]
    proof_type: String,
    leaf_index: i64,
    leaf_position: i64,
    mmr_size: i64,
    root: String,
    leaf_hash: String,
    path: Vec<String>,
    peaks: Vec<String>,
    peak_index: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ConsistencyProofJson {
    format: String,
    #[serde(rename = "Type")]
    proof_type: String,
    old_size: i64,
    new_size: i64,
    old_root: String,
    new_root: String,
    old_peaks: Vec<String>,
    new_peaks: Vec<String>,
    climb_hashes: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct VerifyInclusionProofJsonResult {
    command: String,
    #[serde(rename = "Type")]
    proof_type: String,
    verified: bool,
    leaf_index: i64,
    leaf_position: i64,
    mmr_size: i64,
    expected_root: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct VerifyConsistencyProofJsonResult {
    command: String,
    #[serde(rename = "Type")]
    proof_type: String,
    verified: bool,
    old_size: i64,
    new_size: i64,
    old_root: String,
    new_root: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct VerifyChainJsonResult {
    command: String,
    directory: String,
    verified: bool,
    segment_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CheckVectorsJsonResult {
    command: String,
    verified: bool,
    checks_run: usize,
    failures: Vec<String>,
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
            | "--recover"
            | "--consistency"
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

fn positional(args: &[String], index: usize) -> Option<&str> {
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

fn reject_check_revocation(args: &[String]) -> Result<(), MmrError> {
    if has_flag(args, "--check-revocation") {
        return Err(MmrError::NotSupported(
            "Online CRL/OCSP revocation checking (--check-revocation) is not supported.".into(),
        ));
    }
    Ok(())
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
        "append" => run_append(&sub_args),
        "prove" => run_prove(&sub_args),
        "verify-proof" => run_verify_proof(&sub_args),
        "verify" => run_verify(&sub_args),
        "verify-chain" => run_verify_chain(&sub_args),
        "sign" => run_sign(&sub_args).await,
        "verify-snapshot" => run_verify_snapshot(&sub_args),
        "keygen" => run_keygen(&sub_args),
        "ers" => run_ers(&sub_args).await,
        "check-vectors" => run_check_vectors(&sub_args),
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
    let log = SecureLog::open_read_only(dir, SecureLogOptions::default())?;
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

fn run_append(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!("Usage: vmmr append DIR --data UTF8 [--producer ID --seq INT64] [--json]");
        return Ok(2);
    };
    let data = req_opt(args, "--data")?;
    let producer = get_opt(args, "--producer");
    let seq_str = get_opt(args, "--seq");
    let json = has_flag(args, "--json");

    let append_opts = match (producer, seq_str) {
        (Some(pid), Some(ss)) => {
            let seq: i64 = ss
                .parse()
                .map_err(|_| MmrError::InvalidArgument(format!("Invalid --seq integer: '{ss}'")))?;
            Some(AppendOptions::with_producer(pid, seq))
        }
        (Some(_), None) => {
            return Err(MmrError::InvalidArgument(
                "--producer requires --seq <int64>.".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(MmrError::InvalidArgument(
                "--seq requires --producer <id>.".into(),
            ));
        }
        (None, None) => None,
    };

    let log = SecureLog::open(dir)?;
    let res = log.append(data.as_bytes(), append_opts.as_ref())?;
    let root_hex = hex::encode_upper(&res.root);

    if json {
        let out = AppendJsonResult {
            command: "append".into(),
            directory: dir.into(),
            leaf_index: res.leaf_index,
            leaf_position: res.leaf_position,
            mmr_size: res.new_size,
            leaf_count: log.entry_count(),
            root: root_hex,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !has_flag(args, "--quiet") {
        println!(
            "Appended leaf {} (pos {}, size {}, root {})",
            res.leaf_index, res.leaf_position, res.new_size, root_hex
        );
    }
    Ok(0)
}

fn parse_i64_opt(name: &str, value: &str) -> Result<i64, MmrError> {
    value
        .parse::<i64>()
        .map_err(|_| MmrError::InvalidArgument(format!("Invalid {name} integer: '{value}'")))
}

fn run_prove(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!(
            "Usage:\n  vmmr prove DIR --leaf INDEX [--at-size SIZE] [--out FILE] [--json]\n  vmmr prove DIR --consistency --from-size OLD_SIZE [--to-size NEW_SIZE] [--out FILE] [--json]"
        );
        return Ok(2);
    };
    let consistency = has_flag(args, "--consistency");
    let leaf_opt = get_opt(args, "--leaf");
    let out_path = get_opt(args, "--out");
    let json_flag = has_flag(args, "--json");
    let quiet = has_flag(args, "--quiet");

    if consistency && leaf_opt.is_some() {
        return Err(MmrError::InvalidArgument(
            "Cannot combine --consistency with --leaf.".into(),
        ));
    }

    let log = SecureLog::open_read_only(dir, SecureLogOptions::default())?;

    let rendered = if consistency {
        let from_size = parse_i64_opt("--from-size", req_opt(args, "--from-size")?)?;
        let to_size = match get_opt(args, "--to-size") {
            Some(s) => parse_i64_opt("--to-size", s)?,
            None => log.mmr_size(),
        };
        let proof = log.create_consistency_proof_between(from_size, to_size)?;
        let old_root = log.compute_root_at(from_size)?;
        let new_root = log.compute_root_at(to_size)?;
        let payload = ConsistencyProofJson {
            format: "VHRPRF01".into(),
            proof_type: "consistency".into(),
            old_size: proof.old_size,
            new_size: proof.new_size,
            old_root: hex::encode_upper(&old_root),
            new_root: hex::encode_upper(&new_root),
            old_peaks: proof.old_peaks.iter().map(hex::encode_upper).collect(),
            new_peaks: proof.new_peaks.iter().map(hex::encode_upper).collect(),
            climb_hashes: proof.climb_hashes.iter().map(hex::encode_upper).collect(),
        };
        serde_json::to_string_pretty(&payload).unwrap()
    } else {
        let leaf_str = leaf_opt.ok_or_else(|| {
            MmrError::InvalidArgument(
                "Missing required --leaf INDEX (or pass --consistency --from-size OLD_SIZE)."
                    .into(),
            )
        })?;
        let leaf_index = parse_i64_opt("--leaf", leaf_str)?;
        let at_size = match get_opt(args, "--at-size") {
            Some(s) => parse_i64_opt("--at-size", s)?,
            None => log.mmr_size(),
        };
        let proof = log.create_inclusion_proof_at(leaf_index, at_size)?;
        let root = log.compute_root_at(at_size)?;
        let payload = InclusionProofJson {
            format: "VHRPRF01".into(),
            proof_type: "inclusion".into(),
            leaf_index: proof.leaf_index,
            leaf_position: proof.leaf_position,
            mmr_size: proof.mmr_size,
            root: hex::encode_upper(&root),
            leaf_hash: hex::encode_upper(&proof.leaf_hash),
            path: proof.path.iter().map(hex::encode_upper).collect(),
            peaks: proof.peaks.iter().map(hex::encode_upper).collect(),
            peak_index: proof.peak_index,
        };
        serde_json::to_string_pretty(&payload).unwrap()
    };

    if let Some(op) = out_path {
        fs::write(op, &rendered)?;
        if json_flag {
            println!("{rendered}");
        } else if !quiet {
            eprintln!("Wrote VHRPRF01 proof to {op} ({} bytes)", rendered.len());
        }
    } else {
        println!("{rendered}");
    }
    Ok(0)
}

fn decode_hex_array(obj: &Value, key: &str) -> Result<Vec<Vec<u8>>, MmrError> {
    let arr = obj
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| MmrError::InvalidData(format!("Missing array field '{key}'")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            MmrError::InvalidData(format!("Field '{key}[{idx}]' is not a hex string"))
        })?;
        let bytes = hex::decode(s)
            .map_err(|e| MmrError::InvalidData(format!("Invalid hex in '{key}[{idx}]': {e}")))?;
        out.push(bytes);
    }
    Ok(out)
}

fn decode_cli_hex(flag: &str, value: &str) -> Result<Vec<u8>, MmrError> {
    hex::decode(value)
        .map_err(|e| MmrError::InvalidArgument(format!("Invalid hex for {flag}: {e}")))
}

fn run_verify_proof(args: &[String]) -> Result<u8, MmrError> {
    let Some(proof_path) = positional(args, 0) else {
        eprintln!(
            "Usage: vmmr verify-proof PROOF.json [--root HEX] [--old-root HEX] [--new-root HEX] [--json]"
        );
        return Ok(2);
    };
    let json = has_flag(args, "--json");
    let quiet = has_flag(args, "--quiet");

    let raw = read_file_bounded(proof_path, MAX_UNTRUSTED_FILE_BYTES)?;
    let doc: Value = serde_json::from_slice(&raw)
        .map_err(|e| MmrError::InvalidData(format!("Invalid proof JSON: {e}")))?;

    let format = doc
        .get("Format")
        .and_then(Value::as_str)
        .ok_or_else(|| MmrError::InvalidData("Missing proof 'Format' field.".into()))?;
    if format != "VHRPRF01" {
        return Err(MmrError::InvalidData(format!(
            "Unsupported proof format '{format}' (expected 'VHRPRF01')."
        )));
    }

    let proof_type = doc
        .get("Type")
        .and_then(Value::as_str)
        .ok_or_else(|| MmrError::InvalidData("Missing proof 'Type' field.".into()))?;

    let hasher = Sha256MmrHasher;
    match proof_type {
        "inclusion" => {
            let leaf_index = doc
                .get("LeafIndex")
                .and_then(Value::as_i64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'LeafIndex'.".into()))?;
            let leaf_position = doc
                .get("LeafPosition")
                .and_then(Value::as_i64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'LeafPosition'.".into()))?;
            let mmr_size = doc
                .get("MmrSize")
                .and_then(Value::as_i64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'MmrSize'.".into()))?;
            let peak_index = doc
                .get("PeakIndex")
                .and_then(Value::as_u64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'PeakIndex'.".into()))?
                as usize;
            let leaf_hash = decode_hex_field(&doc, "LeafHash")?;
            let path = decode_hex_array(&doc, "Path")?;
            let peaks = decode_hex_array(&doc, "Peaks")?;

            let expected_root = match get_opt(args, "--root") {
                Some(h) => decode_cli_hex("--root", h)?,
                None => decode_hex_field(&doc, "Root")?,
            };

            let proof = MmrInclusionProof {
                leaf_index,
                leaf_position,
                mmr_size,
                leaf_hash,
                path,
                peaks,
                peak_index,
            };
            let verified =
                MerkleMountainRange::verify_inclusion_proof(&hasher, &proof, &expected_root);
            let root_hex = hex::encode_upper(&expected_root);

            if json {
                let out = VerifyInclusionProofJsonResult {
                    command: "verify-proof".into(),
                    proof_type: "inclusion".into(),
                    verified,
                    leaf_index,
                    leaf_position,
                    mmr_size,
                    expected_root: root_hex,
                };
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else if !quiet {
                eprintln!(
                    "Inclusion proof (leaf {leaf_index}, pos {leaf_position}, size {mmr_size}, root {root_hex}): {}",
                    if verified {
                        "VERIFIED OK"
                    } else {
                        "VERIFICATION FAILED"
                    }
                );
            }
            Ok(if verified { 0 } else { 1 })
        }
        "consistency" => {
            let old_size = doc
                .get("OldSize")
                .and_then(Value::as_i64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'OldSize'.".into()))?;
            let new_size = doc
                .get("NewSize")
                .and_then(Value::as_i64)
                .ok_or_else(|| MmrError::InvalidData("Missing 'NewSize'.".into()))?;
            let old_peaks = decode_hex_array(&doc, "OldPeaks")?;
            let new_peaks = decode_hex_array(&doc, "NewPeaks")?;
            let climb_hashes = decode_hex_array(&doc, "ClimbHashes")?;

            let old_root = match get_opt(args, "--old-root") {
                Some(h) => decode_cli_hex("--old-root", h)?,
                None => decode_hex_field(&doc, "OldRoot")?,
            };
            let new_root = match get_opt(args, "--new-root") {
                Some(h) => decode_cli_hex("--new-root", h)?,
                None => decode_hex_field(&doc, "NewRoot")?,
            };

            let proof = MmrConsistencyProof {
                old_size,
                new_size,
                old_peaks,
                new_peaks,
                climb_hashes,
            };
            let verified = MerkleMountainRange::verify_consistency_proof(
                &hasher, &proof, &old_root, &new_root,
            );
            let old_root_hex = hex::encode_upper(&old_root);
            let new_root_hex = hex::encode_upper(&new_root);

            if json {
                let out = VerifyConsistencyProofJsonResult {
                    command: "verify-proof".into(),
                    proof_type: "consistency".into(),
                    verified,
                    old_size,
                    new_size,
                    old_root: old_root_hex,
                    new_root: new_root_hex,
                };
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else if !quiet {
                eprintln!(
                    "Consistency proof ({old_size} -> {new_size}): {}",
                    if verified {
                        "VERIFIED OK"
                    } else {
                        "VERIFICATION FAILED"
                    }
                );
            }
            Ok(if verified { 0 } else { 1 })
        }
        other => Err(MmrError::InvalidData(format!(
            "Unsupported proof type '{other}' (expected 'inclusion' or 'consistency')."
        ))),
    }
}

fn run_verify_chain(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!("Usage: vmmr verify-chain ROOT_DIR [--json]");
        return Ok(2);
    };
    let json = has_flag(args, "--json");
    let (verified, segment_count) = RotatingSecureLog::verify_chain_read_only_detailed(dir)?;

    if json {
        let out = VerifyChainJsonResult {
            command: "verify-chain".into(),
            directory: dir.into(),
            verified,
            segment_count,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !has_flag(args, "--quiet") {
        eprintln!("Directory     : {dir}");
        eprintln!("Segment count : {segment_count}");
        eprintln!(
            "{}",
            if verified {
                "CHAIN VERIFIED OK"
            } else {
                "CHAIN VERIFICATION FAILED"
            }
        );
    }
    Ok(if verified { 0 } else { 1 })
}

fn run_verify(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!(
            "Usage: vmmr verify DIR [--recover] [--snapshot FILE] [--public-key PEM] [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]"
        );
        return Ok(2);
    };
    reject_check_revocation(args)?;

    let snapshot_path = get_opt(args, "--snapshot");
    let pub_key_path = get_opt(args, "--public-key");
    let tsa_trust_path = get_opt(args, "--tsa-trust");
    let signer_trust_path = get_opt(args, "--signer-trust");
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;
    let json = has_flag(args, "--json");
    let recover = has_flag(args, "--recover");

    let log = if recover {
        if !Path::new(dir).is_dir() {
            return Err(MmrError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("SecureLog directory '{dir}' does not exist."),
            )));
        }
        SecureLog::open(dir)?
    } else {
        SecureLog::open_read_only(dir, SecureLogOptions::default())?
    };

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
                opts.tsa_trust_anchors_der =
                    Rfc3161TimestampClient::load_trust_anchors_from_pem(tp)?;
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
            rfc3161_signer_subject: v_opt
                .as_ref()
                .and_then(|v| v.rfc3161_signer_subject.clone()),
            signer_certificate_present: v_opt
                .as_ref()
                .is_some_and(|v| v.signer_certificate_present),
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
        eprintln!(
            "Internal node check: {}",
            if internal_ok { "ok" } else { "FAIL" }
        );
        eprintln!("Recomputed root: {}", hex::encode_upper(&local_root));
        for w in &warnings {
            eprintln!("WARN: {w}");
        }
        eprintln!(
            "{}",
            if overall_ok {
                "VERIFIED OK"
            } else {
                "VERIFICATION FAILED"
            }
        );
    }
    Ok(if overall_ok { 0 } else { 1 })
}

async fn run_sign(args: &[String]) -> Result<u8, MmrError> {
    let Some(dir) = positional(args, 0) else {
        eprintln!(
            "Usage: vmmr sign DIR --key PEM [--cert PEM] [--signer-id ID] [--algorithm NAME] [--tsa URL] [--tsa-hash HASH] [--out FILE]"
        );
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
    let tsa_hash = HashAlgorithm::parse_name(get_opt(args, "--tsa-hash").unwrap_or("sha256"))?;
    let default_out = Path::new(dir).join("snapshot.bin");
    let out_path = get_opt(args, "--out")
        .map(|s| s.to_string())
        .unwrap_or_else(|| default_out.to_string_lossy().into_owned());
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;

    let std_attrs = has_flag(args, "--standard-attrs");
    let op_id = get_opt(args, "--operator");
    let bh = get_opt(args, "--build-hash");
    let attrs = build_attributes(args, std_attrs, op_id, bh)?;

    let log = SecureLog::open_read_only(dir, SecureLogOptions::default())?;
    let snap = log.current_snapshot()?;

    let parsed_alg = match alg_name {
        Some(n) => Some(SignatureAlgorithm::parse_name(n)?),
        None => None,
    };
    let signer =
        SoftwareLocalSigner::load_from_pem_file(key_path, cert_path.map(Path::new), parsed_alg)?;

    let tsa = match tsa_url {
        Some(u) => Some(Rfc3161TimestampClient::new(u)?),
        None => None,
    };

    let ss = SnapshotSigner::new(&signer, tsa.as_ref(), tsa_hash);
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
        eprintln!(
            "Usage: vmmr verify-snapshot FILE --public-key PEM [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]"
        );
        return Ok(2);
    };
    reject_check_revocation(args)?;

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
        eprintln!(
            "Created at       : {}",
            signed.record.created_at.to_rfc3339()
        );
        eprintln!(
            "MMR size / leaves: {} / {}",
            signed.record.mmr_size, signed.record.leaf_count
        );
        eprintln!(
            "Root             : {}",
            hex::encode_upper(&signed.record.root)
        );
        eprintln!(
            "Local signature  : {}",
            if v.local_signature_valid {
                "OK"
            } else {
                "FAIL"
            }
        );
        for w in &v.warnings {
            eprintln!("WARN: {w}");
        }
        eprintln!(
            "{}",
            if overall {
                "VERIFIED OK"
            } else {
                "VERIFICATION FAILED"
            }
        );
    }
    Ok(if overall { 0 } else { 1 })
}

fn write_private_key_file(path: &str, pem: &str) -> Result<(), MmrError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(pem.as_bytes())?;
        file.sync_data()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, pem)?;
    }
    Ok(())
}

fn run_keygen(args: &[String]) -> Result<u8, MmrError> {
    let priv_path = req_opt(args, "--out")?;
    let pub_path = get_opt(args, "--pub");
    let alg_name = get_opt(args, "--algorithm").unwrap_or("ecdsa-p256");
    let _backend = PqcBackend::parse(get_opt(args, "--pqc-backend").unwrap_or("auto"))?;

    let alg = SignatureAlgorithm::parse_name(alg_name)?;
    let signer = SoftwareLocalSigner::generate(alg)?;
    let quiet = has_flag(args, "--quiet");
    if !quiet {
        println!("Generating {alg:?} keypair (SoftwareLocalSigner) ...");
    }
    write_private_key_file(priv_path, &signer.export_private_key_pem()?)?;
    if !quiet {
        println!("Wrote private key to {priv_path}");
    }
    if let Some(pp) = pub_path {
        fs::write(pp, signer.export_public_key_pem()?)?;
        if !quiet {
            println!("Wrote public  key to {pp}");
        }
    }
    Ok(0)
}

async fn run_ers(args: &[String]) -> Result<u8, MmrError> {
    let (Some(sub), rest) = extract_command(args) else {
        eprintln!("Usage: vmmr ers <create|renew-ts|renew-hash|verify> ...");
        return Ok(2);
    };
    match sub.as_str() {
        "create" => {
            let Some(snap_path) = positional(&rest, 0) else {
                return Ok(2);
            };
            let out_path = req_opt(&rest, "--out")?;
            let tsa_url = get_opt(&rest, "--tsa");
            let hash_alg = HashAlgorithm::parse_name(get_opt(&rest, "--hash").unwrap_or("sha256"))?;
            let signed = SignedSnapshot::read_from_file(snap_path)?;
            let er = if signed.rfc3161_token.is_some() && tsa_url.is_none() {
                EvidenceRecord::from_signed_snapshot(&signed, hash_alg)?
            } else {
                let Some(url) = tsa_url else {
                    eprintln!("Snapshot has no embedded RFC 3161 token; pass --tsa URL.");
                    return Ok(2);
                };
                let tsa = Rfc3161TimestampClient::new(url)?;
                EvidenceRecord::create(&signed.record_bytes()?, &tsa, hash_alg).await?
            };
            er.write_to_file(out_path)?;
            Ok(0)
        }
        "renew-ts" => {
            let Some(er_path) = positional(&rest, 0) else {
                return Ok(2);
            };
            let tsa_url = req_opt(&rest, "--tsa")?;
            let out_path = req_opt(&rest, "--out")?;
            let er = EvidenceRecord::read_from_file(er_path)?;
            let tsa = Rfc3161TimestampClient::new(tsa_url)?;
            let renewed = er.renew_timestamp(&tsa).await?;
            renewed.write_to_file(out_path)?;
            Ok(0)
        }
        "renew-hash" => {
            let Some(er_path) = positional(&rest, 0) else {
                return Ok(2);
            };
            let tsa_url = req_opt(&rest, "--tsa")?;
            let hash_alg = HashAlgorithm::parse_name(req_opt(&rest, "--hash")?)?;
            let data_path = req_opt(&rest, "--data")?;
            let out_path = req_opt(&rest, "--out")?;
            let er = EvidenceRecord::read_from_file(er_path)?;
            let signed = SignedSnapshot::read_from_file(data_path)?;
            let tsa = Rfc3161TimestampClient::new(tsa_url)?;
            let renewed = er
                .renew_hash_algorithm(&signed.record_bytes()?, hash_alg, &tsa)
                .await?;
            renewed.write_to_file(out_path)?;
            Ok(0)
        }
        "verify" => {
            let Some(er_path) = positional(&rest, 0) else {
                return Ok(2);
            };
            reject_check_revocation(&rest)?;
            let data_path = req_opt(&rest, "--data")?;
            let tsa_trust_path = get_opt(&rest, "--tsa-trust");
            let json = has_flag(&rest, "--json");

            let er = EvidenceRecord::read_from_file(er_path)?;
            let signed = SignedSnapshot::read_from_file(data_path)?;
            let mut opts = ErsVerifyOptions::default();
            if let Some(tp) = tsa_trust_path {
                opts.trust_anchors_der = Rfc3161TimestampClient::load_trust_anchors_from_pem(tp)?;
            }
            let (valid, details) = er.verify(&signed.record_bytes()?, &opts);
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
                eprintln!(
                    "{}",
                    if valid {
                        "VERIFIED OK"
                    } else {
                        "VERIFICATION FAILED"
                    }
                );
            }
            Ok(if valid { 0 } else { 1 })
        }
        _ => {
            eprintln!("Unknown ers subcommand: {sub}");
            Ok(2)
        }
    }
}

fn run_check_vectors(args: &[String]) -> Result<u8, MmrError> {
    let Some(path) = positional(args, 0) else {
        eprintln!("Usage: vmmr check-vectors GOLDEN_VECTORS_JSON [--json]");
        return Ok(2);
    };
    let json = has_flag(args, "--json");

    let raw = read_file_bounded(path, MAX_UNTRUSTED_FILE_BYTES)?;
    let root: Value = serde_json::from_slice(&raw)
        .map_err(|e| MmrError::InvalidData(format!("Invalid golden-vectors JSON: {e}")))?;

    let mut checks_run = 0usize;
    let mut failures: Vec<String> = Vec::new();

    // 1. positionMath
    if let Some(pm) = root.get("positionMath") {
        if let Some(heights) = pm.get("heights").and_then(Value::as_array) {
            for item in heights {
                checks_run += 1;
                let pos = item["position"].as_i64().unwrap_or(-1);
                let exp = item["height"].as_u64().unwrap_or(u64::MAX) as u32;
                match MmrPosition::height(pos) {
                    Ok(got) if got == exp => {}
                    Ok(got) => {
                        failures.push(format!("positionMath.height({pos}): got {got}, exp {exp}"))
                    }
                    Err(e) => failures.push(format!("positionMath.height({pos}): error {e}")),
                }
            }
        }
        if let Some(lcts) = pm.get("leafCountToSize").and_then(Value::as_array) {
            for item in lcts {
                checks_run += 1;
                let lc = item["leafCount"].as_i64().unwrap_or(-1);
                let exp_sz = item["mmrSize"].as_i64().unwrap_or(-1);
                let exp_peaks: Vec<i64> = item["peaks"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(Value::as_i64).collect())
                    .unwrap_or_default();
                match MmrPosition::leaf_count_to_size(lc) {
                    Ok(got) if got == exp_sz => {}
                    Ok(got) => failures.push(format!(
                        "positionMath.leafCountToSize({lc}): got {got}, exp {exp_sz}"
                    )),
                    Err(e) => {
                        failures.push(format!("positionMath.leafCountToSize({lc}): error {e}"))
                    }
                }
                checks_run += 1;
                let got_peaks = MmrPosition::peaks(exp_sz);
                if got_peaks != exp_peaks {
                    failures.push(format!(
                        "positionMath.peaks({exp_sz}): got {got_peaks:?}, exp {exp_peaks:?}"
                    ));
                }
            }
        }
        if let Some(vs) = pm.get("validSizes").and_then(Value::as_array) {
            for item in vs {
                checks_run += 1;
                let sz = item["size"].as_i64().unwrap_or(-1);
                let exp_valid = item["isValid"].as_bool().unwrap_or(false);
                let exp_largest = item["largestValidAtOrBelow"].as_i64().unwrap_or(-1);
                if MmrPosition::is_valid_size(sz) != exp_valid {
                    failures.push(format!(
                        "positionMath.isValidSize({sz}): got {}, exp {exp_valid}",
                        !exp_valid
                    ));
                }
                checks_run += 1;
                match MmrPosition::largest_valid_size_at_or_below(sz) {
                    Ok(got) if got == exp_largest => {}
                    Ok(got) => failures.push(format!(
                        "positionMath.largestValidAtOrBelow({sz}): got {got}, exp {exp_largest}"
                    )),
                    Err(e) => failures.push(format!(
                        "positionMath.largestValidAtOrBelow({sz}): error {e}"
                    )),
                }
            }
        }
    } else {
        failures.push("Missing positionMath section".into());
    }

    // 2. hashVectors
    let hasher = Sha256MmrHasher;
    if let Some(hv) = root.get("hashVectors") {
        let left32 = [0x11u8; 32];
        let right32 = [0x22u8; 32];
        let pairs: [(&str, Vec<u8>); 5] = [
            ("leafPos1Hello", hasher.hash_leaf(1, b"hello")),
            ("internalPos3", hasher.hash_internal(3, &left32, &right32)),
            ("bagSize11", hasher.hash_bag(11, &left32, &right32)),
            ("rootEmpty", hasher.hash_root(0, &[])),
            ("rootSize11", hasher.hash_root(11, &left32)),
        ];
        for (name, got_bytes) in pairs {
            checks_run += 1;
            let got = hex::encode_upper(&got_bytes);
            let exp = hv
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            if got != exp {
                failures.push(format!("hashVectors.{name}: got {got}, exp {exp}"));
            }
        }
    } else {
        failures.push("Missing hashVectors section".into());
    }

    // 3. mmrRoots
    if let Some(roots) = root.get("mmrRoots").and_then(Value::as_array) {
        let store = Box::new(InMemoryMmrStore::new(hasher.hash_size())?);
        let mmr = MerkleMountainRange::new(store, Arc::new(Sha256MmrHasher))?;
        for item in roots {
            let lc = item["leafCount"].as_i64().unwrap_or(-1);
            let exp_sz = item["mmrSize"].as_i64().unwrap_or(-1);
            let exp_root = item["root"].as_str().unwrap_or("").to_ascii_uppercase();
            if lc == 0 {
                checks_run += 1;
                let got_root = hex::encode_upper(mmr.compute_root()?);
                if mmr.size() != exp_sz || got_root != exp_root {
                    failures.push(format!(
                        "mmrRoots[0]: got size={} root={got_root}, exp size={exp_sz} root={exp_root}",
                        mmr.size()
                    ));
                }
            } else {
                checks_run += 1;
                let r = mmr.append(format!("event-{}", lc - 1).as_bytes())?;
                let got_root = hex::encode_upper(&r.root);
                let got_lh = hex::encode_upper(&r.leaf_hash);
                let exp_pos = item["leafPosition"].as_i64().unwrap_or(-1);
                let exp_lh = item["leafHash"].as_str().unwrap_or("").to_ascii_uppercase();
                if r.new_size != exp_sz
                    || r.leaf_position != exp_pos
                    || got_lh != exp_lh
                    || got_root != exp_root
                {
                    failures.push(format!(
                        "mmrRoots[{lc}]: mismatch (size={}, pos={}, root={got_root})",
                        r.new_size, r.leaf_position
                    ));
                }
            }
        }
    } else {
        failures.push("Missing mmrRoots section".into());
    }

    // 4. secureLogVector (optional, verified read-only in temp dir)
    if let Some(slv) = root.get("secureLogVector") {
        checks_run += 1;
        let tmp = std::env::temp_dir().join(format!(
            "vmmr-check-vectors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp)?;
        let res = (|| -> Result<(), MmrError> {
            let mmr_dat = decode_hex_field(slv, "mmrDatHex")?;
            let log_dat = decode_hex_field(slv, "logDatHex")?;
            let log_idx = decode_hex_field(slv, "logIdxHex")?;
            let prod_idx = decode_hex_field(slv, "producersIdxHex")?;
            fs::write(tmp.join("mmr.dat"), mmr_dat)?;
            fs::write(tmp.join("log.dat"), log_dat)?;
            fs::write(tmp.join("log.idx"), log_idx)?;
            fs::write(tmp.join("producers.idx"), prod_idx)?;

            let log = SecureLog::open_read_only(&tmp, SecureLogOptions::default())?;
            let exp_entries = slv["entryCount"].as_i64().unwrap_or(-1);
            let exp_size = slv["mmrSize"].as_i64().unwrap_or(-1);
            let exp_root = slv["root"].as_str().unwrap_or("").to_ascii_uppercase();
            let got_root = hex::encode_upper(log.compute_root()?);
            if log.entry_count() != exp_entries
                || log.mmr_size() != exp_size
                || got_root != exp_root
                || !log.verify_internal_consistency()?
            {
                return Err(MmrError::InvalidData(format!(
                    "secureLogVector root/count mismatch (got entries={}, size={}, root={got_root})",
                    log.entry_count(),
                    log.mmr_size()
                )));
            }
            for i in 0..log.entry_count() {
                if !log.verify_entry(i)? {
                    return Err(MmrError::InvalidData(format!(
                        "secureLogVector entry {i} failed verify_entry"
                    )));
                }
            }
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp);
        if let Err(e) = res {
            failures.push(format!("secureLogVector: {e}"));
        }
    }

    // 5. wireFormats
    if let Some(wf) = root.get("wireFormats") {
        if let Some(hex_str) = wf.get("segmentGenesisAnchorHex").and_then(Value::as_str) {
            checks_run += 1;
            match hex::decode(hex_str) {
                Ok(raw_bytes) => match SegmentGenesisAnchor::try_parse(&raw_bytes) {
                    Some(anchor) => {
                        if anchor.to_bytes() != raw_bytes {
                            failures.push(
                                "wireFormats.segmentGenesisAnchorHex: round-trip mismatch".into(),
                            );
                        }
                    }
                    None => {
                        failures.push("wireFormats.segmentGenesisAnchorHex: parse failed".into())
                    }
                },
                Err(e) => {
                    failures.push(format!("wireFormats.segmentGenesisAnchorHex: bad hex: {e}"))
                }
            }
        }
        if let Some(hex_str) = wf.get("snapshotRecordV2Hex").and_then(Value::as_str) {
            checks_run += 1;
            match hex::decode(hex_str) {
                Ok(raw_bytes) => match SnapshotRecord::parse_canonical(&raw_bytes)
                    .and_then(|r| r.to_canonical_bytes())
                {
                    Ok(rt) if rt == raw_bytes => {}
                    Ok(_) => {
                        failures.push("wireFormats.snapshotRecordV2Hex: round-trip mismatch".into())
                    }
                    Err(e) => failures.push(format!("wireFormats.snapshotRecordV2Hex: {e}")),
                },
                Err(e) => failures.push(format!("wireFormats.snapshotRecordV2Hex: bad hex: {e}")),
            }
        }
        if let Some(hex_str) = wf.get("signedSnapshotHex").and_then(Value::as_str) {
            checks_run += 1;
            match hex::decode(hex_str) {
                Ok(raw_bytes) => {
                    match SignedSnapshot::parse(&raw_bytes).and_then(|s| s.serialize()) {
                        Ok(rt) if rt == raw_bytes => {}
                        Ok(_) => failures
                            .push("wireFormats.signedSnapshotHex: round-trip mismatch".into()),
                        Err(e) => failures.push(format!("wireFormats.signedSnapshotHex: {e}")),
                    }
                }
                Err(e) => failures.push(format!("wireFormats.signedSnapshotHex: bad hex: {e}")),
            }
        }
        if let Some(hex_str) = wf.get("evidenceRecordDerHex").and_then(Value::as_str) {
            checks_run += 1;
            match hex::decode(hex_str) {
                Ok(raw_bytes) => {
                    match EvidenceRecord::decode(&raw_bytes).and_then(|e| e.encode()) {
                        Ok(rt) if rt == raw_bytes => {}
                        Ok(_) => failures
                            .push("wireFormats.evidenceRecordDerHex: round-trip mismatch".into()),
                        Err(e) => failures.push(format!("wireFormats.evidenceRecordDerHex: {e}")),
                    }
                }
                Err(e) => failures.push(format!("wireFormats.evidenceRecordDerHex: bad hex: {e}")),
            }
        }
    } else {
        failures.push("Missing wireFormats section".into());
    }

    // 6. Optional hybridVector
    if let Some(hv) = root.get("hybridVector") {
        let oid = hv
            .get("algorithmOid")
            .or_else(|| hv.get("oid"))
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .or_else(|| {
                hv.get("algorithm")
                    .and_then(Value::as_str)
                    .and_then(|name| SignatureAlgorithm::parse_name(name).ok())
                    .map(|a| a.oid().to_string())
            });
        let msg = if let Some(h) = hv.get("messageHex").and_then(Value::as_str) {
            hex::decode(h).ok()
        } else {
            hv.get("message")
                .and_then(Value::as_str)
                .map(|s| s.as_bytes().to_vec())
        };

        if let (Some(oid_s), Some(msg_bytes)) = (&oid, &msg) {
            if let Some(exp_pre_hex) = hv
                .get("preImageHex")
                .or_else(|| hv.get("preimageHex"))
                .and_then(Value::as_str)
            {
                checks_run += 1;
                match compute_hybrid_preimage(oid_s, msg_bytes) {
                    Ok(got) => {
                        if hex::encode_upper(&got) != exp_pre_hex.to_ascii_uppercase() {
                            failures.push("hybridVector.preImageHex mismatch".into());
                        }
                    }
                    Err(e) => failures.push(format!("hybridVector.preImageHex: {e}")),
                }
            }
            if let (Some(pub_pem), Some(sig_hex)) = (
                hv.get("publicKeyPem").and_then(Value::as_str),
                hv.get("signatureHex").and_then(Value::as_str),
            ) {
                checks_run += 1;
                match (
                    SoftwareLocalVerifier::from_spki_pem(pub_pem, Some(oid_s)),
                    hex::decode(sig_hex),
                ) {
                    (Ok(verifier), Ok(sig_bytes)) => {
                        if !verifier.verify(msg_bytes, &sig_bytes) {
                            failures.push("hybridVector signature verification failed".into());
                        }
                    }
                    (Err(e), _) => failures.push(format!("hybridVector publicKeyPem error: {e}")),
                    (_, Err(e)) => failures.push(format!("hybridVector signatureHex error: {e}")),
                }
            }
        }
    }

    let verified = failures.is_empty();
    if json {
        let out = CheckVectorsJsonResult {
            command: "check-vectors".into(),
            verified,
            checks_run,
            failures,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !has_flag(args, "--quiet") {
        eprintln!("Checks run: {checks_run}");
        for f in &failures {
            eprintln!("FAIL: {f}");
        }
        eprintln!(
            "{}",
            if verified {
                "VECTORS VERIFIED OK"
            } else {
                "VECTOR CHECK FAILED"
            }
        );
    }
    Ok(if verified { 0 } else { 1 })
}

fn decode_hex_field(obj: &Value, key: &str) -> Result<Vec<u8>, MmrError> {
    let s = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| MmrError::InvalidData(format!("Missing hex field '{key}'")))?;
    hex::decode(s).map_err(|e| MmrError::InvalidData(format!("Invalid hex in '{key}': {e}")))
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
            let r = alog
                .enqueue(format!("async-{i}").into_bytes(), None)
                .await?;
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

    println!(
        "[5] Snapshot signing (ECDSA, Ed25519, Ed448, ML-DSA-65, SLH-DSA-SHA2-128f, Hybrid Ed25519+ML-DSA-65)"
    );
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
        SignatureAlgorithm::HybridEd25519MlDsa65,
    ] {
        let signer = SoftwareLocalSigner::generate(alg)?;
        let ss = SnapshotSigner::new(&signer, None, HashAlgorithm::Sha256);
        let mut attrs = BTreeMap::new();
        attrs.insert("operator".into(), "alice".into());
        let signed = ss
            .sign(
                &snap,
                "selftest@vanaheimr",
                Some(attrs),
                SnapshotRecord::HASH_ALG_SHA256,
            )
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
    assert_eq!(
        rt.chains()[0].archive_time_stamps[0].time_stamp_token,
        fake_token
    );

    println!("\nAll tests passed.");
    Ok(0)
}
