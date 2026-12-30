use std::path::PathBuf;

use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
    Seed, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use serde_json::Value;
use vanaheimr_mmr::signing::algorithm::SignatureAlgorithm;
use vanaheimr_mmr::signing::asn1::{der_algorithm_identifier, der_bit_string, der_sequence};
use vanaheimr_mmr::{LocalVerifier, SlhDsaKeyPair, SlhDsaParams, SoftwareLocalVerifier};

fn load_kat_json() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("nist-acvp-kat.json");
    let raw =
        std::fs::read(&path).unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    serde_json::from_slice(&raw).expect("Invalid nist-acvp-kat.json")
}

fn decode_hex(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field]
        .as_str()
        .unwrap_or_else(|| panic!("Missing string field '{field}'"));
    if s.is_empty() {
        return Vec::new();
    }
    hex::decode(s).unwrap_or_else(|e| panic!("Invalid hex in '{field}': {e}"))
}

fn parse_slh_alg(param_set: &str) -> SignatureAlgorithm {
    match param_set {
        "SLH-DSA-SHA2-128s" => SignatureAlgorithm::SlhDsaSha2_128s,
        "SLH-DSA-SHA2-128f" => SignatureAlgorithm::SlhDsaSha2_128f,
        "SLH-DSA-SHA2-192s" => SignatureAlgorithm::SlhDsaSha2_192s,
        "SLH-DSA-SHA2-192f" => SignatureAlgorithm::SlhDsaSha2_192f,
        "SLH-DSA-SHA2-256s" => SignatureAlgorithm::SlhDsaSha2_256s,
        "SLH-DSA-SHA2-256f" => SignatureAlgorithm::SlhDsaSha2_256f,
        other => panic!("Unexpected SLH-DSA parameterSet: {other}"),
    }
}

fn parse_ml_alg(param_set: &str) -> SignatureAlgorithm {
    match param_set {
        "ML-DSA-44" => SignatureAlgorithm::MlDsa44,
        "ML-DSA-65" => SignatureAlgorithm::MlDsa65,
        "ML-DSA-87" => SignatureAlgorithm::MlDsa87,
        other => panic!("Unexpected ML-DSA parameterSet: {other}"),
    }
}

fn make_spki_der(alg: SignatureAlgorithm, raw_pk: &[u8]) -> Vec<u8> {
    der_sequence(&[
        der_algorithm_identifier(alg.oid(), false).expect("valid OID"),
        der_bit_string(raw_pk),
    ])
}

#[test]
fn nist_acvp_slh_dsa_fips205_kat() {
    let handle = std::thread::Builder::new()
        .name("slh-dsa-kat".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let root = load_kat_json();
            let slh = &root["slhDsa"];

            // 1. SLH-DSA KeyGen (all 6 SHA2 parameter sets)
            let keygen_vecs = slh["keyGen"].as_array().expect("slhDsa.keyGen array");
            assert_eq!(keygen_vecs.len(), 6, "expected all 6 SLH-DSA SHA2 sets");
            for tc in keygen_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let tc_id = tc["tcId"].as_u64().unwrap();
                let alg = parse_slh_alg(ps);
                let params = SlhDsaParams::for_alg(alg).unwrap();

                let sk_seed = decode_hex(tc, "skSeed");
                let sk_prf = decode_hex(tc, "skPrf");
                let pk_seed = decode_hex(tc, "pkSeed");
                let expected_pk = decode_hex(tc, "pk");
                let expected_sk = decode_hex(tc, "sk");

                let kp = SlhDsaKeyPair::from_seeds(params, &sk_seed, &sk_prf, &pk_seed)
                    .unwrap_or_else(|e| panic!("SLH-DSA keyGen {ps} tcId={tc_id} error: {e}"));
                assert_eq!(
                    kp.pk_bytes(),
                    expected_pk,
                    "SLH-DSA keyGen pk mismatch for {ps} tcId={tc_id}"
                );
                assert_eq!(
                    kp.sk_bytes(),
                    expected_sk,
                    "SLH-DSA keyGen sk mismatch for {ps} tcId={tc_id}"
                );
            }

            // 2. SLH-DSA SigGen (all 6 SHA2 parameter sets, deterministic external pure mode)
            let siggen_vecs = slh["sigGen"].as_array().expect("slhDsa.sigGen array");
            assert_eq!(siggen_vecs.len(), 6, "expected all 6 SLH-DSA SHA2 sets");
            for tc in siggen_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let tc_id = tc["tcId"].as_u64().unwrap();
                assert_eq!(tc["signatureInterface"].as_str(), Some("external"));
                assert_eq!(tc["preHash"].as_str(), Some("pure"));
                assert_eq!(tc["deterministic"].as_bool(), Some(true));

                let alg = parse_slh_alg(ps);
                let params = SlhDsaParams::for_alg(alg).unwrap();

                let sk = decode_hex(tc, "sk");
                let pk = decode_hex(tc, "pk");
                let message = decode_hex(tc, "message");
                let context = decode_hex(tc, "context");
                let expected_sig = decode_hex(tc, "signature");

                let kp = SlhDsaKeyPair::from_sk_bytes(params, &sk)
                    .unwrap_or_else(|e| panic!("SLH-DSA from_sk_bytes {ps} tcId={tc_id}: {e}"));
                assert_eq!(kp.pk_bytes(), pk, "SLH-DSA pk mismatch in sigGen {ps}");

                let got_sig = kp
                    .sign_deterministic(&message, &context)
                    .unwrap_or_else(|e| panic!("SLH-DSA sign_deterministic {ps}: {e}"));
                assert_eq!(
                    got_sig, expected_sig,
                    "SLH-DSA sigGen signature mismatch for {ps} tcId={tc_id}"
                );

                assert!(
                    SlhDsaKeyPair::verify_with_context(params, &pk, &message, &context, &got_sig),
                    "SLH-DSA verify_with_context failed on generated sig for {ps} tcId={tc_id}"
                );
                if context.is_empty() {
                    let spki = make_spki_der(alg, &pk);
                    let verifier = SoftwareLocalVerifier::from_spki_der(&spki, Some(alg.oid()))
                        .expect("valid SLH-DSA SPKI");
                    assert!(
                        verifier.verify(&message, &got_sig),
                        "SoftwareLocalVerifier failed on sigGen for {ps} tcId={tc_id}"
                    );
                }
            }

            // 3. SLH-DSA SigVer (all 6 SHA2 parameter sets, both passing and failing vectors)
            let sigver_vecs = slh["sigVer"].as_array().expect("slhDsa.sigVer array");
            assert_eq!(sigver_vecs.len(), 6, "expected all 6 SLH-DSA SHA2 sets");
            for tc in sigver_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let tc_id = tc["tcId"].as_u64().unwrap();
                let expected = tc["testPassed"].as_bool().unwrap();
                let alg = parse_slh_alg(ps);
                let params = SlhDsaParams::for_alg(alg).unwrap();

                let pk = decode_hex(tc, "pk");
                let message = decode_hex(tc, "message");
                let context = decode_hex(tc, "context");
                let signature = decode_hex(tc, "signature");

                let got_direct =
                    SlhDsaKeyPair::verify_with_context(params, &pk, &message, &context, &signature);
                assert_eq!(
                    got_direct, expected,
                    "SLH-DSA verify_with_context mismatch for {ps} tcId={tc_id}"
                );

                if context.is_empty() {
                    let spki = make_spki_der(alg, &pk);
                    let verifier = SoftwareLocalVerifier::from_spki_der(&spki, Some(alg.oid()))
                        .expect("valid SLH-DSA SPKI");
                    assert_eq!(
                        verifier.verify(&message, &signature),
                        expected,
                        "SoftwareLocalVerifier SLH-DSA sigVer mismatch for {ps} tcId={tc_id}"
                    );
                }
            }
        })
        .expect("spawn slh-dsa-kat thread");
    handle.join().expect("SLH-DSA KAT thread panicked");
}

fn check_ml_dsa_keygen<P: MlDsaParams>(
    ps: &str,
    tc_id: u64,
    seed_bytes: &[u8],
    expected_pk: &[u8],
    expected_sk: &[u8],
) {
    let seed = Seed::try_from(seed_bytes).expect("32-byte ML-DSA seed");
    let sk = MlSigningKey::<P>::from_seed(&seed);
    let got_pk = sk.verifying_key().encode();
    assert_eq!(
        got_pk.as_slice(),
        expected_pk,
        "ML-DSA keyGen pk mismatch for {ps} tcId={tc_id}"
    );
    #[allow(deprecated)]
    let got_sk = sk.expanded_key().to_expanded();
    assert_eq!(
        got_sk.as_slice(),
        expected_sk,
        "ML-DSA keyGen sk mismatch for {ps} tcId={tc_id}"
    );
}

fn check_ml_dsa_siggen<P: MlDsaParams>(
    alg: SignatureAlgorithm,
    ps: &str,
    tc_id: u64,
    sk_bytes: &[u8],
    message: &[u8],
    context: &[u8],
    expected_sig: &[u8],
) {
    let enc_sk = ExpandedSigningKeyBytes::<P>::try_from(sk_bytes)
        .unwrap_or_else(|_| panic!("invalid ML-DSA expanded sk length for {ps}"));
    #[allow(deprecated)]
    let esk = ExpandedSigningKey::<P>::from_expanded(&enc_sk);
    let got_sig = esk
        .sign_deterministic(message, context)
        .unwrap_or_else(|e| panic!("ML-DSA sign_deterministic {ps} tcId={tc_id}: {e:?}"));
    let got_sig_bytes = got_sig.encode();
    assert_eq!(
        got_sig_bytes.as_slice(),
        expected_sig,
        "ML-DSA sigGen signature mismatch for {ps} tcId={tc_id}"
    );

    let vk = esk.verifying_key();
    assert!(
        vk.verify_with_context(message, context, &got_sig),
        "ML-DSA verify_with_context failed on sigGen for {ps} tcId={tc_id}"
    );

    if context.is_empty() {
        let spki = make_spki_der(alg, vk.encode().as_slice());
        let verifier = SoftwareLocalVerifier::from_spki_der(&spki, Some(alg.oid()))
            .expect("valid ML-DSA SPKI");
        assert!(
            verifier.verify(message, expected_sig),
            "SoftwareLocalVerifier failed on ML-DSA sigGen for {ps} tcId={tc_id}"
        );
    }
}

fn check_ml_dsa_sigver<P: MlDsaParams>(alg: SignatureAlgorithm, tc: &Value) {
    let ps = tc["parameterSet"].as_str().unwrap();
    let tc_id = tc["tcId"].as_u64().unwrap();
    let expected = tc["testPassed"].as_bool().unwrap();
    let pk_bytes = decode_hex(tc, "pk");
    let message = decode_hex(tc, "message");
    let context = decode_hex(tc, "context");
    let sig_bytes = decode_hex(tc, "signature");

    let enc_pk = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk_bytes.as_slice())
        .unwrap_or_else(|_| panic!("invalid ML-DSA pk length for {ps}"));
    let vk = MlVerifyingKey::<P>::decode(&enc_pk);
    let direct_ok = MlSignature::<P>::try_from(sig_bytes.as_slice())
        .ok()
        .is_some_and(|sig| vk.verify_with_context(&message, &context, &sig));
    assert_eq!(
        direct_ok, expected,
        "ML-DSA verify_with_context mismatch for {ps} tcId={tc_id}"
    );

    if context.is_empty() {
        let spki = make_spki_der(alg, &pk_bytes);
        let verifier = SoftwareLocalVerifier::from_spki_der(&spki, Some(alg.oid()))
            .expect("valid ML-DSA SPKI");
        assert_eq!(
            verifier.verify(&message, &sig_bytes),
            expected,
            "SoftwareLocalVerifier ML-DSA sigVer mismatch for {ps} tcId={tc_id}"
        );
    }
}

#[test]
fn nist_acvp_ml_dsa_fips204_kat() {
    let handle = std::thread::Builder::new()
        .name("ml-dsa-kat".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let root = load_kat_json();
            let ml = &root["mlDsa"];

            // 1. ML-DSA KeyGen (ML-DSA-44, 65, 87)
            let keygen_vecs = ml["keyGen"].as_array().expect("mlDsa.keyGen array");
            assert_eq!(keygen_vecs.len(), 3, "expected all 3 ML-DSA sets");
            for tc in keygen_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let tc_id = tc["tcId"].as_u64().unwrap();
                let seed = decode_hex(tc, "seed");
                let pk = decode_hex(tc, "pk");
                let sk = decode_hex(tc, "sk");

                match parse_ml_alg(ps) {
                    SignatureAlgorithm::MlDsa44 => {
                        check_ml_dsa_keygen::<MlDsa44>(ps, tc_id, &seed, &pk, &sk)
                    }
                    SignatureAlgorithm::MlDsa65 => {
                        check_ml_dsa_keygen::<MlDsa65>(ps, tc_id, &seed, &pk, &sk)
                    }
                    SignatureAlgorithm::MlDsa87 => {
                        check_ml_dsa_keygen::<MlDsa87>(ps, tc_id, &seed, &pk, &sk)
                    }
                    _ => unreachable!(),
                }
            }

            // 2. ML-DSA SigGen (ML-DSA-44, 65, 87)
            let siggen_vecs = ml["sigGen"].as_array().expect("mlDsa.sigGen array");
            assert_eq!(siggen_vecs.len(), 3, "expected all 3 ML-DSA sets");
            for tc in siggen_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let tc_id = tc["tcId"].as_u64().unwrap();
                assert_eq!(tc["signatureInterface"].as_str(), Some("external"));
                assert_eq!(tc["deterministic"].as_bool(), Some(true));

                let alg = parse_ml_alg(ps);
                let sk = decode_hex(tc, "sk");
                let message = decode_hex(tc, "message");
                let context = decode_hex(tc, "context");
                let signature = decode_hex(tc, "signature");

                match alg {
                    SignatureAlgorithm::MlDsa44 => check_ml_dsa_siggen::<MlDsa44>(
                        alg, ps, tc_id, &sk, &message, &context, &signature,
                    ),
                    SignatureAlgorithm::MlDsa65 => check_ml_dsa_siggen::<MlDsa65>(
                        alg, ps, tc_id, &sk, &message, &context, &signature,
                    ),
                    SignatureAlgorithm::MlDsa87 => check_ml_dsa_siggen::<MlDsa87>(
                        alg, ps, tc_id, &sk, &message, &context, &signature,
                    ),
                    _ => unreachable!(),
                }
            }

            // 3. ML-DSA SigVer (ML-DSA-44, 65, 87)
            let sigver_vecs = ml["sigVer"].as_array().expect("mlDsa.sigVer array");
            assert_eq!(sigver_vecs.len(), 3, "expected all 3 ML-DSA sets");
            for tc in sigver_vecs {
                let ps = tc["parameterSet"].as_str().unwrap();
                let alg = parse_ml_alg(ps);
                match alg {
                    SignatureAlgorithm::MlDsa44 => check_ml_dsa_sigver::<MlDsa44>(alg, tc),
                    SignatureAlgorithm::MlDsa65 => check_ml_dsa_sigver::<MlDsa65>(alg, tc),
                    SignatureAlgorithm::MlDsa87 => check_ml_dsa_sigver::<MlDsa87>(alg, tc),
                    _ => unreachable!(),
                }
            }
        })
        .expect("spawn ml-dsa-kat thread");
    handle.join().expect("ML-DSA KAT thread panicked");
}
