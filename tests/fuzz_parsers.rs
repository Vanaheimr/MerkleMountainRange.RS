//! Deterministic seeded fuzzing suite asserting ZERO panics across all untrusted
//! DER, ASN.1, X.509, RFC 3161, RFC 4998 ERS, Hybrid, and SignedSnapshot parsers.

use chrono::Utc;

use vanaheimr_mmr::signing::algorithm::{HashAlgorithm, SignatureAlgorithm};
use vanaheimr_mmr::signing::asn1::{
    TAG_SEQUENCE, decode_generalized_time, decode_integer_i64, decode_oid, der_integer_u64,
    der_wrap, parse_der, parse_der_children, parse_pem_blocks, validate_der_depth,
};
use vanaheimr_mmr::signing::hybrid::{
    decode_hybrid_pkcs8_components, decode_hybrid_signature, decode_hybrid_spki_components,
};
use vanaheimr_mmr::signing::rfc3161::{
    cert_validity_bounds, extract_token_from_resp, verify_signature_by_oid,
};
use vanaheimr_mmr::{
    ArchiveTimeStamp, ArchiveTimeStampChain, EvidenceRecord, LocalSigner, Rfc3161TimestampClient,
    SegmentGenesisAnchor, SignedSnapshot, SnapshotRecord, SoftwareLocalSigner,
    SoftwareLocalVerifier, validate_certificate_chain,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }

    fn mutate(&mut self, seed_corpus: &[u8]) -> Vec<u8> {
        let mut buf = seed_corpus.to_vec();
        let mode = self.next_usize(6);
        match mode {
            0 if !buf.is_empty() => {
                // Bit flips
                let flips = 1 + self.next_usize(8);
                for _ in 0..flips {
                    let i = self.next_usize(buf.len());
                    buf[i] ^= 1u8 << (self.next_usize(8) as u8);
                }
            }
            1 if !buf.is_empty() => {
                // Truncation
                let new_len = self.next_usize(buf.len());
                buf.truncate(new_len);
            }
            2 => {
                // Append garbage
                let extra = 1 + self.next_usize(32);
                let start = buf.len();
                buf.resize(start + extra, 0);
                self.fill_bytes(&mut buf[start..]);
            }
            3 if !buf.is_empty() => {
                // Overwrite random slice with 0x00 / 0xff / 0x80 / 0x30
                let interesting = [
                    0x00u8, 0x01, 0x02, 0x04, 0x06, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x84, 0xa0, 0xff,
                ];
                let count = 1 + self.next_usize(6);
                for _ in 0..count {
                    let i = self.next_usize(buf.len());
                    buf[i] = interesting[self.next_usize(interesting.len())];
                }
            }
            4 => {
                // Pure random bytes
                let len = self.next_usize(256);
                buf = vec![0u8; len];
                self.fill_bytes(&mut buf);
            }
            _ => {
                // Random slice extraction
                if buf.len() > 2 {
                    let a = self.next_usize(buf.len());
                    let b = a + self.next_usize(buf.len() - a);
                    buf = buf[a..b].to_vec();
                }
            }
        }
        buf
    }
}

fn exercise_all_parsers(data: &[u8]) {
    let _ = parse_der(data);
    let _ = parse_der_children(data);
    let _ = validate_der_depth(data);
    let _ = decode_oid(data);
    let _ = decode_integer_i64(data);
    let _ = decode_generalized_time(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_pem_blocks(s);
    }

    let _ = SnapshotRecord::parse_canonical(data);
    let _ = SignedSnapshot::parse(data);
    let _ = SegmentGenesisAnchor::try_parse(data);

    let _ = decode_hybrid_signature(data);
    let _ = decode_hybrid_pkcs8_components(data);
    let _ = decode_hybrid_spki_components(data);

    let _ = SoftwareLocalSigner::from_pkcs8_der(data, None);
    let _ = SoftwareLocalVerifier::from_spki_der(data, None);

    let _ = extract_token_from_resp(data, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let _ = Rfc3161TimestampClient::verify_token(data, b"fuzz", None, None, None);
    let _ = Rfc3161TimestampClient::try_read_token_info(data);
    let _ = cert_validity_bounds(data);
    let mut w = Vec::new();
    let _ = validate_certificate_chain(data, Utc::now(), &[data.to_vec()], &[], &mut w);
    let _ = verify_signature_by_oid(data, "1.2.840.113549.1.1.10", None, b"fuzz", data);

    let _ = EvidenceRecord::decode(data);
}

#[test]
fn fuzz_all_parsers_zero_panics() {
    let mut rng = XorShift64::new(0x5eed_cafe_beef_1337);

    // Seed corpus of valid structured objects to guide structured mutations
    let signer = SoftwareLocalSigner::generate(SignatureAlgorithm::HybridEd25519MlDsa44).unwrap();
    let hybrid_sig = signer.sign(b"seed").unwrap();
    let hybrid_pkcs8 = signer.export_private_key_der().unwrap().to_vec();
    let hybrid_spki = signer.export_public_key_der().unwrap();

    let rec = SnapshotRecord {
        mmr_size: 7,
        leaf_count: 4,
        hash_algorithm_id: 1,
        root: vec![0xaa; 32],
        created_at: Utc::now(),
        nonce: vec![1, 2, 3, 4],
        signer_id: "fuzz-seed".into(),
        attributes: None,
    };
    let canonical = rec.to_canonical_bytes().unwrap();
    let signed_wire = SignedSnapshot {
        record: rec,
        raw_record_bytes: canonical,
        rfc3161_token: None,
        local_signature_algorithm_oid: signer.algorithm_oid().to_string(),
        local_signature: hybrid_sig.clone(),
        signer_certificate_der: None,
    }
    .serialize()
    .unwrap();

    let ers_wire = EvidenceRecord::new(
        vec![ArchiveTimeStampChain {
            archive_time_stamps: vec![ArchiveTimeStamp {
                time_stamp_token: vec![0x30, 0x06, 0x06, 0x01, 0x2a, 0xa0, 0x01, 0x00],
                digest_algorithm_oid: Some(HashAlgorithm::Sha256.oid().into()),
                reduced_hashtree: Some(vec![vec![vec![1, 2, 3, 4]]]),
            }],
        }],
        vec![HashAlgorithm::Sha256.oid().into()],
    )
    .unwrap()
    .encode()
    .unwrap();

    // Deeply nested DER seed
    let mut deep_der = der_integer_u64(0);
    for _ in 0..80 {
        deep_der = der_wrap(TAG_SEQUENCE, &deep_der);
    }

    let seeds: Vec<&[u8]> = vec![
        b"",
        b"\x30\x80\x00\x00",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x1f\xff\xff\xff\xff\xff",
        &hybrid_sig,
        &hybrid_pkcs8,
        &hybrid_spki,
        &signed_wire,
        &ers_wire,
        &deep_der,
    ];

    // Exercise raw seeds first
    for seed in &seeds {
        exercise_all_parsers(seed);
    }

    // 2,500 deterministic mutations across the corpus + random inputs
    for _ in 0..2500 {
        let seed = seeds[rng.next_usize(seeds.len())];
        let mutated = rng.mutate(seed);
        exercise_all_parsers(&mutated);
    }
}
