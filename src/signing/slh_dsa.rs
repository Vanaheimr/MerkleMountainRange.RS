//! Pure-Rust FIPS 205 SLH-DSA-SHA2 implementation covering all 6 SHA2 parameter sets:
//! 128s, 128f, 192s, 192f, 256s, 256f, with standard PKCS#8 and SPKI DER/PEM serialization.

use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::core::hasher::fixed_time_eq;
use crate::error::{MmrError, Result};
use crate::signing::algorithm::SignatureAlgorithm;
use crate::signing::asn1::{
    TAG_BIT_STRING, TAG_OCTET_STRING, TAG_SEQUENCE, decode_oid, der_algorithm_identifier,
    der_bit_string, der_integer_u64, der_octet_string, der_sequence, encode_pem, parse_der,
    parse_pem_blocks,
};

/// FIPS 205 SLH-DSA-SHA2 parameter set descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlhDsaParams {
    alg: SignatureAlgorithm,
    pub n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    m: usize,
    len1: usize,
    len2: usize,
    len: usize,
    use_sha512: bool,
}

type Params = SlhDsaParams;

impl SlhDsaParams {
    pub fn for_alg(alg: SignatureAlgorithm) -> Result<Self> {
        let (n, h, d, hp, a, k, m, use_sha512) = match alg {
            SignatureAlgorithm::SlhDsaSha2_128s => (16, 63, 7, 9, 12, 14, 30, false),
            SignatureAlgorithm::SlhDsaSha2_128f => (16, 66, 22, 3, 6, 33, 34, false),
            SignatureAlgorithm::SlhDsaSha2_192s => (24, 63, 7, 9, 14, 17, 39, true),
            SignatureAlgorithm::SlhDsaSha2_192f => (24, 66, 22, 3, 8, 33, 42, true),
            SignatureAlgorithm::SlhDsaSha2_256s => (32, 64, 8, 8, 14, 22, 47, true),
            SignatureAlgorithm::SlhDsaSha2_256f => (32, 68, 17, 4, 9, 35, 49, true),
            _ => {
                return Err(MmrError::InvalidArgument(format!(
                    "{alg:?} is not an SLH-DSA algorithm"
                )));
            }
        };
        let len1 = 2 * n;
        let len2 = 3; // floor(log_16(len1 * 15)) + 1 == 3 for n in {16, 24, 32}
        Ok(Self {
            alg,
            n,
            h,
            d,
            hp,
            a,
            k,
            m,
            len1,
            len2,
            len: len1 + len2,
            use_sha512,
        })
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn sig_len(&self) -> usize {
        self.n * (1 + self.k * (1 + self.a) + self.h + self.d * self.len)
    }
}

// Address types (FIPS 205 Table 1)
const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    fn set_layer(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }
    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }
    fn set_keypair(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }
    fn get_keypair(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().unwrap())
    }
    fn set_chain(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }
    fn set_tree_height(&mut self, h: u32) {
        self.0[24..28].copy_from_slice(&h.to_be_bytes());
    }
    fn set_hash(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }
    fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

fn sha256_block_hash(pk_seed: &[u8], adrs: &Adrs, parts: &[&[u8]], n: usize) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(pk_seed);
    let pad = [0u8; 64];
    h.update(&pad[..64 - pk_seed.len()]);
    h.update(adrs.compressed());
    for p in parts {
        h.update(p);
    }
    h.finalize()[..n].to_vec()
}

fn sha512_block_hash(pk_seed: &[u8], adrs: &Adrs, parts: &[&[u8]], n: usize) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(pk_seed);
    let pad = [0u8; 128];
    h.update(&pad[..128 - pk_seed.len()]);
    h.update(adrs.compressed());
    for p in parts {
        h.update(p);
    }
    h.finalize()[..n].to_vec()
}

fn f_hash(p: &Params, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Vec<u8> {
    sha256_block_hash(pk_seed, adrs, &[m1], p.n)
}

fn prf(p: &Params, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    sha256_block_hash(pk_seed, adrs, &[sk_seed], p.n)
}

fn t_l(p: &Params, pk_seed: &[u8], adrs: &Adrs, parts: &[&[u8]]) -> Vec<u8> {
    if p.use_sha512 {
        sha512_block_hash(pk_seed, adrs, parts, p.n)
    } else {
        sha256_block_hash(pk_seed, adrs, parts, p.n)
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        let d = Sha512::digest(key);
        k_block[..64].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 128];
    let mut o_pad = [0x5cu8; 128];
    for i in 0..128 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha512::new();
    inner.update(i_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn prf_msg(p: &Params, sk_prf: &[u8], opt_rand: &[u8], msg_prime: &[u8]) -> Vec<u8> {
    if p.use_sha512 {
        hmac_sha512(sk_prf, &[opt_rand, msg_prime])[..p.n].to_vec()
    } else {
        hmac_sha256(sk_prf, &[opt_rand, msg_prime])[..p.n].to_vec()
    }
}

fn h_msg(p: &Params, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg_prime: &[u8]) -> Vec<u8> {
    if p.use_sha512 {
        let mut h = Sha512::new();
        h.update(r);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg_prime);
        let digest = h.finalize();
        let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + 64);
        seed.extend_from_slice(r);
        seed.extend_from_slice(pk_seed);
        seed.extend_from_slice(&digest);
        mgf1_sha512(&seed, p.m)
    } else {
        let mut h = Sha256::new();
        h.update(r);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg_prime);
        let digest = h.finalize();
        let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + 32);
        seed.extend_from_slice(r);
        seed.extend_from_slice(pk_seed);
        seed.extend_from_slice(&digest);
        mgf1_sha256(&seed, p.m)
    }
}

fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut ctr = 0u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(ctr.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    out.truncate(out_len);
    out
}

fn mgf1_sha512(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut ctr = 0u32;
    while out.len() < out_len {
        let mut h = Sha512::new();
        h.update(seed);
        h.update(ctr.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    out.truncate(out_len);
    out
}

// ---------------- WOTS+ ----------------

fn chain(
    p: &Params,
    x: &[u8],
    start: usize,
    steps: usize,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> Vec<u8> {
    let mut tmp = x.to_vec();
    for j in start..(start + steps) {
        adrs.set_hash(j as u32);
        tmp = f_hash(p, pk_seed, adrs, &tmp);
    }
    tmp
}

fn base_2b_16(bytes: &[u8], out_len: usize) -> Vec<usize> {
    let mut out = Vec::with_capacity(out_len);
    for &b in bytes {
        if out.len() < out_len {
            out.push(((b >> 4) & 0x0f) as usize);
        }
        if out.len() < out_len {
            out.push((b & 0x0f) as usize);
        }
    }
    out
}

fn wots_msg_with_csum(p: &Params, msg: &[u8]) -> Vec<usize> {
    let mut digits = base_2b_16(msg, p.len1);
    let mut csum: u32 = 0;
    for &d in &digits {
        csum += (15 - d) as u32;
    }
    // csum << 4 for lg_w = 4, len2 = 3 -> 12 bits left-aligned in 2 bytes
    let shifted = (csum << 4) as u16;
    let csum_bytes = shifted.to_be_bytes();
    let csum_digits = base_2b_16(&csum_bytes, p.len2);
    digits.extend_from_slice(&csum_digits);
    digits
}

fn wots_pk_gen(p: &Params, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut hash_adrs = *adrs;
    let mut tmp = Vec::with_capacity(p.len * p.n);
    for i in 0..p.len {
        sk_adrs.set_chain(i as u32);
        let sk = prf(p, pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain(i as u32);
        let pk_i = chain(p, &sk, 0, 15, pk_seed, &mut hash_adrs);
        tmp.extend_from_slice(&pk_i);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l(p, pk_seed, &pk_adrs, &[&tmp])
}

fn wots_sign(p: &Params, msg: &[u8], sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    let digits = wots_msg_with_csum(p, msg);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut hash_adrs = *adrs;
    let mut sig = Vec::with_capacity(p.len * p.n);
    for (i, &d) in digits.iter().enumerate() {
        sk_adrs.set_chain(i as u32);
        let sk = prf(p, pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain(i as u32);
        let sig_i = chain(p, &sk, 0, d, pk_seed, &mut hash_adrs);
        sig.extend_from_slice(&sig_i);
    }
    sig
}

fn wots_pk_from_sig(p: &Params, sig: &[u8], msg: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    let digits = wots_msg_with_csum(p, msg);
    let mut hash_adrs = *adrs;
    let mut tmp = Vec::with_capacity(p.len * p.n);
    for (i, &d) in digits.iter().enumerate() {
        hash_adrs.set_chain(i as u32);
        let sig_i = &sig[i * p.n..(i + 1) * p.n];
        let pk_i = chain(p, sig_i, d, 15 - d, pk_seed, &mut hash_adrs);
        tmp.extend_from_slice(&pk_i);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l(p, pk_seed, &pk_adrs, &[&tmp])
}

// ---------------- XMSS ----------------

fn xmss_node(p: &Params, sk_seed: &[u8], i: u32, z: usize, pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    if z == 0 {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        leaf_adrs.set_keypair(i);
        return wots_pk_gen(p, sk_seed, pk_seed, &leaf_adrs);
    }
    let left = xmss_node(p, sk_seed, 2 * i, z - 1, pk_seed, adrs);
    let right = xmss_node(p, sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    tree_adrs.set_tree_height(z as u32);
    tree_adrs.set_tree_index(i);
    t_l(p, pk_seed, &tree_adrs, &[&left, &right])
}

fn xmss_sign(
    p: &Params,
    msg: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &Adrs,
) -> Vec<u8> {
    let mut sig_adrs = *adrs;
    sig_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    sig_adrs.set_keypair(idx);
    let mut out = wots_sign(p, msg, sk_seed, pk_seed, &sig_adrs);

    for j in 0..p.hp {
        let k = (idx >> j) ^ 1;
        let auth_node = xmss_node(p, sk_seed, k, j, pk_seed, adrs);
        out.extend_from_slice(&auth_node);
    }
    out
}

fn xmss_pk_from_sig(
    p: &Params,
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    pk_seed: &[u8],
    adrs: &Adrs,
) -> Vec<u8> {
    let wots_len = p.len * p.n;
    let mut sig_adrs = *adrs;
    sig_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    sig_adrs.set_keypair(idx);
    let mut node = wots_pk_from_sig(p, &sig_xmss[..wots_len], msg, pk_seed, &sig_adrs);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    for k in 0..p.hp {
        let auth = &sig_xmss[wots_len + k * p.n..wots_len + (k + 1) * p.n];
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(idx >> (k + 1));
        if ((idx >> k) & 1) == 0 {
            node = t_l(p, pk_seed, &tree_adrs, &[&node, auth]);
        } else {
            node = t_l(p, pk_seed, &tree_adrs, &[auth, &node]);
        }
    }
    node
}

// ---------------- Hypertree ----------------

fn ht_sign(
    p: &Params,
    msg: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
) -> Vec<u8> {
    let mut adrs = Adrs::default();
    adrs.set_layer(0);
    adrs.set_tree(idx_tree);
    let sig_tmp = xmss_sign(p, msg, sk_seed, idx_leaf, pk_seed, &adrs);
    let mut root = xmss_pk_from_sig(p, idx_leaf, &sig_tmp, msg, pk_seed, &adrs);
    let mut sig_ht = sig_tmp;

    let leaf_mask = (1u64 << p.hp) - 1;
    for j in 1..p.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= p.hp;
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        let sig_tmp = xmss_sign(p, &root, sk_seed, idx_leaf, pk_seed, &adrs);
        if j < p.d - 1 {
            root = xmss_pk_from_sig(p, idx_leaf, &sig_tmp, &root, pk_seed, &adrs);
        }
        sig_ht.extend_from_slice(&sig_tmp);
    }
    sig_ht
}

fn ht_verify(
    p: &Params,
    msg: &[u8],
    sig_ht: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let xmss_len = (p.len + p.hp) * p.n;
    let mut adrs = Adrs::default();
    adrs.set_layer(0);
    adrs.set_tree(idx_tree);
    let mut node = xmss_pk_from_sig(p, idx_leaf, &sig_ht[..xmss_len], msg, pk_seed, &adrs);

    let leaf_mask = (1u64 << p.hp) - 1;
    for j in 1..p.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= p.hp;
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        let slice = &sig_ht[j * xmss_len..(j + 1) * xmss_len];
        node = xmss_pk_from_sig(p, idx_leaf, slice, &node, pk_seed, &adrs);
    }
    fixed_time_eq(&node, pk_root)
}

// ---------------- FORS ----------------

fn fors_sk_gen(p: &Params, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, idx: u32) -> Vec<u8> {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());
    sk_adrs.set_tree_index(idx);
    prf(p, pk_seed, sk_seed, &sk_adrs)
}

fn fors_node(p: &Params, sk_seed: &[u8], i: u32, z: usize, pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    if z == 0 {
        let sk = fors_sk_gen(p, sk_seed, pk_seed, adrs, i);
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_tree_height(0);
        leaf_adrs.set_tree_index(i);
        return f_hash(p, pk_seed, &leaf_adrs, &sk);
    }
    let left = fors_node(p, sk_seed, 2 * i, z - 1, pk_seed, adrs);
    let right = fors_node(p, sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
    let mut node_adrs = *adrs;
    node_adrs.set_tree_height(z as u32);
    node_adrs.set_tree_index(i);
    t_l(p, pk_seed, &node_adrs, &[&left, &right])
}

fn base_2b_bits(bytes: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let mut in_idx = 0usize;
    let mut bits = 0usize;
    let mut total = 0u32;
    let mask = (1u32 << b) - 1;
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | bytes[in_idx] as u32;
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        out.push((total >> bits) & mask);
    }
    out
}

fn fors_sign(p: &Params, md: &[u8], sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
    let indices = base_2b_bits(md, p.a, p.k);
    let mut sig = Vec::with_capacity(p.k * (1 + p.a) * p.n);
    for (i, &idx) in indices.iter().enumerate() {
        let base_idx = ((i as u32) << p.a) + idx;
        sig.extend_from_slice(&fors_sk_gen(p, sk_seed, pk_seed, adrs, base_idx));
        for j in 0..p.a {
            let s = (idx >> j) ^ 1;
            let tree_idx = ((i as u32) << (p.a - j)) + s;
            sig.extend_from_slice(&fors_node(p, sk_seed, tree_idx, j, pk_seed, adrs));
        }
    }
    sig
}

fn fors_pk_from_sig(
    p: &Params,
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &Adrs,
) -> Vec<u8> {
    let indices = base_2b_bits(md, p.a, p.k);
    let mut roots = Vec::with_capacity(p.k * p.n);
    let entry_len = (1 + p.a) * p.n;

    for (i, &idx) in indices.iter().enumerate() {
        let entry = &sig_fors[i * entry_len..(i + 1) * entry_len];
        let sk = &entry[..p.n];
        let mut node_adrs = *adrs;
        node_adrs.set_tree_height(0);
        let mut tree_idx = ((i as u32) << p.a) + idx;
        node_adrs.set_tree_index(tree_idx);
        let mut node = f_hash(p, pk_seed, &node_adrs, sk);

        for j in 0..p.a {
            let auth = &entry[(1 + j) * p.n..(2 + j) * p.n];
            node_adrs.set_tree_height((j + 1) as u32);
            tree_idx >>= 1;
            node_adrs.set_tree_index(tree_idx);
            if ((idx >> j) & 1) == 0 {
                node = t_l(p, pk_seed, &node_adrs, &[&node, auth]);
            } else {
                node = t_l(p, pk_seed, &node_adrs, &[auth, &node]);
            }
        }
        roots.extend_from_slice(&node);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l(p, pk_seed, &pk_adrs, &[&roots])
}

// ---------------- Public API ----------------

#[derive(Clone)]
pub struct SlhDsaKeyPair {
    params: Params,
    sk_seed: Vec<u8>,
    sk_prf: Vec<u8>,
    pk_seed: Vec<u8>,
    pk_root: Vec<u8>,
}

impl Drop for SlhDsaKeyPair {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

#[derive(Clone)]
pub struct SlhDsaPublicKey {
    params: Params,
    pk_seed: Vec<u8>,
    pk_root: Vec<u8>,
}

impl SlhDsaKeyPair {
    pub fn generate(alg: SignatureAlgorithm) -> Result<Self> {
        let params = SlhDsaParams::for_alg(alg)?;
        let mut seed_buf = vec![0u8; params.n * 3];
        getrandom::fill(&mut seed_buf)
            .map_err(|e| MmrError::Crypto(format!("CSPRNG failed: {e}")))?;
        let res = Self::from_seeds(
            params,
            &seed_buf[0..params.n],
            &seed_buf[params.n..2 * params.n],
            &seed_buf[2 * params.n..3 * params.n],
        );
        seed_buf.zeroize();
        res
    }

    /// FIPS 205 Algorithm 21 (`slh_keygen_internal`): deterministic key generation from seeds.
    pub fn from_seeds(
        params: SlhDsaParams,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self> {
        if sk_seed.len() != params.n || sk_prf.len() != params.n || pk_seed.len() != params.n {
            return Err(MmrError::InvalidArgument(format!(
                "SLH-DSA seeds must each be {} bytes.",
                params.n
            )));
        }
        let mut adrs = Adrs::default();
        adrs.set_layer((params.d - 1) as u32);
        let pk_root = xmss_node(&params, sk_seed, 0, params.hp, pk_seed, &adrs);
        Ok(Self {
            params,
            sk_seed: sk_seed.to_vec(),
            sk_prf: sk_prf.to_vec(),
            pk_seed: pk_seed.to_vec(),
            pk_root,
        })
    }

    /// Constructs a keypair from raw FIPS 205 private key bytes (`SK.seed || SK.prf || PK.seed || PK.root`).
    pub fn from_sk_bytes(params: SlhDsaParams, sk: &[u8]) -> Result<Self> {
        if sk.len() != 4 * params.n {
            return Err(MmrError::InvalidArgument(format!(
                "Invalid SLH-DSA private key length {} (expected {}).",
                sk.len(),
                4 * params.n
            )));
        }
        Ok(Self {
            params,
            sk_seed: sk[0..params.n].to_vec(),
            sk_prf: sk[params.n..2 * params.n].to_vec(),
            pk_seed: sk[2 * params.n..3 * params.n].to_vec(),
            pk_root: sk[3 * params.n..4 * params.n].to_vec(),
        })
    }

    pub fn params(&self) -> SlhDsaParams {
        self.params
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.params.alg
    }

    /// Raw FIPS 205 public key bytes (`PK.seed || PK.root`, length `2 * n`).
    pub fn pk_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.n * 2);
        out.extend_from_slice(&self.pk_seed);
        out.extend_from_slice(&self.pk_root);
        out
    }

    /// Raw FIPS 205 private key bytes (`SK.seed || SK.prf || PK.seed || PK.root`, length `4 * n`).
    pub fn sk_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.n * 4);
        out.extend_from_slice(&self.sk_seed);
        out.extend_from_slice(&self.sk_prf);
        out.extend_from_slice(&self.pk_seed);
        out.extend_from_slice(&self.pk_root);
        out
    }

    pub fn public_key(&self) -> SlhDsaPublicKey {
        SlhDsaPublicKey {
            params: self.params,
            pk_seed: self.pk_seed.clone(),
            pk_root: self.pk_root.clone(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut opt_rand = vec![0u8; self.params.n];
        getrandom::fill(&mut opt_rand)
            .map_err(|e| MmrError::Crypto(format!("CSPRNG failed: {e}")))?;
        let res = self.sign_pure_with_opt_rand(message, &[], &opt_rand);
        opt_rand.zeroize();
        res
    }

    /// FIPS 205 Algorithm 22 (`slh_sign`) in deterministic pure mode (`opt_rand = PK.seed`).
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.sign_pure_with_opt_rand(message, context, &self.pk_seed)
    }

    /// FIPS 205 Algorithm 24 (`slh_verify`) in pure mode with explicit context string.
    pub fn verify_with_context(
        params: SlhDsaParams,
        pk: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        if pk.len() != 2 * params.n {
            return false;
        }
        verify_pure_raw(
            &params,
            &pk[..params.n],
            &pk[params.n..],
            message,
            context,
            signature,
        )
    }

    fn sign_pure_with_opt_rand(
        &self,
        message: &[u8],
        context: &[u8],
        opt_rand: &[u8],
    ) -> Result<Vec<u8>> {
        if context.len() > 255 {
            return Err(MmrError::InvalidArgument(
                "SLH-DSA context length exceeds 255 bytes.".into(),
            ));
        }
        let p = &self.params;
        // FIPS 205 Algorithm 22: pure SLH-DSA -> M' = [0x00, len(ctx)] || ctx || M
        let mut msg_prime = Vec::with_capacity(2 + context.len() + message.len());
        msg_prime.push(0x00);
        msg_prime.push(context.len() as u8);
        msg_prime.extend_from_slice(context);
        msg_prime.extend_from_slice(message);

        let r = prf_msg(p, &self.sk_prf, opt_rand, &msg_prime);
        let digest = h_msg(p, &r, &self.pk_seed, &self.pk_root, &msg_prime);

        let (md, idx_tree, idx_leaf) = split_digest(p, &digest);

        let mut fors_adrs = Adrs::default();
        fors_adrs.set_tree(idx_tree);
        fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
        fors_adrs.set_keypair(idx_leaf);

        let sig_fors = fors_sign(p, md, &self.sk_seed, &self.pk_seed, &fors_adrs);
        let pk_fors = fors_pk_from_sig(p, &sig_fors, md, &self.pk_seed, &fors_adrs);
        let sig_ht = ht_sign(
            p,
            &pk_fors,
            &self.sk_seed,
            &self.pk_seed,
            idx_tree,
            idx_leaf,
        );

        let mut sig = Vec::with_capacity(p.sig_len());
        sig.extend_from_slice(&r);
        sig.extend_from_slice(&sig_fors);
        sig.extend_from_slice(&sig_ht);
        Ok(sig)
    }

    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>> {
        let mut raw_sk = Vec::with_capacity(self.params.n * 4);
        raw_sk.extend_from_slice(&self.sk_seed);
        raw_sk.extend_from_slice(&self.sk_prf);
        raw_sk.extend_from_slice(&self.pk_seed);
        raw_sk.extend_from_slice(&self.pk_root);

        let der = der_sequence(&[
            der_integer_u64(0),
            der_algorithm_identifier(self.params.alg.oid(), false)?,
            der_octet_string(&raw_sk),
        ]);
        raw_sk.zeroize();
        Ok(der)
    }

    pub fn to_pkcs8_pem(&self) -> Result<String> {
        let mut der = self.to_pkcs8_der()?;
        let pem = encode_pem("PRIVATE KEY", &der);
        der.zeroize();
        Ok(pem)
    }

    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        let blocks = parse_pem_blocks(pem)?;
        let (_, der) = blocks
            .into_iter()
            .find(|(t, _)| t == "PRIVATE KEY")
            .ok_or_else(|| MmrError::InvalidData("Missing PRIVATE KEY PEM block.".into()))?;
        Self::from_pkcs8_der(&der)
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let seq = parse_der(der)?;
        if seq.tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData("Invalid PKCS#8 DER.".into()));
        }
        let fields = seq.children()?;
        if fields.len() < 3 {
            return Err(MmrError::InvalidData("PKCS#8 SEQUENCE too short.".into()));
        }
        let alg_fields = fields[1].children()?;
        let alg_oid_node = alg_fields
            .first()
            .ok_or_else(|| MmrError::InvalidData("PKCS#8 empty AlgorithmIdentifier.".into()))?;
        let oid = decode_oid(alg_oid_node.content)?;
        let alg = SignatureAlgorithm::from_oid(&oid)
            .filter(|a| a.is_slh_dsa())
            .ok_or_else(|| MmrError::NotSupported(format!("Not an SLH-DSA OID: {oid}")))?;
        let params = Params::for_alg(alg)?;

        if fields[2].tag != TAG_OCTET_STRING {
            return Err(MmrError::InvalidData(
                "PKCS#8 missing privateKey OCTET STRING.".into(),
            ));
        }
        let mut raw = fields[2].content;
        // Accept both raw 4*n bytes (RFC 9909 / OpenSSL 3.5) and wrapped OCTET STRING (legacy BC)
        if raw.len() != params.n * 4
            && let Ok(inner) = parse_der(raw)
            && inner.tag == TAG_OCTET_STRING
            && inner.content.len() == params.n * 4
        {
            raw = inner.content;
        }
        if raw.len() != params.n * 4 {
            return Err(MmrError::InvalidData(format!(
                "Invalid SLH-DSA private key length {} (expected {}).",
                raw.len(),
                params.n * 4
            )));
        }

        Ok(Self {
            params,
            sk_seed: raw[0..params.n].to_vec(),
            sk_prf: raw[params.n..2 * params.n].to_vec(),
            pk_seed: raw[2 * params.n..3 * params.n].to_vec(),
            pk_root: raw[3 * params.n..4 * params.n].to_vec(),
        })
    }
}

impl SlhDsaPublicKey {
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.params.alg
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.verify_with_context(message, &[], signature)
    }

    pub fn verify_with_context(&self, message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        verify_pure_raw(
            &self.params,
            &self.pk_seed,
            &self.pk_root,
            message,
            context,
            signature,
        )
    }

    pub fn to_spki_der(&self) -> Result<Vec<u8>> {
        let mut raw_pk = Vec::with_capacity(self.params.n * 2);
        raw_pk.extend_from_slice(&self.pk_seed);
        raw_pk.extend_from_slice(&self.pk_root);

        Ok(der_sequence(&[
            der_algorithm_identifier(self.params.alg.oid(), false)?,
            der_bit_string(&raw_pk),
        ]))
    }

    pub fn to_spki_pem(&self) -> Result<String> {
        Ok(encode_pem("PUBLIC KEY", &self.to_spki_der()?))
    }

    pub fn from_spki_pem(pem: &str) -> Result<Self> {
        let blocks = parse_pem_blocks(pem)?;
        let (_, der) = blocks
            .into_iter()
            .find(|(t, _)| t == "PUBLIC KEY")
            .ok_or_else(|| MmrError::InvalidData("Missing PUBLIC KEY PEM block.".into()))?;
        Self::from_spki_der(&der)
    }

    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        let seq = parse_der(der)?;
        if seq.tag != TAG_SEQUENCE {
            return Err(MmrError::InvalidData("Invalid SPKI DER.".into()));
        }
        let fields = seq.children()?;
        if fields.len() != 2 || fields[1].tag != TAG_BIT_STRING || fields[1].content.is_empty() {
            return Err(MmrError::InvalidData("Invalid SPKI structure.".into()));
        }
        let alg_fields = fields[0].children()?;
        let alg_oid_node = alg_fields
            .first()
            .ok_or_else(|| MmrError::InvalidData("SPKI empty AlgorithmIdentifier.".into()))?;
        let oid = decode_oid(alg_oid_node.content)?;
        let alg = SignatureAlgorithm::from_oid(&oid)
            .filter(|a| a.is_slh_dsa())
            .ok_or_else(|| MmrError::NotSupported(format!("Not an SLH-DSA OID: {oid}")))?;
        let params = Params::for_alg(alg)?;

        if fields[1].content[0] != 0 {
            return Err(MmrError::InvalidData(
                "Unexpected unused bits in SPKI BIT STRING.".into(),
            ));
        }
        let raw = &fields[1].content[1..];
        if raw.len() != params.n * 2 {
            return Err(MmrError::InvalidData(format!(
                "Invalid SLH-DSA public key length {} (expected {}).",
                raw.len(),
                params.n * 2
            )));
        }
        Ok(Self {
            params,
            pk_seed: raw[..params.n].to_vec(),
            pk_root: raw[params.n..].to_vec(),
        })
    }
}

fn verify_pure_raw(
    p: &Params,
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    if context.len() > 255 || signature.len() != p.sig_len() {
        return false;
    }
    let mut msg_prime = Vec::with_capacity(2 + context.len() + message.len());
    msg_prime.push(0x00);
    msg_prime.push(context.len() as u8);
    msg_prime.extend_from_slice(context);
    msg_prime.extend_from_slice(message);

    let r = &signature[..p.n];
    let fors_len = p.k * (1 + p.a) * p.n;
    let sig_fors = &signature[p.n..p.n + fors_len];
    let sig_ht = &signature[p.n + fors_len..];

    let digest = h_msg(p, r, pk_seed, pk_root, &msg_prime);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest);

    let mut fors_adrs = Adrs::default();
    fors_adrs.set_tree(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_keypair(idx_leaf);

    let pk_fors = fors_pk_from_sig(p, sig_fors, md, pk_seed, &fors_adrs);
    ht_verify(p, &pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)
}

fn split_digest<'a>(p: &Params, digest: &'a [u8]) -> (&'a [u8], u64, u32) {
    let md_len = (p.k * p.a).div_ceil(8);
    let tree_bits = p.h - p.hp;
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = p.hp.div_ceil(8);

    let md = &digest[..md_len];
    let tmp_tree = &digest[md_len..md_len + tree_bytes];
    let tmp_leaf = &digest[md_len + tree_bytes..md_len + tree_bytes + leaf_bytes];

    let mut idx_tree = 0u64;
    for &b in tmp_tree {
        idx_tree = (idx_tree << 8) | b as u64;
    }
    if tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }

    let mut idx_leaf = 0u32;
    for &b in tmp_leaf {
        idx_leaf = (idx_leaf << 8) | b as u32;
    }
    idx_leaf &= (1u32 << p.hp) - 1;

    (md, idx_tree, idx_leaf)
}
