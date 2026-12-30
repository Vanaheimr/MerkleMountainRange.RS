use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};

use crate::error::{MmrError, Result};

/// Maximum permitted ASN.1 DER nesting depth.
pub const MAX_ASN1_DEPTH: usize = 64;

/// Maximum permitted file size for untrusted snapshot/ERS/PEM file reads (64 MiB).
pub const MAX_UNTRUSTED_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0c;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

#[derive(Debug, Clone)]
pub struct DerNode<'a> {
    pub tag: u8,
    pub tag_class: u8,
    pub constructed: bool,
    pub tag_number: u32,
    pub raw: &'a [u8],
    pub content: &'a [u8],
    depth: usize,
}

impl<'a> DerNode<'a> {
    pub fn children(&self) -> Result<Vec<DerNode<'a>>> {
        parse_der_children_depth(self.content, self.depth + 1)
    }

    pub fn depth(&self) -> usize {
        self.depth
    }
}

pub fn parse_der_at(bytes: &[u8], offset: usize) -> Result<(DerNode<'_>, usize)> {
    parse_der_at_depth(bytes, offset, 0)
}

pub fn parse_der_at_depth(
    bytes: &[u8],
    mut offset: usize,
    depth: usize,
) -> Result<(DerNode<'_>, usize)> {
    if depth >= MAX_ASN1_DEPTH {
        return Err(MmrError::InvalidData(format!(
            "ASN.1 DER nesting depth exceeds maximum of {MAX_ASN1_DEPTH}."
        )));
    }
    if offset >= bytes.len() {
        return Err(MmrError::InvalidData("ASN.1 DER truncated at tag.".into()));
    }
    let start = offset;
    let first_tag = bytes[offset];
    offset += 1;
    let tag_class = (first_tag >> 6) & 0x03;
    let constructed = (first_tag & 0x20) != 0;
    let mut tag_number = (first_tag & 0x1f) as u32;

    if tag_number == 0x1f {
        tag_number = 0;
        let mut count = 0;
        loop {
            if offset >= bytes.len() {
                return Err(MmrError::InvalidData(
                    "ASN.1 DER truncated in high tag.".into(),
                ));
            }
            let b = bytes[offset];
            offset += 1;
            if count == 0 && b == 0x80 {
                return Err(MmrError::InvalidData(
                    "ASN.1 DER non-minimal high tag number.".into(),
                ));
            }
            tag_number = (tag_number << 7) | (b & 0x7f) as u32;
            count += 1;
            if count > 4 {
                return Err(MmrError::InvalidData(
                    "ASN.1 DER tag number too large.".into(),
                ));
            }
            if (b & 0x80) == 0 {
                break;
            }
        }
    }

    if offset >= bytes.len() {
        return Err(MmrError::InvalidData(
            "ASN.1 DER truncated at length.".into(),
        ));
    }
    let len_byte = bytes[offset];
    offset += 1;
    let length: usize = if (len_byte & 0x80) == 0 {
        len_byte as usize
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 {
            return Err(MmrError::InvalidData(
                "ASN.1 indefinite length not allowed in DER.".into(),
            ));
        }
        if num_octets > 4
            || offset
                .checked_add(num_octets)
                .is_none_or(|e| e > bytes.len())
        {
            return Err(MmrError::InvalidData(
                "ASN.1 DER invalid or truncated length.".into(),
            ));
        }
        let mut l = 0usize;
        for _ in 0..num_octets {
            l = (l << 8) | bytes[offset] as usize;
            offset += 1;
        }
        l
    };

    let Some(end) = offset.checked_add(length) else {
        return Err(MmrError::InvalidData(
            "ASN.1 DER content length overflow.".into(),
        ));
    };
    if end > bytes.len() {
        return Err(MmrError::InvalidData(
            "ASN.1 DER content exceeds buffer length.".into(),
        ));
    }

    Ok((
        DerNode {
            tag: first_tag,
            tag_class,
            constructed,
            tag_number,
            raw: &bytes[start..end],
            content: &bytes[offset..end],
            depth,
        },
        end,
    ))
}

pub fn parse_der(bytes: &[u8]) -> Result<DerNode<'_>> {
    parse_der_with_depth(bytes, 0)
}

pub fn parse_der_with_depth(bytes: &[u8], depth: usize) -> Result<DerNode<'_>> {
    let (node, next) = parse_der_at_depth(bytes, 0, depth)?;
    if next != bytes.len() {
        return Err(MmrError::InvalidData(format!(
            "ASN.1 DER unexpected trailing bytes ({} bytes).",
            bytes.len() - next
        )));
    }
    Ok(node)
}

pub fn parse_der_children(bytes: &[u8]) -> Result<Vec<DerNode<'_>>> {
    parse_der_children_depth(bytes, 0)
}

pub fn parse_der_children_depth(bytes: &[u8], depth: usize) -> Result<Vec<DerNode<'_>>> {
    if depth >= MAX_ASN1_DEPTH {
        return Err(MmrError::InvalidData(format!(
            "ASN.1 DER nesting depth exceeds maximum of {MAX_ASN1_DEPTH}."
        )));
    }
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let (node, next) = parse_der_at_depth(bytes, offset, depth)?;
        out.push(node);
        offset = next;
    }
    Ok(out)
}

/// Validates that an untrusted DER tree does not exceed `MAX_ASN1_DEPTH`.
pub fn validate_der_depth(bytes: &[u8]) -> Result<()> {
    fn walk(node: &DerNode<'_>) -> Result<()> {
        if node.constructed {
            for child in node.children()? {
                walk(&child)?;
            }
        }
        Ok(())
    }
    let root = parse_der(bytes)?;
    walk(&root)
}

// ---------------- Encoding ----------------

pub fn encode_der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut x = len;
    while x > 0 {
        bytes.push((x & 0xff) as u8);
        x >>= 8;
    }
    bytes.reverse();
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
    out
}

pub fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = encode_der_length(content.len());
    let mut out = Vec::with_capacity(1 + len.len() + content.len());
    out.push(tag);
    out.extend_from_slice(&len);
    out.extend_from_slice(content);
    out
}

pub fn der_sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = elements.iter().map(|e| e.len()).sum();
    let mut content = Vec::with_capacity(total);
    for e in elements {
        content.extend_from_slice(e);
    }
    der_wrap(TAG_SEQUENCE, &content)
}

pub fn der_set(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = elements.to_vec();
    sorted.sort();
    let total: usize = sorted.iter().map(|e| e.len()).sum();
    let mut content = Vec::with_capacity(total);
    for e in &sorted {
        content.extend_from_slice(e);
    }
    der_wrap(TAG_SET, &content)
}

pub fn der_context_tag(tag_number: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    let tag = 0x80 | if constructed { 0x20 } else { 0x00 } | (tag_number & 0x1f);
    der_wrap(tag, content)
}

pub fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_wrap(TAG_OCTET_STRING, data)
}

pub fn der_bit_string(data: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + data.len());
    content.push(0x00);
    content.extend_from_slice(data);
    der_wrap(TAG_BIT_STRING, &content)
}

pub fn der_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

pub fn der_boolean(v: bool) -> Vec<u8> {
    vec![TAG_BOOLEAN, 0x01, if v { 0xff } else { 0x00 }]
}

pub fn der_integer_u64(mut v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![TAG_INTEGER, 0x01, 0x00];
    }
    let mut bytes = Vec::new();
    while v > 0 {
        bytes.push((v & 0xff) as u8);
        v >>= 8;
    }
    bytes.reverse();
    if (bytes[0] & 0x80) != 0 {
        bytes.insert(0, 0x00);
    }
    der_wrap(TAG_INTEGER, &bytes)
}

pub fn der_integer_unsigned_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let slice = &bytes[start..];
    if slice.is_empty() {
        return vec![TAG_INTEGER, 0x01, 0x00];
    }
    if (slice[0] & 0x80) != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        return der_wrap(TAG_INTEGER, &padded);
    }
    der_wrap(TAG_INTEGER, slice)
}

fn push_base128(out: &mut Vec<u8>, mut value: u128) {
    if value == 0 {
        out.push(0);
        return;
    }
    let mut enc = Vec::new();
    while value > 0 {
        enc.push((value & 0x7f) as u8);
        value >>= 7;
    }
    enc.reverse();
    for &b in &enc[..enc.len() - 1] {
        out.push(b | 0x80);
    }
    if let Some(&last) = enc.last() {
        out.push(last);
    }
}

pub fn der_oid(oid: &str) -> Result<Vec<u8>> {
    let parts: std::result::Result<Vec<u128>, _> =
        oid.split('.').map(|s| s.parse::<u128>()).collect();
    let parts = parts.map_err(|_| MmrError::InvalidData(format!("Invalid OID '{oid}'.")))?;
    if parts.len() < 2 {
        return Err(MmrError::InvalidData(format!("OID '{oid}' too short.")));
    }
    let arc0 = parts[0];
    let arc1 = parts[1];
    if arc0 > 2 || (arc0 < 2 && arc1 >= 40) {
        return Err(MmrError::InvalidData(format!(
            "Invalid leading OID arcs in '{oid}'."
        )));
    }
    let first_subid = arc0
        .checked_mul(40)
        .and_then(|v| v.checked_add(arc1))
        .ok_or_else(|| MmrError::InvalidData(format!("OID '{oid}' arc overflow.")))?;

    let mut out = Vec::new();
    push_base128(&mut out, first_subid);
    for &arc in &parts[2..] {
        push_base128(&mut out, arc);
    }
    Ok(der_wrap(TAG_OID, &out))
}

pub fn decode_oid(content: &[u8]) -> Result<String> {
    if content.is_empty() {
        return Err(MmrError::InvalidData("Empty OID.".into()));
    }
    let mut subids: Vec<u128> = Vec::new();
    let mut v = 0u128;
    let mut in_arc = false;

    for &b in content {
        if !in_arc && b == 0x80 {
            return Err(MmrError::InvalidData(
                "Non-minimal OID subidentifier encoding.".into(),
            ));
        }
        if v > (u128::MAX >> 7) {
            return Err(MmrError::InvalidData("OID subidentifier overflow.".into()));
        }
        v = (v << 7) | (b & 0x7f) as u128;
        in_arc = true;
        if (b & 0x80) == 0 {
            subids.push(v);
            v = 0;
            in_arc = false;
        }
    }
    if in_arc || subids.is_empty() {
        return Err(MmrError::InvalidData("Truncated OID.".into()));
    }

    let first = subids[0];
    let (arc0, arc1) = if first < 40 {
        (0u128, first)
    } else if first < 80 {
        (1u128, first - 40)
    } else {
        (2u128, first - 80)
    };

    let mut arcs = Vec::with_capacity(subids.len() + 1);
    arcs.push(arc0.to_string());
    arcs.push(arc1.to_string());
    for &sub in &subids[1..] {
        arcs.push(sub.to_string());
    }
    Ok(arcs.join("."))
}

pub fn decode_integer_i64(content: &[u8]) -> Result<i64> {
    if content.is_empty() || content.len() > 8 {
        return Err(MmrError::InvalidData("Invalid INTEGER length.".into()));
    }
    let mut v = if (content[0] & 0x80) != 0 {
        -1i64
    } else {
        0i64
    };
    for &b in content {
        v = (v << 8) | b as i64;
    }
    Ok(v)
}

pub fn decode_generalized_time(content: &[u8]) -> Result<DateTime<Utc>> {
    let s = std::str::from_utf8(content)
        .map_err(|_| MmrError::InvalidData("Non-ASCII GeneralizedTime.".into()))?;
    if !s.is_ascii() || !s.ends_with('Z') || s.len() < 15 {
        return Err(MmrError::InvalidData(format!(
            "Invalid GeneralizedTime '{s}'."
        )));
    }
    let core = &s[..s.len() - 1];
    let (main, frac_ms) = if let Some((m, f)) = core.split_once('.') {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MmrError::InvalidData(format!(
                "Invalid GeneralizedTime '{s}'."
            )));
        }
        let mut padded = f.to_string();
        while padded.len() < 3 {
            padded.push('0');
        }
        let ms: u32 = padded[..3]
            .parse()
            .map_err(|_| MmrError::InvalidData(format!("Invalid GeneralizedTime '{s}'.")))?;
        (m, ms)
    } else {
        (core, 0)
    };
    if main.len() != 14 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MmrError::InvalidData(format!(
            "Invalid GeneralizedTime '{s}'."
        )));
    }
    let year: i32 = main[0..4]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;
    let month: u32 = main[4..6]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;
    let day: u32 = main[6..8]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;
    let hour: u32 = main[8..10]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;
    let min: u32 = main[10..12]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;
    let sec: u32 = main[12..14]
        .parse()
        .map_err(|_| MmrError::InvalidData(s.into()))?;

    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| MmrError::InvalidData(format!("Invalid date in GeneralizedTime '{s}'.")))?;
    let time = NaiveTime::from_hms_milli_opt(hour, min, sec, frac_ms)
        .ok_or_else(|| MmrError::InvalidData(format!("Invalid time in GeneralizedTime '{s}'.")))?;
    Ok(DateTime::from_naive_utc_and_offset(
        NaiveDateTime::new(date, time),
        Utc,
    ))
}

pub fn der_algorithm_identifier(oid: &str, include_null: bool) -> Result<Vec<u8>> {
    let mut fields = vec![der_oid(oid)?];
    if include_null {
        fields.push(der_null());
    }
    Ok(der_sequence(&fields))
}

pub fn parse_pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut blocks = Vec::new();
    let mut current_type: Option<String> = None;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            current_type = Some(label.trim().to_string());
            b64.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ")
            && let Some(label) = rest.strip_suffix("-----")
            && current_type.as_deref() == Some(label.trim())
        {
            let der = B64
                .decode(&b64)
                .map_err(|e| MmrError::InvalidData(format!("Bad PEM base64: {e}")))?;
            blocks.push((current_type.take().unwrap(), der));
            b64.clear();
            continue;
        }
        if current_type.is_some() {
            b64.push_str(trimmed);
        }
    }
    Ok(blocks)
}

pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Reads a file into memory while enforcing a maximum byte cap.
pub fn read_file_bounded<P: AsRef<std::path::Path>>(path: P, max_bytes: u64) -> Result<Vec<u8>> {
    let p = path.as_ref();
    let meta = std::fs::metadata(p)?;
    if meta.len() > max_bytes {
        return Err(MmrError::InvalidData(format!(
            "File '{}' size {} exceeds maximum allowed {} bytes.",
            p.display(),
            meta.len(),
            max_bytes
        )));
    }
    Ok(std::fs::read(p)?)
}
