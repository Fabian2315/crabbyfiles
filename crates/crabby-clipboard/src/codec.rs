//! Extra text codecs beyond the transform module's
//! base64/hex/URL set: RFC 4648 base32 (and base32hex),
//! Bitcoin-alphabet base58, Ascii85, quoted-printable
//! (RFC 2045), RFC 3492 punycode labels, and a fuller HTML
//! entity codec (named subset + numeric references).
//!
//! Every decoder is strict: unknown alphabet characters,
//! bad padding, overflow and non-canonical forms are
//! errors, never silently skipped, and input/output sizes
//! are capped by named constants so hostile clipboard
//! payloads cannot force unbounded allocation. Encoders
//! refuse inputs whose output would exceed the cap.
//! These are pure functions over caller text; the
//! sensitive-entry refusal lives at the entry/agent layer
//! (see `crate::transform::apply`), and callers must not
//! use a codec to launder a sensitive entry into a form
//! that evades detection — decoded output that looks
//! sensitive is reported by `decode_looks_sensitive`.

use crate::model::looks_sensitive;

/// Cap on codec input bytes (either direction).
pub const MAX_CODEC_INPUT_BYTES: usize = 1_048_576;
/// Cap on codec output bytes.
pub const MAX_CODEC_OUTPUT_BYTES: usize = 2_097_152;
/// Cap on a punycode label (DNS label limit).
pub const MAX_PUNYCODE_LABEL_BYTES: usize = 63;
/// Work cap for base58, whose big-number conversion is
/// quadratic: at the generic 1 MiB codec cap a single
/// encode/decode would run for minutes-to-hours. 8 KiB
/// keeps one call to tens of millions of inner steps.
pub const MAX_BASE58_BYTES: usize = 8_192;

fn check_base58_len(len: usize) -> Result<(), String> {
    if len > MAX_BASE58_BYTES {
        return Err(format!(
            "base58 input too large: {len} bytes (work cap {MAX_BASE58_BYTES})"
        ));
    }
    Ok(())
}

fn check_input(input: &[u8]) -> Result<(), String> {
    if input.len() > MAX_CODEC_INPUT_BYTES {
        return Err(format!(
            "codec input too large: {} bytes (cap {MAX_CODEC_INPUT_BYTES})",
            input.len()
        ));
    }
    Ok(())
}

fn check_output(len: usize) -> Result<(), String> {
    if len > MAX_CODEC_OUTPUT_BYTES {
        return Err(format!(
            "codec output too large: {len} bytes (cap {MAX_CODEC_OUTPUT_BYTES})"
        ));
    }
    Ok(())
}

/// True when decoded bytes are UTF-8 text that the model
/// would classify sensitive. Hosts decoding an entry must
/// refuse to surface/store such output as a fresh
/// non-sensitive entry. Non-UTF-8 output fails closed
/// (reads sensitive): one invalid byte must not launder
/// an otherwise plainly sensitive decoded secret, and
/// binary payloads are not text to surface anyway.
pub fn decode_looks_sensitive(decoded: &[u8]) -> bool {
    match std::str::from_utf8(decoded) {
        Ok(text) => looks_sensitive(text),
        Err(_) => true,
    }
}

// ---------------------------------------------------------------- base32

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

fn base32_encode_with(data: &[u8], alphabet: &[u8; 32]) -> Result<String, String> {
    check_input(data)?;
    check_output(data.len().div_ceil(5) * 8)?;
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..8 {
            if i < chars {
                let idx = ((n >> (35 - 5 * i)) & 31) as usize;
                out.push(alphabet[idx] as char);
            } else {
                out.push('=');
            }
        }
    }
    Ok(out)
}

fn base32_decode_with(text: &str, alphabet: &[u8; 32]) -> Result<Vec<u8>, String> {
    check_input(text.as_bytes())?;
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 8 != 0 {
        return Err("base32 length must be a multiple of 8".into());
    }
    check_output(bytes.len() / 8 * 5)?;
    let mut out = Vec::with_capacity(bytes.len() / 8 * 5);
    let last = bytes.len() / 8 - 1;
    for (ci, chunk) in bytes.chunks(8).enumerate() {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 0 && ci != last {
            return Err("base32 padding only allowed in final group".into());
        }
        let data_chars = 8 - pad;
        if !matches!(data_chars, 2 | 4 | 5 | 7 | 8) {
            return Err(format!("invalid base32 padding count {pad}"));
        }
        if chunk[data_chars..].iter().any(|&b| b != b'=') {
            return Err("base32 padding must be trailing".into());
        }
        let mut n: u64 = 0;
        for &b in &chunk[..data_chars] {
            let v = alphabet
                .iter()
                .position(|&a| a == b)
                .ok_or_else(|| format!("invalid base32 character {:?}", b as char))?;
            n = (n << 5) | v as u64;
        }
        // Reject non-zero discarded bits (non-canonical).
        let total_bits = data_chars * 5;
        let out_bytes = total_bits / 8;
        let discard = total_bits % 8;
        if discard > 0 && n & ((1u64 << discard) - 1) != 0 {
            return Err("non-canonical base32: discarded bits must be zero".into());
        }
        let shifted = n >> discard;
        for i in (0..out_bytes).rev() {
            out.push((shifted >> (8 * i)) as u8);
        }
    }
    Ok(out)
}

/// RFC 4648 base32 with padding, uppercase.
pub fn base32_encode(data: &[u8]) -> Result<String, String> {
    base32_encode_with(data, B32)
}
/// Strict RFC 4648 base32 decode (uppercase only).
pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
    base32_decode_with(text, B32)
}
/// RFC 4648 base32hex with padding.
pub fn base32hex_encode(data: &[u8]) -> Result<String, String> {
    base32_encode_with(data, B32HEX)
}
/// Strict base32hex decode.
pub fn base32hex_decode(text: &str) -> Result<Vec<u8>, String> {
    base32_decode_with(text, B32HEX)
}

// ---------------------------------------------------------------- base58

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bitcoin-alphabet base58; leading zero bytes become '1's.
pub fn base58_encode(data: &[u8]) -> Result<String, String> {
    check_input(data)?;
    check_base58_len(data.len())?;
    if data.is_empty() {
        return Ok(String::new());
    }
    check_output(data.len() * 138 / 100 + 2)?;
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Big-number base conversion, bounded by input cap.
    let mut digits: Vec<u8> = vec![0];
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    if !(digits.len() == 1 && digits[0] == 0 && zeros == data.len()) {
        for &d in digits.iter().rev() {
            out.push(B58[d as usize] as char);
        }
    }
    Ok(out)
}

/// Strict base58 decode; '0', 'O', 'I', 'l' are invalid.
pub fn base58_decode(text: &str) -> Result<Vec<u8>, String> {
    check_input(text.as_bytes())?;
    check_base58_len(text.len())?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    check_output(text.len())?;
    let zeros = text.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = vec![0];
    for ch in text.bytes() {
        let v = B58
            .iter()
            .position(|&a| a == ch)
            .ok_or_else(|| format!("invalid base58 character {:?}", ch as char))?
            as u32;
        let mut carry = v;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    if !(bytes.len() == 1 && bytes[0] == 0) {
        out.extend(bytes.iter().rev());
    }
    check_output(out.len())?;
    Ok(out)
}

// ---------------------------------------------------------------- ascii85

/// Ascii85 (btoa variant, no `<~ ~>` framing); a full
/// zero group encodes as `z`.
pub fn ascii85_encode(data: &[u8]) -> Result<String, String> {
    check_input(data)?;
    check_output(data.len().div_ceil(4) * 5)?;
    let mut out = String::new();
    for chunk in data.chunks(4) {
        if chunk.len() == 4 && chunk.iter().all(|&b| b == 0) {
            out.push('z');
            continue;
        }
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut n = u32::from_be_bytes(buf);
        let mut chars = [0u8; 5];
        for i in (0..5).rev() {
            chars[i] = (n % 85) as u8 + 33;
            n /= 85;
        }
        out.push_str(std::str::from_utf8(&chars[..chunk.len() + 1]).unwrap_or(""));
    }
    Ok(out)
}

/// Strict Ascii85 decode: whitespace is rejected (clipboard
/// payloads that need it can be trimmed by the caller),
/// groups must not overflow u32, `z` only as a full group.
pub fn ascii85_decode(text: &str) -> Result<Vec<u8>, String> {
    check_input(text.as_bytes())?;
    check_output(text.len())?;
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'z' {
            // `z` expands 1 byte to 4, so it must hit the
            // same output cap as a normal group.
            check_output(out.len() + 4)?;
            out.extend_from_slice(&[0, 0, 0, 0]);
            i += 1;
            continue;
        }
        let remaining = bytes.len() - i;
        let group = remaining.min(5);
        if group == 1 {
            return Err("ascii85 final group of 1 character is invalid".into());
        }
        let mut n: u64 = 0;
        for &b in &bytes[i..i + group] {
            if !(33..=117).contains(&b) {
                return Err(format!("invalid ascii85 character {:?}", b as char));
            }
            n = n * 85 + (b - 33) as u64;
        }
        // Pad a short final group with 'u' (84) per spec.
        for _ in group..5 {
            n = n * 85 + 84;
        }
        if n > u32::MAX as u64 {
            return Err("ascii85 group overflows 32 bits".into());
        }
        if group == 5 && n == 0 {
            // A full zero group encodes as `z`; `!!!!!`
            // is a second spelling of the same payload.
            return Err("non-canonical ascii85 zero group (use z)".into());
        }
        let full = (n as u32).to_be_bytes();
        if group < 5 {
            // A short final group is canonical only when
            // re-encoding its bytes reproduces it exactly:
            // `!!` is one zero byte, `!#` merely decodes
            // to one under 'u'-padding and is refused.
            let canonical = ascii85_encode(&full[..group - 1])?;
            if canonical.as_bytes() != &bytes[i..i + group] {
                return Err("non-canonical ascii85 final group".into());
            }
        }
        out.extend_from_slice(&full[..group - 1]);
        i += group;
        check_output(out.len())?;
    }
    Ok(out)
}

// ------------------------------------------------------- quoted-printable

/// One piece of quoted-printable output, in emit order.
enum QpPiece {
    /// Hard line break (`\r\n`).
    LineBreak,
    /// Soft line break (`=\r\n`) before a token that
    /// would pass column 75.
    SoftBreak,
    /// A byte emitted as itself.
    Literal(u8),
    /// A byte emitted as `=XX`.
    Escape(u8),
}

impl QpPiece {
    fn len(&self) -> usize {
        match self {
            QpPiece::LineBreak => 2,
            QpPiece::SoftBreak | QpPiece::Escape(_) => 3,
            QpPiece::Literal(_) => 1,
        }
    }
}

/// Walk `data` in quoted-printable order, handing every
/// output piece to `emit`. Shared by the sizing pass and
/// the encoding pass so both see identical output.
fn qp_walk(data: &[u8], mut emit: impl FnMut(QpPiece)) {
    fn token(emit: &mut impl FnMut(QpPiece), col: &mut usize, piece: QpPiece) {
        if *col + piece.len() > 75 {
            emit(QpPiece::SoftBreak);
            *col = 0;
        }
        *col += piece.len();
        emit(piece);
    }
    let mut col = 0usize;
    for (i, &b) in data.iter().enumerate() {
        let next = data.get(i + 1);
        let trailing_ws =
            (b == b' ' || b == b'\t') && matches!(next, None | Some(b'\r') | Some(b'\n'));
        if b == b'\n' && (i == 0 || data[i - 1] != b'\r') {
            emit(QpPiece::LineBreak);
            col = 0;
        } else if b == b'\r' && next == Some(&b'\n') {
            emit(QpPiece::LineBreak);
            col = 0;
        } else if b == b'\n' {
            // Already emitted as part of CRLF above.
            continue;
        } else if (33..=60).contains(&b)
            || (62..=126).contains(&b)
            || ((b == b' ' || b == b'\t') && !trailing_ws)
        {
            token(&mut emit, &mut col, QpPiece::Literal(b));
        } else {
            token(&mut emit, &mut col, QpPiece::Escape(b));
        }
    }
}

/// RFC 2045 quoted-printable encode with soft line breaks
/// at 75 columns; trailing spaces/tabs are encoded. The
/// exact output length is computed first, so input is
/// refused only when the real encoding would exceed
/// `MAX_CODEC_OUTPUT_BYTES`.
pub fn quoted_printable_encode(data: &[u8]) -> Result<String, String> {
    check_input(data)?;
    let mut len = 0usize;
    qp_walk(data, |piece| len += piece.len());
    check_output(len)?;
    let mut out = String::with_capacity(len);
    qp_walk(data, |piece| match piece {
        QpPiece::LineBreak => out.push_str("\r\n"),
        QpPiece::SoftBreak => out.push_str("=\r\n"),
        QpPiece::Literal(b) => out.push(b as char),
        QpPiece::Escape(b) => out.push_str(&format!("={b:02X}")),
    });
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

/// Strict quoted-printable decode: `=XX` hex, soft breaks
/// `=\r\n` / `=\n`; a bare `=` or bad hex is an error.
/// Literal bytes must be RFC 2045 printable ASCII (plus
/// space/tab and line breaks): raw non-ASCII (`é`) or
/// control bytes (ESC) are what `=XX` exists to encode,
/// and accepting them raw would let two spellings of the
/// same payload through a strict decoder.
pub fn quoted_printable_decode(text: &str) -> Result<Vec<u8>, String> {
    check_input(text.as_bytes())?;
    check_output(text.len())?;
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'=' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                } else {
                    let hex = bytes
                        .get(i + 1..i + 3)
                        .ok_or("truncated quoted-printable escape")?;
                    let s = std::str::from_utf8(hex).map_err(|_| "bad quoted-printable escape")?;
                    // The encoder emits uppercase hex; a
                    // lowercase escape is a second spelling.
                    if !s
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                    {
                        return Err(format!("invalid quoted-printable escape ={s}"));
                    }
                    let v = u8::from_str_radix(s, 16)
                        .map_err(|_| format!("invalid quoted-printable escape ={s}"))?;
                    out.push(v);
                    i += 3;
                }
            }
            b'\r' => {
                // Only as part of a CRLF line break.
                if bytes.get(i + 1) != Some(&b'\n') {
                    return Err("bare CR in quoted-printable input".into());
                }
                out.extend_from_slice(b"\r\n");
                i += 2;
            }
            b @ (b' ' | b'\t') => {
                // Trailing whitespace must be =XX-encoded:
                // transports strip it, so a raw spelling
                // cannot round-trip.
                if matches!(bytes.get(i + 1), None | Some(b'\r') | Some(b'\n')) {
                    return Err("trailing whitespace in quoted-printable must be encoded".into());
                }
                out.push(b);
                i += 1;
            }
            b if (33..=60).contains(&b) || (62..=126).contains(&b) || b == b'\n' => {
                out.push(b);
                i += 1;
            }
            b => {
                return Err(format!(
                    "raw byte 0x{b:02X} is not valid quoted-printable; it must be =XX-encoded"
                ));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- punycode

const PC_BASE: u32 = 36;
const PC_TMIN: u32 = 1;
const PC_TMAX: u32 = 26;
const PC_SKEW: u32 = 38;
const PC_DAMP: u32 = 700;
const PC_INITIAL_BIAS: u32 = 72;
const PC_INITIAL_N: u32 = 128;

fn pc_adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
    delta = if first { delta / PC_DAMP } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((PC_BASE - PC_TMIN) * PC_TMAX) / 2 {
        delta /= PC_BASE - PC_TMIN;
        k += PC_BASE;
    }
    k + ((PC_BASE - PC_TMIN + 1) * delta) / (delta + PC_SKEW)
}

fn pc_digit(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

fn pc_value(b: u8) -> Option<u32> {
    match b {
        b'a'..=b'z' => Some((b - b'a') as u32),
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'0'..=b'9' => Some((b - b'0') as u32 + 26),
        _ => None,
    }
}

/// RFC 3492 punycode-encode one label (without `xn--`).
/// As the RFC specifies, the basic (ASCII) code points are
/// followed by a `-` delimiter whenever there are any, so a
/// pure-ASCII label encodes to itself plus a trailing `-`
/// and `punycode_decode` returns it unchanged. IDNA callers
/// do not use this path for ASCII labels (see
/// `idna_label_encode`).
pub fn punycode_encode(label: &str) -> Result<String, String> {
    check_input(label.as_bytes())?;
    if label.is_empty() {
        return Err("punycode label must not be empty".into());
    }
    if label.chars().any(|c| c.is_control()) {
        return Err("punycode label contains control characters".into());
    }
    let chars: Vec<char> = label.chars().collect();
    let mut out: String = chars.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.len();
    if basic > 0 {
        out.push('-');
    }
    if basic == chars.len() {
        if out.len() > MAX_PUNYCODE_LABEL_BYTES {
            return Err("punycode label exceeds 63 bytes".into());
        }
        return Ok(out);
    }
    let mut n = PC_INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = PC_INITIAL_BIAS;
    let mut handled = basic;
    while handled < chars.len() {
        let m = chars
            .iter()
            .map(|&c| c as u32)
            .filter(|&c| c >= n)
            .min()
            .ok_or("punycode overflow")?;
        delta = delta
            .checked_add(
                (m - n)
                    .checked_mul(handled as u32 + 1)
                    .ok_or("punycode overflow")?,
            )
            .ok_or("punycode overflow")?;
        n = m;
        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta.checked_add(1).ok_or("punycode overflow")?;
            } else if cp == n {
                let mut q = delta;
                let mut k = PC_BASE;
                loop {
                    let t = if k <= bias {
                        PC_TMIN
                    } else if k >= bias + PC_TMAX {
                        PC_TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(pc_digit(t + (q - t) % (PC_BASE - t)));
                    if out.len() > MAX_PUNYCODE_LABEL_BYTES {
                        return Err("punycode label exceeds 63 bytes".into());
                    }
                    q = (q - t) / (PC_BASE - t);
                    k += PC_BASE;
                }
                out.push(pc_digit(q));
                if out.len() > MAX_PUNYCODE_LABEL_BYTES {
                    return Err("punycode label exceeds 63 bytes".into());
                }
                bias = pc_adapt(delta, handled as u32 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1).ok_or("punycode overflow")?;
        n = n.checked_add(1).ok_or("punycode overflow")?;
    }
    Ok(out)
}

/// Strict RFC 3492 punycode decode of one label (without
/// `xn--`). Overflow, invalid digits and non-scalar
/// results are errors.
pub fn punycode_decode(label: &str) -> Result<String, String> {
    check_input(label.as_bytes())?;
    if label.is_empty() || label.len() > MAX_PUNYCODE_LABEL_BYTES {
        return Err("punycode label length out of range".into());
    }
    if !label.is_ascii() {
        return Err("punycode label must be ASCII".into());
    }
    let (basic, rest) = match label.rfind('-') {
        Some(pos) => (&label[..pos], &label[pos + 1..]),
        None => ("", label),
    };
    // The delimiter follows a non-empty basic string;
    // `-9ca` (empty basic) is a non-canonical spelling,
    // not a label to reinterpret. An empty remainder
    // (`example-`) is the canonical all-ASCII form the
    // encoder emits (RFC 3492 delimiter after the basic
    // code points), so it decodes to the basic string.
    if label.contains('-') && basic.is_empty() {
        return Err("non-canonical punycode delimiter".into());
    }
    if basic.chars().any(|c| c.is_control()) {
        return Err("punycode label contains control characters".into());
    }
    let mut out: Vec<char> = basic.chars().collect();
    let mut n = PC_INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = PC_INITIAL_BIAS;
    let bytes = rest.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = PC_BASE;
        loop {
            if idx >= bytes.len() {
                return Err("truncated punycode".into());
            }
            let digit = pc_value(bytes[idx]).ok_or("invalid punycode digit")?;
            idx += 1;
            i = i
                .checked_add(digit.checked_mul(w).ok_or("punycode overflow")?)
                .ok_or("punycode overflow")?;
            let t = if k <= bias {
                PC_TMIN
            } else if k >= bias + PC_TMAX {
                PC_TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(PC_BASE - t).ok_or("punycode overflow")?;
            k += PC_BASE;
            if k > PC_BASE * 64 {
                return Err("punycode overflow".into());
            }
        }
        let out_len = out.len() as u32 + 1;
        bias = pc_adapt(i.wrapping_sub(old_i), out_len, old_i == 0);
        n = n.checked_add(i / out_len).ok_or("punycode overflow")?;
        i %= out_len;
        let c = char::from_u32(n).ok_or("punycode decodes to a non-scalar value")?;
        if c.is_control() {
            return Err("punycode decodes to a control character".into());
        }
        out.insert(i as usize, c);
        i += 1;
        if out.len() > MAX_PUNYCODE_LABEL_BYTES * 2 {
            return Err("punycode output too long".into());
        }
    }
    Ok(out.into_iter().collect())
}

fn validate_ldh_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > MAX_PUNYCODE_LABEL_BYTES {
        return Err("label length out of range".into());
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("label contains characters invalid in DNS".into());
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err("label must not start or end with a hyphen".into());
    }
    Ok(())
}

/// Encode one DNS label IDNA-style: ASCII labels pass
/// through lowercased, non-ASCII become `xn--<punycode>`.
/// LDH rules are enforced (letters/digits/hyphen, no
/// leading/trailing hyphen, 63-byte cap), an input already
/// carrying `xn--` must be a canonical A-label, and
/// non-ASCII labels must not contain controls, spaces or
/// label delimiters. This is still *not* full UTS-46
/// processing (no nameprep mapping tables / bidi rules);
/// it is a clipboard convenience that fails closed on the
/// shapes that spoof or break resolvers.
pub fn idna_label_encode(label: &str) -> Result<String, String> {
    if label.is_ascii() {
        validate_ldh_label(label)?;
        let lower = label.to_ascii_lowercase();
        if lower.starts_with("xn--") {
            // Already an A-label: only accept the canonical
            // form, so a fake `xn--` label cannot ride
            // through as if it were validated.
            let decoded = idna_label_decode(&lower)?;
            if idna_label_encode(&decoded)? != lower {
                return Err("xn-- label is not in canonical form".into());
            }
        }
        return Ok(lower);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err("label must not start or end with a hyphen".into());
    }
    // ASCII characters in a non-ASCII label must still
    // be LDH: otherwise the encoder emits an A-label
    // (`xn--a_b-…`) its own decoder refuses. Bidi/format
    // controls are spoofing shapes, not label text.
    if label.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{61c}' | '\u{feff}' | '\u{200b}' | '\u{2060}'
            )
            || (c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '-'))
    }) {
        return Err("label contains characters invalid in DNS".into());
    }
    let encoded = format!("xn--{}", punycode_encode(&label.to_lowercase())?);
    if encoded.len() > MAX_PUNYCODE_LABEL_BYTES {
        return Err("encoded label exceeds 63 bytes".into());
    }
    Ok(encoded)
}

/// Decode an `xn--` label; plain labels are validated as
/// LDH and pass through lowercased. A fake A-label (one
/// decoding to pure ASCII, or not re-encoding to itself)
/// is refused.
pub fn idna_label_decode(label: &str) -> Result<String, String> {
    let lower = label.to_ascii_lowercase();
    match lower.strip_prefix("xn--") {
        Some(rest) => {
            validate_ldh_label(&lower)?;
            let decoded = punycode_decode(rest)?;
            if decoded.is_ascii() {
                return Err("xn-- label decodes to plain ASCII".into());
            }
            if idna_label_encode(&decoded)? != lower {
                return Err("xn-- label is not in canonical form".into());
            }
            Ok(decoded)
        }
        None => {
            if !label.is_ascii() {
                return Err("non-ASCII label is not an A-label".into());
            }
            validate_ldh_label(label)?;
            Ok(lower)
        }
    }
}

// ------------------------------------------------------------ HTML entities

/// Named entities this codec knows (a practical subset:
/// markup, Latin-1 letters/symbols, common punctuation and
/// maths). Numeric references cover everything else.
/// Shared with the HTML sanitiser in `rich`, so both
/// decode the same named set.
pub(crate) const NAMED_ENTITIES: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("nbsp", '\u{00a0}'),
    ("copy", '©'),
    ("reg", '®'),
    ("trade", '™'),
    ("hellip", '…'),
    ("mdash", '—'),
    ("ndash", '–'),
    ("lsquo", '‘'),
    ("rsquo", '’'),
    ("ldquo", '“'),
    ("rdquo", '”'),
    ("laquo", '«'),
    ("raquo", '»'),
    ("deg", '°'),
    ("plusmn", '±'),
    ("times", '×'),
    ("divide", '÷'),
    ("frac12", '½'),
    ("frac14", '¼'),
    ("frac34", '¾'),
    ("euro", '€'),
    ("pound", '£'),
    ("yen", '¥'),
    ("cent", '¢'),
    ("sect", '§'),
    ("para", '¶'),
    ("middot", '·'),
    ("bull", '•'),
    ("dagger", '†'),
    ("Dagger", '‡'),
    ("permil", '‰'),
    ("prime", '′'),
    ("Prime", '″'),
    ("larr", '←'),
    ("uarr", '↑'),
    ("rarr", '→'),
    ("darr", '↓'),
    ("harr", '↔'),
    ("minus", '−'),
    ("lowast", '∗'),
    ("radic", '√'),
    ("infin", '∞'),
    ("ne", '≠'),
    ("le", '≤'),
    ("ge", '≥'),
    ("alpha", 'α'),
    ("beta", 'β'),
    ("gamma", 'γ'),
    ("delta", 'δ'),
    ("epsilon", 'ε'),
    ("lambda", 'λ'),
    ("mu", 'μ'),
    ("pi", 'π'),
    ("sigma", 'σ'),
    ("tau", 'τ'),
    ("phi", 'φ'),
    ("omega", 'ω'),
    ("Alpha", 'Α'),
    ("Beta", 'Β'),
    ("Gamma", 'Γ'),
    ("Delta", 'Δ'),
    ("Lambda", 'Λ'),
    ("Pi", 'Π'),
    ("Sigma", 'Σ'),
    ("Phi", 'Φ'),
    ("Omega", 'Ω'),
    ("agrave", 'à'),
    ("aacute", 'á'),
    ("acirc", 'â'),
    ("atilde", 'ã'),
    ("auml", 'ä'),
    ("aring", 'å'),
    ("aelig", 'æ'),
    ("ccedil", 'ç'),
    ("egrave", 'è'),
    ("eacute", 'é'),
    ("ecirc", 'ê'),
    ("euml", 'ë'),
    ("igrave", 'ì'),
    ("iacute", 'í'),
    ("icirc", 'î'),
    ("iuml", 'ï'),
    ("ntilde", 'ñ'),
    ("ograve", 'ò'),
    ("oacute", 'ó'),
    ("ocirc", 'ô'),
    ("otilde", 'õ'),
    ("ouml", 'ö'),
    ("oslash", 'ø'),
    ("ugrave", 'ù'),
    ("uacute", 'ú'),
    ("ucirc", 'û'),
    ("uuml", 'ü'),
    ("yacute", 'ý'),
    ("yuml", 'ÿ'),
    ("szlig", 'ß'),
    ("Agrave", 'À'),
    ("Aacute", 'Á'),
    ("Acirc", 'Â'),
    ("Atilde", 'Ã'),
    ("Auml", 'Ä'),
    ("Aring", 'Å'),
    ("AElig", 'Æ'),
    ("Ccedil", 'Ç'),
    ("Egrave", 'È'),
    ("Eacute", 'É'),
    ("Ecirc", 'Ê'),
    ("Euml", 'Ë'),
    ("Ntilde", 'Ñ'),
    ("Ouml", 'Ö'),
    ("Uuml", 'Ü'),
    ("check", '✓'),
    ("cross", '✗'),
    ("star", '★'),
    ("heart", '♥'),
    ("spades", '♠'),
    ("clubs", '♣'),
    ("diams", '♦'),
    ("hearts", '♥'),
    // Remaining Greek letters and symbol variants.
    ("zeta", 'ζ'),
    ("eta", 'η'),
    ("theta", 'θ'),
    ("iota", 'ι'),
    ("kappa", 'κ'),
    ("nu", 'ν'),
    ("xi", 'ξ'),
    ("omicron", 'ο'),
    ("rho", 'ρ'),
    ("sigmaf", 'ς'),
    ("upsilon", 'υ'),
    ("chi", 'χ'),
    ("psi", 'ψ'),
    ("thetasym", 'ϑ'),
    ("upsih", 'ϒ'),
    ("piv", 'ϖ'),
    ("Epsilon", 'Ε'),
    ("Zeta", 'Ζ'),
    ("Eta", 'Η'),
    ("Theta", 'Θ'),
    ("Iota", 'Ι'),
    ("Kappa", 'Κ'),
    ("Mu", 'Μ'),
    ("Nu", 'Ν'),
    ("Xi", 'Ξ'),
    ("Omicron", 'Ο'),
    ("Rho", 'Ρ'),
    ("Tau", 'Τ'),
    ("Upsilon", 'Υ'),
    ("Chi", 'Χ'),
    ("Psi", 'Ψ'),
    // Maths and technical symbols.
    ("forall", '∀'),
    ("exist", '∃'),
    ("empty", '∅'),
    ("nabla", '∇'),
    ("isin", '∈'),
    ("notin", '∉'),
    ("ni", '∋'),
    ("prod", '∏'),
    ("sum", '∑'),
    ("micro", 'µ'),
    ("part", '∂'),
    ("int", '∫'),
    ("asymp", '≈'),
    ("equiv", '≡'),
    ("oplus", '⊕'),
    ("otimes", '⊗'),
    ("perp", '⊥'),
    ("sdot", '⋅'),
    ("lang", '〈'),
    ("rang", '〉'),
    ("loz", '◊'),
    ("crarr", '↵'),
    ("lArr", '⇐'),
    ("uArr", '⇑'),
    ("rArr", '⇒'),
    ("dArr", '⇓'),
    ("hArr", '⇔'),
    // Punctuation, currency and Latin-1 remainder.
    ("iexcl", '¡'),
    ("iquest", '¿'),
    ("curren", '¤'),
    ("brvbar", '¦'),
    ("uml", '¨'),
    ("ordf", 'ª'),
    ("ordm", 'º'),
    ("shy", '\u{00ad}'),
    ("macr", '¯'),
    ("acute", '´'),
    ("cedil", '¸'),
    ("sup1", '¹'),
    ("sup2", '²'),
    ("sup3", '³'),
    ("fnof", 'ƒ'),
    ("OElig", 'Œ'),
    ("oelig", 'œ'),
    ("Scaron", 'Š'),
    ("scaron", 'š'),
    ("Yuml", 'Ÿ'),
    ("circ", 'ˆ'),
    ("tilde", '˜'),
    ("ensp", '\u{2002}'),
    ("emsp", '\u{2003}'),
    ("thinsp", '\u{2009}'),
    ("zwnj", '\u{200c}'),
    ("zwj", '\u{200d}'),
    ("lrm", '\u{200e}'),
    ("rlm", '\u{200f}'),
    ("sbquo", '‚'),
    ("bdquo", '„'),
    ("oline", '‾'),
    ("frasl", '⁄'),
    ("weierp", '℘'),
    ("image", 'ℑ'),
    ("real", 'ℜ'),
    ("alefsym", 'ℵ'),
];

/// Encode text as HTML entities: markup characters and
/// non-ASCII become named entities where known, else
/// decimal numeric references. ASCII printable text is
/// left alone.
pub fn html_entities_encode(text: &str) -> Result<String, String> {
    check_input(text.as_bytes())?;
    // No worst-case pre-check: ASCII text expands 1x and
    // was refused at an eighth of the output cap. The
    // per-character check below bounds the real output.
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii() && !matches!(c, '&' | '<' | '>' | '"' | '\'') {
            out.push(c);
        } else if let Some((name, _)) = NAMED_ENTITIES.iter().find(|(_, ch)| *ch == c) {
            out.push('&');
            out.push_str(name);
            out.push(';');
        } else {
            out.push_str(&format!("&#{};", c as u32));
        }
        check_output(out.len())?;
    }
    Ok(out)
}

/// Decode HTML entities in a single pass (so `&amp;lt;`
/// decodes to `&lt;`, never `<`). Unknown named entities
/// and malformed numeric references are errors; a bare
/// `&` not starting a valid entity is an error too, so
/// callers notice unescaped text instead of guessing.
pub fn html_entities_decode(text: &str) -> Result<String, String> {
    check_input(text.as_bytes())?;
    check_output(text.len())?;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        let semi = tail
            .find(';')
            .filter(|&s| s <= 12)
            .ok_or("unterminated HTML entity")?;
        let body = &tail[..semi];
        if body.is_empty() {
            return Err("empty HTML entity".into());
        }
        let c = if let Some(num) = body.strip_prefix('#') {
            let value = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16)
            } else {
                num.parse::<u32>()
            }
            .map_err(|_| format!("invalid numeric HTML entity &{body};"))?;
            if value == 0 {
                return Err("HTML entity for NUL is not allowed".into());
            }
            let c = char::from_u32(value)
                .ok_or_else(|| format!("HTML entity &{body}; is not a scalar value"))?;
            // Decoding must not manufacture terminal/bidi
            // controls the literal text could not carry
            // safely (ESC, BEL, bidi overrides/isolates).
            if (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                return Err(format!("HTML entity &{body}; is a control character"));
            }
            c
        } else {
            NAMED_ENTITIES
                .iter()
                .find(|(name, _)| *name == body)
                .map(|(_, ch)| *ch)
                .ok_or_else(|| format!("unknown HTML entity &{body};"))?
        };
        out.push(c);
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "MY======"),
            ("fo", "MZXQ===="),
            ("foo", "MZXW6==="),
            ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI======"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()).unwrap(), coded);
            assert_eq!(base32_decode(coded).unwrap(), plain.as_bytes());
        }
        assert_eq!(base32hex_encode(b"foobar").unwrap(), "CPNMUOJ1E8======");
        assert_eq!(base32hex_decode("CPNMUOJ1E8======").unwrap(), b"foobar");
    }

    #[test]
    fn base32_strictness() {
        assert!(base32_decode("MY").is_err()); // length
        assert!(base32_decode("my======").is_err()); // lowercase
        assert!(base32_decode("MZ======").is_err()); // non-canonical bits
        assert!(base32_decode("MY======MY======").is_err()); // pad mid-stream
        assert!(base32_decode("MZXW6Y==").is_err()); // bad pad count
        assert!(base32_decode("MZXW6YT!").is_err());
    }

    #[test]
    fn base58_vectors_and_strictness() {
        assert_eq!(base58_encode(b"").unwrap(), "");
        assert_eq!(base58_encode(b"\0\0abc").unwrap(), "11ZiCa");
        assert_eq!(base58_decode("11ZiCa").unwrap(), b"\0\0abc");
        assert_eq!(base58_encode(b"hello world").unwrap(), "StV1DL6CwTryKyV");
        assert_eq!(base58_decode("StV1DL6CwTryKyV").unwrap(), b"hello world");
        assert_eq!(base58_encode(&[0, 0]).unwrap(), "11");
        assert_eq!(base58_decode("11").unwrap(), vec![0, 0]);
        for bad in ["0", "O", "I", "l", "StV1DL6CwTryKyV "] {
            assert!(base58_decode(bad).is_err(), "{bad}");
        }
        let data: Vec<u8> = (0..=255u8).collect();
        assert_eq!(base58_decode(&base58_encode(&data).unwrap()).unwrap(), data);
    }

    #[test]
    fn ascii85_roundtrip_and_strictness() {
        assert_eq!(ascii85_encode(b"Man ").unwrap(), "9jqo^");
        assert_eq!(ascii85_decode("9jqo^").unwrap(), b"Man ");
        assert_eq!(ascii85_encode(&[0, 0, 0, 0]).unwrap(), "z");
        assert_eq!(ascii85_decode("z").unwrap(), vec![0, 0, 0, 0]);
        for data in [&b"a"[..], b"ab", b"abc", b"abcd", b"hello world!"] {
            assert_eq!(
                ascii85_decode(&ascii85_encode(data).unwrap()).unwrap(),
                data
            );
        }
        assert!(ascii85_decode("u").is_err()); // lone char
        assert!(ascii85_decode("uuuuu").is_err()); // overflow
        assert!(ascii85_decode("9jqo^ ").is_err()); // whitespace strict
        assert!(ascii85_decode("v").is_err());
    }

    #[test]
    fn quoted_printable_roundtrip_and_strictness() {
        let enc = quoted_printable_encode("café = tea \nnext".as_bytes()).unwrap();
        assert!(enc.contains("caf=C3=A9"));
        assert!(enc.contains("=20\r\n") || enc.contains("tea=20"));
        assert_eq!(
            quoted_printable_decode(&enc).unwrap(),
            "café = tea \r\nnext".as_bytes()
        );
        assert_eq!(quoted_printable_decode("a=\r\nb").unwrap(), b"ab");
        assert_eq!(quoted_printable_decode("a=\nb").unwrap(), b"ab");
        assert!(quoted_printable_decode("a=").is_err());
        assert!(quoted_printable_decode("a=ZZ").is_err());
        assert!(quoted_printable_decode("a=1").is_err());
        let long = "x".repeat(200);
        let enc = quoted_printable_encode(long.as_bytes()).unwrap();
        assert!(enc.lines().all(|l| l.len() <= 76));
        assert_eq!(quoted_printable_decode(&enc).unwrap(), long.as_bytes());
    }

    #[test]
    fn punycode_vectors() {
        assert_eq!(punycode_encode("bücher").unwrap(), "bcher-kva");
        assert_eq!(punycode_decode("bcher-kva").unwrap(), "bücher");
        assert_eq!(punycode_encode("münchen").unwrap(), "mnchen-3ya");
        assert_eq!(punycode_decode("mnchen-3ya").unwrap(), "münchen");
        // RFC 3492 writes the delimiter after the basic code points
        // whenever there are any, so an all-ASCII label ends in `-`.
        assert_eq!(punycode_encode("example").unwrap(), "example-");
        assert_eq!(punycode_decode("example-").unwrap(), "example");
        assert_eq!(idna_label_encode("Bücher").unwrap(), "xn--bcher-kva");
        assert_eq!(idna_label_encode("Example").unwrap(), "example");
        assert_eq!(idna_label_decode("xn--bcher-kva").unwrap(), "bücher");
        assert_eq!(idna_label_decode("example").unwrap(), "example");
        assert!(punycode_decode("").is_err());
        assert!(punycode_decode(&"a".repeat(64)).is_err());
        assert!(punycode_decode("bcher-kv!").is_err());
        assert!(punycode_encode("").is_err());
        assert!(idna_label_encode("bad_label").is_err());
        // LDH rules and fake A-labels fail closed.
        assert!(idna_label_encode("-bad").is_err());
        assert!(idna_label_encode("bad-").is_err());
        assert!(idna_label_encode("").is_err());
        assert!(idna_label_encode("xn--bcher-kva").is_ok());
        assert!(idna_label_encode("xn--example").is_err());
        assert!(idna_label_decode("xn--example").is_err());
        assert!(idna_label_decode("").is_err());
        assert!(idna_label_decode("bad_label").is_err());
        assert!(idna_label_decode("bücher").is_err());
        assert_eq!(idna_label_decode("EXAMPLE").unwrap(), "example");
        assert!(idna_label_encode("bad label").is_err());
        assert!(idna_label_encode("bad/label").is_err());
        // Round-trip a mixed label.
        let label = "日本語テスト";
        assert_eq!(
            punycode_decode(&punycode_encode(label).unwrap()).unwrap(),
            label
        );
    }

    #[test]
    fn punycode_roundtrips_ascii_mixed_and_non_ascii_labels() {
        for label in [
            "example",
            "a",
            "a-b",
            "ends-with-",
            "-starts",
            "x--y",
            "UPPER",
            "0123456789",
            &"a".repeat(62),
            "bücher",
            "münchen",
            "日本語テスト",
            "☃",
        ] {
            let encoded = punycode_encode(label).unwrap();
            assert!(encoded.is_ascii(), "{label:?} -> {encoded:?}");
            assert_eq!(
                punycode_decode(&encoded).unwrap(),
                label,
                "{label:?} -> {encoded:?}"
            );
        }
        // With the delimiter an all-ASCII label grows by one byte, so a
        // 63-byte ASCII label no longer fits the 63-byte cap, and the
        // decoder would refuse its 64-byte encoding anyway.
        assert!(punycode_encode(&"a".repeat(63)).is_err());
    }

    #[test]
    fn html_entities_roundtrip_and_strictness() {
        let text = "<café & \"tea\"> — 5€ ✓ 🦀";
        let enc = html_entities_encode(text).unwrap();
        assert!(enc.contains("&lt;"));
        assert!(enc.contains("&eacute;"));
        assert!(enc.contains("&amp;"));
        assert_eq!(html_entities_decode(&enc).unwrap(), text);
        assert_eq!(html_entities_decode("&amp;lt;").unwrap(), "&lt;");
        assert_eq!(html_entities_decode("&#65;&#x42;").unwrap(), "AB");
        assert!(html_entities_decode("&nosuchentity;").is_err());
        assert!(html_entities_decode("a & b").is_err());
        assert!(html_entities_decode("&#0;").is_err());
        assert!(html_entities_decode("&#xD800;").is_err());
        assert!(html_entities_decode("&amp").is_err());
    }

    #[test]
    fn caps_enforced() {
        let big = vec![b'a'; MAX_CODEC_INPUT_BYTES + 1];
        assert!(base32_encode(&big).is_err());
        assert!(base58_encode(&big).is_err());
        assert!(ascii85_encode(&big).is_err());
        assert!(quoted_printable_encode(&big).is_err());
    }

    /// Edge payloads every byte codec must round-trip:
    /// multi-script Unicode, embedded line breaks and NULs,
    /// every byte value, and a large body.
    fn edge_payloads() -> Vec<Vec<u8>> {
        vec![
            Vec::new(),
            b"\0".to_vec(),
            b"\0\0\0\0\0".to_vec(),
            "caf\u{e9} \u{65e5}\u{672c} \u{0645}\u{0631}\u{062d}\u{0628}\u{0627} \u{1f980}"
                .as_bytes()
                .to_vec(),
            b"line one\nline two\r\nthree\rfour\t\0end\n".to_vec(),
            b"trailing space \ntrailing tab\t\n".to_vec(),
            (0..=255u8).collect(),
            (0..=255u8).rev().cycle().take(64 * 1024).collect(),
        ]
    }

    #[test]
    fn byte_codecs_roundtrip_edge_payloads() {
        type Pair = (
            &'static str,
            fn(&[u8]) -> Result<String, String>,
            fn(&str) -> Result<Vec<u8>, String>,
        );
        let codecs: [Pair; 4] = [
            ("base32", base32_encode, base32_decode),
            ("base32hex", base32hex_encode, base32hex_decode),
            ("ascii85", ascii85_encode, ascii85_decode),
            (
                "quoted-printable",
                quoted_printable_encode,
                quoted_printable_decode,
            ),
        ];
        for (name, encode, decode) in codecs {
            for data in edge_payloads() {
                let coded = encode(&data).unwrap_or_else(|e| panic!("{name} encode: {e}"));
                let back = decode(&coded).unwrap_or_else(|e| panic!("{name} decode: {e}"));
                // Quoted-printable is a text encoding: a bare
                // LF comes back as CRLF (RFC 2045 line breaks),
                // every other byte (a bare CR included) exactly.
                let expected = if name == "quoted-printable" {
                    crlf_normalised(&data)
                } else {
                    data.clone()
                };
                assert_eq!(back, expected, "{name} round-trip of {} bytes", data.len());
            }
        }
        // base58 is quadratic, so its large case is smaller.
        for data in edge_payloads().into_iter().filter(|d| d.len() <= 256) {
            let back = base58_decode(&base58_encode(&data).unwrap()).unwrap();
            assert_eq!(back, data, "base58 round-trip of {} bytes", data.len());
        }
    }

    /// What quoted-printable gives back for `data`: a bare
    /// LF as CRLF, everything else unchanged.
    fn crlf_normalised(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' && (i == 0 || data[i - 1] != b'\r') {
                out.push(b'\r');
            }
            out.push(b);
        }
        out
    }

    #[test]
    fn text_codecs_roundtrip_edge_text() {
        for text in [
            "",
            "\0",
            "a\0b",
            "line one\nline two\r\nthree\tfour",
            "<caf\u{e9} & \"tea\"> \u{65e5}\u{672c} \u{0645}\u{0631}\u{062d}\u{0628}\u{0627} \u{1f980} \u{200d}\u{fe0f}",
            &"&lt;\u{e9}\n".repeat(10_000),
        ] {
            let coded = html_entities_encode(text).unwrap();
            assert_eq!(html_entities_decode(&coded).unwrap(), text);
        }
        // Raw punycode round-trips labels with a non-ASCII
        // character; an all-ASCII label is returned as is by
        // the encoder, so its round trip goes through IDNA.
        for label in [
            "\u{e9}",
            "\u{1f980}",
            "\u{0645}\u{0631}\u{062d}\u{0628}\u{0627}",
            "mixed-\u{65e5}\u{672c}",
            "a\u{e9}b-c",
        ] {
            assert_eq!(
                punycode_decode(&punycode_encode(label).unwrap()).unwrap(),
                label
            );
        }
        for label in [
            "a",
            "example",
            "x-y",
            "b\u{fc}cher",
            "\u{65e5}\u{672c}\u{8a9e}",
        ] {
            let coded = idna_label_encode(label).unwrap();
            assert_eq!(idna_label_decode(&coded).unwrap(), label);
        }
    }

    /// Every decoder over every prefix of a valid encoding
    /// and over every single-byte flip of it: an error or a
    /// value, never a panic. Flips that break UTF-8 are fed
    /// through the lossy conversion a host would use.
    #[test]
    fn decoders_never_panic_on_truncated_or_flipped_input() {
        type Decode = fn(&str) -> Result<(), String>;
        let sample: Vec<u8> = b"Hi\0 caf\xc3\xa9\r\n\xff\xfe tail ".to_vec();
        let cases: Vec<(&str, String, Decode)> = vec![
            ("base32", base32_encode(&sample).unwrap(), |t| {
                base32_decode(t).map(drop)
            }),
            ("base32hex", base32hex_encode(&sample).unwrap(), |t| {
                base32hex_decode(t).map(drop)
            }),
            ("base58", base58_encode(&sample).unwrap(), |t| {
                base58_decode(t).map(drop)
            }),
            ("ascii85", ascii85_encode(&sample).unwrap(), |t| {
                ascii85_decode(t).map(drop)
            }),
            (
                "quoted-printable",
                quoted_printable_encode(&sample).unwrap(),
                |t| quoted_printable_decode(t).map(drop),
            ),
            (
                "punycode",
                punycode_encode("m\u{fc}nchen-\u{65e5}\u{672c}").unwrap(),
                |t| punycode_decode(t).map(drop),
            ),
            ("idna", idna_label_encode("b\u{fc}cher").unwrap(), |t| {
                idna_label_decode(t).map(drop)
            }),
            (
                "html",
                html_entities_encode("<caf\u{e9} & \u{1f980}>").unwrap(),
                |t| html_entities_decode(t).map(drop),
            ),
        ];
        for (name, coded, decode) in cases {
            let bytes = coded.as_bytes();
            for end in 0..=bytes.len() {
                let _ = decode(&String::from_utf8_lossy(&bytes[..end]));
            }
            for i in 0..bytes.len() {
                for mask in [0x01u8, 0x20, 0x80, 0xff] {
                    let mut flipped = bytes.to_vec();
                    flipped[i] ^= mask;
                    let _ = decode(&String::from_utf8_lossy(&flipped));
                }
            }
            assert!(
                decode(&coded).is_ok(),
                "{name}: the unflipped input decodes"
            );
        }
    }

    #[test]
    fn caps_are_exact() {
        // Input exactly at the cap is accepted where the
        // output fits; one byte more is refused, both ways.
        let at_cap = vec![b'a'; MAX_CODEC_INPUT_BYTES];
        let over = vec![b'a'; MAX_CODEC_INPUT_BYTES + 1];
        assert!(base32_encode(&at_cap).is_ok());
        assert!(base32hex_encode(&at_cap).is_ok());
        assert!(ascii85_encode(&at_cap).is_ok());
        assert!(base32hex_encode(&over).is_err());
        let text_over = "A".repeat(MAX_CODEC_INPUT_BYTES + 1);
        assert!(base32_decode(&text_over).is_err());
        assert!(base32hex_decode(&text_over).is_err());
        assert!(base58_decode(&text_over).is_err());
        assert!(ascii85_decode(&text_over).is_err());
        assert!(quoted_printable_decode(&text_over).is_err());
        assert!(html_entities_decode(&text_over).is_err());
        assert!(html_entities_encode(&text_over).is_err());
        // An input under the input cap whose encoding would
        // pass the output cap is refused, not truncated.
        let expands = vec![0xffu8; MAX_CODEC_OUTPUT_BYTES / 3 + 1];
        assert!(quoted_printable_encode(&expands).is_err());
        // Punycode labels stop at the DNS label limit: 62
        // basic code points and the delimiter fit, one more
        // byte does not.
        let label = format!("{}-", "a".repeat(MAX_PUNYCODE_LABEL_BYTES - 1));
        assert_eq!(label.len(), MAX_PUNYCODE_LABEL_BYTES);
        assert_eq!(
            punycode_decode(&label).unwrap(),
            "a".repeat(MAX_PUNYCODE_LABEL_BYTES - 1)
        );
        assert!(punycode_decode(&format!("a{label}")).is_err());
    }

    /// Input of `lines` lines of 25 escaped bytes plus
    /// CRLF (77 output bytes each, no soft breaks) followed
    /// by `tail` plain ASCII bytes on a final short line.
    fn qp_sized_input(lines: usize, tail: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(lines * 27 + tail);
        for _ in 0..lines {
            data.extend_from_slice(&[0xffu8; 25]);
            data.extend_from_slice(b"\r\n");
        }
        data.extend(std::iter::repeat_n(b'a', tail));
        data
    }

    #[test]
    fn quoted_printable_refuses_only_on_real_output_size() {
        // Plain ASCII text at the input cap, in short CRLF
        // lines, encodes to exactly its own length and
        // round-trips: the worst-case estimate must not
        // refuse it.
        let line = b"plain ascii text that never needs escaping.\r\n";
        let mut text: Vec<u8> = line
            .iter()
            .copied()
            .cycle()
            .take(MAX_CODEC_INPUT_BYTES - 1)
            .collect();
        text.push(b'z');
        assert_eq!(text.len(), MAX_CODEC_INPUT_BYTES);
        let enc = quoted_printable_encode(&text).unwrap();
        assert_eq!(enc.len(), MAX_CODEC_INPUT_BYTES);
        assert_eq!(quoted_printable_decode(&enc).unwrap(), text);

        // One long ASCII line at the input cap gains only
        // soft breaks and stays under the output cap.
        let at_cap = vec![b'a'; MAX_CODEC_INPUT_BYTES];
        let enc = quoted_printable_encode(&at_cap).unwrap();
        let soft_breaks = MAX_CODEC_INPUT_BYTES.div_ceil(75) - 1;
        assert_eq!(enc.len(), MAX_CODEC_INPUT_BYTES + soft_breaks * 3);
        assert!(enc.len() <= MAX_CODEC_OUTPUT_BYTES);

        // Output of exactly the cap is accepted; one more
        // output byte is refused with the output-cap error,
        // never truncated.
        let lines = MAX_CODEC_OUTPUT_BYTES / 77;
        let tail = MAX_CODEC_OUTPUT_BYTES - lines * 77;
        assert!(tail < 75);
        let exact = qp_sized_input(lines, tail);
        assert!(exact.len() <= MAX_CODEC_INPUT_BYTES);
        assert_eq!(
            quoted_printable_encode(&exact).unwrap().len(),
            MAX_CODEC_OUTPUT_BYTES
        );
        let err = quoted_printable_encode(&qp_sized_input(lines, tail + 1)).unwrap_err();
        assert!(err.starts_with("codec output too large"), "{err}");
        assert!(
            err.contains(&format!("{} bytes", MAX_CODEC_OUTPUT_BYTES + 1)),
            "{err}"
        );
    }

    #[test]
    fn sensitive_decode_flagged() {
        assert!(decode_looks_sensitive(b"ghp_1234567890abcdefghij"));
        assert!(!decode_looks_sensitive(b"hello world"));
        // Non-UTF-8 fails closed (proof8).
        assert!(decode_looks_sensitive(&[0xff, 0xfe]));
    }
}
