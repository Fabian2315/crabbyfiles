//! Standard security handler decryption (ISO 32000 §7.6):
//! encrypted PDFs are authenticated and rewritten, in memory
//! only, as an equivalent unencrypted PDF that the existing
//! render (`render::PdfDocument`) and scan layers then read
//! exactly like a plain file. The original file is never
//! modified, and no decrypted copy is written to disk.
//!
//! Supported, honestly delimited:
//! - `/Filter /Standard` revisions R2 (RC4-40), R3/R4
//!   (RC4 up to 128-bit, `/V 4` crypt filters `/V2`,
//!   `/AESV2` AES-128-CBC and `/Identity`), and R5/R6
//!   (`/V 5`, `/AESV3` AES-256-CBC, SHA-256 / Algorithm 2.B
//!   password hashing).
//! - Empty user password (the common owner-restricted file:
//!   permissions set, no open password), a supplied user
//!   password, or the owner password. [`Document`] tries the
//!   empty password automatically; a non-empty user password
//!   surfaces as `OpenError::PasswordRequired`, which the GUI
//!   turns into the masked modal prompt in
//!   [`crate::password_prompt`] (retry on a wrong password,
//!   cancel leaves the current document untouched), retrying
//!   through `open_bytes_with_password` /
//!   `open_path_with_password`.
//! - Strings and streams in plain indirect objects and in
//!   FlateDecode object streams behind xref tables or xref
//!   streams (incremental-update `/Prev` chains and hybrid
//!   `/XRefStm` included). Per spec, strings inside object
//!   streams and xref streams are not individually encrypted,
//!   the encryption dictionary / file ID / signature
//!   `/Contents` are exempt, and an unencrypted metadata
//!   stream (`/EncryptMetadata false`) stays untouched.
//! - A differing embedded-file crypt filter (`/EFF`, `/V 4`+):
//!   streams identified as embedded files (by `/Type
//!   /EmbeddedFile` or by a filespec `/EF` reference) decrypt
//!   under `/EFF`, everything else under `/StmF`; an absent
//!   `/EFF` defaults to `/StmF`, per spec. A per-stream
//!   `/Filter /Crypt` selection (`/DecodeParms /Name`,
//!   default `/Identity`) overrides both for that stream.
//!
//! Passwords are taken as raw bytes (UTF-8 for R5/R6, as
//! supplied for R2-R4); SASLprep / PDFDocEncoding transcoding
//! of non-ASCII passwords is not done.
//!
//! Not supported: public-key handlers (`/SubFilter`, e.g.
//! PubSec), non-Standard filters, crypt filters whose
//! `/AuthEvent` is `/EFOpen` (deferred embedded-file
//! authentication: the document would have to open with its
//! attachments still encrypted, which this rewrite cannot
//! represent, so it is refused by name), and writing back into an
//! encrypted file (annotation bake / signing still refuse
//! encrypted originals). Permission bits (`/P`) are reported
//! in [`EncryptionInfo`] but not enforced: like other open
//! readers, opening the document decrypts it fully.
//!
//! MD5 and RC4 are implemented here from RFC 1321 / RFC 6229
//! (no audited pure-Rust crate for either is in the tree, and
//! both are needed only to read legacy files, never to
//! protect new data); AES and SHA-2 come from `foundation`'s
//! audited RustCrypto-backed API. No new dependencies.
//!
//! [`Document`]: crate::document::Document

use std::collections::{BTreeMap, HashSet};

/// What was decrypted, for status/summary display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// `/V` of the encryption dictionary.
    pub version: i64,
    /// `/R` of the encryption dictionary.
    pub revision: i64,
    /// File key length in bits (40/128/256 for R2/R3-R4/R5-R6).
    pub key_bits: u32,
    /// Stream crypt filter label: "RC4", "AES-128", "AES-256"
    /// or "Identity".
    pub stream_cipher: &'static str,
    /// String crypt filter label, same vocabulary.
    pub string_cipher: &'static str,
    /// Embedded-file crypt filter (`/EFF`) label, same
    /// vocabulary; equals `stream_cipher` when `/EFF` is
    /// absent (the spec default) or before `/V 4`.
    pub embedded_cipher: &'static str,
    /// `/P` permission bits as stored (signed).
    pub permissions: i32,
    /// `/EncryptMetadata` (default true).
    pub encrypt_metadata: bool,
    /// Which password authenticated: "empty user password",
    /// "user password" or "owner password".
    pub authenticated_as: &'static str,
}

impl EncryptionInfo {
    /// Short label like `AES-128, R4`.
    pub fn label(&self) -> String {
        // "RC4-128, R3" / "AES-256, R6" / "Identity, R4".
        if self.stream_cipher.contains('-') || self.stream_cipher == "Identity" {
            format!("{}, R{}", self.stream_cipher, self.revision)
        } else {
            format!(
                "{}-{}, R{}",
                self.stream_cipher, self.key_bits, self.revision
            )
        }
    }
}

/// A decrypted in-memory rewrite of an encrypted PDF.
#[derive(Clone, Debug)]
pub struct DecryptedPdf {
    pub bytes: Vec<u8>,
    pub info: EncryptionInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptError {
    /// The supplied password (empty by default) is neither the
    /// user nor the owner password.
    WrongPassword,
    /// A security handler / revision / crypt filter this
    /// reader does not implement.
    Unsupported(String),
    /// The file claims encryption but is structurally broken.
    Corrupt(String),
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecryptError::WrongPassword => {
                write!(f, "password-protected PDF: wrong or missing password")
            }
            DecryptError::Unsupported(m) => write!(f, "unsupported encrypted PDF: {m}"),
            DecryptError::Corrupt(m) => write!(f, "corrupt encrypted PDF: {m}"),
        }
    }
}
impl std::error::Error for DecryptError {}

type Result<T> = std::result::Result<T, DecryptError>;

fn corrupt(msg: impl Into<String>) -> DecryptError {
    DecryptError::Corrupt(msg.into())
}
fn unsupported(msg: impl Into<String>) -> DecryptError {
    DecryptError::Unsupported(msg.into())
}

// ---------------------------------------------------------- PDF values

/// Minimal PDF object value, enough to decrypt and re-emit.
/// Numbers keep their raw token so no precision is lost.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Number(String),
    Name(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<Value>),
    Dict(Vec<(Vec<u8>, Value)>),
    Ref(u32, u16),
}

impl Value {
    fn as_dict(&self) -> Option<&[(Vec<u8>, Value)]> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Number(n) => n.parse().ok(),
            _ => None,
        }
    }
    fn as_name(&self) -> Option<&[u8]> {
        match self {
            Value::Name(n) => Some(n),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&[u8]> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

fn dict_get<'a>(dict: &'a [(Vec<u8>, Value)], key: &[u8]) -> Option<&'a Value> {
    dict.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn is_ws(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}
fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
    /// Values left in this parse. Depth alone does not bound a
    /// flat array/dict of millions of tiny values, whose
    /// in-memory form amplifies the input many times over.
    values_left: usize,
}

/// Per-object value budget for the decrypt lexer (see above).
const MAX_LEXED_VALUES: usize = 2_000_000;
/// Global object-stream decoded budget for one decrypted
/// document, mirroring the scan layer: many small streams
/// must not expand in aggregate past this.
const MAX_TOTAL_OBJSTM_DECODED: usize = 128 * 1024 * 1024;
/// Cap on the decrypted rewrite. The input is capped at
/// 256 MiB by `Document`, but object-stream expansion plus
/// hex-string re-emission can grow the rewrite well past the
/// input; past this the file is refused, not OOMed on.
const MAX_DECRYPTED_BYTES: usize = 512 * 1024 * 1024;

impl<'a> Lexer<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Lexer {
            data,
            pos,
            values_left: MAX_LEXED_VALUES,
        }
    }

    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.data.len() && is_ws(self.data[self.pos]) {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'%' {
                while self.pos < self.data.len() && self.data[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.data.get(self.pos).copied()
    }

    fn keyword(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.data.len()
            && !is_ws(self.data[self.pos])
            && !is_delim(self.data[self.pos])
        {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(String::from_utf8_lossy(&self.data[start..self.pos]).into_owned())
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > 64 {
            return Err(corrupt("object nesting too deep"));
        }
        if self.values_left == 0 {
            return Err(corrupt("object has too many values"));
        }
        self.values_left -= 1;
        match self
            .peek()
            .ok_or_else(|| corrupt("unexpected end of file"))?
        {
            b'<' if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut entries = Vec::new();
                loop {
                    self.skip_ws();
                    if self.data[self.pos..].starts_with(b">>") {
                        self.pos += 2;
                        return Ok(Value::Dict(entries));
                    }
                    if self.peek() != Some(b'/') {
                        return Err(corrupt("dictionary key is not a name"));
                    }
                    let key = match self.value(depth + 1)? {
                        Value::Name(n) => n,
                        _ => return Err(corrupt("dictionary key is not a name")),
                    };
                    let val = self.value(depth + 1)?;
                    entries.push((key, val));
                }
            }
            b'<' => {
                // Hex string.
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.data.len() && self.data[self.pos] != b'>' {
                    self.pos += 1;
                }
                if self.pos >= self.data.len() {
                    return Err(corrupt("unterminated hex string"));
                }
                let hex = &self.data[start..self.pos];
                self.pos += 1;
                Ok(Value::Str(crate::scan::decode_hex_bytes(hex)))
            }
            b'(' => {
                self.pos += 1;
                let (bytes, used) = crate::scan::read_literal(&self.data[self.pos..], 0);
                self.pos += used;
                Ok(Value::Str(bytes))
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::Array(items));
                        }
                        Some(_) => items.push(self.value(depth + 1)?),
                        None => return Err(corrupt("unterminated array")),
                    }
                }
            }
            b'/' => {
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.data.len()
                    && !is_ws(self.data[self.pos])
                    && !is_delim(self.data[self.pos])
                {
                    self.pos += 1;
                }
                Ok(Value::Name(unescape_name(&self.data[start..self.pos])))
            }
            _ => {
                let tok = self
                    .keyword()
                    .ok_or_else(|| corrupt("expected an object"))?;
                match tok.as_str() {
                    "true" => return Ok(Value::Bool(true)),
                    "false" => return Ok(Value::Bool(false)),
                    "null" => return Ok(Value::Null),
                    _ => {}
                }
                if let Ok(num) = tok.parse::<u32>() {
                    // Look ahead for "gen R".
                    let save = self.pos;
                    if let Some(gen_tok) = self.keyword() {
                        if let Ok(gen) = gen_tok.parse::<u16>() {
                            let save2 = self.pos;
                            if self.keyword().as_deref() == Some("R") {
                                return Ok(Value::Ref(num, gen));
                            }
                            self.pos = save2;
                        }
                    }
                    self.pos = save;
                }
                if tok.parse::<f64>().is_ok() {
                    return Ok(Value::Number(tok));
                }
                Err(corrupt(format!(
                    "unexpected token {:?} in object",
                    tok.chars().take(32).collect::<String>()
                )))
            }
        }
    }
}

/// PDF name `#XX` unescaping on raw bytes.
fn unescape_name(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#'
            && i + 2 < raw.len()
            && raw[i + 1].is_ascii_hexdigit()
            && raw[i + 2].is_ascii_hexdigit()
        {
            let hi = (raw[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (raw[i + 2] as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn write_name(out: &mut Vec<u8>, name: &[u8]) {
    out.push(b'/');
    for &b in name {
        if is_ws(b) || is_delim(b) || b == b'#' || !(0x21..=0x7e).contains(&b) {
            out.extend_from_slice(format!("#{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.as_bytes()),
        Value::Name(n) => write_name(out, n),
        Value::Str(s) => {
            out.push(b'<');
            for b in s {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            out.push(b'>');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Dict(entries) => {
            out.extend_from_slice(b"<<");
            for (key, val) in entries {
                out.push(b' ');
                write_name(out, key);
                out.push(b' ');
                write_value(out, val);
            }
            out.extend_from_slice(b" >>");
        }
        Value::Ref(num, gen) => {
            out.extend_from_slice(format!("{num} {gen} R").as_bytes());
        }
    }
}

/// Transform every string in an object body (used by the
/// encrypted sample generator to encrypt a plain body).
pub(crate) fn map_strings_in_body(
    body: &[u8],
    f: &mut dyn FnMut(&[u8]) -> Vec<u8>,
) -> Option<Vec<u8>> {
    let mut lex = Lexer::new(body, 0);
    let mut value = lex.value(0).ok()?;
    map_strings(&mut value, f);
    let mut out = Vec::new();
    write_value(&mut out, &value);
    Some(out)
}

fn map_strings(value: &mut Value, f: &mut dyn FnMut(&[u8]) -> Vec<u8>) {
    match value {
        Value::Str(s) => *s = f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| map_strings(v, f)),
        Value::Dict(entries) => {
            // Signature /Contents is exempt from encryption.
            let is_sig = dict_get(entries, b"Type").and_then(Value::as_name) == Some(b"Sig");
            for (key, val) in entries.iter_mut() {
                if is_sig && key == b"Contents" {
                    continue;
                }
                map_strings(val, f);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------- file structure

#[derive(Clone, Copy, Debug, PartialEq)]
enum Entry {
    Free,
    Normal { offset: usize, gen: u16 },
    Compressed { stm: u32, index: u32 },
}

#[derive(Clone, Debug)]
struct RawObject {
    gen: u16,
    value: Value,
    stream: Option<Vec<u8>>,
}

struct Structure {
    entries: BTreeMap<u32, Entry>,
    trailers: Vec<Vec<(Vec<u8>, Value)>>,
    /// Plain-scan objects (broken/absent xref fill), newest
    /// revision in file order wins.
    plain: BTreeMap<u32, RawObject>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse `N G obj <value> [stream ... endstream]` at `offset`.
/// `length_of` resolves an indirect `/Length` reference.
fn parse_indirect(
    data: &[u8],
    offset: usize,
    length_of: &dyn Fn(u32) -> Option<usize>,
) -> Result<(u32, RawObject)> {
    parse_indirect_end(data, offset, length_of).map(|(num, obj, _)| (num, obj))
}

/// [`parse_indirect`] plus the offset just past the object
/// value/stream, so the plain scan can jump over a parsed
/// object instead of reparsing digit lines inside its stream.
fn parse_indirect_end(
    data: &[u8],
    offset: usize,
    length_of: &dyn Fn(u32) -> Option<usize>,
) -> Result<(u32, RawObject, usize)> {
    parse_indirect_end_pos(data, offset, length_of).0
}

/// [`parse_indirect_end`] plus bytes consumed even on failure,
/// so the plain scan can budget total failed-parse work.
fn parse_indirect_end_pos(
    data: &[u8],
    offset: usize,
    length_of: &dyn Fn(u32) -> Option<usize>,
) -> (Result<(u32, RawObject, usize)>, usize) {
    let mut lex = Lexer::new(data, offset);
    let result = (|lex: &mut Lexer<'_>| -> Result<(u32, RawObject, usize)> {
        let num: u32 = lex
            .keyword()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| corrupt("object header missing"))?;
        let gen: u16 = lex
            .keyword()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| corrupt("object generation missing"))?;
        if lex.keyword().as_deref() != Some("obj") {
            return Err(corrupt("object header missing 'obj'"));
        }
        let value = lex.value(0)?;
        // Optional stream body.
        lex.skip_ws();
        let mut end_pos = lex.pos;
        let stream = if data[lex.pos..].starts_with(b"stream")
            && !data[lex.pos..].starts_with(b"streamline")
        {
            let mut start = lex.pos + "stream".len();
            if data[start..].starts_with(b"\r\n") {
                start += 2;
            } else if matches!(data.get(start), Some(b'\n' | b'\r')) {
                start += 1;
            }
            let declared = value
                .as_dict()
                .and_then(|d| dict_get(d, b"Length"))
                .and_then(|v| match v {
                    Value::Number(_) => v.as_int().and_then(|n| usize::try_from(n).ok()),
                    Value::Ref(n, _) => length_of(*n),
                    _ => None,
                });
            let bytes = match declared {
                Some(len) if start.checked_add(len).is_some_and(|e| e <= data.len()) => {
                    data[start..start + len].to_vec()
                }
                _ => {
                    let end = find_bytes(&data[start..], b"endstream")
                        .map(|e| start + e)
                        .unwrap_or(data.len());
                    let mut slice = data[start..end].to_vec();
                    while matches!(slice.last(), Some(b'\n' | b'\r')) {
                        slice.pop();
                    }
                    slice
                }
            };
            end_pos = start + bytes.len();
            Some(bytes)
        } else {
            None
        };
        Ok((num, RawObject { gen, value, stream }, end_pos))
    })(&mut lex);
    let consumed = lex.pos.saturating_sub(offset);
    let consumed = match &result {
        Ok((_, _, end)) => consumed.max(end.saturating_sub(offset)),
        Err(_) => consumed,
    };
    (result, consumed)
}

fn startxref_candidates(data: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = find_bytes(&data[from..], b"startxref") {
        let at = from + rel + "startxref".len();
        let text = String::from_utf8_lossy(&data[at..data.len().min(at + 32)]);
        if let Some(tok) = text.split_whitespace().next() {
            if let Ok(offset) = tok.parse::<usize>() {
                if offset < data.len() {
                    out.push(offset);
                    if out.len() > 16 {
                        out.remove(0);
                    }
                }
            }
        }
        from = at;
    }
    out.reverse();
    out.dedup();
    out.truncate(8);
    out
}

/// Read one xref section (table or stream) plus `/XRefStm` and
/// `/Prev` companions. Entries already present (from a newer
/// revision) win; trailers accumulate newest first.
///
/// Hybrid merge rule (ISO 32000 §7.5.8.4), same as the scan
/// layer: inside one revision the `/XRefStm` stream entries
/// win over the classic table (which omits compressed
/// objects, or marks them free, for pre-1.5 readers), so
/// this section's entries are
/// buffered, the companion stream merges first, and the
/// buffered entries only fill gaps. The companion's own
/// `/Prev` is an older revision and is followed after the
/// merge, alongside this section's `/Prev`.
///
/// Corrupt hybrid pointers are errors naming `/XRefStm`, same
/// as the scan layer: a non-integer/negative value, a
/// self-pointer/cycle, a pointer at a classic table instead
/// of a stream (merging it would let stale entries beat this
/// revision's), or an unreadable companion. The buffered
/// table entries still merge before the error returns, so a
/// caller recovering a partial chain keeps this revision.
fn read_xref_chain(
    data: &[u8],
    offset: usize,
    entries: &mut BTreeMap<u32, Entry>,
    trailers: &mut Vec<Vec<(Vec<u8>, Value)>>,
    visited: &mut HashSet<usize>,
) -> Result<()> {
    if !visited.insert(offset) || visited.len() > 64 {
        return Ok(());
    }
    let mut local: BTreeMap<u32, Entry> = BTreeMap::new();
    let trailer = read_xref_section(data, offset, &mut local)?;
    // `Ok(None)` = key absent; present-but-not-a-non-negative-
    // integer (negative, fractional, name, `12 0 R`) is corrupt,
    // not silently absent.
    let trailer_offset = |dict: &Vec<(Vec<u8>, Value)>, key: &[u8]| -> Result<Option<usize>> {
        match dict_get(dict, key) {
            None => Ok(None),
            Some(v) => v
                .as_int()
                .and_then(|n| usize::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| {
                    corrupt(format!(
                        "trailer /{} is not a non-negative integer byte offset",
                        String::from_utf8_lossy(key)
                    ))
                }),
        }
    };
    let mut first_error: Option<DecryptError> = None;
    let mut xref_stm = match trailer_offset(&trailer, b"XRefStm") {
        Ok(v) => v,
        Err(e) => {
            first_error.get_or_insert(e);
            None
        }
    };
    let prev = match trailer_offset(&trailer, b"Prev") {
        Ok(v) => v,
        Err(e) => {
            first_error.get_or_insert(e);
            None
        }
    };
    trailers.push(trailer);
    let mut companion_prev = None;
    let mut companion_seen: HashSet<usize> = HashSet::from([offset]);
    while let Some(at) = xref_stm.take() {
        if companion_seen.contains(&at) {
            first_error.get_or_insert(corrupt(format!(
                "hybrid /XRefStm at byte {at} points back at a section \
                 already in this revision (self-pointer or cycle)"
            )));
            break;
        }
        if visited.contains(&at) || visited.len() > 64 {
            break;
        }
        companion_seen.insert(at);
        visited.insert(at);
        let mut pos = at;
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if data[pos.min(data.len())..].starts_with(b"xref") {
            first_error.get_or_insert(corrupt(format!(
                "hybrid /XRefStm at byte {at} points at a classic \
                 cross-reference table, not a cross-reference stream"
            )));
            break;
        }
        match read_xref_section(data, at, entries) {
            Ok(companion) => {
                match trailer_offset(&companion, b"XRefStm") {
                    Ok(v) => xref_stm = v,
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
                match trailer_offset(&companion, b"Prev") {
                    Ok(v) => companion_prev = companion_prev.or(v),
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
                trailers.push(companion);
            }
            Err(e) => {
                let msg = match e {
                    DecryptError::Corrupt(m) => m,
                    other => other.to_string(),
                };
                first_error.get_or_insert(corrupt(format!("hybrid /XRefStm at byte {at}: {msg}")));
                break;
            }
        }
    }
    for (num, entry) in local {
        entries.entry(num).or_insert(entry);
    }
    if entries.len() > 4_000_000 {
        return Err(corrupt(
            "cross-reference chain claims too many entries in total",
        ));
    }
    for next in [prev, companion_prev].into_iter().flatten() {
        if let Err(e) = read_xref_chain(data, next, entries, trailers, visited) {
            first_error.get_or_insert(e);
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Read a single xref section (table or stream) at `offset`
/// into `entries` (first entry for a number wins) and return
/// its trailer dictionary.
fn read_xref_section(
    data: &[u8],
    offset: usize,
    entries: &mut BTreeMap<u32, Entry>,
) -> Result<Vec<(Vec<u8>, Value)>> {
    if offset >= data.len() {
        return Err(corrupt("cross-reference offset past end of file"));
    }
    let mut lex = Lexer::new(data, offset);
    lex.skip_ws();
    let trailer = if data[lex.pos..].starts_with(b"xref") {
        lex.pos += 4;
        loop {
            lex.skip_ws();
            if data[lex.pos..].starts_with(b"trailer") {
                lex.pos += "trailer".len();
                break;
            }
            let first: u32 = lex
                .keyword()
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| corrupt("bad xref section start"))?;
            let count: u32 = lex
                .keyword()
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| corrupt("bad xref section count"))?;
            if count > 4_000_000 || entries.len().saturating_add(count as usize) > 4_000_000 {
                return Err(corrupt("xref section claims too many entries"));
            }
            if first.checked_add(count).is_none() {
                return Err(corrupt("xref section overflows the object-number space"));
            }
            for i in 0..count {
                let off: usize = lex
                    .keyword()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| corrupt("bad xref entry offset"))?;
                let gen: u16 = lex
                    .keyword()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| corrupt("bad xref entry generation"))?;
                let kind = lex
                    .keyword()
                    .ok_or_else(|| corrupt("bad xref entry kind"))?;
                let entry = match kind.as_str() {
                    "n" => Entry::Normal { offset: off, gen },
                    "f" => Entry::Free,
                    other => return Err(corrupt(format!("bad xref entry kind {other:?}"))),
                };
                entries.entry(first + i).or_insert(entry);
            }
        }
        match lex.value(0)? {
            Value::Dict(d) => d,
            _ => return Err(corrupt("xref trailer is not a dictionary")),
        }
    } else {
        // Cross-reference stream (never encrypted itself).
        let (_num, obj) = parse_indirect(data, lex.pos, &|_| None)?;
        let dict = obj
            .value
            .as_dict()
            .ok_or_else(|| corrupt("startxref does not point at an xref table or stream"))?
            .to_vec();
        let stream = obj
            .stream
            .ok_or_else(|| corrupt("xref stream object has no stream body"))?;
        let w: Vec<usize> = match dict_get(&dict, b"W") {
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| v.as_int().and_then(|n| usize::try_from(n).ok()))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| corrupt("xref stream has invalid /W"))?,
            _ => return Err(corrupt("xref stream missing /W")),
        };
        if w.len() != 3 || w.iter().any(|&width| width > 8) || w.iter().sum::<usize>() == 0 {
            return Err(corrupt("xref stream has invalid /W"));
        }
        let entry_len: usize = w.iter().sum();
        // /Size is required and must be a non-negative integer;
        // a present-but-invalid /Index (non-array, empty, odd,
        // non-integer entries) is corrupt, never a silent
        // [0 /Size] default -- mirroring the scan layer.
        let size = match dict_get(&dict, b"Size") {
            Some(v) => v
                .as_int()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| corrupt("xref stream /Size is not a non-negative integer"))?,
            None => return Err(corrupt("xref stream missing /Size")),
        };
        let index: Vec<(usize, usize)> = match dict_get(&dict, b"Index") {
            Some(Value::Array(items)) => {
                let nums: Vec<usize> = items
                    .iter()
                    .map(|v| v.as_int().and_then(|n| usize::try_from(n).ok()))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| corrupt("xref stream has invalid /Index"))?;
                if nums.is_empty() || nums.len() % 2 != 0 {
                    return Err(corrupt("xref stream has invalid /Index"));
                }
                nums.chunks_exact(2).map(|p| (p[0], p[1])).collect()
            }
            Some(_) => return Err(corrupt("xref stream has invalid /Index")),
            None => vec![(0, size)],
        };
        let mut total: usize = 0;
        for (first, count) in &index {
            total = total
                .checked_add(*count)
                .ok_or_else(|| corrupt("xref stream /Index counts overflow"))?;
            if first
                .checked_add(*count)
                .is_none_or(|end| end > u32::MAX as usize + 1)
            {
                return Err(corrupt(
                    "xref stream /Index overflows the object-number space",
                ));
            }
        }
        if total > 4_000_000 || entries.len().saturating_add(total) > 4_000_000 {
            return Err(corrupt("xref stream claims too many entries"));
        }
        let needed = total
            .checked_mul(entry_len)
            .ok_or_else(|| corrupt("xref stream size overflows"))?;
        // Reuse the scan layer's strict FlateDecode+predictor
        // decode; it takes the dictionary as text.
        let mut dict_text = Vec::new();
        write_value(&mut dict_text, &Value::Dict(dict.clone()));
        let decoded =
            crate::scan::decode_stream_strict(&String::from_utf8_lossy(&dict_text), &stream)
                .map_err(|e| corrupt(format!("xref stream: {e}")))?;
        if decoded.len() < needed {
            return Err(corrupt("xref stream truncated"));
        }
        let field = |bytes: &[u8], width: usize, default: u64| -> u64 {
            if width == 0 {
                return default;
            }
            bytes[..width]
                .iter()
                .fold(0u64, |v, &b| (v << 8) | b as u64)
        };
        let mut at = 0usize;
        for (first, count) in index {
            for i in 0..count {
                let e = &decoded[at..at + entry_len];
                at += entry_len;
                let kind = field(e, w[0], 1);
                let f2 = field(&e[w[0]..], w[1], 0);
                let f3 = field(&e[w[0] + w[1]..], w[2], 0);
                // Checked casts: field widths may be 8 bytes,
                // and truncating a hostile stream/index/generation
                // would wrap it onto a different object instead
                // of refusing the entry (scan layer parity).
                let entry = match kind {
                    0 => Entry::Free,
                    1 => Entry::Normal {
                        offset: usize::try_from(f2)
                            .map_err(|_| corrupt("xref stream offset is too large"))?,
                        gen: u16::try_from(f3)
                            .map_err(|_| corrupt("xref stream generation is too large"))?,
                    },
                    2 => Entry::Compressed {
                        stm: u32::try_from(f2).map_err(|_| {
                            corrupt("xref stream object-stream number is too large")
                        })?,
                        index: u32::try_from(f3)
                            .map_err(|_| corrupt("xref stream index is too large"))?,
                    },
                    other => {
                        return Err(corrupt(format!(
                            "xref stream entry has unknown type {other}"
                        )))
                    }
                };
                entries.entry((first + i) as u32).or_insert(entry);
            }
        }
        dict
    };
    Ok(trailer)
}

/// Scan-for-objects fallback (broken/absent xref): every
/// `N G obj` at a line boundary, later revisions win, plus
/// trailer dictionaries recovered from raw text.
fn plain_scan(data: &[u8]) -> (BTreeMap<u32, RawObject>, Vec<Vec<(Vec<u8>, Value)>>) {
    let mut objects = BTreeMap::new();
    let mut i = 0;
    // Total bytes lexed across failed candidates. A file of
    // unterminated `N 0 obj << /A [1 1 1 ...` headers makes
    // every candidate lex to EOF before failing: retrying at
    // each header is quadratic. Successful objects jump past
    // their extent, so only failures charge the budget; past
    // it the fallback stops (the xref path, when present, has
    // already supplied the real objects).
    let mut failure_budget = data.len().saturating_mul(4).saturating_add(1 << 20);
    while i < data.len() {
        if data[i].is_ascii_digit() && (i == 0 || matches!(data[i - 1], b'\n' | b'\r')) {
            let (result, consumed) = parse_indirect_end_pos(data, i, &|_| None);
            match result {
                Ok((num, obj, end)) => {
                    objects.insert(num, obj);
                    // Jump past this object: reparsing every digit
                    // line inside its stream is quadratic on a
                    // hostile file.
                    i = end.max(i + 1);
                    continue;
                }
                Err(_) => {
                    failure_budget = failure_budget.saturating_sub(consumed);
                    if failure_budget == 0 {
                        break;
                    }
                }
            }
        }
        i += 1;
    }
    let mut trailers = Vec::new();
    let mut from = 0;
    while let Some(rel) = find_bytes(&data[from..], b"trailer") {
        let at = from + rel + "trailer".len();
        let mut lex = Lexer::new(data, at);
        if let Ok(Value::Dict(d)) = lex.value(0) {
            trailers.push(d);
            if trailers.len() > 64 {
                trailers.remove(0);
            }
        }
        from = at;
    }
    trailers.reverse();
    (objects, trailers)
}

fn parse_structure(data: &[u8]) -> Structure {
    let mut entries = BTreeMap::new();
    let mut trailers = Vec::new();
    let mut visited_offsets = HashSet::new();
    for offset in startxref_candidates(data) {
        let mut visited = HashSet::new();
        let _ = read_xref_chain(data, offset, &mut entries, &mut trailers, &mut visited);
        if !entries.is_empty() || !trailers.is_empty() {
            visited_offsets = visited;
            break;
        }
    }
    // Linearized file whose xref chain never reached one of
    // its two sections: recover it via the linearization
    // dictionary (same fill as the scan layer), so an
    // encrypted linearized file does not lose pages.
    if let Some(lin) = crate::linearized::validate_linearized(data) {
        for section in [lin.first_xref_offset, lin.main_section_offset]
            .into_iter()
            .flatten()
        {
            if !visited_offsets.contains(&section) {
                let _ = read_xref_chain(
                    data,
                    section,
                    &mut entries,
                    &mut trailers,
                    &mut visited_offsets,
                );
            }
        }
    }
    // The plain scan is only needed when the file might be
    // encrypted (a trailer says so, the xref chain gave us no
    // trailer, or an /Encrypt token exists somewhere the chain
    // did not reach). Unencrypted files return before paying
    // for a second full object parse on every open.
    let might_be_encrypted = trailers.is_empty()
        || trailers.iter().any(|t| dict_get(t, b"Encrypt").is_some())
        || find_bytes(data, b"/Encrypt").is_some();
    let (plain, recovered) = if might_be_encrypted {
        plain_scan(data)
    } else {
        (BTreeMap::new(), Vec::new())
    };
    if trailers.is_empty() {
        trailers = recovered;
    }
    Structure {
        entries,
        trailers,
        plain,
    }
}

impl Structure {
    fn trailer_value(&self, key: &[u8]) -> Option<&Value> {
        self.trailers.iter().find_map(|t| dict_get(t, key))
    }

    /// The effective `/Encrypt` value: any non-null entry in
    /// any trailer wins (newest trailer first, first non-null
    /// within it), mirroring the scan/bake layers. Duplicate
    /// keys are undefined by the spec, and a planted
    /// `/Encrypt null` after the real dictionary must not mask
    /// encryption here while the scan layer reports it.
    fn encrypt_value(&self) -> Option<&Value> {
        self.trailers.iter().find_map(|t| {
            t.iter()
                .find(|(k, v)| k == b"Encrypt" && !matches!(v, Value::Null))
                .map(|(_, v)| v)
        })
    }

    /// Resolve an indirect object (xref entry first, then the
    /// plain-scan fill), with indirect `/Length` support.
    fn object(&self, data: &[u8], num: u32) -> Option<RawObject> {
        if let Some(Entry::Normal { offset, .. }) = self.entries.get(&num) {
            let length_of = |n: u32| -> Option<usize> {
                // One level: a Length object is a plain integer.
                if let Some(Entry::Normal { offset, .. }) = self.entries.get(&n) {
                    if let Ok((_, obj)) = parse_indirect(data, *offset, &|_| None) {
                        return obj.value.as_int().and_then(|v| usize::try_from(v).ok());
                    }
                }
                self.plain
                    .get(&n)
                    .and_then(|o| o.value.as_int())
                    .and_then(|v| usize::try_from(v).ok())
            };
            if let Ok((found, obj)) = parse_indirect(data, *offset, &length_of) {
                if found == num {
                    return Some(obj);
                }
            }
        }
        self.plain.get(&num).cloned()
    }
}

// ---------------------------------------------------------- primitives

/// MD5 (RFC 1321). Legacy-file reading only: the Standard
/// handler's R2-R4 key derivation is defined over MD5.
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let m: Vec<u32> = chunk
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// RC4 stream cipher (RFC 6229). Symmetric; legacy reading
/// and the encrypted sample generator only.
pub(crate) fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255u8).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    data.iter()
        .map(|&byte| {
            i = (i + 1) % 256;
            j = (j + s[i] as usize) % 256;
            s.swap(i, j);
            byte ^ s[(s[i] as usize + s[j] as usize) % 256]
        })
        .collect()
}

/// AES-CBC decrypt with PKCS#7 unpadding (foundation AES).
fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let aes = foundation::aes::Aes::new(key).ok_or_else(|| corrupt("invalid AES key length"))?;
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(corrupt("AES ciphertext is not a multiple of 16 bytes"));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let block: [u8; 16] = chunk.try_into().unwrap();
        let plain = aes.decrypt_block(&block);
        out.extend(plain.iter().zip(prev.iter()).map(|(p, q)| p ^ q));
        prev = block;
    }
    let pad = *out.last().unwrap() as usize;
    if pad == 0
        || pad > 16
        || pad > out.len()
        || out[out.len() - pad..].iter().any(|&b| b as usize != pad)
    {
        return Err(corrupt("AES padding check failed"));
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// AES-CBC decrypt without padding removal (R5/R6 `/UE` and
/// `/OE` store exactly 32 bytes: the file key itself).
fn aes_cbc_decrypt_raw(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let aes = foundation::aes::Aes::new(key).ok_or_else(|| corrupt("invalid AES key length"))?;
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(corrupt("AES ciphertext is not a multiple of 16 bytes"));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let block: [u8; 16] = chunk.try_into().unwrap();
        let plain = aes.decrypt_block(&block);
        out.extend(plain.iter().zip(prev.iter()).map(|(p, q)| p ^ q));
        prev = block;
    }
    Ok(out)
}

/// AES-CBC encrypt with PKCS#7 padding (test fixtures).
#[cfg(test)]
pub(crate) fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let aes = foundation::aes::Aes::new(key).expect("valid AES key length");
    let pad = 16 - (data.len() % 16);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.chunks_exact(16) {
        let block: [u8; 16] = std::array::from_fn(|i| chunk[i] ^ prev[i]);
        prev = aes.encrypt_block(&block);
        out.extend_from_slice(&prev);
    }
    out
}

// ---------------------------------------------------------- Standard handler

/// ISO 32000 password padding string.
pub(crate) const PASSWORD_PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

pub(crate) fn pad_password(password: &[u8]) -> [u8; 32] {
    // Truncate to 32, then append padding-string bytes from
    // the start (not overlay them at their original offsets).
    let mut out = [0u8; 32];
    let take = password.len().min(32);
    out[..take].copy_from_slice(&password[..take]);
    out[take..].copy_from_slice(&PASSWORD_PADDING[..32 - take]);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Identity,
    Rc4,
    Aes128,
    Aes256,
}

impl Cipher {
    fn label(self) -> &'static str {
        match self {
            Cipher::Identity => "Identity",
            Cipher::Rc4 => "RC4",
            Cipher::Aes128 => "AES-128",
            Cipher::Aes256 => "AES-256",
        }
    }
}

struct Handler {
    info: EncryptionInfo,
    file_key: Vec<u8>,
    string_cipher: Cipher,
    stream_cipher: Cipher,
    /// `/EFF` cipher for embedded-file streams.
    embedded_cipher: Cipher,
    /// Every `/CF` entry by name, for per-stream `/Crypt`
    /// selections. A malformed entry is stored as its error
    /// and only refuses a stream that actually names it; an
    /// unused bad entry must not block the document.
    crypt_filters: Vec<(Vec<u8>, Result<(Cipher, AuthEvent)>)>,
}

/// When a crypt filter's password authentication happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthEvent {
    DocOpen,
    EfOpen,
}

impl Handler {
    /// Decrypt one string/stream body for object `num`/`gen`.
    fn decrypt(&self, cipher: Cipher, num: u32, gen: u16, data: &[u8]) -> Result<Vec<u8>> {
        match cipher {
            Cipher::Identity => Ok(data.to_vec()),
            Cipher::Rc4 => Ok(rc4(&self.object_key(num, gen, false), data)),
            Cipher::Aes128 => {
                if data.len() < 16 {
                    return Err(corrupt("AES-128 object too short for its IV"));
                }
                let (iv, body) = data.split_at(16);
                aes_cbc_decrypt(
                    &self.object_key(num, gen, true),
                    iv.try_into().unwrap(),
                    body,
                )
            }
            Cipher::Aes256 => {
                if data.len() < 16 {
                    return Err(corrupt("AES-256 object too short for its IV"));
                }
                let (iv, body) = data.split_at(16);
                aes_cbc_decrypt(&self.file_key, iv.try_into().unwrap(), body)
            }
        }
    }

    /// Algorithm 1 object key (R2-R4): MD5 of file key, object
    /// number (3 LE bytes), generation (2 LE bytes), plus the
    /// `sAlT` suffix for AESV2.
    fn object_key(&self, num: u32, gen: u16, aes: bool) -> Vec<u8> {
        let mut input = self.file_key.clone();
        input.extend_from_slice(&num.to_le_bytes()[..3]);
        input.extend_from_slice(&gen.to_le_bytes());
        if aes {
            input.extend_from_slice(b"sAlT");
        }
        let digest = md5(&input);
        let len = (self.file_key.len() + 5).min(16);
        digest[..len].to_vec()
    }

    /// Per-stream `/Filter /Crypt` selection (ISO 32000
    /// §7.4.10): `Ok(Some((cipher, index)))` when the stream
    /// dictionary carries a Crypt filter at `index` in its
    /// `/Filter` array (0 for a lone name), with the cipher
    /// named by its `/DecodeParms /Name` (default
    /// `/Identity`); `Ok(None)` when it carries none, so the
    /// caller falls back to `/EFF`/`/StmF`. A Crypt filter
    /// whose name is unknown, malformed, or `/EFOpen` is
    /// refused by name: decrypting it under `/StmF` anyway
    /// would report garbage (or plaintext) as a clean
    /// rewrite. `resolve` dereferences indirect `/Filter` /
    /// `/DecodeParms` values through the object map.
    fn stream_crypt(
        &self,
        dict: &[(Vec<u8>, Value)],
        resolve: &dyn Fn(u32) -> Option<Value>,
    ) -> Result<Option<(Cipher, usize, Vec<Vec<u8>>)>> {
        fn deref(value: &Value, resolve: &dyn Fn(u32) -> Option<Value>) -> Option<Value> {
            let mut current = value.clone();
            for _ in 0..8 {
                match current {
                    Value::Ref(num, _) => current = resolve(num)?,
                    other => return Some(other),
                }
            }
            None
        }
        let Some(filter) = dict_get(dict, b"Filter") else {
            return Ok(None);
        };
        let filter = deref(filter, resolve)
            .ok_or_else(|| corrupt("stream /Filter reference cannot be resolved"))?;
        let names: Vec<Vec<u8>> = match &filter {
            Value::Name(name) => vec![name.clone()],
            Value::Array(items) => {
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    match deref(item, resolve) {
                        Some(Value::Name(name)) => names.push(name),
                        _ => return Err(corrupt("stream /Filter array holds a non-name entry")),
                    }
                }
                names
            }
            _ => return Err(corrupt("stream /Filter is not a name or array of names")),
        };
        let crypt_at: Vec<usize> = names
            .iter()
            .enumerate()
            .filter(|(_, n)| n.as_slice() == b"Crypt")
            .map(|(i, _)| i)
            .collect();
        let index = match crypt_at.as_slice() {
            [] => return Ok(None),
            [index] => *index,
            _ => return Err(corrupt("stream /Filter lists /Crypt more than once")),
        };
        // The Crypt filter's decode parms: absent/null means
        // the default /Name /Identity.
        let parms = match (dict_get(dict, b"DecodeParms"), dict_get(dict, b"DP")) {
            (Some(_), Some(_)) => return Err(corrupt("stream carries both /DecodeParms and /DP")),
            (Some(v), None) | (None, Some(v)) => Some(v),
            (None, None) => None,
        };
        let parms_dict: Option<Vec<(Vec<u8>, Value)>> = match parms {
            None => None,
            Some(value) => {
                let value = deref(value, resolve)
                    .ok_or_else(|| corrupt("stream /DecodeParms reference cannot be resolved"))?;
                match value {
                    Value::Null => None,
                    Value::Dict(d) => {
                        if names.len() > 1 {
                            return Err(corrupt(
                                "stream /DecodeParms dictionary does not align \
                                 with its /Filter array",
                            ));
                        }
                        Some(d)
                    }
                    Value::Array(items) => {
                        if items.len() != names.len() {
                            return Err(corrupt(
                                "stream /DecodeParms array does not align \
                                 with its /Filter array",
                            ));
                        }
                        match deref(&items[index], resolve) {
                            Some(Value::Null) => None,
                            Some(Value::Dict(d)) => Some(d),
                            _ => {
                                return Err(corrupt(
                                    "Crypt filter decode parms are not a dictionary",
                                ))
                            }
                        }
                    }
                    _ => return Err(corrupt("stream /DecodeParms is not a dictionary")),
                }
            }
        };
        let name: &[u8] = match parms_dict.as_ref().and_then(|d| dict_get(d, b"Name")) {
            None => b"Identity",
            Some(value) => value
                .as_name()
                .ok_or_else(|| corrupt("Crypt filter /Name is not a name"))?,
        };
        let remaining: Vec<Vec<u8>> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, n)| n.clone())
            .collect();
        if name == b"Identity" {
            return Ok(Some((Cipher::Identity, index, remaining)));
        }
        match self.crypt_filters.iter().find(|(n, _)| n == name) {
            Some((_, Ok((cipher, AuthEvent::DocOpen)))) => Ok(Some((*cipher, index, remaining))),
            Some((_, Ok((_, AuthEvent::EfOpen)))) => Err(unsupported(format!(
                "stream /Crypt filter /{} has AuthEvent /EFOpen (deferred \
                 embedded-file authentication is not implemented)",
                String::from_utf8_lossy(name)
            ))),
            Some((_, Err(e))) => Err(e.clone()),
            None => Err(corrupt(format!(
                "stream /Crypt filter /{} is missing from /CF",
                String::from_utf8_lossy(name)
            ))),
        }
    }
}

/// Object numbers that are embedded-file streams, by
/// filespec `/EF` reference (`/F` / `/UF`), wherever the
/// filespec sits (name tree, `/AF`, annotation). A stream
/// may also declare `/Type /EmbeddedFile` itself; the
/// caller checks both, since producers omit the type.
fn embedded_file_refs(objects: &BTreeMap<u32, RawObject>) -> HashSet<u32> {
    let mut refs = HashSet::new();
    let mut stack: Vec<&Value> = objects.values().map(|o| &o.value).collect();
    while let Some(value) = stack.pop() {
        match value {
            Value::Dict(entries) => {
                for (key, val) in entries {
                    if key == b"EF" {
                        let ef_dict = match val {
                            Value::Dict(d) => Some(d.as_slice()),
                            Value::Ref(num, _) => objects.get(num).and_then(|o| o.value.as_dict()),
                            _ => None,
                        };
                        if let Some(ef) = ef_dict {
                            for slot in [b"F".as_slice(), b"UF".as_slice()] {
                                if let Some(Value::Ref(num, _)) = dict_get(ef, slot) {
                                    refs.insert(*num);
                                }
                            }
                        }
                    }
                    stack.push(val);
                }
            }
            Value::Array(items) => stack.extend(items.iter()),
            _ => {}
        }
    }
    refs
}

/// Algorithm 2 file key from a (padded) user password, R2-R4.
fn file_key_r234(
    padded_password: &[u8; 32],
    owner_entry: &[u8],
    permissions: i32,
    id0: &[u8],
    revision: i64,
    key_len: usize,
    encrypt_metadata: bool,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(padded_password);
    input.extend_from_slice(&owner_entry[..owner_entry.len().min(32)]);
    input.extend_from_slice(&permissions.to_le_bytes());
    input.extend_from_slice(id0);
    if revision >= 4 && !encrypt_metadata {
        input.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    }
    let mut digest = md5(&input);
    if revision >= 3 {
        for _ in 0..50 {
            digest = md5(&digest[..key_len]);
        }
    }
    digest[..key_len].to_vec()
}

/// User-password check value (Algorithm 4/5): what `/U`
/// should start with for this file key.
fn user_entry_r234(file_key: &[u8], id0: &[u8], revision: i64) -> Vec<u8> {
    if revision == 2 {
        rc4(file_key, &PASSWORD_PADDING)
    } else {
        let mut input = PASSWORD_PADDING.to_vec();
        input.extend_from_slice(id0);
        let mut value = md5(&input).to_vec();
        for i in 0..20u8 {
            let key: Vec<u8> = file_key.iter().map(|b| b ^ i).collect();
            value = rc4(&key, &value);
        }
        value
    }
}

/// Recover the padded user password from `/O` with an owner
/// password candidate (Algorithm 3, inverse).
fn recover_user_password(
    owner_password: &[u8],
    owner_entry: &[u8],
    revision: i64,
    key_len: usize,
) -> [u8; 32] {
    let mut digest = md5(&pad_password(owner_password));
    if revision >= 3 {
        for _ in 0..50 {
            digest = md5(&digest);
        }
    }
    let key = &digest[..key_len];
    let mut value = owner_entry[..owner_entry.len().min(32)].to_vec();
    if revision == 2 {
        value = rc4(key, &value);
    } else {
        for i in (0..20u8).rev() {
            let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
            value = rc4(&k, &value);
        }
    }
    let mut out = [0u8; 32];
    out[..value.len()].copy_from_slice(&value);
    out
}

/// Compute `/O`, `/U` and the file key for a new R3/R4-style
/// document (encrypted sample generator; also the test
/// fixture encryptor's core).
pub(crate) fn entries_r234(
    user_password: &[u8],
    owner_password: &[u8],
    permissions: i32,
    id0: &[u8],
    revision: i64,
    key_len: usize,
    encrypt_metadata: bool,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // /O: RC4 of the padded user password under the owner key.
    let mut digest = md5(&pad_password(owner_password));
    if revision >= 3 {
        for _ in 0..50 {
            digest = md5(&digest);
        }
    }
    let owner_key = &digest[..key_len];
    let mut o = pad_password(user_password).to_vec();
    if revision == 2 {
        o = rc4(owner_key, &o);
    } else {
        for i in 0..20u8 {
            let k: Vec<u8> = owner_key.iter().map(|b| b ^ i).collect();
            o = rc4(&k, &o);
        }
    }
    let file_key = file_key_r234(
        &pad_password(user_password),
        &o,
        permissions,
        id0,
        revision,
        key_len,
        encrypt_metadata,
    );
    let mut u = user_entry_r234(&file_key, id0, revision);
    if revision >= 3 {
        u.extend_from_slice(&[0u8; 16]); // arbitrary padding to 32
    }
    (o, u, file_key)
}

/// Algorithm 2.B iterative hash (R6). `variant` selects the
/// round-counting interpretation; authentication against the
/// stored `/U`/`/O` hash decides which is right, so trying
/// the plausible variants can never false-accept.
fn hash_r6(password: &[u8], salt: &[u8], user_key: &[u8], variant: u32) -> [u8; 32] {
    let mut input = Vec::new();
    input.extend_from_slice(password);
    input.extend_from_slice(salt);
    input.extend_from_slice(user_key);
    let mut k = foundation::crypto::sha256(&input).to_vec();
    let mut round = 0u32;
    loop {
        let mut k1 = Vec::with_capacity((password.len() + k.len() + user_key.len()) * 64);
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(user_key);
        }
        let aes = foundation::aes::Aes::new(&k[..16]).expect("16-byte key");
        let mut e = Vec::with_capacity(k1.len());
        let mut prev: [u8; 16] = k[16..32].try_into().unwrap();
        for chunk in k1.chunks_exact(16) {
            let block: [u8; 16] = std::array::from_fn(|i| chunk[i] ^ prev[i]);
            prev = aes.encrypt_block(&block);
            e.extend_from_slice(&prev);
        }
        let hash_choice = e[..16].iter().map(|&b| b as usize).sum::<usize>() % 3;
        k = match hash_choice {
            0 => foundation::crypto::sha256(&e).to_vec(),
            1 => foundation::crypto::sha384(&e).to_vec(),
            _ => foundation::crypto::sha512(&e).to_vec(),
        };
        round += 1;
        // Spec: at least 64 rounds, then stop when the last
        // byte of E is <= round - 32. Variant 1 counts the
        // first round as round 0 (one extra minimum round).
        let (min_rounds, offset) = if variant == 0 { (64, 32) } else { (65, 33) };
        if round >= min_rounds && (*e.last().unwrap() as u32) <= round - offset {
            break;
        }
        if round > 10_000 {
            break; // unreachable in practice; bounds hostile input
        }
    }
    k[..32].try_into().unwrap()
}

/// R5/R6 password hash: SHA-256 for R5, Algorithm 2.B for R6.
fn hash_r56(
    revision: i64,
    password: &[u8],
    salt: &[u8],
    user_key: &[u8],
    variant: u32,
) -> [u8; 32] {
    if revision == 5 {
        let mut input = Vec::new();
        input.extend_from_slice(password);
        input.extend_from_slice(salt);
        input.extend_from_slice(user_key);
        foundation::crypto::sha256(&input)
    } else {
        hash_r6(password, salt, user_key, variant)
    }
}

/// Resolve one named crypt filter from `/CF` (or the
/// built-in `/Identity`) for `/V 4`/`/V 5`. A `/CFM` that
/// does not belong to this `/V` (AESV3 is `/V 5`-only;
/// V2/AESV2 are `/V 4`-only), an unknown `/AuthEvent`, or a
/// crypt-filter `/Length` disagreeing with the cipher's key
/// length are refused, never defaulted: defaulting would
/// report a cipher the file does not declare and decrypt
/// (or not) under it. `key_len` is the file-key length in
/// bytes. The `/AuthEvent` is returned, not judged here:
/// `/EFOpen` is only a refusal where the filter would have
/// to decrypt at document open.
fn crypt_filter_named(
    dict: &[(Vec<u8>, Value)],
    name: &[u8],
    version: i64,
    key_len: usize,
) -> Result<(Cipher, AuthEvent)> {
    if name == b"Identity" {
        return Ok((Cipher::Identity, AuthEvent::DocOpen));
    }
    let cf = dict_get(dict, b"CF")
        .and_then(Value::as_dict)
        .ok_or_else(|| {
            corrupt(format!(
                "crypt filter /{} named but /CF missing",
                String::from_utf8_lossy(name)
            ))
        })?;
    let filter = dict_get(cf, name).and_then(Value::as_dict).ok_or_else(|| {
        corrupt(format!(
            "crypt filter /{} missing from /CF",
            String::from_utf8_lossy(name)
        ))
    })?;
    let event = match dict_get(filter, b"AuthEvent") {
        None => AuthEvent::DocOpen,
        Some(event) => match event.as_name() {
            Some(b"DocOpen") => AuthEvent::DocOpen,
            Some(b"EFOpen") => AuthEvent::EfOpen,
            Some(other) => {
                return Err(unsupported(format!(
                    "crypt filter AuthEvent /{} (only /DocOpen decrypts at open)",
                    String::from_utf8_lossy(other)
                )))
            }
            None => return Err(corrupt("crypt filter /AuthEvent is not a name")),
        },
    };
    let cipher = match dict_get(filter, b"CFM").and_then(Value::as_name) {
        Some(b"None") => Cipher::Identity,
        Some(b"V2") if version == 4 => Cipher::Rc4,
        Some(b"AESV2") if version == 4 => Cipher::Aes128,
        Some(b"AESV3") if version == 5 => Cipher::Aes256,
        Some(b"V2") | Some(b"AESV2") | Some(b"AESV3") => {
            return Err(unsupported(format!(
                "crypt filter method does not belong to /V {version}"
            )))
        }
        Some(other) => {
            return Err(unsupported(format!(
                "crypt filter method /{}",
                String::from_utf8_lossy(other)
            )))
        }
        None => return Err(corrupt("crypt filter missing /CFM")),
    };
    if let Some(length) = dict_get(filter, b"Length") {
        let expected = match cipher {
            Cipher::Identity => 0,
            Cipher::Rc4 => key_len as i64,
            Cipher::Aes128 => 16,
            Cipher::Aes256 => 32,
        };
        match length.as_int() {
            Some(n) if n == expected => {}
            _ => {
                return Err(corrupt(format!(
                    "crypt filter /Length disagrees with its cipher (expected {expected} bytes)"
                )))
            }
        }
    }
    Ok((cipher, event))
}

/// Parse one crypt filter selection (`/StrF`, `/StmF` or
/// `/EFF`); `default` applies only when the key is absent
/// (for `/EFF` the caller passes the `/StmF` cipher, the
/// spec default). A selection present but not a name is
/// corrupt, and an `/EFOpen` filter is refused by name:
/// deferred embedded-file authentication cannot be
/// represented by a rewrite that decrypts at open, and
/// silently treating it as `/DocOpen` would demand (or
/// expose) the attachment password at document open.
fn crypt_filter(
    dict: &[(Vec<u8>, Value)],
    key: &[u8],
    default: Cipher,
    version: i64,
    key_len: usize,
) -> Result<Cipher> {
    let Some(selection) = dict_get(dict, key) else {
        return Ok(default);
    };
    let Some(name) = selection.as_name() else {
        return Err(corrupt(format!(
            "/{} is not a crypt filter name",
            String::from_utf8_lossy(key)
        )));
    };
    let (cipher, event) = crypt_filter_named(dict, name, version, key_len)?;
    if event == AuthEvent::EfOpen {
        return Err(unsupported(format!(
            "/{} crypt filter /{} has AuthEvent /EFOpen (deferred \
             embedded-file authentication is not implemented)",
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(name)
        )));
    }
    Ok(cipher)
}

/// Every `/CF` entry resolved by name, for per-stream
/// `/Crypt` selections. Duplicate names keep the last
/// entry, matching `dict_get`. Entries are resolved
/// eagerly but errors are stored, not raised: only a
/// stream that names a bad filter is refused.
fn crypt_filter_table(
    dict: &[(Vec<u8>, Value)],
    version: i64,
    key_len: usize,
) -> Vec<(Vec<u8>, Result<(Cipher, AuthEvent)>)> {
    let mut table: Vec<(Vec<u8>, Result<(Cipher, AuthEvent)>)> = Vec::new();
    if version < 4 {
        return table;
    }
    let Some(cf) = dict_get(dict, b"CF").and_then(Value::as_dict) else {
        return table;
    };
    for (name, _) in cf {
        let resolved = crypt_filter_named(dict, name, version, key_len);
        match table.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = resolved,
            None => table.push((name.clone(), resolved)),
        }
    }
    table
}

/// Authenticate `password` against the encryption dictionary
/// and build the handler. Tries user, then owner.
fn authenticate(dict: &[(Vec<u8>, Value)], id0: &[u8], password: &[u8]) -> Result<Handler> {
    // No Standard handler accepts a password anywhere near
    // this long (R2-R4 truncate at 32 bytes, R5/R6 at 127);
    // refusing here keeps a hostile caller-supplied password
    // out of the R6 hash loop, whose per-round allocation is
    // proportional to password length.
    if password.len() > 8192 {
        return Err(DecryptError::WrongPassword);
    }
    if let Some(sub) = dict_get(dict, b"SubFilter") {
        let _ = sub;
        return Err(unsupported(
            "public-key security handler (/SubFilter) is not implemented",
        ));
    }
    match dict_get(dict, b"Filter") {
        Some(value) => match value.as_name() {
            Some(b"Standard") => {}
            Some(other) => {
                return Err(unsupported(format!(
                    "security handler /{} is not implemented",
                    String::from_utf8_lossy(other)
                )))
            }
            None => return Err(corrupt("/Filter is not a name")),
        },
        None => return Err(corrupt("/Filter missing from encryption dictionary")),
    }
    let version = dict_get(dict, b"V").and_then(Value::as_int).unwrap_or(0);
    let revision = dict_get(dict, b"R").and_then(Value::as_int).unwrap_or(0);
    // /V and /R pair up (R2=/V1, R3=/V2, R4=/V4, R5/R6=/V5);
    // a mismatch would select crypt-filter rules for a
    // handler revision the file does not declare.
    let paired = matches!(
        (revision, version),
        (2, 1) | (3, 2) | (4, 4) | (5, 5) | (6, 5)
    );
    if !paired {
        return Err(unsupported(format!(
            "Standard handler revision R{revision} with /V {version}"
        )));
    }
    // /EFF exists only from /V 4; before that a present
    // entry is a handler this reader does not implement,
    // not a selection to ignore.
    if version < 4 && dict_get(dict, b"EFF").is_some() {
        return Err(unsupported("embedded-file crypt filter (/EFF) before /V 4"));
    }
    // /P feeds the R2-R4 key derivation, so a missing or
    // non-integer value must not silently become 0.
    let permissions = match dict_get(dict, b"P").and_then(Value::as_int) {
        Some(p) if i32::try_from(p).is_ok() => p as i32,
        _ => return Err(corrupt("/P missing or not a 32-bit integer")),
    };
    let encrypt_metadata = match dict_get(dict, b"EncryptMetadata") {
        None | Some(Value::Bool(true)) => true,
        Some(Value::Bool(false)) => false,
        Some(_) => return Err(corrupt("/EncryptMetadata is not a boolean")),
    };
    let entry = |key: &[u8]| -> Result<Vec<u8>> {
        dict_get(dict, key)
            .and_then(Value::as_str)
            .map(|s| s.to_vec())
            .ok_or_else(|| {
                corrupt(format!(
                    "/{} missing from encryption dictionary",
                    String::from_utf8_lossy(key)
                ))
            })
    };

    let (
        file_key,
        key_bits,
        string_cipher,
        stream_cipher,
        embedded_cipher,
        crypt_filters,
        authenticated_as,
    ) = match revision {
        2 | 3 | 4 => {
            if revision == 2 {
                if let Some(bits) = dict_get(dict, b"Length") {
                    if bits.as_int() != Some(40) {
                        return Err(unsupported("key length other than 40 bits at R2"));
                    }
                }
            }
            let key_len = if revision == 2 {
                5
            } else {
                match dict_get(dict, b"Length").and_then(Value::as_int) {
                    Some(bits) if (40..=128).contains(&bits) && bits % 8 == 0 => {
                        (bits / 8) as usize
                    }
                    Some(bits) => return Err(unsupported(format!("key length {bits} bits"))),
                    None => 5,
                }
            };
            let (string_cipher, stream_cipher, embedded_cipher, crypt_filters) = if version >= 4 {
                let string_cipher =
                    crypt_filter(dict, b"StrF", Cipher::Identity, version, key_len)?;
                let stream_cipher =
                    crypt_filter(dict, b"StmF", Cipher::Identity, version, key_len)?;
                // Absent /EFF defaults to the /StmF cipher.
                let embedded_cipher = crypt_filter(dict, b"EFF", stream_cipher, version, key_len)?;
                (
                    string_cipher,
                    stream_cipher,
                    embedded_cipher,
                    crypt_filter_table(dict, version, key_len),
                )
            } else {
                (Cipher::Rc4, Cipher::Rc4, Cipher::Rc4, Vec::new())
            };
            let o = entry(b"O")?;
            let u = entry(b"U")?;
            if o.len() != 32 || u.len() != 32 {
                return Err(corrupt("/O or /U is not exactly 32 bytes"));
            }
            let check = |padded: &[u8; 32]| -> Option<Vec<u8>> {
                let key = file_key_r234(
                    padded,
                    &o,
                    permissions,
                    id0,
                    revision,
                    key_len,
                    encrypt_metadata,
                );
                let expected = user_entry_r234(&key, id0, revision);
                (u[..expected.len()] == expected[..]).then_some(key)
            };
            if let Some(key) = check(&pad_password(password)) {
                let who = if password.is_empty() {
                    "empty user password"
                } else {
                    "user password"
                };
                (
                    key,
                    (key_len * 8) as u32,
                    string_cipher,
                    stream_cipher,
                    embedded_cipher,
                    crypt_filters,
                    who,
                )
            } else {
                let recovered = recover_user_password(password, &o, revision, key_len);
                match check(&recovered) {
                    Some(key) => (
                        key,
                        (key_len * 8) as u32,
                        string_cipher,
                        stream_cipher,
                        embedded_cipher,
                        crypt_filters,
                        "owner password",
                    ),
                    None => return Err(DecryptError::WrongPassword),
                }
            }
        }
        5 | 6 => {
            if let Some(bits) = dict_get(dict, b"Length") {
                if bits.as_int() != Some(256) {
                    return Err(unsupported("key length other than 256 bits at R5/R6"));
                }
            }
            let string_cipher = crypt_filter(dict, b"StrF", Cipher::Aes256, version, 32)?;
            let stream_cipher = crypt_filter(dict, b"StmF", Cipher::Aes256, version, 32)?;
            let embedded_cipher = crypt_filter(dict, b"EFF", stream_cipher, version, 32)?;
            let crypt_filters = crypt_filter_table(dict, version, 32);
            let o = entry(b"O")?;
            let u = entry(b"U")?;
            let oe = entry(b"OE")?;
            let ue = entry(b"UE")?;
            if o.len() != 48 || u.len() != 48 || oe.len() != 32 || ue.len() != 32 {
                return Err(corrupt("/O, /U, /OE or /UE has the wrong length for R5/R6"));
            }
            // Passwords are UTF-8, truncated to 127 bytes.
            let password = &password[..password.len().min(127)];
            let variants: &[u32] = if revision == 5 { &[0] } else { &[0, 1] };
            let mut found = None;
            for &variant in variants {
                // User: hash over validation salt, file key in
                // /UE under a hash over the key salt.
                if hash_r56(revision, password, &u[32..40], &[], variant) == u[..32] {
                    let kek = hash_r56(revision, password, &u[40..48], &[], variant);
                    let file_key = aes_cbc_decrypt_raw(&kek, &[0u8; 16], &ue[..32])?;
                    let who = if password.is_empty() {
                        "empty user password"
                    } else {
                        "user password"
                    };
                    found = Some((file_key, who));
                    break;
                }
                // Owner: hash additionally covers the whole /U.
                if hash_r56(revision, password, &o[32..40], &u[..48], variant) == o[..32] {
                    let kek = hash_r56(revision, password, &o[40..48], &u[..48], variant);
                    let file_key = aes_cbc_decrypt_raw(&kek, &[0u8; 16], &oe[..32])?;
                    found = Some((file_key, "owner password"));
                    break;
                }
            }
            let (file_key, who) = found.ok_or(DecryptError::WrongPassword)?;
            (
                file_key,
                256,
                string_cipher,
                stream_cipher,
                embedded_cipher,
                crypt_filters,
                who,
            )
        }
        other => {
            return Err(unsupported(format!(
                "Standard handler revision R{other} (/V {version})"
            )))
        }
    };

    Ok(Handler {
        info: EncryptionInfo {
            version,
            revision,
            key_bits,
            stream_cipher: stream_cipher.label(),
            string_cipher: string_cipher.label(),
            embedded_cipher: embedded_cipher.label(),
            permissions,
            encrypt_metadata,
            authenticated_as,
        },
        file_key,
        string_cipher,
        stream_cipher,
        embedded_cipher,
        crypt_filters,
    })
}

/// AES-CBC encrypt without padding (fixture `/UE`/`/OE`).
#[cfg(test)]
pub(crate) fn aes_cbc_encrypt_raw(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let aes = foundation::aes::Aes::new(key).expect("valid AES key length");
    assert!(data.len().is_multiple_of(16));
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let block: [u8; 16] = std::array::from_fn(|i| chunk[i] ^ prev[i]);
        prev = aes.encrypt_block(&block);
        out.extend_from_slice(&prev);
    }
    out
}

// ---------------------------------------------------------- rewrite

/// Decrypt `data` if it is an encrypted PDF. `Ok(None)` when
/// no trailer carries `/Encrypt` (including broken-xref files
/// the render/scan layers already handle their own way), so
/// callers can run this unconditionally on open.
pub fn decrypt_pdf(data: &[u8], password: &[u8]) -> Result<Option<DecryptedPdf>> {
    let structure = parse_structure(data);
    // `/Encrypt null` (alone) is how some producers spell
    // "not encrypted"; `encrypt_value` already ignores null
    // entries, including a planted duplicate masking a real
    // encryption dictionary.
    let Some(encrypt_value) = structure.encrypt_value().cloned() else {
        return Ok(None);
    };
    let (encrypt_dict, encrypt_num) = match &encrypt_value {
        Value::Dict(d) => (d.clone(), None),
        Value::Ref(num, _) => {
            let obj = structure
                .object(data, *num)
                .ok_or_else(|| corrupt("encryption dictionary object missing"))?;
            let dict = obj
                .value
                .as_dict()
                .ok_or_else(|| corrupt("encryption dictionary is not a dictionary"))?
                .to_vec();
            (dict, Some(*num))
        }
        _ => return Err(corrupt("/Encrypt is neither a dictionary nor a reference")),
    };
    let id0: Vec<u8> = match structure.trailer_value(b"ID") {
        Some(Value::Array(items)) => items
            .first()
            .and_then(Value::as_str)
            .map(|s| s.to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let handler = authenticate(&encrypt_dict, &id0, password)?;

    // Resolve objects: xref-claimed normal objects first, then
    // object-stream contents, then the plain-scan fill for
    // numbers nothing else claimed (broken xref entries).
    let mut objects: BTreeMap<u32, RawObject> = BTreeMap::new();
    let mut claimed: HashSet<u32> = HashSet::new();
    for (num, entry) in &structure.entries {
        claimed.insert(*num);
        if let Entry::Normal { .. } = entry {
            if let Some(obj) = structure.object(data, *num) {
                objects.insert(*num, obj);
            }
        }
    }
    // Expand object streams (their stream body is encrypted;
    // contained strings are not individually encrypted).
    let objstm_nums: Vec<u32> = {
        let mut nums: Vec<u32> = objects
            .iter()
            .filter(|(_, o)| {
                o.stream.is_some()
                    && o.value.as_dict().is_some_and(|d| {
                        dict_get(d, b"Type").and_then(Value::as_name) == Some(b"ObjStm")
                    })
            })
            .map(|(n, _)| *n)
            .collect();
        for entry in structure.entries.values() {
            if let Entry::Compressed { stm, .. } = entry {
                if !nums.contains(stm) {
                    nums.push(*stm);
                }
            }
        }
        // Hybrid files: an ObjStm only the plain scan found.
        for (num, obj) in &structure.plain {
            if obj.stream.is_some()
                && obj.value.as_dict().is_some_and(|d| {
                    dict_get(d, b"Type").and_then(Value::as_name) == Some(b"ObjStm")
                })
                && !nums.contains(num)
            {
                nums.push(*num);
            }
        }
        nums
    };
    let mut contained: BTreeMap<u32, RawObject> = BTreeMap::new();
    let mut objstm_decoded_total = 0usize;
    for stm in &objstm_nums {
        let Some(obj) = objects.get(stm).or_else(|| structure.plain.get(stm)) else {
            return Err(corrupt(format!(
                "object stream {stm} is referenced by the xref but missing"
            )));
        };
        let dict = obj.value.as_dict().map(|d| d.to_vec()).unwrap_or_default();
        let stream = obj
            .stream
            .as_ref()
            .ok_or_else(|| corrupt(format!("object stream {stm} has no stream body")))?;
        // An object stream may carry its own /Crypt
        // selection; otherwise it decrypts under /StmF.
        let resolve = |num: u32| {
            objects
                .get(&num)
                .or_else(|| structure.plain.get(&num))
                .map(|o| o.value.clone())
        };
        let crypt = handler.stream_crypt(&dict, &resolve)?;
        let cipher = crypt
            .as_ref()
            .map(|(c, _, _)| *c)
            .unwrap_or(handler.stream_cipher);
        let decrypted = handler.decrypt(cipher, *stm, obj.gen, stream)?;
        let mut dict_text = Vec::new();
        let mut decode_dict = dict.clone();
        if let Some((_, index, remaining)) = &crypt {
            strip_crypt_filter(&mut decode_dict, *index, remaining);
        }
        write_value(&mut dict_text, &Value::Dict(decode_dict));
        let remaining = MAX_TOTAL_OBJSTM_DECODED.saturating_sub(objstm_decoded_total);
        if remaining == 0 {
            return Err(corrupt(
                "object streams expand past the global decoded budget",
            ));
        }
        let decoded = crate::scan::decode_stream_strict_capped(
            &String::from_utf8_lossy(&dict_text),
            &decrypted,
            remaining,
        )
        .map_err(|e| corrupt(format!("object stream {stm}: {e}")))?;
        objstm_decoded_total += decoded.len();
        let count = dict_get(&dict, b"N").and_then(Value::as_int).unwrap_or(0);
        let first = dict_get(&dict, b"First")
            .and_then(Value::as_int)
            .unwrap_or(0);
        if count < 0 || first < 0 || first as usize > decoded.len() {
            return Err(corrupt(format!("object stream {stm} has a bad header")));
        }
        // `/N` is producer-controlled: `count * 2` must not
        // overflow before the header-length check can refuse.
        let Some(needed_tokens) = (count as usize).checked_mul(2) else {
            return Err(corrupt(format!("object stream {stm} has a bad header")));
        };
        if count as usize > 1_000_000 {
            return Err(corrupt(format!(
                "object stream {stm} claims too many contained objects"
            )));
        }
        let header = String::from_utf8_lossy(&decoded[..first as usize]).into_owned();
        let tokens: Vec<&str> = header.split_whitespace().collect();
        if tokens.len() < needed_tokens {
            return Err(corrupt(format!("object stream {stm} header truncated")));
        }
        let mut pairs: Vec<(u32, usize)> = Vec::new();
        for i in 0..count as usize {
            let num: u32 = tokens[i * 2]
                .parse()
                .map_err(|_| corrupt(format!("object stream {stm} header corrupt")))?;
            let off: usize = tokens[i * 2 + 1]
                .parse()
                .map_err(|_| corrupt(format!("object stream {stm} header corrupt")))?;
            pairs.push((num, off));
        }
        for (i, (num, off)) in pairs.iter().enumerate() {
            let start = (first as usize).saturating_add(*off);
            let end = pairs
                .get(i + 1)
                .map(|(_, next)| (first as usize).saturating_add(*next))
                .unwrap_or(decoded.len());
            if start > end || end > decoded.len() {
                return Err(corrupt(format!(
                    "object {num} offset in object stream {stm} is out of range"
                )));
            }
            let mut lex = Lexer::new(&decoded[start..end], 0);
            let value = lex.value(0)?;
            contained.entry(*num).or_insert(RawObject {
                gen: 0,
                value,
                stream: None,
            });
        }
    }
    // Contained objects: their strings were never individually
    // encrypted (only the object stream body was), so the
    // string pass below must skip them.
    let mut contained_nums: HashSet<u32> = HashSet::new();
    for (num, obj) in contained {
        if !matches!(structure.entries.get(&num), Some(Entry::Free)) && !objects.contains_key(&num)
        {
            contained_nums.insert(num);
            objects.insert(num, obj);
        }
    }
    for (num, obj) in &structure.plain {
        if !claimed.contains(num) {
            objects.entry(*num).or_insert_with(|| obj.clone());
        }
    }
    // Anything the xref claimed as compressed must have been
    // recovered; silently dropping it would fake a document.
    for (num, entry) in &structure.entries {
        if let Entry::Compressed { stm, .. } = entry {
            if !objects.contains_key(num) {
                return Err(corrupt(format!(
                    "object {num} compressed in object stream {stm} was not recovered"
                )));
            }
        }
    }

    // Decrypt and re-emit as a plain xref-table PDF. Object
    // numbers/generations, Root, Info and ID are preserved;
    // the encryption dictionary, xref streams, object streams
    // and the (now stale) linearization dictionary are dropped.
    let embedded_refs = embedded_file_refs(&objects);
    let version = pdf_version(data);
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    out.extend_from_slice(format!("%PDF-{version}\n%").as_bytes());
    out.extend_from_slice(&[0xE2, 0xE3, 0xCF, 0xD3, b'\n']);
    let mut offsets: BTreeMap<u32, (usize, u16)> = BTreeMap::new();
    for (num, obj) in &objects {
        if Some(*num) == encrypt_num {
            continue;
        }
        let dict = obj.value.as_dict().map(|d| d.to_vec());
        if let Some(dict) = &dict {
            let ty = dict_get(dict, b"Type").and_then(Value::as_name);
            if ty == Some(b"XRef") || ty == Some(b"ObjStm") {
                continue;
            }
            if dict_get(dict, b"Linearized").is_some() {
                continue;
            }
        }
        let mut value = obj.value.clone();
        let mut decrypt_err: Option<DecryptError> = None;
        if !contained_nums.contains(num) {
            map_strings(&mut value, &mut |s| match handler.decrypt(
                handler.string_cipher,
                *num,
                obj.gen,
                s,
            ) {
                Ok(plain) => plain,
                Err(e) => {
                    decrypt_err.get_or_insert(e);
                    s.to_vec()
                }
            });
        }
        if let Some(e) = decrypt_err {
            return Err(e);
        }
        // Cipher for this stream: an explicit /Crypt
        // selection wins, then /EFF for embedded files
        // (typed or /EF-referenced), then /StmF.
        let crypt = match (&obj.stream, &dict) {
            (Some(_), Some(dict)) => {
                let resolve = |n: u32| objects.get(&n).map(|o| o.value.clone());
                handler.stream_crypt(dict, &resolve)?
            }
            _ => None,
        };
        let stream = match &obj.stream {
            Some(raw) => {
                let is_metadata = dict.as_ref().is_some_and(|d| {
                    dict_get(d, b"Type").and_then(Value::as_name) == Some(b"Metadata")
                });
                // Unencrypted metadata: either the dictionary
                // says so (/EncryptMetadata false, R4+), or the
                // stream is plainly XMP already — pre-R4
                // producers (Ghostscript) leave it readable
                // with no flag to say so. Ciphertext starting
                // with an xpacket header is not a real case.
                // An explicit /Crypt selection overrides the
                // heuristic: the file said which filter applies.
                let plain_xmp = raw.starts_with(b"<?xpacket") || raw.starts_with(b"<x:xmpmeta");
                if crypt.is_none() && is_metadata && (!handler.info.encrypt_metadata || plain_xmp) {
                    Some(raw.clone())
                } else {
                    let is_embedded = embedded_refs.contains(num)
                        || dict.as_ref().is_some_and(|d| {
                            dict_get(d, b"Type").and_then(Value::as_name) == Some(b"EmbeddedFile")
                        });
                    let cipher = match &crypt {
                        Some((cipher, _, _)) => *cipher,
                        None if is_embedded => handler.embedded_cipher,
                        None => handler.stream_cipher,
                    };
                    Some(handler.decrypt(cipher, *num, obj.gen, raw)?)
                }
            }
            None => None,
        };
        if let (Some(bytes), Value::Dict(entries)) = (&stream, &mut value) {
            entries.retain(|(k, _)| k != b"Length");
            if let Some((_, index, remaining)) = &crypt {
                strip_crypt_filter(entries, *index, remaining);
            }
            entries.push((b"Length".to_vec(), Value::Number(bytes.len().to_string())));
        }
        offsets.insert(*num, (out.len(), obj.gen));
        out.extend_from_slice(format!("{num} {} obj\n", obj.gen).as_bytes());
        write_value(&mut out, &value);
        if let Some(bytes) = &stream {
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(bytes);
            out.extend_from_slice(b"\nendstream");
        }
        out.extend_from_slice(b"\nendobj\n");
        if out.len() > MAX_DECRYPTED_BYTES {
            return Err(corrupt("decrypted rewrite exceeds the in-memory size cap"));
        }
    }
    if offsets.is_empty() {
        return Err(corrupt("no objects recovered from encrypted PDF"));
    }
    let xref_at = out.len();
    let size = offsets.keys().max().copied().unwrap_or(0).saturating_add(1);
    out.extend_from_slice(b"xref\n");
    let nums: Vec<u32> = offsets.keys().copied().collect();
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        let mut j = i;
        while j + 1 < nums.len() && nums[j + 1] == nums[j] + 1 {
            j += 1;
        }
        out.extend_from_slice(format!("{start} {}\n", j - i + 1).as_bytes());
        for num in &nums[i..=j] {
            let (offset, gen) = offsets[num];
            out.extend_from_slice(format!("{offset:010} {gen:05} n \n").as_bytes());
        }
        i = j + 1;
    }
    let mut trailer = format!("trailer\n<< /Size {size}");
    if let Some(Value::Ref(n, g)) = structure.trailer_value(b"Root") {
        trailer.push_str(&format!(" /Root {n} {g} R"));
    }
    if let Some(Value::Ref(n, g)) = structure.trailer_value(b"Info") {
        trailer.push_str(&format!(" /Info {n} {g} R"));
    }
    if let Some(id) = structure.trailer_value(b"ID") {
        let mut id_bytes = Vec::new();
        write_value(&mut id_bytes, id);
        trailer.push_str(" /ID ");
        trailer.push_str(&String::from_utf8_lossy(&id_bytes));
    }
    trailer.push_str(&format!(" >>\nstartxref\n{xref_at}\n%%EOF\n"));
    out.extend_from_slice(trailer.as_bytes());

    Ok(Some(DecryptedPdf {
        bytes: out,
        info: handler.info,
    }))
}

fn pdf_version(data: &[u8]) -> String {
    if let Some(at) = find_bytes(&data[..data.len().min(1024)], b"%PDF-") {
        let v = String::from_utf8_lossy(&data[at + 5..(at + 8).min(data.len())])
            .trim()
            .to_string();
        if v.len() == 3 && v.as_bytes()[1] == b'.' {
            return v;
        }
    }
    "1.4".into()
}

/// Remove the `/Crypt` filter at `index` from a stream
/// dictionary (the stream body has just been decrypted, so
/// the filter must not be applied again by the reader),
/// keeping the remaining filters and their `/DecodeParms`
/// aligned: dropping the whole parms entry, as a naive
/// strip does, silently changes how the surviving filters
/// (e.g. a predictor-carrying FlateDecode) decode.
fn strip_crypt_filter(
    entries: &mut Vec<(Vec<u8>, Value)>,
    index: usize,
    remaining_names: &[Vec<u8>],
) {
    // Last /Filter wins, matching dict_get.
    let Some(pos) = entries.iter().rposition(|(k, _)| k == b"Filter") else {
        return;
    };
    let remaining = remaining_names.len();
    match &mut entries[pos].1 {
        Value::Array(items) if index < items.len() => {
            items.remove(index);
            if items.len() == 1 {
                let only = items.remove(0);
                entries[pos].1 = only;
            }
        }
        // Indirect /Filter: materialise the surviving
        // filters inline instead of dropping the reference
        // (which would drop them too).
        Value::Ref(..) if remaining == 1 => {
            entries[pos].1 = Value::Name(remaining_names[0].clone());
        }
        Value::Ref(..) if remaining > 1 => {
            entries[pos].1 = Value::Array(
                remaining_names
                    .iter()
                    .map(|n| Value::Name(n.clone()))
                    .collect(),
            );
        }
        Value::Name(n) if n == b"Crypt" => {}
        Value::Ref(..) => {}
        _ => return,
    }
    if remaining == 0 {
        entries.remove(pos);
    }
    for key in [b"DecodeParms".as_slice(), b"DP".as_slice()] {
        let Some(parms_pos) = entries.iter().rposition(|(k, _)| k == key) else {
            continue;
        };
        match &mut entries[parms_pos].1 {
            Value::Array(items) if index < items.len() => {
                items.remove(index);
                if items.is_empty() || items.iter().all(|v| matches!(v, Value::Null)) {
                    entries.remove(parms_pos);
                } else if items.len() == 1 {
                    let only = items.remove(0);
                    entries[parms_pos].1 = only;
                }
            }
            // A dict/null/reference parms entry belonged to
            // the Crypt filter alone (an array /Filter with
            // dict parms was refused during selection).
            _ => {
                entries.remove(parms_pos);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{Document, OpenError};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }

    fn zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        if data.is_empty() {
            out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        }
        for (idx, chunk) in data.chunks(65535).enumerate() {
            let last = (idx + 1) * 65535 >= data.len();
            out.push(u8::from(last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16) | a).to_be_bytes());
        out
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        R2,
        R3Rc4,
        R4Aes,
        R4IdentityStrings,
        R5,
        R6,
    }

    /// Producer-style encrypted fixture: catalog/outline/Info/
    /// AcroForm strings and the content stream encrypted under
    /// the chosen handler, encryption dictionary as object 20,
    /// file ID in the trailer. With `objstm`, the dictionary
    /// objects move into a FlateDecode object stream (15)
    /// behind an xref stream (21), Acrobat-style.
    fn build_encrypted(kind: Kind, user: &[u8], owner: &[u8], objstm: bool) -> Vec<u8> {
        let content = "BT /F1 24 Tf 56 720 Td (Secret quokka rendezvous) Tj ET\n\
                       0.07 0.13 0.24 rg 56 640 300 40 re f\n";
        let bodies: Vec<(u32, String, Option<Vec<u8>>)> = vec![
            (1, "<< /Type /Catalog /Pages 2 0 R /Outlines 7 0 R /AcroForm 11 0 R >>".into(), None),
            (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(), None),
            (3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 9 0 R >> >> /Contents 4 0 R /Annots [13 0 R] >>".into(), None),
            (4, format!("<< /Length {} >>", content.len()), Some(content.as_bytes().to_vec())),
            (6, "<< /Title (Encrypted Fixture) /Author (Crabby suite) >>".into(), None),
            (7, "<< /Type /Outlines /First 8 0 R /Last 8 0 R /Count 1 >>".into(), None),
            (8, "<< /Title (Secret chapter) /Parent 7 0 R /Dest [3 0 R /XYZ 0 792 0] >>".into(), None),
            (9, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(), None),
            (11, "<< /Fields [12 0 R] >>".into(), None),
            (12, "<< /FT /Tx /T (full_name) /V (Ada Lovelace) /Kids [13 0 R] >>".into(), None),
            (13, "<< /Type /Annot /Subtype /Widget /Rect [56 300 320 324] /Parent 12 0 R /P 3 0 R /F 4 >>".into(), None),
        ];
        let id: [u8; 16] = *b"crabby-fixture!!";
        let permissions = -3904i32;

        // Per-kind key material + encrypt closures.
        let (encrypt_dict, file_key, revision) = match kind {
            Kind::R2 | Kind::R3Rc4 | Kind::R4Aes | Kind::R4IdentityStrings => {
                let (revision, key_len) = match kind {
                    Kind::R2 => (2, 5),
                    Kind::R3Rc4 => (3, 16),
                    _ => (4, 16),
                };
                let (o, u, key) =
                    entries_r234(user, owner, permissions, &id, revision, key_len, true);
                let dict = match kind {
                    Kind::R2 => format!(
                        "<< /Filter /Standard /V 1 /Length 40 /R 2 /P {permissions} /O <{}> /U <{}> >>",
                        hex(&o), hex(&u)
                    ),
                    Kind::R3Rc4 => format!(
                        "<< /Filter /Standard /V 2 /Length 128 /R 3 /P {permissions} /O <{}> /U <{}> >>",
                        hex(&o), hex(&u)
                    ),
                    _ => format!(
                        "<< /Filter /Standard /V 4 /Length 128 /R 4 /P {permissions} /O <{}> /U <{}> \
                         /CF << /StdCF << /CFM /AESV2 /Length 16 /AuthEvent /DocOpen >> >> \
                         /StmF /StdCF /StrF {} >>",
                        hex(&o),
                        hex(&u),
                        if kind == Kind::R4IdentityStrings { "/Identity" } else { "/StdCF" }
                    ),
                };
                (dict, key, revision)
            }
            Kind::R5 | Kind::R6 => {
                let revision = if kind == Kind::R5 { 5 } else { 6 };
                let file_key: Vec<u8> = (0..32u8)
                    .map(|i| i.wrapping_mul(7).wrapping_add(3))
                    .collect();
                let u_vs = [0x11u8; 8];
                let u_ks = [0x22u8; 8];
                let o_vs = [0x33u8; 8];
                let o_ks = [0x44u8; 8];
                let mut u = hash_r56(revision, user, &u_vs, &[], 0).to_vec();
                u.extend_from_slice(&u_vs);
                u.extend_from_slice(&u_ks);
                let ue = aes_cbc_encrypt_raw(
                    &hash_r56(revision, user, &u_ks, &[], 0),
                    &[0u8; 16],
                    &file_key,
                );
                let mut o = hash_r56(revision, owner, &o_vs, &u, 0).to_vec();
                o.extend_from_slice(&o_vs);
                o.extend_from_slice(&o_ks);
                let oe = aes_cbc_encrypt_raw(
                    &hash_r56(revision, owner, &o_ks, &u, 0),
                    &[0u8; 16],
                    &file_key,
                );
                let mut perms_plain = permissions.to_le_bytes().to_vec();
                perms_plain.extend_from_slice(&[
                    0xFF, 0xFF, 0xFF, 0xFF, b'T', b'a', b'd', b'b', 1, 2, 3, 4,
                ]);
                let perms = foundation::aes::Aes::new(&file_key)
                    .unwrap()
                    .encrypt_block(perms_plain[..16].try_into().unwrap());
                let dict = format!(
                    "<< /Filter /Standard /V 5 /Length 256 /R {revision} /P {permissions} \
                     /O <{}> /U <{}> /OE <{}> /UE <{}> /Perms <{}> \
                     /CF << /StdCF << /CFM /AESV3 /Length 32 /AuthEvent /DocOpen >> >> \
                     /StmF /StdCF /StrF /StdCF >>",
                    hex(&o),
                    hex(&u),
                    hex(&oe),
                    hex(&ue),
                    hex(&perms)
                );
                (dict, file_key, revision)
            }
        };
        let _ = revision;

        let object_key = |num: u32, aes: bool| -> Vec<u8> {
            let mut input = file_key.clone();
            input.extend_from_slice(&num.to_le_bytes()[..3]);
            input.extend_from_slice(&0u16.to_le_bytes());
            if aes {
                input.extend_from_slice(b"sAlT");
            }
            let digest = md5(&input);
            digest[..(file_key.len() + 5).min(16)].to_vec()
        };
        let encrypt_string = |num: u32, bytes: &[u8]| -> Vec<u8> {
            match kind {
                Kind::R2 | Kind::R3Rc4 => rc4(&object_key(num, false), bytes),
                Kind::R4Aes => {
                    let iv = [num as u8; 16];
                    let mut out = iv.to_vec();
                    out.extend(aes_cbc_encrypt(&object_key(num, true), &iv, bytes));
                    out
                }
                Kind::R4IdentityStrings => bytes.to_vec(),
                Kind::R5 | Kind::R6 => {
                    let iv = [num as u8; 16];
                    let mut out = iv.to_vec();
                    out.extend(aes_cbc_encrypt(&file_key, &iv, bytes));
                    out
                }
            }
        };
        let encrypt_stream = |num: u32, bytes: &[u8]| -> Vec<u8> {
            match kind {
                Kind::R2 | Kind::R3Rc4 => rc4(&object_key(num, false), bytes),
                Kind::R4Aes | Kind::R4IdentityStrings => {
                    let iv = [num as u8; 16];
                    let mut out = iv.to_vec();
                    out.extend(aes_cbc_encrypt(&object_key(num, true), &iv, bytes));
                    out
                }
                Kind::R5 | Kind::R6 => {
                    let iv = [num as u8; 16];
                    let mut out = iv.to_vec();
                    out.extend(aes_cbc_encrypt(&file_key, &iv, bytes));
                    out
                }
            }
        };

        // Split into plain objects and (optionally) object-stream
        // contents. Contained bodies keep plaintext strings.
        let contained_nums = [1u32, 2, 6, 7, 8, 11, 12];
        let mut plain_objects: Vec<(u32, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        let mut contained: Vec<(u32, String)> = Vec::new();
        for (num, body, stream) in &bodies {
            if objstm && contained_nums.contains(num) {
                contained.push((*num, body.clone()));
                continue;
            }
            let encrypted_body =
                map_strings_in_body(body.as_bytes(), &mut |s| encrypt_string(*num, s))
                    .expect("fixture body parses");
            // Stream length changes under AES (IV + padding):
            // rewrite /Length in the dict body.
            let encrypted_stream = stream.as_ref().map(|s| encrypt_stream(*num, s));
            let encrypted_body = match &encrypted_stream {
                Some(bytes) => {
                    let text = String::from_utf8_lossy(&encrypted_body).into_owned();
                    text.replace(
                        &format!("/Length {}", stream.as_ref().unwrap().len()),
                        &format!("/Length {}", bytes.len()),
                    )
                    .into_bytes()
                }
                None => encrypted_body,
            };
            plain_objects.push((*num, encrypted_body, encrypted_stream));
        }
        if objstm {
            let mut header = String::new();
            let mut bodies_text = String::new();
            for (num, body) in &contained {
                header.push_str(&format!("{num} {} ", bodies_text.len()));
                bodies_text.push_str(body);
                bodies_text.push('\n');
            }
            let plain = format!("{header}{bodies_text}");
            let compressed = zlib_stored(plain.as_bytes());
            let encrypted = encrypt_stream(15, &compressed);
            plain_objects.push((
                15,
                format!(
                    "<< /Type /ObjStm /N {} /First {} /Length {} /Filter /FlateDecode >>",
                    contained.len(),
                    header.len(),
                    encrypted.len()
                )
                .into_bytes(),
                Some(encrypted),
            ));
        }
        plain_objects.push((20, encrypt_dict.into_bytes(), None));
        plain_objects.sort_by_key(|(num, _, _)| *num);

        let mut pdf: Vec<u8> = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
        for (num, body, stream) in &plain_objects {
            offsets.insert(*num, pdf.len());
            pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            if let Some(stream) = stream {
                pdf.extend_from_slice(b"\nstream\n");
                pdf.extend_from_slice(stream);
                pdf.extend_from_slice(b"\nendstream");
            }
            pdf.extend_from_slice(b"\nendobj\n");
        }
        if objstm {
            // Xref stream (21): type 2 for contained, type 1
            // for plain, trailer keys in the stream dictionary.
            let xref_at = pdf.len();
            let contained_index: BTreeMap<u32, u32> = contained
                .iter()
                .enumerate()
                .map(|(i, (num, _))| (*num, i as u32))
                .collect();
            let mut rows = Vec::new();
            for num in 0..22u32 {
                if num == 0 {
                    rows.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]);
                } else if let Some(index) = contained_index.get(&num) {
                    rows.push(2);
                    rows.extend_from_slice(&15u32.to_be_bytes());
                    rows.extend_from_slice(&(*index as u16).to_be_bytes());
                } else if num == 21 {
                    rows.push(1);
                    rows.extend_from_slice(&(xref_at as u32).to_be_bytes());
                    rows.extend_from_slice(&0u16.to_be_bytes());
                } else if let Some(off) = offsets.get(&num) {
                    rows.push(1);
                    rows.extend_from_slice(&(*off as u32).to_be_bytes());
                    rows.extend_from_slice(&0u16.to_be_bytes());
                } else {
                    rows.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]);
                }
            }
            let xref_data = zlib_stored(&rows);
            pdf.extend_from_slice(
                format!(
                    "21 0 obj\n<< /Type /XRef /Size 22 /Root 1 0 R /Info 6 0 R \
                     /Encrypt 20 0 R /ID [<{}><{}>] /W [1 4 2] /Index [0 22] \
                     /Length {} /Filter /FlateDecode >>\nstream\n",
                    hex(&id),
                    hex(&id),
                    xref_data.len()
                )
                .as_bytes(),
            );
            pdf.extend_from_slice(&xref_data);
            pdf.extend_from_slice(
                format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
            );
        } else {
            let xref = pdf.len();
            pdf.extend_from_slice(b"xref\n0 21\n0000000000 65535 f \n");
            for num in 1..21u32 {
                match offsets.get(&num) {
                    Some(off) => pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes()),
                    None => pdf.extend_from_slice(b"0000000000 65535 f \n"),
                }
            }
            pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size 21 /Root 1 0 R /Info 6 0 R /Encrypt 20 0 R \
                     /ID [<{}><{}>] >>\nstartxref\n{xref}\n%%EOF\n",
                    hex(&id),
                    hex(&id)
                )
                .as_bytes(),
            );
        }
        pdf
    }

    fn assert_opens(bytes: &[u8], password: &[u8], revision: i64, cipher: &str) {
        let doc = Document::open_bytes_with_password(bytes, password)
            .unwrap_or_else(|e| panic!("R{revision} fixture opens: {e}"));
        let info = doc.encryption.as_ref().expect("encryption reported");
        assert_eq!(info.revision, revision);
        assert_eq!(info.stream_cipher, cipher);
        assert_eq!(doc.title, "Encrypted Fixture");
        assert_eq!(doc.page_count(), 1);
        assert!(doc.scan_complete(), "scan error: {:?}", doc.scan_error());
        assert_eq!(doc.outline().len(), 1);
        assert_eq!(doc.outline()[0].title, "Secret chapter");
        assert!(
            doc.page_text(0).contains("quokka"),
            "page text: {:?}",
            doc.page_text(0)
        );
        let field = doc.form.field("full_name").expect("form field decrypted");
        assert!(
            format!("{:?}", field.value).contains("Ada Lovelace"),
            "{:?}",
            field.value
        );
        let img = doc.render_page(0, 0.5).unwrap();
        assert!(
            img.pixels.iter().any(|&px| px & 0x00ff_ffff != 0x00ff_ffff),
            "rendered page is not blank"
        );
        assert!(doc.summary().contains("decrypted"), "{}", doc.summary());
    }

    #[test]
    fn md5_and_rc4_known_vectors() {
        // RFC 1321 test suite.
        assert_eq!(hex(&md5(b"")), "D41D8CD98F00B204E9800998ECF8427E");
        assert_eq!(hex(&md5(b"abc")), "900150983CD24FB0D6963F7D28E17F72");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9E107D9D372BB6826BD81D3542A419D6"
        );
        // Multi-block inputs (key derivation hashes 84 bytes).
        assert_eq!(hex(&md5(&[b'a'; 80])), "B15AF9CDABBAEA0516866A33D8FD0F98");
        assert_eq!(hex(&md5(&[b'a'; 1000])), "CABE45DCC9AE5B66BA86600CCA6B8BA8");
        // RFC 6229 / classic RC4 vector.
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "BBF316E8D940AF0AD3");
        assert_eq!(hex(&rc4(b"Wiki", b"pedia")), "1021BF0420");
        // Password padding appends from the start of the
        // padding string (a Ghostscript fixture caught an
        // overlay version that synthetic fixtures could not).
        assert_eq!(&pad_password(b"userpw")[..8], b"userpw\x28\xbf");
        assert_eq!(pad_password(b""), PASSWORD_PADDING);
    }

    #[test]
    fn r2_rc4_40_user_and_owner_passwords() {
        let bytes = build_encrypted(Kind::R2, b"userpw", b"ownerpw", false);
        assert_opens(&bytes, b"userpw", 2, "RC4");
        assert_opens(&bytes, b"ownerpw", 2, "RC4");
    }

    #[test]
    fn r3_rc4_128_user_and_owner_passwords() {
        let bytes = build_encrypted(Kind::R3Rc4, b"userpw", b"ownerpw", false);
        assert_opens(&bytes, b"userpw", 3, "RC4");
        let doc = Document::open_bytes_with_password(&bytes, b"ownerpw").unwrap();
        assert_eq!(
            doc.encryption.as_ref().unwrap().authenticated_as,
            "owner password"
        );
    }

    #[test]
    fn r4_aesv2_and_identity_strings() {
        let bytes = build_encrypted(Kind::R4Aes, b"userpw", b"ownerpw", false);
        assert_opens(&bytes, b"userpw", 4, "AES-128");
        assert_opens(&bytes, b"ownerpw", 4, "AES-128");
        let bytes = build_encrypted(Kind::R4IdentityStrings, b"", b"ownerpw", false);
        assert_opens(&bytes, b"", 4, "AES-128");
        let doc = Document::open_bytes(&bytes).unwrap();
        assert_eq!(doc.encryption.as_ref().unwrap().string_cipher, "Identity");
    }

    #[test]
    fn r4_aesv2_object_stream_behind_xref_stream() {
        let bytes = build_encrypted(Kind::R4Aes, b"", b"ownerpw", true);
        assert_opens(&bytes, b"", 4, "AES-128");
    }

    #[test]
    fn r5_aes256_user_and_owner_passwords() {
        let bytes = build_encrypted(Kind::R5, b"userpw", b"ownerpw", false);
        assert_opens(&bytes, b"userpw", 5, "AES-256");
        assert_opens(&bytes, b"ownerpw", 5, "AES-256");
    }

    #[test]
    fn r6_aes256_user_and_owner_passwords() {
        let bytes = build_encrypted(Kind::R6, b"userpw", b"ownerpw", false);
        assert_opens(&bytes, b"userpw", 6, "AES-256");
        assert_opens(&bytes, b"ownerpw", 6, "AES-256");
        // Wrong password must not authenticate under either
        // round-counting variant.
        assert!(matches!(
            decrypt_pdf(&bytes, b"nope"),
            Err(DecryptError::WrongPassword)
        ));
    }

    #[test]
    fn password_required_and_wrong_password_errors() {
        let bytes = build_encrypted(Kind::R3Rc4, b"userpw", b"ownerpw", false);
        assert!(matches!(
            Document::open_bytes(&bytes),
            Err(OpenError::PasswordRequired)
        ));
        assert!(matches!(
            Document::open_bytes_with_password(&bytes, b"nope"),
            Err(OpenError::WrongPassword)
        ));
    }

    #[test]
    fn unencrypted_pdf_is_left_alone() {
        let plain = crate::sample::sample_pdf();
        assert!(decrypt_pdf(&plain, b"").unwrap().is_none());
        let linearized = crate::sample::linearized_sample_pdf();
        assert!(decrypt_pdf(&linearized, b"").unwrap().is_none());
        let hybrid = crate::sample::hybrid_sample_pdf();
        assert!(decrypt_pdf(&hybrid, b"").unwrap().is_none());
    }

    #[test]
    fn hybrid_entries_resolve_stream_over_table() {
        // The decrypt layer's own xref chain must apply the
        // §7.5.8.4 merge: table-`f` compressed objects resolve
        // through the /XRefStm stream, conflicting table
        // entries lose, and a stream type-0 frees its object.
        // (An encrypted hybrid file reaches this same chain;
        // the fixture itself is unencrypted, so entries are
        // asserted directly.)
        let pdf = crate::sample::hybrid_conflicting_sample_pdf();
        let structure = parse_structure(&pdf);
        assert!(
            matches!(
                structure.entries.get(&1),
                Some(Entry::Compressed { stm: 11, .. })
            ),
            "catalog: {:?}",
            structure.entries.get(&1)
        );
        assert!(
            matches!(
                structure.entries.get(&10),
                Some(Entry::Compressed { stm: 11, .. })
            ),
            "Info must come from the stream, not the table decoy: {:?}",
            structure.entries.get(&10)
        );
        assert!(
            matches!(structure.entries.get(&6), Some(Entry::Normal { .. })),
            "table-`f` plain object must resolve via the stream: {:?}",
            structure.entries.get(&6)
        );
        assert_eq!(structure.entries.get(&13), Some(&Entry::Free));
        // Object 5 resolves to the real content stream, whose
        // text mentions the quokka, not the table decoy.
        let content = structure.object(&pdf, 5).expect("content object");
        let stream = content.stream.expect("content stream");
        assert!(
            String::from_utf8_lossy(&stream).contains("quokka"),
            "{}",
            String::from_utf8_lossy(&stream)
        );
    }

    #[test]
    fn hybrid_corrupt_xref_stm_pointers_error_not_silent() {
        // Same corrupt-pointer contract as the scan layer: the
        // decrypt chain must name /XRefStm in an error instead
        // of silently dropping the companion (which, on an
        // encrypted hybrid file, would lose every compressed
        // object without a word), and a pointer at a classic
        // table must not merge that table with stream-wins
        // precedence. The current revision's table entries
        // still merge before the error returns.
        let pdf = crate::sample::hybrid_sample_pdf();
        let table_at = {
            let text = String::from_utf8_lossy(&pdf);
            text.rfind("startxref")
                .and_then(|at| {
                    text[at + 9..]
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                })
                .unwrap()
        };
        let with_value = |value: &str| -> Vec<u8> {
            let at = pdf.windows(9).position(|w| w == b"/XRefStm ").unwrap() + 9;
            let digits = pdf[at..].iter().take_while(|b| b.is_ascii_digit()).count();
            let mut out = pdf[..at].to_vec();
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(&pdf[at + digits..]);
            out
        };
        // Stale table appended after %%EOF freeing object 5,
        // which this revision's table marks in use.
        let mut stale = pdf.clone();
        let stale_at = stale.len();
        stale.extend_from_slice(
            b"xref\n5 1\n0000000000 65535 f \n\
              trailer\n<< /Size 13 /Root 1 0 R /Info 10 0 R >>\n",
        );
        let stale = {
            let at = stale.windows(9).position(|w| w == b"/XRefStm ").unwrap() + 9;
            let digits = stale[at..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let mut out = stale[..at].to_vec();
            out.extend_from_slice(stale_at.to_string().as_bytes());
            out.extend_from_slice(&stale[at + digits..]);
            out
        };

        for (name, bytes) in [
            ("past end of file", with_value("999999")),
            ("negative offset", with_value("-5")),
            ("name value", with_value("/Nowhere")),
            ("indirect reference", with_value("12 0 R")),
            ("self-pointer", with_value(&table_at.to_string())),
            ("classic table, not stream", stale),
        ] {
            let mut entries = BTreeMap::new();
            let mut trailers = Vec::new();
            let mut visited = HashSet::new();
            let err = read_xref_chain(&bytes, table_at, &mut entries, &mut trailers, &mut visited)
                .expect_err(name);
            assert!(
                err.to_string().contains("XRefStm"),
                "{name}: error must name /XRefStm, got {err}"
            );
            assert!(
                matches!(entries.get(&5), Some(Entry::Normal { .. })),
                "{name}: this revision's table entry for 5 survives: {:?}",
                entries.get(&5)
            );
        }
    }

    #[test]
    fn xref_stream_wide_fields_do_not_wrap() {
        // /W [1 8 8] type-2 entry whose object-stream number
        // is 2^32 + 5: truncating to u32 would wrap it onto
        // object stream 5 instead of refusing the entry.
        let mut stream = vec![2u8];
        stream.extend_from_slice(&(u32::MAX as u64 + 6).to_be_bytes());
        stream.extend_from_slice(&0u64.to_be_bytes());
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "9 0 obj\n<< /Type /XRef /Size 1 /Root 1 0 R /W [1 8 8] \
                 /Length {} >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let mut entries = BTreeMap::new();
        let err = read_xref_section(&pdf, xref_at, &mut entries).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
        // Present-but-invalid /Index and missing /Size refuse
        // instead of defaulting.
        for dict in [
            "<< /Type /XRef /Size 1 /W [1 1 1] /Index [] /Length 3 >>",
            "<< /Type /XRef /Size 1 /W [1 1 1] /Index 5 /Length 3 >>",
            "<< /Type /XRef /W [1 1 1] /Length 3 >>",
            "<< /Type /XRef /Size -1 /W [1 1 1] /Length 3 >>",
        ] {
            let mut pdf = b"%PDF-1.5\n".to_vec();
            let xref_at = pdf.len();
            pdf.extend_from_slice(format!("9 0 obj\n{dict}\nstream\n").as_bytes());
            pdf.extend_from_slice(&[1, 0, 0]);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
            let mut entries = BTreeMap::new();
            assert!(
                read_xref_section(&pdf, xref_at, &mut entries).is_err(),
                "{dict}"
            );
        }
    }

    #[test]
    fn non_standard_handler_is_unsupported_not_garbage() {
        let mut bytes = build_encrypted(Kind::R3Rc4, b"", b"ownerpw", false);
        let at = find_bytes(&bytes, b"/Filter /Standard").unwrap();
        bytes[at..at + "/Filter /Standard".len()].copy_from_slice(b"/Filter /PubSec  ");
        assert!(matches!(
            decrypt_pdf(&bytes, b""),
            Err(DecryptError::Unsupported(_))
        ));
    }

    #[test]
    fn ghostscript_producer_fixtures_open() {
        // Independent producer corpus: Ghostscript 10.02
        // pdfwrite, R3/RC4-128 empty user password and
        // R2/RC4-40 user password (owner "ownerpw" for both).
        // GS writes indirect stream /Length objects and a
        // plaintext XMP metadata stream, neither of which the
        // synthetic fixtures above produce.
        let r3 = include_bytes!("../tests/fixtures/gs-r3-128-empty-user.pdf");
        let doc = Document::open_bytes(r3).unwrap();
        assert_eq!(doc.title, "Ghostscript Encrypted Fixture");
        assert_eq!(doc.encryption.as_ref().unwrap().revision, 3);
        assert!(
            doc.page_text(0).contains("Hello encrypted world"),
            "{:?}",
            doc.page_text(0)
        );
        let decrypted = decrypt_pdf(r3, b"").unwrap().unwrap();
        assert!(
            String::from_utf8_lossy(&decrypted.bytes).contains("Ghostscript Encrypted Fixture"),
            "plaintext XMP metadata survives the rewrite"
        );
        let r2 = include_bytes!("../tests/fixtures/gs-r2-40-user.pdf");
        assert!(matches!(
            Document::open_bytes(r2),
            Err(OpenError::PasswordRequired)
        ));
        let doc = Document::open_bytes_with_password(r2, b"userpw").unwrap();
        assert_eq!(doc.title, "Ghostscript Encrypted Fixture");
        assert_eq!(doc.encryption.as_ref().unwrap().key_bits, 40);
        let doc = Document::open_bytes_with_password(r2, b"ownerpw").unwrap();
        assert_eq!(
            doc.encryption.as_ref().unwrap().authenticated_as,
            "owner password"
        );
    }

    #[test]
    fn decrypted_rewrite_has_no_encrypt_and_preserves_id() {
        let bytes = build_encrypted(Kind::R4Aes, b"", b"ownerpw", false);
        let decrypted = decrypt_pdf(&bytes, b"").unwrap().expect("encrypted");
        let text = String::from_utf8_lossy(&decrypted.bytes);
        assert!(!text.contains("/Encrypt"), "rewrite drops /Encrypt");
        assert!(text.contains("/ID [<"), "file ID preserved");
        assert_eq!(decrypted.info.authenticated_as, "empty user password");
        assert_eq!(decrypted.info.permissions, -3904);
        // The rewrite itself is a plain PDF now.
        assert!(decrypt_pdf(&decrypted.bytes, b"").unwrap().is_none());
    }

    #[test]
    fn handler_dict_mismatches_are_refused_not_defaulted() {
        // A valid R4/AESV2 dictionary with the empty user
        // password, mutated one entry at a time. Each mutant
        // must be refused (corrupt/unsupported), never
        // authenticated under a silently defaulted cipher.
        let id = *b"crabby-fixture!!";
        let (o, u, _) = entries_r234(b"", b"ownerpw", -3904, &id, 4, 16, true);
        let base = format!(
            "<< /Filter /Standard /V 4 /Length 128 /R 4 /P -3904 /O <{}> /U <{}> \
             /CF << /StdCF << /CFM /AESV2 /Length 16 /AuthEvent /DocOpen >> >> \
             /StmF /StdCF /StrF /StdCF >>",
            hex(&o),
            hex(&u)
        );
        let auth = |dict: &str| {
            let mut lex = Lexer::new(dict.as_bytes(), 0);
            let value = lex.value(0).expect("dict parses");
            authenticate(value.as_dict().expect("dict"), &id, b"")
        };
        assert!(auth(&base).is_ok(), "base dictionary authenticates");
        let mutants: Vec<(&str, String)> = vec![
            // Selection present but not a name: no defaulting.
            (
                "StrF not a name",
                base.replace("/StrF /StdCF", "/StrF 12345"),
            ),
            (
                "StmF not a name",
                base.replace("/StmF /StdCF", "/StmF 12345"),
            ),
            // Embedded-file filter selections are honoured
            // (see proof10_eff_*), but a malformed one is
            // refused, never defaulted to /StmF.
            (
                "EFF not a name",
                base.replace("/StmF /StdCF", "/EFF 12345 /StmF /StdCF"),
            ),
            (
                "EFF missing from CF",
                base.replace("/StmF /StdCF", "/EFF /Missing /StmF /StdCF"),
            ),
            // AESV3 belongs to /V 5, not /V 4.
            ("AESV3 in V4", base.replace("/CFM /AESV2", "/CFM /AESV3")),
            // A filter that only opens for embedded files
            // does not decrypt the document at open.
            (
                "AuthEvent EFOpen",
                base.replace("/AuthEvent /DocOpen", "/AuthEvent /EFOpen"),
            ),
            // Crypt-filter key length disagreeing with CFM.
            (
                "CF length mismatch",
                base.replace("/CFM /AESV2 /Length 16", "/CFM /AESV2 /Length 5"),
            ),
            // /V and /R must pair (R4 is /V 4).
            ("V/R mismatch", base.replace("/V 4", "/V 2")),
            // /O and /U are exactly 32 bytes at R4.
            (
                "O oversized",
                base.replace(&format!("/O <{}>", hex(&o)), &format!("/O <{}00>", hex(&o))),
            ),
            // /Filter is required and must name the handler.
            ("Filter missing", base.replace("/Filter /Standard ", "")),
            (
                "Filter not a name",
                base.replace("/Filter /Standard", "/Filter 7"),
            ),
            // /P is required (it feeds the key derivation).
            ("P missing", base.replace("/P -3904 ", "")),
            (
                "EncryptMetadata not bool",
                base.replace("/StmF", "/EncryptMetadata 1 /StmF"),
            ),
        ];
        for (name, dict) in mutants {
            assert!(
                matches!(
                    auth(&dict),
                    Err(DecryptError::Corrupt(_)) | Err(DecryptError::Unsupported(_))
                ),
                "{name} must be refused, got {:?}",
                auth(&dict).map(|h| h.info)
            );
        }
    }

    /// R4 fixture with an embedded file, parameterised by the
    /// declared crypt-filter selections and by how each body
    /// was actually encrypted, so a selection the rewrite
    /// ignores (or defaults) shows up as garbage/refusal.
    fn build_eff_fixture(
        selections: &str,
        str_identity: bool,
        content_identity: bool,
        embedded_identity: bool,
        embedded_typed: bool,
        content_dict_extra: &str,
    ) -> Vec<u8> {
        let id = *b"crabby-fixture!!";
        let (o, u, file_key) = entries_r234(b"", b"ownerpw", -3904, &id, 4, 16, true);
        let encrypt_dict = format!(
            "<< /Filter /Standard /V 4 /Length 128 /R 4 /P -3904 /O <{}> /U <{}> \
             /CF << /StdCF << /CFM /AESV2 /Length 16 /AuthEvent /DocOpen >> \
                    /EFOnly << /CFM /AESV2 /Length 16 /AuthEvent /EFOpen >> >> \
             {selections} >>",
            hex(&o),
            hex(&u)
        );
        let aes = |num: u32, bytes: &[u8]| -> Vec<u8> {
            let mut input = file_key.clone();
            input.extend_from_slice(&num.to_le_bytes()[..3]);
            input.extend_from_slice(&0u16.to_le_bytes());
            input.extend_from_slice(b"sAlT");
            let digest = md5(&input);
            let iv = [num as u8; 16];
            let mut out = iv.to_vec();
            out.extend(aes_cbc_encrypt(&digest[..16], &iv, bytes));
            out
        };
        let content = b"BT /F1 24 Tf 56 720 Td (quokka) Tj ET\n".to_vec();
        let attachment = b"plain attachment bytes, not ciphertext".to_vec();
        let content_body = if content_identity {
            content.clone()
        } else {
            aes(4, &content)
        };
        let embedded_body = if embedded_identity {
            attachment.clone()
        } else {
            aes(15, &attachment)
        };
        let bodies: Vec<(u32, String, Option<Vec<u8>>)> = vec![
            (
                1,
                "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles \
                 << /Names [(a.txt) 14 0 R] >> >> >>"
                    .into(),
                None,
            ),
            (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(), None),
            (
                3,
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                 /Contents 4 0 R >>"
                    .into(),
                None,
            ),
            (
                4,
                format!("<< /Length {} {content_dict_extra} >>", content_body.len()),
                Some(content_body),
            ),
            (6, "<< /Title (EFF Fixture) >>".into(), None),
            (
                14,
                "<< /Type /Filespec /F (a.txt) /EF << /F 15 0 R >> >>".into(),
                None,
            ),
            (
                15,
                format!(
                    "<< {} /Length {} >>",
                    if embedded_typed {
                        "/Type /EmbeddedFile"
                    } else {
                        ""
                    },
                    embedded_body.len()
                ),
                Some(embedded_body),
            ),
            (20, encrypt_dict, None),
        ];
        let mut pdf: Vec<u8> = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
        for (num, body, stream) in &bodies {
            offsets.insert(*num, pdf.len());
            pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            if *num == 20 || str_identity {
                pdf.extend_from_slice(body.as_bytes());
            } else {
                let encrypted = map_strings_in_body(body.as_bytes(), &mut |s| aes(*num, s))
                    .expect("fixture body parses");
                pdf.extend_from_slice(&encrypted);
            }
            if let Some(stream) = stream {
                pdf.extend_from_slice(b"\nstream\n");
                pdf.extend_from_slice(stream);
                pdf.extend_from_slice(b"\nendstream");
            }
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        pdf.extend_from_slice(b"xref\n0 21\n0000000000 65535 f \n");
        for num in 1..21u32 {
            match offsets.get(&num) {
                Some(off) => pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes()),
                None => pdf.extend_from_slice(b"0000000000 65535 f \n"),
            }
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size 21 /Root 1 0 R /Info 6 0 R /Encrypt 20 0 R \
                 /ID [<{}><{}>] >>\nstartxref\n{xref}\n%%EOF\n",
                hex(&id),
                hex(&id)
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn proof10_eff_differing_from_stmf_decrypts_embedded_files() {
        // EFF /Identity under AES streams: the attachment is
        // plaintext (and carries no /Type, so only the /EF
        // reference identifies it); content/strings are AES.
        let bytes = build_eff_fixture(
            "/StmF /StdCF /StrF /StdCF /EFF /Identity",
            false,
            false,
            true,
            false,
            "",
        );
        let decrypted = decrypt_pdf(&bytes, b"")
            .expect("EFF Identity differing from StmF must open")
            .expect("encrypted");
        let text = String::from_utf8_lossy(&decrypted.bytes);
        assert!(
            text.contains("plain attachment bytes, not ciphertext"),
            "embedded file kept plaintext: {text}"
        );
        assert!(text.contains("(quokka)"), "content decrypted: {text}");
        assert_eq!(decrypted.info.stream_cipher, "AES-128");
        assert_eq!(decrypted.info.embedded_cipher, "Identity");

        // The mirror image (encrypt only the attachment):
        // Identity streams/strings, AES embedded file.
        let bytes = build_eff_fixture(
            "/StmF /Identity /StrF /Identity /EFF /StdCF",
            true,
            true,
            false,
            true,
            "",
        );
        let decrypted = decrypt_pdf(&bytes, b"")
            .expect("EFF StdCF differing from StmF must open")
            .expect("encrypted");
        let text = String::from_utf8_lossy(&decrypted.bytes);
        assert!(
            text.contains("plain attachment bytes, not ciphertext"),
            "embedded file decrypted under EFF: {text}"
        );
        assert!(text.contains("(quokka)"), "content plaintext: {text}");
        assert_eq!(decrypted.info.stream_cipher, "Identity");
        assert_eq!(decrypted.info.embedded_cipher, "AES-128");

        // EFF absent defaults to the StmF cipher (spec), and
        // EFF naming a filter whose AuthEvent is EFOpen is a
        // deferred-authentication file: refused by name, not
        // silently decrypted at document open.
        let bytes = build_eff_fixture(
            "/StmF /Identity /StrF /Identity /EFF /EFOnly",
            true,
            true,
            false,
            true,
            "",
        );
        match decrypt_pdf(&bytes, b"") {
            Err(DecryptError::Unsupported(m)) => {
                assert!(m.contains("EFOpen"), "refusal names EFOpen: {m}")
            }
            other => panic!(
                "EFOpen EFF must be unsupported, got {:?}",
                other.map(|_| ())
            ),
        }
        // /V 5: EFF /Identity under AES-256 streams is the
        // common qpdf attachments-plaintext shape; the
        // selection must parse and report the differing
        // embedded cipher (authenticate-level: the R4
        // fixtures above cover the rewrite itself).
        {
            let file_key: Vec<u8> = (0..32u8)
                .map(|i| i.wrapping_mul(7).wrapping_add(3))
                .collect();
            let (u_vs, u_ks, o_vs, o_ks) = ([0x11u8; 8], [0x22u8; 8], [0x33u8; 8], [0x44u8; 8]);
            let mut u = hash_r56(5, b"", &u_vs, &[], 0).to_vec();
            u.extend_from_slice(&u_vs);
            u.extend_from_slice(&u_ks);
            let ue = aes_cbc_encrypt_raw(&hash_r56(5, b"", &u_ks, &[], 0), &[0u8; 16], &file_key);
            let mut o = hash_r56(5, b"ownerpw", &o_vs, &u, 0).to_vec();
            o.extend_from_slice(&o_vs);
            o.extend_from_slice(&o_ks);
            let oe = aes_cbc_encrypt_raw(
                &hash_r56(5, b"ownerpw", &o_ks, &u, 0),
                &[0u8; 16],
                &file_key,
            );
            let dict = format!(
                "<< /Filter /Standard /V 5 /Length 256 /R 5 /P -3904 \
                 /O <{}> /U <{}> /OE <{}> /UE <{}> \
                 /CF << /StdCF << /CFM /AESV3 /Length 32 /AuthEvent /DocOpen >> >> \
                 /StmF /StdCF /StrF /StdCF /EFF /Identity >>",
                hex(&o),
                hex(&u),
                hex(&oe),
                hex(&ue)
            );
            let mut lex = Lexer::new(dict.as_bytes(), 0);
            let value = lex.value(0).expect("dict parses");
            let handler = authenticate(value.as_dict().expect("dict"), b"", b"")
                .expect("R5 EFF Identity differing from StmF authenticates");
            assert_eq!(handler.info.stream_cipher, "AES-256");
            assert_eq!(handler.info.embedded_cipher, "Identity");
            assert_eq!(handler.embedded_cipher, Cipher::Identity);
        }

        // EFF present but not a name / naming a missing filter
        // is corrupt, never defaulted to StmF.
        for selections in [
            "/StmF /StdCF /StrF /StdCF /EFF 12345",
            "/StmF /StdCF /StrF /StdCF /EFF /Missing",
        ] {
            let bytes = build_eff_fixture(selections, false, false, true, true, "");
            assert!(
                matches!(
                    decrypt_pdf(&bytes, b""),
                    Err(DecryptError::Corrupt(_)) | Err(DecryptError::Unsupported(_))
                ),
                "{selections} must be refused"
            );
        }
    }

    #[test]
    fn proof10_stream_crypt_filter_name_is_honoured() {
        // A stream carrying /Filter /Crypt selects its crypt
        // filter by /DecodeParms /Name (default /Identity),
        // overriding /StmF for that stream only. The content
        // stream here is plaintext under an AES document.
        for extra in [
            "/Filter /Crypt /DecodeParms << /Name /Identity >>",
            "/Filter /Crypt",
            "/Filter [/Crypt] /DecodeParms [<< /Name /Identity >>]",
        ] {
            let bytes = build_eff_fixture(
                "/StmF /StdCF /StrF /StdCF /EFF /Identity",
                false,
                true,
                true,
                true,
                extra,
            );
            let decrypted = decrypt_pdf(&bytes, b"")
                .unwrap_or_else(|e| panic!("{extra} must open: {e}"))
                .expect("encrypted");
            let text = String::from_utf8_lossy(&decrypted.bytes);
            assert!(text.contains("(quokka)"), "{extra}: {text}");
            assert!(
                !text.contains("/Crypt"),
                "{extra}: Crypt filter stripped from rewrite: {text}"
            );
        }
        // An unknown /Name is refused by name, not decrypted
        // under StmF and reported clean.
        let bytes = build_eff_fixture(
            "/StmF /StdCF /StrF /StdCF /EFF /Identity",
            false,
            true,
            true,
            true,
            "/Filter /Crypt /DecodeParms << /Name /Nope >>",
        );
        match decrypt_pdf(&bytes, b"") {
            Err(e) => assert!(e.to_string().contains("Nope"), "refusal names filter: {e}"),
            Ok(_) => panic!("unknown Crypt filter name must be refused"),
        }
    }

    #[test]
    fn oversized_password_refused_before_hashing() {
        let huge = vec![b'x'; 8193];
        assert!(matches!(
            authenticate(&[], &[], &huge),
            Err(DecryptError::WrongPassword)
        ));
    }
}
