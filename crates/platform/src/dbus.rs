//! D-Bus wire-protocol codec: messages, type signatures, values, SASL auth.
//!
//! Pure byte-level encode/decode, no socket I/O (same approach as
//! [`crate::wayland`]). This is the groundwork for talking to the session
//! bus (portals, notifications, trash) and the accessibility bus (AT-SPI;
//! see `docs/ACCESSIBILITY.md`). Std only, per ADR 0001: D-Bus is an OS
//! protocol, not a dependency.
//!
//! ## Protocol summary
//!
//! - A connection starts with SASL authentication. The client sends a NUL
//!   byte, then `AUTH EXTERNAL <hex(uid as ASCII)>\r\n`; the bus replies
//!   `OK <guid>\r\n`, the client may `NEGOTIATE_UNIX_FD`, then `BEGIN`
//!   switches the stream to binary messages.
//! - A message is: endianness byte (`l`/`B`), type byte, flags byte,
//!   protocol version (1), body length `u32`, serial `u32`, then the header
//!   fields as an array `a(yv)` of (field-code, variant) structs, padding
//!   to an 8-byte boundary, then the body. All alignment in the body is
//!   relative to the start of the message; because the header is padded to
//!   a multiple of 8, body-relative alignment gives the same result, which
//!   is what [`encode_body`] relies on.
//! - Values are described by a type signature: `y` byte, `b` boolean
//!   (u32 0/1), `n`/`q` i16/u16, `i`/`u` i32/u32, `x`/`t` i64/u64, `d`
//!   f64, `s` string, `o` object path, `g` signature, `h` unix fd index,
//!   `v` variant, `aT` array, `(T...)` struct, `a{KV}` dict. Strings and
//!   object paths are a `u32` length (excluding the terminating NUL), the
//!   bytes, and a NUL. A signature is a `u8` length, the bytes, and a NUL.
//! - Alignment: `y`/`g`/`v` 1, `n`/`q` 2, `b`/`i`/`u`/`h`/`s`/`o`/array 4,
//!   `x`/`t`/`d`/struct/dict-entry 8. A variant's *contents* are aligned
//!   to the contained type. An array is a `u32` byte length of the element
//!   data, padding to the element alignment, then the elements.

use std::fmt;

/// Maximum signature length in bytes (spec limit).
pub const MAX_SIGNATURE_LEN: usize = 255;
/// Maximum nesting depth of arrays, and of structs/dict entries (spec).
pub const MAX_NESTING: usize = 32;
/// Maximum total message size (spec: 128 MiB).
pub const MAX_MESSAGE_LEN: usize = 128 * 1024 * 1024;
/// Maximum header-array size we accept. Real headers are a few
/// hundred bytes of bus names; 1 MiB is generous and stops a peer
/// from making us buffer a 128 MiB "header" before failing.
pub const MAX_HEADER_LEN: usize = 1024 * 1024;
/// Maximum nesting of values (variants/structs/arrays) in either
/// direction. Signature nesting is already capped at 32, but a
/// variant's signature is just `v` at every level, so
/// variant-of-variant-of-... recursed without bound and a few
/// hundred KiB of `v` signatures overflowed the stack.
pub const MAX_VALUE_DEPTH: usize = 64;
/// Maximum total values decoded from one body. A body of tiny
/// values (e.g. an array of 100M bytes) must not become 100M
/// heap Values.
pub const MAX_BODY_VALUES: usize = 1_000_000;
/// Maximum unix-fd count in a header (spec limit is 253).
pub const MAX_UNIX_FDS: u32 = 253;
/// Maximum object-path / bus-name length accepted.
pub const MAX_NAME_LEN: usize = 4096;

// Message flags.
pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;
pub const FLAG_NO_AUTO_START: u8 = 0x02;
pub const FLAG_ALLOW_INTERACTIVE_AUTHORIZATION: u8 = 0x04;

// Header field codes.
pub const FIELD_PATH: u8 = 1;
pub const FIELD_INTERFACE: u8 = 2;
pub const FIELD_MEMBER: u8 = 3;
pub const FIELD_ERROR_NAME: u8 = 4;
pub const FIELD_REPLY_SERIAL: u8 = 5;
pub const FIELD_DESTINATION: u8 = 6;
pub const FIELD_SENDER: u8 = 7;
pub const FIELD_SIGNATURE: u8 = 8;
pub const FIELD_UNIX_FDS: u8 = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Input ended before a complete value/message could be read.
    Truncated,
    /// Extra bytes after the values the signature describes.
    TrailingBytes,
    InvalidSignature(String),
    InvalidValue(String),
    InvalidMessage(String),
    InvalidAuth(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated D-Bus data"),
            Error::TrailingBytes => write!(f, "trailing bytes after D-Bus values"),
            Error::InvalidSignature(m) => write!(f, "invalid D-Bus signature: {m}"),
            Error::InvalidValue(m) => write!(f, "invalid D-Bus value: {m}"),
            Error::InvalidMessage(m) => write!(f, "invalid D-Bus message: {m}"),
            Error::InvalidAuth(m) => write!(f, "invalid D-Bus auth reply: {m}"),
        }
    }
}
impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

fn sig_err(msg: impl Into<String>) -> Error {
    Error::InvalidSignature(msg.into())
}
fn val_err(msg: impl Into<String>) -> Error {
    Error::InvalidValue(msg.into())
}
fn msg_err(msg: impl Into<String>) -> Error {
    Error::InvalidMessage(msg.into())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

/// A parsed D-Bus type (one complete type from a signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Byte,
    Bool,
    Int16,
    UInt16,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Double,
    String,
    ObjectPath,
    Signature,
    UnixFd,
    Variant,
    Array(Box<Type>),
    Struct(Vec<Type>),
    /// Only valid as an array element type.
    DictEntry(Box<Type>, Box<Type>),
}

impl Type {
    pub fn alignment(&self) -> usize {
        match self {
            Type::Byte | Type::Signature | Type::Variant => 1,
            Type::Int16 | Type::UInt16 => 2,
            Type::Bool
            | Type::Int32
            | Type::UInt32
            | Type::String
            | Type::ObjectPath
            | Type::UnixFd
            | Type::Array(_) => 4,
            Type::Int64 | Type::UInt64 | Type::Double | Type::Struct(_) | Type::DictEntry(..) => 8,
        }
    }

    /// Basic types are the non-container types (variant excluded).
    pub fn is_basic(&self) -> bool {
        !matches!(
            self,
            Type::Variant | Type::Array(_) | Type::Struct(_) | Type::DictEntry(..)
        )
    }

    /// Dict keys must be basic and not floating point.
    pub fn is_dict_key(&self) -> bool {
        self.is_basic() && *self != Type::Double
    }

    pub fn write_signature(&self, out: &mut String) {
        match self {
            Type::Byte => out.push('y'),
            Type::Bool => out.push('b'),
            Type::Int16 => out.push('n'),
            Type::UInt16 => out.push('q'),
            Type::Int32 => out.push('i'),
            Type::UInt32 => out.push('u'),
            Type::Int64 => out.push('x'),
            Type::UInt64 => out.push('t'),
            Type::Double => out.push('d'),
            Type::String => out.push('s'),
            Type::ObjectPath => out.push('o'),
            Type::Signature => out.push('g'),
            Type::UnixFd => out.push('h'),
            Type::Variant => out.push('v'),
            Type::Array(elem) => {
                out.push('a');
                elem.write_signature(out);
            }
            Type::Struct(fields) => {
                out.push('(');
                for f in fields {
                    f.write_signature(out);
                }
                out.push(')');
            }
            Type::DictEntry(k, v) => {
                out.push('{');
                k.write_signature(out);
                v.write_signature(out);
                out.push('}');
            }
        }
    }

    pub fn signature(&self) -> String {
        let mut s = String::new();
        self.write_signature(&mut s);
        s
    }
}

/// Parse a signature into its sequence of complete types. An empty
/// signature (no arguments) parses to an empty list.
pub fn parse_signature(sig: &str) -> Result<Vec<Type>> {
    if sig.len() > MAX_SIGNATURE_LEN {
        return Err(sig_err("longer than 255 bytes"));
    }
    let bytes = sig.as_bytes();
    let mut pos = 0;
    let mut types = Vec::new();
    while pos < bytes.len() {
        types.push(parse_one(bytes, &mut pos, 0, 0, false)?);
    }
    Ok(types)
}

/// Parse a signature that must hold exactly one complete type (or, with
/// `allow_dict`, one dict-entry type as used for array elements).
fn parse_single(sig: &str, allow_dict: bool) -> Result<Type> {
    if sig.len() > MAX_SIGNATURE_LEN {
        return Err(sig_err("longer than 255 bytes"));
    }
    let bytes = sig.as_bytes();
    let mut pos = 0;
    let ty = parse_one(bytes, &mut pos, 0, 0, allow_dict)?;
    if pos != bytes.len() {
        return Err(sig_err("signature is not a single complete type"));
    }
    Ok(ty)
}

fn parse_one(
    bytes: &[u8],
    pos: &mut usize,
    array_depth: usize,
    struct_depth: usize,
    allow_dict: bool,
) -> Result<Type> {
    let Some(&c) = bytes.get(*pos) else {
        return Err(sig_err("unexpected end"));
    };
    *pos += 1;
    Ok(match c {
        b'y' => Type::Byte,
        b'b' => Type::Bool,
        b'n' => Type::Int16,
        b'q' => Type::UInt16,
        b'i' => Type::Int32,
        b'u' => Type::UInt32,
        b'x' => Type::Int64,
        b't' => Type::UInt64,
        b'd' => Type::Double,
        b's' => Type::String,
        b'o' => Type::ObjectPath,
        b'g' => Type::Signature,
        b'h' => Type::UnixFd,
        b'v' => Type::Variant,
        b'a' => {
            if array_depth >= MAX_NESTING {
                return Err(sig_err("arrays nested too deeply"));
            }
            // A dict entry is only allowed directly as an array element.
            let elem = parse_one(bytes, pos, array_depth + 1, struct_depth, true)?;
            Type::Array(Box::new(elem))
        }
        b'(' => {
            if struct_depth >= MAX_NESTING {
                return Err(sig_err("structs nested too deeply"));
            }
            let mut fields = Vec::new();
            loop {
                match bytes.get(*pos) {
                    Some(b')') => {
                        *pos += 1;
                        break;
                    }
                    Some(_) => {
                        fields.push(parse_one(bytes, pos, array_depth, struct_depth + 1, false)?)
                    }
                    None => return Err(sig_err("unterminated struct")),
                }
            }
            if fields.is_empty() {
                return Err(sig_err("struct must have at least one field"));
            }
            Type::Struct(fields)
        }
        b'{' => {
            if !allow_dict {
                return Err(sig_err("dict entry outside an array"));
            }
            if struct_depth >= MAX_NESTING {
                return Err(sig_err("dict entries nested too deeply"));
            }
            let key = parse_one(bytes, pos, array_depth, struct_depth + 1, false)?;
            if !key.is_dict_key() {
                return Err(sig_err("dict key must be a basic non-double type"));
            }
            let value = parse_one(bytes, pos, array_depth, struct_depth + 1, false)?;
            if bytes.get(*pos) != Some(&b'}') {
                return Err(sig_err("unterminated dict entry"));
            }
            *pos += 1;
            Type::DictEntry(Box::new(key), Box::new(value))
        }
        _ => return Err(sig_err("unknown type code")),
    })
}

/// Validate an object path: `/`, or `/`-separated non-empty elements of
/// `[A-Za-z0-9_]`, no trailing slash.
pub fn validate_object_path(path: &str) -> Result<()> {
    if path.len() > MAX_NAME_LEN {
        return Err(val_err("object path too long"));
    }
    if path == "/" {
        return Ok(());
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(val_err("bad object path"));
    }
    for elem in path[1..].split('/') {
        if elem.is_empty() || !elem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(val_err("bad object path"));
        }
    }
    Ok(())
}

/// Validate a well-known or unique bus name (`org.example.Name`
/// or `:1.42`): dot-separated elements of `[A-Za-z0-9_-]` not
/// starting with a digit (unique names are the exception).
pub fn validate_bus_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.contains('\0') {
        return Err(val_err("bad bus name"));
    }
    if let Some(rest) = name.strip_prefix(':') {
        let mut parts = rest.split('.');
        // Canonical unique name: no leading zeros (`:01.042` is
        // not a spelling a bus assigns; accepting it lets
        // garbled evidence read as a real peer identity). A
        // zero part is real (`:1.0` is the first connection).
        let canon = |s: &str| {
            !s.is_empty()
                && (s == "0" || !s.starts_with('0'))
                && s.bytes().all(|c| c.is_ascii_digit())
        };
        let ok = matches!((parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), None) if canon(a) && canon(b));
        return if ok {
            Ok(())
        } else {
            Err(val_err("bad unique bus name"))
        };
    }
    if !name.contains('.') {
        return Err(val_err("well-known bus name needs at least one dot"));
    }
    for elem in name.split('.') {
        if elem.is_empty()
            || elem.as_bytes()[0].is_ascii_digit()
            || elem.as_bytes()[0] == b'-'
            || !elem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(val_err("bad bus name element"));
        }
    }
    Ok(())
}

/// Validate an interface name (same shape as a well-known bus
/// name, no leading colon, elements may not start with a digit).
pub fn validate_interface_name(name: &str) -> Result<()> {
    if name.starts_with(':') {
        return Err(val_err("interface name must not be a unique name"));
    }
    if name.contains('-') {
        return Err(val_err("interface name must not contain '-'"));
    }
    validate_bus_name(name)
}

/// Validate a member (method/signal) or error name element:
/// `[A-Za-z_][A-Za-z0-9_]*` for members; error names are
/// interface-shaped.
pub fn validate_member_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || !(name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(val_err("bad member name"));
    }
    Ok(())
}

/// A D-Bus value. Containers carry enough type information to encode
/// empty arrays and to check homogeneity.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Byte(u8),
    Bool(bool),
    Int16(i16),
    UInt16(u16),
    Int32(i32),
    UInt32(u32),
    Int64(i64),
    UInt64(u64),
    Double(f64),
    String(String),
    ObjectPath(String),
    Signature(String),
    /// Index into the message's unix-fd list (sent out of band).
    UnixFd(u32),
    Variant {
        /// Signature of exactly one complete type.
        signature: String,
        value: Box<Value>,
    },
    Array {
        /// Signature of the element type (a dict entry `{KV}` for dicts).
        element: String,
        items: Vec<Value>,
    },
    Struct(Vec<Value>),
    /// Only valid as an array element.
    DictEntry(Box<Value>, Box<Value>),
}

impl Value {
    pub fn variant(value: Value) -> Result<Value> {
        Ok(Value::Variant {
            signature: value.signature()?,
            value: Box::new(value),
        })
    }

    /// Array from homogeneous items; `element` is needed for empty arrays
    /// and is checked against the items.
    pub fn array(element: &str, items: Vec<Value>) -> Value {
        Value::Array {
            element: element.to_string(),
            items,
        }
    }

    /// Dict `a{KV}` from key/value pairs.
    pub fn dict(key: &str, value: &str, entries: Vec<(Value, Value)>) -> Value {
        Value::Array {
            element: format!("{{{key}{value}}}"),
            items: entries
                .into_iter()
                .map(|(k, v)| Value::DictEntry(Box::new(k), Box::new(v)))
                .collect(),
        }
    }

    /// The type of this value, validating container consistency.
    pub fn value_type(&self) -> Result<Type> {
        self.value_type_depth(0)
    }

    fn value_type_depth(&self, depth: usize) -> Result<Type> {
        if depth > MAX_VALUE_DEPTH {
            return Err(val_err("value nested too deeply"));
        }
        Ok(match self {
            Value::Byte(_) => Type::Byte,
            Value::Bool(_) => Type::Bool,
            Value::Int16(_) => Type::Int16,
            Value::UInt16(_) => Type::UInt16,
            Value::Int32(_) => Type::Int32,
            Value::UInt32(_) => Type::UInt32,
            Value::Int64(_) => Type::Int64,
            Value::UInt64(_) => Type::UInt64,
            Value::Double(_) => Type::Double,
            Value::String(s) => {
                check_string(s)?;
                Type::String
            }
            Value::ObjectPath(p) => {
                validate_object_path(p)?;
                Type::ObjectPath
            }
            Value::Signature(s) => {
                parse_signature(s)?;
                Type::Signature
            }
            Value::UnixFd(_) => Type::UnixFd,
            Value::Variant { signature, value } => {
                let declared = parse_single(signature, false)?;
                if value.value_type_depth(depth + 1)? != declared {
                    return Err(val_err(
                        "variant value does not match its declared signature",
                    ));
                }
                Type::Variant
            }
            Value::Array { element, items } => {
                let elem = parse_single(element, true)?;
                for item in items {
                    if item.value_type_depth(depth + 1)? != elem {
                        return Err(val_err(
                            "array element does not match declared element type",
                        ));
                    }
                }
                Type::Array(Box::new(elem))
            }
            Value::Struct(fields) => {
                if fields.is_empty() {
                    return Err(val_err("struct must have at least one field"));
                }
                let mut types = Vec::with_capacity(fields.len());
                for f in fields {
                    types.push(f.value_type_depth(depth + 1)?);
                }
                Type::Struct(types)
            }
            Value::DictEntry(k, v) => {
                let kt = k.value_type_depth(depth + 1)?;
                if !kt.is_dict_key() {
                    return Err(val_err("dict key must be a basic non-double type"));
                }
                Type::DictEntry(Box::new(kt), Box::new(v.value_type_depth(depth + 1)?))
            }
        })
    }

    /// Signature of this value. A dict entry renders as `{KV}`, which is
    /// only meaningful as an array element signature.
    pub fn signature(&self) -> Result<String> {
        let rendered = self.value_type()?.signature();
        if !matches!(self, Value::DictEntry(..)) {
            // Catches dict entries nested where they are not allowed, e.g.
            // as a struct field: "({ss})" does not parse.
            parse_signature(&rendered)?;
        }
        Ok(rendered)
    }
}

fn check_string(s: &str) -> Result<()> {
    if s.contains('\0') {
        return Err(val_err("string contains a NUL byte"));
    }
    Ok(())
}

/// Signature for a sequence of argument values.
pub fn signature_of(values: &[Value]) -> Result<String> {
    let mut sig = String::new();
    for v in values {
        if matches!(v, Value::DictEntry(..)) {
            return Err(val_err("dict entry outside an array"));
        }
        sig.push_str(&v.signature()?);
    }
    if sig.len() > MAX_SIGNATURE_LEN {
        return Err(sig_err("longer than 255 bytes"));
    }
    Ok(sig)
}

struct Encoder {
    buf: Vec<u8>,
    endian: Endian,
}

impl Encoder {
    fn align(&mut self, alignment: usize) {
        while self.buf.len() % alignment != 0 {
            self.buf.push(0);
        }
    }
    fn u16(&mut self, v: u16) {
        self.align(2);
        match self.endian {
            Endian::Little => self.buf.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.buf.extend_from_slice(&v.to_be_bytes()),
        }
    }
    fn u32(&mut self, v: u32) {
        self.align(4);
        match self.endian {
            Endian::Little => self.buf.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.buf.extend_from_slice(&v.to_be_bytes()),
        }
    }
    fn u64(&mut self, v: u64) {
        self.align(8);
        match self.endian {
            Endian::Little => self.buf.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.buf.extend_from_slice(&v.to_be_bytes()),
        }
    }
    fn string_bytes(&mut self, s: &str) -> Result<()> {
        // `as u32` silently truncated a >4 GiB string's length;
        // the message cap makes anything over it unencodable.
        if s.len() > MAX_MESSAGE_LEN {
            return Err(val_err("string too large to encode"));
        }
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }
    fn signature_bytes(&mut self, s: &str) -> Result<()> {
        if s.len() > MAX_SIGNATURE_LEN {
            return Err(sig_err("signature longer than 255 bytes"));
        }
        self.buf.push(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }
    fn check_size(&self) -> Result<()> {
        if self.buf.len() > MAX_MESSAGE_LEN {
            return Err(val_err("encoded value exceeds maximum message size"));
        }
        Ok(())
    }

    fn value(&mut self, v: &Value) -> Result<()> {
        self.value_depth(v, 0)
    }

    fn value_depth(&mut self, v: &Value, depth: usize) -> Result<()> {
        if depth > MAX_VALUE_DEPTH {
            return Err(val_err("value nested too deeply"));
        }
        self.check_size()?;
        match v {
            Value::Byte(b) => self.buf.push(*b),
            Value::Bool(b) => self.u32(u32::from(*b)),
            Value::Int16(n) => self.u16(*n as u16),
            Value::UInt16(n) => self.u16(*n),
            Value::Int32(n) => self.u32(*n as u32),
            Value::UInt32(n) => self.u32(*n),
            Value::Int64(n) => self.u64(*n as u64),
            Value::UInt64(n) => self.u64(*n),
            Value::Double(d) => self.u64(d.to_bits()),
            Value::String(s) | Value::ObjectPath(s) => self.string_bytes(s)?,
            Value::Signature(s) => self.signature_bytes(s)?,
            Value::UnixFd(fd) => self.u32(*fd),
            Value::Variant { signature, value } => {
                self.signature_bytes(signature)?;
                self.value_depth(value, depth + 1)?;
            }
            Value::Array { element, items } => {
                let elem = parse_single(element, true)?;
                // Length placeholder, then elements aligned to elem type.
                self.align(4);
                let len_pos = self.buf.len();
                self.u32(0);
                self.align(elem.alignment());
                let data_start = self.buf.len();
                for item in items {
                    self.value_depth(item, depth + 1)?;
                }
                let data_len = u32::try_from(self.buf.len() - data_start)
                    .map_err(|_| val_err("array too large to encode"))?;
                let bytes = match self.endian {
                    Endian::Little => data_len.to_le_bytes(),
                    Endian::Big => data_len.to_be_bytes(),
                };
                self.buf[len_pos..len_pos + 4].copy_from_slice(&bytes);
            }
            Value::Struct(fields) => {
                self.align(8);
                for f in fields {
                    self.value_depth(f, depth + 1)?;
                }
            }
            Value::DictEntry(k, val) => {
                self.align(8);
                self.value_depth(k, depth + 1)?;
                self.value_depth(val, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// Encode one value. Alignment is computed from the start of the returned
/// buffer, so this is for values at the start of a body (or standalone
/// payloads); use [`encode_body`] for argument sequences. A dict entry on
/// its own is rejected: it is only valid inside an array.
pub fn encode_value(value: &Value, endian: Endian) -> Result<Vec<u8>> {
    if matches!(value, Value::DictEntry(..)) {
        return Err(val_err("dict entry outside an array"));
    }
    value.signature()?;
    let mut enc = Encoder {
        buf: Vec::new(),
        endian,
    };
    enc.value(value)?;
    enc.check_size()?;
    Ok(enc.buf)
}

/// Encode an argument sequence as a message body. The body of a message
/// always starts on an 8-byte boundary, so body-relative alignment is
/// correct.
pub fn encode_body(values: &[Value], endian: Endian) -> Result<Vec<u8>> {
    signature_of(values)?;
    let mut enc = Encoder {
        buf: Vec::new(),
        endian,
    };
    for v in values {
        enc.value(v)?;
    }
    enc.check_size()?;
    Ok(enc.buf)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    endian: Endian,
    /// Remaining value budget (see MAX_BODY_VALUES).
    budget: usize,
}

impl<'a> Reader<'a> {
    fn align(&mut self, alignment: usize) -> Result<()> {
        let rem = self.pos % alignment;
        if rem != 0 {
            let pad = alignment - rem;
            // Padding bytes must be zero (spec); nonzero padding is
            // a malleability/smuggling channel between parsers.
            let padding = self
                .bytes
                .get(self.pos..self.pos + pad)
                .ok_or(Error::Truncated)?;
            if padding.iter().any(|b| *b != 0) {
                return Err(val_err("non-zero alignment padding"));
            }
            self.pos += pad;
        }
        if self.pos > self.bytes.len() {
            return Err(Error::Truncated);
        }
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let slice = self.bytes.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        self.align(2)?;
        let b = self.take(2)?;
        Ok(match self.endian {
            Endian::Little => u16::from_le_bytes([b[0], b[1]]),
            Endian::Big => u16::from_be_bytes([b[0], b[1]]),
        })
    }
    fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        let b = self.take(4)?;
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            Endian::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        })
    }
    fn u64(&mut self) -> Result<u64> {
        self.align(8)?;
        let b = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(b);
        Ok(match self.endian {
            Endian::Little => u64::from_le_bytes(arr),
            Endian::Big => u64::from_be_bytes(arr),
        })
    }
    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        if self.u8()? != 0 {
            return Err(val_err("string is not NUL-terminated"));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| val_err("string is not valid UTF-8"))?;
        check_string(s)?;
        Ok(s.to_string())
    }
    fn signature(&mut self) -> Result<String> {
        let len = self.u8()? as usize;
        let bytes = self.take(len)?;
        if self.u8()? != 0 {
            return Err(val_err("signature is not NUL-terminated"));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| val_err("signature is not valid UTF-8"))?;
        parse_signature(s)?;
        Ok(s.to_string())
    }

    fn value(&mut self, ty: &Type) -> Result<Value> {
        self.value_depth(ty, 0)
    }

    fn value_depth(&mut self, ty: &Type, depth: usize) -> Result<Value> {
        if depth > MAX_VALUE_DEPTH {
            return Err(val_err("value nested too deeply"));
        }
        if self.budget == 0 {
            return Err(val_err("too many values in message body"));
        }
        self.budget -= 1;
        Ok(match ty {
            Type::Byte => Value::Byte(self.u8()?),
            Type::Bool => match self.u32()? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                other => return Err(val_err(format!("boolean must be 0 or 1, got {other}"))),
            },
            Type::Int16 => Value::Int16(self.u16()? as i16),
            Type::UInt16 => Value::UInt16(self.u16()?),
            Type::Int32 => Value::Int32(self.u32()? as i32),
            Type::UInt32 => Value::UInt32(self.u32()?),
            Type::Int64 => Value::Int64(self.u64()? as i64),
            Type::UInt64 => Value::UInt64(self.u64()?),
            Type::Double => Value::Double(f64::from_bits(self.u64()?)),
            Type::String => Value::String(self.string()?),
            Type::ObjectPath => {
                let p = self.string()?;
                validate_object_path(&p)?;
                Value::ObjectPath(p)
            }
            Type::Signature => Value::Signature(self.signature()?),
            Type::UnixFd => Value::UnixFd(self.u32()?),
            Type::Variant => {
                let sig = self.signature()?;
                let inner = parse_single(&sig, false)?;
                let value = self.value_depth(&inner, depth + 1)?;
                Value::Variant {
                    signature: sig,
                    value: Box::new(value),
                }
            }
            Type::Array(elem) => {
                let len = self.u32()? as usize;
                self.align(elem.alignment())?;
                let end = self.pos.checked_add(len).ok_or(Error::Truncated)?;
                if end > self.bytes.len() {
                    return Err(Error::Truncated);
                }
                let mut items = Vec::new();
                while self.pos < end {
                    items.push(self.value_depth(elem, depth + 1)?);
                    if self.pos > end {
                        return Err(val_err("array element overruns array length"));
                    }
                }
                Value::Array {
                    element: elem.signature(),
                    items,
                }
            }
            Type::Struct(fields) => {
                self.align(8)?;
                let mut values = Vec::with_capacity(fields.len());
                for f in fields {
                    values.push(self.value_depth(f, depth + 1)?);
                }
                Value::Struct(values)
            }
            Type::DictEntry(k, v) => {
                self.align(8)?;
                let key = self.value_depth(k, depth + 1)?;
                let val = self.value_depth(v, depth + 1)?;
                Value::DictEntry(Box::new(key), Box::new(val))
            }
        })
    }
}

/// Decode a body (or any value sequence) described by `signature`.
/// The whole input must be consumed exactly.
pub fn decode_values(signature: &str, bytes: &[u8], endian: Endian) -> Result<Vec<Value>> {
    let types = parse_signature(signature)?;
    if bytes.len() > MAX_MESSAGE_LEN {
        return Err(val_err("body exceeds maximum message size"));
    }
    let mut reader = Reader {
        bytes,
        pos: 0,
        endian,
        budget: MAX_BODY_VALUES,
    };
    let mut values = Vec::with_capacity(types.len());
    for ty in &types {
        values.push(reader.value(ty)?);
    }
    if reader.pos != bytes.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(values)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageType {
    MethodCall = 1,
    MethodReturn = 2,
    Error = 3,
    Signal = 4,
}

impl MessageType {
    fn from_byte(b: u8) -> Result<MessageType> {
        Ok(match b {
            1 => MessageType::MethodCall,
            2 => MessageType::MethodReturn,
            3 => MessageType::Error,
            4 => MessageType::Signal,
            other => return Err(msg_err(format!("unknown message type {other}"))),
        })
    }
}

/// Header fields; which are required depends on the message type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderFields {
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    /// Signature of the body; `None` means an empty body.
    pub signature: Option<String>,
    pub unix_fds: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub endian: Endian,
    pub message_type: MessageType,
    pub flags: u8,
    /// Non-zero, unique per connection direction.
    pub serial: u32,
    pub fields: HeaderFields,
    pub body: Vec<u8>,
}

impl Message {
    fn with_args(
        message_type: MessageType,
        serial: u32,
        mut fields: HeaderFields,
        args: &[Value],
    ) -> Result<Message> {
        let sig = signature_of(args)?;
        fields.signature = if sig.is_empty() { None } else { Some(sig) };
        Ok(Message {
            endian: Endian::Little,
            message_type,
            flags: 0,
            serial,
            fields,
            body: encode_body(args, Endian::Little)?,
        })
    }

    pub fn method_call(
        serial: u32,
        destination: Option<&str>,
        path: &str,
        interface: Option<&str>,
        member: &str,
        args: &[Value],
    ) -> Result<Message> {
        validate_object_path(path)?;
        Self::with_args(
            MessageType::MethodCall,
            serial,
            HeaderFields {
                path: Some(path.to_string()),
                interface: interface.map(str::to_string),
                member: Some(member.to_string()),
                destination: destination.map(str::to_string),
                ..Default::default()
            },
            args,
        )
    }

    pub fn method_return(
        serial: u32,
        reply_serial: u32,
        destination: Option<&str>,
        args: &[Value],
    ) -> Result<Message> {
        Self::with_args(
            MessageType::MethodReturn,
            serial,
            HeaderFields {
                reply_serial: Some(reply_serial),
                destination: destination.map(str::to_string),
                ..Default::default()
            },
            args,
        )
    }

    /// Error reply; the body is the human-readable message string.
    pub fn error(
        serial: u32,
        reply_serial: u32,
        destination: Option<&str>,
        error_name: &str,
        message: &str,
    ) -> Result<Message> {
        Self::with_args(
            MessageType::Error,
            serial,
            HeaderFields {
                error_name: Some(error_name.to_string()),
                reply_serial: Some(reply_serial),
                destination: destination.map(str::to_string),
                ..Default::default()
            },
            &[Value::String(message.to_string())],
        )
    }

    pub fn signal(
        serial: u32,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Value],
    ) -> Result<Message> {
        validate_object_path(path)?;
        Self::with_args(
            MessageType::Signal,
            serial,
            HeaderFields {
                path: Some(path.to_string()),
                interface: Some(interface.to_string()),
                member: Some(member.to_string()),
                ..Default::default()
            },
            args,
        )
    }

    /// Decode the body according to the signature header field.
    pub fn body_values(&self) -> Result<Vec<Value>> {
        match &self.fields.signature {
            Some(sig) => decode_values(sig, &self.body, self.endian),
            None if self.body.is_empty() => Ok(Vec::new()),
            None => Err(msg_err("body present but no signature field")),
        }
    }

    fn check_required_fields(&self) -> Result<()> {
        let f = &self.fields;
        let missing = |name: &str| {
            msg_err(format!(
                "{:?} message missing {name} field",
                self.message_type
            ))
        };
        match self.message_type {
            MessageType::MethodCall => {
                if f.path.is_none() {
                    return Err(missing("path"));
                }
                if f.member.is_none() {
                    return Err(missing("member"));
                }
            }
            MessageType::MethodReturn => {
                if f.reply_serial.is_none() {
                    return Err(missing("reply_serial"));
                }
            }
            MessageType::Error => {
                if f.error_name.is_none() {
                    return Err(missing("error_name"));
                }
                if f.reply_serial.is_none() {
                    return Err(missing("reply_serial"));
                }
            }
            MessageType::Signal => {
                if f.path.is_none() {
                    return Err(missing("path"));
                }
                if f.interface.is_none() {
                    return Err(missing("interface"));
                }
                if f.member.is_none() {
                    return Err(missing("member"));
                }
            }
        }
        Ok(())
    }

    /// Validate header-field values beyond presence: name shapes,
    /// fd count, signature non-empty. Shared by encode/decode so
    /// we never emit what we would refuse to receive.
    fn validate_fields(&self) -> Result<()> {
        let f = &self.fields;
        if let Some(sig) = &f.signature {
            if sig.is_empty() {
                return Err(msg_err("empty signature field (omit it instead)"));
            }
            parse_signature(sig)?;
        }
        if let Some(path) = &f.path {
            validate_object_path(path)?;
        }
        if let Some(interface) = &f.interface {
            validate_interface_name(interface)?;
        }
        if let Some(member) = &f.member {
            validate_member_name(member)?;
        }
        if let Some(error_name) = &f.error_name {
            validate_interface_name(error_name)?;
        }
        for name in [&f.destination, &f.sender].into_iter().flatten() {
            validate_bus_name(name)?;
        }
        if let Some(fds) = f.unix_fds {
            if fds > MAX_UNIX_FDS {
                return Err(msg_err("unix-fd count exceeds spec maximum"));
            }
        }
        if f.reply_serial == Some(0) {
            return Err(msg_err("reply serial must not be zero"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.serial == 0 {
            return Err(msg_err("serial must not be zero"));
        }
        if self.flags
            & !(FLAG_NO_REPLY_EXPECTED | FLAG_NO_AUTO_START | FLAG_ALLOW_INTERACTIVE_AUTHORIZATION)
            != 0
        {
            return Err(msg_err("unknown message flags set"));
        }
        if self.body.len() > MAX_MESSAGE_LEN {
            return Err(msg_err("message exceeds 128 MiB"));
        }
        self.check_required_fields()?;
        self.validate_fields()?;
        // Body must actually match its signature; emitting a
        // message no conforming peer can decode is a bug here,
        // not something to put on the wire.
        match &self.fields.signature {
            Some(sig) => {
                decode_values(sig, &self.body, self.endian)?;
            }
            None if !self.body.is_empty() => {
                return Err(msg_err("body present but no signature field"));
            }
            None => {}
        }

        let mut enc = Encoder {
            buf: Vec::new(),
            endian: self.endian,
        };
        enc.buf.push(match self.endian {
            Endian::Little => b'l',
            Endian::Big => b'B',
        });
        enc.buf.push(self.message_type as u8);
        enc.buf.push(self.flags);
        enc.buf.push(1); // protocol version
        enc.u32(u32::try_from(self.body.len()).map_err(|_| msg_err("body too large"))?);
        enc.u32(self.serial);

        // Header fields: a(yv). The array length word lands at offset 12,
        // so the first struct (alignment 8) starts at offset 16.
        let fields: [(u8, Option<Value>); 9] = [
            (FIELD_PATH, self.fields.path.clone().map(Value::ObjectPath)),
            (
                FIELD_INTERFACE,
                self.fields.interface.clone().map(Value::String),
            ),
            (FIELD_MEMBER, self.fields.member.clone().map(Value::String)),
            (
                FIELD_ERROR_NAME,
                self.fields.error_name.clone().map(Value::String),
            ),
            (
                FIELD_REPLY_SERIAL,
                self.fields.reply_serial.map(Value::UInt32),
            ),
            (
                FIELD_DESTINATION,
                self.fields.destination.clone().map(Value::String),
            ),
            (FIELD_SENDER, self.fields.sender.clone().map(Value::String)),
            (
                FIELD_SIGNATURE,
                self.fields.signature.clone().map(Value::Signature),
            ),
            (FIELD_UNIX_FDS, self.fields.unix_fds.map(Value::UInt32)),
        ];
        let items: Vec<Value> = fields
            .into_iter()
            .filter_map(|(code, value)| {
                value.and_then(|v| {
                    let signature = v.signature().ok()?;
                    Some(Value::Struct(vec![
                        Value::Byte(code),
                        Value::Variant {
                            signature,
                            value: Box::new(v),
                        },
                    ]))
                })
            })
            .collect();
        enc.value(&Value::Array {
            element: "(yv)".to_string(),
            items,
        })?;
        enc.align(8);
        enc.buf.extend_from_slice(&self.body);
        if enc.buf.len() > MAX_MESSAGE_LEN {
            return Err(msg_err("message exceeds 128 MiB"));
        }
        Ok(enc.buf)
    }

    /// Decode one message from the front of `bytes`, returning it and the
    /// number of bytes consumed (for stream framing). Unknown header
    /// fields are ignored, per spec.
    pub fn decode(bytes: &[u8]) -> Result<(Message, usize)> {
        if bytes.len() < 16 {
            return Err(Error::Truncated);
        }
        let endian = match bytes[0] {
            b'l' => Endian::Little,
            b'B' => Endian::Big,
            other => return Err(msg_err(format!("bad endianness byte {other:#04x}"))),
        };
        let message_type = MessageType::from_byte(bytes[1])?;
        let flags = bytes[2];
        if flags
            & !(FLAG_NO_REPLY_EXPECTED | FLAG_NO_AUTO_START | FLAG_ALLOW_INTERACTIVE_AUTHORIZATION)
            != 0
        {
            return Err(msg_err("unknown message flags set"));
        }
        if bytes[3] != 1 {
            return Err(msg_err(format!(
                "unsupported protocol version {}",
                bytes[3]
            )));
        }
        let mut reader = Reader {
            bytes,
            pos: 4,
            endian,
            budget: MAX_BODY_VALUES,
        };
        let body_len = reader.u32()? as usize;
        let serial = reader.u32()?;
        if serial == 0 {
            return Err(msg_err("serial must not be zero"));
        }
        let header_len = reader.u32()? as usize;
        let header_start = reader.pos;
        let header_end = header_start
            .checked_add(header_len)
            .ok_or(Error::Truncated)?;
        if header_len > MAX_HEADER_LEN {
            return Err(msg_err("header array implausibly large"));
        }
        if header_end > bytes.len() || header_end > MAX_MESSAGE_LEN {
            return Err(Error::Truncated);
        }

        let mut fields = HeaderFields::default();
        while reader.pos < header_end {
            reader.align(8)?;
            if reader.pos >= header_end {
                break;
            }
            let code = reader.u8()?;
            let variant = reader.value(&Type::Variant)?;
            if reader.pos > header_end {
                return Err(msg_err("header field overruns header array"));
            }
            let Value::Variant { signature, value } = variant else {
                unreachable!("decoded as variant");
            };
            let expected = match code {
                FIELD_PATH => Some("o"),
                FIELD_INTERFACE | FIELD_MEMBER | FIELD_ERROR_NAME | FIELD_DESTINATION
                | FIELD_SENDER => Some("s"),
                FIELD_REPLY_SERIAL | FIELD_UNIX_FDS => Some("u"),
                FIELD_SIGNATURE => Some("g"),
                _ => None, // unknown field: ignore
            };
            let Some(expected) = expected else { continue };
            if signature != expected {
                return Err(msg_err(format!(
                    "header field {code} has signature {signature:?}, expected {expected:?}"
                )));
            }
            let slot_taken = match code {
                FIELD_PATH => fields.path.is_some(),
                FIELD_INTERFACE => fields.interface.is_some(),
                FIELD_MEMBER => fields.member.is_some(),
                FIELD_ERROR_NAME => fields.error_name.is_some(),
                FIELD_REPLY_SERIAL => fields.reply_serial.is_some(),
                FIELD_DESTINATION => fields.destination.is_some(),
                FIELD_SENDER => fields.sender.is_some(),
                FIELD_SIGNATURE => fields.signature.is_some(),
                FIELD_UNIX_FDS => fields.unix_fds.is_some(),
                _ => unreachable!(),
            };
            if slot_taken {
                return Err(msg_err(format!("duplicate header field {code}")));
            }
            match (code, *value) {
                (FIELD_PATH, Value::ObjectPath(v)) => fields.path = Some(v),
                (FIELD_INTERFACE, Value::String(v)) => fields.interface = Some(v),
                (FIELD_MEMBER, Value::String(v)) => fields.member = Some(v),
                (FIELD_ERROR_NAME, Value::String(v)) => fields.error_name = Some(v),
                (FIELD_REPLY_SERIAL, Value::UInt32(v)) => fields.reply_serial = Some(v),
                (FIELD_DESTINATION, Value::String(v)) => fields.destination = Some(v),
                (FIELD_SENDER, Value::String(v)) => fields.sender = Some(v),
                (FIELD_SIGNATURE, Value::Signature(v)) => fields.signature = Some(v),
                (FIELD_UNIX_FDS, Value::UInt32(v)) => fields.unix_fds = Some(v),
                _ => return Err(msg_err(format!("header field {code} has wrong value type"))),
            }
        }
        reader.pos = header_end;
        reader.align(8)?;
        let body_end = reader.pos.checked_add(body_len).ok_or(Error::Truncated)?;
        if body_end > bytes.len() || body_end > MAX_MESSAGE_LEN {
            return Err(Error::Truncated);
        }
        let body = bytes[reader.pos..body_end].to_vec();
        let message = Message {
            endian,
            message_type,
            flags,
            serial,
            fields,
            body,
        };
        message.check_required_fields()?;
        message.validate_fields()?;
        // Decode the body eagerly: a message whose body does not
        // match its signature is malformed now, not a surprise for
        // whoever later calls body_values (and the value budget
        // bounds the work).
        message.body_values()?;
        Ok((message, body_end))
    }
}

// ---- SASL authentication -------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(Error::InvalidAuth("odd-length hex".into()));
    }
    let nibble = |c: u8| -> Result<u8> {
        Ok(match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return Err(Error::InvalidAuth("bad hex".into())),
        })
    };
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

/// First bytes on a new connection: NUL, then AUTH EXTERNAL with the
/// hex-encoded ASCII uid (the usual session-bus mechanism on Unix).
pub fn auth_external(uid: u32) -> Vec<u8> {
    format!(
        "\0AUTH EXTERNAL {}\r\n",
        hex_encode(uid.to_string().as_bytes())
    )
    .into_bytes()
}

/// Ask the bus which mechanisms it supports: NUL, then bare AUTH.
pub fn auth_mechanisms() -> Vec<u8> {
    b"\0AUTH\r\n".to_vec()
}

pub fn auth_negotiate_unix_fd() -> Vec<u8> {
    b"NEGOTIATE_UNIX_FD\r\n".to_vec()
}

pub fn auth_begin() -> Vec<u8> {
    b"BEGIN\r\n".to_vec()
}

pub fn auth_cancel() -> Vec<u8> {
    b"CANCEL\r\n".to_vec()
}

/// A parsed server auth reply line (without the trailing CRLF).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthReply {
    /// Authentication succeeded; carries the server GUID.
    Ok(String),
    /// Mechanism rejected; carries the mechanisms the server supports.
    Rejected(Vec<String>),
    /// Challenge data (hex-decoded; may be empty).
    Data(Vec<u8>),
    Error(String),
    AgreeUnixFd,
}

pub fn parse_auth_reply(line: &[u8]) -> Result<AuthReply> {
    if line.len() > 4096 {
        return Err(Error::InvalidAuth("auth reply line too long".into()));
    }
    let line = line.strip_suffix(b"\r\n").unwrap_or(line);
    if line.iter().any(|b| *b < 0x20 || *b == 0x7f) {
        return Err(Error::InvalidAuth("control character in auth reply".into()));
    }
    let text =
        std::str::from_utf8(line).map_err(|_| Error::InvalidAuth("reply is not UTF-8".into()))?;
    let (command, rest) = match text.split_once(' ') {
        Some((c, r)) => (c, Some(r)),
        None => (text, None),
    };
    Ok(match command {
        "OK" => {
            // GUID is 32 hex chars; anything else (spaces, junk a
            // peer could smuggle into logs) is not a GUID.
            let guid = rest
                .filter(|r| r.len() == 32 && r.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| Error::InvalidAuth("OK without a valid GUID".into()))?;
            AuthReply::Ok(guid.to_string())
        }
        "REJECTED" => {
            // Every listed mechanism must be well-formed; silently
            // filtering junk would report a false mechanism set.
            let mut mechanisms = Vec::new();
            if let Some(r) = rest {
                for m in r.split(' ') {
                    if m.is_empty()
                        || m.len() > 64
                        || mechanisms.len() >= 32
                        || !m
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(Error::InvalidAuth("malformed mechanism in REJECTED".into()));
                    }
                    if mechanisms.iter().any(|seen| seen == m) {
                        return Err(Error::InvalidAuth("duplicate mechanism in REJECTED".into()));
                    }
                    mechanisms.push(m.to_string());
                }
            }
            AuthReply::Rejected(mechanisms)
        }
        "DATA" => AuthReply::Data(match rest {
            // Bare DATA is the canonical empty challenge;
            // "DATA " (empty hex) is a second spelling.
            Some("") => return Err(Error::InvalidAuth("empty DATA hex".into())),
            Some(hex) => hex_decode(hex)?,
            None => Vec::new(),
        }),
        "ERROR" => {
            // Error text reaches logs/UI: no format/bidi spoofing
            // chars, and no padded/empty second spellings.
            let text = rest.unwrap_or_default();
            if rest == Some("")
                || text != text.trim()
                || text
                    .chars()
                    .any(|c| c.is_control() || crate::dnd::is_format_char(c))
            {
                return Err(Error::InvalidAuth("malformed ERROR text".into()));
            }
            AuthReply::Error(text.to_string())
        }
        "AGREE_UNIX_FD" if rest.is_none() => AuthReply::AgreeUnixFd,
        _ => return Err(Error::InvalidAuth("unknown auth reply".into())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(values: &[Value]) -> Vec<Value> {
        let sig = signature_of(values).unwrap();
        let bytes = encode_body(values, Endian::Little).unwrap();
        decode_values(&sig, &bytes, Endian::Little).unwrap()
    }

    #[test]
    fn signature_parsing_valid() {
        assert_eq!(parse_signature("").unwrap(), vec![]);
        assert_eq!(
            parse_signature("is").unwrap(),
            vec![Type::Int32, Type::String]
        );
        assert_eq!(
            parse_signature("a{sv}").unwrap(),
            vec![Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::Variant)
            )))]
        );
        assert_eq!(parse_signature("(is)a{ss}").unwrap().len(), 2);
        assert!(parse_signature("a((i))").is_ok());
        assert!(parse_signature("(a{ss})").is_ok());
        assert!(parse_signature("a{sa{sv}}").is_ok());
        // Rendering round-trips.
        for sig in ["ybnqiuxtdsoghv", "a(so)", "a{sv}", "((i)(s))"] {
            let rendered: String = parse_signature(sig)
                .unwrap()
                .iter()
                .map(|t| t.signature())
                .collect();
            assert_eq!(rendered, sig);
        }
    }

    #[test]
    fn signature_parsing_invalid() {
        for sig in [
            "z",       // unknown code
            "a",       // array without element
            "(i",      // unterminated struct
            "()",      // empty struct
            "{ss}",    // dict entry outside array
            "a{vs}",   // variant key
            "a{ds}",   // double key
            "a{(i)s}", // struct key
            "a{ss",    // unterminated dict
            "a{sss}",  // dict entry with 3 parts
            "i)",      // stray close
        ] {
            assert!(parse_signature(sig).is_err(), "{sig:?} should fail");
        }
        let deep_array = "a".repeat(MAX_NESTING + 1) + "i";
        assert!(parse_signature(&deep_array).is_err());
        let deep_struct = "(".repeat(MAX_NESTING + 1) + "i" + &")".repeat(MAX_NESTING + 1);
        assert!(parse_signature(&deep_struct).is_err());
        assert!(parse_signature(&"i".repeat(MAX_SIGNATURE_LEN + 1)).is_err());
    }

    #[test]
    fn alignment_known_answers() {
        // String: length, bytes, NUL.
        assert_eq!(
            encode_body(&[Value::String("hi".into())], Endian::Little).unwrap(),
            vec![2, 0, 0, 0, b'h', b'i', 0]
        );
        // Byte then i64: 7 padding bytes to the 8-byte boundary.
        let bytes = encode_body(&[Value::Byte(1), Value::Int64(2)], Endian::Little).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[0], 1);
        assert!(bytes[1..8].iter().all(|&b| b == 0));
        assert_eq!(bytes[8], 2);
        // Byte then i16: 1 padding byte.
        let bytes = encode_body(&[Value::Byte(1), Value::Int16(0x0203)], Endian::Little).unwrap();
        assert_eq!(bytes, vec![1, 0, 3, 2]);
        // Struct (yu): struct alignment 8, byte, 3 pad, u32.
        let bytes = encode_body(
            &[Value::Struct(vec![Value::Byte(1), Value::UInt32(2)])],
            Endian::Little,
        )
        .unwrap();
        assert_eq!(bytes, vec![1, 0, 0, 0, 2, 0, 0, 0]);
        // a(ii) with one element: length 8, 4 pad (element alignment 8),
        // then the struct.
        let bytes = encode_body(
            &[Value::array(
                "(ii)",
                vec![Value::Struct(vec![Value::Int32(1), Value::Int32(2)])],
            )],
            Endian::Little,
        )
        .unwrap();
        assert_eq!(bytes, vec![8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
        // Array after an unaligned byte: padding before the length word
        // must not corrupt the length.
        let values = vec![Value::Byte(9), Value::array("i", vec![Value::Int32(5)])];
        assert_eq!(rt(&values), values);
        // Empty array is just a zero length.
        assert_eq!(
            encode_body(&[Value::array("s", vec![])], Endian::Little).unwrap(),
            vec![0, 0, 0, 0]
        );
    }

    #[test]
    fn dict_and_variant_known_answer() {
        // a{sv} {"k": variant(u32 7)}:
        //   0: array length 16 | 4: pad to 8 | 8: dict entry:
        //   string len 1, "k\0" (ends 14), variant sig 01 "u" 00 (ends 17),
        //   pad to 20, u32 7 (ends 24). Element data is 16 bytes.
        let value = Value::dict(
            "s",
            "v",
            vec![(
                Value::String("k".into()),
                Value::variant(Value::UInt32(7)).unwrap(),
            )],
        );
        let bytes = encode_body(&[value.clone()], Endian::Little).unwrap();
        assert_eq!(bytes.len(), 24);
        assert_eq!(&bytes[0..4], &[16, 0, 0, 0]);
        assert_eq!(&bytes[8..14], &[1, 0, 0, 0, b'k', 0]);
        assert_eq!(&bytes[14..17], &[1, b'u', 0]);
        assert_eq!(&bytes[20..24], &[7, 0, 0, 0]);
        assert_eq!(rt(&[value.clone()]), vec![value]);
    }

    #[test]
    fn roundtrip_all_types() {
        let values = vec![
            Value::Byte(255),
            Value::Bool(true),
            Value::Int16(-2),
            Value::UInt16(65535),
            Value::Int32(-123456),
            Value::UInt32(4000000000),
            Value::Int64(-9_000_000_000),
            Value::UInt64(u64::MAX),
            Value::Double(1.5),
            Value::String("héllo".into()),
            Value::ObjectPath("/org/a11y/atspi/accessible/root".into()),
            Value::Signature("a{sv}".into()),
            Value::UnixFd(3),
            Value::variant(Value::array("s", vec![Value::String("x".into())])).unwrap(),
            Value::array(
                "(so)",
                vec![Value::Struct(vec![
                    Value::String(":1.42".into()),
                    Value::ObjectPath("/org/a11y/atspi/accessible/1".into()),
                ])],
            ),
            Value::dict("s", "s", vec![]),
        ];
        assert_eq!(rt(&values), values);
        // Big-endian round-trip too.
        let sig = signature_of(&values).unwrap();
        let bytes = encode_body(&values, Endian::Big).unwrap();
        assert_eq!(decode_values(&sig, &bytes, Endian::Big).unwrap(), values);
        // Big-endian u32 is most-significant byte first.
        assert_eq!(
            encode_body(&[Value::UInt32(0x01020304)], Endian::Big).unwrap(),
            vec![1, 2, 3, 4]
        );
    }

    #[test]
    fn decode_rejects_garbage() {
        // Boolean must be 0 or 1.
        assert!(decode_values("b", &[2, 0, 0, 0], Endian::Little).is_err());
        // Truncated string.
        assert_eq!(
            decode_values("s", &[5, 0, 0, 0, b'a'], Endian::Little),
            Err(Error::Truncated)
        );
        // String without NUL terminator.
        assert!(decode_values("s", &[1, 0, 0, 0, b'a', b'b'], Endian::Little).is_err());
        // Invalid UTF-8.
        assert!(decode_values("s", &[1, 0, 0, 0, 0xff, 0], Endian::Little).is_err());
        // Trailing bytes.
        assert_eq!(
            decode_values("y", &[1, 2], Endian::Little),
            Err(Error::TrailingBytes)
        );
        // Bad object path on the wire.
        let bad = encode_body(&[Value::String("/a//b".into())], Endian::Little).unwrap();
        assert!(decode_values("o", &bad, Endian::Little).is_err());
        // Array length overrunning the input.
        assert_eq!(
            decode_values("ai", &[100, 0, 0, 0, 1, 0, 0, 0], Endian::Little),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn value_validation() {
        // Heterogeneous array.
        assert!(Value::array("i", vec![Value::String("x".into())])
            .signature()
            .is_err());
        // Variant signature mismatch.
        assert!(Value::Variant {
            signature: "i".into(),
            value: Box::new(Value::String("x".into())),
        }
        .signature()
        .is_err());
        // Dict entry as struct field / top level.
        let entry = Value::DictEntry(
            Box::new(Value::String("k".into())),
            Box::new(Value::String("v".into())),
        );
        assert!(Value::Struct(vec![entry.clone()]).signature().is_err());
        assert!(encode_value(&entry, Endian::Little).is_err());
        assert!(signature_of(&[entry]).is_err());
        // Bad object paths.
        for path in ["", "relative", "/a/", "/a//b", "/a-b", "/a.b"] {
            assert!(validate_object_path(path).is_err(), "{path:?}");
        }
        for path in ["/", "/a", "/org/freedesktop/DBus", "/a1/_b"] {
            assert!(validate_object_path(path).is_ok(), "{path:?}");
        }
    }

    #[test]
    fn message_roundtrip_method_call() {
        let msg = Message::method_call(
            42,
            Some("org.a11y.atspi.Registry"),
            "/org/a11y/atspi/accessible/root",
            Some("org.a11y.atspi.Accessible"),
            "GetChildren",
            &[],
        )
        .unwrap();
        let bytes = msg.encode().unwrap();
        assert_eq!(bytes[0], b'l');
        assert_eq!(bytes[1], 1); // method call
        assert_eq!(bytes[3], 1); // version
        let (decoded, consumed) = Message::decode(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded, msg);
        assert_eq!(decoded.body_values().unwrap(), vec![]);

        // With arguments, and trailing stream bytes.
        let msg = Message::method_call(
            7,
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "RequestName",
            &[Value::String("org.example.App".into()), Value::UInt32(0)],
        )
        .unwrap();
        let mut stream = msg.encode().unwrap();
        let msg_len = stream.len();
        stream.extend_from_slice(&[0xaa; 5]);
        let (decoded, consumed) = Message::decode(&stream).unwrap();
        assert_eq!(consumed, msg_len);
        assert_eq!(decoded.fields.signature.as_deref(), Some("su"));
        assert_eq!(
            decoded.body_values().unwrap(),
            vec![Value::String("org.example.App".into()), Value::UInt32(0)]
        );
        // Body starts on an 8-byte boundary.
        assert_eq!((msg_len - decoded.body.len()) % 8, 0);
    }

    #[test]
    fn message_roundtrip_reply_error_signal() {
        let reply = Message::method_return(
            9,
            42,
            Some(":1.42"),
            &[Value::array(
                "u",
                vec![Value::UInt32(25), Value::UInt32(30)],
            )],
        )
        .unwrap();
        let (decoded, _) = Message::decode(&reply.encode().unwrap()).unwrap();
        assert_eq!(decoded, reply);
        assert_eq!(decoded.fields.reply_serial, Some(42));

        let err = Message::error(
            10,
            42,
            Some(":1.42"),
            "org.freedesktop.DBus.Error.UnknownMethod",
            "no such method",
        )
        .unwrap();
        let (decoded, _) = Message::decode(&err.encode().unwrap()).unwrap();
        assert_eq!(decoded, err);
        assert_eq!(
            decoded.body_values().unwrap(),
            vec![Value::String("no such method".into())]
        );

        let sig = Message::signal(
            11,
            "/org/a11y/atspi/accessible/1",
            "org.a11y.atspi.Event.Object",
            "StateChanged",
            &[
                Value::String("focused".into()),
                Value::Int32(1),
                Value::Int32(0),
                Value::variant(Value::Int32(0)).unwrap(),
                Value::array(
                    "(so)",
                    vec![Value::Struct(vec![
                        Value::String(":1.42".into()),
                        Value::ObjectPath("/org/a11y/atspi/accessible/1".into()),
                    ])],
                ),
            ],
        )
        .unwrap();
        let (decoded, _) = Message::decode(&sig.encode().unwrap()).unwrap();
        assert_eq!(decoded, sig);
    }

    #[test]
    fn message_decode_rejects_garbage() {
        let msg = Message::method_return(1, 1, None, &[]).unwrap();
        let bytes = msg.encode().unwrap();
        // Truncated.
        assert_eq!(Message::decode(&bytes[..10]), Err(Error::Truncated));
        assert_eq!(
            Message::decode(&bytes[..bytes.len() - 1]),
            Err(Error::Truncated)
        );
        // Bad endianness / version / type.
        let mut bad = bytes.clone();
        bad[0] = b'x';
        assert!(Message::decode(&bad).is_err());
        let mut bad = bytes.clone();
        bad[3] = 2;
        assert!(Message::decode(&bad).is_err());
        let mut bad = bytes;
        bad[1] = 99;
        assert!(Message::decode(&bad).is_err());
        // Serial zero cannot be encoded.
        assert!(Message::method_return(0, 1, None, &[])
            .unwrap()
            .encode()
            .is_err());
        // Required fields enforced.
        let mut incomplete = Message::method_return(1, 1, None, &[]).unwrap();
        incomplete.fields.reply_serial = None;
        assert!(incomplete.encode().is_err());
    }

    #[test]
    fn auth_handshake_bytes() {
        // uid 1000 -> ASCII "1000" -> hex "31303030".
        assert_eq!(
            auth_external(1000),
            b"\0AUTH EXTERNAL 31303030\r\n".to_vec()
        );
        assert_eq!(auth_external(0), b"\0AUTH EXTERNAL 30\r\n".to_vec());
        assert_eq!(auth_mechanisms(), b"\0AUTH\r\n".to_vec());
        assert_eq!(auth_negotiate_unix_fd(), b"NEGOTIATE_UNIX_FD\r\n".to_vec());
        assert_eq!(auth_begin(), b"BEGIN\r\n".to_vec());

        assert_eq!(
            parse_auth_reply(b"OK 0123456789abcdef0123456789abcdef\r\n").unwrap(),
            AuthReply::Ok("0123456789abcdef0123456789abcdef".into())
        );
        assert_eq!(
            parse_auth_reply(b"REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n").unwrap(),
            AuthReply::Rejected(vec!["EXTERNAL".into(), "DBUS_COOKIE_SHA1".into()])
        );
        assert_eq!(
            parse_auth_reply(b"DATA 48656c6c6f\r\n").unwrap(),
            AuthReply::Data(b"Hello".to_vec())
        );
        assert_eq!(
            parse_auth_reply(b"DATA\r\n").unwrap(),
            AuthReply::Data(vec![])
        );
        assert_eq!(
            parse_auth_reply(b"ERROR Authentication failed\r\n").unwrap(),
            AuthReply::Error("Authentication failed".into())
        );
        assert_eq!(
            parse_auth_reply(b"AGREE_UNIX_FD\r\n").unwrap(),
            AuthReply::AgreeUnixFd
        );
        assert!(parse_auth_reply(b"OK\r\n").is_err());
        assert!(parse_auth_reply(b"WAT\r\n").is_err());
        assert!(parse_auth_reply(b"DATA xyz\r\n").is_err());
    }

    #[test]
    fn variant_nesting_bomb_rejected_not_stack_overflow() {
        // 100k nested variants: signature is "v" at every level, so
        // signature-depth caps never fired; decode recursed to crash.
        let mut body = Vec::new();
        for _ in 0..100_000 {
            body.extend_from_slice(&[1, b'v', 0]);
        }
        body.extend_from_slice(&[1, b'y', 0, 7]);
        assert!(decode_values("v", &body, Endian::Little).is_err());
        // Same on encode: build deep value iteratively.
        let mut value = Value::Byte(7);
        for _ in 0..1000 {
            value = Value::Variant {
                signature: "v".into(),
                value: Box::new(value),
            };
        }
        assert!(encode_value(&value, Endian::Little).is_err());
        // Forget it rather than dropping recursively in the test.
        std::mem::forget(value);
        // Moderate nesting still works.
        let mut value = Value::Byte(7);
        for _ in 0..10 {
            value = Value::variant(value).unwrap();
        }
        let bytes = encode_value(&value, Endian::Little).unwrap();
        assert_eq!(
            decode_values("v", &bytes, Endian::Little).unwrap(),
            vec![value]
        );
    }

    #[test]
    fn hostile_messages_rejected() {
        let msg = Message::method_call(
            1,
            Some("org.example.App"),
            "/org/example",
            Some("org.example.Iface"),
            "Method",
            &[Value::UInt32(1)],
        )
        .unwrap();
        let bytes = msg.encode().unwrap();
        // Unknown flags.
        let mut bad = bytes.clone();
        bad[2] = 0x80;
        assert!(Message::decode(&bad).is_err());
        // Non-zero alignment padding (body starts at 8-boundary;
        // flip a header padding byte if present, else body pad).
        // Header array ends before body; find a zero pad byte in
        // the header region and set it.
        let mut bad = bytes.clone();
        // Offset 16 is first struct start; byte 17.. are padding
        // before the variant signature in typical layout. Only
        // assert rejection when that byte is indeed padding (0).
        if bad[17] == 0 {
            bad[17] = 0xff;
            assert!(Message::decode(&bad).is_err());
        }
        // Every truncation / single-byte mutation: no panic.
        for len in 0..bytes.len() {
            let _ = Message::decode(&bytes[..len]);
        }
        for i in 0..bytes.len() {
            for v in [0u8, 0xff, 0x7f] {
                let mut mutated = bytes.clone();
                mutated[i] = v;
                if let Ok((decoded, _)) = Message::decode(&mutated) {
                    let _ = decoded.body_values();
                }
            }
        }
        // Invalid names never encode.
        for dest in [
            "not a name",
            "org..example",
            "9org.example",
            ":1",
            ":a.b",
            "",
        ] {
            let m = Message::method_call(1, Some(dest), "/x", None, "M", &[]);
            assert!(m.unwrap().encode().is_err(), "{dest:?}");
        }
        assert!(validate_bus_name(":1.42").is_ok());
        assert!(validate_bus_name("org.example.App-1").is_ok());
        assert!(validate_member_name("Method_1").is_ok());
        assert!(validate_member_name("9Method").is_err());
        assert!(validate_interface_name("org.example.Iface-1").is_err());
        assert!(validate_bus_name("org.example.App-1").is_ok());
        // Body/signature mismatch never encodes.
        let mut m = Message::method_return(1, 1, None, &[Value::UInt32(1)]).unwrap();
        m.body = vec![1, 2];
        assert!(m.encode().is_err());
        let mut m = Message::method_return(1, 1, None, &[]).unwrap();
        m.body = vec![1];
        assert!(m.encode().is_err());
        m.fields.signature = Some(String::new());
        m.body = Vec::new();
        assert!(m.encode().is_err());
        // Auth replies: GUID shape, controls, length.
        assert!(parse_auth_reply(b"OK not-a-guid\r\n").is_err());
        assert!(parse_auth_reply(b"OK 0123456789abcdef0123456789abcdef extra\r\n").is_err());
        assert!(parse_auth_reply(b"ERROR bad\x1b[31mred\r\n").is_err());
        assert!(parse_auth_reply(&vec![b'A'; 5000]).is_err());
        assert!(parse_auth_reply(b"AGREE_UNIX_FD junk\r\n").is_err());
    }

    #[test]
    fn body_value_budget() {
        // Array of bytes claiming 2M elements with the bytes present
        // would build 2M Values; budget refuses.
        let mut body = Vec::new();
        body.extend_from_slice(&(2_000_000u32).to_le_bytes());
        body.resize(4 + 2_000_000, 7);
        assert!(decode_values("ay", &body, Endian::Little).is_err());
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_auth_rejected_invalid_mechanism_refused() {
        assert!(parse_auth_reply(b"REJECTED EXTERNAL bogus-mech").is_err());
        assert!(parse_auth_reply(b"REJECTED EXTERNAL  ").is_err());
        assert_eq!(
            parse_auth_reply(b"REJECTED EXTERNAL DBUS_COOKIE_SHA1").unwrap(),
            AuthReply::Rejected(vec!["EXTERNAL".into(), "DBUS_COOKIE_SHA1".into()])
        );
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_bus_name_canonical() {
        assert!(validate_bus_name(":1.42").is_ok());
        assert!(validate_bus_name(":01.42").is_err());
        assert!(validate_bus_name(":1.042").is_err());
        assert!(validate_bus_name(":1.0").is_ok());
        assert!(validate_bus_name("org.-example.App").is_err());
        assert!(validate_bus_name("org.example.App-1").is_ok());
    }
}

#[cfg(test)]
mod proof125_tests {
    use super::*;
    #[test]
    fn proof125_auth_reply_canonical() {
        // Format/bidi chars in ERROR text are log-spoofing payload.
        assert!(parse_auth_reply("ERROR bad\u{202e}text\r\n".as_bytes()).is_err());
        assert!(parse_auth_reply(b"ERROR \r\n").is_err());
        assert!(parse_auth_reply(b"ERROR  padded\r\n").is_err());
        assert!(parse_auth_reply(b"ERROR padded \r\n").is_err());
        // Duplicate mechanisms fabricate a larger mechanism set.
        assert!(parse_auth_reply(b"REJECTED EXTERNAL EXTERNAL\r\n").is_err());
        // Bare DATA is the canonical empty challenge; DATA+space is not.
        assert!(parse_auth_reply(b"DATA \r\n").is_err());
        assert_eq!(
            parse_auth_reply(b"DATA\r\n").unwrap(),
            AuthReply::Data(vec![])
        );
        assert_eq!(
            parse_auth_reply(b"ERROR Authentication failed\r\n").unwrap(),
            AuthReply::Error("Authentication failed".into())
        );
    }
}
