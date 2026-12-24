//! SFTP client over our own SSH-2 transport subset, std only.
//!
//! Implemented from the RFCs, reusing foundation crypto (X25519,
//! SHA-256, AES-GCM, Ed25519/ECDSA-P256/RSA verification, Ed25519
//! signing):
//!
//! - Transport (RFC 4253): banner exchange, binary packet protocol,
//!   `curve25519-sha256` key exchange (RFC 8731), host-key signature
//!   verification for `ssh-ed25519`, `ecdsa-sha2-nistp256`,
//!   `rsa-sha2-256` and `rsa-sha2-512`, NEWKEYS, and the
//!   `aes128-gcm@openssh.com` AEAD cipher (RFC 5647: packet-length
//!   field is additional authenticated data, 64-bit invocation
//!   counter in the nonce).
//! - Authentication (RFC 4252): password, keyboard-interactive
//!   (password prompt), and `ssh-ed25519` publickey with an
//!   unencrypted OpenSSH/PKCS#8 private key.
//! - Connection (RFC 4254): one session channel, window management,
//!   `sftp` subsystem.
//! - SFTP v3 (draft-ietf-secsh-filexfer-02): opendir/readdir,
//!   open/read/write (pipelined for whole-file transfer), stat/lstat,
//!   mkdir/rmdir/remove/rename, plus the OpenSSH `realpath@openssh.com`
//!   and `posix-rename@openssh.com` extensions when advertised.
//!
//! Honest limits: no rekeying (a server-initiated rekey is a clean
//! error; OpenSSH does not rekey by default), no other ciphers/KEX
//! (a server that cannot do curve25519 + AES-128-GCM is rejected
//! during negotiation), no certificates/agent/encrypted private keys
//! (bcrypt KDF not implemented), no `ssh-rsa` (SHA-1) signatures,
//! one channel per connection, and whole-file reads/writes are
//! buffered in memory by the `read_file`/`write_file` helpers.

use foundation::aes::aes_gcm_decrypt;
use foundation::aes::aes_gcm_encrypt;
use foundation::crypto::{sha256, x25519, x25519_base};
use foundation::tls::fill_random;
use foundation::verify::{
    ed25519_public_key, sign_ed25519, verify_ed25519, HashAlg, P256PublicKey, RsaPublicKey,
};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

// ------------------------------------------------------------------ errors

#[derive(Debug)]
pub enum SftpError {
    Io(io::Error),
    /// Malformed or unexpected protocol data.
    Protocol(String),
    /// A feature we deliberately do not implement.
    Unsupported(String),
    /// Authentication failed; message lists methods that can continue.
    Auth(String),
    /// The host-key verifier callback rejected the presented key.
    /// Carries the key so the caller can prompt (TOFU) and retry.
    HostKeyRejected(Box<HostKeyInfo>),
    /// SFTP status response with a non-OK code.
    Status {
        code: u32,
        message: String,
    },
    /// Server sent SSH_MSG_DISCONNECT or closed the channel.
    Disconnected(String),
}

impl fmt::Display for SftpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SftpError::Io(e) => write!(f, "network io error: {e}"),
            SftpError::Protocol(m) => write!(f, "ssh protocol error: {m}"),
            SftpError::Unsupported(m) => write!(f, "unsupported: {m}"),
            SftpError::Auth(m) => write!(f, "authentication failed: {m}"),
            SftpError::HostKeyRejected(info) => write!(
                f,
                "host key not trusted ({} {})",
                info.algorithm, info.fingerprint
            ),
            SftpError::Status { code, message } => {
                write!(f, "sftp error {}: {}", status_name(*code), message)
            }
            SftpError::Disconnected(m) => write!(f, "disconnected: {m}"),
        }
    }
}
impl std::error::Error for SftpError {}
impl From<io::Error> for SftpError {
    fn from(e: io::Error) -> Self {
        SftpError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, SftpError>;

fn proto<T>(msg: impl Into<String>) -> Result<T> {
    Err(SftpError::Protocol(msg.into()))
}

/// SFTP status codes (draft-ietf-secsh-filexfer-02 §7).
pub mod status {
    pub const OK: u32 = 0;
    pub const EOF: u32 = 1;
    pub const NO_SUCH_FILE: u32 = 2;
    pub const PERMISSION_DENIED: u32 = 3;
    pub const FAILURE: u32 = 4;
    pub const BAD_MESSAGE: u32 = 5;
    pub const NO_CONNECTION: u32 = 6;
    pub const CONNECTION_LOST: u32 = 7;
    pub const OP_UNSUPPORTED: u32 = 8;
}

pub fn status_name(code: u32) -> &'static str {
    match code {
        status::OK => "ok",
        status::EOF => "end of file",
        status::NO_SUCH_FILE => "no such file",
        status::PERMISSION_DENIED => "permission denied",
        status::FAILURE => "failure",
        status::BAD_MESSAGE => "bad message",
        status::NO_CONNECTION => "no connection",
        status::CONNECTION_LOST => "connection lost",
        status::OP_UNSUPPORTED => "operation unsupported",
        _ => "unknown status",
    }
}

// ------------------------------------------------------------- wire helpers

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn byte(&mut self, b: u8) -> &mut Self {
        self.0.push(b);
        self
    }
    fn boolean(&mut self, v: bool) -> &mut Self {
        self.byte(v as u8)
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// SSH `string`: u32 length + bytes.
    fn string(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).raw(b)
    }
    fn text(&mut self, s: &str) -> &mut Self {
        self.string(s.as_bytes())
    }
    /// SSH `mpint` from a big-endian magnitude.
    fn mpint(&mut self, magnitude_be: &[u8]) -> &mut Self {
        self.string(&mpint_bytes(magnitude_be))
    }
    fn name_list(&mut self, names: &[&str]) -> &mut Self {
        self.text(&names.join(","))
    }
    fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Encode a non-negative big-endian magnitude as SSH mpint bytes
/// (without the length prefix): minimal two's-complement form.
fn mpint_bytes(magnitude_be: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start < magnitude_be.len() && magnitude_be[start] == 0 {
        start += 1;
    }
    let mag = &magnitude_be[start..];
    if mag.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(mag.len() + 1);
    if mag[0] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(mag);
    out
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return proto("truncated packet");
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn boolean(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > 16 * 1024 * 1024 {
            return proto("string field too large");
        }
        self.take(len)
    }
    fn text(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }
    fn name_list(&mut self) -> Result<Vec<String>> {
        let s = self.text()?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        Ok(s.split(',').map(str::to_string).collect())
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf).map_err(|_| SftpError::Protocol("OS randomness unavailable".into()))?;
    Ok(buf)
}

/// Base64 decode (standard alphabet, padding optional). `None` on
/// invalid input.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    // Padding is canonical: only at the very end, 1 or 2 '=',
    // completing a 4-char quantum, with zero unused trailing bits.
    // Anything after padding (or excess padding) is malformed, not
    // a second value spliced onto the first.
    let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - pad];
    if body.contains(&b'=') {
        return None;
    }
    if pad > 0 && bytes.len() % 4 != 0 {
        return None;
    }
    if pad == 0 && body.len() % 4 == 1 {
        return None;
    }
    let vals: Vec<u32> = body.iter().map(|b| val(*b)).collect::<Option<Vec<_>>>()?;
    // Unused bits in the final partial quantum must be zero, so one
    // byte string has exactly one accepted encoding.
    match (pad, body.len() % 4) {
        (2, 2) | (0, 2) if vals.last().is_some_and(|v| v & 0x0f != 0) => return None,
        (1, 3) | (0, 3) if vals.last().is_some_and(|v| v & 0x03 != 0) => return None,
        (2, r) if r != 2 => return None,
        (1, r) if r != 3 => return None,
        _ => {}
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut acc = 0u32;
        for v in chunk {
            acc = (acc << 6) | v;
        }
        match chunk.len() {
            4 => out.extend_from_slice(&acc.to_be_bytes()[1..]),
            3 => out.extend_from_slice(&(acc << 6).to_be_bytes()[1..3]),
            2 => out.push((acc << 12 >> 16) as u8),
            _ => return None,
        }
    }
    Some(out)
}

// ---------------------------------------------------------------- transport

/// Largest SSH packet we accept (packet_length field). RFC 4253
/// requires handling 35000; OpenSSH SFTP replies stay well under
/// this. The cap bounds memory from a hostile server.
const MAX_PACKET_LEN: usize = 512 * 1024;
const CLIENT_BANNER: &str = "SSH-2.0-CrabbyFiles_0.1";

#[derive(Clone)]
struct CipherState {
    key: [u8; 16],
    /// 12-byte GCM nonce; the low 64 bits are the invocation counter
    /// (RFC 5647 §7.1), incremented after every packet.
    nonce: [u8; 12],
}

impl CipherState {
    fn take_nonce(&mut self) -> [u8; 12] {
        let nonce = self.nonce;
        let counter = u64::from_be_bytes(self.nonce[4..].try_into().unwrap()).wrapping_add(1);
        self.nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }
}

struct Transport {
    stream: TcpStream,
    send_cipher: Option<CipherState>,
    recv_cipher: Option<CipherState>,
    send_seq: u32,
    recv_seq: u32,
}

impl Transport {
    fn new(stream: TcpStream) -> Self {
        Transport {
            stream,
            send_cipher: None,
            recv_cipher: None,
            send_seq: 0,
            recv_seq: 0,
        }
    }

    /// Send our banner, read the server's (skipping any pre-banner
    /// lines, RFC 4253 §4.2). Returns the server version string
    /// without CRLF, as used in the exchange hash.
    fn exchange_banner(&mut self, ours: &str) -> Result<String> {
        self.stream.write_all(format!("{ours}\r\n").as_bytes())?;
        for _ in 0..50 {
            let line = self.read_line()?;
            if let Some(rest) = line.strip_prefix("SSH-") {
                if rest.starts_with("2.0-") || rest.starts_with("1.99-") {
                    return Ok(line);
                }
                return proto(format!("unsupported SSH version: {line}"));
            }
            // Pre-banner line (e.g. a legal notice); keep reading.
        }
        proto("server sent no SSH banner")
    }

    fn read_line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            self.stream.read_exact(&mut byte)?;
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > 1024 {
                return proto("banner line too long");
            }
        }
        while line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Frame and send one SSH binary packet (RFC 4253 §6). With the
    /// AEAD cipher the packet-length field stays in cleartext and is
    /// the GCM additional data; the rest is encrypted + tagged.
    fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        // Padding alignment: before NEWKEYS the whole packet
        // (including the length field) aligns to 8. With
        // aes128-gcm the length field is cleartext AAD, so the
        // encrypted part alone aligns to the 16-byte block size
        // (OpenSSH rejects GCM packets padded any other way).
        let (block, base) = if self.send_cipher.is_some() {
            (16, 1 + payload.len())
        } else {
            (8, 4 + 1 + payload.len())
        };
        let mut pad_len = block - (base % block);
        if pad_len < 4 {
            pad_len += block;
        }
        let packet_len = 1 + payload.len() + pad_len;
        let mut body = Vec::with_capacity(packet_len);
        body.push(pad_len as u8);
        body.extend_from_slice(payload);
        let mut padding = vec![0u8; pad_len];
        fill_random(&mut padding)
            .map_err(|_| SftpError::Protocol("OS randomness unavailable".into()))?;
        body.extend_from_slice(&padding);
        let len_bytes = (packet_len as u32).to_be_bytes();
        let mut wire = Vec::with_capacity(4 + packet_len + 16);
        wire.extend_from_slice(&len_bytes);
        match &mut self.send_cipher {
            Some(cipher) => {
                let nonce = cipher.take_nonce();
                let sealed = aes_gcm_encrypt(&cipher.key, &nonce, &body, &len_bytes)
                    .ok_or_else(|| SftpError::Protocol("aes-gcm seal failed".into()))?;
                wire.extend_from_slice(&sealed);
            }
            None => wire.extend_from_slice(&body),
        }
        self.stream.write_all(&wire)?;
        self.send_seq = self.send_seq.wrapping_add(1);
        Ok(())
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut len_bytes = [0u8; 4];
        self.stream.read_exact(&mut len_bytes)?;
        let packet_len = u32::from_be_bytes(len_bytes) as usize;
        if !(6..=MAX_PACKET_LEN).contains(&packet_len) {
            return proto(format!("bad packet length {packet_len}"));
        }
        let body = match &mut self.recv_cipher {
            Some(cipher) => {
                let mut sealed = vec![0u8; packet_len + 16];
                self.stream.read_exact(&mut sealed)?;
                let nonce = cipher.take_nonce();
                aes_gcm_decrypt(&cipher.key, &nonce, &sealed, &len_bytes)
                    .ok_or_else(|| SftpError::Protocol("aes-gcm open failed (bad MAC)".into()))?
            }
            None => {
                let mut body = vec![0u8; packet_len];
                self.stream.read_exact(&mut body)?;
                body
            }
        };
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let pad_len = body[0] as usize;
        if pad_len < 4 || 1 + pad_len >= body.len() {
            return proto("bad packet padding");
        }
        Ok(body[1..body.len() - pad_len].to_vec())
    }

    /// Read the next meaningful message, transparently handling
    /// ignore/debug/ext-info, answering global requests with failure,
    /// and surfacing disconnects.
    fn read_msg(&mut self) -> Result<Vec<u8>> {
        loop {
            let payload = self.read_packet()?;
            if handle_aux(self, &payload)? {
                continue;
            }
            return Ok(payload);
        }
    }

    /// Like `read_msg`, but the initial SSH_MSG_KEXINIT is returned
    /// to the caller instead of being treated as a rekey request.
    fn read_initial_kexinit(&mut self) -> Result<Vec<u8>> {
        loop {
            let payload = self.read_packet()?;
            if payload.first() == Some(&20) {
                return Ok(payload);
            }
            if handle_aux(self, &payload)? {
                continue;
            }
            return proto("expected SSH_MSG_KEXINIT from server");
        }
    }
}

/// Handle transport-level messages that can arrive at any time.
/// Returns true when the packet was consumed.
fn handle_aux(t: &mut Transport, payload: &[u8]) -> Result<bool> {
    match payload.first() {
        Some(2) | Some(4) | Some(7) => Ok(true), // ignore / debug / ext-info
        Some(1) => {
            // SSH_MSG_DISCONNECT: u32 reason, string description.
            let mut r = Reader::new(&payload[1..]);
            let _reason = r.u32().unwrap_or(0);
            let desc = r.text().unwrap_or_default();
            Err(SftpError::Disconnected(if desc.is_empty() {
                "server disconnected".into()
            } else {
                desc
            }))
        }
        Some(80) => {
            // SSH_MSG_GLOBAL_REQUEST: string name, boolean want-reply.
            let mut r = Reader::new(&payload[1..]);
            let _name = r.text().unwrap_or_default();
            if r.boolean().unwrap_or(false) {
                t.write_packet(&[82])?; // SSH_MSG_REQUEST_FAILURE
            }
            Ok(true)
        }
        Some(20) => Err(SftpError::Unsupported(
            "server requested rekeying, which this client does not implement".into(),
        )),
        _ => Ok(false),
    }
}

// ------------------------------------------------------------------ key exchange

pub const KEX_ALGORITHMS: [&str; 2] = ["curve25519-sha256", "curve25519-sha256@libssh.org"];
pub const HOST_KEY_ALGORITHMS: [&str; 4] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-256",
    "rsa-sha2-512",
];
pub const CIPHER_ALGORITHM: &str = "aes128-gcm@openssh.com";

struct KexInit {
    kex: Vec<String>,
    host_key: Vec<String>,
    enc_c2s: Vec<String>,
    enc_s2c: Vec<String>,
    comp_c2s: Vec<String>,
    comp_s2c: Vec<String>,
    first_follows: bool,
}

fn build_kexinit(cookie: [u8; 16], host_key_algs: &[String]) -> Vec<u8> {
    let host_key: Vec<&str> = host_key_algs.iter().map(String::as_str).collect();
    let mut w = Writer::default();
    w.byte(20).raw(&cookie);
    w.name_list(&KEX_ALGORITHMS);
    w.name_list(&host_key);
    w.name_list(&[CIPHER_ALGORITHM]);
    w.name_list(&[CIPHER_ALGORITHM]);
    // MAC lists: with an AEAD cipher no separate MAC is used
    // (RFC 5647 §6.4), but a name still has to negotiate.
    w.name_list(&["hmac-sha2-256"]);
    w.name_list(&["hmac-sha2-256"]);
    w.name_list(&["none"]);
    w.name_list(&["none"]);
    w.name_list(&[]);
    w.name_list(&[]);
    w.boolean(false).u32(0);
    w.finish()
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInit> {
    let mut r = Reader::new(payload);
    if r.u8()? != 20 {
        return proto("expected SSH_MSG_KEXINIT");
    }
    let _cookie = r.take(16)?;
    let kex = r.name_list()?;
    let host_key = r.name_list()?;
    let enc_c2s = r.name_list()?;
    let enc_s2c = r.name_list()?;
    let _mac_c2s = r.name_list()?;
    let _mac_s2c = r.name_list()?;
    let comp_c2s = r.name_list()?;
    let comp_s2c = r.name_list()?;
    let _lang_c2s = r.name_list()?;
    let _lang_s2c = r.name_list()?;
    let first_follows = r.boolean()?;
    Ok(KexInit {
        kex,
        host_key,
        enc_c2s,
        enc_s2c,
        comp_c2s,
        comp_s2c,
        first_follows,
    })
}

/// RFC 4253 §7.1: the chosen algorithm is the first on the client's
/// list that also appears on the server's list.
fn negotiate<'a>(client: &[&'a str], server: &[String]) -> Option<&'a str> {
    client
        .iter()
        .find(|name| server.iter().any(|s| s == *name))
        .copied()
}

#[derive(Debug)]
struct Negotiated {
    kex: String,
    host_key: String,
}

fn negotiate_all(ours_host_key: &[String], server: &KexInit) -> Result<Negotiated> {
    let kex = negotiate(&KEX_ALGORITHMS, &server.kex).ok_or_else(|| {
        SftpError::Unsupported(format!(
            "no common key exchange (server offers: {})",
            server.kex.join(",")
        ))
    })?;
    let ours: Vec<&str> = ours_host_key.iter().map(String::as_str).collect();
    let host_key = negotiate(&ours, &server.host_key).ok_or_else(|| {
        SftpError::Unsupported(format!(
            "no common host key algorithm (server offers: {})",
            server.host_key.join(",")
        ))
    })?;
    for (dir, list) in [
        ("client→server", &server.enc_c2s),
        ("server→client", &server.enc_s2c),
    ] {
        if negotiate(&[CIPHER_ALGORITHM], list).is_none() {
            return Err(SftpError::Unsupported(format!(
                "server does not offer {CIPHER_ALGORITHM} ({dir}: {})",
                list.join(",")
            )));
        }
    }
    for list in [&server.comp_c2s, &server.comp_s2c] {
        if negotiate(&["none"], list).is_none() {
            return Err(SftpError::Unsupported(
                "server requires compression, which is not implemented".into(),
            ));
        }
    }
    Ok(Negotiated {
        kex: kex.to_string(),
        host_key: host_key.to_string(),
    })
}

/// Exchange hash H for curve25519-sha256 (RFC 8731 §3, following the
/// RFC 4253 §8 construction). `shared` is the raw X25519 output,
/// encoded here as mpint.
#[allow(clippy::too_many_arguments)]
fn exchange_hash(
    v_client: &str,
    v_server: &str,
    i_client: &[u8],
    i_server: &[u8],
    host_key_blob: &[u8],
    q_client: &[u8],
    q_server: &[u8],
    shared: &[u8],
) -> [u8; 32] {
    let mut w = Writer::default();
    w.text(v_client)
        .text(v_server)
        .string(i_client)
        .string(i_server)
        .string(host_key_blob)
        .string(q_client)
        .string(q_server)
        .mpint(shared);
    sha256(&w.finish())
}

/// Session keys (RFC 4253 §7.2): HASH(K || H || letter || session_id)
/// with K as mpint. SHA-256 output is long enough for a 12-byte IV
/// and a 16-byte key without the extension step.
fn derive_key(shared: &[u8], h: &[u8; 32], session_id: &[u8], letter: u8) -> [u8; 32] {
    let mut w = Writer::default();
    w.mpint(shared).raw(h).byte(letter).raw(session_id);
    sha256(&w.finish())
}

fn cipher_from(
    shared: &[u8],
    h: &[u8; 32],
    session_id: &[u8],
    iv_letter: u8,
    key_letter: u8,
) -> CipherState {
    let iv = derive_key(shared, h, session_id, iv_letter);
    let key = derive_key(shared, h, session_id, key_letter);
    CipherState {
        key: key[..16].try_into().unwrap(),
        nonce: iv[..12].try_into().unwrap(),
    }
}

// ------------------------------------------------------------------ host keys

/// The host key a server presented, after its signature over the
/// exchange hash verified. The verifier callback decides trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyInfo {
    /// Negotiated signature algorithm (e.g. `rsa-sha2-256`).
    pub algorithm: String,
    /// Algorithm named inside the key blob (e.g. `ssh-rsa`).
    pub key_algorithm: String,
    /// The full public key blob, as stored in known_hosts.
    pub blob: Vec<u8>,
    /// OpenSSH-style fingerprint: `SHA256:<base64, padding stripped>`.
    pub fingerprint: String,
}

pub fn host_key_fingerprint(blob: &[u8]) -> String {
    let digest = sha256(blob);
    let encoded = crate::net::base64_encode(&digest);
    format!("SHA256:{}", encoded.trim_end_matches('='))
}

/// Verify the server's signature over the exchange hash and parse
/// the host key blob. Returns the key info on success.
fn verify_host_signature(
    negotiated_alg: &str,
    blob: &[u8],
    sig_blob: &[u8],
    h: &[u8; 32],
) -> Result<HostKeyInfo> {
    let mut sr = Reader::new(sig_blob);
    let sig_alg = sr.text()?;
    let signature = sr.string()?;
    if sig_alg != negotiated_alg {
        return proto(format!(
            "host key signature algorithm {sig_alg} != negotiated {negotiated_alg}"
        ));
    }
    let mut kr = Reader::new(blob);
    let key_alg = kr.text()?;
    let ok = match negotiated_alg {
        "ssh-ed25519" => {
            if key_alg != "ssh-ed25519" {
                return proto("host key blob algorithm mismatch");
            }
            let key = kr.string()?;
            verify_ed25519(key, h, signature)
        }
        "ecdsa-sha2-nistp256" => {
            if key_alg != "ecdsa-sha2-nistp256" {
                return proto("host key blob algorithm mismatch");
            }
            let curve = kr.text()?;
            if curve != "nistp256" {
                return proto(format!("unexpected ecdsa curve {curve}"));
            }
            let point = kr.string()?;
            let Some(key) = P256PublicKey::from_uncompressed(point) else {
                return proto("bad ecdsa host key point");
            };
            // Signature is string(r mpint) || string(s mpint).
            let mut sig_r = Reader::new(signature);
            let r = mpint_to_fixed32(sig_r.string()?)?;
            let s = mpint_to_fixed32(sig_r.string()?)?;
            let mut raw = [0u8; 64];
            raw[..32].copy_from_slice(&r);
            raw[32..].copy_from_slice(&s);
            key.verify(HashAlg::Sha256, h, &raw)
        }
        "rsa-sha2-256" | "rsa-sha2-512" => {
            if key_alg != "ssh-rsa" {
                return proto("host key blob algorithm mismatch");
            }
            let e = kr.string()?;
            let n = kr.string()?;
            let hash = if negotiated_alg == "rsa-sha2-256" {
                HashAlg::Sha256
            } else {
                HashAlg::Sha512
            };
            RsaPublicKey::new(n, e).verify_pkcs1_v15(hash, h, signature)
        }
        other => {
            return Err(SftpError::Unsupported(format!(
                "host key algorithm {other}"
            )))
        }
    };
    if !ok {
        return proto("host key signature verification failed");
    }
    Ok(HostKeyInfo {
        algorithm: negotiated_alg.to_string(),
        key_algorithm: key_alg,
        blob: blob.to_vec(),
        fingerprint: host_key_fingerprint(blob),
    })
}

/// An SSH mpint (possibly sign-padded) as a fixed 32-byte magnitude.
fn mpint_to_fixed32(mpint: &[u8]) -> Result<[u8; 32]> {
    let mut start = 0;
    while start < mpint.len() && mpint[start] == 0 {
        start += 1;
    }
    let mag = &mpint[start..];
    if mag.len() > 32 {
        return proto("ecdsa signature component too large");
    }
    let mut out = [0u8; 32];
    out[32 - mag.len()..].copy_from_slice(mag);
    Ok(out)
}

// ------------------------------------------------------------------ known hosts

/// One trusted host key, in OpenSSH known_hosts terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHost {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub key_blob: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyAssessment {
    /// This exact key is trusted for the host.
    Known,
    /// No key is stored for this host.
    Unknown,
    /// A different key is stored for this host (possible MITM, or
    /// the server changed keys / presented another key type).
    Mismatch,
}

pub fn assess_known_host(
    known: &[KnownHost],
    host: &str,
    port: u16,
    info: &HostKeyInfo,
) -> HostKeyAssessment {
    let mut any_for_host = false;
    for entry in known {
        if entry.port == port && entry.host.eq_ignore_ascii_case(host) {
            if entry.key_blob == info.blob {
                return HostKeyAssessment::Known;
            }
            any_for_host = true;
        }
    }
    if any_for_host {
        HostKeyAssessment::Mismatch
    } else {
        HostKeyAssessment::Unknown
    }
}

/// Parse OpenSSH known_hosts text. Hashed (`|1|...`) entries and
/// `@cert-authority`/`@revoked` markers are skipped; comma-separated
/// host lists and `[host]:port` forms are understood.
pub fn parse_known_hosts(text: &str) -> Vec<KnownHost> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(hosts) = fields.next() else { continue };
        if hosts.starts_with('@') {
            continue; // marker lines: not plain host keys
        }
        let (Some(algorithm), Some(encoded)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some(key_blob) = base64_decode(encoded) else {
            continue;
        };
        // The blob is an SSH wire string whose first field is the
        // key algorithm; a line whose stated algorithm disagrees
        // with its blob (or with no blob at all) trusts nothing.
        let blob_alg_ok = key_blob.len() >= 4 && {
            let n = u32::from_be_bytes(key_blob[..4].try_into().unwrap()) as usize;
            key_blob.len() >= 4 + n && &key_blob[4..4 + n] == algorithm.as_bytes()
        };
        if !blob_alg_ok {
            continue;
        }
        // Any malformed element poisons the whole line: partial
        // trust from a spliced host list is not trust at all.
        let mut line_hosts: Vec<(String, u16)> = Vec::new();
        let mut line_ok = true;
        for host_field in hosts.split(',') {
            if host_field.starts_with("|1|") {
                continue; // hashed host name: cannot match
            }
            // Wildcard/negated patterns are OpenSSH matching rules
            // this parser does not model; never treat them as
            // literal host names.
            if host_field.is_empty()
                || host_field.starts_with(['!', '*', '?'])
                || host_field.contains(['*', '?'])
            {
                line_ok = false;
                break;
            }
            let valid_host = |h: &str| {
                !h.is_empty()
                    && h.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':')
                    })
            };
            let (host, port) = if let Some(rest) = host_field.strip_prefix('[') {
                match rest.split_once("]:") {
                    Some((h, p))
                        if valid_host(h)
                            && !p.is_empty()
                            && p.bytes().all(|b| b.is_ascii_digit())
                            && !(p.len() > 1 && p.starts_with('0')) =>
                    {
                        match p.parse::<u16>() {
                            // A malformed port must never fall back
                            // to 22: that would extend trust to a
                            // port the line never named.
                            Ok(0) | Err(_) => {
                                line_ok = false;
                                break;
                            }
                            Ok(port) => (h.to_string(), port),
                        }
                    }
                    _ => {
                        line_ok = false;
                        break;
                    }
                }
            } else if valid_host(host_field) {
                (host_field.to_string(), 22)
            } else {
                line_ok = false;
                break;
            };
            line_hosts.push((host, port));
        }
        if line_ok {
            for (host, port) in line_hosts {
                out.push(KnownHost {
                    host,
                    port,
                    algorithm: algorithm.to_string(),
                    key_blob: key_blob.clone(),
                });
            }
        }
    }
    out
}

/// Format one known_hosts line (OpenSSH-compatible).
pub fn format_known_host_line(host: &str, port: u16, info: &HostKeyInfo) -> String {
    let host_field = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    format!(
        "{} {} {}",
        host_field,
        info.key_algorithm,
        crate::net::base64_encode(&info.blob)
    )
}

// ------------------------------------------------------------------ private keys

/// Parse an unencrypted Ed25519 private key (OpenSSH format as
/// written by `ssh-keygen -t ed25519`, or PKCS#8 PEM) and return the
/// 32-byte seed. Encrypted keys are `Unsupported` (no bcrypt KDF).
pub fn parse_ed25519_private_key(text: &str) -> Result<[u8; 32]> {
    let body = pem_body(text).ok_or_else(|| {
        SftpError::Unsupported("not a PEM private key (expected OpenSSH or PKCS#8)".into())
    })?;
    let der = base64_decode(&body)
        .ok_or_else(|| SftpError::Protocol("private key base64 is invalid".into()))?;
    if der.starts_with(b"openssh-key-v1\0") {
        parse_openssh_ed25519(&der)
    } else {
        parse_pkcs8_ed25519(&der)
    }
}

fn pem_body(text: &str) -> Option<String> {
    let mut inside = false;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") && line.contains("PRIVATE KEY") {
            inside = true;
        } else if line.starts_with("-----END") {
            break;
        } else if inside && !line.contains(':') {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        None
    } else {
        Some(body)
    }
}

fn parse_openssh_ed25519(der: &[u8]) -> Result<[u8; 32]> {
    let mut r = Reader::new(&der[b"openssh-key-v1\0".len()..]);
    let cipher = r.text()?;
    let kdf = r.text()?;
    let _kdf_options = r.string()?;
    if cipher != "none" || kdf != "none" {
        return Err(SftpError::Unsupported(format!(
            "encrypted private key ({cipher}/{kdf}); use a password or an unencrypted key"
        )));
    }
    let n_keys = r.u32()?;
    if n_keys != 1 {
        return proto("openssh key file must contain exactly one key");
    }
    let _public_blob = r.string()?;
    let private = r.string()?;
    let mut pr = Reader::new(private);
    let check1 = pr.u32()?;
    let check2 = pr.u32()?;
    if check1 != check2 {
        return proto("openssh private key checkints differ");
    }
    let key_type = pr.text()?;
    if key_type != "ssh-ed25519" {
        return Err(SftpError::Unsupported(format!(
            "private key type {key_type}; only ssh-ed25519 is supported"
        )));
    }
    let public = pr.string()?;
    let private_key = pr.string()?;
    if private_key.len() != 64 {
        return proto("ed25519 private key must be 64 bytes (seed || public)");
    }
    let seed: [u8; 32] = private_key[..32].try_into().unwrap();
    if ed25519_public_key(&seed).as_slice() != public || &private_key[32..] != public {
        return proto("ed25519 private key does not match its public key");
    }
    Ok(seed)
}

fn parse_pkcs8_ed25519(der: &[u8]) -> Result<[u8; 32]> {
    // SEQUENCE { version, SEQUENCE { OID 1.3.101.112 }, OCTET STRING
    // { OCTET STRING seed } } — locate the OID, then the inner
    // octet string that follows it.
    let oid: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let pos = der
        .windows(oid.len())
        .position(|w| w == oid)
        .ok_or_else(|| SftpError::Unsupported("PKCS#8 key is not Ed25519".into()))?;
    let rest = &der[pos + oid.len()..];
    // Expect: 04 22 04 20 <32-byte seed>
    if rest.len() < 36 || rest[0] != 0x04 || rest[1] != 0x22 || rest[2] != 0x04 || rest[3] != 0x20 {
        return proto("malformed PKCS#8 Ed25519 key");
    }
    Ok(rest[4..36].try_into().unwrap())
}

/// The SSH public key blob for an Ed25519 seed.
pub fn ed25519_key_blob(seed: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::default();
    w.text("ssh-ed25519").string(&ed25519_public_key(seed));
    w.finish()
}

// ------------------------------------------------------------------ authentication

/// How to authenticate. Passwords/seeds are used in memory only;
/// nothing here is persisted by this module.
#[derive(Clone)]
pub enum SftpAuth {
    Password(String),
    /// Ed25519 seed (see [`parse_ed25519_private_key`]).
    PublicKeyEd25519([u8; 32]),
}

impl fmt::Debug for SftpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SftpAuth::Password(_) => write!(f, "Password(<redacted>)"),
            SftpAuth::PublicKeyEd25519(_) => write!(f, "PublicKeyEd25519(<redacted>)"),
        }
    }
}

fn auth_request(user: &str, method: &str) -> Writer {
    let mut w = Writer::default();
    w.byte(50).text(user).text("ssh-connection").text(method);
    w
}

/// Parse SSH_MSG_USERAUTH_FAILURE: name-list of methods that can
/// continue, boolean partial-success.
fn parse_auth_failure(payload: &[u8]) -> (Vec<String>, bool) {
    let mut r = Reader::new(&payload[1..]);
    let methods = r.name_list().unwrap_or_default();
    let partial = r.boolean().unwrap_or(false);
    (methods, partial)
}

fn authenticate(t: &mut Transport, session_id: &[u8], user: &str, auth: &SftpAuth) -> Result<()> {
    match auth {
        SftpAuth::Password(password) => password_auth(t, user, password),
        SftpAuth::PublicKeyEd25519(seed) => publickey_auth(t, session_id, user, seed),
    }
}

fn password_auth(t: &mut Transport, user: &str, password: &str) -> Result<()> {
    let mut w = auth_request(user, "password");
    w.boolean(false).text(password);
    t.write_packet(&w.finish())?;
    loop {
        let payload = t.read_msg()?;
        match payload.first() {
            Some(52) => return Ok(()), // success
            Some(53) => continue,      // banner
            Some(60) => {
                return Err(SftpError::Unsupported(
                    "server requires a password change".into(),
                ))
            }
            Some(51) => {
                let (methods, partial) = parse_auth_failure(&payload);
                if partial {
                    return Err(SftpError::Auth(
                        "password accepted but another factor is required".into(),
                    ));
                }
                // Many PAM-backed servers only offer
                // keyboard-interactive; answer its password prompt.
                if methods.iter().any(|m| m == "keyboard-interactive") {
                    return keyboard_interactive_auth(t, user, password);
                }
                return Err(SftpError::Auth(format!(
                    "password rejected (methods that can continue: {})",
                    methods.join(",")
                )));
            }
            other => return proto(format!("unexpected auth reply {other:?}")),
        }
    }
}

fn keyboard_interactive_auth(t: &mut Transport, user: &str, password: &str) -> Result<()> {
    let mut w = auth_request(user, "keyboard-interactive");
    w.text("").text(""); // language, submethods
    t.write_packet(&w.finish())?;
    for _ in 0..8 {
        let payload = t.read_msg()?;
        match payload.first() {
            Some(52) => return Ok(()),
            Some(53) => continue,
            Some(51) => {
                let (methods, partial) = parse_auth_failure(&payload);
                return Err(SftpError::Auth(if partial {
                    "another authentication factor is required".into()
                } else {
                    format!(
                        "keyboard-interactive rejected (methods that can continue: {})",
                        methods.join(",")
                    )
                }));
            }
            Some(60) => {
                // Info request: name, instruction, language, prompts.
                let mut r = Reader::new(&payload[1..]);
                let _name = r.text()?;
                let _instruction = r.text()?;
                let _language = r.text()?;
                let n_prompts = r.u32()? as usize;
                if n_prompts > 16 {
                    return proto("too many keyboard-interactive prompts");
                }
                let mut answers = Vec::with_capacity(n_prompts);
                for _ in 0..n_prompts {
                    let _prompt = r.text()?;
                    let echo = r.boolean()?;
                    // Answer the password to non-echoed prompts
                    // (the password prompt); leave echoed prompts
                    // (e.g. a username echo) empty.
                    answers.push(if echo { "" } else { password });
                }
                let mut w = Writer::default();
                w.byte(61).u32(answers.len() as u32);
                for answer in answers {
                    w.text(answer);
                }
                t.write_packet(&w.finish())?;
            }
            other => return proto(format!("unexpected auth reply {other:?}")),
        }
    }
    Err(SftpError::Auth(
        "keyboard-interactive did not converge".into(),
    ))
}

fn publickey_auth(t: &mut Transport, session_id: &[u8], user: &str, seed: &[u8; 32]) -> Result<()> {
    let blob = ed25519_key_blob(seed);
    // Query first: is this key acceptable?
    let mut w = auth_request(user, "publickey");
    w.boolean(false).text("ssh-ed25519").string(&blob);
    t.write_packet(&w.finish())?;
    loop {
        let payload = t.read_msg()?;
        match payload.first() {
            Some(60) => break, // PK_OK
            Some(52) => return Ok(()),
            Some(53) => continue,
            Some(51) => {
                let (methods, _) = parse_auth_failure(&payload);
                return Err(SftpError::Auth(format!(
                    "public key not accepted (methods that can continue: {})",
                    methods.join(",")
                )));
            }
            other => return proto(format!("unexpected auth reply {other:?}")),
        }
    }
    // Signed request (RFC 4252 §7): the signature covers the session
    // id plus the request fields with the signature itself omitted.
    let mut signed = Writer::default();
    signed
        .string(session_id)
        .byte(50)
        .text(user)
        .text("ssh-connection")
        .text("publickey")
        .boolean(true)
        .text("ssh-ed25519")
        .string(&blob);
    let signature = sign_ed25519(seed, &signed.finish());
    let mut sig_blob = Writer::default();
    sig_blob.text("ssh-ed25519").string(&signature);
    let mut w = auth_request(user, "publickey");
    w.boolean(true)
        .text("ssh-ed25519")
        .string(&blob)
        .string(&sig_blob.finish());
    t.write_packet(&w.finish())?;
    loop {
        let payload = t.read_msg()?;
        match payload.first() {
            Some(52) => return Ok(()),
            Some(53) => continue,
            Some(51) => {
                let (methods, partial) = parse_auth_failure(&payload);
                return Err(SftpError::Auth(if partial {
                    "public key accepted but another factor is required".into()
                } else {
                    format!(
                        "public key signature rejected (methods that can continue: {})",
                        methods.join(",")
                    )
                }));
            }
            other => return proto(format!("unexpected auth reply {other:?}")),
        }
    }
}

// ------------------------------------------------------------------ SFTP types

/// File attributes from an SFTP ATTRS structure; fields are `None`
/// when the server did not send them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Unix mode including file-type bits (e.g. 0o100644).
    pub permissions: Option<u32>,
    pub atime_unix: Option<i64>,
    pub mtime_unix: Option<i64>,
}

impl SftpAttrs {
    pub fn is_dir(&self) -> bool {
        self.permissions
            .map(|p| p & 0o170000 == 0o040000)
            .unwrap_or(false)
    }
    pub fn is_symlink(&self) -> bool {
        self.permissions
            .map(|p| p & 0o170000 == 0o120000)
            .unwrap_or(false)
    }
    pub fn is_file(&self) -> bool {
        self.permissions
            .map(|p| p & 0o170000 == 0o100000)
            .unwrap_or(false)
    }
}

fn parse_attrs(r: &mut Reader) -> Result<SftpAttrs> {
    let flags = r.u32()?;
    let mut attrs = SftpAttrs::default();
    if flags & 0x0000_0001 != 0 {
        attrs.size = Some(r.u64()?);
    }
    if flags & 0x0000_0002 != 0 {
        attrs.uid = Some(r.u32()?);
        attrs.gid = Some(r.u32()?);
    }
    if flags & 0x0000_0004 != 0 {
        attrs.permissions = Some(r.u32()?);
    }
    if flags & 0x0000_0008 != 0 {
        attrs.atime_unix = Some(r.u32()? as i64);
        attrs.mtime_unix = Some(r.u32()? as i64);
    }
    if flags & 0x8000_0000 != 0 {
        let count = r.u32()?;
        for _ in 0..count {
            let _name = r.string()?;
            let _value = r.string()?;
        }
    }
    Ok(attrs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub attrs: SftpAttrs,
}

impl SftpEntry {
    pub fn is_dir(&self) -> bool {
        self.attrs.is_dir()
    }
    pub fn size(&self) -> u64 {
        self.attrs.size.unwrap_or(0)
    }
    pub fn modified_unix(&self) -> i64 {
        self.attrs.mtime_unix.unwrap_or(0)
    }
}

// SFTP message types (v3).
mod fxp {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const SETSTAT: u8 = 9;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    // Note: type 16 is REALPATH in OpenSSH's numbering (SFTP v3
    // has no plain STAT request; see SftpClient::stat).
    pub const REALPATH: u8 = 16;
    pub const RENAME: u8 = 17;
    pub const READLINK: u8 = 18;
    pub const SYMLINK: u8 = 19;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
}

// Open pflags.
const FXF_READ: u32 = 0x0000_0001;
const FXF_WRITE: u32 = 0x0000_0002;
const FXF_CREAT: u32 = 0x0000_0008;
const FXF_TRUNC: u32 = 0x0000_0010;

/// Options for [`SftpClient::connect`].
#[derive(Clone, Debug)]
pub struct SftpOptions {
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    /// Host-key algorithms to prefer (e.g. the type already stored
    /// in known_hosts for this host, so the server presents the
    /// stored key instead of another type it also has).
    pub preferred_host_key_algorithms: Vec<String>,
}

impl Default for SftpOptions {
    fn default() -> Self {
        SftpOptions {
            connect_timeout: Duration::from_secs(15),
            io_timeout: Duration::from_secs(30),
            preferred_host_key_algorithms: Vec::new(),
        }
    }
}

const LOCAL_CHANNEL: u32 = 0;
const INITIAL_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_CHANNEL_PACKET: u32 = 32768;
/// SFTP READ/WRITE chunk and pipeline depth for whole-file transfer.
const IO_CHUNK: usize = 32768;
const PIPELINE_DEPTH: usize = 16;
/// Whole-file helpers refuse to buffer more than this.
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

pub struct SftpClient {
    transport: Transport,
    host_key: HostKeyInfo,
    server_channel: u32,
    server_window: u64,
    server_max_packet: usize,
    /// Channel-data bytes received since the last window adjust.
    recv_since_adjust: u64,
    channel_eof: bool,
    close_sent: bool,
    /// Reassembled SFTP byte stream from channel data.
    sftp_buf: Vec<u8>,
    next_request_id: u32,
    /// Responses received out of order while pipelining.
    pending: HashMap<u32, Vec<u8>>,
    server_version: u32,
    extensions: Vec<(String, String)>,
    stderr_tail: String,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SftpClient {{ host_key: {} {}, sftp_version: {} }}",
            self.host_key.algorithm, self.host_key.fingerprint, self.server_version
        )
    }
}

impl SftpClient {
    /// Connect, verify the host key, authenticate, and open the
    /// SFTP subsystem.
    ///
    /// `verify_host_key` is called with the presented key *after*
    /// its signature over the exchange hash has verified; returning
    /// `false` aborts with [`SftpError::HostKeyRejected`] so the
    /// caller can run a TOFU prompt and retry.
    pub fn connect(
        host: &str,
        port: u16,
        user: &str,
        auth: &SftpAuth,
        options: &SftpOptions,
        verify_host_key: &mut dyn FnMut(&HostKeyInfo) -> bool,
    ) -> Result<SftpClient> {
        if user.is_empty() || user.chars().any(|c| c.is_control()) {
            return proto("invalid username");
        }
        let addr = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| SftpError::Protocol(format!("cannot resolve {host}")))?;
        let stream = TcpStream::connect_timeout(&addr, options.connect_timeout)?;
        stream.set_read_timeout(Some(options.io_timeout))?;
        stream.set_write_timeout(Some(options.io_timeout))?;
        let _ = stream.set_nodelay(true);
        let mut t = Transport::new(stream);

        let v_server = t.exchange_banner(CLIENT_BANNER)?;

        // Host-key algorithm preference: caller's preferred types
        // first (filtered to what we support), then our defaults.
        let mut host_key_algs: Vec<String> = Vec::new();
        for alg in options
            .preferred_host_key_algorithms
            .iter()
            .map(String::as_str)
            .chain(HOST_KEY_ALGORITHMS)
        {
            if HOST_KEY_ALGORITHMS.contains(&alg) && !host_key_algs.iter().any(|a| a == alg) {
                host_key_algs.push(alg.to_string());
            }
        }

        let i_client = build_kexinit(random()?, &host_key_algs);
        t.write_packet(&i_client)?;
        let i_server = t.read_initial_kexinit()?;
        let server_kexinit = parse_kexinit(&i_server)?;
        let negotiated = negotiate_all(&host_key_algs, &server_kexinit)?;
        if server_kexinit.first_follows
            && (server_kexinit.kex.first().map(String::as_str) != Some(negotiated.kex.as_str())
                || server_kexinit.host_key.first().map(String::as_str)
                    != Some(negotiated.host_key.as_str()))
        {
            // The server guessed wrong and sent a packet we must
            // ignore (RFC 4253 §7.1).
            let _guessed = t.read_packet()?;
        }

        // curve25519-sha256 (RFC 8731): client sends Q_C, server
        // replies K_S, Q_S, signature over H.
        let secret: [u8; 32] = random()?;
        let q_client = x25519_base(&secret);
        let mut w = Writer::default();
        w.byte(30).string(&q_client);
        t.write_packet(&w.finish())?;
        let reply = t.read_msg()?;
        let mut r = Reader::new(&reply);
        if r.u8()? != 31 {
            return proto("expected SSH_MSG_KEX_ECDH_REPLY");
        }
        let host_key_blob = r.string()?.to_vec();
        let q_server: [u8; 32] = r
            .string()?
            .try_into()
            .map_err(|_| SftpError::Protocol("server curve25519 key is not 32 bytes".into()))?;
        let signature_blob = r.string()?.to_vec();
        let shared = x25519(&secret, &q_server);
        if shared == [0u8; 32] {
            return proto("curve25519 shared secret is all zero (small-order peer key)");
        }
        let h = exchange_hash(
            CLIENT_BANNER,
            &v_server,
            &i_client,
            &i_server,
            &host_key_blob,
            &q_client,
            &q_server,
            &shared,
        );
        let host_key =
            verify_host_signature(&negotiated.host_key, &host_key_blob, &signature_blob, &h)?;
        if !verify_host_key(&host_key) {
            let _ = t.write_packet(&disconnect_packet("host key not trusted"));
            return Err(SftpError::HostKeyRejected(Box::new(host_key)));
        }
        let session_id = h;

        // NEWKEYS both ways; ciphers switch on after each side's
        // NEWKEYS packet (which itself is sent in cleartext).
        t.write_packet(&[21])?;
        t.send_cipher = Some(cipher_from(&shared, &h, &session_id, b'A', b'C'));
        let newkeys = t.read_packet()?;
        if newkeys.first() != Some(&21) {
            return proto("expected SSH_MSG_NEWKEYS");
        }
        t.recv_cipher = Some(cipher_from(&shared, &h, &session_id, b'B', b'D'));

        // User authentication service.
        let mut w = Writer::default();
        w.byte(5).text("ssh-userauth");
        t.write_packet(&w.finish())?;
        let accept = t.read_msg()?;
        if accept.first() != Some(&6) {
            return proto("server refused the ssh-userauth service");
        }
        authenticate(&mut t, &session_id, user, auth)?;

        // Session channel.
        let mut w = Writer::default();
        w.byte(90)
            .text("session")
            .u32(LOCAL_CHANNEL)
            .u32(INITIAL_WINDOW)
            .u32(MAX_CHANNEL_PACKET);
        t.write_packet(&w.finish())?;
        let (server_channel, server_window, server_max_packet) = {
            let payload = t.read_msg()?;
            match payload.first() {
                Some(91) => {
                    let mut r = Reader::new(&payload[1..]);
                    let recipient = r.u32()?;
                    if recipient != LOCAL_CHANNEL {
                        return proto("channel confirmation for unknown channel");
                    }
                    let sender = r.u32()?;
                    let window = r.u32()?;
                    let max_packet = r.u32()?;
                    (sender, window as u64, max_packet as usize)
                }
                Some(92) => {
                    let mut r = Reader::new(&payload[1..]);
                    let _recipient = r.u32().unwrap_or(0);
                    let _reason = r.u32().unwrap_or(0);
                    let desc = r.text().unwrap_or_default();
                    return Err(SftpError::Disconnected(format!(
                        "channel open failed: {desc}"
                    )));
                }
                other => return proto(format!("unexpected reply to channel open: {other:?}")),
            }
        };

        let mut client = SftpClient {
            transport: t,
            host_key,
            server_channel,
            server_window,
            server_max_packet: server_max_packet.max(512),
            recv_since_adjust: 0,
            channel_eof: false,
            close_sent: false,
            sftp_buf: Vec::new(),
            next_request_id: 1,
            pending: HashMap::new(),
            server_version: 0,
            extensions: Vec::new(),
            stderr_tail: String::new(),
        };

        // sftp subsystem request.
        let mut w = Writer::default();
        w.byte(98)
            .u32(server_channel)
            .text("subsystem")
            .boolean(true)
            .text("sftp");
        client.transport.write_packet(&w.finish())?;
        loop {
            let payload = client.transport.read_packet()?;
            match payload.first() {
                Some(99) => break, // channel success
                Some(100) => {
                    return Err(SftpError::Disconnected(
                        "server refused the sftp subsystem".into(),
                    ))
                }
                _ => client.dispatch_channel_packet(&payload)?,
            }
        }

        // SFTP INIT / VERSION.
        let mut w = Writer::default();
        w.byte(fxp::INIT).u32(3);
        client.sftp_send(&w.finish())?;
        let version_packet = client.sftp_recv_packet()?;
        let mut r = Reader::new(&version_packet);
        if r.u8()? != fxp::VERSION {
            return proto("expected SSH_FXP_VERSION");
        }
        client.server_version = r.u32()?;
        if client.server_version < 3 {
            return Err(SftpError::Unsupported(format!(
                "server speaks SFTP version {}, need 3",
                client.server_version
            )));
        }
        while !r.done() {
            let name = r.text()?;
            let value = r.text()?;
            client.extensions.push((name, value));
        }
        Ok(client)
    }

    pub fn host_key(&self) -> &HostKeyInfo {
        &self.host_key
    }
    pub fn server_version(&self) -> u32 {
        self.server_version
    }
    pub fn extensions(&self) -> &[(String, String)] {
        &self.extensions
    }
    fn has_extension(&self, name: &str) -> bool {
        self.extensions.iter().any(|(n, _)| n == name)
    }
    /// Last stderr text from the subsystem, for diagnostics.
    pub fn stderr_tail(&self) -> &str {
        &self.stderr_tail
    }

    /// Close the channel and disconnect (best effort).
    pub fn disconnect(&mut self) {
        if !self.close_sent {
            let mut w = Writer::default();
            w.byte(97).u32(self.server_channel);
            let _ = self.transport.write_packet(&w.finish());
            self.close_sent = true;
        }
        let _ = self
            .transport
            .write_packet(&disconnect_packet("client disconnecting"));
        let _ = self.transport.stream.shutdown(std::net::Shutdown::Both);
    }

    // ---------------------------------------------------------- channel layer

    /// Handle one incoming SSH packet that is not the direct reply
    /// the caller is waiting for.
    fn dispatch_channel_packet(&mut self, payload: &[u8]) -> Result<()> {
        if handle_aux(&mut self.transport, payload)? {
            return Ok(());
        }
        let mut r = Reader::new(payload);
        match r.u8()? {
            94 => {
                // Channel data.
                let recipient = r.u32()?;
                if recipient != LOCAL_CHANNEL {
                    return proto("channel data for unknown channel");
                }
                let data = r.string()?;
                self.recv_since_adjust += data.len() as u64;
                self.sftp_buf.extend_from_slice(data);
                if self.sftp_buf.len() > 16 * 1024 * 1024 {
                    return proto("sftp receive buffer overflow");
                }
                if self.recv_since_adjust >= (INITIAL_WINDOW / 2) as u64 {
                    let adjust = self.recv_since_adjust.min(u32::MAX as u64) as u32;
                    self.recv_since_adjust = 0;
                    let mut w = Writer::default();
                    w.byte(93).u32(self.server_channel).u32(adjust);
                    self.transport.write_packet(&w.finish())?;
                }
                Ok(())
            }
            95 => {
                // Extended data (stderr): keep a tail for diagnostics.
                let _recipient = r.u32()?;
                let _kind = r.u32()?;
                let data = String::from_utf8_lossy(r.string()?).into_owned();
                self.stderr_tail.push_str(&data);
                if self.stderr_tail.len() > 4096 {
                    let cut = self.stderr_tail.len() - 4096;
                    self.stderr_tail.drain(..cut);
                }
                Ok(())
            }
            93 => {
                let _recipient = r.u32()?;
                let add = r.u32()?;
                self.server_window = self.server_window.saturating_add(add as u64);
                Ok(())
            }
            96 => {
                self.channel_eof = true;
                Ok(())
            }
            97 => {
                if !self.close_sent {
                    let mut w = Writer::default();
                    w.byte(97).u32(self.server_channel);
                    let _ = self.transport.write_packet(&w.finish());
                    self.close_sent = true;
                }
                Err(SftpError::Disconnected("server closed the channel".into()))
            }
            98 => {
                // Channel request (e.g. exit-status): refuse if a
                // reply is wanted.
                let _recipient = r.u32()?;
                let _kind = r.text()?;
                if r.boolean().unwrap_or(false) {
                    let mut w = Writer::default();
                    w.byte(100).u32(self.server_channel);
                    self.transport.write_packet(&w.finish())?;
                }
                Ok(())
            }
            99 | 100 => Ok(()), // stray channel success/failure
            other => proto(format!("unexpected channel message {other}")),
        }
    }

    fn pump_one(&mut self) -> Result<()> {
        let payload = self.transport.read_packet()?;
        self.dispatch_channel_packet(&payload)
    }

    /// Send one SFTP packet (without the u32 length prefix, added
    /// here) as channel data, honoring the server's window and
    /// maximum packet size.
    fn sftp_send(&mut self, payload: &[u8]) -> Result<()> {
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(payload);
        let chunk_max = self.server_max_packet.saturating_sub(64).max(256);
        let mut offset = 0;
        while offset < framed.len() {
            if self.server_window == 0 {
                // Wait for a window adjust (data may also arrive).
                self.pump_one()?;
                continue;
            }
            let n = (framed.len() - offset)
                .min(chunk_max)
                .min(self.server_window as usize);
            let mut w = Writer::default();
            w.byte(94)
                .u32(self.server_channel)
                .string(&framed[offset..offset + n]);
            self.transport.write_packet(&w.finish())?;
            self.server_window -= n as u64;
            offset += n;
        }
        Ok(())
    }

    /// Receive one complete SFTP packet payload.
    fn sftp_recv_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.sftp_buf.len() >= 4 {
                let len = u32::from_be_bytes(self.sftp_buf[..4].try_into().unwrap()) as usize;
                if len == 0 || len > 4 * 1024 * 1024 {
                    return proto(format!("bad sftp packet length {len}"));
                }
                if self.sftp_buf.len() >= 4 + len {
                    let packet: Vec<u8> = self.sftp_buf.drain(..4 + len).skip(4).collect();
                    return Ok(packet);
                }
            }
            if self.channel_eof {
                return Err(SftpError::Disconnected(
                    "server closed the sftp stream".into(),
                ));
            }
            self.pump_one()?;
        }
    }

    // ---------------------------------------------------------- request layer

    fn send_request(&mut self, msg_type: u8, body: &[u8]) -> Result<u32> {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        let mut w = Writer::default();
        w.byte(msg_type).u32(id).raw(body);
        self.sftp_send(&w.finish())?;
        Ok(id)
    }

    fn recv_response(&mut self, want_id: u32) -> Result<Vec<u8>> {
        if let Some(packet) = self.pending.remove(&want_id) {
            return Ok(packet);
        }
        loop {
            let packet = self.sftp_recv_packet()?;
            if packet.len() < 5 {
                return proto("short sftp response");
            }
            let id = u32::from_be_bytes(packet[1..5].try_into().unwrap());
            if id == want_id {
                return Ok(packet);
            }
            if self.pending.len() > 128 {
                return proto("too many out-of-order sftp responses");
            }
            self.pending.insert(id, packet);
        }
    }

    fn call(&mut self, msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
        let id = self.send_request(msg_type, body)?;
        self.recv_response(id)
    }

    /// If `response` is a STATUS packet, return its (code, message).
    fn status_of(response: &[u8]) -> Option<(u32, String)> {
        if response.first() != Some(&fxp::STATUS) || response.len() < 9 {
            return None;
        }
        let mut r = Reader::new(&response[5..]);
        let code = r.u32().ok()?;
        let message = r.text().unwrap_or_default();
        Some((code, message))
    }

    fn expect_ok(&mut self, msg_type: u8, body: &[u8], op: &str) -> Result<()> {
        let response = self.call(msg_type, body)?;
        match Self::status_of(&response) {
            Some((status::OK, _)) => Ok(()),
            Some((code, message)) => Err(SftpError::Status { code, message }),
            None => proto(format!(
                "unexpected response type {:?} to {op}",
                response.first()
            )),
        }
    }

    fn expect_handle(&mut self, msg_type: u8, body: &[u8], op: &str) -> Result<Vec<u8>> {
        let response = self.call(msg_type, body)?;
        if let Some((code, message)) = Self::status_of(&response) {
            return Err(SftpError::Status { code, message });
        }
        if response.first() != Some(&fxp::HANDLE) {
            return proto(format!(
                "unexpected response type {:?} to {op}",
                response.first()
            ));
        }
        let mut r = Reader::new(&response[5..]);
        Ok(r.string()?.to_vec())
    }

    fn close_handle(&mut self, handle: &[u8]) -> Result<()> {
        let mut w = Writer::default();
        w.string(handle);
        self.expect_ok(fxp::CLOSE, &w.finish(), "close")
    }

    // ---------------------------------------------------------- operations

    /// List a directory (`.` is the login home directory). Includes
    /// `.`/`..` when the server sends them; callers filter.
    pub fn list(&mut self, path: &str) -> Result<Vec<SftpEntry>> {
        let mut w = Writer::default();
        w.text(path);
        let handle = self.expect_handle(fxp::OPENDIR, &w.finish(), "opendir")?;
        let result = self.read_dir_all(&handle);
        let _ = self.close_handle(&handle);
        result
    }

    fn read_dir_all(&mut self, handle: &[u8]) -> Result<Vec<SftpEntry>> {
        let mut entries = Vec::new();
        loop {
            let mut w = Writer::default();
            w.string(handle);
            let response = self.call(fxp::READDIR, &w.finish())?;
            if let Some((code, message)) = Self::status_of(&response) {
                if code == status::EOF {
                    return Ok(entries);
                }
                return Err(SftpError::Status { code, message });
            }
            if response.first() != Some(&fxp::NAME) {
                return proto(format!(
                    "unexpected response type {:?} to readdir",
                    response.first()
                ));
            }
            let mut r = Reader::new(&response[5..]);
            let count = r.u32()?;
            if count > 100_000 {
                return proto("readdir count too large");
            }
            for _ in 0..count {
                let name = r.text()?;
                let _longname = r.text()?;
                let attrs = parse_attrs(&mut r)?;
                entries.push(SftpEntry { name, attrs });
                if entries.len() > 1_000_000 {
                    return proto("directory listing too large");
                }
            }
        }
    }

    /// Stat following symlinks. SFTP v3 has no plain STAT request
    /// (OpenSSH uses type 16 for realpath), so this is LSTAT plus
    /// client-side symlink resolution via READLINK.
    pub fn stat(&mut self, path: &str) -> Result<SftpAttrs> {
        let mut current = path.to_string();
        for _ in 0..16 {
            let attrs = self.lstat(&current)?;
            if !attrs.is_symlink() {
                return Ok(attrs);
            }
            let target = self.readlink(&current)?;
            current = if target.starts_with('/') {
                target
            } else {
                match current.rfind('/') {
                    Some(i) => format!("{}/{target}", &current[..i]),
                    None => target,
                }
            };
        }
        proto("too many levels of symbolic links")
    }
    pub fn lstat(&mut self, path: &str) -> Result<SftpAttrs> {
        self.stat_inner(fxp::LSTAT, path)
    }
    fn stat_inner(&mut self, msg_type: u8, path: &str) -> Result<SftpAttrs> {
        let mut w = Writer::default();
        w.text(path);
        let response = self.call(msg_type, &w.finish())?;
        if let Some((code, message)) = Self::status_of(&response) {
            return Err(SftpError::Status { code, message });
        }
        if response.first() != Some(&fxp::ATTRS) {
            return proto(format!(
                "unexpected response type {:?} to stat",
                response.first()
            ));
        }
        let mut r = Reader::new(&response[5..]);
        parse_attrs(&mut r)
    }

    /// Canonicalize a path via `realpath@openssh.com` when the
    /// server advertises it; otherwise returns the path unchanged
    /// (relative paths stay relative to the login home directory).
    pub fn canonicalize(&mut self, path: &str) -> Result<String> {
        // Newer OpenSSH advertises expand-path@openssh.com instead
        // of realpath@openssh.com (both take a path string and
        // reply with NAME); older servers may support realpath
        // without advertising it, so try it and fall back to the
        // path unchanged on an unsupported-status reply.
        let extension = if self.has_extension("expand-path@openssh.com") {
            Some("expand-path@openssh.com")
        } else if self.has_extension("realpath@openssh.com") {
            Some("realpath@openssh.com")
        } else {
            None
        };
        let response = match extension {
            Some(extension) => {
                let mut w = Writer::default();
                w.text(extension).text(path);
                self.call(fxp::EXTENDED, &w.finish())?
            }
            None => {
                // OpenSSH's type-16 realpath request.
                let mut w = Writer::default();
                w.text(path);
                self.call(fxp::REALPATH, &w.finish())?
            }
        };
        if let Some((code, message)) = Self::status_of(&response) {
            if code == status::OP_UNSUPPORTED {
                return Ok(path.to_string());
            }
            return Err(SftpError::Status { code, message });
        }
        if response.first() != Some(&fxp::NAME) {
            // A server that treats type 16 as STAT replies ATTRS;
            // the path is then returned unchanged.
            return Ok(path.to_string());
        }
        let mut r = Reader::new(&response[5..]);
        let count = r.u32()?;
        if count == 0 {
            return proto("realpath returned no name");
        }
        let name = r.text()?;
        // OpenSSH's type-16 realpath prefixes absolute paths with
        // "./"; strip that artifact.
        Ok(match name.strip_prefix("./") {
            Some(rest) if path.starts_with('/') => format!("/{rest}"),
            _ => name,
        })
    }

    /// Read a whole file into memory (pipelined READs).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        w.text(path).u32(FXF_READ).u32(0); // empty attrs
        let handle = self.expect_handle(fxp::OPEN, &w.finish(), "open")?;
        let result = self.read_handle_all(&handle);
        let _ = self.close_handle(&handle);
        result
    }

    fn read_handle_all(&mut self, handle: &[u8]) -> Result<Vec<u8>> {
        let mut chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut outstanding: HashMap<u32, u64> = HashMap::new(); // id -> offset
        let mut next_offset: u64 = 0;
        let mut eof_at: Option<u64> = None;
        let mut total: u64 = 0;
        while eof_at.is_none() || !outstanding.is_empty() {
            while eof_at.is_none() && outstanding.len() < PIPELINE_DEPTH {
                let mut w = Writer::default();
                w.string(handle).u64(next_offset).u32(IO_CHUNK as u32);
                let id = self.send_request(fxp::READ, &w.finish())?;
                outstanding.insert(id, next_offset);
                next_offset += IO_CHUNK as u64;
                if next_offset > MAX_FILE_BYTES + IO_CHUNK as u64 {
                    return Err(SftpError::Unsupported(
                        "file too large to buffer in memory".into(),
                    ));
                }
            }
            let Some((&id, &offset)) = outstanding.iter().next() else {
                break;
            };
            let response = self.recv_response(id)?;
            outstanding.remove(&id);
            if let Some((code, message)) = Self::status_of(&response) {
                if code == status::EOF {
                    eof_at = Some(eof_at.map_or(offset, |e: u64| e.min(offset)));
                    continue;
                }
                return Err(SftpError::Status { code, message });
            }
            if response.first() != Some(&fxp::DATA) {
                return proto("unexpected response to read");
            }
            let mut r = Reader::new(&response[5..]);
            let data = r.string()?.to_vec();
            if data.len() > IO_CHUNK {
                return proto("read returned more than requested");
            }
            total += data.len() as u64;
            if total > MAX_FILE_BYTES {
                return Err(SftpError::Unsupported(
                    "file too large to buffer in memory".into(),
                ));
            }
            if data.len() < IO_CHUNK {
                eof_at = Some(eof_at.map_or(offset + data.len() as u64, |e| {
                    e.min(offset + data.len() as u64)
                }));
            }
            chunks.insert(offset, data);
        }
        // Assemble in offset order, verifying contiguity.
        let mut out = Vec::with_capacity(total as usize);
        let mut expect = 0u64;
        for (offset, data) in chunks {
            if offset != expect {
                if offset > expect && eof_at.map(|e| e <= expect).unwrap_or(false) {
                    break; // chunks past EOF (empty reads raced ahead)
                }
                return proto("read chunks are not contiguous");
            }
            expect += data.len() as u64;
            out.extend_from_slice(&data);
        }
        Ok(out)
    }

    /// Write a whole file from memory (create/truncate, pipelined
    /// WRITEs).
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let mut w = Writer::default();
        w.text(path).u32(FXF_WRITE | FXF_CREAT | FXF_TRUNC).u32(0);
        let handle = self.expect_handle(fxp::OPEN, &w.finish(), "open")?;
        let result = self.write_handle_all(&handle, data);
        let close = self.close_handle(&handle);
        result.and(close)
    }

    fn write_handle_all(&mut self, handle: &[u8], data: &[u8]) -> Result<()> {
        let mut outstanding: Vec<u32> = Vec::new();
        let mut offset = 0usize;
        let mut first_error: Option<SftpError> = None;
        while offset < data.len() || !outstanding.is_empty() {
            while offset < data.len() && outstanding.len() < PIPELINE_DEPTH && first_error.is_none()
            {
                let n = (data.len() - offset).min(IO_CHUNK);
                let mut w = Writer::default();
                w.string(handle)
                    .u64(offset as u64)
                    .string(&data[offset..offset + n]);
                let id = self.send_request(fxp::WRITE, &w.finish())?;
                outstanding.push(id);
                offset += n;
            }
            if outstanding.is_empty() {
                break;
            }
            let id = outstanding.remove(0);
            let response = self.recv_response(id)?;
            match Self::status_of(&response) {
                Some((status::OK, _)) => {}
                Some((code, message)) => {
                    if first_error.is_none() {
                        first_error = Some(SftpError::Status { code, message });
                    }
                }
                None => return proto("unexpected response to write"),
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::default();
        w.text(path).u32(0); // empty attrs
        self.expect_ok(fxp::MKDIR, &w.finish(), "mkdir")
    }
    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::default();
        w.text(path);
        self.expect_ok(fxp::RMDIR, &w.finish(), "rmdir")
    }
    pub fn remove(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::default();
        w.text(path);
        self.expect_ok(fxp::REMOVE, &w.finish(), "remove")
    }
    /// Rename; overwrites the destination when the server supports
    /// `posix-rename@openssh.com`, otherwise plain SFTP RENAME
    /// (which fails if the destination exists).
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        if self.has_extension("posix-rename@openssh.com") {
            let mut w = Writer::default();
            w.text("posix-rename@openssh.com").text(old).text(new);
            self.expect_ok(fxp::EXTENDED, &w.finish(), "posix-rename")
        } else {
            let mut w = Writer::default();
            w.text(old).text(new);
            self.expect_ok(fxp::RENAME, &w.finish(), "rename")
        }
    }
    pub fn readlink(&mut self, path: &str) -> Result<String> {
        let mut w = Writer::default();
        w.text(path);
        let response = self.call(fxp::READLINK, &w.finish())?;
        if let Some((code, message)) = Self::status_of(&response) {
            return Err(SftpError::Status { code, message });
        }
        if response.first() != Some(&fxp::NAME) {
            return proto("unexpected response to readlink");
        }
        let mut r = Reader::new(&response[5..]);
        if r.u32()? == 0 {
            return proto("readlink returned no name");
        }
        r.text()
    }
    pub fn symlink(&mut self, target: &str, link_path: &str) -> Result<()> {
        // v3 order is (linkpath, targetpath) per the draft; OpenSSH
        // historically swapped them and expects (target, link) —
        // match OpenSSH, as every other client does.
        let mut w = Writer::default();
        w.text(target).text(link_path);
        self.expect_ok(fxp::SYMLINK, &w.finish(), "symlink")
    }
    /// Set permissions (mode bits) via SETSTAT.
    pub fn set_permissions(&mut self, path: &str, mode: u32) -> Result<()> {
        let mut w = Writer::default();
        w.text(path).u32(0x0000_0004).u32(mode);
        self.expect_ok(fxp::SETSTAT, &w.finish(), "setstat")
    }
}

impl Drop for SftpClient {
    fn drop(&mut self) {
        let _ = self.transport.stream.shutdown(std::net::Shutdown::Both);
    }
}

fn disconnect_packet(description: &str) -> Vec<u8> {
    let mut w = Writer::default();
    w.byte(1).u32(11).text(description).text(""); // reason 11: by application
    w.finish()
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // Throwaway fixture key generated with ssh-keygen for these
    // tests only; it protects nothing.
    const FIXTURE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
        QyNTUxOQAAACCvIfagv5JZPHbGdw3sp0r+IOpud/uKLBmzZ8SalNKA1gAAAJgXlO/pF5Tv\n\
        6QAAAAtzc2gtZWQyNTUxOQAAACCvIfagv5JZPHbGdw3sp0r+IOpud/uKLBmzZ8SalNKA1g\n\
        AAAEC7gHJak41DJGVJGGZHhInj8Yb6WeRE+snXDUSPw6Ffyq8h9qC/klk8dsZ3DeynSv4g\n\
        6m53+4osGbNnxJqU0oDWAAAAE2NyYWJieS10ZXN0LWZpeHR1cmUBAg==\n\
        -----END OPENSSH PRIVATE KEY-----\n";
    const FIXTURE_PUB_B64: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIK8h9qC/klk8dsZ3DeynSv4g6m53+4osGbNnxJqU0oDW";
    const FIXTURE_FINGERPRINT: &str = "SHA256:fbszwC09g0+dyIeENh9upxS1t1eXO2Js2yGqVcfmYuE";
    const ENCRYPTED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDIvjdS0P\n\
        Xg8u72P7gUb37fAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGyOOJipmeH8A+xM\n\
        EUgTWsujm8UQ0AnYW7b15DS+5suPAAAAoAh5CJzBhEtZoewU1v6TFEjCEGxz4Lshftpnx/\n\
        NTIh+Md2rqky9BZ84XZkAkxWEp18i0IN2mitPrT/yGZIMLVJ4n/LfKYvjeE8wGSeEhreMF\n\
        Ds41a6P19L6/CTi71bgohJJt9fwT/VlwCOBHMHrBTgdV9x6idyFTH7o+BCcWl0hzq6zCIk\n\
        8IXOW4Vnav18n6zvY8Mf76reyoPVcwqgNMPjI=\n\
        -----END OPENSSH PRIVATE KEY-----\n";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn mpint_encoding() {
        assert_eq!(mpint_bytes(&[]), Vec::<u8>::new());
        assert_eq!(mpint_bytes(&[0, 0]), Vec::<u8>::new());
        assert_eq!(mpint_bytes(&[0, 0x7f]), vec![0x7f]);
        assert_eq!(mpint_bytes(&[0x80]), vec![0, 0x80]);
        assert_eq!(mpint_bytes(&[0, 0x80, 1]), vec![0, 0x80, 1]);
        assert_eq!(mpint_to_fixed32(&[0, 0x80]).unwrap()[31], 0x80);
        assert!(mpint_to_fixed32(&[1u8; 33]).is_err());
    }

    #[test]
    fn base64_decode_vectors() {
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("TWFu").unwrap(), b"Man");
        assert_eq!(base64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode("TQ==").unwrap(), b"M");
        assert_eq!(base64_decode("TWE").unwrap(), b"Ma");
        assert_eq!(base64_decode("TW\nFu").unwrap(), b"Man");
        assert!(base64_decode("T!Fu").is_none());
        assert!(base64_decode("T").is_none());
        // Round-trip against the encoder in net.
        let data: Vec<u8> = (0..100u8).collect();
        assert_eq!(
            base64_decode(&crate::net::base64_encode(&data)).unwrap(),
            data
        );
    }

    #[test]
    fn proof68_base64_and_known_hosts_hostile() {
        // Padding only at the very end, in canonical amounts, with
        // zero unused trailing bits; nothing after padding.
        for bad in [
            "TQ==TQ==", "TQ=A", "TWE=QQ", "TQ=", "TWE==", "TR==", "TWF=", "====", "TQ==\nQQ",
        ] {
            assert!(base64_decode(bad).is_none(), "accepted {bad:?}");
        }
        assert_eq!(base64_decode("TQ").unwrap(), b"M");
        assert_eq!(base64_decode("TWE").unwrap(), b"Ma");
        // A malformed [host]:port must not silently become port 22
        // (false trust for the standard port).
        for bad_port in ["abc", "99999", "22junk", "+22", "022", "0", ""] {
            let text = format!("[nas.local]:{bad_port} ssh-ed25519 {FIXTURE_PUB_B64}");
            assert!(parse_known_hosts(&text).is_empty(), "port {bad_port:?}");
        }
        for bad_host in [
            "[]:2222",
            "[nas.local]2222",
            "nas.local,,other.local",
            ",nas.local",
            "nas.local,",
            "!nas.local",
            "*.local",
        ] {
            let text = format!("{bad_host} ssh-ed25519 {FIXTURE_PUB_B64}");
            let parsed = parse_known_hosts(&text);
            assert!(
                parsed
                    .iter()
                    .all(|k| k.host != "nas.local" || bad_host.contains("other")),
                "host {bad_host:?} parsed {parsed:?}"
            );
            if !bad_host.contains("other") {
                assert!(parsed.is_empty(), "host {bad_host:?} parsed {parsed:?}");
            }
        }
    }

    #[test]
    fn negotiation_prefers_client_order() {
        let server = vec!["b".to_string(), "a".to_string()];
        assert_eq!(negotiate(&["a", "b"], &server), Some("a"));
        assert_eq!(negotiate(&["c"], &server), None);
    }

    #[test]
    fn kexinit_roundtrip_and_negotiation() {
        let ours: Vec<String> = HOST_KEY_ALGORITHMS.iter().map(|s| s.to_string()).collect();
        let payload = build_kexinit([3u8; 16], &ours);
        let parsed = parse_kexinit(&payload).unwrap();
        assert_eq!(parsed.kex[0], "curve25519-sha256");
        assert_eq!(parsed.host_key, ours);
        assert!(!parsed.first_follows);
        let negotiated = negotiate_all(&ours, &parsed).unwrap();
        assert_eq!(negotiated.kex, "curve25519-sha256");
        assert_eq!(negotiated.host_key, "ssh-ed25519");

        // A server without our cipher is rejected with its list.
        let mut no_cipher = parse_kexinit(&payload).unwrap();
        no_cipher.enc_c2s = vec!["aes256-ctr".into()];
        let err = negotiate_all(&ours, &no_cipher).unwrap_err();
        assert!(format!("{err}").contains("aes256-ctr"), "{err}");
        // Preferred host-key type wins when the server offers it.
        let preferred = vec!["rsa-sha2-512".to_string()];
        let mut server = parse_kexinit(&payload).unwrap();
        server.host_key = vec!["ssh-ed25519".into(), "rsa-sha2-512".into()];
        // negotiate_all expects the full offered list; emulate the
        // connect() ordering (preferred first, then defaults).
        let mut offered = preferred.clone();
        offered.extend(ours.iter().cloned());
        assert_eq!(
            negotiate_all(&offered, &server).unwrap().host_key,
            "rsa-sha2-512"
        );
    }

    #[test]
    fn packet_framing_plain_and_aead() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let mut a = Transport::new(client_stream);
        let mut b = Transport::new(server_stream);
        for payload in [&b"x"[..], b"hello ssh", &[7u8; 1000][..]] {
            a.write_packet(payload).unwrap();
            assert_eq!(b.read_packet().unwrap(), payload);
        }
        // Switch both to AEAD with mirrored keys.
        let shared = [9u8; 32];
        let h = [5u8; 32];
        a.send_cipher = Some(cipher_from(&shared, &h, &h, b'A', b'C'));
        b.recv_cipher = Some(cipher_from(&shared, &h, &h, b'A', b'C'));
        b.send_cipher = Some(cipher_from(&shared, &h, &h, b'B', b'D'));
        a.recv_cipher = Some(cipher_from(&shared, &h, &h, b'B', b'D'));
        for i in 0..20 {
            let payload = format!("packet {i}").into_bytes();
            a.write_packet(&payload).unwrap();
            assert_eq!(b.read_packet().unwrap(), payload);
            b.write_packet(&payload).unwrap();
            assert_eq!(a.read_packet().unwrap(), payload);
        }
        // Nonce counter advanced once per packet.
        let initial = cipher_from(&shared, &h, &h, b'A', b'C').nonce;
        let nonce = a.send_cipher.as_ref().unwrap().nonce;
        let delta = u64::from_be_bytes(nonce[4..].try_into().unwrap())
            .wrapping_sub(u64::from_be_bytes(initial[4..].try_into().unwrap()));
        assert_eq!(delta, 20);
        assert_eq!(nonce[..4], initial[..4]);
        // Key derivation: letters give distinct keys, deterministic.
        assert_eq!(
            derive_key(&shared, &h, &h, b'A'),
            derive_key(&shared, &h, &h, b'A')
        );
        assert_ne!(
            derive_key(&shared, &h, &h, b'A'),
            derive_key(&shared, &h, &h, b'C')
        );
    }

    #[test]
    fn host_key_verify_ed25519_and_fingerprint() {
        let seed = parse_ed25519_private_key(FIXTURE_KEY).unwrap();
        let blob = ed25519_key_blob(&seed);
        assert_eq!(crate::net::base64_encode(&blob), FIXTURE_PUB_B64);
        assert_eq!(host_key_fingerprint(&blob), FIXTURE_FINGERPRINT);
        let h = sha256(b"exchange hash stand-in");
        let signature = sign_ed25519(&seed, &h);
        let mut sig_blob = Writer::default();
        sig_blob.text("ssh-ed25519").string(&signature);
        let info = verify_host_signature("ssh-ed25519", &blob, &sig_blob.finish(), &h).unwrap();
        assert_eq!(info.fingerprint, FIXTURE_FINGERPRINT);
        assert_eq!(info.key_algorithm, "ssh-ed25519");
        // Tampered hash and wrong algorithm both fail.
        let bad_h = sha256(b"different");
        let mut sig_blob = Writer::default();
        sig_blob.text("ssh-ed25519").string(&signature);
        assert!(verify_host_signature("ssh-ed25519", &blob, &sig_blob.finish(), &bad_h).is_err());
        let mut sig_blob = Writer::default();
        sig_blob.text("ssh-rsa").string(&signature);
        assert!(verify_host_signature("ssh-ed25519", &blob, &sig_blob.finish(), &h).is_err());
    }

    #[test]
    fn private_key_parsing() {
        let seed = parse_ed25519_private_key(FIXTURE_KEY).unwrap();
        assert_eq!(
            crate::net::base64_encode(&ed25519_key_blob(&seed)),
            FIXTURE_PUB_B64
        );
        // Encrypted keys are an honest Unsupported.
        match parse_ed25519_private_key(ENCRYPTED_KEY) {
            Err(SftpError::Unsupported(m)) => assert!(m.contains("encrypted"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        // PKCS#8 (openssl genpkey -algorithm ed25519 fixture).
        let pkcs8 = "-----BEGIN PRIVATE KEY-----\n\
                     MC4CAQAwBQYDK2VwBCIEILroBIrr0CxiMvv3u2yrY+EeKafA4CDhJQbJEw5gS7K8\n\
                     -----END PRIVATE KEY-----\n";
        let seed = parse_ed25519_private_key(pkcs8).unwrap();
        assert_eq!(
            hex(&ed25519_public_key(&seed)),
            "19e116ed5b98d4c4f0f293147ade4060b05dc8b034ef92d5e9cf9e2e23382091"
        );
        assert!(parse_ed25519_private_key("not a key").is_err());
    }

    #[test]
    fn known_hosts_parse_format_assess() {
        let seed = parse_ed25519_private_key(FIXTURE_KEY).unwrap();
        let blob = ed25519_key_blob(&seed);
        let info = HostKeyInfo {
            algorithm: "ssh-ed25519".into(),
            key_algorithm: "ssh-ed25519".into(),
            blob: blob.clone(),
            fingerprint: host_key_fingerprint(&blob),
        };
        let text = format!(
            "# comment\n\
             example.com ssh-ed25519 {FIXTURE_PUB_B64} comment here\n\
             [nas.local]:2222,other.local ssh-ed25519 {FIXTURE_PUB_B64}\n\
             |1|hashedhost= ssh-ed25519 {FIXTURE_PUB_B64}\n\
             @cert-authority *.example.com ssh-ed25519 {FIXTURE_PUB_B64}\n\
             garbage line\n"
        );
        let known = parse_known_hosts(&text);
        assert_eq!(known.len(), 3);
        assert_eq!(
            assess_known_host(&known, "EXAMPLE.com", 22, &info),
            HostKeyAssessment::Known
        );
        assert_eq!(
            assess_known_host(&known, "nas.local", 2222, &info),
            HostKeyAssessment::Known
        );
        assert_eq!(
            assess_known_host(&known, "nas.local", 22, &info),
            HostKeyAssessment::Unknown
        );
        assert_eq!(
            assess_known_host(&known, "new.example", 22, &info),
            HostKeyAssessment::Unknown
        );
        let mut other = info.clone();
        other.blob = ed25519_key_blob(&[1u8; 32]);
        assert_eq!(
            assess_known_host(&known, "example.com", 22, &other),
            HostKeyAssessment::Mismatch
        );
        // Format round-trips through the parser.
        let line = format_known_host_line("nas.local", 2222, &info);
        let parsed = parse_known_hosts(&line);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, "nas.local");
        assert_eq!(parsed[0].port, 2222);
        assert_eq!(parsed[0].key_blob, blob);
        let line22 = format_known_host_line("example.com", 22, &info);
        assert!(line22.starts_with("example.com ssh-ed25519 "));
    }

    #[test]
    fn attrs_and_status_parsing() {
        let mut w = Writer::default();
        // size + uid/gid + permissions + times + one extension
        w.u32(0x1 | 0x2 | 0x4 | 0x8 | 0x8000_0000)
            .u64(12345)
            .u32(1000)
            .u32(100)
            .u32(0o100644)
            .u32(111)
            .u32(1700000000)
            .u32(1)
            .text("ext@example")
            .text("value");
        let bytes = w.finish();
        let attrs = parse_attrs(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(attrs.size, Some(12345));
        assert_eq!(attrs.uid, Some(1000));
        assert!(attrs.is_file());
        assert!(!attrs.is_dir());
        assert_eq!(attrs.mtime_unix, Some(1700000000));

        let mut w = Writer::default();
        w.byte(fxp::STATUS)
            .u32(9)
            .u32(status::PERMISSION_DENIED)
            .text("nope")
            .text("");
        assert_eq!(
            SftpClient::status_of(&w.finish()),
            Some((status::PERMISSION_DENIED, "nope".to_string()))
        );
        assert_eq!(status_name(status::NO_SUCH_FILE), "no such file");
    }

    // ------------------------------------------------------ mock SSH/SFTP server
    //
    // A minimal server speaking the same subset, built on the same
    // transport primitives (so it validates the client state
    // machine, not wire compatibility — that is covered against a
    // real OpenSSH sshd; see docs/TRACKER.md slice 3).

    #[derive(Clone)]
    enum MockNode {
        Dir,
        File(Vec<u8>),
        Symlink(String),
    }

    type MockFs = Arc<Mutex<BTreeMap<String, MockNode>>>;

    fn mock_fs() -> MockFs {
        let mut fs = BTreeMap::new();
        fs.insert("/home/alice".to_string(), MockNode::Dir);
        fs.insert("/home/alice/docs".to_string(), MockNode::Dir);
        fs.insert(
            "/home/alice/hello.txt".to_string(),
            MockNode::File(b"hello sftp\n".to_vec()),
        );
        fs.insert(
            "/home/alice/hello-link".to_string(),
            MockNode::Symlink("hello.txt".to_string()),
        );
        fs.insert(
            "/home/alice/docs/big.bin".to_string(),
            MockNode::File((0..200_000u32).map(|i| (i % 251) as u8).collect()),
        );
        Arc::new(Mutex::new(fs))
    }

    fn norm(path: &str) -> String {
        if path == "." || path.is_empty() {
            "/home/alice".to_string()
        } else if let Some(rest) = path.strip_prefix("~/") {
            format!("/home/alice/{rest}")
        } else if path.starts_with('/') {
            path.trim_end_matches('/').to_string()
        } else {
            format!("/home/alice/{}", path.trim_matches('/'))
        }
    }

    struct MockServer {
        port: u16,
        fs: MockFs,
        host_fingerprint: String,
    }

    /// `password_direct`: accept the password method directly, or
    /// refuse it and only accept keyboard-interactive.
    fn spawn_mock(password_direct: bool) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let fs = mock_fs();
        let fs_thread = fs.clone();
        let host_seed = [7u8; 32];
        let host_fingerprint = host_key_fingerprint(&ed25519_key_blob(&host_seed));
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = mock_serve(stream, fs_thread, host_seed, password_direct);
        });
        MockServer {
            port,
            fs,
            host_fingerprint,
        }
    }

    fn mock_serve(
        stream: TcpStream,
        fs: MockFs,
        host_seed: [u8; 32],
        password_direct: bool,
    ) -> Result<()> {
        let mut t = Transport::new(stream);
        let v_client = t.exchange_banner("SSH-2.0-MockSSH_1.0")?;
        let i_client = t.read_packet()?;
        let i_server = build_kexinit([4u8; 16], &["ssh-ed25519".to_string()]);
        t.write_packet(&i_server)?;
        let ecdh = t.read_packet()?;
        let mut r = Reader::new(&ecdh);
        assert_eq!(r.u8()?, 30);
        let q_client: [u8; 32] = r.string()?.try_into().unwrap();
        let secret = [9u8; 32];
        let q_server = x25519_base(&secret);
        let shared = x25519(&secret, &q_client);
        let blob = ed25519_key_blob(&host_seed);
        let h = exchange_hash(
            &v_client,
            "SSH-2.0-MockSSH_1.0",
            &i_client,
            &i_server,
            &blob,
            &q_client,
            &q_server,
            &shared,
        );
        let mut sig_blob = Writer::default();
        sig_blob
            .text("ssh-ed25519")
            .string(&sign_ed25519(&host_seed, &h));
        let mut w = Writer::default();
        w.byte(31)
            .string(&blob)
            .string(&q_server)
            .string(&sig_blob.finish());
        t.write_packet(&w.finish())?;
        // NEWKEYS: read client's (cleartext), then decrypt c2s;
        // send ours (cleartext), then encrypt s2c.
        assert_eq!(t.read_packet()?.first(), Some(&21));
        t.recv_cipher = Some(cipher_from(&shared, &h, &h, b'A', b'C'));
        t.write_packet(&[21])?;
        t.send_cipher = Some(cipher_from(&shared, &h, &h, b'B', b'D'));
        // Service request.
        assert_eq!(t.read_msg()?.first(), Some(&5));
        let mut w = Writer::default();
        w.byte(6).text("ssh-userauth");
        t.write_packet(&w.finish())?;
        // Auth loop.
        let mut authed = false;
        for _ in 0..6 {
            if authed {
                break;
            }
            let payload = t.read_msg()?;
            let mut r = Reader::new(&payload);
            assert_eq!(r.u8()?, 50);
            let user = r.text()?;
            let _service = r.text()?;
            let method = r.text()?;
            match method.as_str() {
                "password" => {
                    let _change = r.boolean()?;
                    let password = r.text()?;
                    if password_direct && user == "alice" && password == "wonderland" {
                        t.write_packet(&[52])?;
                        authed = true;
                    } else {
                        let mut w = Writer::default();
                        w.byte(51)
                            .name_list(&["keyboard-interactive"])
                            .boolean(false);
                        t.write_packet(&w.finish())?;
                    }
                }
                "keyboard-interactive" => {
                    let mut w = Writer::default();
                    w.byte(60)
                        .text("")
                        .text("")
                        .text("")
                        .u32(1)
                        .text("Password: ")
                        .boolean(false);
                    t.write_packet(&w.finish())?;
                    let reply = t.read_msg()?;
                    let mut r = Reader::new(&reply);
                    assert_eq!(r.u8()?, 61);
                    assert_eq!(r.u32()?, 1);
                    let answer = r.text()?;
                    if user == "alice" && answer == "wonderland" {
                        t.write_packet(&[52])?;
                        authed = true;
                    } else {
                        let mut w = Writer::default();
                        w.byte(51).name_list(&["password"]).boolean(false);
                        t.write_packet(&w.finish())?;
                    }
                }
                "publickey" => {
                    let has_sig = r.boolean()?;
                    let alg = r.text()?;
                    let key_blob = r.string()?.to_vec();
                    if !has_sig {
                        let mut w = Writer::default();
                        w.byte(60).text(&alg).string(&key_blob);
                        t.write_packet(&w.finish())?;
                    } else {
                        let sig_blob = r.string()?.to_vec();
                        let mut sr = Reader::new(&sig_blob);
                        let _sig_alg = sr.text()?;
                        let signature = sr.string()?;
                        let mut kr = Reader::new(&key_blob);
                        let _key_alg = kr.text()?;
                        let public = kr.string()?;
                        let mut signed = Writer::default();
                        signed
                            .string(&h)
                            .byte(50)
                            .text(&user)
                            .text("ssh-connection")
                            .text("publickey")
                            .boolean(true)
                            .text(&alg)
                            .string(&key_blob);
                        if verify_ed25519(public, &signed.finish(), signature) {
                            t.write_packet(&[52])?;
                            authed = true;
                        } else {
                            let mut w = Writer::default();
                            w.byte(51).name_list(&["password"]).boolean(false);
                            t.write_packet(&w.finish())?;
                        }
                    }
                }
                _ => {
                    let mut w = Writer::default();
                    w.byte(51).name_list(&["password"]).boolean(false);
                    t.write_packet(&w.finish())?;
                }
            }
        }
        assert!(authed, "mock auth never succeeded");
        // Channel open + subsystem.
        let payload = t.read_msg()?;
        let mut r = Reader::new(&payload);
        assert_eq!(r.u8()?, 90);
        let _kind = r.text()?;
        let client_channel = r.u32()?;
        let mut w = Writer::default();
        w.byte(91)
            .u32(client_channel)
            .u32(7)
            .u32(INITIAL_WINDOW)
            .u32(MAX_CHANNEL_PACKET);
        t.write_packet(&w.finish())?;
        let payload = t.read_msg()?;
        let mut r = Reader::new(&payload);
        assert_eq!(r.u8()?, 98);
        let _recipient = r.u32()?;
        assert_eq!(r.text()?, "subsystem");
        let _want = r.boolean()?;
        assert_eq!(r.text()?, "sftp");
        let mut w = Writer::default();
        w.byte(99).u32(client_channel);
        t.write_packet(&w.finish())?;
        // SFTP loop.
        let mut buf: Vec<u8> = Vec::new();
        let mut handles: HashMap<String, MockHandle> = HashMap::new();
        let mut next_handle = 0u32;
        loop {
            let payload = match t.read_packet() {
                Ok(p) => p,
                Err(_) => return Ok(()),
            };
            match payload.first() {
                Some(94) => {
                    let mut r = Reader::new(&payload[1..]);
                    let _recipient = r.u32()?;
                    buf.extend_from_slice(r.string()?);
                }
                Some(97) | Some(1) => return Ok(()),
                _ => continue,
            }
            while buf.len() >= 4 {
                let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
                if buf.len() < 4 + len {
                    break;
                }
                let packet: Vec<u8> = buf.drain(..4 + len).skip(4).collect();
                if let Some(response) = mock_sftp(&packet, &fs, &mut handles, &mut next_handle) {
                    let mut framed = Vec::new();
                    framed.extend_from_slice(&(response.len() as u32).to_be_bytes());
                    framed.extend_from_slice(&response);
                    let mut w = Writer::default();
                    w.byte(94).u32(client_channel).string(&framed);
                    t.write_packet(&w.finish())?;
                }
            }
        }
    }

    enum MockHandle {
        Dir { path: String, done: bool },
        File { path: String },
    }

    fn mock_status(id: u32, code: u32, message: &str) -> Vec<u8> {
        let mut w = Writer::default();
        w.byte(fxp::STATUS).u32(id).u32(code).text(message).text("");
        w.finish()
    }

    fn mock_attrs(w: &mut Writer, node: &MockNode) {
        let (size, perms) = match node {
            MockNode::Dir => (0, 0o40755),
            MockNode::File(data) => (data.len() as u64, 0o100644),
            MockNode::Symlink(target) => (target.len() as u64, 0o120777),
        };
        w.u32(0x1 | 0x4 | 0x8)
            .u64(size)
            .u32(perms)
            .u32(1700000000)
            .u32(1700000000);
    }

    fn mock_sftp(
        packet: &[u8],
        fs: &MockFs,
        handles: &mut HashMap<String, MockHandle>,
        next_handle: &mut u32,
    ) -> Option<Vec<u8>> {
        let mut r = Reader::new(packet);
        let msg = r.u8().ok()?;
        if msg == fxp::INIT {
            let mut w = Writer::default();
            w.byte(fxp::VERSION)
                .u32(3)
                .text("realpath@openssh.com")
                .text("1")
                .text("posix-rename@openssh.com")
                .text("1");
            return Some(w.finish());
        }
        let id = r.u32().ok()?;
        let mut fs = fs.lock().unwrap();
        let handle_response = |handles: &mut HashMap<String, MockHandle>,
                               next_handle: &mut u32,
                               handle: MockHandle|
         -> Vec<u8> {
            *next_handle += 1;
            let name = format!("h{}", next_handle);
            handles.insert(name.clone(), handle);
            let mut w = Writer::default();
            w.byte(fxp::HANDLE).u32(id).text(&name);
            w.finish()
        };
        Some(match msg {
            fxp::OPENDIR => {
                let path = norm(&r.text().ok()?);
                match fs.get(&path) {
                    Some(MockNode::Dir) => {
                        handle_response(handles, next_handle, MockHandle::Dir { path, done: false })
                    }
                    _ => mock_status(id, status::NO_SUCH_FILE, "no such directory"),
                }
            }
            fxp::READDIR => {
                let handle = r.text().ok()?;
                match handles.get_mut(&handle) {
                    Some(MockHandle::Dir { path, done }) => {
                        if *done {
                            mock_status(id, status::EOF, "eof")
                        } else {
                            *done = true;
                            let prefix = format!("{path}/");
                            let children: Vec<(String, MockNode)> = fs
                                .iter()
                                .filter_map(|(p, node)| {
                                    let name = p.strip_prefix(&prefix)?;
                                    if name.contains('/') {
                                        None
                                    } else {
                                        Some((name.to_string(), node.clone()))
                                    }
                                })
                                .collect();
                            let mut w = Writer::default();
                            w.byte(fxp::NAME).u32(id).u32((children.len() + 2) as u32);
                            for dot in [".", ".."] {
                                w.text(dot).text(dot);
                                mock_attrs(&mut w, &MockNode::Dir);
                            }
                            for (name, node) in &children {
                                w.text(name).text(name);
                                mock_attrs(&mut w, node);
                            }
                            w.finish()
                        }
                    }
                    _ => mock_status(id, status::FAILURE, "bad handle"),
                }
            }
            fxp::OPEN => {
                let path = norm(&r.text().ok()?);
                let pflags = r.u32().ok()?;
                if pflags & FXF_WRITE != 0 {
                    if pflags & FXF_TRUNC != 0 || !fs.contains_key(&path) {
                        fs.insert(path.clone(), MockNode::File(Vec::new()));
                    }
                    handle_response(handles, next_handle, MockHandle::File { path })
                } else if matches!(fs.get(&path), Some(MockNode::File(_))) {
                    handle_response(handles, next_handle, MockHandle::File { path })
                } else {
                    mock_status(id, status::NO_SUCH_FILE, "no such file")
                }
            }
            fxp::READ => {
                let handle = r.text().ok()?;
                let offset = r.u64().ok()? as usize;
                let len = r.u32().ok()? as usize;
                let path = match handles.get(&handle) {
                    Some(MockHandle::File { path }) => path.clone(),
                    _ => return Some(mock_status(id, status::FAILURE, "bad handle")),
                };
                match fs.get(&path) {
                    Some(MockNode::File(data)) if offset < data.len() => {
                        let end = (offset + len).min(data.len());
                        let mut w = Writer::default();
                        w.byte(fxp::DATA).u32(id).string(&data[offset..end]);
                        w.finish()
                    }
                    _ => mock_status(id, status::EOF, "eof"),
                }
            }
            fxp::WRITE => {
                let handle = r.text().ok()?;
                let offset = r.u64().ok()? as usize;
                let data = r.string().ok()?.to_vec();
                let path = match handles.get(&handle) {
                    Some(MockHandle::File { path }) => path.clone(),
                    _ => return Some(mock_status(id, status::FAILURE, "bad handle")),
                };
                match fs.get_mut(&path) {
                    Some(MockNode::File(content)) => {
                        if content.len() < offset + data.len() {
                            content.resize(offset + data.len(), 0);
                        }
                        content[offset..offset + data.len()].copy_from_slice(&data);
                        mock_status(id, status::OK, "")
                    }
                    _ => mock_status(id, status::FAILURE, "not a file"),
                }
            }
            fxp::CLOSE => {
                let handle = r.text().ok()?;
                handles.remove(&handle);
                mock_status(id, status::OK, "")
            }
            fxp::LSTAT => {
                let path = norm(&r.text().ok()?);
                match fs.get(&path) {
                    Some(node) => {
                        let mut w = Writer::default();
                        w.byte(fxp::ATTRS).u32(id);
                        mock_attrs(&mut w, node);
                        w.finish()
                    }
                    None => mock_status(id, status::NO_SUCH_FILE, "no such file"),
                }
            }
            fxp::MKDIR => {
                let path = norm(&r.text().ok()?);
                if fs.contains_key(&path) {
                    mock_status(id, status::FAILURE, "exists")
                } else {
                    fs.insert(path, MockNode::Dir);
                    mock_status(id, status::OK, "")
                }
            }
            fxp::RMDIR => {
                let path = norm(&r.text().ok()?);
                let prefix = format!("{path}/");
                if matches!(fs.get(&path), Some(MockNode::Dir))
                    && !fs.keys().any(|p| p.starts_with(&prefix))
                {
                    fs.remove(&path);
                    mock_status(id, status::OK, "")
                } else {
                    mock_status(id, status::FAILURE, "not an empty directory")
                }
            }
            fxp::REMOVE => {
                let path = norm(&r.text().ok()?);
                if matches!(fs.get(&path), Some(MockNode::File(_))) {
                    fs.remove(&path);
                    mock_status(id, status::OK, "")
                } else {
                    mock_status(id, status::NO_SUCH_FILE, "no such file")
                }
            }
            fxp::RENAME => {
                let old = norm(&r.text().ok()?);
                let new = norm(&r.text().ok()?);
                if fs.contains_key(&new) {
                    mock_status(id, status::FAILURE, "destination exists")
                } else if let Some(node) = fs.remove(&old) {
                    fs.insert(new, node);
                    mock_status(id, status::OK, "")
                } else {
                    mock_status(id, status::NO_SUCH_FILE, "no such file")
                }
            }
            fxp::READLINK => {
                let path = norm(&r.text().ok()?);
                match fs.get(&path) {
                    Some(MockNode::Symlink(target)) => {
                        let mut w = Writer::default();
                        w.byte(fxp::NAME).u32(id).u32(1).text(target).text(target);
                        mock_attrs(&mut w, &MockNode::Symlink(target.clone()));
                        w.finish()
                    }
                    _ => mock_status(id, status::FAILURE, "not a symlink"),
                }
            }
            fxp::SYMLINK => {
                let target = r.text().ok()?;
                let link = norm(&r.text().ok()?);
                fs.insert(link, MockNode::Symlink(target));
                mock_status(id, status::OK, "")
            }
            fxp::REALPATH => {
                // OpenSSH numbering: type 16 is realpath, replying
                // NAME. The client must not use it as STAT.
                let path = norm(&r.text().ok()?);
                let mut w = Writer::default();
                w.byte(fxp::NAME).u32(id).u32(1).text(&path).text(&path);
                mock_attrs(&mut w, &MockNode::Dir);
                w.finish()
            }
            fxp::EXTENDED => {
                let name = r.text().ok()?;
                match name.as_str() {
                    "realpath@openssh.com" => {
                        let path = norm(&r.text().ok()?);
                        let mut w = Writer::default();
                        w.byte(fxp::NAME).u32(id).u32(1).text(&path).text(&path);
                        mock_attrs(&mut w, &MockNode::Dir);
                        w.finish()
                    }
                    "posix-rename@openssh.com" => {
                        let old = norm(&r.text().ok()?);
                        let new = norm(&r.text().ok()?);
                        match fs.remove(&old) {
                            Some(node) => {
                                fs.insert(new, node);
                                mock_status(id, status::OK, "")
                            }
                            None => mock_status(id, status::NO_SUCH_FILE, "no such file"),
                        }
                    }
                    _ => mock_status(id, status::OP_UNSUPPORTED, "unknown extension"),
                }
            }
            _ => mock_status(id, status::OP_UNSUPPORTED, "unsupported"),
        })
    }

    fn connect_mock(
        server: &MockServer,
        auth: &SftpAuth,
        verify: &mut dyn FnMut(&HostKeyInfo) -> bool,
    ) -> Result<SftpClient> {
        SftpClient::connect(
            "127.0.0.1",
            server.port,
            "alice",
            auth,
            &SftpOptions::default(),
            verify,
        )
    }

    #[test]
    fn mock_e2e_password_and_ops() {
        let server = spawn_mock(true);
        let mut client = connect_mock(
            &server,
            &SftpAuth::Password("wonderland".into()),
            &mut |info| info.fingerprint == server.host_fingerprint,
        )
        .unwrap();
        assert_eq!(client.server_version(), 3);
        assert!(client.has_extension("realpath@openssh.com"));
        assert_eq!(client.canonicalize(".").unwrap(), "/home/alice");

        let entries = client.list("/home/alice").unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"hello.txt"), "{names:?}");
        assert!(names.contains(&"docs"), "{names:?}");
        let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
        assert_eq!(hello.size(), 11);
        assert!(!hello.is_dir());
        assert_eq!(hello.modified_unix(), 1700000000);

        assert_eq!(
            client.read_file("/home/alice/hello.txt").unwrap(),
            b"hello sftp\n"
        );
        // Pipelined read of a file larger than the pipeline window.
        let big = client.read_file("/home/alice/docs/big.bin").unwrap();
        assert_eq!(big.len(), 200_000);
        assert!(big.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));

        // Pipelined write + read back.
        let data: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();
        client.write_file("/home/alice/upload.bin", &data).unwrap();
        assert_eq!(
            client.stat("/home/alice/upload.bin").unwrap().size,
            Some(150_000)
        );
        assert_eq!(client.read_file("/home/alice/upload.bin").unwrap(), data);

        client.mkdir("/home/alice/newdir").unwrap();
        client
            .rename("/home/alice/upload.bin", "/home/alice/newdir/moved.bin")
            .unwrap();
        // posix-rename overwrites.
        client
            .write_file("/home/alice/newdir/other.bin", b"x")
            .unwrap();
        client
            .rename(
                "/home/alice/newdir/other.bin",
                "/home/alice/newdir/moved.bin",
            )
            .unwrap();
        assert_eq!(
            client.read_file("/home/alice/newdir/moved.bin").unwrap(),
            b"x"
        );
        client.remove("/home/alice/newdir/moved.bin").unwrap();
        client.rmdir("/home/alice/newdir").unwrap();

        let link_attrs = client.lstat("/home/alice/hello-link").unwrap();
        assert!(link_attrs.is_symlink());
        let followed = client.stat("/home/alice/hello-link").unwrap();
        assert!(followed.is_file());
        assert_eq!(followed.size, Some(11));
        match client.stat("/home/alice/missing") {
            Err(SftpError::Status { code, .. }) => assert_eq!(code, status::NO_SUCH_FILE),
            other => panic!("expected NO_SUCH_FILE status, got {other:?}"),
        }
        client.disconnect();
        let fs = server.fs.lock().unwrap();
        assert!(!fs.contains_key("/home/alice/newdir"));
    }

    #[test]
    fn mock_keyboard_interactive_fallback() {
        // Server refuses the password method, offers
        // keyboard-interactive only.
        let server = spawn_mock(false);
        let mut client = connect_mock(
            &server,
            &SftpAuth::Password("wonderland".into()),
            &mut |_| true,
        )
        .unwrap();
        assert_eq!(client.list(".").unwrap().len(), 5); // . .. hello.txt hello-link docs
        client.disconnect();
    }

    #[test]
    fn mock_publickey_auth() {
        let server = spawn_mock(true);
        let seed = parse_ed25519_private_key(FIXTURE_KEY).unwrap();
        let mut client =
            connect_mock(&server, &SftpAuth::PublicKeyEd25519(seed), &mut |_| true).unwrap();
        assert_eq!(client.read_file("hello.txt").unwrap(), b"hello sftp\n");
        client.disconnect();
    }

    #[test]
    fn mock_wrong_password_and_host_key_rejection() {
        let server = spawn_mock(true);
        // Wrong password: password method fails, keyboard-interactive
        // fallback also fails, error surfaces as Auth.
        match connect_mock(&server, &SftpAuth::Password("wrong".into()), &mut |_| true) {
            Err(SftpError::Auth(m)) => assert!(m.contains("rejected"), "{m}"),
            other => panic!("expected Auth error, got {other:?}"),
        }

        let server = spawn_mock(true);
        match connect_mock(
            &server,
            &SftpAuth::Password("wonderland".into()),
            &mut |_| false,
        ) {
            Err(SftpError::HostKeyRejected(info)) => {
                assert_eq!(info.fingerprint, server.host_fingerprint);
                assert_eq!(info.algorithm, "ssh-ed25519");
            }
            other => panic!("expected HostKeyRejected, got {other:?}"),
        }
    }
}
