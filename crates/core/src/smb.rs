//! SMB2 client basics (MS-SMB2) with NTLMSSP / NTLMv2 authentication
//! (MS-NLMP), std-only.
//!
//! Implemented:
//! - NetBIOS session-service framing (4-byte length prefix) over TCP/445.
//! - SMB2 packet header encode/decode (64 bytes), command/flag constants.
//! - NEGOTIATE for dialects 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1, including
//!   3.1.1 negotiate contexts (preauth integrity, encryption, signing
//!   capabilities) and signing-mode flags.
//! - SESSION_SETUP with SPNEGO-wrapped NTLMSSP: negotiate, challenge
//!   parse (target info AV pairs), and authenticate with an NTLMv2
//!   response (own MD4 + MD5 + HMAC-MD5; RC4 for the encrypted random
//!   session key when key exchange is negotiated).
//! - TREE_CONNECT, CREATE, READ, WRITE, CLOSE and QUERY_DIRECTORY
//!   request/response codecs, plus a small synchronous [`SmbClient`]
//!   that ties them together (`list`, `read_file`, `write_file`).
//! - QUERY_INFO / SET_INFO (basic/standard info, rename, disposition
//!   delete, end-of-file truncate), FLUSH and ECHO, with client
//!   helpers `stat`, `rename`, `delete_path`, `mkdir`, `truncate`,
//!   `flush`, `echo`.
//! - **Message signing** (MS-SMB2 §3.1.4.1): HMAC-SHA256 for
//!   2.0.2/2.1 (session key directly), AES-128-CMAC for 3.0/3.0.2 and
//!   by default 3.1.1, plus negotiated AES-GMAC / HMAC-SHA256 signing
//!   algorithms on 3.1.1. Signing keys are derived with the SP 800-108
//!   counter-mode KDF (HMAC-SHA256 PRF) from the NTLM exported session
//!   key; for 3.1.1 the KDF context is the SHA-512 preauth-integrity
//!   hash chained over the negotiate + session-setup messages
//!   (excluding the final session-setup response, which is itself
//!   signed and verified). We sign whenever the server enables or
//!   requires signing, or when [`SmbOptions::require_signing`] is set
//!   (and then fail if the server does not enable it); signed
//!   responses are verified and tampering is rejected. Guest/null
//!   sessions cannot sign: they proceed unsigned only when signing is
//!   neither required by the server nor by our options.
//! - **SMB 3.x encryption** (MS-SMB2 §3.1.4.3): AES-128-CCM
//!   (3.0/3.0.2, and a 3.1.1 option) and AES-128-GCM (3.1.1) with the
//!   52-byte TRANSFORM_HEADER; encryption/decryption keys are KDF
//!   derived per direction. We encrypt when the session or share
//!   requires it (`SMB2_SESSION_FLAG_ENCRYPT_DATA` /
//!   `SMB2_SHAREFLAG_ENCRYPT_DATA`) or when
//!   [`SmbOptions::require_encryption`] is set, and reject plaintext
//!   responses where encryption is in force. Encrypted messages are
//!   not also signed (the AEAD tag authenticates them).
//!
//! Honest limits (not implemented):
//! - No AES-256 ciphers (the NTLM exported session key is 128-bit, so
//!   there is no key material for them), no multichannel/session
//!   binding or reauthentication (channel keys), no
//!   FSCTL_VALIDATE_NEGOTIATE_INFO secure-negotiate check for
//!   3.0.x-and-below downgrade protection, and no compression. The
//!   NTLMSSP MIC is computed and sent (MsvAvFlags MIC bit set), as
//!   hardened signing-required servers may also require it.
//! - No Kerberos/SPNEGO mech other than NTLM, no anonymous/guest
//!   fallback logic beyond empty-password NTLM, no DFS referrals, no
//!   compounding, no credits management beyond echoing requests, no
//!   oplocks/leases, no change notify, no IOCTL, no byte-range LOCK,
//!   no SMB1 fallback.
//! - READ/WRITE are single-request (bounded by the server's max sizes);
//!   large files are looped by the convenience helpers only.
//! - QUERY_DIRECTORY decodes FileDirectoryInformation,
//!   FileFullDirectoryInformation, FileBothDirectoryInformation,
//!   FileNamesInformation and FileIdBothDirectoryInformation; other
//!   info classes return [`SmbError::Unsupported`].

use foundation::aes::{
    aes_ccm_decrypt, aes_ccm_encrypt, aes_cmac, aes_gcm_decrypt, aes_gcm_encrypt,
};
use foundation::crypto::{hmac_sha256, sha512};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub enum SmbError {
    Io(io::Error),
    /// Server returned a non-success NTSTATUS (and not the expected
    /// STATUS_MORE_PROCESSING_REQUIRED during session setup).
    Status(u32),
    Malformed(&'static str),
    Unsupported(&'static str),
    /// Signature verification or AEAD decryption failed, or a message
    /// arrived unsigned/unencrypted where signing/encryption is in
    /// force. The connection must not be trusted further.
    Integrity(&'static str),
}

impl fmt::Display for SmbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SmbError::Io(e) => write!(f, "smb io: {e}"),
            SmbError::Status(s) => write!(f, "smb status 0x{s:08x} ({})", status_name(*s)),
            SmbError::Malformed(m) => write!(f, "smb malformed packet: {m}"),
            SmbError::Unsupported(m) => write!(f, "smb unsupported: {m}"),
            SmbError::Integrity(m) => write!(f, "smb integrity check failed: {m}"),
        }
    }
}
impl std::error::Error for SmbError {}
impl From<io::Error> for SmbError {
    fn from(e: io::Error) -> Self {
        SmbError::Io(e)
    }
}
pub type SmbResult<T> = Result<T, SmbError>;

pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
pub const STATUS_BAD_NETWORK_NAME: u32 = 0xC000_00CC;

pub fn status_name(status: u32) -> &'static str {
    match status {
        STATUS_SUCCESS => "STATUS_SUCCESS",
        STATUS_MORE_PROCESSING_REQUIRED => "STATUS_MORE_PROCESSING_REQUIRED",
        STATUS_NO_MORE_FILES => "STATUS_NO_MORE_FILES",
        STATUS_LOGON_FAILURE => "STATUS_LOGON_FAILURE",
        STATUS_ACCESS_DENIED => "STATUS_ACCESS_DENIED",
        STATUS_OBJECT_NAME_NOT_FOUND => "STATUS_OBJECT_NAME_NOT_FOUND",
        STATUS_BAD_NETWORK_NAME => "STATUS_BAD_NETWORK_NAME",
        0xC000_000D => "STATUS_INVALID_PARAMETER",
        0xC000_0023 => "STATUS_BUFFER_TOO_SMALL",
        0xC000_0035 => "STATUS_OBJECT_NAME_COLLISION",
        0xC000_00BB => "STATUS_NOT_SUPPORTED",
        0xC000_0205 => "STATUS_INSUFF_SERVER_RESOURCES",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------- helpers

fn rd_u16(b: &[u8], off: usize) -> SmbResult<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(SmbError::Malformed("truncated u16"))
}
fn rd_u32(b: &[u8], off: usize) -> SmbResult<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(SmbError::Malformed("truncated u32"))
}
fn rd_u64(b: &[u8], off: usize) -> SmbResult<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or(SmbError::Malformed("truncated u64"))
}
fn slice(b: &[u8], off: usize, len: usize) -> SmbResult<&[u8]> {
    b.get(off..off + len)
        .ok_or(SmbError::Malformed("buffer out of range"))
}
fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}
pub fn from_utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Windows FILETIME (100ns ticks since 1601-01-01) for "now".
pub fn filetime_now() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs + 11_644_473_600) * 10_000_000
}
/// FILETIME -> Unix seconds.
pub fn filetime_to_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

/// OS randomness (foundation: /dev/urandom, BCryptGenRandom on
/// Windows). Used for the client GUID, preauth salt, NTLM client
/// challenge, exported session key, and encryption nonces — all
/// security-sensitive, so failure is fatal rather than a weak
/// fallback.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    foundation::tls::fill_random(&mut buf).expect("OS randomness unavailable");
    buf
}

// ---------------------------------------------------------------- framing

/// NetBIOS session-service framing: 1 type byte (0 = session message)
/// + 24-bit big-endian length.
pub fn frame_message(payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(0);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(payload);
    out
}

pub fn read_framed(stream: &mut TcpStream) -> SmbResult<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0 {
        return Err(SmbError::Malformed("netbios frame type != 0"));
    }
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    if len > 64 * 1024 * 1024 {
        return Err(SmbError::Malformed("frame too large"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------- header

pub mod cmd {
    pub const NEGOTIATE: u16 = 0;
    pub const SESSION_SETUP: u16 = 1;
    pub const LOGOFF: u16 = 2;
    pub const TREE_CONNECT: u16 = 3;
    pub const TREE_DISCONNECT: u16 = 4;
    pub const CREATE: u16 = 5;
    pub const CLOSE: u16 = 6;
    pub const FLUSH: u16 = 7;
    pub const READ: u16 = 8;
    pub const WRITE: u16 = 9;
    pub const LOCK: u16 = 10;
    pub const IOCTL: u16 = 11;
    pub const CANCEL: u16 = 12;
    pub const ECHO: u16 = 13;
    pub const QUERY_DIRECTORY: u16 = 14;
    pub const CHANGE_NOTIFY: u16 = 15;
    pub const QUERY_INFO: u16 = 16;
    pub const SET_INFO: u16 = 17;
}

pub mod header_flags {
    pub const SERVER_TO_REDIR: u32 = 0x0000_0001;
    pub const ASYNC_COMMAND: u32 = 0x0000_0002;
    pub const RELATED_OPERATIONS: u32 = 0x0000_0004;
    pub const SIGNED: u32 = 0x0000_0008;
    pub const DFS_OPERATIONS: u32 = 0x1000_0000;
    pub const REPLAY_OPERATION: u32 = 0x2000_0000;
}

pub const HEADER_LEN: usize = 64;
pub const PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub credit_charge: u16,
    pub status: u32,
    pub command: u16,
    pub credit_request_response: u16,
    pub flags: u32,
    pub next_command: u32,
    pub message_id: u64,
    pub process_id: u32,
    pub tree_id: u32,
    pub session_id: u64,
    pub signature: [u8; 16],
}

impl Header {
    pub fn new(command: u16, message_id: u64) -> Self {
        Header {
            credit_charge: 0,
            status: 0,
            command,
            credit_request_response: 1,
            flags: 0,
            next_command: 0,
            message_id,
            process_id: std::process::id(),
            tree_id: 0,
            session_id: 0,
            signature: [0; 16],
        }
    }
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&PROTOCOL_ID);
        put_u16(&mut b, 4, HEADER_LEN as u16);
        put_u16(&mut b, 6, self.credit_charge);
        put_u32(&mut b, 8, self.status);
        put_u16(&mut b, 12, self.command);
        put_u16(&mut b, 14, self.credit_request_response);
        put_u32(&mut b, 16, self.flags);
        put_u32(&mut b, 20, self.next_command);
        put_u64(&mut b, 24, self.message_id);
        put_u32(&mut b, 32, self.process_id);
        put_u32(&mut b, 36, self.tree_id);
        put_u64(&mut b, 40, self.session_id);
        b[48..64].copy_from_slice(&self.signature);
        b
    }
    pub fn decode(b: &[u8]) -> SmbResult<Header> {
        if b.len() < HEADER_LEN {
            return Err(SmbError::Malformed("short header"));
        }
        if b[0..4] != PROTOCOL_ID {
            return Err(SmbError::Malformed("bad protocol id"));
        }
        if rd_u16(b, 4)? != HEADER_LEN as u16 {
            return Err(SmbError::Malformed("bad header structure size"));
        }
        let mut signature = [0u8; 16];
        signature.copy_from_slice(&b[48..64]);
        Ok(Header {
            credit_charge: rd_u16(b, 6)?,
            status: rd_u32(b, 8)?,
            command: rd_u16(b, 12)?,
            credit_request_response: rd_u16(b, 14)?,
            flags: rd_u32(b, 16)?,
            next_command: rd_u32(b, 20)?,
            message_id: rd_u64(b, 24)?,
            process_id: rd_u32(b, 32)?,
            tree_id: rd_u32(b, 36)?,
            session_id: rd_u64(b, 40)?,
            signature,
        })
    }
    pub fn is_response(&self) -> bool {
        self.flags & header_flags::SERVER_TO_REDIR != 0
    }
}

/// A full SMB2 packet: header + body.
#[derive(Debug, Clone)]
pub struct Packet {
    pub header: Header,
    pub body: Vec<u8>,
}
impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode().to_vec();
        out.extend_from_slice(&self.body);
        out
    }
    pub fn decode(b: &[u8]) -> SmbResult<Packet> {
        Ok(Packet {
            header: Header::decode(b)?,
            body: b[HEADER_LEN..].to_vec(),
        })
    }
}

// ---------------------------------------------------------------- negotiate

pub mod dialect {
    pub const SMB_2_0_2: u16 = 0x0202;
    pub const SMB_2_1: u16 = 0x0210;
    pub const SMB_3_0: u16 = 0x0300;
    pub const SMB_3_0_2: u16 = 0x0302;
    pub const SMB_3_1_1: u16 = 0x0311;
    pub fn name(d: u16) -> &'static str {
        match d {
            SMB_2_0_2 => "2.0.2",
            SMB_2_1 => "2.1",
            SMB_3_0 => "3.0",
            SMB_3_0_2 => "3.0.2",
            SMB_3_1_1 => "3.1.1",
            _ => "unknown",
        }
    }
}

pub mod security_mode {
    pub const SIGNING_ENABLED: u16 = 0x0001;
    pub const SIGNING_REQUIRED: u16 = 0x0002;
}

pub mod capabilities {
    pub const DFS: u32 = 0x0000_0001;
    pub const LEASING: u32 = 0x0000_0002;
    pub const LARGE_MTU: u32 = 0x0000_0004;
    pub const MULTI_CHANNEL: u32 = 0x0000_0008;
    pub const PERSISTENT_HANDLES: u32 = 0x0000_0010;
    pub const DIRECTORY_LEASING: u32 = 0x0000_0020;
    pub const ENCRYPTION: u32 = 0x0000_0040;
    pub const NOTIFICATIONS: u32 = 0x0000_0080;
}

pub mod negotiate_context {
    pub const PREAUTH_INTEGRITY: u16 = 0x0001;
    pub const ENCRYPTION: u16 = 0x0002;
    pub const COMPRESSION: u16 = 0x0003;
    pub const NETNAME: u16 = 0x0005;
    pub const TRANSPORT: u16 = 0x0006;
    pub const RDMA_TRANSFORM: u16 = 0x0007;
    pub const SIGNING: u16 = 0x0008;
    pub const HASH_SHA512: u16 = 0x0001;
    pub const CIPHER_AES128_CCM: u16 = 0x0001;
    pub const CIPHER_AES128_GCM: u16 = 0x0002;
    pub const CIPHER_AES256_CCM: u16 = 0x0003;
    pub const CIPHER_AES256_GCM: u16 = 0x0004;
    /// SMB2_SIGNING_CAPABILITIES algorithm IDs (MS-SMB2 §2.2.3.1.7).
    pub const SIGNING_HMAC_SHA256: u16 = 0x0000;
    pub const SIGNING_AES_CMAC: u16 = 0x0001;
    pub const SIGNING_AES_GMAC: u16 = 0x0002;
}

#[derive(Debug, Clone)]
pub struct NegotiateRequest {
    pub dialects: Vec<u16>,
    pub security_mode: u16,
    pub capabilities: u32,
    pub client_guid: [u8; 16],
    /// Preauth-integrity salt (32 bytes recommended); only sent when
    /// dialect 3.1.1 is offered.
    pub salt: Vec<u8>,
    /// Negotiate contexts as decoded from the wire (empty when
    /// constructed locally; `encode` builds them from the fields
    /// above).
    pub contexts: Vec<(u16, Vec<u8>)>,
}

impl Default for NegotiateRequest {
    fn default() -> Self {
        NegotiateRequest {
            dialects: vec![
                dialect::SMB_2_0_2,
                dialect::SMB_2_1,
                dialect::SMB_3_0,
                dialect::SMB_3_0_2,
                dialect::SMB_3_1_1,
            ],
            // We sign whenever the server enables it (see module docs);
            // SmbClient upgrades this to REQUIRED when its options say so.
            security_mode: security_mode::SIGNING_ENABLED,
            capabilities: capabilities::LARGE_MTU | capabilities::ENCRYPTION,
            client_guid: random_bytes(),
            salt: random_bytes::<32>().to_vec(),
            contexts: Vec::new(),
        }
    }
}

fn encode_context(out: &mut Vec<u8>, ctx_type: u16, data: &[u8]) {
    out.extend_from_slice(&ctx_type.to_le_bytes());
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 8 != 0 {
        out.push(0);
    }
}

/// Parse `count` negotiate contexts starting at `offset` bytes from
/// the start of the SMB2 header (body starts at [`HEADER_LEN`]).
/// Contexts are 8-byte aligned from the header start; since the
/// header is 64 bytes, body-relative alignment is the same.
fn parse_contexts(body: &[u8], offset: usize, count: usize) -> SmbResult<Vec<(u16, Vec<u8>)>> {
    let mut contexts = Vec::new();
    if count == 0 {
        return Ok(contexts);
    }
    if offset < HEADER_LEN {
        return Err(SmbError::Malformed("negotiate context offset"));
    }
    let mut pos = offset - HEADER_LEN;
    for _ in 0..count {
        let ty = rd_u16(body, pos)?;
        let len = rd_u16(body, pos + 2)? as usize;
        let data = slice(body, pos + 8, len)?.to_vec();
        contexts.push((ty, data));
        pos += 8 + len;
        while pos % 8 != 0 {
            pos += 1;
        }
    }
    Ok(contexts)
}

impl NegotiateRequest {
    pub fn encode(&self) -> Vec<u8> {
        let offer_311 = self.dialects.contains(&dialect::SMB_3_1_1);
        let mut body = vec![0u8; 36];
        put_u16(&mut body, 0, 36);
        put_u16(&mut body, 2, self.dialects.len() as u16);
        put_u16(&mut body, 4, self.security_mode);
        put_u32(&mut body, 8, self.capabilities);
        body[12..28].copy_from_slice(&self.client_guid);
        for d in &self.dialects {
            body.extend_from_slice(&d.to_le_bytes());
        }
        if offer_311 {
            while (HEADER_LEN + body.len()) % 8 != 0 {
                body.push(0);
            }
            let ctx_offset = (HEADER_LEN + body.len()) as u32;
            let mut contexts = Vec::new();
            // Preauth integrity: SHA-512 + salt.
            let mut preauth = Vec::new();
            preauth.extend_from_slice(&1u16.to_le_bytes());
            preauth.extend_from_slice(&(self.salt.len() as u16).to_le_bytes());
            preauth.extend_from_slice(&negotiate_context::HASH_SHA512.to_le_bytes());
            preauth.extend_from_slice(&self.salt);
            encode_context(
                &mut contexts,
                negotiate_context::PREAUTH_INTEGRITY,
                &preauth,
            );
            // Encryption capabilities, most preferred first:
            // AES-128-GCM, then AES-128-CCM. (No AES-256: the NTLM
            // exported session key is only 128 bits.)
            let mut enc = Vec::new();
            enc.extend_from_slice(&2u16.to_le_bytes());
            enc.extend_from_slice(&negotiate_context::CIPHER_AES128_GCM.to_le_bytes());
            enc.extend_from_slice(&negotiate_context::CIPHER_AES128_CCM.to_le_bytes());
            encode_context(&mut contexts, negotiate_context::ENCRYPTION, &enc);
            // Signing capabilities, most preferred first: AES-CMAC,
            // AES-GMAC, HMAC-SHA256. Older 3.1.1 servers that do not
            // implement this context ignore it and use AES-CMAC.
            let mut sign = Vec::new();
            sign.extend_from_slice(&3u16.to_le_bytes());
            sign.extend_from_slice(&negotiate_context::SIGNING_AES_CMAC.to_le_bytes());
            sign.extend_from_slice(&negotiate_context::SIGNING_AES_GMAC.to_le_bytes());
            sign.extend_from_slice(&negotiate_context::SIGNING_HMAC_SHA256.to_le_bytes());
            encode_context(&mut contexts, negotiate_context::SIGNING, &sign);
            put_u32(&mut body, 28, ctx_offset);
            put_u16(&mut body, 32, 3);
            body.extend_from_slice(&contexts);
        }
        body
    }

    pub fn decode(body: &[u8]) -> SmbResult<NegotiateRequest> {
        if rd_u16(body, 0)? != 36 {
            return Err(SmbError::Malformed("negotiate request structure size"));
        }
        let count = rd_u16(body, 2)? as usize;
        let mut dialects = Vec::new();
        for i in 0..count {
            dialects.push(rd_u16(body, 36 + i * 2)?);
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(slice(body, 12, 16)?);
        // NegotiateContextOffset/Count are only meaningful when
        // 3.1.1 is among the offered dialects (otherwise those bytes
        // are ClientStartTime).
        let contexts = if dialects.contains(&dialect::SMB_3_1_1) {
            parse_contexts(body, rd_u32(body, 28)? as usize, rd_u16(body, 32)? as usize)?
        } else {
            Vec::new()
        };
        let salt = contexts
            .iter()
            .find(|(ty, _)| *ty == negotiate_context::PREAUTH_INTEGRITY)
            .and_then(|(_, data)| {
                // HashAlgorithmCount, SaltLength, HashAlgorithms[], Salt
                let hash_count = rd_u16(data, 0).ok()? as usize;
                let salt_len = rd_u16(data, 2).ok()? as usize;
                let at = 4 + hash_count * 2;
                data.get(at..at + salt_len).map(|s| s.to_vec())
            })
            .unwrap_or_default();
        Ok(NegotiateRequest {
            dialects,
            security_mode: rd_u16(body, 4)?,
            capabilities: rd_u32(body, 8)?,
            client_guid: guid,
            salt,
            contexts,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NegotiateResponse {
    pub security_mode: u16,
    pub dialect: u16,
    pub server_guid: [u8; 16],
    pub capabilities: u32,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    pub system_time: u64,
    pub server_start_time: u64,
    /// SPNEGO security buffer (usually a NegTokenInit listing mechs).
    pub security_buffer: Vec<u8>,
    pub contexts: Vec<(u16, Vec<u8>)>,
}
impl NegotiateResponse {
    pub fn signing_required(&self) -> bool {
        self.security_mode & security_mode::SIGNING_REQUIRED != 0
    }
    /// Signing is usable: enabled or required (required implies
    /// enabled even when only the REQUIRED bit is set).
    pub fn signing_enabled(&self) -> bool {
        self.security_mode & (security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED) != 0
    }
    pub fn context(&self, ty: u16) -> Option<&[u8]> {
        self.contexts
            .iter()
            .find(|(t, _)| *t == ty)
            .map(|(_, data)| data.as_slice())
    }
    /// First ID in a count-prefixed ID list context (encryption /
    /// signing capabilities responses carry exactly one).
    fn context_first_id(&self, ty: u16) -> Option<u16> {
        let data = self.context(ty)?;
        if rd_u16(data, 0).ok()? == 0 {
            return None;
        }
        rd_u16(data, 2).ok()
    }
    /// Cipher selected by the server (3.1.1 encryption context).
    pub fn selected_cipher_id(&self) -> Option<u16> {
        self.context_first_id(negotiate_context::ENCRYPTION)
    }
    /// Signing algorithm selected by the server (3.1.1 signing
    /// context; absent on older servers, meaning AES-CMAC).
    pub fn selected_signing_algorithm_id(&self) -> Option<u16> {
        self.context_first_id(negotiate_context::SIGNING)
    }
    /// Preauth-integrity hash algorithm selected by the server
    /// (3.1.1; must be SHA-512).
    pub fn preauth_hash_id(&self) -> Option<u16> {
        let data = self.context(negotiate_context::PREAUTH_INTEGRITY)?;
        if rd_u16(data, 0).ok()? == 0 {
            return None;
        }
        rd_u16(data, 4).ok()
    }
    pub fn decode(body: &[u8]) -> SmbResult<NegotiateResponse> {
        if rd_u16(body, 0)? != 65 {
            return Err(SmbError::Malformed("negotiate response structure size"));
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(slice(body, 8, 16)?);
        let sec_off = rd_u16(body, 56)? as usize;
        let sec_len = rd_u16(body, 58)? as usize;
        let security_buffer = if sec_len > 0 && sec_off >= HEADER_LEN {
            slice(body, sec_off - HEADER_LEN, sec_len)?.to_vec()
        } else {
            Vec::new()
        };
        let ctx_count = rd_u16(body, 6)? as usize;
        let ctx_off = rd_u32(body, 60)? as usize;
        let contexts = parse_contexts(body, ctx_off, ctx_count)?;
        Ok(NegotiateResponse {
            security_mode: rd_u16(body, 2)?,
            dialect: rd_u16(body, 4)?,
            server_guid: guid,
            capabilities: rd_u32(body, 24)?,
            max_transact_size: rd_u32(body, 28)?,
            max_read_size: rd_u32(body, 32)?,
            max_write_size: rd_u32(body, 36)?,
            system_time: rd_u64(body, 40)?,
            server_start_time: rd_u64(body, 48)?,
            security_buffer,
            contexts,
        })
    }
    /// Encode (used by mock servers in tests).
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 64];
        put_u16(&mut body, 0, 65);
        put_u16(&mut body, 2, self.security_mode);
        put_u16(&mut body, 4, self.dialect);
        put_u16(&mut body, 6, self.contexts.len() as u16);
        body[8..24].copy_from_slice(&self.server_guid);
        put_u32(&mut body, 24, self.capabilities);
        put_u32(&mut body, 28, self.max_transact_size);
        put_u32(&mut body, 32, self.max_read_size);
        put_u32(&mut body, 36, self.max_write_size);
        put_u64(&mut body, 40, self.system_time);
        put_u64(&mut body, 48, self.server_start_time);
        put_u16(&mut body, 56, (HEADER_LEN + 64) as u16);
        put_u16(&mut body, 58, self.security_buffer.len() as u16);
        body.extend_from_slice(&self.security_buffer);
        if !self.contexts.is_empty() {
            while (HEADER_LEN + body.len()) % 8 != 0 {
                body.push(0);
            }
            let ctx_at = (HEADER_LEN + body.len()) as u32;
            put_u32(&mut body, 60, ctx_at);
            for (ty, data) in &self.contexts {
                encode_context(&mut body, *ty, data);
            }
        }
        body
    }
}

// ---------------------------------------------------------------- session / tree

pub fn encode_session_setup_request(security_buffer: &[u8], security_mode_byte: u8) -> Vec<u8> {
    let mut body = vec![0u8; 24];
    put_u16(&mut body, 0, 25);
    body[2] = 0; // flags
    body[3] = security_mode_byte;
    put_u32(&mut body, 4, 0); // capabilities (DFS etc.)
    put_u16(&mut body, 12, (HEADER_LEN + 24) as u16);
    put_u16(&mut body, 14, security_buffer.len() as u16);
    body.extend_from_slice(security_buffer);
    body
}

#[derive(Debug, Clone)]
pub struct SessionSetupResponse {
    pub session_flags: u16,
    pub security_buffer: Vec<u8>,
}
pub mod session_flags {
    pub const IS_GUEST: u16 = 0x0001;
    pub const IS_NULL: u16 = 0x0002;
    pub const ENCRYPT_DATA: u16 = 0x0004;
}
impl SessionSetupResponse {
    pub fn decode(body: &[u8]) -> SmbResult<SessionSetupResponse> {
        if rd_u16(body, 0)? != 9 {
            return Err(SmbError::Malformed("session setup response structure size"));
        }
        let off = rd_u16(body, 4)? as usize;
        let len = rd_u16(body, 6)? as usize;
        let buf = if len > 0 && off >= HEADER_LEN {
            slice(body, off - HEADER_LEN, len)?.to_vec()
        } else {
            Vec::new()
        };
        Ok(SessionSetupResponse {
            session_flags: rd_u16(body, 2)?,
            security_buffer: buf,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 8];
        put_u16(&mut body, 0, 9);
        put_u16(&mut body, 2, self.session_flags);
        put_u16(&mut body, 4, (HEADER_LEN + 8) as u16);
        put_u16(&mut body, 6, self.security_buffer.len() as u16);
        body.extend_from_slice(&self.security_buffer);
        body
    }
}

/// `share_path` like `\\server\share`.
pub fn encode_tree_connect_request(share_path: &str) -> Vec<u8> {
    let path = utf16le(share_path);
    let mut body = vec![0u8; 8];
    put_u16(&mut body, 0, 9);
    put_u16(&mut body, 4, (HEADER_LEN + 8) as u16);
    put_u16(&mut body, 6, path.len() as u16);
    body.extend_from_slice(&path);
    body
}

#[derive(Debug, Clone)]
pub struct TreeConnectResponse {
    pub share_type: u8,
    pub share_flags: u32,
    pub capabilities: u32,
    pub maximal_access: u32,
}
pub mod share_type {
    pub const DISK: u8 = 0x01;
    pub const PIPE: u8 = 0x02;
    pub const PRINT: u8 = 0x03;
}

/// SMB2 TREE_CONNECT response ShareFlags bits we act on.
pub mod share_flags {
    pub const DFS: u32 = 0x0000_0001;
    pub const DFS_ROOT: u32 = 0x0000_0002;
    pub const ACCESS_BASED_DIRECTORY_ENUM: u32 = 0x0000_0800;
    /// Server requires encryption for this share (SMB 3.x only);
    /// messages after TREE_CONNECT on this tree must be encrypted.
    pub const ENCRYPT_DATA: u32 = 0x0000_8000;
}
impl TreeConnectResponse {
    pub fn decode(body: &[u8]) -> SmbResult<TreeConnectResponse> {
        if rd_u16(body, 0)? != 16 {
            return Err(SmbError::Malformed("tree connect response structure size"));
        }
        Ok(TreeConnectResponse {
            share_type: body[2],
            share_flags: rd_u32(body, 4)?,
            capabilities: rd_u32(body, 8)?,
            maximal_access: rd_u32(body, 12)?,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 16];
        put_u16(&mut body, 0, 16);
        body[2] = self.share_type;
        put_u32(&mut body, 4, self.share_flags);
        put_u32(&mut body, 8, self.capabilities);
        put_u32(&mut body, 12, self.maximal_access);
        body
    }
}

// ---------------------------------------------------------------- file ops

pub type FileId = [u8; 16];

pub mod access {
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub const FILE_READ_EA: u32 = 0x0000_0008;
    pub const FILE_WRITE_EA: u32 = 0x0000_0010;
    pub const FILE_EXECUTE: u32 = 0x0000_0020;
    pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    pub const DELETE: u32 = 0x0001_0000;
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
}

pub mod disposition {
    pub const SUPERSEDE: u32 = 0;
    pub const OPEN: u32 = 1;
    pub const CREATE: u32 = 2;
    pub const OPEN_IF: u32 = 3;
    pub const OVERWRITE: u32 = 4;
    pub const OVERWRITE_IF: u32 = 5;
}

pub mod create_options {
    pub const DIRECTORY_FILE: u32 = 0x0000_0001;
    pub const NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub const DELETE_ON_CLOSE: u32 = 0x0000_1000;
    pub const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
}

pub mod file_attributes {
    pub const READONLY: u32 = 0x0000_0001;
    pub const HIDDEN: u32 = 0x0000_0002;
    pub const SYSTEM: u32 = 0x0000_0004;
    pub const DIRECTORY: u32 = 0x0000_0010;
    pub const ARCHIVE: u32 = 0x0000_0020;
    pub const NORMAL: u32 = 0x0000_0080;
    pub const TEMPORARY: u32 = 0x0000_0100;
    pub const REPARSE_POINT: u32 = 0x0000_0400;
}

#[derive(Debug, Clone)]
pub struct CreateRequest {
    pub desired_access: u32,
    pub file_attributes: u32,
    pub share_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
    /// Path relative to the share root, backslash-separated; empty = root.
    pub name: String,
}
impl CreateRequest {
    pub fn open_read(name: &str) -> Self {
        CreateRequest {
            desired_access: access::FILE_READ_DATA
                | access::FILE_READ_ATTRIBUTES
                | access::SYNCHRONIZE,
            file_attributes: 0,
            share_access: 0x7, // read+write+delete sharing
            create_disposition: disposition::OPEN,
            create_options: 0,
            name: name.to_string(),
        }
    }
    pub fn open_dir(name: &str) -> Self {
        let mut r = Self::open_read(name);
        r.desired_access =
            access::FILE_READ_DATA | access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE;
        r.create_options = create_options::DIRECTORY_FILE;
        r
    }
    pub fn create_write(name: &str) -> Self {
        CreateRequest {
            desired_access: access::FILE_WRITE_DATA
                | access::FILE_READ_ATTRIBUTES
                | access::SYNCHRONIZE,
            file_attributes: file_attributes::NORMAL,
            share_access: 0x7,
            create_disposition: disposition::OVERWRITE_IF,
            create_options: create_options::NON_DIRECTORY_FILE,
            name: name.to_string(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let name = utf16le(&self.name);
        let mut body = vec![0u8; 56];
        put_u16(&mut body, 0, 57);
        // impersonation level: Impersonation = 2
        put_u32(&mut body, 4, 2);
        put_u32(&mut body, 24, self.desired_access);
        put_u32(&mut body, 28, self.file_attributes);
        put_u32(&mut body, 32, self.share_access);
        put_u32(&mut body, 36, self.create_disposition);
        put_u32(&mut body, 40, self.create_options);
        put_u16(&mut body, 44, (HEADER_LEN + 56) as u16);
        put_u16(&mut body, 46, name.len() as u16);
        body.extend_from_slice(&name);
        body
    }
}

#[derive(Debug, Clone)]
pub struct CreateResponse {
    pub oplock_level: u8,
    pub create_action: u32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: u32,
    pub file_id: FileId,
}
impl CreateResponse {
    pub fn is_dir(&self) -> bool {
        self.file_attributes & file_attributes::DIRECTORY != 0
    }
    pub fn decode(body: &[u8]) -> SmbResult<CreateResponse> {
        if rd_u16(body, 0)? != 89 {
            return Err(SmbError::Malformed("create response structure size"));
        }
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(slice(body, 64, 16)?);
        Ok(CreateResponse {
            oplock_level: body[2],
            create_action: rd_u32(body, 4)?,
            creation_time: rd_u64(body, 8)?,
            last_access_time: rd_u64(body, 16)?,
            last_write_time: rd_u64(body, 24)?,
            change_time: rd_u64(body, 32)?,
            allocation_size: rd_u64(body, 40)?,
            end_of_file: rd_u64(body, 48)?,
            file_attributes: rd_u32(body, 56)?,
            file_id,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 88];
        put_u16(&mut body, 0, 89);
        body[2] = self.oplock_level;
        put_u32(&mut body, 4, self.create_action);
        put_u64(&mut body, 8, self.creation_time);
        put_u64(&mut body, 16, self.last_access_time);
        put_u64(&mut body, 24, self.last_write_time);
        put_u64(&mut body, 32, self.change_time);
        put_u64(&mut body, 40, self.allocation_size);
        put_u64(&mut body, 48, self.end_of_file);
        put_u32(&mut body, 56, self.file_attributes);
        body[64..80].copy_from_slice(&self.file_id);
        body
    }
}

pub fn encode_close_request(file_id: &FileId, query_attributes: bool) -> Vec<u8> {
    let mut body = vec![0u8; 24];
    put_u16(&mut body, 0, 24);
    put_u16(&mut body, 2, if query_attributes { 1 } else { 0 });
    body[8..24].copy_from_slice(file_id);
    body
}

#[derive(Debug, Clone)]
pub struct CloseResponse {
    pub flags: u16,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: u32,
}
impl CloseResponse {
    pub fn decode(body: &[u8]) -> SmbResult<CloseResponse> {
        if rd_u16(body, 0)? != 60 {
            return Err(SmbError::Malformed("close response structure size"));
        }
        Ok(CloseResponse {
            flags: rd_u16(body, 2)?,
            creation_time: rd_u64(body, 8)?,
            last_access_time: rd_u64(body, 16)?,
            last_write_time: rd_u64(body, 24)?,
            change_time: rd_u64(body, 32)?,
            allocation_size: rd_u64(body, 40)?,
            end_of_file: rd_u64(body, 48)?,
            file_attributes: rd_u32(body, 56)?,
        })
    }
}

pub fn encode_read_request(file_id: &FileId, offset: u64, length: u32) -> Vec<u8> {
    let mut body = vec![0u8; 48];
    put_u16(&mut body, 0, 49);
    put_u32(&mut body, 4, length);
    put_u64(&mut body, 8, offset);
    body[16..32].copy_from_slice(file_id);
    put_u32(&mut body, 32, 0); // minimum count
    body
}

#[derive(Debug, Clone)]
pub struct ReadResponse {
    pub data: Vec<u8>,
    pub data_remaining: u32,
}
impl ReadResponse {
    pub fn decode(body: &[u8]) -> SmbResult<ReadResponse> {
        if rd_u16(body, 0)? != 17 {
            return Err(SmbError::Malformed("read response structure size"));
        }
        let data_offset = body[2] as usize;
        let data_len = rd_u32(body, 4)? as usize;
        let data = if data_len > 0 {
            if data_offset < HEADER_LEN {
                return Err(SmbError::Malformed("read data offset"));
            }
            slice(body, data_offset - HEADER_LEN, data_len)?.to_vec()
        } else {
            Vec::new()
        };
        Ok(ReadResponse {
            data,
            data_remaining: rd_u32(body, 8)?,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 16];
        put_u16(&mut body, 0, 17);
        body[2] = (HEADER_LEN + 16) as u8;
        put_u32(&mut body, 4, self.data.len() as u32);
        put_u32(&mut body, 8, self.data_remaining);
        body.extend_from_slice(&self.data);
        body
    }
}

pub fn encode_write_request(file_id: &FileId, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 48];
    put_u16(&mut body, 0, 49);
    put_u16(&mut body, 2, (HEADER_LEN + 48) as u16);
    put_u32(&mut body, 4, data.len() as u32);
    put_u64(&mut body, 8, offset);
    body[16..32].copy_from_slice(file_id);
    body.extend_from_slice(data);
    body
}

#[derive(Debug, Clone)]
pub struct WriteResponse {
    pub count: u32,
    pub remaining: u32,
}
impl WriteResponse {
    pub fn decode(body: &[u8]) -> SmbResult<WriteResponse> {
        if rd_u16(body, 0)? != 17 {
            return Err(SmbError::Malformed("write response structure size"));
        }
        Ok(WriteResponse {
            count: rd_u32(body, 4)?,
            remaining: rd_u32(body, 8)?,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![0u8; 16];
        put_u16(&mut body, 0, 17);
        put_u32(&mut body, 4, self.count);
        put_u32(&mut body, 8, self.remaining);
        body
    }
}

// ---------------------------------------------------------------- query directory

pub mod info_class {
    pub const FILE_DIRECTORY_INFORMATION: u8 = 1;
    pub const FILE_FULL_DIRECTORY_INFORMATION: u8 = 2;
    pub const FILE_BOTH_DIRECTORY_INFORMATION: u8 = 3;
    pub const FILE_NAMES_INFORMATION: u8 = 12;
    pub const FILE_ID_BOTH_DIRECTORY_INFORMATION: u8 = 37;
    pub const FILE_ID_FULL_DIRECTORY_INFORMATION: u8 = 38;
}

pub mod query_flags {
    pub const RESTART_SCANS: u8 = 0x01;
    pub const RETURN_SINGLE_ENTRY: u8 = 0x02;
    pub const INDEX_SPECIFIED: u8 = 0x04;
    pub const REOPEN: u8 = 0x10;
}

pub fn encode_query_directory_request(
    file_id: &FileId,
    class: u8,
    flags: u8,
    pattern: &str,
    output_len: u32,
) -> Vec<u8> {
    let name = utf16le(pattern);
    let mut body = vec![0u8; 32];
    put_u16(&mut body, 0, 33);
    body[2] = class;
    body[3] = flags;
    body[8..24].copy_from_slice(file_id);
    put_u16(&mut body, 24, (HEADER_LEN + 32) as u16);
    put_u16(&mut body, 26, name.len() as u16);
    put_u32(&mut body, 28, output_len);
    body.extend_from_slice(&name);
    body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub allocation_size: u64,
    pub file_attributes: u32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub file_index: u32,
    pub file_id: Option<u64>,
}
impl DirEntry {
    pub fn modified_unix(&self) -> i64 {
        filetime_to_unix(self.last_write_time)
    }
}

/// Decode a QUERY_DIRECTORY response body for a supported info class.
/// STATUS_NO_MORE_FILES handling is the caller's job (empty vec here
/// only when the buffer is genuinely empty).
pub fn decode_query_directory_response(body: &[u8], class: u8) -> SmbResult<Vec<DirEntry>> {
    if rd_u16(body, 0)? != 9 {
        return Err(SmbError::Malformed(
            "query directory response structure size",
        ));
    }
    let out_off = rd_u16(body, 2)? as usize;
    let out_len = rd_u32(body, 4)? as usize;
    if out_len == 0 {
        return Ok(Vec::new());
    }
    if out_off < HEADER_LEN {
        return Err(SmbError::Malformed("query directory output offset"));
    }
    let buf = slice(body, out_off - HEADER_LEN, out_len)?;
    decode_dir_entries(buf, class)
}

pub fn decode_dir_entries(buf: &[u8], class: u8) -> SmbResult<Vec<DirEntry>> {
    // (name_len_offset, name_offset, has_times_and_sizes, file_id_offset)
    let layout = match class {
        info_class::FILE_DIRECTORY_INFORMATION => (60usize, 64usize, true, None),
        info_class::FILE_FULL_DIRECTORY_INFORMATION => (60, 68, true, None),
        info_class::FILE_BOTH_DIRECTORY_INFORMATION => (60, 94, true, None),
        info_class::FILE_ID_BOTH_DIRECTORY_INFORMATION => (60, 104, true, Some(96usize)),
        info_class::FILE_ID_FULL_DIRECTORY_INFORMATION => (60, 80, true, Some(72usize)),
        info_class::FILE_NAMES_INFORMATION => (8, 12, false, None),
        _ => return Err(SmbError::Unsupported("directory info class")),
    };
    let (name_len_off, name_off, full, id_off) = layout;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = &buf[pos..];
        if rest.len() < name_off {
            return Err(SmbError::Malformed("short directory entry"));
        }
        let next = rd_u32(rest, 0)? as usize;
        let name_len = rd_u32(rest, name_len_off)? as usize;
        let name_bytes = slice(rest, name_off, name_len)?;
        let (attrs, size, alloc, times) = if full {
            (
                rd_u32(rest, 56)?,
                rd_u64(rest, 40)?,
                rd_u64(rest, 48)?,
                (
                    rd_u64(rest, 8)?,
                    rd_u64(rest, 16)?,
                    rd_u64(rest, 24)?,
                    rd_u64(rest, 32)?,
                ),
            )
        } else {
            (0, 0, 0, (0, 0, 0, 0))
        };
        entries.push(DirEntry {
            name: from_utf16le(name_bytes),
            is_dir: attrs & file_attributes::DIRECTORY != 0,
            size,
            allocation_size: alloc,
            file_attributes: attrs,
            creation_time: times.0,
            last_access_time: times.1,
            last_write_time: times.2,
            change_time: times.3,
            file_index: rd_u32(rest, 4)?,
            file_id: match id_off {
                Some(o) => Some(rd_u64(rest, o)?),
                None => None,
            },
        });
        if next == 0 {
            break;
        }
        pos += next;
        if pos >= buf.len() {
            return Err(SmbError::Malformed("directory entry offset past buffer"));
        }
    }
    Ok(entries)
}

/// Encode FileIdBothDirectoryInformation entries (mock servers / tests).
pub fn encode_dir_entries_id_both(entries: &[DirEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let name = utf16le(&e.name);
        let entry_len = 104 + name.len();
        let padded = entry_len.div_ceil(8) * 8;
        let start = out.len();
        out.resize(start + padded, 0);
        let b = &mut out[start..];
        let next = if i + 1 == entries.len() {
            0
        } else {
            padded as u32
        };
        put_u32(b, 0, next);
        put_u32(b, 4, e.file_index);
        put_u64(b, 8, e.creation_time);
        put_u64(b, 16, e.last_access_time);
        put_u64(b, 24, e.last_write_time);
        put_u64(b, 32, e.change_time);
        put_u64(b, 40, e.size);
        put_u64(b, 48, e.allocation_size);
        put_u32(b, 56, e.file_attributes);
        put_u32(b, 60, name.len() as u32);
        put_u64(b, 96, e.file_id.unwrap_or(0));
        b[104..104 + name.len()].copy_from_slice(&name);
    }
    out
}

pub fn encode_query_directory_response(entries_buf: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    put_u16(&mut body, 0, 9);
    put_u16(&mut body, 2, (HEADER_LEN + 8) as u16);
    put_u32(&mut body, 4, entries_buf.len() as u32);
    body.extend_from_slice(entries_buf);
    body
}

// ---------------------------------------------------------------- query/set info, flush, echo

pub mod info_type {
    pub const FILE: u8 = 0x01;
    pub const FILESYSTEM: u8 = 0x02;
    pub const SECURITY: u8 = 0x03;
    pub const QUOTA: u8 = 0x04;
}

/// MS-FSCC file information classes used by QUERY_INFO/SET_INFO.
pub mod file_info_class {
    pub const BASIC: u8 = 4;
    pub const STANDARD: u8 = 5;
    pub const RENAME: u8 = 10;
    pub const DISPOSITION: u8 = 13;
    pub const END_OF_FILE: u8 = 20;
}

/// SMB2 QUERY_INFO request (MS-SMB2 §2.2.37).
pub fn encode_query_info_request(
    file_id: &FileId,
    info_type: u8,
    file_info_class: u8,
    output_len: u32,
) -> Vec<u8> {
    let mut body = vec![0u8; 40];
    put_u16(&mut body, 0, 41);
    body[2] = info_type;
    body[3] = file_info_class;
    put_u32(&mut body, 4, output_len);
    put_u16(&mut body, 8, (HEADER_LEN + 40) as u16); // input buffer offset
                                                     // reserved(2), input length(4)=0, additional info(4)=0, flags(4)=0
    body[24..40].copy_from_slice(file_id);
    body
}

/// SMB2 QUERY_INFO response (§2.2.38) -> output buffer bytes.
pub fn decode_query_info_response(body: &[u8]) -> SmbResult<Vec<u8>> {
    if rd_u16(body, 0)? != 9 {
        return Err(SmbError::Malformed("query info response structure size"));
    }
    let off = rd_u16(body, 2)? as usize;
    let len = rd_u32(body, 4)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if off < HEADER_LEN {
        return Err(SmbError::Malformed("query info output offset"));
    }
    Ok(slice(body, off - HEADER_LEN, len)?.to_vec())
}

pub fn encode_query_info_response(output: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    put_u16(&mut body, 0, 9);
    put_u16(&mut body, 2, (HEADER_LEN + 8) as u16);
    put_u32(&mut body, 4, output.len() as u32);
    body.extend_from_slice(output);
    body
}

/// SMB2 SET_INFO request (MS-SMB2 §2.2.39).
pub fn encode_set_info_request(
    file_id: &FileId,
    info_type: u8,
    file_info_class: u8,
    buffer: &[u8],
) -> Vec<u8> {
    let mut body = vec![0u8; 32];
    put_u16(&mut body, 0, 33);
    body[2] = info_type;
    body[3] = file_info_class;
    put_u32(&mut body, 4, buffer.len() as u32);
    put_u16(&mut body, 8, (HEADER_LEN + 32) as u16);
    // reserved(2), additional info(4)=0
    body[16..32].copy_from_slice(file_id);
    body.extend_from_slice(buffer);
    body
}

/// FileRenameInformation (MS-FSCC §2.4.34): replace flag, root
/// directory handle (0 = relative to share root), new name.
pub fn encode_rename_info(new_name: &str, replace_if_exists: bool) -> Vec<u8> {
    let name = utf16le(new_name);
    let mut buf = vec![0u8; 20];
    buf[0] = u8::from(replace_if_exists);
    put_u32(&mut buf, 16, name.len() as u32);
    buf.extend_from_slice(&name);
    buf
}

pub fn decode_rename_info(buf: &[u8]) -> SmbResult<(bool, String)> {
    if buf.len() < 20 {
        return Err(SmbError::Malformed("rename info too short"));
    }
    let name_len = rd_u32(buf, 16)? as usize;
    Ok((buf[0] != 0, from_utf16le(slice(buf, 20, name_len)?)))
}

/// FileDispositionInformation: delete-on-close flag.
pub fn encode_disposition_info(delete_pending: bool) -> Vec<u8> {
    vec![u8::from(delete_pending)]
}

/// FileEndOfFileInformation: new EOF (truncate/extend).
pub fn encode_end_of_file_info(len: u64) -> Vec<u8> {
    len.to_le_bytes().to_vec()
}

/// FileBasicInformation (times + attributes, 40 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileBasicInfo {
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub file_attributes: u32,
}

impl FileBasicInfo {
    pub fn decode(buf: &[u8]) -> SmbResult<FileBasicInfo> {
        if buf.len() < 40 {
            return Err(SmbError::Malformed("basic info too short"));
        }
        Ok(FileBasicInfo {
            creation_time: rd_u64(buf, 0)?,
            last_access_time: rd_u64(buf, 8)?,
            last_write_time: rd_u64(buf, 16)?,
            change_time: rd_u64(buf, 24)?,
            file_attributes: rd_u32(buf, 32)?,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 40];
        put_u64(&mut buf, 0, self.creation_time);
        put_u64(&mut buf, 8, self.last_access_time);
        put_u64(&mut buf, 16, self.last_write_time);
        put_u64(&mut buf, 24, self.change_time);
        put_u32(&mut buf, 32, self.file_attributes);
        buf
    }
    pub fn is_dir(&self) -> bool {
        self.file_attributes & file_attributes::DIRECTORY != 0
    }
    pub fn modified_unix(&self) -> i64 {
        filetime_to_unix(self.last_write_time)
    }
}

/// FileStandardInformation (sizes + link/delete/dir flags, 24 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStandardInfo {
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub number_of_links: u32,
    pub delete_pending: bool,
    pub is_dir: bool,
}

impl FileStandardInfo {
    pub fn decode(buf: &[u8]) -> SmbResult<FileStandardInfo> {
        if buf.len() < 24 {
            return Err(SmbError::Malformed("standard info too short"));
        }
        Ok(FileStandardInfo {
            allocation_size: rd_u64(buf, 0)?,
            end_of_file: rd_u64(buf, 8)?,
            number_of_links: rd_u32(buf, 16)?,
            delete_pending: buf[20] != 0,
            is_dir: buf[21] != 0,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 24];
        put_u64(&mut buf, 0, self.allocation_size);
        put_u64(&mut buf, 8, self.end_of_file);
        put_u32(&mut buf, 16, self.number_of_links);
        buf[20] = u8::from(self.delete_pending);
        buf[21] = u8::from(self.is_dir);
        buf
    }
}

/// Combined stat result from QUERY_INFO basic + standard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStat {
    pub basic: FileBasicInfo,
    pub standard: FileStandardInfo,
}

impl FileStat {
    pub fn is_dir(&self) -> bool {
        self.standard.is_dir || self.basic.is_dir()
    }
    pub fn size(&self) -> u64 {
        self.standard.end_of_file
    }
}

/// SMB2 FLUSH request (§2.2.17) / ECHO request (§2.2.28).
pub fn encode_flush_request(file_id: &FileId) -> Vec<u8> {
    let mut body = vec![0u8; 24];
    put_u16(&mut body, 0, 24);
    body[8..24].copy_from_slice(file_id);
    body
}

pub fn encode_echo_request() -> Vec<u8> {
    let mut body = vec![0u8; 4];
    put_u16(&mut body, 0, 4);
    body
}

// ---------------------------------------------------------------- MD4 / MD5 / RC4

fn md_pad(data: &[u8]) -> Vec<u8> {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    msg
}

/// MD4 (RFC 1320). Needed for the NT password hash; not for new designs.
pub fn md4(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let msg = md_pad(data);
    let (mut a, mut b, mut c, mut d) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        // Round 1
        let s1 = [3u32, 7, 11, 19];
        for i in 0..16 {
            let k = i;
            let s = s1[i % 4];
            match i % 4 {
                0 => a = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s),
                1 => d = d.wrapping_add(f(a, b, c)).wrapping_add(x[k]).rotate_left(s),
                2 => c = c.wrapping_add(f(d, a, b)).wrapping_add(x[k]).rotate_left(s),
                _ => b = b.wrapping_add(f(c, d, a)).wrapping_add(x[k]).rotate_left(s),
            }
        }
        // Round 2
        let s2 = [3u32, 5, 9, 13];
        for i in 0..16 {
            let k = (i % 4) * 4 + i / 4;
            let s = s2[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(g(b, c, d))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                1 => {
                    d = d
                        .wrapping_add(g(a, b, c))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                2 => {
                    c = c
                        .wrapping_add(g(d, a, b))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
                _ => {
                    b = b
                        .wrapping_add(g(c, d, a))
                        .wrapping_add(x[k])
                        .wrapping_add(0x5a827999)
                        .rotate_left(s)
                }
            }
        }
        // Round 3
        let s3 = [3u32, 9, 11, 15];
        let order = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (i, &k) in order.iter().enumerate() {
            let s = s3[i % 4];
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(h(b, c, d))
                        .wrapping_add(x[k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                1 => {
                    d = d
                        .wrapping_add(h(a, b, c))
                        .wrapping_add(x[k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                2 => {
                    c = c
                        .wrapping_add(h(d, a, b))
                        .wrapping_add(x[k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
                _ => {
                    b = b
                        .wrapping_add(h(c, d, a))
                        .wrapping_add(x[k])
                        .wrapping_add(0x6ed9eba1)
                        .rotate_left(s)
                }
            }
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

/// Streaming MD5 (RFC 1321). Legacy-format compatibility only
/// (NTLMv2 HMAC-MD5, MD5SUMS manifests); never for new security
/// decisions -- MD5 collisions are practical.
#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    pub fn new() -> Self {
        Md5 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                md5_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            md5_compress(&mut self.state, block.try_into().expect("64-byte block"));
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total.wrapping_mul(8);
        // Padding is fed through update-shaped bookkeeping by
        // hand so `total` (already captured) is not disturbed.
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        pad[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_le_bytes());
        let mut tail = &pad[..pad_len + 8];
        while !tail.is_empty() {
            let take = (64 - self.buf_len).min(tail.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&tail[..take]);
            self.buf_len += take;
            tail = &tail[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                md5_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

fn md5_compress(state: &mut [u32; 4], chunk: &[u8; 64]) {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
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
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g])
                .rotate_left(S[i]),
        );
        a = tmp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// One-shot MD5 (RFC 1321). Needed for HMAC-MD5 in NTLMv2.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..16].copy_from_slice(&md5(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = md5(&inner);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

/// RC4 stream cipher (for EncryptedRandomSessionKey only).
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = core::array::from_fn(|i| i as u8);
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

// ---------------------------------------------------------------- NTLMSSP

pub mod ntlm_flags {
    pub const UNICODE: u32 = 0x0000_0001;
    pub const OEM: u32 = 0x0000_0002;
    pub const REQUEST_TARGET: u32 = 0x0000_0004;
    pub const SIGN: u32 = 0x0000_0010;
    pub const SEAL: u32 = 0x0000_0020;
    pub const LM_KEY: u32 = 0x0000_0080;
    pub const NTLM: u32 = 0x0000_0200;
    pub const ANONYMOUS: u32 = 0x0000_0800;
    pub const OEM_DOMAIN_SUPPLIED: u32 = 0x0000_1000;
    pub const OEM_WORKSTATION_SUPPLIED: u32 = 0x0000_2000;
    pub const ALWAYS_SIGN: u32 = 0x0000_8000;
    pub const TARGET_TYPE_DOMAIN: u32 = 0x0001_0000;
    pub const TARGET_TYPE_SERVER: u32 = 0x0002_0000;
    pub const EXTENDED_SESSION_SECURITY: u32 = 0x0008_0000;
    pub const IDENTIFY: u32 = 0x0010_0000;
    pub const TARGET_INFO: u32 = 0x0080_0000;
    pub const VERSION: u32 = 0x0200_0000;
    pub const B128: u32 = 0x2000_0000;
    pub const KEY_EXCH: u32 = 0x4000_0000;
    pub const B56: u32 = 0x8000_0000;
    /// What we offer in NEGOTIATE_MESSAGE.
    pub const CLIENT_OFFER: u32 = UNICODE
        | REQUEST_TARGET
        | SIGN
        | SEAL
        | NTLM
        | ALWAYS_SIGN
        | EXTENDED_SESSION_SECURITY
        | TARGET_INFO
        | VERSION
        | B128
        | KEY_EXCH
        | B56;
}

pub const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";

fn sec_buffer(payload: &mut Vec<u8>, header_len: usize, data: &[u8]) -> [u8; 8] {
    let offset = (header_len + payload.len()) as u32;
    payload.extend_from_slice(data);
    let mut fields = [0u8; 8];
    put_u16(&mut fields, 0, data.len() as u16);
    put_u16(&mut fields, 2, data.len() as u16);
    put_u32(&mut fields, 4, offset);
    fields
}
fn read_sec_buffer(msg: &[u8], off: usize) -> SmbResult<Vec<u8>> {
    let len = rd_u16(msg, off)? as usize;
    let offset = rd_u32(msg, off + 4)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    Ok(slice(msg, offset, len)?.to_vec())
}

const NTLM_VERSION: [u8; 8] = [10, 0, 0, 0x63, 0, 0, 0, 0x0f]; // 10.0.17763, NTLMSSP revision 15

/// NTLMSSP NEGOTIATE_MESSAGE (type 1).
pub fn ntlm_negotiate_message(domain: &str, workstation: &str) -> Vec<u8> {
    let header_len = 40;
    let mut payload = Vec::new();
    let domain_b = utf16le(domain);
    let ws_b = utf16le(workstation);
    let domain_fields = sec_buffer(&mut payload, header_len, &domain_b);
    let ws_fields = sec_buffer(&mut payload, header_len, &ws_b);
    let mut flags = ntlm_flags::CLIENT_OFFER;
    if !domain.is_empty() {
        flags |= ntlm_flags::OEM_DOMAIN_SUPPLIED;
    }
    if !workstation.is_empty() {
        flags |= ntlm_flags::OEM_WORKSTATION_SUPPLIED;
    }
    let mut msg = vec![0u8; header_len];
    msg[0..8].copy_from_slice(NTLMSSP_SIGNATURE);
    put_u32(&mut msg, 8, 1);
    put_u32(&mut msg, 12, flags);
    msg[16..24].copy_from_slice(&domain_fields);
    msg[24..32].copy_from_slice(&ws_fields);
    msg[32..40].copy_from_slice(&NTLM_VERSION);
    msg.extend_from_slice(&payload);
    msg
}

#[derive(Debug, Clone)]
pub struct AvPair {
    pub id: u16,
    pub value: Vec<u8>,
}
pub mod av_id {
    pub const EOL: u16 = 0;
    pub const NB_COMPUTER_NAME: u16 = 1;
    pub const NB_DOMAIN_NAME: u16 = 2;
    pub const DNS_COMPUTER_NAME: u16 = 3;
    pub const DNS_DOMAIN_NAME: u16 = 4;
    pub const DNS_TREE_NAME: u16 = 5;
    pub const FLAGS: u16 = 6;
    pub const TIMESTAMP: u16 = 7;
    pub const SINGLE_HOST: u16 = 8;
    pub const TARGET_NAME: u16 = 9;
    pub const CHANNEL_BINDINGS: u16 = 10;
}

pub fn parse_av_pairs(b: &[u8]) -> SmbResult<Vec<AvPair>> {
    let mut pairs = Vec::new();
    let mut pos = 0;
    loop {
        if pos + 4 > b.len() {
            return Err(SmbError::Malformed("truncated AV pair"));
        }
        let id = rd_u16(b, pos)?;
        let len = rd_u16(b, pos + 2)? as usize;
        let value = slice(b, pos + 4, len)?.to_vec();
        pos += 4 + len;
        if id == av_id::EOL {
            break;
        }
        pairs.push(AvPair { id, value });
    }
    Ok(pairs)
}
pub fn encode_av_pairs(pairs: &[AvPair]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in pairs {
        out.extend_from_slice(&p.id.to_le_bytes());
        out.extend_from_slice(&(p.value.len() as u16).to_le_bytes());
        out.extend_from_slice(&p.value);
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[derive(Debug, Clone)]
pub struct NtlmChallenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    pub target_name: String,
    pub target_info: Vec<AvPair>,
    /// Raw TargetInfo bytes exactly as received (echoed in the blob).
    pub target_info_raw: Vec<u8>,
}
/// Exact length of an NTLMSSP CHALLENGE_MESSAGE (header + payload
/// buffers), for trimming SPNEGO trailing bytes before MIC
/// computation. `None` if the buffers are out of range.
pub fn ntlm_challenge_len(msg: &[u8]) -> Option<usize> {
    if msg.len() < 48 || &msg[0..8] != NTLMSSP_SIGNATURE || rd_u32(msg, 8).ok()? != 2 {
        return None;
    }
    let mut end = 48usize;
    for field in [12usize, 40] {
        let len = rd_u16(msg, field).ok()? as usize;
        let offset = rd_u32(msg, field + 4).ok()? as usize;
        if len > 0 {
            end = end.max(offset.checked_add(len)?);
        }
    }
    // Version field (8 bytes at 48) when present.
    if rd_u32(msg, 20).ok()? & ntlm_flags::VERSION != 0 {
        end = end.max(56);
    }
    (end <= msg.len()).then_some(end)
}

impl NtlmChallenge {
    pub fn timestamp(&self) -> Option<u64> {
        self.target_info
            .iter()
            .find(|p| p.id == av_id::TIMESTAMP && p.value.len() == 8)
            .map(|p| u64::from_le_bytes(p.value[..8].try_into().unwrap()))
    }
    pub fn parse(msg: &[u8]) -> SmbResult<NtlmChallenge> {
        if msg.len() < 48 || &msg[0..8] != NTLMSSP_SIGNATURE {
            return Err(SmbError::Malformed("not an NTLMSSP message"));
        }
        if rd_u32(msg, 8)? != 2 {
            return Err(SmbError::Malformed("NTLM message type != challenge"));
        }
        let target_name = from_utf16le(&read_sec_buffer(msg, 12)?);
        let flags = rd_u32(msg, 20)?;
        let mut server_challenge = [0u8; 8];
        server_challenge.copy_from_slice(slice(msg, 24, 8)?);
        let target_info_raw = read_sec_buffer(msg, 40)?;
        let target_info = if target_info_raw.is_empty() {
            Vec::new()
        } else {
            parse_av_pairs(&target_info_raw)?
        };
        Ok(NtlmChallenge {
            flags,
            server_challenge,
            target_name,
            target_info,
            target_info_raw,
        })
    }
    /// Encode a challenge (mock servers / tests).
    pub fn encode(&self) -> Vec<u8> {
        let header_len = 56;
        let mut payload = Vec::new();
        let name_fields = sec_buffer(&mut payload, header_len, &utf16le(&self.target_name));
        let info = if self.target_info_raw.is_empty() {
            encode_av_pairs(&self.target_info)
        } else {
            self.target_info_raw.clone()
        };
        let info_fields = sec_buffer(&mut payload, header_len, &info);
        let mut msg = vec![0u8; header_len];
        msg[0..8].copy_from_slice(NTLMSSP_SIGNATURE);
        put_u32(&mut msg, 8, 2);
        msg[12..20].copy_from_slice(&name_fields);
        put_u32(&mut msg, 20, self.flags);
        msg[24..32].copy_from_slice(&self.server_challenge);
        msg[40..48].copy_from_slice(&info_fields);
        msg[48..56].copy_from_slice(&NTLM_VERSION);
        msg.extend_from_slice(&payload);
        msg
    }
}

/// NTOWFv2 = HMAC-MD5(MD4(UTF16LE(password)),
///                    UTF16LE(UPPERCASE(user) + domain))
pub fn ntowfv2(user: &str, domain: &str, password: &str) -> [u8; 16] {
    let nt_hash = md4(&utf16le(password));
    let identity = format!("{}{}", user.to_uppercase(), domain);
    hmac_md5(&nt_hash, &utf16le(&identity))
}

#[derive(Debug, Clone)]
pub struct Ntlmv2Response {
    pub lm_response: Vec<u8>,
    pub nt_response: Vec<u8>,
    pub session_base_key: [u8; 16],
}

/// Compute LMv2 + NTLMv2 responses for a challenge. `timestamp` is a
/// FILETIME; pass the server's MsvAvTimestamp when present.
pub fn ntlmv2_response(
    user: &str,
    domain: &str,
    password: &str,
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    timestamp: u64,
    target_info_raw: &[u8],
) -> Ntlmv2Response {
    let key = ntowfv2(user, domain, password);
    // LMv2
    let mut lm_data = Vec::new();
    lm_data.extend_from_slice(server_challenge);
    lm_data.extend_from_slice(client_challenge);
    let lm_proof = hmac_md5(&key, &lm_data);
    let mut lm_response = lm_proof.to_vec();
    lm_response.extend_from_slice(client_challenge);
    // NTLMv2 blob
    let mut blob = Vec::new();
    blob.push(1); // RespType
    blob.push(1); // HiRespType
    blob.extend_from_slice(&[0u8; 6]);
    blob.extend_from_slice(&timestamp.to_le_bytes());
    blob.extend_from_slice(client_challenge);
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(target_info_raw);
    blob.extend_from_slice(&[0u8; 4]);
    let mut nt_data = Vec::new();
    nt_data.extend_from_slice(server_challenge);
    nt_data.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&key, &nt_data);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&blob);
    let session_base_key = hmac_md5(&key, &nt_proof);
    Ntlmv2Response {
        lm_response,
        nt_response,
        session_base_key,
    }
}

#[derive(Debug, Clone)]
pub struct NtlmCredentials {
    pub user: String,
    pub domain: String,
    pub password: String,
    pub workstation: String,
}

/// Build the AUTHENTICATE_MESSAGE (type 3) for a parsed challenge.
/// Returns (message, exported_session_key).
pub fn ntlm_authenticate_message(
    creds: &NtlmCredentials,
    challenge: &NtlmChallenge,
) -> (Vec<u8>, [u8; 16]) {
    ntlm_authenticate_inner(creds, challenge, None)
}

/// Like [`ntlm_authenticate_message`], but also computes the
/// NTLMSSP MIC (MS-NLMP §3.1.5.1.2): the MsvAvFlags MIC-present
/// bit (0x2) is set in the blob's target info and the MIC field
/// carries HMAC-MD5(exported session key, negotiate || challenge
/// || authenticate-with-zero-MIC). Hardened servers that require
/// SMB signing may also require the MIC; providing it always is
/// harmless with servers that do not check it. The two messages
/// must be the exact NTLMSSP bytes exchanged.
pub fn ntlm_authenticate_message_with_mic(
    creds: &NtlmCredentials,
    challenge: &NtlmChallenge,
    negotiate_message: &[u8],
    challenge_message: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    ntlm_authenticate_inner(
        creds,
        challenge,
        Some((negotiate_message, challenge_message)),
    )
}

fn ntlm_authenticate_inner(
    creds: &NtlmCredentials,
    challenge: &NtlmChallenge,
    mic_context: Option<(&[u8], &[u8])>,
) -> (Vec<u8>, [u8; 16]) {
    let client_challenge: [u8; 8] = random_bytes();
    let timestamp = challenge.timestamp().unwrap_or_else(filetime_now);
    // With a MIC, the blob's target info must carry MsvAvFlags
    // with the MIC-present bit; the NTLMv2 proof is computed over
    // the modified target info exactly as sent.
    let target_info = if mic_context.is_some() {
        let mut pairs = challenge.target_info.clone();
        match pairs.iter_mut().find(|p| p.id == av_id::FLAGS) {
            Some(pair) => {
                pair.value.resize(4, 0);
                let flags = u32::from_le_bytes(pair.value[..4].try_into().unwrap()) | 0x2;
                pair.value[..4].copy_from_slice(&flags.to_le_bytes());
            }
            None => pairs.push(AvPair {
                id: av_id::FLAGS,
                value: 0x2u32.to_le_bytes().to_vec(),
            }),
        }
        encode_av_pairs(&pairs)
    } else {
        challenge.target_info_raw.clone()
    };
    let resp = ntlmv2_response(
        &creds.user,
        &creds.domain,
        &creds.password,
        &challenge.server_challenge,
        &client_challenge,
        timestamp,
        &target_info,
    );
    let flags = challenge.flags & ntlm_flags::CLIENT_OFFER
        | ntlm_flags::UNICODE
        | ntlm_flags::NTLM
        | ntlm_flags::EXTENDED_SESSION_SECURITY
        | ntlm_flags::TARGET_INFO
        | ntlm_flags::VERSION;
    // Key exchange: random session key RC4-encrypted under the
    // key-exchange key (= session base key for NTLMv2).
    let (exported_key, encrypted_key) = if flags & ntlm_flags::KEY_EXCH != 0 {
        let random_key: [u8; 16] = random_bytes();
        let enc = rc4(&resp.session_base_key, &random_key);
        (random_key, enc)
    } else {
        (resp.session_base_key, Vec::new())
    };
    let header_len = 88; // includes version + MIC slot
    let mut payload = Vec::new();
    let lm_fields = sec_buffer(&mut payload, header_len, &resp.lm_response);
    let nt_fields = sec_buffer(&mut payload, header_len, &resp.nt_response);
    let domain_fields = sec_buffer(&mut payload, header_len, &utf16le(&creds.domain));
    let user_fields = sec_buffer(&mut payload, header_len, &utf16le(&creds.user));
    let ws_fields = sec_buffer(&mut payload, header_len, &utf16le(&creds.workstation));
    let key_fields = sec_buffer(&mut payload, header_len, &encrypted_key);
    let mut msg = vec![0u8; header_len];
    msg[0..8].copy_from_slice(NTLMSSP_SIGNATURE);
    put_u32(&mut msg, 8, 3);
    msg[12..20].copy_from_slice(&lm_fields);
    msg[20..28].copy_from_slice(&nt_fields);
    msg[28..36].copy_from_slice(&domain_fields);
    msg[36..44].copy_from_slice(&user_fields);
    msg[44..52].copy_from_slice(&ws_fields);
    msg[52..60].copy_from_slice(&key_fields);
    put_u32(&mut msg, 60, flags);
    msg[64..72].copy_from_slice(&NTLM_VERSION);
    msg.extend_from_slice(&payload);
    if let Some((negotiate_message, challenge_message)) = mic_context {
        // MIC at 72..88, computed over the message with that field
        // zeroed (its current state).
        let mut mic_input =
            Vec::with_capacity(negotiate_message.len() + challenge_message.len() + msg.len());
        mic_input.extend_from_slice(negotiate_message);
        mic_input.extend_from_slice(challenge_message);
        mic_input.extend_from_slice(&msg);
        let mic = hmac_md5(&exported_key, &mic_input);
        msg[72..88].copy_from_slice(&mic);
    }
    (msg, exported_key)
}

// ---------------------------------------------------------------- SPNEGO (minimal DER)

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}
const OID_SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]; // 1.3.6.1.5.5.2
const OID_NTLM: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]; // 1.3.6.1.4.1.311.2.2.10

/// SPNEGO NegTokenInit carrying an NTLMSSP negotiate token.
pub fn spnego_neg_token_init(ntlm_token: &[u8]) -> Vec<u8> {
    let mech_types = der_wrap(0xa0, &der_wrap(0x30, &der_wrap(0x06, OID_NTLM)));
    let mech_token = der_wrap(0xa2, &der_wrap(0x04, ntlm_token));
    let mut seq_content = mech_types;
    seq_content.extend_from_slice(&mech_token);
    let seq = der_wrap(0x30, &seq_content);
    let mut app_content = der_wrap(0x06, OID_SPNEGO);
    app_content.extend_from_slice(&der_wrap(0xa0, &seq));
    der_wrap(0x60, &app_content)
}

/// SPNEGO NegTokenResp carrying the authenticate token.
pub fn spnego_neg_token_resp(ntlm_token: &[u8]) -> Vec<u8> {
    let mech_token = der_wrap(0xa2, &der_wrap(0x04, ntlm_token));
    let seq = der_wrap(0x30, &mech_token);
    der_wrap(0xa1, &seq)
}

/// Extract the embedded NTLMSSP token from a SPNEGO blob, or return the
/// blob itself when it already is a raw NTLMSSP message.
pub fn spnego_extract_ntlm(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.starts_with(NTLMSSP_SIGNATURE) {
        return Some(blob.to_vec());
    }
    // The token is an OCTET STRING wrapping the NTLMSSP message; find
    // the signature and take the remainder (trailing DER, if any, is
    // ignored by the NTLMSSP parsers, which use explicit offsets).
    blob.windows(8)
        .position(|w| w == NTLMSSP_SIGNATURE)
        .map(|pos| blob[pos..].to_vec())
}

// ---------------------------------------------------------------- security
//
// Signing (MS-SMB2 §3.1.4.1), key derivation (§3.1.4.2), and
// encryption (§3.1.4.3). Labels/contexts below include their
// terminating NUL exactly as the spec sizes them; the SP 800-108
// KDF then adds its own 0x00 separator between label and context,
// so on the wire of the KDF input there are two NULs in a row for
// the 3.0.x string contexts. This matches Microsoft's published
// SMB 3.1.1 test vectors (see tests).

/// Client security policy. By default we sign whenever the server
/// enables signing and encrypt whenever the server/session/share
/// requires it; the `require_*` flags additionally fail the
/// connection when the server cannot or will not do it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmbOptions {
    /// Require message signing: advertise SIGNING_REQUIRED and fail
    /// if the server does not enable signing (or the session turns
    /// out guest/null, which cannot sign).
    pub require_signing: bool,
    /// Require SMB 3.x encryption for the whole session: fail if the
    /// negotiated dialect/cipher cannot encrypt, and encrypt every
    /// message after session setup even if the server did not set
    /// the encrypt-data flag.
    pub require_encryption: bool,
}

/// Message-signing algorithm in force for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// 2.0.2/2.1 (session key directly), or negotiated on 3.1.1
    /// (derived signing key). Signature is the first 16 bytes.
    HmacSha256,
    /// 3.0/3.0.2 and the 3.1.1 default.
    AesCmac,
    /// Negotiated on 3.1.1 only. Nonce is MessageId (LE) followed
    /// by a 32-bit flag word: bit 0 = sent by server, bit 1 =
    /// SMB2 CANCEL.
    AesGmac,
}
impl SigningAlgorithm {
    pub fn id(self) -> u16 {
        match self {
            SigningAlgorithm::HmacSha256 => negotiate_context::SIGNING_HMAC_SHA256,
            SigningAlgorithm::AesCmac => negotiate_context::SIGNING_AES_CMAC,
            SigningAlgorithm::AesGmac => negotiate_context::SIGNING_AES_GMAC,
        }
    }
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            negotiate_context::SIGNING_HMAC_SHA256 => Some(SigningAlgorithm::HmacSha256),
            negotiate_context::SIGNING_AES_CMAC => Some(SigningAlgorithm::AesCmac),
            negotiate_context::SIGNING_AES_GMAC => Some(SigningAlgorithm::AesGmac),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SigningAlgorithm::HmacSha256 => "HMAC-SHA256",
            SigningAlgorithm::AesCmac => "AES-128-CMAC",
            SigningAlgorithm::AesGmac => "AES-128-GMAC",
        }
    }
    /// Default algorithm for a dialect when no 3.1.1 signing context
    /// was negotiated.
    pub fn for_dialect(dialect: u16) -> Self {
        if dialect >= dialect::SMB_3_0 {
            SigningAlgorithm::AesCmac
        } else {
            SigningAlgorithm::HmacSha256
        }
    }
}

/// SMB 3.x encryption cipher in force for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// 3.0/3.0.2 (only cipher), and a 3.1.1 option. 11-byte nonce.
    Aes128Ccm,
    /// 3.1.1 option. 12-byte nonce.
    Aes128Gcm,
}
impl Cipher {
    pub fn id(self) -> u16 {
        match self {
            Cipher::Aes128Ccm => negotiate_context::CIPHER_AES128_CCM,
            Cipher::Aes128Gcm => negotiate_context::CIPHER_AES128_GCM,
        }
    }
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            negotiate_context::CIPHER_AES128_CCM => Some(Cipher::Aes128Ccm),
            negotiate_context::CIPHER_AES128_GCM => Some(Cipher::Aes128Gcm),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes128Ccm => "AES-128-CCM",
            Cipher::Aes128Gcm => "AES-128-GCM",
        }
    }
    /// Bytes of the transform-header Nonce field actually used as
    /// the AEAD nonce (the rest must be zero when sending and is
    /// ignored — but still authenticated — when receiving).
    pub fn nonce_len(self) -> usize {
        match self {
            Cipher::Aes128Ccm => 11,
            Cipher::Aes128Gcm => 12,
        }
    }
}

/// Per-session keys derived from the NTLM exported session key.
/// `encryption_key` is client→server, `decryption_key` is
/// server→client. Sensitive: do not log or persist.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub signing_key: [u8; 16],
    pub encryption_key: [u8; 16],
    pub decryption_key: [u8; 16],
}
impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKeys { .. }")
    }
}

/// SMB3KDF: SP 800-108 counter-mode KDF, r=32, L=128, PRF =
/// HMAC-SHA256 (MS-SMB2 §3.1.4.2). Input is
/// `[1]32 || Label || 0x00 || Context || [128]32`; `label` and the
/// 3.0.x string contexts already carry their terminating NUL.
pub fn smb3_kdf(session_key: &[u8; 16], label: &[u8], context: &[u8]) -> [u8; 16] {
    let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(label);
    input.push(0);
    input.extend_from_slice(context);
    input.extend_from_slice(&128u32.to_be_bytes());
    let prf = hmac_sha256(session_key, &input);
    prf[..16].try_into().unwrap()
}

/// Derive the session keys for a dialect. For 3.1.1,
/// `preauth_hash` is the final preauth-integrity hash value and is
/// required; for 3.0/3.0.2 fixed label/context strings are used;
/// for 2.0.2/2.1 there is no derivation (HMAC signing uses the
/// session key directly and encryption does not exist, so the
/// cipher keys are zero and must not be used).
pub fn derive_session_keys(
    dialect: u16,
    session_key: &[u8; 16],
    preauth_hash: Option<&[u8; 64]>,
) -> SmbResult<SessionKeys> {
    match dialect {
        dialect::SMB_3_1_1 => {
            let context = preauth_hash.ok_or(SmbError::Unsupported(
                "3.1.1 key derivation needs preauth hash",
            ))?;
            Ok(SessionKeys {
                signing_key: smb3_kdf(session_key, b"SMBSigningKey\0", context),
                encryption_key: smb3_kdf(session_key, b"SMBC2SCipherKey\0", context),
                decryption_key: smb3_kdf(session_key, b"SMBS2CCipherKey\0", context),
            })
        }
        dialect::SMB_3_0 | dialect::SMB_3_0_2 => Ok(SessionKeys {
            signing_key: smb3_kdf(session_key, b"SMB2AESCMAC\0", b"SmbSign\0"),
            encryption_key: smb3_kdf(session_key, b"SMB2AESCCM\0", b"ServerIn \0"),
            decryption_key: smb3_kdf(session_key, b"SMB2AESCCM\0", b"ServerOut\0"),
        }),
        dialect::SMB_2_0_2 | dialect::SMB_2_1 => Ok(SessionKeys {
            signing_key: *session_key,
            encryption_key: [0; 16],
            decryption_key: [0; 16],
        }),
        _ => Err(SmbError::Unsupported("unknown dialect for key derivation")),
    }
}

/// One step of the SMB 3.1.1 preauth-integrity hash chain:
/// `SHA-512(previous || message)`, starting from 64 zero bytes.
/// Messages are the negotiate request/response and each
/// session-setup request/response leg except the final response.
pub fn preauth_hash_update(previous: &[u8; 64], message: &[u8]) -> [u8; 64] {
    let mut input = Vec::with_capacity(64 + message.len());
    input.extend_from_slice(previous);
    input.extend_from_slice(message);
    sha512(&input)
}

fn compute_signature(
    algorithm: SigningAlgorithm,
    key: &[u8; 16],
    message: &[u8],
) -> SmbResult<[u8; 16]> {
    // Caller zeroes the Signature field (bytes 48..64) first.
    match algorithm {
        SigningAlgorithm::HmacSha256 => Ok(hmac_sha256(key, message)[..16].try_into().unwrap()),
        SigningAlgorithm::AesCmac => {
            aes_cmac(key, message).ok_or(SmbError::Unsupported("AES-CMAC key"))
        }
        SigningAlgorithm::AesGmac => {
            let header = Header::decode(message)?;
            let mut info = 0u32;
            if header.is_response() {
                info |= 1;
            }
            if header.command == cmd::CANCEL {
                info |= 2;
            }
            let mut nonce = [0u8; 12];
            nonce[..8].copy_from_slice(&header.message_id.to_le_bytes());
            nonce[8..].copy_from_slice(&info.to_le_bytes());
            // GMAC = GCM with empty plaintext and the message as AAD;
            // the sealed output is just the 16-byte tag.
            let tag = aes_gcm_encrypt(key, &nonce, b"", message)
                .ok_or(SmbError::Unsupported("AES-GMAC key"))?;
            Ok(tag.try_into().unwrap())
        }
    }
}

/// Sign a complete SMB2 message in place: sets SMB2_FLAGS_SIGNED,
/// zeroes the Signature field, computes the MAC over the whole
/// message, and stores it in the Signature field.
pub fn sign_message(
    algorithm: SigningAlgorithm,
    key: &[u8; 16],
    message: &mut [u8],
) -> SmbResult<()> {
    if message.len() < HEADER_LEN {
        return Err(SmbError::Malformed("short message to sign"));
    }
    let flags = rd_u32(message, 16)? | header_flags::SIGNED;
    put_u32(message, 16, flags);
    message[48..64].fill(0);
    let signature = compute_signature(algorithm, key, message)?;
    message[48..64].copy_from_slice(&signature);
    Ok(())
}

/// Verify a signed SMB2 message. Returns false when the SIGNED flag
/// is absent or the MAC does not match (constant-time compare).
/// The message is not modified.
pub fn verify_message(algorithm: SigningAlgorithm, key: &[u8; 16], message: &[u8]) -> bool {
    if message.len() < HEADER_LEN {
        return false;
    }
    let Ok(flags) = rd_u32(message, 16) else {
        return false;
    };
    if flags & header_flags::SIGNED == 0 {
        return false;
    }
    let mut zeroed = message.to_vec();
    zeroed[48..64].fill(0);
    let Ok(expected) = compute_signature(algorithm, key, &zeroed) else {
        return false;
    };
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ message[48 + i];
    }
    diff == 0
}

pub const TRANSFORM_HEADER_LEN: usize = 52;
pub const TRANSFORM_PROTOCOL_ID: [u8; 4] = [0xFD, b'S', b'M', b'B'];
/// Transform-header Flags/EncryptionAlgorithm value: encrypted.
pub const TRANSFORM_FLAG_ENCRYPTED: u16 = 0x0001;

/// Encrypt a complete SMB2 message into a TRANSFORM_HEADER +
/// ciphertext (MS-SMB2 §2.2.41 / §3.1.4.3). `nonce` is the full
/// 16-byte field; only the cipher's nonce length is used as the
/// AEAD nonce, the remaining bytes are sent as given (callers pass
/// zeros there) and are part of the authenticated data. The AAD is
/// the transform header from the Nonce field through SessionId
/// (bytes 20..52).
pub fn encrypt_message(
    cipher: Cipher,
    key: &[u8; 16],
    session_id: u64,
    nonce: &[u8; 16],
    plaintext: &[u8],
) -> SmbResult<Vec<u8>> {
    let mut header = [0u8; TRANSFORM_HEADER_LEN];
    header[0..4].copy_from_slice(&TRANSFORM_PROTOCOL_ID);
    // Signature (tag) at 4..20 filled in below.
    header[20..36].copy_from_slice(nonce);
    put_u32(&mut header, 36, plaintext.len() as u32);
    // Reserved 40..42 = 0.
    put_u16(&mut header, 42, TRANSFORM_FLAG_ENCRYPTED);
    put_u64(&mut header, 44, session_id);
    let aad = &header[20..TRANSFORM_HEADER_LEN];
    let sealed = match cipher {
        Cipher::Aes128Gcm => aes_gcm_encrypt(key, &nonce[..12], plaintext, aad),
        Cipher::Aes128Ccm => aes_ccm_encrypt(key, &nonce[..11], plaintext, aad),
    }
    .ok_or(SmbError::Unsupported("encryption cipher/key"))?;
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    header[4..20].copy_from_slice(tag);
    let mut out = Vec::with_capacity(TRANSFORM_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// Decrypt a TRANSFORM_HEADER message. Returns (session_id,
/// plaintext SMB2 message). Rejects bad magic/flags, size
/// mismatches, and AEAD authentication failures.
pub fn decrypt_message(
    cipher: Cipher,
    key: &[u8; 16],
    message: &[u8],
) -> SmbResult<(u64, Vec<u8>)> {
    if message.len() <= TRANSFORM_HEADER_LEN {
        return Err(SmbError::Malformed("short transform message"));
    }
    if message[0..4] != TRANSFORM_PROTOCOL_ID {
        return Err(SmbError::Malformed("not a transform header"));
    }
    if rd_u16(message, 42)? != TRANSFORM_FLAG_ENCRYPTED {
        return Err(SmbError::Malformed("transform flags != encrypted"));
    }
    let original_size = rd_u32(message, 36)? as usize;
    let ciphertext = &message[TRANSFORM_HEADER_LEN..];
    if original_size != ciphertext.len() {
        return Err(SmbError::Malformed("transform original size mismatch"));
    }
    let session_id = rd_u64(message, 44)?;
    let nonce = &message[20..36];
    let aad = &message[20..TRANSFORM_HEADER_LEN];
    let mut sealed = ciphertext.to_vec();
    sealed.extend_from_slice(&message[4..20]); // tag
    let plaintext = match cipher {
        Cipher::Aes128Gcm => aes_gcm_decrypt(key, &nonce[..12], &sealed, aad),
        Cipher::Aes128Ccm => aes_ccm_decrypt(key, &nonce[..11], &sealed, aad),
    }
    .ok_or(SmbError::Integrity(
        "encrypted message authentication failed",
    ))?;
    Ok((session_id, plaintext))
}

/// True when a framed payload is a transform (encrypted) message.
pub fn is_transform_message(message: &[u8]) -> bool {
    message.len() >= 4 && message[0..4] == TRANSFORM_PROTOCOL_ID
}

// ---------------------------------------------------------------- client

#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub dialect: u16,
    pub security_mode: u16,
    pub capabilities: u32,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    /// Signing algorithm in force (negotiated on 3.1.1, otherwise
    /// the dialect default).
    pub signing_algorithm: SigningAlgorithm,
    /// Encryption cipher in force, when the dialect/server support
    /// SMB 3.x encryption.
    pub cipher: Option<Cipher>,
}
impl ServerInfo {
    pub fn signing_required(&self) -> bool {
        self.security_mode & security_mode::SIGNING_REQUIRED != 0
    }
    pub fn signing_enabled(&self) -> bool {
        self.security_mode & (security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED) != 0
    }
    pub fn encryption_supported(&self) -> bool {
        self.cipher.is_some()
    }
}

/// Synchronous SMB2 client. One session, one tree at a time.
pub struct SmbClient {
    stream: TcpStream,
    message_id: u64,
    session_id: u64,
    tree_id: u32,
    pub server: Option<ServerInfo>,
    pub session_flags: u16,
    /// Exported session key from NTLM key exchange. Sensitive.
    pub session_key: Option<[u8; 16]>,
    options: SmbOptions,
    /// Running SMB 3.1.1 preauth-integrity hash (64 zero bytes
    /// initially; updated over negotiate/session-setup messages).
    preauth_hash: [u8; 64],
    keys: Option<SessionKeys>,
    /// Session key waiting for the final session-setup request to be
    /// folded into the preauth hash before key derivation.
    pending_session_key: Option<[u8; 16]>,
    authenticated: bool,
    guest_or_null: bool,
    /// Sign requests and verify responses (when not encrypted).
    signing_active: bool,
    /// Encrypt every message after session setup.
    encrypt_session: bool,
    /// Encrypt messages on the current tree (share requires it).
    encrypt_tree: bool,
}

impl SmbClient {
    pub fn connect(host: &str, port: u16) -> SmbResult<SmbClient> {
        Self::connect_with_options(host, port, SmbOptions::default())
    }

    pub fn connect_with_options(
        host: &str,
        port: u16,
        options: SmbOptions,
    ) -> SmbResult<SmbClient> {
        let stream = TcpStream::connect((host, port))?;
        stream.set_nodelay(true).ok();
        Ok(SmbClient {
            stream,
            message_id: 0,
            session_id: 0,
            tree_id: 0,
            server: None,
            session_flags: 0,
            session_key: None,
            options,
            preauth_hash: [0; 64],
            keys: None,
            pending_session_key: None,
            authenticated: false,
            guest_or_null: false,
            signing_active: false,
            encrypt_session: false,
            encrypt_tree: false,
        })
    }

    pub fn options(&self) -> SmbOptions {
        self.options
    }
    /// Whether message signing is in force for this session
    /// (encrypted messages are authenticated by the AEAD instead).
    pub fn signing_active(&self) -> bool {
        self.authenticated && self.signing_active
    }
    /// Whether SMB 3.x encryption is in force for this session/tree.
    pub fn encryption_active(&self) -> bool {
        self.authenticated && (self.encrypt_session || self.encrypt_tree)
    }
    pub fn signing_algorithm(&self) -> Option<SigningAlgorithm> {
        self.server.as_ref().map(|s| s.signing_algorithm)
    }
    pub fn cipher(&self) -> Option<Cipher> {
        self.server.as_ref().and_then(|s| s.cipher)
    }
    fn dialect(&self) -> u16 {
        self.server.as_ref().map(|s| s.dialect).unwrap_or(0)
    }
    fn security_mode_bits(&self) -> u16 {
        security_mode::SIGNING_ENABLED
            | if self.options.require_signing {
                security_mode::SIGNING_REQUIRED
            } else {
                0
            }
    }

    fn transact(&mut self, command: u16, body: Vec<u8>) -> SmbResult<Packet> {
        let dialect = self.dialect();
        let request_id = self.message_id;
        let mut header = Header::new(command, request_id);
        self.message_id += 1;
        header.session_id = if command == cmd::NEGOTIATE {
            0
        } else {
            self.session_id
        };
        header.tree_id = if matches!(
            command,
            cmd::NEGOTIATE | cmd::SESSION_SETUP | cmd::TREE_CONNECT
        ) {
            0
        } else {
            self.tree_id
        };
        let packet = Packet { header, body };
        let mut raw = packet.encode();

        // Encryption takes precedence over signing. Session-wide
        // encryption covers TREE_CONNECT too; share encryption only
        // covers messages after TREE_CONNECT on that tree.
        let encrypt = self.authenticated
            && dialect >= dialect::SMB_3_0
            && self.cipher().is_some()
            && (self.encrypt_session
                || (self.encrypt_tree
                    && !matches!(
                        command,
                        cmd::NEGOTIATE | cmd::SESSION_SETUP | cmd::TREE_CONNECT
                    )));
        // SMB 3.1.1 preauth integrity additionally requires the tree
        // connect to be signed (or encrypted) even if signing was
        // not otherwise enabled, proving both sides derived the
        // same keys from the same preauth hash.
        let sign = self.authenticated
            && !encrypt
            && !matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP)
            && (self.signing_active
                || (command == cmd::TREE_CONNECT
                    && dialect == dialect::SMB_3_1_1
                    && !self.guest_or_null));
        if sign {
            let keys = self
                .keys
                .as_ref()
                .ok_or(SmbError::Integrity("signing active but no session keys"))?;
            let algorithm = self
                .signing_algorithm()
                .unwrap_or(SigningAlgorithm::AesCmac);
            sign_message(algorithm, &keys.signing_key, &mut raw)?;
        }
        let wire = if encrypt {
            let keys = self
                .keys
                .as_ref()
                .ok_or(SmbError::Integrity("encryption active but no session keys"))?;
            let cipher = self.cipher().unwrap();
            let mut nonce = [0u8; 16];
            nonce[..cipher.nonce_len()]
                .copy_from_slice(&random_bytes::<16>()[..cipher.nonce_len()]);
            encrypt_message(cipher, &keys.encryption_key, self.session_id, &nonce, &raw)?
        } else {
            raw.clone()
        };
        self.stream.write_all(&frame_message(&wire))?;

        // Fold negotiate/session-setup requests into the preauth
        // hash. These are never signed/encrypted in our flow, so the
        // raw message is exactly what was sent.
        if matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP) {
            self.preauth_hash = preauth_hash_update(&self.preauth_hash, &raw);
        }
        // Final session-setup leg: the request just hashed completes
        // the preauth chain, so derive keys now — the response is
        // signed with them and must be verified below.
        let final_session_setup =
            command == cmd::SESSION_SETUP && self.pending_session_key.is_some();
        if final_session_setup {
            let session_key = self.pending_session_key.take().unwrap();
            let preauth = (dialect == dialect::SMB_3_1_1).then_some(&self.preauth_hash);
            self.keys = Some(derive_session_keys(dialect, &session_key, preauth)?);
        }

        let raw_response = read_framed(&mut self.stream)?;
        let (raw_response, was_encrypted) = if is_transform_message(&raw_response) {
            let cipher = self.cipher().ok_or(SmbError::Integrity(
                "encrypted response but no cipher negotiated",
            ))?;
            let keys = self.keys.as_ref().ok_or(SmbError::Integrity(
                "encrypted response but no session keys",
            ))?;
            let (session_id, plaintext) =
                decrypt_message(cipher, &keys.decryption_key, &raw_response)?;
            if session_id != self.session_id {
                return Err(SmbError::Integrity(
                    "transform session id does not match session",
                ));
            }
            (plaintext, true)
        } else {
            if encrypt {
                return Err(SmbError::Integrity(
                    "plaintext response where encryption is in force",
                ));
            }
            (raw_response, false)
        };
        let response = Packet::decode(&raw_response)?;
        if response.header.command != command {
            return Err(SmbError::Malformed("response command mismatch"));
        }
        if response.header.message_id != request_id && response.header.status != 0x0000_0103
        // STATUS_PENDING interim responses still echo the id, but
        // unsolicited notifications use 0xFFFF...; we do not handle
        // either, so only the command check above applies to them.
        {
            return Err(SmbError::Malformed("response message id mismatch"));
        }
        // Fold negotiate and non-final session-setup responses into
        // the preauth hash (the final response is signed instead).
        if command == cmd::NEGOTIATE
            || (command == cmd::SESSION_SETUP
                && response.header.status == STATUS_MORE_PROCESSING_REQUIRED)
        {
            self.preauth_hash = preauth_hash_update(&self.preauth_hash, &raw_response);
        }
        if !was_encrypted {
            self.verify_response_signature(
                command,
                &raw_response,
                &response,
                sign,
                final_session_setup,
            )?;
        }
        Ok(response)
    }

    fn verify_response_signature(
        &self,
        command: u16,
        raw_response: &[u8],
        response: &Packet,
        request_signed: bool,
        final_session_setup: bool,
    ) -> SmbResult<()> {
        // Interim STATUS_PENDING responses are exempt from signing
        // (MS-SMB2 §3.2.5.1.3); we surface them as a status error.
        if response.header.status == 0x0000_0103 {
            return Ok(());
        }
        let signed = response.header.flags & header_flags::SIGNED != 0;
        if request_signed && !signed {
            return Err(SmbError::Integrity("unsigned response to a signed request"));
        }
        // Verify any signature that is present once we hold keys,
        // except on negotiate / non-final session-setup legs (no
        // keys exist yet) and on a failed final session setup,
        // where the real error must not be masked.
        let verify_present = signed
            && self.keys.is_some()
            && command != cmd::NEGOTIATE
            && !(command == cmd::SESSION_SETUP && !final_session_setup)
            && !(final_session_setup && response.header.status != STATUS_SUCCESS);
        if verify_present {
            let keys = self.keys.as_ref().unwrap();
            let algorithm = self
                .signing_algorithm()
                .unwrap_or(SigningAlgorithm::AesCmac);
            if !verify_message(algorithm, &keys.signing_key, raw_response) {
                return Err(SmbError::Integrity(
                    "response signature verification failed",
                ));
            }
        }
        Ok(())
    }

    fn transact_ok(&mut self, command: u16, body: Vec<u8>) -> SmbResult<Packet> {
        let response = self.transact(command, body)?;
        if response.header.status != STATUS_SUCCESS {
            return Err(SmbError::Status(response.header.status));
        }
        Ok(response)
    }

    pub fn negotiate(&mut self) -> SmbResult<ServerInfo> {
        if self.server.is_some() {
            return Err(SmbError::Unsupported(
                "already negotiated on this connection",
            ));
        }
        let mut request = NegotiateRequest::default();
        request.security_mode = self.security_mode_bits();
        let offered = request.dialects.clone();
        let response = self.transact_ok(cmd::NEGOTIATE, request.encode())?;
        let neg = NegotiateResponse::decode(&response.body)?;
        if !offered.contains(&neg.dialect) {
            return Err(SmbError::Malformed("server selected an unoffered dialect"));
        }
        if self.options.require_signing && !neg.signing_enabled() {
            return Err(SmbError::Integrity(
                "signing is required but the server does not enable it",
            ));
        }
        let signing_algorithm = if neg.dialect == dialect::SMB_3_1_1 {
            // The server must return the preauth-integrity context
            // selecting SHA-512; without it key derivation cannot
            // bind the negotiation.
            match neg.preauth_hash_id() {
                Some(negotiate_context::HASH_SHA512) => {}
                Some(_) => {
                    return Err(SmbError::Unsupported(
                        "preauth integrity hash algorithm is not SHA-512",
                    ))
                }
                None => {
                    return Err(SmbError::Malformed(
                        "3.1.1 negotiate response without preauth integrity context",
                    ))
                }
            }
            match neg.selected_signing_algorithm_id() {
                Some(id) => SigningAlgorithm::from_id(id).ok_or(SmbError::Unsupported(
                    "server selected an unknown signing algorithm",
                ))?,
                // Older 3.1.1 servers ignore the signing context;
                // the default is AES-CMAC.
                None => SigningAlgorithm::AesCmac,
            }
        } else {
            SigningAlgorithm::for_dialect(neg.dialect)
        };
        let encryption_capable =
            neg.capabilities & capabilities::ENCRYPTION != 0 && neg.dialect >= dialect::SMB_3_0;
        let cipher = if !encryption_capable {
            None
        } else if neg.dialect == dialect::SMB_3_1_1 {
            match neg.selected_cipher_id() {
                Some(id) => Some(Cipher::from_id(id).ok_or(SmbError::Unsupported(
                    "server selected an unsupported encryption cipher (AES-256 needs a longer session key than NTLM provides)",
                ))?),
                // No encryption context returned: AES-128-CCM is the
                // baseline cipher for the 3.x family.
                None => Some(Cipher::Aes128Ccm),
            }
        } else {
            Some(Cipher::Aes128Ccm)
        };
        if self.options.require_encryption && cipher.is_none() {
            return Err(SmbError::Integrity(
                "encryption is required but the negotiated dialect/server does not support SMB 3.x encryption",
            ));
        }
        let info = ServerInfo {
            dialect: neg.dialect,
            security_mode: neg.security_mode,
            capabilities: neg.capabilities,
            max_transact_size: neg.max_transact_size,
            max_read_size: neg.max_read_size,
            max_write_size: neg.max_write_size,
            signing_algorithm,
            cipher,
        };
        self.server = Some(info.clone());
        Ok(info)
    }

    pub fn session_setup(&mut self, creds: &NtlmCredentials) -> SmbResult<()> {
        if self.authenticated {
            // Reauthentication/binding use channel keys, which are
            // not implemented; reconnect instead.
            return Err(SmbError::Unsupported(
                "already authenticated; reauthentication is not implemented",
            ));
        }
        let server = self
            .server
            .clone()
            .ok_or(SmbError::Unsupported("session setup before negotiate"))?;
        let mode = self.security_mode_bits() as u8;
        let negotiate = ntlm_negotiate_message(&creds.domain, &creds.workstation);
        let token = spnego_neg_token_init(&negotiate);
        let response = self.transact(
            cmd::SESSION_SETUP,
            encode_session_setup_request(&token, mode),
        )?;
        if response.header.status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(SmbError::Status(response.header.status));
        }
        self.session_id = response.header.session_id;
        let setup = SessionSetupResponse::decode(&response.body)?;
        let challenge_token = spnego_extract_ntlm(&setup.security_buffer).ok_or(
            SmbError::Malformed("no NTLMSSP challenge in security buffer"),
        )?;
        // Trim any SPNEGO wrapping bytes after the NTLMSSP message:
        // the MIC is computed over the exact challenge message.
        let challenge_len = ntlm_challenge_len(&challenge_token).unwrap_or(challenge_token.len());
        let challenge_message = &challenge_token[..challenge_len.min(challenge_token.len())];
        let challenge = NtlmChallenge::parse(challenge_message)?;
        let (authenticate, session_key) =
            ntlm_authenticate_message_with_mic(creds, &challenge, &negotiate, challenge_message);
        self.session_key = Some(session_key);
        // Keys are derived inside transact, after the final request
        // is folded into the preauth hash.
        self.pending_session_key = Some(session_key);
        let token = spnego_neg_token_resp(&authenticate);
        let response = self.transact(
            cmd::SESSION_SETUP,
            encode_session_setup_request(&token, mode),
        )?;
        if response.header.status != STATUS_SUCCESS {
            self.keys = None;
            self.pending_session_key = None;
            return Err(SmbError::Status(response.header.status));
        }
        if response.header.session_id != 0 {
            self.session_id = response.header.session_id;
        }
        let setup = SessionSetupResponse::decode(&response.body)?;
        self.session_flags = setup.session_flags;
        self.guest_or_null =
            setup.session_flags & (session_flags::IS_GUEST | session_flags::IS_NULL) != 0;
        let encrypt_flag = setup.session_flags & session_flags::ENCRYPT_DATA != 0;
        if self.guest_or_null
            && (server.signing_required()
                || self.options.require_signing
                || self.options.require_encryption
                || encrypt_flag)
        {
            self.keys = None;
            return Err(SmbError::Integrity(
                "guest/null session cannot satisfy the signing/encryption requirement",
            ));
        }
        // The final session-setup response must be signed (and was
        // verified in transact when present) whenever signing is in
        // force, and always on 3.1.1 for a non-guest session: that
        // signature is what proves the preauth hash matched.
        let signed = response.header.flags & header_flags::SIGNED != 0;
        if !signed
            && !self.guest_or_null
            && (server.signing_enabled()
                || self.options.require_signing
                || server.dialect == dialect::SMB_3_1_1)
        {
            self.keys = None;
            return Err(SmbError::Integrity(
                "final session setup response was not signed",
            ));
        }
        self.signing_active =
            !self.guest_or_null && (server.signing_enabled() || self.options.require_signing);
        self.encrypt_session = encrypt_flag || self.options.require_encryption;
        if self.encrypt_session && server.cipher.is_none() {
            self.keys = None;
            return Err(SmbError::Integrity(
                "session requires encryption but no SMB 3.x cipher was negotiated",
            ));
        }
        if self.guest_or_null {
            // No usable keys exist for guest/null sessions; drop them
            // so nothing is signed/encrypted with a meaningless key.
            self.keys = None;
            self.signing_active = false;
            self.encrypt_session = false;
        }
        self.authenticated = true;
        Ok(())
    }

    /// `share_path` like `\\server\share`.
    pub fn tree_connect(&mut self, share_path: &str) -> SmbResult<TreeConnectResponse> {
        if !self.authenticated {
            return Err(SmbError::Unsupported("tree connect before session setup"));
        }
        // A fresh tree starts unencrypted at share level (session
        // encryption, if any, still covers the tree connect itself);
        // the response tells us whether this share requires it.
        self.encrypt_tree = false;
        let response =
            self.transact_ok(cmd::TREE_CONNECT, encode_tree_connect_request(share_path))?;
        self.tree_id = response.header.tree_id;
        let tree = TreeConnectResponse::decode(&response.body)?;
        if tree.share_flags & share_flags::ENCRYPT_DATA != 0 {
            if self.cipher().is_none() || self.keys.is_none() {
                return Err(SmbError::Integrity(
                    "share requires encryption but no SMB 3.x cipher/keys are available",
                ));
            }
            self.encrypt_tree = true;
        }
        Ok(tree)
    }

    pub fn create(&mut self, request: &CreateRequest) -> SmbResult<CreateResponse> {
        let response = self.transact_ok(cmd::CREATE, request.encode())?;
        CreateResponse::decode(&response.body)
    }

    pub fn close(&mut self, file_id: &FileId) -> SmbResult<()> {
        self.transact_ok(cmd::CLOSE, encode_close_request(file_id, false))?;
        Ok(())
    }

    pub fn read(&mut self, file_id: &FileId, offset: u64, length: u32) -> SmbResult<Vec<u8>> {
        let response = self.transact_ok(cmd::READ, encode_read_request(file_id, offset, length))?;
        Ok(ReadResponse::decode(&response.body)?.data)
    }

    pub fn write(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> SmbResult<u32> {
        let response = self.transact_ok(cmd::WRITE, encode_write_request(file_id, offset, data))?;
        Ok(WriteResponse::decode(&response.body)?.count)
    }

    /// One QUERY_DIRECTORY round; returns entries and whether the
    /// server signalled STATUS_NO_MORE_FILES.
    pub fn query_directory(
        &mut self,
        file_id: &FileId,
        pattern: &str,
        restart: bool,
    ) -> SmbResult<(Vec<DirEntry>, bool)> {
        let class = info_class::FILE_ID_BOTH_DIRECTORY_INFORMATION;
        let flags = if restart {
            query_flags::RESTART_SCANS
        } else {
            0
        };
        let body = encode_query_directory_request(file_id, class, flags, pattern, 64 * 1024);
        let response = self.transact(cmd::QUERY_DIRECTORY, body)?;
        match response.header.status {
            STATUS_SUCCESS => Ok((
                decode_query_directory_response(&response.body, class)?,
                false,
            )),
            STATUS_NO_MORE_FILES => {
                // Buffer may still carry the final entries.
                let entries =
                    decode_query_directory_response(&response.body, class).unwrap_or_default();
                Ok((entries, true))
            }
            status => Err(SmbError::Status(status)),
        }
    }

    /// List a directory (path relative to share root, `\`-separated;
    /// empty = share root). Dot entries are filtered out.
    pub fn list(&mut self, path: &str) -> SmbResult<Vec<DirEntry>> {
        let created = self.create(&CreateRequest::open_dir(path))?;
        let mut all = Vec::new();
        let mut restart = true;
        loop {
            match self.query_directory(&created.file_id, "*", restart) {
                Ok((entries, done)) => {
                    all.extend(entries);
                    restart = false;
                    if done {
                        break;
                    }
                }
                Err(e) => {
                    let _ = self.close(&created.file_id);
                    return Err(e);
                }
            }
        }
        let _ = self.close(&created.file_id);
        all.retain(|e| e.name != "." && e.name != "..");
        Ok(all)
    }

    pub fn read_file(&mut self, path: &str) -> SmbResult<Vec<u8>> {
        let created = self.create(&CreateRequest::open_read(path))?;
        let chunk = self
            .server
            .as_ref()
            .map(|s| s.max_read_size)
            .unwrap_or(64 * 1024)
            .clamp(4096, 1024 * 1024);
        let mut data = Vec::new();
        loop {
            let part = self.read(&created.file_id, data.len() as u64, chunk)?;
            if part.is_empty() {
                break;
            }
            data.extend_from_slice(&part);
            if created.end_of_file > 0 && data.len() as u64 >= created.end_of_file {
                break;
            }
        }
        let _ = self.close(&created.file_id);
        Ok(data)
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> SmbResult<()> {
        let created = self.create(&CreateRequest::create_write(path))?;
        let chunk = self
            .server
            .as_ref()
            .map(|s| s.max_write_size)
            .unwrap_or(64 * 1024)
            .clamp(4096, 1024 * 1024) as usize;
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + chunk).min(data.len());
            let written = self.write(&created.file_id, offset as u64, &data[offset..end])? as usize;
            if written == 0 {
                let _ = self.close(&created.file_id);
                return Err(SmbError::Malformed("zero-length write"));
            }
            offset += written;
        }
        self.close(&created.file_id)
    }
    /// Raw QUERY_INFO: returns the output buffer for `class`.
    pub fn query_info(
        &mut self,
        file_id: &FileId,
        info_type: u8,
        class: u8,
        output_len: u32,
    ) -> SmbResult<Vec<u8>> {
        let response = self.transact_ok(
            cmd::QUERY_INFO,
            encode_query_info_request(file_id, info_type, class, output_len),
        )?;
        decode_query_info_response(&response.body)
    }

    /// Raw SET_INFO with `buffer` for `class`.
    pub fn set_info(
        &mut self,
        file_id: &FileId,
        info_type: u8,
        class: u8,
        buffer: &[u8],
    ) -> SmbResult<()> {
        self.transact_ok(
            cmd::SET_INFO,
            encode_set_info_request(file_id, info_type, class, buffer),
        )?;
        Ok(())
    }

    /// Stat one path (file or directory) via QUERY_INFO basic +
    /// standard. Path is share-relative, `\`-separated.
    pub fn stat(&mut self, path: &str) -> SmbResult<FileStat> {
        let created = self.create(&CreateRequest::open_read(path))?;
        let result = (|| {
            let basic = FileBasicInfo::decode(&self.query_info(
                &created.file_id,
                info_type::FILE,
                file_info_class::BASIC,
                64,
            )?)?;
            let standard = FileStandardInfo::decode(&self.query_info(
                &created.file_id,
                info_type::FILE,
                file_info_class::STANDARD,
                64,
            )?)?;
            Ok(FileStat { basic, standard })
        })();
        let _ = self.close(&created.file_id);
        result
    }

    /// Rename/move within the share via SET_INFO
    /// FileRenameInformation. The handle is opened with DELETE
    /// access, as the protocol requires for rename.
    pub fn rename(&mut self, from: &str, to: &str, replace_if_exists: bool) -> SmbResult<()> {
        let request = CreateRequest {
            desired_access: access::DELETE | access::SYNCHRONIZE,
            file_attributes: 0,
            share_access: 0x7,
            create_disposition: disposition::OPEN,
            create_options: 0,
            name: from.to_string(),
        };
        let created = self.create(&request)?;
        let result = self.set_info(
            &created.file_id,
            info_type::FILE,
            file_info_class::RENAME,
            &encode_rename_info(to, replace_if_exists),
        );
        let _ = self.close(&created.file_id);
        result
    }

    /// Delete a file or empty directory via SET_INFO
    /// FileDispositionInformation + close (the server removes it
    /// when the handle closes; a non-empty directory fails there).
    pub fn delete_path(&mut self, path: &str, is_dir: bool) -> SmbResult<()> {
        let request = CreateRequest {
            desired_access: access::DELETE | access::SYNCHRONIZE,
            file_attributes: 0,
            share_access: 0x7,
            create_disposition: disposition::OPEN,
            create_options: if is_dir {
                create_options::DIRECTORY_FILE
            } else {
                create_options::NON_DIRECTORY_FILE
            },
            name: path.to_string(),
        };
        let created = self.create(&request)?;
        let result = self.set_info(
            &created.file_id,
            info_type::FILE,
            file_info_class::DISPOSITION,
            &encode_disposition_info(true),
        );
        let closed = self.close(&created.file_id);
        result.and(closed)
    }

    /// Create a directory (fails if it already exists).
    pub fn mkdir(&mut self, path: &str) -> SmbResult<()> {
        let request = CreateRequest {
            desired_access: access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE,
            file_attributes: file_attributes::DIRECTORY,
            share_access: 0x7,
            create_disposition: disposition::CREATE,
            create_options: create_options::DIRECTORY_FILE,
            name: path.to_string(),
        };
        let created = self.create(&request)?;
        self.close(&created.file_id)
    }

    /// Truncate/extend a file to `len` bytes.
    pub fn truncate(&mut self, path: &str, len: u64) -> SmbResult<()> {
        let request = CreateRequest {
            desired_access: access::FILE_WRITE_DATA | access::SYNCHRONIZE,
            file_attributes: 0,
            share_access: 0x7,
            create_disposition: disposition::OPEN,
            create_options: create_options::NON_DIRECTORY_FILE,
            name: path.to_string(),
        };
        let created = self.create(&request)?;
        let result = self.set_info(
            &created.file_id,
            info_type::FILE,
            file_info_class::END_OF_FILE,
            &encode_end_of_file_info(len),
        );
        let _ = self.close(&created.file_id);
        result
    }

    /// FLUSH buffered writes for an open handle to stable storage.
    pub fn flush(&mut self, file_id: &FileId) -> SmbResult<()> {
        self.transact_ok(cmd::FLUSH, encode_flush_request(file_id))?;
        Ok(())
    }

    /// ECHO keepalive / liveness probe.
    pub fn echo(&mut self) -> SmbResult<()> {
        self.transact_ok(cmd::ECHO, encode_echo_request())?;
        Ok(())
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn md4_md5_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&md4(b"abcdefghijklmnopqrstuvwxyz")),
            "d79e1c308aa5bbcdeea8ed63df412da9"
        );
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        // RFC 2202 HMAC-MD5 case 1
        assert_eq!(
            hex(&hmac_md5(&[0x0b; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        // RC4 classic vector
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
        assert_eq!(hex(&rc4(b"Wiki", b"pedia")), "1021bf0420");
    }

    #[test]
    fn ntlmv2_ms_nlmp_vector() {
        // MS-NLMP 4.2 worked example.
        let key = ntowfv2("User", "Domain", "Password");
        assert_eq!(hex(&key), "0c868a403bfd7a93a3001ef22ef02e3f");
        let target_info = encode_av_pairs(&[
            AvPair {
                id: av_id::NB_DOMAIN_NAME,
                value: utf16le("Domain"),
            },
            AvPair {
                id: av_id::NB_COMPUTER_NAME,
                value: utf16le("Server"),
            },
        ]);
        let resp = ntlmv2_response(
            "User",
            "Domain",
            "Password",
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[0xaa; 8],
            0,
            &target_info,
        );
        assert_eq!(
            hex(&resp.lm_response),
            "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            hex(&resp.nt_response[..16]),
            "68cd0ab851e51c96aabc927bebef6a1c"
        );
    }

    #[test]
    fn header_and_framing_round_trip() {
        let mut h = Header::new(cmd::CREATE, 42);
        h.session_id = 0x1122_3344_5566_7788;
        h.tree_id = 7;
        let decoded = Header::decode(&h.encode()).unwrap();
        assert_eq!(decoded, h);
        assert!(!decoded.is_response());
        let framed = frame_message(&[1, 2, 3]);
        assert_eq!(framed, vec![0, 0, 0, 3, 1, 2, 3]);
        assert!(Header::decode(&[0u8; 64]).is_err());
    }

    #[test]
    fn negotiate_codec() {
        let req = NegotiateRequest::default();
        let body = req.encode();
        let decoded = NegotiateRequest::decode(&body).unwrap();
        assert_eq!(decoded.dialects.len(), 5);
        assert!(decoded.dialects.contains(&dialect::SMB_3_1_1));
        assert_eq!(decoded.security_mode, security_mode::SIGNING_ENABLED);
        assert!(decoded.capabilities & capabilities::ENCRYPTION != 0);
        assert_eq!(decoded.salt.len(), 32);
        // Context offset points at the preauth context; all three
        // contexts decode, with our preference order intact.
        let ctx_off = rd_u32(&body, 28).unwrap() as usize;
        assert_eq!(
            rd_u16(&body, ctx_off - HEADER_LEN).unwrap(),
            negotiate_context::PREAUTH_INTEGRITY
        );
        assert_eq!(decoded.contexts.len(), 3);
        let signing = &decoded
            .contexts
            .iter()
            .find(|(ty, _)| *ty == negotiate_context::SIGNING)
            .unwrap()
            .1;
        assert_eq!(rd_u16(signing, 0).unwrap(), 3);
        assert_eq!(
            rd_u16(signing, 2).unwrap(),
            negotiate_context::SIGNING_AES_CMAC
        );
        assert_eq!(
            rd_u16(signing, 4).unwrap(),
            negotiate_context::SIGNING_AES_GMAC
        );
        assert_eq!(
            rd_u16(signing, 6).unwrap(),
            negotiate_context::SIGNING_HMAC_SHA256
        );

        let resp = NegotiateResponse {
            security_mode: security_mode::SIGNING_ENABLED,
            dialect: dialect::SMB_3_1_1,
            server_guid: [9; 16],
            capabilities: capabilities::LARGE_MTU | capabilities::ENCRYPTION,
            max_transact_size: 1 << 20,
            max_read_size: 1 << 20,
            max_write_size: 1 << 20,
            system_time: filetime_now(),
            server_start_time: 0,
            security_buffer: vec![0x60, 0x00],
            contexts: vec![(negotiate_context::PREAUTH_INTEGRITY, vec![1, 0, 0, 0, 1, 0])],
        };
        let decoded = NegotiateResponse::decode(&resp.encode()).unwrap();
        assert_eq!(decoded.dialect, dialect::SMB_3_1_1);
        assert_eq!(decoded.max_read_size, 1 << 20);
        assert_eq!(decoded.security_buffer, vec![0x60, 0x00]);
        assert_eq!(decoded.contexts.len(), 1);
        assert!(!decoded.signing_required());
    }

    #[test]
    fn ntlm_messages_round_trip() {
        let negotiate = ntlm_negotiate_message("DOMAIN", "WS1");
        assert!(negotiate.starts_with(NTLMSSP_SIGNATURE));
        assert_eq!(rd_u32(&negotiate, 8).unwrap(), 1);
        let spnego = spnego_neg_token_init(&negotiate);
        assert_eq!(spnego[0], 0x60);
        assert_eq!(spnego_extract_ntlm(&spnego).unwrap(), negotiate);

        let challenge = NtlmChallenge {
            flags: ntlm_flags::CLIENT_OFFER | ntlm_flags::TARGET_TYPE_DOMAIN,
            server_challenge: [1, 2, 3, 4, 5, 6, 7, 8],
            target_name: "DOMAIN".into(),
            target_info: vec![
                AvPair {
                    id: av_id::NB_DOMAIN_NAME,
                    value: utf16le("DOMAIN"),
                },
                AvPair {
                    id: av_id::TIMESTAMP,
                    value: filetime_now().to_le_bytes().to_vec(),
                },
            ],
            target_info_raw: Vec::new(),
        };
        let parsed = NtlmChallenge::parse(&challenge.encode()).unwrap();
        assert_eq!(parsed.server_challenge, challenge.server_challenge);
        assert_eq!(parsed.target_name, "DOMAIN");
        assert!(parsed.timestamp().is_some());

        let creds = NtlmCredentials {
            user: "alice".into(),
            domain: "DOMAIN".into(),
            password: "secret".into(),
            workstation: "WS1".into(),
        };
        let (auth, _key) = ntlm_authenticate_message(&creds, &parsed);
        assert_eq!(rd_u32(&auth, 8).unwrap(), 3);
        assert_eq!(from_utf16le(&read_sec_buffer(&auth, 36).unwrap()), "alice");
        assert_eq!(
            read_sec_buffer(&auth, 20).unwrap().len(),
            16 + 28 + parsed.target_info_raw.len() + 4
        );
        let wrapped = spnego_neg_token_resp(&auth);
        assert_eq!(spnego_extract_ntlm(&wrapped).unwrap(), auth);
    }

    #[test]
    fn dir_entry_codec() {
        let entries = vec![
            DirEntry {
                name: "Documents".into(),
                is_dir: true,
                size: 0,
                allocation_size: 0,
                file_attributes: file_attributes::DIRECTORY,
                creation_time: 132_000_000_000_000_000,
                last_access_time: 0,
                last_write_time: 132_500_000_000_000_000,
                change_time: 0,
                file_index: 0,
                file_id: Some(42),
            },
            DirEntry {
                name: "résumé.txt".into(),
                is_dir: false,
                size: 1234,
                allocation_size: 4096,
                file_attributes: file_attributes::ARCHIVE,
                creation_time: 0,
                last_access_time: 0,
                last_write_time: 132_500_000_000_000_000,
                change_time: 0,
                file_index: 1,
                file_id: Some(43),
            },
        ];
        let buf = encode_dir_entries_id_both(&entries);
        let decoded =
            decode_dir_entries(&buf, info_class::FILE_ID_BOTH_DIRECTORY_INFORMATION).unwrap();
        assert_eq!(decoded, entries);
        assert!(decoded[0].is_dir);
        assert_eq!(
            decoded[1].modified_unix(),
            filetime_to_unix(132_500_000_000_000_000)
        );
        // Names-only class
        let mut names = Vec::new();
        let name = utf16le("a.txt");
        let mut entry = vec![0u8; 12 + name.len()];
        put_u32(&mut entry, 8, name.len() as u32);
        entry[12..].copy_from_slice(&name);
        names.extend_from_slice(&entry);
        let decoded = decode_dir_entries(&names, info_class::FILE_NAMES_INFORMATION).unwrap();
        assert_eq!(decoded[0].name, "a.txt");
        assert!(decode_dir_entries(&buf, 99).is_err());
    }

    #[test]
    fn kdf_and_preauth_ms_vectors() {
        // Microsoft's published SMB 3.1.1 preauth-integrity test
        // vectors (Open Specifications blog, "SMB 3.1.1
        // Pre-authentication integrity in Windows 10", appendix):
        // hashing this negotiate request onto 64 zero bytes yields
        // the stated hash value.
        let negotiate_request = unhex(
            "fe534d4240000100000000000000800000000000000000000100000000000000fffe000000000000\
             00000000000000000000000000000000000000000000000024000500000000003f000000ecd86f\
             326276024f9f7752b89bb33f3a700000000200000002021002000302031103000001002600000000\
             00010020000100fa49e6578f1f3a9f4cd3e9cc14a67aa884b3d05844e0e5a118225c15887f32ff00\
             000200060000000000020002000100",
        );
        let hash = preauth_hash_update(&[0; 64], &negotiate_request);
        assert_eq!(
            hex(&hash),
            "dd94efc5321bb618a2e208ba8920d2f422992526947a409b5037de1e0fe8c7362\
             b8c47122594cde0ce26aa9dfc8bcdbde0621957672623351a7540f1e54a0426"
        );
        // Same source, final values for one session: SessionKey and
        // PreauthIntegrityHashValue derive this SigningKey. The
        // cipher keys are the same KDF with the C2S/S2C labels
        // (cross-checked with an independent HMAC-SHA256 KDF).
        let session_key: [u8; 16] = unhex("270e1ba896585eeb7af3472d3b4c75a7")
            .try_into()
            .unwrap();
        let preauth: [u8; 64] = unhex(
            "0dd13628cc3ed218ef9df9772d436d0887ab9814bfae63a80aa845f36909db79\
             28622dddad522d9751640a459762c5a9d6bb084cbb3ce6bdadef5d5bce3c6c01",
        )
        .try_into()
        .unwrap();
        let keys = derive_session_keys(dialect::SMB_3_1_1, &session_key, Some(&preauth)).unwrap();
        assert_eq!(hex(&keys.signing_key), "73fe7a9a77bef0bde49c650d8ccb5f76");
        assert_eq!(
            hex(&keys.encryption_key),
            "629bcbc54422a0f572b97f45989b6073"
        );
        assert_eq!(
            hex(&keys.decryption_key),
            "e2af0dcefac68da71a0dfbd0d1350d74"
        );
        assert!(derive_session_keys(dialect::SMB_3_1_1, &session_key, None).is_err());
        // 3.0.x fixed label/context derivation (independent KDF
        // cross-check; note "ServerIn " carries a trailing space so
        // both contexts are the same length with their NUL).
        let key: [u8; 16] = (0..16).collect::<Vec<_>>().try_into().unwrap();
        let keys = derive_session_keys(dialect::SMB_3_0_2, &key, None).unwrap();
        assert_eq!(hex(&keys.signing_key), "6234814cbb8ea9227440ebfeb5eacbe1");
        assert_eq!(
            hex(&keys.encryption_key),
            "8e21f3cae16d07d84c03d74467f57878"
        );
        assert_eq!(
            hex(&keys.decryption_key),
            "95d8b55c852cd25349994b3842fa4105"
        );
        // 2.x: HMAC signing uses the session key directly.
        let keys = derive_session_keys(dialect::SMB_2_1, &key, None).unwrap();
        assert_eq!(keys.signing_key, key);
        assert!(derive_session_keys(0x9999, &key, None).is_err());
    }

    #[test]
    fn sign_verify_all_algorithms() {
        let key = [0x42u8; 16];
        for algorithm in [
            SigningAlgorithm::HmacSha256,
            SigningAlgorithm::AesCmac,
            SigningAlgorithm::AesGmac,
        ] {
            let mut header = Header::new(cmd::CREATE, 42);
            header.process_id = 0x1234;
            header.session_id = 0xABCD;
            header.tree_id = 5;
            let packet = Packet {
                header,
                body: CreateRequest::open_read("hello.txt").encode(),
            };
            let mut raw = packet.encode();
            // Unsigned (no SIGNED flag) never verifies.
            assert!(!verify_message(algorithm, &key, &raw));
            sign_message(algorithm, &key, &mut raw).unwrap();
            assert!(rd_u32(&raw, 16).unwrap() & header_flags::SIGNED != 0);
            assert!(verify_message(algorithm, &key, &raw), "{algorithm:?}");
            // Wrong key, tampered body, tampered header, and a
            // cleared SIGNED flag all fail.
            assert!(!verify_message(algorithm, &[0x43; 16], &raw));
            let mut bad = raw.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!verify_message(algorithm, &key, &bad), "{algorithm:?} body");
            let mut bad = raw.clone();
            bad[36] ^= 1; // tree id
            assert!(
                !verify_message(algorithm, &key, &bad),
                "{algorithm:?} header"
            );
            let mut bad = raw.clone();
            let flags = rd_u32(&bad, 16).unwrap() & !header_flags::SIGNED;
            put_u32(&mut bad, 16, flags);
            assert!(!verify_message(algorithm, &key, &bad), "{algorithm:?} flag");
        }
        // CMAC signature placement: the field holds AES-CMAC over
        // the message with the field zeroed and SIGNED set.
        let mut header = Header::new(cmd::ECHO, 7);
        header.process_id = 1;
        let mut raw = Packet {
            header,
            body: vec![4, 0, 0, 0],
        }
        .encode();
        sign_message(SigningAlgorithm::AesCmac, &key, &mut raw).unwrap();
        let mut zeroed = raw.clone();
        zeroed[48..64].fill(0);
        assert_eq!(&raw[48..64], &aes_cmac(&key, &zeroed).unwrap());
        assert!(sign_message(SigningAlgorithm::AesCmac, &key, &mut [0u8; 10]).is_err());
    }

    #[test]
    fn transform_encrypt_decrypt() {
        let key = [0x11u8; 16];
        let mut header = Header::new(cmd::READ, 9);
        header.session_id = 0xABCD;
        let plaintext = Packet {
            header,
            body: encode_read_request(&[7; 16], 0, 4096),
        }
        .encode();
        for cipher in [Cipher::Aes128Ccm, Cipher::Aes128Gcm] {
            let mut nonce = [0u8; 16];
            nonce[..cipher.nonce_len()].fill(0x5a);
            let wire = encrypt_message(cipher, &key, 0xABCD, &nonce, &plaintext).unwrap();
            assert!(is_transform_message(&wire));
            assert_eq!(wire.len(), TRANSFORM_HEADER_LEN + plaintext.len());
            assert_eq!(rd_u32(&wire, 36).unwrap() as usize, plaintext.len());
            assert_eq!(rd_u16(&wire, 42).unwrap(), TRANSFORM_FLAG_ENCRYPTED);
            assert_eq!(rd_u64(&wire, 44).unwrap(), 0xABCD);
            let (session_id, opened) = decrypt_message(cipher, &key, &wire).unwrap();
            assert_eq!(session_id, 0xABCD);
            assert_eq!(opened, plaintext);
            // Tampered ciphertext, tag, AAD (nonce tail / session
            // id), and wrong key are all rejected.
            for at in [TRANSFORM_HEADER_LEN, 4, 35, 51] {
                let mut bad = wire.clone();
                bad[at] ^= 1;
                assert!(
                    decrypt_message(cipher, &key, &bad).is_err(),
                    "{cipher:?} tamper at {at}"
                );
            }
            assert!(decrypt_message(cipher, &[0x12; 16], &wire).is_err());
            // Size field lying about the plaintext length.
            let mut bad = wire.clone();
            put_u32(&mut bad, 36, plaintext.len() as u32 + 1);
            assert!(decrypt_message(cipher, &key, &bad).is_err());
            // Not a transform message at all.
            assert!(decrypt_message(cipher, &key, &plaintext).is_err());
        }
    }

    /// How the mock server corrupts a response, for tamper tests.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Tamper {
        None,
        /// Flip a body byte of the signed final session-setup response.
        FinalSessionSetup,
        /// Send the tree-connect response unsigned.
        UnsignedTreeConnect,
        /// Flip a body byte of the signed CREATE response.
        CreateResponse,
        /// Answer an encrypted request in plaintext.
        PlaintextWhenEncrypted,
        /// Flip a ciphertext byte of an encrypted response.
        EncryptedResponse,
    }

    #[derive(Clone)]
    struct MockConfig {
        dialect: u16,
        security_mode: u16,
        session_flags: u16,
        share_flags: u32,
        /// Cipher/signing IDs to select in 3.1.1 contexts; `None`
        /// omits that context (older-server behaviour).
        cipher_id: Option<u16>,
        signing_id: Option<u16>,
        tamper: Tamper,
    }
    impl Default for MockConfig {
        fn default() -> Self {
            MockConfig {
                dialect: dialect::SMB_3_0_2,
                security_mode: security_mode::SIGNING_ENABLED,
                session_flags: 0,
                share_flags: 0,
                cipher_id: Some(negotiate_context::CIPHER_AES128_GCM),
                signing_id: Some(negotiate_context::SIGNING_AES_CMAC),
                tamper: Tamper::None,
            }
        }
    }

    /// Mock SMB2/3 server: negotiate, NTLM challenge/auth, tree
    /// connect, create, query directory, read, write, close. It
    /// behaves like a signing/encryption-aware server: it chains
    /// the 3.1.1 preauth hash, recovers the exported session key
    /// from the authenticate message, derives the same session
    /// keys, verifies signed requests, decrypts encrypted
    /// requests, and signs/encrypts responses per the negotiated
    /// state. Any client signature/decryption failure panics the
    /// server thread, failing the test on join.
    fn spawn_mock(config: MockConfig) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let server_challenge = [0x11u8; 8];
            let target_info = encode_av_pairs(&[
                AvPair {
                    id: av_id::NB_DOMAIN_NAME,
                    value: utf16le("DOMAIN"),
                },
                AvPair {
                    id: av_id::NB_COMPUTER_NAME,
                    value: utf16le("SERVER"),
                },
                AvPair {
                    id: av_id::TIMESTAMP,
                    value: filetime_now().to_le_bytes().to_vec(),
                },
            ]);
            let guest =
                config.session_flags & (session_flags::IS_GUEST | session_flags::IS_NULL) != 0;
            let signing_on = !guest
                && config.security_mode
                    & (security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED)
                    != 0;
            let algorithm = if config.dialect == dialect::SMB_3_1_1 {
                config
                    .signing_id
                    .and_then(SigningAlgorithm::from_id)
                    .unwrap_or(SigningAlgorithm::AesCmac)
            } else {
                SigningAlgorithm::for_dialect(config.dialect)
            };
            let cipher = if config.dialect == dialect::SMB_3_1_1 {
                config
                    .cipher_id
                    .and_then(Cipher::from_id)
                    .unwrap_or(Cipher::Aes128Ccm)
            } else {
                Cipher::Aes128Ccm
            };
            let mut preauth = [0u8; 64];
            let mut keys: Option<SessionKeys> = None;
            let mut encrypt_session = false;
            let mut encrypt_tree = false;
            let mut ntlm_negotiate_msg: Vec<u8> = Vec::new();
            let mut ntlm_challenge_msg: Vec<u8> = Vec::new();
            loop {
                let raw = match read_framed(&mut stream) {
                    Ok(r) => r,
                    Err(_) => break,
                };
                // Decrypt if needed (client->server key).
                let (raw, was_encrypted) = if is_transform_message(&raw) {
                    let keys = keys.as_ref().expect("encrypted request before keys");
                    let (session_id, plain) = decrypt_message(cipher, &keys.encryption_key, &raw)
                        .expect("server could not decrypt client request");
                    assert_eq!(session_id, 0xABCD);
                    (plain, true)
                } else {
                    (raw, false)
                };
                let packet = Packet::decode(&raw).unwrap();
                let command = packet.header.command;
                // Preauth chain over negotiate/session-setup requests.
                if matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP) {
                    preauth = preauth_hash_update(&preauth, &raw);
                }
                // Verify signed requests; require signing/encryption
                // where the config says they are in force.
                let request_signed = packet.header.flags & header_flags::SIGNED != 0;
                if request_signed {
                    let keys = keys.as_ref().expect("signed request before keys");
                    assert!(
                        verify_message(algorithm, &keys.signing_key, &raw),
                        "server rejected client signature on command {command}"
                    );
                }
                if signing_on
                    && !was_encrypted
                    && !matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP)
                {
                    assert!(
                        request_signed,
                        "unsigned request {command} to signing server"
                    );
                }
                if encrypt_session && !matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP) {
                    assert!(
                        was_encrypted,
                        "plaintext request {command} to encrypting session"
                    );
                }
                if encrypt_tree
                    && !matches!(
                        command,
                        cmd::NEGOTIATE | cmd::SESSION_SETUP | cmd::TREE_CONNECT
                    )
                {
                    assert!(
                        was_encrypted,
                        "plaintext request {command} to encrypting share"
                    );
                }

                let mut header = Header::new(command, packet.header.message_id);
                header.flags = header_flags::SERVER_TO_REDIR;
                header.session_id = packet.header.session_id;
                header.tree_id = packet.header.tree_id;
                let mut final_session_setup = false;
                let body = match command {
                    cmd::NEGOTIATE => {
                        let req = NegotiateRequest::decode(&packet.body).unwrap();
                        assert!(req.dialects.contains(&config.dialect));
                        assert!(req.security_mode & security_mode::SIGNING_ENABLED != 0);
                        assert!(req.capabilities & capabilities::ENCRYPTION != 0);
                        let mut contexts = Vec::new();
                        if config.dialect == dialect::SMB_3_1_1 {
                            assert_eq!(req.contexts.len(), 3);
                            let mut preauth_ctx = Vec::new();
                            preauth_ctx.extend_from_slice(&1u16.to_le_bytes());
                            preauth_ctx.extend_from_slice(&32u16.to_le_bytes());
                            preauth_ctx
                                .extend_from_slice(&negotiate_context::HASH_SHA512.to_le_bytes());
                            preauth_ctx.extend_from_slice(&[0x77u8; 32]);
                            contexts.push((negotiate_context::PREAUTH_INTEGRITY, preauth_ctx));
                            if let Some(id) = config.cipher_id {
                                let mut data = Vec::new();
                                data.extend_from_slice(&1u16.to_le_bytes());
                                data.extend_from_slice(&id.to_le_bytes());
                                contexts.push((negotiate_context::ENCRYPTION, data));
                            }
                            if let Some(id) = config.signing_id {
                                let mut data = Vec::new();
                                data.extend_from_slice(&1u16.to_le_bytes());
                                data.extend_from_slice(&id.to_le_bytes());
                                contexts.push((negotiate_context::SIGNING, data));
                            }
                        }
                        NegotiateResponse {
                            security_mode: config.security_mode,
                            dialect: config.dialect,
                            server_guid: [3; 16],
                            capabilities: capabilities::LARGE_MTU
                                | if config.dialect >= dialect::SMB_3_0 {
                                    capabilities::ENCRYPTION
                                } else {
                                    0
                                },
                            max_transact_size: 65536,
                            max_read_size: 65536,
                            max_write_size: 65536,
                            system_time: filetime_now(),
                            server_start_time: 0,
                            security_buffer: spnego_neg_token_init(b""),
                            contexts,
                        }
                        .encode()
                    }
                    cmd::SESSION_SETUP => {
                        let sec_off = rd_u16(&packet.body, 12).unwrap() as usize;
                        let sec_len = rd_u16(&packet.body, 14).unwrap() as usize;
                        let token =
                            &packet.body[sec_off - HEADER_LEN..sec_off - HEADER_LEN + sec_len];
                        let ntlm = spnego_extract_ntlm(token).unwrap();
                        match rd_u32(&ntlm, 8).unwrap() {
                            1 => {
                                ntlm_negotiate_msg = ntlm.clone();
                                header.status = STATUS_MORE_PROCESSING_REQUIRED;
                                header.session_id = 0xABCD;
                                let challenge = NtlmChallenge {
                                    flags: ntlm_flags::CLIENT_OFFER,
                                    server_challenge,
                                    target_name: "DOMAIN".into(),
                                    target_info: Vec::new(),
                                    target_info_raw: target_info.clone(),
                                };
                                ntlm_challenge_msg = challenge.encode();
                                SessionSetupResponse {
                                    session_flags: 0,
                                    security_buffer: spnego_neg_token_resp(&ntlm_challenge_msg),
                                }
                                .encode()
                            }
                            3 => {
                                // Verify NTProofStr and recover the
                                // exported session key.
                                let nt = read_sec_buffer(&ntlm, 20).unwrap();
                                let blob = &nt[16..];
                                let client_challenge: [u8; 8] = blob[16..24].try_into().unwrap();
                                let timestamp = u64::from_le_bytes(blob[8..16].try_into().unwrap());
                                // Target info as sent in the blob
                                // (client adds MsvAvFlags MIC bit).
                                let blob_target_info = &blob[28..blob.len() - 4];
                                let pairs = parse_av_pairs(blob_target_info).unwrap();
                                let flags_pair = pairs
                                    .iter()
                                    .find(|p| p.id == av_id::FLAGS)
                                    .expect("MsvAvFlags present for MIC");
                                assert!(flags_pair.value[0] & 0x2 != 0, "MIC bit set");
                                let expected = ntlmv2_response(
                                    "alice",
                                    "DOMAIN",
                                    "secret",
                                    &server_challenge,
                                    &client_challenge,
                                    timestamp,
                                    blob_target_info,
                                );
                                assert_eq!(&nt[..16], &expected.nt_response[..16]);
                                let encrypted_key = read_sec_buffer(&ntlm, 52).unwrap();
                                let exported: [u8; 16] = if encrypted_key.is_empty() {
                                    expected.session_base_key
                                } else {
                                    rc4(&expected.session_base_key, &encrypted_key)
                                        .try_into()
                                        .unwrap()
                                };
                                // Verify the NTLMSSP MIC.
                                let mut auth_zeroed = ntlm.clone();
                                let mic = auth_zeroed[72..88].to_vec();
                                auth_zeroed[72..88].fill(0);
                                let mut mic_input = ntlm_negotiate_msg.clone();
                                mic_input.extend_from_slice(&ntlm_challenge_msg);
                                mic_input.extend_from_slice(&auth_zeroed);
                                assert_eq!(
                                    mic,
                                    hmac_md5(&exported, &mic_input).to_vec(),
                                    "NTLM MIC verification"
                                );
                                let preauth_arg =
                                    (config.dialect == dialect::SMB_3_1_1).then_some(&preauth);
                                keys = Some(
                                    derive_session_keys(config.dialect, &exported, preauth_arg)
                                        .unwrap(),
                                );
                                header.session_id = 0xABCD;
                                final_session_setup = true;
                                encrypt_session =
                                    config.session_flags & session_flags::ENCRYPT_DATA != 0;
                                SessionSetupResponse {
                                    session_flags: config.session_flags,
                                    security_buffer: Vec::new(),
                                }
                                .encode()
                            }
                            _ => panic!("unexpected NTLM type"),
                        }
                    }
                    cmd::TREE_CONNECT => {
                        header.tree_id = 5;
                        encrypt_tree = config.share_flags & share_flags::ENCRYPT_DATA != 0;
                        TreeConnectResponse {
                            share_type: share_type::DISK,
                            share_flags: config.share_flags,
                            capabilities: 0,
                            maximal_access: 0x001F_01FF,
                        }
                        .encode()
                    }
                    cmd::CREATE => CreateResponse {
                        oplock_level: 0,
                        create_action: 1,
                        creation_time: 0,
                        last_access_time: 0,
                        last_write_time: 0,
                        change_time: 0,
                        allocation_size: 4096,
                        end_of_file: 5,
                        file_attributes: file_attributes::ARCHIVE,
                        file_id: [7; 16],
                    }
                    .encode(),
                    cmd::QUERY_DIRECTORY => {
                        let entries = vec![
                            DirEntry {
                                name: ".".into(),
                                is_dir: true,
                                size: 0,
                                allocation_size: 0,
                                file_attributes: file_attributes::DIRECTORY,
                                creation_time: 0,
                                last_access_time: 0,
                                last_write_time: 0,
                                change_time: 0,
                                file_index: 0,
                                file_id: Some(1),
                            },
                            DirEntry {
                                name: "hello.txt".into(),
                                is_dir: false,
                                size: 5,
                                allocation_size: 4096,
                                file_attributes: file_attributes::ARCHIVE,
                                creation_time: 0,
                                last_access_time: 0,
                                last_write_time: filetime_now(),
                                change_time: 0,
                                file_index: 1,
                                file_id: Some(2),
                            },
                        ];
                        header.status = STATUS_NO_MORE_FILES;
                        encode_query_directory_response(&encode_dir_entries_id_both(&entries))
                    }
                    cmd::READ => ReadResponse {
                        data: b"hello".to_vec(),
                        data_remaining: 0,
                    }
                    .encode(),
                    cmd::WRITE => {
                        let len = rd_u32(&packet.body, 4).unwrap();
                        WriteResponse {
                            count: len,
                            remaining: 0,
                        }
                        .encode()
                    }
                    cmd::CLOSE => {
                        let mut body = vec![0u8; 60];
                        put_u16(&mut body, 0, 60);
                        body
                    }
                    cmd::QUERY_INFO => {
                        // body[3] = file info class
                        let output = match packet.body[3] {
                            file_info_class::BASIC => FileBasicInfo {
                                creation_time: filetime_now(),
                                last_access_time: filetime_now(),
                                last_write_time: filetime_now(),
                                change_time: filetime_now(),
                                file_attributes: file_attributes::ARCHIVE,
                            }
                            .encode(),
                            file_info_class::STANDARD => FileStandardInfo {
                                allocation_size: 4096,
                                end_of_file: 5,
                                number_of_links: 1,
                                delete_pending: false,
                                is_dir: false,
                            }
                            .encode(),
                            other => panic!("unexpected query info class {other}"),
                        };
                        encode_query_info_response(&output)
                    }
                    cmd::SET_INFO => {
                        // Validate the buffer shape per class, like a
                        // real server would reject malformed info.
                        let class = packet.body[3];
                        let buf_len = rd_u32(&packet.body, 4).unwrap() as usize;
                        let buf_off = rd_u16(&packet.body, 8).unwrap() as usize;
                        let buffer =
                            &packet.body[buf_off - HEADER_LEN..buf_off - HEADER_LEN + buf_len];
                        match class {
                            file_info_class::RENAME => {
                                let (replace, name) = decode_rename_info(buffer).unwrap();
                                assert!(!replace);
                                assert_eq!(name, "renamed.txt");
                            }
                            file_info_class::DISPOSITION => {
                                assert_eq!(buffer, [1]);
                            }
                            file_info_class::END_OF_FILE => {
                                assert_eq!(u64::from_le_bytes(buffer.try_into().unwrap()), 3);
                            }
                            other => panic!("unexpected set info class {other}"),
                        }
                        let mut body = vec![0u8; 2];
                        put_u16(&mut body, 0, 2);
                        body
                    }
                    cmd::FLUSH => {
                        let mut body = vec![0u8; 4];
                        put_u16(&mut body, 0, 4);
                        body
                    }
                    cmd::ECHO => encode_echo_request(),
                    other => panic!("unexpected command {other}"),
                };
                let mut raw_response = Packet { header, body }.encode();
                // Preauth chain over negotiate and non-final
                // session-setup responses (exact bytes sent, before
                // any signing — those legs are never signed).
                if command == cmd::NEGOTIATE
                    || (command == cmd::SESSION_SETUP && !final_session_setup)
                {
                    preauth = preauth_hash_update(&preauth, &raw_response);
                }
                let encrypt_response = keys.is_some()
                    && !guest
                    && (was_encrypted
                        || (encrypt_session && command != cmd::SESSION_SETUP)
                        || (encrypt_tree && command != cmd::TREE_CONNECT));
                let sign_response = keys.is_some()
                    && !guest
                    && !encrypt_response
                    && (final_session_setup
                        || request_signed
                        || (signing_on && !matches!(command, cmd::NEGOTIATE | cmd::SESSION_SETUP)));
                let mut wire =
                    if encrypt_response && config.tamper != Tamper::PlaintextWhenEncrypted {
                        let keys = keys.as_ref().unwrap();
                        let mut nonce = [0u8; 16];
                        nonce[..cipher.nonce_len()].fill(0x33);
                        // Server->client key.
                        encrypt_message(cipher, &keys.decryption_key, 0xABCD, &nonce, &raw_response)
                            .unwrap()
                    } else {
                        if sign_response {
                            let keys = keys.as_ref().unwrap();
                            sign_message(algorithm, &keys.signing_key, &mut raw_response).unwrap();
                        }
                        raw_response
                    };
                // Tampering, after signing/encryption.
                match config.tamper {
                    Tamper::FinalSessionSetup if final_session_setup => {
                        let at = wire.len() - 1;
                        wire[at] ^= 1;
                    }
                    Tamper::UnsignedTreeConnect if command == cmd::TREE_CONNECT => {
                        let flags = rd_u32(&wire, 16).unwrap() & !header_flags::SIGNED;
                        put_u32(&mut wire, 16, flags);
                        wire[48..64].fill(0);
                    }
                    Tamper::CreateResponse if command == cmd::CREATE => {
                        let at = wire.len() - 1;
                        wire[at] ^= 1;
                    }
                    Tamper::EncryptedResponse if encrypt_response && command == cmd::CREATE => {
                        let at = wire.len() - 1;
                        wire[at] ^= 1;
                    }
                    _ => {}
                }
                stream.write_all(&frame_message(&wire)).unwrap();
            }
        });
        (port, handle)
    }

    fn creds() -> NtlmCredentials {
        NtlmCredentials {
            user: "alice".into(),
            domain: "DOMAIN".into(),
            password: "secret".into(),
            workstation: "WS1".into(),
        }
    }

    /// Connect + negotiate + session setup + tree connect.
    fn login(port: u16, options: SmbOptions) -> SmbResult<SmbClient> {
        let mut client = SmbClient::connect_with_options("127.0.0.1", port, options)?;
        client.negotiate()?;
        client.session_setup(&creds())?;
        client.tree_connect("\\\\SERVER\\share")?;
        Ok(client)
    }

    #[test]
    fn mock_server_end_to_end() {
        // SMB 3.0.2 with signing enabled: every post-auth message is
        // AES-CMAC signed in both directions (the mock asserts the
        // client's signatures and signs its responses).
        let (port, server) = spawn_mock(MockConfig::default());
        let mut client = login(port, SmbOptions::default()).unwrap();
        assert_eq!(client.server.as_ref().unwrap().dialect, dialect::SMB_3_0_2);
        assert_eq!(client.signing_algorithm(), Some(SigningAlgorithm::AesCmac));
        assert!(client.signing_active());
        assert!(!client.encryption_active());
        assert_eq!(client.session_id, 0xABCD);
        assert_eq!(client.tree_id, 5);
        let entries = client.list("").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(entries[0].size, 5);
        assert_eq!(client.read_file("hello.txt").unwrap(), b"hello");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn signing_required_311_preauth_end_to_end() {
        // Hardened server: signing required, SMB 3.1.1. The final
        // session-setup response signature only verifies if both
        // sides chained the same preauth hash; the mock likewise
        // verifies every client signature with the derived key.
        let config = MockConfig {
            dialect: dialect::SMB_3_1_1,
            security_mode: security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let options = SmbOptions {
            require_signing: true,
            require_encryption: false,
        };
        let mut client = login(port, options).unwrap();
        assert_eq!(client.signing_algorithm(), Some(SigningAlgorithm::AesCmac));
        assert_eq!(client.cipher(), Some(Cipher::Aes128Gcm));
        assert!(client.signing_active());
        let entries = client.list("").unwrap();
        assert_eq!(entries[0].name, "hello.txt");
        client.write_file("hello.txt", b"hello world").unwrap();
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn signing_algorithms_end_to_end() {
        // HMAC-SHA256 on 2.1, AES-GMAC and HMAC-SHA256 negotiated
        // on 3.1.1, and a 3.1.1 server that omits the signing
        // context entirely (AES-CMAC default).
        let cases = [
            (
                MockConfig {
                    dialect: dialect::SMB_2_1,
                    security_mode: security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED,
                    ..MockConfig::default()
                },
                SigningAlgorithm::HmacSha256,
            ),
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    signing_id: Some(negotiate_context::SIGNING_AES_GMAC),
                    ..MockConfig::default()
                },
                SigningAlgorithm::AesGmac,
            ),
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    signing_id: Some(negotiate_context::SIGNING_HMAC_SHA256),
                    ..MockConfig::default()
                },
                SigningAlgorithm::HmacSha256,
            ),
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    signing_id: None,
                    cipher_id: None,
                    ..MockConfig::default()
                },
                SigningAlgorithm::AesCmac,
            ),
        ];
        for (config, expected) in cases {
            let (port, server) = spawn_mock(config);
            let mut client = login(port, SmbOptions::default()).unwrap();
            assert_eq!(client.signing_algorithm(), Some(expected));
            assert!(client.signing_active());
            assert_eq!(client.list("").unwrap()[0].name, "hello.txt");
            drop(client);
            server.join().unwrap();
        }
    }

    #[test]
    fn encryption_session_311_gcm_end_to_end() {
        // Server requires session encryption (AES-128-GCM): tree
        // connect onward is transform-encrypted in both directions
        // (the mock asserts/decrypts; plaintext would panic it).
        let config = MockConfig {
            dialect: dialect::SMB_3_1_1,
            security_mode: security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED,
            session_flags: session_flags::ENCRYPT_DATA,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let options = SmbOptions {
            require_signing: false,
            require_encryption: true,
        };
        let mut client = login(port, options).unwrap();
        assert_eq!(client.cipher(), Some(Cipher::Aes128Gcm));
        assert!(client.encryption_active());
        assert_eq!(client.list("").unwrap()[0].name, "hello.txt");
        assert_eq!(client.read_file("hello.txt").unwrap(), b"hello");
        client.write_file("hello.txt", b"hello world").unwrap();
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn encryption_share_302_ccm_end_to_end() {
        // Share-level encryption on 3.0.2 (AES-128-CCM): tree
        // connect is signed plaintext, everything after it on the
        // tree is encrypted.
        let config = MockConfig {
            share_flags: share_flags::ENCRYPT_DATA,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let mut client = login(port, SmbOptions::default()).unwrap();
        assert_eq!(client.cipher(), Some(Cipher::Aes128Ccm));
        assert!(client.encryption_active());
        assert_eq!(client.list("").unwrap()[0].name, "hello.txt");
        assert_eq!(client.read_file("hello.txt").unwrap(), b"hello");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn require_encryption_client_side_end_to_end() {
        // Client requires encryption; server supports the cipher
        // but does not set the encrypt-data flag. We encrypt from
        // tree connect on and the server decrypts/replies encrypted.
        let config = MockConfig {
            dialect: dialect::SMB_3_1_1,
            cipher_id: Some(negotiate_context::CIPHER_AES128_CCM),
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        // The mock only encrypts responses to encrypted requests
        // (or when its session/share flags say so), which is the
        // spec behaviour this exercises.
        let options = SmbOptions {
            require_signing: false,
            require_encryption: true,
        };
        let mut client = login(port, options).unwrap();
        assert!(client.encryption_active());
        assert_eq!(client.list("").unwrap()[0].name, "hello.txt");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn tamper_rejection() {
        // Each corruption must surface as an integrity error at the
        // stage it targets, not as accepted data.
        let cases: [(MockConfig, SmbOptions, &str); 5] = [
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    tamper: Tamper::FinalSessionSetup,
                    ..MockConfig::default()
                },
                SmbOptions::default(),
                "session setup",
            ),
            (
                MockConfig {
                    tamper: Tamper::UnsignedTreeConnect,
                    ..MockConfig::default()
                },
                SmbOptions::default(),
                "tree connect",
            ),
            (
                MockConfig {
                    tamper: Tamper::CreateResponse,
                    ..MockConfig::default()
                },
                SmbOptions::default(),
                "list",
            ),
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    session_flags: session_flags::ENCRYPT_DATA,
                    tamper: Tamper::PlaintextWhenEncrypted,
                    ..MockConfig::default()
                },
                SmbOptions::default(),
                "tree connect",
            ),
            (
                MockConfig {
                    dialect: dialect::SMB_3_1_1,
                    session_flags: session_flags::ENCRYPT_DATA,
                    tamper: Tamper::EncryptedResponse,
                    ..MockConfig::default()
                },
                SmbOptions::default(),
                "list",
            ),
        ];
        for (config, options, stage) in cases {
            let (port, server) = spawn_mock(config);
            let mut client = SmbClient::connect_with_options("127.0.0.1", port, options).unwrap();
            client.negotiate().unwrap();
            let result = (|| -> SmbResult<()> {
                client.session_setup(&creds())?;
                if stage == "session setup" {
                    return Ok(());
                }
                client.tree_connect("\\\\SERVER\\share")?;
                if stage == "tree connect" {
                    return Ok(());
                }
                client.list("")?;
                Ok(())
            })();
            assert!(
                matches!(result, Err(SmbError::Integrity(_))),
                "tamper at {stage}: expected integrity error, got {result:?}"
            );
            drop(client);
            server.join().unwrap();
        }
    }

    #[test]
    fn guest_and_require_policy() {
        // Guest session + signing required by the server: reject.
        let config = MockConfig {
            security_mode: security_mode::SIGNING_ENABLED | security_mode::SIGNING_REQUIRED,
            session_flags: session_flags::IS_GUEST,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let mut client = SmbClient::connect("127.0.0.1", port).unwrap();
        client.negotiate().unwrap();
        assert!(matches!(
            client.session_setup(&creds()),
            Err(SmbError::Integrity(_))
        ));
        drop(client);
        server.join().unwrap();

        // Guest session + signing disabled everywhere: allowed,
        // unsigned, and reported as such.
        let config = MockConfig {
            security_mode: 0,
            session_flags: session_flags::IS_GUEST,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let mut client = login(port, SmbOptions::default()).unwrap();
        assert!(!client.signing_active());
        assert!(!client.encryption_active());
        assert_eq!(client.list("").unwrap()[0].name, "hello.txt");
        drop(client);
        server.join().unwrap();

        // Client requires signing but the server disables it:
        // negotiate fails rather than silently downgrading.
        let config = MockConfig {
            security_mode: 0,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let mut client = SmbClient::connect_with_options(
            "127.0.0.1",
            port,
            SmbOptions {
                require_signing: true,
                require_encryption: false,
            },
        )
        .unwrap();
        assert!(matches!(client.negotiate(), Err(SmbError::Integrity(_))));
        drop(client);
        server.join().unwrap();

        // Client requires encryption but the dialect is 2.1:
        // negotiate fails.
        let config = MockConfig {
            dialect: dialect::SMB_2_1,
            ..MockConfig::default()
        };
        let (port, server) = spawn_mock(config);
        let mut client = SmbClient::connect_with_options(
            "127.0.0.1",
            port,
            SmbOptions {
                require_signing: false,
                require_encryption: true,
            },
        )
        .unwrap();
        assert!(matches!(client.negotiate(), Err(SmbError::Integrity(_))));
        drop(client);
        server.join().unwrap();
    }
    #[test]
    fn info_codecs_roundtrip() {
        let (replace, name) =
            decode_rename_info(&encode_rename_info("dir\\new.txt", true)).unwrap();
        assert!(replace);
        assert_eq!(name, "dir\\new.txt");
        let basic = FileBasicInfo {
            creation_time: 1,
            last_access_time: 2,
            last_write_time: 3,
            change_time: 4,
            file_attributes: file_attributes::DIRECTORY,
        };
        assert_eq!(FileBasicInfo::decode(&basic.encode()).unwrap(), basic);
        assert!(basic.is_dir());
        let standard = FileStandardInfo {
            allocation_size: 4096,
            end_of_file: 5,
            number_of_links: 1,
            delete_pending: false,
            is_dir: false,
        };
        assert_eq!(
            FileStandardInfo::decode(&standard.encode()).unwrap(),
            standard
        );
        assert!(decode_query_info_response(&[0, 0]).is_err());
        assert!(FileBasicInfo::decode(&[0; 8]).is_err());
    }

    #[test]
    fn query_set_info_flush_echo_end_to_end() {
        let (port, server) = spawn_mock(MockConfig::default());
        let mut client = login(port, SmbOptions::default()).unwrap();
        client.echo().unwrap();
        let stat = client.stat("hello.txt").unwrap();
        assert_eq!(stat.size(), 5);
        assert!(!stat.is_dir());
        assert!(stat.basic.modified_unix() > 0);
        client.rename("hello.txt", "renamed.txt", false).unwrap();
        client.truncate("renamed.txt", 3).unwrap();
        client.delete_path("renamed.txt", false).unwrap();
        client.mkdir("newdir").unwrap();
        // Flush on an open handle.
        let created = client
            .create(&CreateRequest::open_read("hello.txt"))
            .unwrap();
        client.flush(&created.file_id).unwrap();
        client.close(&created.file_id).unwrap();
        drop(client);
        server.join().unwrap();
    }
}
