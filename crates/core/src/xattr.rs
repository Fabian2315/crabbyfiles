//! Native extended attributes (xattrs) service: the metadata other
//! file managers actually store on the file, as opposed to our
//! sidecar tags/ratings in [`crate::library`].
//!
//! What lives here:
//! - A small backend trait ([`XattrBackend`]) with a real OS backend
//!   (Linux `l*xattr`, macOS `*xattr` with `XATTR_NOFOLLOW`, direct
//!   FFI like [`crate::watch`]; Windows reports honest
//!   [`XattrError::Unsupported`] because NTFS alternate data streams
//!   are not name/value xattrs and pretending otherwise would corrupt
//!   data) and an in-memory backend for tests and dry runs.
//! - Snapshots ([`XattrSnapshot`]) with namespace classification,
//!   human decoding (UTF-8 text, binary plist, hex), diffing, and a
//!   copy/apply plan with per-attribute outcomes — the "preserve
//!   metadata on copy" path Explorer/Finder users expect.
//! - Interop decoders/encoders for the attributes real tools write:
//!   Finder tags (`com.apple.metadata:_kMDItemUserTags`, a binary
//!   plist of `"Name\n<color>"` strings), the Finder color label in
//!   `com.apple.FinderInfo`, download provenance
//!   (`com.apple.metadata:kMDItemWhereFroms`), Gatekeeper quarantine
//!   (`com.apple.quarantine`), freedesktop `user.xdg.tags` /
//!   `user.xdg.comment`, Samba `user.DOSATTRIB`, and
//!   `user.checksum.sha256`.
//! - A minimal binary-plist (bplist00) reader/writer, enough for the
//!   Finder attributes above and reusable for `.savedSearch` work.
//!   Hostile-input bounded: object count, depth, and string sizes are
//!   capped and every offset is checked.
//!
//! Safety rules, enforced in the service layer (not left to the UI):
//! writes to `security.*`, `system.*`, and `trusted.*` are refused;
//! removing `com.apple.quarantine` needs an explicit opt-in flag
//! (that is the Gatekeeper bypass, so it is never a side effect);
//! names and values are size-capped; symlinks are never followed
//! (the `l*` / `NOFOLLOW` variants), so tagging a link tags the link.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Largest single xattr value we will read or write (1 MiB). Real
/// filesystems cap far lower (ext4 ~4 KiB inline, APFS ~380 KiB);
/// anything bigger is hostile or a stream, not metadata.
pub const MAX_XATTR_VALUE: usize = 1024 * 1024;
/// Most attributes listed for one file before we call it hostile.
pub const MAX_XATTRS_PER_FILE: usize = 512;
/// Longest attribute name accepted (Linux caps at 255 bytes).
pub const MAX_XATTR_NAME: usize = 255;

#[derive(Debug)]
pub enum XattrError {
    Io(io::Error),
    /// This platform/filesystem has no name/value xattrs.
    Unsupported(String),
    /// Refused for a stated safety or validity reason.
    Refused(String),
    /// The named attribute does not exist on the file.
    NotFound(String),
    /// The caller's progress callback cancelled the operation;
    /// nothing was written by the cancelled step.
    Cancelled,
}

impl fmt::Display for XattrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XattrError::Io(e) => write!(f, "{e}"),
            XattrError::Unsupported(why) => write!(f, "extended attributes unsupported: {why}"),
            XattrError::Refused(why) => write!(f, "refused: {why}"),
            XattrError::NotFound(name) => write!(f, "no such extended attribute: {name}"),
            XattrError::Cancelled => write!(f, "cancelled"),
        }
    }
}
impl std::error::Error for XattrError {}
impl From<io::Error> for XattrError {
    fn from(e: io::Error) -> Self {
        XattrError::Io(e)
    }
}

pub type XattrResult<T> = Result<T, XattrError>;

/// Namespace an attribute name belongs to, for display and for the
/// write policy. Classification is by well-known prefix; unknown
/// names are `Other` and writable (they are the user's own data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrNamespace {
    /// Linux `user.*` — free-form user metadata.
    User,
    /// macOS `com.apple.*` — Finder/Gatekeeper/Spotlight metadata.
    Apple,
    /// `security.*` (capabilities, SELinux labels). Read-only here.
    Security,
    /// `system.*` (POSIX ACLs, NFSv4 ACLs). Read-only here.
    System,
    /// `trusted.*` (root-only). Read-only here.
    Trusted,
    /// Anything else (e.g. `org.freedesktop.*`, app-private names).
    Other,
}

pub fn namespace_of(name: &str) -> XattrNamespace {
    if name.starts_with("user.") {
        XattrNamespace::User
    } else if name.starts_with("com.apple.") {
        XattrNamespace::Apple
    } else if name.starts_with("security.") {
        XattrNamespace::Security
    } else if name.starts_with("system.") {
        XattrNamespace::System
    } else if name.starts_with("trusted.") {
        XattrNamespace::Trusted
    } else {
        XattrNamespace::Other
    }
}

impl XattrNamespace {
    pub fn label(self) -> &'static str {
        match self {
            XattrNamespace::User => "User",
            XattrNamespace::Apple => "Apple / Finder",
            XattrNamespace::Security => "Security",
            XattrNamespace::System => "System",
            XattrNamespace::Trusted => "Trusted",
            XattrNamespace::Other => "Other",
        }
    }
    /// Whether the service layer will write/remove names in this
    /// namespace. Security/system/trusted attributes encode access
    /// control; a file manager must not silently rewrite them.
    pub fn writable(self) -> bool {
        matches!(
            self,
            XattrNamespace::User | XattrNamespace::Apple | XattrNamespace::Other
        )
    }
}

/// Finder tag color, as stored after the `\n` in
/// `_kMDItemUserTags` entries and in the FinderInfo label bits.
/// `None` is a plain (uncolored) tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TagColor {
    None = 0,
    Gray = 1,
    Green = 2,
    Purple = 3,
    Blue = 4,
    Yellow = 5,
    Red = 6,
    Orange = 7,
}

impl TagColor {
    pub fn from_index(i: u8) -> TagColor {
        match i {
            1 => TagColor::Gray,
            2 => TagColor::Green,
            3 => TagColor::Purple,
            4 => TagColor::Blue,
            5 => TagColor::Yellow,
            6 => TagColor::Red,
            7 => TagColor::Orange,
            _ => TagColor::None,
        }
    }
    pub fn index(self) -> u8 {
        self as u8
    }
    pub fn label(self) -> &'static str {
        match self {
            TagColor::None => "None",
            TagColor::Gray => "Gray",
            TagColor::Green => "Green",
            TagColor::Purple => "Purple",
            TagColor::Blue => "Blue",
            TagColor::Yellow => "Yellow",
            TagColor::Red => "Red",
            TagColor::Orange => "Orange",
        }
    }
    /// sRGB swatch for UI dots (Finder's approximate label colors).
    pub fn rgb(self) -> Option<(u8, u8, u8)> {
        match self {
            TagColor::None => None,
            TagColor::Gray => Some((142, 142, 147)),
            TagColor::Green => Some((52, 199, 89)),
            TagColor::Purple => Some((175, 82, 222)),
            TagColor::Blue => Some((0, 122, 255)),
            TagColor::Yellow => Some((255, 204, 0)),
            TagColor::Red => Some((255, 59, 48)),
            TagColor::Orange => Some((255, 149, 0)),
        }
    }
}

/// One Finder tag: a name plus its color.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinderTag {
    pub name: String,
    pub color: TagColor,
}

/// Well-known attribute names, spelled once.
pub mod names {
    pub const FINDER_TAGS: &str = "com.apple.metadata:_kMDItemUserTags";
    pub const FINDER_INFO: &str = "com.apple.FinderInfo";
    pub const WHERE_FROM: &str = "com.apple.metadata:kMDItemWhereFroms";
    pub const QUARANTINE: &str = "com.apple.quarantine";
    pub const XDG_TAGS: &str = "user.xdg.tags";
    pub const XDG_COMMENT: &str = "user.xdg.comment";
    pub const XDG_ORIGIN_URL: &str = "user.xdg.origin.url";
    pub const XDG_REFERRER_URL: &str = "user.xdg.referrer.url";
    pub const DOS_ATTRIB: &str = "user.DOSATTRIB";
    pub const MIME_TYPE: &str = "user.mime_type";
    pub const CHECKSUM_SHA256: &str = "user.checksum.sha256";
}

/// Validate an attribute name for writing. Rules are the union of
/// Linux and macOS constraints so a name we accept is portable:
/// non-empty, <=255 bytes, no NUL or `/`, no leading/trailing space,
/// and on Linux-style names a known namespace prefix is required by
/// the kernel — we only enforce that when `require_linux_namespace`
/// (the OS backend reports the kernel's own error otherwise).
pub fn validate_name(name: &str) -> XattrResult<()> {
    if name.is_empty() {
        return Err(XattrError::Refused("attribute name is empty".into()));
    }
    if name.len() > MAX_XATTR_NAME {
        return Err(XattrError::Refused(format!(
            "attribute name is {} bytes (max {MAX_XATTR_NAME})",
            name.len()
        )));
    }
    if name.contains('\0') || name.contains('/') {
        return Err(XattrError::Refused(
            "attribute name must not contain NUL or '/'".into(),
        ));
    }
    if name.trim() != name {
        return Err(XattrError::Refused(
            "attribute name must not start or end with space".into(),
        ));
    }
    if name.chars().any(crate::dup_detect::is_hostile_char) {
        return Err(XattrError::Refused(
            "attribute name must not contain control or format characters".into(),
        ));
    }
    Ok(())
}

fn validate_value(value: &[u8]) -> XattrResult<()> {
    if value.len() > MAX_XATTR_VALUE {
        return Err(XattrError::Refused(format!(
            "attribute value is {} bytes (max {MAX_XATTR_VALUE})",
            value.len()
        )));
    }
    Ok(())
}

/// Storage backend. Implementations must not follow symlinks.
pub trait XattrBackend {
    fn list(&self, path: &Path) -> XattrResult<Vec<String>>;
    fn get(&self, path: &Path, name: &str) -> XattrResult<Option<Vec<u8>>>;
    fn set(&self, path: &Path, name: &str, value: &[u8]) -> XattrResult<()>;
    fn remove(&self, path: &Path, name: &str) -> XattrResult<()>;
    /// Human name for status lines ("Linux l*xattr", "in-memory").
    fn describe(&self) -> &'static str;
}

/// In-memory backend: tests, dry-run plans, and platforms without
/// xattrs where the UI still wants to show the model honestly.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    pub files: std::cell::RefCell<BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
}

impl MemoryBackend {
    pub fn new() -> MemoryBackend {
        MemoryBackend::default()
    }
    /// Seed one attribute (test/dry-run helper, bypasses policy).
    pub fn seed(&self, path: &Path, name: &str, value: Vec<u8>) {
        self.files
            .borrow_mut()
            .entry(path.to_path_buf())
            .or_default()
            .insert(name.to_string(), value);
    }
}

impl XattrBackend for MemoryBackend {
    fn list(&self, path: &Path) -> XattrResult<Vec<String>> {
        Ok(self
            .files
            .borrow()
            .get(path)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default())
    }
    fn get(&self, path: &Path, name: &str) -> XattrResult<Option<Vec<u8>>> {
        Ok(self
            .files
            .borrow()
            .get(path)
            .and_then(|m| m.get(name).cloned()))
    }
    fn set(&self, path: &Path, name: &str, value: &[u8]) -> XattrResult<()> {
        self.seed(path, name, value.to_vec());
        Ok(())
    }
    fn remove(&self, path: &Path, name: &str) -> XattrResult<()> {
        let mut files = self.files.borrow_mut();
        match files.get_mut(path).and_then(|m| m.remove(name)) {
            Some(_) => Ok(()),
            None => Err(XattrError::NotFound(name.to_string())),
        }
    }
    fn describe(&self) -> &'static str {
        "in-memory"
    }
}

/// The real OS backend for this platform.
pub struct OsBackend;

impl XattrBackend for OsBackend {
    fn list(&self, path: &Path) -> XattrResult<Vec<String>> {
        os::list(path)
    }
    fn get(&self, path: &Path, name: &str) -> XattrResult<Option<Vec<u8>>> {
        os::get(path, name)
    }
    fn set(&self, path: &Path, name: &str, value: &[u8]) -> XattrResult<()> {
        os::set(path, name, value)
    }
    fn remove(&self, path: &Path, name: &str) -> XattrResult<()> {
        os::remove(path, name)
    }
    fn describe(&self) -> &'static str {
        os::DESCRIBE
    }
}

/// Whether this platform has a real xattr backend at all (the UI
/// hides/disables the surface with this reason instead of failing
/// per-file).
pub fn os_backend_support() -> Result<&'static str, &'static str> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(os::DESCRIBE)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(
            "NTFS alternate data streams are not name/value extended attributes; \
             CrabbyFiles will not pretend they are",
        )
    }
}

// ---- OS backends (direct FFI, no crates) ---------------------------

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    pub const DESCRIBE: &str = "Linux l*xattr (symlinks not followed)";

    extern "C" {
        fn llistxattr(path: *const u8, list: *mut u8, size: usize) -> isize;
        fn lgetxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> isize;
        fn lsetxattr(
            path: *const u8,
            name: *const u8,
            value: *const u8,
            size: usize,
            flags: i32,
        ) -> i32;
        fn lremovexattr(path: *const u8, name: *const u8) -> i32;
    }

    fn cpath(path: &Path) -> XattrResult<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| XattrError::Refused("path contains NUL".into()))
    }
    fn cname(name: &str) -> XattrResult<CString> {
        CString::new(name).map_err(|_| XattrError::Refused("name contains NUL".into()))
    }
    fn last_err() -> XattrError {
        let e = io::Error::last_os_error();
        // ENOTSUP (95) / EOPNOTSUPP: filesystem has no xattrs.
        if e.raw_os_error() == Some(95) {
            XattrError::Unsupported("filesystem does not support extended attributes".into())
        } else {
            XattrError::Io(e)
        }
    }

    pub fn list(path: &Path) -> XattrResult<Vec<String>> {
        let p = cpath(path)?;
        // Size probe, then read; retry once if it grew (ERANGE=34).
        for _ in 0..2 {
            let need = unsafe { llistxattr(p.as_ptr().cast(), std::ptr::null_mut(), 0) };
            if need < 0 {
                return Err(last_err());
            }
            if need == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0u8; need as usize];
            let got = unsafe { llistxattr(p.as_ptr().cast(), buf.as_mut_ptr(), buf.len()) };
            if got < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(34) {
                    continue;
                }
                return Err(last_err());
            }
            buf.truncate(got as usize);
            return Ok(buf
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect());
        }
        Err(XattrError::Refused("attribute list kept growing".into()))
    }

    pub fn get(path: &Path, name: &str) -> XattrResult<Option<Vec<u8>>> {
        let (p, n) = (cpath(path)?, cname(name)?);
        for _ in 0..2 {
            let need = unsafe {
                lgetxattr(
                    p.as_ptr().cast(),
                    n.as_ptr().cast(),
                    std::ptr::null_mut(),
                    0,
                )
            };
            if need < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(61) {
                    // ENODATA: attribute absent.
                    return Ok(None);
                }
                return Err(last_err());
            }
            if need as usize > MAX_XATTR_VALUE {
                return Err(XattrError::Refused(format!(
                    "attribute {name} is {need} bytes (max {MAX_XATTR_VALUE})"
                )));
            }
            let mut buf = vec![0u8; need as usize];
            let got = unsafe {
                lgetxattr(
                    p.as_ptr().cast(),
                    n.as_ptr().cast(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if got < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(34) {
                    continue;
                }
                return Err(last_err());
            }
            buf.truncate(got as usize);
            return Ok(Some(buf));
        }
        Err(XattrError::Refused("attribute value kept growing".into()))
    }

    pub fn set(path: &Path, name: &str, value: &[u8]) -> XattrResult<()> {
        let (p, n) = (cpath(path)?, cname(name)?);
        let rc = unsafe {
            lsetxattr(
                p.as_ptr().cast(),
                n.as_ptr().cast(),
                value.as_ptr(),
                value.len(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_err())
        }
    }

    pub fn remove(path: &Path, name: &str) -> XattrResult<()> {
        let (p, n) = (cpath(path)?, cname(name)?);
        let rc = unsafe { lremovexattr(p.as_ptr().cast(), n.as_ptr().cast()) };
        if rc == 0 {
            Ok(())
        } else if io::Error::last_os_error().raw_os_error() == Some(61) {
            Err(XattrError::NotFound(name.to_string()))
        } else {
            Err(last_err())
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    pub const DESCRIBE: &str = "macOS xattr (XATTR_NOFOLLOW)";
    const XATTR_NOFOLLOW: i32 = 0x0001;

    extern "C" {
        fn listxattr(path: *const u8, namebuf: *mut u8, size: usize, options: i32) -> isize;
        fn getxattr(
            path: *const u8,
            name: *const u8,
            value: *mut u8,
            size: usize,
            position: u32,
            options: i32,
        ) -> isize;
        fn setxattr(
            path: *const u8,
            name: *const u8,
            value: *const u8,
            size: usize,
            position: u32,
            options: i32,
        ) -> i32;
        fn removexattr(path: *const u8, name: *const u8, options: i32) -> i32;
    }

    fn cpath(path: &Path) -> XattrResult<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| XattrError::Refused("path contains NUL".into()))
    }
    fn cname(name: &str) -> XattrResult<CString> {
        CString::new(name).map_err(|_| XattrError::Refused("name contains NUL".into()))
    }
    fn last_err() -> XattrError {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(45) {
            // ENOTSUP
            XattrError::Unsupported("filesystem does not support extended attributes".into())
        } else {
            XattrError::Io(e)
        }
    }

    pub fn list(path: &Path) -> XattrResult<Vec<String>> {
        let p = cpath(path)?;
        for _ in 0..2 {
            let need =
                unsafe { listxattr(p.as_ptr().cast(), std::ptr::null_mut(), 0, XATTR_NOFOLLOW) };
            if need < 0 {
                return Err(last_err());
            }
            if need == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0u8; need as usize];
            let got = unsafe {
                listxattr(
                    p.as_ptr().cast(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    XATTR_NOFOLLOW,
                )
            };
            if got < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(34) {
                    continue;
                }
                return Err(last_err());
            }
            buf.truncate(got as usize);
            return Ok(buf
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect());
        }
        Err(XattrError::Refused("attribute list kept growing".into()))
    }

    pub fn get(path: &Path, name: &str) -> XattrResult<Option<Vec<u8>>> {
        let (p, n) = (cpath(path)?, cname(name)?);
        for _ in 0..2 {
            let need = unsafe {
                getxattr(
                    p.as_ptr().cast(),
                    n.as_ptr().cast(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    XATTR_NOFOLLOW,
                )
            };
            if need < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(93) {
                    // ENOATTR
                    return Ok(None);
                }
                return Err(last_err());
            }
            if need as usize > MAX_XATTR_VALUE {
                return Err(XattrError::Refused(format!(
                    "attribute {name} is {need} bytes (max {MAX_XATTR_VALUE})"
                )));
            }
            let mut buf = vec![0u8; need as usize];
            let got = unsafe {
                getxattr(
                    p.as_ptr().cast(),
                    n.as_ptr().cast(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    0,
                    XATTR_NOFOLLOW,
                )
            };
            if got < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(34) {
                    continue;
                }
                return Err(last_err());
            }
            buf.truncate(got as usize);
            return Ok(Some(buf));
        }
        Err(XattrError::Refused("attribute value kept growing".into()))
    }

    pub fn set(path: &Path, name: &str, value: &[u8]) -> XattrResult<()> {
        let (p, n) = (cpath(path)?, cname(name)?);
        let rc = unsafe {
            setxattr(
                p.as_ptr().cast(),
                n.as_ptr().cast(),
                value.as_ptr(),
                value.len(),
                0,
                XATTR_NOFOLLOW,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_err())
        }
    }

    pub fn remove(path: &Path, name: &str) -> XattrResult<()> {
        let (p, n) = (cpath(path)?, cname(name)?);
        let rc = unsafe { removexattr(p.as_ptr().cast(), n.as_ptr().cast(), XATTR_NOFOLLOW) };
        if rc == 0 {
            Ok(())
        } else if io::Error::last_os_error().raw_os_error() == Some(93) {
            Err(XattrError::NotFound(name.to_string()))
        } else {
            Err(last_err())
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod os {
    use super::*;
    pub const DESCRIBE: &str = "unsupported on this platform";
    fn unsupported<T>() -> XattrResult<T> {
        Err(XattrError::Unsupported(
            "NTFS alternate data streams are not name/value extended attributes".into(),
        ))
    }
    pub fn list(_path: &Path) -> XattrResult<Vec<String>> {
        unsupported()
    }
    pub fn get(_path: &Path, _name: &str) -> XattrResult<Option<Vec<u8>>> {
        unsupported()
    }
    pub fn set(_path: &Path, _name: &str, _value: &[u8]) -> XattrResult<()> {
        unsupported()
    }
    pub fn remove(_path: &Path, _name: &str) -> XattrResult<()> {
        unsupported()
    }
}

// ---- Snapshot / decoding -------------------------------------------

/// How a value presents to a human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XattrDisplay {
    /// Printable UTF-8 (possibly multi-line).
    Text(String),
    /// A binary plist, rendered as an indented outline.
    Plist(String),
    /// Binary: size + hex head.
    Binary {
        len: usize,
        hex_head: String,
    },
    Empty,
}

impl XattrDisplay {
    /// One-line summary for list rows.
    pub fn summary(&self) -> String {
        match self {
            XattrDisplay::Text(t) => t.lines().next().unwrap_or("").chars().take(80).collect(),
            XattrDisplay::Plist(t) => t.lines().next().unwrap_or("").chars().take(80).collect(),
            XattrDisplay::Binary { len, hex_head } => format!("{len} bytes · {hex_head}…"),
            XattrDisplay::Empty => "(empty)".into(),
        }
    }
}

pub fn display_value(value: &[u8]) -> XattrDisplay {
    if value.is_empty() {
        return XattrDisplay::Empty;
    }
    if value.starts_with(b"bplist00") {
        if let Ok(v) = bplist::parse(value) {
            return XattrDisplay::Plist(v.outline(0));
        }
    }
    if let Ok(text) = std::str::from_utf8(value) {
        let trimmed = text.trim_end_matches('\0');
        if trimmed
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        {
            return XattrDisplay::Text(trimmed.to_string());
        }
    }
    XattrDisplay::Binary {
        len: value.len(),
        hex_head: value[..value.len().min(16)]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// One attribute with its decoded presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrEntry {
    pub name: String,
    pub value: Vec<u8>,
    pub namespace: XattrNamespace,
    pub display: XattrDisplay,
    /// Friendly interpretation for well-known names ("Finder tags:
    /// Work (Blue), Urgent (Red)"), when one applies.
    pub interpretation: Option<String>,
}

impl XattrEntry {
    pub fn new(name: String, value: Vec<u8>) -> XattrEntry {
        let namespace = namespace_of(&name);
        let display = display_value(&value);
        let interpretation = interpret(&name, &value);
        XattrEntry {
            name,
            value,
            namespace,
            display,
            interpretation,
        }
    }
}

/// All attributes of one file at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrSnapshot {
    pub path: PathBuf,
    pub entries: Vec<XattrEntry>,
    /// Attributes that were listed but could not be read (named,
    /// never silently dropped).
    pub unreadable: Vec<(String, String)>,
}

impl XattrSnapshot {
    pub fn get(&self, name: &str) -> Option<&XattrEntry> {
        self.entries.iter().find(|e| e.name == name)
    }
    pub fn total_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.value.len()).sum()
    }
    pub fn finder_tags(&self) -> Vec<FinderTag> {
        self.get(names::FINDER_TAGS)
            .map(|e| decode_finder_tags(&e.value))
            .unwrap_or_default()
    }
    pub fn xdg_tags(&self) -> Vec<String> {
        self.get(names::XDG_TAGS)
            .map(|e| decode_xdg_tags(&e.value))
            .unwrap_or_default()
    }
    /// Every tag name from both ecosystems, de-duplicated
    /// case-insensitively, Finder order first.
    pub fn all_tag_names(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for name in self
            .finder_tags()
            .into_iter()
            .map(|t| t.name)
            .chain(self.xdg_tags())
        {
            if !out.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                out.push(name);
            }
        }
        out
    }
}

/// Read a full snapshot through a backend.
pub fn snapshot(backend: &dyn XattrBackend, path: &Path) -> XattrResult<XattrSnapshot> {
    let mut names_list = backend.list(path)?;
    if names_list.len() > MAX_XATTRS_PER_FILE {
        return Err(XattrError::Refused(format!(
            "{} attributes listed (max {MAX_XATTRS_PER_FILE})",
            names_list.len()
        )));
    }
    names_list.sort();
    names_list.dedup();
    let mut entries = Vec::new();
    let mut unreadable = Vec::new();
    for name in names_list {
        match backend.get(path, &name) {
            Ok(Some(value)) => entries.push(XattrEntry::new(name, value)),
            Ok(None) => unreadable.push((name, "vanished while reading".into())),
            Err(e) => unreadable.push((name, e.to_string())),
        }
    }
    Ok(XattrSnapshot {
        path: path.to_path_buf(),
        entries,
        unreadable,
    })
}

/// Difference between two snapshots (e.g. before/after an edit, or
/// source vs copy destination).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XattrDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
}

impl XattrDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} removed, {} changed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged.len()
        )
    }
}

pub fn diff(a: &XattrSnapshot, b: &XattrSnapshot) -> XattrDiff {
    let mut d = XattrDiff::default();
    for e in &b.entries {
        match a.get(&e.name) {
            None => d.added.push(e.name.clone()),
            Some(old) if old.value != e.value => d.changed.push(e.name.clone()),
            Some(_) => d.unchanged.push(e.name.clone()),
        }
    }
    for e in &a.entries {
        if b.get(&e.name).is_none() {
            d.removed.push(e.name.clone());
        }
    }
    d
}

// ---- Write policy + batch operations -------------------------------

/// Options that must be opted into explicitly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XattrWriteOptions {
    /// Allow removing `com.apple.quarantine` (Gatekeeper bypass).
    pub allow_quarantine_removal: bool,
    /// Allow writing `com.apple.*` names on non-Apple platforms
    /// (preserving Finder metadata while a file transits Linux).
    /// Default on: preservation is the point; the flag exists so a
    /// strict caller can refuse foreign-namespace writes.
    pub allow_foreign_apple: bool,
}

fn check_write(name: &str, opts: &XattrWriteOptions) -> XattrResult<()> {
    validate_name(name)?;
    let ns = namespace_of(name);
    if !ns.writable() {
        return Err(XattrError::Refused(format!(
            "{} attributes encode access control and are read-only here",
            ns.label()
        )));
    }
    if ns == XattrNamespace::Apple && !cfg!(target_os = "macos") && !opts.allow_foreign_apple {
        return Err(XattrError::Refused(
            "com.apple.* attributes are foreign on this platform".into(),
        ));
    }
    Ok(())
}

/// Set one attribute under policy.
pub fn set_attr(
    backend: &dyn XattrBackend,
    path: &Path,
    name: &str,
    value: &[u8],
    opts: &XattrWriteOptions,
) -> XattrResult<()> {
    check_write(name, opts)?;
    validate_value(value)?;
    backend.set(path, name, value)
}

/// Remove one attribute under policy.
pub fn remove_attr(
    backend: &dyn XattrBackend,
    path: &Path,
    name: &str,
    opts: &XattrWriteOptions,
) -> XattrResult<()> {
    check_write(name, opts)?;
    if name == names::QUARANTINE && !opts.allow_quarantine_removal {
        return Err(XattrError::Refused(
            "removing com.apple.quarantine disables Gatekeeper checks; \
             pass allow_quarantine_removal to do it deliberately"
                .into(),
        ));
    }
    backend.remove(path, name)
}

/// Outcome for one attribute in a copy/apply batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrOutcome {
    Copied,
    /// Already identical on the destination.
    Unchanged,
    /// Skipped with reason (read-only namespace, quarantine, …).
    Skipped(String),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrReport {
    pub name: String,
    pub outcome: AttrOutcome,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyReport {
    pub reports: Vec<AttrReport>,
}

impl CopyReport {
    pub fn copied(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| r.outcome == AttrOutcome::Copied)
            .count()
    }
    pub fn skipped(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| matches!(r.outcome, AttrOutcome::Skipped(_)))
            .count()
    }
    pub fn failed(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| matches!(r.outcome, AttrOutcome::Failed(_)))
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} copied, {} unchanged, {} skipped, {} failed",
            self.copied(),
            self.reports
                .iter()
                .filter(|r| r.outcome == AttrOutcome::Unchanged)
                .count(),
            self.skipped(),
            self.failed()
        )
    }
}

/// Copy every writable attribute from a snapshot onto `dest`
/// (metadata preservation for copy/move). Read-only namespaces are
/// reported as skipped, never silently dropped; quarantine is
/// copied (preserving the warning) but never removed here.
pub fn apply_snapshot(
    backend: &dyn XattrBackend,
    snap: &XattrSnapshot,
    dest: &Path,
    opts: &XattrWriteOptions,
) -> CopyReport {
    let mut report = CopyReport::default();
    for entry in &snap.entries {
        let outcome = if !entry.namespace.writable() {
            AttrOutcome::Skipped(format!(
                "{} namespace is read-only",
                entry.namespace.label()
            ))
        } else {
            match backend.get(dest, &entry.name) {
                Ok(Some(existing)) if existing == entry.value => AttrOutcome::Unchanged,
                _ => match set_attr(backend, dest, &entry.name, &entry.value, opts) {
                    Ok(()) => AttrOutcome::Copied,
                    Err(XattrError::Refused(why)) => AttrOutcome::Skipped(why),
                    Err(e) => AttrOutcome::Failed(e.to_string()),
                },
            }
        };
        report.reports.push(AttrReport {
            name: entry.name.clone(),
            outcome,
        });
    }
    report
}

/// Copy attributes file-to-file in one call.
pub fn copy_attrs(
    backend: &dyn XattrBackend,
    src: &Path,
    dest: &Path,
    opts: &XattrWriteOptions,
) -> XattrResult<CopyReport> {
    let snap = snapshot(backend, src)?;
    Ok(apply_snapshot(backend, &snap, dest, opts))
}

/// Per-file outcome of a batch tag edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchTagReport {
    pub path: PathBuf,
    pub tags_after: Vec<FinderTag>,
    pub error: Option<String>,
}

/// Add/remove Finder tags across a selection. Existing tags keep
/// their colors; re-adding a name updates its color only when the
/// new color is not `None`. Writes both the Finder attribute and
/// the freedesktop mirror so the tags survive either ecosystem.
/// An empty result removes both attributes (Finder behavior).
pub fn batch_edit_tags(
    backend: &dyn XattrBackend,
    paths: &[PathBuf],
    add: &[FinderTag],
    remove_names: &[String],
    opts: &XattrWriteOptions,
) -> Vec<BatchTagReport> {
    batch_edit_tags_progress(backend, paths, add, remove_names, opts, &mut |_, _| true)
}

/// [`batch_edit_tags`] with per-file progress + cancellation for
/// worker-thread callers. `progress(done_files, total_files)` runs
/// before each file; returning `false` stops the batch: files
/// already written keep their tags (reported normally), every
/// remaining file is reported with error `"cancelled"` and is not
/// touched. The report vector always has one entry per input path.
pub fn batch_edit_tags_progress(
    backend: &dyn XattrBackend,
    paths: &[PathBuf],
    add: &[FinderTag],
    remove_names: &[String],
    opts: &XattrWriteOptions,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Vec<BatchTagReport> {
    let mut out = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        if !progress(index as u64, paths.len() as u64) {
            for remaining in &paths[index..] {
                out.push(BatchTagReport {
                    path: remaining.clone(),
                    tags_after: Vec::new(),
                    error: Some("cancelled".to_string()),
                });
            }
            return out;
        }
        let result = (|| -> XattrResult<Vec<FinderTag>> {
            let snap = snapshot(backend, path).unwrap_or(XattrSnapshot {
                path: path.clone(),
                entries: Vec::new(),
                unreadable: Vec::new(),
            });
            let mut tags = snap.finder_tags();
            // Fold in xdg-only tags so mirroring never loses them.
            for name in snap.xdg_tags() {
                if !tags.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
                    tags.push(FinderTag {
                        name,
                        color: TagColor::None,
                    });
                }
            }
            tags.retain(|t| !remove_names.iter().any(|r| r.eq_ignore_ascii_case(&t.name)));
            for tag in add {
                let name = tag.name.trim();
                if name.is_empty() || name.contains('\n') {
                    return Err(XattrError::Refused(format!(
                        "invalid tag name {name:?} (empty or contains newline)"
                    )));
                }
                if let Some(existing) = tags.iter_mut().find(|t| t.name.eq_ignore_ascii_case(name))
                {
                    if tag.color != TagColor::None {
                        existing.color = tag.color;
                    }
                } else {
                    tags.push(FinderTag {
                        name: name.to_string(),
                        color: tag.color,
                    });
                }
            }
            // Write both mirrors, tolerating a platform that
            // refuses the foreign namespace (the Linux kernel
            // rejects com.apple.*; macOS accepts user.xdg.tags as
            // a plain name). Success = at least one mirror landed;
            // failure of both is the reported error.
            if tags.is_empty() {
                let mut last_err = None;
                let mut removed_any = false;
                for name in [names::FINDER_TAGS, names::XDG_TAGS] {
                    match remove_attr(backend, path, name, opts) {
                        Ok(()) => removed_any = true,
                        Err(XattrError::NotFound(_)) => removed_any = true,
                        Err(e) => last_err = Some(e),
                    }
                }
                if !removed_any {
                    if let Some(e) = last_err {
                        return Err(e);
                    }
                }
            } else {
                let finder = set_attr(
                    backend,
                    path,
                    names::FINDER_TAGS,
                    &encode_finder_tags(&tags),
                    opts,
                );
                let xdg = set_attr(
                    backend,
                    path,
                    names::XDG_TAGS,
                    encode_xdg_tags(&tags.iter().map(|t| t.name.clone()).collect::<Vec<_>>())
                        .as_bytes(),
                    opts,
                );
                if finder.is_err() && xdg.is_err() {
                    return Err(xdg.unwrap_err());
                }
            }
            Ok(tags)
        })();
        match result {
            Ok(tags) => out.push(BatchTagReport {
                path: path.clone(),
                tags_after: tags,
                error: None,
            }),
            Err(e) => out.push(BatchTagReport {
                path: path.clone(),
                tags_after: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    let _ = progress(paths.len() as u64, paths.len() as u64);
    out
}

// ---- Interop codecs -------------------------------------------------

/// Decode `_kMDItemUserTags`: bplist array of `"Name"` or
/// `"Name\n<color-index>"` strings. Malformed input decodes to an
/// empty list (display path); use [`decode_finder_tags_strict`] to
/// distinguish corruption from "no tags".
pub fn decode_finder_tags(value: &[u8]) -> Vec<FinderTag> {
    decode_finder_tags_strict(value).unwrap_or_default()
}

pub fn decode_finder_tags_strict(value: &[u8]) -> XattrResult<Vec<FinderTag>> {
    let parsed = bplist::parse(value)
        .map_err(|e| XattrError::Refused(format!("Finder tags are not a valid bplist: {e}")))?;
    let items = match parsed {
        bplist::Value::Array(items) => items,
        _ => {
            return Err(XattrError::Refused(
                "Finder tags root is not an array".into(),
            ))
        }
    };
    let mut tags = Vec::new();
    for item in items {
        let s = match item {
            bplist::Value::Str(s) => s,
            _ => continue,
        };
        let (name, color) = match s.rsplit_once('\n') {
            Some((name, idx)) => (
                name.to_string(),
                idx.trim()
                    .parse::<u8>()
                    .map(TagColor::from_index)
                    .unwrap_or(TagColor::None),
            ),
            None => (s, TagColor::None),
        };
        if !name.trim().is_empty() {
            tags.push(FinderTag { name, color });
        }
    }
    Ok(tags)
}

pub fn encode_finder_tags(tags: &[FinderTag]) -> Vec<u8> {
    let items: Vec<bplist::Value> = tags
        .iter()
        .map(|t| {
            if t.color == TagColor::None {
                bplist::Value::Str(t.name.clone())
            } else {
                bplist::Value::Str(format!("{}\n{}", t.name, t.color.index()))
            }
        })
        .collect();
    bplist::write(&bplist::Value::Array(items))
}

/// Finder color label from `com.apple.FinderInfo` (32 bytes; label
/// color is bits 1..=3 of byte 9). `None` when absent/short.
pub fn finder_info_label(value: &[u8]) -> Option<TagColor> {
    if value.len() < 32 {
        return None;
    }
    Some(TagColor::from_index((value[9] >> 1) & 0x07))
}

/// Set the FinderInfo label bits, preserving every other byte
/// (type/creator codes, flags, location). Creates a zeroed 32-byte
/// record when the attribute is absent.
pub fn finder_info_with_label(existing: Option<&[u8]>, color: TagColor) -> Vec<u8> {
    let mut buf = vec![0u8; 32];
    if let Some(old) = existing {
        let n = old.len().min(32);
        buf[..n].copy_from_slice(&old[..n]);
        if old.len() > 32 {
            buf.extend_from_slice(&old[32..]);
        }
    }
    buf[9] = (buf[9] & !0x0E) | ((color.index() & 0x07) << 1);
    buf
}

/// Decode `kMDItemWhereFroms`: bplist array of URL strings
/// (download URL, then referring page).
pub fn decode_where_froms(value: &[u8]) -> Vec<String> {
    match bplist::parse(value) {
        Ok(bplist::Value::Array(items)) => items
            .into_iter()
            .filter_map(|v| match v {
                bplist::Value::Str(s) if !s.is_empty() => Some(s),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub fn encode_where_froms(urls: &[String]) -> Vec<u8> {
    bplist::write(&bplist::Value::Array(
        urls.iter().cloned().map(bplist::Value::Str).collect(),
    ))
}

/// Parsed `com.apple.quarantine`: `flags;hex-timestamp;agent;uuid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantine {
    pub flags: String,
    /// Unix seconds the file was quarantined, when parseable.
    pub downloaded_unix: Option<i64>,
    pub agent: String,
    pub uuid: String,
    /// True once the user has approved the file (flag bit 0x0040 in
    /// the usual forms: `0081` as downloaded, `00c1` once approved).
    pub user_approved: bool,
}

pub fn decode_quarantine(value: &[u8]) -> Option<Quarantine> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let mut parts = text.split(';');
    let flags = parts.next()?.to_string();
    let stamp = parts.next().unwrap_or("");
    let agent = parts.next().unwrap_or("").to_string();
    let uuid = parts.next().unwrap_or("").to_string();
    let downloaded_unix = i64::from_str_radix(stamp, 16).ok().filter(|v| *v > 0);
    let flag_bits = u32::from_str_radix(&flags, 16).unwrap_or(0);
    Some(Quarantine {
        flags,
        downloaded_unix,
        agent,
        uuid,
        user_approved: flag_bits & 0x0040 != 0,
    })
}

/// `user.xdg.tags`: comma-separated tag names (freedesktop spec;
/// Dolphin/Baloo write this).
pub fn decode_xdg_tags(value: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(value);
    text.split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

pub fn encode_xdg_tags(tags: &[String]) -> String {
    tags.join(",")
}

/// Samba `user.DOSATTRIB`: `0x` + hex bitmask (R=0x01, H=0x02,
/// S=0x04, D=0x10, A=0x20), sometimes followed by `:x:...` fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DosAttrib {
    pub read_only: bool,
    pub hidden: bool,
    pub system: bool,
    pub directory: bool,
    pub archive: bool,
}

impl DosAttrib {
    pub fn letters(&self) -> String {
        let mut s = String::new();
        if self.read_only {
            s.push('R');
        }
        if self.hidden {
            s.push('H');
        }
        if self.system {
            s.push('S');
        }
        if self.directory {
            s.push('D');
        }
        if self.archive {
            s.push('A');
        }
        if s.is_empty() {
            s.push('-');
        }
        s
    }
}

pub fn decode_dos_attrib(value: &[u8]) -> Option<DosAttrib> {
    let text = String::from_utf8_lossy(value);
    let head = text.trim().split(':').next()?;
    let hex = head
        .strip_prefix("0x")
        .or_else(|| head.strip_prefix("0X"))?;
    let bits = u32::from_str_radix(hex, 16).ok()?;
    Some(DosAttrib {
        read_only: bits & 0x01 != 0,
        hidden: bits & 0x02 != 0,
        system: bits & 0x04 != 0,
        directory: bits & 0x10 != 0,
        archive: bits & 0x20 != 0,
    })
}

pub fn encode_dos_attrib(a: &DosAttrib) -> String {
    let mut bits = 0u32;
    if a.read_only {
        bits |= 0x01;
    }
    if a.hidden {
        bits |= 0x02;
    }
    if a.system {
        bits |= 0x04;
    }
    if a.directory {
        bits |= 0x10;
    }
    if a.archive {
        bits |= 0x20;
    }
    format!("0x{bits:x}")
}

/// Friendly one-line interpretation for well-known attributes.
pub fn interpret(name: &str, value: &[u8]) -> Option<String> {
    match name {
        names::FINDER_TAGS => {
            let tags = decode_finder_tags(value);
            if tags.is_empty() {
                None
            } else {
                Some(format!(
                    "Finder tags: {}",
                    tags.iter()
                        .map(|t| if t.color == TagColor::None {
                            t.name.clone()
                        } else {
                            format!("{} ({})", t.name, t.color.label())
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            }
        }
        names::FINDER_INFO => finder_info_label(value)
            .filter(|c| *c != TagColor::None)
            .map(|c| format!("Finder color label: {}", c.label())),
        names::WHERE_FROM => {
            let urls = decode_where_froms(value);
            if urls.is_empty() {
                None
            } else {
                Some(format!("Downloaded from: {}", urls.join("  ·  ")))
            }
        }
        names::QUARANTINE => decode_quarantine(value).map(|q| {
            format!(
                "Quarantined by {}{}",
                if q.agent.is_empty() {
                    "unknown app"
                } else {
                    &q.agent
                },
                if q.user_approved {
                    " (user approved)"
                } else {
                    " (not yet approved)"
                }
            )
        }),
        names::XDG_TAGS => {
            let tags = decode_xdg_tags(value);
            if tags.is_empty() {
                None
            } else {
                Some(format!("Tags: {}", tags.join(", ")))
            }
        }
        names::XDG_COMMENT => {
            let text = String::from_utf8_lossy(value).trim().to_string();
            if text.is_empty() {
                None
            } else {
                Some(format!("Comment: {text}"))
            }
        }
        names::DOS_ATTRIB => {
            decode_dos_attrib(value).map(|a| format!("DOS attributes: {}", a.letters()))
        }
        names::CHECKSUM_SHA256 => {
            let text = String::from_utf8_lossy(value).trim().to_string();
            if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(format!("SHA-256: {}…", &text[..16]))
            } else {
                None
            }
        }
        "security.capability" => Some(format!(
            "Linux file capabilities ({} bytes, read-only)",
            value.len()
        )),
        "system.posix_acl_access" | "system.posix_acl_default" => {
            Some(format!("POSIX ACL ({} bytes, read-only)", value.len()))
        }
        _ => None,
    }
}

/// Stamp `user.checksum.sha256` from a file's current contents and
/// later verify it — the xattr-carried integrity check some sync
/// tools use. Returns the hex digest written.
pub fn stamp_checksum(
    backend: &dyn XattrBackend,
    path: &Path,
    opts: &XattrWriteOptions,
) -> XattrResult<String> {
    stamp_checksum_progress(backend, path, opts, &mut |_, _| true)
}

/// [`stamp_checksum`] with hashing progress + cancellation. A
/// cancel during hashing returns [`XattrError::Cancelled`] and
/// writes no stamp, so an existing stamp is never replaced by a
/// digest of a partially-read file.
pub fn stamp_checksum_progress(
    backend: &dyn XattrBackend,
    path: &Path,
    opts: &XattrWriteOptions,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> XattrResult<String> {
    let digest = crate::sha256::hash_file_progress(path, progress)?.ok_or(XattrError::Cancelled)?;
    let hex = crate::sha256::to_hex(&digest);
    set_attr(backend, path, names::CHECKSUM_SHA256, hex.as_bytes(), opts)?;
    Ok(hex)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChecksumVerdict {
    Match,
    Mismatch { stored: String, actual: String },
    NoStamp,
    MalformedStamp(String),
}

pub fn verify_checksum(backend: &dyn XattrBackend, path: &Path) -> XattrResult<ChecksumVerdict> {
    verify_checksum_progress(backend, path, &mut |_, _| true)
}

/// [`verify_checksum`] with hashing progress + cancellation; a
/// cancel returns [`XattrError::Cancelled`], never a verdict
/// computed from a partial read.
pub fn verify_checksum_progress(
    backend: &dyn XattrBackend,
    path: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> XattrResult<ChecksumVerdict> {
    let Some(stored) = backend.get(path, names::CHECKSUM_SHA256)? else {
        return Ok(ChecksumVerdict::NoStamp);
    };
    let stored = String::from_utf8_lossy(&stored).trim().to_ascii_lowercase();
    if stored.len() != 64 || !stored.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(ChecksumVerdict::MalformedStamp(stored));
    }
    let actual = crate::sha256::to_hex(
        &crate::sha256::hash_file_progress(path, progress)?.ok_or(XattrError::Cancelled)?,
    );
    if actual == stored {
        Ok(ChecksumVerdict::Match)
    } else {
        Ok(ChecksumVerdict::Mismatch { stored, actual })
    }
}

// ---- Binary plist (bplist00) ----------------------------------------

/// Minimal binary-plist reader/writer: the subset Finder writes
/// (array/dict/string/int/real/bool/data/date), hostile-bounded.
/// Shared with saved-search interop.
pub mod bplist {
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq)]
    pub enum Value {
        Null,
        Bool(bool),
        Int(i64),
        Real(f64),
        /// Seconds since 2001-01-01 (CoreFoundation epoch).
        Date(f64),
        Data(Vec<u8>),
        Str(String),
        Array(Vec<Value>),
        Dict(BTreeMap<String, Value>),
        Uid(u64),
    }

    impl Value {
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Value::Str(s) => Some(s),
                _ => None,
            }
        }
        pub fn as_array(&self) -> Option<&[Value]> {
            match self {
                Value::Array(a) => Some(a),
                _ => None,
            }
        }
        pub fn as_dict(&self) -> Option<&BTreeMap<String, Value>> {
            match self {
                Value::Dict(d) => Some(d),
                _ => None,
            }
        }
        /// Indented human outline, capped so a huge plist cannot
        /// flood a preview pane.
        pub fn outline(&self, depth: usize) -> String {
            let pad = "  ".repeat(depth.min(8));
            match self {
                Value::Null => format!("{pad}(null)"),
                Value::Bool(b) => format!("{pad}{b}"),
                Value::Int(i) => format!("{pad}{i}"),
                Value::Real(r) => format!("{pad}{r}"),
                Value::Date(d) => format!("{pad}date({d})"),
                Value::Data(d) => format!("{pad}<{} bytes>", d.len()),
                Value::Str(s) => format!("{pad}{s}"),
                Value::Uid(u) => format!("{pad}uid({u})"),
                Value::Array(items) => {
                    let mut out = format!("{pad}[{} items]", items.len());
                    for item in items.iter().take(32) {
                        out.push('\n');
                        out.push_str(&item.outline(depth + 1));
                    }
                    if items.len() > 32 {
                        out.push_str(&format!("\n{pad}  …"));
                    }
                    out
                }
                Value::Dict(map) => {
                    let mut out = format!("{pad}{{{} keys}}", map.len());
                    for (k, v) in map.iter().take(32) {
                        out.push_str(&format!("\n{pad}  {k}:"));
                        let child = v.outline(depth + 2);
                        out.push_str(child.trim_start_matches(' '));
                        // outline() already indented; keep simple:
                        // (the trim above only affects the first line)
                    }
                    if map.len() > 32 {
                        out.push_str(&format!("\n{pad}  …"));
                    }
                    out
                }
            }
        }
    }

    const MAX_OBJECTS: usize = 65_536;
    const MAX_DEPTH: usize = 64;

    pub fn parse(data: &[u8]) -> Result<Value, String> {
        if data.len() < 8 + 32 || !data.starts_with(b"bplist00") {
            return Err("missing bplist00 header/trailer".into());
        }
        let trailer = &data[data.len() - 32..];
        let offset_size = trailer[6] as usize;
        let ref_size = trailer[7] as usize;
        let num_objects = be_u64(&trailer[8..16]) as usize;
        let top_object = be_u64(&trailer[16..24]) as usize;
        let offset_table_at = be_u64(&trailer[24..32]) as usize;
        if offset_size == 0 || offset_size > 8 || ref_size == 0 || ref_size > 8 {
            return Err("bad offset/ref size in trailer".into());
        }
        if num_objects == 0 || num_objects > MAX_OBJECTS {
            return Err(format!("object count {num_objects} out of bounds"));
        }
        if top_object >= num_objects {
            return Err("top object index out of bounds".into());
        }
        let table_end = offset_table_at
            .checked_add(num_objects.saturating_mul(offset_size))
            .ok_or("offset table overflow")?;
        if table_end > data.len() - 32 {
            return Err("offset table runs past end".into());
        }
        let mut offsets = Vec::with_capacity(num_objects);
        for i in 0..num_objects {
            let at = offset_table_at + i * offset_size;
            offsets.push(be_uint(&data[at..at + offset_size]) as usize);
        }
        let ctx = Ctx {
            data,
            offsets: &offsets,
            ref_size,
        };
        ctx.read(top_object, 0)
    }

    struct Ctx<'a> {
        data: &'a [u8],
        offsets: &'a [usize],
        ref_size: usize,
    }

    impl Ctx<'_> {
        fn read(&self, index: usize, depth: usize) -> Result<Value, String> {
            if depth > MAX_DEPTH {
                return Err("plist nested too deep".into());
            }
            let at = *self.offsets.get(index).ok_or("object ref out of bounds")?;
            let marker = *self.data.get(at).ok_or("object offset out of bounds")?;
            let kind = marker >> 4;
            let mut info = (marker & 0x0F) as usize;
            let mut pos = at + 1;
            if info == 0x0F && kind != 0x0 {
                // Extended length: an inline int object follows.
                let len_marker = *self.data.get(pos).ok_or("truncated length")?;
                if len_marker >> 4 != 0x1 {
                    return Err("extended length is not an int".into());
                }
                let nbytes = 1usize << (len_marker & 0x0F);
                if nbytes > 8 {
                    return Err("length int too wide".into());
                }
                let bytes = self
                    .data
                    .get(pos + 1..pos + 1 + nbytes)
                    .ok_or("truncated length int")?;
                info = be_uint(bytes) as usize;
                if info > MAX_OBJECTS * 16 {
                    return Err("declared length out of bounds".into());
                }
                pos += 1 + nbytes;
            }
            match kind {
                0x0 => match info {
                    0x0 => Ok(Value::Null),
                    0x8 => Ok(Value::Bool(false)),
                    0x9 => Ok(Value::Bool(true)),
                    _ => Err(format!("unknown simple marker {info:#x}")),
                },
                0x1 => {
                    let nbytes = 1usize << info;
                    if nbytes > 16 {
                        return Err("int too wide".into());
                    }
                    let bytes = self.data.get(pos..pos + nbytes).ok_or("truncated int")?;
                    // 16-byte ints: keep the low 64 bits (UID-ish
                    // values in Finder data never exceed i64).
                    let tail = &bytes[bytes.len().saturating_sub(8)..];
                    Ok(Value::Int(be_uint(tail) as i64))
                }
                0x2 => {
                    let nbytes = 1usize << info;
                    let bytes = self.data.get(pos..pos + nbytes).ok_or("truncated real")?;
                    match nbytes {
                        4 => Ok(Value::Real(f32::from_be_bytes(
                            bytes.try_into().map_err(|_| "real")?,
                        ) as f64)),
                        8 => Ok(Value::Real(f64::from_be_bytes(
                            bytes.try_into().map_err(|_| "real")?,
                        ))),
                        _ => Err("unsupported real width".into()),
                    }
                }
                0x3 => {
                    if info != 3 {
                        return Err("bad date marker".into());
                    }
                    let bytes = self.data.get(pos..pos + 8).ok_or("truncated date")?;
                    Ok(Value::Date(f64::from_be_bytes(
                        bytes.try_into().map_err(|_| "date")?,
                    )))
                }
                0x4 => {
                    let bytes = self.data.get(pos..pos + info).ok_or("truncated data")?;
                    Ok(Value::Data(bytes.to_vec()))
                }
                0x5 => {
                    let bytes = self
                        .data
                        .get(pos..pos + info)
                        .ok_or("truncated ascii string")?;
                    Ok(Value::Str(String::from_utf8_lossy(bytes).into_owned()))
                }
                0x6 => {
                    let bytes = self
                        .data
                        .get(pos..pos + info * 2)
                        .ok_or("truncated utf16 string")?;
                    let units: Vec<u16> = bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    Ok(Value::Str(String::from_utf16_lossy(&units)))
                }
                0x8 => {
                    let nbytes = info + 1;
                    let bytes = self.data.get(pos..pos + nbytes).ok_or("truncated uid")?;
                    Ok(Value::Uid(be_uint(bytes)))
                }
                0xA => {
                    let mut items = Vec::with_capacity(info.min(MAX_OBJECTS));
                    for i in 0..info {
                        let r = self.read_ref(pos + i * self.ref_size)?;
                        items.push(self.read(r, depth + 1)?);
                    }
                    Ok(Value::Array(items))
                }
                0xD => {
                    let mut map = BTreeMap::new();
                    for i in 0..info {
                        let kr = self.read_ref(pos + i * self.ref_size)?;
                        let vr = self.read_ref(pos + (info + i) * self.ref_size)?;
                        let key = match self.read(kr, depth + 1)? {
                            Value::Str(s) => s,
                            _ => return Err("dict key is not a string".into()),
                        };
                        map.insert(key, self.read(vr, depth + 1)?);
                    }
                    Ok(Value::Dict(map))
                }
                _ => Err(format!("unknown object marker kind {kind:#x}")),
            }
        }
        fn read_ref(&self, at: usize) -> Result<usize, String> {
            let bytes = self
                .data
                .get(at..at + self.ref_size)
                .ok_or("truncated ref")?;
            Ok(be_uint(bytes) as usize)
        }
    }

    fn be_u64(bytes: &[u8]) -> u64 {
        be_uint(bytes)
    }
    fn be_uint(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    }

    /// Serialize. Objects are emitted depth-first with the root at
    /// index 0; strings are ASCII when possible, UTF-16BE otherwise
    /// (matching what Finder writes).
    pub fn write(root: &Value) -> Vec<u8> {
        // Flatten: assign each node an index (root = 0).
        fn flatten(v: &Value, out: &mut Vec<Value>) -> usize {
            let index = out.len();
            out.push(Value::Null); // placeholder, filled below
            let filled = match v {
                Value::Array(items) => {
                    let refs: Vec<Value> = items
                        .iter()
                        .map(|item| Value::Uid(flatten(item, out) as u64))
                        .collect();
                    Value::Array(refs)
                }
                Value::Dict(map) => {
                    let mut pairs = BTreeMap::new();
                    for (k, val) in map {
                        let ki = flatten(&Value::Str(k.clone()), out);
                        let vi = flatten(val, out);
                        pairs.insert(format!("{ki:020}"), Value::Uid(vi as u64));
                        // Key index smuggled in the sort key; decoded
                        // at emission. BTreeMap keeps emission order
                        // deterministic.
                        let _ = ki;
                    }
                    Value::Dict(pairs)
                }
                other => other.clone(),
            };
            out[index] = filled;
            index
        }
        let mut objects = Vec::new();
        flatten(root, &mut objects);
        let ref_size = if objects.len() < 256 {
            1
        } else if objects.len() < 65_536 {
            2
        } else {
            4
        };
        let mut body = b"bplist00".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for obj in &objects {
            offsets.push(body.len());
            emit(obj, ref_size, &mut body);
        }
        let offset_table_at = body.len();
        let offset_size = if offset_table_at < 256 {
            1
        } else if offset_table_at < 65_536 {
            2
        } else if offset_table_at < 1 << 24 {
            3
        } else {
            4
        };
        for off in &offsets {
            body.extend_from_slice(&off.to_be_bytes()[8 - offset_size..]);
        }
        let mut trailer = [0u8; 32];
        trailer[6] = offset_size as u8;
        trailer[7] = ref_size as u8;
        trailer[8..16].copy_from_slice(&(objects.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&(offset_table_at as u64).to_be_bytes());
        body.extend_from_slice(&trailer);
        body
    }

    fn emit_len(kind: u8, len: usize, out: &mut Vec<u8>) {
        if len < 15 {
            out.push((kind << 4) | len as u8);
        } else {
            out.push((kind << 4) | 0x0F);
            // Inline int length, smallest width.
            if len < 256 {
                out.push(0x10);
                out.push(len as u8);
            } else if len < 65_536 {
                out.push(0x11);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x12);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
        }
    }

    fn emit_ref(r: usize, ref_size: usize, out: &mut Vec<u8>) {
        out.extend_from_slice(&(r as u64).to_be_bytes()[8 - ref_size..]);
    }

    fn emit(v: &Value, ref_size: usize, out: &mut Vec<u8>) {
        match v {
            Value::Null => out.push(0x00),
            Value::Bool(false) => out.push(0x08),
            Value::Bool(true) => out.push(0x09),
            Value::Int(i) => {
                if (0..256).contains(i) {
                    out.push(0x10);
                    out.push(*i as u8);
                } else if (0..65_536).contains(i) {
                    out.push(0x11);
                    out.extend_from_slice(&(*i as u16).to_be_bytes());
                } else if (0..=i64::from(u32::MAX)).contains(i) {
                    out.push(0x12);
                    out.extend_from_slice(&(*i as u32).to_be_bytes());
                } else {
                    out.push(0x13);
                    out.extend_from_slice(&i.to_be_bytes());
                }
            }
            Value::Real(r) => {
                out.push(0x23);
                out.extend_from_slice(&r.to_be_bytes());
            }
            Value::Date(d) => {
                out.push(0x33);
                out.extend_from_slice(&d.to_be_bytes());
            }
            Value::Data(d) => {
                emit_len(0x4, d.len(), out);
                out.extend_from_slice(d);
            }
            Value::Str(s) => {
                if s.is_ascii() {
                    emit_len(0x5, s.len(), out);
                    out.extend_from_slice(s.as_bytes());
                } else {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    emit_len(0x6, units.len(), out);
                    for u in units {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            Value::Uid(u) => {
                let bytes = u.to_be_bytes();
                let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
                let n = 8 - first;
                out.push(0x80 | (n as u8 - 1));
                out.extend_from_slice(&bytes[first..]);
            }
            Value::Array(refs) => {
                emit_len(0xA, refs.len(), out);
                for r in refs {
                    if let Value::Uid(i) = r {
                        emit_ref(*i as usize, ref_size, out);
                    }
                }
            }
            Value::Dict(pairs) => {
                emit_len(0xD, pairs.len(), out);
                // Keys were smuggled as zero-padded index strings.
                for k in pairs.keys() {
                    emit_ref(k.parse().unwrap_or(0), ref_size, out);
                }
                for v in pairs.values() {
                    if let Value::Uid(i) = v {
                        emit_ref(*i as usize, ref_size, out);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn opts() -> XattrWriteOptions {
        XattrWriteOptions {
            allow_quarantine_removal: false,
            allow_foreign_apple: true,
        }
    }

    #[test]
    fn namespaces_and_write_policy() {
        assert_eq!(namespace_of("user.x"), XattrNamespace::User);
        assert_eq!(namespace_of("com.apple.quarantine"), XattrNamespace::Apple);
        assert_eq!(
            namespace_of("security.capability"),
            XattrNamespace::Security
        );
        assert_eq!(
            namespace_of("system.posix_acl_access"),
            XattrNamespace::System
        );
        assert_eq!(namespace_of("trusted.foo"), XattrNamespace::Trusted);
        assert_eq!(namespace_of("org.example.x"), XattrNamespace::Other);
        let backend = MemoryBackend::new();
        let p = Path::new("/tmp/f");
        assert!(set_attr(&backend, p, "user.ok", b"v", &opts()).is_ok());
        for bad in [
            "security.capability",
            "system.posix_acl_access",
            "trusted.x",
        ] {
            assert!(
                matches!(
                    set_attr(&backend, p, bad, b"v", &opts()),
                    Err(XattrError::Refused(_))
                ),
                "{bad} must be read-only"
            );
        }
        for bad_name in ["", "a/b", " lead", "trail ", "a\0b"] {
            assert!(validate_name(bad_name).is_err(), "{bad_name:?}");
        }
        assert!(validate_name(&"x".repeat(256)).is_err());
        assert!(set_attr(
            &backend,
            p,
            "user.big",
            &vec![0u8; MAX_XATTR_VALUE + 1],
            &opts()
        )
        .is_err());
    }

    #[test]
    fn quarantine_removal_needs_opt_in() {
        let backend = MemoryBackend::new();
        let p = Path::new("/tmp/dl.dmg");
        backend.seed(
            p,
            names::QUARANTINE,
            b"0081;5f2a1b2c;Safari;UUID-1".to_vec(),
        );
        assert!(remove_attr(&backend, p, names::QUARANTINE, &opts()).is_err());
        let mut yes = opts();
        yes.allow_quarantine_removal = true;
        assert!(remove_attr(&backend, p, names::QUARANTINE, &yes).is_ok());
        let q = decode_quarantine(b"00c1;5f2a1b2c;Chrome;UUID-2").unwrap();
        assert_eq!(q.agent, "Chrome");
        assert_eq!(q.downloaded_unix, Some(0x5f2a1b2c));
        assert!(q.user_approved, "00c1 has the approved bit");
        assert!(!decode_quarantine(b"0081;0;Safari;U").unwrap().user_approved);
    }

    #[test]
    fn finder_tags_round_trip_with_colors_and_unicode() {
        let tags = vec![
            FinderTag {
                name: "Work".into(),
                color: TagColor::Blue,
            },
            FinderTag {
                name: "Urgent".into(),
                color: TagColor::Red,
            },
            FinderTag {
                name: "日本語".into(),
                color: TagColor::None,
            },
            FinderTag {
                name: "plain".into(),
                color: TagColor::None,
            },
        ];
        let bytes = encode_finder_tags(&tags);
        assert!(bytes.starts_with(b"bplist00"));
        assert_eq!(decode_finder_tags(&bytes), tags);
        assert_eq!(
            decode_finder_tags_strict(b"junk")
                .unwrap_err()
                .to_string()
                .contains("bplist"),
            true
        );
        assert!(decode_finder_tags(b"junk").is_empty());
        // A long tag list exercises extended-length markers.
        let many: Vec<FinderTag> = (0..40)
            .map(|i| FinderTag {
                name: format!("tag-{i}"),
                color: TagColor::from_index((i % 8) as u8),
            })
            .collect();
        assert_eq!(decode_finder_tags(&encode_finder_tags(&many)), many);
    }

    #[test]
    fn finder_info_label_preserves_other_bytes() {
        let mut original = vec![0u8; 32];
        original[0..4].copy_from_slice(b"TEXT");
        original[9] = 0xFF; // all flag bits set
        let updated = finder_info_with_label(Some(&original), TagColor::Green);
        assert_eq!(&updated[0..4], b"TEXT");
        assert_eq!(finder_info_label(&updated), Some(TagColor::Green));
        assert_eq!(updated[9] & !0x0E, 0xFF & !0x0E, "non-label bits preserved");
        let fresh = finder_info_with_label(None, TagColor::Orange);
        assert_eq!(fresh.len(), 32);
        assert_eq!(finder_info_label(&fresh), Some(TagColor::Orange));
        assert_eq!(finder_info_label(&[0u8; 10]), None);
    }

    #[test]
    fn where_froms_xdg_and_dos_codecs() {
        let urls = vec![
            "https://example.com/a.zip".to_string(),
            "https://example.com/".into(),
        ];
        assert_eq!(decode_where_froms(&encode_where_froms(&urls)), urls);
        assert_eq!(
            decode_xdg_tags("Work, Urgent,,日本語 ".as_bytes()),
            ["Work", "Urgent", "日本語"]
        );
        assert_eq!(encode_xdg_tags(&["a".into(), "b".into()]), "a,b");
        let dos = decode_dos_attrib(b"0x21").unwrap();
        assert!(dos.read_only && dos.archive && !dos.hidden);
        assert_eq!(dos.letters(), "RA");
        assert_eq!(encode_dos_attrib(&dos), "0x21");
        assert!(decode_dos_attrib(b"nope").is_none());
        // Samba extended form with trailing fields.
        assert!(decode_dos_attrib(b"0x10:x:0").unwrap().directory);
    }

    #[test]
    fn snapshot_diff_and_copy_report() {
        let backend = MemoryBackend::new();
        let (a, b) = (Path::new("/tmp/a"), Path::new("/tmp/b"));
        backend.seed(a, "user.xdg.tags", b"Work,Urgent".to_vec());
        backend.seed(
            a,
            names::FINDER_TAGS,
            encode_finder_tags(&[FinderTag {
                name: "Work".into(),
                color: TagColor::Blue,
            }]),
        );
        backend.seed(a, "security.capability", vec![1, 2, 3]);
        backend.seed(b, "user.xdg.tags", b"Work,Urgent".to_vec());
        backend.seed(b, "user.extra", b"1".to_vec());
        let sa = snapshot(&backend, a).unwrap();
        assert_eq!(sa.all_tag_names(), ["Work", "Urgent"]);
        assert!(sa
            .get(names::FINDER_TAGS)
            .unwrap()
            .interpretation
            .as_ref()
            .unwrap()
            .contains("Work (Blue)"));
        let report = apply_snapshot(&backend, &sa, b, &opts());
        assert_eq!(report.copied(), 1, "finder tags copied: {report:?}");
        assert_eq!(report.skipped(), 1, "security.* skipped honestly");
        let sb = snapshot(&backend, b).unwrap();
        let d = diff(&sa, &sb);
        assert_eq!(d.added, ["user.extra"]);
        assert!(d.changed.is_empty());
        assert_eq!(
            d.removed,
            ["security.capability"],
            "read-only attr not copied"
        );
        assert!(!d.is_empty());
    }

    #[test]
    fn batch_tags_mirror_both_ecosystems() {
        let backend = MemoryBackend::new();
        let paths = vec![PathBuf::from("/tmp/one"), PathBuf::from("/tmp/two")];
        backend.seed(&paths[0], names::XDG_TAGS, b"Legacy".to_vec());
        let reports = batch_edit_tags(
            &backend,
            &paths,
            &[FinderTag {
                name: "Work".into(),
                color: TagColor::Blue,
            }],
            &[],
            &opts(),
        );
        assert!(reports.iter().all(|r| r.error.is_none()));
        // Legacy xdg-only tag survived the mirror write.
        assert_eq!(reports[0].tags_after.len(), 2);
        let snap = snapshot(&backend, &paths[0]).unwrap();
        assert_eq!(snap.all_tag_names(), ["Legacy", "Work"]);
        // Removing everything deletes both attributes.
        let reports = batch_edit_tags(
            &backend,
            &paths[..1],
            &[],
            &["legacy".into(), "WORK".into()],
            &opts(),
        );
        assert!(reports[0].tags_after.is_empty());
        assert!(snapshot(&backend, &paths[0]).unwrap().entries.is_empty());
        // Newline in a tag name is refused per-file, not a panic.
        let reports = batch_edit_tags(
            &backend,
            &paths,
            &[FinderTag {
                name: "bad\nname".into(),
                color: TagColor::None,
            }],
            &[],
            &opts(),
        );
        assert!(reports.iter().all(|r| r.error.is_some()));
    }

    #[test]
    fn batch_tags_survive_foreign_namespace_refusal() {
        struct LinuxLike(MemoryBackend);
        impl XattrBackend for LinuxLike {
            fn list(&self, p: &Path) -> XattrResult<Vec<String>> {
                self.0.list(p)
            }
            fn get(&self, p: &Path, n: &str) -> XattrResult<Option<Vec<u8>>> {
                self.0.get(p, n)
            }
            fn set(&self, p: &Path, n: &str, v: &[u8]) -> XattrResult<()> {
                if n.starts_with("com.apple.") {
                    Err(XattrError::Unsupported("namespace not permitted".into()))
                } else {
                    self.0.set(p, n, v)
                }
            }
            fn remove(&self, p: &Path, n: &str) -> XattrResult<()> {
                self.0.remove(p, n)
            }
            fn describe(&self) -> &'static str {
                "linux-like"
            }
        }
        let backend = LinuxLike(MemoryBackend::new());
        let paths = vec![PathBuf::from("/tmp/tagged")];
        let reports = batch_edit_tags(
            &backend,
            &paths,
            &[FinderTag {
                name: "Work".into(),
                color: TagColor::Blue,
            }],
            &[],
            &opts(),
        );
        assert!(reports[0].error.is_none(), "{:?}", reports[0].error);
        let snap = snapshot(&backend, &paths[0]).unwrap();
        assert_eq!(
            snap.xdg_tags(),
            ["Work"],
            "xdg mirror landed despite Finder refusal"
        );
    }

    #[test]
    fn checksum_stamp_and_verify() {
        let dir = TempDir::new("xattr-sum");
        let file = dir.path().join("data.bin");
        std::fs::write(&file, b"hello xattr").unwrap();
        let backend = MemoryBackend::new();
        assert_eq!(
            verify_checksum(&backend, &file).unwrap(),
            ChecksumVerdict::NoStamp
        );
        let hex = stamp_checksum(&backend, &file, &opts()).unwrap();
        assert_eq!(hex.len(), 64);
        assert_eq!(
            verify_checksum(&backend, &file).unwrap(),
            ChecksumVerdict::Match
        );
        std::fs::write(&file, b"tampered").unwrap();
        assert!(matches!(
            verify_checksum(&backend, &file).unwrap(),
            ChecksumVerdict::Mismatch { .. }
        ));
        backend.seed(&file, names::CHECKSUM_SHA256, b"xyz".to_vec());
        assert!(matches!(
            verify_checksum(&backend, &file).unwrap(),
            ChecksumVerdict::MalformedStamp(_)
        ));
    }

    #[test]
    fn checksum_progress_cancel_writes_no_stamp() {
        let dir = TempDir::new("xattr-sum-cancel");
        let file = dir.path().join("data.bin");
        std::fs::write(&file, vec![3u8; 300 * 1024]).unwrap();
        let backend = MemoryBackend::new();
        // Cancelled stamp: typed error, and no stamp attribute.
        let err = stamp_checksum_progress(&backend, &file, &opts(), &mut |_, _| false).unwrap_err();
        assert!(matches!(err, XattrError::Cancelled), "{err}");
        assert_eq!(
            verify_checksum(&backend, &file).unwrap(),
            ChecksumVerdict::NoStamp
        );
        // Progress stamp lands and verifies; cancelled verify is a
        // typed error, never a verdict from a partial read.
        let mut last = (0, 0);
        stamp_checksum_progress(&backend, &file, &opts(), &mut |d, t| {
            last = (d, t);
            true
        })
        .unwrap();
        assert_eq!(last, (300 * 1024, 300 * 1024));
        assert!(matches!(
            verify_checksum_progress(&backend, &file, &mut |_, _| false).unwrap_err(),
            XattrError::Cancelled
        ));
        assert_eq!(
            verify_checksum_progress(&backend, &file, &mut |_, _| true).unwrap(),
            ChecksumVerdict::Match
        );
    }

    #[test]
    fn batch_tags_progress_cancel_reports_remaining_untouched() {
        let dir = TempDir::new("xattr-batch-cancel");
        let paths: Vec<PathBuf> = (0..3)
            .map(|i| {
                let p = dir.path().join(format!("f{i}.txt"));
                std::fs::write(&p, b"x").unwrap();
                p
            })
            .collect();
        let backend = MemoryBackend::new();
        let add = [FinderTag {
            name: "Work".into(),
            color: TagColor::Blue,
        }];
        // Allow the first file, cancel before the second.
        let reports =
            batch_edit_tags_progress(&backend, &paths, &add, &[], &opts(), &mut |done, total| {
                assert_eq!(total, 3);
                done < 1
            });
        assert_eq!(reports.len(), 3, "one report per input path");
        assert!(reports[0].error.is_none(), "{:?}", reports[0].error);
        assert_eq!(reports[1].error.as_deref(), Some("cancelled"));
        assert_eq!(reports[2].error.as_deref(), Some("cancelled"));
        // First file really tagged; cancelled files untouched.
        assert_eq!(snapshot(&backend, &paths[0]).unwrap().xdg_tags(), ["Work"]);
        assert!(snapshot(&backend, &paths[1]).unwrap().entries.is_empty());
        assert!(snapshot(&backend, &paths[2]).unwrap().entries.is_empty());
    }

    #[test]
    fn display_decoding() {
        assert_eq!(display_value(b""), XattrDisplay::Empty);
        assert_eq!(
            display_value(b"hello\0"),
            XattrDisplay::Text("hello".into())
        );
        match display_value(&[0, 1, 2, 255]) {
            XattrDisplay::Binary { len, .. } => assert_eq!(len, 4),
            other => panic!("{other:?}"),
        }
        let plist = encode_where_froms(&["https://x.example/".into()]);
        assert!(matches!(display_value(&plist), XattrDisplay::Plist(_)));
    }

    #[test]
    fn bplist_round_trip_all_kinds() {
        use bplist::Value;
        let mut dict = BTreeMap::new();
        dict.insert("name".to_string(), Value::Str("Crabby".into()));
        dict.insert("count".to_string(), Value::Int(-42));
        dict.insert("big".to_string(), Value::Int(5_000_000_000));
        dict.insert("ratio".to_string(), Value::Real(2.5));
        dict.insert("on".to_string(), Value::Bool(true));
        dict.insert("off".to_string(), Value::Bool(false));
        dict.insert("blob".to_string(), Value::Data(vec![9, 8, 7]));
        dict.insert("when".to_string(), Value::Date(123_456.0));
        dict.insert(
            "list".to_string(),
            Value::Array(vec![
                Value::Str("日本語".into()),
                Value::Int(7),
                Value::Null,
            ]),
        );
        let root = Value::Dict(dict);
        assert_eq!(bplist::parse(&bplist::write(&root)).unwrap(), root);
        // Hostile inputs error, never panic.
        for junk in [
            &b""[..],
            b"bplist00",
            b"bplist00garbagegarbagegarbagegarbage12",
        ] {
            assert!(bplist::parse(junk).is_err());
        }
        let mut corrupt = bplist::write(&root);
        let n = corrupt.len();
        corrupt[n - 10] = 0xFF; // wreck trailer counts
        assert!(bplist::parse(&corrupt).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn os_backend_round_trip_on_real_file() {
        let dir = TempDir::new("xattr-os");
        let file = dir.path().join("real.txt");
        std::fs::write(&file, b"data").unwrap();
        let backend = OsBackend;
        // tmpfs/ext4 in CI support user.*; if the FS refuses, the
        // honest Unsupported path is the expected outcome instead.
        match set_attr(&backend, &file, "user.crabby.test", b"yes", &opts()) {
            Ok(()) => {
                let snap = snapshot(&backend, &file).unwrap();
                assert_eq!(snap.get("user.crabby.test").unwrap().value, b"yes");
                remove_attr(&backend, &file, "user.crabby.test", &opts()).unwrap();
                assert!(snapshot(&backend, &file)
                    .unwrap()
                    .get("user.crabby.test")
                    .is_none());
                assert!(matches!(
                    remove_attr(&backend, &file, "user.crabby.test", &opts()),
                    Err(XattrError::NotFound(_))
                ));
            }
            Err(XattrError::Unsupported(_)) => {}
            Err(e) => panic!("unexpected xattr error: {e}"),
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_xattr_name_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(validate_name(&format!("user.{c}x")).is_err(), "{c:?} accepted");
        }
    }
}

