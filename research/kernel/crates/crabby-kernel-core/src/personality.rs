//! Typed syscall / capability / personality model (research only).
//!
//! This module is a *host-testable model* of the layer a future
//! dual-personality Crabby kernel would need between foreign
//! userland conventions (Linux syscalls, Windows NT-style calls)
//! and common kernel objects. It is **not** wired into the boot
//! image, it does not boot anything, and it makes no Linux or
//! Windows compatibility claim: no real Linux or Windows binary
//! can run against it. See `../../docs/KERNEL_PERSONALITY.md` for
//! the honest scope and the hard walls (drivers, undocumented
//! Windows behaviour, anti-cheat/DRM) this model does not move.
//!
//! Design rules pinned down here, in code:
//!
//! * **Deny by default.** A process binding must be registered by
//!   the kernel, every object operation needs a capability token
//!   the kernel itself issued, and unknown syscalls / flags /
//!   access bits are refused rather than ignored.
//! * **Capabilities are unforgeable by construction in the model.**
//!   A token is just integers when it crosses a syscall boundary,
//!   so the kernel validates slot, generation, object, rights,
//!   pid, and personality against its own grant table plus a
//!   keyed check value. Guessing or tampering with any field
//!   fails validation; revocation bumps the generation so a
//!   replayed old token stays dead even if the slot is reused.
//! * **Personalities are namespaces, not just number tables.**
//!   A Linux fd and a Windows HANDLE with the same numeric value
//!   resolve in different tables, a token minted for one
//!   personality is invalid in another, and an object created
//!   under one personality is invisible to the other unless the
//!   kernel explicitly marked it shared *and* minted a separate
//!   capability for the other personality. There is no ambient
//!   cross-personality path to escape through.
//! * **Translation stubs are subsets.** Linux: open/openat, read,
//!   write, close, getpid, exit, wait4, and a collapsed
//!   spawn (fork+exec is *not* modelled faithfully). Windows:
//!   NtCreateFile/NtReadFile/NtWriteFile/NtClose/
//!   NtCreateUserProcess/NtWaitForSingleObject/
//!   NtTerminateProcess as *named* stubs — NT syscall numbers are
//!   undocumented and change between Windows builds, so this
//!   model deliberately does not hard-code them.
//! * **Agent semantic actions live above the kernel.** The
//!   [`agent`] submodule is a userspace-side gateway: it holds
//!   ordinary capabilities like any process, cannot mint them,
//!   needs a host-issued confirmation bound to the exact action
//!   before mutating, and every attempt is audited. The kernel
//!   itself knows nothing about semantic actions.
//! * **Audit + undo hooks.** Every dispatch attempt (allowed,
//!   denied, failed) appends an audit record and notifies an
//!   [`AuditSink`]; records carry op/object/outcome only, never
//!   path names or file contents. Mutations that can be inverted
//!   return an opaque [`UndoToken`]; undo is single-use, bound to
//!   the original binding, and itself audited.
//!
//! Everything is fixed-capacity and allocation-free, like the
//! rest of this crate. The check-value mixing below is a model
//! of unforgeability, not cryptography: a real kernel would keep
//! grants purely kernel-side (capability *slots*, seL4-style) so
//! userland never holds anything worth forging.

/// Which userland convention a process speaks. The personality is
/// part of a process's identity for capability and handle
/// purposes; it cannot be switched by presenting foreign numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Personality {
    /// Crabby's own (future) native convention.
    Native,
    Linux,
    Windows,
}

/// Kernel-side identity of a process: pid *and* personality.
/// The same pid under two personalities is two different
/// principals as far as capabilities are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessBinding {
    pub pid: u32,
    pub personality: Personality,
}

impl ProcessBinding {
    pub const fn new(pid: u32, personality: Personality) -> Self {
        ProcessBinding { pid, personality }
    }
}

/// Rights a capability can carry. A token only ever authorizes
/// the rights the kernel minted into it; attenuation can narrow
/// but never widen (see [`PersonalityKernel::attenuate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const NONE: Self = Rights(0);
    pub const READ: Self = Rights(1 << 0);
    pub const WRITE: Self = Rights(1 << 1);
    /// Create a new object under a directory capability.
    pub const CREATE: Self = Rights(1 << 2);
    /// Spawn a process from an image under a directory capability.
    pub const SPAWN: Self = Rights(1 << 3);
    /// Wait for a process object to exit.
    pub const WAIT: Self = Rights(1 << 4);
    /// Inspect object state (size, exit code) without mutating.
    pub const QUERY: Self = Rights(1 << 5);

    pub const fn union(self, other: Self) -> Self {
        Rights(self.0 | other.0)
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    pub const fn is_subset_of(self, other: Self) -> bool {
        other.contains(self)
    }
    /// Bits outside the defined set are never grantable; a request
    /// to mint them is a kernel-side bug and is refused.
    pub const fn is_known(self) -> bool {
        self.0 & !0b11_1111 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    File,
    Directory,
    Process,
}

/// Common kernel object identity. Linux fds, Windows HANDLEs, and
/// native handles are all just per-personality names for these;
/// the object itself has no personality-specific aliasing beyond
/// its owner/sharing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelObjectId(pub u64);

/// Errors of the common layer. Each personality maps these to
/// its own convention ([`KernelError::linux_errno`],
/// [`KernelError::ntstatus`]); the mapping is part of the stub
/// and is intentionally small.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    /// No capability, wrong capability, or policy refusal.
    AccessDenied,
    /// Forged/tampered/revoked token or undo token.
    InvalidCapability,
    /// Handle/fd does not resolve in this personality's table.
    BadHandle,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    /// Unknown syscall / unimplemented subset member.
    NotImplemented,
    /// Object exists but is the wrong kind for the operation.
    WrongKind,
    /// Wait on a still-running process (non-blocking model).
    WouldBlock,
    /// Fixed-capacity table exhausted.
    TableFull,
    /// Process binding was never registered by the kernel.
    UnknownProcess,
}

impl KernelError {
    /// Negative errno, Linux convention.
    pub const fn linux_errno(self) -> i64 {
        match self {
            KernelError::AccessDenied | KernelError::InvalidCapability => -13, // EACCES
            KernelError::BadHandle => -9,                                      // EBADF
            KernelError::InvalidArgument | KernelError::WrongKind => -22,      // EINVAL
            KernelError::NotFound => -2,                                       // ENOENT
            KernelError::AlreadyExists => -17,                                 // EEXIST
            KernelError::NotImplemented => -38,                                // ENOSYS
            KernelError::WouldBlock => -11,                                    // EAGAIN
            KernelError::TableFull => -24,                                     // EMFILE
            KernelError::UnknownProcess => -3,                                 // ESRCH
        }
    }

    /// NTSTATUS, Windows convention (documented values only).
    pub const fn ntstatus(self) -> u32 {
        match self {
            KernelError::AccessDenied | KernelError::InvalidCapability => 0xC000_0022,
            KernelError::BadHandle => 0xC000_0008, // STATUS_INVALID_HANDLE
            KernelError::InvalidArgument => 0xC000_000D, // STATUS_INVALID_PARAMETER
            KernelError::WrongKind => 0xC000_0024, // STATUS_OBJECT_TYPE_MISMATCH
            KernelError::NotFound => 0xC000_0034,  // STATUS_OBJECT_NAME_NOT_FOUND
            KernelError::AlreadyExists => 0xC000_0035, // STATUS_OBJECT_NAME_COLLISION
            KernelError::NotImplemented => 0xC000_0002, // STATUS_NOT_IMPLEMENTED
            KernelError::WouldBlock => 0x0000_0102, // STATUS_TIMEOUT
            KernelError::TableFull => 0xC000_009A, // STATUS_INSUFFICIENT_RESOURCES
            KernelError::UnknownProcess => 0xC000_003B, // STATUS_INVALID_CID
        }
    }
}

// ---- normalized names ----

pub const MAX_NAME: usize = 64;

/// A validated, normalized object name: `/`-separated components,
/// no empty/`.`/`..` components, no NUL/control characters, no
/// drive/ADS colons, no Windows reserved device names. Both
/// personality translators funnel into this, so a name that is
/// an escape attempt in either convention dies before it reaches
/// the common layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedName {
    bytes: [u8; MAX_NAME],
    len: u8,
}

impl NormalizedName {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    fn from_components(components: &[&[u8]]) -> Result<Self, KernelError> {
        let mut name = NormalizedName {
            bytes: [0; MAX_NAME],
            len: 0,
        };
        for (i, comp) in components.iter().enumerate() {
            validate_component(comp)?;
            let extra = comp.len() + if i == 0 { 0 } else { 1 };
            if name.len as usize + extra > MAX_NAME {
                return Err(KernelError::InvalidArgument);
            }
            if i > 0 {
                name.bytes[name.len as usize] = b'/';
                name.len += 1;
            }
            name.bytes[name.len as usize..name.len as usize + comp.len()].copy_from_slice(comp);
            name.len += comp.len() as u8;
        }
        if name.len == 0 {
            return Err(KernelError::InvalidArgument);
        }
        Ok(name)
    }
}

fn validate_component(comp: &[u8]) -> Result<(), KernelError> {
    if comp.is_empty() || comp == b"." || comp == b".." {
        return Err(KernelError::InvalidArgument);
    }
    // Trailing dot/space and ADS/drive colons are Windows aliases;
    // refuse them in both personalities so a Linux process cannot
    // plant a name a Windows process would interpret differently.
    if comp.ends_with(b".") || comp.ends_with(b" ") || comp.starts_with(b" ") {
        return Err(KernelError::InvalidArgument);
    }
    for &b in comp {
        // Printable ASCII only, minus the characters Windows
        // forbids or interprets (<>:"/\\|?*): a name one
        // personality can plant must mean the same in the other.
        if !(0x20..=0x7e).contains(&b)
            || matches!(b, b':' | b'\\' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*')
        {
            return Err(KernelError::InvalidArgument);
        }
    }
    // Windows reserved device names, with or without extension.
    let stem_end = comp.iter().position(|&b| b == b'.').unwrap_or(comp.len());
    // Windows trims trailing spaces/dots from the stem too:
    // "CON .txt" is still the CON device there.
    let mut stem = &comp[..stem_end];
    while matches!(stem.last(), Some(b' ') | Some(b'.')) {
        stem = &stem[..stem.len() - 1];
    }
    let reserved: [&[u8]; 8] = [
        b"CON", b"PRN", b"AUX", b"NUL", b"COM1", b"LPT1", b"CONIN$", b"CONOUT$",
    ];
    for r in reserved {
        if stem.eq_ignore_ascii_case(r) {
            return Err(KernelError::InvalidArgument);
        }
    }
    // COM0-9 / LPT0-9 generally.
    if stem.len() == 4
        && (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
        && stem[3].is_ascii_digit()
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Normalize a POSIX-style path. Absolute and relative spellings
/// collapse to the same name (the model has one flat namespace
/// under a directory capability; there is no cwd to escape from
/// and `..` is refused outright rather than resolved).
pub fn normalize_posix_path(path: &[u8]) -> Result<NormalizedName, KernelError> {
    // Bounded work: a valid name is at most MAX_NAME bytes plus
    // separators; megabytes of slashes are refused up front
    // instead of scanned.
    if path.is_empty() || path.len() > MAX_NAME + 16 || path.contains(&0) {
        return Err(KernelError::InvalidArgument);
    }
    let mut components: [&[u8]; 16] = [&[]; 16];
    let mut count = 0usize;
    for comp in path.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue; // leading/trailing/double slashes
        }
        if count >= components.len() {
            return Err(KernelError::InvalidArgument);
        }
        components[count] = comp;
        count += 1;
    }
    NormalizedName::from_components(&components[..count])
}

/// Normalize a Windows NT-style path given as UTF-16 code units.
/// Stub limitation, stated plainly: only ASCII is accepted;
/// non-ASCII names are refused instead of being lossily decoded.
/// `\??\C:\...`, `C:\...`, and `\Device\...`-style prefixes are
/// recognized only far enough to strip a drive prefix; anything
/// that still contains a colon (ADS `file.txt:stream`) or a
/// `..` component is refused.
pub fn normalize_windows_path(path: &[u16]) -> Result<NormalizedName, KernelError> {
    if path.is_empty() || path.len() > MAX_NAME + 8 {
        return Err(KernelError::InvalidArgument);
    }
    let mut ascii = [0u8; MAX_NAME + 8];
    for (i, &unit) in path.iter().enumerate() {
        if unit == 0 || unit > 0x7f {
            return Err(KernelError::InvalidArgument);
        }
        ascii[i] = unit as u8;
    }
    let mut rest = &ascii[..path.len()];
    // Win32 extended-length \\?\ and NT \??\ prefixes, only
    // before a drive path. UNC (\\server\share), device
    // (\Device\...), and pipe paths are refused, not aliased
    // into the local namespace.
    // Separator- and case-agnostic: Windows treats '/' as a
    // separator and the device namespace case-insensitively, so
    // `//server/share`, `/device/...`, and `\DEVICE\...` are the
    // same escapes as their backslash spellings.
    let sep = |b: u8| b == b'\\' || b == b'/';
    let starts_ci = |rest: &[u8], prefix: &[u8]| {
        rest.len() >= prefix.len()
            && rest[..prefix.len()]
                .iter()
                .zip(prefix)
                .all(|(&a, &b)| a.eq_ignore_ascii_case(&b) || (sep(a) && sep(b)))
    };
    let extended = rest.len() >= 4
        && sep(rest[0])
        && ((sep(rest[1]) && rest[2] == b'?' && sep(rest[3]))
            || (rest[1] == b'?' && rest[2] == b'?' && sep(rest[3])));
    if extended {
        rest = &rest[4..];
        if !(rest.len() >= 3 && rest[0].is_ascii_alphabetic() && rest[1] == b':' && sep(rest[2])) {
            return Err(KernelError::InvalidArgument);
        }
    } else if (rest.len() >= 2 && sep(rest[0]) && sep(rest[1]))
        || starts_ci(rest, br"\device\")
        || starts_ci(rest, br"\dosdevices\")
        || starts_ci(rest, br"\global??\")
        || (rest.len() > 1
            && sep(rest[0])
            && (rest[1..].eq_ignore_ascii_case(b"device")
                || rest[1..].eq_ignore_ascii_case(b"dosdevices")))
    {
        return Err(KernelError::InvalidArgument);
    }
    // Drive prefix X:\ or X:/ — after this, any remaining colon
    // is an alternate-data-stream attempt and validate_component
    // refuses it.
    if rest.len() >= 3
        && rest[0].is_ascii_alphabetic()
        && rest[1] == b':'
        && (rest[2] == b'\\' || rest[2] == b'/')
    {
        rest = &rest[3..];
    }
    // Windows lookup is case-insensitive: fold to lowercase so
    // Notes.txt and notes.txt are the same object.
    let mut folded = [0u8; MAX_NAME + 8];
    for (i, &b) in rest.iter().enumerate() {
        folded[i] = b.to_ascii_lowercase();
    }
    let rest = &folded[..rest.len()];
    let mut components: [&[u8]; 16] = [&[]; 16];
    let mut count = 0usize;
    for comp in rest.split(|&b| b == b'\\' || b == b'/') {
        if comp.is_empty() {
            continue;
        }
        if count >= components.len() {
            return Err(KernelError::InvalidArgument);
        }
        components[count] = comp;
        count += 1;
    }
    NormalizedName::from_components(&components[..count])
}

// ---- capability tokens ----

/// An opaque capability token as userland would hold it: plain
/// integers. Fields are private so safe Rust code outside this
/// module cannot construct one except through
/// [`CapabilityToken::from_raw_parts`], which models exactly
/// what an attacker *can* do — supply arbitrary integers across
/// the syscall boundary. The kernel accepts a token only if it
/// matches a live grant exactly, check value included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityToken {
    slot: u16,
    generation: u32,
    object: u64,
    rights: u32,
    pid: u32,
    personality: Personality,
    check: u64,
}

impl CapabilityToken {
    /// Build a token from raw integers, as a hostile process
    /// would. This never grants anything by itself; the kernel
    /// validates against its grant table on every use.
    pub fn from_raw_parts(
        slot: u16,
        generation: u32,
        object: u64,
        rights: u32,
        pid: u32,
        personality: Personality,
        check: u64,
    ) -> Self {
        CapabilityToken {
            slot,
            generation,
            object,
            rights,
            pid,
            personality,
            check,
        }
    }

    pub fn object(&self) -> KernelObjectId {
        KernelObjectId(self.object)
    }
    pub fn rights(&self) -> Rights {
        Rights(self.rights)
    }
    pub fn personality(&self) -> Personality {
        self.personality
    }
}

/// Opaque, single-use undo handle returned for invertible
/// mutations. Same forgery model as [`CapabilityToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoToken {
    seq: u64,
    check: u64,
}

impl UndoToken {
    pub fn from_raw_parts(seq: u64, check: u64) -> Self {
        UndoToken { seq, check }
    }
}

/// Keyed mixing for check values. Model of unforgeability only —
/// see the module docs. Not cryptography, never use as such.
fn mix(secret: u64, words: &[u64]) -> u64 {
    let mut h = secret ^ 0x9e37_79b9_7f4a_7c15;
    for &w in words {
        h ^= w.wrapping_add(0x9e37_79b9_7f4a_7c15);
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
    }
    h
}

fn personality_tag(p: Personality) -> u64 {
    match p {
        Personality::Native => 1,
        Personality::Linux => 2,
        Personality::Windows => 3,
    }
}

/// Constant-time equality for check values, so the model does
/// not teach a timing side channel.
fn ct_eq(a: u64, b: u64) -> bool {
    let mut diff = a ^ b;
    diff |= diff >> 32;
    diff |= diff >> 16;
    diff |= diff >> 8;
    diff |= diff >> 4;
    diff |= diff >> 2;
    diff |= diff >> 1;
    diff & 1 == 0
}

// ---- structured syscall table (common layer) ----

/// The complete common-layer operation set of the model. Every
/// personality stub translates into one of these; there is no
/// other door into the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelOpKind {
    Open,
    Read,
    Write,
    Close,
    Spawn,
    Wait,
    Exit,
    GetPid,
    Query,
}

/// One row of the structured syscall table: what an operation
/// needs and how it is accounted. Dispatch consults this table
/// rather than open-coding policy per call site.
#[derive(Debug, Clone, Copy)]
pub struct SyscallDescriptor {
    pub kind: KernelOpKind,
    pub name: &'static str,
    /// Rights the presented capability must carry. `Open` is
    /// dynamic (access + optional CREATE) and records NONE
    /// here; dispatch computes the real requirement.
    pub required_rights: Rights,
    /// Object kind the capability must name, if any.
    pub object_kind: Option<ObjectKind>,
    pub mutating: bool,
    /// Whether a successful call can return an undo token.
    pub undoable: bool,
}

pub const SYSCALL_TABLE: &[SyscallDescriptor] = &[
    SyscallDescriptor {
        kind: KernelOpKind::Open,
        name: "open",
        // Dynamic: access rights (+ CREATE when creating),
        // computed at dispatch; no single static baseline.
        required_rights: Rights::NONE,
        object_kind: Some(ObjectKind::Directory),
        mutating: false,
        undoable: true, // only when it creates
    },
    SyscallDescriptor {
        kind: KernelOpKind::Read,
        name: "read",
        required_rights: Rights::READ,
        object_kind: Some(ObjectKind::File),
        mutating: false,
        undoable: false,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Write,
        name: "write",
        required_rights: Rights::WRITE,
        object_kind: Some(ObjectKind::File),
        mutating: true,
        undoable: true,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Close,
        name: "close",
        required_rights: Rights::NONE,
        object_kind: None,
        mutating: false,
        undoable: false,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Spawn,
        name: "spawn",
        required_rights: Rights::SPAWN,
        object_kind: Some(ObjectKind::Directory),
        mutating: true,
        undoable: true,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Wait,
        name: "wait",
        required_rights: Rights::WAIT,
        object_kind: Some(ObjectKind::Process),
        mutating: false,
        undoable: false,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Exit,
        name: "exit",
        required_rights: Rights::NONE,
        object_kind: None,
        mutating: true,
        undoable: false,
    },
    SyscallDescriptor {
        kind: KernelOpKind::Query,
        name: "query",
        required_rights: Rights::QUERY,
        object_kind: None,
        mutating: false,
        undoable: false,
    },
    SyscallDescriptor {
        kind: KernelOpKind::GetPid,
        name: "getpid",
        required_rights: Rights::NONE,
        object_kind: None,
        mutating: false,
        undoable: false,
    },
];

pub fn descriptor(kind: KernelOpKind) -> &'static SyscallDescriptor {
    SYSCALL_TABLE
        .iter()
        .find(|d| d.kind == kind)
        .expect("every KernelOpKind has a table row")
}

// ---- common requests ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
    ReadWrite,
    Append,
}

impl AccessMode {
    pub fn rights(self) -> Rights {
        match self {
            AccessMode::Read => Rights::READ,
            AccessMode::Write | AccessMode::Append => Rights::WRITE,
            AccessMode::ReadWrite => Rights::READ.union(Rights::WRITE),
        }
    }
}

/// A foreign handle as presented by userland: the numeric value
/// *plus* the personality namespace it claims to belong to.
/// Resolution requires the namespace to match the caller's
/// binding exactly, so replaying a Windows HANDLE value as a
/// Linux fd (or vice versa) resolves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignHandle {
    pub personality: Personality,
    pub raw: u32,
}

/// A translated, typed request to the common layer. Translators
/// produce these; only `dispatch` executes them, and only after
/// capability validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommonRequest {
    Open {
        name: NormalizedName,
        access: AccessMode,
        create: bool,
        /// Windows FILE_CREATE semantics: fail if it exists.
        /// Linux O_CREAT is never exclusive.
        create_exclusive: bool,
        truncate: bool,
    },
    Read {
        handle: ForeignHandle,
        len: u32,
    },
    Write {
        handle: ForeignHandle,
        len: u32,
    },
    Close {
        handle: ForeignHandle,
    },
    Spawn {
        image: NormalizedName,
    },
    Wait {
        handle: ForeignHandle,
    },
    Exit {
        code: i32,
    },
    GetPid,
    /// Inspect size (file/dir) or exit code (process, -1 while
    /// running) under a QUERY capability.
    Query {
        handle: ForeignHandle,
    },
}

impl CommonRequest {
    pub fn kind(&self) -> KernelOpKind {
        match self {
            CommonRequest::Open { .. } => KernelOpKind::Open,
            CommonRequest::Read { .. } => KernelOpKind::Read,
            CommonRequest::Write { .. } => KernelOpKind::Write,
            CommonRequest::Close { .. } => KernelOpKind::Close,
            CommonRequest::Spawn { .. } => KernelOpKind::Spawn,
            CommonRequest::Wait { .. } => KernelOpKind::Wait,
            CommonRequest::Exit { .. } => KernelOpKind::Exit,
            CommonRequest::GetPid => KernelOpKind::GetPid,
            CommonRequest::Query { .. } => KernelOpKind::Query,
        }
    }
}

// ---- Linux personality stub ----

/// Linux x86-64 syscall numbers for the modelled subset only.
/// Numbers not in this table are `ENOSYS`, never guessed.
pub const LINUX_SYSCALLS: &[(u64, &str, KernelOpKind)] = &[
    (0, "read", KernelOpKind::Read),
    (1, "write", KernelOpKind::Write),
    (2, "open", KernelOpKind::Open),
    (3, "close", KernelOpKind::Close),
    (39, "getpid", KernelOpKind::GetPid),
    (59, "execve", KernelOpKind::Spawn),
    (60, "exit", KernelOpKind::Exit),
    (61, "wait4", KernelOpKind::Wait),
    (257, "openat", KernelOpKind::Open),
];

pub fn linux_syscall_kind(number: u64) -> Result<KernelOpKind, KernelError> {
    LINUX_SYSCALLS
        .iter()
        .find(|(n, _, _)| *n == number)
        .map(|(_, _, k)| *k)
        .ok_or(KernelError::NotImplemented)
}

/// Linux open flags (subset). Unknown bits are refused: silently
/// ignoring a flag the caller relied on (O_CLOEXEC semantics,
/// O_DIRECT, ...) would be a compatibility lie.
pub mod linux_flags {
    pub const O_RDONLY: u32 = 0;
    pub const O_WRONLY: u32 = 1;
    pub const O_RDWR: u32 = 2;
    pub const O_CREAT: u32 = 0o100;
    pub const O_TRUNC: u32 = 0o1000;
    pub const O_APPEND: u32 = 0o2000;
    pub const KNOWN: u32 = 0b11 | O_CREAT | O_TRUNC | O_APPEND;
}

/// Typed Linux-side request, as a translator in a real kernel
/// would build from registers after copying user memory. The
/// copy/validation of user pointers is the shell's job (see
/// `process::AddressSpace::validate_range`); this stub starts
/// from already-copied values.
#[derive(Debug, Clone, Copy)]
pub enum LinuxRequest<'a> {
    Open {
        path: &'a [u8],
        flags: u32,
    },
    Read {
        fd: i32,
        len: u32,
    },
    Write {
        fd: i32,
        len: u32,
    },
    Close {
        fd: i32,
    },
    /// Collapsed fork+execve. Honest stub: real Linux process
    /// creation is two operations with a full address-space copy
    /// between them; the model only needs "start this image".
    Spawn {
        path: &'a [u8],
    },
    Wait {
        fd: i32,
    },
    Exit {
        code: i32,
    },
    GetPid,
}

fn linux_handle(fd: i32) -> Result<ForeignHandle, KernelError> {
    // 0/1/2 (stdio) are not modelled as objects; presenting them
    // here is a bad handle, not console access by the back door.
    if fd < 3 {
        return Err(KernelError::BadHandle);
    }
    Ok(ForeignHandle {
        personality: Personality::Linux,
        raw: fd as u32,
    })
}

pub fn translate_linux(req: LinuxRequest) -> Result<CommonRequest, KernelError> {
    Ok(match req {
        LinuxRequest::Open { path, flags } => {
            if flags & !linux_flags::KNOWN != 0 {
                return Err(KernelError::InvalidArgument);
            }
            // Append/truncate semantics this subset cannot
            // honour in the requested mode are refused, never
            // silently dropped (O_APPEND on a read mode) or
            // widened into a mutation (O_TRUNC on O_RDONLY).
            if flags & linux_flags::O_APPEND != 0 && flags & 0b11 != linux_flags::O_WRONLY {
                return Err(KernelError::InvalidArgument);
            }
            if flags & linux_flags::O_TRUNC != 0 && flags & 0b11 == linux_flags::O_RDONLY {
                return Err(KernelError::InvalidArgument);
            }
            let access = match flags & 0b11 {
                linux_flags::O_RDONLY => AccessMode::Read,
                linux_flags::O_WRONLY => {
                    if flags & linux_flags::O_APPEND != 0 {
                        AccessMode::Append
                    } else {
                        AccessMode::Write
                    }
                }
                linux_flags::O_RDWR => AccessMode::ReadWrite,
                _ => return Err(KernelError::InvalidArgument),
            };
            CommonRequest::Open {
                name: normalize_posix_path(path)?,
                access,
                create: flags & linux_flags::O_CREAT != 0,
                create_exclusive: false,
                truncate: flags & linux_flags::O_TRUNC != 0,
            }
        }
        LinuxRequest::Read { fd, len } => CommonRequest::Read {
            handle: linux_handle(fd)?,
            len,
        },
        LinuxRequest::Write { fd, len } => CommonRequest::Write {
            handle: linux_handle(fd)?,
            len,
        },
        LinuxRequest::Close { fd } => CommonRequest::Close {
            handle: linux_handle(fd)?,
        },
        LinuxRequest::Spawn { path } => CommonRequest::Spawn {
            image: normalize_posix_path(path)?,
        },
        LinuxRequest::Wait { fd } => CommonRequest::Wait {
            handle: linux_handle(fd)?,
        },
        LinuxRequest::Exit { code } => CommonRequest::Exit { code },
        LinuxRequest::GetPid => CommonRequest::GetPid,
    })
}

// ---- Windows personality stub ----

/// Named NT-style stubs and the common operation each maps to.
/// Deliberately no syscall numbers: the NT syscall table is
/// undocumented and renumbered between Windows releases, so a
/// real implementation would need per-build tables obtained
/// legitimately — one of the hard walls in the design doc.
pub const WINDOWS_STUBS: &[(&str, KernelOpKind)] = &[
    ("NtCreateFile", KernelOpKind::Open),
    ("NtReadFile", KernelOpKind::Read),
    ("NtWriteFile", KernelOpKind::Write),
    ("NtClose", KernelOpKind::Close),
    ("NtCreateUserProcess", KernelOpKind::Spawn),
    ("NtWaitForSingleObject", KernelOpKind::Wait),
    ("NtTerminateProcess", KernelOpKind::Exit),
];

pub fn windows_stub_kind(name: &str) -> Result<KernelOpKind, KernelError> {
    WINDOWS_STUBS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, k)| *k)
        .ok_or(KernelError::NotImplemented)
}

/// Windows desired-access bits (documented subset). Unknown
/// bits are refused for the same reason as Linux flags.
pub mod windows_access {
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const KNOWN: u32 = GENERIC_READ | GENERIC_WRITE | FILE_APPEND_DATA | SYNCHRONIZE;
}

/// Windows create dispositions (documented subset).
pub mod windows_disposition {
    pub const FILE_OPEN: u32 = 1;
    pub const FILE_CREATE: u32 = 2;
    pub const FILE_OPEN_IF: u32 = 3;
    pub const FILE_OVERWRITE_IF: u32 = 5;
}

#[derive(Debug, Clone, Copy)]
pub enum WindowsRequest<'a> {
    CreateFile {
        path: &'a [u16],
        desired_access: u32,
        disposition: u32,
    },
    ReadFile {
        handle: u64,
        len: u32,
    },
    WriteFile {
        handle: u64,
        len: u32,
    },
    CloseHandle {
        handle: u64,
    },
    CreateProcess {
        image: &'a [u16],
    },
    WaitForSingleObject {
        handle: u64,
    },
    TerminateProcess {
        code: i32,
    },
}

fn windows_handle(handle: u64) -> Result<ForeignHandle, KernelError> {
    // NULL and the pseudo-handles ((HANDLE)-1 current process,
    // -2 current thread) must never resolve to a real object.
    if handle == 0 || handle == u64::MAX || handle == u64::MAX - 1 || handle > u32::MAX as u64 {
        return Err(KernelError::BadHandle);
    }
    Ok(ForeignHandle {
        personality: Personality::Windows,
        raw: handle as u32,
    })
}

pub fn translate_windows(req: WindowsRequest) -> Result<CommonRequest, KernelError> {
    Ok(match req {
        WindowsRequest::CreateFile {
            path,
            desired_access,
            disposition,
        } => {
            if desired_access & !windows_access::KNOWN != 0 {
                return Err(KernelError::InvalidArgument);
            }
            let read = desired_access & windows_access::GENERIC_READ != 0;
            let write = desired_access & windows_access::GENERIC_WRITE != 0;
            let append = desired_access & windows_access::FILE_APPEND_DATA != 0;
            let access = match (read, write, append) {
                (true, false, false) => AccessMode::Read,
                (false, true, false) => AccessMode::Write,
                (true, true, _) => AccessMode::ReadWrite,
                (false, _, true) => AccessMode::Append,
                (true, false, true) => AccessMode::ReadWrite,
                // SYNCHRONIZE-only or empty access opens nothing
                // this subset can honour.
                _ => return Err(KernelError::InvalidArgument),
            };
            let (create, create_exclusive, truncate) = match disposition {
                windows_disposition::FILE_OPEN => (false, false, false),
                windows_disposition::FILE_CREATE => (true, true, false),
                windows_disposition::FILE_OPEN_IF => (true, false, false),
                windows_disposition::FILE_OVERWRITE_IF => (true, false, true),
                _ => return Err(KernelError::InvalidArgument),
            };
            CommonRequest::Open {
                name: normalize_windows_path(path)?,
                access,
                create,
                create_exclusive,
                truncate,
            }
        }
        WindowsRequest::ReadFile { handle, len } => CommonRequest::Read {
            handle: windows_handle(handle)?,
            len,
        },
        WindowsRequest::WriteFile { handle, len } => CommonRequest::Write {
            handle: windows_handle(handle)?,
            len,
        },
        WindowsRequest::CloseHandle { handle } => CommonRequest::Close {
            handle: windows_handle(handle)?,
        },
        WindowsRequest::CreateProcess { image } => CommonRequest::Spawn {
            image: normalize_windows_path(image)?,
        },
        WindowsRequest::WaitForSingleObject { handle } => CommonRequest::Wait {
            handle: windows_handle(handle)?,
        },
        WindowsRequest::TerminateProcess { code } => CommonRequest::Exit { code },
    })
}

// ---- audit ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Allowed,
    Denied,
    Failed,
}

/// One audit record. Carries the operation, object, and outcome
/// only — never names, paths, or contents, matching the agent
/// API's audit posture (`docs/AGENT_SECURITY_MODEL.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub pid: u32,
    pub personality: Personality,
    pub op: &'static str,
    pub object: Option<KernelObjectId>,
    pub outcome: AuditOutcome,
    pub mutating: bool,
}

/// Hook for an external audit consumer (in a real system: a
/// host-owned append-only log outside any process's reach).
/// The kernel calls it for *every* attempt, denied included;
/// a sink cannot veto, only record.
pub trait AuditSink {
    fn record(&mut self, record: &AuditRecord);
}

/// Sink that discards records (the kernel's internal ring still
/// keeps them).
pub struct NullAuditSink;
impl AuditSink for NullAuditSink {
    fn record(&mut self, _record: &AuditRecord) {}
}

// ---- the kernel model ----

pub const MAX_PROCESSES: usize = 16;
pub const MAX_OBJECTS: usize = 32;
pub const MAX_GRANTS: usize = 64;
pub const MAX_HANDLES: usize = 64;
pub const MAX_AUDIT: usize = 128;
pub const MAX_UNDO: usize = 32;
/// Cap on one modelled read/write, like `process::WRITE_MAX`.
pub const IO_MAX: u32 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct Object {
    id: u64,
    kind: ObjectKind,
    name: Option<NormalizedName>,
    owner: Personality,
    /// Explicitly shared across personalities by the kernel.
    /// Sharing alone grants nothing: the other personality still
    /// needs its own capability (see module docs).
    shared: bool,
    size: u64,
    exit_code: Option<i32>,
    owner_pid: u32,
    /// Directory object this file lives in. Files created via
    /// Open are scoped to the directory capability used: a
    /// capability for directory B cannot name, open, or collide
    /// with a file created in directory A. `None` is the
    /// kernel-registered root namespace (pre-existing objects
    /// the kernel itself placed, e.g. shared files/images).
    parent: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Grant {
    generation: u32,
    object: u64,
    rights: Rights,
    pid: u32,
    personality: Personality,
    live: bool,
    /// Derivation-tree parent: (slot, generation) of the grant
    /// this one was attenuated/delegated from. `None` for
    /// kernel-minted roots (mint/open/spawn). A derived grant
    /// validates only while every ancestor is live at the
    /// pinned generation, so revoking (or exiting) a parent
    /// invalidates the whole subtree beneath it.
    parent: Option<(u16, u32)>,
}

#[derive(Debug, Clone, Copy)]
struct HandleEntry {
    pid: u32,
    personality: Personality,
    raw: u32,
    object: u64,
}

#[derive(Debug, Clone, Copy)]
enum Inverse {
    /// Restore `prev_size`, but only if the object still has
    /// exactly `expected_size` (the size this operation left):
    /// undoing over later writes would destroy them.
    TruncateTo {
        object: u64,
        prev_size: u64,
        expected_size: u64,
    },
    RemoveCreated {
        object: u64,
    },
    /// Agent create+write: remove the file only if it still has
    /// exactly the size that write left.
    RemoveCreatedWithSize {
        object: u64,
        expected_size: u64,
    },
    TerminateSpawned {
        object: u64,
    },
}

#[derive(Debug, Clone, Copy)]
struct UndoRecord {
    seq: u64,
    pid: u32,
    personality: Personality,
    inverse: Inverse,
    used: bool,
}

/// What a successful dispatch returns. `capability`/`handle`
/// are set by Open/Spawn (the new object the caller may now
/// use); `undo` is set by invertible mutations.
#[derive(Debug, Clone, Copy)]
pub struct DispatchOutcome {
    pub value: i64,
    pub capability: Option<CapabilityToken>,
    /// Open deduped to an identical grant the binding already
    /// held: the token predates this call, so a caller doing
    /// internal cleanup (the agent gateway) must not revoke
    /// authority it did not mint here.
    pub capability_preexisting: bool,
    pub handle: Option<ForeignHandle>,
    pub undo: Option<UndoToken>,
}

impl DispatchOutcome {
    fn value(value: i64) -> Self {
        DispatchOutcome {
            value,
            capability: None,
            capability_preexisting: false,
            handle: None,
            undo: None,
        }
    }
}

/// The common-layer kernel model. All `register_*` / `mint_*` /
/// `revoke` methods are kernel-side authority: in a real kernel
/// they are unreachable from userland, which only ever reaches
/// [`PersonalityKernel::dispatch`], [`PersonalityKernel::attenuate`]
/// (narrowing its own token), and [`PersonalityKernel::undo`].
pub struct PersonalityKernel {
    secret: u64,
    processes: [Option<ProcessBinding>; MAX_PROCESSES],
    objects: [Option<Object>; MAX_OBJECTS],
    grants: [Option<Grant>; MAX_GRANTS],
    handles: [Option<HandleEntry>; MAX_HANDLES],
    audit: [Option<AuditRecord>; MAX_AUDIT],
    audit_next: u64,
    undo_records: [Option<UndoRecord>; MAX_UNDO],
    next_undo_seq: u64,
    next_object: u64,
    next_handle: u32,
    next_pid: u32,
    /// Set by dispatch_inner: actual object/mutating for audit.
    audit_object: Option<u64>,
    audit_mutating: bool,
}

impl PersonalityKernel {
    /// `secret` keys the token check values. A real kernel would
    /// draw it from a CSPRNG at boot and never expose it; the
    /// model takes it as a parameter so tests are deterministic.
    pub fn new(secret: u64) -> Self {
        PersonalityKernel {
            secret,
            processes: [None; MAX_PROCESSES],
            objects: [None; MAX_OBJECTS],
            grants: [None; MAX_GRANTS],
            handles: [None; MAX_HANDLES],
            audit: [None; MAX_AUDIT],
            audit_next: 0,
            undo_records: [None; MAX_UNDO],
            next_undo_seq: 1,
            next_object: 1,
            next_handle: 3, // above Linux stdio / Windows pseudo range
            next_pid: 100,
            audit_object: None,
            audit_mutating: false,
        }
    }

    // -- kernel-side authority --

    /// Register a process binding and its process object.
    /// Returns the process object id (what a WAIT capability
    /// would name). Re-registering the same binding is a no-op
    /// returning the existing object.
    pub fn register_process(
        &mut self,
        binding: ProcessBinding,
    ) -> Result<KernelObjectId, KernelError> {
        if binding.pid == 0 {
            // pid 0 is the owner_pid sentinel for kernel objects.
            return Err(KernelError::InvalidArgument);
        }
        if self.is_registered(binding) {
            let obj = self
                .objects
                .iter()
                .flatten()
                .find(|o| {
                    o.kind == ObjectKind::Process
                        && o.owner_pid == binding.pid
                        && o.owner == binding.personality
                })
                .ok_or(KernelError::NotFound)?;
            // An exited binding is dead: reporting success
            // would leave the caller with a binding every
            // dispatch refuses as UnknownProcess. Pids are
            // never recycled here; register a fresh binding.
            if obj.exit_code.is_some() {
                return Err(KernelError::AlreadyExists);
            }
            return Ok(KernelObjectId(obj.id));
        }
        // Preflight both tables: claiming the process slot and
        // then failing to allocate its object would leave a
        // half-registered binding that dispatch accepts.
        if !self.processes.iter().any(|p| p.is_none())
            || !self.objects.iter().any(|o| o.is_none())
            || self.next_object == u64::MAX
        {
            return Err(KernelError::TableFull);
        }
        let slot = self
            .processes
            .iter_mut()
            .find(|p| p.is_none())
            .ok_or(KernelError::TableFull)?;
        *slot = Some(binding);
        // Spawn must never assign a pid that is already registered.
        if binding.pid >= self.next_pid && binding.pid < u32::MAX {
            self.next_pid = binding.pid + 1;
        }
        let id = self.alloc_object(Object {
            id: 0,
            kind: ObjectKind::Process,
            name: None,
            owner: binding.personality,
            shared: false,
            size: 0,
            exit_code: None,
            owner_pid: binding.pid,
            parent: None,
        })?;
        Ok(KernelObjectId(id))
    }

    fn is_registered(&self, binding: ProcessBinding) -> bool {
        self.processes.iter().flatten().any(|p| *p == binding)
    }

    /// Registered and not exited: the only bindings that may
    /// hold or exercise authority.
    fn is_live_binding(&self, binding: ProcessBinding) -> bool {
        self.is_registered(binding)
            && !self.objects.iter().flatten().any(|o| {
                o.kind == ObjectKind::Process
                    && o.owner_pid == binding.pid
                    && o.owner == binding.personality
                    && o.exit_code.is_some()
            })
    }

    /// Register a pre-existing object (e.g. the root directory,
    /// a shared file). Created files/processes go through
    /// dispatch instead.
    pub fn register_object(
        &mut self,
        kind: ObjectKind,
        name: Option<NormalizedName>,
        owner: Personality,
        shared: bool,
    ) -> Result<KernelObjectId, KernelError> {
        // Process objects are born with a binding (register_process
        // / spawn): a bare one carries the sentinel owner pid 0,
        // no live process behind it, yet WAIT/QUERY would treat
        // it as a child that can exit and be reaped.
        if kind == ObjectKind::Process {
            return Err(KernelError::InvalidArgument);
        }
        self.check_no_duplicate_name(name, None)?;
        let id = self.alloc_object(Object {
            id: 0,
            kind,
            name,
            owner,
            shared,
            size: 0,
            exit_code: None,
            owner_pid: 0,
            parent: None,
        })?;
        Ok(KernelObjectId(id))
    }

    fn check_no_duplicate_name(
        &self,
        name: Option<NormalizedName>,
        parent: Option<u64>,
    ) -> Result<(), KernelError> {
        // Duplicate (name, parent) would shadow: lookup finds
        // the first, the second is unreachable/wrong-kind bait.
        // A root (parent None) name is visible from every
        // directory, so it also collides with any
        // directory-scoped name, and vice versa: otherwise
        // which object a directory capability opens depends on
        // registration order.
        if name.is_some()
            && self.objects.iter().flatten().any(|o| {
                o.name == name && (o.parent == parent || o.parent.is_none() || parent.is_none())
            })
        {
            return Err(KernelError::AlreadyExists);
        }
        Ok(())
    }

    /// Name lookup under a directory capability: the
    /// directory-scoped object wins over a root object of the
    /// same name (registration refuses that collision, but
    /// lookup must not be order-dependent if it ever exists).
    fn find_named(&self, name: NormalizedName, parent: u64) -> Option<u64> {
        self.objects
            .iter()
            .flatten()
            .find(|o| o.name == Some(name) && o.parent == Some(parent))
            .or_else(|| {
                self.objects
                    .iter()
                    .flatten()
                    .find(|o| o.name == Some(name) && o.parent.is_none())
            })
            .map(|o| o.id)
    }

    /// Register a pre-existing object inside a directory, so
    /// only a capability for that directory can name it.
    pub fn register_object_in(
        &mut self,
        directory: KernelObjectId,
        kind: ObjectKind,
        name: Option<NormalizedName>,
        owner: Personality,
        shared: bool,
    ) -> Result<KernelObjectId, KernelError> {
        if kind == ObjectKind::Process {
            return Err(KernelError::InvalidArgument);
        }
        let dir = self.object(directory.0).ok_or(KernelError::NotFound)?;
        if dir.kind != ObjectKind::Directory {
            return Err(KernelError::WrongKind);
        }
        self.check_no_duplicate_name(name, Some(directory.0))?;
        let id = self.alloc_object(Object {
            id: 0,
            kind,
            name,
            owner,
            shared,
            size: 0,
            exit_code: None,
            owner_pid: 0,
            parent: Some(directory.0),
        })?;
        Ok(KernelObjectId(id))
    }

    fn has_grant_slot(&self) -> bool {
        self.grants.iter().enumerate().any(|(i, g)| {
            g.is_none()
                || ((!self.grant_chain_live(i) || self.object(g.unwrap().object).is_none())
                    && g.unwrap().generation < u32::MAX)
        })
    }

    /// Grant at `slot` and every derivation ancestor live at
    /// their pinned generations. Bounded walk: a forged cycle
    /// (slot reuse can only break generations, never close a
    /// loop) still terminates.
    fn grant_chain_live(&self, slot: usize) -> bool {
        let mut cur = slot;
        for _ in 0..=MAX_GRANTS {
            let Some(grant) = self.grants.get(cur).copied().flatten() else {
                return false;
            };
            if !grant.live {
                return false;
            }
            match grant.parent {
                None => return true,
                Some((parent_slot, parent_generation)) => {
                    match self.grants.get(parent_slot as usize).copied().flatten() {
                        Some(parent) if parent.generation == parent_generation => {
                            cur = parent_slot as usize;
                        }
                        _ => return false,
                    }
                }
            }
        }
        false
    }

    /// Mark every grant whose derivation chain is broken dead,
    /// so revoked subtrees free their slots instead of
    /// lingering as live-flagged corpses.
    fn cascade_revoked(&mut self) {
        loop {
            let mut changed = false;
            for i in 0..MAX_GRANTS {
                if self.grants[i].is_some_and(|g| g.live) && !self.grant_chain_live(i) {
                    if let Some(g) = &mut self.grants[i] {
                        g.live = false;
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
    fn has_handle_slot(&self) -> bool {
        self.handles.iter().any(|h| h.is_none())
    }

    fn alloc_object(&mut self, mut obj: Object) -> Result<u64, KernelError> {
        if self.next_object == u64::MAX {
            return Err(KernelError::TableFull); // ids must not wrap/reuse
        }
        let slot = self
            .objects
            .iter_mut()
            .find(|o| o.is_none())
            .ok_or(KernelError::TableFull)?;
        obj.id = self.next_object;
        self.next_object += 1;
        let id = obj.id;
        *slot = Some(obj);
        Ok(id)
    }

    fn object(&self, id: u64) -> Option<&Object> {
        self.objects.iter().flatten().find(|o| o.id == id)
    }

    fn object_mut(&mut self, id: u64) -> Option<&mut Object> {
        self.objects.iter_mut().flatten().find(|o| o.id == id)
    }

    /// Mint a capability. Kernel-side only. Refuses unknown
    /// rights bits and objects that do not exist; a capability
    /// for a personality that does not own the object is only
    /// mintable if the object is explicitly shared — the kernel
    /// cannot accidentally hand out a cross-personality grant.
    pub fn mint_capability(
        &mut self,
        binding: ProcessBinding,
        object: KernelObjectId,
        rights: Rights,
    ) -> Result<CapabilityToken, KernelError> {
        if !rights.is_known() || rights == Rights::NONE {
            return Err(KernelError::InvalidArgument);
        }
        if !self.is_live_binding(binding) {
            return Err(KernelError::UnknownProcess);
        }
        let obj = self.object(object.0).ok_or(KernelError::NotFound)?;
        if obj.owner != binding.personality && !obj.shared {
            return Err(KernelError::AccessDenied);
        }
        // Rights must fit the object kind: WAIT on a file or
        // SPAWN on anything but a directory mints a token no
        // dispatch can honour -- false-ready authority.
        let allowed = match obj.kind {
            ObjectKind::Directory => Rights(
                Rights::READ.0
                    | Rights::WRITE.0
                    | Rights::CREATE.0
                    | Rights::SPAWN.0
                    | Rights::QUERY.0,
            ),
            ObjectKind::File => Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::QUERY.0),
            ObjectKind::Process => Rights(Rights::WAIT.0 | Rights::QUERY.0),
        };
        if !rights.is_subset_of(allowed) {
            return Err(KernelError::InvalidArgument);
        }
        self.install_grant(binding, object.0, rights, None)
    }

    fn install_grant(
        &mut self,
        binding: ProcessBinding,
        object: u64,
        rights: Rights,
        parent: Option<(u16, u32)>,
    ) -> Result<CapabilityToken, KernelError> {
        // Reuse a dead slot with a bumped generation, so tokens
        // from the slot's previous life stay invalid.
        let mut chosen: Option<usize> = None;
        for (i, g) in self.grants.iter().enumerate() {
            match g {
                None => {
                    chosen = Some(i);
                    break;
                }
                // A slot whose generation would wrap is retired,
                // not reused: wrapping to 1 could resurrect the
                // slot's first token if fields happen to match.
                // A grant whose object is gone (undo-removed
                // file, reaped process) is dead authority:
                // reclaim its slot the same way, or create/
                // remove cycles leak the table. Object ids are
                // never reused, so it can never name a live
                // object again.
                Some(grant)
                    if (!self.grant_chain_live(i) || self.object(grant.object).is_none())
                        && grant.generation < u32::MAX
                        && chosen.is_none() =>
                {
                    chosen = Some(i)
                }
                _ => {}
            }
        }
        let idx = chosen.ok_or(KernelError::TableFull)?;
        let generation = match self.grants[idx] {
            Some(old) => old.generation + 1,
            None => 1,
        };
        self.grants[idx] = Some(Grant {
            generation,
            object,
            rights,
            pid: binding.pid,
            personality: binding.personality,
            live: true,
            parent,
        });
        Ok(self.token_for(idx as u16, generation, object, rights, binding))
    }

    fn token_for(
        &self,
        slot: u16,
        generation: u32,
        object: u64,
        rights: Rights,
        binding: ProcessBinding,
    ) -> CapabilityToken {
        let check = mix(
            self.secret,
            &[
                slot as u64,
                generation as u64,
                object,
                rights.0 as u64,
                binding.pid as u64,
                personality_tag(binding.personality),
            ],
        );
        CapabilityToken {
            slot,
            generation,
            object,
            rights: rights.0,
            pid: binding.pid,
            personality: binding.personality,
            check,
        }
    }

    /// Revoke a grant. Kernel-side; the token becomes a forgery
    /// from this moment on, including after slot reuse.
    pub fn revoke(&mut self, token: CapabilityToken) {
        // Full token validation: slot+generation+object are
        // small guessable integers, so revoking on those alone
        // would let anyone kill another process's grant.
        let binding = ProcessBinding::new(token.pid, token.personality);
        if self.validate(binding, token).is_ok() {
            if let Some(Some(grant)) = self.grants.get_mut(token.slot as usize) {
                grant.live = false;
            }
            // Derived grants die with their parent.
            self.cascade_revoked();
        }
    }

    /// Scheduler-side simulation: mark a process object exited.
    /// In a real kernel only the scheduler/exit path does this.
    pub fn mark_process_exited(
        &mut self,
        object: KernelObjectId,
        code: i32,
    ) -> Result<(), KernelError> {
        let obj = self.object_mut(object.0).ok_or(KernelError::NotFound)?;
        if obj.kind != ObjectKind::Process {
            return Err(KernelError::WrongKind);
        }
        // The first exit code is the one a waiter collects;
        // a second mark must not rewrite history (e.g. a
        // fault exit later papered over with success).
        if obj.exit_code.is_some() {
            return Err(KernelError::AlreadyExists);
        }
        obj.exit_code = Some(code);
        Ok(())
    }

    // -- validation --

    /// Validate a presented token for `binding`. Every field
    /// must match the live grant and the check value must
    /// verify; any mismatch is the same error, so probing does
    /// not reveal which field was wrong.
    fn validate(
        &self,
        binding: ProcessBinding,
        token: CapabilityToken,
    ) -> Result<Grant, KernelError> {
        let grant = self
            .grants
            .get(token.slot as usize)
            .copied()
            .flatten()
            .ok_or(KernelError::InvalidCapability)?;
        let expected = self.token_for(
            token.slot,
            grant.generation,
            grant.object,
            grant.rights,
            ProcessBinding::new(grant.pid, grant.personality),
        );
        let ok = grant.live
            && self.grant_chain_live(token.slot as usize)
            && grant.generation == token.generation
            && grant.object == token.object
            && grant.rights.0 == token.rights
            && grant.pid == token.pid
            && grant.personality == token.personality
            && binding.pid == token.pid
            && binding.personality == token.personality
            && ct_eq(expected.check, token.check);
        if ok {
            Ok(grant)
        } else {
            Err(KernelError::InvalidCapability)
        }
    }

    /// Narrow a token the caller already holds. Widening,
    /// retargeting to another object, or moving it to another
    /// personality/pid is refused — attenuation is the only
    /// userland-reachable grant operation, and it only subtracts.
    pub fn attenuate(
        &mut self,
        binding: ProcessBinding,
        token: CapabilityToken,
        rights: Rights,
    ) -> Result<CapabilityToken, KernelError> {
        self.attenuate_audited(binding, token, rights, &mut NullAuditSink)
    }

    /// Audited attenuation with dedupe + per-binding quota, so
    /// looping it cannot starve every other binding's grants.
    pub fn attenuate_audited(
        &mut self,
        binding: ProcessBinding,
        token: CapabilityToken,
        rights: Rights,
        sink: &mut dyn AuditSink,
    ) -> Result<CapabilityToken, KernelError> {
        // Audit attribution comes from the validated grant,
        // never from the presented token: a forged token
        // could otherwise attribute its denied attempt to
        // any object id it chose.
        let audit_object = self.validate(binding, token).ok().map(|g| g.object);
        let result = self.attenuate_inner(binding, token, rights);
        let outcome = if result.is_ok() {
            AuditOutcome::Allowed
        } else {
            AuditOutcome::Denied
        };
        self.audit(sink, binding, "attenuate", audit_object, outcome, false);
        result
    }

    fn attenuate_inner(
        &mut self,
        binding: ProcessBinding,
        token: CapabilityToken,
        rights: Rights,
    ) -> Result<CapabilityToken, KernelError> {
        if !self.is_live_binding(binding) {
            return Err(KernelError::UnknownProcess);
        }
        let grant = self.validate(binding, token)?;
        // An orphaned grant (object undo-removed/reaped) is
        // dead authority: attenuation must not mint fresh
        // tokens naming a nonexistent object.
        if self.object(grant.object).is_none() {
            return Err(KernelError::NotFound);
        }
        if !rights.is_known() || rights == Rights::NONE || !rights.is_subset_of(grant.rights) {
            return Err(KernelError::AccessDenied);
        }
        self.install_grant_deduped(
            binding,
            grant.object,
            rights,
            Some((token.slot, token.generation)),
        )
    }

    fn install_grant_deduped(
        &mut self,
        binding: ProcessBinding,
        object: u64,
        rights: Rights,
        parent: Option<(u16, u32)>,
    ) -> Result<CapabilityToken, KernelError> {
        // Identical live grant *from the same parent*: return
        // its token, no new slot. Dedupe across parents would
        // merge derivations, so revoking one parent would kill
        // (or spare) a token derived from another; an
        // ancestry-dead grant must never be handed back.
        for (i, g) in self.grants.iter().enumerate() {
            if let Some(g) = g {
                if g.live
                    && g.parent == parent
                    && self.grant_chain_live(i)
                    && g.object == object
                    && g.rights == rights
                    && g.pid == binding.pid
                    && g.personality == binding.personality
                {
                    return Ok(self.token_for(i as u16, g.generation, object, rights, binding));
                }
            }
        }
        // Per-binding quota (quarter of the table), counting
        // only grants whose derivation chain is still live.
        let live = self
            .grants
            .iter()
            .enumerate()
            .filter(|(i, g)| {
                g.is_some_and(|g| g.pid == binding.pid && g.personality == binding.personality)
                    && self.grant_chain_live(*i)
            })
            .count();
        if live >= MAX_GRANTS / 4 {
            return Err(KernelError::TableFull);
        }
        self.install_grant(binding, object, rights, parent)
    }

    /// Delegate a narrowed token to another live binding. The
    /// recipient must be able to see the object (owner
    /// personality or explicitly shared); the delegator's own
    /// token is unchanged.
    pub fn delegate(
        &mut self,
        binding: ProcessBinding,
        token: CapabilityToken,
        recipient: ProcessBinding,
        rights: Rights,
        sink: &mut dyn AuditSink,
    ) -> Result<CapabilityToken, KernelError> {
        let audit_object = self.validate(binding, token).ok().map(|g| g.object);
        let result = (|| {
            if !self.is_live_binding(binding) || !self.is_live_binding(recipient) {
                return Err(KernelError::UnknownProcess);
            }
            let grant = self.validate(binding, token)?;
            if !rights.is_known() || rights == Rights::NONE || !rights.is_subset_of(grant.rights) {
                return Err(KernelError::AccessDenied);
            }
            let obj = self.object(grant.object).ok_or(KernelError::NotFound)?;
            if obj.owner != recipient.personality && !obj.shared {
                return Err(KernelError::AccessDenied);
            }
            self.install_grant_deduped(
                recipient,
                grant.object,
                rights,
                Some((token.slot, token.generation)),
            )
        })();
        let outcome = if result.is_ok() {
            AuditOutcome::Allowed
        } else {
            AuditOutcome::Denied
        };
        self.audit(sink, binding, "delegate", audit_object, outcome, false);
        result
    }

    fn resolve_handle(
        &self,
        binding: ProcessBinding,
        handle: ForeignHandle,
    ) -> Result<u64, KernelError> {
        // Namespace check first: a foreign-personality handle
        // value resolves nothing even if the number collides
        // with a live handle in the caller's own table.
        if handle.personality != binding.personality {
            return Err(KernelError::BadHandle);
        }
        self.handles
            .iter()
            .flatten()
            .find(|h| {
                h.pid == binding.pid && h.personality == binding.personality && h.raw == handle.raw
            })
            .map(|h| h.object)
            .ok_or(KernelError::BadHandle)
    }

    fn install_handle(
        &mut self,
        binding: ProcessBinding,
        object: u64,
    ) -> Result<ForeignHandle, KernelError> {
        if self.next_handle == u32::MAX {
            return Err(KernelError::TableFull);
        }
        let slot = self
            .handles
            .iter_mut()
            .find(|h| h.is_none())
            .ok_or(KernelError::TableFull)?;
        let raw = self.next_handle;
        self.next_handle += 1;
        *slot = Some(HandleEntry {
            pid: binding.pid,
            personality: binding.personality,
            raw,
            object,
        });
        Ok(ForeignHandle {
            personality: binding.personality,
            raw,
        })
    }

    // -- audit plumbing --

    fn audit(
        &mut self,
        sink: &mut dyn AuditSink,
        binding: ProcessBinding,
        op: &'static str,
        object: Option<u64>,
        outcome: AuditOutcome,
        mutating: bool,
    ) -> u64 {
        let seq = self.audit_next;
        self.audit_next = self.audit_next.saturating_add(1);
        let record = AuditRecord {
            seq,
            pid: binding.pid,
            personality: binding.personality,
            op,
            object: object.map(KernelObjectId),
            outcome,
            mutating,
        };
        self.audit[(seq as usize) % MAX_AUDIT] = Some(record);
        sink.record(&record);
        seq
    }

    pub fn audit_len(&self) -> u64 {
        self.audit_next
    }

    /// Most recent audit record, if any.
    pub fn last_audit(&self) -> Option<AuditRecord> {
        if self.audit_next == 0 {
            return None;
        }
        self.audit[((self.audit_next - 1) as usize) % MAX_AUDIT]
    }

    fn record_undo(&mut self, binding: ProcessBinding, inverse: Inverse) -> Option<UndoToken> {
        // Reuse spent slots: used records otherwise exhaust the
        // table after MAX_UNDO mutations for the kernel's life.
        // Full of unspent records: evict the oldest (its token
        // becomes a forgery) rather than silently returning no
        // undo for a mutation the table calls undoable.
        // Dedicated monotonic seq: deriving it from audit_next
        // collided whenever a record was composed outside
        // dispatch (no audit follows compose, so the next
        // dispatch reissued the same seq and undo() could
        // spend the wrong record). Exhaustion fails closed.
        if self.next_undo_seq == u64::MAX {
            return None;
        }
        let seq = self.next_undo_seq;
        self.next_undo_seq += 1;
        let idx = match self
            .undo_records
            .iter()
            .position(|u| u.is_none() || u.unwrap().used)
        {
            Some(i) => i,
            None => self
                .undo_records
                .iter()
                .enumerate()
                .min_by_key(|(_, u)| u.unwrap().seq)
                .map(|(i, _)| i)?,
        };
        let slot = &mut self.undo_records[idx];
        *slot = Some(UndoRecord {
            seq,
            pid: binding.pid,
            personality: binding.personality,
            inverse,
            used: false,
        });
        Some(UndoToken {
            seq,
            check: mix(self.secret, &[0x554e_444f, seq, binding.pid as u64]),
        })
    }

    /// Compose create+write undo for the agent gateway: spends
    /// the create undo record and returns one token whose undo
    /// removes the created file (if unchanged since the write),
    /// instead of leaving an empty file squatting the name.
    pub fn compose_create_write_undo(
        &mut self,
        binding: ProcessBinding,
        create_undo: UndoToken,
        object: KernelObjectId,
        expected_size: u64,
    ) -> Option<UndoToken> {
        // Same forgery model as undo(): the check value, the
        // binding, and the exact created object must all match
        // the record. Seq alone is a small guessable integer;
        // composing on it would let any binding spend another
        // process's create undo and mint a removal token for an
        // arbitrary object (directory/process included).
        if !self.is_live_binding(binding) {
            return None;
        }
        let expected = mix(
            self.secret,
            &[0x554e_444f, create_undo.seq, binding.pid as u64],
        );
        if !ct_eq(expected, create_undo.check) {
            return None;
        }
        let idx = self.undo_records.iter().position(|u| {
            matches!(u, Some(r) if r.seq == create_undo.seq
                && !r.used
                && r.pid == binding.pid
                && r.personality == binding.personality
                && matches!(r.inverse, Inverse::RemoveCreated { object: o } if o == object.0))
        })?;
        // The object must still be the file this binding
        // created, at exactly the size the write left.
        match self.object(object.0) {
            Some(obj)
                if obj.kind == ObjectKind::File
                    && obj.owner == binding.personality
                    && obj.owner_pid == binding.pid
                    && obj.size == expected_size => {}
            _ => return None,
        }
        self.undo_records[idx].as_mut().unwrap().used = true;
        self.record_undo(
            binding,
            Inverse::RemoveCreatedWithSize {
                object: object.0,
                expected_size,
            },
        )
    }

    /// Undo a previous invertible mutation. Single-use, bound
    /// to the original binding, audited like any other attempt.
    pub fn undo(
        &mut self,
        binding: ProcessBinding,
        token: UndoToken,
        sink: &mut dyn AuditSink,
    ) -> Result<(), KernelError> {
        let result = self.undo_inner(binding, token);
        let outcome = if result.is_ok() {
            AuditOutcome::Allowed
        } else {
            AuditOutcome::Denied
        };
        self.audit(sink, binding, "undo", None, outcome, true);
        result
    }

    fn undo_inner(&mut self, binding: ProcessBinding, token: UndoToken) -> Result<(), KernelError> {
        if !self.is_live_binding(binding) {
            return Err(KernelError::UnknownProcess);
        }
        let expected = mix(self.secret, &[0x554e_444f, token.seq, binding.pid as u64]);
        if !ct_eq(expected, token.check) {
            return Err(KernelError::InvalidCapability);
        }
        let idx = self
            .undo_records
            .iter()
            .position(|u| matches!(u, Some(r) if r.seq == token.seq))
            .ok_or(KernelError::InvalidCapability)?;
        let record = self.undo_records[idx].unwrap();
        if record.used || record.pid != binding.pid || record.personality != binding.personality {
            return Err(KernelError::InvalidCapability);
        }
        match record.inverse {
            Inverse::TruncateTo {
                object,
                prev_size,
                expected_size,
            } => match self.object_mut(object) {
                Some(obj) if obj.size == expected_size => obj.size = prev_size,
                Some(_) => return Err(KernelError::AccessDenied),
                None => {}
            },
            Inverse::RemoveCreated { object } => {
                // Only remove if still empty: undo must not
                // destroy data written after creation.
                match self.object(object) {
                    Some(obj) if obj.size == 0 => {
                        if let Some(slot) = self
                            .objects
                            .iter_mut()
                            .find(|o| matches!(o, Some(x) if x.id == object))
                        {
                            *slot = None;
                        }
                    }
                    Some(_) => return Err(KernelError::AccessDenied),
                    None => {}
                }
            }
            Inverse::RemoveCreatedWithSize {
                object,
                expected_size,
            } => match self.object(object) {
                Some(obj) if obj.kind == ObjectKind::File && obj.size == expected_size => {
                    if let Some(slot) = self
                        .objects
                        .iter_mut()
                        .find(|o| matches!(o, Some(x) if x.id == object))
                    {
                        *slot = None;
                    }
                }
                Some(_) => return Err(KernelError::AccessDenied),
                None => {}
            },
            Inverse::TerminateSpawned { object } => {
                if let Some(obj) = self.object_mut(object) {
                    if obj.exit_code.is_none() {
                        obj.exit_code = Some(-1);
                    }
                }
            }
        }
        self.undo_records[idx].as_mut().unwrap().used = true;
        Ok(())
    }
}

impl PersonalityKernel {
    /// Record an audit event for an attempt the kernel itself
    /// did not dispatch (e.g. the agent gateway refusing a
    /// mutation without host confirmation). Above-kernel layers
    /// use this so denied attempts cannot vanish from the trail.
    pub fn record_external_audit(
        &mut self,
        binding: ProcessBinding,
        op: &'static str,
        outcome: AuditOutcome,
        mutating: bool,
        sink: &mut dyn AuditSink,
    ) {
        self.audit(sink, binding, op, None, outcome, mutating);
    }

    /// The one door from userland into the common layer.
    /// `token` is the capability the caller presents; operations
    /// that need one deny by default when it is `None`, forged,
    /// revoked, bound to another pid/personality, or short on
    /// rights. Every attempt is audited.
    pub fn dispatch(
        &mut self,
        binding: ProcessBinding,
        token: Option<CapabilityToken>,
        request: CommonRequest,
        sink: &mut dyn AuditSink,
    ) -> Result<DispatchOutcome, KernelError> {
        let desc = descriptor(request.kind());
        // Reset audit scratch before the live-binding check:
        // an unknown-process attempt must not inherit the
        // previous operation's object/mutating attribution.
        self.audit_object = None;
        self.audit_mutating = desc.mutating;
        let result = if self.is_live_binding(binding) {
            self.dispatch_inner(binding, token, request)
        } else {
            Err(KernelError::UnknownProcess)
        };
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(KernelError::AccessDenied)
            | Err(KernelError::InvalidCapability)
            | Err(KernelError::UnknownProcess) => AuditOutcome::Denied,
            Err(_) => AuditOutcome::Failed,
        };
        let object = self.audit_object;
        let mutating = self.audit_mutating;
        self.audit(sink, binding, desc.name, object, outcome, mutating);
        result
    }

    fn require_token(
        &self,
        binding: ProcessBinding,
        token: Option<CapabilityToken>,
    ) -> Result<Grant, KernelError> {
        match token {
            Some(t) => self.validate(binding, t),
            None => Err(KernelError::AccessDenied),
        }
    }

    fn check_visible(&self, binding: ProcessBinding, obj: &Object) -> Result<(), KernelError> {
        if obj.owner != binding.personality && !obj.shared {
            // Same error as "not there" would leak existence
            // across personalities; access-denied is used
            // uniformly for foreign-private objects.
            return Err(KernelError::AccessDenied);
        }
        Ok(())
    }

    fn dispatch_inner(
        &mut self,
        binding: ProcessBinding,
        token: Option<CapabilityToken>,
        request: CommonRequest,
    ) -> Result<DispatchOutcome, KernelError> {
        self.audit_object = None;
        self.audit_mutating = descriptor(request.kind()).mutating;
        match request {
            CommonRequest::GetPid => {
                // A presented token is validated even though the
                // op needs none: forged tokens never audit Allowed.
                if let Some(t) = token {
                    self.validate(binding, t)?;
                }
                Ok(DispatchOutcome::value(binding.pid as i64))
            }
            CommonRequest::Exit { code } => {
                if let Some(t) = token {
                    self.validate(binding, t)?;
                }
                // Mark this binding's own process object exited;
                // a waiter holding a WAIT capability on it can
                // now collect the code. Reaping/scheduling is
                // the shell's job, not modelled here.
                let mut own = None;
                if let Some(obj) = self.objects.iter_mut().flatten().find(|o| {
                    o.kind == ObjectKind::Process
                        && o.owner_pid == binding.pid
                        && o.owner == binding.personality
                }) {
                    obj.exit_code = Some(code);
                    own = Some(obj.id);
                }
                self.audit_object = own;
                // Exit closes handles and revokes grants: slots
                // must not leak for the kernel's lifetime.
                for h in self.handles.iter_mut() {
                    if matches!(h, Some(e) if e.pid == binding.pid && e.personality == binding.personality)
                    {
                        *h = None;
                    }
                }
                for g in self.grants.iter_mut().flatten() {
                    if g.pid == binding.pid && g.personality == binding.personality {
                        g.live = false;
                    }
                }
                // Grants delegated to other bindings derive
                // from the dead ones and die with them.
                self.cascade_revoked();
                Ok(DispatchOutcome::value(code as i64))
            }
            CommonRequest::Open {
                name,
                access,
                create,
                create_exclusive,
                truncate,
            } => {
                // Exclusive is a creation disposition; without
                // create it must not quietly open the existing
                // file the caller demanded not exist.
                if create_exclusive && !create {
                    return Err(KernelError::InvalidArgument);
                }
                let grant = self.require_token(binding, token)?;
                let dir = self.object(grant.object).ok_or(KernelError::NotFound)?;
                if dir.kind != ObjectKind::Directory {
                    return Err(KernelError::WrongKind);
                }
                if !grant.rights.contains(access.rights()) {
                    return Err(KernelError::AccessDenied);
                }
                if truncate && !access.rights().contains(Rights::WRITE) {
                    return Err(KernelError::AccessDenied);
                }
                // Preflight grant+handle so a TableFull failure
                // cannot leave a created/truncated file behind
                // with its undo token lost.
                if !self.has_grant_slot() || !self.has_handle_slot() || self.next_handle == u32::MAX
                {
                    return Err(KernelError::TableFull);
                }
                let existing = self.find_named(name, grant.object);
                self.audit_mutating = truncate
                    && existing
                        .and_then(|id| self.object(id))
                        .is_some_and(|o| o.size > 0);
                let (object_id, mut undo) = match existing {
                    Some(id) => {
                        let obj = self.object(id).unwrap();
                        self.check_visible(binding, obj)?;
                        if obj.kind != ObjectKind::File {
                            return Err(KernelError::WrongKind);
                        }
                        if create && create_exclusive {
                            return Err(KernelError::AlreadyExists);
                        }
                        let mut undo = None;
                        if truncate && obj.size > 0 {
                            let prev = obj.size;
                            undo = self.record_undo(
                                binding,
                                Inverse::TruncateTo {
                                    object: id,
                                    prev_size: prev,
                                    expected_size: 0,
                                },
                            );
                            self.object_mut(id).unwrap().size = 0;
                        }
                        (id, undo)
                    }
                    None => {
                        if !create {
                            return Err(KernelError::NotFound);
                        }
                        // CREATE is required only for actual
                        // creation, not opening an existing file.
                        if !grant.rights.contains(Rights::CREATE) {
                            return Err(KernelError::AccessDenied);
                        }
                        self.audit_mutating = true;
                        let id = self.alloc_object(Object {
                            id: 0,
                            kind: ObjectKind::File,
                            name: Some(name),
                            owner: binding.personality,
                            shared: false,
                            size: 0,
                            exit_code: None,
                            owner_pid: binding.pid,
                            parent: Some(grant.object),
                        })?;
                        let undo = self.record_undo(binding, Inverse::RemoveCreated { object: id });
                        (id, undo)
                    }
                };
                self.audit_object = Some(object_id);
                let rights = access.rights().union(Rights::QUERY);
                // Dedupe: the capability survives Close by
                // design, so minting a fresh identical grant
                // per Open leaked one slot per open/close
                // cycle. An identical live grant returns its
                // existing token instead.
                // Roots only: deduping to an attenuated grant
                // would hand back authority that dies with a
                // parent the opener never presented (or is
                // already ancestry-dead).
                let (capability, capability_preexisting) =
                    match self.grants.iter().enumerate().find(|(i, g)| {
                        g.is_some_and(|g| {
                            g.live
                                && g.parent.is_none()
                                && self.grant_chain_live(*i)
                                && g.object == object_id
                                && g.rights == rights
                                && g.pid == binding.pid
                                && g.personality == binding.personality
                        })
                    }) {
                        Some((i, Some(g))) => (
                            self.token_for(i as u16, g.generation, object_id, rights, binding),
                            true,
                        ),
                        _ => (self.install_grant(binding, object_id, rights, None)?, false),
                    };
                let handle = self.install_handle(binding, object_id)?;
                let mut out = DispatchOutcome::value(handle.raw as i64);
                out.capability = Some(capability);
                out.capability_preexisting = capability_preexisting;
                out.handle = Some(handle);
                out.undo = undo.take();
                Ok(out)
            }
            CommonRequest::Read { handle, len } | CommonRequest::Write { handle, len } => {
                let writing = matches!(request, CommonRequest::Write { .. });
                if len > IO_MAX {
                    return Err(KernelError::InvalidArgument);
                }
                // Capability first: an invalid token learns
                // nothing about which handles exist.
                let grant = self.require_token(binding, token)?;
                let object_id = self.resolve_handle(binding, handle)?;
                if grant.object != object_id {
                    return Err(KernelError::AccessDenied);
                }
                let obj = *self.object(object_id).ok_or(KernelError::NotFound)?;
                if obj.kind != ObjectKind::File {
                    return Err(KernelError::WrongKind);
                }
                self.audit_object = Some(object_id);
                let needed = if writing { Rights::WRITE } else { Rights::READ };
                if !grant.rights.contains(needed) {
                    return Err(KernelError::AccessDenied);
                }
                if writing {
                    let prev = obj.size;
                    let new_size = prev.saturating_add(len as u64);
                    let undo = if len == 0 {
                        None
                    } else {
                        self.record_undo(
                            binding,
                            Inverse::TruncateTo {
                                object: object_id,
                                prev_size: prev,
                                expected_size: new_size,
                            },
                        )
                    };
                    self.object_mut(object_id).unwrap().size = new_size;
                    let mut out = DispatchOutcome::value(len as i64);
                    out.undo = undo;
                    Ok(out)
                } else {
                    Ok(DispatchOutcome::value(
                        core::cmp::min(len as u64, obj.size) as i64
                    ))
                }
            }
            CommonRequest::Close { handle } => {
                // Capability first: an invalid token learns
                // nothing about which handles exist.
                let grant = self.require_token(binding, token)?;
                let object_id = self.resolve_handle(binding, handle)?;
                if grant.object != object_id {
                    return Err(KernelError::AccessDenied);
                }
                // Close policy: QUERY alone cannot close; an
                // access/wait right is required.
                if !grant.rights.contains(Rights::READ)
                    && !grant.rights.contains(Rights::WRITE)
                    && !grant.rights.contains(Rights::WAIT)
                {
                    return Err(KernelError::AccessDenied);
                }
                self.audit_object = Some(object_id);
                if let Some(slot) = self.handles.iter_mut().find(|h| {
                    matches!(h, Some(e) if e.pid == binding.pid
                        && e.personality == binding.personality
                        && e.raw == handle.raw)
                }) {
                    *slot = None;
                }
                // The capability itself survives close (it is
                // authority over the object, not the handle);
                // Open dedupes identical grants so repeated
                // open/close cycles cannot leak slots.
                Ok(DispatchOutcome::value(0))
            }
            CommonRequest::Spawn { image } => {
                let grant = self.require_token(binding, token)?;
                let dir = self.object(grant.object).ok_or(KernelError::NotFound)?;
                if dir.kind != ObjectKind::Directory {
                    return Err(KernelError::WrongKind);
                }
                if !grant.rights.contains(Rights::SPAWN) {
                    return Err(KernelError::AccessDenied);
                }
                let image_id = self
                    .find_named(image, grant.object)
                    .ok_or(KernelError::NotFound)?;
                let img = self.object(image_id).unwrap();
                self.check_visible(binding, img)?;
                if img.kind != ObjectKind::File {
                    return Err(KernelError::WrongKind);
                }
                // Preflight every table spawn touches, so failure
                // cannot leave a half-registered child behind.
                if !self.processes.iter().any(|p| p.is_none())
                    || !self.objects.iter().any(|o| o.is_none())
                    || !self.has_grant_slot()
                    || !self.has_handle_slot()
                    || self.next_handle == u32::MAX
                    || self.next_pid == u32::MAX
                    || self.next_object == u64::MAX
                {
                    return Err(KernelError::TableFull);
                }
                // Child inherits the parent's personality. There
                // is no spawn-into-another-personality operation;
                // cross-personality launch is a host decision
                // that would register a fresh binding and mint
                // fresh capabilities, never a syscall flag.
                // Skip any pid already registered or owning a
                // process object (manual registration may have
                // claimed the next spawn pid).
                while self.next_pid < u32::MAX
                    && (self
                        .processes
                        .iter()
                        .flatten()
                        .any(|p| p.pid == self.next_pid)
                        || self
                            .objects
                            .iter()
                            .flatten()
                            .any(|o| o.kind == ObjectKind::Process && o.owner_pid == self.next_pid))
                {
                    self.next_pid += 1;
                }
                if self.next_pid == u32::MAX {
                    return Err(KernelError::TableFull);
                }
                let child_pid = self.next_pid;
                self.next_pid += 1;
                let child = ProcessBinding::new(child_pid, binding.personality);
                let slot = self
                    .processes
                    .iter_mut()
                    .find(|p| p.is_none())
                    .ok_or(KernelError::TableFull)?;
                *slot = Some(child);
                let object_id = self.alloc_object(Object {
                    id: 0,
                    kind: ObjectKind::Process,
                    name: None,
                    owner: binding.personality,
                    shared: false,
                    size: 0,
                    exit_code: None,
                    owner_pid: child_pid,
                    parent: None,
                })?;
                self.audit_object = Some(object_id);
                let undo =
                    self.record_undo(binding, Inverse::TerminateSpawned { object: object_id });
                let capability = self.install_grant(
                    binding,
                    object_id,
                    Rights::WAIT.union(Rights::QUERY),
                    None,
                )?;
                let handle = self.install_handle(binding, object_id)?;
                let mut out = DispatchOutcome::value(child_pid as i64);
                out.capability = Some(capability);
                out.handle = Some(handle);
                out.undo = undo;
                Ok(out)
            }
            CommonRequest::Wait { handle } => {
                // Capability first: an invalid token learns
                // nothing about which handles exist.
                let grant = self.require_token(binding, token)?;
                let object_id = self.resolve_handle(binding, handle)?;
                if grant.object != object_id {
                    return Err(KernelError::AccessDenied);
                }
                let obj = *self.object(object_id).ok_or(KernelError::NotFound)?;
                if obj.kind != ObjectKind::Process {
                    return Err(KernelError::WrongKind);
                }
                if !grant.rights.contains(Rights::WAIT) {
                    return Err(KernelError::AccessDenied);
                }
                self.audit_object = Some(object_id);
                let child = ProcessBinding::new(obj.owner_pid, obj.owner);
                match obj.exit_code {
                    Some(code) => {
                        // Wait reaps: binding, process object,
                        // and the child's handles/grants are
                        // freed, so spawn/exit/wait cycles do
                        // not exhaust the fixed tables. The
                        // parent's wait handle and presented
                        // WAIT grant are released too — leaving
                        // them live leaked both tables per cycle
                        // despite the reap. Reaping is a
                        // mutation and audits as one.
                        self.audit_mutating = true;
                        if let Some(slot) = self.handles.iter_mut().find(|h| {
                            matches!(h, Some(e) if e.pid == binding.pid
                                && e.personality == binding.personality
                                && e.raw == handle.raw)
                        }) {
                            *slot = None;
                        }
                        if let Some(t) = token {
                            self.revoke(t);
                        }
                        for p in self.processes.iter_mut() {
                            if *p == Some(child) {
                                *p = None;
                            }
                        }
                        for h in self.handles.iter_mut() {
                            if matches!(h, Some(e) if e.pid == child.pid && e.personality == child.personality)
                            {
                                *h = None;
                            }
                        }
                        for g in self.grants.iter_mut().flatten() {
                            if g.pid == child.pid && g.personality == child.personality {
                                g.live = false;
                            }
                        }
                        self.cascade_revoked();
                        if let Some(slot) = self
                            .objects
                            .iter_mut()
                            .find(|o| matches!(o, Some(x) if x.id == object_id))
                        {
                            *slot = None;
                        }
                        Ok(DispatchOutcome::value(code as i64))
                    }
                    None => Err(KernelError::WouldBlock),
                }
            }
            CommonRequest::Query { handle } => {
                let grant = self.require_token(binding, token)?;
                let object_id = self.resolve_handle(binding, handle)?;
                if grant.object != object_id {
                    return Err(KernelError::AccessDenied);
                }
                if !grant.rights.contains(Rights::QUERY) {
                    return Err(KernelError::AccessDenied);
                }
                let obj = *self.object(object_id).ok_or(KernelError::NotFound)?;
                self.audit_object = Some(object_id);
                Ok(DispatchOutcome::value(match obj.kind {
                    ObjectKind::Process => obj.exit_code.map(|c| c as i64).unwrap_or(-1),
                    _ => obj.size.min(i64::MAX as u64) as i64,
                }))
            }
        }
    }
}

// ---- agent semantic actions: ABOVE the kernel ----

/// Userspace-side semantic layer. Nothing in here is kernel
/// code and the kernel knows nothing about it: the gateway is
/// an ordinary principal holding ordinary capabilities, exactly
/// like the shipped agent API's host-owned sessions. It cannot
/// mint capabilities, cannot widen the ones it was given, and
/// mutating actions need a host confirmation bound to the
/// exact action. If the gateway is compromised, the blast
/// radius is its capability set — that is the point of putting
/// semantics above the kernel instead of inside it.
pub mod agent {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    pub enum SemanticAction<'a> {
        ReadFile { name: &'a [u8], len: u32 },
        WriteFile { name: &'a [u8], len: u32 },
        Launch { name: &'a [u8] },
    }

    impl SemanticAction<'_> {
        pub fn mutating(&self) -> bool {
            !matches!(self, SemanticAction::ReadFile { .. })
        }
        fn op_name(&self) -> &'static str {
            match self {
                SemanticAction::ReadFile { .. } => "agent.read_file",
                SemanticAction::WriteFile { .. } => "agent.write_file",
                SemanticAction::Launch { .. } => "agent.launch",
            }
        }
        fn digest(&self) -> u64 {
            let (tag, name, len) = match self {
                SemanticAction::ReadFile { name, len } => (1u64, *name, *len as u64),
                SemanticAction::WriteFile { name, len } => (2u64, *name, *len as u64),
                SemanticAction::Launch { name } => (3u64, *name, 0),
            };
            // Hash every name byte: truncating at a fixed chunk
            // count would let a confirmation for one long name
            // authorize a different name sharing the prefix.
            let mut h = mix(0xa6e7_7a6e_7a6e_7a6e, &[tag, len, name.len() as u64]);
            for chunk in name.chunks(8) {
                let mut w = 0u64;
                for (j, &b) in chunk.iter().enumerate() {
                    w |= (b as u64) << (8 * j);
                }
                h = mix(h, &[w]);
            }
            h
        }
    }

    /// Host-issued confirmation, bound to one exact action and
    /// single-use: it carries a host nonce the gateway records
    /// as spent, so approving one write does not authorize
    /// replaying it forever. Only [`HostAuthority`] can mint
    /// one; swapping the action after confirmation invalidates it.
    #[derive(Debug, Clone, Copy)]
    pub struct HostConfirmation {
        digest: u64,
        nonce: u64,
        check: u64,
        /// Gateway binding + directory object this approval is
        /// for: a confirmation cannot be spent at another
        /// gateway sharing the host secret.
        bound_pid: u32,
        bound_personality: Personality,
        bound_directory: u64,
    }

    /// The host (user-facing shell) that approves agent
    /// mutations. Lives outside both kernel and gateway.
    pub struct HostAuthority {
        secret: u64,
        next_nonce: u64,
    }

    impl HostAuthority {
        pub fn new(secret: u64) -> Self {
            HostAuthority {
                secret,
                next_nonce: 1,
            }
        }
        pub fn confirm_bound(
            &mut self,
            action: SemanticAction,
            binding: ProcessBinding,
            directory: KernelObjectId,
        ) -> HostConfirmation {
            let digest = action.digest();
            let nonce = self.next_nonce;
            self.next_nonce = self.next_nonce.saturating_add(1);
            HostConfirmation {
                digest,
                nonce,
                check: mix(
                    self.secret,
                    &[
                        digest,
                        nonce,
                        binding.pid as u64,
                        personality_tag(binding.personality),
                        directory.0,
                    ],
                ),
                bound_pid: binding.pid,
                bound_personality: binding.personality,
                bound_directory: directory.0,
            }
        }
    }

    pub struct AgentGateway {
        binding: ProcessBinding,
        directory: Option<CapabilityToken>,
        host_secret: u64,
        /// Spent confirmation nonces (bounded; when full,
        /// mutations fail closed rather than forgetting).
        spent: [Option<u64>; 32],
    }

    impl AgentGateway {
        /// Deny by default: a fresh gateway holds no capability
        /// and can do nothing until the host grants one.
        pub fn new(binding: ProcessBinding, host_secret: u64) -> Self {
            AgentGateway {
                binding,
                directory: None,
                host_secret,
                spent: [None; 32],
            }
        }

        pub fn grant_directory(&mut self, token: CapabilityToken) {
            self.directory = Some(token);
        }

        pub fn execute(
            &mut self,
            kernel: &mut PersonalityKernel,
            action: SemanticAction,
            confirmation: Option<HostConfirmation>,
            sink: &mut dyn AuditSink,
        ) -> Result<DispatchOutcome, KernelError> {
            // Bounded digest work: names longer than any valid
            // normalized name are refused before hashing.
            let name_len = match action {
                SemanticAction::ReadFile { name, .. }
                | SemanticAction::WriteFile { name, .. }
                | SemanticAction::Launch { name } => name.len(),
            };
            // Validate name/length before spending a
            // confirmation: an invalid action must not burn the
            // host's approval, and the failure is audited.
            let (name_bytes, action_len) = match action {
                SemanticAction::ReadFile { name, len }
                | SemanticAction::WriteFile { name, len } => (name, len),
                SemanticAction::Launch { name } => (name, 0),
            };
            if name_len > MAX_NAME + 16
                || action_len > IO_MAX
                || normalize_posix_path(name_bytes).is_err()
            {
                kernel.record_external_audit(
                    self.binding,
                    action.op_name(),
                    AuditOutcome::Failed,
                    action.mutating(),
                    sink,
                );
                return Err(KernelError::InvalidArgument);
            }
            if action.mutating() {
                let dir_obj = self.directory.map(|t| t.object).unwrap_or(0);
                let ok = match confirmation {
                    Some(c) => {
                        c.digest == action.digest()
                            && c.bound_pid == self.binding.pid
                            && c.bound_personality == self.binding.personality
                            && c.bound_directory == dir_obj
                            && ct_eq(
                                c.check,
                                mix(
                                    self.host_secret,
                                    &[
                                        c.digest,
                                        c.nonce,
                                        c.bound_pid as u64,
                                        personality_tag(c.bound_personality),
                                        c.bound_directory,
                                    ],
                                ),
                            )
                            && !self.spent.contains(&Some(c.nonce))
                            && self.spent.iter().any(|s| s.is_none())
                    }
                    None => false,
                };
                if ok {
                    if let Some(c) = confirmation {
                        if let Some(slot) = self.spent.iter_mut().find(|s| s.is_none()) {
                            *slot = Some(c.nonce);
                        }
                    }
                }
                if !ok {
                    kernel.record_external_audit(
                        self.binding,
                        action.op_name(),
                        AuditOutcome::Denied,
                        true,
                        sink,
                    );
                    return Err(KernelError::AccessDenied);
                }
            }
            match action {
                SemanticAction::Launch { name } => {
                    let image = normalize_posix_path(name)?;
                    kernel.dispatch(
                        self.binding,
                        self.directory,
                        CommonRequest::Spawn { image },
                        sink,
                    )
                }
                SemanticAction::ReadFile { name, len } => {
                    self.file_op(kernel, name, AccessMode::Read, false, len, false, sink)
                }
                SemanticAction::WriteFile { name, len } => {
                    self.file_op(kernel, name, AccessMode::Write, true, len, true, sink)
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn file_op(
            &mut self,
            kernel: &mut PersonalityKernel,
            name: &[u8],
            access: AccessMode,
            create: bool,
            len: u32,
            writing: bool,
            sink: &mut dyn AuditSink,
        ) -> Result<DispatchOutcome, KernelError> {
            // Validate before opening: an over-long write must
            // not create the file and then fail.
            if len > IO_MAX {
                return Err(KernelError::InvalidArgument);
            }
            let normalized = normalize_posix_path(name)?;
            let opened = kernel.dispatch(
                self.binding,
                self.directory,
                CommonRequest::Open {
                    name: normalized,
                    access,
                    create,
                    create_exclusive: false,
                    truncate: false,
                },
                sink,
            )?;
            let cap = opened.capability;
            let handle = opened.handle.expect("open returns a handle");
            let request = if writing {
                CommonRequest::Write { handle, len }
            } else {
                CommonRequest::Read { handle, len }
            };
            let result = kernel.dispatch(self.binding, cap, request, sink);
            // Always close, even on failure; a close failure
            // does not mask the operation's own result. The
            // internal capability is revoked too, or every
            // file_op leaks a grant slot for the kernel's life.
            let _ = kernel.dispatch(self.binding, cap, CommonRequest::Close { handle }, sink);
            // Revoke only a grant minted for this call: Open
            // dedupes to an identical pre-existing grant, and
            // revoking that would kill authority the binding
            // held before the gateway acted.
            if let Some(cap) = cap.filter(|_| !opened.capability_preexisting) {
                kernel.revoke(cap);
            }
            if result.is_err() {
                // Roll back a file this call created.
                if let Some(undo) = opened.undo {
                    let _ = kernel.undo(self.binding, undo, sink);
                }
            }
            let mut out = result?;
            match (opened.undo, out.undo) {
                // Created + wrote: one composite undo that
                // removes the file, not an empty squatter.
                (Some(create_undo), Some(_)) if writing => {
                    if let Some(cap) = cap {
                        out.undo = kernel.compose_create_write_undo(
                            self.binding,
                            create_undo,
                            cap.object(),
                            len as u64,
                        );
                    }
                }
                (Some(create_undo), None) => out.undo = Some(create_undo),
                _ => {}
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::agent::*;
    use super::*;

    extern crate std;
    use std::vec::Vec;

    #[derive(Default)]
    struct CountingSink {
        allowed: u32,
        denied: u32,
        failed: u32,
    }
    impl AuditSink for CountingSink {
        fn record(&mut self, record: &AuditRecord) {
            match record.outcome {
                AuditOutcome::Allowed => self.allowed += 1,
                AuditOutcome::Denied => self.denied += 1,
                AuditOutcome::Failed => self.failed += 1,
            }
        }
    }

    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const WINDOWS: ProcessBinding = ProcessBinding::new(20, Personality::Windows);
    const AGENT: ProcessBinding = ProcessBinding::new(50, Personality::Native);
    const DIR_RIGHTS: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);

    struct Fixture {
        kernel: PersonalityKernel,
        linux_dir: CapabilityToken,
        windows_dir: CapabilityToken,
        sink: CountingSink,
    }

    fn fixture() -> Fixture {
        let mut kernel = PersonalityKernel::new(0xC0FF_EE00_1234_5678);
        kernel.register_process(LINUX).unwrap();
        kernel.register_process(WINDOWS).unwrap();
        kernel.register_process(AGENT).unwrap();
        // One shared root directory; files created under it are
        // private to their creator's personality unless the
        // kernel explicitly shares them.
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let linux_dir = kernel.mint_capability(LINUX, root, DIR_RIGHTS).unwrap();
        let windows_dir = kernel.mint_capability(WINDOWS, root, DIR_RIGHTS).unwrap();
        Fixture {
            kernel,
            linux_dir,
            windows_dir,
            sink: CountingSink::default(),
        }
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    impl Fixture {
        fn linux_create(&mut self, path: &[u8]) -> DispatchOutcome {
            let req = translate_linux(LinuxRequest::Open {
                path,
                flags: linux_flags::O_RDWR | linux_flags::O_CREAT,
            })
            .unwrap();
            self.kernel
                .dispatch(LINUX, Some(self.linux_dir), req, &mut self.sink)
                .unwrap()
        }
        fn windows_create(&mut self, path: &str) -> DispatchOutcome {
            let path = w(path);
            let req = translate_windows(WindowsRequest::CreateFile {
                path: &path,
                desired_access: windows_access::GENERIC_READ | windows_access::GENERIC_WRITE,
                disposition: windows_disposition::FILE_OPEN_IF,
            })
            .unwrap();
            self.kernel
                .dispatch(WINDOWS, Some(self.windows_dir), req, &mut self.sink)
                .unwrap()
        }
    }

    #[test]
    fn syscall_table_is_structured_and_unique() {
        for (i, a) in SYSCALL_TABLE.iter().enumerate() {
            for b in &SYSCALL_TABLE[i + 1..] {
                assert_ne!(a.kind, b.kind);
                assert_ne!(a.name, b.name);
            }
            assert_eq!(descriptor(a.kind).name, a.name);
        }
        assert_eq!(SYSCALL_TABLE.len(), 9);
        // Unknown numbers/names are refused, never guessed.
        assert_eq!(linux_syscall_kind(999), Err(KernelError::NotImplemented));
        assert_eq!(
            KernelError::NotImplemented.linux_errno(),
            -38 // ENOSYS
        );
        assert_eq!(windows_stub_kind("NtCreateFile"), Ok(KernelOpKind::Open));
        assert_eq!(
            windows_stub_kind("NtLoadDriver"),
            Err(KernelError::NotImplemented)
        );
        assert_eq!(
            KernelError::AccessDenied.ntstatus(),
            0xC000_0022 // STATUS_ACCESS_DENIED
        );
    }

    #[test]
    fn deny_by_default_no_token_and_unknown_process() {
        let mut f = fixture();
        let req = translate_linux(LinuxRequest::Open {
            path: b"notes.txt",
            flags: linux_flags::O_RDONLY,
        })
        .unwrap();
        assert_eq!(
            f.kernel.dispatch(LINUX, None, req, &mut f.sink).err(),
            Some(KernelError::AccessDenied)
        );
        let stranger = ProcessBinding::new(999, Personality::Linux);
        assert_eq!(
            f.kernel
                .dispatch(
                    stranger,
                    Some(f.linux_dir),
                    CommonRequest::GetPid,
                    &mut f.sink
                )
                .err(),
            Some(KernelError::UnknownProcess)
        );
        // Denied attempts are audited, not invisible.
        assert_eq!(f.sink.denied, 2);
        assert_eq!(f.kernel.last_audit().unwrap().outcome, AuditOutcome::Denied);
    }

    #[test]
    fn linux_file_flow_and_close_kills_handle() {
        let mut f = fixture();
        let opened = f.linux_create(b"/home/user/notes.txt");
        let (cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        let write = translate_linux(LinuxRequest::Write {
            fd: handle.raw as i32,
            len: 5,
        })
        .unwrap();
        let written = f
            .kernel
            .dispatch(LINUX, Some(cap), write, &mut f.sink)
            .unwrap();
        assert_eq!(written.value, 5);
        let read = translate_linux(LinuxRequest::Read {
            fd: handle.raw as i32,
            len: 100,
        })
        .unwrap();
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(cap), read, &mut f.sink)
                .unwrap()
                .value,
            5
        );
        let close = translate_linux(LinuxRequest::Close {
            fd: handle.raw as i32,
        })
        .unwrap();
        f.kernel
            .dispatch(LINUX, Some(cap), close, &mut f.sink)
            .unwrap();
        // Handle reuse after close resolves nothing, even with a
        // still-valid capability.
        assert_eq!(
            f.kernel.dispatch(LINUX, Some(cap), read, &mut f.sink).err(),
            Some(KernelError::BadHandle)
        );
    }

    #[test]
    fn windows_file_flow_and_exclusive_create() {
        let mut f = fixture();
        let opened = f.windows_create(r"C:\Users\roshan\notes.txt");
        let (cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        let write = translate_windows(WindowsRequest::WriteFile {
            handle: handle.raw as u64,
            len: 3,
        })
        .unwrap();
        f.kernel
            .dispatch(WINDOWS, Some(cap), write, &mut f.sink)
            .unwrap();
        // FILE_CREATE on an existing name collides; Linux
        // O_CREAT on the same (Windows-private) name is denied
        // by visibility, not by existence.
        let path = w(r"C:\Users\roshan\notes.txt");
        let req = translate_windows(WindowsRequest::CreateFile {
            path: &path,
            desired_access: windows_access::GENERIC_READ,
            disposition: windows_disposition::FILE_CREATE,
        })
        .unwrap();
        assert_eq!(
            f.kernel
                .dispatch(WINDOWS, Some(f.windows_dir), req, &mut f.sink)
                .err(),
            Some(KernelError::AlreadyExists)
        );
    }

    #[test]
    fn forged_and_tampered_capabilities_fail() {
        let mut f = fixture();
        let opened = f.linux_create(b"secret.txt");
        let cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        let read = CommonRequest::Read { handle, len: 1 };

        // Guessed check value.
        let forged = CapabilityToken::from_raw_parts(
            cap.slot,
            cap.generation,
            cap.object,
            cap.rights,
            cap.pid,
            cap.personality,
            0,
        );
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(forged), read, &mut f.sink)
                .err(),
            Some(KernelError::InvalidCapability)
        );
        // Tampered rights (widen READ cap to WRITE) with the
        // original check value.
        let read_only = f.kernel.attenuate(LINUX, cap, Rights::READ).unwrap();
        let widened = CapabilityToken::from_raw_parts(
            read_only.slot,
            read_only.generation,
            read_only.object,
            Rights::READ.union(Rights::WRITE).0,
            read_only.pid,
            read_only.personality,
            read_only.check,
        );
        let write = CommonRequest::Write { handle, len: 1 };
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(widened), write, &mut f.sink)
                .err(),
            Some(KernelError::InvalidCapability)
        );
        // Retargeted at another object.
        let other = f.linux_create(b"other.txt");
        let retargeted = CapabilityToken::from_raw_parts(
            cap.slot,
            cap.generation,
            other.capability.unwrap().object,
            cap.rights,
            cap.pid,
            cap.personality,
            cap.check,
        );
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(retargeted), read, &mut f.sink)
                .err(),
            Some(KernelError::InvalidCapability)
        );
        // The genuine token still works.
        assert!(f
            .kernel
            .dispatch(LINUX, Some(cap), read, &mut f.sink)
            .is_ok());
    }

    #[test]
    fn revoked_token_stays_dead_after_slot_reuse() {
        let mut f = fixture();
        let opened = f.linux_create(b"a.txt");
        let cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        f.kernel.revoke(cap);
        let read = CommonRequest::Read { handle, len: 1 };
        assert_eq!(
            f.kernel.dispatch(LINUX, Some(cap), read, &mut f.sink).err(),
            Some(KernelError::InvalidCapability)
        );
        // Minting again (likely reusing the slot) must not
        // resurrect the revoked token via generation wrap.
        let _fresh = f
            .kernel
            .mint_capability(LINUX, cap.object(), Rights::READ)
            .unwrap();
        assert_eq!(
            f.kernel.dispatch(LINUX, Some(cap), read, &mut f.sink).err(),
            Some(KernelError::InvalidCapability)
        );
    }

    #[test]
    fn attenuation_only_narrows() {
        let mut f = fixture();
        let opened = f.linux_create(b"a.txt");
        let cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        let read_only = f.kernel.attenuate(LINUX, cap, Rights::READ).unwrap();
        let write = CommonRequest::Write { handle, len: 1 };
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(read_only), write, &mut f.sink)
                .err(),
            Some(KernelError::AccessDenied)
        );
        // Widening beyond the held rights is refused.
        assert_eq!(
            f.kernel
                .attenuate(LINUX, read_only, Rights::READ.union(Rights::SPAWN))
                .err(),
            Some(KernelError::AccessDenied)
        );
        // Another personality cannot attenuate it either.
        assert_eq!(
            f.kernel.attenuate(WINDOWS, cap, Rights::READ).err(),
            Some(KernelError::InvalidCapability)
        );
    }

    #[test]
    fn cross_personality_escape_attempts_fail() {
        let mut f = fixture();
        let opened = f.linux_create(b"private.txt");
        let linux_cap = opened.capability.unwrap();
        let linux_handle = opened.handle.unwrap();

        // 1. Linux token presented by the Windows binding.
        let read = CommonRequest::Read {
            handle: linux_handle,
            len: 1,
        };
        assert_eq!(
            f.kernel
                .dispatch(WINDOWS, Some(linux_cap), read, &mut f.sink)
                .err(),
            Some(KernelError::InvalidCapability)
        );
        // 2. Linux fd value replayed as a Windows HANDLE.
        let replay = CommonRequest::Read {
            handle: ForeignHandle {
                personality: Personality::Windows,
                raw: linux_handle.raw,
            },
            len: 1,
        };
        assert_eq!(
            f.kernel
                .dispatch(WINDOWS, Some(f.windows_dir), replay, &mut f.sink)
                .err(),
            Some(KernelError::BadHandle)
        );
        // 3. Opening the Linux-private name from Windows.
        let path = w(r"C:\private.txt");
        let req = translate_windows(WindowsRequest::CreateFile {
            path: &path,
            desired_access: windows_access::GENERIC_READ,
            disposition: windows_disposition::FILE_OPEN,
        })
        .unwrap();
        assert_eq!(
            f.kernel
                .dispatch(WINDOWS, Some(f.windows_dir), req, &mut f.sink)
                .err(),
            Some(KernelError::AccessDenied)
        );
        // 4. Kernel refuses to mint a cross-personality grant
        // for a non-shared object in the first place.
        assert_eq!(
            f.kernel
                .mint_capability(WINDOWS, linux_cap.object(), Rights::READ)
                .err(),
            Some(KernelError::AccessDenied)
        );
    }

    #[test]
    fn shared_object_needs_its_own_capability() {
        let mut f = fixture();
        let name = normalize_posix_path(b"shared.txt").unwrap();
        let shared = f
            .kernel
            .register_object(ObjectKind::File, Some(name), Personality::Linux, true)
            .unwrap();
        // Sharing alone is not access: no token, no open.
        let path = w(r"C:\shared.txt");
        let req = translate_windows(WindowsRequest::CreateFile {
            path: &path,
            desired_access: windows_access::GENERIC_READ,
            disposition: windows_disposition::FILE_OPEN,
        })
        .unwrap();
        assert_eq!(
            f.kernel.dispatch(WINDOWS, None, req, &mut f.sink).err(),
            Some(KernelError::AccessDenied)
        );
        // With a directory capability the shared name opens, and
        // the kernel mints a Windows-bound file capability.
        let opened = f
            .kernel
            .dispatch(WINDOWS, Some(f.windows_dir), req, &mut f.sink)
            .unwrap();
        assert_eq!(opened.capability.unwrap().object(), shared);
        assert_eq!(
            opened.capability.unwrap().personality(),
            Personality::Windows
        );
    }

    #[test]
    fn translation_rejects_escapes_and_unknown_bits() {
        // Path escapes and aliases, both conventions.
        for bad in [
            &b"../etc/passwd"[..],
            b"a/../../b",
            b"notes.txt:stream",
            b"CON",
            b"aux.txt",
            b"trailing. ",
            b"with\0nul",
        ] {
            assert!(
                translate_linux(LinuxRequest::Open {
                    path: bad,
                    flags: linux_flags::O_RDONLY,
                })
                .is_err(),
                "linux path {bad:?} must be refused"
            );
        }
        for bad in [
            r"C:\docs\..\..\secret.txt",
            r"C:\docs\file.txt:stream",
            r"\??\C:\CON",
            r"C:\COM1",
        ] {
            let path = w(bad);
            assert!(
                translate_windows(WindowsRequest::CreateFile {
                    path: &path,
                    desired_access: windows_access::GENERIC_READ,
                    disposition: windows_disposition::FILE_OPEN,
                })
                .is_err(),
                "windows path {bad} must be refused"
            );
        }
        // Unknown flag/access bits are refused, not ignored.
        assert!(translate_linux(LinuxRequest::Open {
            path: b"a.txt",
            flags: linux_flags::O_RDONLY | 0o400000, // O_CLOEXEC: unmodelled
        })
        .is_err());
        let path = w(r"C:\a.txt");
        assert!(translate_windows(WindowsRequest::CreateFile {
            path: &path,
            desired_access: windows_access::GENERIC_READ | 0x0001_0000, // DELETE
            disposition: windows_disposition::FILE_OPEN,
        })
        .is_err());
        // Pseudo-handles and stdio never resolve.
        assert!(translate_windows(WindowsRequest::ReadFile {
            handle: u64::MAX,
            len: 1,
        })
        .is_err());
        assert!(translate_linux(LinuxRequest::Read { fd: 1, len: 1 }).is_err());
        assert!(translate_linux(LinuxRequest::Read { fd: -1, len: 1 }).is_err());
    }

    #[test]
    fn spawn_wait_exit_subset() {
        let mut f = fixture();
        f.linux_create(b"app.bin");
        let spawn = translate_linux(LinuxRequest::Spawn { path: b"app.bin" }).unwrap();
        let spawned = f
            .kernel
            .dispatch(LINUX, Some(f.linux_dir), spawn, &mut f.sink)
            .unwrap();
        let child_pid = spawned.value as u32;
        let (cap, handle) = (spawned.capability.unwrap(), spawned.handle.unwrap());
        let wait = CommonRequest::Wait { handle };
        // Still running: non-blocking WouldBlock, not a hang.
        assert_eq!(
            f.kernel.dispatch(LINUX, Some(cap), wait, &mut f.sink).err(),
            Some(KernelError::WouldBlock)
        );
        // Child inherits the Linux personality and exits.
        let child = ProcessBinding::new(child_pid, Personality::Linux);
        f.kernel
            .dispatch(child, None, CommonRequest::Exit { code: 7 }, &mut f.sink)
            .unwrap();
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(cap), wait, &mut f.sink)
                .unwrap()
                .value,
            7
        );
        // Spawning without the SPAWN right is denied.
        let no_spawn = f
            .kernel
            .attenuate(LINUX, f.linux_dir, Rights::READ)
            .unwrap();
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(no_spawn), spawn, &mut f.sink)
                .err(),
            Some(KernelError::AccessDenied)
        );
    }

    #[test]
    fn undo_write_and_single_use_and_forgery() {
        let mut f = fixture();
        let opened = f.linux_create(b"a.txt");
        let (cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        let write = CommonRequest::Write { handle, len: 10 };
        let written = f
            .kernel
            .dispatch(LINUX, Some(cap), write, &mut f.sink)
            .unwrap();
        let undo = written.undo.unwrap();
        // Forged undo token.
        assert_eq!(
            f.kernel
                .undo(LINUX, UndoToken::from_raw_parts(undo.seq, 0), &mut f.sink)
                .err(),
            Some(KernelError::InvalidCapability)
        );
        // Another binding cannot spend it.
        assert_eq!(
            f.kernel.undo(WINDOWS, undo, &mut f.sink).err(),
            Some(KernelError::InvalidCapability)
        );
        f.kernel.undo(LINUX, undo, &mut f.sink).unwrap();
        let read = CommonRequest::Read { handle, len: 100 };
        assert_eq!(
            f.kernel
                .dispatch(LINUX, Some(cap), read, &mut f.sink)
                .unwrap()
                .value,
            0
        );
        // Single-use.
        assert_eq!(
            f.kernel.undo(LINUX, undo, &mut f.sink).err(),
            Some(KernelError::InvalidCapability)
        );
    }

    #[test]
    fn agent_gateway_needs_capability_and_confirmation() {
        let mut f = fixture();
        let mut host = HostAuthority::new(0xA6E7);
        let mut gateway = AgentGateway::new(AGENT, 0xA6E7);

        // No capability granted: even a read is denied.
        assert_eq!(
            gateway
                .execute(
                    &mut f.kernel,
                    SemanticAction::ReadFile {
                        name: b"agent.txt",
                        len: 1,
                    },
                    None,
                    &mut f.sink,
                )
                .err(),
            Some(KernelError::AccessDenied)
        );

        // Grant the gateway a directory capability (host-side
        // decision; the gateway cannot mint this itself).
        let root = f
            .kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = f.kernel.mint_capability(AGENT, root, DIR_RIGHTS).unwrap();
        gateway.grant_directory(dir);

        // Mutation without host confirmation: denied + audited.
        let denied_before = f.sink.denied;
        let write = SemanticAction::WriteFile {
            name: b"agent.txt",
            len: 4,
        };
        assert_eq!(
            gateway
                .execute(&mut f.kernel, write, None, &mut f.sink)
                .err(),
            Some(KernelError::AccessDenied)
        );
        assert_eq!(f.sink.denied, denied_before + 1);

        // Confirmation for a different action does not transfer.
        let other = host.confirm_bound(
            SemanticAction::WriteFile {
                name: b"other.txt",
                len: 4,
            },
            AGENT,
            root,
        );
        assert_eq!(
            gateway
                .execute(&mut f.kernel, write, Some(other), &mut f.sink)
                .err(),
            Some(KernelError::AccessDenied)
        );

        // Exact confirmation: write succeeds, read needs none.
        let confirmation = host.confirm_bound(write, AGENT, root);
        let written = gateway
            .execute(&mut f.kernel, write, Some(confirmation), &mut f.sink)
            .unwrap();
        assert_eq!(written.value, 4);
        let read = gateway
            .execute(
                &mut f.kernel,
                SemanticAction::ReadFile {
                    name: b"agent.txt",
                    len: 100,
                },
                None,
                &mut f.sink,
            )
            .unwrap();
        assert_eq!(read.value, 4);

        // Undo removes the created file entirely (not an empty
        // squatter): a later read is NotFound.
        f.kernel
            .undo(AGENT, written.undo.unwrap(), &mut f.sink)
            .unwrap();
        assert_eq!(
            gateway
                .execute(
                    &mut f.kernel,
                    SemanticAction::ReadFile {
                        name: b"agent.txt",
                        len: 100,
                    },
                    None,
                    &mut f.sink,
                )
                .err(),
            Some(KernelError::NotFound)
        );
    }

    #[test]
    fn proof20_gateway_read_must_not_revoke_preexisting_grant() {
        // The agent binding already holds an identical READ
        // grant (its own Open). Open dedupes to that token, so
        // the gateway's internal cleanup must not revoke a
        // capability it did not mint for this call.
        let mut f = fixture();
        let mut host = HostAuthority::new(0xA6E7);
        let mut gateway = AgentGateway::new(AGENT, 0xA6E7);
        let root = f
            .kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = f.kernel.mint_capability(AGENT, root, DIR_RIGHTS).unwrap();
        gateway.grant_directory(dir);
        let write = SemanticAction::WriteFile {
            name: b"agent.txt",
            len: 4,
        };
        let confirmation = host.confirm_bound(write, AGENT, root);
        gateway
            .execute(&mut f.kernel, write, Some(confirmation), &mut f.sink)
            .unwrap();
        // Agent's own open: READ|QUERY grant + handle, kept.
        let opened = f
            .kernel
            .dispatch(
                AGENT,
                Some(dir),
                CommonRequest::Open {
                    name: normalize_posix_path(b"agent.txt").unwrap(),
                    access: AccessMode::Read,
                    create: false,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut f.sink,
            )
            .unwrap();
        let (cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        // Gateway read of the same file dedupes to `cap`.
        let read = gateway
            .execute(
                &mut f.kernel,
                SemanticAction::ReadFile {
                    name: b"agent.txt",
                    len: 100,
                },
                None,
                &mut f.sink,
            )
            .unwrap();
        assert_eq!(read.value, 4);
        // The pre-existing grant and handle still work.
        let again = f.kernel.dispatch(
            AGENT,
            Some(cap),
            CommonRequest::Read { handle, len: 100 },
            &mut f.sink,
        );
        assert_eq!(again.map(|o| o.value), Ok(4), "pre-existing grant revoked");
    }

    #[test]
    fn audit_seq_is_monotonic_and_content_free() {
        let mut f = fixture();
        let before = f.kernel.audit_len();
        f.linux_create(b"a.txt");
        let _ = f
            .kernel
            .dispatch(LINUX, None, CommonRequest::GetPid, &mut f.sink);
        assert!(f.kernel.audit_len() > before);
        let last = f.kernel.last_audit().unwrap();
        assert_eq!(last.seq, f.kernel.audit_len() - 1);
        assert_eq!(last.op, "getpid");
        // AuditRecord has no name/path/content fields by type.
    }
    #[test]
    fn forged_revoke_and_unregistered_mint_do_nothing() {
        let mut f = fixture();
        let opened = f.linux_create(b"a.txt");
        let cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        // Guessed slot/generation/object with a bogus check must
        // not revoke the real grant.
        let forged = CapabilityToken::from_raw_parts(
            cap.slot,
            cap.generation,
            cap.object,
            cap.rights,
            cap.pid,
            cap.personality,
            0,
        );
        f.kernel.revoke(forged);
        let read = CommonRequest::Read { handle, len: 1 };
        assert!(f
            .kernel
            .dispatch(LINUX, Some(cap), read, &mut f.sink)
            .is_ok());
        // Minting for a never-registered binding is refused, so
        // the token cannot become valid if that pid registers later.
        let ghost = ProcessBinding::new(999, Personality::Linux);
        assert!(f
            .kernel
            .mint_capability(ghost, cap.object(), Rights::READ)
            .is_err());
    }
    #[test]
    fn stale_undo_does_not_destroy_later_writes() {
        let mut f = fixture();
        let opened = f.linux_create(b"a.txt");
        let (cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        let w1 = f
            .kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Write { handle, len: 10 },
                &mut f.sink,
            )
            .unwrap();
        f.kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Write { handle, len: 5 },
                &mut f.sink,
            )
            .unwrap();
        // Undoing the first write now would erase the second.
        assert!(f.kernel.undo(LINUX, w1.undo.unwrap(), &mut f.sink).is_err());
        let read = f
            .kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Read { handle, len: 100 },
                &mut f.sink,
            )
            .unwrap();
        assert_eq!(read.value, 15);
    }
    #[test]
    fn host_confirmation_is_single_use() {
        let mut f = fixture();
        let mut host = HostAuthority::new(0xA6E7);
        let mut gateway = AgentGateway::new(AGENT, 0xA6E7);
        let root = f
            .kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = f.kernel.mint_capability(AGENT, root, DIR_RIGHTS).unwrap();
        gateway.grant_directory(dir);
        let write = SemanticAction::WriteFile {
            name: b"agent.txt",
            len: 4,
        };
        let confirmation = host.confirm_bound(write, AGENT, root);
        assert!(gateway
            .execute(&mut f.kernel, write, Some(confirmation), &mut f.sink)
            .is_ok());
        // Replay of the same approval is denied; a fresh
        // confirmation for the same action works.
        assert!(gateway
            .execute(&mut f.kernel, write, Some(confirmation), &mut f.sink)
            .is_err());
        let confirmation = host.confirm_bound(write, AGENT, root);
        assert!(gateway
            .execute(&mut f.kernel, write, Some(confirmation), &mut f.sink)
            .is_ok());
    }
    #[test]
    fn path_aliases_and_unbounded_paths_refused() {
        for bad in [
            &b"CON .txt"[..],
            b"CONOUT$",
            b"a|b.txt",
            b"a?b.txt",
            b" leading.txt",
            "caf\u{e9}.txt".as_bytes(),
        ] {
            assert!(normalize_posix_path(bad).is_err(), "{bad:?}");
        }
        let long = [b'/'; 4096];
        assert!(normalize_posix_path(&long).is_err());
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::agent::*;
    use super::*;
    #[test]
    fn host_confirmation_binds_full_long_name() {
        // Names differing only after byte 56 must not share a digest.
        let mut a = [b'a'; 64];
        a[63] = b'x';
        let mut b = [b'a'; 64];
        b[63] = b'y';
        let mut host = HostAuthority::new(7);
        let conf = host.confirm_bound(
            SemanticAction::WriteFile { name: &a, len: 1 },
            ProcessBinding::new(50, Personality::Native),
            KernelObjectId(2),
        );
        let mut kernel = PersonalityKernel::new(9);
        let binding = ProcessBinding::new(50, Personality::Native);
        kernel.register_process(binding).unwrap();
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = kernel
            .mint_capability(
                binding,
                root,
                Rights::READ.union(Rights::WRITE).union(Rights::CREATE),
            )
            .unwrap();
        let mut gw = AgentGateway::new(binding, 7);
        gw.grant_directory(dir);
        let mut sink = NullAuditSink;
        // Confirmation was for `a`, action names `b`: must be denied.
        assert!(gw
            .execute(
                &mut kernel,
                SemanticAction::WriteFile { name: &b, len: 1 },
                Some(conf),
                &mut sink
            )
            .is_err());
    }
    #[test]
    fn exited_process_cannot_dispatch() {
        let mut kernel = PersonalityKernel::new(9);
        let binding = ProcessBinding::new(10, Personality::Linux);
        kernel.register_process(binding).unwrap();
        let mut sink = NullAuditSink;
        kernel
            .dispatch(binding, None, CommonRequest::Exit { code: 0 }, &mut sink)
            .unwrap();
        assert!(kernel
            .dispatch(binding, None, CommonRequest::GetPid, &mut sink)
            .is_err());
    }
    #[test]
    fn windows_write_plus_append_access_accepted() {
        let path: [u16; 5] = [
            b'f' as u16,
            b'.' as u16,
            b't' as u16,
            b'x' as u16,
            b't' as u16,
        ];
        let req = translate_windows(WindowsRequest::CreateFile {
            path: &path,
            desired_access: windows_access::GENERIC_WRITE | windows_access::FILE_APPEND_DATA,
            disposition: windows_disposition::FILE_OPEN_IF,
        })
        .unwrap();
        assert!(matches!(
            req,
            CommonRequest::Open {
                access: AccessMode::Append,
                ..
            }
        ));
    }
    #[test]
    fn register_process_failure_leaves_no_binding() {
        let mut kernel = PersonalityKernel::new(9);
        // Fill object table with directories.
        for _ in 0..MAX_OBJECTS {
            kernel
                .register_object(ObjectKind::Directory, None, Personality::Native, true)
                .unwrap();
        }
        let binding = ProcessBinding::new(10, Personality::Linux);
        assert!(kernel.register_process(binding).is_err());
        let mut sink = NullAuditSink;
        // Not half-registered: dispatch says unknown process, and a
        // retry still fails cleanly rather than NotFound.
        assert_eq!(
            kernel
                .dispatch(binding, None, CommonRequest::GetPid, &mut sink)
                .err(),
            Some(KernelError::UnknownProcess)
        );
        assert_eq!(
            kernel.register_process(binding).err(),
            Some(KernelError::TableFull)
        );
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const DIR_RIGHTS: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);
    fn setup() -> (PersonalityKernel, CapabilityToken, NullAuditSink) {
        let mut kernel = PersonalityKernel::new(0x1234_5678);
        kernel.register_process(LINUX).unwrap();
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Linux, false)
            .unwrap();
        let dir = kernel.mint_capability(LINUX, root, DIR_RIGHTS).unwrap();
        (kernel, dir, NullAuditSink)
    }
    #[test]
    fn pid_zero_and_spawn_pid_collision_rejected() {
        let (mut kernel, dir, mut sink) = setup();
        assert!(kernel
            .register_process(ProcessBinding::new(0, Personality::Linux))
            .is_err());
        // Register the pid spawn would assign next (100): the child
        // must not alias that binding's process object.
        kernel
            .register_process(ProcessBinding::new(100, Personality::Linux))
            .unwrap();
        let image = normalize_posix_path(b"init").unwrap();
        // Create the image file first.
        let req = translate_linux(LinuxRequest::Open {
            path: b"init",
            flags: linux_flags::O_RDWR | linux_flags::O_CREAT,
        })
        .unwrap();
        kernel.dispatch(LINUX, Some(dir), req, &mut sink).unwrap();
        let out = kernel
            .dispatch(LINUX, Some(dir), CommonRequest::Spawn { image }, &mut sink)
            .unwrap();
        assert_ne!(out.value, 100);
        // Exiting the child must not mark pid 100 (or the parent) dead:
        // parent can still dispatch.
        let child = ProcessBinding::new(out.value as u32, Personality::Linux);
        kernel
            .dispatch(child, None, CommonRequest::Exit { code: 0 }, &mut sink)
            .unwrap();
        assert!(kernel
            .dispatch(LINUX, None, CommonRequest::GetPid, &mut sink)
            .is_ok());
        assert!(kernel
            .dispatch(
                ProcessBinding::new(100, Personality::Linux),
                None,
                CommonRequest::GetPid,
                &mut sink
            )
            .is_ok());
    }
    #[test]
    fn undo_window_evicts_oldest_not_silent_none() {
        let (mut kernel, dir, mut sink) = setup();
        let req = translate_linux(LinuxRequest::Open {
            path: b"f",
            flags: linux_flags::O_RDWR | linux_flags::O_CREAT,
        })
        .unwrap();
        let opened = kernel.dispatch(LINUX, Some(dir), req, &mut sink).unwrap();
        let cap = opened.capability;
        let handle = opened.handle.unwrap();
        let mut first_undo = None;
        let mut last_undo = None;
        for i in 0..(MAX_UNDO + 2) {
            let out = kernel
                .dispatch(
                    LINUX,
                    cap,
                    CommonRequest::Write { handle, len: 1 },
                    &mut sink,
                )
                .unwrap();
            assert!(out.undo.is_some(), "write {i} lost its undo token");
            if i == 0 {
                first_undo = out.undo;
            }
            last_undo = out.undo;
        }
        // Latest undo works; the evicted oldest is a forgery now.
        assert!(kernel.undo(LINUX, last_undo.unwrap(), &mut sink).is_ok());
        assert!(kernel.undo(LINUX, first_undo.unwrap(), &mut sink).is_err());
    }
}

#[cfg(test)]
mod directory_scope_tests {
    use super::*;

    #[derive(Default)]
    struct Sink;
    impl AuditSink for Sink {
        fn record(&mut self, _record: &AuditRecord) {}
    }

    #[test]
    fn directory_capabilities_scope_names() {
        let linux = ProcessBinding::new(10, Personality::Linux);
        let mut kernel = PersonalityKernel::new(0xABCD);
        kernel.register_process(linux).unwrap();
        let rights = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);
        let dir_a = kernel
            .register_object(ObjectKind::Directory, None, Personality::Linux, false)
            .unwrap();
        let dir_b = kernel
            .register_object(ObjectKind::Directory, None, Personality::Linux, false)
            .unwrap();
        let cap_a = kernel.mint_capability(linux, dir_a, rights).unwrap();
        let cap_b = kernel.mint_capability(linux, dir_b, rights).unwrap();
        let name = normalize_posix_path(b"notes.txt").unwrap();
        let create = CommonRequest::Open {
            name,
            access: AccessMode::ReadWrite,
            create: true,
            create_exclusive: true,
            truncate: false,
        };
        let mut sink = Sink;
        let out_a = kernel
            .dispatch(linux, Some(cap_a), create, &mut sink)
            .unwrap();
        // Directory B cannot see A's file: open without create
        // is NotFound, and exclusive create makes a distinct file.
        let open = CommonRequest::Open {
            name,
            access: AccessMode::Read,
            create: false,
            create_exclusive: false,
            truncate: false,
        };
        assert_eq!(
            kernel.dispatch(linux, Some(cap_b), open, &mut sink).err(),
            Some(KernelError::NotFound)
        );
        let out_b = kernel
            .dispatch(linux, Some(cap_b), create, &mut sink)
            .unwrap();
        assert_ne!(
            out_a.capability.unwrap().object,
            out_b.capability.unwrap().object
        );
        // Spawn is scoped the same way.
        let spawn = CommonRequest::Spawn { image: name };
        assert!(kernel
            .dispatch(linux, Some(cap_a), spawn, &mut sink)
            .is_ok());
        // A kernel-registered file inside B is invisible from A
        // under a fresh name.
        let img = normalize_posix_path(b"tool").unwrap();
        kernel
            .register_object_in(
                dir_b,
                ObjectKind::File,
                Some(img),
                Personality::Linux,
                false,
            )
            .unwrap();
        let spawn = CommonRequest::Spawn { image: img };
        assert_eq!(
            kernel.dispatch(linux, Some(cap_a), spawn, &mut sink).err(),
            Some(KernelError::NotFound)
        );
        assert!(kernel
            .dispatch(linux, Some(cap_b), spawn, &mut sink)
            .is_ok());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    fn win(s: &str) -> Result<NormalizedName, KernelError> {
        let mut units = [0u16; 64];
        let mut n = 0;
        for u in s.encode_utf16() {
            units[n] = u;
            n += 1;
        }
        normalize_windows_path(&units[..n])
    }
    #[test]
    fn windows_device_and_unc_aliases_refused_any_case_or_separator() {
        for bad in [
            r"\device\harddisk0\notes.txt",
            r"\DEVICE\notes.txt",
            r"/device/notes.txt",
            r"\DosDevices\C:\notes.txt",
            r"\global??\C:\notes.txt",
            r"//server/share/notes.txt",
            r"\/server/share/notes.txt",
            r"//./pipe/notes",
            r"\\?\UNC\server\share\notes.txt",
        ] {
            assert!(win(bad).is_err(), "{bad} must be refused");
        }
        assert!(win(r"\??\C:\notes.txt").is_ok());
        assert!(win(r"C:\notes.txt").is_ok());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;

    #[derive(Default)]
    struct Sink;
    impl AuditSink for Sink {
        fn record(&mut self, _record: &AuditRecord) {}
    }

    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const WINDOWS: ProcessBinding = ProcessBinding::new(20, Personality::Windows);
    const DIR_RIGHTS: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);

    fn setup() -> (PersonalityKernel, KernelObjectId, CapabilityToken, Sink) {
        let mut kernel = PersonalityKernel::new(0x5EED);
        kernel.register_process(LINUX).unwrap();
        kernel.register_process(WINDOWS).unwrap();
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let cap = kernel.mint_capability(LINUX, root, DIR_RIGHTS).unwrap();
        (kernel, root, cap, Sink)
    }

    fn create(
        kernel: &mut PersonalityKernel,
        cap: CapabilityToken,
        sink: &mut Sink,
    ) -> DispatchOutcome {
        kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Open {
                    name: normalize_posix_path(b"notes.txt").unwrap(),
                    access: AccessMode::ReadWrite,
                    create: true,
                    create_exclusive: true,
                    truncate: false,
                },
                sink,
            )
            .unwrap()
    }

    #[test]
    fn compose_undo_requires_genuine_create_token_for_that_object() {
        let (mut kernel, root, cap, mut sink) = setup();
        let opened = create(&mut kernel, cap, &mut sink);
        let genuine = opened.undo.unwrap();
        // Forged check + another binding + retargeted at the
        // root directory: must not spend the record or mint an
        // undo that removes an arbitrary object.
        let forged = UndoToken::from_raw_parts(genuine.seq, 0);
        assert!(kernel
            .compose_create_write_undo(WINDOWS, forged, root, 0)
            .is_none());
        // Genuine token, wrong object: also refused, unspent.
        assert!(kernel
            .compose_create_write_undo(LINUX, genuine, root, 0)
            .is_none());
        assert!(kernel.object(root.0).is_some());
        // The genuine create undo still works for its owner.
        assert!(kernel.undo(LINUX, genuine, &mut sink).is_ok());
    }

    #[test]
    fn unknown_process_audit_does_not_inherit_previous_object() {
        let (mut kernel, _root, cap, mut sink) = setup();
        create(&mut kernel, cap, &mut sink);
        // A non-mutating open leaves audit_object=file,
        // audit_mutating=false in the kernel's scratch fields.
        let opened = kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Open {
                    name: normalize_posix_path(b"notes.txt").unwrap(),
                    access: AccessMode::Read,
                    create: false,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut sink,
            )
            .unwrap();
        assert!(opened.capability.is_some());
        let stranger = ProcessBinding::new(999, Personality::Linux);
        assert_eq!(
            kernel
                .dispatch(
                    stranger,
                    None,
                    CommonRequest::Write {
                        handle: ForeignHandle {
                            personality: Personality::Linux,
                            raw: 3,
                        },
                        len: 1,
                    },
                    &mut sink,
                )
                .err(),
            Some(KernelError::UnknownProcess)
        );
        let audit = kernel.last_audit().unwrap();
        assert_eq!(audit.pid, 999);
        assert_eq!(audit.object, None);
        assert!(audit.mutating);
        assert_eq!(audit.outcome, AuditOutcome::Denied);
    }

    #[test]
    fn root_and_directory_names_cannot_shadow_each_other() {
        let (mut kernel, root, cap, mut sink) = setup();
        create(&mut kernel, cap, &mut sink);
        let name = normalize_posix_path(b"notes.txt").unwrap();
        // A later root registration with the same name would
        // make lookup order-dependent for directory holders.
        assert_eq!(
            kernel
                .register_object(ObjectKind::File, Some(name), Personality::Linux, true)
                .err(),
            Some(KernelError::AlreadyExists)
        );
        // And a directory-scoped registration under an existing
        // root name is the same ambiguity in reverse.
        let img = normalize_posix_path(b"img").unwrap();
        kernel
            .register_object(ObjectKind::File, Some(img), Personality::Linux, true)
            .unwrap();
        assert_eq!(
            kernel
                .register_object_in(root, ObjectKind::File, Some(img), Personality::Linux, false)
                .err(),
            Some(KernelError::AlreadyExists)
        );
    }

    #[test]
    fn object_id_saturation_leaves_no_phantom_process() {
        let (mut kernel, _root, cap, mut sink) = setup();
        create(&mut kernel, cap, &mut sink);
        kernel.next_object = u64::MAX;
        // register_process: failure must not leave a live
        // binding with no process object behind.
        let late = ProcessBinding::new(77, Personality::Linux);
        assert_eq!(
            kernel.register_process(late).err(),
            Some(KernelError::TableFull)
        );
        assert_eq!(
            kernel
                .dispatch(late, None, CommonRequest::GetPid, &mut sink)
                .err(),
            Some(KernelError::UnknownProcess)
        );
        // Spawn: same, and no pid is consumed by the failure.
        let processes_before = kernel.processes.iter().flatten().count();
        let next_pid_before = kernel.next_pid;
        assert_eq!(
            kernel
                .dispatch(
                    LINUX,
                    Some(cap),
                    CommonRequest::Spawn {
                        image: normalize_posix_path(b"notes.txt").unwrap(),
                    },
                    &mut sink,
                )
                .err(),
            Some(KernelError::TableFull)
        );
        assert_eq!(kernel.processes.iter().flatten().count(), processes_before);
        assert_eq!(kernel.next_pid, next_pid_before);
    }
    #[test]
    fn composed_undo_seq_never_collides_with_next_create() {
        let (mut kernel, _root, cap, mut sink) = setup();
        let opened = create(&mut kernel, cap, &mut sink);
        let (file_cap, handle) = (opened.capability.unwrap(), opened.handle.unwrap());
        kernel
            .dispatch(
                LINUX,
                Some(file_cap),
                CommonRequest::Write { handle, len: 3 },
                &mut sink,
            )
            .unwrap();
        let composed = kernel
            .compose_create_write_undo(LINUX, opened.undo.unwrap(), file_cap.object(), 3)
            .unwrap();
        // No audit happens between compose and the next
        // dispatch's undo record: seqs must still differ, or
        // undo() can spend the wrong record.
        let second = kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Open {
                    name: normalize_posix_path(b"second.txt").unwrap(),
                    access: AccessMode::ReadWrite,
                    create: true,
                    create_exclusive: true,
                    truncate: false,
                },
                &mut sink,
            )
            .unwrap();
        assert_ne!(composed.seq, second.undo.unwrap().seq);
        assert!(kernel.undo(LINUX, composed, &mut sink).is_ok());
        assert!(kernel.object(file_cap.object().0).is_none());
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const DIR_RIGHTS: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);

    fn setup() -> (PersonalityKernel, CapabilityToken) {
        let mut kernel = PersonalityKernel::new(0x5EED);
        kernel.register_process(LINUX).unwrap();
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let cap = kernel.mint_capability(LINUX, root, DIR_RIGHTS).unwrap();
        (kernel, cap)
    }

    fn open_notes(kernel: &mut PersonalityKernel, cap: CapabilityToken) -> DispatchOutcome {
        kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Open {
                    name: normalize_posix_path(b"notes.txt").unwrap(),
                    access: AccessMode::ReadWrite,
                    create: true,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut NullAuditSink,
            )
            .unwrap()
    }

    #[test]
    fn proof12_open_close_cycles_do_not_leak_grants() {
        // The capability survives Close by design, but Open
        // minted a fresh identical grant every time and
        // userland has no revoke door: after MAX_GRANTS
        // open/close cycles the table was full of duplicate
        // authority and Open failed TableFull. Create/remove
        // cycles leaked the same way through grants orphaned
        // by the removed object.
        let (mut kernel, cap) = setup();
        for _ in 0..(MAX_GRANTS * 3) {
            let opened = open_notes(&mut kernel, cap);
            kernel
                .dispatch(
                    LINUX,
                    opened.capability,
                    CommonRequest::Close {
                        handle: opened.handle.unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
        }
        for _ in 0..(MAX_GRANTS * 3) {
            let opened = kernel
                .dispatch(
                    LINUX,
                    Some(cap),
                    CommonRequest::Open {
                        name: normalize_posix_path(b"temp.txt").unwrap(),
                        access: AccessMode::ReadWrite,
                        create: true,
                        create_exclusive: true,
                        truncate: false,
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            kernel
                .dispatch(
                    LINUX,
                    opened.capability,
                    CommonRequest::Close {
                        handle: opened.handle.unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            kernel
                .undo(LINUX, opened.undo.unwrap(), &mut NullAuditSink)
                .unwrap();
        }
    }

    #[test]
    fn proof12_spawn_wait_cycles_do_not_leak_parent_handle_or_grant() {
        // Wait reaped the child but left the parent's wait
        // handle and WAIT grant live: spawn/wait cycles
        // exhausted the fixed tables despite the reap.
        let (mut kernel, cap) = setup();
        open_notes(&mut kernel, cap);
        for _ in 0..(MAX_HANDLES * 2) {
            let spawned = kernel
                .dispatch(
                    LINUX,
                    Some(cap),
                    CommonRequest::Spawn {
                        image: normalize_posix_path(b"notes.txt").unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            let child = ProcessBinding::new(spawned.value as u32, Personality::Linux);
            kernel
                .dispatch(
                    child,
                    None,
                    CommonRequest::Exit { code: 7 },
                    &mut NullAuditSink,
                )
                .unwrap();
            let waited = kernel
                .dispatch(
                    LINUX,
                    spawned.capability,
                    CommonRequest::Wait {
                        handle: spawned.handle.unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            assert_eq!(waited.value, 7);
            assert!(kernel.last_audit().unwrap().mutating);
        }
    }

    #[test]
    fn proof12_forged_token_audit_names_no_object() {
        // Attenuate/delegate audited token.object verbatim: a
        // forged token could attribute a denied attempt to any
        // object id it chose.
        let (mut kernel, cap) = setup();
        let forged = CapabilityToken::from_raw_parts(
            0,
            1,
            0xDEAD,
            Rights::READ.0,
            LINUX.pid,
            Personality::Linux,
            0,
        );
        assert!(kernel.attenuate(LINUX, forged, Rights::READ).is_err());
        assert_eq!(kernel.last_audit().unwrap().object, None);
        let other = ProcessBinding::new(11, Personality::Linux);
        kernel.register_process(other).unwrap();
        assert!(kernel
            .delegate(LINUX, forged, other, Rights::READ, &mut NullAuditSink)
            .is_err());
        assert_eq!(kernel.last_audit().unwrap().object, None);
        // A genuine token still attributes to its real object.
        assert!(kernel.attenuate(LINUX, cap, Rights::READ).is_ok());
        assert_eq!(kernel.last_audit().unwrap().object, Some(cap.object()));
    }

    #[test]
    fn proof12_exit_code_is_immutable_and_dead_binding_not_reregistered() {
        let (mut kernel, _cap) = setup();
        let proc = kernel
            .objects
            .iter()
            .flatten()
            .find(|o| o.kind == ObjectKind::Process && o.owner_pid == LINUX.pid)
            .map(|o| KernelObjectId(o.id))
            .unwrap();
        kernel.mark_process_exited(proc, 3).unwrap();
        // A second mark must not rewrite the code a waiter
        // will collect.
        assert!(kernel.mark_process_exited(proc, 0).is_err());
        assert_eq!(kernel.object(proc.0).unwrap().exit_code, Some(3));
        // Re-registering the exited binding reported success
        // while every dispatch for it stayed UnknownProcess.
        assert!(kernel.register_process(LINUX).is_err());
    }

    #[test]
    fn proof13_revoking_parent_invalidates_derived_grants() {
        // Derivation tree: attenuate/delegate children (and
        // grandchildren) must die with the grant they were
        // derived from, or revocation is theatre.
        let (mut kernel, cap) = setup();
        let opened = open_notes(&mut kernel, cap);
        let file_cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        let child = kernel.attenuate(LINUX, file_cap, Rights::READ).unwrap();
        let grandchild = kernel.attenuate(LINUX, child, Rights::READ).unwrap();
        let other = ProcessBinding::new(11, Personality::Linux);
        kernel.register_process(other).unwrap();
        let delegated = kernel
            .delegate(LINUX, file_cap, other, Rights::READ, &mut NullAuditSink)
            .unwrap();
        let read = CommonRequest::Read { handle, len: 1 };
        assert!(kernel
            .dispatch(LINUX, Some(child), read, &mut NullAuditSink)
            .is_ok());
        kernel.revoke(file_cap);
        assert_eq!(
            kernel
                .dispatch(LINUX, Some(child), read, &mut NullAuditSink)
                .err(),
            Some(KernelError::InvalidCapability),
            "attenuated child survived parent revoke"
        );
        assert_eq!(
            kernel
                .dispatch(LINUX, Some(grandchild), read, &mut NullAuditSink)
                .err(),
            Some(KernelError::InvalidCapability),
            "grandchild survived parent revoke"
        );
        assert!(
            kernel.attenuate(other, delegated, Rights::READ).is_err(),
            "delegated child survived parent revoke"
        );
        // Dedupe must not merge derivations from different
        // parents: revoking one root kills only its child.
        let (mut kernel, cap) = setup();
        let opened = open_notes(&mut kernel, cap);
        let file_cap = opened.capability.unwrap();
        let root2 = kernel
            .mint_capability(LINUX, file_cap.object(), Rights::READ.union(Rights::WRITE))
            .unwrap();
        let child1 = kernel.attenuate(LINUX, file_cap, Rights::READ).unwrap();
        let child2 = kernel.attenuate(LINUX, root2, Rights::READ).unwrap();
        assert_ne!(child1, child2, "dedupe merged distinct derivations");
        kernel.revoke(file_cap);
        let read = CommonRequest::Read {
            handle: opened.handle.unwrap(),
            len: 1,
        };
        assert!(kernel
            .dispatch(LINUX, Some(child1), read, &mut NullAuditSink)
            .is_err());
        assert!(
            kernel
                .dispatch(LINUX, Some(child2), read, &mut NullAuditSink)
                .is_ok(),
            "sibling derivation killed by unrelated revoke"
        );
        // Open dedupe must not hand back an ancestry-dead grant.
        let (mut kernel, cap) = setup();
        let opened = open_notes(&mut kernel, cap);
        let file_cap = opened.capability.unwrap();
        // Open-for-read rights are READ|QUERY; attenuate to
        // exactly that, then revoke the parent.
        let derived = kernel
            .attenuate(LINUX, file_cap, Rights::READ.union(Rights::QUERY))
            .unwrap();
        kernel.revoke(file_cap);
        // Revoke the root open grant too via a fresh open is
        // impossible; instead check the derived token is dead
        // and a re-open returns a token that validates. The
        // original open grant is the revoked one, so re-open
        // must mint/dedupe to something live.
        assert!(kernel.attenuate(LINUX, derived, Rights::READ).is_err());
        let reopened = kernel
            .dispatch(
                LINUX,
                Some(cap),
                CommonRequest::Open {
                    name: normalize_posix_path(b"notes.txt").unwrap(),
                    access: AccessMode::Read,
                    create: false,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut NullAuditSink,
            )
            .unwrap();
        let read = CommonRequest::Read {
            handle: reopened.handle.unwrap(),
            len: 1,
        };
        assert!(
            kernel
                .dispatch(LINUX, reopened.capability, read, &mut NullAuditSink)
                .is_ok(),
            "re-open handed back a dead deduped grant"
        );
    }
}

#[cfg(test)]
mod proof30b_tests {
    extern crate std;
    use super::*;

    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const DIR_RIGHTS: Rights =
        Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::SPAWN.0);

    fn setup() -> (PersonalityKernel, CapabilityToken, KernelObjectId) {
        let mut kernel = PersonalityKernel::new(0x1234_5678_9abc_def0);
        kernel.register_process(LINUX).unwrap();
        let root = kernel
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = kernel.mint_capability(LINUX, root, DIR_RIGHTS).unwrap();
        (kernel, dir, root)
    }

    #[test]
    fn proof30b_linux_append_trunc_mode_mismatch_refused() {
        for flags in [
            linux_flags::O_RDONLY | linux_flags::O_APPEND,
            linux_flags::O_RDWR | linux_flags::O_APPEND,
            linux_flags::O_RDONLY | linux_flags::O_TRUNC,
        ] {
            assert!(
                translate_linux(LinuxRequest::Open {
                    path: b"f.txt",
                    flags
                })
                .is_err(),
                "flags {flags:#o} translated with append/trunc silently dropped or widened"
            );
        }
        assert!(matches!(
            translate_linux(LinuxRequest::Open {
                path: b"f.txt",
                flags: linux_flags::O_WRONLY | linux_flags::O_APPEND,
            }),
            Ok(CommonRequest::Open {
                access: AccessMode::Append,
                ..
            })
        ));
    }

    #[test]
    fn proof30b_open_exclusive_without_create_refused() {
        let (mut kernel, dir, _root) = setup();
        let mut sink = NullAuditSink;
        let create = translate_linux(LinuxRequest::Open {
            path: b"f.txt",
            flags: linux_flags::O_RDWR | linux_flags::O_CREAT,
        })
        .unwrap();
        kernel
            .dispatch(LINUX, Some(dir), create, &mut sink)
            .unwrap();
        let forged = CommonRequest::Open {
            name: normalize_posix_path(b"f.txt").unwrap(),
            access: AccessMode::ReadWrite,
            create: false,
            create_exclusive: true,
            truncate: false,
        };
        assert_eq!(
            kernel.dispatch(LINUX, Some(dir), forged, &mut sink).err(),
            Some(KernelError::InvalidArgument),
            "exclusive-without-create opened the existing file"
        );
    }

    #[test]
    fn proof30b_register_bare_process_object_refused() {
        let (mut kernel, _dir, root) = setup();
        assert!(
            kernel
                .register_object(ObjectKind::Process, None, Personality::Linux, false)
                .is_err(),
            "bare process object registered with sentinel owner pid"
        );
        assert!(
            kernel
                .register_object_in(root, ObjectKind::Process, None, Personality::Linux, false)
                .is_err(),
            "bare process object registered in a directory"
        );
    }

    #[test]
    fn proof30b_mint_rights_must_fit_object_kind() {
        let (mut kernel, _dir, root) = setup();
        let file = kernel
            .register_object(
                ObjectKind::File,
                Some(normalize_posix_path(b"f.txt").unwrap()),
                Personality::Linux,
                false,
            )
            .unwrap();
        assert!(
            kernel.mint_capability(LINUX, file, Rights::WAIT).is_err(),
            "WAIT minted on a file"
        );
        assert!(
            kernel.mint_capability(LINUX, file, Rights::SPAWN).is_err(),
            "SPAWN minted on a file"
        );
        assert!(
            kernel.mint_capability(LINUX, root, Rights::WAIT).is_err(),
            "WAIT minted on a directory"
        );
        assert!(kernel.mint_capability(LINUX, file, Rights::READ).is_ok());
    }
}
