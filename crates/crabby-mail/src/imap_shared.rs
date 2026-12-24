//! IMAP shared folders: NAMESPACE (RFC 2342), ACL
//! (RFC 4314), and METADATA (RFC 5464).
//!
//! Until now Crabby Mail had no code for any of the three:
//! shared and other-user folders could not be discovered
//! (the folder list was whatever `LIST "" "*"` happened to
//! return, with no idea which prefix was personal, shared,
//! or another user's), folder sharing rights could neither
//! be read nor changed, and mailbox/server annotations
//! (`/private/comment`, `/shared/vendor/...`) were
//! unreachable. This module is that surface, as an
//! `impl` block on [`ImapClient`] beside the protocol core:
//!
//! - [`ImapClient::namespaces`] — personal / other-users /
//!   shared prefixes with delimiters and RFC 2342 extension
//!   parameters preserved verbatim, `NIL` groups honoured,
//!   plus [`Namespaces::classify`] (longest-prefix match) so
//!   a folder name can be labelled honestly.
//! - ACL: [`AclRights`] over the RFC 4314 rights letters
//!   (`l r s w i p k x t e a`, vendor/legacy letters
//!   preserved, never dropped), [`AclIdentifier`]
//!   classification (`anyone` / `authenticated` / `owner` /
//!   user / group, `-` negative rights), GETACL / SETACL
//!   (add / remove / replace) / DELETEACL / LISTRIGHTS /
//!   MYRIGHTS, and [`effective_rights`] (positive union
//!   minus negative rights for a principal).
//! - METADATA: GETMETADATA with `MAXSIZE` / `DEPTH`
//!   options, SETMETADATA (`None` deletes an entry),
//!   entry-name validation (`/private/` or `/shared/`
//!   roots), literal values, and `METADATA LONGENTRIES` /
//!   `TOOMANY` / `NOPRIVATE` / `MAXSIZE` response-code
//!   surfacing instead of silent truncation.
//!
//! Every command is capability-gated by name: when the
//! server is known not to advertise `NAMESPACE`, `ACL`, or
//! `METADATA` (or `METADATA-SERVER` for server annotations
//! on the empty mailbox name), the call is refused locally
//! with [`MailError::Unsupported`] and nothing is sent.
//! Bounds follow the Leap-2 discipline throughout.
//!
//! Honest limits: protocol layer only — there is no
//! shared-folder GUI or sharing dialog yet, folder sync
//! still lists through the existing LIST path (namespace
//! prefixes are not yet used to scope it), SETMETADATA
//! values must be quoted-string-safe text (no literal
//! upload path), and no real Cyrus/Dovecot server proof
//! exists yet; mock-stream tests only.

use std::collections::BTreeSet;

use crate::protocol::{
    check_no_injection, imap_quote, parse_quoted, ImapClient, ImapLine, MailError, MailResult,
    Transport,
};

/// Most namespaces kept per group (personal/other/shared).
pub const MAX_NAMESPACES_PER_GROUP: usize = 64;
/// Most extension parameters kept on one namespace.
pub const MAX_NAMESPACE_EXTENSIONS: usize = 16;
/// Most ACL entries kept from one GETACL reply.
pub const MAX_ACL_ENTRIES: usize = 1_024;
/// Most optional-rights groups kept from one LISTRIGHTS reply.
pub const MAX_LISTRIGHTS_GROUPS: usize = 64;
/// Most metadata entries kept from one GETMETADATA reply.
pub const MAX_METADATA_ENTRIES: usize = 4_096;
/// Largest single metadata value kept (bytes).
pub const MAX_METADATA_VALUE_BYTES: usize = 1024 * 1024;
/// Longest metadata entry name accepted (bytes).
pub const MAX_METADATA_NAME_BYTES: usize = 1_024;
/// Longest ACL identifier accepted (bytes).
pub const MAX_ACL_IDENTIFIER_BYTES: usize = 512;

fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}
fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}

// ------------------------------------------------------------ tokenizer

/// One token of an untagged response line. Literals arrive
/// as `\u{1}N\u{1}` placeholders in [`ImapLine::text`] with
/// the bytes in `literals[N]` (see `protocol::read_line`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    Nil,
    Open,
    Close,
}

fn tokenize(line: &ImapLine) -> MailResult<Vec<Tok>> {
    let text = &line.text;
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' => i += 1,
            b'(' => {
                toks.push(Tok::Open);
                i += 1;
            }
            b')' => {
                toks.push(Tok::Close);
                i += 1;
            }
            b'"' => {
                let (value, rest) = parse_quoted(&text[i..])
                    .ok_or_else(|| MailError::Protocol("unterminated quoted string".into()))?;
                i = text.len() - rest.len();
                toks.push(Tok::Quoted(value));
            }
            1 => {
                // Literal placeholder \u{1}N\u{1}.
                let end = text[i + 1..]
                    .find('\u{1}')
                    .map(|j| i + 1 + j)
                    .ok_or_else(|| MailError::Protocol("bad literal placeholder".into()))?;
                let n: usize = text[i + 1..end]
                    .parse()
                    .map_err(|_| MailError::Protocol("bad literal placeholder".into()))?;
                let value = line
                    .literals
                    .get(n)
                    .ok_or_else(|| MailError::Protocol("literal index out of range".into()))?;
                if value.len() > MAX_METADATA_VALUE_BYTES {
                    return proto("literal value exceeds the size cap");
                }
                toks.push(Tok::Literal(value.clone()));
                i = end + 1;
            }
            _ => {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'(' | b')') {
                    i += 1;
                }
                let atom = &text[start..i];
                if atom.eq_ignore_ascii_case("NIL") {
                    toks.push(Tok::Nil);
                } else {
                    toks.push(Tok::Atom(atom.to_string()));
                }
            }
        }
        if toks.len() > 65_536 {
            return proto("response carries too many tokens");
        }
    }
    Ok(toks)
}

struct Cursor {
    toks: Vec<Tok>,
    pos: usize,
}

impl Cursor {
    fn next(&mut self) -> MailResult<Tok> {
        let tok = self
            .toks
            .get(self.pos)
            .cloned()
            .ok_or_else(|| MailError::Protocol("unexpected end of response".into()))?;
        self.pos += 1;
        Ok(tok)
    }
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn expect_open(&mut self) -> MailResult<()> {
        match self.next()? {
            Tok::Open => Ok(()),
            other => proto(format!("expected '(' in response, got {other:?}")),
        }
    }
    fn expect_close(&mut self) -> MailResult<()> {
        match self.next()? {
            Tok::Close => Ok(()),
            other => proto(format!("expected ')' in response, got {other:?}")),
        }
    }
    /// An IMAP `string` (quoted or literal); `NIL` is `None`.
    fn nstring(&mut self) -> MailResult<Option<Vec<u8>>> {
        match self.next()? {
            Tok::Nil => Ok(None),
            Tok::Quoted(s) => Ok(Some(s.into_bytes())),
            Tok::Literal(b) => Ok(Some(b)),
            Tok::Atom(a) => Ok(Some(a.into_bytes())),
            other => proto(format!("expected string in response, got {other:?}")),
        }
    }
    fn string(&mut self) -> MailResult<String> {
        match self.nstring()? {
            Some(bytes) => String::from_utf8(bytes)
                .map_err(|_| MailError::Protocol("response string is not UTF-8".into())),
            None => proto("unexpected NIL where a string was required"),
        }
    }
    fn at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }
}

/// Untagged lines whose second token is `name` (e.g.
/// `* NAMESPACE ...`), as token cursors past the name.
fn response_cursors(lines: &[ImapLine], name: &str) -> MailResult<Vec<Cursor>> {
    let mut out = Vec::new();
    for line in lines {
        let toks = tokenize(line)?;
        if toks.len() >= 2
            && toks[0] == Tok::Atom("*".into())
            && matches!(&toks[1], Tok::Atom(a) if a.eq_ignore_ascii_case(name))
        {
            out.push(Cursor { toks, pos: 2 });
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ NAMESPACE

/// Which of the three RFC 2342 namespace groups a prefix
/// belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceKind {
    Personal,
    OtherUsers,
    Shared,
}

impl NamespaceKind {
    pub fn label(self) -> &'static str {
        match self {
            NamespaceKind::Personal => "personal",
            NamespaceKind::OtherUsers => "other-users",
            NamespaceKind::Shared => "shared",
        }
    }
}

/// One namespace: a mailbox prefix, its hierarchy
/// delimiter (`None` when the server sent `NIL`, i.e. a
/// flat namespace), and any RFC 2342 extension parameters
/// preserved verbatim as `(name, values)` pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub prefix: String,
    pub delimiter: Option<String>,
    pub extensions: Vec<(String, Vec<String>)>,
}

/// The three namespace groups from one NAMESPACE reply.
/// An empty group means the server sent `NIL` for it (or
/// an empty list): that kind of folder is not offered,
/// never invented.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Namespaces {
    pub personal: Vec<Namespace>,
    pub other_users: Vec<Namespace>,
    pub shared: Vec<Namespace>,
}

impl Namespaces {
    pub fn group(&self, kind: NamespaceKind) -> &[Namespace] {
        match kind {
            NamespaceKind::Personal => &self.personal,
            NamespaceKind::OtherUsers => &self.other_users,
            NamespaceKind::Shared => &self.shared,
        }
    }

    /// Label a mailbox name by the longest namespace prefix
    /// it starts with. `INBOX` is personal by definition
    /// (RFC 2342 section 5.1) even when no personal prefix
    /// matches it; a name matching nothing is `None`, not
    /// guessed personal.
    pub fn classify(&self, mailbox: &str) -> Option<NamespaceKind> {
        let mut best: Option<(usize, NamespaceKind)> = None;
        for kind in [
            NamespaceKind::Personal,
            NamespaceKind::OtherUsers,
            NamespaceKind::Shared,
        ] {
            for ns in self.group(kind) {
                if !ns.prefix.is_empty() && mailbox.starts_with(&ns.prefix) {
                    let len = ns.prefix.len();
                    if best.map(|(b, _)| len > b).unwrap_or(true) {
                        best = Some((len, kind));
                    }
                }
            }
        }
        if let Some((_, kind)) = best {
            return Some(kind);
        }
        if mailbox.eq_ignore_ascii_case("INBOX")
            || mailbox
                .get(..6)
                .map(|p| p.eq_ignore_ascii_case("INBOX."))
                .unwrap_or(false)
            || mailbox
                .get(..6)
                .map(|p| p.eq_ignore_ascii_case("INBOX/"))
                .unwrap_or(false)
        {
            return Some(NamespaceKind::Personal);
        }
        // An empty personal prefix means the whole tree is
        // personal unless a longer other/shared prefix hit.
        if self.personal.iter().any(|ns| ns.prefix.is_empty()) {
            return Some(NamespaceKind::Personal);
        }
        None
    }
}

fn parse_namespace_group(cur: &mut Cursor) -> MailResult<Vec<Namespace>> {
    if matches!(cur.peek(), Some(Tok::Nil)) {
        cur.next()?;
        return Ok(Vec::new());
    }
    cur.expect_open()?;
    let mut out = Vec::new();
    while !matches!(cur.peek(), Some(Tok::Close)) {
        cur.expect_open()?;
        // Prefix: a string; NIL is tolerated as empty (some
        // servers send it for a root personal namespace).
        let prefix = match cur.peek() {
            Some(Tok::Nil) => {
                cur.next()?;
                String::new()
            }
            _ => cur.string()?,
        };
        let delimiter = match cur.peek() {
            Some(Tok::Nil) => {
                cur.next()?;
                None
            }
            _ => Some(cur.string()?),
        };
        if let Some(d) = &delimiter {
            if d.chars().count() > 1 {
                return proto(format!("namespace delimiter {d:?} is not one character"));
            }
        }
        let mut extensions = Vec::new();
        while !matches!(cur.peek(), Some(Tok::Close)) {
            // RFC 2342: extension = string SP "(" values ")".
            // Some servers parenthesise the whole extension;
            // accept both, preserve either verbatim.
            let parenthesised = matches!(cur.peek(), Some(Tok::Open));
            if parenthesised {
                cur.expect_open()?;
            }
            let name = cur.string()?;
            cur.expect_open()?;
            let mut values = Vec::new();
            while !matches!(cur.peek(), Some(Tok::Close)) {
                values.push(cur.string()?);
                if values.len() > MAX_NAMESPACE_EXTENSIONS {
                    return proto("namespace extension carries too many values");
                }
            }
            cur.expect_close()?;
            if parenthesised {
                cur.expect_close()?;
            }
            extensions.push((name, values));
            if extensions.len() > MAX_NAMESPACE_EXTENSIONS {
                return proto("namespace carries too many extensions");
            }
        }
        cur.expect_close()?;
        out.push(Namespace {
            prefix,
            delimiter,
            extensions,
        });
        if out.len() > MAX_NAMESPACES_PER_GROUP {
            return proto("too many namespaces in one group");
        }
    }
    cur.expect_close()?;
    Ok(out)
}

/// Parse one untagged `* NAMESPACE ...` line.
pub(crate) fn parse_namespace_response(line: &ImapLine) -> MailResult<Namespaces> {
    let mut cursors = response_cursors(std::slice::from_ref(line), "NAMESPACE")?;
    let cur = cursors
        .first_mut()
        .ok_or_else(|| MailError::Protocol("not a NAMESPACE response".into()))?;
    let personal = parse_namespace_group(cur)?;
    let other_users = parse_namespace_group(cur)?;
    let shared = parse_namespace_group(cur)?;
    if !cur.at_end() {
        return proto("trailing tokens after NAMESPACE response");
    }
    Ok(Namespaces {
        personal,
        other_users,
        shared,
    })
}

// ------------------------------------------------------------ ACL rights

/// RFC 4314 rights letters in canonical order, with the
/// meaning each carries. Vendor and legacy (RFC 2086
/// `c`/`d`) letters are preserved after these.
pub const ACL_RIGHT_MEANINGS: &[(char, &str)] = &[
    ('l', "lookup (mailbox is visible in LIST)"),
    ('r', "read (SELECT/EXAMINE, FETCH)"),
    ('s', "keep \\Seen flag state"),
    ('w', "write flags other than \\Seen/\\Deleted"),
    ('i', "insert (APPEND/COPY into the mailbox)"),
    ('p', "post (submit mail to the mailbox address)"),
    ('k', "create child mailboxes"),
    ('x', "delete the mailbox itself"),
    ('t', "set/clear \\Deleted"),
    ('e', "expunge"),
    ('a', "administer (GETACL/SETACL/DELETEACL)"),
];

/// A set of ACL rights. Standard letters are modelled;
/// any other ASCII letter (vendor rights, legacy `c`/`d`)
/// is preserved verbatim so a round trip never silently
/// strips rights this client does not understand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclRights {
    letters: BTreeSet<char>,
}

impl AclRights {
    pub fn empty() -> AclRights {
        AclRights::default()
    }

    /// Parse a rights string (`"lrswipkxtea"`, possibly
    /// empty). Non-letter bytes are refused by name;
    /// duplicates collapse.
    pub fn parse(text: &str) -> MailResult<AclRights> {
        let mut letters = BTreeSet::new();
        for c in text.chars() {
            if !c.is_ascii_alphabetic() {
                return invalid(format!("ACL rights {text:?} contain non-letter {c:?}"));
            }
            letters.insert(c);
        }
        Ok(AclRights { letters })
    }

    pub fn contains(&self, right: char) -> bool {
        self.letters.contains(&right)
    }
    pub fn is_empty(&self) -> bool {
        self.letters.is_empty()
    }
    pub fn len(&self) -> usize {
        self.letters.len()
    }
    /// Letters this client does not model (vendor/legacy).
    pub fn vendor_letters(&self) -> Vec<char> {
        self.letters
            .iter()
            .copied()
            .filter(|c| !ACL_RIGHT_MEANINGS.iter().any(|(m, _)| m == c))
            .collect()
    }
    pub fn union(&self, other: &AclRights) -> AclRights {
        AclRights {
            letters: self.letters.union(&other.letters).copied().collect(),
        }
    }
    pub fn difference(&self, other: &AclRights) -> AclRights {
        AclRights {
            letters: self.letters.difference(&other.letters).copied().collect(),
        }
    }
    /// Canonical wire form: standard letters in RFC 4314
    /// order, then vendor letters sorted.
    pub fn to_wire(&self) -> String {
        let mut out = String::new();
        for (letter, _) in ACL_RIGHT_MEANINGS {
            if self.letters.contains(letter) {
                out.push(*letter);
            }
        }
        for letter in self.vendor_letters() {
            out.push(letter);
        }
        out
    }
    /// Human-readable meanings for the modelled letters;
    /// vendor letters are named as such, never guessed.
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (letter, meaning) in ACL_RIGHT_MEANINGS {
            if self.letters.contains(letter) {
                out.push(format!("{letter}: {meaning}"));
            }
        }
        for letter in self.vendor_letters() {
            out.push(format!("{letter}: vendor/legacy right (not modelled)"));
        }
        out
    }
}

impl std::fmt::Display for AclRights {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_wire())
    }
}

/// Who an ACL entry applies to. The raw identifier is
/// always preserved for the wire; the classification is
/// for display and effective-rights computation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AclIdKind {
    /// `anyone` — every user, authenticated or not.
    Anyone,
    /// `authenticated` — every signed-in user.
    Authenticated,
    /// `owner` — the mailbox owner.
    Owner,
    User(String),
    Group(String),
}

/// One ACL identifier, possibly negative (`-user` removes
/// rights instead of granting them, RFC 4314 section 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclIdentifier {
    /// Identifier exactly as the server sent it (without
    /// the leading `-` for negative rights).
    pub name: String,
    pub negative: bool,
    pub kind: AclIdKind,
}

impl AclIdentifier {
    pub fn parse(raw: &str) -> MailResult<AclIdentifier> {
        check_no_injection("ACL identifier", raw)?;
        if raw.is_empty() || raw.len() > MAX_ACL_IDENTIFIER_BYTES {
            return invalid(format!("ACL identifier {raw:?} is empty or too long"));
        }
        if raw.chars().any(|c| c == ' ' || c == '"' || c == '\\') {
            return invalid(format!("ACL identifier {raw:?} contains a separator"));
        }
        let (negative, name) = match raw.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, raw.to_string()),
        };
        let lower = name.to_ascii_lowercase();
        let kind = if lower == "anyone" {
            AclIdKind::Anyone
        } else if lower == "authenticated" {
            AclIdKind::Authenticated
        } else if lower == "owner" {
            AclIdKind::Owner
        } else if let Some(group) = name
            .strip_prefix("group:")
            .or_else(|| name.strip_prefix("group="))
            .or_else(|| name.strip_prefix("$group:"))
        {
            if group.is_empty() {
                return invalid(format!("ACL identifier {raw:?} names an empty group"));
            }
            AclIdKind::Group(group.to_string())
        } else if let Some(user) = name
            .strip_prefix("user:")
            .or_else(|| name.strip_prefix("user="))
        {
            if user.is_empty() {
                return invalid(format!("ACL identifier {raw:?} names an empty user"));
            }
            AclIdKind::User(user.to_string())
        } else {
            AclIdKind::User(name.clone())
        };
        Ok(AclIdentifier {
            name,
            negative,
            kind,
        })
    }

    /// Wire form, with the `-` back on negative rights.
    pub fn to_wire(&self) -> String {
        if self.negative {
            format!("-{}", self.name)
        } else {
            self.name.clone()
        }
    }
}

/// One `(identifier, rights)` pair from GETACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEntry {
    pub identifier: AclIdentifier,
    pub rights: AclRights,
}

/// The principal effective rights are computed for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclPrincipal {
    pub username: String,
    pub groups: Vec<String>,
    pub is_owner: bool,
    pub authenticated: bool,
}

/// Effective rights for a principal: the union of every
/// applicable positive entry minus every applicable
/// negative entry (RFC 4314 section 2). `anyone` always
/// applies; `authenticated` applies to signed-in users;
/// user/group matching is exact (servers own case rules,
/// so this never widens a grant by folding).
pub fn effective_rights(entries: &[AclEntry], principal: &AclPrincipal) -> AclRights {
    let applies = |id: &AclIdentifier| match &id.kind {
        AclIdKind::Anyone => true,
        AclIdKind::Authenticated => principal.authenticated,
        AclIdKind::Owner => principal.is_owner,
        AclIdKind::User(user) => user == &principal.username,
        AclIdKind::Group(group) => principal.groups.iter().any(|g| g == group),
    };
    let mut granted = AclRights::empty();
    let mut removed = AclRights::empty();
    for entry in entries {
        if applies(&entry.identifier) {
            if entry.identifier.negative {
                removed = removed.union(&entry.rights);
            } else {
                granted = granted.union(&entry.rights);
            }
        }
    }
    granted.difference(&removed)
}

/// How a SETACL changes an entry's rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclChange {
    /// `+rights`: add to the existing entry.
    Add,
    /// `-rights`: remove from the existing entry.
    Remove,
    /// Bare `rights`: replace the entry outright.
    Replace,
}

impl AclChange {
    fn wire_prefix(self) -> &'static str {
        match self {
            AclChange::Add => "+",
            AclChange::Remove => "-",
            AclChange::Replace => "",
        }
    }
    /// The rights an entry would hold after this change,
    /// for previewing a share edit before sending it.
    pub fn preview(self, current: &AclRights, change: &AclRights) -> AclRights {
        match self {
            AclChange::Add => current.union(change),
            AclChange::Remove => current.difference(change),
            AclChange::Replace => change.clone(),
        }
    }
}

/// LISTRIGHTS answer: rights that are always granted
/// together (`required`) plus groups of optional rights
/// the server can grant on top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListRights {
    pub mailbox: String,
    pub identifier: AclIdentifier,
    pub required: AclRights,
    pub optional: Vec<AclRights>,
}

fn parse_acl_entries(cur: &mut Cursor) -> MailResult<Vec<AclEntry>> {
    let mut entries = Vec::new();
    while !cur.at_end() {
        let raw_id = cur.string()?;
        let identifier = AclIdentifier::parse(&raw_id)
            .map_err(|e| MailError::Protocol(format!("bad ACL identifier in reply: {e}")))?;
        let rights_text = cur.string()?;
        let rights = AclRights::parse(&rights_text)
            .map_err(|e| MailError::Protocol(format!("bad ACL rights in reply: {e}")))?;
        entries.push(AclEntry { identifier, rights });
        if entries.len() > MAX_ACL_ENTRIES {
            return proto("too many ACL entries in reply");
        }
    }
    Ok(entries)
}

// ------------------------------------------------------------ METADATA

/// Validate an RFC 5464 entry name: `/private/...` or
/// `/shared/...` with non-empty segments of entry-name
/// characters. Wildcards (`*`, `%`) are refused — they
/// belong to LIST patterns, not annotation names, and a
/// `DEPTH` query names a prefix explicitly.
pub fn validate_metadata_entry(name: &str) -> MailResult<()> {
    check_no_injection("metadata entry name", name)?;
    if name.len() > MAX_METADATA_NAME_BYTES {
        return invalid(format!("metadata entry name {name:?} is too long"));
    }
    let rest = name
        .strip_prefix("/private/")
        .or_else(|| name.strip_prefix("/shared/"))
        .ok_or_else(|| {
            MailError::InvalidInput(format!(
                "metadata entry {name:?} must start with /private/ or /shared/"
            ))
        })?;
    if rest.is_empty() {
        return invalid(format!("metadata entry {name:?} names no annotation"));
    }
    for segment in rest.split('/') {
        if segment.is_empty()
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
        {
            return invalid(format!(
                "metadata entry {name:?} has an invalid segment {segment:?}"
            ));
        }
    }
    Ok(())
}

/// `DEPTH` option for GETMETADATA (RFC 5464 section 4.2):
/// how far below the named entry to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataDepth {
    Zero,
    One,
    Infinity,
}

impl MetadataDepth {
    fn wire(self) -> &'static str {
        match self {
            MetadataDepth::Zero => "0",
            MetadataDepth::One => "1",
            MetadataDepth::Infinity => "infinity",
        }
    }
}

/// Options for one GETMETADATA call. `max_size` asks the
/// server to omit values larger than that many octets
/// (reported back as `METADATA LONGENTRIES`, never
/// silently dropped); zero is refused locally.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GetMetadataOptions {
    pub max_size: Option<u32>,
    pub depth: Option<MetadataDepth>,
}

/// One annotation: entry name plus value bytes. `None`
/// means the server answered `NIL` — the entry does not
/// exist (or was deleted), which is distinct from an
/// empty value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataEntry {
    pub name: String,
    pub value: Option<Vec<u8>>,
}

impl MetadataEntry {
    /// The value as UTF-8 text, when it is text.
    pub fn text(&self) -> Option<&str> {
        self.value
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }
}

/// A GETMETADATA answer, including the response codes
/// that say the answer is partial.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataResult {
    pub mailbox: String,
    pub entries: Vec<MetadataEntry>,
    /// `[METADATA LONGENTRIES n]`: `n` entries were
    /// omitted for exceeding `MAXSIZE`.
    pub long_entries: Option<u64>,
    /// `[METADATA TOOMANY]`: too many entries matched;
    /// the list is truncated by the server.
    pub too_many: bool,
    /// `[METADATA NOPRIVATE]`: private annotations are
    /// not supported for this mailbox.
    pub no_private: bool,
}

impl MetadataResult {
    pub fn get(&self, name: &str) -> Option<&MetadataEntry> {
        self.entries.iter().find(|e| e.name == name)
    }
    /// True when the server said entries were omitted.
    pub fn is_partial(&self) -> bool {
        self.long_entries.map(|n| n > 0).unwrap_or(false) || self.too_many
    }
}

/// Scan untagged/tagged text for RFC 5464 response codes.
fn scan_metadata_codes(text: &str, result: &mut MetadataResult) {
    let upper = text.to_ascii_uppercase();
    if let Some(i) = upper.find("[METADATA LONGENTRIES ") {
        let rest = &upper[i + "[METADATA LONGENTRIES ".len()..];
        if let Some(n) = rest
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|d| d.parse::<u64>().ok())
        {
            result.long_entries = Some(n);
        }
    }
    if upper.contains("[METADATA TOOMANY]") {
        result.too_many = true;
    }
    if upper.contains("[METADATA NOPRIVATE]") {
        result.no_private = true;
    }
}

// ------------------------------------------------------------ client

impl<T: Transport> ImapClient<T> {
    pub fn supports_namespace(&self) -> bool {
        self.has_cap("NAMESPACE")
    }
    pub fn supports_acl(&self) -> bool {
        self.has_cap("ACL")
    }
    pub fn supports_metadata(&self) -> bool {
        self.has_cap("METADATA")
    }
    pub fn supports_metadata_server(&self) -> bool {
        self.has_cap("METADATA-SERVER")
    }

    /// Capability gate in the quota pattern: fetch
    /// capabilities once when unknown; refuse by name when
    /// known absent, sending nothing.
    fn require_shared_cap(&mut self, cap: &str) -> MailResult<()> {
        if self.capabilities().is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities().is_empty() && !self.has_cap(cap) {
            return Err(MailError::Unsupported(format!(
                "server does not advertise IMAP {cap}"
            )));
        }
        Ok(())
    }

    /// `NAMESPACE` (RFC 2342): personal / other-users /
    /// shared prefixes. A server that answers OK with no
    /// NAMESPACE line is a protocol error, not an empty
    /// namespace set.
    pub fn namespaces(&mut self) -> MailResult<Namespaces> {
        self.require_shared_cap("NAMESPACE")?;
        let lines = self.command("NAMESPACE", None)?;
        for line in &lines {
            if line.text.to_ascii_uppercase().starts_with("* NAMESPACE") {
                return parse_namespace_response(line);
            }
        }
        proto("server answered NAMESPACE without a namespace list")
    }

    /// `GETACL <mailbox>` (RFC 4314 section 3.3): every
    /// identifier/rights pair on the mailbox.
    pub fn get_acl(&mut self, mailbox: &str) -> MailResult<Vec<AclEntry>> {
        check_no_injection("mailbox name", mailbox)?;
        self.require_shared_cap("ACL")?;
        let lines = self.command(&format!("GETACL {}", imap_quote(mailbox)?), None)?;
        for mut cur in response_cursors(&lines, "ACL")? {
            let _answered_mailbox = cur.string()?;
            return parse_acl_entries(&mut cur);
        }
        proto("server answered GETACL without an ACL list")
    }

    /// `SETACL <mailbox> <identifier> [+|-]<rights>`
    /// (RFC 4314 section 3.1). Add/remove need non-empty
    /// rights; replace with empty rights clears the entry
    /// (DELETEACL is the explicit form). A refusal (no
    /// administer right) surfaces as [`MailError::Server`].
    pub fn set_acl(
        &mut self,
        mailbox: &str,
        identifier: &AclIdentifier,
        change: AclChange,
        rights: &AclRights,
    ) -> MailResult<()> {
        check_no_injection("mailbox name", mailbox)?;
        if rights.is_empty() && change != AclChange::Replace {
            return invalid("SETACL add/remove needs at least one right");
        }
        self.require_shared_cap("ACL")?;
        self.command(
            &format!(
                "SETACL {} {} {}{}",
                imap_quote(mailbox)?,
                imap_quote(&identifier.to_wire())?,
                change.wire_prefix(),
                rights.to_wire()
            ),
            None,
        )?;
        Ok(())
    }

    /// `DELETEACL <mailbox> <identifier>` (RFC 4314
    /// section 3.2): remove the entry entirely.
    pub fn delete_acl(&mut self, mailbox: &str, identifier: &AclIdentifier) -> MailResult<()> {
        check_no_injection("mailbox name", mailbox)?;
        self.require_shared_cap("ACL")?;
        self.command(
            &format!(
                "DELETEACL {} {}",
                imap_quote(mailbox)?,
                imap_quote(&identifier.to_wire())?
            ),
            None,
        )?;
        Ok(())
    }

    /// `LISTRIGHTS <mailbox> <identifier>` (RFC 4314
    /// section 3.4): rights the server can grant this
    /// identifier, required group first.
    pub fn list_rights(
        &mut self,
        mailbox: &str,
        identifier: &AclIdentifier,
    ) -> MailResult<ListRights> {
        check_no_injection("mailbox name", mailbox)?;
        self.require_shared_cap("ACL")?;
        let lines = self.command(
            &format!(
                "LISTRIGHTS {} {}",
                imap_quote(mailbox)?,
                imap_quote(&identifier.to_wire())?
            ),
            None,
        )?;
        for mut cur in response_cursors(&lines, "LISTRIGHTS")? {
            let answered_mailbox = cur.string()?;
            let raw_id = cur.string()?;
            let answered_id = AclIdentifier::parse(&raw_id).map_err(|e| {
                MailError::Protocol(format!("bad LISTRIGHTS identifier in reply: {e}"))
            })?;
            let required = AclRights::parse(&cur.string()?)
                .map_err(|e| MailError::Protocol(format!("bad LISTRIGHTS rights in reply: {e}")))?;
            let mut optional = Vec::new();
            while !cur.at_end() {
                optional.push(AclRights::parse(&cur.string()?).map_err(|e| {
                    MailError::Protocol(format!("bad LISTRIGHTS rights in reply: {e}"))
                })?);
                if optional.len() > MAX_LISTRIGHTS_GROUPS {
                    return proto("too many LISTRIGHTS optional groups");
                }
            }
            return Ok(ListRights {
                mailbox: answered_mailbox,
                identifier: answered_id,
                required,
                optional,
            });
        }
        proto("server answered LISTRIGHTS without a rights list")
    }

    /// `MYRIGHTS <mailbox>` (RFC 4314 section 3.5): the
    /// rights the signed-in user holds on the mailbox.
    pub fn my_rights(&mut self, mailbox: &str) -> MailResult<AclRights> {
        check_no_injection("mailbox name", mailbox)?;
        self.require_shared_cap("ACL")?;
        let lines = self.command(&format!("MYRIGHTS {}", imap_quote(mailbox)?), None)?;
        for mut cur in response_cursors(&lines, "MYRIGHTS")? {
            let _answered_mailbox = cur.string()?;
            return AclRights::parse(&cur.string()?)
                .map_err(|e| MailError::Protocol(format!("bad MYRIGHTS rights in reply: {e}")));
        }
        proto("server answered MYRIGHTS without a rights list")
    }

    /// `GETMETADATA [(MAXSIZE n DEPTH d)] <mailbox>
    /// <entry>|(<entries>)` (RFC 5464 section 4.2). The
    /// empty mailbox name reads server annotations and
    /// requires `METADATA-SERVER`. Partial answers carry
    /// their response codes in the result.
    pub fn get_metadata(
        &mut self,
        mailbox: &str,
        entries: &[&str],
        options: GetMetadataOptions,
    ) -> MailResult<MetadataResult> {
        check_no_injection("mailbox name", mailbox)?;
        if entries.is_empty() || entries.len() > MAX_METADATA_ENTRIES {
            return invalid("GETMETADATA needs at least one entry name");
        }
        for entry in entries {
            validate_metadata_entry(entry)?;
        }
        if options.max_size == Some(0) {
            return invalid("GETMETADATA MAXSIZE must be at least 1");
        }
        self.require_shared_cap(if mailbox.is_empty() {
            "METADATA-SERVER"
        } else {
            "METADATA"
        })?;
        let mut opts = Vec::new();
        if let Some(max) = options.max_size {
            opts.push(format!("MAXSIZE {max}"));
        }
        if let Some(depth) = options.depth {
            opts.push(format!("DEPTH {}", depth.wire()));
        }
        let opts = if opts.is_empty() {
            String::new()
        } else {
            format!("({}) ", opts.join(" "))
        };
        let names: Vec<String> = entries
            .iter()
            .map(|e| imap_quote(e))
            .collect::<MailResult<Vec<_>>>()?;
        let names = if names.len() == 1 {
            names.into_iter().next().unwrap()
        } else {
            format!("({})", names.join(" "))
        };
        let (lines, tagged) = self.command_with_tagged(
            &format!("GETMETADATA {opts}{} {names}", imap_quote(mailbox)?),
            None,
        )?;
        let mut result = MetadataResult {
            mailbox: mailbox.to_string(),
            ..Default::default()
        };
        scan_metadata_codes(&tagged, &mut result);
        for line in &lines {
            scan_metadata_codes(&line.text, &mut result);
        }
        for mut cur in response_cursors(&lines, "METADATA")? {
            result.mailbox = cur.string()?;
            cur.expect_open()?;
            while !matches!(cur.peek(), Some(Tok::Close)) {
                let name = cur.string()?;
                let value = cur.nstring()?;
                if let Some(bytes) = &value {
                    if bytes.len() > MAX_METADATA_VALUE_BYTES {
                        return proto("metadata value exceeds the size cap");
                    }
                }
                result.entries.push(MetadataEntry { name, value });
                if result.entries.len() > MAX_METADATA_ENTRIES {
                    return proto("too many metadata entries in reply");
                }
            }
            cur.expect_close()?;
        }
        Ok(result)
    }

    /// `SETMETADATA <mailbox> (<entry> <value> ...)`
    /// (RFC 5464 section 4.3). A `None` value deletes the
    /// entry (`NIL` on the wire). Values must be
    /// quoted-string-safe text: control characters are
    /// refused locally rather than sent as a literal this
    /// command path cannot frame. The empty mailbox name
    /// writes server annotations (`METADATA-SERVER`).
    pub fn set_metadata(
        &mut self,
        mailbox: &str,
        entries: &[(&str, Option<&str>)],
    ) -> MailResult<()> {
        check_no_injection("mailbox name", mailbox)?;
        if entries.is_empty() || entries.len() > MAX_METADATA_ENTRIES {
            return invalid("SETMETADATA needs at least one entry");
        }
        let mut parts = Vec::new();
        for (name, value) in entries {
            validate_metadata_entry(name)?;
            let wire_value = match value {
                None => "NIL".to_string(),
                Some(text) => {
                    if text.len() > MAX_METADATA_VALUE_BYTES {
                        return invalid(format!("metadata value for {name} exceeds the size cap"));
                    }
                    imap_quote(text)?
                }
            };
            parts.push(format!("{} {wire_value}", imap_quote(name)?));
        }
        self.require_shared_cap(if mailbox.is_empty() {
            "METADATA-SERVER"
        } else {
            "METADATA"
        })?;
        self.command(
            &format!("SETMETADATA {} ({})", imap_quote(mailbox)?, parts.join(" ")),
            None,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::{self, Cursor, Read, Write};
    use std::rc::Rc;

    struct MockTransport {
        incoming: Cursor<Vec<u8>>,
        written: Rc<RefCell<Vec<u8>>>,
    }
    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buf)
        }
    }
    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Transport for MockTransport {
        fn is_encrypted(&self) -> bool {
            true
        }
        fn start_tls(&mut self, _host: &str) -> MailResult<()> {
            Ok(())
        }
    }

    fn client(script: &str) -> (ImapClient<MockTransport>, Rc<RefCell<Vec<u8>>>) {
        let written = Rc::new(RefCell::new(Vec::new()));
        let transport = MockTransport {
            incoming: Cursor::new(script.as_bytes().to_vec()),
            written: written.clone(),
        };
        (ImapClient::new(transport).unwrap(), written)
    }
    fn sent(written: &Rc<RefCell<Vec<u8>>>) -> String {
        String::from_utf8(written.borrow().clone()).unwrap()
    }

    const GREETING: &str =
        "* OK [CAPABILITY IMAP4rev1 NAMESPACE ACL METADATA METADATA-SERVER] ready\r\n";

    #[test]
    fn namespace_parse_classify_and_extensions() {
        let script = format!(
            "{GREETING}\
             * NAMESPACE ((\"INBOX.\" \".\")) ((\"Other Users/\" \"/\")) \
             ((\"Shared/\" \"/\" (\"X-TEAM\" (\"alpha\" \"beta\"))) (\"Public/\" NIL \"X-FLAT\" (\"yes\")))\r\n\
             a001 OK done\r\n"
        );
        let (mut c, written) = client(&script);
        assert!(c.supports_namespace() && c.supports_acl() && c.supports_metadata());
        let ns = c.namespaces().unwrap();
        assert_eq!(sent(&written), "a001 NAMESPACE\r\n");
        assert_eq!(ns.personal[0].prefix, "INBOX.");
        assert_eq!(ns.personal[0].delimiter.as_deref(), Some("."));
        assert_eq!(ns.other_users[0].prefix, "Other Users/");
        assert_eq!(ns.shared.len(), 2);
        assert_eq!(
            ns.shared[0].extensions,
            vec![(
                "X-TEAM".to_string(),
                vec!["alpha".to_string(), "beta".to_string()]
            )]
        );
        assert_eq!(ns.shared[1].delimiter, None);
        // RFC 2342 unparenthesised extension form also parses.
        assert_eq!(
            ns.shared[1].extensions,
            vec![("X-FLAT".to_string(), vec!["yes".to_string()])]
        );
        assert_eq!(ns.classify("INBOX.Receipts"), Some(NamespaceKind::Personal));
        assert_eq!(ns.classify("INBOX"), Some(NamespaceKind::Personal));
        assert_eq!(
            ns.classify("Other Users/bob/INBOX"),
            Some(NamespaceKind::OtherUsers)
        );
        assert_eq!(ns.classify("Shared/team"), Some(NamespaceKind::Shared));
        assert_eq!(ns.classify("Archive"), None);

        // NIL groups are empty, never invented.
        let script = format!("{GREETING}* NAMESPACE ((\"\" \"/\")) NIL NIL\r\na001 OK\r\n");
        let (mut c, _) = client(&script);
        let ns = c.namespaces().unwrap();
        assert!(ns.other_users.is_empty() && ns.shared.is_empty());
        assert_eq!(ns.classify("Anything"), Some(NamespaceKind::Personal));
    }

    #[test]
    fn acl_rights_identifiers_and_effective_rights() {
        let rights = AclRights::parse("tealrZc").unwrap();
        // Canonical order, vendor/legacy letters preserved.
        assert_eq!(rights.to_wire(), "lrteaZc");
        assert_eq!(rights.vendor_letters(), vec!['Z', 'c']);
        assert!(rights.contains('a'));
        assert!(AclRights::parse("lr1").is_err());
        assert!(rights.describe().iter().any(|d| d.contains("administer")));
        assert!(rights.describe().iter().any(|d| d.contains("vendor")));

        assert_eq!(
            AclIdentifier::parse("anyone").unwrap().kind,
            AclIdKind::Anyone
        );
        assert_eq!(
            AclIdentifier::parse("authenticated").unwrap().kind,
            AclIdKind::Authenticated
        );
        assert_eq!(
            AclIdentifier::parse("owner").unwrap().kind,
            AclIdKind::Owner
        );
        assert_eq!(
            AclIdentifier::parse("group:team").unwrap().kind,
            AclIdKind::Group("team".into())
        );
        let negative = AclIdentifier::parse("-bob").unwrap();
        assert!(negative.negative);
        assert_eq!(negative.to_wire(), "-bob");
        assert!(AclIdentifier::parse("bad id").is_err());
        assert!(AclIdentifier::parse("").is_err());

        let entries = vec![
            AclEntry {
                identifier: AclIdentifier::parse("anyone").unwrap(),
                rights: AclRights::parse("l").unwrap(),
            },
            AclEntry {
                identifier: AclIdentifier::parse("group:team").unwrap(),
                rights: AclRights::parse("lrs").unwrap(),
            },
            AclEntry {
                identifier: AclIdentifier::parse("-alice").unwrap(),
                rights: AclRights::parse("s").unwrap(),
            },
            AclEntry {
                identifier: AclIdentifier::parse("owner").unwrap(),
                rights: AclRights::parse("lrswipkxtea").unwrap(),
            },
        ];
        let alice = AclPrincipal {
            username: "alice".into(),
            groups: vec!["team".into()],
            is_owner: false,
            authenticated: true,
        };
        assert_eq!(effective_rights(&entries, &alice).to_wire(), "lr");
        let owner = AclPrincipal {
            username: "alice".into(),
            groups: vec![],
            is_owner: true,
            authenticated: true,
        };
        assert_eq!(effective_rights(&entries, &owner).to_wire(), "lrwipkxtea");

        // Preview math for share edits.
        let current = AclRights::parse("lr").unwrap();
        assert_eq!(
            AclChange::Add
                .preview(&current, &AclRights::parse("s").unwrap())
                .to_wire(),
            "lrs"
        );
        assert_eq!(
            AclChange::Remove
                .preview(&current, &AclRights::parse("r").unwrap())
                .to_wire(),
            "l"
        );
        assert_eq!(
            AclChange::Replace
                .preview(&current, &AclRights::parse("l").unwrap())
                .to_wire(),
            "l"
        );
    }

    #[test]
    fn acl_commands_wire_and_parse() {
        let script = format!(
            "{GREETING}\
             * ACL \"Shared/team\" anyone l group:team lrs -bob s alice lrswipkxtea\r\n\
             a001 OK\r\n\
             a002 OK\r\n\
             a003 OK\r\n\
             * LISTRIGHTS \"Shared/team\" alice l r s w i p k x t e a\r\n\
             a004 OK\r\n\
             * MYRIGHTS \"Shared/team\" lrs\r\n\
             a005 OK\r\n"
        );
        let (mut c, written) = client(&script);
        let entries = c.get_acl("Shared/team").unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries[2].identifier.negative);
        let alice = AclIdentifier::parse("alice").unwrap();
        c.set_acl(
            "Shared/team",
            &alice,
            AclChange::Add,
            &AclRights::parse("s").unwrap(),
        )
        .unwrap();
        c.delete_acl("Shared/team", &AclIdentifier::parse("bob").unwrap())
            .unwrap();
        let listed = c.list_rights("Shared/team", &alice).unwrap();
        assert_eq!(listed.required.to_wire(), "l");
        assert_eq!(listed.optional.len(), 10);
        assert_eq!(c.my_rights("Shared/team").unwrap().to_wire(), "lrs");
        assert_eq!(
            sent(&written),
            "a001 GETACL \"Shared/team\"\r\n\
             a002 SETACL \"Shared/team\" \"alice\" +s\r\n\
             a003 DELETEACL \"Shared/team\" \"bob\"\r\n\
             a004 LISTRIGHTS \"Shared/team\" \"alice\"\r\n\
             a005 MYRIGHTS \"Shared/team\"\r\n"
        );

        // Add with no rights is refused before anything is sent.
        let (mut c, written) = client(GREETING);
        assert!(c
            .set_acl("INBOX", &alice, AclChange::Add, &AclRights::empty())
            .is_err());
        assert_eq!(sent(&written), "");
    }

    #[test]
    fn metadata_get_set_and_partial_codes() {
        let script = format!(
            "{GREETING}\
             * OK [METADATA LONGENTRIES 2] some entries omitted\r\n\
             * METADATA INBOX (/private/comment {{5}}\r\nhello /shared/vendor/example/color \"blue\" /private/absent NIL)\r\n\
             a001 OK\r\n\
             a002 OK\r\n"
        );
        let (mut c, written) = client(&script);
        let result = c
            .get_metadata(
                "INBOX",
                &["/private/comment", "/shared/vendor/example/color"],
                GetMetadataOptions {
                    max_size: Some(1024),
                    depth: Some(MetadataDepth::One),
                },
            )
            .unwrap();
        assert_eq!(result.long_entries, Some(2));
        assert!(result.is_partial());
        assert_eq!(
            result.get("/private/comment").unwrap().text(),
            Some("hello")
        );
        assert_eq!(
            result.get("/shared/vendor/example/color").unwrap().text(),
            Some("blue")
        );
        assert_eq!(result.get("/private/absent").unwrap().value, None);
        c.set_metadata(
            "INBOX",
            &[
                ("/private/comment", Some("team inbox")),
                ("/private/old", None),
            ],
        )
        .unwrap();
        assert_eq!(
            sent(&written),
            "a001 GETMETADATA (MAXSIZE 1024 DEPTH 1) \"INBOX\" \
             (\"/private/comment\" \"/shared/vendor/example/color\")\r\n\
             a002 SETMETADATA \"INBOX\" (\"/private/comment\" \"team inbox\" \
             \"/private/old\" NIL)\r\n"
        );

        // Entry-name validation refuses before sending.
        for bad in [
            "comment",
            "/private/",
            "/private//x",
            "/private/a b",
            "/private/*",
            "/vendor/x",
        ] {
            assert!(validate_metadata_entry(bad).is_err(), "{bad}");
        }
        assert!(validate_metadata_entry("/shared/vendor/example.com/color-1").is_ok());
        let (mut c, written) = client(GREETING);
        assert!(c
            .get_metadata("INBOX", &["/bogus/x"], GetMetadataOptions::default())
            .is_err());
        assert_eq!(sent(&written), "");
    }

    #[test]
    fn capability_gates_refuse_by_name_and_send_nothing() {
        let greeting = "* OK [CAPABILITY IMAP4rev1] ready\r\n";
        let (mut c, written) = client(greeting);
        for err in [
            c.namespaces().unwrap_err(),
            c.get_acl("INBOX").unwrap_err(),
            c.my_rights("INBOX").unwrap_err(),
            c.get_metadata(
                "INBOX",
                &["/private/comment"],
                GetMetadataOptions::default(),
            )
            .unwrap_err(),
            c.get_metadata("", &["/shared/comment"], GetMetadataOptions::default())
                .unwrap_err(),
        ] {
            assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        }
        assert_eq!(sent(&written), "");

        // METADATA without METADATA-SERVER: mailbox entries
        // work, server entries are refused by name.
        let script = "* OK [CAPABILITY IMAP4rev1 METADATA] ready\r\n\
                      * METADATA INBOX (/private/comment \"x\")\r\n\
                      a001 OK\r\n";
        let (mut c, written) = client(script);
        assert!(c
            .get_metadata(
                "INBOX",
                &["/private/comment"],
                GetMetadataOptions::default()
            )
            .is_ok());
        let err = c
            .set_metadata("", &[("/shared/comment", Some("x"))])
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        assert!(!sent(&written).contains("SETMETADATA"));
    }

    #[test]
    fn hostile_replies_refused_and_prefix_sweep_never_panics() {
        // Multi-character delimiter, bad rights, and a
        // truncated namespace list are named protocol errors.
        let line = |text: &str| ImapLine {
            text: text.to_string(),
            literals: Vec::new(),
        };
        assert!(
            parse_namespace_response(&line("* NAMESPACE ((\"INBOX\" \"//\")) NIL NIL")).is_err()
        );
        assert!(parse_namespace_response(&line("* NAMESPACE ((\"INBOX\" \".\")) NIL")).is_err());
        assert!(
            parse_namespace_response(&line("* NAMESPACE ((\"INBOX\" \".\")) NIL NIL extra"))
                .is_err()
        );

        let full = "* NAMESPACE ((\"INBOX.\" \".\" (\"X-A\" (\"1\")))) ((\"Other/\" \"/\")) NIL";
        for end in 0..=full.len() {
            if full.is_char_boundary(end) {
                let _ = parse_namespace_response(&line(&full[..end]));
            }
        }
        // Mutation sweep: single-byte replacements never panic.
        let mut bytes = full.as_bytes().to_vec();
        for i in 0..bytes.len() {
            let original = bytes[i];
            for replacement in [b'(', b')', b'"', b' ', 0x01] {
                bytes[i] = replacement;
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    let _ = parse_namespace_response(&line(text));
                }
            }
            bytes[i] = original;
        }
    }
}
