//! Mail Leap-4 (continued): Sieve filtering (RFC 5228) and
//! ManageSieve framing (RFC 5804).
//!
//! Sieve was a named gap ("PGP/Sieve" in `GAPS.md`): local rules
//! existed, but there was no server-side filter language at all.
//! This module is the honest, offline-testable core:
//!
//! - a bounded lexer/parser for the RFC 5228 core plus the
//!   `fileinto`, `reject`/`ereject` (kept distinct), `imap4flags`,
//!   `copy`, `vacation` (RFC 5230 `:from`/`:handle`/`:addresses`/
//!   `:mime` retained in the AST, never dropped), and `body`
//!   (RFC 5173 `:raw`/`:text` transform retained; `:content`
//!   refused by name) extensions (`require`/`if`/`elsif`/`else`/`stop`,
//!   `keep`/`discard`/`fileinto`/`redirect`/`reject`/flag actions,
//!   `header`/`address`/`envelope`/`exists`/`size`/`body` tests
//!   with `:contains`/`:is`/`:matches`, `allof`/`anyof`/`not`);
//! - the `encoded-character` extension (RFC 5228 2.4.2.4):
//!   `${hex:...}` / `${unicode:...}` sequences decode only when
//!   required, malformed sequences stay verbatim, well-formed
//!   out-of-range unicode is an error;
//! - the `date` extension (RFC 5260): `date`/`currentdate`
//!   tests with all 13 date parts, `:zone` offsets and
//!   `:originalzone`; the local preview evaluates the stored
//!   `Date` instant and caller-supplied clock/zone facts from
//!   [`SieveContext`], never guessing them (missing facts are
//!   a named diagnostic plus false). The sibling `index`
//!   extension (`:index`/`:last`) plus the relational /
//!   variables / subaddress / duplicate / editheader /
//!   ihave / mailbox / special-use / mime / foreverypart /
//!   spamtest / virustest / include family are implemented
//!   in [`crate::sieve_ext`] and wired through the parser,
//!   validator, and preview evaluator below (caller-supplied
//!   facts only; server storage/execution stays host-side);
//! - a validator that reports missing `require`s, unknown
//!   capabilities, and unsupported constructs; `:regex` is
//!   implemented locally since Leap-5 ([`crate::regex`]:
//!   POSIX-ERE subset, bounded backtracking, compile-checked
//!   at validation time, never approximated as a substring);
//! - a local evaluator against a [`Message`] with RFC implicit-
//!   keep semantics, so a script can be previewed before upload;
//! - generation of a Sieve script from local [`Rule`]s, with an
//!   explicit list of everything that could not be mapped
//!   (server Sieve has no unread/flagged/date tests in the core);
//! - ManageSieve wire framing: capability parsing, command
//!   builders (literal `PUTSCRIPT`/`CHECKSCRIPT`, SASL PLAIN),
//!   and response / `LISTSCRIPTS` parsing.
//!
//! Leap-6: a ManageSieve transport session over any
//! `Read + Write` stream ([`ManageSieveSession`]: greeting /
//! capability, STARTTLS hand-off, SASL PLAIN refused on a
//! plaintext channel, script CRUD with bounded literal
//! reading, hostile-server bounds), incoming RFC 3834
//! `Auto-Submitted` modelling feeding vacation suppression,
//! and vacation replies queueable as real Outbox drafts with
//! a persistent per-sender suppression ledger.
//!
//! Leap-7: the automatic vacation trigger
//! ([`VacationConfig`] + [`run_vacation_trigger`]): stored
//! config with an active window and `:addresses` filter,
//! bounded idempotent passes over newly arrived mail that
//! queue Outbox drafts and record the suppression ledger.
//!
//! Honest limits: nothing has run against a real ManageSieve
//! server (port 4190 interop, TLS upgrade on a real socket,
//! and server-side execution are owed); vacation replies go
//! through the normal Outbox/SMTP path once queued, and the
//! host must call the trigger on arrival (no background
//! daemon lives in this crate). Envelope addresses come
//! from the caller, never guessed from headers.

use crate::sieve_ext::{
    duplicate_key, extract_text, flatten_parts, glob_captures, ihave as ihave_check, ihave_missing,
    is_special_use_attribute, mailbox_exists as mailbox_exists_check, plan_fileinto, score_matches,
    subaddress_parts, validate_include_name, EditHeaderOp, FileIntoPlan, IndexSpec, MimePart,
    RelOp, SetModifier, VariableStore,
};
use crate::{base64_encode, ComposeDraft, Condition, MatchMode, Message, Rule, RuleAction};

pub const MAX_SIEVE_SCRIPT_BYTES: usize = 256 * 1024;
pub const MAX_SIEVE_TOKENS: usize = 20_000;
pub const MAX_SIEVE_NESTING: usize = 16;
pub const MAX_SIEVE_STRING: usize = 8192;
pub const MAX_SIEVE_COMMANDS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for SieveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sieve line {}: {}", self.line, self.message)
    }
}
impl std::error::Error for SieveError {}

fn err(line: usize, message: impl Into<String>) -> SieveError {
    SieveError {
        line,
        message: message.into(),
    }
}

// ---------------- AST ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchType {
    Contains,
    Is,
    Matches,
    /// POSIX-ERE-style pattern (Leap-5, [`crate::regex`]);
    /// unanchored search, never approximated as a substring.
    Regex,
    /// RFC 5231 `:count "op"` (relational).
    Count(RelOp),
    /// RFC 5231 `:value "op"` (relational).
    Value(RelOp),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Comparator {
    AsciiCasemap,
    Octet,
    /// RFC 4790 `i;ascii-numeric` (relational).
    AsciiNumeric,
    Unknown(String),
}

impl Default for Comparator {
    fn default() -> Self {
        Comparator::AsciiCasemap
    }
}

/// RFC 5173 body transform. Default is `:text` (extracted
/// text); `:raw` searches the undecoded body octets, which
/// this client's extracted-text preview cannot reproduce
/// exactly, so evaluation says so in its diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BodyTransform {
    #[default]
    Text,
    Raw,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressPart {
    All,
    LocalPart,
    Domain,
    /// RFC 5233 `:user` (local-part before the separator).
    User,
    /// RFC 5233 `:detail` (local-part after the separator).
    Detail,
}

/// RFC 5260 section 4.2 date-part values. Every part renders
/// as a fixed-format string the match type/comparator then
/// compare (`julian` is the Modified Julian Day: days since
/// 00:00 UTC on 1858-11-17; `weekday` is 0=Sunday..6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatePart {
    Year,
    Month,
    Day,
    Date,
    Julian,
    Hour,
    Minute,
    Second,
    Time,
    Iso8601,
    Std11,
    Zone,
    Weekday,
}

impl DatePart {
    pub fn parse(name: &str) -> Option<DatePart> {
        Some(match name.to_ascii_lowercase().as_str() {
            "year" => DatePart::Year,
            "month" => DatePart::Month,
            "day" => DatePart::Day,
            "date" => DatePart::Date,
            "julian" => DatePart::Julian,
            "hour" => DatePart::Hour,
            "minute" => DatePart::Minute,
            "second" => DatePart::Second,
            "time" => DatePart::Time,
            "iso8601" => DatePart::Iso8601,
            "std11" => DatePart::Std11,
            "zone" => DatePart::Zone,
            "weekday" => DatePart::Weekday,
            _ => return None,
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            DatePart::Year => "year",
            DatePart::Month => "month",
            DatePart::Day => "day",
            DatePart::Date => "date",
            DatePart::Julian => "julian",
            DatePart::Hour => "hour",
            DatePart::Minute => "minute",
            DatePart::Second => "second",
            DatePart::Time => "time",
            DatePart::Iso8601 => "iso8601",
            DatePart::Std11 => "std11",
            DatePart::Zone => "zone",
            DatePart::Weekday => "weekday",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SieveTest {
    True,
    False,
    AllOf(Vec<SieveTest>),
    AnyOf(Vec<SieveTest>),
    Not(Box<SieveTest>),
    Header {
        names: Vec<String>,
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
        index: Option<IndexSpec>,
    },
    Address {
        names: Vec<String>,
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
        part: AddressPart,
        index: Option<IndexSpec>,
    },
    Envelope {
        names: Vec<String>,
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
        part: AddressPart,
        index: Option<IndexSpec>,
    },
    Exists(Vec<String>),
    Size {
        over: bool,
        bytes: u64,
    },
    Body {
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
        transform: BodyTransform,
    },
    /// RFC 5260 `date` (header named) / `currentdate`
    /// (`header: None`) test. `zone_offset_minutes` is the
    /// `:zone` argument already decoded from `+hhmm`/`-hhmm`;
    /// `original_zone` is `:originalzone` (date test only;
    /// specifying both is a parse error, RFC 5260 4.1).
    Date {
        header: Option<String>,
        part: DatePart,
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
        zone_offset_minutes: Option<i32>,
        original_zone: bool,
        index: Option<IndexSpec>,
    },
    /// RFC 5229 `string` test over literal/variable values.
    String {
        values: Vec<String>,
        keys: Vec<String>,
        match_type: MatchType,
        comparator: Comparator,
    },
    /// RFC 7352 `duplicate`.
    Duplicate {
        handle: Option<String>,
        header: Option<String>,
        uniqueid: Option<String>,
        seconds: Option<u64>,
        last: bool,
    },
    /// RFC 5235 `spamtest` (`percent` = `:percent` given).
    SpamTest {
        percent: bool,
        op: Option<RelOp>,
        keys: Vec<String>,
    },
    /// RFC 5235 `virustest`.
    VirusTest {
        op: Option<RelOp>,
        keys: Vec<String>,
    },
    /// RFC 5463 `ihave`.
    Ihave(Vec<String>),
    /// RFC 5490 `mailboxexists`.
    MailboxExists(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SieveAction {
    Keep {
        flags: Vec<String>,
    },
    Discard,
    FileInto {
        folder: String,
        flags: Vec<String>,
        copy: bool,
        /// RFC 5490 `:create`.
        create: bool,
        /// RFC 8579 `:specialuse "\\Sent"` etc.
        special_use: Option<String>,
    },
    /// RFC 5293 `addheader`.
    AddHeader {
        name: String,
        value: String,
        last: bool,
    },
    /// RFC 5293 `deleteheader`.
    DeleteHeader {
        name: String,
        index: Option<IndexSpec>,
        keys: Vec<String>,
        contains: bool,
    },
    /// Variables form of flag actions: `setflag "var" "flags"`.
    FlagVariable {
        variable: String,
        flags: Vec<String>,
        kind: String,
    },
    Redirect {
        address: String,
        copy: bool,
    },
    Reject {
        reason: String,
        /// `ereject` (RFC 5429) vs `reject`: kept distinct;
        /// each needs its own `require` capability.
        enhanced: bool,
    },
    SetFlag(Vec<String>),
    AddFlag(Vec<String>),
    RemoveFlag(Vec<String>),
    /// Modelled/reported only; sending is a server/host concern.
    Vacation {
        days: Option<u32>,
        subject: Option<String>,
        message: String,
        /// RFC 5230 tags, retained (previously parsed and
        /// silently dropped): reply `From`, suppression
        /// `:handle`, own `:addresses`, and `:mime` (the
        /// message is a MIME entity, not plain text).
        from: Option<String>,
        handle: Option<String>,
        addresses: Vec<String>,
        mime: bool,
    },
}

impl SieveAction {
    /// RFC 5228 section 2.10.2: these cancel the implicit keep
    /// (unless `:copy`, which keeps the original delivery too).
    pub fn cancels_implicit_keep(&self) -> bool {
        match self {
            SieveAction::Discard | SieveAction::Reject { .. } => true,
            SieveAction::FileInto { copy, .. } | SieveAction::Redirect { copy, .. } => !copy,
            _ => false,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            SieveAction::Keep { flags } => {
                if flags.is_empty() {
                    "keep".into()
                } else {
                    format!("keep with flags {}", flags.join(" "))
                }
            }
            SieveAction::Discard => "discard".into(),
            SieveAction::FileInto {
                folder,
                copy,
                create,
                special_use,
                ..
            } => {
                let mut out = format!("file into {folder:?}");
                if let Some(attr) = special_use {
                    out.push_str(&format!(" (special-use {attr})"));
                }
                if *create {
                    out.push_str(" (create if missing)");
                }
                if *copy {
                    out.push_str(" (copy)");
                }
                out
            }
            SieveAction::AddHeader { name, value, .. } => {
                format!("add header {name}: {value}")
            }
            SieveAction::DeleteHeader { name, .. } => format!("delete header {name}"),
            SieveAction::FlagVariable {
                variable,
                flags,
                kind,
            } => format!("{kind} variable {variable:?} = {}", flags.join(" ")),
            SieveAction::Redirect { address, copy } => {
                format!(
                    "redirect to {address}{}",
                    if *copy { " (copy)" } else { "" }
                )
            }
            SieveAction::Reject { reason, enhanced } => {
                format!("{}: {reason}", if *enhanced { "ereject" } else { "reject" })
            }
            SieveAction::SetFlag(f) => format!("set flags {}", f.join(" ")),
            SieveAction::AddFlag(f) => format!("add flags {}", f.join(" ")),
            SieveAction::RemoveFlag(f) => format!("remove flags {}", f.join(" ")),
            SieveAction::Vacation {
                days,
                from,
                handle,
                addresses,
                mime,
                ..
            } => {
                let mut out = format!("vacation reply (every {} days)", days.unwrap_or(7));
                if let Some(from) = from {
                    out.push_str(&format!(" from {from}"));
                }
                if let Some(handle) = handle {
                    out.push_str(&format!(" handle {handle:?}"));
                }
                if !addresses.is_empty() {
                    out.push_str(&format!(" for {}", addresses.join(", ")));
                }
                if *mime {
                    out.push_str(" (mime)");
                }
                out
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SieveCommand {
    Require(Vec<String>),
    If {
        branches: Vec<(SieveTest, Vec<SieveCommand>)>,
        else_block: Option<Vec<SieveCommand>>,
    },
    Action(SieveAction),
    Stop,
    /// RFC 5229 `set`.
    SetVariable {
        name: String,
        value: String,
        modifiers: Vec<SetModifier>,
    },
    /// RFC 6609 `include`.
    Include {
        name: String,
        global: bool,
        optional: bool,
        once: bool,
    },
    /// RFC 5703 `foreverypart { ... }`.
    Foreverypart(Vec<SieveCommand>),
    /// RFC 5703 `break` (exits foreverypart).
    Break,
    /// RFC 6609 `return` (exits included script).
    Return,
    /// RFC 5703 `extracttext`.
    ExtractText {
        variable: String,
        first: Option<usize>,
        modifiers: Vec<SetModifier>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SieveScript {
    pub requires: Vec<String>,
    pub commands: Vec<SieveCommand>,
}

// ---------------- lexer ----------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Number(u64),
    Tag(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
}

#[derive(Clone, Debug)]
struct Lexed {
    tok: Tok,
    line: usize,
}

fn lex(input: &str) -> Result<Vec<Lexed>, SieveError> {
    if input.len() > MAX_SIEVE_SCRIPT_BYTES {
        return Err(err(1, "script exceeds 256 KiB bound"));
    }
    // A single leading UTF-8 BOM (common editor output) is
    // skipped; a BOM anywhere else is an unexpected character.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out: Vec<Lexed> = Vec::new();
    let push = |out: &mut Vec<Lexed>, tok: Tok, line: usize| -> Result<(), SieveError> {
        if out.len() >= MAX_SIEVE_TOKENS {
            return Err(err(line, "script exceeds token bound"));
        }
        out.push(Lexed { tok, line });
        Ok(())
    };
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            ' ' | '\t' | '\r' => i += 1,
            '#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            '/' if bytes.get(i + 1) == Some(&b'*') => {
                let start = line;
                i += 2;
                let mut closed = false;
                while i < bytes.len() {
                    // Byte checks, not input[i..]: i walks bytewise
                    // through multibyte comment text, so slicing
                    // there would panic on a non-boundary offset.
                    if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        i += 2;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(err(start, "unterminated /* comment"));
                }
            }
            '{' => {
                push(&mut out, Tok::LBrace, line)?;
                i += 1;
            }
            '}' => {
                push(&mut out, Tok::RBrace, line)?;
                i += 1;
            }
            '(' => {
                push(&mut out, Tok::LParen, line)?;
                i += 1;
            }
            ')' => {
                push(&mut out, Tok::RParen, line)?;
                i += 1;
            }
            '[' => {
                push(&mut out, Tok::LBracket, line)?;
                i += 1;
            }
            ']' => {
                push(&mut out, Tok::RBracket, line)?;
                i += 1;
            }
            ',' => {
                push(&mut out, Tok::Comma, line)?;
                i += 1;
            }
            ';' => {
                push(&mut out, Tok::Semicolon, line)?;
                i += 1;
            }
            '"' => {
                let start = line;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        b'\\' if i + 1 < bytes.len() => {
                            // RFC 5228 2.4.2: only \" and \\ are
                            // escapes; an undefined escape is
                            // interpreted as if there were no
                            // backslash ("\a" is "a"), so flag
                            // names must be written "\\Seen".
                            let rest = &input[i + 1..];
                            let n = rest.chars().next().unwrap_or('\\');
                            if n == '\n' {
                                line += 1;
                            }
                            if n == '\0' {
                                return Err(err(start, "unencoded NUL in string"));
                            }
                            s.push(n);
                            i += 1 + n.len_utf8();
                        }
                        b'\0' => return Err(err(start, "unencoded NUL in string")),
                        // Quoted strings may span multiple lines.
                        b'\n' => {
                            line += 1;
                            s.push('\n');
                            i += 1;
                        }
                        _ => {
                            let ch_len = utf8_len(bytes[i]);
                            let end = (i + ch_len).min(bytes.len());
                            s.push_str(&input[i..end]);
                            i = end;
                        }
                    }
                    if s.len() > MAX_SIEVE_STRING {
                        return Err(err(start, "string exceeds bound"));
                    }
                }
                if !closed {
                    return Err(err(start, "unterminated quoted string"));
                }
                push(&mut out, Tok::Str(s), start)?;
            }
            ':' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
                {
                    i += 1;
                }
                if i == start + 1 {
                    return Err(err(line, "bare ':' is not a tag"));
                }
                push(
                    &mut out,
                    Tok::Tag(input[start + 1..i].to_ascii_lowercase()),
                    line,
                )?;
            }
            _ if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let mut value: u64 = input[start..i]
                    .parse()
                    .map_err(|_| err(line, "number out of range"))?;
                if i < bytes.len() && matches!(bytes[i], b'K' | b'M' | b'G' | b'k' | b'm' | b'g') {
                    let mult = match bytes[i].to_ascii_uppercase() {
                        b'K' => 1024u64,
                        b'M' => 1024 * 1024,
                        _ => 1024 * 1024 * 1024,
                    };
                    value = value
                        .checked_mul(mult)
                        .ok_or_else(|| err(line, "number out of range"))?;
                    i += 1;
                }
                push(&mut out, Tok::Number(value), line)?;
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                // Multi-line `text:` literal (RFC 5228 section 2.4.2).
                if input
                    .get(i..i + 5)
                    .is_some_and(|w| w.eq_ignore_ascii_case("text:"))
                    && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                {
                    let start = line;
                    // Only whitespace or a hash comment may follow
                    // `text:` on its line (RFC 5228 2.4.2).
                    let mut j = i + 5;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r') {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] != b'\n' && bytes[j] != b'#' {
                        return Err(err(
                            start,
                            "only whitespace or a # comment may follow text:",
                        ));
                    }
                    // Skip to end of the `text:` line.
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                        line += 1;
                    }
                    let mut s = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        let line_start = i;
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                        let raw = input[line_start..i].trim_end_matches('\r');
                        if raw.contains('\0') {
                            return Err(err(start, "unencoded NUL in string"));
                        }
                        if i < bytes.len() {
                            i += 1;
                            line += 1;
                        }
                        if raw == "." {
                            closed = true;
                            break;
                        }
                        // A leading ".." is an escaped leading dot.
                        let content = raw.strip_prefix("..").map(|r| format!(".{r}"));
                        s.push_str(content.as_deref().unwrap_or(raw));
                        s.push('\n');
                        if s.len() > MAX_SIEVE_STRING {
                            return Err(err(start, "text: literal exceeds bound"));
                        }
                    }
                    if !closed {
                        return Err(err(start, "unterminated text: literal"));
                    }
                    push(&mut out, Tok::Str(s), start)?;
                    continue;
                }
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1;
                }
                push(
                    &mut out,
                    Tok::Ident(input[start..i].to_ascii_lowercase()),
                    line,
                )?;
            }
            _ => return Err(err(line, format!("unexpected character {c:?}"))),
        }
    }
    Ok(out)
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

// ---------------- parser ----------------

struct Parser {
    toks: Vec<Lexed>,
    pos: usize,
    commands: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Lexed> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Lexed> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn line(&self) -> usize {
        self.peek()
            .map(|t| t.line)
            .unwrap_or_else(|| self.toks.last().map(|t| t.line).unwrap_or(1))
    }
    fn expect(&mut self, tok: &Tok, what: &str) -> Result<(), SieveError> {
        match self.next() {
            Some(t) if &t.tok == tok => Ok(()),
            Some(t) => Err(err(t.line, format!("expected {what}, found {:?}", t.tok))),
            None => Err(err(
                self.line(),
                format!("expected {what}, found end of script"),
            )),
        }
    }
    fn ident(&mut self) -> Result<(String, usize), SieveError> {
        match self.next() {
            Some(Lexed {
                tok: Tok::Ident(s),
                line,
            }) => Ok((s, line)),
            Some(t) => Err(err(
                t.line,
                format!("expected identifier, found {:?}", t.tok),
            )),
            None => Err(err(self.line(), "expected identifier, found end of script")),
        }
    }
    /// A string or `[ "a", "b" ]` string list.
    fn string_list(&mut self) -> Result<Vec<String>, SieveError> {
        match self.next() {
            Some(Lexed {
                tok: Tok::Str(s), ..
            }) => Ok(vec![s]),
            Some(Lexed {
                tok: Tok::LBracket,
                line,
            }) => {
                let mut out = Vec::new();
                loop {
                    match self.next() {
                        Some(Lexed {
                            tok: Tok::Str(s), ..
                        }) => out.push(s),
                        Some(t) => {
                            return Err(err(t.line, "expected string in list"));
                        }
                        None => return Err(err(line, "unterminated string list")),
                    }
                    if out.len() > 256 {
                        return Err(err(line, "string list exceeds bound"));
                    }
                    match self.next() {
                        Some(Lexed {
                            tok: Tok::Comma, ..
                        }) => continue,
                        Some(Lexed {
                            tok: Tok::RBracket, ..
                        }) => break,
                        Some(t) => return Err(err(t.line, "expected ',' or ']' in string list")),
                        None => return Err(err(line, "unterminated string list")),
                    }
                }
                Ok(out)
            }
            Some(t) => Err(err(t.line, "expected string or string list")),
            None => Err(err(self.line(), "expected string, found end of script")),
        }
    }
    /// Exactly one bare string. A bracketed string-list is a
    /// different grammar production (RFC 5228 2.4.2): accepting
    /// `fileinto ["Folder"]` would silently bless a script a
    /// server refuses, so it is an explicit error here.
    fn one_string(&mut self, what: &str) -> Result<String, SieveError> {
        match self.next() {
            Some(Lexed {
                tok: Tok::Str(s), ..
            }) => Ok(s),
            Some(Lexed {
                tok: Tok::LBracket,
                line,
            }) => Err(err(
                line,
                format!("{what} takes one string, not a string list"),
            )),
            Some(t) => Err(err(t.line, format!("{what} takes exactly one string"))),
            None => Err(err(
                self.line(),
                format!("{what} takes exactly one string, found end of script"),
            )),
        }
    }
}

struct TestArgs {
    match_type: MatchType,
    comparator: Comparator,
    part: AddressPart,
    transform: BodyTransform,
    zone_offset_minutes: Option<i32>,
    original_zone: bool,
    index: Option<IndexSpec>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TestKind {
    Header,
    Address,
    Body,
    /// RFC 5260 `date`: `:zone` and `:originalzone` allowed.
    Date,
    /// RFC 5260 `currentdate`: `:zone` only.
    CurrentDate,
    /// RFC 5229 `string`: match/comparator/index-free.
    StringTest,
}

/// Decode an RFC 5260 `:zone` value: sign plus exactly four
/// digits `hhmm`, hours 00..=23 and minutes 00..=59. Anything
/// else is refused by name, never clamped or guessed.
fn parse_zone_offset(value: &str) -> Option<i32> {
    let bytes = value.as_bytes();
    if bytes.len() != 5 || !matches!(bytes[0], b'+' | b'-') {
        return None;
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = value[1..3].parse().ok()?;
    let minutes: i32 = value[3..5].parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let total = hours * 60 + minutes;
    Some(if bytes[0] == b'-' { -total } else { total })
}

/// Consume leading `:tag` arguments shared by string tests.
/// Returns remaining positional handling to the caller; unknown
/// tags are a parse error (never silently ignored). Conflicting
/// or repeated tagged arguments are an error (RFC 5228 2.6),
/// as are address-part tags on header/body tests and body
/// transforms on non-body tests.
fn parse_test_tags(p: &mut Parser, kind: TestKind) -> Result<TestArgs, SieveError> {
    let mut args = TestArgs {
        match_type: MatchType::Is,
        comparator: Comparator::default(),
        part: AddressPart::All,
        transform: BodyTransform::default(),
        zone_offset_minutes: None,
        original_zone: false,
        index: None,
    };
    let (mut seen_match, mut seen_comparator, mut seen_part, mut seen_transform) =
        (false, false, false, false);
    let mut seen_zone = false;
    let (mut seen_index, mut seen_last) = (false, false);
    loop {
        let Some(Lexed {
            tok: Tok::Tag(tag),
            line,
        }) = p.peek().cloned()
        else {
            break;
        };
        p.next();
        match tag.as_str() {
            "contains" | "is" | "matches" | "regex" | "count" | "value" => {
                if seen_match {
                    return Err(err(line, "more than one match type given"));
                }
                seen_match = true;
                args.match_type = match tag.as_str() {
                    "contains" => MatchType::Contains,
                    "is" => MatchType::Is,
                    "matches" => MatchType::Matches,
                    "regex" => MatchType::Regex,
                    relational => {
                        let raw = p.one_string(&format!(":{relational}"))?;
                        let op = RelOp::parse(&raw).ok_or_else(|| {
                            err(
                                line,
                                format!(
                                    ":{relational} {raw:?} is not a relational operator (gt/ge/lt/le/eq/ne)"
                                ),
                            )
                        })?;
                        if relational == "count" {
                            MatchType::Count(op)
                        } else {
                            MatchType::Value(op)
                        }
                    }
                };
            }
            "comparator" => {
                if seen_comparator {
                    return Err(err(line, "more than one :comparator given"));
                }
                seen_comparator = true;
                let name = p.one_string(":comparator")?;
                args.comparator = match name.to_ascii_lowercase().as_str() {
                    "i;ascii-casemap" => Comparator::AsciiCasemap,
                    "i;octet" => Comparator::Octet,
                    "i;ascii-numeric" => Comparator::AsciiNumeric,
                    other => Comparator::Unknown(other.to_string()),
                };
            }
            "all" | "localpart" | "domain" | "user" | "detail" => {
                if kind != TestKind::Address {
                    return Err(err(
                        line,
                        format!(":{tag} address-part is only valid on address/envelope tests"),
                    ));
                }
                if seen_part {
                    return Err(err(line, "more than one address-part given"));
                }
                seen_part = true;
                args.part = match tag.as_str() {
                    "all" => AddressPart::All,
                    "localpart" => AddressPart::LocalPart,
                    "domain" => AddressPart::Domain,
                    "user" => AddressPart::User,
                    _ => AddressPart::Detail,
                };
            }
            // RFC 5173 body transforms: retained in the AST.
            // `:content` (media-type part selection) is not
            // implemented and is refused by name, never ignored.
            "raw" | "text" => {
                if kind != TestKind::Body {
                    return Err(err(
                        line,
                        format!(":{tag} body transform is only valid on the body test"),
                    ));
                }
                if seen_transform {
                    return Err(err(line, "more than one body transform given"));
                }
                seen_transform = true;
                args.transform = if tag == "raw" {
                    BodyTransform::Raw
                } else {
                    BodyTransform::Text
                };
            }
            "content" => {
                return Err(err(
                    line,
                    "body :content transform is not implemented (refused, not ignored)",
                ));
            }
            // RFC 5260 4.1 zone arguments, in any tag order
            // (the RFC examples put :originalzone after the
            // match type). Both together is an error.
            "zone" | "originalzone" => {
                if !matches!(kind, TestKind::Date | TestKind::CurrentDate) {
                    return Err(err(
                        line,
                        format!(":{tag} is only valid on date/currentdate tests"),
                    ));
                }
                if tag == "originalzone" && kind == TestKind::CurrentDate {
                    return Err(err(
                        line,
                        ":originalzone is only valid on the date test, not currentdate",
                    ));
                }
                if seen_zone {
                    return Err(err(
                        line,
                        "more than one of :zone/:originalzone given (RFC 5260 4.1)",
                    ));
                }
                seen_zone = true;
                if tag == "zone" {
                    let raw = p.one_string(":zone")?;
                    args.zone_offset_minutes = Some(parse_zone_offset(&raw).ok_or_else(|| {
                        err(
                            line,
                            format!(
                                ":zone {raw:?} is not a valid time-zone offset (sign plus hhmm, hours 00..=23, minutes 00..=59)"
                            ),
                        )
                    })?);
                } else {
                    args.original_zone = true;
                }
            }
            // RFC 5260 index extension.
            "index" => {
                if seen_index {
                    return Err(err(line, "more than one :index given"));
                }
                seen_index = true;
                match p.next() {
                    Some(Lexed {
                        tok: Tok::Number(n),
                        ..
                    }) => {
                        if n == 0 || n > u64::from(u32::MAX) {
                            return Err(err(line, ":index must be a positive number"));
                        }
                        args.index = Some(IndexSpec {
                            index: n as u32,
                            last: seen_last,
                        });
                    }
                    Some(t) => return Err(err(t.line, ":index takes a number")),
                    None => return Err(err(line, ":index takes a number")),
                }
            }
            "last" => {
                if seen_last {
                    return Err(err(line, "more than one :last given"));
                }
                seen_last = true;
                if let Some(spec) = &mut args.index {
                    spec.last = true;
                }
            }
            other => return Err(err(line, format!("unknown test tag :{other}"))),
        }
    }
    if seen_last && !seen_index {
        return Err(err(p.line(), ":last without :index (RFC 5260)"));
    }
    Ok(args)
}

fn parse_test(p: &mut Parser, depth: usize) -> Result<SieveTest, SieveError> {
    if depth > MAX_SIEVE_NESTING {
        return Err(err(p.line(), "test nesting exceeds bound"));
    }
    let (name, line) = p.ident()?;
    match name.as_str() {
        "true" => Ok(SieveTest::True),
        "false" => Ok(SieveTest::False),
        "allof" | "anyof" => {
            p.expect(&Tok::LParen, "'('")?;
            let mut tests = Vec::new();
            loop {
                tests.push(parse_test(p, depth + 1)?);
                if tests.len() > 128 {
                    return Err(err(line, "test list exceeds bound"));
                }
                match p.next() {
                    Some(Lexed {
                        tok: Tok::Comma, ..
                    }) => continue,
                    Some(Lexed {
                        tok: Tok::RParen, ..
                    }) => break,
                    Some(t) => return Err(err(t.line, "expected ',' or ')' in test list")),
                    None => return Err(err(line, "unterminated test list")),
                }
            }
            if name == "allof" {
                Ok(SieveTest::AllOf(tests))
            } else {
                Ok(SieveTest::AnyOf(tests))
            }
        }
        "not" => Ok(SieveTest::Not(Box::new(parse_test(p, depth + 1)?))),
        "header" => {
            let a = parse_test_tags(p, TestKind::Header)?;
            let names = p.string_list()?;
            let keys = p.string_list()?;
            Ok(SieveTest::Header {
                names,
                keys,
                match_type: a.match_type,
                comparator: a.comparator,
                index: a.index,
            })
        }
        "address" | "envelope" => {
            let a = parse_test_tags(p, TestKind::Address)?;
            let names = p.string_list()?;
            let keys = p.string_list()?;
            if name == "address" {
                Ok(SieveTest::Address {
                    names,
                    keys,
                    match_type: a.match_type,
                    comparator: a.comparator,
                    part: a.part,
                    index: a.index,
                })
            } else {
                Ok(SieveTest::Envelope {
                    names,
                    keys,
                    match_type: a.match_type,
                    comparator: a.comparator,
                    part: a.part,
                    index: a.index,
                })
            }
        }
        "exists" => Ok(SieveTest::Exists(p.string_list()?)),
        "size" => {
            let over = match p.next() {
                Some(Lexed {
                    tok: Tok::Tag(t),
                    line: l,
                }) => match t.as_str() {
                    "over" => true,
                    "under" => false,
                    _ => return Err(err(l, "size takes :over or :under")),
                },
                Some(t) => return Err(err(t.line, "size takes :over or :under")),
                None => return Err(err(line, "size takes :over or :under")),
            };
            match p.next() {
                Some(Lexed {
                    tok: Tok::Number(n),
                    ..
                }) => Ok(SieveTest::Size { over, bytes: n }),
                Some(t) => Err(err(t.line, "size takes a number")),
                None => Err(err(line, "size takes a number")),
            }
        }
        "body" => {
            let a = parse_test_tags(p, TestKind::Body)?;
            let keys = p.string_list()?;
            Ok(SieveTest::Body {
                keys,
                match_type: a.match_type,
                comparator: a.comparator,
                transform: a.transform,
            })
        }
        "date" | "currentdate" => {
            let a = parse_test_tags(
                p,
                if name == "date" {
                    TestKind::Date
                } else {
                    TestKind::CurrentDate
                },
            )?;
            let header = if name == "date" {
                Some(p.one_string("date header-name")?)
            } else {
                None
            };
            let part_raw = p.one_string("date-part")?;
            let part = DatePart::parse(&part_raw).ok_or_else(|| {
                err(
                    line,
                    format!(
                        "unknown date-part {part_raw:?} (year/month/day/date/julian/hour/minute/second/time/iso8601/std11/zone/weekday)"
                    ),
                )
            })?;
            let keys = p.string_list()?;
            Ok(SieveTest::Date {
                header,
                part,
                keys,
                match_type: a.match_type,
                comparator: a.comparator,
                zone_offset_minutes: a.zone_offset_minutes,
                original_zone: a.original_zone,
                index: a.index,
            })
        }
        "string" => {
            let a = parse_test_tags(p, TestKind::StringTest)?;
            let values = p.string_list()?;
            let keys = p.string_list()?;
            Ok(SieveTest::String {
                values,
                keys,
                match_type: a.match_type,
                comparator: a.comparator,
            })
        }
        "duplicate" => {
            let (mut handle, mut header, mut uniqueid, mut seconds, mut last) =
                (None, None, None, None, false);
            let mut seen: Vec<String> = Vec::new();
            loop {
                let Some(Lexed { tok: Tok::Tag(tag), line: l }) = p.peek().cloned() else {
                    break;
                };
                p.next();
                if seen.contains(&tag) {
                    return Err(err(l, format!("more than one :{tag} given")));
                }
                seen.push(tag.clone());
                match tag.as_str() {
                    "handle" => handle = Some(p.one_string(":handle")?),
                    "header" => header = Some(p.one_string(":header")?),
                    "uniqueid" => uniqueid = Some(p.one_string(":uniqueid")?),
                    "seconds" => match p.next() {
                        Some(Lexed { tok: Tok::Number(n), .. }) => seconds = Some(n),
                        Some(t) => return Err(err(t.line, ":seconds takes a number")),
                        None => return Err(err(l, ":seconds takes a number")),
                    },
                    "last" => last = true,
                    other => return Err(err(l, format!("unknown duplicate tag :{other}"))),
                }
            }
            if header.is_some() && uniqueid.is_some() {
                return Err(err(line, "duplicate takes :header or :uniqueid, not both"));
            }
            Ok(SieveTest::Duplicate { handle, header, uniqueid, seconds, last })
        }
        "spamtest" | "virustest" => {
            let (mut percent, mut op) = (false, None);
            loop {
                let Some(Lexed { tok: Tok::Tag(tag), line: l }) = p.peek().cloned() else {
                    break;
                };
                p.next();
                match tag.as_str() {
                    "percent" if name == "spamtest" => percent = true,
                    "value" | "count" => {
                        if op.is_some() {
                            return Err(err(l, "more than one relational match given"));
                        }
                        let raw = p.one_string(&format!(":{tag}"))?;
                        op = Some(RelOp::parse(&raw).ok_or_else(|| {
                            err(l, format!(":{tag} {raw:?} is not a relational operator"))
                        })?);
                    }
                    other => return Err(err(l, format!("unknown {name} tag :{other}"))),
                }
            }
            let keys = p.string_list()?;
            if name == "spamtest" {
                Ok(SieveTest::SpamTest { percent, op, keys })
            } else {
                Ok(SieveTest::VirusTest { op, keys })
            }
        }
        "ihave" => Ok(SieveTest::Ihave(p.string_list()?)),
        "mailboxexists" => Ok(SieveTest::MailboxExists(p.string_list()?)),
        other => Err(err(
            line,
            format!("unknown or unsupported test {other:?} (supported: header/address/envelope/exists/size/body/date/currentdate/string/duplicate/spamtest/virustest/ihave/mailboxexists/allof/anyof/not/true/false)"),
        )),
    }
}

fn parse_block(p: &mut Parser, depth: usize) -> Result<Vec<SieveCommand>, SieveError> {
    if depth > MAX_SIEVE_NESTING {
        return Err(err(p.line(), "block nesting exceeds bound"));
    }
    p.expect(&Tok::LBrace, "'{'")?;
    let mut cmds = Vec::new();
    loop {
        match p.peek() {
            Some(Lexed {
                tok: Tok::RBrace, ..
            }) => {
                p.next();
                break;
            }
            None => return Err(err(p.line(), "unterminated block")),
            _ => cmds.push(parse_command(p, depth + 1)?),
        }
    }
    Ok(cmds)
}

/// Optional `:flags "..."` / `:copy` tags before an action's
/// positional argument. Returns (flags, copy). Tags the action
/// does not take, and repeated tags, are parse errors rather
/// than silently dropped (RFC 5228 2.6).
fn parse_action_tags(
    p: &mut Parser,
    action: &str,
    allow_flags: bool,
    allow_copy: bool,
) -> Result<(Vec<String>, bool), SieveError> {
    let mut flags = Vec::new();
    let mut copy = false;
    let (mut seen_flags, mut seen_copy) = (false, false);
    loop {
        let Some(Lexed {
            tok: Tok::Tag(tag),
            line,
        }) = p.peek().cloned()
        else {
            break;
        };
        p.next();
        match tag.as_str() {
            "flags" if allow_flags => {
                if seen_flags {
                    return Err(err(line, "more than one :flags given"));
                }
                seen_flags = true;
                let raw = p.one_string(":flags")?;
                flags = raw.split_whitespace().map(|s| s.to_string()).collect();
            }
            "copy" if allow_copy => {
                if seen_copy {
                    return Err(err(line, "more than one :copy given"));
                }
                seen_copy = true;
                copy = true;
            }
            "flags" | "copy" => {
                return Err(err(line, format!(":{tag} is not valid on {action}")));
            }
            other => return Err(err(line, format!("unknown action tag :{other}"))),
        }
    }
    Ok((flags, copy))
}

fn parse_command(p: &mut Parser, depth: usize) -> Result<SieveCommand, SieveError> {
    p.commands += 1;
    if p.commands > MAX_SIEVE_COMMANDS {
        return Err(err(p.line(), "script exceeds command bound"));
    }
    let (name, line) = p.ident()?;
    match name.as_str() {
        "require" => {
            if depth > 0 {
                return Err(err(
                    line,
                    "require is only allowed at the top of the script",
                ));
            }
            let caps = p.string_list()?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Require(caps))
        }
        "if" => {
            let mut branches = Vec::new();
            let test = parse_test(p, depth)?;
            branches.push((test, parse_block(p, depth)?));
            let mut else_block = None;
            loop {
                let is_elsif = matches!(
                    p.peek(),
                    Some(Lexed { tok: Tok::Ident(s), .. }) if s == "elsif"
                );
                let is_else = matches!(
                    p.peek(),
                    Some(Lexed { tok: Tok::Ident(s), .. }) if s == "else"
                );
                if is_elsif {
                    p.next();
                    let t = parse_test(p, depth)?;
                    branches.push((t, parse_block(p, depth)?));
                    if branches.len() > 64 {
                        return Err(err(line, "too many elsif branches"));
                    }
                } else if is_else {
                    p.next();
                    else_block = Some(parse_block(p, depth)?);
                    break;
                } else {
                    break;
                }
            }
            Ok(SieveCommand::If {
                branches,
                else_block,
            })
        }
        "stop" => {
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Stop)
        }
        "keep" => {
            let (flags, _) = parse_action_tags(p, "keep", true, false)?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::Keep { flags }))
        }
        "discard" => {
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::Discard))
        }
        "fileinto" => {
            let (mut flags, mut copy, mut create, mut special_use) =
                (Vec::new(), false, false, None);
            let mut seen: Vec<String> = Vec::new();
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                if seen.contains(&tag) {
                    return Err(err(l, format!("more than one :{tag} given")));
                }
                seen.push(tag.clone());
                match tag.as_str() {
                    "flags" => {
                        flags = p
                            .one_string(":flags")?
                            .split_whitespace()
                            .map(|x| x.to_string())
                            .collect()
                    }
                    "copy" => copy = true,
                    "create" => create = true,
                    "specialuse" => special_use = Some(p.one_string(":specialuse")?),
                    other => return Err(err(l, format!("unknown fileinto tag :{other}"))),
                }
            }
            let folder = p.one_string("fileinto")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::FileInto {
                folder,
                flags,
                copy,
                create,
                special_use,
            }))
        }
        "redirect" => {
            let (_, copy) = parse_action_tags(p, "redirect", false, true)?;
            let address = p.one_string("redirect")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::Redirect {
                address,
                copy,
            }))
        }
        "reject" | "ereject" => {
            let reason = p.one_string(&name)?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::Reject {
                reason,
                enhanced: name == "ereject",
            }))
        }
        "setflag" | "addflag" | "removeflag" => {
            // The two-string form names a variables-extension
            // variable; that is refused by name below, never
            // read as the flag list with the flags dropped.
            let raw = p.one_string(&name)?;
            if matches!(
                p.peek(),
                Some(Lexed {
                    tok: Tok::Str(_),
                    ..
                })
            ) {
                // RFC 5229 + imap4flags variable form:
                // setflag "varname" "\\Seen".
                let flag_raw = p.one_string(&name)?;
                p.expect(&Tok::Semicolon, "';'")?;
                return Ok(SieveCommand::Action(SieveAction::FlagVariable {
                    variable: raw,
                    flags: flag_raw.split_whitespace().map(|x| x.to_string()).collect(),
                    kind: name.clone(),
                }));
            }
            p.expect(&Tok::Semicolon, "';'")?;
            let flags: Vec<String> = raw.split_whitespace().map(|s| s.to_string()).collect();
            Ok(SieveCommand::Action(match name.as_str() {
                "setflag" => SieveAction::SetFlag(flags),
                "addflag" => SieveAction::AddFlag(flags),
                _ => SieveAction::RemoveFlag(flags),
            }))
        }
        "vacation" => {
            let mut days = None;
            let mut subject = None;
            let mut from = None;
            let mut handle = None;
            let mut addresses: Vec<String> = Vec::new();
            let mut mime = false;
            let mut seen_tags: Vec<String> = Vec::new();
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                if seen_tags.contains(&tag) {
                    return Err(err(l, format!("more than one :{tag} given")));
                }
                seen_tags.push(tag.clone());
                match tag.as_str() {
                    "days" => match p.next() {
                        Some(Lexed {
                            tok: Tok::Number(n),
                            ..
                        }) => {
                            days = Some(
                                u32::try_from(n)
                                    .map_err(|_| err(l, "vacation :days out of range"))?,
                            );
                        }
                        Some(t) => return Err(err(t.line, ":days takes a number")),
                        None => return Err(err(l, ":days takes a number")),
                    },
                    "subject" => subject = Some(p.one_string(":subject")?),
                    // RFC 5230 tags are retained in the AST;
                    // dropping them would change suppression /
                    // reply semantics silently.
                    "from" => from = Some(p.one_string(":from")?),
                    "handle" => handle = Some(p.one_string(":handle")?),
                    "addresses" => addresses = p.string_list()?,
                    "mime" => mime = true,
                    "seconds" => {
                        return Err(err(
                            l,
                            "vacation :seconds (RFC 6131) is not implemented (refused, not ignored)",
                        ));
                    }
                    other => return Err(err(l, format!("unknown vacation tag :{other}"))),
                }
            }
            let message = p.one_string("vacation")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::Vacation {
                days,
                subject,
                message,
                from,
                handle,
                addresses,
                mime,
            }))
        }
        "set" => {
            let mut modifiers = Vec::new();
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                modifiers.push(
                    SetModifier::parse(&tag)
                        .ok_or_else(|| err(l, format!("unknown set modifier :{tag}")))?,
                );
            }
            let var_name = p.one_string("set variable name")?;
            let value = p.one_string("set value")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::SetVariable {
                name: var_name,
                value,
                modifiers,
            })
        }
        "addheader" => {
            let mut last = false;
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                match tag.as_str() {
                    "last" => last = true,
                    other => return Err(err(l, format!("unknown addheader tag :{other}"))),
                }
            }
            let hname = p.one_string("addheader field name")?;
            let value = p.one_string("addheader value")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::AddHeader {
                name: hname,
                value,
                last,
            }))
        }
        "deleteheader" => {
            let (mut index, mut last, mut contains) = (None, false, false);
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                match tag.as_str() {
                    "index" => match p.next() {
                        Some(Lexed {
                            tok: Tok::Number(n),
                            ..
                        }) => {
                            if n == 0 || n > u64::from(u32::MAX) {
                                return Err(err(l, ":index must be a positive number"));
                            }
                            index = Some(IndexSpec {
                                index: n as u32,
                                last,
                            });
                        }
                        Some(t) => return Err(err(t.line, ":index takes a number")),
                        None => return Err(err(l, ":index takes a number")),
                    },
                    "last" => {
                        last = true;
                        if let Some(spec) = &mut index {
                            spec.last = true;
                        }
                    }
                    "contains" => contains = true,
                    "is" => contains = false,
                    "comparator" => {
                        let _ = p.one_string(":comparator")?;
                    }
                    other => return Err(err(l, format!("unknown deleteheader tag :{other}"))),
                }
            }
            let hname = p.one_string("deleteheader field name")?;
            let keys = if matches!(
                p.peek(),
                Some(Lexed {
                    tok: Tok::Str(_) | Tok::LBracket,
                    ..
                })
            ) {
                p.string_list()?
            } else {
                Vec::new()
            };
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Action(SieveAction::DeleteHeader {
                name: hname,
                index,
                keys,
                contains,
            }))
        }
        "include" => {
            let (mut global, mut optional, mut once) = (false, false, false);
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                match tag.as_str() {
                    "global" => global = true,
                    "personal" => global = false,
                    "optional" => optional = true,
                    "once" => once = true,
                    other => return Err(err(l, format!("unknown include tag :{other}"))),
                }
            }
            let inc_name = p.one_string("include script name")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Include {
                name: inc_name,
                global,
                optional,
                once,
            })
        }
        "foreverypart" => {
            // Optional :name tag (RFC 5703) is accepted and
            // not retained: preview iterates all parts.
            if matches!(p.peek(), Some(Lexed { tok: Tok::Tag(t), .. }) if t == "name") {
                p.next();
                let _ = p.one_string(":name")?;
            }
            Ok(SieveCommand::Foreverypart(parse_block(p, depth)?))
        }
        "break" => {
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Break)
        }
        "return" => {
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::Return)
        }
        "extracttext" => {
            let (mut first, mut modifiers) = (None, Vec::new());
            loop {
                let Some(Lexed {
                    tok: Tok::Tag(tag),
                    line: l,
                }) = p.peek().cloned()
                else {
                    break;
                };
                p.next();
                if tag == "first" {
                    match p.next() {
                        Some(Lexed {
                            tok: Tok::Number(n),
                            ..
                        }) => {
                            first = Some(
                                usize::try_from(n).map_err(|_| err(l, ":first out of range"))?,
                            )
                        }
                        Some(t) => return Err(err(t.line, ":first takes a number")),
                        None => return Err(err(l, ":first takes a number")),
                    }
                } else {
                    modifiers.push(
                        SetModifier::parse(&tag).ok_or_else(|| {
                            err(l, format!("unknown extracttext modifier :{tag}"))
                        })?,
                    );
                }
            }
            let variable = p.one_string("extracttext variable name")?;
            p.expect(&Tok::Semicolon, "';'")?;
            Ok(SieveCommand::ExtractText {
                variable,
                first,
                modifiers,
            })
        }
        other => Err(err(
            line,
            format!("unknown or unsupported command {other:?}"),
        )),
    }
}

/// Parse a Sieve script. Bounded; errors carry a 1-based line.
pub fn parse_sieve(input: &str) -> Result<SieveScript, SieveError> {
    let toks = lex(input)?;
    let mut p = Parser {
        toks,
        pos: 0,
        commands: 0,
    };
    let mut script = SieveScript::default();
    while p.peek().is_some() {
        let cmd = parse_command(&mut p, 0)?;
        if let SieveCommand::Require(caps) = &cmd {
            for c in caps {
                let c = c.to_ascii_lowercase();
                if !script.requires.contains(&c) {
                    script.requires.push(c);
                }
            }
        }
        script.commands.push(cmd);
    }
    if script.requires.iter().any(|r| r == "encoded-character") {
        for cmd in &mut script.commands {
            decode_encoded_in_command(cmd)?;
        }
    }
    Ok(script)
}

/// RFC 5228 2.4.2.4 `encoded-character` decoding, applied only
/// when the extension is required. Malformed sequences stay
/// verbatim (including the RFC's nested example, where the
/// inner sequence still decodes); a well-formed unicode value
/// outside 0..=D7FF / E000..=10FFFF is an error. Hex octets
/// that do not form UTF-8 cannot be represented in this
/// client's strings and are an error, never lossy-replaced.
fn decode_encoded_character(input: &str) -> Result<String, SieveError> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            match parse_encoded_sequence(&input[i..])? {
                Some((decoded, consumed)) => {
                    out.extend_from_slice(&decoded);
                    i += consumed;
                    continue;
                }
                None => {
                    out.push(b'$');
                    i += 1;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| {
        err(
            1,
            "encoded-character hex produces non-UTF-8 octets this client cannot represent",
        )
    })
}

/// Parse one `${hex:...}` / `${unicode:...}` at the start of
/// `s`. `Ok(None)` = malformed, stays verbatim.
fn parse_encoded_sequence(s: &str) -> Result<Option<(Vec<u8>, usize)>, SieveError> {
    let rest = &s[2..];
    let lower = rest.to_ascii_lowercase();
    let (is_hex, after) = if let Some(a) = lower.strip_prefix("hex:") {
        (true, rest.len() - a.len())
    } else if let Some(a) = lower.strip_prefix("unicode:") {
        (false, rest.len() - a.len())
    } else {
        return Ok(None);
    };
    let body_start = 2 + after;
    let Some(close) = s[body_start..].find('}') else {
        return Ok(None);
    };
    let body = &s[body_start..body_start + close];
    // Grammar: *blank item *(1*blank item) *blank, blank = WSP/CRLF.
    let items: Vec<&str> = body
        .split(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
        .filter(|t| !t.is_empty())
        .collect();
    if items.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, ' ' | '\t' | '\r' | '\n'))
    {
        return Ok(None);
    }
    let mut decoded = Vec::new();
    for item in items {
        if is_hex {
            if item.len() > 2 {
                return Ok(None);
            }
            decoded.push(u8::from_str_radix(item, 16).map_err(|_| err(1, "hex"))?);
        } else {
            // Well-formed hex, possibly huge: cap while parsing.
            let mut value: u64 = 0;
            for c in item.chars() {
                value = value
                    .saturating_mul(16)
                    .saturating_add(c.to_digit(16).unwrap_or(0) as u64);
                if value > 0x10_ffff {
                    return Err(err(1, "encoded-character unicode value out of range"));
                }
            }
            let ch = char::from_u32(value as u32)
                .ok_or_else(|| err(1, "encoded-character unicode value out of range"))?;
            let mut buf = [0u8; 4];
            decoded.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    Ok(Some((decoded, body_start + close + 1)))
}

fn decode_encoded_in_strings(strings: &mut [String]) -> Result<(), SieveError> {
    for s in strings {
        *s = decode_encoded_character(s)?;
    }
    Ok(())
}

fn decode_encoded_in_test(test: &mut SieveTest) -> Result<(), SieveError> {
    match test {
        SieveTest::AllOf(ts) | SieveTest::AnyOf(ts) => {
            for t in ts {
                decode_encoded_in_test(t)?;
            }
        }
        SieveTest::Not(t) => decode_encoded_in_test(t)?,
        SieveTest::Header { names, keys, .. }
        | SieveTest::Address { names, keys, .. }
        | SieveTest::Envelope { names, keys, .. } => {
            decode_encoded_in_strings(names)?;
            decode_encoded_in_strings(keys)?;
        }
        SieveTest::Exists(names) => decode_encoded_in_strings(names)?,
        SieveTest::Body { keys, .. } => decode_encoded_in_strings(keys)?,
        SieveTest::Date { header, keys, .. } => {
            if let Some(header) = header {
                *header = decode_encoded_character(header)?;
            }
            decode_encoded_in_strings(keys)?;
        }
        SieveTest::String { values, keys, .. } => {
            decode_encoded_in_strings(values)?;
            decode_encoded_in_strings(keys)?;
        }
        SieveTest::Duplicate {
            handle,
            header,
            uniqueid,
            ..
        } => {
            for slot in [handle, header, uniqueid] {
                if let Some(v) = slot {
                    *v = decode_encoded_character(v)?;
                }
            }
        }
        SieveTest::SpamTest { keys, .. } | SieveTest::VirusTest { keys, .. } => {
            decode_encoded_in_strings(keys)?;
        }
        SieveTest::Ihave(names) | SieveTest::MailboxExists(names) => {
            decode_encoded_in_strings(names)?;
        }
        SieveTest::True | SieveTest::False | SieveTest::Size { .. } => {}
    }
    Ok(())
}

fn decode_encoded_in_command(cmd: &mut SieveCommand) -> Result<(), SieveError> {
    match cmd {
        SieveCommand::Require(_)
        | SieveCommand::Stop
        | SieveCommand::Break
        | SieveCommand::Return => Ok(()),
        SieveCommand::SetVariable { name, value, .. } => {
            *name = decode_encoded_character(name)?;
            *value = decode_encoded_character(value)?;
            Ok(())
        }
        SieveCommand::Include { name, .. } => {
            *name = decode_encoded_character(name)?;
            Ok(())
        }
        SieveCommand::Foreverypart(block) => {
            for c in block {
                decode_encoded_in_command(c)?;
            }
            Ok(())
        }
        SieveCommand::ExtractText { variable, .. } => {
            *variable = decode_encoded_character(variable)?;
            Ok(())
        }
        SieveCommand::If {
            branches,
            else_block,
        } => {
            for (test, block) in branches {
                decode_encoded_in_test(test)?;
                for c in block {
                    decode_encoded_in_command(c)?;
                }
            }
            if let Some(block) = else_block {
                for c in block {
                    decode_encoded_in_command(c)?;
                }
            }
            Ok(())
        }
        SieveCommand::Action(action) => match action {
            SieveAction::Keep { flags } => decode_encoded_in_strings(flags),
            SieveAction::Discard => Ok(()),
            SieveAction::FileInto {
                folder,
                flags,
                special_use,
                ..
            } => {
                *folder = decode_encoded_character(folder)?;
                if let Some(attr) = special_use {
                    *attr = decode_encoded_character(attr)?;
                }
                decode_encoded_in_strings(flags)
            }
            SieveAction::AddHeader { name, value, .. } => {
                *name = decode_encoded_character(name)?;
                *value = decode_encoded_character(value)?;
                Ok(())
            }
            SieveAction::DeleteHeader { name, keys, .. } => {
                *name = decode_encoded_character(name)?;
                decode_encoded_in_strings(keys)
            }
            SieveAction::FlagVariable {
                variable, flags, ..
            } => {
                *variable = decode_encoded_character(variable)?;
                decode_encoded_in_strings(flags)
            }
            SieveAction::Redirect { address, .. } => {
                *address = decode_encoded_character(address)?;
                Ok(())
            }
            SieveAction::Reject { reason, .. } => {
                *reason = decode_encoded_character(reason)?;
                Ok(())
            }
            SieveAction::SetFlag(f) | SieveAction::AddFlag(f) | SieveAction::RemoveFlag(f) => {
                decode_encoded_in_strings(f)
            }
            SieveAction::Vacation {
                subject,
                message,
                from,
                handle,
                addresses,
                ..
            } => {
                if let Some(subject) = subject {
                    *subject = decode_encoded_character(subject)?;
                }
                if let Some(from) = from {
                    *from = decode_encoded_character(from)?;
                }
                if let Some(handle) = handle {
                    *handle = decode_encoded_character(handle)?;
                }
                decode_encoded_in_strings(addresses)?;
                *message = decode_encoded_character(message)?;
                Ok(())
            }
        },
    }
}

// ---------------- validation ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SieveSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveDiagnostic {
    pub severity: SieveSeverity,
    pub message: String,
}

const KNOWN_CAPABILITIES: &[&str] = &[
    "encoded-character",
    "fileinto",
    "reject",
    "ereject",
    "imap4flags",
    "copy",
    "vacation",
    "body",
    "envelope",
    "comparator-i;ascii-casemap",
    "comparator-i;octet",
    "comparator-i;ascii-numeric",
    "regex",
    "variables",
    "relational",
    "date",
    "subaddress",
    "spamtest",
    "virustest",
    "include",
    "mailbox",
    "special-use",
    "duplicate",
    "editheader",
    "ihave",
    "mime",
    "foreverypart",
    "index",
];

/// Capabilities this client recognises but does not implement;
/// requiring one is named in validation instead of silently
/// previewing as if the script were fully understood.
const UNSUPPORTED_CAPABILITIES: &[&str] = &[];

fn diag(severity: SieveSeverity, message: impl Into<String>) -> SieveDiagnostic {
    SieveDiagnostic {
        severity,
        message: message.into(),
    }
}

/// RFC 5322 field-name: printable ASCII except ':' (ftext).
fn is_header_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (33..=57).contains(&b) || (59..=126).contains(&b))
}

/// Static checks a server would apply at `PUTSCRIPT` time, plus
/// honest unsupported-feature reports. Empty means uploadable as
/// far as this client can tell (server still decides).
pub fn validate_sieve(script: &SieveScript) -> Vec<SieveDiagnostic> {
    let mut out = Vec::new();
    for cap in &script.requires {
        if !KNOWN_CAPABILITIES.contains(&cap.as_str()) {
            out.push(diag(
                SieveSeverity::Warning,
                format!("unknown capability {cap:?} in require; server may refuse the script"),
            ));
        } else if UNSUPPORTED_CAPABILITIES.contains(&cap.as_str()) {
            out.push(diag(
                SieveSeverity::Warning,
                format!(
                    "capability {cap:?} is not implemented locally;                      the local preview cannot evaluate it (a server may still accept it)"
                ),
            ));
        }
    }
    // require must precede every non-require command (RFC 5228 3.2).
    let mut seen_other = false;
    for cmd in &script.commands {
        match cmd {
            SieveCommand::Require(_) if seen_other => out.push(diag(
                SieveSeverity::Error,
                "require after other commands; move it to the top",
            )),
            SieveCommand::Require(_) => {}
            _ => seen_other = true,
        }
    }
    fn need(out: &mut Vec<SieveDiagnostic>, script: &SieveScript, cap: &str, what: &str) {
        if !script.requires.iter().any(|r| r == cap) {
            out.push(diag(
                SieveSeverity::Error,
                format!("{what} needs require {cap:?}"),
            ));
        }
    }
    fn walk_test(out: &mut Vec<SieveDiagnostic>, script: &SieveScript, t: &SieveTest) {
        match t {
            SieveTest::AllOf(ts) | SieveTest::AnyOf(ts) => {
                ts.iter().for_each(|t| walk_test(out, script, t))
            }
            SieveTest::Not(t) => walk_test(out, script, t),
            SieveTest::Header {
                match_type,
                comparator,
                keys,
                names,
                index,
            } => {
                if index.is_some() {
                    need(out, script, "index", ":index");
                }
                check_match(out, script, *match_type, comparator, keys);
                if names.is_empty() || keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "test with empty name/key list"));
                }
                for name in names {
                    if !is_header_field_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("{name:?} is not a valid header field name"),
                        ));
                    }
                }
            }
            SieveTest::Address {
                match_type,
                comparator,
                keys,
                names,
                part,
                index,
            } => {
                if index.is_some() {
                    need(out, script, "index", ":index");
                }
                if matches!(part, AddressPart::User | AddressPart::Detail) {
                    need(out, script, "subaddress", ":user/:detail");
                }
                check_match(out, script, *match_type, comparator, keys);
                if names.is_empty() || keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "test with empty name/key list"));
                }
                for name in names {
                    if !is_header_field_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("{name:?} is not a valid header field name"),
                        ));
                    }
                }
            }
            SieveTest::Envelope {
                match_type,
                comparator,
                keys,
                names,
                part,
                index,
            } => {
                if index.is_some() {
                    need(out, script, "index", ":index");
                }
                if matches!(part, AddressPart::User | AddressPart::Detail) {
                    need(out, script, "subaddress", ":user/:detail");
                }
                check_match(out, script, *match_type, comparator, keys);
                if names.is_empty() || keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "test with empty name/key list"));
                }
                // RFC 5228 5.4: envelope parts are "from"/"to"
                // only; anything else must not preview as a
                // silent never-match.
                for name in names {
                    if !name.eq_ignore_ascii_case("from") && !name.eq_ignore_ascii_case("to") {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!(
                                "envelope part {name:?} is not valid (only \"from\" and \"to\")"
                            ),
                        ));
                    }
                }
            }
            SieveTest::Body {
                match_type,
                comparator,
                keys,
                ..
            } => {
                need(out, script, "body", "body test");
                check_match(out, script, *match_type, comparator, keys);
                if keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "body test with no keys"));
                }
            }
            SieveTest::Date {
                header,
                keys,
                match_type,
                comparator,
                zone_offset_minutes,
                original_zone,
                index,
                ..
            } => {
                if index.is_some() {
                    need(out, script, "index", ":index");
                }
                need(
                    out,
                    script,
                    "date",
                    if header.is_some() {
                        "date test"
                    } else {
                        "currentdate test"
                    },
                );
                check_match(out, script, *match_type, comparator, keys);
                if keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "date test with no keys"));
                }
                if let Some(name) = header {
                    if !is_header_field_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("{name:?} is not a valid header field name"),
                        ));
                    }
                }
                if *original_zone && header.is_none() {
                    out.push(diag(
                        SieveSeverity::Error,
                        ":originalzone is only valid on the date test, not currentdate",
                    ));
                }
                if *original_zone && zone_offset_minutes.is_some() {
                    out.push(diag(
                        SieveSeverity::Error,
                        ":zone and :originalzone together are an error (RFC 5260 4.1)",
                    ));
                }
                if let Some(offset) = zone_offset_minutes {
                    if !(-(23 * 60 + 59)..=(23 * 60 + 59)).contains(offset) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!(":zone offset {offset} minutes is out of range"),
                        ));
                    }
                }
            }
            SieveTest::Exists(names) => {
                if names.is_empty() {
                    out.push(diag(SieveSeverity::Error, "exists with no header names"));
                }
                for name in names {
                    if !is_header_field_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("{name:?} is not a valid header field name"),
                        ));
                    }
                }
            }
            SieveTest::String {
                values,
                keys,
                match_type,
                comparator,
            } => {
                need(out, script, "variables", "string test");
                check_match(out, script, *match_type, comparator, keys);
                if values.is_empty() || keys.is_empty() {
                    out.push(diag(
                        SieveSeverity::Error,
                        "string test with empty value/key list",
                    ));
                }
            }
            SieveTest::Duplicate {
                header, seconds, ..
            } => {
                need(out, script, "duplicate", "duplicate test");
                if let Some(name) = header {
                    if !is_header_field_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("{name:?} is not a valid header field name"),
                        ));
                    }
                }
                if *seconds == Some(0) {
                    out.push(diag(
                        SieveSeverity::Error,
                        "duplicate :seconds must be positive",
                    ));
                }
            }
            SieveTest::SpamTest { keys, .. } => {
                need(out, script, "spamtest", "spamtest");
                if keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "spamtest with no keys"));
                }
            }
            SieveTest::VirusTest { keys, .. } => {
                need(out, script, "virustest", "virustest");
                if keys.is_empty() {
                    out.push(diag(SieveSeverity::Error, "virustest with no keys"));
                }
            }
            SieveTest::Ihave(caps) => {
                need(out, script, "ihave", "ihave test");
                if caps.is_empty() {
                    out.push(diag(SieveSeverity::Error, "ihave with no capabilities"));
                }
            }
            SieveTest::MailboxExists(names) => {
                need(out, script, "mailbox", "mailboxexists test");
                if names.iter().any(|n| is_special_use_attribute(n)) {
                    need(out, script, "special-use", "special-use mailbox name");
                }
                if names.is_empty() || names.iter().any(|n| n.trim().is_empty()) {
                    out.push(diag(
                        SieveSeverity::Error,
                        "mailboxexists with empty mailbox name",
                    ));
                }
            }
            _ => {}
        }
    }
    fn check_match(
        out: &mut Vec<SieveDiagnostic>,
        script: &SieveScript,
        mt: MatchType,
        comparator: &Comparator,
        keys: &[String],
    ) {
        if matches!(mt, MatchType::Count(_) | MatchType::Value(_)) {
            need(out, script, "relational", ":count/:value match type");
        }
        if *comparator == Comparator::AsciiNumeric {
            need(
                out,
                script,
                "comparator-i;ascii-numeric",
                "i;ascii-numeric comparator",
            );
        }
        if mt == MatchType::Regex {
            // Leap-5: :regex is implemented locally
            // (crate::regex); it still needs the capability
            // declared, and every pattern must compile here so
            // a broken pattern is caught before upload.
            need(out, script, "regex", ":regex match type");
            let case_insensitive = !matches!(comparator, Comparator::Octet);
            for key in keys {
                if let Err(e) = crate::regex::Regex::compile(key, case_insensitive) {
                    out.push(diag(
                        SieveSeverity::Error,
                        format!(":regex pattern {key:?} does not compile: {e}"),
                    ));
                }
            }
        }
        if let Comparator::Unknown(name) = comparator {
            // RFC 5228 2.7.3: comparators other than i;octet /
            // i;ascii-casemap must be declared with require, and
            // an unknown declared comparator is still an error.
            let cap = format!("comparator-{name}");
            if !script.requires.iter().any(|r| r == &cap) {
                out.push(diag(
                    SieveSeverity::Error,
                    format!("comparator {name:?} needs require {cap:?}"),
                ));
            }
            out.push(diag(
                SieveSeverity::Error,
                format!("unsupported comparator {name:?} (i;ascii-casemap, i;octet and i;ascii-numeric only)"),
            ));
        }
    }
    fn walk_cmds(out: &mut Vec<SieveDiagnostic>, script: &SieveScript, cmds: &[SieveCommand]) {
        for cmd in cmds {
            match cmd {
                SieveCommand::Require(_) | SieveCommand::Stop => {}
                SieveCommand::SetVariable { name, .. } => {
                    need(out, script, "variables", "set");
                    if !crate::sieve_ext::is_valid_variable_name(name) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("invalid variable name {name:?}"),
                        ));
                    }
                }
                SieveCommand::Include { name, .. } => {
                    need(out, script, "include", "include");
                    if let Err(e) = validate_include_name(name) {
                        out.push(diag(SieveSeverity::Error, e));
                    }
                }
                SieveCommand::Foreverypart(block) => {
                    need(out, script, "foreverypart", "foreverypart");
                    need(out, script, "mime", "foreverypart");
                    walk_cmds(out, script, block);
                }
                SieveCommand::Break => {
                    need(out, script, "foreverypart", "break");
                }
                SieveCommand::Return => {
                    need(out, script, "include", "return");
                }
                SieveCommand::ExtractText { variable, .. } => {
                    need(out, script, "mime", "extracttext");
                    need(out, script, "variables", "extracttext");
                    if !crate::sieve_ext::is_valid_variable_name(variable) {
                        out.push(diag(
                            SieveSeverity::Error,
                            format!("invalid variable name {variable:?}"),
                        ));
                    }
                }
                SieveCommand::If {
                    branches,
                    else_block,
                } => {
                    for (t, block) in branches {
                        walk_test(out, script, t);
                        walk_cmds(out, script, block);
                    }
                    if let Some(block) = else_block {
                        walk_cmds(out, script, block);
                    }
                }
                SieveCommand::Action(action) => match action {
                    SieveAction::Keep { flags } => {
                        if !flags.is_empty() {
                            need(out, script, "imap4flags", "keep :flags");
                        }
                    }
                    SieveAction::Discard => {}
                    SieveAction::FileInto {
                        folder,
                        flags,
                        copy,
                        create,
                        special_use,
                    } => {
                        need(out, script, "fileinto", "fileinto");
                        if !flags.is_empty() {
                            need(out, script, "imap4flags", "fileinto :flags");
                        }
                        if *copy {
                            need(out, script, "copy", ":copy");
                        }
                        if *create {
                            need(out, script, "mailbox", "fileinto :create");
                        }
                        if let Some(attr) = special_use {
                            need(out, script, "special-use", "fileinto :specialuse");
                            if !is_special_use_attribute(attr) {
                                out.push(diag(
                                    SieveSeverity::Error,
                                    format!("fileinto :specialuse {attr:?} is not a special-use attribute"),
                                ));
                            }
                        }
                        if folder.trim().is_empty() && special_use.is_none() {
                            out.push(diag(SieveSeverity::Error, "fileinto with empty folder"));
                        }
                    }
                    SieveAction::AddHeader { name, value, .. } => {
                        need(out, script, "editheader", "addheader");
                        if !is_header_field_name(name) {
                            out.push(diag(
                                SieveSeverity::Error,
                                format!("{name:?} is not a valid header field name"),
                            ));
                        }
                        if value.contains(['\r', '\n']) {
                            out.push(diag(
                                SieveSeverity::Error,
                                "addheader value contains a line break",
                            ));
                        }
                    }
                    SieveAction::DeleteHeader { name, .. } => {
                        need(out, script, "editheader", "deleteheader");
                        if !is_header_field_name(name) {
                            out.push(diag(
                                SieveSeverity::Error,
                                format!("{name:?} is not a valid header field name"),
                            ));
                        }
                    }
                    SieveAction::FlagVariable { variable, .. } => {
                        need(out, script, "imap4flags", "flag actions");
                        need(out, script, "variables", "flag variable form");
                        if !crate::sieve_ext::is_valid_variable_name(variable) {
                            out.push(diag(
                                SieveSeverity::Error,
                                format!("invalid variable name {variable:?}"),
                            ));
                        }
                    }
                    SieveAction::Redirect { address, copy } => {
                        if *copy {
                            need(out, script, "copy", ":copy");
                        }
                        if !crate::is_valid_email(address) {
                            out.push(diag(
                                SieveSeverity::Error,
                                format!("redirect address {address:?} is not a valid email"),
                            ));
                        }
                    }
                    SieveAction::Reject { enhanced, .. } => {
                        // reject and ereject are distinct
                        // capabilities (RFC 5429); one does not
                        // satisfy the other.
                        if *enhanced {
                            need(out, script, "ereject", "ereject");
                        } else {
                            need(out, script, "reject", "reject");
                        }
                    }
                    SieveAction::SetFlag(_)
                    | SieveAction::AddFlag(_)
                    | SieveAction::RemoveFlag(_) => {
                        need(out, script, "imap4flags", "flag actions");
                    }
                    SieveAction::Vacation {
                        days,
                        message,
                        from,
                        handle,
                        addresses,
                        ..
                    } => {
                        need(out, script, "vacation", "vacation");
                        if let Some(d) = days {
                            if *d == 0 || *d > 365 {
                                out.push(diag(
                                    SieveSeverity::Error,
                                    "vacation :days must be 1..=365",
                                ));
                            }
                        }
                        if message.trim().is_empty() {
                            out.push(diag(SieveSeverity::Error, "vacation with empty message"));
                        }
                        if let Some(from) = from {
                            if !crate::is_valid_email(from) {
                                out.push(diag(
                                    SieveSeverity::Error,
                                    format!("vacation :from {from:?} is not a valid email"),
                                ));
                            }
                        }
                        if let Some(handle) = handle {
                            if handle.trim().is_empty() {
                                out.push(diag(
                                    SieveSeverity::Error,
                                    "vacation :handle must not be empty",
                                ));
                            }
                        }
                        for address in addresses {
                            if !crate::is_valid_email(address) {
                                out.push(diag(
                                    SieveSeverity::Error,
                                    format!(
                                        "vacation :addresses entry {address:?} is not a valid email"
                                    ),
                                ));
                            }
                        }
                    }
                },
            }
        }
    }
    walk_cmds(&mut out, script, &script.commands);
    out
}

// ---------------- evaluator (local preview) ----------------

/// Caller-supplied facts the message model does not carry.
/// Envelope addresses are never guessed from headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SieveContext {
    pub envelope_from: Option<String>,
    pub envelope_to: Vec<String>,
    /// Raw message size for the `size` test; `None` estimates
    /// from subject + body + attachment metadata.
    pub size_bytes: Option<u64>,
    /// Clock for RFC 5260 `currentdate`; `None` makes the
    /// test false with a named diagnostic (the preview never
    /// reads a wall clock on its own, so a preview is
    /// reproducible and every currentdate in one evaluation
    /// sees the same instant, RFC 5260 section 5).
    pub now_unix: Option<i64>,
    /// Local zone offset (minutes east of UTC) for `date` /
    /// `currentdate` tests with neither `:zone` nor
    /// `:originalzone` (RFC 5260 4.1: the local time zone).
    /// `None` previews in UTC and says so in diagnostics;
    /// this crate carries no local-timezone database.
    pub local_zone_offset_minutes: Option<i32>,
    /// The zone offset the message's `Date` header originally
    /// carried, for `:originalzone`. The store keeps only the
    /// instant, so the caller supplies it; `None` makes an
    /// `:originalzone` test false with a named diagnostic
    /// rather than silently previewing in UTC.
    pub original_zone_offset_minutes: Option<i32>,
    /// Server capabilities for `ihave`; empty means the
    /// local supported set (named in diagnostics).
    pub capabilities: Vec<String>,
    /// Known mailboxes for `mailboxexists` / fileinto
    /// planning; empty = unknown, tests false by name.
    pub known_mailboxes: Vec<String>,
    /// Special-use attribute -> mailbox map.
    pub special_use_mailboxes: Vec<(String, String)>,
    /// Scanner scores as percents 0..=100; `None` = no
    /// scanner ran, spamtest/virustest false by name.
    pub spam_percent: Option<u32>,
    pub virus_percent: Option<u32>,
    /// Duplicate keys already seen (caller ledger snapshot
    /// as (key, seen_unix)); preview never mutates it.
    pub duplicate_seen: Vec<(String, i64)>,
    /// Included scripts by name for `include` preview.
    pub included_scripts: Vec<(String, String)>,
    /// Subaddress separator (RFC 5233; default '+').
    pub subaddress_separator: Option<char>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SieveOutcome {
    pub actions: Vec<SieveAction>,
    /// Final variables (RFC 5229) after evaluation.
    pub variables: Vec<(String, String)>,
    /// Duplicate keys the host should record (RFC 7352).
    pub duplicate_keys_to_record: Vec<String>,
    /// Header list after editheader actions, when any ran.
    pub edited_headers: Vec<(String, String)>,
    /// True when delivery to INBOX still happens implicitly
    /// (no explicit keep, nothing cancelled it).
    pub implicit_keep: bool,
    pub stopped: bool,
    pub diagnostics: Vec<String>,
}

impl SieveOutcome {
    pub fn describe(&self) -> Vec<String> {
        let mut lines: Vec<String> = self.actions.iter().map(|a| a.describe()).collect();
        if self.implicit_keep {
            lines.push("implicit keep (deliver to INBOX)".into());
        }
        lines
    }
}

fn fold(s: &str, comparator: &Comparator) -> String {
    match comparator {
        Comparator::Octet | Comparator::Unknown(_) | Comparator::AsciiNumeric => s.to_string(),
        Comparator::AsciiCasemap => s.to_ascii_lowercase(),
    }
}

/// Sieve `:matches` glob: `*` any run, `?` one octet (the
/// i;octet / i;ascii-casemap character definition, RFC 5228
/// 2.7.1), and backslash escapes the next octet (the RFC
/// names `\*`, `\?`, `\\`; other escaped octets match
/// themselves, as deployed servers treat them).
pub fn sieve_matches(pattern: &str, value: &str, comparator: &Comparator) -> bool {
    let pat = fold(pattern, comparator);
    let val = fold(value, comparator);
    let (pat, val) = (pat.as_bytes(), val.as_bytes());
    // Iterative glob with backtracking on the last '*'.
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut star_v): (Option<usize>, usize) = (None, 0);
    while v < val.len() {
        if p < pat.len() {
            match pat[p] {
                b'*' => {
                    star = Some(p);
                    star_v = v;
                    p += 1;
                    continue;
                }
                b'?' => {
                    p += 1;
                    v += 1;
                    continue;
                }
                b'\\' if p + 1 < pat.len() => {
                    if pat[p + 1] == val[v] {
                        p += 2;
                        v += 1;
                        continue;
                    }
                }
                c if c == val[v] => {
                    p += 1;
                    v += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some(s) => {
                p = s + 1;
                star_v += 1;
                v = star_v;
            }
            None => return false,
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

struct EvalState {
    vars: VariableStore,
    expand: bool,
    current_part: Option<MimePart>,
    duplicate_record: Vec<String>,
    included_once: Vec<String>,
    include_stack: Vec<String>,
    break_flag: bool,
    return_flag: bool,
    edited_headers: Vec<(String, String)>,
    headers_started: bool,
}

impl EvalState {
    fn expand_str(&self, value: &str) -> String {
        if self.expand {
            self.vars.expand(value)
        } else {
            value.to_string()
        }
    }
    fn expand_list(&self, values: &[String]) -> Vec<String> {
        values.iter().map(|v| self.expand_str(v)).collect()
    }
}

fn key_matches(
    values: &[String],
    keys: &[String],
    mt: MatchType,
    comparator: &Comparator,
    diagnostics: &mut Vec<String>,
    state: &mut EvalState,
) -> bool {
    let keys_owned = state.expand_list(keys);
    let keys: &[String] = &keys_owned;
    match mt {
        MatchType::Count(op) => {
            return crate::sieve_ext::count_matches(values.len(), op, keys);
        }
        MatchType::Value(op) => {
            return crate::sieve_ext::value_matches(
                values,
                op,
                keys,
                *comparator == Comparator::AsciiNumeric,
                *comparator == Comparator::AsciiCasemap,
            );
        }
        _ => {}
    }
    if mt == MatchType::Regex {
        // Leap-5: real local evaluation via crate::regex.
        // A pattern that does not compile, a value past the
        // preview bound, or a step-budget exhaustion is a
        // diagnostic plus false for that key — never a
        // substring approximation.
        let case_insensitive = !matches!(comparator, Comparator::Octet);
        let mut matched = false;
        for key in keys {
            match crate::regex::Regex::compile(key, case_insensitive) {
                Ok(regex) => {
                    for value in values {
                        match regex.is_match(value) {
                            Ok(true) => matched = true,
                            Ok(false) => {}
                            Err(e) => diagnostics
                                .push(format!(":regex preview limit: {e}; key treated as false")),
                        }
                    }
                }
                Err(e) => diagnostics.push(format!(
                    ":regex pattern {key:?} does not compile: {e}; key treated as false"
                )),
            }
        }
        return matched;
    }
    for value in values {
        for key in keys {
            let hit = match mt {
                MatchType::Contains => fold(value, comparator).contains(&fold(key, comparator)),
                MatchType::Is => {
                    if *comparator == Comparator::AsciiNumeric {
                        crate::sieve_ext::compare_values(value, key, true, false)
                            == std::cmp::Ordering::Equal
                    } else {
                        fold(value, comparator) == fold(key, comparator)
                    }
                }
                MatchType::Matches => {
                    match glob_captures(key, value, *comparator == Comparator::AsciiCasemap) {
                        Some(caps) => {
                            state.vars.set_match_vars(caps);
                            true
                        }
                        None => sieve_matches(key, value, comparator),
                    }
                }
                _ => false,
            };
            if hit {
                return true;
            }
        }
    }
    false
}

/// Header values this client actually holds. Unknown headers are
/// absent (so `exists` is honestly false), never fabricated.
fn header_values(msg: &Message, name: &str) -> Vec<String> {
    let addr = |a: &crate::Address| match &a.name {
        Some(n) => format!("{n} <{}>", a.email),
        None => a.email.clone(),
    };
    match name.to_ascii_lowercase().as_str() {
        "subject" => vec![msg.subject.clone()],
        // The store keeps the Date instant, not the raw
        // header; render it back as an RFC 5322 date-time in
        // UTC so exists/header/date agree. Unknown (0) is
        // honestly absent, never epoch-rendered.
        "date" => {
            if msg.date_unix == 0 {
                Vec::new()
            } else {
                vec![date_part_value(msg.date_unix, 0, DatePart::Std11)]
            }
        }
        "from" => vec![addr(&msg.from)],
        "to" => msg.to.iter().map(addr).collect(),
        "cc" => msg.cc.iter().map(addr).collect(),
        "bcc" => msg.bcc.iter().map(addr).collect(),
        "message-id" => msg
            .message_id_header
            .iter()
            .map(|id| format!("<{id}>"))
            .collect(),
        "list-id" => msg.list_id.iter().cloned().collect(),
        "list-unsubscribe" => msg.list_unsubscribe.iter().cloned().collect(),
        "content-type" => vec![if msg.attachments.is_empty() {
            "text/plain".to_string()
        } else {
            "multipart/mixed".to_string()
        }],
        _ => Vec::new(),
    }
}

fn address_values(msg: &Message, name: &str, part: AddressPart, separator: char) -> Vec<String> {
    let emails: Vec<String> = match name.to_ascii_lowercase().as_str() {
        "from" => vec![msg.from.email.clone()],
        "to" => msg.to.iter().map(|a| a.email.clone()).collect(),
        "cc" => msg.cc.iter().map(|a| a.email.clone()).collect(),
        "bcc" => msg.bcc.iter().map(|a| a.email.clone()).collect(),
        _ => Vec::new(),
    };
    emails
        .iter()
        .filter_map(|e| address_part_value(e, part, separator))
        .collect()
}

/// The `:all` / `:localpart` / `:domain` value of one address.
/// RFC 5228 2.7.4: a syntactically invalid address is not
/// matched by `:localpart`/`:domain` tests at all (it does not
/// produce an empty-string value). A quoted localpart may
/// contain `@`, so the split is at the last `@`.
fn address_part_value(email: &str, part: AddressPart, separator: char) -> Option<String> {
    if part == AddressPart::All {
        return Some(email.to_string());
    }
    let (local, domain) = email.rsplit_once('@')?;
    // A mailbox the shared parser accepts (quoted local part,
    // domain literal) always has address parts; the split at
    // the last '@' is exact because neither a named domain
    // nor a literal may contain '@'.
    if crate::mailbox::is_valid_mailbox(email) {
        return Some(match part {
            AddressPart::LocalPart => local.to_string(),
            AddressPart::Domain => domain.to_string(),
            AddressPart::User => subaddress_parts(local, separator).0,
            AddressPart::Detail => subaddress_parts(local, separator).1,
            AddressPart::All => unreachable!(),
        });
    }
    let domain_ok = !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    let local_ok = if local.len() >= 2 && local.starts_with('"') && local.ends_with('"') {
        !local[1..local.len() - 1]
            .chars()
            .any(|c| c.is_control() || c == '"')
    } else {
        crate::is_valid_email(email)
    };
    if !domain_ok || !local_ok {
        return None;
    }
    Some(match part {
        AddressPart::LocalPart => local.to_string(),
        AddressPart::Domain => domain.to_string(),
        AddressPart::User => subaddress_parts(local, separator).0,
        AddressPart::Detail => subaddress_parts(local, separator).1,
        AddressPart::All => unreachable!(),
    })
}

/// Render one RFC 5260 date-part of `unix` shifted into the
/// zone `offset_minutes` east of UTC. Pure arithmetic on the
/// civil calendar (no timezone database: offsets only).
pub fn date_part_value(unix: i64, offset_minutes: i32, part: DatePart) -> String {
    let shifted = unix.saturating_add(i64::from(offset_minutes) * 60);
    let days = shifted.div_euclid(86_400);
    let secs = shifted.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let zone = {
        let sign = if offset_minutes < 0 { '-' } else { '+' };
        let abs = offset_minutes.unsigned_abs();
        format!("{sign}{:02}{:02}", abs / 60, abs % 60)
    };
    match part {
        DatePart::Year => format!("{year:04}"),
        DatePart::Month => format!("{month:02}"),
        DatePart::Day => format!("{day:02}"),
        DatePart::Date => format!("{year:04}-{month:02}-{day:02}"),
        // Modified Julian Day: 1970-01-01 is MJD 40587.
        DatePart::Julian => format!("{}", days + 40_587),
        DatePart::Hour => format!("{hour:02}"),
        DatePart::Minute => format!("{minute:02}"),
        DatePart::Second => format!("{second:02}"),
        DatePart::Time => format!("{hour:02}:{minute:02}:{second:02}"),
        DatePart::Iso8601 => {
            // RFC 5260 4.2 restricted form: uppercase T, and a
            // zero offset is "Z", never "+00:00".
            if offset_minutes == 0 {
                format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
            } else {
                let sign = if offset_minutes < 0 { '-' } else { '+' };
                let abs = offset_minutes.unsigned_abs();
                format!(
                    "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{:02}:{:02}",
                    abs / 60,
                    abs % 60
                )
            }
        }
        DatePart::Std11 => {
            const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            // 1970-01-01 was a Thursday (weekday 4, Sunday=0).
            let weekday = (days + 4).rem_euclid(7) as usize;
            format!(
                "{}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} {zone}",
                WEEKDAYS[weekday],
                MONTHS[(month - 1) as usize]
            )
        }
        DatePart::Zone => zone,
        DatePart::Weekday => format!("{}", (days + 4).rem_euclid(7)),
    }
}

fn indexed(values: Vec<String>, index: &Option<IndexSpec>) -> Vec<String> {
    match index {
        Some(spec) => spec.select_vec(&values),
        None => values,
    }
}

fn part_header_values(state: &EvalState, msg: &Message, name: &str) -> Vec<String> {
    if let Some(part) = &state.current_part {
        let values = part.header_values(name);
        if !values.is_empty() {
            return values;
        }
        if name.eq_ignore_ascii_case("content-type") {
            return vec![part.content_type.clone()];
        }
    }
    header_values(msg, name)
}

fn eval_test(
    t: &SieveTest,
    msg: &Message,
    ctx: &SieveContext,
    diagnostics: &mut Vec<String>,
    state: &mut EvalState,
) -> bool {
    let separator = ctx.subaddress_separator.unwrap_or('+');
    match t {
        SieveTest::True => true,
        SieveTest::False => false,
        SieveTest::AllOf(ts) => {
            for t in ts {
                if !eval_test(t, msg, ctx, diagnostics, state) {
                    return false;
                }
            }
            true
        }
        SieveTest::AnyOf(ts) => {
            for t in ts {
                if eval_test(t, msg, ctx, diagnostics, state) {
                    return true;
                }
            }
            false
        }
        SieveTest::Not(t) => !eval_test(t, msg, ctx, diagnostics, state),
        SieveTest::Header {
            names,
            keys,
            match_type,
            comparator,
            index,
        } => {
            // :count counts across all named headers.
            if matches!(match_type, MatchType::Count(_)) {
                let all: Vec<String> = names
                    .iter()
                    .flat_map(|n| part_header_values(state, msg, n))
                    .collect();
                return key_matches(&all, keys, *match_type, comparator, diagnostics, state);
            }
            for n in names {
                let values = indexed(part_header_values(state, msg, n), index);
                if key_matches(&values, keys, *match_type, comparator, diagnostics, state) {
                    return true;
                }
            }
            false
        }
        SieveTest::Address {
            names,
            keys,
            match_type,
            comparator,
            part,
            index,
        } => {
            for n in names {
                let values = indexed(address_values(msg, n, *part, separator), index);
                if key_matches(&values, keys, *match_type, comparator, diagnostics, state) {
                    return true;
                }
            }
            false
        }
        SieveTest::Envelope {
            names,
            keys,
            match_type,
            comparator,
            part,
            index,
        } => {
            for n in names {
                let raw: Vec<String> = match n.to_ascii_lowercase().as_str() {
                    "from" => ctx.envelope_from.iter().cloned().collect(),
                    "to" => ctx.envelope_to.clone(),
                    _ => Vec::new(),
                };
                let values: Vec<String> = raw
                    .iter()
                    .filter_map(|e| address_part_value(e, *part, separator))
                    .collect();
                let values = indexed(values, index);
                if key_matches(&values, keys, *match_type, comparator, diagnostics, state) {
                    return true;
                }
            }
            false
        }
        SieveTest::Exists(names) => names
            .iter()
            .all(|n| !part_header_values(state, msg, n).is_empty()),
        SieveTest::Size { over, bytes } => {
            let size = ctx.size_bytes.unwrap_or_else(|| {
                (msg.subject.len()
                    + msg.body_text.len()
                    + msg
                        .attachments
                        .iter()
                        .map(|a| a.size_bytes as usize)
                        .sum::<usize>()) as u64
            });
            if *over {
                size > *bytes
            } else {
                size < *bytes
            }
        }
        SieveTest::Body {
            keys,
            match_type,
            comparator,
            transform,
        } => {
            if *transform == BodyTransform::Raw {
                diagnostics
                    .push("body :raw preview searches extracted text, not raw body octets".into());
            }
            let body = match &state.current_part {
                Some(part) => part.body.clone(),
                None => msg.body_text.clone(),
            };
            key_matches(&[body], keys, *match_type, comparator, diagnostics, state)
        }
        SieveTest::String {
            values,
            keys,
            match_type,
            comparator,
        } => {
            let values = state.expand_list(values);
            key_matches(&values, keys, *match_type, comparator, diagnostics, state)
        }
        SieveTest::Duplicate {
            handle,
            header,
            uniqueid,
            seconds,
            last,
        } => {
            let _ = last;
            let header_name = header.as_deref().unwrap_or("message-id");
            let header_value = header_values(msg, header_name).into_iter().next();
            let expanded_unique = uniqueid.as_ref().map(|u| state.expand_str(u));
            let Some(key) = duplicate_key(
                handle.as_deref(),
                expanded_unique.as_deref(),
                header_value.as_deref(),
            ) else {
                diagnostics
                    .push("duplicate test: no uniqueid/Message-ID locally; test is false".into());
                return false;
            };
            let window = seconds.unwrap_or(crate::sieve_ext::DEFAULT_DUPLICATE_SECONDS);
            let now = ctx.now_unix.unwrap_or(0);
            if ctx.now_unix.is_none() {
                diagnostics.push(
                    "duplicate test: no clock supplied; window check uses epoch, host ledger decides"
                        .into(),
                );
            }
            let seen = ctx.duplicate_seen.iter().any(|(k, seen_at)| {
                k == &key && now.saturating_sub(*seen_at) < window.min(i64::MAX as u64) as i64
            }) || state.duplicate_record.contains(&key);
            if !seen && !state.duplicate_record.contains(&key) {
                state.duplicate_record.push(key);
            }
            seen
        }
        SieveTest::SpamTest { percent, op, keys } => match ctx.spam_percent {
            Some(score) => {
                if !percent {
                    diagnostics.push(
                        "spamtest without :percent previews against the percent score".into(),
                    );
                }
                let keys = state.expand_list(keys);
                score_matches(score, *op, &keys, *percent)
            }
            None => {
                diagnostics.push("spamtest: no scanner score supplied; test is false".into());
                false
            }
        },
        SieveTest::VirusTest { op, keys } => match ctx.virus_percent {
            Some(score) => {
                let keys = state.expand_list(keys);
                score_matches(score, *op, &keys, true)
            }
            None => {
                diagnostics.push("virustest: no scanner score supplied; test is false".into());
                false
            }
        },
        SieveTest::Ihave(caps) => {
            let caps = state.expand_list(caps);
            if ctx.capabilities.is_empty() {
                diagnostics.push(
                    "ihave: no server capabilities supplied; local supported set used".into(),
                );
                let local: Vec<String> = KNOWN_CAPABILITIES.iter().map(|c| c.to_string()).collect();
                ihave_check(&local, &caps)
            } else {
                let missing = ihave_missing(&ctx.capabilities, &caps);
                if !missing.is_empty() {
                    diagnostics.push(format!(
                        "ihave: server does not advertise {}",
                        missing.join(", ")
                    ));
                }
                missing.is_empty()
            }
        }
        SieveTest::MailboxExists(names) => {
            let names = state.expand_list(names);
            if ctx.known_mailboxes.is_empty() {
                diagnostics.push("mailboxexists: no mailbox list supplied; test is false".into());
                return false;
            }
            mailbox_exists_check(&names, &ctx.known_mailboxes, &ctx.special_use_mailboxes)
        }
        SieveTest::Date {
            header,
            part,
            keys,
            match_type,
            comparator,
            zone_offset_minutes,
            original_zone,
            index,
        } => {
            let instant = match header {
                Some(name) if name.eq_ignore_ascii_case("date") => {
                    if msg.date_unix == 0 {
                        diagnostics.push(
                            "date test: message Date is unknown locally; test is false".into(),
                        );
                        return false;
                    }
                    msg.date_unix
                }
                Some(name) => {
                    diagnostics.push(format!(
                        "date test on {name:?}: only the Date header instant is retained locally; test is false in preview"
                    ));
                    return false;
                }
                None => match ctx.now_unix {
                    Some(now) => now,
                    None => {
                        diagnostics.push(
                            "currentdate test: no clock supplied to the preview; test is false"
                                .into(),
                        );
                        return false;
                    }
                },
            };
            let offset = if let Some(offset) = zone_offset_minutes {
                *offset
            } else if *original_zone {
                match ctx.original_zone_offset_minutes {
                    Some(offset) => offset,
                    None => {
                        diagnostics.push(
                            "date :originalzone: original Date zone is not retained locally and none was supplied; test is false in preview"
                                .into(),
                        );
                        return false;
                    }
                }
            } else {
                match ctx.local_zone_offset_minutes {
                    Some(offset) => offset,
                    None => {
                        diagnostics.push(
                            "date/currentdate preview has no local time zone; UTC used (RFC 5260 4.1 local zone on a server may differ)"
                                .into(),
                        );
                        0
                    }
                }
            };
            if !(-(23 * 60 + 59)..=(23 * 60 + 59)).contains(&offset) {
                diagnostics.push(format!(
                    "date test zone offset {offset} minutes is out of range; test is false"
                ));
                return false;
            }
            let value = date_part_value(instant, offset, *part);
            let values = indexed(vec![value], index);
            key_matches(&values, keys, *match_type, comparator, diagnostics, state)
        }
    }
}

fn message_mime_root(msg: &Message) -> MimePart {
    let mut children = vec![MimePart {
        content_type: "text/plain".into(),
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: msg.body_text.clone(),
        children: Vec::new(),
    }];
    for att in &msg.attachments {
        children.push(MimePart {
            content_type: if att.content_type.is_empty() {
                "application/octet-stream".into()
            } else {
                att.content_type.clone()
            },
            headers: vec![
                (
                    "Content-Type".into(),
                    if att.content_type.is_empty() {
                        "application/octet-stream".into()
                    } else {
                        att.content_type.clone()
                    },
                ),
                (
                    "Content-Disposition".into(),
                    format!("attachment; filename=\"{}\"", att.filename),
                ),
            ],
            body: String::new(),
            children: Vec::new(),
        });
    }
    MimePart {
        content_type: if msg.attachments.is_empty() {
            "text/plain".into()
        } else {
            "multipart/mixed".into()
        },
        headers: vec![
            ("Subject".into(), msg.subject.clone()),
            ("From".into(), msg.from.email.clone()),
        ],
        body: msg.body_text.clone(),
        children: if msg.attachments.is_empty() {
            Vec::new()
        } else {
            children
        },
    }
}

fn initial_headers(msg: &Message) -> Vec<(String, String)> {
    let mut out = vec![
        ("Subject".into(), msg.subject.clone()),
        ("From".into(), msg.from.email.clone()),
    ];
    for to in &msg.to {
        out.push(("To".into(), to.email.clone()));
    }
    if let Some(id) = &msg.message_id_header {
        out.push(("Message-ID".into(), format!("<{id}>")));
    }
    out
}

/// Preview what a script would do to one message, locally.
/// This never sends, files, or deletes anything.
pub fn evaluate_sieve(script: &SieveScript, msg: &Message, ctx: &SieveContext) -> SieveOutcome {
    fn expand_action(action: &SieveAction, state: &EvalState) -> SieveAction {
        let mut action = action.clone();
        match &mut action {
            SieveAction::FileInto { folder, .. } => *folder = state.expand_str(folder),
            SieveAction::Redirect { address, .. } => *address = state.expand_str(address),
            SieveAction::Reject { reason, .. } => *reason = state.expand_str(reason),
            SieveAction::AddHeader { name, value, .. } => {
                *name = state.expand_str(name);
                *value = state.expand_str(value);
            }
            SieveAction::DeleteHeader { name, keys, .. } => {
                *name = state.expand_str(name);
                *keys = state.expand_list(keys);
            }
            SieveAction::Vacation {
                subject, message, ..
            } => {
                if let Some(subject) = subject {
                    *subject = state.expand_str(subject);
                }
                *message = state.expand_str(message);
            }
            _ => {}
        }
        action
    }
    #[allow(clippy::too_many_arguments)]
    fn run(
        cmds: &[SieveCommand],
        msg: &Message,
        ctx: &SieveContext,
        out: &mut SieveOutcome,
        cancelled: &mut bool,
        explicit_keep: &mut bool,
        state: &mut EvalState,
    ) {
        for cmd in cmds {
            if out.stopped || state.break_flag || state.return_flag {
                return;
            }
            match cmd {
                SieveCommand::Require(_) => {}
                SieveCommand::Stop => out.stopped = true,
                SieveCommand::Break => state.break_flag = true,
                SieveCommand::Return => state.return_flag = true,
                SieveCommand::SetVariable {
                    name,
                    value,
                    modifiers,
                } => {
                    if let Err(e) = state.vars.set(name, value, modifiers) {
                        out.diagnostics.push(format!("set {name:?}: {e}"));
                    }
                }
                SieveCommand::ExtractText {
                    variable,
                    first,
                    modifiers,
                } => {
                    let text = match &state.current_part {
                        Some(part) => extract_text(part, *first),
                        None => {
                            out.diagnostics.push(
                                "extracttext outside foreverypart; variable left unchanged".into(),
                            );
                            continue;
                        }
                    };
                    if let Err(e) = state.vars.set(variable, &text, modifiers) {
                        out.diagnostics
                            .push(format!("extracttext {variable:?}: {e}"));
                    }
                }
                SieveCommand::Include {
                    name,
                    global,
                    optional,
                    once,
                } => {
                    let name = state.expand_str(name);
                    if *once && state.included_once.contains(&name) {
                        continue;
                    }
                    if state.include_stack.contains(&name)
                        || state.include_stack.len() >= crate::sieve_ext::MAX_INCLUDE_DEPTH
                    {
                        out.diagnostics
                            .push(format!("include {name:?}: cycle/depth refused"));
                        continue;
                    }
                    let Some((_, text)) = ctx.included_scripts.iter().find(|(n, _)| n == &name)
                    else {
                        if *optional {
                            out.diagnostics.push(format!(
                                "include {name:?}: not supplied, :optional skips it"
                            ));
                        } else {
                            out.diagnostics.push(format!(
                                "include {name:?}: script not supplied to preview{}; skipped by name",
                                if *global { " (global)" } else { "" }
                            ));
                        }
                        continue;
                    };
                    match parse_sieve(text) {
                        Ok(included) => {
                            state.included_once.push(name.clone());
                            state.include_stack.push(name);
                            run(
                                &included.commands,
                                msg,
                                ctx,
                                out,
                                cancelled,
                                explicit_keep,
                                state,
                            );
                            state.include_stack.pop();
                            // return ends the included script only.
                            state.return_flag = false;
                        }
                        Err(e) => out
                            .diagnostics
                            .push(format!("include {name:?}: parse error: {e}")),
                    }
                }
                SieveCommand::Foreverypart(block) => {
                    let parts = flatten_parts(&message_mime_root(msg));
                    let saved = state.current_part.clone();
                    for part in parts {
                        state.current_part = Some(part);
                        run(block, msg, ctx, out, cancelled, explicit_keep, state);
                        if state.break_flag {
                            state.break_flag = false;
                            break;
                        }
                        if out.stopped || state.return_flag {
                            break;
                        }
                    }
                    state.current_part = saved;
                }
                SieveCommand::Action(action) => {
                    let action = expand_action(action, state);
                    if matches!(action, SieveAction::Keep { .. }) {
                        *explicit_keep = true;
                    }
                    if action.cancels_implicit_keep() {
                        *cancelled = true;
                    }
                    if matches!(action, SieveAction::Vacation { .. }) {
                        out.diagnostics.push(
                            "vacation modelled only; this client does not send replies".into(),
                        );
                    }
                    if let SieveAction::FileInto {
                        folder,
                        create,
                        special_use,
                        ..
                    } = &action
                    {
                        if !ctx.known_mailboxes.is_empty() || special_use.is_some() {
                            match plan_fileinto(
                                folder,
                                *create,
                                special_use.as_deref(),
                                &ctx.known_mailboxes,
                                &ctx.special_use_mailboxes,
                            ) {
                                FileIntoPlan::Existing(_) => {}
                                FileIntoPlan::Create(name) => out.diagnostics.push(format!(
                                    "fileinto: mailbox {name:?} would be created (:create)"
                                )),
                                FileIntoPlan::Missing(name) => out.diagnostics.push(format!(
                                    "fileinto: mailbox {name:?} does not exist and no :create; server delivery would fail"
                                )),
                            }
                        }
                    }
                    match &action {
                        SieveAction::AddHeader { name, value, last } => {
                            if !state.headers_started {
                                state.edited_headers = initial_headers(msg);
                                state.headers_started = true;
                            }
                            match crate::sieve_ext::apply_edit_header(
                                &state.edited_headers,
                                &EditHeaderOp::Add {
                                    name: name.clone(),
                                    value: value.clone(),
                                    last: *last,
                                },
                            ) {
                                Ok(headers) => state.edited_headers = headers,
                                Err(e) => out.diagnostics.push(e),
                            }
                        }
                        SieveAction::DeleteHeader {
                            name,
                            index,
                            keys,
                            contains,
                        } => {
                            if !state.headers_started {
                                state.edited_headers = initial_headers(msg);
                                state.headers_started = true;
                            }
                            match crate::sieve_ext::apply_edit_header(
                                &state.edited_headers,
                                &EditHeaderOp::Delete {
                                    name: name.clone(),
                                    index: *index,
                                    keys: keys.clone(),
                                    contains: *contains,
                                    casemap: true,
                                },
                            ) {
                                Ok(headers) => state.edited_headers = headers,
                                Err(e) => out.diagnostics.push(e),
                            }
                        }
                        SieveAction::FlagVariable {
                            variable, flags, ..
                        } => {
                            let value = flags.join(" ");
                            if let Err(e) = state.vars.set(variable, &value, &[]) {
                                out.diagnostics.push(format!("flag variable: {e}"));
                            }
                        }
                        _ => {}
                    }
                    out.actions.push(action);
                }
                SieveCommand::If {
                    branches,
                    else_block,
                } => {
                    let mut taken = false;
                    for (test, block) in branches {
                        if eval_test(test, msg, ctx, &mut out.diagnostics, state) {
                            run(block, msg, ctx, out, cancelled, explicit_keep, state);
                            taken = true;
                            break;
                        }
                    }
                    if !taken {
                        if let Some(block) = else_block {
                            run(block, msg, ctx, out, cancelled, explicit_keep, state);
                        }
                    }
                }
            }
        }
    }
    let mut out = SieveOutcome::default();
    let (mut cancelled, mut explicit_keep) = (false, false);
    let mut state = EvalState {
        vars: VariableStore::new(),
        expand: script.requires.iter().any(|r| r == "variables"),
        current_part: None,
        duplicate_record: Vec::new(),
        included_once: Vec::new(),
        include_stack: Vec::new(),
        break_flag: false,
        return_flag: false,
        edited_headers: Vec::new(),
        headers_started: false,
    };
    run(
        &script.commands,
        msg,
        ctx,
        &mut out,
        &mut cancelled,
        &mut explicit_keep,
        &mut state,
    );
    out.implicit_keep = !cancelled && !explicit_keep;
    out.variables = state.vars.snapshot();
    out.duplicate_keys_to_record = state.duplicate_record;
    out.edited_headers = state.edited_headers;
    out
}

// ---------------- vacation reply planning (Leap-5) ----------------

/// Why a vacation reply must NOT be sent for a message.
/// The planner applies the RFC 5230/3834 suppression rules;
/// a planned reply becomes a real Outbox draft via
/// [`vacation_reply_draft`] (Leap-6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VacationSuppression {
    /// Incoming `Auto-Submitted` marks automated mail
    /// (RFC 3834): replying would loop. Carries the token.
    AutoSubmitted(String),
    /// List mail (`List-Id` / `List-Unsubscribe` present):
    /// never auto-reply to a list.
    ListMail,
    /// Sender looks automated (noreply / mailer-daemon / …).
    AutomatedSender(String),
    /// The sender is one of the account's own addresses.
    OwnAddress,
    /// A reply already went to this sender inside the
    /// `:days` window (RFC 5230 default 7 days).
    AlreadyReplied { days: u32, last_reply_unix: i64 },
    /// The vacation message text is empty.
    EmptyMessage,
    /// No usable sender address.
    NoSender,
}

impl std::fmt::Display for VacationSuppression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VacationSuppression::AutoSubmitted(t) => {
                write!(f, "auto-submitted ({t}); vacation reply suppressed")
            }
            VacationSuppression::ListMail => write!(f, "list mail; vacation reply suppressed"),
            VacationSuppression::AutomatedSender(from) => {
                write!(f, "automated sender {from}; vacation reply suppressed")
            }
            VacationSuppression::OwnAddress => {
                write!(f, "own address; vacation reply suppressed")
            }
            VacationSuppression::AlreadyReplied {
                days,
                last_reply_unix,
            } => write!(
                f,
                "already replied at {last_reply_unix}, inside the {days}-day window"
            ),
            VacationSuppression::EmptyMessage => write!(f, "vacation message is empty"),
            VacationSuppression::NoSender => write!(f, "message has no sender address"),
        }
    }
}

/// A vacation reply ready to hand to the normal send path.
/// Nothing here sends: the caller queues it like any draft,
/// and records the send time per sender for the `:days`
/// suppression window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationReplyDraft {
    pub to: String,
    pub subject: String,
    pub body: String,
    /// `In-Reply-To` / `References` values (angle brackets
    /// included), when the original carried a Message-ID.
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    /// Extra headers the send path must include verbatim
    /// (`Auto-Submitted: auto-replied`, RFC 3834/5230).
    pub headers: Vec<(String, String)>,
}

/// Local-parts that mark an automated sender for vacation
/// suppression (RFC 5230 section 4.5 guidance, conservative
/// set; matching is on the exact local-part, ASCII-folded,
/// with `.`/`-`/`_` separators normalised away).
const AUTOMATED_LOCAL_PARTS: &[&str] = &[
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
    "postmaster",
    "bounce",
    "bounces",
    "notifications",
    "notification",
    "automated",
    "auto-reply",
    "autoreply",
];

/// Plan a vacation reply for `msg` from a `vacation` action's
/// fields. `own_addresses` are the account's addresses;
/// `last_reply_unix` is when a vacation reply last went to
/// this sender (caller-owned state, never guessed). Honest
/// limit: the message model does not carry the incoming
/// `Auto-Submitted` header, so auto-reply-to-auto-reply loops
/// through that header cannot be detected here — list and
/// automated-sender suppression plus the `:days` window are
/// what this planner can prove.
pub fn plan_vacation_reply(
    days: Option<u32>,
    subject: Option<&str>,
    message: &str,
    msg: &Message,
    own_addresses: &[&str],
    last_reply_unix: Option<i64>,
    now_unix: i64,
) -> Result<VacationReplyDraft, VacationSuppression> {
    if message.trim().is_empty() {
        return Err(VacationSuppression::EmptyMessage);
    }
    let from = msg.from.email.trim();
    if from.is_empty() || !from.contains('@') {
        return Err(VacationSuppression::NoSender);
    }
    if let Some(auto) = &msg.auto_submitted {
        if auto.is_automated() {
            return Err(VacationSuppression::AutoSubmitted(
                auto.as_str().to_string(),
            ));
        }
    }
    if msg.list_id.is_some() || msg.list_unsubscribe.is_some() {
        return Err(VacationSuppression::ListMail);
    }
    if own_addresses
        .iter()
        .any(|own| own.trim().eq_ignore_ascii_case(from))
    {
        return Err(VacationSuppression::OwnAddress);
    }
    let local = from.split('@').next().unwrap_or("").to_ascii_lowercase();
    // Strip a subaddress tag (noreply+tag@) before matching.
    let local_base = local.split('+').next().unwrap_or("");
    if AUTOMATED_LOCAL_PARTS.contains(&local_base) {
        return Err(VacationSuppression::AutomatedSender(from.to_string()));
    }
    let days = days.unwrap_or(7).clamp(1, 365);
    if let Some(last) = last_reply_unix {
        if now_unix.saturating_sub(last) < i64::from(days) * 86_400 {
            return Err(VacationSuppression::AlreadyReplied {
                days,
                last_reply_unix: last,
            });
        }
    }
    let subject = match subject {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let original = msg.subject.trim();
            if original.is_empty() {
                "Re: (no subject)".to_string()
            } else if original.len() >= 3 && original[..3].eq_ignore_ascii_case("re:") {
                original.to_string()
            } else {
                format!("Re: {original}")
            }
        }
    };
    let in_reply_to = msg
        .message_id_header
        .as_ref()
        .map(|id| format!("<{}>", id.trim().trim_matches(['<', '>'])));
    let mut references: Vec<String> = msg
        .references
        .iter()
        .map(|id| format!("<{}>", id.trim().trim_matches(['<', '>'])))
        .collect();
    if let Some(id) = &in_reply_to {
        if !references.contains(id) {
            references.push(id.clone());
        }
    }
    Ok(VacationReplyDraft {
        to: from.to_string(),
        subject,
        body: message.trim().to_string(),
        in_reply_to,
        references,
        headers: vec![("Auto-Submitted".into(), "auto-replied".into())],
    })
}

/// Per-sender vacation-reply suppression ledger (Leap-6):
/// when a vacation reply last went to each sender, so the
/// RFC 5230 `:days` window survives restarts. Bounded
/// (4096 senders, entries older than a year pruned on
/// record); serializes as `sender<TAB>unix` lines like the
/// other store queues. Sender keys are ASCII-lowercased.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VacationLedger {
    entries: std::collections::BTreeMap<String, i64>,
}

pub const MAX_VACATION_LEDGER: usize = 4096;

impl VacationLedger {
    pub fn last_reply_unix(&self, sender: &str) -> Option<i64> {
        self.entries
            .get(&sender.trim().to_ascii_lowercase())
            .copied()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a queued/sent vacation reply. Prunes entries
    /// older than 365 days and, at the cap, the oldest.
    pub fn record(&mut self, sender: &str, now_unix: i64) {
        let key = sender.trim().to_ascii_lowercase();
        if key.is_empty() || key.len() > 320 || key.chars().any(|c| c.is_control()) {
            return;
        }
        self.entries
            .retain(|_, t| now_unix.saturating_sub(*t) < 365 * 86_400);
        self.entries.insert(key, now_unix);
        while self.entries.len() > MAX_VACATION_LEDGER {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, t)| *t)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
    }

    pub fn serialize(&self) -> String {
        self.entries
            .iter()
            .map(|(k, t)| format!("{k}\t{t}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Hostile-input safe: malformed/oversized lines dropped.
    pub fn deserialize(text: &str) -> VacationLedger {
        let mut ledger = VacationLedger::default();
        for line in text.lines().take(MAX_VACATION_LEDGER * 2) {
            let Some((sender, ts)) = line.split_once('\t') else {
                continue;
            };
            let sender = sender.trim().to_ascii_lowercase();
            if sender.is_empty()
                || sender.len() > 320
                || sender.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                continue;
            }
            if let Ok(t) = ts.trim().parse::<i64>() {
                if ledger.entries.len() < MAX_VACATION_LEDGER {
                    ledger.entries.insert(sender, t);
                }
            }
        }
        ledger
    }
}

/// Materialize a planned vacation reply as a compose draft
/// ready for the normal Outbox path (Leap-6): threading
/// headers carried, `Auto-Submitted: auto-replied` in
/// `extra_headers` so the built message declares itself.
/// The caller pushes it to the store drafts, queues it, and
/// records the sender in the [`VacationLedger`].
pub fn vacation_reply_draft(
    plan: &VacationReplyDraft,
    draft_id: &str,
    account_id: &str,
    now_unix: i64,
) -> ComposeDraft {
    let bare = |id: &str| id.trim().trim_matches(['<', '>']).to_string();
    let mut draft = ComposeDraft::new(draft_id, account_id, now_unix);
    draft.to = vec![plan.to.clone()];
    draft.subject = plan.subject.clone();
    draft.body = plan.body.clone();
    draft.in_reply_to = plan.in_reply_to.as_deref().map(bare);
    draft.references = plan.references.iter().map(|r| bare(r)).collect();
    draft.extra_headers = plan.headers.clone();
    draft
}

// ---------------- automatic vacation trigger (Leap-7) ----------------

/// Stored vacation (auto-reply) configuration: the local
/// equivalent of a server `vacation` action. The trigger
/// ([`run_vacation_trigger`]) fires it on newly arrived mail;
/// replies are queued to the Outbox, never sent directly, and
/// every RFC 5230/3834 suppression in [`plan_vacation_reply`]
/// still applies. Disabled by default; an empty `message`
/// never fires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationConfig {
    pub enabled: bool,
    /// RFC 5230 `:days` suppression window (clamped 1..=365).
    pub days: u32,
    pub subject: Option<String>,
    pub message: String,
    /// Fire only at/after this unix time (0 = no lower bound).
    /// Mail dated before it is backlog and never answered.
    pub from_unix: i64,
    /// Fire only before this unix time (0 = no upper bound).
    pub until_unix: i64,
    /// RFC 5230 `:addresses`: when non-empty, only mail
    /// addressed (To/Cc) to one of these gets a reply.
    pub addresses: Vec<String>,
}

impl Default for VacationConfig {
    fn default() -> Self {
        VacationConfig {
            enabled: false,
            days: 7,
            subject: None,
            message: String::new(),
            from_unix: 0,
            until_unix: 0,
            addresses: Vec::new(),
        }
    }
}

pub const MAX_VACATION_ADDRESSES: usize = 32;
pub const MAX_VACATION_TRIGGER_BATCH: usize = 100;

impl VacationConfig {
    /// Human-readable problems; empty means fireable shape
    /// (enabled/window are runtime state, not shape).
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.message.trim().is_empty() {
            problems.push("vacation message is empty".into());
        }
        if self.message.len() > 8192 {
            problems.push("vacation message over 8192 bytes".into());
        }
        if self
            .subject
            .as_deref()
            .is_some_and(|s| s.len() > 512 || s.chars().any(|c| c.is_control()))
        {
            problems.push("vacation subject too long or contains controls".into());
        }
        if self.from_unix != 0 && self.until_unix != 0 && self.until_unix <= self.from_unix {
            problems.push("vacation window ends before it starts".into());
        }
        if self.addresses.len() > MAX_VACATION_ADDRESSES {
            problems.push(format!(
                "more than {MAX_VACATION_ADDRESSES} vacation addresses"
            ));
        }
        for a in &self.addresses {
            if !a.contains('@')
                || a.len() > 320
                || a.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                problems.push(format!("vacation address {a:?} is not a usable address"));
            }
        }
        problems
    }

    /// Why the trigger cannot fire at `now_unix`, if so.
    pub fn inactive_reason(&self, now_unix: i64) -> Option<String> {
        if !self.enabled {
            return Some("vacation replies are disabled".into());
        }
        if self.from_unix != 0 && now_unix < self.from_unix {
            return Some("vacation window has not started".into());
        }
        if self.until_unix != 0 && now_unix >= self.until_unix {
            return Some("vacation window has ended".into());
        }
        let problems = self.validate();
        if !problems.is_empty() {
            return Some(problems.join("; "));
        }
        None
    }

    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    }
    fn unesc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some(other) => out.push(other),
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Line format like the other store queues; hostile-input
    /// safe on read (unknown/malformed lines dropped, caps
    /// enforced, never panics).
    pub fn serialize(&self) -> String {
        let mut lines = vec![
            format!("enabled\t{}", u8::from(self.enabled)),
            format!("days\t{}", self.days.clamp(1, 365)),
            format!("from\t{}", self.from_unix),
            format!("until\t{}", self.until_unix),
            format!("message\t{}", Self::esc(&self.message)),
        ];
        if let Some(subject) = &self.subject {
            lines.push(format!("subject\t{}", Self::esc(subject)));
        }
        for a in self.addresses.iter().take(MAX_VACATION_ADDRESSES) {
            lines.push(format!("address\t{}", Self::esc(a)));
        }
        lines.join("\n")
    }

    pub fn deserialize(text: &str) -> VacationConfig {
        let mut cfg = VacationConfig::default();
        for line in text.lines().take(128) {
            let Some((key, value)) = line.split_once('\t') else {
                continue;
            };
            match key {
                "enabled" => cfg.enabled = value.trim() == "1",
                "days" => {
                    if let Ok(d) = value.trim().parse::<u32>() {
                        cfg.days = d.clamp(1, 365);
                    }
                }
                "from" => cfg.from_unix = value.trim().parse().unwrap_or(0),
                "until" => cfg.until_unix = value.trim().parse().unwrap_or(0),
                "message" => cfg.message = Self::unesc(value).chars().take(8192).collect(),
                "subject" => {
                    let s = Self::unesc(value);
                    cfg.subject = if s.trim().is_empty() {
                        None
                    } else {
                        Some(s.chars().take(512).collect())
                    };
                }
                "address" => {
                    let a = Self::unesc(value).trim().to_string();
                    if a.contains('@') && cfg.addresses.len() < MAX_VACATION_ADDRESSES {
                        cfg.addresses.push(a);
                    }
                }
                _ => {}
            }
        }
        cfg
    }
}

/// Editable form model for the local vacation reply (the GUI
/// surface Leap-7 left owed). Dates are whole UTC days typed
/// as `YYYY-MM-DD` (empty = unbounded); saving rewrites the
/// window to UTC midnights, which the dialog notice states.
/// `days` is the RFC 5230 `:days` suppression window as text;
/// `addresses` is the `:addresses` list as comma/semicolon/
/// newline-separated text. Conversion is strict: impossible
/// calendar dates (2026-02-29), out-of-range days, and
/// unusable addresses are refused by name, never clamped.
/// A disabled form may save with an empty message (a draft
/// for later); an enabled one must pass
/// [`VacationConfig::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationForm {
    pub enabled: bool,
    pub subject: String,
    pub message: String,
    pub from_date: String,
    pub until_date: String,
    pub days: String,
    pub addresses: String,
}

/// Days from civil date (Howard Hinnant's algorithm), the
/// inverse of [`civil_from_days`]. Pure arithmetic, no deps.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// `YYYY-MM-DD` (UTC) for a unix time, `""` for 0 (unbounded).
fn vacation_date_text(unix: i64) -> String {
    if unix == 0 {
        return String::new();
    }
    let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

/// Strict `YYYY-MM-DD` to unix midnight UTC; empty is 0.
/// Real-calendar check via round-trip, so 2026-02-29 and
/// 2026-04-31 are refused rather than rolled over.
fn vacation_date_unix(value: &str, label: &str) -> Result<i64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(0);
    }
    let parts: Vec<&str> = value.split('-').collect();
    let shape_ok = parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
    if !shape_ok {
        return Err(format!(
            "vacation {label} date {value:?} must be YYYY-MM-DD"
        ));
    }
    let year: i64 = parts[0].parse().unwrap_or(0);
    let month: u32 = parts[1].parse().unwrap_or(0);
    let day: u32 = parts[2].parse().unwrap_or(0);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!(
            "vacation {label} date {value:?} is not a real calendar date"
        ));
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return Err(format!(
            "vacation {label} date {value:?} is not a real calendar date"
        ));
    }
    Ok(days * 86_400)
}

impl VacationForm {
    pub fn from_config(config: &VacationConfig) -> VacationForm {
        VacationForm {
            enabled: config.enabled,
            subject: config.subject.clone().unwrap_or_default(),
            message: config.message.clone(),
            from_date: vacation_date_text(config.from_unix),
            until_date: vacation_date_text(config.until_unix),
            days: config.days.clamp(1, 365).to_string(),
            addresses: config.addresses.join(", "),
        }
    }

    pub fn to_config(&self) -> Result<VacationConfig, String> {
        let days_text = self.days.trim();
        let days: u32 = days_text.parse().map_err(|_| {
            format!("vacation repeat window {days_text:?} must be a whole number of days")
        })?;
        if !(1..=365).contains(&days) {
            return Err(format!(
                "vacation repeat window {days} days is outside 1..=365"
            ));
        }
        let mut addresses: Vec<String> = Vec::new();
        for raw in self.addresses.split([',', ';', '\n']) {
            let address = raw.trim().to_string();
            if address.is_empty() {
                continue;
            }
            if !addresses
                .iter()
                .any(|a: &String| a.eq_ignore_ascii_case(&address))
            {
                addresses.push(address);
            }
        }
        let subject = self.subject.trim().to_string();
        let config = VacationConfig {
            enabled: self.enabled,
            days,
            subject: (!subject.is_empty()).then_some(subject),
            message: self.message.clone(),
            from_unix: vacation_date_unix(&self.from_date, "from")?,
            until_unix: vacation_date_unix(&self.until_date, "until")?,
            addresses,
        };
        // An enabled reply must be fireable as-is; a disabled
        // draft may still be missing its message, but every
        // other shape problem is refused now, not at fire time.
        let problems: Vec<String> = config
            .validate()
            .into_iter()
            .filter(|p| self.enabled || p != "vacation message is empty")
            .collect();
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(problems.join("; "))
        }
    }

    /// One-line status for the dialog/status bar at `now_unix`.
    pub fn summary(&self, now_unix: i64) -> String {
        match self.to_config() {
            Err(problem) => format!("Local vacation reply cannot be saved: {problem}"),
            Ok(config) => match config.inactive_reason(now_unix) {
                Some(reason) => format!("Local vacation reply saved; {reason}"),
                None => format!(
                    "Local vacation reply on: replies queue to the Outbox, at most once per sender every {} day(s)",
                    config.days
                ),
            },
        }
    }
}

/// Outcome of one automatic-trigger pass. `queued` drafts are
/// returned separately by [`run_vacation_trigger`]; this
/// report names every decision so a host/GUI can show it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VacationTriggerReport {
    /// Set when the whole pass did nothing (disabled/window/
    /// invalid config); per-message lists are then empty.
    pub inactive: Option<String>,
    /// (message id, recipient) pairs queued this pass.
    pub queued: Vec<(String, String)>,
    /// (message id, suppression reason) pairs refused.
    pub suppressed: Vec<(String, String)>,
    /// Messages skipped without a plan attempt: backlog dated
    /// before the window, future-dated beyond clock skew, or
    /// not addressed to a configured `:addresses` entry.
    pub skipped: usize,
    /// True when the batch cap cut the pass short; the host
    /// should run again (ledger makes re-runs idempotent).
    pub truncated: bool,
}

/// Fire the stored vacation config over newly arrived mail
/// (Leap-7, closing the Leap-6 "no automatic trigger" gap
/// locally). Bounded to [`MAX_VACATION_TRIGGER_BATCH`]
/// messages per pass; each queued reply records the sender in
/// `ledger` immediately, so re-running over the same mail
/// suppresses instead of double-replying. Returns compose
/// drafts for the caller to push + queue to the Outbox —
/// nothing is sent here. `draft_id` mints unique draft ids.
pub fn run_vacation_trigger(
    config: &VacationConfig,
    messages: &[Message],
    own_addresses: &[&str],
    ledger: &mut VacationLedger,
    account_id: &str,
    now_unix: i64,
    mut draft_id: impl FnMut() -> String,
) -> (Vec<ComposeDraft>, VacationTriggerReport) {
    let mut report = VacationTriggerReport::default();
    if let Some(reason) = config.inactive_reason(now_unix) {
        report.inactive = Some(reason);
        return (Vec::new(), report);
    }
    let mut drafts = Vec::new();
    for msg in messages.iter().take(MAX_VACATION_TRIGGER_BATCH) {
        // Backlog from before the window and implausibly
        // future-dated mail are never auto-answered.
        if (config.from_unix != 0 && msg.date_unix < config.from_unix)
            || msg.date_unix > now_unix.saturating_add(86_400)
        {
            report.skipped += 1;
            continue;
        }
        if !config.addresses.is_empty() {
            let addressed = msg.to.iter().chain(msg.cc.iter()).any(|a| {
                config
                    .addresses
                    .iter()
                    .any(|want| want.trim().eq_ignore_ascii_case(a.email.trim()))
            });
            if !addressed {
                report.skipped += 1;
                continue;
            }
        }
        let last = ledger.last_reply_unix(&msg.from.email);
        match plan_vacation_reply(
            Some(config.days),
            config.subject.as_deref(),
            &config.message,
            msg,
            own_addresses,
            last,
            now_unix,
        ) {
            Ok(plan) => {
                let id = draft_id();
                drafts.push(vacation_reply_draft(&plan, &id, account_id, now_unix));
                ledger.record(&plan.to, now_unix);
                report.queued.push((msg.id.clone(), plan.to));
            }
            Err(suppressed) => {
                report
                    .suppressed
                    .push((msg.id.clone(), suppressed.to_string()));
            }
        }
    }
    report.truncated = messages.len() > MAX_VACATION_TRIGGER_BATCH;
    (drafts, report)
}

// ---------------- generation from local rules ----------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeneratedSieve {
    pub script: String,
    /// Everything that could not be expressed server-side, named
    /// per rule. Non-empty means the script is NOT equivalent to
    /// the local rules; the caller must surface this.
    pub unmapped: Vec<String>,
}

pub(crate) fn sieve_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn condition_test(c: &Condition) -> Option<String> {
    match c {
        Condition::FromContains(n) => Some(format!("header :contains \"From\" {}", sieve_quote(n))),
        Condition::ToContains(n) => Some(format!(
            "header :contains [\"To\", \"Cc\"] {}",
            sieve_quote(n)
        )),
        Condition::SubjectContains(n) => {
            Some(format!("header :contains \"Subject\" {}", sieve_quote(n)))
        }
        Condition::BodyContains(n) => Some(format!("body :contains {}", sieve_quote(n))),
        Condition::FromDomain(n) => Some(format!(
            "address :domain :is \"From\" {}",
            sieve_quote(n.trim().trim_start_matches('@'))
        )),
        Condition::AttachmentNameContains(n) => Some(format!(
            "header :contains \"Content-Disposition\" {}",
            sieve_quote(n)
        )),
        // No core Sieve equivalent: attachment presence, local
        // read/flagged state, labels, and dates are client state
        // (or need extensions we do not generate). Reported.
        Condition::HasAttachment
        | Condition::IsUnread
        | Condition::IsFlagged
        | Condition::LabelContains(_)
        | Condition::DateBefore(_)
        | Condition::DateAfter(_) => None,
    }
}

fn label_keyword(label: &str) -> String {
    let mut kw = String::from("$");
    for c in label.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            kw.push(c);
        } else if c == ' ' {
            kw.push('_');
        }
    }
    if kw.len() == 1 {
        kw.push_str("label");
    }
    kw
}

/// Generate a Sieve script from local rules. `folder_name`
/// resolves a local folder id to its server (IMAP) name; an
/// unresolvable move is reported, never guessed.
pub fn rules_to_sieve(
    rules: &[Rule],
    folder_name: impl Fn(&str) -> Option<String>,
) -> GeneratedSieve {
    let mut requires: Vec<&str> = Vec::new();
    let mut body = String::new();
    let mut unmapped = Vec::new();
    let need = |cap: &'static str, requires: &mut Vec<&'static str>| {
        if !requires.contains(&cap) {
            requires.push(cap);
        }
    };
    for rule in rules {
        if !rule.enabled {
            unmapped.push(format!("rule {:?}: disabled, skipped", rule.name));
            continue;
        }
        let mut tests: Vec<String> = Vec::new();
        let mut rule_unmapped = false;
        for cond in &rule.conditions {
            match condition_test(cond) {
                Some(t) => {
                    if matches!(cond, Condition::BodyContains(_)) {
                        need("body", &mut requires);
                    }
                    tests.push(t);
                }
                None => {
                    unmapped.push(format!(
                        "rule {:?}: condition {:?} has no generated Sieve equivalent",
                        rule.name,
                        cond.describe()
                    ));
                    rule_unmapped = true;
                }
            }
        }
        // In All mode dropping a condition would widen matching,
        // so the whole rule is skipped. In Any mode dropping one
        // narrows it; still reported above, rule kept.
        if tests.is_empty() || (rule_unmapped && rule.mode == MatchMode::All) {
            if !tests.is_empty() {
                unmapped.push(format!(
                    "rule {:?}: skipped whole (all-conditions rule with unmappable part)",
                    rule.name
                ));
            }
            continue;
        }
        let test_expr = if tests.len() == 1 {
            tests.remove(0)
        } else {
            let joiner = match rule.mode {
                MatchMode::All => "allof",
                MatchMode::Any => "anyof",
            };
            format!("{joiner}({})", tests.join(", "))
        };
        let mut actions: Vec<String> = Vec::new();
        for action in &rule.actions {
            match action {
                RuleAction::MoveToFolder(fid) => match folder_name(fid) {
                    Some(name) => {
                        need("fileinto", &mut requires);
                        actions.push(format!("fileinto {};", sieve_quote(&name)));
                    }
                    None => unmapped.push(format!(
                        "rule {:?}: folder {fid:?} has no known server name",
                        rule.name
                    )),
                },
                RuleAction::MoveToTrash => {
                    need("fileinto", &mut requires);
                    actions.push("fileinto \"Trash\";".into());
                }
                RuleAction::MoveToArchive => {
                    need("fileinto", &mut requires);
                    actions.push("fileinto \"Archive\";".into());
                }
                RuleAction::MarkRead => {
                    need("imap4flags", &mut requires);
                    actions.push("addflag \"\\\\Seen\";".into());
                }
                RuleAction::MarkUnread => {
                    need("imap4flags", &mut requires);
                    actions.push("removeflag \"\\\\Seen\";".into());
                }
                RuleAction::Flag => {
                    need("imap4flags", &mut requires);
                    actions.push("addflag \"\\\\Flagged\";".into());
                }
                RuleAction::Unflag => {
                    need("imap4flags", &mut requires);
                    actions.push("removeflag \"\\\\Flagged\";".into());
                }
                RuleAction::AddLabel(label) => {
                    need("imap4flags", &mut requires);
                    actions.push(format!("addflag {};", sieve_quote(&label_keyword(label))));
                }
            }
        }
        if actions.is_empty() {
            unmapped.push(format!(
                "rule {:?}: no mappable actions, skipped",
                rule.name
            ));
            continue;
        }
        if rule.stop_processing {
            actions.push("stop;".into());
        }
        body.push_str(&format!(
            "# {}\nif {test_expr} {{\n",
            rule.name.replace(['\n', '\r'], " ")
        ));
        for a in &actions {
            body.push_str(&format!("    {a}\n"));
        }
        body.push_str("}\n");
    }
    let mut script = String::from("# Generated by Crabby Mail from local rules.\n");
    if !requires.is_empty() {
        requires.sort_unstable();
        let list: Vec<String> = requires.iter().map(|r| sieve_quote(r)).collect();
        script.push_str(&format!("require [{}];\n", list.join(", ")));
    }
    script.push_str(&body);
    GeneratedSieve { script, unmapped }
}

// ---------------- ManageSieve (RFC 5804) framing ----------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManageSieveCaps {
    pub implementation: Option<String>,
    pub sasl: Vec<String>,
    pub sieve_capabilities: Vec<String>,
    pub starttls: bool,
    pub version: Option<String>,
    pub notify: Vec<String>,
    pub owner: Option<String>,
    /// `MAXREDIRECTS` (RFC 5804 section 2.4): server cap on
    /// redirect actions per script, when advertised.
    pub max_redirects: Option<u32>,
    /// `LANGUAGE` capability values (RFC 5804 section 2.4):
    /// languages the server can use in response text.
    pub language: Vec<String>,
}

fn unquote(s: &str) -> Option<String> {
    let s = s.trim();
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n) => out.push(n),
                None => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Parse the greeting / `CAPABILITY` reply lines. Unknown
/// capabilities are ignored (RFC 5804 section 2.4), not errors.
pub fn parse_managesieve_capabilities(text: &str) -> ManageSieveCaps {
    let mut caps = ManageSieveCaps::default();
    for line in text.lines() {
        let line = line.trim();
        // Split `"NAME" "value"` honouring the first quoted token.
        let Some(rest) = line.strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else { continue };
        let name = rest[..end].to_ascii_uppercase();
        let value = unquote(rest[end + 1..].trim());
        match name.as_str() {
            "IMPLEMENTATION" => caps.implementation = value,
            "SASL" => {
                caps.sasl = value
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|s| s.to_ascii_uppercase())
                    .collect()
            }
            "SIEVE" => {
                caps.sieve_capabilities = value
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            }
            "STARTTLS" => caps.starttls = true,
            "VERSION" => caps.version = value,
            "NOTIFY" => {
                caps.notify = value
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect()
            }
            "OWNER" => caps.owner = value,
            "MAXREDIRECTS" => caps.max_redirects = value.and_then(|v| v.trim().parse::<u32>().ok()),
            "LANGUAGE" => {
                caps.language = value
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect()
            }
            _ => {}
        }
    }
    caps
}

/// RFC 5804 script names: no controls, quotes, backslash, or
/// path separators; bounded. Refusing beats escaping a name the
/// server would interpret differently.
pub fn validate_script_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > 128 {
        return Err("script name must be 1..=128 characters".into());
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | '/' | '\0'))
    {
        return Err("script name contains a forbidden character".into());
    }
    Ok(())
}

fn quoted_arg(name: &str) -> Result<String, String> {
    validate_script_name(name)?;
    Ok(sieve_quote(name))
}

pub fn managesieve_capability_command() -> String {
    "CAPABILITY\r\n".into()
}
pub fn managesieve_starttls_command() -> String {
    "STARTTLS\r\n".into()
}
pub fn managesieve_logout_command() -> String {
    "LOGOUT\r\n".into()
}
pub fn managesieve_noop_command() -> String {
    "NOOP\r\n".into()
}
pub fn managesieve_listscripts_command() -> String {
    "LISTSCRIPTS\r\n".into()
}

/// SASL PLAIN initial response. The caller owns the credential
/// and the TLS channel; this only frames it. Never log the result.
pub fn managesieve_authenticate_plain_command(username: &str, password: &str) -> String {
    let mut raw = Vec::with_capacity(username.len() + password.len() + 2);
    raw.push(0);
    raw.extend_from_slice(username.as_bytes());
    raw.push(0);
    raw.extend_from_slice(password.as_bytes());
    format!("AUTHENTICATE \"PLAIN\" \"{}\"\r\n", base64_encode(&raw))
}

/// `PUTSCRIPT "name" {n+}` + literal. The non-synchronizing
/// literal form is what RFC 5804 examples use; the byte count is
/// exact (UTF-8 bytes, not chars).
pub fn managesieve_putscript_command(name: &str, script: &str) -> Result<String, String> {
    if script.len() > MAX_SIEVE_SCRIPT_BYTES {
        return Err("script exceeds 256 KiB bound".into());
    }
    Ok(format!(
        "PUTSCRIPT {} {{{}+}}\r\n{}",
        quoted_arg(name)?,
        script.len(),
        script
    ))
}

pub fn managesieve_checkscript_command(script: &str) -> Result<String, String> {
    if script.len() > MAX_SIEVE_SCRIPT_BYTES {
        return Err("script exceeds 256 KiB bound".into());
    }
    Ok(format!("CHECKSCRIPT {{{}+}}\r\n{}", script.len(), script))
}

pub fn managesieve_getscript_command(name: &str) -> Result<String, String> {
    Ok(format!("GETSCRIPT {}\r\n", quoted_arg(name)?))
}
pub fn managesieve_setactive_command(name: &str) -> Result<String, String> {
    // Empty name deactivates all scripts (RFC 5804 section 2.8).
    if name.is_empty() {
        return Ok("SETACTIVE \"\"\r\n".into());
    }
    Ok(format!("SETACTIVE {}\r\n", quoted_arg(name)?))
}
pub fn managesieve_deletescript_command(name: &str) -> Result<String, String> {
    Ok(format!("DELETESCRIPT {}\r\n", quoted_arg(name)?))
}
pub fn managesieve_renamescript_command(old: &str, new: &str) -> Result<String, String> {
    Ok(format!(
        "RENAMESCRIPT {} {}\r\n",
        quoted_arg(old)?,
        quoted_arg(new)?
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManageSieveStatus {
    Ok,
    No,
    Bye,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManageSieveResponse {
    pub status: ManageSieveStatus,
    /// Parenthesized response code, e.g. `QUOTA/MAXSIZE`,
    /// `NONEXISTENT`, `ALREADYEXISTS`, `ACTIVE`, `TRYLATER`.
    pub code: Option<String>,
    pub message: String,
}

/// Parse a final `OK`/`NO`/`BYE` line (with optional code).
pub fn parse_managesieve_response(line: &str) -> Option<ManageSieveResponse> {
    let line = line.trim();
    let (status, rest) = if let Some(r) = strip_word(line, "OK") {
        (ManageSieveStatus::Ok, r)
    } else if let Some(r) = strip_word(line, "NO") {
        (ManageSieveStatus::No, r)
    } else if let Some(r) = strip_word(line, "BYE") {
        (ManageSieveStatus::Bye, r)
    } else {
        return None;
    };
    let rest = rest.trim();
    let (code, message) = if let Some(after) = rest.strip_prefix('(') {
        match after.find(')') {
            Some(end) => (
                Some(after[..end].trim().to_ascii_uppercase()),
                after[end + 1..].trim().to_string(),
            ),
            None => (None, rest.to_string()),
        }
    } else {
        (None, rest.to_string())
    };
    Some(ManageSieveResponse {
        status,
        code,
        message: unquote(&message).unwrap_or(message),
    })
}

fn strip_word<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    let head = line.get(..word.len())?;
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    let rest = &line[word.len()..];
    if rest.is_empty() || rest.starts_with([' ', '\t', '(']) {
        Some(rest)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManageSieveScriptInfo {
    pub name: String,
    pub active: bool,
}

/// Parse `LISTSCRIPTS` reply lines (`"name"` / `"name" ACTIVE`),
/// stopping at the final OK/NO/BYE line.
pub fn parse_managesieve_listscripts(text: &str) -> Vec<ManageSieveScriptInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if parse_managesieve_response(line).is_some() {
            break;
        }
        let Some(rest) = line.strip_prefix('"') else {
            continue;
        };
        // Find the closing quote honouring backslash escapes.
        let mut name = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        let mut tail = String::new();
        while let Some(c) = chars.next() {
            if closed {
                tail.push(c);
            } else if c == '\\' {
                if let Some(n) = chars.next() {
                    name.push(n);
                }
            } else if c == '"' {
                closed = true;
            } else {
                name.push(c);
            }
        }
        if closed && !name.is_empty() && out.len() < 1024 {
            out.push(ManageSieveScriptInfo {
                name,
                active: tail.trim().eq_ignore_ascii_case("ACTIVE"),
            });
        }
    }
    out
}

// ---------------- ManageSieve transport session (Leap-6) ----------------

/// Bounds for a hostile/broken ManageSieve server.
pub const MAX_MANAGESIEVE_LINE: usize = 8192;
pub const MAX_MANAGESIEVE_REPLY_LINES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManageSieveError {
    /// Transport read/write failed (message only, no secrets).
    Io(String),
    /// Server answered NO/BYE; carries code + message.
    Server(ManageSieveResponse),
    /// Reply did not follow RFC 5804 framing.
    Protocol(String),
    /// Refused locally before anything was sent (plaintext
    /// auth, closed session, invalid script name, oversize).
    Refused(String),
}

impl std::fmt::Display for ManageSieveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManageSieveError::Io(m) => write!(f, "managesieve io: {m}"),
            ManageSieveError::Server(r) => {
                write!(
                    f,
                    "managesieve server {:?} {:?}: {}",
                    r.status, r.code, r.message
                )
            }
            ManageSieveError::Protocol(m) => write!(f, "managesieve protocol: {m}"),
            ManageSieveError::Refused(m) => write!(f, "managesieve refused: {m}"),
        }
    }
}
impl std::error::Error for ManageSieveError {}

type MsResult<T> = Result<T, ManageSieveError>;

/// A ManageSieve (RFC 5804) session over any byte stream.
/// The host owns connecting (port 4190) and TLS: construct
/// with `secure = true` only over an established TLS (or
/// otherwise trusted) channel — SASL PLAIN is refused on a
/// plaintext channel, never sent and then regretted.
/// STARTTLS flow: [`Self::starttls`], then
/// [`Self::into_inner`], wrap the socket in TLS, and
/// [`Self::resume_after_tls`] (the server re-issues its
/// greeting/capabilities inside TLS, RFC 5804 section 2.2).
pub struct ManageSieveSession<S: std::io::Read + std::io::Write> {
    stream: S,
    buf: Vec<u8>,
    caps: ManageSieveCaps,
    secure: bool,
    closed: bool,
}

impl<S: std::io::Read + std::io::Write> ManageSieveSession<S> {
    /// Read the greeting (capability lines + final OK).
    pub fn connect(stream: S, secure: bool) -> MsResult<Self> {
        let mut session = ManageSieveSession {
            stream,
            buf: Vec::new(),
            caps: ManageSieveCaps::default(),
            secure,
            closed: false,
        };
        let (lines, resp) = session.read_reply()?;
        session.expect_ok(resp)?;
        session.caps = parse_managesieve_capabilities(&lines.join("\n"));
        Ok(session)
    }

    /// After a successful STARTTLS + TLS wrap: read the fresh
    /// greeting. The channel is secure by construction.
    pub fn resume_after_tls(stream: S) -> MsResult<Self> {
        Self::connect(stream, true)
    }

    pub fn capabilities(&self) -> &ManageSieveCaps {
        &self.caps
    }
    pub fn is_secure(&self) -> bool {
        self.secure
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn into_inner(self) -> S {
        self.stream
    }

    fn fill(&mut self) -> MsResult<bool> {
        let mut chunk = [0u8; 4096];
        match self.stream.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) => Err(ManageSieveError::Io(e.to_string())),
        }
    }

    /// One CRLF/LF-terminated line, bounded. `Ok(None)` = EOF
    /// with nothing buffered.
    fn read_line(&mut self) -> MsResult<Option<String>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                if pos > MAX_MANAGESIEVE_LINE {
                    return Err(ManageSieveError::Protocol("reply line too long".into()));
                }
                let raw: Vec<u8> = self.buf.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&raw);
                return Ok(Some(text.trim_end_matches(['\r', '\n']).to_string()));
            }
            if self.buf.len() > MAX_MANAGESIEVE_LINE {
                return Err(ManageSieveError::Protocol("reply line too long".into()));
            }
            if !self.fill()? {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let raw = std::mem::take(&mut self.buf);
                return Ok(Some(String::from_utf8_lossy(&raw).trim_end().to_string()));
            }
        }
    }

    fn read_exact(&mut self, n: usize) -> MsResult<Vec<u8>> {
        while self.buf.len() < n {
            if !self.fill()? {
                return Err(ManageSieveError::Protocol("eof inside literal".into()));
            }
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Data lines plus the final OK/NO/BYE.
    fn read_reply(&mut self) -> MsResult<(Vec<String>, ManageSieveResponse)> {
        let mut lines = Vec::new();
        loop {
            let Some(line) = self.read_line()? else {
                self.closed = true;
                return Err(ManageSieveError::Protocol("eof waiting for reply".into()));
            };
            if let Some(resp) = parse_managesieve_response(&line) {
                if resp.status == ManageSieveStatus::Bye {
                    self.closed = true;
                }
                return Ok((lines, resp));
            }
            lines.push(line);
            if lines.len() > MAX_MANAGESIEVE_REPLY_LINES {
                return Err(ManageSieveError::Protocol("too many reply lines".into()));
            }
        }
    }

    fn expect_ok(&mut self, resp: ManageSieveResponse) -> MsResult<ManageSieveResponse> {
        if resp.status == ManageSieveStatus::Ok {
            Ok(resp)
        } else {
            if resp.status == ManageSieveStatus::Bye {
                self.closed = true;
            }
            Err(ManageSieveError::Server(resp))
        }
    }

    fn send(&mut self, bytes: &str) -> MsResult<()> {
        if self.closed {
            return Err(ManageSieveError::Refused("session is closed".into()));
        }
        self.stream
            .write_all(bytes.as_bytes())
            .and_then(|()| self.stream.flush())
            .map_err(|e| ManageSieveError::Io(e.to_string()))
    }

    fn command(&mut self, bytes: String) -> MsResult<(Vec<String>, ManageSieveResponse)> {
        self.send(&bytes)?;
        let (lines, resp) = self.read_reply()?;
        let resp = self.expect_ok(resp)?;
        Ok((lines, resp))
    }

    /// Negotiate STARTTLS. On success the session is spent:
    /// `into_inner`, wrap in TLS, `resume_after_tls`.
    pub fn starttls(&mut self) -> MsResult<()> {
        if self.secure {
            return Err(ManageSieveError::Refused(
                "channel is already secure".into(),
            ));
        }
        if !self.caps.starttls {
            return Err(ManageSieveError::Refused(
                "server does not advertise STARTTLS".into(),
            ));
        }
        self.command(managesieve_starttls_command())?;
        self.closed = true; // plaintext session must not continue
        Ok(())
    }

    /// SASL PLAIN. Refused on plaintext, and refused when the
    /// server advertised mechanisms without PLAIN.
    pub fn authenticate_plain(&mut self, username: &str, password: &str) -> MsResult<()> {
        if !self.secure {
            return Err(ManageSieveError::Refused(
                "refusing SASL PLAIN on a plaintext channel; STARTTLS first".into(),
            ));
        }
        if !self.caps.sasl.is_empty() && !self.caps.sasl.iter().any(|m| m == "PLAIN") {
            return Err(ManageSieveError::Refused(format!(
                "server does not offer SASL PLAIN (offers {})",
                self.caps.sasl.join(" ")
            )));
        }
        if username.chars().any(|c| c.is_control()) || password.contains('\0') {
            return Err(ManageSieveError::Refused(
                "credential contains control characters".into(),
            ));
        }
        self.send(&managesieve_authenticate_plain_command(username, password))?;
        // A `+` continuation asks for the response again
        // (server ignored the initial response); answer once.
        let mut continued = false;
        loop {
            let Some(line) = self.read_line()? else {
                self.closed = true;
                return Err(ManageSieveError::Protocol("eof during AUTHENTICATE".into()));
            };
            if line.trim_start().starts_with('+') {
                if continued {
                    return Err(ManageSieveError::Protocol(
                        "repeated AUTHENTICATE continuation".into(),
                    ));
                }
                continued = true;
                let mut raw = vec![0u8];
                raw.extend_from_slice(username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(password.as_bytes());
                self.send(&format!("\"{}\"\r\n", base64_encode(&raw)))?;
                continue;
            }
            if let Some(resp) = parse_managesieve_response(&line) {
                // RFC 5804: fresh capabilities may follow OK;
                // they arrive as data lines before a second
                // final? No: post-auth caps are sent as
                // capability lines then OK in one reply, which
                // read_reply would have collected. Here a bare
                // final line is the common shape.
                self.expect_ok(resp)?;
                return Ok(());
            }
            // Capability line preceding the final OK.
            let caps = parse_managesieve_capabilities(&line);
            if caps.implementation.is_some()
                || !caps.sieve_capabilities.is_empty()
                || !caps.sasl.is_empty()
                || caps.starttls
            {
                self.caps = caps;
            }
        }
    }

    pub fn capability(&mut self) -> MsResult<ManageSieveCaps> {
        let (lines, _) = self.command(managesieve_capability_command())?;
        self.caps = parse_managesieve_capabilities(&lines.join("\n"));
        Ok(self.caps.clone())
    }

    pub fn noop(&mut self) -> MsResult<()> {
        self.command(managesieve_noop_command())?;
        Ok(())
    }

    pub fn list_scripts(&mut self) -> MsResult<Vec<ManageSieveScriptInfo>> {
        let (lines, _) = self.command(managesieve_listscripts_command())?;
        Ok(parse_managesieve_listscripts(&lines.join("\n")))
    }

    /// Fetch a script. Literal replies are size-checked
    /// before allocation; a quoted-string reply is unquoted.
    pub fn get_script(&mut self, name: &str) -> MsResult<String> {
        let cmd = managesieve_getscript_command(name).map_err(ManageSieveError::Refused)?;
        self.send(&cmd)?;
        let Some(first) = self.read_line()? else {
            self.closed = true;
            return Err(ManageSieveError::Protocol(
                "eof waiting for GETSCRIPT reply".into(),
            ));
        };
        if let Some(resp) = parse_managesieve_response(&first) {
            return Err(ManageSieveError::Server(resp));
        }
        let script = if let Some(n) = parse_literal_marker(first.trim()) {
            if n > MAX_SIEVE_SCRIPT_BYTES {
                self.closed = true;
                return Err(ManageSieveError::Protocol(format!(
                    "script literal {n} bytes over the {MAX_SIEVE_SCRIPT_BYTES} bound"
                )));
            }
            let bytes = self.read_exact(n)?;
            String::from_utf8(bytes)
                .map_err(|_| ManageSieveError::Protocol("script is not valid UTF-8".into()))?
        } else {
            unquote(first.trim()).ok_or_else(|| {
                ManageSieveError::Protocol("GETSCRIPT reply is neither literal nor string".into())
            })?
        };
        // CRLF after the literal, then the final response.
        loop {
            let Some(line) = self.read_line()? else {
                self.closed = true;
                return Err(ManageSieveError::Protocol(
                    "eof after GETSCRIPT literal".into(),
                ));
            };
            if line.is_empty() {
                continue;
            }
            if let Some(resp) = parse_managesieve_response(&line) {
                self.expect_ok(resp)?;
                return Ok(script);
            }
            return Err(ManageSieveError::Protocol(
                "expected final response after script".into(),
            ));
        }
    }

    pub fn put_script(&mut self, name: &str, script: &str) -> MsResult<()> {
        let mut cmd =
            managesieve_putscript_command(name, script).map_err(ManageSieveError::Refused)?;
        cmd.push_str("\r\n"); // command terminator after literal
        self.command(cmd)?;
        Ok(())
    }

    pub fn check_script(&mut self, script: &str) -> MsResult<()> {
        let mut cmd = managesieve_checkscript_command(script).map_err(ManageSieveError::Refused)?;
        cmd.push_str("\r\n");
        self.command(cmd)?;
        Ok(())
    }

    /// Empty name deactivates all scripts (RFC 5804 2.8).
    pub fn set_active(&mut self, name: &str) -> MsResult<()> {
        let cmd = managesieve_setactive_command(name).map_err(ManageSieveError::Refused)?;
        self.command(cmd)?;
        Ok(())
    }

    pub fn delete_script(&mut self, name: &str) -> MsResult<()> {
        let cmd = managesieve_deletescript_command(name).map_err(ManageSieveError::Refused)?;
        self.command(cmd)?;
        Ok(())
    }

    pub fn rename_script(&mut self, old: &str, new: &str) -> MsResult<()> {
        let cmd = managesieve_renamescript_command(old, new).map_err(ManageSieveError::Refused)?;
        self.command(cmd)?;
        Ok(())
    }

    /// LOGOUT; OK, BYE, or a clean EOF all end the session.
    pub fn logout(&mut self) -> MsResult<()> {
        if self.closed {
            return Ok(());
        }
        self.send(&managesieve_logout_command())?;
        self.closed = true;
        match self.read_reply() {
            Ok((_, resp)) if resp.status != ManageSieveStatus::No => Ok(()),
            Ok((_, resp)) => Err(ManageSieveError::Server(resp)),
            Err(ManageSieveError::Protocol(_)) => Ok(()), // EOF after LOGOUT is normal
            Err(e) => Err(e),
        }
    }
}

/// `{123}` / `{123+}` literal marker, exact.
fn parse_literal_marker(line: &str) -> Option<usize> {
    let inner = line.strip_prefix('{')?.strip_suffix('}')?;
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Flags};

    fn msg(from: &str, subject: &str) -> Message {
        Message {
            id: "m1".into(),
            account_id: "a".into(),
            folder_id: "inbox".into(),
            message_id_header: Some("id@example.com".into()),
            in_reply_to: None,
            references: vec![],
            from: Address::new(Some("Sender"), from),
            to: vec![Address::new(None, "me@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: subject.into(),
            date_unix: 1_700_000_000,
            body_text: "hello invoice attached".into(),
            body_html: None,
            flags: Flags::default(),
            attachments: vec![],
            labels: vec![],
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: Some("<list.example.com>".into()),
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    fn eval(script: &str, m: &Message) -> SieveOutcome {
        let parsed = parse_sieve(script).expect("parse");
        evaluate_sieve(&parsed, m, &SieveContext::default())
    }

    #[test]
    fn parse_require_if_fileinto_and_implicit_keep_cancelled() {
        let out = eval(
            "require [\"fileinto\"];\nif header :contains \"Subject\" \"invoice\" { fileinto \"Billing\"; }",
            &msg("a@b.com", "Your Invoice"),
        );
        assert_eq!(out.actions.len(), 1);
        assert!(!out.implicit_keep);
        // Non-matching mail keeps implicitly.
        let out = eval(
            "require [\"fileinto\"];\nif header :contains \"Subject\" \"invoice\" { fileinto \"Billing\"; }",
            &msg("a@b.com", "hello"),
        );
        assert!(out.actions.is_empty() && out.implicit_keep);
    }

    #[test]
    fn elsif_else_stop_and_copy_keeps_implicit() {
        let script = r#"
            require ["fileinto", "copy"];
            if address :domain :is "From" "spam.example" { discard; }
            elsif header :matches "Subject" "*sale*" { fileinto :copy "Promos"; stop; }
            else { keep; }
            fileinto "Never";
        "#;
        let out = eval(script, &msg("x@spam.example", "hi"));
        // No stop in the discard branch: the unconditional
        // fileinto after the if still runs (RFC 5228 control flow).
        assert_eq!(out.actions.len(), 2);
        assert_eq!(out.actions[0], SieveAction::Discard);
        assert!(!out.implicit_keep);
        let out = eval(script, &msg("x@ok.example", "Big SALE today"));
        assert_eq!(out.actions.len(), 1, "stop prevents later fileinto");
        assert!(out.implicit_keep, ":copy keeps implicit delivery");
        assert!(out.stopped);
        let out = eval(script, &msg("x@ok.example", "plain"));
        // else keep, then unconditional fileinto still runs.
        assert_eq!(out.actions.len(), 2);
        assert!(!out.implicit_keep);
    }

    #[test]
    fn allof_anyof_not_exists_size_body_envelope() {
        let script = r#"
            require ["body", "fileinto"];
            if allof (exists "List-Id", not header :contains "Subject" "urgent",
                      size :under 1M, body :contains "invoice",
                      envelope :domain :is "From" "b.com") {
                fileinto "Lists";
            }
        "#;
        let parsed = parse_sieve(script).unwrap();
        let ctx = SieveContext {
            envelope_from: Some("bounce@b.com".into()),
            envelope_to: vec!["me@example.com".into()],
            size_bytes: Some(500),
            ..Default::default()
        };
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "news"), &ctx);
        assert_eq!(out.actions.len(), 1);
        // Without envelope facts the envelope test is honestly false.
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "news"), &SieveContext::default());
        assert!(out.actions.is_empty() && out.implicit_keep);
        // anyof + size suffix arithmetic.
        let out = eval(
            "if anyof (size :over 1K, header :is \"Subject\" \"x\") { discard; }",
            &msg("a@b.com", "x"),
        );
        assert_eq!(out.actions, vec![SieveAction::Discard]);
    }

    #[test]
    fn matches_glob_and_comparators() {
        assert!(sieve_matches(
            "*@*.example",
            "a@b.example",
            &Comparator::AsciiCasemap
        ));
        assert!(sieve_matches("a?c", "abc", &Comparator::AsciiCasemap));
        assert!(!sieve_matches("a?c", "ac", &Comparator::AsciiCasemap));
        assert!(sieve_matches("100\\%", "100%", &Comparator::AsciiCasemap));
        assert!(sieve_matches("SALE", "sale", &Comparator::AsciiCasemap));
        assert!(!sieve_matches("SALE", "sale", &Comparator::Octet));
        assert!(!sieve_matches(
            "*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaa",
            &Comparator::AsciiCasemap
        ));
    }

    #[test]
    fn flags_and_vacation_modelled_not_sent() {
        let script = r#"
            require ["imap4flags", "vacation"];
            addflag "\\Seen $Work";
            vacation :days 3 :subject "Away" "Back soon.";
            keep :flags "\\Flagged";
        "#;
        let parsed = parse_sieve(script).unwrap();
        assert!(validate_sieve(&parsed).is_empty());
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "hi"), &SieveContext::default());
        assert_eq!(out.actions.len(), 3);
        assert!(out.diagnostics.iter().any(|d| d.contains("does not send")));
        assert!(!out.implicit_keep, "explicit keep");
    }

    #[test]
    fn text_literal_and_comments() {
        let script = "require \"reject\"; # comment\n/* block\n comment */\nif true { reject text:\nNo thanks.\n..dot line\n.\n; }";
        let parsed = parse_sieve(script).unwrap();
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "hi"), &SieveContext::default());
        match &out.actions[0] {
            SieveAction::Reject { reason, .. } => {
                assert!(reason.contains("No thanks."));
                assert!(reason.contains(".dot line"));
            }
            other => panic!("expected reject, got {other:?}"),
        }
    }

    #[test]
    fn parse_errors_carry_lines_and_bounds() {
        assert_eq!(
            parse_sieve("if header \"Subject\" { keep; }")
                .unwrap_err()
                .line,
            1
        );
        assert!(parse_sieve("frobnicate;").is_err());
        assert!(parse_sieve("if unknowntest \"x\" { keep; }").is_err());
        assert!(parse_sieve("keep").is_err(), "missing semicolon");
        assert!(parse_sieve("/* never closed").is_err());
        assert!(parse_sieve(&"keep;".repeat(MAX_SIEVE_COMMANDS + 1)).is_err());
        let deep = format!("{}true{} {{ keep; }}", "if not ".repeat(40), "");
        assert!(parse_sieve(&deep).is_err(), "nesting bound");
    }

    #[test]
    fn validation_missing_require_regex_and_late_require() {
        let parsed = parse_sieve("fileinto \"X\";").unwrap();
        let diags = validate_sieve(&parsed);
        assert!(diags.iter().any(|d| d.message.contains("fileinto")));
        let parsed = parse_sieve("keep; require \"fileinto\";").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.message.contains("require after")));
        // Leap-5: :regex without require "regex" is a
        // validation error, but the local evaluator really
        // evaluates it (no substring approximation).
        let parsed = parse_sieve("if header :regex \"Subject\" \"a.*\" { discard; }").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.message.contains(":regex")));
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "abc"), &SieveContext::default());
        assert_eq!(out.actions.len(), 1, "regex evaluated for real");
        let out = evaluate_sieve(&parsed, &msg("a@b.com", "xyz"), &SieveContext::default());
        assert!(out.actions.is_empty(), "a.* does not match xyz anywhere");
        let parsed = parse_sieve("require \"made-up-cap\"; keep;").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.severity == SieveSeverity::Warning));
        let parsed = parse_sieve("redirect \"not an address\";").unwrap();
        assert!(!validate_sieve(&parsed).is_empty());
    }

    #[test]
    fn regex_match_type_validates_and_evaluates() {
        // Leap-5: anchored pattern, default ASCII-casemap.
        let script = "require [\"regex\", \"fileinto\"];\nif header :regex \"Subject\" \"^invoice #[0-9]+$\" { fileinto \"Billing\"; }";
        let parsed = parse_sieve(script).unwrap();
        let diags = validate_sieve(&parsed);
        assert!(
            diags.iter().all(|d| d.severity != SieveSeverity::Error),
            "{diags:?}"
        );
        let hit = evaluate_sieve(
            &parsed,
            &msg("billing@example.com", "Invoice #4242"),
            &SieveContext::default(),
        );
        assert_eq!(hit.actions.len(), 1);
        let miss = evaluate_sieve(
            &parsed,
            &msg("billing@example.com", "Re: Invoice #4242"),
            &SieveContext::default(),
        );
        assert!(miss.actions.is_empty());
        // A pattern that does not compile is a validation
        // error and an evaluator diagnostic, never a match.
        let bad = parse_sieve(
            "require \"regex\";\nif header :regex \"Subject\" \"(unclosed\" { discard; }",
        )
        .unwrap();
        assert!(validate_sieve(&bad)
            .iter()
            .any(|d| d.severity == SieveSeverity::Error && d.message.contains("does not compile")));
        let out = evaluate_sieve(&bad, &msg("a@b.com", "x"), &SieveContext::default());
        assert!(out.actions.is_empty());
        assert!(out
            .diagnostics
            .iter()
            .any(|d| d.contains("does not compile")));
        // i;octet makes :regex case-sensitive.
        let octet = parse_sieve(
            "require [\"regex\", \"comparator-i;octet\"];\nif header :regex :comparator \"i;octet\" \"Subject\" \"^Invoice\" { discard; }",
        )
        .unwrap();
        assert!(
            evaluate_sieve(&octet, &msg("a@b.com", "invoice"), &SieveContext::default())
                .actions
                .is_empty()
        );
        assert_eq!(
            evaluate_sieve(&octet, &msg("a@b.com", "Invoice"), &SieveContext::default())
                .actions
                .len(),
            1
        );
    }

    #[test]
    fn vacation_reply_planning_suppresses_and_drafts() {
        let now = 1_800_000_000i64;
        let mut m = msg("alice@example.com", "Lunch tomorrow?");
        m.list_id = None; // fixture carries one; not list mail here
        let draft = plan_vacation_reply(
            Some(7),
            None,
            "Away until Monday.",
            &m,
            &["me@example.com"],
            None,
            now,
        )
        .unwrap();
        assert_eq!(draft.to, "alice@example.com");
        assert_eq!(draft.subject, "Re: Lunch tomorrow?");
        assert_eq!(draft.in_reply_to.as_deref(), Some("<id@example.com>"));
        assert_eq!(draft.references, vec!["<id@example.com>".to_string()]);
        assert_eq!(
            draft.headers,
            vec![("Auto-Submitted".to_string(), "auto-replied".to_string())]
        );
        // Explicit subject wins; Re: is not doubled.
        m.subject = "Re: Lunch tomorrow?".into();
        let draft = plan_vacation_reply(None, None, "Away.", &m, &[], None, now).unwrap();
        assert_eq!(draft.subject, "Re: Lunch tomorrow?");
        // Suppression: list mail, automated sender, own
        // address, inside the :days window, empty message.
        m.list_id = Some("News <news.example.com>".into());
        assert_eq!(
            plan_vacation_reply(None, None, "Away.", &m, &[], None, now),
            Err(VacationSuppression::ListMail)
        );
        m.list_id = None;
        m.from = Address::new(None, "no-reply+tag@example.com");
        assert!(matches!(
            plan_vacation_reply(None, None, "Away.", &m, &[], None, now),
            Err(VacationSuppression::AutomatedSender(_))
        ));
        m.from = Address::new(None, "me@example.com");
        assert_eq!(
            plan_vacation_reply(None, None, "Away.", &m, &["ME@example.com"], None, now),
            Err(VacationSuppression::OwnAddress)
        );
        m.from = Address::new(None, "alice@example.com");
        assert!(matches!(
            plan_vacation_reply(Some(7), None, "Away.", &m, &[], Some(now - 86_400), now),
            Err(VacationSuppression::AlreadyReplied { days: 7, .. })
        ));
        // Outside the window it drafts again.
        assert!(
            plan_vacation_reply(Some(7), None, "Away.", &m, &[], Some(now - 8 * 86_400), now)
                .is_ok()
        );
        assert_eq!(
            plan_vacation_reply(None, None, "  ", &m, &[], None, now),
            Err(VacationSuppression::EmptyMessage)
        );
    }

    #[test]
    fn rules_generation_maps_and_reports_unmappable() {
        let rules = vec![
            Rule {
                id: "r1".into(),
                name: "Billing".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![
                    Condition::FromDomain("billing.example".into()),
                    Condition::SubjectContains("invoice \"due\"".into()),
                ],
                actions: vec![
                    RuleAction::MoveToFolder("f-billing".into()),
                    RuleAction::MarkRead,
                    RuleAction::AddLabel("Work Stuff".into()),
                ],
                stop_processing: true,
            },
            Rule {
                id: "r2".into(),
                name: "Unread sweep".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::IsUnread],
                actions: vec![RuleAction::MoveToArchive],
                stop_processing: false,
            },
            Rule {
                id: "r3".into(),
                name: "Off".into(),
                enabled: false,
                mode: MatchMode::Any,
                conditions: vec![Condition::SubjectContains("x".into())],
                actions: vec![RuleAction::Flag],
                stop_processing: false,
            },
        ];
        let gen = rules_to_sieve(&rules, |fid| {
            (fid == "f-billing").then(|| "INBOX.Billing".to_string())
        });
        assert!(gen
            .script
            .contains("require [\"fileinto\", \"imap4flags\"];"));
        assert!(gen.script.contains("fileinto \"INBOX.Billing\";"));
        assert!(gen.script.contains("addflag \"\\\\Seen\";"));
        assert!(gen.script.contains("$Work_Stuff"));
        assert!(gen.script.contains("invoice \\\"due\\\""), "quoted escape");
        assert!(gen.unmapped.iter().any(|u| u.contains("Unread sweep")));
        assert!(gen.unmapped.iter().any(|u| u.contains("disabled")));
        // Generated script parses, validates, and evaluates.
        let parsed = parse_sieve(&gen.script).expect("generated parses");
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
        let out = evaluate_sieve(
            &parsed,
            &msg("pay@billing.example", "invoice \"due\" now"),
            &SieveContext::default(),
        );
        assert!(out.stopped && !out.implicit_keep);
        assert_eq!(out.actions.len(), 3);
    }

    #[test]
    fn managesieve_capabilities_and_commands() {
        let caps = parse_managesieve_capabilities(
            "\"IMPLEMENTATION\" \"Cyrus timsieved v3\"\r\n\"SASL\" \"PLAIN LOGIN\"\r\n\"SIEVE\" \"fileinto reject imap4flags\"\r\n\"STARTTLS\"\r\n\"VERSION\" \"1.0\"\r\nOK\r\n",
        );
        assert_eq!(caps.implementation.as_deref(), Some("Cyrus timsieved v3"));
        assert_eq!(caps.sasl, vec!["PLAIN", "LOGIN"]);
        assert!(caps.sieve_capabilities.contains(&"fileinto".to_string()));
        assert!(caps.starttls);
        let put = managesieve_putscript_command("main", "keep;\n").unwrap();
        assert_eq!(put, "PUTSCRIPT \"main\" {6+}\r\nkeep;\n");
        // Byte count, not char count.
        let put = managesieve_putscript_command("s", "# café\n").unwrap();
        assert!(put.contains("{8+}"), "{put:?}");
        assert!(managesieve_putscript_command("bad/name", "keep;").is_err());
        assert!(managesieve_putscript_command("bad\"name", "keep;").is_err());
        assert_eq!(
            managesieve_setactive_command("").unwrap(),
            "SETACTIVE \"\"\r\n"
        );
        let auth = managesieve_authenticate_plain_command("user", "pass");
        assert!(auth.starts_with("AUTHENTICATE \"PLAIN\" \""));
        assert!(!auth.contains("pass"), "password only base64-framed");
    }

    #[test]
    fn managesieve_responses_and_listscripts() {
        let ok = parse_managesieve_response("OK \"Done\"").unwrap();
        assert_eq!(ok.status, ManageSieveStatus::Ok);
        assert_eq!(ok.message, "Done");
        let no = parse_managesieve_response("NO (QUOTA/MAXSIZE) \"Script too large\"").unwrap();
        assert_eq!(no.code.as_deref(), Some("QUOTA/MAXSIZE"));
        let bye = parse_managesieve_response("BYE (TRYLATER) closing").unwrap();
        assert_eq!(bye.status, ManageSieveStatus::Bye);
        assert!(parse_managesieve_response("\"main\" ACTIVE").is_none());
        assert!(parse_managesieve_response("OKAY").is_none());
        let list = parse_managesieve_listscripts(
            "\"main\" ACTIVE\r\n\"old rules\"\r\nOK\r\n\"ignored\"\r\n",
        );
        assert_eq!(list.len(), 2);
        assert!(list[0].active && !list[1].active);
        assert_eq!(list[1].name, "old rules");
    }
    #[test]
    fn leap6_vacation_auto_submitted_ledger_and_draft() {
        let now = 1_800_000_000i64;
        let mut m = msg("person@example.com", "Hello");
        m.list_id = None;
        m.auto_submitted = Some(crate::AutoSubmitted::AutoReplied);
        // Automated mail is suppressed even from a human-looking
        // sender: this is the loop RFC 3834 exists to prevent.
        assert_eq!(
            plan_vacation_reply(None, None, "Away.", &m, &[], None, now),
            Err(VacationSuppression::AutoSubmitted("auto-replied".into()))
        );
        m.auto_submitted = Some(crate::AutoSubmitted::No);
        let plan = plan_vacation_reply(None, None, "Away.", &m, &[], None, now).unwrap();
        let draft = vacation_reply_draft(&plan, "vac-1", "acc-1", now);
        assert_eq!(draft.to, vec!["person@example.com".to_string()]);
        assert_eq!(draft.in_reply_to.as_deref(), Some("id@example.com"));
        assert_eq!(draft.references, vec!["id@example.com".to_string()]);
        assert_eq!(
            draft.extra_headers,
            vec![("Auto-Submitted".to_string(), "auto-replied".to_string())]
        );
        assert!(draft.validate().is_empty(), "{:?}", draft.validate());
        assert!(draft.queue_outbox(now).is_ok());

        // Ledger: case-insensitive, prunes old, hostile-safe.
        let mut ledger = VacationLedger::default();
        ledger.record("Person@Example.com", now);
        assert_eq!(ledger.last_reply_unix("person@example.com"), Some(now));
        ledger.record("old@example.com", now - 400 * 86_400);
        ledger.record("new@example.com", now);
        assert_eq!(
            ledger.last_reply_unix("old@example.com"),
            None,
            "pruned past a year"
        );
        let back = VacationLedger::deserialize(&ledger.serialize());
        assert_eq!(back, ledger);
        let hostile = VacationLedger::deserialize(
            "no-tab-line\nbad sender@example.com\t123\nok@example.com\tnotanumber\ngood@example.com\t42\n",
        );
        assert_eq!(hostile.len(), 1);
        assert_eq!(hostile.last_reply_unix("good@example.com"), Some(42));
    }

    struct MockStream {
        read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl std::io::Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.read(buf)
        }
    }
    impl std::io::Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn mock(replies: &str) -> MockStream {
        MockStream {
            read: std::io::Cursor::new(replies.as_bytes().to_vec()),
            written: Vec::new(),
        }
    }
    const GREETING: &str = "\"IMPLEMENTATION\" \"MockSieve 1.0\"\r\n\
        \"SASL\" \"PLAIN\"\r\n\"SIEVE\" \"fileinto vacation regex\"\r\n\
        \"STARTTLS\"\r\n\"VERSION\" \"1.0\"\r\nOK \"ready\"\r\n";

    #[test]
    fn leap6_managesieve_session_full_flow() {
        let replies = format!(
            "{GREETING}OK \"auth ok\"\r\n\
             \"main\" ACTIVE\r\n\"old rules\"\r\nOK\r\n\
             {{6}}\r\nkeep;\n\r\nOK\r\n\
             OK \"put ok\"\r\nOK\r\nOK\r\nOK\r\nOK\r\nOK \"bye\"\r\n"
        );
        let mut s = ManageSieveSession::connect(mock(&replies), true).unwrap();
        assert!(s.capabilities().starttls);
        assert!(s
            .capabilities()
            .sieve_capabilities
            .iter()
            .any(|c| c == "regex"));
        s.authenticate_plain("user", "secret-pass").unwrap();
        let scripts = s.list_scripts().unwrap();
        assert_eq!(scripts.len(), 2);
        assert!(scripts[0].active);
        assert_eq!(s.get_script("main").unwrap(), "keep;\n");
        s.put_script("main", "keep;\n").unwrap();
        s.check_script("keep;\n").unwrap();
        s.set_active("main").unwrap();
        s.rename_script("old rules", "archive").unwrap();
        s.delete_script("archive").unwrap();
        s.logout().unwrap();
        assert!(s.is_closed());
        let written = String::from_utf8(s.into_inner().written).unwrap();
        assert!(written.contains("AUTHENTICATE \"PLAIN\""));
        assert!(
            !written.contains("secret-pass"),
            "password only base64-framed"
        );
        assert!(
            written.contains("PUTSCRIPT \"main\" {6+}\r\nkeep;\n\r\n"),
            "{written:?}"
        );
        assert!(written.contains("LOGOUT\r\n"));
    }

    #[test]
    fn leap6_managesieve_refusals_and_hostile_server() {
        // Plaintext auth refused before anything is sent.
        let mut s = ManageSieveSession::connect(mock(GREETING), false).unwrap();
        assert!(matches!(
            s.authenticate_plain("u", "p"),
            Err(ManageSieveError::Refused(_))
        ));
        assert!(s.into_inner().written.is_empty());
        // STARTTLS negotiated, then the plaintext session is spent.
        let replies = format!("{GREETING}OK \"begin TLS\"\r\n");
        let mut s = ManageSieveSession::connect(mock(&replies), false).unwrap();
        s.starttls().unwrap();
        assert!(s.is_closed());
        assert!(matches!(s.noop(), Err(ManageSieveError::Refused(_))));
        // No STARTTLS advertised: refused locally.
        let plain = "\"SASL\" \"PLAIN\"\r\nOK\r\n";
        let mut s = ManageSieveSession::connect(mock(plain), false).unwrap();
        assert!(matches!(s.starttls(), Err(ManageSieveError::Refused(_))));
        // Server NO carries its code; BYE closes the session.
        let replies =
            format!("{GREETING}NO (QUOTA/MAXSIZE) \"too big\"\r\nBYE (TRYLATER) \"later\"\r\n");
        let mut s = ManageSieveSession::connect(mock(&replies), true).unwrap();
        match s.put_script("main", "keep;") {
            Err(ManageSieveError::Server(r)) => {
                assert_eq!(r.code.as_deref(), Some("QUOTA/MAXSIZE"))
            }
            other => panic!("expected server NO, got {other:?}"),
        }
        assert!(matches!(s.noop(), Err(ManageSieveError::Server(_))));
        assert!(s.is_closed());
        // Oversized literal refused before allocation.
        let replies = format!("{GREETING}{{99999999}}\r\n");
        let mut s = ManageSieveSession::connect(mock(&replies), true).unwrap();
        assert!(matches!(
            s.get_script("main"),
            Err(ManageSieveError::Protocol(_))
        ));
        // Endless reply lines bounded.
        let replies = format!(
            "{GREETING}{}",
            "\"x\"\r\n".repeat(MAX_MANAGESIEVE_REPLY_LINES + 5)
        );
        let mut s = ManageSieveSession::connect(mock(&replies), true).unwrap();
        assert!(matches!(
            s.list_scripts(),
            Err(ManageSieveError::Protocol(_))
        ));
        // Invalid script name refused locally, nothing sent.
        let mut s = ManageSieveSession::connect(mock(GREETING), true).unwrap();
        assert!(matches!(
            s.get_script("bad/name"),
            Err(ManageSieveError::Refused(_))
        ));
        assert!(s.into_inner().written.is_empty());
    }

    fn vacation_cfg() -> VacationConfig {
        VacationConfig {
            enabled: true,
            days: 7,
            subject: None,
            message: "Away until Monday.".into(),
            from_unix: 1_700_000_000,
            until_unix: 0,
            addresses: vec![],
        }
    }

    #[test]
    fn leap7_vacation_trigger_queues_once_and_suppresses_rerun() {
        let now = 1_700_100_000;
        let mut human = msg("person@example.com", "Question");
        human.list_id = None;
        human.date_unix = now - 60;
        let mut list = msg("list@example.com", "Digest");
        list.date_unix = now - 60; // list_id set by helper
        let mut backlog = msg("old@example.com", "Old");
        backlog.list_id = None;
        backlog.date_unix = 1_699_000_000; // before window
        let msgs = vec![human, list, backlog];
        let mut ledger = VacationLedger::default();
        let mut n = 0;
        let (drafts, report) = run_vacation_trigger(
            &vacation_cfg(),
            &msgs,
            &["me@example.com"],
            &mut ledger,
            "a",
            now,
            || {
                n += 1;
                format!("vac-{n}")
            },
        );
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].to, vec!["person@example.com".to_string()]);
        assert!(drafts[0]
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Auto-Submitted" && v == "auto-replied"));
        assert_eq!(report.queued.len(), 1);
        assert_eq!(
            report.suppressed.len(),
            1,
            "list mail suppressed: {:?}",
            report.suppressed
        );
        assert_eq!(report.skipped, 1, "backlog skipped");
        // Idempotent re-run: ledger suppresses the same sender.
        let (drafts2, report2) = run_vacation_trigger(
            &vacation_cfg(),
            &msgs,
            &["me@example.com"],
            &mut ledger,
            "a",
            now + 3600,
            || "vac-x".to_string(),
        );
        assert!(drafts2.is_empty());
        assert!(report2
            .suppressed
            .iter()
            .any(|(_, r)| r.contains("already replied")));
    }

    #[test]
    fn leap7_vacation_config_inactive_addresses_and_roundtrip() {
        let now = 1_700_100_000;
        let mut cfg = vacation_cfg();
        cfg.enabled = false;
        let mut ledger = VacationLedger::default();
        let (drafts, report) =
            run_vacation_trigger(&cfg, &[], &[], &mut ledger, "a", now, || "x".into());
        assert!(drafts.is_empty() && report.inactive.is_some());
        // :addresses filter: mail to another address is skipped.
        cfg.enabled = true;
        cfg.addresses = vec!["work@example.com".into()];
        let mut m = msg("person@example.com", "Hi");
        m.list_id = None;
        m.date_unix = now - 10;
        let (drafts, report) = run_vacation_trigger(
            &cfg,
            &[m.clone()],
            &["me@example.com"],
            &mut ledger,
            "a",
            now,
            || "x".into(),
        );
        assert!(drafts.is_empty() && report.skipped == 1);
        m.to = vec![Address::new(None, "Work@Example.com")];
        let (drafts, _) = run_vacation_trigger(
            &cfg,
            &[m],
            &["me@example.com"],
            &mut ledger,
            "a",
            now,
            || "x".into(),
        );
        assert_eq!(drafts.len(), 1);
        // Serialize round-trip incl. tabs/newlines in message.
        cfg.message = "Line one\tTabbed\nLine two \\ end".into();
        cfg.subject = Some("Away".into());
        let back = VacationConfig::deserialize(&cfg.serialize());
        assert_eq!(back, cfg);
        // Hostile text never panics and stays disabled-safe.
        let junk =
            VacationConfig::deserialize("enabled\tyes\ndays\t99999\naddress\tnope\n\x00\t\x01");
        assert!(!junk.enabled && junk.days == 365 && junk.addresses.is_empty());
        assert!(!VacationConfig::default().validate().is_empty());
    }

    #[test]
    fn vacation_form_round_trip_and_strict_refusals() {
        // Whole-day UTC window round-trips through the form.
        let cfg = VacationConfig {
            enabled: true,
            days: 14,
            subject: Some("Away".into()),
            message: "Back on Monday.".into(),
            from_unix: vacation_date_unix("2026-12-24", "from").unwrap(),
            until_unix: vacation_date_unix("2027-01-03", "until").unwrap(),
            addresses: vec!["me@example.com".into(), "work@example.com".into()],
        };
        let form = VacationForm::from_config(&cfg);
        assert_eq!(form.from_date, "2026-12-24");
        assert_eq!(form.until_date, "2027-01-03");
        assert_eq!(form.days, "14");
        assert_eq!(form.to_config().unwrap(), cfg);
        // Unbounded stays empty; leap day is real in 2028 only.
        let mut open = VacationForm::from_config(&VacationConfig::default());
        assert_eq!(open.from_date, "");
        assert_eq!(open.until_date, "");
        open.from_date = "2028-02-29".into();
        assert!(open.to_config().is_ok(), "disabled draft saves");
        open.from_date = "2026-02-29".into();
        assert!(open
            .to_config()
            .unwrap_err()
            .contains("not a real calendar date"));
        open.from_date = "2026-04-31".into();
        assert!(open.to_config().is_err());
        open.from_date = "24-12-2026".into();
        assert!(open.to_config().unwrap_err().contains("YYYY-MM-DD"));
        // Days refused by name, never clamped.
        open.from_date.clear();
        for bad in ["", "0", "366", "seven", "-3", "7.5"] {
            open.days = bad.into();
            assert!(open.to_config().is_err(), "days {bad:?} refused");
        }
        open.days = " 30 ".into();
        assert_eq!(open.to_config().unwrap().days, 30);
        // Addresses split, trim, dedupe case-insensitively.
        open.addresses = "Me@Example.com, work@example.com; me@example.com\n".into();
        assert_eq!(
            open.to_config().unwrap().addresses,
            vec!["Me@Example.com".to_string(), "work@example.com".into()]
        );
        open.addresses = "not-an-address".into();
        assert!(open
            .to_config()
            .unwrap_err()
            .contains("not a usable address"));
        // Enabled with an empty message is refused; the same
        // form disabled saves as a draft, and summary says so.
        open.addresses.clear();
        open.enabled = true;
        assert!(open
            .to_config()
            .unwrap_err()
            .contains("vacation message is empty"));
        open.enabled = false;
        assert!(open.to_config().is_ok());
        assert!(open.summary(1_700_000_000).contains("disabled"));
        // Window ending before it starts is refused enabled or not.
        open.from_date = "2027-01-03".into();
        open.until_date = "2026-12-24".into();
        assert!(open
            .to_config()
            .unwrap_err()
            .contains("window ends before it starts"));
    }

    // ---- chief-1541 seeded depth: exact RFC 5228 grammar ----
    #[test]
    fn chief1541_encoded_character_extension() {
        let m = msg("a@b.com", "$$$");
        let out = eval(
            "require \"encoded-character\";\nif header :contains \"Subject\" \"$${hex:24 24}\" { discard; }",
            &m,
        );
        assert_eq!(out.actions.len(), 1, "hex decoding: {out:?}");
        // Without the require, the sequence stays literal.
        let out = eval(
            "if header :contains \"Subject\" \"$${hex:24 24}\" { discard; }",
            &m,
        );
        assert!(out.actions.is_empty(), "no require, no decoding");
        // Malformed sequences stay verbatim (RFC 5228 examples).
        let m2 = msg("a@b.com", "${hex:400}");
        let out = eval(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${hex:400}\" { discard; }",
            &m2,
        );
        assert_eq!(out.actions.len(), 1, "invalid hex verbatim");
        let m3 = msg("a@b.com", "@");
        let out = eval(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${UNICODE:40}\" { discard; }",
            &m3,
        );
        assert_eq!(out.actions.len(), 1, "unicode decoding");
        // Well-formed but out-of-range unicode is an error.
        assert!(parse_sieve(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${unicode:200000}\" { discard; }"
        )
        .is_err());
        assert!(parse_sieve(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${unicode:DF01}\" { discard; }"
        )
        .is_err());
        // Capability is known to the validator (no unknown warning).
        let parsed = parse_sieve("require \"encoded-character\"; keep;").unwrap();
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
    }

    #[test]
    fn chief1541_quoted_string_exactness() {
        // Undefined escape: backslash dropped (RFC 5228 2.4.2).
        let out = eval(
            "if header :is \"Subject\" \"a\\bc\" { discard; }",
            &msg("a@b.com", "abc"),
        );
        assert_eq!(out.actions.len(), 1, "undefined escape drops backslash");
        // Quoted strings may span lines.
        let out = eval(
            "if header :is \"Subject\" \"line1\nline2\" { discard; }",
            &msg("a@b.com", "line1\nline2"),
        );
        assert_eq!(out.actions.len(), 1, "multiline quoted string");
        // Unencoded NUL is not allowed in a string.
        assert!(parse_sieve("if header :is \"Subject\" \"a\u{0}b\" { discard; }").is_err());
        // text: line may carry only whitespace / a hash comment.
        assert!(parse_sieve("reject text: junk\nhello\n.\n;").is_err());
        assert!(parse_sieve("reject text: # comment\nhello\n.\n;").is_ok());
    }

    #[test]
    fn chief1541_conflicting_and_misplaced_tags_refused() {
        for script in [
            "if header :contains :is \"Subject\" \"x\" { discard; }",
            "if header :comparator \"i;octet\" :comparator \"i;ascii-casemap\" \"Subject\" \"x\" { discard; }",
            "if header :domain \"From\" \"x\" { discard; }",
            "if body :localpart \"x\" { discard; }",
            "if body :raw :text \"x\" { discard; }",
            "if address :domain :all \"From\" \"x\" { discard; }",
            "keep :copy;",
            "redirect :flags \"\\\\Seen\" \"a@b.com\";",
            "fileinto :copy :copy \"X\";",
            "keep :flags \"\\\\Seen\" :flags \"\\\\Flagged\";",
            "vacation :days 1 :days 2 \"away\";",
            "vacation :days 9999999999 \"away\";",
            "if true { require \"fileinto\"; }",
        ] {
            assert!(parse_sieve(script).is_err(), "must refuse: {script}");
        }
    }

    #[test]
    fn chief1541_matches_octet_and_glob_escapes() {
        // i;ascii-casemap / i;octet: "?" is one octet, not one char.
        assert!(!sieve_matches("?", "\u{e9}", &Comparator::AsciiCasemap));
        assert!(sieve_matches("??", "\u{e9}", &Comparator::AsciiCasemap));
        assert!(sieve_matches("?", "a", &Comparator::Octet));
        // Backslash escapes the next octet.
        assert!(sieve_matches("\\a", "a", &Comparator::AsciiCasemap));
        assert!(!sieve_matches("\\a", "\\a", &Comparator::AsciiCasemap));
        assert!(sieve_matches("\\*", "*", &Comparator::AsciiCasemap));
        assert!(sieve_matches("\\\\", "\\", &Comparator::AsciiCasemap));
    }

    #[test]
    fn chief1541_address_parts_invalid_and_quoted() {
        // Invalid address: :localpart/:domain never match, not even "".
        let m = msg("not-an-address", "hi");
        for script in [
            "if address :domain :is \"From\" \"\" { discard; }",
            "if address :localpart :is \"From\" \"not-an-address\" { discard; }",
        ] {
            assert!(eval(script, &m).actions.is_empty(), "{script}");
        }
        // Quoted localpart containing @ splits at the last @.
        let m = msg("\"a@b\"@example.com", "hi");
        let out = eval(
            "if address :domain :is \"From\" \"example.com\" { discard; }",
            &m,
        );
        assert_eq!(out.actions.len(), 1, "quoted localpart domain");
        let out = eval(
            "if address :localpart :is \"From\" \"\\\"a@b\\\"\" { discard; }",
            &m,
        );
        assert_eq!(out.actions.len(), 1, "quoted localpart value");
    }

    #[test]
    fn chief1541_validator_comparator_and_unsupported_capability() {
        // Comparators other than i;octet/i;ascii-casemap must be
        // declared with require (RFC 5228 2.7.3); i;octet need not.
        let parsed = parse_sieve(
            "if header :comparator \"i;ascii-numeric\" :is \"Subject\" \"x\" { discard; }",
        )
        .unwrap();
        assert!(
            validate_sieve(&parsed)
                .iter()
                .any(|d| d.severity == SieveSeverity::Error
                    && d.message.contains("comparator-i;ascii-numeric")),
            "{:?}",
            validate_sieve(&parsed)
        );
        let parsed = parse_sieve(
            "require \"comparator-i;octet\";\nif header :comparator \"i;octet\" :is \"Subject\" \"x\" { discard; }",
        )
        .unwrap();
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
        // variables is implemented (RFC 5229, sieve_ext):
        // requiring it alone validates clean.
        let parsed = parse_sieve("require \"variables\"; keep;").unwrap();
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
    }

    #[test]
    fn rfc5228_example_scripts_parse_to_pinned_shapes() {
        // Issue #820 corpus: scripts in the shape of the RFC 5228
        // examples (section cited per script), each pinned to its
        // AST/action shape and clean under validate_sieve.
        let cases: &[(&str, &str)] = &[
            // RFC 5228 4.1 keep / 3.2 require.
            ("keep;", "keep"),
            // RFC 5228 4.2 fileinto.
            (
                "require \"fileinto\";\nif header :contains \"Subject\" \"invoice\" { fileinto \"Billing\"; }",
                "file into \"Billing\"",
            ),
            // RFC 5228 4.3 redirect.
            ("redirect \"other@example.com\";", "redirect to other@example.com"),
            // RFC 5228 4.4 discard.
            ("if header :contains \"Subject\" \"spam\" { discard; }", "discard"),
            // RFC 5228 5.1 address test with :domain part.
            (
                "if address :domain :is \"From\" \"example.com\" { keep; }",
                "keep",
            ),
            // RFC 5228 5.2 allof / 5.8 not.
            (
                "if allof (header :contains \"Subject\" \"report\", not header :contains \"From\" \"boss\") { keep; }",
                "keep",
            ),
            // RFC 5228 5.3 anyof.
            (
                "if anyof (header :contains \"Subject\" \"urgent\", header :contains \"Subject\" \"asap\") { keep; }",
                "keep",
            ),
            // RFC 5228 5.5 exists.
            ("if not exists \"List-Id\" { keep; }", "keep"),
            // RFC 5228 5.7 header, string lists both sides.
            (
                "if header :is [\"Subject\", \"X-Tag\"] [\"one\", \"two\"] { discard; }",
                "discard",
            ),
            // RFC 5228 5.9 size with K quantifier (2.4.1 numbers).
            ("if size :over 100K { discard; }", "discard"),
            // RFC 5228 5.10 true / 3.3 stop.
            ("if true { keep; stop; }", "keep"),
            // RFC 5228 2.7.1 :matches glob.
            (
                "if header :matches \"Subject\" \"invoice #*\" { keep; }",
                "keep",
            ),
            // RFC 5228 3.1 if/elsif/else chain.
            (
                "require \"fileinto\";\nif header :contains \"Subject\" \"a\" { fileinto \"A\"; } elsif header :contains \"Subject\" \"b\" { fileinto \"B\"; } else { keep; }",
                "file into \"A\"",
            ),
            // RFC 5228 2.4.2 text: multi-line literal (reject is
            // RFC 5429, modelled here as an action shape only).
            (
                "require \"reject\";\nif header :contains \"Subject\" \"junk\" { reject text:\nGo away.\n.\n; }",
                "reject: Go away.\n",
            ),
        ];
        assert!(cases.len() >= 10);
        for (script, first_action) in cases {
            let parsed = parse_sieve(script).unwrap_or_else(|e| panic!("{script}: {e}"));
            let diags = validate_sieve(&parsed);
            assert!(
                diags.iter().all(|d| d.severity != SieveSeverity::Error),
                "{script}: {diags:?}"
            );
            fn first(cmds: &[SieveCommand]) -> Option<String> {
                for cmd in cmds {
                    match cmd {
                        SieveCommand::Action(a) => return Some(a.describe()),
                        SieveCommand::If { branches, .. } => {
                            if let Some(found) = branches.first().and_then(|(_, b)| first(b)) {
                                return Some(found);
                            }
                        }
                        _ => {}
                    }
                }
                None
            }
            assert_eq!(
                first(&parsed.commands).as_deref(),
                Some(*first_action),
                "{script}"
            );
        }
        // Pinned AST details: size quantifier and match types.
        let parsed = parse_sieve("if size :over 2M { discard; }").unwrap();
        match &parsed.commands[0] {
            SieveCommand::If { branches, .. } => assert_eq!(
                branches[0].0,
                SieveTest::Size {
                    over: true,
                    bytes: 2 * 1024 * 1024
                }
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn sieve_truncation_and_mutation_sweep_never_panics() {
        // Issue #820: every-prefix truncation plus a seeded
        // byte-flip sweep; output stays bounded by the parser caps.
        let seed = "require [\"fileinto\", \"vacation\"];\nif allof (header :contains \"Subject\" \"invoice\", size :under 1M) { fileinto \"Billing\"; } elsif address :domain :is \"From\" \"example.com\" { vacation :days 3 \"away\"; } else { keep; }\n";
        for end in 0..=seed.len() {
            if seed.is_char_boundary(end) {
                if let Ok(parsed) = parse_sieve(&seed[..end]) {
                    assert!(parsed.commands.len() <= MAX_SIEVE_COMMANDS);
                }
            }
        }
        let mut state: u64 = 0x8200_2026_1221;
        let bytes = seed.as_bytes();
        for _ in 0..1500 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pos = (state >> 33) as usize % bytes.len();
            let mut mutated = bytes.to_vec();
            mutated[pos] = b"{}()[];,:\"#/*0123456789KMG"[((state >> 40) as usize) % 26];
            if let Ok(s) = std::str::from_utf8(&mutated) {
                if let Ok(parsed) = parse_sieve(s) {
                    assert!(parsed.commands.len() <= MAX_SIEVE_COMMANDS);
                    let _ = validate_sieve(&parsed);
                }
            }
        }
    }

    #[test]
    fn sieve_bombs_and_unsupported_extensions_fail_explicitly() {
        // Nesting bombs: test nesting and block nesting.
        let deep_test = format!("if {}true {{ keep; }}", "not ".repeat(64));
        assert!(parse_sieve(&deep_test).is_err(), "test nesting bound");
        let deep_allof = format!(
            "if {}true{} {{ keep; }}",
            "allof (".repeat(64),
            ")".repeat(64)
        );
        assert!(parse_sieve(&deep_allof).is_err(), "allof nesting bound");
        let deep_block = format!("{}keep;{}", "if true { ".repeat(64), "}".repeat(64));
        assert!(parse_sieve(&deep_block).is_err(), "block nesting bound");
        // String-length bomb and script-size bomb.
        let long_string = format!("redirect \"{}@example.com\";", "a".repeat(MAX_SIEVE_STRING));
        assert!(parse_sieve(&long_string).is_err(), "string bound");
        assert!(parse_sieve(&"keep;".repeat(MAX_SIEVE_SCRIPT_BYTES)).is_err());
        // Unsupported extension command/test/tag: explicit error,
        // never silently ignored.
        assert!(parse_sieve("require \"editheader\"; addheader \"X\" \"y\";").is_ok());
        assert!(parse_sieve("if date :is \"day\" \"1\" { keep; }").is_err());
        assert!(parse_sieve("keep :frobnicate;").is_err());
        assert!(parse_sieve("vacation :frobnicate \"away\";").is_err());
        // Unknown capability: parse succeeds, validation names it.
        let parsed = parse_sieve("require \"made-up-cap\"; keep;").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.message.contains("made-up-cap")));
    }
    #[test]
    fn sieve_no_silent_drops_vacation_ereject_body_transform() {
        // Issue #820 remainder: constructs that were parsed and
        // silently dropped/downgraded are now retained or
        // refused by name.
        // RFC 5230 vacation tags pinned in the AST.
        let parsed = parse_sieve(
            "require \"vacation\"; vacation :days 5 :subject \"Away\" :from \"me@example.com\" :handle \"trip-1\" :addresses [\"me@example.com\", \"alias@example.com\"] :mime \"Content-Type: text/plain\\r\\n\\r\\nAway.\";",
        )
        .unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .all(|d| d.severity != SieveSeverity::Error));
        match &parsed.commands[1] {
            SieveCommand::Action(SieveAction::Vacation {
                days,
                from,
                handle,
                addresses,
                mime,
                ..
            }) => {
                assert_eq!(*days, Some(5));
                assert_eq!(from.as_deref(), Some("me@example.com"));
                assert_eq!(handle.as_deref(), Some("trip-1"));
                assert_eq!(addresses.len(), 2);
                assert!(*mime);
            }
            other => panic!("{other:?}"),
        }
        // Invalid retained values are validation errors.
        for script in [
            "require \"vacation\"; vacation :from \"not-an-email\" \"away\";",
            "require \"vacation\"; vacation :addresses [\"nope\"] \"away\";",
            "require \"vacation\"; vacation :handle \"  \" \"away\";",
        ] {
            let parsed = parse_sieve(script).unwrap();
            assert!(
                validate_sieve(&parsed)
                    .iter()
                    .any(|d| d.severity == SieveSeverity::Error),
                "{script}"
            );
        }
        // RFC 6131 :seconds refused by name.
        let e = parse_sieve("require \"vacation\"; vacation :seconds 60 \"away\";").unwrap_err();
        assert!(e.message.contains(":seconds"), "{e}");
        // ereject is distinct and needs its own capability.
        let parsed = parse_sieve("require \"reject\"; ereject \"no\";").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.message.contains("ereject")));
        let parsed = parse_sieve("require \"ereject\"; ereject \"no\";").unwrap();
        assert!(validate_sieve(&parsed)
            .iter()
            .all(|d| d.severity != SieveSeverity::Error));
        match &parsed.commands[1] {
            SieveCommand::Action(a) => assert_eq!(a.describe(), "ereject: no"),
            other => panic!("{other:?}"),
        }
        // RFC 5173 transform retained; default :text; :content
        // refused by name; :raw preview is honest in diagnostics.
        let parsed =
            parse_sieve("require \"body\"; if body :raw :contains \"x\" { keep; }").unwrap();
        match &parsed.commands[1] {
            SieveCommand::If { branches, .. } => assert!(matches!(
                branches[0].0,
                SieveTest::Body {
                    transform: BodyTransform::Raw,
                    ..
                }
            )),
            other => panic!("{other:?}"),
        }
        let e = parse_sieve(
            "require \"body\"; if body :content \"text/html\" :contains \"x\" { keep; }",
        )
        .unwrap_err();
        assert!(e.message.contains(":content"), "{e}");
        let out = eval(
            "require \"body\"; if body :raw :contains \"hello\" { keep; }",
            &msg("a@b.com", "hi"),
        );
        assert!(
            out.diagnostics.iter().any(|d| d.contains(":raw")),
            "{:?}",
            out.diagnostics
        );
        // Variables two-string flag form now implemented
        // (RFC 5229 + 5232): parses to FlagVariable, and
        // validation names the missing "variables" require.
        let parsed =
            parse_sieve("require \"imap4flags\"; setflag \"myvar\" \"\\\\Seen\";").unwrap();
        assert!(matches!(
            parsed.commands[1],
            SieveCommand::Action(SieveAction::FlagVariable { .. })
        ));
        assert!(validate_sieve(&parsed)
            .iter()
            .any(|d| d.message.contains("variables")));
    }

    #[test]
    fn sieve_grammar_laxness_and_name_validation() {
        // Bracketed single string is not a string (RFC 5228
        // 2.4.2): refused, not silently unwrapped.
        for script in [
            "require \"fileinto\"; fileinto [\"Folder\"];",
            "redirect [\"a@example.com\"];",
            "require \"reject\"; reject [\"no\"];",
            "if header :comparator [\"i;octet\"] :is \"Subject\" \"x\" { keep; }",
            "require \"vacation\"; vacation [\"away\"];",
        ] {
            assert!(parse_sieve(script).is_err(), "{script}");
        }
        // Envelope parts other than from/to (RFC 5228 5.4) and
        // invalid header field names are validation errors,
        // never silent never-matches.
        for script in [
            "if envelope :is \"subject\" \"x\" { keep; }",
            "if header :is \"Sub ject\" \"x\" { keep; }",
            "if header :is \"\" \"x\" { keep; }",
            "if exists \"Bad:Name\" { keep; }",
            "if address :is \"From: x\" \"a@example.com\" { keep; }",
        ] {
            let parsed = parse_sieve(script).unwrap();
            assert!(
                validate_sieve(&parsed)
                    .iter()
                    .any(|d| d.severity == SieveSeverity::Error),
                "{script}: {:?}",
                validate_sieve(&parsed)
            );
        }
        // A single leading BOM is accepted; a mid-script BOM is not.
        assert!(parse_sieve("\u{feff}keep;").is_ok());
        assert!(parse_sieve("keep; \u{feff}discard;").is_err());
        // Hostile sweep over the new surfaces: every prefix of a
        // vacation/ereject/body script, plus seeded mutations,
        // never panics and stays bounded through validate+eval.
        let seed = "require [\"vacation\", \"ereject\", \"body\"]; if body :raw :contains \"invoice\" { vacation :days 3 :handle \"h\" :addresses [\"me@example.com\"] \"away\"; } elsif envelope :domain :is \"from\" \"example.com\" { ereject \"no\"; } else { keep; }\n";
        let m = msg("a@example.com", "invoice");
        for end in 0..=seed.len() {
            if seed.is_char_boundary(end) {
                if let Ok(parsed) = parse_sieve(&seed[..end]) {
                    assert!(parsed.commands.len() <= MAX_SIEVE_COMMANDS);
                    let _ = validate_sieve(&parsed);
                    let _ = evaluate_sieve(&parsed, &m, &SieveContext::default());
                }
            }
        }
        let mut state: u64 = 0x8200_2026_1222;
        let bytes = seed.as_bytes();
        for _ in 0..1500 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pos = (state >> 33) as usize % bytes.len();
            let mut mutated = bytes.to_vec();
            mutated[pos] = b"{}()[];,:\"#/*0123456789"[((state >> 40) as usize) % 23];
            if let Ok(text) = std::str::from_utf8(&mutated) {
                if let Ok(parsed) = parse_sieve(text) {
                    assert!(parsed.commands.len() <= MAX_SIEVE_COMMANDS);
                    let _ = validate_sieve(&parsed);
                    let _ = evaluate_sieve(&parsed, &m, &SieveContext::default());
                }
            }
        }
    }

    #[test]
    fn date_extension_all_parts_zones_and_honest_preview() {
        // msg() date_unix 1_700_000_000 = Tue 2023-11-14
        // 22:13:20 UTC. Every RFC 5260 4.2 part, exact format.
        let utc = |part| date_part_value(1_700_000_000, 0, part);
        assert_eq!(utc(DatePart::Year), "2023");
        assert_eq!(utc(DatePart::Month), "11");
        assert_eq!(utc(DatePart::Day), "14");
        assert_eq!(utc(DatePart::Date), "2023-11-14");
        assert_eq!(utc(DatePart::Julian), "60262"); // Modified Julian Day
        assert_eq!(utc(DatePart::Hour), "22");
        assert_eq!(utc(DatePart::Minute), "13");
        assert_eq!(utc(DatePart::Second), "20");
        assert_eq!(utc(DatePart::Time), "22:13:20");
        assert_eq!(utc(DatePart::Iso8601), "2023-11-14T22:13:20Z");
        assert_eq!(utc(DatePart::Std11), "Tue, 14 Nov 2023 22:13:20 +0000");
        assert_eq!(utc(DatePart::Zone), "+0000");
        assert_eq!(utc(DatePart::Weekday), "2");
        // :zone shifts across midnight; zero offset zone part
        // always renders with a positive sign (RFC 5260 4.2).
        assert_eq!(
            date_part_value(1_700_000_000, 330, DatePart::Iso8601),
            "2023-11-15T03:43:20+05:30"
        );
        assert_eq!(date_part_value(1_700_000_000, 330, DatePart::Weekday), "3");
        assert_eq!(
            date_part_value(1_700_000_000, -300, DatePart::Time),
            "17:13:20"
        );
        assert_eq!(date_part_value(0, 0, DatePart::Julian), "40587");
        assert_eq!(date_part_value(0, 0, DatePart::Weekday), "4"); // Thu epoch

        let m = msg("a@b.com", "x");
        // Weekend-style script in a named zone; tag order after
        // the match type (RFC 5260 examples) also parses.
        let out = eval(
            "require [\"date\", \"fileinto\"]; if date :is :zone \"+0530\" \"date\" \"weekday\" \"3\" { fileinto \"Wed\"; }",
            &m,
        );
        assert_eq!(out.actions.len(), 1, "{:?}", out.diagnostics);
        // Default zone previews in UTC and says so.
        let out = eval(
            "require \"date\"; if date :is \"date\" \"hour\" \"22\" { discard; }",
            &m,
        );
        assert_eq!(out.actions, vec![SieveAction::Discard]);
        assert!(
            out.diagnostics.iter().any(|d| d.contains("UTC used")),
            "{:?}",
            out.diagnostics
        );
        // Caller-supplied local zone suppresses that diagnostic.
        let parsed =
            parse_sieve("require \"date\"; if date :is \"date\" \"hour\" \"17\" { discard; }")
                .unwrap();
        let ctx = SieveContext {
            local_zone_offset_minutes: Some(-300),
            ..Default::default()
        };
        let out = evaluate_sieve(&parsed, &m, &ctx);
        assert_eq!(out.actions, vec![SieveAction::Discard]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        // :originalzone needs the caller-supplied original
        // offset; without it the test is false, never UTC.
        let parsed = parse_sieve(
            "require \"date\"; if date :originalzone :is \"date\" \"zone\" \"+0530\" { discard; }",
        )
        .unwrap();
        let out = evaluate_sieve(&parsed, &m, &SieveContext::default());
        assert!(out.actions.is_empty() && out.implicit_keep);
        assert!(
            out.diagnostics.iter().any(|d| d.contains(":originalzone")),
            "{:?}",
            out.diagnostics
        );
        let ctx = SieveContext {
            original_zone_offset_minutes: Some(330),
            ..Default::default()
        };
        assert_eq!(
            evaluate_sieve(&parsed, &m, &ctx).actions,
            vec![SieveAction::Discard]
        );
        // exists/header now agree with the stored Date instant;
        // unknown date (0) is absent and date tests are false.
        let out = eval("if exists \"Date\" { discard; }", &m);
        assert_eq!(out.actions, vec![SieveAction::Discard]);
        let mut unknown = msg("a@b.com", "x");
        unknown.date_unix = 0;
        let out = eval(
            "require \"date\"; if anyof(exists \"Date\", date :zone \"+0000\" :is \"date\" \"year\" \"1970\") { discard; }",
            &unknown,
        );
        assert!(out.actions.is_empty() && out.implicit_keep);
        assert!(
            out.diagnostics.iter().any(|d| d.contains("unknown")),
            "{:?}",
            out.diagnostics
        );
        // Non-Date date headers are not retained: named false.
        let out = eval(
            "require \"date\"; if date :zone \"+0000\" :is \"received\" \"weekday\" \"2\" { discard; }",
            &m,
        );
        assert!(out.actions.is_empty());
        assert!(
            out.diagnostics.iter().any(|d| d.contains("received")),
            "{:?}",
            out.diagnostics
        );
        // :matches/:contains/comparator path is shared.
        let out = eval(
            "require \"date\"; if date :zone \"+0000\" :matches \"date\" \"iso8601\" \"2023-11-14T*Z\" { discard; }",
            &m,
        );
        assert_eq!(out.actions, vec![SieveAction::Discard]);
    }

    #[test]
    fn currentdate_clock_and_date_validation() {
        let m = msg("a@b.com", "x");
        let parsed = parse_sieve(
            "require [\"date\", \"fileinto\"]; if currentdate :zone \"-0500\" :is \"weekday\" [\"0\", \"6\"] { fileinto \"Weekend\"; }",
        )
        .unwrap();
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
        // Sat 2023-11-18 11:00 UTC = 06:00 at -0500.
        let ctx = SieveContext {
            now_unix: Some(1_700_305_200),
            ..Default::default()
        };
        assert_eq!(evaluate_sieve(&parsed, &m, &ctx).actions.len(), 1);
        // No supplied clock: false plus named diagnostic.
        let out = evaluate_sieve(&parsed, &m, &SieveContext::default());
        assert!(out.actions.is_empty() && out.implicit_keep);
        assert!(
            out.diagnostics.iter().any(|d| d.contains("no clock")),
            "{:?}",
            out.diagnostics
        );
        // Missing require is an error; "date" and "index" are
        // both implemented, no unsupported warning remains.
        let parsed = parse_sieve("if currentdate :is \"year\" \"2023\" { keep; }").unwrap();
        assert!(validate_sieve(&parsed).iter().any(|d| {
            d.severity == SieveSeverity::Error && d.message.contains("needs require \"date\"")
        }));
        let parsed = parse_sieve("require [\"date\", \"index\"]; keep;").unwrap();
        let diags = validate_sieve(&parsed);
        assert!(diags.is_empty(), "{diags:?}");
        // Parse refusals, each by name.
        for script in [
            "require \"date\"; if date :zone \"+0000\" :originalzone \"date\" \"hour\" \"22\" { keep; }",
            "require \"date\"; if currentdate :originalzone \"hour\" \"22\" { keep; }",
            "require \"date\"; if date :zone \"+2460\" \"date\" \"hour\" \"22\" { keep; }",
            "require \"date\"; if date :zone \"+05:30\" \"date\" \"hour\" \"22\" { keep; }",
            "require \"date\"; if date :zone \"0530\" \"date\" \"hour\" \"22\" { keep; }",
            "require \"date\"; if date :zone \"+0000\" :zone \"-0500\" \"date\" \"hour\" \"22\" { keep; }",
            "require \"date\"; if date \"date\" \"century\" \"21\" { keep; }",
            "require [\"date\", \"index\"]; if date :index 0 \"date\" \"hour\" \"22\" { keep; }",
            "if header :zone \"+0000\" :is \"Subject\" \"x\" { keep; }",
            "require \"date\"; if date [\"date\"] \"hour\" \"22\" { keep; }",
        ] {
            assert!(parse_sieve(script).is_err(), "{script}");
        }
        // Manually built ASTs are validated too (bad header
        // name, empty keys, out-of-range zone, both zone tags).
        let script = SieveScript {
            requires: vec!["date".into()],
            commands: vec![SieveCommand::If {
                branches: vec![(
                    SieveTest::Date {
                        header: Some("Bad:Name".into()),
                        part: DatePart::Hour,
                        keys: vec![],
                        match_type: MatchType::Is,
                        comparator: Comparator::AsciiCasemap,
                        zone_offset_minutes: Some(99_999),
                        original_zone: true,
                        index: None,
                    },
                    vec![SieveCommand::Action(SieveAction::Discard)],
                )],
                else_block: None,
            }],
        };
        let errors = validate_sieve(&script)
            .iter()
            .filter(|d| d.severity == SieveSeverity::Error)
            .count();
        assert!(errors >= 4, "{:?}", validate_sieve(&script));
        // Evaluation of that hostile AST never panics/matches.
        let out = evaluate_sieve(&script, &m, &SieveContext::default());
        assert!(out.actions.is_empty());
    }

    #[test]
    fn date_script_hostile_sweep_never_panics() {
        let seed = "require [\"date\", \"fileinto\"]; if allof(date :zone \"+0530\" :matches \"date\" \"iso8601\" \"2023-*\", currentdate :is \"weekday\" [\"0\", \"6\"]) { fileinto \"W\"; } elsif date :originalzone :contains \"date\" \"std11\" \"Nov\" { discard; } else { keep; }\n";
        let m = msg("a@example.com", "x");
        let ctx = SieveContext {
            now_unix: Some(1_700_000_000),
            original_zone_offset_minutes: Some(330),
            ..Default::default()
        };
        for end in 0..=seed.len() {
            if seed.is_char_boundary(end) {
                if let Ok(parsed) = parse_sieve(&seed[..end]) {
                    let _ = validate_sieve(&parsed);
                    let _ = evaluate_sieve(&parsed, &m, &ctx);
                }
            }
        }
        let mut state: u64 = 0x5260_2026_1222;
        let bytes = seed.as_bytes();
        for _ in 0..800 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pos = (state >> 33) as usize % bytes.len();
            let mut mutated = bytes.to_vec();
            mutated[pos] = b"{}()[];,:\"#/*0123456789+-"[(state >> 40) as usize % 25];
            if let Ok(text) = std::str::from_utf8(&mutated) {
                if let Ok(parsed) = parse_sieve(text) {
                    let _ = validate_sieve(&parsed);
                    let _ = evaluate_sieve(&parsed, &m, &ctx);
                }
            }
        }
    }

    #[test]
    fn sieve_extensions_end_to_end_preview() {
        // Whole family: variables+matches captures, subaddress,
        // relational count/value, index, duplicate, editheader,
        // ihave, mailbox/special-use, spam/virus, include,
        // foreverypart/extracttext/break.
        let script = r#"
require ["variables","subaddress","relational","comparator-i;ascii-numeric","index","duplicate","editheader","ihave","mailbox","special-use","spamtest","virustest","include","foreverypart","mime","fileinto"];
if address :detail :is "to" "billing" { set "tag" "billing"; }
if header :matches "Subject" "Invoice *" { set "num" "${1}"; }
if header :count "ge" "To" "1" { set "counted" "yes"; }
if string :value "gt" :comparator "i;ascii-numeric" "${num}" "9" { set "big" "yes"; }
if ihave "fileinto" { set "have" "yes"; }
if mailboxexists ["INBOX", "\\Sent"] { set "boxes" "yes"; }
if spamtest :percent :value "ge" "50" { set "spam" "yes"; }
if virustest :value "lt" "10" { set "clean" "yes"; }
if duplicate { set "dup" "yes"; }
addheader "X-Tag" "${tag}";
deleteheader :index 1 "X-Tag";
addheader :last "X-Num" "${num}";
include :optional "helpers";
foreverypart {
  if header :contains "Content-Type" "text/plain" {
    extracttext :first 5 "snippet";
    break;
  }
}
if string :is "${tag}" "billing" { fileinto :create :specialuse "\\Sent" "Sent"; }
"#;
        let parsed = parse_sieve(script).unwrap();
        assert!(
            validate_sieve(&parsed).is_empty(),
            "{:?}",
            validate_sieve(&parsed)
        );
        let mut m = msg("alice@example.com", "Invoice 42");
        m.to = vec![Address::new(None, "me+billing@example.com")];
        let ctx = SieveContext {
            now_unix: Some(1_700_000_000),
            capabilities: vec!["fileinto".into()],
            known_mailboxes: vec!["INBOX".into(), "Sent".into()],
            special_use_mailboxes: vec![("\\Sent".into(), "Sent".into())],
            spam_percent: Some(80),
            virus_percent: Some(0),
            included_scripts: vec![(
                "helpers".into(),
                "require \"variables\"; set \"included\" \"yes\";".into(),
            )],
            ..Default::default()
        };
        let out = evaluate_sieve(&parsed, &m, &ctx);
        let var = |name: &str| {
            out.variables
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(var("tag").as_deref(), Some("billing"));
        assert_eq!(var("num").as_deref(), Some("42"));
        assert_eq!(var("counted").as_deref(), Some("yes"));
        assert_eq!(var("big").as_deref(), Some("yes"));
        assert_eq!(var("have").as_deref(), Some("yes"));
        assert_eq!(var("boxes").as_deref(), Some("yes"));
        assert_eq!(var("spam").as_deref(), Some("yes"));
        assert_eq!(var("clean").as_deref(), Some("yes"));
        assert_eq!(var("dup"), None, "first sight is not a duplicate");
        assert_eq!(out.duplicate_keys_to_record.len(), 1);
        assert_eq!(var("included").as_deref(), Some("yes"));
        assert_eq!(var("snippet").as_deref(), Some("hello"));
        assert!(out
            .edited_headers
            .iter()
            .any(|(n, v)| n == "X-Num" && v == "42"));
        assert!(!out.edited_headers.iter().any(|(n, _)| n == "X-Tag"));
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SieveAction::FileInto { create: true, special_use: Some(attr), .. } if attr == "\\Sent"
        )));
        // Second sight inside the window is a duplicate.
        let ctx2 = SieveContext {
            duplicate_seen: vec![(out.duplicate_keys_to_record[0].clone(), 1_700_000_000)],
            ..ctx.clone()
        };
        let out2 = evaluate_sieve(&parsed, &m, &ctx2);
        assert!(out2.variables.iter().any(|(k, v)| k == "dup" && v == "yes"));
        // Missing requires are named errors, not silent.
        let bare = parse_sieve("if duplicate { discard; }").unwrap();
        assert!(validate_sieve(&bare)
            .iter()
            .any(|d| d.message.contains("duplicate")));
        // Hostile include names refused in validation.
        let bad = parse_sieve("require \"include\"; include \"../etc\";").unwrap();
        assert!(!validate_sieve(&bad).is_empty());
    }
}
