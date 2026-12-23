//! Whole-vertical bundle completion: i18n, preferences + audit
//! persistence, firewall log parsing, accessibility semantics, and
//! read-only agent health/analysis/export helpers.
//!
//! Honesty: nothing here enforces anything. Log parsing only reads
//! text the caller supplies (or a file the caller names); persistence
//! only writes Crabby's own prefs/audit files; analysis is pure.

use crate::{Action, AuditEntry, Direction, Profile, Rule, Snapshot};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Read a whole text file with a hard size cap (hostile/oversized
/// files are refused by name instead of being loaded unbounded).
pub fn read_text_bounded(path: &Path, cap: u64) -> Result<String, String> {
    // Refuse symlinks/non-regular files (a FIFO would block the
    // open; a symlink could redirect a prefs/audit read), open
    // nonblocking on unix, and saturate cap+1 so cap=u64::MAX
    // cannot wrap to 0.
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let f = opts.open(path).map_err(|e| e.to_string())?;
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    f.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > cap {
        return Err(format!("{} exceeds {cap} byte limit", path.display()));
    }
    String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

/// Atomic save: unique `create_new` temp (never follows a planted
/// symlink at a predictable name), 0600 on Unix, fsync, rename over.
fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crabby-firewall".into());
    for _ in 0..16 {
        let tmp = path.with_file_name(format!(
            "{name}.tmp-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                let r = f
                    .write_all(text.as_bytes())
                    .and_then(|_| f.sync_all())
                    .and_then(|_| std::fs::rename(&tmp, path));
                if r.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                return r.map_err(|e| e.to_string());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a unique temp file".into())
}

// ------------------------------------------------------------------ i18n
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}
impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // "en", "en-US", "en_US.UTF-8" are locales; "en-", "en-!!"
        // and other garbage are not.
        let lower = s.to_ascii_lowercase();
        let mut parts = lower.split(['-', '_']);
        let lang = parts.next()?;
        if lang.len() != 2 || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if s.len() > 32 {
            return None;
        }
        for part in parts {
            // Each suffix part is alphanumerics with single internal
            // '.'/'@' separators: "en-US.", "en-@", "en-US..UTF-8"
            // are garbage suffixes, not locales.
            if part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'@'))
                || !part
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || !part
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || part.contains("..")
                || part.contains(".@")
                || part.contains("@.")
                || part.contains("@@")
            {
                return None;
            }
        }
        match lang {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    pub fn from_env() -> Locale {
        for k in ["CRABBY_FW_LOCALE", "LANG"] {
            if let Ok(v) = std::env::var(k) {
                if let Some(l) = Locale::parse(&v) {
                    return l;
                }
            }
        }
        Locale::En
    }
}
/// Chrome/status strings. Rule/backend raw text stays untranslated.
pub fn t(locale: Locale, key: &str) -> &'static str {
    let (en, fr, de, es) = match key {
        "title" => ("Firewall", "Pare-feu", "Firewall", "Cortafuegos"),
        "refresh" => ("Refresh", "Actualiser", "Aktualisieren", "Actualizar"),
        "new_rule" => ("New rule", "Nouvelle règle", "Neue Regel", "Nueva regla"),
        "delete_rule" => (
            "Delete rule",
            "Supprimer la règle",
            "Regel löschen",
            "Eliminar regla",
        ),
        "search" => (
            "Search rules",
            "Rechercher des règles",
            "Regeln suchen",
            "Buscar reglas",
        ),
        "allow" => ("Allow", "Autoriser", "Zulassen", "Permitir"),
        "block" => ("Block", "Bloquer", "Blockieren", "Bloquear"),
        "inbound" => ("Inbound", "Entrant", "Eingehend", "Entrante"),
        "outbound" => ("Outbound", "Sortant", "Ausgehend", "Saliente"),
        "home" => ("Home", "Domicile", "Zuhause", "Hogar"),
        "public" => ("Public", "Public", "Öffentlich", "Público"),
        "all" => ("All", "Tous", "Alle", "Todos"),
        "on" => ("On", "Activé", "Ein", "Activado"),
        "off" => ("Off", "Désactivé", "Aus", "Desactivado"),
        "unavailable" => (
            "Firewall unavailable",
            "Pare-feu indisponible",
            "Firewall nicht verfügbar",
            "Cortafuegos no disponible",
        ),
        "no_rules" => (
            "No rules match",
            "Aucune règle",
            "Keine Regeln",
            "Sin reglas",
        ),
        "confirm" => ("Confirm", "Confirmer", "Bestätigen", "Confirmar"),
        "cancel" => ("Cancel", "Annuler", "Abbrechen", "Cancelar"),
        "demo" => (
            "Demo data — changes disabled",
            "Données démo — modifications désactivées",
            "Demodaten — Änderungen deaktiviert",
            "Datos de demostración — cambios desactivados",
        ),
        _ => return key_static(key),
    };
    match locale {
        Locale::En => en,
        Locale::Fr => fr,
        Locale::De => de,
        Locale::Es => es,
    }
}
fn key_static(k: &str) -> &'static str {
    match k {
        _ => "?",
    }
}
pub fn action_label(l: Locale, a: Action) -> &'static str {
    match a {
        Action::Allow => t(l, "allow"),
        Action::Block => t(l, "block"),
        _ => a.label(),
    }
}
pub fn direction_label(l: Locale, d: Direction) -> &'static str {
    match d {
        Direction::Inbound => t(l, "inbound"),
        Direction::Outbound => t(l, "outbound"),
        _ => d.label(),
    }
}
pub fn profile_label(l: Locale, p: Profile) -> &'static str {
    match p {
        Profile::All => t(l, "all"),
        Profile::Home => t(l, "home"),
        Profile::Public => t(l, "public"),
    }
}

// ------------------------------------------------------------ preferences
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub theme: String,
    pub profile: Profile,
    pub locale: Locale,
}
impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: "glass".into(),
            profile: Profile::All,
            locale: Locale::En,
        }
    }
}
impl Prefs {
    pub fn to_text(&self) -> String {
        // Only known theme tokens are ever written: a hostile theme
        // string must not inject extra prefs lines (e.g. a second
        // profile=/locale=) into the file.
        let theme = match self.theme.as_str() {
            "light" | "dark" | "glass" => self.theme.as_str(),
            _ => "glass",
        };
        format!(
            "theme={}\nprofile={}\nlocale={}\n",
            theme,
            match self.profile {
                Profile::All => "all",
                Profile::Home => "home",
                Profile::Public => "public",
            },
            self.locale.code()
        )
    }
    pub fn from_text(s: &str) -> Prefs {
        let mut p = Prefs::default();
        // First occurrence wins: a duplicated key later in the file
        // must not silently override the earlier value. Bounded
        // scan with a set: a Vec scan per line is quadratic on a
        // hostile prefs text full of junk keys.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Exact writer grammar (`key=value` LF lines): padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one.
        for line in s.split('\n').take(1024) {
            if let Some((k, v)) = line.split_once('=') {
                if !matches!(k, "theme" | "profile" | "locale") || !seen.insert(k) {
                    continue;
                }
                match (k, v) {
                    ("theme", v @ ("light" | "dark" | "glass")) => p.theme = v.into(),
                    ("profile", "home") => p.profile = Profile::Home,
                    ("profile", "public") => p.profile = Profile::Public,
                    ("profile", "all") => p.profile = Profile::All,
                    // Writer emits Locale::code() only; env
                    // leniency in Locale::parse (case/region/
                    // codeset) must not repair a persisted value.
                    ("locale", "en") => p.locale = Locale::En,
                    ("locale", "fr") => p.locale = Locale::Fr,
                    ("locale", "de") => p.locale = Locale::De,
                    ("locale", "es") => p.locale = Locale::Es,
                    _ => {}
                }
            }
        }
        p
    }
    pub fn path() -> Option<PathBuf> {
        config_file("CRABBY_FW_PREFS", "prefs.txt")
    }
    pub fn load() -> Prefs {
        Self::path()
            .and_then(|p| read_text_bounded(&p, 64 * 1024).ok())
            .map(|s| Prefs::from_text(&s))
            .unwrap_or_default()
    }
    /// Atomic save (unique tmp + fsync + rename, 0600 on Unix);
    /// never touches firewall state.
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = Self::path().ok_or("no config directory")?;
        write_atomic(&path, &self.to_text())?;
        Ok(path)
    }
}

/// Config file path: explicit env override must be absolute, and
/// a relative XDG_CONFIG_HOME / HOME is refused (per XDG spec a
/// relative value is invalid and would write relative to cwd).
fn config_file(env_key: &str, name: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_key) {
        let p = PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".config"))
        })?;
    Some(base.join("crabby-firewall").join(name))
}

/// Where the GUI persists its hash-chained audit log.
pub fn audit_path() -> Option<PathBuf> {
    config_file("CRABBY_FW_AUDIT", "audit.txt")
}

// ------------------------------------------------------- audit persistence
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of [`esc`]: only `\\`/`\t`/`\n`/`\r`
/// decode. A foreign escape (`\q`, trailing backslash) is
/// not an audit line this writer produced; preserving it
/// would let the hash chain verify over text that was
/// never the recorded field, so callers refuse the log.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
/// Strict u64: digits only, no sign, no leading zeros.
fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

pub fn audit_to_text(entries: &[AuditEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            [
                e.seq.to_string(),
                e.unix.to_string(),
                esc(&e.actor),
                esc(&e.action),
                esc(&e.target),
                esc(&e.outcome),
                esc(&e.detail),
                // Hash fields are escaped too: a crafted hash with a
                // tab/newline must not inject extra audit lines.
                esc(&e.prev_hash),
                esc(&e.hash),
            ]
            .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn audit_from_text(s: &str) -> Result<Vec<AuditEntry>, String> {
    Ok(audit_from_text_checkpoint(s)?.0)
}

/// Checkpoint header line: `#checkpoint\t<dropped>\t<anchor_seq>\t<anchor_hash>`
/// recording entries dropped by the retention cap, so a capped log
/// still verifies from its anchor instead of "genesis".
pub fn audit_to_text_checkpoint(
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> String {
    let body = audit_to_text(entries);
    if dropped == 0 && anchor_seq == 0 {
        body
    } else if body.is_empty() {
        format!("#checkpoint\t{dropped}\t{anchor_seq}\t{}", esc(anchor_hash))
    } else {
        format!(
            "#checkpoint\t{dropped}\t{anchor_seq}\t{}\n{body}",
            esc(anchor_hash)
        )
    }
}

pub fn audit_from_text_checkpoint(s: &str) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let mut dropped = 0u64;
    let mut anchor_seq = 0u64;
    let mut anchor_hash = "genesis".to_string();
    let mut out = Vec::new();
    if s.is_empty() {
        return Ok((out, dropped, anchor_seq, anchor_hash));
    }
    // Exact writer grammar: LF-joined lines, no blank padding,
    // no trailing newline, no raw CR anywhere (esc() only ever
    // emits CR escaped). Anything else was not written here.
    for (i, line) in s.split('\n').enumerate() {
        if line.is_empty() || line.contains('\r') {
            return Err(format!("audit line {}: blank or CR line", i + 1));
        }
        if let Some(rest) = line.strip_prefix("#checkpoint\t") {
            if i != 0 {
                return Err("audit checkpoint must be the first line".into());
            }
            let f: Vec<&str> = rest.split('\t').collect();
            if f.len() != 3 {
                return Err("bad audit checkpoint line".into());
            }
            dropped = parse_u64_strict(f[0]).ok_or("bad checkpoint dropped")?;
            anchor_seq = parse_u64_strict(f[1]).ok_or("bad checkpoint anchor seq")?;
            // dropped counts exactly the entries before the anchor;
            // disagreement means the checkpoint was tampered with.
            if dropped != anchor_seq {
                return Err("audit checkpoint dropped/anchor mismatch".into());
            }
            anchor_hash = unesc(f[2]).ok_or("non-canonical escape in checkpoint anchor hash")?;
            if anchor_hash.is_empty() || anchor_hash.chars().count() > 128 {
                return Err("bad checkpoint anchor hash".into());
            }
            // A 0/0 checkpoint is genesis: an arbitrary anchor
            // there would re-root the chain at a forged prev_hash.
            if anchor_seq == 0 && anchor_hash != "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            // Conversely "genesis" is only the seq-0 anchor: a
            // checkpoint claiming dropped entries anchored at
            // genesis re-roots the chain at a forged prev_hash.
            if anchor_seq > 0 && anchor_hash == "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            if anchor_hash
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::has_identity_format_char(&anchor_hash)
            {
                return Err("bad checkpoint anchor hash".into());
            }
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 9 {
            return Err(format!("audit line {}: {} fields, want 9", i + 1, f.len()));
        }
        if out.len() >= crate::AUDIT_CAP {
            return Err("audit log exceeds entry cap".into());
        }
        // Oversized fields are refused, not silently truncated
        // (truncation would also break the hash chain confusingly).
        let field = |raw: &str| -> Result<String, String> {
            let v = unesc(raw).ok_or("non-canonical escape in audit field")?;
            if v.chars().count() > crate::AUDIT_FIELD_CAP {
                return Err("audit field exceeds cap".into());
            }
            // esc() only ever emits tab/newline/CR controls (escaped);
            // raw ESC/other controls or identity-format chars are
            // not fields this writer produced.
            if v.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::has_identity_format_char(&v)
            {
                return Err("audit field contains control/format characters".into());
            }
            Ok(v)
        };
        let hash_field = |raw: &str| -> Result<String, String> {
            let v = unesc(raw).ok_or("non-canonical escape in audit hash field")?;
            if v.is_empty() || v.chars().count() > 128 {
                return Err("bad audit hash field".into());
            }
            if v.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::has_identity_format_char(&v)
            {
                return Err("audit hash field contains control/format characters".into());
            }
            Ok(v)
        };
        out.push(AuditEntry {
            seq: parse_u64_strict(f[0]).ok_or("bad seq")?,
            unix: parse_u64_strict(f[1]).ok_or("bad unix")?,
            actor: field(f[2])?,
            action: field(f[3])?,
            target: field(f[4])?,
            outcome: field(f[5])?,
            detail: field(f[6])?,
            prev_hash: hash_field(f[7])?,
            hash: hash_field(f[8])?,
        });
    }
    Ok((out, dropped, anchor_seq, anchor_hash))
}
pub fn save_audit(path: &Path, entries: &[AuditEntry]) -> Result<(), String> {
    write_atomic(path, &audit_to_text(entries))
}
pub fn save_audit_checkpoint(
    path: &Path,
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<(), String> {
    write_atomic(
        path,
        &audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash),
    )
}
/// Load and verify the hash chain (seq from 1, prev-hash linkage,
/// recomputed entry hashes): a tampered, reordered, or mid-log-
/// truncated file is refused instead of silently trusted. Tail
/// truncation still needs an externally anchored head hash.
pub fn load_audit(path: &Path) -> Result<Vec<AuditEntry>, String> {
    Ok(load_audit_checkpoint(path)?.0)
}

/// Load + verify, returning (entries, dropped, anchor_seq, anchor_hash).
/// Verification starts from the checkpoint anchor, so a capped log
/// verifies without its dropped prefix.
pub fn load_audit_checkpoint(path: &Path) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let (entries, dropped, anchor_seq, anchor_hash) =
        audit_from_text_checkpoint(&read_text_bounded(path, 16 * 1024 * 1024)?)?;
    let mut prev = anchor_hash.clone();
    for (i, e) in entries.iter().enumerate() {
        if Some(e.seq)
            != anchor_seq
                .checked_add(i as u64)
                .and_then(|v| v.checked_add(1))
        {
            return Err(format!("audit seq gap at entry {}", e.seq));
        }
        if e.prev_hash != prev {
            return Err(format!("audit chain broken at seq {}", e.seq));
        }
        if crate::audit_hash(e) != e.hash {
            return Err(format!("audit entry seq {} was modified", e.seq));
        }
        prev = e.hash.clone();
    }
    Ok((entries, dropped, anchor_seq, anchor_hash))
}

// ---------------------------------------------------------------- log view
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEvent {
    pub action: String,
    pub direction: String,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub proto: Option<String>,
    pub spt: Option<u16>,
    pub dpt: Option<u16>,
    pub raw: String,
}
/// Parse ufw/kernel-style lines (`[UFW BLOCK] IN=... SRC=.. DST=..
/// PROTO=TCP SPT=.. DPT=..`) and plain `BLOCK IN ...` lines. Lines
/// that do not look like firewall log events are skipped, never
/// invented. This reads text only; it does not tail any system log.
pub const MAX_LOG_EVENTS: usize = 100_000;
pub fn parse_log(text: &str) -> Vec<LogEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_LOG_EVENTS {
            break;
        }
        // One hostile line must not be uppercased/scanned whole.
        if line.len() > 16 * 1024 {
            continue;
        }
        // Kernel/ufw lines are ASCII-space separated. Tab or
        // Unicode-whitespace spellings are not repaired into
        // fields or verdicts; the line is not evidence.
        if line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let up = line.to_ascii_uppercase();
        // A bracketed `[UFW X]` verdict is authoritative; a stray
        // action word elsewhere in the line must not outrank it.
        // Without a bracket, the first action word decides.
        // Earliest bracket in the line wins: array order would
        // let a later "[UFW BLOCK]" in a comment outrank the
        // real "[UFW ALLOW]" verdict (and vice versa).
        // The bracket verdict must be a whole token: a glued
        // `note[UFW BLOCK]` or `[UFW BLOCK]IN=...` is not a
        // verdict this parser may mint an event from.
        let bracket = ["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"]
            .iter()
            .filter_map(|a| {
                let needle = format!("[UFW {a}]");
                up.match_indices(&needle)
                    .find(|(pos, _)| {
                        (*pos == 0 || up.as_bytes()[pos - 1] == b' ')
                            && up
                                .as_bytes()
                                .get(pos + needle.len())
                                .is_none_or(|b| *b == b' ')
                    })
                    .map(|(pos, _)| (pos, a))
            })
            .min_by_key(|(pos, _)| *pos)
            .map(|(_, a)| a);
        let tokens: Vec<&str> = up.split(' ').filter(|w| !w.is_empty()).collect();
        let action = match bracket {
            Some(a) => Some(*a),
            // Plain shape is `ACTION IN|OUT ...` as whole
            // tokens; a stray action word in prose is not one.
            None => tokens.windows(2).find_map(|w| {
                (["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"].contains(&w[0])
                    && matches!(w[1], "IN" | "OUT"))
                .then_some(w[0])
            }),
        };
        let Some(action) = action else { continue };
        let has_field_token = tokens.iter().any(|w| {
            w.get(..4)
                .is_some_and(|h| h.eq_ignore_ascii_case("SRC=") || h.eq_ignore_ascii_case("DPT="))
        });
        if bracket.is_none() && !has_field_token {
            continue;
        }
        // Duplicate fields with different values are conflicting
        // evidence: the field is unknown, never first-wins.
        let field = |k: &str| -> Option<String> {
            let mut found: Option<String> = None;
            for w in line.split(' ').filter(|w| !w.is_empty()) {
                // Field keys match case-insensitively (values keep
                // their original case); a lowercase src= must not
                // count as an event with unknown source.
                let v = w
                    .get(..k.len())
                    .filter(|head| head.eq_ignore_ascii_case(k))
                    .map(|_| &w[k.len()..]);
                if let Some(v) = v {
                    // Overlong fields are unknown, never silently
                    // truncated into a fabricated address/value.
                    if v.chars().count() > 128 {
                        return None;
                    }
                    let v: String = v.to_string();
                    match &found {
                        None => found = Some(v),
                        Some(prev) if *prev != v => return None,
                        _ => {}
                    }
                }
            }
            found
        };
        // ufw lines carry both IN= and OUT= (one empty): direction is
        // whichever interface field is non-empty. Both non-empty is
        // conflicting evidence, reported unknown.
        let nonempty = |k: &str| field(k).map(|v| !v.is_empty()).unwrap_or(false);
        let (in_nonempty, out_nonempty) = (nonempty("IN="), nonempty("OUT="));
        // Interface fields, when present at all, are authoritative:
        // a stray " IN " in a comment must not flip an outbound
        // (OUT=eth0) event to inbound.
        let has_iface = field("IN=").is_some() || field("OUT=").is_some();
        let direction = if in_nonempty && out_nonempty {
            "unknown"
        } else if in_nonempty {
            "inbound"
        } else if out_nonempty {
            "outbound"
        } else if !has_iface && tokens.contains(&"IN") {
            "inbound"
        } else if !has_iface && tokens.contains(&"OUT") {
            "outbound"
        } else {
            "unknown"
        };
        let mut raw_end = line.len().min(1024);
        while !line.is_char_boundary(raw_end) {
            raw_end -= 1;
        }
        // Address/proto fields are validated, not copied on
        // trust: a hostname/garbage/empty value is unknown.
        let addr = |k: &str| field(k).filter(|v| v.parse::<std::net::IpAddr>().is_ok());
        let proto = field("PROTO=").filter(|v| {
            matches!(
                v.to_ascii_uppercase().as_str(),
                "TCP" | "UDP" | "ICMP" | "ICMPV6" | "IGMP" | "GRE" | "ESP" | "AH"
            )
        });
        out.push(LogEvent {
            action: action.to_string(),
            direction: direction.into(),
            src: addr("SRC="),
            dst: addr("DST="),
            proto,
            spt: field("SPT=").and_then(|v| parse_log_port(&v)),
            dpt: field("DPT=").and_then(|v| parse_log_port(&v)),
            raw: line[..raw_end].to_string(),
        });
    }
    out
}
fn parse_log_port(v: &str) -> Option<u16> {
    if v.is_empty()
        || v.len() > 5
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    // Port 0 is not a real port (same rule as strict_port).
    v.parse::<u16>().ok().filter(|p| *p > 0)
}

pub fn log_summary(events: &[LogEvent]) -> String {
    let blocked = events
        .iter()
        .filter(|e| e.action == "BLOCK" || e.action == "DENY")
        .count();
    format!("{} events, {} blocked/denied", events.len(), blocked)
}

// ------------------------------------------------------------- a11y model
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
}
/// Semantic tree a screen-reader bridge can consume; labels include
/// action/direction/target/profile so rows are not colour-only.
pub fn a11y_tree(snap: &Snapshot, locale: Locale, selected: Option<&str>) -> Vec<A11yNode> {
    let mut v = vec![
        A11yNode {
            role: "heading",
            label: t(locale, "title").into(),
            state: snap.status.headline(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "refresh").into(),
            state: String::new(),
        },
        A11yNode {
            role: "searchbox",
            label: t(locale, "search").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "new_rule").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "delete_rule").into(),
            state: if selected.is_some() {
                "enabled".into()
            } else {
                "disabled: no rule selected".into()
            },
        },
    ];
    if !snap.status.available {
        v.push(A11yNode {
            role: "alert",
            label: t(locale, "unavailable").into(),
            state: snap.status.detail.clone(),
        });
    }
    for r in &snap.rules {
        v.push(A11yNode {
            role: "row",
            label: rule_a11y_label(r, locale),
            state: if Some(r.id.as_str()) == selected {
                "selected".into()
            } else if r.enabled {
                "enabled".into()
            } else {
                "disabled".into()
            },
        });
    }
    v
}
pub fn rule_a11y_label(r: &Rule, locale: Locale) -> String {
    format!(
        "{}: {} {} {}, profile {}",
        r.name,
        action_label(locale, r.action),
        direction_label(locale, r.direction),
        r.target_label(),
        profile_label(locale, r.profile)
    )
}
pub fn announcement(snap: &Snapshot, locale: Locale) -> String {
    if !snap.status.available {
        return format!("{}: {}", t(locale, "unavailable"), snap.status.detail);
    }
    format!("{}; {} rules", snap.status.headline(), snap.rules.len())
}

// ------------------------------------------------------ agent read helpers
pub fn health_json(snap: &Snapshot) -> String {
    let (total, allow, block) = snap.counts();
    let other = total - allow - block;
    format!("{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"rules\":{},\"allow\":{},\"block\":{},\"other\":{},\"privileged\":{}}}",
        snap.status.backend.label(), snap.status.available,
        snap.status.enabled.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        snap.rules.len(), allow, block, other, snap.status.privileged)
}
/// Exposure warnings across the whole set (pure analysis).
pub fn analyze(snap: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    // Parser warnings and unknown enabled state are findings, not
    // a clean bill: a partial/conflicting ruleset must not analyse
    // as empty.
    for w in &snap.warnings {
        out.push(w.clone());
    }
    if snap.status.available && snap.status.enabled.is_none() {
        out.push("firewall enabled state is unknown; rules may not be enforced".into());
    }
    if snap.status.available && snap.status.enabled == Some(false) {
        out.push("firewall is OFF while rules exist; rules are not being enforced".into());
    }
    if !snap.status.available {
        out.push(format!("backend unavailable: {}", snap.status.detail));
    }
    for r in &snap.rules {
        for w in r.warnings() {
            out.push(format!("{}: {w}", r.name));
        }
    }
    // Duplicate/shadowed/conflicting rules are exposure-relevant:
    // analysis must not report a clean set while they exist.
    for f in crate::analysis::analyze_rules(&snap.rules) {
        out.push(format!("{}: {}", f.kind.label(), f.message));
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        out.push(format!(
            "only the first {} of {} rules were analysed for duplicates/conflicts",
            crate::analysis::MAX_ANALYZE_RULES,
            snap.rules.len()
        ));
    }
    out
}
pub fn export_rules_json(snap: &Snapshot) -> String {
    crate::snapshot_to_json(snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_snapshot, Backend, Protocol};
    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: "dark".into(),
            profile: Profile::Public,
            locale: Locale::Fr,
        };
        assert_eq!(Prefs::from_text(&p.to_text()), p);
        assert_eq!(
            Prefs::from_text("junk\ntheme=evil\nlocale=xx"),
            Prefs::default()
        );
    }
    #[test]
    fn i18n_labels() {
        assert_eq!(t(Locale::Fr, "new_rule"), "Nouvelle règle");
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
    }
    #[test]
    fn log_parse_ufw_and_skip_junk() {
        let ev = parse_log("Jan 1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1111 DPT=22\nhello world\nrandom BLOCK party\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].dpt, Some(22));
        assert_eq!(ev[0].direction, "inbound");
        assert!(log_summary(&ev).contains("1 blocked"));
    }
    #[test]
    fn proof48_log_earliest_bracket_interface_and_port_zero() {
        // Earliest bracket verdict wins, not BLOCK-first array order.
        let ev =
            parse_log("[UFW ALLOW] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 DPT=22 note [UFW BLOCK]\n");
        assert_eq!(ev[0].action, "ALLOW");
        // Interface fields are authoritative over a stray " IN " word.
        let ev =
            parse_log("[UFW BLOCK] IN= OUT=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=0 seen IN comment\n");
        assert_eq!(ev[0].direction, "outbound");
        assert_eq!(ev[0].dpt, None, "port 0 is not a real port");
        // Lowercase field keys still carry their values.
        let ev = parse_log("[UFW BLOCK] in=eth0 out= src=1.1.1.1 dst=2.2.2.2 dpt=443\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        assert_eq!(ev[0].dpt, Some(443));
        assert_eq!(ev[0].direction, "inbound");
    }

    #[test]
    fn a11y_and_health_demo() {
        let snap = demo_snapshot();
        let tree = a11y_tree(&snap, Locale::Es, snap.rules.first().map(|r| r.id.as_str()));
        assert!(tree
            .iter()
            .any(|n| n.role == "row" && n.state == "selected"));
        assert!(health_json(&snap).contains("\"rules\":"));
        assert!(export_rules_json(&snap).contains("rules"));
        let _ = analyze(&snap);
    }
    #[test]
    fn log_parse_outbound_and_caps() {
        // Real ufw outbound shape: IN= present but empty.
        let ev = parse_log(
            "[UFW BLOCK] IN= OUT=eth0 SRC=10.0.0.2 DST=8.8.8.8 PROTO=UDP SPT=5353 DPT=53\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "outbound");
        let many =
            "[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n".repeat(MAX_LOG_EVENTS + 5);
        assert_eq!(parse_log(&many).len(), MAX_LOG_EVENTS);
        let long = format!("[UFW BLOCK] IN=eth0 SRC=1.1.1.1 {}", "x".repeat(5000));
        assert!(parse_log(&long)[0].raw.len() <= 1024);
    }
    #[test]
    fn audit_load_verifies_chain_and_atomic_write() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.txt");
        let mut e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ry".into(),
            prev_hash: "genesis".into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit(&path, &[e.clone()]).unwrap();
        assert_eq!(load_audit(&path).unwrap(), vec![e.clone()]);
        // Tamper with the detail: chain verification must refuse.
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("x\\ry", "forged");
        std::fs::write(&path, text).unwrap();
        assert!(load_audit(&path).unwrap_err().contains("modified"));
        // Bounded read refuses oversized files by name.
        assert!(read_text_bounded(&path, 4).unwrap_err().contains("exceeds"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn audit_text_roundtrip() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a\tb".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ny".into(),
            prev_hash: "genesis".into(),
            hash: "abc".into(),
        };
        assert_eq!(
            audit_from_text(&audit_to_text(&[e.clone()])).unwrap(),
            vec![e]
        );
        assert!(audit_from_text("1\t2").is_err());
    }
    #[test]
    fn rule_label_not_colour_only() {
        let r = Rule::new_port(
            "ssh",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::Home,
            Backend::Ufw,
        );
        assert!(rule_a11y_label(&r, Locale::En).contains("Allow Inbound port 22"));
    }

    #[test]
    fn read_text_bounded_refuses_symlink_fifo_and_cap_overflow() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("real.txt"), "hello").unwrap();
        assert_eq!(
            read_text_bounded(&dir.join("real.txt"), u64::MAX).unwrap(),
            "hello"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("real.txt"), dir.join("link.txt")).unwrap();
            assert!(read_text_bounded(&dir.join("link.txt"), 1024).is_err());
            let fifo = dir.join("fifo");
            if std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                assert!(read_text_bounded(&fifo, 1024).is_err());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn prefs_to_text_cannot_inject_lines() {
        let p = Prefs {
            theme: "glass\nprofile=public\nlocale=fr".into(),
            ..Prefs::default()
        };
        let text = p.to_text();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(Prefs::from_text(&text).profile, Profile::All);
    }
    #[test]
    fn audit_checkpoint_roundtrip_verifies_from_anchor() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-ckpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.txt");
        let mut e = AuditEntry {
            seq: 10,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x".into(),
            prev_hash: "anchorhash".into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit_checkpoint(&path, &[e.clone()], 9, 9, "anchorhash").unwrap();
        let (entries, dropped, anchor_seq, anchor_hash) = load_audit_checkpoint(&path).unwrap();
        assert_eq!(entries, vec![e]);
        assert_eq!(
            (dropped, anchor_seq, anchor_hash.as_str()),
            (9, 9, "anchorhash")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_audit_hash_injection_and_checkpoint() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "genesis\tx".into(),
            hash: "abc\n1\tforged".into(),
        };
        let text = audit_to_text(&[e.clone()]);
        assert_eq!(text.lines().count(), 1, "{text:?}");
        assert_eq!(audit_from_text(&text).unwrap(), vec![e]);
        let ck = audit_to_text_checkpoint(&[], 9, 9, "anchor\nforged");
        assert_eq!(ck.lines().count(), 1, "{ck:?}");
        assert_eq!(audit_from_text_checkpoint(&ck).unwrap().3, "anchor\nforged");
        // dropped/anchor disagreement is tampering, not a valid checkpoint.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t9\tanchorhash").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t0\tanchorhash").is_err());
    }
    #[test]
    fn hostile_prefs_duplicates_locale_and_analyze_findings() {
        let p = Prefs::from_text("profile=public\nprofile=home\ntheme=dark\ntheme=light\n");
        assert_eq!(
            p.profile,
            Profile::Public,
            "duplicate prefs key silently overwrote"
        );
        assert_eq!(p.theme, "dark");
        assert_eq!(Locale::parse("en-"), None);
        assert_eq!(Locale::parse("en-!!"), None);
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        let mut snap = demo_snapshot();
        let mut dup = snap.rules[1].clone();
        dup.id = "demo:dup".into();
        dup.name = "Web server copy".into();
        snap.rules.push(dup);
        assert!(
            analyze(&snap)
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("duplicate")
                    || w.to_ascii_lowercase().contains("covered")),
            "{:?}",
            analyze(&snap)
        );
    }
    #[test]
    fn proof16_log_conflicts_and_prefs_scan_cap() {
        // Bracket verdict wins over a stray action word; duplicate
        // conflicting fields and both-directions are unknown.
        let ev = parse_log("[UFW ALLOW] IN=eth0 OUT=eth1 SRC=1.1.1.1 SRC=2.2.2.2 DST=3.3.3.3 PROTO=TCP DPT=22 DPT=443 BLOCK\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].action, "ALLOW", "{ev:?}");
        assert_eq!(ev[0].direction, "unknown");
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dpt, None);
        assert_eq!(ev[0].dst.as_deref(), Some("3.3.3.3"));
        // Prefs scan is bounded: keys after the cap are not applied.
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("junk{i}=x\n"));
        }
        text.push_str("theme=dark\nprofile=public\n");
        let p = Prefs::from_text(&text);
        assert_eq!(p.theme, "glass");
        assert_eq!(p.profile, Profile::All);
    }

    #[test]
    fn proof32_audit_noncanonical_escapes_refuse() {
        // \q / trailing backslash are not escapes esc() emits;
        // preserving them lets a foreign audit line verify
        // against a hash computed over rewritten text.
        for bad in [
            "1\t1\ta\\qctor\tact\ttgt\tok\tdet\tgenesis\th1",
            "1\t1\tactor\\\tact\ttgt\tok\tdet\tgenesis\th1",
            "#checkpoint\t0\t0\tgen\\qesis",
        ] {
            assert!(audit_from_text_checkpoint(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_locale_garbage_suffix_refused() {
        for bad in ["en-US.", "en-.", "en-@", "en-US..UTF-8", "en-US@", "en-.US"] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
    }

    #[test]
    fn proof74_audit_checkpoint_genesis_anchor_not_forgeable() {
        // A 0/0 checkpoint is genesis; an arbitrary anchor hash
        // there must not re-root the chain at a forged prev_hash.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tforged").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        // Raw control/format chars are not fields esc() produced.
        assert!(audit_from_text("1\t1\ta\u{1b}ctor\tact\ttgt\tok\tdet\tgenesis\th1").is_err());
        assert!(audit_from_text("1\t1\tactor\tact\ttgt\tok\tdet\u{202e}\tgenesis\th1").is_err());
    }

    #[test]
    fn proof74_log_fields_validated_not_truncated() {
        let ev = parse_log(
            "[UFW BLOCK] IN=eth0 OUT= SRC=999.1.1.1 DST=evil.example PROTO=BANANA SPT=1111 DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src, None, "invalid src kept: {ev:?}");
        assert_eq!(ev[0].dst, None, "hostname dst kept: {ev:?}");
        assert_eq!(ev[0].proto, None, "garbage proto kept: {ev:?}");
        assert_eq!(ev[0].dpt, Some(22));
        // Empty and overlong fields are unknown, never Some("")
        // or a silently truncated fabricated address.
        let long = "1".repeat(200);
        let ev = parse_log(&format!(
            "[UFW BLOCK] IN=eth0 SRC= DST={long} PROTO=TCP DPT=22\n"
        ));
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dst, None);
        let ev = parse_log("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
    }
}

#[cfg(test)]
mod proof138_tests {
    use super::*;

    #[test]
    fn proof138_prefs_exact_writer_grammar() {
        // Writer emits exactly `key=value` LF lines; padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one.
        for bad in [
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            " theme=dark\n",
            "\ttheme=dark\n",
            "theme=\u{a0}dark\n",
            "theme=dark\r\n",
            "profile= public\n",
            "locale= fr\n",
        ] {
            assert_eq!(Prefs::from_text(bad), Prefs::default(), "{bad:?}");
        }
        let p = Prefs::from_text("theme =light\ntheme=dark\nprofile=public\nlocale=fr\n");
        assert_eq!(p.theme, "dark");
        assert_eq!(p.profile, Profile::Public);
        assert_eq!(p.locale, Locale::Fr);
        // Canonical duplicate still first-wins.
        assert_eq!(Prefs::from_text("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn proof138_audit_exact_lines_and_hash_fields() {
        let good = "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th1";
        assert!(audit_from_text(good).is_ok());
        for bad in [
            format!("\n{good}"),
            format!("{good}\n"),
            format!("{good}\n\n"),
            format!("   \n{good}"),
            format!("\u{a0}\n{good}"),
            format!("{good}\r"),
            "1\t1\tactor\tact\ttgt\tok\tdet\rx\tgenesis\th1".to_string(),
            // Hash fields get the same control/format refusal as
            // every other field and the checkpoint anchor.
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{1b}1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgen\u{202e}esis\th1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{13430}".to_string(),
            format!("\n#checkpoint\t0\t0\tgenesis"),
        ] {
            assert!(audit_from_text_checkpoint(&bad).is_err(), "{bad:?}");
        }
        assert!(audit_from_text_checkpoint("").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
    }

    #[test]
    fn proof138_log_token_boundaries_ascii_space_only() {
        // Bracket verdict must be a whole token, fields are
        // ASCII-space tokens: glued/Unicode-whitespace spellings
        // mint no event and no field values.
        for bad in [
            "note[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]\tIN=eth0\tSRC=1.1.1.1\tDST=2.2.2.2\tDPT=22\n",
            "[UFW BLOCK] IN=eth0\u{a0}SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "BLOCK\tIN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "random BLOCK party SRC=1.1.1.1\n",
        ] {
            assert!(parse_log(bad).is_empty(), "{bad:?} -> {:?}", parse_log(bad));
        }
        // Canonical ufw and plain shapes still parse.
        let ev = parse_log(
            "Jan  1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        let ev = parse_log("BLOCK IN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "inbound");
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_prefs_locale_exact_writer_code_only() {
        // to_text emits Locale::code() only (en/fr/de/es);
        // Locale::parse env leniency (case, region, codeset)
        // must not repair a persisted prefs value.
        assert_eq!(Prefs::from_text("locale=fr\n").locale, Locale::Fr);
        for bad in [
            "locale=FR\n",
            "locale=fr-FR\n",
            "locale=fr_FR.UTF-8\n",
            "locale=fr@euro\n",
        ] {
            assert_eq!(Prefs::from_text(bad).locale, Locale::En, "{bad:?}");
        }
    }

    #[test]
    fn proof158_audit_checkpoint_genesis_anchor_only_at_zero() {
        // "genesis" is the seq-0 anchor; a checkpoint claiming
        // dropped entries anchored at genesis re-roots the
        // chain at a forged prev_hash for seq anchor+1.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tgenesis").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tanchorhash").is_ok());
    }
}
