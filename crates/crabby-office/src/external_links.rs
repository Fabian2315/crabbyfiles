//! External links manager (Leap-37): list / break / update
//! plan over recorded document links, shared by the Writer
//! Review panel, the `--external-links` CLI and the
//! `writer_external_links` / `writer_external_link_update`
//! agent verbs.
//!
//! Honest scope: links are what was recorded in this model;
//! nothing is fetched, no target is contacted, and breaking
//! or retargeting a link here does not rewrite a source
//! file. An updated link is marked stale (needs check),
//! never claimed verified. Targets carrying credentials or
//! token-like query parameters are refused, so secrets are
//! never stored or logged. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const EXTERNAL_LINKS_FILE: &str = "external-links.txt";
pub const MAX_EXTERNAL_LINKS_BYTES: usize = 256 * 1024;
pub const MAX_LINKS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Workbook,
    Image,
    Data,
    Hyperlink,
    Media,
}

impl LinkKind {
    pub fn token(&self) -> &'static str {
        match self {
            LinkKind::Workbook => "workbook",
            LinkKind::Image => "image",
            LinkKind::Data => "data",
            LinkKind::Hyperlink => "hyperlink",
            LinkKind::Media => "media",
        }
    }
    pub fn parse(text: &str) -> Result<LinkKind, String> {
        match text {
            "workbook" => Ok(LinkKind::Workbook),
            "image" => Ok(LinkKind::Image),
            "data" => Ok(LinkKind::Data),
            "hyperlink" => Ok(LinkKind::Hyperlink),
            "media" => Ok(LinkKind::Media),
            other => Err(format!(
                "unknown link kind {other:?} (workbook|image|data|hyperlink|media)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Linked,
    Stale,
    Broken,
}

impl LinkState {
    pub fn token(&self) -> &'static str {
        match self {
            LinkState::Linked => "linked",
            LinkState::Stale => "stale",
            LinkState::Broken => "broken",
        }
    }
    pub fn parse(text: &str) -> Result<LinkState, String> {
        match text {
            "linked" => Ok(LinkState::Linked),
            "stale" => Ok(LinkState::Stale),
            "broken" => Ok(LinkState::Broken),
            other => Err(format!(
                "unknown link state {other:?} (linked|stale|broken)"
            )),
        }
    }
    /// Legal moves. Broken is terminal for break (already
    /// broken cannot break again); only an update revives a
    /// broken link, and only to stale (unverified).
    pub fn can_move_to(&self, next: LinkState) -> bool {
        use LinkState::*;
        matches!(
            (self, next),
            (Linked, Stale) | (Linked, Broken) | (Stale, Broken) | (Stale, Stale) | (Broken, Stale)
        )
    }
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("external link {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "external link {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("external link {what} holds control characters"));
    }
    Ok(())
}

fn valid_target(text: &str) -> Result<(), String> {
    valid_label(text, "target")?;
    let lower = text.to_ascii_lowercase();
    // Credentials in a URL authority, or token-like query
    // parameters, must never be recorded or logged.
    if lower.contains("://") {
        if let Some(authority) = lower.split("://").nth(1).and_then(|r| r.split('/').next()) {
            if authority.contains('@') {
                return Err(
                    "external link target carries credentials in its authority; refusing to store it"
                        .into(),
                );
            }
        }
    }
    for marker in [
        "token=",
        "password=",
        "secret=",
        "api_key=",
        "apikey=",
        "access_key=",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "external link target carries a {marker} parameter; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalLink {
    pub name: String,
    pub kind: LinkKind,
    pub target: String,
    pub state: LinkState,
}

impl ExternalLink {
    pub fn line(&self) -> String {
        format!(
            "{} [{}] {} -> {}",
            self.name,
            self.kind.token(),
            self.state.token(),
            self.target
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalLinks {
    pub document: String,
    pub links: Vec<ExternalLink>,
}

impl Default for ExternalLinks {
    fn default() -> Self {
        ExternalLinks {
            document: "Untitled".into(),
            links: Vec::new(),
        }
    }
}

impl ExternalLinks {
    pub fn new(document: &str) -> Result<ExternalLinks, String> {
        valid_label(document, "document name")?;
        Ok(ExternalLinks {
            document: document.to_string(),
            links: Vec::new(),
        })
    }

    /// Parse `name:kind:state:target;...` (target may hold
    /// further colons, e.g. an https URL).
    pub fn parse_spec(document: &str, spec: &str) -> Result<ExternalLinks, String> {
        let mut links = ExternalLinks::new(document)?;
        if spec.trim().is_empty() {
            return Ok(links);
        }
        for part in spec.split(';') {
            let mut fields = part.splitn(4, ':');
            let name = fields.next().unwrap_or_default().trim();
            let kind = fields
                .next()
                .ok_or_else(|| format!("external link {part:?} wants name:kind:state:target"))?
                .trim();
            let state = fields
                .next()
                .ok_or_else(|| format!("external link {part:?} wants name:kind:state:target"))?
                .trim();
            let target = fields
                .next()
                .ok_or_else(|| format!("external link {part:?} wants name:kind:state:target"))?
                .trim();
            links.record(ExternalLink {
                name: name.to_string(),
                kind: LinkKind::parse(kind)?,
                target: target.to_string(),
                state: LinkState::parse(state)?,
            })?;
        }
        Ok(links)
    }

    pub fn record(&mut self, link: ExternalLink) -> Result<String, String> {
        valid_label(&link.name, "name")?;
        valid_target(&link.target)?;
        if self
            .links
            .iter()
            .any(|l| l.name.eq_ignore_ascii_case(&link.name))
        {
            return Err(format!(
                "external links already record {:?}; refusing a duplicate",
                link.name
            ));
        }
        if self.links.len() >= MAX_LINKS {
            return Err(format!(
                "external links already record {MAX_LINKS} links; refusing"
            ));
        }
        let line = link.line();
        self.links.push(link);
        Ok(line)
    }

    pub fn get(&self, name: &str) -> Option<&ExternalLink> {
        self.links.iter().find(|l| l.name == name)
    }

    pub fn summary(&self) -> String {
        let count = |state: LinkState| self.links.iter().filter(|l| l.state == state).count();
        format!(
            "external links for {}: {} link(s) ({} linked, {} stale, {} broken)",
            self.document,
            self.links.len(),
            count(LinkState::Linked),
            count(LinkState::Stale),
            count(LinkState::Broken)
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.links.is_empty() {
            lines.push("No external links recorded.".into());
        }
        for link in self.links.iter().take(max) {
            lines.push(link.line());
        }
        lines.push(
            "Recorded links only: nothing is fetched and no target is contacted; breaking or retargeting here does not rewrite a source file."
                .into(),
        );
        lines
    }

    pub fn break_plan(&self, name: &str) -> Result<Vec<String>, String> {
        let link = self
            .get(name)
            .ok_or_else(|| format!("no external link {name:?} recorded for {}", self.document))?;
        if !link.state.can_move_to(LinkState::Broken) {
            return Err(format!(
                "external link {name:?} is already {}; refusing to break it again",
                link.state.token()
            ));
        }
        Ok(vec![
            format!("Break plan for {}: break link {}", self.document, link.line()),
            "Applying marks the recorded link broken only; cached values in a source file are unchanged and no target is contacted.".into(),
        ])
    }

    pub fn apply_break(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut lines = self.break_plan(name)?;
        let link = self.links.iter_mut().find(|l| l.name == name).unwrap();
        link.state = LinkState::Broken;
        lines.push(format!(
            "Broke recorded link {}. Source file unchanged.",
            link.line()
        ));
        Ok(lines)
    }

    pub fn update_plan(&self, name: &str, new_target: &str) -> Result<Vec<String>, String> {
        valid_target(new_target)?;
        let link = self
            .get(name)
            .ok_or_else(|| format!("no external link {name:?} recorded for {}", self.document))?;
        if link.target == new_target {
            return Err(format!(
                "external link {name:?} already targets {new_target:?}; refusing a no-op update"
            ));
        }
        if !link.state.can_move_to(LinkState::Stale) {
            return Err(format!(
                "external link {name:?} cannot move {} -> stale; refusing",
                link.state.token()
            ));
        }
        Ok(vec![
            format!(
                "Update plan for {}: retarget link {} from {} to {}",
                self.document, link.name, link.target, new_target
            ),
            "Applying records the new target and marks the link stale (needs check); the target is not fetched or verified and a source file is unchanged.".into(),
        ])
    }

    pub fn apply_update(&mut self, name: &str, new_target: &str) -> Result<Vec<String>, String> {
        let mut lines = self.update_plan(name, new_target)?;
        let link = self.links.iter_mut().find(|l| l.name == name).unwrap();
        link.target = new_target.to_string();
        link.state = LinkState::Stale;
        lines.push(format!(
            "Updated recorded link {} (stale: not verified). Source file unchanged.",
            link.line()
        ));
        Ok(lines)
    }

    pub fn demo() -> ExternalLinks {
        let mut links = ExternalLinks::new("Quarterly report (demo)").unwrap();
        for (name, kind, target, state) in [
            (
                "Budget workbook",
                LinkKind::Workbook,
                "shared/budget-2026.xlsx",
                LinkState::Linked,
            ),
            (
                "Logo image",
                LinkKind::Image,
                "assets/logo.png",
                LinkState::Stale,
            ),
            (
                "Sales feed",
                LinkKind::Data,
                "https://example.invalid/sales.csv",
                LinkState::Broken,
            ),
            (
                "Policy page",
                LinkKind::Hyperlink,
                "https://example.invalid/policy",
                LinkState::Linked,
            ),
        ] {
            let _ = links.record(ExternalLink {
                name: name.into(),
                kind,
                target: target.into(),
                state,
            });
        }
        links
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-external-links v1\n");
        out.push_str(&format!("document: {}\n", esc(&self.document)));
        for l in &self.links {
            out.push_str(&format!(
                "link: {}|{}|{}|{}\n",
                esc(&l.name),
                l.kind.token(),
                l.state.token(),
                esc(&l.target)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<ExternalLinks, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-external-links v1") {
            return Err("external links file has an unknown header".into());
        }
        let mut links: Option<ExternalLinks> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("document: ") {
                if links.is_some() {
                    return Err("external links file repeats the document".into());
                }
                links = Some(ExternalLinks::new(&unesc(rest)?)?);
            } else if let Some(rest) = line.strip_prefix("link: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!("external link record {line:?} is malformed"));
                }
                let links = links
                    .as_mut()
                    .ok_or("external link before the document record")?;
                links.record(ExternalLink {
                    name: unesc(parts[0])?,
                    kind: LinkKind::parse(parts[1])?,
                    state: LinkState::parse(parts[2])?,
                    target: unesc(parts[3])?,
                })?;
            } else {
                return Err(format!(
                    "external links file has an unknown record {line:?}"
                ));
            }
        }
        links.ok_or_else(|| "external links file has no document record".into())
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of external links file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in external links file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in external links file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "external links file is not UTF-8".to_string())
}

pub fn external_links_path(dir: &Path) -> PathBuf {
    dir.join(EXTERNAL_LINKS_FILE)
}

pub fn load_external_links(dir: &Path) -> Result<Option<ExternalLinks>, String> {
    let path = external_links_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "external links {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_EXTERNAL_LINKS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_EXTERNAL_LINKS_BYTES {
        return Err(format!(
            "external links file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("external links file {} is not UTF-8", path.display()))?;
    ExternalLinks::decode(&text).map(Some)
}

pub fn save_external_links(dir: &Path, links: &ExternalLinks) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = external_links_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "external links {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".external-links.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(links.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_break_and_update_plans_name_exact_targets() {
        let links = ExternalLinks::demo();
        let text = links.lines(20).join("\n");
        assert!(text.contains("Budget workbook"), "{text}");
        assert!(text.contains("nothing is fetched"), "{text}");
        let plan = links.break_plan("Budget workbook").unwrap().join("\n");
        assert!(plan.contains("shared/budget-2026.xlsx"), "{plan}");
        let plan = links
            .update_plan("Sales feed", "shared/sales-2026.csv")
            .unwrap()
            .join("\n");
        assert!(plan.contains("stale (needs check)"), "{plan}");
    }

    #[test]
    fn transitions_and_secrets_refuse() {
        let mut links = ExternalLinks::demo();
        // Broken cannot break again; update revives to stale only.
        assert!(links.apply_break("Sales feed").is_err());
        links
            .apply_update("Sales feed", "shared/sales.csv")
            .unwrap();
        assert_eq!(links.get("Sales feed").unwrap().state, LinkState::Stale);
        links.apply_break("Sales feed").unwrap();
        assert_eq!(links.get("Sales feed").unwrap().state, LinkState::Broken);
        // No-op update and unknown link refuse.
        assert!(links
            .update_plan("Budget workbook", "shared/budget-2026.xlsx")
            .is_err());
        assert!(links.break_plan("Nope").is_err());
        // Credential / token targets are never stored.
        assert!(ExternalLinks::parse_spec(
            "Doc",
            "Feed:data:linked:https://user:pass@example.invalid/x"
        )
        .is_err());
        assert!(ExternalLinks::parse_spec(
            "Doc",
            "Feed:data:linked:https://example.invalid/x?token=abc"
        )
        .is_err());
    }

    #[test]
    fn parse_spec_with_url_target() {
        let links = ExternalLinks::parse_spec(
            "Report",
            "Policy:hyperlink:linked:https://example.invalid/policy;Logo:image:stale:assets/logo.png",
        )
        .unwrap();
        assert_eq!(links.links.len(), 2);
        assert_eq!(
            links.get("Policy").unwrap().target,
            "https://example.invalid/policy"
        );
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let links = ExternalLinks::demo();
        assert_eq!(ExternalLinks::decode(&links.encode()).unwrap(), links);
        assert!(ExternalLinks::decode("nope\n").is_err());
        assert!(ExternalLinks::decode(&format!("{}junk\n", links.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-office-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_external_links(&dir).unwrap(), None);
        save_external_links(&dir, &links).unwrap();
        assert_eq!(load_external_links(&dir).unwrap(), Some(links.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(external_links_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, links.encode()).unwrap();
            fs::remove_file(external_links_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, external_links_path(&dir)).unwrap();
            assert!(load_external_links(&dir).is_err());
            assert!(save_external_links(&dir, &links).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
