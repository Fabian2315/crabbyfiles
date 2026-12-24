//! Extension update-check model: the layer between an
//! installed extension's manifest `update_url` and the
//! registry's consent-gated install/update path.
//!
//! What is real here:
//! - check planning: per-extension and batched request URLs in
//!   Chrome's `x=id%3D<id>%26v%3D<version>%26uc` form, with the
//!   update URL itself validated first (https only, except
//!   http on a local host for development servers; credentials,
//!   fragments, backslashes, whitespace/control characters and
//!   a pre-existing `x=` parameter all refused by name);
//! - a strict, bounded parser for the Chrome `gupdate` XML
//!   update manifest (protocol 2.0): DOCTYPE, CDATA, processing
//!   instructions, unknown entities, duplicate attributes,
//!   duplicate `appid`s and duplicate `<updatecheck>` elements
//!   are refused, depth/element/attribute/text caps bound a
//!   hostile response, and entries with an invalid `appid` are
//!   skipped and counted instead of poisoning the batch;
//! - the decision engine: version comparison with
//!   equal/downgrade refusal, `codebase` re-validated under the
//!   same URL rules as the update URL, optional `hash_sha256`
//!   and `size` validated when present (size also capped by
//!   the package layer's byte cap), and a `prodversionmin`
//!   minimum-browser-version gate that defers rather than
//!   refuses;
//! - check scheduling: a periodic interval with deterministic
//!   per-extension jitter (so a fleet of installs does not
//!   stampede an update server on the same tick), exponential
//!   backoff on consecutive failures, manual-check throttling
//!   (the `chrome.runtime.requestUpdateCheck` shape), and
//!   declined-version suppression (a version the user declined
//!   is not re-offered; a newer one is);
//! - bounded persistence for the scheduler in the same
//!   length-prefixed format the registry uses, re-validated
//!   whole on load (IDs, versions, duplicates, caps; tampered
//!   state refuses whole, never partially).
//!
//! Honest scope: this is the model layer only, like the
//! manifest/package/registry/storage layers. Nothing here
//! fetches, downloads, or installs: a caller performs the
//! planned request through the engine fetch path, hands the
//! response bytes to [`parse_update_manifest`], and on
//! [`UpdateDecision::Available`] downloads the `codebase`
//! package and must still pass it through package inspection
//! (signature, `crx_id` binding) and the registry's
//! consent-gated update, checking the downloaded package
//! against the offer with
//! [`AvailableUpdate::verify_downloaded`] first. There is no
//! `chrome.runtime.requestUpdateCheck` JS surface yet, no
//! store (Web Store / Omaha protocol 3) client -- extensions
//! without an `update_url` simply have no self-hosted check
//! to plan -- and no rollback/differential update support.
//! Interval/backoff/throttle constants below are labeled
//! subset choices, not claimed Chrome-exact values.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::extension_package::{is_valid_extension_id, MAX_PACKAGE_BYTES};
use crate::extensions::{parse_extension_version, ExtensionManifest};
use crate::url::parse_absolute;

/// Largest `gupdate` response body accepted. Real manifests
/// are a few hundred bytes per app; 256 KiB is the labeled cap.
pub const MAX_UPDATE_MANIFEST_BYTES: usize = 256 * 1024;
/// Most `<app>` entries accepted in one manifest (skipped
/// invalid-`appid` entries count toward the cap).
pub const MAX_UPDATE_APPS: usize = 256;
/// Longest update/`codebase` URL accepted, in bytes.
pub const MAX_UPDATE_URL_BYTES: usize = 2048;
/// Most extensions in one batched check plan (matches the
/// registry's installed-extension cap).
pub const MAX_UPDATE_BATCH_EXTENSIONS: usize = 256;
/// Most `x=` parameters in one request URL; larger groups
/// sharing an update URL split into several requests.
pub const MAX_UPDATE_IDS_PER_REQUEST: usize = 64;
/// Default periodic check interval (labeled subset choice;
/// Chrome checks roughly every five hours).
pub const UPDATE_CHECK_INTERVAL_MS: u64 = 5 * 60 * 60 * 1000;
/// First check after registration is spread deterministically
/// over this window so installs do not check in lockstep.
pub const UPDATE_INITIAL_SPREAD_MS: u64 = 60 * 60 * 1000;
/// First failure backoff; doubles per consecutive failure.
pub const UPDATE_BACKOFF_BASE_MS: u64 = 15 * 60 * 1000;
/// Backoff ceiling however many failures accumulate.
pub const UPDATE_BACKOFF_MAX_MS: u64 = 24 * 60 * 60 * 1000;
/// Minimum spacing between manual (`requestUpdateCheck`)
/// checks for one extension (labeled subset choice).
pub const UPDATE_MANUAL_MIN_INTERVAL_MS: u64 = 5 * 60 * 1000;
/// Largest scheduler state accepted on load.
pub const MAX_UPDATE_STATE_BYTES: usize = 256 * 1024;
/// Most scheduler entries persisted (matches the registry cap).
pub const MAX_UPDATE_SCHEDULE_ENTRIES: usize = 256;

// ------------------------------------------------------------ versions

/// Compare two Chrome extension versions part by part, the
/// shorter padded with zeros (`1.2` equals `1.2.0`, `1.10`
/// is newer than `1.9`).
pub fn compare_extension_versions(a: &[u16], b: &[u16]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let ord = a
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&b.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn version_string(parts: &[u16]) -> String {
    parts
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn validate_version_parts(parts: &[u16], what: &str) -> Result<(), String> {
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!(
            "{what} version must have 1 to 4 parts, got {}",
            parts.len()
        ));
    }
    // Round-trip through the manifest version grammar so the
    // rules (part caps, no leading zeros) live in one place.
    parse_extension_version(&version_string(parts))
        .map(|_| ())
        .map_err(|e| format!("{what} version: {e}"))
}

// ------------------------------------------------------------ URL rules

/// Validate an update-manifest or `codebase` URL. https only,
/// except http on a local host (development update servers);
/// credentials, fragments, backslashes and whitespace/control
/// characters are refused by name rather than normalized away,
/// because each is a place two parsers can disagree about
/// where the request actually goes. Returns the canonical
/// display form.
fn validate_update_url(raw: &str, what: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{what} URL is empty"));
    }
    if raw.len() > MAX_UPDATE_URL_BYTES {
        return Err(format!(
            "{what} URL of {} bytes exceeds the {MAX_UPDATE_URL_BYTES} cap",
            raw.len()
        ));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{what} URL contains whitespace or control characters"
        ));
    }
    if raw.contains('\\') {
        return Err(format!("{what} URL contains a backslash"));
    }
    if raw.contains('#') {
        return Err(format!("{what} URL carries a fragment"));
    }
    // Credentials: an '@' in the authority segment. Checked on
    // the raw string because the URL parser strips userinfo
    // silently, and a credentialed update URL would leak the
    // credential to whatever host follows the '@'.
    let after_scheme = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    let authority = after_scheme
        .split(['/', '?'])
        .next()
        .unwrap_or(after_scheme);
    if authority.contains('@') {
        return Err(format!("{what} URL carries credentials"));
    }
    let parsed = parse_absolute(raw)
        .ok_or_else(|| format!("{what} URL \"{raw}\" is not a valid absolute URL"))?;
    match parsed.scheme.as_str() {
        "https" => {}
        "http" if parsed.is_local() => {}
        "http" => {
            return Err(format!(
                "{what} URL must use https (http is only allowed on a local host)"
            ))
        }
        other => return Err(format!("{what} URL scheme \"{other}\" is not https")),
    }
    if parsed.host.is_empty() {
        return Err(format!("{what} URL has no host"));
    }
    Ok(parsed.display())
}

// ------------------------------------------------------------ planning

/// The installed-extension facts a check is planned from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledForUpdate {
    pub extension_id: String,
    pub version_parts: Vec<u16>,
    /// The manifest `update_url`; `None` means no self-hosted
    /// update check exists for this extension.
    pub update_url: Option<String>,
}

impl InstalledForUpdate {
    pub fn from_manifest(extension_id: &str, manifest: &ExtensionManifest) -> Self {
        Self {
            extension_id: extension_id.to_string(),
            version_parts: manifest.version_parts.clone(),
            update_url: manifest.update_url.clone(),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if !is_valid_extension_id(&self.extension_id) {
            return Err(format!("invalid extension ID \"{}\"", self.extension_id));
        }
        validate_version_parts(&self.version_parts, "installed")
    }
}

/// One planned update-check request: fetch `url`, then parse
/// the response with [`parse_update_manifest`] and evaluate it
/// for each of `extension_ids`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheckRequest {
    pub extension_ids: Vec<String>,
    pub url: String,
}

fn x_parameter(installed: &InstalledForUpdate) -> String {
    format!(
        "x=id%3D{}%26v%3D{}%26uc",
        installed.extension_id,
        version_string(&installed.version_parts)
    )
}

/// Plan the check for one extension. `Ok(None)` when the
/// extension declares no `update_url` (nothing to check
/// against; store-managed updates are not modeled here).
pub fn plan_update_check(
    installed: &InstalledForUpdate,
) -> Result<Option<UpdateCheckRequest>, String> {
    let mut plan = plan_update_checks(std::slice::from_ref(installed))?;
    Ok(plan.pop())
}

/// Plan checks for many extensions, grouping those that share
/// an update URL into one request with repeated `x=`
/// parameters (Chrome's batch form), split at
/// [`MAX_UPDATE_IDS_PER_REQUEST`] IDs per request. Extensions
/// without an `update_url` are skipped. Duplicate extension
/// IDs in the input refuse the whole plan: two installed
/// records for one ID is a registry inconsistency, not
/// something to paper over.
pub fn plan_update_checks(
    installed: &[InstalledForUpdate],
) -> Result<Vec<UpdateCheckRequest>, String> {
    if installed.len() > MAX_UPDATE_BATCH_EXTENSIONS {
        return Err(format!(
            "{} extensions exceeds the {MAX_UPDATE_BATCH_EXTENSIONS} batch cap",
            installed.len()
        ));
    }
    let mut seen = BTreeSet::new();
    // Canonical base URL -> the extensions checked against it.
    let mut groups: BTreeMap<String, Vec<&InstalledForUpdate>> = BTreeMap::new();
    for ext in installed {
        ext.validate()?;
        if !seen.insert(ext.extension_id.clone()) {
            return Err(format!(
                "duplicate extension ID {} in update-check plan",
                ext.extension_id
            ));
        }
        let Some(update_url) = &ext.update_url else {
            continue;
        };
        let base = validate_update_url(update_url, "update")?;
        // A pre-existing x= parameter would make the request
        // ambiguous about which extensions are being checked.
        if let Some((_, query)) = base.split_once('?') {
            if query
                .split('&')
                .any(|pair| pair == "x" || pair.starts_with("x="))
            {
                return Err(format!(
                    "update URL for {} already carries an x= parameter",
                    ext.extension_id
                ));
            }
        }
        groups.entry(base).or_default().push(ext);
    }
    let mut requests = Vec::new();
    for (base, mut exts) in groups {
        exts.sort_by(|a, b| a.extension_id.cmp(&b.extension_id));
        for chunk in exts.chunks(MAX_UPDATE_IDS_PER_REQUEST) {
            let separator = if base.contains('?') { "&" } else { "?" };
            let params = chunk
                .iter()
                .map(|ext| x_parameter(ext))
                .collect::<Vec<_>>()
                .join("&");
            requests.push(UpdateCheckRequest {
                extension_ids: chunk.iter().map(|ext| ext.extension_id.clone()).collect(),
                url: format!("{base}{separator}{params}"),
            });
        }
    }
    Ok(requests)
}

// ------------------------------------------------------------ manifest

/// The `status` of one `<updatecheck>`. An absent status with
/// a `codebase` is Chrome's self-hosting example form and
/// reads as [`UpdateStatus::Ok`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    Ok,
    NoUpdate,
    /// `status="error-..."`; the full status string is kept.
    ServerError(String),
    /// The `<app>` carried no `<updatecheck>` at all.
    Missing,
}

/// One `<app>` entry of a `gupdate` manifest. Fields are kept
/// raw here; [`evaluate_update`] validates them, so one bad
/// entry refuses only its own extension, not the batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppUpdate {
    pub app_id: String,
    pub status: UpdateStatus,
    pub codebase: Option<String>,
    pub version: Option<String>,
    pub hash_sha256: Option<String>,
    pub size: Option<String>,
    pub prodversionmin: Option<String>,
}

/// A parsed `gupdate` update manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateManifest {
    pub apps: Vec<AppUpdate>,
    /// `<app>` entries skipped because their `appid` was
    /// missing or not a valid extension ID. They can never
    /// match an installed extension, so they are counted for
    /// diagnostics instead of failing the whole response.
    pub skipped_apps: usize,
}

impl UpdateManifest {
    pub fn app(&self, extension_id: &str) -> Option<&AppUpdate> {
        self.apps.iter().find(|app| app.app_id == extension_id)
    }
}

// ------------------------------------------------------------ XML subset

const MAX_XML_DEPTH: usize = 16;
const MAX_XML_ELEMENTS: usize = 4096;
const MAX_XML_ATTRS: usize = 32;
const MAX_XML_ATTR_BYTES: usize = 4096;
const MAX_XML_TEXT_BYTES: usize = 64 * 1024;

#[derive(Debug)]
struct XmlNode {
    /// Local name (namespace prefix stripped).
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

impl XmlNode {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
    elements: usize,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn starts_with(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn bump(&mut self, n: usize) {
        self.pos += n;
    }

    fn skip_whitespace(&mut self) {
        while self
            .rest()
            .starts_with(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r'))
        {
            self.pos += 1;
        }
    }

    /// Whitespace and comments between markup. DOCTYPE and
    /// processing instructions are refused wherever they
    /// appear: the update manifest needs neither, and both are
    /// classic parser-differential surface.
    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_whitespace();
            if self.starts_with("<!--") {
                self.parse_comment()?;
            } else if self.starts_with("<!DOCTYPE") || self.starts_with("<!doctype") {
                return Err("DOCTYPE is not allowed in an update manifest".into());
            } else if self.starts_with("<?") {
                return Err("processing instructions are not allowed in an update manifest".into());
            } else {
                return Ok(());
            }
        }
    }

    fn parse_comment(&mut self) -> Result<(), String> {
        // Caller checked the "<!--" opener.
        let body = &self.rest()[4..];
        let end = body
            .find("-->")
            .ok_or("unterminated comment in update manifest")?;
        if body[..end].contains("--") {
            return Err("comment in update manifest contains \"--\"".into());
        }
        self.bump(4 + end + 3);
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, String> {
        let rest = self.rest();
        let mut chars = rest.char_indices();
        match chars.next() {
            Some((_, c)) if c.is_ascii_alphabetic() || c == '_' => {}
            _ => return Err(format!("expected an XML name at byte {}", self.pos)),
        }
        let mut end = rest.len();
        for (i, c) in chars {
            if !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')) {
                end = i;
                break;
            }
        }
        let name = &rest[..end];
        if name.matches(':').count() > 1 || name.starts_with(':') || name.ends_with(':') {
            return Err(format!("malformed XML name \"{name}\""));
        }
        self.bump(end);
        Ok(name.to_string())
    }

    /// Decode entity and character references. Only the five
    /// predefined entities and numeric references to valid
    /// XML 1.0 characters are accepted; anything else (a
    /// DTD-defined entity would need the refused DOCTYPE)
    /// refuses by name.
    fn decode_entities(raw: &str) -> Result<String, String> {
        if !raw.contains('&') {
            return Ok(raw.to_string());
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(idx) = rest.find('&') {
            out.push_str(&rest[..idx]);
            let after = &rest[idx + 1..];
            let semi = after
                .find(';')
                .ok_or("unterminated entity reference in update manifest")?;
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let code = if let Some(hex) = entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("bad character reference \"&{entity};\""))?
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>()
                            .map_err(|_| format!("bad character reference \"&{entity};\""))?
                    } else {
                        return Err(format!("unknown entity \"&{entity};\" in update manifest"));
                    };
                    let c = char::from_u32(code).ok_or_else(|| {
                        format!("character reference \"&{entity};\" is not a character")
                    })?;
                    if !is_xml_char(c) {
                        return Err(format!(
                            "character reference \"&{entity};\" is not a valid XML character"
                        ));
                    }
                    c
                }
            };
            out.push(decoded);
            rest = &after[semi + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlNode, String> {
        if depth > MAX_XML_DEPTH {
            return Err(format!(
                "update manifest nests deeper than {MAX_XML_DEPTH} elements"
            ));
        }
        self.elements += 1;
        if self.elements > MAX_XML_ELEMENTS {
            return Err(format!(
                "update manifest has more than {MAX_XML_ELEMENTS} elements"
            ));
        }
        if !self.starts_with("<") || self.starts_with("</") {
            return Err(format!("expected an element at byte {}", self.pos));
        }
        self.bump(1);
        let full_name = self.parse_name()?;
        let name = full_name
            .rsplit(':')
            .next()
            .unwrap_or(&full_name)
            .to_string();
        let mut attrs: Vec<(String, String)> = Vec::new();
        loop {
            let before_ws = self.pos;
            self.skip_whitespace();
            if self.starts_with("/>") {
                self.bump(2);
                return Ok(XmlNode {
                    name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                });
            }
            if self.starts_with(">") {
                self.bump(1);
                break;
            }
            if self.pos == before_ws {
                return Err(format!(
                    "expected whitespace before an attribute of <{full_name}>"
                ));
            }
            if attrs.len() >= MAX_XML_ATTRS {
                return Err(format!(
                    "<{full_name}> has more than {MAX_XML_ATTRS} attributes"
                ));
            }
            let attr_name = self.parse_name()?;
            if attrs.iter().any(|(n, _)| n == &attr_name) {
                return Err(format!(
                    "duplicate attribute \"{attr_name}\" on <{full_name}>"
                ));
            }
            self.skip_whitespace();
            if !self.starts_with("=") {
                return Err(format!(
                    "attribute \"{attr_name}\" on <{full_name}> has no value"
                ));
            }
            self.bump(1);
            self.skip_whitespace();
            let quote = match self.rest().chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => {
                    return Err(format!(
                        "attribute \"{attr_name}\" on <{full_name}> is not quoted"
                    ))
                }
            };
            self.bump(1);
            let value_start = self.pos;
            let value_end = self
                .rest()
                .find(quote)
                .map(|i| value_start + i)
                .ok_or_else(|| {
                    format!("unterminated attribute \"{attr_name}\" on <{full_name}>")
                })?;
            let raw_value = &self.input[value_start..value_end];
            if raw_value.len() > MAX_XML_ATTR_BYTES {
                return Err(format!(
                    "attribute \"{attr_name}\" on <{full_name}> exceeds {MAX_XML_ATTR_BYTES} bytes"
                ));
            }
            if raw_value.contains('<') {
                return Err(format!(
                    "attribute \"{attr_name}\" on <{full_name}> contains a literal '<'"
                ));
            }
            // XML attribute normalization: literal tab/newline
            // become spaces (character references do not).
            let normalized: String = raw_value
                .chars()
                .map(|c| {
                    if matches!(c, '\t' | '\n' | '\r') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            let value = Self::decode_entities(&normalized)?;
            self.pos = value_end + 1;
            attrs.push((attr_name, value));
        }
        // Content: text, child elements, comments, then the
        // matching close tag.
        let mut children = Vec::new();
        let mut text = String::new();
        loop {
            if self.pos >= self.input.len() {
                return Err(format!("unterminated element <{full_name}>"));
            }
            if self.starts_with("</") {
                self.bump(2);
                let close = self.parse_name()?;
                self.skip_whitespace();
                if !self.starts_with(">") {
                    return Err(format!("malformed close tag </{close}>"));
                }
                self.bump(1);
                if close != full_name {
                    return Err(format!("close tag </{close}> does not match <{full_name}>"));
                }
                return Ok(XmlNode {
                    name,
                    attrs,
                    children,
                    text,
                });
            }
            if self.starts_with("<!--") {
                self.parse_comment()?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                return Err("CDATA is not allowed in an update manifest".into());
            }
            if self.starts_with("<!") {
                return Err("markup declarations are not allowed in an update manifest".into());
            }
            if self.starts_with("<?") {
                return Err("processing instructions are not allowed in an update manifest".into());
            }
            if self.starts_with("<") {
                children.push(self.parse_element(depth + 1)?);
                continue;
            }
            let next = self.rest().find('<').unwrap_or_else(|| self.rest().len());
            let raw_text = &self.rest()[..next];
            if raw_text.contains("]]>") {
                return Err("text in update manifest contains \"]]>\"".into());
            }
            if text.len() + raw_text.len() > MAX_XML_TEXT_BYTES {
                return Err(format!(
                    "text of <{full_name}> exceeds {MAX_XML_TEXT_BYTES} bytes"
                ));
            }
            text.push_str(&Self::decode_entities(raw_text)?);
            self.bump(next);
        }
    }
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{d7ff}').contains(&c)
        || ('\u{e000}'..='\u{fffd}').contains(&c)
        || ('\u{10000}'..='\u{10ffff}').contains(&c)
}

/// Parse a `gupdate` update-manifest response body. Strict
/// and bounded (see the module docs); never panics on hostile
/// input. A UTF-8 BOM and one leading `<?xml ...?>`
/// declaration are accepted, as real servers send both.
pub fn parse_update_manifest(bytes: &[u8]) -> Result<UpdateManifest, String> {
    if bytes.len() > MAX_UPDATE_MANIFEST_BYTES {
        return Err(format!(
            "update manifest of {} bytes exceeds the {MAX_UPDATE_MANIFEST_BYTES} cap",
            bytes.len()
        ));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "update manifest is not valid UTF-8".to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(bad) = text.chars().find(|c| !is_xml_char(*c)) {
        return Err(format!(
            "update manifest contains invalid XML character U+{:04X}",
            bad as u32
        ));
    }
    let mut parser = XmlParser {
        input: text,
        pos: 0,
        elements: 0,
    };
    // One optional XML declaration, only at the very start.
    if parser.starts_with("<?xml") {
        let end = parser
            .rest()
            .find("?>")
            .ok_or("unterminated XML declaration in update manifest")?;
        parser.bump(end + 2);
    }
    parser.skip_misc()?;
    let root = parser.parse_element(1)?;
    parser.skip_misc()?;
    if parser.pos != text.len() {
        return Err("junk after the root element of the update manifest".into());
    }
    if root.name != "gupdate" {
        return Err(format!(
            "update manifest root is <{}>, expected <gupdate>",
            root.name
        ));
    }
    if let Some(protocol) = root.attr("protocol") {
        if protocol != "2.0" {
            return Err(format!(
                "update manifest protocol \"{protocol}\" is not supported (expected 2.0)"
            ));
        }
    }
    if !root.text.trim().is_empty() {
        return Err("unexpected text inside <gupdate>".into());
    }
    let mut apps = Vec::new();
    let mut skipped_apps = 0usize;
    let mut seen_ids = BTreeSet::new();
    for child in &root.children {
        if child.name != "app" {
            // daystart/ping and friends: not extension update
            // data, ignored (already bounded by the parser).
            continue;
        }
        if apps.len() + skipped_apps >= MAX_UPDATE_APPS {
            return Err(format!(
                "update manifest has more than {MAX_UPDATE_APPS} <app> entries"
            ));
        }
        let Some(app_id) = child.attr("appid") else {
            skipped_apps += 1;
            continue;
        };
        if !is_valid_extension_id(app_id) {
            skipped_apps += 1;
            continue;
        }
        if !seen_ids.insert(app_id.to_string()) {
            return Err(format!(
                "update manifest repeats appid {app_id}; refusing the ambiguous response"
            ));
        }
        if !child.text.trim().is_empty() {
            return Err(format!("unexpected text inside <app appid=\"{app_id}\">"));
        }
        let checks: Vec<&XmlNode> = child
            .children
            .iter()
            .filter(|c| c.name == "updatecheck")
            .collect();
        if checks.len() > 1 {
            return Err(format!(
                "update manifest carries {} <updatecheck> elements for {app_id}",
                checks.len()
            ));
        }
        let Some(check) = checks.first() else {
            apps.push(AppUpdate {
                app_id: app_id.to_string(),
                status: UpdateStatus::Missing,
                codebase: None,
                version: None,
                hash_sha256: None,
                size: None,
                prodversionmin: None,
            });
            continue;
        };
        if !check.children.is_empty() || !check.text.trim().is_empty() {
            return Err(format!(
                "<updatecheck> for {app_id} must be an empty element"
            ));
        }
        let status = match check.attr("status") {
            None | Some("ok") => UpdateStatus::Ok,
            Some("noupdate") => UpdateStatus::NoUpdate,
            Some(other) if other.starts_with("error") => {
                UpdateStatus::ServerError(other.to_string())
            }
            Some(other) => {
                return Err(format!(
                    "unknown updatecheck status \"{other}\" for {app_id}"
                ))
            }
        };
        let field = |name: &str| check.attr(name).map(str::to_string);
        apps.push(AppUpdate {
            app_id: app_id.to_string(),
            status,
            codebase: field("codebase"),
            version: field("version"),
            hash_sha256: field("hash_sha256"),
            size: field("size"),
            prodversionmin: field("prodversionmin"),
        });
    }
    Ok(UpdateManifest { apps, skipped_apps })
}

// ------------------------------------------------------------ decision

/// A validated update offer, ready to hand to the download +
/// package-inspection + registry-consent path. The offer is
/// not an install decision: the downloaded package must still
/// verify (signature, ID binding, manifest) and pass consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub extension_id: String,
    pub version: String,
    pub version_parts: Vec<u16>,
    /// Canonical https (or local-http) download URL.
    pub codebase: String,
    /// Expected SHA-256 of the package, lowercase hex, when
    /// the server declared one.
    pub hash_sha256: Option<String>,
    /// Expected package size in bytes, when declared.
    pub size: Option<u64>,
}

impl AvailableUpdate {
    /// Check a downloaded package against this offer before it
    /// reaches package inspection: same extension ID, same
    /// version, and -- when the server declared them -- the
    /// exact hash and size. A declared expectation the caller
    /// cannot supply refuses rather than passing unchecked.
    pub fn verify_downloaded(
        &self,
        extension_id: &str,
        version_parts: &[u16],
        sha256_hex: Option<&str>,
        size: Option<u64>,
    ) -> Result<(), String> {
        if extension_id != self.extension_id {
            return Err(format!(
                "downloaded package is extension {extension_id}, offer was for {}",
                self.extension_id
            ));
        }
        if compare_extension_versions(version_parts, &self.version_parts) != Ordering::Equal {
            return Err(format!(
                "downloaded package version {} does not match offered {}",
                version_string(version_parts),
                self.version
            ));
        }
        if let Some(expected) = &self.hash_sha256 {
            match sha256_hex {
                Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
                Some(_) => return Err("downloaded package SHA-256 does not match the offer".into()),
                None => {
                    return Err(
                        "offer declares hash_sha256 but no package hash was supplied".into(),
                    )
                }
            }
        }
        if let Some(expected) = self.size {
            match size {
                Some(actual) if actual == expected => {}
                Some(actual) => {
                    return Err(format!(
                        "downloaded package size {actual} does not match offered {expected}"
                    ))
                }
                None => return Err("offer declares size but no package size was supplied".into()),
            }
        }
        Ok(())
    }
}

/// The outcome of evaluating one extension against a parsed
/// update manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateDecision {
    /// No newer version is on offer (server said so, the
    /// extension was not listed, or the offer equals the
    /// installed version). The reason is for diagnostics.
    NoUpdate { reason: String },
    /// A newer, validated version is on offer.
    Available(AvailableUpdate),
    /// A newer version exists but needs a newer browser
    /// (`prodversionmin`); re-check after a browser update.
    Deferred { reason: String },
    /// The server reported an error status for this app.
    ServerError { status: String },
    /// The offer itself is invalid or unsafe (downgrade,
    /// bad codebase/hash/size/version). Never install; the
    /// reason names the refusal.
    Refused { reason: String },
}

/// Evaluate `installed` against a parsed manifest.
/// `browser_version_parts` gates `prodversionmin`; pass an
/// empty slice to skip that gate only when the caller truly
/// has no browser version (the gate then cannot defer).
pub fn evaluate_update(
    installed: &InstalledForUpdate,
    manifest: &UpdateManifest,
    browser_version_parts: &[u16],
) -> UpdateDecision {
    if let Err(reason) = installed.validate() {
        return UpdateDecision::Refused { reason };
    }
    let Some(app) = manifest.app(&installed.extension_id) else {
        return UpdateDecision::NoUpdate {
            reason: "extension not listed in the update manifest".into(),
        };
    };
    match &app.status {
        UpdateStatus::NoUpdate => {
            return UpdateDecision::NoUpdate {
                reason: "server reports no update".into(),
            }
        }
        UpdateStatus::Missing => {
            return UpdateDecision::NoUpdate {
                reason: "server returned no updatecheck for this extension".into(),
            }
        }
        UpdateStatus::ServerError(status) => {
            return UpdateDecision::ServerError {
                status: status.clone(),
            }
        }
        UpdateStatus::Ok => {}
    }
    let refused = |reason: String| UpdateDecision::Refused { reason };
    let Some(version) = &app.version else {
        return refused("update offer carries no version".into());
    };
    let version_parts = match parse_extension_version(version) {
        Ok(parts) => parts,
        Err(e) => return refused(format!("update offer version: {e}")),
    };
    match compare_extension_versions(&version_parts, &installed.version_parts) {
        Ordering::Equal => {
            return UpdateDecision::NoUpdate {
                reason: format!("offered version {version} is already installed"),
            }
        }
        Ordering::Less => {
            return refused(format!(
                "offered version {version} is older than installed {}; downgrades are refused",
                version_string(&installed.version_parts)
            ))
        }
        Ordering::Greater => {}
    }
    if let Some(minimum) = &app.prodversionmin {
        let minimum_parts = match parse_extension_version(minimum) {
            Ok(parts) => parts,
            Err(e) => return refused(format!("update offer prodversionmin: {e}")),
        };
        if !browser_version_parts.is_empty()
            && compare_extension_versions(browser_version_parts, &minimum_parts) == Ordering::Less
        {
            return UpdateDecision::Deferred {
                reason: format!(
                    "version {version} needs browser {minimum} or newer (running {})",
                    version_string(browser_version_parts)
                ),
            };
        }
    }
    let Some(codebase) = &app.codebase else {
        return refused("update offer carries no codebase".into());
    };
    let codebase = match validate_update_url(codebase, "codebase") {
        Ok(url) => url,
        Err(reason) => return refused(reason),
    };
    let hash_sha256 = match &app.hash_sha256 {
        None => None,
        Some(hash) => {
            let hash = hash.trim();
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return refused("update offer hash_sha256 is not 64 hexadecimal characters".into());
            }
            Some(hash.to_ascii_lowercase())
        }
    };
    let size = match &app.size {
        None => None,
        Some(size) => {
            let parsed: u64 = match size.trim().parse() {
                Ok(n) => n,
                Err(_) => {
                    return refused(format!("update offer size \"{size}\" is not a byte count"))
                }
            };
            if parsed == 0 {
                return refused("update offer size is zero".into());
            }
            if parsed > MAX_PACKAGE_BYTES as u64 {
                return refused(format!(
                    "update offer size {parsed} exceeds the {MAX_PACKAGE_BYTES} package cap"
                ));
            }
            Some(parsed)
        }
    };
    UpdateDecision::Available(AvailableUpdate {
        extension_id: installed.extension_id.clone(),
        version: version.clone(),
        version_parts,
        codebase,
        hash_sha256,
        size,
    })
}

// ------------------------------------------------------------ scheduling

/// Deterministic spread hash (FNV-1a): jitter must be stable
/// per extension across restarts and different between
/// extensions, but it is not a security value.
fn spread_hash(extension_id: &str, seed: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for byte in extension_id.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Per-extension check state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionUpdateState {
    pub extension_id: String,
    pub last_check_ms: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub last_manual_check_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub next_due_ms: u64,
    /// A version the user declined; not re-offered. A newer
    /// offered version clears the suppression by comparison.
    pub declined_version_parts: Option<Vec<u16>>,
    /// The newest version ever offered, for diagnostics and
    /// "update available" badging without a fresh check.
    pub last_offered_version_parts: Option<Vec<u16>>,
}

/// Outcome of a manual-check request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManualCheck {
    /// The caller may check now (and must record the result).
    Allowed,
    /// Too soon after the previous manual check.
    Throttled { retry_after_ms: u64 },
    /// No scheduler entry for this extension.
    UnknownExtension,
}

/// Periodic update-check scheduler for every installed
/// extension that declares an `update_url`. The caller owns
/// the clock (milliseconds) and the actual fetching; this
/// type owns when checks are due and how failures space out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateScheduler {
    interval_ms: u64,
    states: BTreeMap<String, ExtensionUpdateState>,
}

impl Default for UpdateScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateScheduler {
    pub fn new() -> Self {
        Self {
            interval_ms: UPDATE_CHECK_INTERVAL_MS,
            states: BTreeMap::new(),
        }
    }

    /// A scheduler with a custom periodic interval, between
    /// one minute and seven days; outside that range refuses
    /// by name instead of clamping silently.
    pub fn with_interval_ms(interval_ms: u64) -> Result<Self, String> {
        if !(60_000..=7 * 24 * 60 * 60 * 1000).contains(&interval_ms) {
            return Err(format!(
                "update-check interval {interval_ms}ms is outside 60000..={}",
                7 * 24 * 60 * 60 * 1000u64
            ));
        }
        Ok(Self {
            interval_ms,
            states: BTreeMap::new(),
        })
    }

    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    pub fn len(&self) -> usize {
        self.states.len()
    }

    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    pub fn state(&self, extension_id: &str) -> Option<&ExtensionUpdateState> {
        self.states.get(extension_id)
    }

    /// Register an extension for periodic checks. The first
    /// check is due after a deterministic per-extension
    /// spread, not immediately, so a browser start with many
    /// extensions does not fire every check at once.
    /// Re-registering an existing extension keeps its state
    /// and returns `false`.
    pub fn register(&mut self, extension_id: &str, now_ms: u64) -> Result<bool, String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("invalid extension ID \"{extension_id}\""));
        }
        if self.states.contains_key(extension_id) {
            return Ok(false);
        }
        if self.states.len() >= MAX_UPDATE_SCHEDULE_ENTRIES {
            return Err(format!(
                "update scheduler already tracks {MAX_UPDATE_SCHEDULE_ENTRIES} extensions"
            ));
        }
        let spread = spread_hash(extension_id, 0) % UPDATE_INITIAL_SPREAD_MS;
        self.states.insert(
            extension_id.to_string(),
            ExtensionUpdateState {
                extension_id: extension_id.to_string(),
                last_check_ms: None,
                last_success_ms: None,
                last_manual_check_ms: None,
                consecutive_failures: 0,
                next_due_ms: now_ms.saturating_add(spread),
                declined_version_parts: None,
                last_offered_version_parts: None,
            },
        );
        Ok(true)
    }

    /// Stop tracking an extension (uninstall). Returns
    /// whether an entry existed.
    pub fn unregister(&mut self, extension_id: &str) -> bool {
        self.states.remove(extension_id).is_some()
    }

    /// Drop entries for extensions no longer installed;
    /// returns how many were removed.
    pub fn prune(&mut self, installed_ids: &BTreeSet<String>) -> usize {
        let before = self.states.len();
        self.states.retain(|id, _| installed_ids.contains(id));
        before - self.states.len()
    }

    /// Extensions due for a check at `now_ms`, earliest due
    /// first (ties by ID), at most `limit` (capped at
    /// [`MAX_UPDATE_BATCH_EXTENSIONS`]).
    pub fn due(&self, now_ms: u64, limit: usize) -> Vec<String> {
        let mut due: Vec<&ExtensionUpdateState> = self
            .states
            .values()
            .filter(|state| state.next_due_ms <= now_ms)
            .collect();
        due.sort_by(|a, b| {
            a.next_due_ms
                .cmp(&b.next_due_ms)
                .then(a.extension_id.cmp(&b.extension_id))
        });
        due.into_iter()
            .take(limit.min(MAX_UPDATE_BATCH_EXTENSIONS))
            .map(|state| state.extension_id.clone())
            .collect()
    }

    /// Record a completed check (any decision, including
    /// no-update and server-error statuses: the server was
    /// reached). Resets the failure streak and schedules the
    /// next periodic check one interval out plus up to 10%
    /// deterministic jitter.
    pub fn record_success(&mut self, extension_id: &str, now_ms: u64) -> Result<(), String> {
        let interval = self.interval_ms;
        let state = self
            .states
            .get_mut(extension_id)
            .ok_or_else(|| format!("no update schedule for {extension_id}"))?;
        state.last_check_ms = Some(now_ms);
        state.last_success_ms = Some(now_ms);
        state.consecutive_failures = 0;
        let jitter = spread_hash(extension_id, now_ms) % (interval / 10 + 1);
        state.next_due_ms = now_ms.saturating_add(interval).saturating_add(jitter);
        Ok(())
    }

    /// Record a failed check (transport error, unparseable
    /// response, refused offer): exponential backoff from
    /// [`UPDATE_BACKOFF_BASE_MS`], doubling per consecutive
    /// failure up to [`UPDATE_BACKOFF_MAX_MS`], plus up to
    /// 10% deterministic jitter. Returns the backoff applied.
    pub fn record_failure(&mut self, extension_id: &str, now_ms: u64) -> Result<u64, String> {
        let state = self
            .states
            .get_mut(extension_id)
            .ok_or_else(|| format!("no update schedule for {extension_id}"))?;
        state.last_check_ms = Some(now_ms);
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let doublings = (state.consecutive_failures - 1).min(16);
        let backoff = UPDATE_BACKOFF_BASE_MS
            .saturating_mul(1u64 << doublings)
            .min(UPDATE_BACKOFF_MAX_MS);
        let jitter = spread_hash(extension_id, now_ms ^ 0x9e37_79b9) % (backoff / 10 + 1);
        let applied = backoff.saturating_add(jitter);
        state.next_due_ms = now_ms.saturating_add(applied);
        Ok(applied)
    }

    /// Ask to check one extension now, outside the periodic
    /// schedule. Throttled to one manual check per
    /// [`UPDATE_MANUAL_MIN_INTERVAL_MS`]; an allowed request
    /// stamps the manual-check time and makes the extension
    /// due immediately, and the caller records the outcome
    /// with [`Self::record_success`] / [`Self::record_failure`].
    pub fn request_manual_check(&mut self, extension_id: &str, now_ms: u64) -> ManualCheck {
        let Some(state) = self.states.get_mut(extension_id) else {
            return ManualCheck::UnknownExtension;
        };
        if let Some(last) = state.last_manual_check_ms {
            let earliest = last.saturating_add(UPDATE_MANUAL_MIN_INTERVAL_MS);
            if now_ms < earliest {
                return ManualCheck::Throttled {
                    retry_after_ms: earliest - now_ms,
                };
            }
        }
        state.last_manual_check_ms = Some(now_ms);
        state.next_due_ms = state.next_due_ms.min(now_ms);
        ManualCheck::Allowed
    }

    /// Note the newest version a check offered, for badging.
    pub fn note_offered(
        &mut self,
        extension_id: &str,
        version_parts: &[u16],
    ) -> Result<(), String> {
        validate_version_parts(version_parts, "offered")?;
        let state = self
            .states
            .get_mut(extension_id)
            .ok_or_else(|| format!("no update schedule for {extension_id}"))?;
        let newer = state
            .last_offered_version_parts
            .as_ref()
            .is_none_or(|known| {
                compare_extension_versions(version_parts, known) == Ordering::Greater
            });
        if newer {
            state.last_offered_version_parts = Some(version_parts.to_vec());
        }
        Ok(())
    }

    /// Record that the user declined this version; it will
    /// not be offered again (a newer version still will).
    pub fn note_declined(
        &mut self,
        extension_id: &str,
        version_parts: &[u16],
    ) -> Result<(), String> {
        validate_version_parts(version_parts, "declined")?;
        let state = self
            .states
            .get_mut(extension_id)
            .ok_or_else(|| format!("no update schedule for {extension_id}"))?;
        state.declined_version_parts = Some(version_parts.to_vec());
        Ok(())
    }

    /// Whether an available offer should be presented: false
    /// only when the user declined exactly this version.
    /// Unknown extensions are presentable (no suppression
    /// record exists).
    pub fn should_offer(&self, offer: &AvailableUpdate) -> bool {
        match self
            .states
            .get(&offer.extension_id)
            .and_then(|state| state.declined_version_parts.as_ref())
        {
            Some(declined) => {
                compare_extension_versions(&offer.version_parts, declined) != Ordering::Equal
            }
            None => true,
        }
    }

    /// Once the installed version reaches the declined one
    /// (installed some other way), the suppression record is
    /// meaningless; clear it. Returns whether one was cleared.
    pub fn clear_declined_if_installed(
        &mut self,
        extension_id: &str,
        installed_parts: &[u16],
    ) -> bool {
        let Some(state) = self.states.get_mut(extension_id) else {
            return false;
        };
        let reached = state
            .declined_version_parts
            .as_ref()
            .is_some_and(|declined| {
                compare_extension_versions(installed_parts, declined) != Ordering::Less
            });
        if reached {
            state.declined_version_parts = None;
        }
        reached
    }

    // -------------------------------------------------------- persistence

    /// Serialize the scheduler. Length-prefixed fields, the
    /// registry's format; [`Self::from_state`] re-validates
    /// everything, so tampered state refuses whole.
    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-EXTENSION-UPDATE 1\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.interval_ms.to_string());
        field(&mut out, &self.states.len().to_string());
        for state in self.states.values() {
            field(&mut out, &state.extension_id);
            for opt in [
                state.last_check_ms,
                state.last_success_ms,
                state.last_manual_check_ms,
            ] {
                match opt {
                    Some(value) => {
                        field(&mut out, "1");
                        field(&mut out, &value.to_string());
                    }
                    None => field(&mut out, "0"),
                }
            }
            field(&mut out, &state.consecutive_failures.to_string());
            field(&mut out, &state.next_due_ms.to_string());
            for opt in [
                &state.declined_version_parts,
                &state.last_offered_version_parts,
            ] {
                match opt {
                    Some(parts) => {
                        field(&mut out, "1");
                        field(&mut out, &version_string(parts));
                    }
                    None => field(&mut out, "0"),
                }
            }
        }
        out
    }

    /// Rebuild a scheduler from [`Self::save_state`] output.
    /// Atomic: any malformed field, invalid ID/version,
    /// duplicate ID, or cap breach refuses the whole state.
    pub fn from_state(state: &str) -> Result<Self, String> {
        if state.len() > MAX_UPDATE_STATE_BYTES {
            return Err(format!(
                "update scheduler state of {} bytes exceeds the {MAX_UPDATE_STATE_BYTES} cap",
                state.len()
            ));
        }
        let mut reader = StateReader {
            bytes: state.as_bytes(),
            pos: 0,
        };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-UPDATE 1" {
            return Err(format!(
                "unrecognized update scheduler state header: {header}"
            ));
        }
        let interval_ms = reader.u64()?;
        let mut scheduler = Self::with_interval_ms(interval_ms)
            .map_err(|e| format!("update scheduler state: {e}"))?;
        let count = reader.count(MAX_UPDATE_SCHEDULE_ENTRIES, "entry count")?;
        for _ in 0..count {
            let extension_id = reader.field()?.to_string();
            if !is_valid_extension_id(&extension_id) {
                return Err(format!(
                    "update scheduler state carries invalid extension ID \"{extension_id}\""
                ));
            }
            if scheduler.states.contains_key(&extension_id) {
                return Err(format!(
                    "update scheduler state repeats extension ID {extension_id}"
                ));
            }
            let mut timestamps = [None, None, None];
            for slot in &mut timestamps {
                if reader.flag()? {
                    *slot = Some(reader.u64()?);
                }
            }
            let consecutive_failures = reader.u64()?;
            if consecutive_failures > 10_000 {
                return Err(format!(
                    "update scheduler state failure count {consecutive_failures} for {extension_id} is implausible"
                ));
            }
            let next_due_ms = reader.u64()?;
            let mut versions: [Option<Vec<u16>>; 2] = [None, None];
            for slot in &mut versions {
                if reader.flag()? {
                    let raw = reader.field()?;
                    *slot = Some(parse_extension_version(raw).map_err(|e| {
                        format!("update scheduler state version for {extension_id}: {e}")
                    })?);
                }
            }
            let [declined_version_parts, last_offered_version_parts] = versions;
            scheduler.states.insert(
                extension_id.clone(),
                ExtensionUpdateState {
                    extension_id,
                    last_check_ms: timestamps[0],
                    last_success_ms: timestamps[1],
                    last_manual_check_ms: timestamps[2],
                    consecutive_failures: consecutive_failures as u32,
                    next_due_ms,
                    declined_version_parts,
                    last_offered_version_parts,
                },
            );
        }
        if reader.pos != state.len() {
            return Err("trailing data in update scheduler state".into());
        }
        Ok(scheduler)
    }
}

/// Length-prefixed field reader, mirroring the registry's
/// state format. Every read is bounds-checked; hostile state
/// errors by name, never panics.
struct StateReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated update scheduler state".into());
        }
        let line = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "update scheduler state is not UTF-8".to_string())?;
        self.pos += 1;
        Ok(line)
    }

    fn field(&mut self) -> Result<&'a str, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "bad field length in update scheduler state".to_string())?;
        if len > MAX_UPDATE_STATE_BYTES {
            return Err("field length in update scheduler state exceeds the cap".into());
        }
        let start = self.pos;
        let end = start
            .checked_add(len)
            .filter(|end| *end < self.bytes.len() && self.bytes[*end] == b'\n')
            .ok_or("truncated field in update scheduler state")?;
        let value = std::str::from_utf8(&self.bytes[start..end])
            .map_err(|_| "update scheduler state is not UTF-8".to_string())?;
        self.pos = end + 1;
        Ok(value)
    }

    fn u64(&mut self) -> Result<u64, String> {
        self.field()?
            .parse()
            .map_err(|_| "bad number in update scheduler state".to_string())
    }

    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let count = self.u64()?;
        if count > cap as u64 {
            return Err(format!(
                "update scheduler state {what} {count} exceeds the {cap} cap"
            ));
        }
        Ok(count as usize)
    }

    fn flag(&mut self) -> Result<bool, String> {
        match self.field()? {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(format!("bad flag \"{other}\" in update scheduler state")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &str = "abcdefghijklmnopabcdefghijklmnop";
    const ID_B: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";
    const ID_C: &str = "aaaabbbbccccddddeeeeffffgggghhhh";

    fn installed(id: &str, version: &[u16], update_url: Option<&str>) -> InstalledForUpdate {
        InstalledForUpdate {
            extension_id: id.to_string(),
            version_parts: version.to_vec(),
            update_url: update_url.map(str::to_string),
        }
    }

    fn manifest(body: &str) -> UpdateManifest {
        parse_update_manifest(body.as_bytes()).expect("manifest parses")
    }

    fn offer_manifest(app_id: &str, attrs: &str) -> UpdateManifest {
        manifest(&format!(
            "<?xml version='1.0' encoding='UTF-8'?>\
             <gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\
             <app appid='{app_id}'><updatecheck {attrs}/></app></gupdate>"
        ))
    }

    #[test]
    fn version_comparison_pads_and_orders_numerically() {
        assert_eq!(
            compare_extension_versions(&[1, 2], &[1, 2, 0]),
            Ordering::Equal
        );
        assert_eq!(
            compare_extension_versions(&[1, 10], &[1, 9]),
            Ordering::Greater
        );
        assert_eq!(
            compare_extension_versions(&[2], &[1, 65535]),
            Ordering::Greater
        );
        assert_eq!(
            compare_extension_versions(&[0, 0, 1], &[0, 0]),
            Ordering::Greater
        );
        assert_eq!(compare_extension_versions(&[1], &[1]), Ordering::Equal);
    }

    #[test]
    fn plan_single_and_no_update_url() {
        let ext = installed(
            ID_A,
            &[1, 2, 3],
            Some("https://updates.example.com/ext.xml"),
        );
        let request = plan_update_check(&ext).unwrap().expect("planned");
        assert_eq!(request.extension_ids, vec![ID_A.to_string()]);
        assert_eq!(
            request.url,
            format!("https://updates.example.com/ext.xml?x=id%3D{ID_A}%26v%3D1.2.3%26uc")
        );
        // Existing query parameters are kept, x= appended.
        let ext = installed(ID_A, &[1], Some("https://example.com/u?channel=stable"));
        let request = plan_update_check(&ext).unwrap().unwrap();
        assert!(
            request.url.contains("?channel=stable&x=id%3D"),
            "{}",
            request.url
        );
        // No update_url: nothing to plan, not an error.
        let ext = installed(ID_A, &[1], None);
        assert_eq!(plan_update_check(&ext).unwrap(), None);
        // Local http development server is allowed.
        let ext = installed(ID_A, &[1], Some("http://localhost:8080/u.xml"));
        assert!(plan_update_check(&ext).unwrap().is_some());
    }

    #[test]
    fn plan_refuses_unsafe_update_urls() {
        for (url, needle) in [
            ("http://updates.example.com/u.xml", "https"),
            ("ftp://updates.example.com/u.xml", "scheme"),
            ("https://user:pass@updates.example.com/u.xml", "credentials"),
            ("https://updates.example.com/u.xml#frag", "fragment"),
            (
                "https://updates.example.com\\@evil.example/u.xml",
                "backslash",
            ),
            (
                "https://updates.example.com/u.xml?x=id%3Dfoo",
                "x= parameter",
            ),
            ("https://updates.example.com/u xml", "whitespace"),
            ("not a url", "whitespace"),
            ("", "empty"),
        ] {
            let ext = installed(ID_A, &[1], Some(url));
            let err = plan_update_check(&ext).unwrap_err();
            assert!(err.contains(needle), "{url}: {err}");
        }
        // Invalid ID and version refuse before any URL work.
        let ext = installed("short", &[1], Some("https://example.com/u"));
        assert!(plan_update_check(&ext)
            .unwrap_err()
            .contains("invalid extension ID"));
        let ext = installed(ID_A, &[1, 2, 3, 4, 5], Some("https://example.com/u"));
        assert!(plan_update_check(&ext)
            .unwrap_err()
            .contains("1 to 4 parts"));
        let long = format!("https://example.com/{}", "a".repeat(MAX_UPDATE_URL_BYTES));
        let ext = installed(ID_A, &[1], Some(&long));
        assert!(plan_update_check(&ext).unwrap_err().contains("cap"));
    }

    #[test]
    fn plan_batches_by_update_url_and_splits() {
        let exts = vec![
            installed(ID_B, &[2], Some("https://example.com/u.xml")),
            installed(ID_A, &[1], Some("https://example.com/u.xml")),
            installed(ID_C, &[1], Some("https://other.example.com/u.xml")),
            installed(ID_C, &[1], None), // duplicate ID below must refuse
        ];
        assert!(plan_update_checks(&exts).unwrap_err().contains("duplicate"));
        let requests = plan_update_checks(&exts[..3]).unwrap();
        assert_eq!(requests.len(), 2);
        let shared = requests
            .iter()
            .find(|r| r.extension_ids.len() == 2)
            .expect("shared request");
        assert_eq!(
            shared.extension_ids,
            vec![ID_A.to_string(), ID_B.to_string()]
        );
        assert_eq!(shared.url.matches("x=id%3D").count(), 2);
        // More IDs than one request may carry split into chunks.
        let many: Vec<InstalledForUpdate> = (0..(MAX_UPDATE_IDS_PER_REQUEST + 1))
            .map(|i| {
                // Distinct valid IDs: vary the first two chars.
                let a = (b'a' + (i / 16) as u8) as char;
                let b = (b'a' + (i % 16) as u8) as char;
                installed(
                    &format!("{a}{b}{}", "c".repeat(30)),
                    &[1],
                    Some("https://example.com/u.xml"),
                )
            })
            .collect();
        let requests = plan_update_checks(&many).unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].extension_ids.len(), MAX_UPDATE_IDS_PER_REQUEST);
        assert_eq!(requests[1].extension_ids.len(), 1);
    }

    #[test]
    fn parse_ok_noupdate_error_and_missing() {
        let m = offer_manifest(
            ID_A,
            "status='ok' codebase='https://example.com/ext.crx' version='2.0' \
             hash_sha256='AB' size='1234'",
        );
        let app = m.app(ID_A).unwrap();
        assert_eq!(app.status, UpdateStatus::Ok);
        assert_eq!(app.codebase.as_deref(), Some("https://example.com/ext.crx"));
        assert_eq!(app.version.as_deref(), Some("2.0"));
        assert_eq!(m.skipped_apps, 0);
        // Absent status with a codebase is Chrome's example form.
        let m = offer_manifest(ID_A, "codebase='https://example.com/ext.crx' version='2.0'");
        assert_eq!(m.app(ID_A).unwrap().status, UpdateStatus::Ok);
        let m = offer_manifest(ID_A, "status='noupdate'");
        assert_eq!(m.app(ID_A).unwrap().status, UpdateStatus::NoUpdate);
        let m = offer_manifest(ID_A, "status='error-unknownApplication'");
        assert_eq!(
            m.app(ID_A).unwrap().status,
            UpdateStatus::ServerError("error-unknownApplication".into())
        );
        let m = manifest(&format!(
            "<gupdate protocol='2.0'><app appid='{ID_A}'/></gupdate>"
        ));
        assert_eq!(m.app(ID_A).unwrap().status, UpdateStatus::Missing);
        // Entities in attribute values decode; invalid appids
        // are skipped and counted, unknown elements ignored.
        let m = manifest(&format!(
            "<gupdate protocol='2.0'><daystart elapsed_seconds='5'/>\
             <app appid='not-an-id'><updatecheck status='ok'/></app>\
             <app appid='{ID_A}'><updatecheck status='ok' \
             codebase='https://example.com/e.crx?a=1&amp;b=2' version='2'/></app></gupdate>"
        ));
        assert_eq!(m.skipped_apps, 1);
        assert_eq!(
            m.app(ID_A).unwrap().codebase.as_deref(),
            Some("https://example.com/e.crx?a=1&b=2")
        );
    }

    #[test]
    fn parse_refuses_hostile_manifests() {
        let cases: Vec<(String, &str)> = vec![
            ("<html></html>".into(), "expected <gupdate>"),
            ("<gupdate protocol='3.0'/>".into(), "protocol"),
            ("<!DOCTYPE gupdate><gupdate/>".into(), "DOCTYPE"),
            (
                "<gupdate><app appid='x'><updatecheck codebase='&evil;'/></app></gupdate>".into(),
                "unknown entity",
            ),
            ("<gupdate><app></gupdate>".into(), "does not match"),
            ("<gupdate>".into(), "unterminated"),
            ("<gupdate/>junk".into(), "junk after"),
            ("<gupdate><![CDATA[x]]></gupdate>".into(), "CDATA"),
            (
                "<gupdate><?pi data?></gupdate>".into(),
                "processing instructions",
            ),
            (
                format!("<gupdate><app appid='{ID_A}' appid='{ID_A}'/></gupdate>"),
                "duplicate attribute",
            ),
            (
                format!("<gupdate><app appid='{ID_A}'/><app appid='{ID_A}'/></gupdate>"),
                "repeats appid",
            ),
            (
                format!(
                    "<gupdate><app appid='{ID_A}'><updatecheck/><updatecheck/></app></gupdate>"
                ),
                "updatecheck",
            ),
            (
                format!(
                    "<gupdate><app appid='{ID_A}'><updatecheck status='maybe'/></app></gupdate>"
                ),
                "unknown updatecheck status",
            ),
            ("<gupdate>text</gupdate>".into(), "unexpected text"),
            ("<gupdate><app appid=x/></gupdate>".into(), "not quoted"),
            (format!("<gupdate>{}</gupdate>", "<a>".repeat(20)), "deeper"),
            ("<gupdate>&#xD800;</gupdate>".into(), "not a character"),
            (
                "<gupdate>&#0;</gupdate>".into(),
                "not a valid XML character",
            ),
        ];
        for (body, needle) in cases {
            let err = parse_update_manifest(body.as_bytes()).unwrap_err();
            assert!(err.contains(needle), "{body}: {err}");
        }
        // Oversize and non-UTF-8 refuse before parsing.
        let big = vec![b' '; MAX_UPDATE_MANIFEST_BYTES + 1];
        assert!(parse_update_manifest(&big).unwrap_err().contains("cap"));
        assert!(parse_update_manifest(&[0xff, 0xfe])
            .unwrap_err()
            .contains("UTF-8"));
        // Truncations and mutations of a valid manifest never panic.
        let valid = format!(
            "<gupdate protocol='2.0'><app appid='{ID_A}'>\
             <updatecheck status='ok' codebase='https://example.com/e.crx' version='2'/>\
             </app></gupdate>"
        );
        for cut in 0..valid.len() {
            let _ = parse_update_manifest(&valid.as_bytes()[..cut]);
        }
        let mut bytes = valid.into_bytes();
        for i in (0..bytes.len()).step_by(7) {
            let original = bytes[i];
            bytes[i] = b'<';
            let _ = parse_update_manifest(&bytes);
            bytes[i] = original;
        }
    }

    #[test]
    fn evaluate_available_and_verify_downloaded() {
        let hash = "a".repeat(64);
        let m = offer_manifest(
            ID_A,
            &format!(
                "status='ok' codebase='https://example.com/ext-2.crx' version='2.0' \
                 hash_sha256='{}' size='4096'",
                hash.to_uppercase()
            ),
        );
        let ext = installed(ID_A, &[1, 9], Some("https://example.com/u.xml"));
        let decision = evaluate_update(&ext, &m, &[120]);
        let UpdateDecision::Available(offer) = decision else {
            panic!("expected Available, got {decision:?}");
        };
        assert_eq!(offer.version, "2.0");
        assert_eq!(offer.hash_sha256.as_deref(), Some(hash.as_str()));
        assert_eq!(offer.size, Some(4096));
        assert!(offer
            .verify_downloaded(ID_A, &[2, 0, 0], Some(&hash), Some(4096))
            .is_ok());
        assert!(offer
            .verify_downloaded(ID_B, &[2], Some(&hash), Some(4096))
            .unwrap_err()
            .contains("offer was for"));
        assert!(offer
            .verify_downloaded(ID_A, &[2, 1], Some(&hash), Some(4096))
            .unwrap_err()
            .contains("does not match offered"));
        assert!(offer
            .verify_downloaded(ID_A, &[2], Some(&"b".repeat(64)), Some(4096))
            .unwrap_err()
            .contains("SHA-256"));
        assert!(offer
            .verify_downloaded(ID_A, &[2], None, Some(4096))
            .unwrap_err()
            .contains("no package hash"));
        assert!(offer
            .verify_downloaded(ID_A, &[2], Some(&hash), Some(1))
            .unwrap_err()
            .contains("size"));
    }

    #[test]
    fn evaluate_noupdate_deferred_and_server_error() {
        let ext = installed(ID_A, &[1], Some("https://example.com/u.xml"));
        let m = offer_manifest(
            ID_B,
            "status='ok' codebase='https://e.com/x.crx' version='9'",
        );
        assert!(matches!(
            evaluate_update(&ext, &m, &[120]),
            UpdateDecision::NoUpdate { .. }
        ));
        let m = offer_manifest(ID_A, "status='noupdate'");
        assert!(matches!(
            evaluate_update(&ext, &m, &[120]),
            UpdateDecision::NoUpdate { .. }
        ));
        // Equal version on offer is already installed.
        let m = offer_manifest(ID_A, "codebase='https://e.com/x.crx' version='1.0'");
        assert!(matches!(
            evaluate_update(&ext, &m, &[120]),
            UpdateDecision::NoUpdate { .. }
        ));
        let m = offer_manifest(ID_A, "status='error-internal'");
        assert_eq!(
            evaluate_update(&ext, &m, &[120]),
            UpdateDecision::ServerError {
                status: "error-internal".into()
            }
        );
        // prodversionmin defers on an old browser, offers on a new one.
        let m = offer_manifest(
            ID_A,
            "codebase='https://e.com/x.crx' version='2' prodversionmin='130'",
        );
        assert!(matches!(
            evaluate_update(&ext, &m, &[120]),
            UpdateDecision::Deferred { .. }
        ));
        assert!(matches!(
            evaluate_update(&ext, &m, &[130]),
            UpdateDecision::Available(_)
        ));
    }

    #[test]
    fn evaluate_refuses_unsafe_offers() {
        let ext = installed(ID_A, &[2], Some("https://example.com/u.xml"));
        for (attrs, needle) in [
            (
                "codebase='https://e.com/x.crx' version='1.9'",
                "downgrades are refused",
            ),
            ("codebase='http://e.com/x.crx' version='3'", "https"),
            (
                "codebase='https://u:p@e.com/x.crx' version='3'",
                "credentials",
            ),
            ("version='3'", "no codebase"),
            ("codebase='https://e.com/x.crx'", "no version"),
            ("codebase='https://e.com/x.crx' version='3.x'", "version"),
            (
                "codebase='https://e.com/x.crx' version='3' hash_sha256='xyz'",
                "hash_sha256",
            ),
            (
                "codebase='https://e.com/x.crx' version='3' size='0'",
                "zero",
            ),
            (
                "codebase='https://e.com/x.crx' version='3' size='999999999999'",
                "package cap",
            ),
            (
                "codebase='https://e.com/x.crx' version='3' size='lots'",
                "byte count",
            ),
            (
                "codebase='https://e.com/x.crx' version='3' prodversionmin='soon'",
                "prodversionmin",
            ),
        ] {
            let m = offer_manifest(ID_A, attrs);
            match evaluate_update(&ext, &m, &[120]) {
                UpdateDecision::Refused { reason } => {
                    assert!(reason.contains(needle), "{attrs}: {reason}")
                }
                other => panic!("{attrs}: expected Refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn scheduler_due_spread_success_and_backoff() {
        let mut scheduler = UpdateScheduler::new();
        assert!(scheduler.register(ID_A, 1_000).unwrap());
        assert!(scheduler.register(ID_B, 1_000).unwrap());
        assert!(
            !scheduler.register(ID_A, 2_000).unwrap(),
            "re-register keeps state"
        );
        assert!(scheduler.register("bad", 0).is_err());
        // First checks are spread, not immediate, and deterministic.
        let a_due = scheduler.state(ID_A).unwrap().next_due_ms;
        assert!(a_due >= 1_000 && a_due < 1_000 + UPDATE_INITIAL_SPREAD_MS);
        assert!(scheduler.due(999, 10).is_empty());
        assert_eq!(scheduler.due(a_due + UPDATE_INITIAL_SPREAD_MS, 10).len(), 2);
        // Success: next check one interval (+ jitter) out, streak reset.
        scheduler.record_failure(ID_A, 5_000).unwrap();
        assert_eq!(scheduler.state(ID_A).unwrap().consecutive_failures, 1);
        scheduler.record_success(ID_A, 10_000).unwrap();
        let state = scheduler.state(ID_A).unwrap();
        assert_eq!(state.consecutive_failures, 0);
        assert_eq!(state.last_success_ms, Some(10_000));
        assert!(state.next_due_ms >= 10_000 + UPDATE_CHECK_INTERVAL_MS);
        assert!(
            state.next_due_ms <= 10_000 + UPDATE_CHECK_INTERVAL_MS + UPDATE_CHECK_INTERVAL_MS / 10
        );
        // Backoff doubles per failure and caps.
        let mut last = 0;
        for failure in 1..=12u32 {
            let applied = scheduler
                .record_failure(ID_B, failure as u64 * 1_000)
                .unwrap();
            assert!(
                applied >= last || applied >= UPDATE_BACKOFF_MAX_MS,
                "{applied}"
            );
            assert!(applied <= UPDATE_BACKOFF_MAX_MS + UPDATE_BACKOFF_MAX_MS / 10);
            last = applied;
        }
        assert_eq!(scheduler.state(ID_B).unwrap().consecutive_failures, 12);
        assert!(scheduler.record_success(ID_C, 0).is_err());
        assert!(scheduler.record_failure(ID_C, 0).is_err());
        // Custom interval bounds refuse by name.
        assert!(UpdateScheduler::with_interval_ms(1).is_err());
        assert!(UpdateScheduler::with_interval_ms(60_000).is_ok());
    }

    #[test]
    fn scheduler_manual_throttle_declined_and_prune() {
        let mut scheduler = UpdateScheduler::new();
        scheduler.register(ID_A, 0).unwrap();
        assert_eq!(
            scheduler.request_manual_check(ID_C, 0),
            ManualCheck::UnknownExtension
        );
        assert_eq!(
            scheduler.request_manual_check(ID_A, 100_000),
            ManualCheck::Allowed
        );
        assert_eq!(
            scheduler.request_manual_check(ID_A, 100_001),
            ManualCheck::Throttled {
                retry_after_ms: UPDATE_MANUAL_MIN_INTERVAL_MS - 1
            }
        );
        assert_eq!(
            scheduler.request_manual_check(ID_A, 100_000 + UPDATE_MANUAL_MIN_INTERVAL_MS),
            ManualCheck::Allowed
        );
        // Declined version is suppressed; a newer offer is not.
        scheduler.note_declined(ID_A, &[2]).unwrap();
        scheduler.note_offered(ID_A, &[2]).unwrap();
        scheduler.note_offered(ID_A, &[1, 5]).unwrap();
        assert_eq!(
            scheduler.state(ID_A).unwrap().last_offered_version_parts,
            Some(vec![2])
        );
        let offer = |parts: &[u16]| AvailableUpdate {
            extension_id: ID_A.to_string(),
            version: version_string(parts),
            version_parts: parts.to_vec(),
            codebase: "https://example.com/x.crx".into(),
            hash_sha256: None,
            size: None,
        };
        assert!(!scheduler.should_offer(&offer(&[2, 0])));
        assert!(scheduler.should_offer(&offer(&[2, 1])));
        // Installing the declined version clears suppression.
        assert!(!scheduler.clear_declined_if_installed(ID_A, &[1, 9]));
        assert!(scheduler.clear_declined_if_installed(ID_A, &[2]));
        assert!(scheduler.should_offer(&offer(&[2])));
        // Prune drops uninstalled entries only.
        scheduler.register(ID_B, 0).unwrap();
        let keep: BTreeSet<String> = [ID_A.to_string()].into_iter().collect();
        assert_eq!(scheduler.prune(&keep), 1);
        assert_eq!(scheduler.len(), 1);
        assert!(scheduler.unregister(ID_A));
        assert!(!scheduler.unregister(ID_A));
    }

    #[test]
    fn scheduler_state_round_trip_and_tamper_refusal() {
        let mut scheduler = UpdateScheduler::with_interval_ms(3_600_000).unwrap();
        scheduler.register(ID_A, 1_000).unwrap();
        scheduler.register(ID_B, 1_000).unwrap();
        scheduler.record_success(ID_A, 50_000).unwrap();
        scheduler.record_failure(ID_B, 60_000).unwrap();
        scheduler.request_manual_check(ID_A, 70_000);
        scheduler.note_declined(ID_A, &[3, 1]).unwrap();
        scheduler.note_offered(ID_B, &[4]).unwrap();
        let state = scheduler.save_state();
        let restored = UpdateScheduler::from_state(&state).unwrap();
        assert_eq!(restored, scheduler);
        // Tampering refuses whole: header, truncation, trailing
        // junk, duplicate IDs, bad versions, implausible counts.
        assert!(UpdateScheduler::from_state("nope\n").is_err());
        assert!(UpdateScheduler::from_state(&state[..state.len() - 3]).is_err());
        assert!(UpdateScheduler::from_state(&format!("{state}junk")).is_err());
        let duplicated = state.replace(ID_B, ID_A);
        assert!(UpdateScheduler::from_state(&duplicated)
            .unwrap_err()
            .contains("repeats"));
        let bad_version = state.replace("3.1", "3.x");
        assert!(UpdateScheduler::from_state(&bad_version).is_err());
        let huge = "x".repeat(MAX_UPDATE_STATE_BYTES + 1);
        assert!(UpdateScheduler::from_state(&huge)
            .unwrap_err()
            .contains("cap"));
        // Empty scheduler round-trips too.
        let empty = UpdateScheduler::new();
        assert_eq!(
            UpdateScheduler::from_state(&empty.save_state()).unwrap(),
            empty
        );
    }
}
