//! AcroForm fields: parse, inspect, fill (validated), and export /
//! import values as XFDF and FDF.
//!
//! Field dictionaries resolve through [`crate::scan`]'s object
//! map, so fields inside FlateDecode object streams behind an
//! xref stream parse exactly like uncompressed ones. Encrypted
//! files are decrypted by the document layer before form
//! parsing (see [`crate::decrypt`]); scanned directly, an
//! encrypted or structurally corrupt file surfaces the scan
//! error rather than a fake empty form.
//! XFA forms are detected (`/XFA`) and reported, not filled.
//! [`write_form_values`] writes filled values back into the PDF
//! bytes as an incremental update with regenerated appearance
//! streams (see its docs for the honest scope); XFDF/FDF export
//! remains the interoperable hand-off, and the in-memory fill
//! model validates exactly what would be written.

use std::collections::{BTreeMap, HashSet};

/// Hostile-input caps for the field tree and fill model. A
/// producer-supplied `/Kids` graph can cycle (infinite
/// recursion), nest arbitrarily deep, or carry millions of
/// fields/widgets/options; a fill value or XFDF import can be
/// arbitrarily large. Past a cap, fields/values are refused or
/// truncated, never materialised unboundedly.
pub const MAX_FORM_FIELDS: usize = 10_000;
const MAX_FIELD_DEPTH: usize = 32;
const MAX_WIDGETS_PER_FIELD: usize = 1_024;
const MAX_FIELD_OPTIONS: usize = 10_000;
pub const MAX_FIELD_VALUE_CHARS: usize = 262_144;
const MAX_CHOICE_VALUES: usize = 1_024;
const MAX_XFDF_FIELDS: usize = 10_000;

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn cap_field_value(value: FieldValue) -> FieldValue {
    match value {
        FieldValue::Text(t) => FieldValue::Text(truncate_chars(&t, MAX_FIELD_VALUE_CHARS)),
        FieldValue::Button(Some(state)) => FieldValue::Button(Some(truncate_chars(&state, 256))),
        FieldValue::Choice(values) => FieldValue::Choice(
            values
                .into_iter()
                .take(MAX_CHOICE_VALUES)
                .map(|v| truncate_chars(&v, MAX_FIELD_VALUE_CHARS))
                .collect(),
        ),
        other => other,
    }
}
use std::fmt;

use crate::annotations::PageRect;
use crate::scan::{decode_pdf_string, object_set, scan};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormError(pub String);
impl fmt::Display for FormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF form: {}", self.0)
    }
}
impl std::error::Error for FormError {}
type Result<T> = std::result::Result<T, FormError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(FormError(m.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    /// Checkbox or radio group (`/Btn` without pushbutton flag).
    Button,
    PushButton,
    Choice,
    Signature,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub enum FieldValue {
    Text(String),
    /// Button on-state name, `None` = off (`/Off`).
    Button(Option<String>),
    Choice(Vec<String>),
    /// Signature present (contents are not interpreted).
    Signed(bool),
    Empty,
}

impl FieldValue {
    pub fn as_text(&self) -> String {
        match self {
            FieldValue::Text(t) => t.clone(),
            FieldValue::Button(Some(state)) => state.clone(),
            FieldValue::Button(None) => "Off".into(),
            FieldValue::Choice(v) => v.join(", "),
            FieldValue::Signed(true) => "(signed)".into(),
            FieldValue::Signed(false) | FieldValue::Empty => String::new(),
        }
    }
    pub fn is_empty(&self) -> bool {
        match self {
            FieldValue::Empty | FieldValue::Signed(false) | FieldValue::Button(None) => true,
            // A forged/planted Some("Off") (or empty state)
            // is the off state, not a filled required field.
            FieldValue::Button(Some(state)) => {
                state.is_empty() || state.eq_ignore_ascii_case("off")
            }
            FieldValue::Text(t) => t.is_empty(),
            FieldValue::Choice(v) => v.iter().all(|s| s.is_empty()),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FormField {
    /// Fully qualified name (`parent.child`).
    pub name: String,
    pub kind: FieldKind,
    pub value: FieldValue,
    pub default_value: Option<FieldValue>,
    /// Tooltip / alternate name (`/TU`) for accessibility labels.
    pub tooltip: Option<String>,
    pub read_only: bool,
    pub required: bool,
    pub multiline: bool,
    pub password: bool,
    pub comb: bool,
    pub max_len: Option<usize>,
    /// Choice options (`/Opt` display values).
    pub options: Vec<String>,
    /// Editable combo box: free text allowed beyond `options`.
    pub editable_choice: bool,
    pub radio: bool,
    /// `/DA` font size in points; `None` = absent or 0
    /// (auto-size to the widget, per ISO 32000 §12.7.4.3).
    pub font_size: Option<f32>,
    /// `/DA` non-stroking colour as RGB (gray/CMYK converted);
    /// `None` = no colour operator in `/DA` (black).
    pub text_color: Option<[f32; 3]>,
    /// `/Q` quadding: 0 left, 1 centred, 2 right.
    pub alignment: u8,
    /// Widget rectangles with zero-based page, when resolvable.
    pub widgets: Vec<(usize, PageRect)>,
    /// Widget annotations whose geometry could not be
    /// resolved honestly: missing/non-numeric `/Rect`, no
    /// page `/Annots` entry, or past the per-field cap.
    /// They are counted here, never given fabricated
    /// geometry in `widgets`; write-back refuses a field
    /// whose widget `/Rect` is missing or non-numeric.
    pub unresolved_widgets: usize,
}

impl FormField {
    /// Label for a form-filling UI: tooltip wins, else the last
    /// name component humanised.
    pub fn label(&self) -> String {
        if let Some(t) = &self.tooltip {
            if !t.trim().is_empty() {
                return t.clone();
            }
        }
        self.name
            .rsplit('.')
            .next()
            .unwrap_or(&self.name)
            .replace(['_', '-'], " ")
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Form {
    pub fields: Vec<FormField>,
    /// Document carries an XFA form (detected, not filled).
    pub has_xfa: bool,
    /// `/NeedAppearances` set: readers must regenerate appearances.
    pub need_appearances: bool,
}

impl Form {
    pub fn field(&self, name: &str) -> Option<&FormField> {
        self.fields.iter().find(|f| f.name == name)
    }
    pub fn field_mut(&mut self, name: &str) -> Option<&mut FormField> {
        self.fields.iter_mut().find(|f| f.name == name)
    }

    /// Required fields still empty — the "cannot submit yet" list.
    pub fn missing_required(&self) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|f| f.required && f.value.is_empty())
            .map(|f| f.name.as_str())
            .collect()
    }

    /// Fill one field by name with validation. Text fields take
    /// the string as-is (multiline/max-length checked); buttons
    /// take an on-state name or `Off`/empty; choice fields take
    /// one option (or several, comma-separated for multi-select
    /// lists is *not* split — use [`Form::set_choice`]).
    pub fn set_value(&mut self, name: &str, value: &str) -> Result<()> {
        let field = self
            .field_mut(name)
            .ok_or_else(|| FormError(format!("no field named {name:?}")))?;
        if field.read_only {
            return err(format!("field {name:?} is read-only"));
        }
        if value.chars().count() > MAX_FIELD_VALUE_CHARS {
            return err(format!(
                "field {name:?} value exceeds {MAX_FIELD_VALUE_CHARS} characters"
            ));
        }
        match field.kind {
            FieldKind::Text => {
                if !field.multiline && value.contains(['\n', '\r']) {
                    return err(format!("field {name:?} is single-line"));
                }
                if let Some(max) = field.max_len {
                    if value.chars().count() > max {
                        return err(format!("field {name:?} allows at most {max} characters"));
                    }
                }
                field.value = FieldValue::Text(value.to_string());
            }
            FieldKind::Button => {
                field.value = if value.is_empty() || value.eq_ignore_ascii_case("off") {
                    FieldValue::Button(None)
                } else {
                    FieldValue::Button(Some(value.to_string()))
                };
            }
            FieldKind::Choice => {
                if !value.is_empty()
                    && !field.editable_choice
                    && !field.options.iter().any(|o| o == value)
                {
                    return err(format!(
                        "{value:?} is not an option for {name:?} ({})",
                        field.options.join(", ")
                    ));
                }
                field.value = if value.is_empty() {
                    FieldValue::Choice(Vec::new())
                } else {
                    FieldValue::Choice(vec![value.to_string()])
                };
            }
            FieldKind::PushButton => {
                return err(format!("field {name:?} is a push button, not fillable"))
            }
            FieldKind::Signature => {
                return err(format!(
                    "field {name:?} is a signature; sign with crate::sign::sign_pdf and a caller-supplied key, not by filling"
                ))
            }
            FieldKind::Unknown => return err(format!("field {name:?} has an unknown type")),
        }
        Ok(())
    }

    pub fn set_choice(&mut self, name: &str, values: &[&str]) -> Result<()> {
        if values.len() > MAX_CHOICE_VALUES
            || values
                .iter()
                .any(|v| v.chars().count() > MAX_FIELD_VALUE_CHARS)
        {
            return err(format!(
                "choice for {name:?} exceeds the value caps ({MAX_CHOICE_VALUES} values, {MAX_FIELD_VALUE_CHARS} chars each)"
            ));
        }
        let field = self
            .field_mut(name)
            .ok_or_else(|| FormError(format!("no field named {name:?}")))?;
        if field.kind != FieldKind::Choice {
            return err(format!("field {name:?} is not a choice field"));
        }
        if field.read_only {
            return err(format!("field {name:?} is read-only"));
        }
        for (i, v) in values.iter().enumerate() {
            // Duplicate selections write duplicate /I
            // indices and export duplicated values; refuse
            // instead of reporting a clean fill.
            if values[..i].contains(v) {
                return err(format!("duplicate choice {v:?} for {name:?}"));
            }
            if !field.editable_choice && !field.options.iter().any(|o| o == v) {
                return err(format!("{v:?} is not an option for {name:?}"));
            }
        }
        field.value = FieldValue::Choice(values.iter().map(|v| v.to_string()).collect());
        Ok(())
    }

    /// Reset every field to its default value (or empty).
    pub fn reset(&mut self) {
        for field in &mut self.fields {
            field.value = field.default_value.clone().unwrap_or(FieldValue::Empty);
        }
    }

    /// XFDF export (the format Acrobat/others import). Only
    /// non-empty values are written.
    pub fn export_xfdf(&self) -> String {
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xfdf xmlns=\"http://ns.adobe.com/xfdf/\" xml:space=\"preserve\">\n<fields>\n",
        );
        for field in &self.fields {
            if field.value.is_empty() {
                continue;
            }
            out.push_str(&format!("<field name=\"{}\">", xml_escape(&field.name)));
            match &field.value {
                FieldValue::Choice(values) => {
                    for v in values {
                        out.push_str(&format!("<value>{}</value>", xml_escape(v)));
                    }
                }
                other => {
                    out.push_str(&format!("<value>{}</value>", xml_escape(&other.as_text())));
                }
            }
            out.push_str("</field>\n");
        }
        out.push_str("</fields>\n</xfdf>\n");
        out
    }

    /// FDF export (classic Forms Data Format).
    pub fn export_fdf(&self) -> String {
        let mut fields = String::new();
        for field in &self.fields {
            if field.value.is_empty() {
                continue;
            }
            let value = match &field.value {
                // The state is a PDF name object: escape it
                // (`#XX`) so a state containing spaces, slashes
                // or delimiters cannot break out of the /V
                // entry and forge FDF structure.
                FieldValue::Button(Some(state)) => pdf_name(state),
                FieldValue::Choice(values) if values.len() > 1 => format!(
                    "[{}]",
                    values
                        .iter()
                        .map(|v| pdf_string(v))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                other => pdf_string(&other.as_text()),
            };
            fields.push_str(&format!(
                "<< /T {} /V {value} >>\n",
                pdf_string(&field.name)
            ));
        }
        format!(
            "%FDF-1.2\n1 0 obj\n<< /FDF << /Fields [\n{fields}] >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
        )
    }

    /// Apply XFDF values (from [`Form::export_xfdf`] or another
    /// tool). Returns `(applied, skipped_unknown_or_invalid)`.
    pub fn import_xfdf(&mut self, xfdf: &str) -> (usize, Vec<String>) {
        let mut applied = 0;
        let mut skipped = Vec::new();
        let (fields, incomplete) = parse_xfdf_fields(xfdf);
        if incomplete {
            skipped.push(
                "<xfdf incomplete (field cap or malformed markup); remainder not imported>"
                    .to_string(),
            );
        }
        for (name, values) in fields {
            if values.is_empty() {
                // No <value> element: not an instruction to
                // clear the field (an explicit empty <value>
                // is), so report it skipped, never applied.
                skipped.push(name);
                continue;
            }
            let result = if values.len() > 1 {
                let refs: Vec<&str> = values.iter().map(|v| v.as_str()).collect();
                self.set_choice(&name, &refs)
            } else {
                self.set_value(&name, values.first().map(|v| v.as_str()).unwrap_or(""))
            };
            match result {
                Ok(()) => applied += 1,
                Err(_) => skipped.push(name),
            }
        }
        (applied, skipped)
    }
}

fn xml_escape(s: &str) -> String {
    // Control characters are not representable in XML 1.0 at
    // all (a raw one makes the whole XFDF unparseable by other
    // tools, and a newline in an attribute value would be
    // normalised away); replace them, escape the rest.
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// Longest fully-qualified field name `parse_form` can
/// produce (33 levels of 512-char local names plus dots).
/// XFDF names are decoded capped one char past this, so an
/// overlong name matches nothing instead of truncating onto
/// a different field that happens to be its prefix.
const MAX_XFDF_NAME_CHARS: usize = 33 * 512 + 32;

/// Single-pass XML entity decoding (named + numeric/hex
/// character references), output capped at `max_chars` so a
/// hostile value is never materialised whole just to be
/// truncated afterwards. Unknown/invalid entities stay
/// literal; `&amp;lt;` decodes once, to `&lt;`.
fn xml_unescape_capped(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut rest = s;
    while chars < max_chars {
        let Some(at) = rest.find('&') else {
            let take = max_chars - chars;
            out.extend(rest.chars().take(take));
            break;
        };
        let head: String = rest[..at].chars().take(max_chars - chars).collect();
        chars += head.chars().count();
        out.push_str(&head);
        if chars >= max_chars {
            break;
        }
        let tail = &rest[at..];
        let Some(end) = tail.find(';').filter(|&e| e <= 12) else {
            out.push('&');
            chars += 1;
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..end];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .or_else(|| ent.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                chars += 1;
            }
            None => {
                let literal: String = tail[..=end].chars().take(max_chars - chars).collect();
                chars += literal.chars().count();
                out.push_str(&literal);
            }
        }
        rest = &tail[end + 1..];
    }
    out
}

/// End of the opening tag starting at `s[0] == '<'`
/// (index just past `>`), respecting quoted attribute
/// values that may contain `>`. `None` if unterminated.
fn xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '>' => return Some(i + 1),
            None => {}
        }
    }
    None
}

/// Attribute value from an opening tag's text, parsed as
/// attributes: `name="x"`, `name='x'` and `name = "x"`
/// spellings count, but `name=` inside another attribute's
/// quoted value is not an attribute.
fn xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    // Skip '<' and the tag name.
    let mut rest = tag.strip_prefix('<').unwrap_or(tag);
    let name_len = rest
        .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
        .unwrap_or(rest.len());
    rest = &rest[name_len..];
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest.starts_with('>') || rest.starts_with('/') {
            return None;
        }
        let attr_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '=' | '/' | '>'))
            .unwrap_or(rest.len());
        if attr_len == 0 {
            return None;
        }
        let (name, after) = rest.split_at(attr_len);
        let after = after.trim_start();
        let Some(after_eq) = after.strip_prefix('=') else {
            rest = after;
            continue;
        };
        let after_eq = after_eq.trim_start();
        let quote = after_eq
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')?;
        let value = &after_eq[quote.len_utf8()..];
        let end = value.find(quote)?;
        if name == attr {
            return Some(&value[..end]);
        }
        rest = &value[end + quote.len_utf8()..];
    }
}

/// Local part of a possibly namespace-prefixed tag name.
fn xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Skip an XML comment / CDATA section / processing
/// instruction / declaration starting at `s[0] == '<'`,
/// returning bytes consumed. `None` when unterminated.
/// Field-looking text inside any of these is not markup:
/// a `<field>` in a comment, PI, CDATA section or DOCTYPE
/// internal subset must never import.
fn xml_skip_non_element(s: &str) -> Option<Option<usize>> {
    if let Some(rest) = s.strip_prefix("<!--") {
        return Some(rest.find("-->").map(|i| 4 + i + 3));
    }
    if let Some(rest) = s.strip_prefix("<![CDATA[") {
        return Some(rest.find("]]>").map(|i| 9 + i + 3));
    }
    if let Some(rest) = s.strip_prefix("<?") {
        return Some(rest.find("?>").map(|i| 2 + i + 2));
    }
    if s.starts_with("<!") {
        // DOCTYPE or other declaration: quoted strings and
        // the [...] internal subset may contain '>' and
        // whole field-looking entity values.
        let mut quote: Option<char> = None;
        let mut bracket_depth = 0usize;
        for (i, c) in s.char_indices().skip(2) {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '[' => bracket_depth += 1,
                None if c == ']' => bracket_depth = bracket_depth.saturating_sub(1),
                None if c == '>' && bracket_depth == 0 => return Some(Some(i + 1)),
                None => {}
            }
        }
        return Some(None);
    }
    None
}

/// Decode a `<value>` element's inner XML: CDATA sections
/// are literal, comments/PIs are dropped, other text is
/// entity-decoded. Output capped one char past the field
/// value cap so an oversize value is refused whole.
fn xml_value_text(inner: &str) -> String {
    let cap = MAX_FIELD_VALUE_CHARS + 1;
    let mut out = String::new();
    let mut rest = inner;
    while !rest.is_empty() && out.chars().count() < cap {
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            match after.find("]]>") {
                Some(end) => {
                    let room = cap - out.chars().count();
                    out.extend(after[..end].chars().take(room));
                    rest = &after[end + 3..];
                }
                None => break,
            }
        } else if rest.starts_with("<!--") || rest.starts_with("<?") {
            match xml_skip_non_element(rest) {
                Some(Some(used)) => rest = &rest[used..],
                _ => break,
            }
        } else {
            let next = rest.find('<').unwrap_or(rest.len());
            let (text, tail) = rest.split_at(next);
            let room = cap - out.chars().count();
            out.push_str(&xml_unescape_capped(text, room));
            rest = tail;
            if rest.starts_with('<')
                && !rest.starts_with("<![CDATA[")
                && !rest.starts_with("<!--")
                && !rest.starts_with("<?")
            {
                // Nested markup inside a value is not text;
                // keep it literal rather than guessing.
                let room = cap - out.chars().count();
                out.extend(rest.chars().take(1.min(room)));
                rest = &rest[1..];
            }
        }
    }
    out
}

/// Find the `</value>` closing a value whose inner XML
/// starts at `s`, skipping CDATA/comments/PIs (a
/// `</value>` inside CDATA is literal text). Returns
/// `(inner_len, total_len)` including the close tag.
fn xml_value_close(s: &str) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while let Some(rel) = s[i..].find('<') {
        let at = i + rel;
        if let Some(used) = xml_skip_non_element(&s[at..]) {
            i = at + used?;
            continue;
        }
        if let Some(rest) = s[at..].strip_prefix("</") {
            let name_len = rest
                .find(|c: char| c.is_whitespace() || c == '>')
                .unwrap_or(rest.len());
            if xml_local_name(&rest[..name_len]) == "value" {
                let gt = s[at..].find('>')?;
                return Some((at, at + gt + 1));
            }
        }
        i = at + 1;
    }
    None
}

/// `(fields, incomplete)`: single-pass scan, so nested
/// `<field>` elements qualify child names (`parent.child`)
/// and hostile nesting cannot make the scan quadratic.
/// `incomplete` is set when the field cap, the nesting cap
/// or malformed markup (unclosed field/value, stray close)
/// stopped a complete import, so the caller reports the
/// remainder instead of silently importing a prefix.
/// Oversize names or values are kept oversize (one char
/// past the cap) so `set_value`/`set_choice` refuse them:
/// truncating to the cap first would apply a shortened
/// value and report it as imported whole. Value count past
/// the choice cap likewise keeps one extra marker value
/// so the set is refused whole. A field with no `<value>`
/// element yields an empty value list, which the importer
/// reports skipped rather than applying as a clear.
fn parse_xfdf_fields(xfdf: &str) -> (Vec<(String, Vec<String>)>, bool) {
    const MAX_FIELD_DEPTH: usize = 64;
    struct Frame {
        seq: usize,
        name: Option<String>,
        values: Vec<String>,
    }
    let mut emitted: Vec<(usize, String, Vec<String>)> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut overflow_depth = 0usize;
    let mut seq = 0usize;
    let mut incomplete = false;
    let mut rest = xfdf;
    'scan: while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        if let Some(used) = xml_skip_non_element(rest) {
            match used {
                Some(used) => {
                    rest = &rest[used..];
                    continue;
                }
                None => {
                    incomplete = true;
                    break;
                }
            }
        }
        if let Some(after) = rest.strip_prefix("</") {
            let name_len = after
                .find(|c: char| c.is_whitespace() || c == '>')
                .unwrap_or(after.len());
            let name = xml_local_name(&after[..name_len]);
            let Some(gt) = rest.find('>') else {
                incomplete = true;
                break;
            };
            if name == "field" {
                if overflow_depth > 0 {
                    overflow_depth -= 1;
                } else if let Some(frame) = stack.pop() {
                    match frame.name {
                        Some(name) => emitted.push((frame.seq, name, frame.values)),
                        None => emitted.push((
                            frame.seq,
                            "<xfdf field without name not imported>".to_string(),
                            Vec::new(),
                        )),
                    }
                } else {
                    incomplete = true;
                }
            }
            rest = &rest[gt + 1..];
            continue;
        }
        // Opening tag: name must start with a letter or '_'.
        let after = &rest[1..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            rest = &rest[1..];
            continue;
        }
        let name_len = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '>'))
            .unwrap_or(after.len());
        let name = xml_local_name(&after[..name_len]).to_string();
        let Some(tag_len) = xml_tag_end(rest) else {
            incomplete = true;
            break;
        };
        let tag = &rest[..tag_len];
        let self_closing = tag.trim_end_matches('>').trim_end().ends_with('/');
        match name.as_str() {
            "field" => {
                if emitted.len() + stack.len() >= MAX_XFDF_FIELDS {
                    incomplete = true;
                    break 'scan;
                }
                seq += 1;
                let local = xml_attr(tag, "name")
                    .map(|raw| xml_unescape_capped(raw, MAX_XFDF_NAME_CHARS + 1));
                let full = match (stack.last().and_then(|f| f.name.clone()), local) {
                    (Some(parent), Some(local)) => Some(truncate_chars(
                        &format!("{parent}.{local}"),
                        MAX_XFDF_NAME_CHARS + 1,
                    )),
                    (None, local) => local,
                    (Some(_), None) => None,
                };
                if overflow_depth > 0 || stack.len() >= MAX_FIELD_DEPTH {
                    incomplete = true;
                    if !self_closing {
                        overflow_depth += 1;
                    }
                } else if self_closing {
                    match full {
                        Some(name) => emitted.push((seq, name, Vec::new())),
                        None => emitted.push((
                            seq,
                            "<xfdf field without name not imported>".to_string(),
                            Vec::new(),
                        )),
                    }
                } else {
                    stack.push(Frame {
                        seq,
                        name: full,
                        values: Vec::new(),
                    });
                }
                rest = &rest[tag_len..];
            }
            "value" if overflow_depth == 0 && !stack.is_empty() => {
                if self_closing {
                    let frame = stack.last_mut().expect("checked non-empty");
                    if frame.values.len() <= MAX_CHOICE_VALUES {
                        frame.values.push(String::new());
                    }
                    rest = &rest[tag_len..];
                    continue;
                }
                let inner_start = &rest[tag_len..];
                let Some((inner_len, total_len)) = xml_value_close(inner_start) else {
                    incomplete = true;
                    break 'scan;
                };
                let value = xml_value_text(&inner_start[..inner_len]);
                let frame = stack.last_mut().expect("checked non-empty");
                if frame.values.len() <= MAX_CHOICE_VALUES {
                    frame.values.push(value);
                }
                rest = &inner_start[total_len..];
            }
            _ => {
                rest = &rest[tag_len..];
            }
        }
    }
    if !stack.is_empty() || overflow_depth > 0 {
        incomplete = true;
    }
    emitted.sort_by_key(|(seq, _, _)| *seq);
    (
        emitted
            .into_iter()
            .map(|(_, name, values)| (name, values))
            .collect(),
        incomplete,
    )
}

fn pdf_string(s: &str) -> String {
    let mut out = String::from("(");
    for c in s.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\{:03o}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(')');
    out
}

// ------------------------------------------------------------- parsing

/// Value text after `/Key` in a dict (up to the next `/Key` at the
/// same nesting, or `>>`). Only a top-level key token counts:
/// a `/T` spelled inside an earlier literal string, comment,
/// hex string or nested dictionary is content, not the field
/// name (a planted `/TU (x /T (evil))` spoofed `/T`).
fn dict_value<'a>(dict: &'a str, key: &str) -> Option<&'a str> {
    let (_, start, end) = dict_entry_span(dict, key)?;
    // A duplicate top-level key is ambiguous (first-wins
    // here, last-wins in another reader): poison the value
    // instead of picking the planted first entry. The
    // remainder after the first value starts at the next
    // top-level key or the closing `>>`, so re-wrapping it
    // as a dict finds any second occurrence (escaped
    // spellings included) without counting nested-dict or
    // string mentions.
    let rest = format!("<<{}", &dict[end..]);
    if dict_entry_span(&rest, key).is_some() {
        return None;
    }
    Some(dict[start..end].trim())
}

/// Key present at top level, even when its value is
/// poisoned by a duplicate (see [`dict_value`]).
fn dict_has_key(dict: &str, key: &str) -> bool {
    dict_entry_span(dict, key).is_some()
}

/// One exact PDF name value (`/Tx`, `/Wid#67et`): a single
/// name token and nothing else. A bare `Tx`, `//Tx`, or
/// `/Tx junk` is not a name object other readers see.
fn parse_name_value(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix('/')?;
    // The name token ends at whitespace or a delimiter
    // (`/Off>>` is the name `Off`); anything after it
    // other than closing delimiters (`/Tx junk`,
    // `/Tx/Btn`) is a second token, not a name value.
    let end = rest
        .find(|c: char| {
            c.is_whitespace()
                || matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')' | '{' | '}' | '%')
        })
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if name.is_empty()
        || !tail
            .trim()
            .chars()
            .all(|c| matches!(c, '>' | ')' | ']' | '}'))
    {
        return None;
    }
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Some(crate::scan::unescape_name(name))
}

/// One exact PDF integer token, whole value: optional sign
/// and digits only, no trailing junk token.
fn parse_exact_i64(raw: &str) -> Option<i64> {
    let token = raw.trim();
    let digits = token.strip_prefix(['+', '-']).unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// (key start, value start, value end) for a top-level entry.
fn dict_entry_span(dict: &str, key: &str) -> Option<(usize, usize, usize)> {
    let bytes = dict.as_bytes();
    // Skip a literal string starting at `i` (the '('),
    // honouring escapes and balanced nested parens.
    let skip_literal = |mut i: usize| -> usize {
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 1,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        i
    };
    let skip_comment = |mut i: usize| -> usize {
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        i
    };
    // Find the top-level key: depth 1 is inside the outer
    // << >> and outside any array.
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut array_depth = 0i32;
    let mut key_at = 0usize;
    let value_start = loop {
        if i >= bytes.len() {
            return None;
        }
        match bytes[i] {
            b'(' => i = skip_literal(i),
            b'%' => i = skip_comment(i),
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth -= 1;
                i += 2;
            }
            b'<' => {
                // Hex string: skip to its closing '>'.
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'[' => {
                array_depth += 1;
                i += 1;
            }
            b']' => {
                array_depth = (array_depth - 1).max(0);
                i += 1;
            }
            b'/' if depth == 1 && array_depth == 0 => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(
                        bytes[end],
                        b'/' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'%'
                    )
                {
                    end += 1;
                }
                if crate::scan::unescape_name(&dict[start..end]) == key {
                    key_at = i;
                    break end;
                }
                i = end.max(i + 1);
            }
            _ => i += 1,
        }
    };
    // Cut the value at the next top-level key, the outer
    // dict's >>, or a stray closer, tracking nesting and
    // skipping strings/comments whole.
    let after = &dict[value_start..];
    let bytes = after.as_bytes();
    let skip_literal = |mut i: usize| -> usize {
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 1,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        i
    };
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => i = skip_literal(i),
            b'%' if depth == 0 => break,
            b'%' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                i += 2;
            }
            b'<' => {
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' | b'}' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                i += 1;
            }
            // A name token at top level after a non-empty
            // value starts the next key (PDF delimiters
            // need no whitespace: `/Tx/FT /Btn`).
            b'/' if depth == 0 && !after[..i].trim().is_empty() => break,
            _ => i += 1,
        }
    }
    Some((key_at, value_start, value_start + i))
}

/// Refs retained from one array value. Kids/Annots/Fields
/// arrays past this are a flood, not a form.
const MAX_REFS_PER_ARRAY: usize = 100_000;

fn parse_refs(value: &str) -> Vec<u32> {
    // Judged whole: an optional bracket pair around exact
    // `N G R` triples and nothing else. Junk tokens must
    // not slide a window into a reference (`[5 0 0 R]`,
    // `[junk 5 0 R]`), refs inside comments/strings are
    // not refs, object 0 is never a field, and duplicate
    // refs collapse so one widget is counted once.
    let mut rest = value.trim();
    if rest.starts_with('[') {
        let Some(inner) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
            return Vec::new();
        };
        rest = inner;
    }
    let bytes = rest.as_bytes();
    let mut tokens: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b if b.is_ascii_whitespace() => i += 1,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' => {
                return Vec::new();
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(
                        bytes[i],
                        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                    )
                {
                    i += 1;
                }
                tokens.push(&rest[start..i]);
                if tokens.len() > MAX_REFS_PER_ARRAY * 3 {
                    break;
                }
            }
        }
    }
    if tokens.len() % 3 != 0 {
        return Vec::new();
    }
    let mut out: Vec<u32> = Vec::new();
    for triple in tokens.chunks_exact(3) {
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if triple[2] != "R" || !digits(triple[0]) || !digits(triple[1]) {
            return Vec::new();
        }
        let Ok(num) = triple[0].parse::<u32>() else {
            return Vec::new();
        };
        if num == 0 || triple[1].parse::<u32>().is_err() {
            return Vec::new();
        }
        if !out.contains(&num) {
            out.push(num);
            if out.len() >= MAX_REFS_PER_ARRAY {
                break;
            }
        }
    }
    out
}

fn parse_pdf_string(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('(') {
        // Find the matching close paren honouring escapes/nesting.
        let bytes = rest.as_bytes();
        let mut depth = 1i32;
        let mut i = 0;
        let mut out: Vec<u8> = Vec::new();
        // Stored bytes are capped (callers truncate to at
        // most MAX_FIELD_VALUE_CHARS, UTF-16BE is 2 bytes
        // per char); scanning continues past the cap so the
        // matching close paren is still honoured.
        let store_cap = 2 * (MAX_FIELD_VALUE_CHARS + 1);
        let push = |out: &mut Vec<u8>, b: u8| {
            if out.len() < store_cap {
                out.push(b);
            }
        };
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => {
                    let next = bytes[i + 1];
                    match next {
                        b'n' => push(&mut out, b'\n'),
                        b'r' => push(&mut out, b'\r'),
                        b't' => push(&mut out, b'\t'),
                        b'(' | b')' | b'\\' => push(&mut out, next),
                        b'0'..=b'7' => {
                            let mut val = (next - b'0') as u32;
                            let mut used = 1;
                            while used < 3
                                && bytes
                                    .get(i + 1 + used)
                                    .is_some_and(|b| (b'0'..=b'7').contains(b))
                            {
                                val = val * 8 + (bytes[i + 1 + used] - b'0') as u32;
                                used += 1;
                            }
                            push(&mut out, val as u8);
                            i += used;
                        }
                        _ => push(&mut out, next),
                    }
                    i += 2;
                }
                b'(' => {
                    depth += 1;
                    push(&mut out, b'(');
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(decode_pdf_string(&out));
                    }
                    push(&mut out, b')');
                    i += 1;
                }
                b => {
                    push(&mut out, b);
                    i += 1;
                }
            }
        }
        None
    } else if raw.starts_with('<') && !raw.starts_with("<<") {
        let end = raw.find('>')?;
        let mut bytes = Vec::new();
        let mut nibble: Option<u8> = None;
        for c in raw[1..end].chars().filter(|c| c.is_ascii_hexdigit()) {
            let v = c.to_digit(16)? as u8;
            match nibble {
                None => nibble = Some(v),
                Some(hi) => {
                    if bytes.len() < 2 * (MAX_FIELD_VALUE_CHARS + 1) {
                        bytes.push((hi << 4) | v);
                    }
                    nibble = None;
                }
            }
        }
        Some(decode_pdf_string(&bytes))
    } else {
        None
    }
}

/// Strings retained from one `/Opt` or choice `/V` array:
/// materialising every string of a hostile array before
/// the caller's cap is the alloc escape. Pair nesting is
/// two levels in real files; deeper is refused, not
/// recursed into.
fn parse_string_array(raw: &str, max: usize) -> Vec<String> {
    parse_string_array_depth(raw, max, 0)
}

fn parse_string_array_depth(raw: &str, max: usize, depth: usize) -> Vec<String> {
    // [(a) (b)] or [[(export) (display)] ...]: display wins.
    let mut out = Vec::new();
    if depth > 4 {
        return out;
    }
    let mut rest = raw.trim();
    if let Some(inner) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        rest = inner.trim();
    }
    while !rest.is_empty() && out.len() < max {
        if rest.starts_with('[') {
            // Pair: take the last string in the pair.
            let Some(end) = rest.find(']') else { break };
            let pair = &rest[1..end];
            let strings = parse_string_array_depth(pair, 2, depth + 1);
            if let Some(last) = strings.last() {
                out.push(last.clone());
            }
            rest = rest[end + 1..].trim_start();
        } else if rest.starts_with('(') || rest.starts_with('<') {
            // Consume one string token.
            let mut depth = 0i32;
            let mut end = 0;
            for (i, c) in rest.char_indices() {
                match c {
                    '(' | '<' => depth += 1,
                    ')' | '>' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i + c.len_utf8();
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if end == 0 {
                break;
            }
            if let Some(s) = parse_pdf_string(&rest[..end]) {
                out.push(s);
            }
            rest = rest[end..].trim_start();
        } else {
            // Skip unknown token.
            let skip = rest.find(char::is_whitespace).unwrap_or(rest.len());
            rest = rest[skip..].trim_start();
        }
    }
    out
}

fn signature_dict_looks_signed(raw: &str) -> bool {
    let Some(range) = crate::scan::key_value_rest(raw, "ByteRange") else {
        return false;
    };
    let range = range.trim_start();
    let Some(array) = range.strip_prefix('[') else {
        return false;
    };
    let Some(close) = array.find(']') else {
        return false;
    };
    let numbers: Vec<&str> = array[..close].split_whitespace().collect();
    if numbers.len() != 4
        || !numbers
            .iter()
            .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some(contents) = crate::scan::key_value_rest(raw, "Contents") else {
        return false;
    };
    let contents = contents.trim_start();
    if contents.starts_with("<<") {
        return false;
    }
    let Some(hex) = contents.strip_prefix('<') else {
        return false;
    };
    let Some(close) = hex.find('>') else {
        return false;
    };
    hex[..close].bytes().any(|b| b.is_ascii_hexdigit())
        && hex[..close]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
}

fn parse_value(raw: &str, kind: FieldKind) -> FieldValue {
    let raw = raw.trim();
    match kind {
        FieldKind::Button | FieldKind::PushButton => {
            if let Some(name) = parse_name_value(raw) {
                // `#XX` escapes decode back to the real state
                // (the mirror of `pdf_name` on export); a
                // name with trailing junk is not a state.
                if name.eq_ignore_ascii_case("off") || name.is_empty() {
                    FieldValue::Button(None)
                } else {
                    FieldValue::Button(Some(name))
                }
            } else {
                FieldValue::Empty
            }
        }
        FieldKind::Choice => {
            if raw.starts_with('[') {
                FieldValue::Choice(parse_string_array(raw, MAX_CHOICE_VALUES))
            } else if let Some(s) = parse_pdf_string(raw) {
                FieldValue::Choice(vec![s])
            } else {
                FieldValue::Empty
            }
        }
        // Presence of a dict/ref alone is not a signature: an
        // empty `<<>>` or a dangling reference must not read
        // as "(signed)". The caller resolves references and
        // passes the signature dictionary text; signed means
        // it carries a /ByteRange array of four non-negative
        // integers and a non-empty /Contents hex string, as
        // actual name tokens (any `#xx` spelling) -- mentions
        // inside a string, an empty `<>`, or a non-array range
        // are not a signature. Validity itself is
        // crate::sign's verdict, not this flag's.
        FieldKind::Signature => FieldValue::Signed(signature_dict_looks_signed(raw)),
        _ => match parse_pdf_string(raw) {
            Some(s) => FieldValue::Text(s),
            None => FieldValue::Empty,
        },
    }
}

/// Parse the AcroForm of a PDF. `Ok` with zero fields means the
/// document genuinely has no form. An encrypted/corrupt file,
/// or an `/AcroForm` whose field objects cannot be resolved,
/// is an error — never a fake empty form.
pub fn parse_form(data: &[u8]) -> Result<Form> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    let set = object_set(data);
    let objects = &set.dicts;
    let scanned = scan(data);
    // Widget ref -> page index, via each page's /Annots.
    let mut widget_page: BTreeMap<u32, usize> = BTreeMap::new();
    for (page_idx, page_obj) in scanned.page_objects.iter().enumerate() {
        if let Some(dict) = objects.get(page_obj) {
            if let Some(annots) = dict_value(dict, "Annots") {
                for r in parse_refs(annots) {
                    widget_page.insert(r, page_idx);
                }
            }
        }
    }
    // Find the catalog's /AcroForm (inline dict or ref). The
    // trailer /Root catalog wins; a /Type /Catalog scan is the
    // fallback for broken trailers.
    let catalog = set.root.and_then(|r| objects.get(&r)).or_else(|| {
        objects
            .values()
            .find(|dict| crate::scan::has_type(dict, "Catalog"))
    });
    let mut acro: Option<String> = None;
    if let Some(dict) = catalog {
        if dict_has_key(dict, "AcroForm") && dict_value(dict, "AcroForm").is_none() {
            return err("duplicate /AcroForm entry in catalog");
        }
        if let Some(value) = dict_value(dict, "AcroForm") {
            // Inline dict first: its /Fields refs are not a
            // reference to the AcroForm object itself.
            if value.trim_start().starts_with("<<") {
                acro = Some(value.to_string());
            } else if let Some(r) = parse_refs(value).first() {
                acro = objects.get(r).cloned();
            }
        }
    }
    let Some(acro) = acro else {
        if let Some(error) = &set.error {
            return err(error.clone());
        }
        return Ok(Form::default());
    };
    let mut form = Form {
        fields: Vec::new(),
        has_xfa: dict_has_key(&acro, "XFA"),
        need_appearances: dict_value(&acro, "NeedAppearances").is_some_and(|v| v == "true"),
    };
    let roots = dict_value(&acro, "Fields")
        .map(parse_refs)
        .unwrap_or_default();
    if roots.is_empty() && !form.has_xfa {
        return err(match &set.error {
            Some(error) => format!("AcroForm present but its fields are unreadable: {error}"),
            None => "AcroForm present but no field objects".to_string(),
        });
    }
    let mut visited = HashSet::new();
    for root in roots {
        collect_field(
            root,
            "",
            None,
            0,
            dict_value(&acro, "DA")
                .and_then(parse_pdf_string)
                .as_deref(),
            dict_value(&acro, "Q").and_then(parse_exact_i64),
            0,
            &mut visited,
            objects,
            &widget_page,
            &mut form.fields,
        );
    }
    if form.fields.is_empty() && !form.has_xfa {
        return err(match &set.error {
            Some(error) => format!("AcroForm fields are unreadable: {error}"),
            None => "AcroForm field objects could not be resolved".to_string(),
        });
    }
    Ok(form)
}

/// One strict PDF number token (ISO 32000 §7.3.3: optional
/// sign, digits, optional fraction — no exponent). Rust's
/// float parser also accepts `NaN`/`inf`/`1e2`, which are
/// not PDF numbers and must not become geometry. Finite,
/// page-space-bounded magnitudes only.
fn parse_pdf_number(token: &str) -> Option<f32> {
    let digits = token.strip_prefix(['+', '-']).unwrap_or(token);
    let (int, frac) = match digits.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (digits, None),
    };
    if int.is_empty() && frac.is_none_or(|f| f.is_empty()) {
        return None;
    }
    if !int.bytes().all(|b| b.is_ascii_digit())
        || frac.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let value: f32 = token.parse().ok()?;
    (value.is_finite() && value.abs() <= 100_000.0).then_some(value)
}

/// A widget `/Rect` value: exactly four PDF numbers in an
/// array, or an indirect reference to such an array;
/// individual elements may be indirect number objects.
/// Anything else — a non-numeric token, a missing/extra
/// element, a name/string element, an unterminated array —
/// is `None`, never a rectangle assembled from whichever
/// tokens happened to parse.
fn parse_rect_value(raw: &str, objects: &BTreeMap<u32, String>, depth: usize) -> Option<PageRect> {
    if depth > 4 {
        return None;
    }
    let raw = raw.trim();
    // Indirect array object: `7 0 R` -> `[72 700 300 722]`.
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.len() == 3 && tokens[2] == "R" {
        let num: u32 = tokens[0].parse().ok()?;
        let _: u32 = tokens[1].parse().ok()?;
        return parse_rect_value(objects.get(&num)?, objects, depth + 1);
    }
    let inner = raw.strip_prefix('[')?.strip_suffix(']')?;
    if inner.contains(['[', ']']) {
        return None;
    }
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    let mut nums: Vec<f32> = Vec::with_capacity(4);
    let mut i = 0;
    while i < tokens.len() {
        // Indirect element: `10 0 R` -> number object body.
        if i + 2 < tokens.len()
            && tokens[i + 2] == "R"
            && tokens[i].bytes().all(|b| b.is_ascii_digit())
            && tokens[i + 1].bytes().all(|b| b.is_ascii_digit())
        {
            let num: u32 = tokens[i].parse().ok()?;
            let body = objects.get(&num)?;
            nums.push(parse_pdf_number(body.trim())?);
            i += 3;
        } else {
            nums.push(parse_pdf_number(tokens[i])?);
            i += 1;
        }
        if nums.len() > 4 {
            return None;
        }
    }
    if nums.len() != 4 {
        return None;
    }
    Some(PageRect::new(
        nums[0].min(nums[2]),
        nums[1].min(nums[3]),
        (nums[2] - nums[0]).abs(),
        (nums[3] - nums[1]).abs(),
    ))
}

/// The honest widget rectangle of a widget/field dict, if
/// its `/Rect` is present and strictly numeric.
fn widget_rect(dict: &str, objects: &BTreeMap<u32, String>) -> Option<PageRect> {
    parse_rect_value(dict_value(dict, "Rect")?, objects, 0)
}

#[allow(clippy::too_many_arguments)]
fn collect_field(
    obj: u32,
    parent_name: &str,
    inherited_kind: Option<FieldKind>,
    inherited_flags: i64,
    inherited_da: Option<&str>,
    inherited_q: Option<i64>,
    depth: usize,
    visited: &mut HashSet<u32>,
    objects: &BTreeMap<u32, String>,
    widget_page: &BTreeMap<u32, usize>,
    out: &mut Vec<FormField>,
) {
    // Cycle/depth/count guards: a `/Kids` graph that points
    // back at an ancestor (or itself) must terminate, and a
    // hostile tree must not materialise unbounded fields.
    if depth > MAX_FIELD_DEPTH || out.len() >= MAX_FORM_FIELDS || !visited.insert(obj) {
        return;
    }
    let Some(dict) = objects.get(&obj) else {
        return;
    };
    let local_name = dict_value(dict, "T")
        .and_then(parse_pdf_string)
        .map(|n| truncate_chars(&n, 512));
    let name = match (&local_name, parent_name.is_empty()) {
        (Some(local), true) => local.clone(),
        (Some(local), false) => format!("{parent_name}.{local}"),
        (None, _) => parent_name.to_string(),
    };
    let kind = dict_value(dict, "FT")
        .map(|v| match parse_name_value(v).as_deref() {
            Some("Tx") => FieldKind::Text,
            Some("Btn") => FieldKind::Button,
            Some("Ch") => FieldKind::Choice,
            Some("Sig") => FieldKind::Signature,
            _ => FieldKind::Unknown,
        })
        .or(inherited_kind);
    // Present-but-malformed /Ff (negative, trailing junk)
    // mints no required/multiline/pushbutton bits; the
    // field is read-only until a reader can agree on it.
    let flags: i64 = match dict_value(dict, "Ff") {
        Some(v) => parse_exact_i64(v)
            .filter(|f| *f >= 0)
            .unwrap_or(inherited_flags | 1),
        None if dict_has_key(dict, "Ff") => inherited_flags | 1,
        None => inherited_flags,
    };
    // /DA and /Q are inheritable field attributes
    // (ISO 32000 Table 220): the field's own value wins,
    // then ancestors', then the AcroForm default.
    let own_da = dict_value(dict, "DA").and_then(parse_pdf_string);
    let da: Option<&str> = own_da.as_deref().or(inherited_da);
    let q: Option<i64> = match dict_value(dict, "Q") {
        Some(v) => parse_exact_i64(v),
        None if dict_has_key(dict, "Q") => None,
        None => inherited_q,
    };
    let kids = dict_value(dict, "Kids").map(parse_refs).unwrap_or_default();
    // Kids with their own /T are sub-fields; kids without are
    // widget annotations of this field.
    let mut widgets: Vec<(usize, PageRect)> = Vec::new();
    let mut unresolved_widgets = 0usize;
    let mut widget_kids = 0usize;
    let mut subfields: Vec<u32> = Vec::new();
    for kid in &kids {
        match objects.get(kid) {
            Some(kdict) if dict_value(kdict, "T").is_some() => {
                if subfields.len() < MAX_FORM_FIELDS {
                    subfields.push(*kid);
                }
            }
            Some(kdict) => {
                widget_kids += 1;
                match (widget_page.get(kid), widget_rect(kdict, objects)) {
                    (Some(page), Some(rect)) if widgets.len() < MAX_WIDGETS_PER_FIELD => {
                        widgets.push((*page, rect));
                    }
                    // Missing/non-numeric /Rect, no page, or
                    // past the cap: counted, never fabricated.
                    _ => unresolved_widgets += 1,
                }
            }
            None => {
                widget_kids += 1;
                unresolved_widgets += 1;
            }
        }
    }
    // This field itself may be its own widget (merged dict).
    // Only when it has no widget kids: a field whose kids
    // all failed to resolve must not fall through to its
    // own (absent) /Rect and double-count.
    if widget_kids == 0 {
        let is_widget = dict_value(dict, "Subtype")
            .and_then(parse_name_value)
            .is_some_and(|v| v == "Widget")
            || dict_value(dict, "Rect").is_some()
            || widget_page.contains_key(&obj);
        if is_widget {
            match (widget_page.get(&obj), widget_rect(dict, objects)) {
                (Some(page), Some(rect)) => widgets.push((*page, rect)),
                _ => unresolved_widgets += 1,
            }
        }
    }
    let is_terminal = subfields.is_empty();
    if is_terminal {
        if let Some(mut kind) = kind {
            if kind == FieldKind::Button && flags & 65_536 != 0 {
                kind = FieldKind::PushButton;
            }
            let value = cap_field_value(match dict_value(dict, "V") {
                Some(v) if kind == FieldKind::Signature => {
                    // /V is normally a reference to the signature
                    // dictionary; resolve it so parse_value sees
                    // /ByteRange + /Contents, not just "N 0 R".
                    match parse_refs(v).first().and_then(|r| objects.get(r)) {
                        Some(sig_dict) => parse_value(sig_dict, kind),
                        None => parse_value(v, kind),
                    }
                }
                Some(v) => parse_value(v, kind),
                None => FieldValue::Empty,
            });
            let default_value =
                dict_value(dict, "DV").map(|v| cap_field_value(parse_value(v, kind)));
            widgets.truncate(MAX_WIDGETS_PER_FIELD);
            out.push(FormField {
                name: name.clone(),
                kind,
                value,
                default_value,
                tooltip: dict_value(dict, "TU")
                    .and_then(parse_pdf_string)
                    .map(|t| truncate_chars(&t, 4096)),
                read_only: flags & 1 != 0,
                required: flags & 2 != 0,
                multiline: flags & 4_096 != 0,
                password: flags & 8_192 != 0,
                comb: flags & 16_777_216 != 0,
                // Present-but-malformed /MaxLen caps at 0
                // rather than repairing into a usable cap
                // or silently dropping the limit.
                max_len: match dict_value(dict, "MaxLen") {
                    Some(v) => Some(
                        parse_exact_i64(v)
                            .filter(|n| *n > 0)
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(0),
                    ),
                    None if dict_has_key(dict, "MaxLen") => Some(0),
                    None => None,
                },
                options: dict_value(dict, "Opt")
                    .map(|v| {
                        parse_string_array(v, MAX_FIELD_OPTIONS)
                            .into_iter()
                            .map(|o| truncate_chars(&o, 4096))
                            .collect()
                    })
                    .unwrap_or_default(),
                editable_choice: flags & 262_144 != 0,
                radio: flags & 32_768 != 0,
                font_size: da.and_then(|d| parse_da(d).0),
                text_color: da.and_then(|d| parse_da(d).1),
                alignment: match q {
                    Some(1) => 1,
                    Some(2) => 2,
                    _ => 0,
                },
                widgets,
                unresolved_widgets,
            });
        }
    }
    for kid in subfields {
        collect_field(
            kid,
            &name,
            kind,
            flags,
            da,
            q,
            depth + 1,
            visited,
            objects,
            widget_page,
            out,
        );
    }
}

// ------------------------------------------------------------- write-back

/// One terminal field located in the object map for write-back:
/// its own object, its widget kid objects (empty when the field
/// dict is itself the widget), and the widget rectangle size.
struct LocatedField {
    name: String,
    obj: u32,
    /// (widget object, honest /Rect size, widget /DA
    /// override). A `None` size is a widget whose /Rect is
    /// missing or non-numeric: write-back refuses it rather
    /// than regenerating an appearance at a fabricated size.
    widgets: Vec<(u32, Option<(f32, f32)>, Option<String>)>,
    self_rect: Option<(f32, f32)>,
    /// The field dict is itself a widget (or carries a
    /// /Rect) but its /Rect did not resolve honestly.
    self_rect_invalid: bool,
}

fn rect_size(dict: &str, objects: &BTreeMap<u32, String>) -> Option<(f32, f32)> {
    widget_rect(dict, objects).map(|r| (r.w, r.h))
}

fn locate_fields(
    obj: u32,
    parent_name: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
    objects: &BTreeMap<u32, String>,
    out: &mut Vec<LocatedField>,
) {
    if depth > MAX_FIELD_DEPTH || out.len() >= MAX_FORM_FIELDS || !visited.insert(obj) {
        return;
    }
    let Some(dict) = objects.get(&obj) else {
        return;
    };
    let local_name = dict_value(dict, "T").and_then(parse_pdf_string);
    let name = match (&local_name, parent_name.is_empty()) {
        (Some(local), true) => local.clone(),
        (Some(local), false) => format!("{parent_name}.{local}"),
        (None, _) => parent_name.to_string(),
    };
    let kids = dict_value(dict, "Kids").map(parse_refs).unwrap_or_default();
    let mut widgets = Vec::new();
    let mut subfields = Vec::new();
    for kid in &kids {
        match objects.get(kid) {
            Some(kdict) if dict_value(kdict, "T").is_some() => {
                if subfields.len() < MAX_FORM_FIELDS {
                    subfields.push(*kid);
                }
            }
            Some(kdict) => {
                if widgets.len() < MAX_WIDGETS_PER_FIELD {
                    let da = dict_value(kdict, "DA").and_then(parse_pdf_string);
                    widgets.push((*kid, rect_size(kdict, objects), da));
                }
            }
            // A widget kid that cannot be read at all is a
            // widget with no honest geometry, not a field
            // with no widget.
            None => {
                if widgets.len() < MAX_WIDGETS_PER_FIELD {
                    widgets.push((*kid, None, None));
                }
            }
        }
    }
    if subfields.is_empty() && dict_value(dict, "FT").is_some() {
        let self_rect = rect_size(dict, objects);
        let self_is_widget = dict_value(dict, "Subtype")
            .and_then(parse_name_value)
            .is_some_and(|v| v == "Widget")
            || dict_value(dict, "Rect").is_some();
        out.push(LocatedField {
            name: name.clone(),
            obj,
            self_rect_invalid: widgets.is_empty() && self_is_widget && self_rect.is_none(),
            self_rect,
            widgets,
        });
    }
    for kid in subfields {
        locate_fields(kid, &name, depth + 1, visited, objects, out);
    }
}

/// Remove every `/Key value` from a dict string. The value
/// span is found with the same nesting-aware scan
/// [`dict_value`] uses, so strings/arrays/nested dicts are
/// removed whole. Every occurrence goes: a planted second
/// `/V` left behind would outlive the written value in
/// last-wins readers.
fn strip_dict_key(dict: &str, key: &str) -> String {
    let mut out = dict.to_string();
    while let Some((at, _, value_end)) = dict_entry_span(&out, key) {
        out = format!("{}{}", &out[..at], &out[value_end..]);
    }
    out
}

/// Insert entries before the dict's closing `>>`.
fn dict_with(dict: &str, entries: &str) -> Option<String> {
    let at = dict.rfind(">>")?;
    Some(format!(
        "{} {} {}",
        dict[..at].trim_end(),
        entries,
        &dict[at..]
    ))
}

/// Escape a name for use as a PDF name object (`/Yes`).
fn pdf_name(name: &str) -> String {
    let mut out = String::from("/");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"_-+.".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("#{b:02X}"));
        }
    }
    out
}

/// Parse a `/DA` default-appearance string (ISO 32000
/// §12.7.4.3): the `Tf` font size (0 = auto, reported as
/// `None`) and the non-stroking colour (`rg` RGB, `g` gray,
/// `k` CMYK converted to RGB). The font *name* is not
/// reproduced — appearances draw in Helvetica, stated in
/// [`write_form_values`] — but size and colour are the
/// document's own. Hostile numbers (NaN/inf/huge) are
/// dropped or clamped, never emitted into a content stream.
fn parse_da(da: &str) -> (Option<f32>, Option<[f32; 3]>) {
    let tokens: Vec<&str> = da.split_whitespace().collect();
    let num = |t: Option<&&str>| -> Option<f32> {
        t.and_then(|t| t.parse::<f32>().ok())
            .filter(|v| v.is_finite())
    };
    let mut size = None;
    let mut color = None;
    for (i, tok) in tokens.iter().enumerate() {
        match *tok {
            "Tf" => {
                if let Some(v) = num(tokens.get(i.wrapping_sub(1))) {
                    // Last Tf wins, including a later 0
                    // (auto size) resetting an earlier size.
                    size = (v > 0.0).then(|| v.clamp(1.0, 200.0));
                    if v <= 0.0 {
                        size = None;
                    }
                }
            }
            "rg" if i >= 3 => {
                if let (Some(r), Some(g), Some(b)) = (
                    num(tokens.get(i - 3)),
                    num(tokens.get(i - 2)),
                    num(tokens.get(i - 1)),
                ) {
                    color = Some([r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0)]);
                }
            }
            "g" if i >= 1 => {
                if let Some(v) = num(tokens.get(i - 1)) {
                    let v = v.clamp(0.0, 1.0);
                    color = Some([v, v, v]);
                }
            }
            "k" if i >= 4 => {
                if let (Some(c), Some(m), Some(y), Some(k)) = (
                    num(tokens.get(i - 4)),
                    num(tokens.get(i - 3)),
                    num(tokens.get(i - 2)),
                    num(tokens.get(i - 1)),
                ) {
                    let (c, m, y, k) = (
                        c.clamp(0.0, 1.0),
                        m.clamp(0.0, 1.0),
                        y.clamp(0.0, 1.0),
                        k.clamp(0.0, 1.0),
                    );
                    color = Some([
                        (1.0 - c) * (1.0 - k),
                        (1.0 - m) * (1.0 - k),
                        (1.0 - y) * (1.0 - k),
                    ]);
                }
            }
            _ => {}
        }
    }
    (size, color)
}

/// Appearance stream body for one widget of `field`, drawn in
/// widget-local coordinates (`/BBox [0 0 w h]`): white ground,
/// thin border, Helvetica text (masked for password fields,
/// wrapped for multiline, one character per cell for comb
/// fields), or a check mark / radio dot for an on button.
/// Font size and colour come from the document's `/DA`
/// (widget `/DA` wins over the field's, via `da_override`),
/// alignment from `/Q`; absent/auto size fits the widget
/// height, capped at 12pt. The `/DA` font name itself is not
/// reproduced (Helvetica stands in).
fn widget_appearance(
    field: &FormField,
    w: f32,
    h: f32,
    on: bool,
    da_override: Option<&str>,
) -> String {
    // Rect coordinates are producer floats: NaN/inf/huge values
    // must not reach the appearance stream as invalid numbers
    // or drive unbounded line generation.
    let w = if w.is_finite() {
        w.clamp(1.0, 10_000.0)
    } else {
        1.0
    };
    let h = if h.is_finite() {
        h.clamp(1.0, 10_000.0)
    } else {
        1.0
    };
    let (da_size, da_color) = match da_override {
        Some(da) => parse_da(da),
        None => (field.font_size, field.text_color),
    };
    let [cr, cg, cb] = da_color.unwrap_or([0.0, 0.0, 0.0]);
    let color_rg = format!(
        "{} {} {} rg",
        crate::bake::fmt_num(cr),
        crate::bake::fmt_num(cg),
        crate::bake::fmt_num(cb)
    );
    let color_rg_stroke = format!(
        "{} {} {} RG",
        crate::bake::fmt_num(cr),
        crate::bake::fmt_num(cg),
        crate::bake::fmt_num(cb)
    );
    let mut content = format!(
        "q 1 1 1 rg 0 0 {} {} re f 0.45 0.45 0.45 RG 0.75 w 0.5 0.5 {} {} re S\n",
        crate::bake::fmt_num(w),
        crate::bake::fmt_num(h),
        crate::bake::fmt_num((w - 1.0).max(0.0)),
        crate::bake::fmt_num((h - 1.0).max(0.0))
    );
    match field.kind {
        FieldKind::Button => {
            if on {
                if field.radio {
                    let r = (w.min(h) / 2.0 - 3.0).max(1.0);
                    content.push_str(&format!(
                        "{color_rg} {} {} {} {} re f\n",
                        crate::bake::fmt_num(w / 2.0 - r * 0.7),
                        crate::bake::fmt_num(h / 2.0 - r * 0.7),
                        crate::bake::fmt_num(r * 1.4),
                        crate::bake::fmt_num(r * 1.4)
                    ));
                } else {
                    content.push_str(&format!(
                        "{color_rg_stroke} 1.8 w {} {} m {} {} l {} {} l S\n",
                        crate::bake::fmt_num(w * 0.22),
                        crate::bake::fmt_num(h * 0.5),
                        crate::bake::fmt_num(w * 0.42),
                        crate::bake::fmt_num(h * 0.24),
                        crate::bake::fmt_num(w * 0.8),
                        crate::bake::fmt_num(h * 0.78)
                    ));
                }
            }
        }
        _ => {
            let raw = truncate_chars(&field.value.as_text(), MAX_FIELD_VALUE_CHARS);
            let shown = if field.password && !raw.is_empty() {
                // Masked appearance needs only enough stars to
                // fill the widget, not one per password char.
                "*".repeat(raw.chars().count().min(1024))
            } else {
                raw
            };
            if !shown.is_empty() {
                let size = da_size
                    .map(|s| s.clamp(1.0, 200.0))
                    .unwrap_or_else(|| (h * 0.62).clamp(6.0, 12.0));
                // Comb fields (ISO 32000 §12.7.4.3): the value
                // is laid out one character per cell across
                // /MaxLen equal cells, with cell dividers.
                // Only meaningful single-line with a MaxLen.
                if field.comb && !field.multiline {
                    // Past the cell cap, plain layout below
                    // shows more of the value than a comb
                    // truncated to the cap would.
                    if let Some(cells) = field.max_len.filter(|&n| n > 0 && n <= 1024) {
                        let cell_w = w / cells as f32;
                        content.push_str("0.45 0.45 0.45 RG 0.5 w\n");
                        for i in 1..cells {
                            let x = cell_w * i as f32;
                            content.push_str(&format!(
                                "{} 0 m {} {} l S\n",
                                crate::bake::fmt_num(x),
                                crate::bake::fmt_num(x),
                                crate::bake::fmt_num(h)
                            ));
                        }
                        let baseline = (h - size) / 2.0 + size * 0.22;
                        content.push_str(&format!(
                            "BT /Helv {} Tf {color_rg}\n",
                            crate::bake::fmt_num(size)
                        ));
                        for (i, ch) in shown.chars().take(cells).enumerate() {
                            // Centre the glyph in its cell
                            // (Helvetica average advance ~0.5em,
                            // the same approximation wrapping
                            // uses).
                            let x = cell_w * i as f32 + (cell_w - size * 0.5).max(0.0) / 2.0;
                            content.push_str(&format!(
                                "1 0 0 1 {} {} Tm {} Tj\n",
                                crate::bake::fmt_num(x),
                                crate::bake::fmt_num(baseline),
                                crate::bake::pdf_string(&ch.to_string())
                            ));
                        }
                        content.push_str("ET\nQ\n");
                        return content;
                    }
                }
                let max_chars = (((w - 6.0) / (size * 0.5)) as usize).max(1);
                // Line count is capped during generation and
                // the running line length is tracked, not
                // recounted per word: recounting made wrapping
                // quadratic in the (capped but large) value.
                const MAX_APPEARANCE_LINES: usize = 1000;
                let mut lines: Vec<String> = Vec::new();
                if field.multiline {
                    'paras: for para in shown.lines() {
                        let mut line = String::new();
                        let mut line_chars = 0usize;
                        for word in para.split_whitespace() {
                            let word_chars = word.chars().count();
                            if line_chars > 0 && line_chars + 1 + word_chars > max_chars {
                                lines.push(std::mem::take(&mut line));
                                line_chars = 0;
                                if lines.len() >= MAX_APPEARANCE_LINES {
                                    break 'paras;
                                }
                            }
                            if line_chars > 0 {
                                line.push(' ');
                                line_chars += 1;
                            }
                            line.push_str(word);
                            line_chars += word_chars;
                        }
                        if lines.len() < MAX_APPEARANCE_LINES {
                            lines.push(line);
                        }
                    }
                } else {
                    lines.push(shown.chars().take(max_chars).collect());
                }
                let leading = size * 1.25;
                let first_baseline = if field.multiline {
                    h - size - 3.0
                } else {
                    (h - size) / 2.0 + size * 0.22
                };
                content.push_str(&format!(
                    "BT /Helv {} Tf {color_rg} {} TL\n",
                    crate::bake::fmt_num(size),
                    crate::bake::fmt_num(leading)
                ));
                for (i, line) in lines.iter().enumerate() {
                    // /Q quadding: left margin, centred, or
                    // right margin, using the same 0.5em
                    // average-advance approximation as wrapping.
                    let text_w = line.chars().count() as f32 * size * 0.5;
                    let x = match field.alignment {
                        1 => ((w - text_w) / 2.0).max(3.0),
                        2 => (w - 3.0 - text_w).max(3.0),
                        _ => 3.0,
                    };
                    let y = first_baseline - leading * i as f32;
                    content.push_str(&format!(
                        "1 0 0 1 {} {} Tm {} Tj\n",
                        crate::bake::fmt_num(x),
                        crate::bake::fmt_num(y),
                        crate::bake::pdf_string(line)
                    ));
                }
                content.push_str("ET\n");
            }
        }
    }
    content.push_str("Q\n");
    content
}

fn appearance_object(
    field: &FormField,
    w: f32,
    h: f32,
    on: bool,
    da_override: Option<&str>,
) -> String {
    let content = widget_appearance(field, w, h, on, da_override);
    // BBox geometry matches the clamped content geometry:
    // producer rects can be inf/huge, and fmt_num alone
    // would emit a box far larger than the drawing.
    let clamp_dim = |v: f32| {
        if v.is_finite() {
            v.clamp(1.0, 10_000.0)
        } else {
            1.0
        }
    };
    let (w, h) = (clamp_dim(w), clamp_dim(h));
    format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 {} {}] \
         /Resources << /Font << /Helv << /Type /Font /Subtype /Type1 \
         /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> >> >> \
         /Length {} >>\nstream\n{}\nendstream",
        crate::bake::fmt_num(w),
        crate::bake::fmt_num(h),
        content.len(),
        content.trim_end()
    )
}

/// Write the filled `form` values back into the PDF bytes as an
/// incremental update (ISO 32000 §7.5.6, same machinery as
/// annotation bake): the original bytes are a strict prefix,
/// field dictionaries are rewritten with the new `/V` (choice
/// `/I` indices updated too), every widget gets a regenerated
/// `/AP` normal appearance (buttons get on/off appearance
/// states plus `/AS`), and a referenced AcroForm dict is
/// rewritten with `/NeedAppearances false` since appearances
/// are now present. Signature and push-button fields are left
/// untouched. The returned bytes are a new document; the
/// caller decides where they go (the GUI writes
/// `<name>.filled.pdf`, original untouched).
///
/// Refused loudly rather than guessed: encrypted PDFs, XFA
/// forms, a form field that cannot be located in the document,
/// and documents without a recoverable trailer. Honest scope:
/// appearance text is Helvetica sized to the widget (the
/// document's `/DA` font/colour and `/Q` alignment are not
/// reproduced), comb fields render as plain text, and an
/// inline (non-referenced) AcroForm dict keeps its
/// `/NeedAppearances` value.
pub fn write_form_values(data: &[u8], form: &Form) -> Result<Vec<u8>> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    if form.has_xfa {
        return err("XFA form: detected, not filled or written");
    }
    if crate::bake::trailer_value(data, "Encrypt").is_some() {
        return err("encrypted PDF: refusing to write form values");
    }
    let prev_xref: u64 = crate::bake::prev_xref(data)
        .ok_or_else(|| FormError("no usable startxref found".into()))?;
    let root = crate::bake::trailer_value(data, "Root")
        .and_then(|v| crate::bake::parse_ref(&v))
        .ok_or_else(|| FormError("no /Root in trailer".into()))?;
    let set = object_set(data);
    let objects = &set.dicts;
    let catalog = set
        .root
        .and_then(|r| objects.get(&r))
        .ok_or_else(|| FormError("catalog not readable".into()))?;
    let acro_value = dict_value(catalog, "AcroForm")
        .ok_or_else(|| FormError("document has no AcroForm".into()))?;
    // Inline dict first: its /Fields refs are not a reference
    // to the AcroForm object itself (same rule as parse_form;
    // taking the first ref inside an inline dict located the
    // first field as the "AcroForm" and write-back failed).
    let (acro_obj, acro_dict) = if acro_value.trim_start().starts_with("<<") {
        (None, acro_value.to_string())
    } else {
        match parse_refs(acro_value).first() {
            Some(r) => (
                Some(*r),
                objects
                    .get(r)
                    .cloned()
                    .ok_or_else(|| FormError("AcroForm object not readable".into()))?,
            ),
            None => (None, acro_value.to_string()),
        }
    };
    let mut located = Vec::new();
    let mut visited = HashSet::new();
    for field_root in dict_value(&acro_dict, "Fields")
        .map(parse_refs)
        .unwrap_or_default()
    {
        locate_fields(field_root, "", 0, &mut visited, objects, &mut located);
    }
    let size: u32 = crate::bake::trailer_value(data, "Size")
        .and_then(|v| v.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or_else(|| objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    let mut next_obj = size.max(objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    // A trailer claiming /Size near u32::MAX would make the
    // incremental writer wrap and reuse existing object
    // numbers, forging replacements for unrelated objects.
    if next_obj > u32::MAX - 1_000_000 {
        return err("object-number space exhausted; refusing to append");
    }

    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut written: Vec<(u32, usize)> = Vec::new();
    let mut write_obj = |out: &mut Vec<u8>, num: u32, body: &str| {
        written.push((num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        // Dict text from object_set is latin-1; write it back
        // byte-for-byte instead of UTF-8-expanding high bytes.
        out.extend_from_slice(&crate::scan::latin1_bytes(body));
        out.extend_from_slice(b"\nendobj\n");
    };

    let mut wrote_any = false;
    for field in &form.fields {
        if matches!(field.kind, FieldKind::Signature | FieldKind::PushButton) {
            continue;
        }
        let Some(loc) = located.iter().find(|l| l.name == field.name) else {
            return err(format!(
                "field {:?} not found in the document; refusing a partial write",
                field.name
            ));
        };
        let dict = objects
            .get(&loc.obj)
            .ok_or_else(|| FormError(format!("field {:?} object not readable", field.name)))?
            .clone();
        // New /V (and /I for choices).
        let (value_entry, on_state) = match (&field.kind, &field.value) {
            (FieldKind::Button, FieldValue::Button(state)) => {
                let name = state.clone().unwrap_or_else(|| "Off".into());
                (format!("/V {}", pdf_name(&name)), Some(name))
            }
            (FieldKind::Choice, FieldValue::Choice(values)) => {
                let indices: Vec<String> = values
                    .iter()
                    .filter_map(|v| field.options.iter().position(|o| o == v))
                    .map(|i| i.to_string())
                    .collect();
                let v = if values.len() == 1 {
                    format!("/V {}", crate::bake::pdf_string(&values[0]))
                } else {
                    format!(
                        "/V [{}]",
                        values
                            .iter()
                            .map(|v| crate::bake::pdf_string(v))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
                let v = if indices.is_empty() {
                    v
                } else {
                    format!("{v} /I [{}]", indices.join(" "))
                };
                (v, None)
            }
            (_, FieldValue::Text(t)) => (format!("/V {}", crate::bake::pdf_string(t)), None),
            _ => ("/V ()".to_string(), None),
        };
        // Widget appearances. A field with widget kids writes
        // /AP+/AS on each kid; a merged field-widget carries
        // them itself.
        let mut self_entries = value_entry;
        // Appearance geometry must be the document's own:
        // a widget with a missing/non-numeric /Rect refuses
        // the whole write instead of gaining a fabricated
        // 1x1 appearance under a /NeedAppearances false.
        let mut targets: Vec<(u32, f32, f32, Option<String>)> = Vec::new();
        if loc.widgets.is_empty() {
            if loc.self_rect_invalid {
                return err(format!(
                    "field {:?} widget /Rect is missing or non-numeric;                      refusing to fabricate appearance geometry",
                    field.name
                ));
            }
            if let Some((w, h)) = loc.self_rect {
                targets.push((loc.obj, w, h, None));
            }
        } else {
            for (target, size, da) in &loc.widgets {
                let Some((w, h)) = size else {
                    return err(format!(
                        "field {:?} widget /Rect is missing or non-numeric;                          refusing to fabricate appearance geometry",
                        field.name
                    ));
                };
                targets.push((*target, *w, *h, da.clone()));
            }
        }
        for (target, w, h, widget_da) in targets {
            let ap_entry = if field.kind == FieldKind::Button {
                let on_name = on_state.clone().unwrap_or_else(|| "Off".into());
                let on_ap = next_obj;
                next_obj += 1;
                write_obj(
                    &mut out,
                    on_ap,
                    &appearance_object(field, w, h, true, widget_da.as_deref()),
                );
                let off_ap = next_obj;
                next_obj += 1;
                write_obj(
                    &mut out,
                    off_ap,
                    &appearance_object(field, w, h, false, widget_da.as_deref()),
                );
                // The on-state key must be the field's real
                // on-state; when currently off we only know
                // /Off, so key the checked appearance /Yes
                // (the state set_value toggles to).
                let checked_key = if on_name == "Off" { "Yes" } else { &on_name };
                format!(
                    "/AP << /N << {} {on_ap} 0 R /Off {off_ap} 0 R >> >> /AS {}",
                    pdf_name(checked_key),
                    pdf_name(&on_name)
                )
            } else {
                let ap = next_obj;
                next_obj += 1;
                write_obj(
                    &mut out,
                    ap,
                    &appearance_object(field, w, h, false, widget_da.as_deref()),
                );
                format!("/AP << /N {ap} 0 R >>")
            };
            if target == loc.obj {
                self_entries = format!("{self_entries} {ap_entry}");
            } else {
                let wdict = objects
                    .get(&target)
                    .ok_or_else(|| {
                        FormError(format!("widget of field {:?} not readable", field.name))
                    })?
                    .clone();
                let stripped = strip_dict_key(&strip_dict_key(&wdict, "AP"), "AS");
                let new_dict = dict_with(&stripped, &ap_entry).ok_or_else(|| {
                    FormError(format!("widget of field {:?} is not a dict", field.name))
                })?;
                write_obj(&mut out, target, &new_dict);
            }
        }
        let stripped = strip_dict_key(&strip_dict_key(&strip_dict_key(&dict, "V"), "I"), "AP");
        let stripped = strip_dict_key(&stripped, "AS");
        let new_dict = dict_with(&stripped, &self_entries)
            .ok_or_else(|| FormError(format!("field {:?} is not a dict", field.name)))?;
        write_obj(&mut out, loc.obj, &new_dict);
        wrote_any = true;
    }
    if !wrote_any {
        return err("no writable fields (only signature/push-button fields present)");
    }
    // Appearances are now present, so /NeedAppearances goes
    // false — in the referenced AcroForm dict, or in the
    // inline one by rewriting the catalog object that carries
    // it (an incremental update, like everything else here).
    let stripped = strip_dict_key(&acro_dict, "NeedAppearances");
    if let Some(new_acro) = dict_with(&stripped, "/NeedAppearances false") {
        match acro_obj {
            Some(acro_obj) => write_obj(&mut out, acro_obj, &new_acro),
            None => {
                let stripped_catalog = strip_dict_key(catalog, "AcroForm");
                if let Some(new_catalog) =
                    dict_with(&stripped_catalog, &format!("/AcroForm {new_acro}"))
                {
                    write_obj(&mut out, root, &new_catalog);
                }
            }
        }
    }

    written.sort_by_key(|(n, _)| *n);
    let xref_at = out.len();
    let mut xref = String::from("xref\n");
    let mut i = 0;
    while i < written.len() {
        let start = written[i].0;
        let mut j = i;
        while j + 1 < written.len() && written[j + 1].0 == written[j].0 + 1 {
            j += 1;
        }
        xref.push_str(&format!("{} {}\n", start, j - i + 1));
        for (_, offset) in &written[i..=j] {
            xref.push_str(&format!("{offset:010} 00000 n \n"));
        }
        i = j + 1;
    }
    let new_size = next_obj.max(size);
    xref.push_str(&format!(
        "trailer\n<< /Size {new_size} /Root {root} 0 R /Prev {prev_xref}{} >>\nstartxref\n{xref_at}\n%%EOF\n",
        crate::bake::trailer_carry_forward(data)
    ));
    out.extend_from_slice(xref.as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pdf(objects: &[&str]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    fn form_pdf() -> Vec<u8> {
        make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Fields [5 0 R 6 0 R 7 0 R 8 0 R] /NeedAppearances true >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [9 0 R 10 0 R] >>",
            // text, required, maxlen, tooltip, default
            "<< /FT /Tx /T (full_name) /TU (Your full name) /Ff 2 /MaxLen 10 /DV (Ada) /Kids [9 0 R] >>",
            // checkbox, checked
            "<< /FT /Btn /T (agree) /V /Yes /Kids [10 0 R] >>",
            // choice with options
            "<< /FT /Ch /T (color) /Opt [(red) (green) [(b) (blue)]] /V (green) >>",
            // parent with child text field
            "<< /T (address) /Kids [11 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /Rect [72 700 300 722] /Parent 5 0 R >>",
            "<< /Type /Annot /Subtype /Widget /Rect [72 660 90 678] /Parent 6 0 R >>",
            "<< /FT /Tx /T (city) /V (Bethlehem) /Ff 4096 >>",
        ])
    }

    #[test]
    fn da_q_inheritance_comb_and_inline_acroform_writeback() {
        // AcroForm-level /DA + /Q defaults, a field overriding
        // both, a comb field, and an inline AcroForm dict.
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm \
             << /Fields [5 0 R 6 0 R] /NeedAppearances true \
             /DA (/Helv 9 Tf 0 0 1 rg) /Q 1 >> >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Annots [7 0 R 8 0 R] >>",
            "<< /FT /Tx /T (code) /Ff 16777216 /MaxLen 4 /V (AB12) \
             /Kids [7 0 R] >>",
            "<< /FT /Tx /T (note) /V (hi) /Q 2 \
             /DA (/Cour 14 Tf 1 0 0 rg) /Kids [8 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /Rect [72 700 272 722] \
             /Parent 5 0 R >>",
            "<< /Type /Annot /Subtype /Widget /Rect [72 660 272 682] \
             /Parent 6 0 R /DA (/Helv 20 Tf 0 0.5 0 rg) >>",
        ]);
        let form = parse_form(&pdf).unwrap();
        let code = form.field("code").unwrap();
        assert!(code.comb);
        assert_eq!(code.font_size, Some(9.0)); // AcroForm default
        assert_eq!(code.text_color, Some([0.0, 0.0, 1.0]));
        assert_eq!(code.alignment, 1);
        let note = form.field("note").unwrap();
        assert_eq!(note.font_size, Some(14.0)); // field override
        assert_eq!(note.text_color, Some([1.0, 0.0, 0.0]));
        assert_eq!(note.alignment, 2);

        let out = write_form_values(&pdf, &form).unwrap();
        let text = String::from_utf8_lossy(&out).into_owned();
        // Inline AcroForm: catalog rewritten, NeedAppearances
        // false, original bytes still a strict prefix.
        assert!(out.starts_with(&pdf[..pdf.len() - 1]) || out.starts_with(&pdf));
        assert!(text.contains("/NeedAppearances false"), "{text}");
        assert!(!text[pdf.len()..].contains("/NeedAppearances true"));
        // Comb: 3 dividers for 4 cells, one Tj per character,
        // blue DA colour, 9pt.
        assert!(text.contains("/Helv 9 Tf 0 0 1 rg"), "{text}");
        for ch in ["(A) Tj", "(B) Tj", "(1) Tj", "(2) Tj"] {
            assert!(text.contains(ch), "missing {ch}");
        }
        // Widget /DA wins over the field's for `note`:
        // 20pt green, right-aligned (x = 200 - 3 - 2*20*0.5).
        assert!(text.contains("/Helv 20 Tf 0 0.5 0 rg"), "{text}");
        assert!(text.contains("1 0 0 1 177 "), "{text}");
        // Round-trip: the written file still parses, values
        // intact, NeedAppearances now false.
        let reparsed = parse_form(&out).unwrap();
        assert!(!reparsed.need_appearances);
        assert_eq!(
            reparsed.field("code").unwrap().value,
            FieldValue::Text("AB12".into())
        );
    }

    #[test]
    fn proof10_widget_rect_non_numeric_never_fabricates_geometry() {
        // One field per Rect spelling. filter_map(parse) used
        // to drop the non-numeric token and shift the rest
        // into a fabricated rectangle; NaN/inf/exponent tokens
        // parsed as floats. None of these may yield a widget.
        let rects = [
            "[72 /Foo 300 722 999]",
            "[72 700 300 722 /Extra]",
            "[72 700 300]",
            "[72 700 300 722 5]",
            "[NaN 700 300 722]",
            "[72 700 inf 722]",
            "[72 700 1e2 722]",
            "[72 700 300 722",
            "72 700 300 722",
            "[(72) 700 300 722]",
            "[72 700 300 999999999]",
        ];
        for rect in rects {
            let pdf = make_pdf(&[
                "<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>",
                "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
                "<< /Fields [5 0 R] >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                 /Annots [6 0 R] >>",
                "<< /FT /Tx /T (f) /V (x) /Kids [6 0 R] >>",
                &format!("<< /Type /Annot /Subtype /Widget /Rect {rect} /Parent 5 0 R >>"),
            ]);
            let form = parse_form(&pdf).unwrap();
            let field = form.field("f").unwrap();
            assert!(
                field.widgets.is_empty(),
                "Rect {rect} fabricated widget geometry {:?}",
                field.widgets
            );
            assert_eq!(
                field.unresolved_widgets, 1,
                "Rect {rect} must be flagged unresolved"
            );
            // Write-back must refuse rather than regenerate a
            // 1x1 appearance for geometry it does not have.
            let err = write_form_values(&pdf, &form).unwrap_err();
            assert!(
                err.0.contains("Rect"),
                "Rect {rect}: write-back refusal names Rect: {err}"
            );
        }
        // Missing /Rect on a widget kid is the same refusal.
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Fields [5 0 R] >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Annots [6 0 R] >>",
            "<< /FT /Tx /T (f) /V (x) /Kids [6 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /Parent 5 0 R >>",
        ]);
        let form = parse_form(&pdf).unwrap();
        assert!(form.field("f").unwrap().widgets.is_empty());
        assert_eq!(form.field("f").unwrap().unresolved_widgets, 1);
        assert!(write_form_values(&pdf, &form).is_err());
        // A legitimate indirect Rect (array object, and an
        // indirect element) still resolves to real geometry.
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Fields [5 0 R 8 0 R] >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Annots [6 0 R 9 0 R] >>",
            "<< /FT /Tx /T (f) /V (x) /Kids [6 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /Rect 7 0 R /Parent 5 0 R >>",
            "[72 700 300 722]",
            "<< /FT /Tx /T (g) /V (y) /Kids [9 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /Rect [72 660 300 10 0 R] \
             /Parent 8 0 R >>",
            "682",
        ]);
        let form = parse_form(&pdf).unwrap();
        let f = form.field("f").unwrap();
        assert_eq!(f.widgets.len(), 1, "indirect Rect array resolves");
        assert_eq!(f.widgets[0].1.w, 228.0);
        assert_eq!(f.widgets[0].1.h, 22.0);
        let g = form.field("g").unwrap();
        assert_eq!(g.widgets.len(), 1, "indirect Rect element resolves");
        assert_eq!(g.widgets[0].1.h, 22.0);
        assert_eq!(f.unresolved_widgets, 0);
        assert_eq!(g.unresolved_widgets, 0);
    }

    #[test]
    fn parse_da_hostile_numbers_are_dropped() {
        assert_eq!(parse_da("/Helv 0 Tf 0 g"), (None, Some([0.0, 0.0, 0.0])));
        assert_eq!(
            parse_da("/Helv 12 Tf 0 1 0 0 k"),
            (Some(12.0), Some([1.0, 0.0, 1.0]))
        );
        let (size, color) = parse_da("/Helv 1e9 Tf 2 -1 0.5 rg");
        assert_eq!(size, Some(200.0));
        assert_eq!(color, Some([1.0, 0.0, 0.5]));
        assert_eq!(parse_da("garbage Tf rg"), (None, None));
        assert_eq!(parse_da(""), (None, None));
    }

    #[test]
    fn proof_da_last_tf_wins_and_appearance_bbox_clamped() {
        // A later auto-size Tf resets an earlier size (DA is a
        // content stream; the last Tf is the effective one).
        assert_eq!(parse_da("/Helv 12 Tf /Helv 0 Tf").0, None);
        assert_eq!(parse_da("/Helv 0 Tf /Helv 12 Tf").0, Some(12.0));
        // Appearance BBox uses the same clamped geometry as
        // the content, never inf/huge producer rect values.
        let field = FormField {
            name: "x".into(),
            kind: FieldKind::Text,
            value: FieldValue::Text("hi".into()),
            default_value: None,
            tooltip: None,
            read_only: false,
            required: false,
            multiline: false,
            password: false,
            comb: true,
            max_len: Some(5000),
            options: Vec::new(),
            editable_choice: false,
            radio: false,
            font_size: None,
            text_color: None,
            alignment: 0,
            widgets: Vec::new(),
            unresolved_widgets: 0,
        };
        let obj = appearance_object(&field, f32::INFINITY, 1.0e30, false, None);
        assert!(obj.contains("/BBox [0 0 1 10000]"), "{obj}");
        // Comb with MaxLen past the cell cap falls back to
        // plain layout instead of silently truncating the
        // value to the cap: a long value's tail stays visible
        // in the appearance (single line, width permitting).
        let mut long = field.clone();
        long.value = FieldValue::Text("x".repeat(1500));
        let content = widget_appearance(&long, 10_000.0, 20.0, false, None);
        assert!(content.contains(&"x".repeat(1400)), "comb tail truncated");
    }

    #[test]
    fn parses_field_inside_object_stream() {
        // Catalog, AcroForm, field and widget are all in the
        // ObjStm behind an xref stream.
        let form = parse_form(&crate::sample::compressed_sample_pdf()).unwrap();
        assert!(form.need_appearances);
        let field = form.field("full_name").expect("ObjStm field visible");
        assert_eq!(field.kind, FieldKind::Text);
        assert!(field.required);
        assert_eq!(field.value, FieldValue::Text("Ada Lovelace".into()));
        assert_eq!(field.tooltip.as_deref(), Some("Your full name"));
        assert_eq!(field.widgets.len(), 1);
        assert_eq!(field.widgets[0].0, 0);
    }

    #[test]
    fn corrupt_or_encrypted_form_is_an_error_not_empty() {
        let pdf = crate::sample::compressed_sample_pdf();
        let text = String::from_utf8_lossy(&pdf).into_owned();
        // Encrypted: /Encrypt in the xref stream dict.
        let at = text.find("/Root 1 0 R").unwrap();
        let mut encrypted = pdf[..at].to_vec();
        encrypted.extend_from_slice(b"/Encrypt 99 0 R ");
        encrypted.extend_from_slice(&pdf[at..]);
        let e = parse_form(&encrypted).unwrap_err();
        assert!(e.0.contains("encrypted"), "{e}");
        // Corrupt ObjStm payload.
        let mut corrupt = pdf.clone();
        let dict_at = text.find("/Type /ObjStm").unwrap();
        let stream_at = text[dict_at..].find("stream\n").unwrap() + dict_at + 7;
        for i in 0..16 {
            corrupt[stream_at + 4 + i] ^= 0xff;
        }
        let e = parse_form(&corrupt).unwrap_err();
        assert!(e.0.contains("object stream 15"), "{e}");
    }

    #[test]
    fn parses_fields_widgets_and_flags() {
        let form = parse_form(&form_pdf()).unwrap();
        assert!(form.need_appearances);
        assert!(!form.has_xfa);
        assert_eq!(form.fields.len(), 4);
        let name = form.field("full_name").unwrap();
        assert_eq!(name.kind, FieldKind::Text);
        assert!(name.required);
        assert_eq!(name.max_len, Some(10));
        assert_eq!(name.label(), "Your full name");
        assert_eq!(name.widgets.len(), 1);
        assert_eq!(name.widgets[0].0, 0);
        assert_eq!(
            form.field("agree").unwrap().value,
            FieldValue::Button(Some("Yes".into()))
        );
        let color = form.field("color").unwrap();
        assert_eq!(color.options, vec!["red", "green", "blue"]);
        assert_eq!(color.value, FieldValue::Choice(vec!["green".into()]));
        let city = form.field("address.city").unwrap();
        assert!(city.multiline);
        assert_eq!(city.value.as_text(), "Bethlehem");
        // Required but empty (DV does not count as filled).
        assert_eq!(form.missing_required(), vec!["full_name"]);
    }

    #[test]
    fn fill_validation_and_reset() {
        let mut form = parse_form(&form_pdf()).unwrap();
        assert!(
            form.set_value("full_name", "Roshan Kumar Singh").is_err(),
            "maxlen"
        );
        assert!(
            form.set_value("full_name", "two\nlines").is_err(),
            "single-line"
        );
        form.set_value("full_name", "Roshan").unwrap();
        assert!(form.missing_required().is_empty());
        assert!(form.set_value("color", "purple").is_err(), "not an option");
        form.set_value("color", "blue").unwrap();
        form.set_value("agree", "off").unwrap();
        assert_eq!(form.field("agree").unwrap().value, FieldValue::Button(None));
        assert!(form.set_value("nope", "x").is_err());
        form.reset();
        assert_eq!(form.field("full_name").unwrap().value.as_text(), "Ada");
    }

    #[test]
    fn xfdf_fdf_round_trip() {
        let mut form = parse_form(&form_pdf()).unwrap();
        form.set_value("full_name", "R & <Co>").unwrap();
        form.set_value("color", "red").unwrap();
        let xfdf = form.export_xfdf();
        assert!(xfdf.contains("R &amp; &lt;Co&gt;"));
        let mut form2 = parse_form(&form_pdf()).unwrap();
        let (applied, skipped) = form2.import_xfdf(&xfdf);
        assert!(applied >= 3, "applied {applied}, skipped {skipped:?}");
        assert_eq!(
            form2.field("full_name").unwrap().value.as_text(),
            "R & <Co>"
        );
        let fdf = form.export_fdf();
        assert!(fdf.starts_with("%FDF-1.2"));
        assert!(fdf.contains("/T (full_name)"));
        assert!(fdf.contains("/V /Yes"));
    }

    #[test]
    fn fdf_button_state_name_escaped() {
        let mut form = parse_form(&form_pdf()).unwrap();
        // A state with spaces/slashes/delimiters (typed by a
        // user or read from a hostile file) must stay one name
        // object in the FDF, not forge extra entries.
        form.set_value("agree", "Yes Please/Now>> /V /Forged")
            .unwrap();
        let fdf = form.export_fdf();
        assert!(
            fdf.contains("/V /Yes#20Please#2FNow#3E#3E#20#2FV#20#2FForged"),
            "{fdf}"
        );
        assert!(!fdf.contains("/V /Forged"), "{fdf}");
        // And the escaped form parses back to the same state.
        assert_eq!(
            parse_value("/Yes#20Please#2FNow", FieldKind::Button),
            FieldValue::Button(Some("Yes Please/Now".into()))
        );
        assert_eq!(
            parse_value("/Off>>", FieldKind::Button),
            FieldValue::Button(None)
        );
    }

    #[test]
    fn write_back_round_trips_values_and_appearances() {
        let pdf = form_pdf();
        let mut form = parse_form(&pdf).unwrap();
        form.set_value("full_name", "Roshan").unwrap();
        form.set_value("agree", "Off").unwrap();
        form.set_value("color", "blue").unwrap();
        form.set_value("address.city", "Line one").unwrap();
        let out = write_form_values(&pdf, &form).unwrap();
        // Incremental update: original is a strict prefix.
        assert!(out.starts_with(&pdf));
        assert!(out.len() > pdf.len());
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/NeedAppearances false"), "{text}");
        assert!(text.contains("/AP << /N"), "appearance written");
        assert!(text.contains("/AS /Off"), "button state written");
        assert!(text.contains("(Roshan) Tj"), "text appearance drawn");
        // Re-parse sees exactly the filled values.
        let back = parse_form(&out).unwrap();
        assert_eq!(back.field("full_name").unwrap().value.as_text(), "Roshan");
        assert_eq!(back.field("agree").unwrap().value, FieldValue::Button(None));
        assert_eq!(back.field("color").unwrap().value.as_text(), "blue");
        assert_eq!(
            back.field("address.city").unwrap().value.as_text(),
            "Line one"
        );
        assert!(!back.need_appearances);
        // Writing again from the updated bytes stacks cleanly.
        let mut form2 = back;
        form2.set_value("agree", "Yes").unwrap();
        let out2 = write_form_values(&out, &form2).unwrap();
        assert!(out2.starts_with(&out));
        let back2 = parse_form(&out2).unwrap();
        assert_eq!(
            back2.field("agree").unwrap().value,
            FieldValue::Button(Some("Yes".into()))
        );
    }

    #[test]
    fn write_back_refusals_are_loud() {
        let pdf = form_pdf();
        let mut form = parse_form(&pdf).unwrap();
        form.has_xfa = true;
        assert!(write_form_values(&pdf, &form)
            .unwrap_err()
            .0
            .contains("XFA"));
        form.has_xfa = false;
        form.fields.push(FormField {
            name: "ghost".into(),
            kind: FieldKind::Text,
            value: FieldValue::Text("x".into()),
            default_value: None,
            tooltip: None,
            read_only: false,
            required: false,
            multiline: false,
            password: false,
            comb: false,
            max_len: None,
            options: Vec::new(),
            editable_choice: false,
            radio: false,
            font_size: None,
            text_color: None,
            alignment: 0,
            widgets: Vec::new(),
            unresolved_widgets: 0,
        });
        let e = write_form_values(&pdf, &form).unwrap_err();
        assert!(e.0.contains("ghost"), "{e}");
        assert!(write_form_values(b"junk", &form).is_err());
    }

    #[test]
    fn no_form_is_empty_not_error() {
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let form = parse_form(&pdf).unwrap();
        assert!(form.fields.is_empty());
        assert!(parse_form(b"junk").is_err());
    }

    #[test]
    fn cyclic_field_tree_terminates() {
        // /Kids cycle a -> b -> a: previously infinite recursion.
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>",
            "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
            "<< /Fields [5 0 R] >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /T (a) /Kids [6 0 R] >>",
            "<< /FT /Tx /T (b) /Kids [5 0 R] >>",
        ]);
        // Terminates (error or bounded fields), never hangs/overflows.
        let _ = parse_form(&pdf);
        let mut form = parse_form(&form_pdf()).unwrap();
        assert!(form
            .set_value("full_name", &"x".repeat(MAX_FIELD_VALUE_CHARS + 1))
            .is_err());
    }

    #[test]
    fn xfdf_escape_neutralises_control_chars() {
        let mut form = parse_form(&form_pdf()).unwrap();
        form.field_mut("full_name").unwrap().max_len = None;
        form.set_value("full_name", "a\u{1}b").unwrap();
        let xfdf = form.export_xfdf();
        assert!(!xfdf.contains('\u{1}'), "{xfdf}");
        assert!(xfdf.contains('\u{fffd}'));
    }

    #[test]
    fn xfdf_oversize_value_is_skipped_not_truncated() {
        let mut form = Form {
            fields: vec![FormField {
                name: "note".into(),
                kind: FieldKind::Text,
                value: FieldValue::Empty,
                default_value: None,
                tooltip: None,
                read_only: false,
                required: false,
                multiline: true,
                password: false,
                comb: false,
                max_len: None,
                options: Vec::new(),
                editable_choice: false,
                radio: false,
                font_size: None,
                text_color: None,
                alignment: 0,
                widgets: Vec::new(),
                unresolved_widgets: 0,
            }],
            has_xfa: false,
            need_appearances: false,
        };
        let big = "x".repeat(MAX_FIELD_VALUE_CHARS + 10);
        let xfdf = format!(
            "<xfdf><fields><field name=\"note\"><value>{big}</value></field></fields></xfdf>"
        );
        let (applied, skipped) = form.import_xfdf(&xfdf);
        assert_eq!(applied, 0, "oversize value must not apply truncated");
        assert_eq!(skipped, vec!["note".to_string()]);
        assert!(form.fields[0].value.is_empty());
        // A nameless field must not adopt the next field's name.
        let xfdf = "<xfdf><fields><field><value>evil</value></field>\
            <field name=\"note\"><value>ok</value></field></fields></xfdf>";
        let (applied, _) = form.import_xfdf(xfdf);
        assert_eq!(applied, 1);
        assert_eq!(form.fields[0].value, FieldValue::Text("ok".into()));
    }

    #[test]
    fn empty_signature_dict_is_not_signed() {
        assert_eq!(
            parse_value("<<>>", FieldKind::Signature),
            FieldValue::Signed(false)
        );
        assert_eq!(
            parse_value("7 0 R", FieldKind::Signature),
            FieldValue::Signed(false)
        );
        assert_eq!(
            parse_value(
                "<< /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >>",
                FieldKind::Signature
            ),
            FieldValue::Signed(true)
        );
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::*;

    fn text_field(name: &str) -> FormField {
        FormField {
            name: name.into(),
            kind: FieldKind::Text,
            value: FieldValue::Empty,
            default_value: None,
            tooltip: None,
            read_only: false,
            required: false,
            multiline: true,
            password: false,
            comb: false,
            max_len: None,
            options: Vec::new(),
            editable_choice: false,
            radio: false,
            font_size: None,
            text_color: None,
            alignment: 0,
            widgets: Vec::new(),
            unresolved_widgets: 0,
        }
    }

    fn form(names: &[&str]) -> Form {
        Form {
            fields: names.iter().map(|n| text_field(n)).collect(),
            has_xfa: false,
            need_appearances: false,
        }
    }

    fn value(form: &Form, name: &str) -> FieldValue {
        form.fields
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .value
            .clone()
    }

    #[test]
    fn proof8_xfdf_pi_cdata_doctype_cannot_spoof_fields() {
        let mut form = form(&["note"]);
        let xfdf =
            "<!DOCTYPE xfdf [ <!ENTITY x \"<field name='note'><value>evil</value></field>\"> ]>\n\
                    <?pi <field name=\"note\"><value>evil</value></field> ?>\n\
                    <xfdf><fields>\
                    <![CDATA[<field name=\"note\"><value>evil</value></field>]]>\
                    <field name=\"note\"><value>real</value></field>\
                    </fields></xfdf>";
        let (applied, skipped) = form.import_xfdf(xfdf);
        assert_eq!(applied, 1, "skipped: {skipped:?}");
        assert_eq!(value(&form, "note"), FieldValue::Text("real".into()));
    }

    #[test]
    fn proof8_xfdf_nested_fields_qualify_names() {
        // XFDF nests <field> for hierarchy: the child's
        // fully-qualified name is parent.child, and a value
        // on the parent belongs to the parent alone.
        let mut form = form(&["a", "a.b", "note"]);
        let xfdf = "<xfdf><fields>\
                    <field name=\"a\"><value>own</value>\
                    <field name=\"b\"><value>kid</value></field></field>\
                    <field name=\"parent\"><field name=\"note\"><value>nested</value></field></field>\
                    </fields></xfdf>";
        // parent.note is not a field here: only a and a.b apply.
        let (applied, skipped) = form.import_xfdf(xfdf);
        assert_eq!(applied, 2, "skipped: {skipped:?}");
        assert_eq!(value(&form, "a"), FieldValue::Text("own".into()));
        assert_eq!(value(&form, "a.b"), FieldValue::Text("kid".into()));
        assert_eq!(value(&form, "note"), FieldValue::Empty);
        assert!(
            skipped.iter().any(|s| s == "parent.note"),
            "skipped: {skipped:?}"
        );
    }

    #[test]
    fn proof8_xfdf_unclosed_and_spaced_close_reported() {
        let mut form = form(&["note", "other"]);
        // Whitespace before '>' in a close tag is valid XML.
        let xfdf = "<xfdf><fields><field name=\"note\"><value>ok</value ></field >\
                    </fields></xfdf>";
        let (applied, skipped) = form.import_xfdf(xfdf);
        assert_eq!(applied, 1, "skipped: {skipped:?}");
        assert_eq!(value(&form, "note"), FieldValue::Text("ok".into()));

        // An unclosed field must be reported, not silently
        // swallow the remainder as a complete import.
        let xfdf = "<xfdf><fields><field name=\"other\"><value>lost</value>\
                    </fields></xfdf>";
        let (applied, skipped) = form.import_xfdf(xfdf);
        assert_eq!(applied, 0);
        assert!(
            skipped.iter().any(|s| s.contains("incomplete")),
            "skipped: {skipped:?}"
        );
    }

    #[test]
    fn proof8_xfdf_attr_quote_spoof_and_cdata_value() {
        let mut form = form(&["note"]);
        // name= inside another attribute's quoted value is
        // not the name attribute.
        let xfdf = "<xfdf><fields>\
                    <field data-x=\"name='evil'\" name=\"note\">\
                    <value><![CDATA[a</value>b]]></value></field>\
                    </fields></xfdf>";
        let (applied, skipped) = form.import_xfdf(xfdf);
        assert_eq!(applied, 1, "skipped: {skipped:?}");
        assert_eq!(value(&form, "note"), FieldValue::Text("a</value>b".into()));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    #[test]
    fn proof17_off_and_empty_choice_are_empty() {
        assert!(FieldValue::Button(Some("Off".into())).is_empty());
        assert!(FieldValue::Button(Some("off".into())).is_empty());
        assert!(FieldValue::Button(Some(String::new())).is_empty());
        assert!(FieldValue::Choice(vec![String::new()]).is_empty());
        assert!(!FieldValue::Choice(vec![String::new(), "red".into()]).is_empty());
        assert!(!FieldValue::Button(Some("Yes".into())).is_empty());
    }
    #[test]
    fn proof17_set_choice_rejects_duplicates() {
        let base = parse_form(&crate::sample::compressed_sample_pdf()).unwrap();
        let mut field = base.fields[0].clone();
        field.name = "color".into();
        field.kind = FieldKind::Choice;
        field.options = vec!["red".into(), "green".into()];
        field.editable_choice = false;
        field.read_only = false;
        field.value = FieldValue::Empty;
        let mut form = Form {
            fields: vec![field],
            has_xfa: false,
            need_appearances: false,
        };
        assert!(form.set_choice("color", &["red", "red"]).is_err());
        assert_eq!(form.field("color").unwrap().value, FieldValue::Empty);
        assert!(form.set_choice("color", &["red", "green"]).is_ok());
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_dict_value_not_spoofed_by_string() {
        let dict = "<< /TU (x /T (evil)) /T (real) /FT /Tx >>";
        assert_eq!(dict_value(dict, "T"), Some("(real)"));
        assert_eq!(dict_value(dict, "FT"), Some("/Tx"));
        let dict2 = "<< /TU (x /FT /Btn) /FT /Tx >>";
        assert_eq!(dict_value(dict2, "FT"), Some("/Tx"));
    }
}

#[cfg(test)]
mod proof160_tests {
    use super::*;

    fn pdf_with(acro: &str, field: &str) -> Vec<u8> {
        format!(
            "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n\
             3 0 obj\n{acro}\nendobj\n\
             5 0 obj\n{field}\nendobj\n\
             trailer\n<< /Root 1 0 R >>\n%%EOF\n"
        )
        .into_bytes()
    }

    #[test]
    fn proof160_duplicate_dict_keys_poison_value() {
        // Duplicate top-level keys are ambiguous: first-wins
        // here vs last-wins in another reader is a spoof.
        assert_eq!(dict_value("<< /FT /Tx /FT /Btn >>", "FT"), None);
        // An escaped spelling of the same key still counts.
        assert_eq!(dict_value("<< /FT /Tx /F#54 /Btn >>", "FT"), None);
        // Nested-dict and string mentions are not duplicates.
        assert_eq!(
            dict_value("<< /A << /FT /Tx >> /FT /Btn >>", "FT"),
            Some("/Btn")
        );
        assert_eq!(
            dict_value("<< /TU (/FT /Btn) /FT /Tx >>", "FT"),
            Some("/Tx")
        );
        // Write-back stripping removes every occurrence, so a
        // planted second /V cannot outlive the filled value.
        let stripped = strip_dict_key("<< /V (old) /T (x) /V (evil) >>", "V");
        assert!(!stripped.contains("old"), "{stripped}");
        assert!(!stripped.contains("evil"), "{stripped}");
        assert!(stripped.contains("/T (x)"), "{stripped}");
    }

    #[test]
    fn proof160_parse_refs_judged_whole() {
        assert_eq!(parse_refs("[5 0 R 6 0 R]"), vec![5, 6]);
        assert_eq!(parse_refs("5 0 R"), vec![5]);
        // Junk tokens must not slide the window into a ref.
        assert!(parse_refs("[5 0 0 R]").is_empty());
        assert!(parse_refs("[junk 5 0 R]").is_empty());
        assert!(parse_refs("[5 0 R] trailing").is_empty());
        // Refs inside comments/strings are not refs.
        assert!(parse_refs("[% 5 0 R\n]").is_empty());
        assert!(parse_refs("[(5 0 R)]").is_empty());
        // Object 0 is the free head, never a field.
        assert!(parse_refs("[0 0 R]").is_empty());
        // Duplicates collapse: one widget, counted once.
        assert_eq!(parse_refs("[5 0 R 5 0 R]"), vec![5]);
    }

    #[test]
    fn proof160_exact_name_bool_and_int_grammar() {
        // /NeedAppearances trueXYZ is not the boolean true;
        // a bare FT name and FT with trailing junk are not
        // a fillable text field.
        let form = parse_form(&pdf_with(
            "<< /Fields [5 0 R] /NeedAppearances trueXYZ >>",
            "<< /FT Tx /T (a) /V (x) >>",
        ))
        .unwrap();
        assert!(!form.need_appearances);
        assert_eq!(form.field("a").unwrap().kind, FieldKind::Unknown);
        let form = parse_form(&pdf_with(
            "<< /Fields [5 0 R] /NeedAppearances true >>",
            "<< /FT /Tx junk /T (a) /V (x) >>",
        ))
        .unwrap();
        assert!(form.need_appearances);
        assert_eq!(form.field("a").unwrap().kind, FieldKind::Unknown);
        // Malformed /Ff (negative, trailing junk) must not
        // mint required/multiline/etc: read-only only.
        for ff in ["-1", "2 junk"] {
            let form = parse_form(&pdf_with(
                "<< /Fields [5 0 R] >>",
                &format!("<< /FT /Tx /T (a) /Ff {ff} /V (x) >>"),
            ))
            .unwrap();
            let f = form.field("a").unwrap();
            assert!(f.read_only, "Ff {ff}: {f:?}");
            assert!(!f.required && !f.multiline, "Ff {ff}: {f:?}");
        }
        // Malformed /Q and /MaxLen are not repaired into
        // alignment 1 / a usable cap.
        let form = parse_form(&pdf_with(
            "<< /Fields [5 0 R] /Q 1 >>",
            "<< /FT /Tx /T (a) /Q 2 junk /MaxLen 4 junk /V (x) >>",
        ))
        .unwrap();
        let f = form.field("a").unwrap();
        assert_eq!(f.alignment, 0, "{f:?}");
        assert_eq!(f.max_len, Some(0), "{f:?}");
    }

    #[test]
    fn proof160_duplicate_acroform_and_value_not_first_wins() {
        // Two /AcroForm entries: an error, never a fake
        // empty form and never first-wins.
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R /AcroForm 3 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n3 0 obj\n<< /Fields [5 0 R] >>\nendobj\n5 0 obj\n<< /FT /Tx /T (a) /V (x) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
        assert!(parse_form(pdf).is_err());
        // Duplicate /V: empty, not the first planted value.
        let form = parse_form(&pdf_with(
            "<< /Fields [5 0 R] >>",
            "<< /FT /Tx /T (a) /V (first) /V (second) >>",
        ))
        .unwrap();
        assert_eq!(form.field("a").unwrap().value, FieldValue::Empty);
    }
}
