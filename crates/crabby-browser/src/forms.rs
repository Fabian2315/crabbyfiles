//! HTML form model and submission (pure Rust, no new deps).
//!
//! Real today: forms are collected from the parsed DOM with their
//! controls in document order (text-like inputs, hidden, checkbox,
//! radio, submit/button/reset, textarea, select/option, button),
//! the HTML "successful controls" rules decide what is submitted
//! (disabled, unnamed, unchecked, non-submitter buttons excluded;
//! fieldset[disabled] honored with the first-legend exception),
//! and submission builds a real request: GET mutates the action
//! URL's query, POST encodes as `application/x-www-form-urlencoded`,
//! `text/plain`, or `multipart/form-data`, then goes through the
//! engine fetch (cookies/cache/redirect method-rewriting included).
//!
//! Controls associate with their form owner per HTML: the
//! `form=` attribute (by id, wherever the control sits in the
//! document) overrides the ancestor `<form>`, and a `form=` that
//! names no form element leaves the control unowned. Submitter
//! overrides (`formaction`/`formmethod`/`formenctype`/
//! `formnovalidate`) and form `novalidate` are honored.
//! [`Form::validate`] implements constraint validation:
//! required (incl. radio groups), type shape (email incl.
//! `multiple`, url, number, date/time/month/week/datetime-local,
//! color), `pattern` (implicitly anchored, via the own regex
//! engine; an uncompilable pattern imposes no constraint, per
//! spec), `minlength`/`maxlength`, and `min`/`max`/`step` for
//! numeric and date/time types. Disabled, hidden, button and
//! readonly controls are barred from validation, as in browsers.
//!
//! File inputs submit for real: the shell's file picker sets
//! [`FormControl::file`] (name + bytes, capped by the picker),
//! multipart sends a proper file part, other enctypes send the
//! file name (HTML rule), and a required file with nothing
//! chosen fails validation. Image buttons submit for real:
//! the activated `<input type=image>` contributes `name.x` /
//! `name.y` click coordinates (bare `x`/`y` when unnamed, per
//! HTML), with the shell supplying the click point through
//! [`FormControl::image_click`]; keyboard activation reports
//! the centre. Charset is always UTF-8. Defaults are kept per
//! control (`default_value`/`default_checked`/`default_selected`)
//! and [`Form::reset`] restores them; `dirty` tracks shell edits
//! so length/bad-input constraints fire only on edited values,
//! as in browsers. Associated `<label>` texts (`for=` and
//! wrapping, first-id-wins, hidden inputs not labelable) ride on
//! each control as `labels`. `dirname` direction entries and the
//! hidden `_charset_` rule are honored (`dir=auto` inherits
//! rather than resolving content bidi: honest approximation).

use crate::engine::{resolve_url, Document, Element, Node};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormMethod {
    Get,
    Post,
    /// `method=dialog`: closes a dialog, never submits.
    Dialog,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enctype {
    UrlEncoded,
    TextPlain,
    Multipart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlKind {
    Text,
    Hidden,
    Checkbox,
    Radio,
    Submit,
    Button,
    Reset,
    Textarea,
    Select,
    /// File input: submits [`FormControl::file`] when the user
    /// chose one, else an empty file part (multipart) / empty
    /// name (other enctypes), per HTML.
    File,
    /// Image submit button: contributes click coordinates
    /// (`name.x`/`name.y`) when it is the submitter.
    Image,
    /// Present in the model, never submitted (labeled).
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
    pub disabled: bool,
    /// `selected` content attribute, normalized for single-select
    /// (last wins / first-enabled default); reset restores it.
    pub default_selected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormControl {
    pub kind: ControlKind,
    /// Original input `type` (lowercased), e.g. "email".
    pub input_type: String,
    pub name: String,
    pub value: String,
    pub checked: bool,
    pub disabled: bool,
    pub required: bool,
    pub readonly: bool,
    pub multiple: bool,
    pub options: Vec<SelectOption>,
    /// Constraint-validation attributes, verbatim (None = absent).
    pub pattern: Option<String>,
    pub min: Option<String>,
    pub max: Option<String>,
    pub step: Option<String>,
    pub minlength: Option<usize>,
    pub maxlength: Option<usize>,
    /// Submitter overrides (submit controls only), resolved
    /// against the document base where applicable.
    pub form_action: Option<String>,
    pub form_method: Option<FormMethod>,
    pub form_enctype: Option<Enctype>,
    pub form_novalidate: bool,
    /// Visible label text (button text / value / placeholder),
    /// for the shell to render. Never an emoji.
    pub label: String,
    /// `accept` attribute (file inputs), verbatim.
    pub accept: String,
    /// Chosen file for a file input: (file name, bytes). Set by
    /// the shell picker only; a page can never set it.
    pub file: Option<(String, Vec<u8>)>,
    /// Click point for an image submit button, in CSS px from
    /// its border-box top-left. Set by the shell on activation;
    /// `None` (keyboard/programmatic) submits 0,0 per HTML.
    pub image_click: Option<(i32, i32)>,
    /// Element `id` (label association), empty when absent.
    pub id: String,
    /// Texts of associated `<label>` elements in document order
    /// (`for=` and wrapping; see [`Document::forms`]).
    pub labels: Vec<String>,
    /// Value from markup; [`Form::reset`] restores it.
    pub default_value: String,
    /// `checked` from markup (radio groups normalized: last wins).
    pub default_checked: bool,
    /// Edited since load/reset. Length and bad-input constraints
    /// only fire on dirty values, per HTML.
    pub dirty: bool,
    /// `dirname` attribute: submission adds a direction entry
    /// under this name after the control's own entry.
    pub dirname: Option<String>,
    /// Effective text direction ("ltr"/"rtl") from the nearest
    /// `dir` attribute, for the `dirname` entry.
    pub direction: String,
}

impl FormControl {
    pub fn is_submitter_candidate(&self) -> bool {
        matches!(self.kind, ControlKind::Submit | ControlKind::Image) && !self.disabled
    }
}

#[derive(Clone, Debug)]
pub struct Form {
    pub action: String,
    pub method: FormMethod,
    pub enctype: Enctype,
    pub name: String,
    pub id: String,
    /// `novalidate`: submission skips constraint validation.
    pub novalidate: bool,
    pub controls: Vec<FormControl>,
    /// Honest notes (unsupported controls etc.) for the UI banner.
    pub notes: Vec<String>,
}

/// One name/value pair in the submission data set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormEntry {
    pub name: String,
    pub value: String,
    /// File part for multipart: (file name, content type, bytes).
    /// `value` then carries the file name for other enctypes.
    pub file: Option<(String, String, Vec<u8>)>,
}

/// A ready-to-send submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub method: FormMethod,
    pub url: String,
    /// `None` for GET.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

const TEXT_LIKE: &[&str] = &[
    "text",
    "search",
    "tel",
    "url",
    "email",
    "password",
    "number",
    "date",
    "time",
    "datetime-local",
    "month",
    "week",
    "color",
    "range",
];

fn parse_method(v: Option<&str>) -> FormMethod {
    match v.unwrap_or("get").to_ascii_lowercase().as_str() {
        "post" => FormMethod::Post,
        "dialog" => FormMethod::Dialog,
        _ => FormMethod::Get,
    }
}

fn parse_enctype(v: Option<&str>) -> Enctype {
    match v.unwrap_or("").to_ascii_lowercase().as_str() {
        "multipart/form-data" => Enctype::Multipart,
        "text/plain" => Enctype::TextPlain,
        _ => Enctype::UrlEncoded,
    }
}

/// Constraint + submitter-override fields shared by every
/// control constructor: (pattern, min, max, step, minlength,
/// maxlength, form_action, form_method, form_enctype,
/// form_novalidate).
#[allow(clippy::type_complexity)]
fn constraint_fields(
    el: &Element,
    base: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<usize>,
    Option<usize>,
    Option<String>,
    Option<FormMethod>,
    Option<Enctype>,
    bool,
) {
    let attr = |n: &str| el.attr(n).map(|v| v.to_string());
    let len = |n: &str| el.attr(n).and_then(|v| v.trim().parse::<usize>().ok());
    (
        attr("pattern"),
        attr("min"),
        attr("max"),
        attr("step"),
        len("minlength"),
        len("maxlength"),
        el.attr("formaction").and_then(|a| resolve_url(base, a)),
        el.attr("formmethod").map(|v| parse_method(Some(v))),
        el.attr("formenctype").map(|v| parse_enctype(Some(v))),
        el.attr("formnovalidate").is_some(),
    )
}

fn effective_dir(el: &Element, inherited: &str) -> String {
    match el.attr("dir").map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("rtl") => "rtl".into(),
        Some("ltr") => "ltr".into(),
        // dir=auto resolves from content bidi in browsers; we
        // inherit (honest approximation, noted in module docs).
        _ => inherited.to_string(),
    }
}

fn control_from_input(el: &Element, fieldset_disabled: bool, base: &str, dir: &str) -> FormControl {
    let input_type = el.attr("type").unwrap_or("text").to_ascii_lowercase();
    let kind = match input_type.as_str() {
        "hidden" => ControlKind::Hidden,
        "checkbox" => ControlKind::Checkbox,
        "radio" => ControlKind::Radio,
        "submit" => ControlKind::Submit,
        "button" => ControlKind::Button,
        "reset" => ControlKind::Reset,
        "file" => ControlKind::File,
        "image" => ControlKind::Image,
        t if TEXT_LIKE.contains(&t) => ControlKind::Text,
        // Unknown types fall back to text, per HTML.
        _ => ControlKind::Text,
    };
    let value = el.attr("value").unwrap_or("").to_string();
    let label = match kind {
        ControlKind::Image => el
            .attr("alt")
            .filter(|a| !a.is_empty())
            .unwrap_or("Submit")
            .to_string(),
        ControlKind::Submit => {
            if value.is_empty() {
                "Submit".to_string()
            } else {
                value.clone()
            }
        }
        _ => el.attr("placeholder").unwrap_or("").to_string(),
    };
    let cf = constraint_fields(el, base);
    let value = if matches!(kind, ControlKind::Checkbox | ControlKind::Radio)
        && el.attr("value").is_none()
    {
        "on".to_string()
    } else if kind == ControlKind::Hidden
        && el
            .attr("name")
            .is_some_and(|n| n.eq_ignore_ascii_case("_charset_"))
        && el.attr("value").is_none()
    {
        // HTML: hidden _charset_ with no value submits the charset.
        "UTF-8".to_string()
    } else {
        value
    };
    FormControl {
        kind,
        input_type,
        name: el.attr("name").unwrap_or("").to_string(),
        default_value: value.clone(),
        value,
        checked: el.attr("checked").is_some(),
        disabled: fieldset_disabled || el.attr("disabled").is_some(),
        required: el.attr("required").is_some(),
        readonly: el.attr("readonly").is_some(),
        multiple: el.attr("multiple").is_some(),
        options: Vec::new(),
        pattern: cf.0,
        min: cf.1,
        max: cf.2,
        step: cf.3,
        minlength: cf.4,
        maxlength: cf.5,
        form_action: cf.6,
        form_method: cf.7,
        form_enctype: cf.8,
        form_novalidate: cf.9,
        label,
        accept: el.attr("accept").unwrap_or("").to_string(),
        file: None,
        image_click: None,
        id: el.attr("id").unwrap_or("").to_string(),
        labels: Vec::new(),
        default_checked: el.attr("checked").is_some(),
        dirty: false,
        dirname: el
            .attr("dirname")
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        direction: effective_dir(el, dir),
    }
}

/// One control found in the document, with its form owner
/// (index into the document's form list) or `None` when unowned.
struct OwnedControl {
    owner: Option<usize>,
    control: FormControl,
    note: Option<String>,
    /// Element identity, for label association.
    ptr: usize,
}

struct CollectCtx<'a> {
    base: &'a str,
    /// Form element id -> form index (first form with that id).
    form_ids: &'a std::collections::HashMap<String, usize>,
    /// Form elements in document order, by identity, for
    /// ancestor-owner resolution.
    form_ptrs: &'a [usize],
}

impl CollectCtx<'_> {
    fn owner_of(&self, el: &Element, ancestor: Option<usize>) -> Option<usize> {
        match el.attr("form") {
            // `form=` overrides the ancestor; naming no form
            // element leaves the control unowned (HTML rule).
            Some(id) => self.form_ids.get(id).copied(),
            None => ancestor,
        }
    }
}

/// Walk the whole document in tree order collecting every form
/// control with its owner. Controls therefore stay in document
/// order within each form, including `form=` controls that sit
/// outside (or before) their form element.
fn collect_controls(
    el: &Element,
    ctx: &CollectCtx,
    fieldset_disabled: bool,
    ancestor_form: Option<usize>,
    dir: &str,
    out: &mut Vec<OwnedControl>,
) {
    for child in &el.children {
        let Node::Element(child) = child else {
            continue;
        };
        let child_dir = effective_dir(child, dir);
        match child.tag.as_str() {
            "input" => {
                let control = control_from_input(child, fieldset_disabled, ctx.base, dir);
                let note = (control.kind == ControlKind::Unsupported).then(|| {
                    format!(
                        "{} input '{}' is not submitted yet (no file/image upload in this engine slice)",
                        control.input_type,
                        if control.name.is_empty() { "(unnamed)" } else { &control.name }
                    )
                });
                out.push(OwnedControl {
                    owner: ctx.owner_of(child, ancestor_form),
                    control,
                    note,
                    ptr: child as *const Element as usize,
                });
            }
            "textarea" => {
                // A leading newline in textarea content is stripped.
                let raw = child.text_content();
                let value = raw
                    .strip_prefix("\r\n")
                    .or_else(|| raw.strip_prefix('\n'))
                    .unwrap_or(&raw)
                    .to_string();
                let cf = constraint_fields(child, ctx.base);
                out.push(OwnedControl {
                    owner: ctx.owner_of(child, ancestor_form),
                    note: None,
                    control: FormControl {
                        kind: ControlKind::Textarea,
                        input_type: "textarea".into(),
                        name: child.attr("name").unwrap_or("").to_string(),
                        default_value: value.clone(),
                        value,
                        checked: false,
                        disabled: fieldset_disabled || child.attr("disabled").is_some(),
                        required: child.attr("required").is_some(),
                        readonly: child.attr("readonly").is_some(),
                        multiple: false,
                        options: Vec::new(),
                        pattern: cf.0,
                        min: cf.1,
                        max: cf.2,
                        step: cf.3,
                        minlength: cf.4,
                        maxlength: cf.5,
                        form_action: cf.6,
                        form_method: cf.7,
                        form_enctype: cf.8,
                        form_novalidate: cf.9,
                        label: child.attr("placeholder").unwrap_or("").to_string(),
                        accept: String::new(),
                        file: None,
                        image_click: None,
                        id: child.attr("id").unwrap_or("").to_string(),
                        labels: Vec::new(),
                        default_checked: false,
                        dirty: false,
                        dirname: child
                            .attr("dirname")
                            .filter(|v| !v.is_empty())
                            .map(str::to_string),
                        direction: child_dir.clone(),
                    },
                    ptr: child as *const Element as usize,
                });
            }
            "select" => {
                let mut options = Vec::new();
                collect_options(child, child.attr("disabled").is_some(), &mut options);
                let multiple = child.attr("multiple").is_some();
                // Single-select with nothing marked selected picks
                // the first non-disabled option (HTML rule).
                if !multiple && !options.iter().any(|o| o.selected) {
                    if let Some(first) = options.iter_mut().find(|o| !o.disabled) {
                        first.selected = true;
                    }
                }
                // Single-select: last `selected` attribute wins.
                if !multiple {
                    if let Some(last) = options.iter().rposition(|o| o.selected) {
                        for (i, o) in options.iter_mut().enumerate() {
                            o.selected = i == last;
                        }
                    }
                }
                for o in &mut options {
                    o.default_selected = o.selected;
                }
                let value = options
                    .iter()
                    .find(|o| o.selected)
                    .map(|o| o.value.clone())
                    .unwrap_or_default();
                let cf = constraint_fields(child, ctx.base);
                out.push(OwnedControl {
                    owner: ctx.owner_of(child, ancestor_form),
                    note: None,
                    control: FormControl {
                        kind: ControlKind::Select,
                        input_type: "select".into(),
                        name: child.attr("name").unwrap_or("").to_string(),
                        default_value: value.clone(),
                        value,
                        checked: false,
                        disabled: fieldset_disabled || child.attr("disabled").is_some(),
                        required: child.attr("required").is_some(),
                        readonly: child.attr("readonly").is_some(),
                        multiple,
                        options,
                        pattern: cf.0,
                        min: cf.1,
                        max: cf.2,
                        step: cf.3,
                        minlength: cf.4,
                        maxlength: cf.5,
                        form_action: cf.6,
                        form_method: cf.7,
                        form_enctype: cf.8,
                        form_novalidate: cf.9,
                        label: String::new(),
                        accept: String::new(),
                        file: None,
                        image_click: None,
                        id: child.attr("id").unwrap_or("").to_string(),
                        labels: Vec::new(),
                        default_checked: false,
                        dirty: false,
                        dirname: None,
                        direction: child_dir.clone(),
                    },
                    ptr: child as *const Element as usize,
                });
            }
            "button" => {
                let input_type = child.attr("type").unwrap_or("submit").to_ascii_lowercase();
                let kind = match input_type.as_str() {
                    "button" => ControlKind::Button,
                    "reset" => ControlKind::Reset,
                    // Missing/invalid button type means submit.
                    _ => ControlKind::Submit,
                };
                let cf = constraint_fields(child, ctx.base);
                out.push(OwnedControl {
                    owner: ctx.owner_of(child, ancestor_form),
                    note: None,
                    control: FormControl {
                        kind,
                        input_type,
                        name: child.attr("name").unwrap_or("").to_string(),
                        default_value: child.attr("value").unwrap_or("").to_string(),
                        value: child.attr("value").unwrap_or("").to_string(),
                        checked: false,
                        disabled: fieldset_disabled || child.attr("disabled").is_some(),
                        required: false,
                        readonly: false,
                        multiple: false,
                        options: Vec::new(),
                        pattern: cf.0,
                        min: cf.1,
                        max: cf.2,
                        step: cf.3,
                        minlength: cf.4,
                        maxlength: cf.5,
                        form_action: cf.6,
                        form_method: cf.7,
                        form_enctype: cf.8,
                        form_novalidate: cf.9,
                        label: crate::engine::collapse_ws(&child.text_content()),
                        accept: String::new(),
                        file: None,
                        image_click: None,
                        id: child.attr("id").unwrap_or("").to_string(),
                        labels: Vec::new(),
                        default_checked: false,
                        dirty: false,
                        dirname: None,
                        direction: child_dir.clone(),
                    },
                    ptr: child as *const Element as usize,
                });
            }
            "fieldset" => {
                let disabled_here = child.attr("disabled").is_some();
                if disabled_here {
                    // First legend child stays enabled.
                    let mut legend_seen = false;
                    for grand in &child.children {
                        if let Node::Element(grand) = grand {
                            if grand.tag == "legend" && !legend_seen {
                                legend_seen = true;
                                collect_controls(
                                    grand,
                                    ctx,
                                    fieldset_disabled,
                                    ancestor_form,
                                    &child_dir,
                                    out,
                                );
                            } else {
                                collect_controls(grand, ctx, true, ancestor_form, &child_dir, out);
                            }
                        }
                    }
                } else {
                    collect_controls(
                        child,
                        ctx,
                        fieldset_disabled,
                        ancestor_form,
                        &child_dir,
                        out,
                    );
                }
            }
            "form" => {
                // Nested forms are invalid HTML; browsers ignore
                // the inner tag, its controls belong to the outer.
                // Only a form in the document form list (i.e. not
                // nested) becomes the ancestor owner.
                let ptr = child as *const Element as usize;
                let idx = ctx.form_ptrs.iter().position(|p| *p == ptr);
                collect_controls(
                    child,
                    ctx,
                    fieldset_disabled,
                    idx.or(ancestor_form),
                    &child_dir,
                    out,
                );
            }
            _ => collect_controls(
                child,
                ctx,
                fieldset_disabled,
                ancestor_form,
                &child_dir,
                out,
            ),
        }
    }
}

fn collect_options(el: &Element, group_disabled: bool, out: &mut Vec<SelectOption>) {
    for child in &el.children {
        let Node::Element(child) = child else {
            continue;
        };
        match child.tag.as_str() {
            "option" => {
                let label = crate::engine::collapse_ws(&child.text_content());
                out.push(SelectOption {
                    value: child
                        .attr("value")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| label.clone()),
                    label,
                    selected: child.attr("selected").is_some(),
                    disabled: group_disabled || child.attr("disabled").is_some(),
                    default_selected: child.attr("selected").is_some(),
                });
            }
            "optgroup" => {
                collect_options(
                    child,
                    group_disabled || child.attr("disabled").is_some(),
                    out,
                );
            }
            _ => {}
        }
    }
}

fn is_labelable(el: &Element) -> bool {
    match el.tag.as_str() {
        "textarea" | "select" | "button" => true,
        "input" => el
            .attr("type")
            .map(|t| !t.eq_ignore_ascii_case("hidden"))
            .unwrap_or(true),
        _ => false,
    }
}

/// Label text excluding nested control content (option text,
/// textarea value, button caption are not label text).
fn label_text(el: &Element) -> String {
    fn walk(el: &Element, out: &mut String) {
        for child in &el.children {
            match child {
                Node::Text(t) => {
                    out.push_str(t);
                    out.push(' ');
                }
                Node::Element(c)
                    if !matches!(
                        c.tag.as_str(),
                        "input" | "select" | "textarea" | "button" | "label"
                    ) =>
                {
                    walk(c, out)
                }
                _ => {}
            }
        }
    }
    let mut raw = String::new();
    walk(el, &mut raw);
    crate::engine::collapse_ws(&raw)
}

/// First labelable descendant not inside a nested `<label>`.
fn wrapped_labelable(el: &Element) -> Option<usize> {
    for child in &el.children {
        if let Node::Element(c) = child {
            if c.tag == "label" {
                continue;
            }
            if is_labelable(c) {
                return Some(c as *const Element as usize);
            }
            if let Some(found) = wrapped_labelable(c) {
                return Some(found);
            }
        }
    }
    None
}

/// Map control element identity -> associated label texts, in
/// document order. `for=` resolves to the first element with
/// that id and only labels it if labelable; otherwise the first
/// wrapped labelable descendant is the labeled control.
fn collect_labels(root: &Element) -> std::collections::HashMap<usize, Vec<String>> {
    fn walk_ids<'a>(
        el: &'a Element,
        ids: &mut std::collections::HashMap<String, &'a Element>,
        labels: &mut Vec<&'a Element>,
    ) {
        for child in &el.children {
            if let Node::Element(c) = child {
                if let Some(id) = c.attr("id") {
                    ids.entry(id.to_string()).or_insert(c);
                }
                if c.tag == "label" {
                    labels.push(c);
                }
                walk_ids(c, ids, labels);
            }
        }
    }
    let mut ids = std::collections::HashMap::new();
    let mut labels = Vec::new();
    if let Some(id) = root.attr("id") {
        ids.insert(id.to_string(), root);
    }
    walk_ids(root, &mut ids, &mut labels);
    let mut out: std::collections::HashMap<usize, Vec<String>> = Default::default();
    for label in labels {
        let target = match label.attr("for") {
            Some(id) => ids
                .get(id)
                .filter(|el| is_labelable(el))
                .map(|el| *el as *const Element as usize),
            None => wrapped_labelable(label),
        };
        if let Some(ptr) = target {
            let text = label_text(label);
            if !text.is_empty() {
                out.entry(ptr).or_default().push(text);
            }
        }
    }
    out
}

impl Document {
    /// All forms in the document, in document order, with actions
    /// resolved against the document base URL. Controls are in
    /// document order and include `form=`-associated controls
    /// outside the form element.
    pub fn forms(&self) -> Vec<Form> {
        fn walk_forms<'a>(el: &'a Element, out: &mut Vec<&'a Element>) {
            for child in &el.children {
                if let Node::Element(child) = child {
                    if child.tag == "form" {
                        out.push(child);
                        // Nested form tags are ignored, but a form
                        // inside a nested form's subtree is still
                        // nested; do not descend for more forms.
                        continue;
                    }
                    walk_forms(child, out);
                }
            }
        }
        let mut form_els: Vec<&Element> = Vec::new();
        if self.root.tag == "form" {
            form_els.push(&self.root);
        } else {
            walk_forms(&self.root, &mut form_els);
        }
        let mut form_ids = std::collections::HashMap::new();
        for (i, el) in form_els.iter().enumerate() {
            if let Some(id) = el.attr("id") {
                form_ids.entry(id.to_string()).or_insert(i);
            }
        }
        let form_ptrs: Vec<usize> = form_els
            .iter()
            .map(|el| *el as *const Element as usize)
            .collect();
        let ctx = CollectCtx {
            base: &self.base_url,
            form_ids: &form_ids,
            form_ptrs: &form_ptrs,
        };
        let mut owned: Vec<OwnedControl> = Vec::new();
        // Root itself may be a control in fragment parses; the
        // walk covers descendants, matching previous behavior.
        collect_controls(&self.root, &ctx, false, None, "ltr", &mut owned);
        let labels = collect_labels(&self.root);
        for oc in &mut owned {
            if let Some(texts) = labels.get(&oc.ptr) {
                oc.control.labels = texts.clone();
            }
        }
        form_els
            .iter()
            .enumerate()
            .map(|(i, el)| {
                let mut controls = Vec::new();
                let mut notes = Vec::new();
                for oc in owned.iter().filter(|oc| oc.owner == Some(i)) {
                    if let Some(note) = &oc.note {
                        notes.push(note.clone());
                    }
                    controls.push(oc.control.clone());
                }
                form_from_element(el, &self.base_url, controls, notes)
            })
            .collect()
    }
}

fn form_from_element(
    el: &Element,
    base: &str,
    mut controls: Vec<FormControl>,
    notes: Vec<String>,
) -> Form {
    let method = parse_method(el.attr("method"));
    let enctype = parse_enctype(el.attr("enctype"));
    let action = el
        .attr("action")
        .and_then(|a| resolve_url(base, a))
        .unwrap_or_else(|| base.to_string());
    // Radio groups: last checked attribute in a group wins.
    let mut last_checked: Vec<(String, usize)> = Vec::new();
    for (i, c) in controls.iter().enumerate() {
        if c.kind == ControlKind::Radio && c.checked {
            if let Some(slot) = last_checked.iter_mut().find(|(n, _)| *n == c.name) {
                slot.1 = i;
            } else {
                last_checked.push((c.name.clone(), i));
            }
        }
    }
    for (i, c) in controls.iter_mut().enumerate() {
        if c.kind == ControlKind::Radio && c.checked {
            c.checked = last_checked
                .iter()
                .any(|(n, idx)| *n == c.name && *idx == i);
            c.default_checked = c.checked;
        }
    }
    Form {
        action,
        method,
        enctype,
        name: el.attr("name").unwrap_or("").to_string(),
        id: el.attr("id").unwrap_or("").to_string(),
        novalidate: el.attr("novalidate").is_some(),
        controls,
        notes,
    }
}

impl Form {
    /// Set the value of the first text-like/textarea/hidden
    /// control with `name` (shell editing). Returns false when no
    /// such editable control exists.
    pub fn set_value(&mut self, name: &str, value: &str) -> bool {
        for c in &mut self.controls {
            if c.name == name
                && matches!(
                    c.kind,
                    ControlKind::Text | ControlKind::Textarea | ControlKind::Hidden
                )
            {
                c.value = value.to_string();
                c.dirty = true;
                return true;
            }
        }
        false
    }

    /// Check/uncheck a checkbox, or select a radio by value
    /// (unchecking its group mates).
    pub fn set_checked(&mut self, name: &str, value: Option<&str>, checked: bool) -> bool {
        let mut found = false;
        for c in &mut self.controls {
            if c.name != name {
                continue;
            }
            match c.kind {
                ControlKind::Checkbox => {
                    if value.map(|v| v == c.value).unwrap_or(true) {
                        c.checked = checked;
                        c.dirty = true;
                        found = true;
                    }
                }
                ControlKind::Radio => {
                    if value.map(|v| v == c.value).unwrap_or(false) {
                        c.checked = checked;
                        c.dirty = true;
                        found = true;
                    } else if checked {
                        c.checked = false;
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// Select an option by value on a select control.
    pub fn set_selected(&mut self, name: &str, value: &str) -> bool {
        for c in &mut self.controls {
            if c.name == name && c.kind == ControlKind::Select {
                let mut found = false;
                for o in &mut c.options {
                    if o.value == value && !o.disabled {
                        o.selected = true;
                        found = true;
                    } else if !c.multiple {
                        o.selected = false;
                    }
                }
                if found {
                    c.value = value.to_string();
                    c.dirty = true;
                }
                return found;
            }
        }
        false
    }

    /// HTML form reset: every control returns to its markup
    /// default (value, checkedness, selected options), chosen
    /// files and image click points clear, dirty flags clear.
    /// Disabled controls reset too, as in browsers.
    pub fn reset(&mut self) {
        for c in &mut self.controls {
            c.value = c.default_value.clone();
            c.checked = c.default_checked;
            for o in &mut c.options {
                o.selected = o.default_selected;
            }
            if c.kind == ControlKind::Select {
                c.value = c
                    .options
                    .iter()
                    .find(|o| o.selected)
                    .map(|o| o.value.clone())
                    .unwrap_or_default();
            }
            c.file = None;
            c.image_click = None;
            c.dirty = false;
        }
    }

    /// The submission data set: successful controls only.
    /// `submitter` is the index of the activated submit control,
    /// or `None` for implicit submission (Enter key: no button
    /// entry, matching browsers when no default button applies).
    pub fn entries(&self, submitter: Option<usize>) -> Vec<FormEntry> {
        let mut out = Vec::new();
        for (i, c) in self.controls.iter().enumerate() {
            if c.disabled {
                continue;
            }
            // An unnamed image submitter still contributes bare
            // x/y (HTML rule); every other unnamed control is
            // not successful.
            if c.name.is_empty() && !(c.kind == ControlKind::Image && submitter == Some(i)) {
                continue;
            }
            match c.kind {
                ControlKind::Text | ControlKind::Hidden | ControlKind::Textarea => {
                    out.push(FormEntry {
                        name: c.name.clone(),
                        value: sanitize_value(c),
                        file: None,
                    });
                    if let Some(dirname) = &c.dirname {
                        if c.kind == ControlKind::Textarea
                            || matches!(
                                c.input_type.as_str(),
                                "text" | "search" | "tel" | "url" | "email" | "password"
                            )
                        {
                            out.push(FormEntry {
                                name: dirname.clone(),
                                value: c.direction.clone(),
                                file: None,
                            });
                        }
                    }
                }
                ControlKind::Checkbox | ControlKind::Radio => {
                    if c.checked {
                        out.push(FormEntry {
                            name: c.name.clone(),
                            value: c.value.clone(),
                            file: None,
                        });
                    }
                }
                ControlKind::Select => {
                    for o in &c.options {
                        if o.selected && !o.disabled {
                            out.push(FormEntry {
                                name: c.name.clone(),
                                value: o.value.clone(),
                                file: None,
                            });
                        }
                    }
                }
                ControlKind::Submit => {
                    if submitter == Some(i) {
                        out.push(FormEntry {
                            name: c.name.clone(),
                            value: c.value.clone(),
                            file: None,
                        });
                    }
                }
                ControlKind::File => {
                    let (filename, bytes) = match &c.file {
                        // Only the basename is ever submitted.
                        Some((name, bytes)) => (
                            name.rsplit(['/', '\\']).next().unwrap_or(name).to_string(),
                            bytes.clone(),
                        ),
                        None => (String::new(), Vec::new()),
                    };
                    let ext = filename.rsplit('.').next().unwrap_or("");
                    let content_type = crate::pickers::mime_for_ext(ext)
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    out.push(FormEntry {
                        name: c.name.clone(),
                        value: filename.clone(),
                        file: Some((filename, content_type, bytes)),
                    });
                }
                ControlKind::Image => {
                    if submitter == Some(i) {
                        let (x, y) = c.image_click.unwrap_or((0, 0));
                        let prefix = if c.name.is_empty() {
                            String::new()
                        } else {
                            format!("{}.", c.name)
                        };
                        out.push(FormEntry {
                            name: format!("{prefix}x"),
                            value: x.max(0).to_string(),
                            file: None,
                        });
                        out.push(FormEntry {
                            name: format!("{prefix}y"),
                            value: y.max(0).to_string(),
                            file: None,
                        });
                    }
                }
                ControlKind::Button | ControlKind::Reset | ControlKind::Unsupported => {}
            }
        }
        // Entry-list construction normalizes newlines in every
        // name and value to CRLF (file bytes untouched).
        for e in &mut out {
            e.name = normalize_newlines(&e.name);
            e.value = normalize_newlines(&e.value);
        }
        out
    }

    /// Constraint validation. Returns human-readable problems;
    /// empty means submittable. Barred controls (disabled,
    /// hidden, buttons, readonly text-like) never report, per
    /// HTML. `novalidate` is a submission-time bypass handled
    /// by [`Form::validate_for_submitter`], not here.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        // Radio groups: required is satisfied by any checked
        // member; report once per unsatisfied group.
        let mut radio_groups_done: Vec<String> = Vec::new();
        for c in &self.controls {
            if c.disabled
                || matches!(
                    c.kind,
                    ControlKind::Hidden
                        | ControlKind::Submit
                        | ControlKind::Button
                        | ControlKind::Reset
                        | ControlKind::Image
                        | ControlKind::Unsupported
                )
                || (c.readonly && matches!(c.kind, ControlKind::Text | ControlKind::Textarea))
            {
                continue;
            }
            let display_name = if c.name.is_empty() {
                "(unnamed)"
            } else {
                &c.name
            };
            if c.kind == ControlKind::Radio {
                if c.required && !radio_groups_done.contains(&c.name) {
                    radio_groups_done.push(c.name.clone());
                    let group: Vec<&FormControl> = self
                        .controls
                        .iter()
                        .filter(|o| o.kind == ControlKind::Radio && o.name == c.name && !o.disabled)
                        .collect();
                    if !group.iter().any(|o| o.checked) {
                        problems.push(format!("{display_name} is required"));
                    }
                }
                continue;
            }
            if c.required {
                let empty = match c.kind {
                    ControlKind::Checkbox => !c.checked,
                    ControlKind::Select => {
                        if c.multiple {
                            !c.options.iter().any(|o| o.selected)
                        } else {
                            // ValueMissing when nothing is selected
                            // or the placeholder label option (first
                            // option, empty value) is selected.
                            match c.options.iter().position(|o| o.selected) {
                                None => true,
                                Some(0) => c.options[0].value.is_empty(),
                                Some(_) => false,
                            }
                        }
                    }
                    ControlKind::Text | ControlKind::Textarea => sanitize_value(c).is_empty(),
                    ControlKind::File => c.file.is_none(),
                    _ => false,
                };
                if empty {
                    problems.push(format!("{display_name} is required"));
                    continue;
                }
            }
            if !matches!(c.kind, ControlKind::Text | ControlKind::Textarea) {
                continue;
            }
            // Constraints see the sanitized value (email/url
            // whitespace stripped, invalid number/date empty).
            let sanitized = sanitize_value(c);
            let value = &sanitized;
            if value.is_empty() {
                // Bad input: user typed something unparseable for
                // a number/temporal control. Pristine invalid
                // markup simply sanitizes to empty (no problem
                // beyond required, handled above).
                if c.dirty
                    && !c.value.is_empty()
                    && matches!(
                        c.input_type.as_str(),
                        "number" | "date" | "time" | "datetime-local" | "month" | "week"
                    )
                {
                    problems.push(format!(
                        "{display_name} must be a valid {} value",
                        c.input_type
                    ));
                }
                continue;
            }
            // Length constraints: applicable types only, dirty
            // values only, counted in UTF-16 code units (HTML).
            if c.dirty
                && (c.kind == ControlKind::Textarea
                    || matches!(
                        c.input_type.as_str(),
                        "text" | "search" | "tel" | "url" | "email" | "password"
                    ))
            {
                let len = value.encode_utf16().count();
                if let Some(min) = c.minlength {
                    if len < min {
                        problems.push(format!("{display_name} must be at least {min} characters"));
                    }
                }
                if let Some(max) = c.maxlength {
                    if len > max {
                        problems.push(format!("{display_name} must be at most {max} characters"));
                    }
                }
            }
            if let Some(pattern) = &c.pattern {
                if matches!(
                    c.input_type.as_str(),
                    "text" | "search" | "tel" | "url" | "email" | "password"
                ) {
                    // Implicitly anchored; uncompilable patterns
                    // impose no constraint (HTML rule).
                    if let Ok(re) = crate::regex::Regex::compile(&format!("^(?:{pattern})$"), "") {
                        if !re.is_match(value) {
                            problems
                                .push(format!("{display_name} must match the requested format"));
                        }
                    }
                }
            }
            match c.input_type.as_str() {
                "email" => {
                    let parts: Vec<&str> = if c.multiple {
                        value.split(',').map(str::trim).collect()
                    } else {
                        vec![value.as_str()]
                    };
                    if parts.iter().any(|v| !valid_email(v)) {
                        problems.push(format!("{display_name} must be an email address"));
                    }
                }
                "url" => {
                    if crate::url::parse_absolute(value).is_none() {
                        problems.push(format!("{display_name} must be a URL"));
                    }
                }
                // Color and range values are sanitized into range
                // by construction; they never suffer constraints.
                "color" | "range" => {}
                "number" => {
                    // Sanitized non-empty means valid HTML float.
                    if let Some(n) = parse_html_float(value) {
                        let min = c.min.as_deref().and_then(parse_html_float);
                        check_range_step(
                            &mut problems,
                            display_name,
                            n,
                            min,
                            c.max.as_deref().and_then(parse_html_float),
                            c.step.as_deref(),
                            // Step base: min, else default value,
                            // else 0. Default step is 1.
                            min.or_else(|| parse_html_float(&c.default_value))
                                .unwrap_or(0.0),
                            1.0,
                        );
                    }
                }
                "date" | "time" | "datetime-local" | "month" | "week" => {
                    let ty = c.input_type.as_str();
                    match parse_temporal(ty, value) {
                        Some(n) => {
                            // Default steps: date 1 day, week 1
                            // week (7 in day scalar), month 1,
                            // time/datetime 60 seconds.
                            let def_step = match ty {
                                "date" | "month" => 1.0,
                                "week" => 7.0,
                                _ => 60.0,
                            };
                            // Week step counts weeks; scalar is days.
                            let step_scaled;
                            let step_attr = if ty == "week" {
                                step_scaled = c
                                    .step
                                    .as_deref()
                                    .and_then(parse_html_float)
                                    .map(|v| (v * 7.0).to_string());
                                step_scaled.as_deref().or(c.step.as_deref())
                            } else {
                                c.step.as_deref()
                            };
                            check_range_step(
                                &mut problems,
                                display_name,
                                n,
                                c.min.as_deref().and_then(|v| parse_temporal(ty, v)),
                                c.max.as_deref().and_then(|v| parse_temporal(ty, v)),
                                step_attr,
                                c.min
                                    .as_deref()
                                    .and_then(|v| parse_temporal(ty, v))
                                    .unwrap_or_else(|| default_temporal_base(ty)),
                                def_step,
                            );
                        }
                        None => {}
                    }
                }
                _ => {}
            }
        }
        problems
    }

    /// Validation as submission sees it: empty when the form
    /// has `novalidate` or the submitter has `formnovalidate`.
    pub fn validate_for_submitter(&self, submitter: Option<usize>) -> Vec<String> {
        if self.novalidate
            || submitter
                .and_then(|i| self.controls.get(i))
                .filter(|c| c.is_submitter_candidate())
                .map(|c| c.form_novalidate)
                .unwrap_or(false)
        {
            return Vec::new();
        }
        self.validate()
    }

    /// Build the submission. `boundary` is injectable for tests;
    /// pass `None` for a generated multipart boundary.
    pub fn build_submission(
        &self,
        submitter: Option<usize>,
        boundary: Option<&str>,
    ) -> Result<Submission, String> {
        // Submitter overrides win over the form's own attributes,
        // but only from a real, enabled submit button.
        let submitter = submitter.filter(|i| {
            self.controls
                .get(*i)
                .map(|c| c.is_submitter_candidate())
                .unwrap_or(false)
        });
        let sub = submitter.and_then(|i| self.controls.get(i));
        let method = sub.and_then(|c| c.form_method).unwrap_or(self.method);
        let enctype = sub.and_then(|c| c.form_enctype).unwrap_or(self.enctype);
        let action = sub
            .and_then(|c| c.form_action.as_deref())
            .unwrap_or(&self.action);
        if method == FormMethod::Dialog {
            return Err("method=dialog forms do not submit".into());
        }
        let entries = self.entries(submitter);
        match method {
            FormMethod::Get => Ok(Submission {
                method: FormMethod::Get,
                url: mutate_action_query(action, &encode_urlencoded(&entries)),
                content_type: None,
                body: Vec::new(),
            }),
            FormMethod::Post => {
                let (content_type, body) = match enctype {
                    Enctype::UrlEncoded => (
                        "application/x-www-form-urlencoded".to_string(),
                        encode_urlencoded(&entries).into_bytes(),
                    ),
                    Enctype::TextPlain => (
                        "text/plain".to_string(),
                        encode_text_plain(&entries).into_bytes(),
                    ),
                    Enctype::Multipart => {
                        // A caller-supplied boundary must be a
                        // safe token; anything else (CR/LF/quote
                        // injection) falls back to a generated one.
                        let boundary = boundary
                            .filter(|b| {
                                !b.is_empty()
                                    && b.len() <= 70
                                    && b.bytes().all(|c| {
                                        c.is_ascii_alphanumeric()
                                            || matches!(
                                                c,
                                                b'\''
                                                    | b'('
                                                    | b')'
                                                    | b'+'
                                                    | b'_'
                                                    | b','
                                                    | b'-'
                                                    | b'.'
                                                    | b'/'
                                                    | b':'
                                                    | b'='
                                                    | b'?'
                                                    | b' '
                                            )
                                    })
                            })
                            .map(|b| b.to_string())
                            .unwrap_or_else(generate_boundary);
                        (
                            format!("multipart/form-data; boundary={boundary}"),
                            encode_multipart(&entries, &boundary),
                        )
                    }
                };
                Ok(Submission {
                    method: FormMethod::Post,
                    url: strip_fragment(action),
                    content_type: Some(content_type),
                    body,
                })
            }
            FormMethod::Dialog => unreachable!(),
        }
    }
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

/// application/x-www-form-urlencoded serializer (WHATWG URL):
/// alphanumerics and `* - . _` pass, space becomes `+`, every
/// other byte is percent-encoded. Note `~` is encoded here,
/// unlike RFC 3986.
pub fn encode_urlencoded_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn encode_urlencoded(entries: &[FormEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            format!(
                "{}={}",
                encode_urlencoded_component(&e.name),
                encode_urlencoded_component(&e.value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn encode_text_plain(entries: &[FormEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&e.name);
        out.push('=');
        out.push_str(&e.value);
        out.push_str("\r\n");
    }
    out
}

pub fn encode_multipart(entries: &[FormEntry], boundary: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        // Names cannot contain CR/LF/quote unescaped in the
        // disposition header; percent-escape those bytes.
        let name = e
            .name
            .replace('\r', "%0D")
            .replace('\n', "%0A")
            .replace('"', "%22");
        match &e.file {
            Some((filename, content_type, bytes)) => {
                let filename = filename
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
                    .replace('"', "%22");
                out.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(bytes);
            }
            None => {
                out.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(e.value.as_bytes());
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

fn generate_boundary() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "----CrabbyFormBoundary{:016x}{:08x}",
        nanos,
        std::process::id()
    )
}

/// GET submission: replace the action's query with the encoded
/// data set (fragment is kept, per HTML "mutate action URL").
fn mutate_action_query(action: &str, query: &str) -> String {
    let (before_frag, frag) = match action.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (action, None),
    };
    let base = before_frag.split('?').next().unwrap_or(before_frag);
    let mut out = format!("{base}?{query}");
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).to_string()
}

fn valid_email(v: &str) -> bool {
    // WHATWG email grammar (the spec's willful simplification of
    // RFC 5322): dotted-atom-ish local part, domain labels of
    // 1-63 alphanumerics/hyphens not starting/ending with a
    // hyphen; a dot in the domain is NOT required.
    let Some((local, domain)) = v.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                        | b'-'
                )
        })
        && !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// HTML "valid floating-point number": optional `-`, digits with
/// optional fraction (or `.digits`), optional exponent. No
/// leading `+`, no trailing dot, no hex/inf/nan spellings.
fn parse_html_float(v: &str) -> Option<f64> {
    let b = v.as_bytes();
    let mut i = 0;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    let int_digits = {
        let start = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        i - start
    };
    let mut frac_digits = 0;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        frac_digits = i - start;
        if frac_digits == 0 {
            return None;
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return None;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    if i != b.len() {
        return None;
    }
    v.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn valid_color(v: &str) -> bool {
    let v = v.trim();
    v.len() == 7 && v.starts_with('#') && v[1..].chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Value sanitization browsers apply before submission:
/// invalid color becomes #000000, range clamps/snaps to
/// min/max/step, invalid number becomes empty.
fn sanitize_value(c: &FormControl) -> String {
    match c.input_type.as_str() {
        "color" => {
            if valid_color(&c.value) {
                c.value.trim().to_ascii_lowercase()
            } else {
                "#000000".to_string()
            }
        }
        "range" => {
            let min: f64 = c.min.as_deref().and_then(parse_html_float).unwrap_or(0.0);
            let max: f64 = c
                .max
                .as_deref()
                .and_then(parse_html_float)
                .unwrap_or(100.0)
                .max(min);
            let step: f64 = match c.step.as_deref() {
                Some(v) if v.eq_ignore_ascii_case("any") => 0.0,
                Some(v) => parse_html_float(v).filter(|s| *s > 0.0).unwrap_or(1.0),
                None => 1.0,
            };
            let mut n: f64 = parse_html_float(c.value.trim()).unwrap_or((min + max) / 2.0);
            n = n.clamp(min, max);
            if step > 0.0 {
                n = min + ((n - min) / step).round() * step;
                n = n.clamp(min, max);
            }
            trim_number(n)
        }
        "number" => {
            if parse_html_float(c.value.trim()).is_some() {
                c.value.trim().to_string()
            } else {
                String::new()
            }
        }
        "date" | "time" | "datetime-local" | "month" | "week" => {
            let v = c.value.trim();
            if parse_temporal(&c.input_type, v).is_some() {
                v.to_string()
            } else {
                String::new()
            }
        }
        "email" if c.multiple => c
            .value
            .split(',')
            .map(|part| {
                part.replace(['\r', '\n'], "")
                    .trim_matches(|ch: char| ch.is_ascii_whitespace())
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join(","),
        "email" | "url" => c
            .value
            .replace(['\r', '\n', '\t'], "")
            .trim_matches(|ch: char| ch.is_ascii_whitespace())
            .to_string(),
        "text" | "search" | "tel" | "password" => c.value.replace(['\r', '\n'], ""),
        _ => c.value.clone(),
    }
}

fn trim_number(n: f64) -> String {
    if n == n.trunc() && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        let s = format!("{n:.10}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn check_range_step(
    problems: &mut Vec<String>,
    name: &str,
    n: f64,
    min: Option<f64>,
    max: Option<f64>,
    step_attr: Option<&str>,
    step_base: f64,
    default_step: f64,
) {
    if let Some(min) = min {
        if n < min {
            problems.push(format!("{name} is below its minimum"));
        }
    }
    if let Some(max) = max {
        if n > max {
            problems.push(format!("{name} is above its maximum"));
        }
    }
    let step = match step_attr {
        Some(v) if v.eq_ignore_ascii_case("any") => return,
        // Invalid, zero, or negative step: default step applies.
        Some(v) => Some(
            parse_html_float(v)
                .filter(|s| *s > 0.0)
                .unwrap_or(default_step),
        ),
        None => Some(default_step),
    };
    if let Some(step) = step {
        let k = (n - step_base) / step;
        if (k - k.round()).abs() > 1e-6 {
            problems.push(format!("{name} does not align to its step"));
        }
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm), None for impossible dates.
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || d == 0 || d > 31 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d > dim[(m - 1) as usize] {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Fixed-width digit field (HTML temporal grammar is strict:
/// 4+-digit year, 2-digit month/day/hour/minute/second/week).
fn digits(v: &str, min: usize, max: usize) -> Option<i64> {
    if v.len() < min || v.len() > max || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

fn parse_date(v: &str) -> Option<i64> {
    let mut it = v.split('-');
    let y = digits(it.next()?, 4, 10)?;
    let m = digits(it.next()?, 2, 2)? as u32;
    let d = digits(it.next()?, 2, 2)? as u32;
    if it.next().is_some() || y < 1 {
        return None;
    }
    days_from_civil(y, m, d)
}

fn parse_time_secs(v: &str) -> Option<f64> {
    let mut it = v.split(':');
    let h = digits(it.next()?, 2, 2)?;
    let m = digits(it.next()?, 2, 2)?;
    let s: f64 = match it.next() {
        Some(sec) => {
            let (whole, frac) = match sec.split_once('.') {
                Some((w, f)) => (w, Some(f)),
                None => (sec, None),
            };
            let whole = digits(whole, 2, 2)? as f64;
            match frac {
                Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
                    whole + format!("0.{f}").parse::<f64>().ok()?
                }
                Some(_) => return None,
                None => whole,
            }
        }
        None => 0.0,
    };
    if it.next().is_some() || h > 23 || m > 59 || !(0.0..60.0).contains(&s) {
        return None;
    }
    Some(h as f64 * 3600.0 + m as f64 * 60.0 + s)
}

/// Temporal value as a comparable scalar: date/week in days,
/// month in months, time/datetime-local in seconds.
fn parse_temporal(ty: &str, v: &str) -> Option<f64> {
    let v = v.trim();
    match ty {
        "date" => parse_date(v).map(|d| d as f64),
        "time" => parse_time_secs(v),
        "datetime-local" => {
            let (date, time) = v.split_once(['T', ' '])?;
            Some(parse_date(date)? as f64 * 86400.0 + parse_time_secs(time)?)
        }
        "month" => {
            let (y, m) = v.split_once('-')?;
            let y = digits(y, 4, 10)?;
            let m = digits(m, 2, 2)?;
            if y < 1 || !(1..=12).contains(&m) {
                return None;
            }
            Some((y * 12 + (m - 1)) as f64)
        }
        "week" => {
            // YYYY-Www -> days of that week's Monday. Week 53
            // exists only when Jan 1 is Thursday, or Wednesday
            // in a leap year.
            let (y, w) = v.split_once("-W")?;
            let y = digits(y, 4, 10)?;
            let w = digits(w, 2, 2)?;
            if y < 1 || !(1..=53).contains(&w) {
                return None;
            }
            if w == 53 {
                let jan1 = days_from_civil(y, 1, 1)?;
                let dow = (jan1 + 3).rem_euclid(7); // 0 = Monday
                let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
                if !(dow == 3 || (leap && dow == 2)) {
                    return None;
                }
            }
            // Jan 4 is always in week 1; back up to its Monday.
            let jan4 = days_from_civil(y, 1, 4)?;
            let dow = (jan4 + 3).rem_euclid(7);
            let monday_w1 = jan4 - dow;
            Some((monday_w1 + (w - 1) * 7) as f64)
        }
        _ => None,
    }
}

fn default_temporal_base(ty: &str) -> f64 {
    // HTML step bases: date 1970-01-01, month 1970-01,
    // week Monday of 1970-W01, time/datetime midnight epoch.
    match ty {
        "month" => 1970.0 * 12.0,
        "week" => parse_temporal("week", "1970-W01").unwrap_or(0.0),
        _ => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_html;

    const PAGE: &str = r#"<html><body>
      <form id="search" action="/find?old=1#results" method="get">
        <input type="text" name="q" value="crab files">
        <input type="hidden" name="src" value="web">
        <input type="checkbox" name="exact" checked>
        <input type="checkbox" name="safe" value="yes">
        <input type="radio" name="sort" value="date" checked>
        <input type="radio" name="sort" value="rel" checked>
        <input type="text" name="disabled_field" value="x" disabled>
        <input type="text" value="unnamed">
        <select name="lang">
          <option value="en">English</option>
          <option value="de" selected>Deutsch</option>
        </select>
        <textarea name="notes">
line one
line two</textarea>
        <input type="submit" name="go" value="Search">
        <button type="submit" name="alt" value="2">Alt search</button>
        <input type="reset" name="rst" value="Reset">
      </form>
      <form action="https://example.com/login" method="post">
        <input type="email" name="user" required>
        <input type="password" name="pass" required>
        <input type="file" name="avatar">
        <button>Sign in</button>
      </form>
    </body></html>"#;

    fn doc() -> Document {
        parse_html(PAGE, "https://example.com/app/index.html")
    }

    #[test]
    fn collect_forms_and_controls() {
        let forms = doc().forms();
        assert_eq!(forms.len(), 2);
        let search = &forms[0];
        assert_eq!(search.method, FormMethod::Get);
        assert_eq!(search.action, "https://example.com/find?old=1#results");
        assert_eq!(search.id, "search");
        let login = &forms[1];
        assert_eq!(login.method, FormMethod::Post);
        // File input is a real control now; button without type
        // is submit.
        assert!(login.controls.iter().any(|c| c.kind == ControlKind::File));
        assert!(login
            .controls
            .iter()
            .any(|c| c.kind == ControlKind::Submit && c.label == "Sign in"));
    }

    #[test]
    fn successful_controls_rules() {
        let forms = doc().forms();
        let search = &forms[0];
        let submit_idx = search.controls.iter().position(|c| c.name == "go").unwrap();
        let entries = search.entries(Some(submit_idx));
        let pairs: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("q", "crab files"),
                ("src", "web"),
                ("exact", "on"),
                // safe unchecked: excluded. sort: last checked wins.
                ("sort", "rel"),
                // disabled + unnamed excluded.
                ("lang", "de"),
                ("notes", "line one\r\nline two"),
                ("go", "Search"),
                // alt button not the submitter; reset never.
            ]
        );
        // Implicit submission: no button entry.
        assert!(!search.entries(None).iter().any(|e| e.name == "go"));
    }

    #[test]
    fn get_submission_mutates_query_keeps_fragment() {
        let forms = doc().forms();
        let sub = forms[0].build_submission(None, None).unwrap();
        assert_eq!(sub.method, FormMethod::Get);
        assert!(
            sub.url
                .starts_with("https://example.com/find?q=crab+files&src=web"),
            "{}",
            sub.url
        );
        assert!(sub.url.ends_with("#results"), "{}", sub.url);
        assert!(!sub.url.contains("old=1"));
        assert!(sub.body.is_empty() && sub.content_type.is_none());
    }

    #[test]
    fn post_urlencoded_and_editing() {
        let mut forms = doc().forms();
        let login = &mut forms[1];
        assert_eq!(login.validate().len(), 2); // both required
        assert!(login.set_value("user", "a+b@example.com"));
        assert!(login.set_value("pass", "p@ss word~"));
        assert!(login.validate().is_empty());
        let sub = login.build_submission(None, None).unwrap();
        assert_eq!(sub.method, FormMethod::Post);
        assert_eq!(sub.url, "https://example.com/login");
        assert_eq!(
            sub.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        // ~ is percent-encoded by the urlencoded serializer.
        assert_eq!(
            String::from_utf8(sub.body).unwrap(),
            "user=a%2Bb%40example.com&pass=p%40ss+word%7E&avatar="
        );
    }

    #[test]
    fn multipart_and_text_plain_encoding() {
        let entries = vec![
            FormEntry {
                name: "a".into(),
                value: "1".into(),
                file: None,
            },
            FormEntry {
                name: "b\"x".into(),
                value: "two\r\nlines".into(),
                file: None,
            },
        ];
        let body = encode_multipart(&entries, "BOUNDARY");
        let text = String::from_utf8(body).unwrap();
        assert!(
            text.contains("--BOUNDARY\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n"),
            "{text}"
        );
        assert!(text.contains("name=\"b%22x\""), "{text}");
        assert!(text.ends_with("--BOUNDARY--\r\n"));
        assert_eq!(encode_text_plain(&entries), "a=1\r\nb\"x=two\r\nlines\r\n");
    }

    #[test]
    fn file_input_submits_multipart_part() {
        let doc = parse_html(
            r#"<form method="post" enctype="multipart/form-data" action="/up">
                 <input type="file" name="doc" accept=".png,image/*" required>
                 <input type="submit" name="go" value="Send">
               </form>"#,
            "https://example.com/",
        );
        let mut form = doc.forms().remove(0);
        let file = form
            .controls
            .iter_mut()
            .find(|c| c.kind == ControlKind::File)
            .unwrap();
        assert_eq!(file.accept, ".png,image/*");
        // Required with nothing chosen fails validation.
        assert!(form
            .validate()
            .iter()
            .any(|p| p.contains("doc is required")));
        // Empty file part still submits (HTML rule).
        let sub = form.build_submission(None, Some("B")).unwrap();
        let body = String::from_utf8_lossy(&sub.body);
        assert!(body.contains("name=\"doc\"; filename=\"\""), "{body}");
        // Chosen file: real bytes + content type in the part.
        let file = form
            .controls
            .iter_mut()
            .find(|c| c.kind == ControlKind::File)
            .unwrap();
        file.file = Some(("photo.png".into(), vec![0x89, b'P', b'N', b'G']));
        assert!(form.validate().is_empty());
        let sub = form.build_submission(None, Some("B")).unwrap();
        assert!(sub.body.windows(4).any(|w| w == [0x89, b'P', b'N', b'G']));
        let body = String::from_utf8_lossy(&sub.body);
        assert!(body.contains("filename=\"photo.png\""), "{body}");
        assert!(body.contains("Content-Type: image/png"), "{body}");
        // Urlencoded sends just the file name.
        let entries = form.entries(None);
        assert_eq!(encode_urlencoded(&entries), "doc=photo.png");
    }

    #[test]
    fn fieldset_disabled_first_legend_exception() {
        let html = r#"<form action="/x">
          <fieldset disabled>
            <legend><input name="in_legend" value="1"></legend>
            <input name="in_fieldset" value="2">
          </fieldset>
          <input name="outside" value="3">
        </form>"#;
        let doc = parse_html(html, "https://e.com/");
        let form = &doc.forms()[0];
        let entries = form.entries(None);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["in_legend", "outside"]);
    }

    #[test]
    fn select_defaults_and_multiple() {
        let html = r#"<form action="/x">
          <select name="one"><option>Alpha</option><option value="b">Beta</option></select>
          <select name="many" multiple>
            <option value="1" selected>One</option>
            <option value="2">Two</option>
            <option value="3" selected disabled>Three</option>
          </select>
        </form>"#;
        let doc = parse_html(html, "https://e.com/");
        let mut form = doc.forms().into_iter().next().unwrap();
        let pairs: Vec<(String, String)> = form
            .entries(None)
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect();
        // Option without value uses its text; disabled selected
        // option is not submitted.
        assert_eq!(
            pairs,
            vec![("one".into(), "Alpha".into()), ("many".into(), "1".into())]
        );
        assert!(form.set_selected("one", "b"));
        assert_eq!(form.entries(None)[0].value, "b");
    }

    #[test]
    fn checkbox_radio_editing_and_validation() {
        let mut forms = doc().forms();
        let search = &mut forms[0];
        assert!(search.set_checked("safe", None, true));
        assert!(search.set_checked("sort", Some("date"), true));
        let entries = search.entries(None);
        assert!(entries.iter().any(|e| e.name == "safe" && e.value == "yes"));
        assert!(entries
            .iter()
            .any(|e| e.name == "sort" && e.value == "date"));
        assert!(!entries.iter().any(|e| e.name == "sort" && e.value == "rel"));

        let html = r#"<form action="/x"><input type="email" name="e" value="not-an-email">
          <input type="number" name="n" value="abc"></form>"#;
        let doc = parse_html(html, "https://e.com/");
        // Pristine invalid number sanitizes to empty (no
        // badInput); only the email type mismatch reports.
        let problems = doc.forms()[0].validate();
        assert_eq!(problems.len(), 1, "{problems:?}");
    }

    #[test]
    fn form_attribute_association_and_overrides() {
        let html = r#"<input name="before" value="1" form="f1">
          <form id="f1" action="/a" method="get">
            <input name="inside" value="2">
            <input name="moved" value="3" form="f2">
            <input name="orphan" value="4" form="nope">
            <button name="go" value="x" formaction="/b?z=1" formmethod="post"
                    formenctype="text/plain" formnovalidate>Go</button>
          </form>
          <form id="f2" action="/c" method="post" novalidate>
            <input name="req" required>
          </form>
          <input name="after" value="5" form="f1">"#;
        let doc = parse_html(html, "https://e.com/app/");
        let forms = doc.forms();
        assert_eq!(forms.len(), 2);
        let names: Vec<&str> = forms[0].controls.iter().map(|c| c.name.as_str()).collect();
        // Document order, form= controls included, orphan/moved out.
        assert_eq!(names, vec!["before", "inside", "go", "after"]);
        let names2: Vec<&str> = forms[1].controls.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names2, vec!["moved", "req"]);
        // Submitter overrides: POST text/plain to /b.
        let go = forms[0]
            .controls
            .iter()
            .position(|c| c.name == "go")
            .unwrap();
        let sub = forms[0].build_submission(Some(go), None).unwrap();
        assert_eq!(sub.method, FormMethod::Post);
        assert_eq!(sub.url, "https://e.com/b?z=1");
        assert_eq!(sub.content_type.as_deref(), Some("text/plain"));
        assert!(String::from_utf8(sub.body)
            .unwrap()
            .contains("before=1\r\n"));
        // novalidate form skips validation at submission time.
        assert_eq!(forms[1].validate().len(), 1);
        assert!(forms[1].validate_for_submitter(None).is_empty());
        assert!(forms[0].validate_for_submitter(Some(go)).is_empty());
    }

    #[test]
    fn constraint_validation_depth() {
        let html = r#"<form action="/x">
          <input name="code" pattern="[A-Z]{2}[0-9]{2}" value="ab12">
          <input name="short" minlength="3" maxlength="5" value="ab">
          <input name="n" type="number" min="2" max="10" step="2" value="7">
          <input name="d" type="date" min="2026-01-01" max="2026-12-31" value="2027-02-30">
          <input name="t" type="time" step="900" value="10:07">
          <input name="m" type="email" multiple value="a@b.co, nope">
          <input type="radio" name="pick" value="a" required>
          <input type="radio" name="pick" value="b" checked>
          <input name="ro" required readonly>
          <input name="hid" type="hidden" required>
          <input name="badpattern" pattern="[unclosed" value="anything">
        </form>"#;
        let doc = parse_html(html, "https://e.com/");
        let problems = doc.forms()[0].validate();
        // code pattern, n step, t step, m email = 4. Pristine
        // short (minlength is dirty-only) and invalid date
        // (sanitizes to empty) do not report. Radio group
        // satisfied by b, readonly/hidden barred, bad pattern
        // imposes nothing.
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("code")));
        assert!(problems.iter().any(|p| p.contains("step")));
    }

    #[test]
    fn value_sanitization_on_entries() {
        let html = r#"<form action="/x">
          <input name="c" type="color" value="red">
          <input name="r" type="range" min="0" max="10" step="3" value="8">
          <input name="n" type="number" value="abc">
        </form>"#;
        let doc = parse_html(html, "https://e.com/");
        let entries = doc.forms()[0].entries(None);
        let pairs: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(pairs, vec![("c", "#000000"), ("r", "9"), ("n", "")]);
    }

    #[test]
    fn dialog_method_and_unknown_types() {
        let html = r#"<form method="dialog"><input type="weird" name="w" value="1"></form>"#;
        let doc = parse_html(html, "https://e.com/");
        let form = &doc.forms()[0];
        assert_eq!(form.method, FormMethod::Dialog);
        assert_eq!(form.controls[0].kind, ControlKind::Text);
        assert!(form.build_submission(None, None).is_err());
    }

    fn one_form(html: &str) -> Form {
        parse_html(html, "https://e.com/app/").forms().remove(0)
    }
    fn pairs(f: &Form) -> Vec<(String, String)> {
        f.entries(None)
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect()
    }

    #[test]
    fn spec_email_and_number_grammar() {
        // WHATWG email: no dot required in domain; dots in local ok.
        for ok in ["a@b", ".a..b@c-d.example", "a+b@x.y"] {
            let f = one_form(&format!(
                "<form><input type=email name=e value='{ok}'></form>"
            ));
            assert!(f.validate().is_empty(), "{ok}: {:?}", f.validate());
        }
        for bad in ["a@-b", "a@b-", "a b@c", "a@@c", "@c", "a@", "a@b..c"] {
            let f = one_form(&format!(
                "<form><input type=email name=e value='{bad}'></form>"
            ));
            assert_eq!(f.validate().len(), 1, "{bad}");
        }
        // HTML floating point: no leading +, no trailing dot.
        for (v, ok) in [
            (".5", true),
            ("-1e-5", true),
            ("1.", false),
            ("+1", false),
            ("1e", false),
            ("0x10", false),
            ("inf", false),
        ] {
            let mut f = one_form("<form><input type=number name=n step=any></form>");
            f.set_value("n", v); // user-typed: badInput reported
            assert_eq!(f.validate().is_empty(), ok, "{v}: {:?}", f.validate());
            assert_eq!(pairs(&f)[0].1.is_empty(), !ok, "{v} sanitized");
        }
    }

    #[test]
    fn sanitization_and_required_on_sanitized() {
        let f = one_form(
            "<form><input type=email name=e value='  a@b.co\n'>\
             <input type=text name=t value='a\nb'>\
             <input type=date name=d value='2026-2-3'>\
             <input type=number name=n required value='abc'>\
             <input type=color name=c value='red'>\
             <input type=range name=r min=0 max=5 value='99'></form>",
        );
        // Pristine invalid number/date sanitize to empty: only the
        // required number reports (valueMissing), color/range never.
        let p = f.validate();
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("n is required"));
        assert_eq!(
            pairs(&f),
            vec![
                ("e".into(), "a@b.co".into()),
                ("t".into(), "ab".into()),
                ("d".into(), "".into()),
                ("n".into(), "".into()),
                ("c".into(), "#000000".into()),
                ("r".into(), "5".into()),
            ]
        );
    }

    #[test]
    fn step_fallback_base_and_any_case() {
        // Invalid/zero step falls back to default step 1, base=min.
        let f = one_form(
            "<form><input type=number name=n min=1 step=0 value=2.5>\
             <input type=number name=m step=ANY value=2.5>\
             <input type=number name=k value=3 step=2></form>",
        );
        let p = f.validate();
        // n: (2.5-1) not multiple of 1. k: base is default value 3.
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains('n'));
    }

    #[test]
    fn length_constraints_dirty_and_utf16() {
        let mut f = one_form(
            "<form><input name=a minlength=3 value=ab>\
             <input name=b maxlength=1 value='x\u{1F980}'>\
             <input type=number name=n minlength=9 value=1></form>",
        );
        // Pristine markup values: no tooShort/tooLong; minlength
        // does not apply to number at all.
        assert!(f.validate().is_empty(), "{:?}", f.validate());
        f.set_value("a", "ab");
        f.set_value("b", "x\u{1F980}"); // 3 UTF-16 units > 1
        let p = f.validate();
        assert_eq!(p.len(), 2, "{p:?}");
    }

    #[test]
    fn reset_restores_defaults() {
        let mut f = one_form(
            "<form><input name=t value=orig>\
             <input type=checkbox name=c checked>\
             <input type=radio name=r value=a checked>\
             <input type=radio name=r value=b>\
             <select name=s><option value=1>One<option value=2 selected>Two</select>\
             <textarea name=ta>hello</textarea>\
             <input type=file name=up></form>",
        );
        f.set_value("t", "changed");
        f.set_checked("c", None, false);
        f.set_checked("r", Some("b"), true);
        f.set_selected("s", "1");
        f.set_value("ta", "bye");
        f.controls.iter_mut().find(|c| c.name == "up").unwrap().file =
            Some(("x.png".into(), vec![1]));
        f.reset();
        assert_eq!(
            pairs(&f),
            vec![
                ("t".into(), "orig".into()),
                ("c".into(), "on".into()),
                ("r".into(), "a".into()),
                ("s".into(), "2".into()),
                ("ta".into(), "hello".into()),
                ("up".into(), "".into()),
            ]
        );
        let t = f.controls.iter().find(|c| c.name == "t").unwrap();
        assert_eq!(t.default_value, "orig");
        assert!(!t.dirty);
    }

    #[test]
    fn label_association_for_wrapping_and_hostile() {
        let f = one_form(
            "<form>\
             <label for=a>Email address</label><input id=a name=e type=email>\
             <label>Password <input id=b name=p type=password></label>\
             <label for=a>Second label</label>\
             <label for=ghost>Ghost</label>\
             <div id=dup></div><label for=dup>Not labelable</label><input id=dup name=x>\
             <label for=h>Hidden</label><input id=h name=h type=hidden>\
             <label>Outer <label>Inner <input name=inner></label>\
               <input name=outer></label>\
             <label>Pick <select name=s><option>Alpha</option></select></label>\
             </form>",
        );
        let get = |n: &str| f.controls.iter().find(|c| c.name == n).unwrap();
        assert_eq!(get("e").id, "a");
        assert_eq!(get("e").labels, vec!["Email address", "Second label"]);
        assert_eq!(get("p").labels, vec!["Password"]);
        assert!(
            get("x").labels.is_empty(),
            "first id wins, div not labelable"
        );
        assert!(get("h").labels.is_empty(), "hidden not labelable");
        assert_eq!(get("inner").labels, vec!["Inner"]);
        assert_eq!(get("outer").labels, vec!["Outer"]);
        assert_eq!(get("s").labels, vec!["Pick"]);
    }

    #[test]
    fn dirname_charset_and_entry_newline_normalization() {
        let f = one_form(
            "<form dir=rtl><input name=t value='hi' dirname=t.dir>\
             <input type=hidden name=_charset_>\
             <input type=hidden name=_charset_ value=custom>\
             <input type=checkbox name=c value='a\nb' checked>\
             <select name=s><option value='x\ry' selected>Z</select></form>",
        );
        assert_eq!(
            pairs(&f),
            vec![
                ("t".into(), "hi".into()),
                ("t.dir".into(), "rtl".into()),
                ("_charset_".into(), "UTF-8".into()),
                ("_charset_".into(), "custom".into()),
                ("c".into(), "a\r\nb".into()),
                ("s".into(), "x\r\ny".into()),
            ]
        );
    }

    #[test]
    fn readonly_fieldset_and_barred_rules() {
        let f = one_form(
            "<form><fieldset readonly><input name=a required></fieldset>\
             <input name=b required readonly value=x>\
             <input type=checkbox name=c required readonly>\
             <select name=s required readonly><option value=''>Pick</select></form>",
        );
        // readonly does not propagate from fieldset; readonly text
        // is barred, readonly checkbox/select are not (attr does
        // not apply), placeholder select is valueMissing.
        let p = f.validate();
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(pairs(&f).iter().any(|(n, v)| n == "b" && v == "x"));
    }

    #[test]
    fn invalid_submitter_and_enumerated_attrs() {
        let f = one_form(
            "<form method=' post ' action=/a><input name=q value=1>\
             <button type=button name=btn formmethod=post formaction=/evil>B</button>\
             <input type=' email ' name=e value=not-an-email></form>",
        );
        // Enumerated attrs are not trimmed: method falls back to
        // GET, type falls back to text (no email constraint).
        assert_eq!(f.method, FormMethod::Get);
        assert!(f.validate().is_empty(), "{:?}", f.validate());
        // A type=button "submitter" applies no overrides.
        let btn = f.controls.iter().position(|c| c.name == "btn").unwrap();
        let sub = f.build_submission(Some(btn), None).unwrap();
        assert_eq!(sub.method, FormMethod::Get);
        assert!(sub.url.starts_with("https://e.com/a?"), "{}", sub.url);
    }

    #[test]
    fn temporal_grammar_strict() {
        for (ty, v, ok) in [
            ("date", "2024-02-29", true),
            ("date", "2023-02-29", false),
            ("date", "2026-2-03", false),
            ("time", "23:59:60", false),
            ("time", "9:05", false),
            ("month", "2026-13", false),
            ("week", "2025-W53", false), // 2025 has 52 ISO weeks
            ("week", "2026-W53", true),  // Jan 1 2026 is Thursday
            ("datetime-local", "2026-01-01 10:00", true),
        ] {
            let mut f = one_form(&format!("<form><input type={ty} name=x></form>"));
            f.set_value("x", v);
            assert_eq!(f.validate().is_empty(), ok, "{ty} {v}: {:?}", f.validate());
        }
    }

    #[test]
    fn multipart_filename_basename_and_boundary_guard() {
        let mut f = one_form(
            "<form method=post enctype='multipart/form-data' action=/up>\
             <input type=file name=doc></form>",
        );
        f.controls[0].file = Some(("../../etc/passwd".into(), vec![7]));
        let sub = f.build_submission(None, Some("bad\r\nboundary")).unwrap();
        assert!(
            !sub.content_type.as_deref().unwrap().contains('\r'),
            "{:?}",
            sub.content_type
        );
        let body = String::from_utf8_lossy(&sub.body);
        assert!(body.contains("filename=\"passwd\""), "{body}");
    }
}

/// Submit a form through the engine fetch: GET navigation or
/// POST with the encoded body. Cookies, cache, and redirect
/// method-rewriting all apply as for any navigation.
///
/// This entry point has no document context, so it cannot
/// apply the page's CSP; shell code submitting a real page
/// form must use [`submit_form_from_document`] instead.
pub fn submit_form(
    form: &Form,
    submitter: Option<usize>,
) -> Result<crate::engine::Fetched, crate::engine::FetchError> {
    submit_form_inner(form, submitter, None)
}

/// [`submit_form`] gated by the document's CSP
/// (`form-action`, sandbox `allow-forms`,
/// `upgrade-insecure-requests`) and sending `Origin` on POST.
pub fn submit_form_from_document(
    form: &Form,
    submitter: Option<usize>,
    document: &Document,
) -> Result<crate::engine::Fetched, crate::engine::FetchError> {
    submit_form_inner(form, submitter, Some(document))
}

fn submit_form_inner(
    form: &Form,
    submitter: Option<usize>,
    document: Option<&Document>,
) -> Result<crate::engine::Fetched, crate::engine::FetchError> {
    let problems = form.validate_for_submitter(submitter);
    if !problems.is_empty() {
        return Err(crate::engine::FetchError::Unsupported(format!(
            "form validation failed: {}",
            problems.join("; ")
        )));
    }
    let mut submission = form
        .build_submission(submitter, None)
        .map_err(crate::engine::FetchError::Unsupported)?;
    if let Some(document) = document {
        submission.url = document
            .csp
            .check_form_action(
                &document.source_url,
                &crate::engine::hsts_upgraded_url(&submission.url),
            )
            .map_err(crate::engine::FetchError::Unsupported)?;
    }
    match submission.method {
        FormMethod::Get => match document {
            // Form navigation carries the document as referrer
            // under its policy (rel/referrerpolicy on the form
            // element are not modeled; document policy applies).
            Some(document) => crate::engine::fetch_from_with_policy(
                &submission.url,
                &document.source_url,
                document.referrer_policy,
            ),
            None => crate::engine::fetch(&submission.url),
        },
        FormMethod::Post => {
            let mut request = crate::engine::HttpRequest::post(
                submission
                    .content_type
                    .as_deref()
                    .unwrap_or("application/x-www-form-urlencoded"),
                submission.body,
            );
            match document {
                Some(document) => {
                    request.origin = crate::web_security::origin_of(&document.source_url);
                    request.credentials = crate::engine::CredentialsMode::Include;
                    request.referrer_url = Some(document.source_url.clone());
                    request.referrer_policy = Some(document.referrer_policy);
                    // The submitting document is the navigation
                    // initiator: SameSite (Strict withheld,
                    // Lax grace window) compares against it.
                    crate::engine::fetch_request_from(
                        &submission.url,
                        &request,
                        &document.source_url,
                        document.referrer_policy,
                    )
                }
                None => crate::engine::fetch_request(&submission.url, &request),
            }
        }
        FormMethod::Dialog => Err(crate::engine::FetchError::Unsupported(
            "method=dialog forms do not submit".into(),
        )),
    }
}

#[cfg(test)]
#[test]
fn image_button_submits_click_coordinates() {
    let doc = crate::engine::parse_html(
        "<form action='/go'><input name='q' value='x'>\
         <input type='image' name='pin' alt='Go'>\
         <input type='image' alt='Unnamed'></form>",
        "https://example.com/",
    );
    let mut form = doc.forms().remove(0);
    assert!(
        form.notes.is_empty(),
        "image buttons no longer labeled unsupported: {:?}",
        form.notes
    );
    let pin = form.controls.iter().position(|c| c.name == "pin").unwrap();
    assert_eq!(form.controls[pin].kind, ControlKind::Image);
    assert!(form.controls[pin].is_submitter_candidate());
    form.controls[pin].image_click = Some((12, 34));
    let submission = form.build_submission(Some(pin), None).unwrap();
    assert_eq!(
        submission.url,
        "https://example.com/go?q=x&pin.x=12&pin.y=34"
    );
    // Unnamed image submitter contributes bare x/y.
    let unnamed = form
        .controls
        .iter()
        .rposition(|c| c.kind == ControlKind::Image)
        .unwrap();
    form.controls[unnamed].image_click = Some((3, 4));
    let submission = form.build_submission(Some(unnamed), None).unwrap();
    assert_eq!(submission.url, "https://example.com/go?q=x&x=3&y=4");
    // Not the submitter: no coordinate entries at all.
    let entries = form.entries(None);
    assert!(entries
        .iter()
        .all(|e| !e.name.contains(".x") && e.name != "x"));
    // Keyboard activation (no click) submits 0,0.
    form.controls[pin].image_click = None;
    let submission = form.build_submission(Some(pin), None).unwrap();
    assert!(
        submission.url.contains("pin.x=0&pin.y=0"),
        "{}",
        submission.url
    );
}
