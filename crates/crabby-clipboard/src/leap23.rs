//! Leap-23 depth: OpenAPI document inventory, Kubernetes
//! manifest inventory, Terraform HCL inventory, nginx
//! configuration inventory, chess PGN inventory, and
//! SRT/WebVTT subtitle inventory. All report-only: nothing
//! is executed, applied, deployed, served, played or
//! mutated. None duplicates earlier leaps: Leap-21
//! validates instances against JSON Schema and Leap-22
//! reads GraphQL, neither inventories OpenAPI paths,
//! operations, `$ref`s or security schemes; structured
//! conversion reads YAML generically, not Kubernetes
//! resources/containers/probes/security contexts; Leap-19
//! audits package manifests and Leap-20 lints Dockerfiles,
//! neither parses Terraform blocks/references/pinning;
//! Leap-21 reads systemd/crontab, not nginx blocks; PGN
//! was deferred by Leap-20; and nothing read subtitle cue
//! timing. (GeoJSON, LDIF, robots.txt, LaTeX, Mermaid were
//! left for later.)
//!
//! Privacy, matching Leap-15..22: effective-sensitive
//! entries (stored flag OR re-detection, see
//! [`Entry::is_sensitive`]) are excluded from every history
//! scan with no withheld count reported; per-entry entry
//! points refuse sensitive entries; direct text that looks
//! sensitive is refused (anti-laundering). Beyond that
//! gate, values are never stored: OpenAPI titles/examples/
//! server hosts/external refs, Kubernetes label/annotation/
//! env/ConfigMap values, image registries, ingress hosts
//! and Secret data (a Secret with literal data refuses the
//! input), Terraform attribute values/module sources/
//! provisioner commands, nginx arguments/server names/
//! listen addresses/certificate paths/proxy targets, PGN
//! tag values beyond allowlisted result/ECO shapes, player
//! names and comments, and subtitle cue text/speaker names
//! are counted or shape-classified only. A secret-shaped
//! key/attribute/variable/header name with a non-placeholder
//! literal refuses the whole input. Every report label is
//! re-checked with [`looks_sensitive`] and withheld if it
//! trips.
//!
//! Hostile-input hardening (Leap-13 lesson, #690): history
//! scans charge sensitivity/parse work against byte budgets
//! before scanning; a set sensitive flag excludes in O(1)
//! uncharged; over-long or over-budget entries are skipped
//! unscanned and never included unchecked; census code
//! parses through internal paths after the gate so nothing
//! is sensitivity-scanned twice. Direct text over the scan
//! cap is refused, not truncated. Parsing is iterative
//! (explicit stacks), char-boundary safe, count/depth/token
//! capped, arithmetic checked/saturating, ratios clamped,
//! and there are no pairwise quadratic scans.

use crate::dataquery::{parse_json, DataValue};
use crate::leap22::{bump, fnv1a, is_placeholder_value, safe_label, secret_shaped_key, top_counts};
use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet};

// Hostile-input caps: entries examined/admitted, bytes
// scanned, items listed, and per-format item ceilings.
pub const MAX_LEAP23_ENTRIES: usize = 5_000;
pub const MAX_LEAP23_EXAMINED: usize = 8_192;
pub const MAX_LEAP23_SCAN_BYTES: usize = 64 * 1024;
pub const MAX_LEAP23_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
pub const MAX_LEAP23_PARSE_BYTES: usize = 4 << 20;
pub const MAX_LEAP23_LISTED: usize = 256;
pub const MAX_LEAP23_LINES: usize = 8_192;
pub const MAX_OPENAPI_OPERATIONS: usize = 2_048;
pub const MAX_K8S_DOCUMENTS: usize = 512;
pub const MAX_K8S_CONTAINERS: usize = 2_048;
pub const MAX_TF_BLOCKS: usize = 2_048;
pub const MAX_LEAP23_TOKENS: usize = 32_768;
pub const MAX_NGINX_SERVERS: usize = 512;
pub const MAX_PGN_GAMES: usize = 512;
pub const MAX_SUBTITLE_CUES: usize = 8_192;

/// The single gate every Leap-23 history scan passes
/// through. See module docs for the charging rules.
fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP23_EXAMINED) {
        if out.len() >= MAX_LEAP23_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP23_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP23_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP23_PARSE_BYTES
        {
            continue;
        }
        sensitivity_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        parse_bytes += entry.text.len();
        out.push(entry);
    }
    out
}

fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP23_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP23_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP23_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP23_SCAN_BYTES} byte scan cap"
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP23_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP23_LISTED}"));
    }
    Ok(())
}

fn bump_finding<K: Copy + Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, kind: K) {
    *map.entry(kind).or_insert(0) += 1;
}

fn sorted_findings<K: Copy>(
    map: &HashMap<K, usize>,
    label: fn(K) -> &'static str,
) -> Vec<(K, usize)> {
    let mut items: Vec<(K, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| label(a.0).cmp(label(b.0))));
    items
}

/// A short structural label (kind, type, directive name):
/// ASCII word characters plus `-._/`, length-capped and
/// re-checked, or withheld.
fn structural_label(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
    {
        return None;
    }
    safe_label(trimmed, max_chars)
}

/// Median of a capped sample, `0` when empty. Sorts a copy;
/// callers cap the sample before handing it over.
fn median_u64(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted: Vec<u64> = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn mean_u64(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let total: u128 = values.iter().map(|v| u128::from(*v)).sum();
    (total / values.len() as u128).min(u128::from(u64::MAX)) as u64
}

/// Ratio clamped to a finite `0.0..=1.0`.
fn clamped_ratio(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    let ratio = part as f64 / whole as f64;
    if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Merge `(label, count)` census pairs into a running map.
fn merge_counts(map: &mut HashMap<String, usize>, pairs: &[(String, usize)]) {
    for (label, n) in pairs {
        *map.entry(label.clone()).or_insert(0) += n;
    }
}

fn merge_findings<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, usize>,
    pairs: &[(K, usize)],
) {
    for (kind, n) in pairs {
        *map.entry(*kind).or_insert(0) += n;
    }
}

/// Shared history-census driver: gate, detect, parse,
/// aggregate, and collect capped hits. Sensitive entries
/// never reach `parse` (see [`gated_entries`]).
fn run_census<R, H>(
    history: &History,
    limit: usize,
    looks_like: fn(&str) -> bool,
    parse: fn(&str) -> Result<R, String>,
    mut aggregate: impl FnMut(&R),
    mut make_hit: impl FnMut(&Entry, &R) -> H,
) -> Result<(usize, Vec<H>), String> {
    check_limit(limit)?;
    let mut documents = 0usize;
    let mut hits: Vec<H> = Vec::new();
    for entry in gated_entries(history) {
        if !looks_like(&entry.text) {
            continue;
        }
        let Ok(report) = parse(&entry.text) else {
            continue;
        };
        documents += 1;
        aggregate(&report);
        if hits.len() < limit {
            hits.push(make_hit(entry, &report));
        }
    }
    Ok((documents, hits))
}

/// Shared summary shape: header, detail lines, then the
/// top findings as `label: count`.
fn build_summary<K: Copy>(
    header: String,
    details: Vec<String>,
    findings: &[(K, usize)],
    label: fn(K) -> &'static str,
) -> Vec<String> {
    let mut lines = vec![header];
    lines.extend(details);
    for (kind, n) in findings.iter().take(8) {
        lines.push(format!("  {}: {}", label(*kind), n));
    }
    lines
}

/// Declare a finding-kind enum with its stable labels.
/// Every subsystem reports findings as `(kind, count)`
/// pairs sorted by count then label.
macro_rules! finding_kind {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant),+
        }
        impl $name {
            pub fn label(self) -> &'static str {
                match self {
                    $($name::$variant => $label),+
                }
            }
        }
    };
}

/// The per-entry / direct-text entry points every
/// subsystem shares: both refuse sensitive input before
/// the parser runs (anti-laundering).
macro_rules! report_entry_points {
    ($text_fn:ident, $entry_fn:ident, $parse:ident, $report:ty) => {
        pub fn $text_fn(text: &str) -> Result<$report, String> {
            check_text(text)?;
            $parse(text)
        }
        pub fn $entry_fn(entry: &Entry) -> Result<$report, String> {
            check_entry(entry)?;
            $parse(&entry.text)
        }
    };
}

// ---------------------------------------------------------------- OpenAPI

finding_kind!(OpenApiFindingKind {
    MissingInfo => "missing-info", MissingPaths => "missing-paths", NoOperations => "no-operations",
    UnknownVersion => "unknown-version", MissingOperationId => "missing-operation-id", DuplicateOperationId => "duplicate-operation-id",
    PathParamUndeclared => "path-param-undeclared", PathParamUnused => "path-param-unused", MissingSuccessResponse => "missing-success-response",
    MissingErrorResponse => "missing-error-response", MissingResponseDescription => "missing-response-description", UnresolvedRef => "unresolved-ref",
    ExternalRef => "external-ref", DeprecatedOperation => "deprecated-operation", InsecureServer => "insecure-server",
    NoSecuritySchemes => "no-security-schemes", ApiKeyInQuery => "api-key-in-query", EmptyPathItem => "empty-path-item",
    UnknownPathItemKey => "unknown-path-item-key", ExamplePresent => "example-present",
});

#[derive(Clone, Debug, PartialEq)]
pub struct OpenApiOperation {
    pub method: String,
    pub path: Option<String>,
    pub operation_id: Option<String>,
    pub parameter_count: usize,
    pub response_statuses: Vec<String>,
    pub has_request_body: bool,
    pub deprecated: bool,
    pub security_requirements: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OpenApiReport {
    pub version_kind: String,
    pub title_present: bool,
    pub info_version_present: bool,
    pub path_count: usize,
    pub operation_count: usize,
    pub operations: Vec<OpenApiOperation>,
    pub methods: Vec<(String, usize)>,
    pub parameter_locations: Vec<(String, usize)>,
    pub required_parameters: usize,
    pub response_classes: Vec<(String, usize)>,
    pub media_types: Vec<(String, usize)>,
    pub schema_types: Vec<(String, usize)>,
    pub schema_formats: Vec<(String, usize)>,
    pub component_sections: Vec<(String, usize)>,
    pub security_scheme_types: Vec<(String, usize)>,
    pub server_count: usize,
    pub server_schemes: Vec<(String, usize)>,
    pub tag_count: usize,
    pub ref_count: usize,
    pub resolved_ref_count: usize,
    pub webhook_count: usize,
    pub findings: Vec<(OpenApiFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OpenApiHit {
    pub entry_id: u64,
    pub operation_count: usize,
    pub path_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct OpenApiCensus {
    pub documents: usize,
    pub total_operations: usize,
    pub total_paths: usize,
    pub methods: Vec<(String, usize)>,
    pub findings: Vec<(OpenApiFindingKind, usize)>,
    pub hits: Vec<OpenApiHit>,
}

const OPENAPI_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// A path template safe to report: short segments, no
/// control characters, re-checked as a whole. Template
/// variables (`{id}`) are structural.
fn safe_path_template(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().count() > 160 || raw.chars().any(|c| c.is_control()) {
        return None;
    }
    for segment in raw.split('/') {
        let bare = segment.trim_matches(|c| c == '{' || c == '}');
        if bare.chars().count() > 40 {
            return None;
        }
        // A long hex/base64-looking segment reads as an
        // embedded identifier or token, not a route.
        if bare.len() >= 24
            && bare
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && bare.bytes().any(|b| b.is_ascii_digit())
        {
            return None;
        }
    }
    if looks_sensitive(raw) {
        return None;
    }
    Some(raw.to_string())
}

fn template_variables(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = path;
    while out.len() < 32 {
        let Some(open) = rest.find('{') else { break };
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let name = &rest[open + 1..open + close];
        if !name.is_empty() && name.chars().count() <= 64 {
            out.push(name.to_string());
        }
        rest = &rest[open + close + 1..];
    }
    out
}

fn as_obj(value: &DataValue) -> Option<&Vec<(String, DataValue)>> {
    match value {
        DataValue::Obj(pairs) => Some(pairs),
        _ => None,
    }
}

fn as_arr(value: &DataValue) -> Option<&Vec<DataValue>> {
    match value {
        DataValue::Arr(items) => Some(items),
        _ => None,
    }
}

fn as_str(value: &DataValue) -> Option<&str> {
    match value {
        DataValue::Str(s) => Some(s),
        _ => None,
    }
}

/// Resolve a local JSON Pointer (`#/components/schemas/Pet`)
/// iteratively against `root`. Returns false for external
/// or dangling references; the target is never stored.
fn resolve_local_ref(root: &DataValue, reference: &str) -> bool {
    let Some(pointer) = reference.strip_prefix("#/") else {
        return false;
    };
    let mut current = root;
    for raw_segment in pointer.split('/').take(32) {
        let segment = raw_segment.replace("~1", "/").replace("~0", "~");
        match current {
            DataValue::Obj(_) => match current.get(&segment) {
                Some(next) => current = next,
                None => return false,
            },
            DataValue::Arr(items) => match segment.parse::<usize>() {
                Ok(index) if index < items.len() => current = &items[index],
                _ => return false,
            },
            _ => return false,
        }
    }
    true
}

fn parse_openapi(text: &str) -> Result<OpenApiReport, String> {
    use OpenApiFindingKind as F;
    let outcome = parse_json(text).map_err(|_| "not a JSON OpenAPI document".to_string())?;
    let root = &outcome.value;
    let version_raw = root
        .get("openapi")
        .and_then(as_str)
        .or_else(|| root.get("swagger").and_then(as_str));
    let Some(version_raw) = version_raw else {
        return Err("not an OpenAPI document".into());
    };
    let mut findings: HashMap<OpenApiFindingKind, usize> = HashMap::new();
    let version_kind = if version_raw.starts_with("3.1") {
        "openapi-3.1"
    } else if version_raw.starts_with("3.0") || version_raw == "3" {
        "openapi-3.0"
    } else if version_raw.starts_with("2.0") || version_raw == "2" {
        "swagger-2.0"
    } else {
        bump_finding(&mut findings, F::UnknownVersion);
        "unknown"
    }
    .to_string();

    let info = root.get("info");
    if info.is_none() {
        bump_finding(&mut findings, F::MissingInfo);
    }
    let title_present = info
        .and_then(|v| v.get("title"))
        .and_then(as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let info_version_present = info
        .and_then(|v| v.get("version"))
        .and_then(as_str)
        .is_some_and(|s| !s.trim().is_empty());

    // Whole-document iterative walk: $refs, schema
    // type/format census, example presence, and the
    // secret-shaped example/default refusal. The stack
    // carries the parent key so `{"password": {"example":
    // "..."}}` is caught without storing any value.
    let mut ref_count = 0usize;
    let mut resolved_ref_count = 0usize;
    let mut schema_types: HashMap<String, usize> = HashMap::new();
    let mut schema_formats: HashMap<String, usize> = HashMap::new();
    let mut media_types: HashMap<String, usize> = HashMap::new();
    let mut visits = 0usize;
    let mut stack: Vec<(&DataValue, Option<&str>)> = vec![(root, None)];
    while let Some((value, parent_key)) = stack.pop() {
        visits += 1;
        if visits > 60_000 {
            break;
        }
        match value {
            DataValue::Obj(pairs) => {
                for (key, child) in pairs.iter().take(4_096) {
                    if secret_shaped_key(key) {
                        if let DataValue::Str(s) = child {
                            if !is_placeholder_value(s) {
                                return Err(
                                    "secret-shaped key with a literal value is refused".into()
                                );
                            }
                        }
                    }
                    if matches!(key.as_str(), "example" | "default")
                        && parent_key.is_some_and(secret_shaped_key)
                    {
                        if let DataValue::Str(s) = child {
                            if !is_placeholder_value(s) {
                                return Err(
                                    "secret-shaped key with a literal value is refused".into()
                                );
                            }
                        }
                    }
                    match key.as_str() {
                        "$ref" => {
                            if let Some(reference) = as_str(child) {
                                ref_count += 1;
                                if reference.starts_with('#') {
                                    if resolve_local_ref(root, reference) {
                                        resolved_ref_count += 1;
                                    } else {
                                        bump_finding(&mut findings, F::UnresolvedRef);
                                    }
                                } else {
                                    bump_finding(&mut findings, F::ExternalRef);
                                }
                            }
                        }
                        "type" => {
                            if let Some(kind) = as_str(child) {
                                if let Some(label) = structural_label(kind, 24) {
                                    bump(&mut schema_types, &label);
                                }
                            } else if let Some(items) = as_arr(child) {
                                // 3.1 type arrays: ["string","null"]
                                for item in items.iter().take(8) {
                                    if let Some(kind) = as_str(item) {
                                        if let Some(label) = structural_label(kind, 24) {
                                            bump(&mut schema_types, &label);
                                        }
                                    }
                                }
                            }
                        }
                        "format" => {
                            if let Some(format) = as_str(child) {
                                if let Some(label) = structural_label(format, 32) {
                                    bump(&mut schema_formats, &label);
                                }
                            }
                        }
                        "example" | "examples" => {
                            bump_finding(&mut findings, F::ExamplePresent);
                        }
                        "content" => {
                            if let Some(media) = as_obj(child) {
                                for (media_type, _) in media.iter().take(64) {
                                    if media_type.chars().count() <= 80
                                        && media_type.chars().all(|c| {
                                            c.is_ascii_alphanumeric()
                                                || matches!(
                                                    c,
                                                    '/' | '+' | '-' | '.' | ';' | '=' | ' '
                                                )
                                        })
                                        && !looks_sensitive(media_type)
                                    {
                                        bump(&mut media_types, media_type.trim());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    stack.push((child, Some(key.as_str())));
                }
            }
            DataValue::Arr(items) => {
                for item in items.iter().take(4_096) {
                    stack.push((item, parent_key));
                }
            }
            _ => {}
        }
    }

    // Paths and operations.
    let mut operations: Vec<OpenApiOperation> = Vec::new();
    let mut operation_count = 0usize;
    let mut methods: HashMap<String, usize> = HashMap::new();
    let mut parameter_locations: HashMap<String, usize> = HashMap::new();
    let mut required_parameters = 0usize;
    let mut response_classes: HashMap<String, usize> = HashMap::new();
    let mut operation_ids: HashSet<u64> = HashSet::new();
    let mut truncated = false;
    let paths = root.get("paths").and_then(as_obj);
    if paths.is_none() && root.get("webhooks").is_none() {
        bump_finding(&mut findings, F::MissingPaths);
    }
    let path_count = paths.map(|p| p.len()).unwrap_or(0);
    if let Some(paths) = paths {
        for (path, item) in paths.iter().take(MAX_OPENAPI_OPERATIONS) {
            let Some(item_pairs) = as_obj(item) else {
                continue;
            };
            let template_vars = template_variables(path);
            // Path-level parameters apply to every operation.
            let mut path_params: Vec<(String, String, bool)> = Vec::new();
            let mut saw_operation = false;
            for (key, child) in item_pairs {
                match key.as_str() {
                    "parameters" => {
                        collect_parameters(
                            child,
                            &mut path_params,
                            &mut parameter_locations,
                            &mut required_parameters,
                        );
                    }
                    "$ref" | "summary" | "description" | "servers" => {}
                    method if OPENAPI_METHODS.contains(&method) => {
                        saw_operation = true;
                    }
                    key if key.starts_with("x-") => {}
                    _ => bump_finding(&mut findings, F::UnknownPathItemKey),
                }
            }
            if !saw_operation {
                bump_finding(&mut findings, F::EmptyPathItem);
            }
            for (key, child) in item_pairs {
                if !OPENAPI_METHODS.contains(&key.as_str()) {
                    continue;
                }
                operation_count += 1;
                bump(&mut methods, &key.to_ascii_uppercase());
                let op = child;
                let operation_id = op.get("operationId").and_then(as_str);
                match operation_id {
                    Some(id) => {
                        if !operation_ids.insert(fnv1a(id)) {
                            bump_finding(&mut findings, F::DuplicateOperationId);
                        }
                    }
                    None => bump_finding(&mut findings, F::MissingOperationId),
                }
                let mut params = path_params.clone();
                if let Some(op_params) = op.get("parameters") {
                    collect_parameters(
                        op_params,
                        &mut params,
                        &mut parameter_locations,
                        &mut required_parameters,
                    );
                }
                let declared_path: HashSet<&str> = params
                    .iter()
                    .filter(|(_, location, _)| location == "path")
                    .map(|(name, _, _)| name.as_str())
                    .collect();
                for var in &template_vars {
                    if !declared_path.contains(var.as_str()) {
                        bump_finding(&mut findings, F::PathParamUndeclared);
                    }
                }
                for name in &declared_path {
                    if !template_vars.iter().any(|v| v == name) {
                        bump_finding(&mut findings, F::PathParamUnused);
                    }
                }
                let mut statuses: Vec<String> = Vec::new();
                let mut has_success = false;
                let mut has_error = false;
                if let Some(responses) = op.get("responses").and_then(as_obj) {
                    for (status, response) in responses.iter().take(64) {
                        let class = response_class(status);
                        bump(&mut response_classes, &class);
                        if class == "2xx" {
                            has_success = true;
                        }
                        if matches!(class.as_str(), "4xx" | "5xx" | "default") {
                            has_error = true;
                        }
                        if status.chars().count() <= 8
                            && status.chars().all(|c| c.is_ascii_alphanumeric())
                        {
                            statuses.push(status.clone());
                        }
                        if response.get("description").is_none() && response.get("$ref").is_none() {
                            bump_finding(&mut findings, F::MissingResponseDescription);
                        }
                    }
                }
                statuses.sort();
                statuses.dedup();
                if !has_success {
                    bump_finding(&mut findings, F::MissingSuccessResponse);
                }
                if !has_error {
                    bump_finding(&mut findings, F::MissingErrorResponse);
                }
                let deprecated = matches!(op.get("deprecated"), Some(DataValue::Bool(true)));
                if deprecated {
                    bump_finding(&mut findings, F::DeprecatedOperation);
                }
                if operations.len() < MAX_LEAP23_LISTED {
                    operations.push(OpenApiOperation {
                        method: key.to_ascii_uppercase(),
                        path: safe_path_template(path),
                        operation_id: operation_id.and_then(|id| structural_label(id, 80)),
                        parameter_count: params.len(),
                        response_statuses: statuses,
                        has_request_body: op.get("requestBody").is_some(),
                        deprecated,
                        security_requirements: op
                            .get("security")
                            .and_then(as_arr)
                            .map(|a| a.len())
                            .unwrap_or(0),
                    });
                } else {
                    truncated = true;
                }
            }
        }
    }
    if operation_count == 0 {
        bump_finding(&mut findings, F::NoOperations);
    }

    // Components and security schemes.
    let mut component_sections: HashMap<String, usize> = HashMap::new();
    let mut security_scheme_types: HashMap<String, usize> = HashMap::new();
    if let Some(components) = root.get("components").and_then(as_obj) {
        for (section, child) in components.iter().take(64) {
            let count = as_obj(child).map(|o| o.len()).unwrap_or(0);
            if let Some(label) = structural_label(section, 40) {
                *component_sections.entry(label).or_insert(0) += count;
            }
            if section == "securitySchemes" {
                if let Some(schemes) = as_obj(child) {
                    for (_, scheme) in schemes.iter().take(256) {
                        if let Some(kind) = scheme.get("type").and_then(as_str) {
                            if let Some(label) = structural_label(kind, 24) {
                                bump(&mut security_scheme_types, &label);
                            }
                            if kind == "apiKey"
                                && scheme.get("in").and_then(as_str) == Some("query")
                            {
                                bump_finding(&mut findings, F::ApiKeyInQuery);
                            }
                        }
                    }
                }
            }
        }
    }
    if security_scheme_types.is_empty() && root.get("security").is_none() {
        bump_finding(&mut findings, F::NoSecuritySchemes);
    }

    // Servers: scheme class only, hosts never stored.
    let mut server_schemes: HashMap<String, usize> = HashMap::new();
    let mut server_count = 0usize;
    if let Some(servers) = root.get("servers").and_then(as_arr) {
        server_count = servers.len();
        for server in servers.iter().take(256) {
            let class = match server.get("url").and_then(as_str) {
                Some(url) if url.starts_with("https://") => "https",
                Some(url) if url.starts_with("http://") => {
                    bump_finding(&mut findings, F::InsecureServer);
                    "http"
                }
                Some(url) if url.contains('{') => "templated",
                Some(_) => "relative",
                None => "missing",
            };
            bump(&mut server_schemes, class);
        }
    }
    // Swagger 2.0 host/schemes shape.
    if let Some(schemes) = root.get("schemes").and_then(as_arr) {
        for scheme in schemes.iter().take(16) {
            if let Some(scheme) = as_str(scheme) {
                if scheme == "http" {
                    bump_finding(&mut findings, F::InsecureServer);
                }
                if let Some(label) = structural_label(scheme, 16) {
                    bump(&mut server_schemes, &label);
                }
            }
        }
        if root.get("host").is_some() {
            server_count = server_count.max(1);
        }
    }

    Ok(OpenApiReport {
        version_kind,
        title_present,
        info_version_present,
        path_count,
        operation_count,
        operations,
        methods: top_counts(&methods, 16),
        parameter_locations: top_counts(&parameter_locations, 16),
        required_parameters,
        response_classes: top_counts(&response_classes, 16),
        media_types: top_counts(&media_types, 32),
        schema_types: top_counts(&schema_types, 32),
        schema_formats: top_counts(&schema_formats, 32),
        component_sections: top_counts(&component_sections, 32),
        security_scheme_types: top_counts(&security_scheme_types, 16),
        server_count,
        server_schemes: top_counts(&server_schemes, 16),
        tag_count: root
            .get("tags")
            .and_then(as_arr)
            .map(|a| a.len())
            .unwrap_or(0),
        ref_count,
        resolved_ref_count,
        webhook_count: root
            .get("webhooks")
            .and_then(as_obj)
            .map(|o| o.len())
            .unwrap_or(0),
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

/// Collect `(name, in, required)` triples; names stay
/// transient (only counts and template agreement use them).
fn collect_parameters(
    value: &DataValue,
    out: &mut Vec<(String, String, bool)>,
    locations: &mut HashMap<String, usize>,
    required: &mut usize,
) {
    let Some(items) = as_arr(value) else { return };
    for item in items.iter().take(256) {
        if out.len() >= 512 {
            break;
        }
        let name = item.get("name").and_then(as_str).unwrap_or("");
        let location = item.get("in").and_then(as_str).unwrap_or("unknown");
        let is_required =
            matches!(item.get("required"), Some(DataValue::Bool(true))) || location == "path";
        if is_required {
            *required += 1;
        }
        if let Some(label) = structural_label(location, 16) {
            bump(locations, &label);
        }
        out.push((
            name.chars().take(80).collect(),
            location.to_string(),
            is_required,
        ));
    }
}

fn response_class(status: &str) -> String {
    match status {
        "default" => "default".to_string(),
        s if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{}xx", &s[..1])
        }
        s if s.len() == 3
            && s.as_bytes()[0].is_ascii_digit()
            && s[1..].eq_ignore_ascii_case("xx") =>
        {
            format!("{}xx", &s[..1])
        }
        _ => "other".to_string(),
    }
}

fn looks_like_openapi(text: &str) -> bool {
    let head: String = text.chars().take(4_096).collect();
    head.contains("\"openapi\"") || head.contains("\"swagger\"")
}

report_entry_points!(
    openapi_report_text,
    openapi_report_entry,
    parse_openapi,
    OpenApiReport
);

pub fn openapi_census_history(history: &History, limit: usize) -> Result<OpenApiCensus, String> {
    let mut census = OpenApiCensus::default();
    let mut methods: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<OpenApiFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_openapi,
        parse_openapi,
        |report| {
            census.total_operations += report.operation_count;
            census.total_paths += report.path_count;
            merge_counts(&mut methods, &report.methods);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| OpenApiHit {
            entry_id: entry.id,
            operation_count: report.operation_count,
            path_count: report.path_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.methods = top_counts(&methods, 16);
    census.findings = sorted_findings(&findings, OpenApiFindingKind::label);
    Ok(census)
}

pub fn openapi_summary_lines(report: &OpenApiReport) -> Vec<String> {
    let details = report
        .operations
        .iter()
        .take(16)
        .map(|op| {
            format!(
                "  {} {} ({} params, responses {})",
                op.method,
                op.path.as_deref().unwrap_or("(withheld)"),
                op.parameter_count,
                op.response_statuses.join(",")
            )
        })
        .collect();
    build_summary(
        format!(
            "OpenAPI ({}): {} paths, {} operations, {} refs ({} resolved)",
            report.version_kind,
            report.path_count,
            report.operation_count,
            report.ref_count,
            report.resolved_ref_count
        ),
        details,
        &report.findings,
        OpenApiFindingKind::label,
    )
}

// ------------------------------------------------------------- Kubernetes

finding_kind!(K8sFindingKind {
    MissingKind => "missing-kind", MissingApiVersion => "missing-api-version", MissingName => "missing-name",
    UnknownKind => "unknown-kind", ApiVersionMismatch => "api-version-mismatch", DuplicateDocument => "duplicate-document",
    LatestImageTag => "latest-image-tag", UntaggedImage => "untagged-image", DigestPinnedImage => "digest-pinned-image",
    NoResourceLimits => "no-resource-limits", NoResourceRequests => "no-resource-requests", NoLivenessProbe => "no-liveness-probe",
    NoReadinessProbe => "no-readiness-probe", PrivilegedContainer => "privileged-container", AllowPrivilegeEscalation => "allow-privilege-escalation",
    RunAsNonRootUnset => "run-as-non-root-unset", HostNetwork => "host-network", HostPathVolume => "host-path-volume",
    SecretVolume => "secret-volume", SelectorTemplateMismatch => "selector-template-mismatch", DefaultNamespace => "default-namespace",
    NodePortService => "node-port-service", LoadBalancerService => "load-balancer-service", TabIndent => "tab-indent",
    DuplicateTopLevelKey => "duplicate-top-level-key", EnvLiteralValue => "env-literal-value", ImagePullAlways => "image-pull-always",
    IngressWithoutTls => "ingress-without-tls",
});

#[derive(Clone, Debug, PartialEq)]
pub struct K8sDocument {
    pub kind: Option<String>,
    pub api_version: Option<String>,
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub label_key_count: usize,
    pub annotation_key_count: usize,
    pub container_count: usize,
    pub replicas: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct K8sContainer {
    pub name: Option<String>,
    pub image_name: Option<String>,
    pub image_tag: Option<String>,
    pub digest_pinned: bool,
    pub has_registry: bool,
    pub list_kind: String,
    pub port_count: usize,
    pub env_count: usize,
    pub has_limits: bool,
    pub has_requests: bool,
    pub has_liveness_probe: bool,
    pub has_readiness_probe: bool,
    pub privileged: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct K8sReport {
    pub document_count: usize,
    pub documents: Vec<K8sDocument>,
    pub kinds: Vec<(String, usize)>,
    pub api_versions: Vec<(String, usize)>,
    pub containers: Vec<K8sContainer>,
    pub container_count: usize,
    pub label_keys: Vec<(String, usize)>,
    pub env_names: Vec<(String, usize)>,
    pub volume_types: Vec<(String, usize)>,
    pub service_types: Vec<(String, usize)>,
    pub secret_ref_count: usize,
    pub config_map_ref_count: usize,
    pub findings: Vec<(K8sFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct K8sHit {
    pub entry_id: u64,
    pub document_count: usize,
    pub container_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct K8sCensus {
    pub documents: usize,
    pub total_resources: usize,
    pub total_containers: usize,
    pub kinds: Vec<(String, usize)>,
    pub findings: Vec<(K8sFindingKind, usize)>,
    pub hits: Vec<K8sHit>,
}

/// Expected apiVersion for well-known kinds. `None` from
/// the lookup means the kind is not in the known table
/// (custom resources are legitimate, hence a finding, not
/// an error).
fn expected_api_version(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => &["apps/v1"],
        "Pod"
        | "Service"
        | "ConfigMap"
        | "Secret"
        | "ServiceAccount"
        | "Namespace"
        | "PersistentVolume"
        | "PersistentVolumeClaim"
        | "Endpoints"
        | "Node"
        | "LimitRange"
        | "ResourceQuota"
        | "PodTemplate"
        | "ReplicationController" => &["v1"],
        "Ingress" | "IngressClass" | "NetworkPolicy" => &["networking.k8s.io/v1"],
        "Job" | "CronJob" => &["batch/v1"],
        "HorizontalPodAutoscaler" => &["autoscaling/v2", "autoscaling/v1"],
        "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding" => {
            &["rbac.authorization.k8s.io/v1"]
        }
        "PodDisruptionBudget" => &["policy/v1"],
        "StorageClass" => &["storage.k8s.io/v1"],
        "CustomResourceDefinition" => &["apiextensions.k8s.io/v1"],
        "MutatingWebhookConfiguration" | "ValidatingWebhookConfiguration" => {
            &["admissionregistration.k8s.io/v1"]
        }
        "List" => &["v1"],
        _ => return None,
    })
}

fn yaml_scalar(raw: &str) -> &str {
    let mut value = raw.trim();
    // Inline comment outside quotes (approximation: a
    // space-hash in an unquoted scalar starts a comment).
    if !value.starts_with('"') && !value.starts_with('\'') {
        if let Some(pos) = value.find(" #") {
            value = value[..pos].trim_end();
        }
    }
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

fn yaml_bool(raw: &str) -> Option<bool> {
    match yaml_scalar(raw).to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[derive(Default)]
struct K8sContainerDraft {
    name: Option<String>,
    image: Option<String>,
    list_kind: String,
    port_count: usize,
    env_count: usize,
    has_limits: bool,
    has_requests: bool,
    has_liveness: bool,
    has_readiness: bool,
    privileged: bool,
    allow_escalation: Option<bool>,
    run_as_non_root: Option<bool>,
    pull_always: bool,
}

#[derive(Default)]
struct K8sDocDraft {
    kind: Option<String>,
    api_version: Option<String>,
    name: Option<String>,
    namespace: Option<String>,
    label_keys: Vec<String>,
    annotation_keys: usize,
    replicas: Option<u64>,
    selector_labels: HashMap<String, u64>,
    template_labels: HashMap<String, u64>,
    top_keys: HashSet<String>,
    has_tls: bool,
    is_ingress: bool,
    saw_content: bool,
    /// Pod-level `securityContext.runAsNonRoot`, which
    /// containers inherit (proof19).
    pod_run_as_non_root: Option<bool>,
    containers_run_as_unset: usize,
    containers_run_as_false: usize,
    /// Non-placeholder literal under data/stringData,
    /// recorded regardless of key order; the Secret
    /// refusal is applied at document finish, once
    /// `kind` is known.
    has_literal_data: bool,
}

/// Parse one image reference into (basename, tag,
/// digest-pinned, has-registry). The registry host and
/// digest value are dropped here and never stored.
fn parse_image(raw: &str) -> (Option<String>, Option<String>, bool, bool) {
    let (name_part, digest) = match raw.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (raw, None),
    };
    let digest_pinned = digest.is_some_and(|d| {
        d.strip_prefix("sha256:")
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let last_segment = name_part.rsplit('/').next().unwrap_or(name_part);
    let (basename, tag) = match last_segment.rsplit_once(':') {
        Some((base, tag)) if !tag.is_empty() => (base, Some(tag.to_string())),
        _ => (last_segment, None),
    };
    let first_segment = name_part.split('/').next().unwrap_or("");
    let has_registry = name_part.contains('/')
        && (first_segment.contains('.')
            || first_segment.contains(':')
            || first_segment == "localhost");
    (
        structural_label(basename, 64),
        tag.and_then(|t| structural_label(&t, 64)),
        digest_pinned,
        has_registry,
    )
}

fn parse_k8s(text: &str) -> Result<K8sReport, String> {
    use K8sFindingKind as F;
    let mut findings: HashMap<K8sFindingKind, usize> = HashMap::new();
    let mut documents: Vec<K8sDocument> = Vec::new();
    let mut containers: Vec<K8sContainer> = Vec::new();
    let mut container_count = 0usize;
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut api_versions: HashMap<String, usize> = HashMap::new();
    let mut label_keys: HashMap<String, usize> = HashMap::new();
    let mut env_names: HashMap<String, usize> = HashMap::new();
    let mut volume_types: HashMap<String, usize> = HashMap::new();
    let mut service_types: HashMap<String, usize> = HashMap::new();
    let mut secret_ref_count = 0usize;
    let mut config_map_ref_count = 0usize;
    let mut identities: HashSet<u64> = HashSet::new();
    let mut truncated = false;

    let mut doc = K8sDocDraft::default();
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut container: Option<K8sContainerDraft> = None;
    let mut container_indent = 0usize;
    // Current env entry name (transient) so a following
    // literal `value:` can be checked against it.
    let mut env_name: Option<String> = None;
    let mut env_indent = 0usize;
    // Literal env value seen before its `name:` key
    // (YAML mapping order is arbitrary).
    let mut env_pending_literal = false;

    // Finish the in-progress container, if any.
    macro_rules! finish_container {
        () => {
            if let Some(draft) = container.take() {
                container_count += 1;
                let (image_name, image_tag, digest_pinned, has_registry) =
                    match draft.image.as_deref() {
                        Some(image) => parse_image(image),
                        None => (None, None, false, false),
                    };
                if digest_pinned {
                    bump_finding(&mut findings, F::DigestPinnedImage);
                } else {
                    match image_tag.as_deref() {
                        Some("latest") => bump_finding(&mut findings, F::LatestImageTag),
                        Some(_) => {}
                        None => bump_finding(&mut findings, F::UntaggedImage),
                    }
                }
                if !draft.has_limits {
                    bump_finding(&mut findings, F::NoResourceLimits);
                }
                if !draft.has_requests {
                    bump_finding(&mut findings, F::NoResourceRequests);
                }
                if !draft.has_liveness {
                    bump_finding(&mut findings, F::NoLivenessProbe);
                }
                if !draft.has_readiness {
                    bump_finding(&mut findings, F::NoReadinessProbe);
                }
                if draft.privileged {
                    bump_finding(&mut findings, F::PrivilegedContainer);
                }
                if draft.allow_escalation == Some(true) {
                    bump_finding(&mut findings, F::AllowPrivilegeEscalation);
                }
                // Deferred to document finish: a pod-level
                // securityContext may set this for every
                // container, before or after the list.
                match draft.run_as_non_root {
                    Some(true) => {}
                    Some(false) => doc.containers_run_as_false += 1,
                    None => doc.containers_run_as_unset += 1,
                }
                if draft.pull_always {
                    bump_finding(&mut findings, F::ImagePullAlways);
                }
                if containers.len() < MAX_LEAP23_LISTED {
                    containers.push(K8sContainer {
                        name: draft.name.as_deref().and_then(|n| structural_label(n, 64)),
                        image_name,
                        image_tag,
                        digest_pinned,
                        has_registry,
                        list_kind: draft.list_kind.clone(),
                        port_count: draft.port_count,
                        env_count: draft.env_count,
                        has_limits: draft.has_limits,
                        has_requests: draft.has_requests,
                        has_liveness_probe: draft.has_liveness,
                        has_readiness_probe: draft.has_readiness,
                        privileged: draft.privileged,
                    });
                } else {
                    truncated = true;
                }
            }
        };
    }

    macro_rules! finish_doc {
        () => {
            if doc.kind.as_deref() == Some("Secret") && doc.has_literal_data {
                return Err("Secret manifest with literal data is refused".into());
            }
            finish_container!();
            {
                let mut missing = doc.containers_run_as_false;
                if doc.pod_run_as_non_root != Some(true) {
                    missing += doc.containers_run_as_unset;
                }
                for _ in 0..missing {
                    bump_finding(&mut findings, F::RunAsNonRootUnset);
                }
            }
            if doc.saw_content {
                if documents.len() >= MAX_K8S_DOCUMENTS {
                    truncated = true;
                } else {
                    match doc.kind.as_deref() {
                        None => bump_finding(&mut findings, F::MissingKind),
                        Some(kind) => {
                            bump(&mut kinds, kind);
                            match expected_api_version(kind) {
                                None => bump_finding(&mut findings, F::UnknownKind),
                                Some(expected) => {
                                    if let Some(api) = doc.api_version.as_deref() {
                                        if !expected.contains(&api) {
                                            bump_finding(&mut findings, F::ApiVersionMismatch);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if doc.api_version.is_none() {
                        bump_finding(&mut findings, F::MissingApiVersion);
                    } else if let Some(api) = doc.api_version.as_deref() {
                        bump(&mut api_versions, api);
                    }
                    if doc.name.is_none() && doc.kind.as_deref() != Some("List") {
                        bump_finding(&mut findings, F::MissingName);
                    }
                    if doc.namespace.as_deref() == Some("default") {
                        bump_finding(&mut findings, F::DefaultNamespace);
                    }
                    if doc.is_ingress && !doc.has_tls {
                        bump_finding(&mut findings, F::IngressWithoutTls);
                    }
                    for (key, hash) in &doc.selector_labels {
                        if doc.template_labels.get(key) != Some(hash) {
                            bump_finding(&mut findings, F::SelectorTemplateMismatch);
                        }
                    }
                    let identity = fnv1a(&format!(
                        "{}/{}/{}",
                        doc.kind.as_deref().unwrap_or(""),
                        doc.namespace.as_deref().unwrap_or(""),
                        doc.name.as_deref().unwrap_or("")
                    ));
                    if doc.name.is_some() && !identities.insert(identity) {
                        bump_finding(&mut findings, F::DuplicateDocument);
                    }
                    for key in &doc.label_keys {
                        bump(&mut label_keys, key);
                    }
                    documents.push(K8sDocument {
                        kind: doc.kind.as_deref().and_then(|k| structural_label(k, 64)),
                        api_version: doc
                            .api_version
                            .as_deref()
                            .and_then(|a| structural_label(a, 80)),
                        name: doc.name.as_deref().and_then(|n| structural_label(n, 80)),
                        namespace: doc
                            .namespace
                            .as_deref()
                            .and_then(|n| structural_label(n, 80)),
                        label_key_count: doc.label_keys.len(),
                        annotation_key_count: doc.annotation_keys,
                        container_count: 0, // filled below per doc window
                        replicas: doc.replicas,
                    });
                }
            }
            doc = K8sDocDraft::default();
            stack.clear();
            env_name = None;
            env_pending_literal = false;
        };
    }

    // Container counts per document are tracked by
    // snapshotting the running total at each boundary.
    let mut doc_container_start = 0usize;
    let mut doc_container_counts: Vec<usize> = Vec::new();

    for raw_line in text.lines().take(MAX_LEAP23_LINES) {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed == "---" || trimmed.starts_with("--- ") {
            let before = documents.len();
            finish_doc!();
            if documents.len() > before {
                doc_container_counts.push(container_count - doc_container_start);
            }
            doc_container_start = container_count;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with('\t') || line.contains("\t") && line.trim_start().len() != line.len() {
            bump_finding(&mut findings, F::TabIndent);
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        let (is_item, content, effective_indent) = if let Some(rest) = trimmed.strip_prefix("- ") {
            (true, rest.trim(), indent + 2)
        } else if trimmed == "-" {
            (true, "", indent + 2)
        } else {
            (false, trimmed, indent)
        };
        if content.is_empty() {
            continue;
        }
        // Split `key: value` / `key:`; a colon inside a
        // plain scalar (image:tag on a list item) has no
        // following space and is not a mapping.
        let (key_raw, value_raw) = match content.find(':') {
            Some(pos) if pos + 1 == content.len() || content.as_bytes()[pos + 1] == b' ' => (
                content[..pos].trim().trim_matches('"').trim_matches('\''),
                content[pos + 1..].trim(),
            ),
            _ => {
                // Scalar list item (args, finalizers, ...):
                // counted through its parent only.
                continue;
            }
        };
        if key_raw.is_empty() || key_raw.chars().count() > 128 {
            continue;
        }
        let key = key_raw.to_string();
        let value = yaml_scalar(value_raw);
        doc.saw_content = true;

        while stack
            .last()
            .is_some_and(|(ind, _)| *ind >= effective_indent)
        {
            stack.pop();
        }
        let parent_path: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
        let parent = parent_path.last().copied().unwrap_or("");
        let grandparent = parent_path
            .get(parent_path.len().wrapping_sub(2))
            .copied()
            .unwrap_or("");

        // A new list item at or above the container's
        // indent closes the previous container.
        if is_item && effective_indent <= container_indent && container.is_some() {
            finish_container!();
        }
        if is_item && effective_indent <= env_indent {
            env_name = None;
            env_pending_literal = false;
        }

        let in_container_list = matches!(
            parent,
            "containers" | "initContainers" | "ephemeralContainers"
        ) || container.is_some() && effective_indent > container_indent;
        if is_item
            && matches!(
                parent,
                "containers" | "initContainers" | "ephemeralContainers"
            )
        {
            finish_container!();
            if container_count + containers.len() < MAX_K8S_CONTAINERS + MAX_LEAP23_LISTED {
                container = Some(K8sContainerDraft {
                    list_kind: parent.to_string(),
                    ..Default::default()
                });
                container_indent = effective_indent;
            } else {
                truncated = true;
            }
        }

        // Secret / ConfigMap data: values are never stored;
        // a Secret carrying literal data refuses the input.
        if matches!(parent, "data" | "stringData") && effective_indent > 0 {
            if !is_placeholder_value(value) && !value.is_empty() {
                doc.has_literal_data = true;
                if doc.kind.as_deref() == Some("Secret") {
                    return Err("Secret manifest with literal data is refused".into());
                }
            }
            if secret_shaped_key(&key) && !is_placeholder_value(value) {
                return Err("secret-shaped key with a literal value is refused".into());
            }
        }

        match (parent_path.len(), key.as_str()) {
            (0, "kind") => {
                doc.kind = Some(value.chars().take(64).collect());
                doc.is_ingress = value == "Ingress";
            }
            (0, "apiVersion") => doc.api_version = Some(value.chars().take(80).collect()),
            (0, _) => {
                if !doc.top_keys.insert(key.clone()) {
                    bump_finding(&mut findings, F::DuplicateTopLevelKey);
                }
            }
            _ => {}
        }
        if parent == "metadata" {
            match key.as_str() {
                "name" => doc.name = Some(value.chars().take(80).collect()),
                "namespace" => doc.namespace = Some(value.chars().take(80).collect()),
                _ => {}
            }
        }
        if parent == "labels" {
            if let Some(label) = structural_label(&key, 80) {
                if doc.label_keys.len() < 256 {
                    doc.label_keys.push(label);
                }
            }
            // Selector vs template agreement is compared
            // through one-way hashes; values never stored.
            if grandparent == "matchLabels" || parent_path.contains(&"matchLabels") {
                doc.selector_labels.insert(key.clone(), fnv1a(value));
            }
            if parent_path.contains(&"template") {
                doc.template_labels.insert(key.clone(), fnv1a(value));
            }
        }
        if parent == "matchLabels" {
            doc.selector_labels.insert(key.clone(), fnv1a(value));
        }
        if parent == "annotations" {
            doc.annotation_keys += 1;
            if secret_shaped_key(&key) && !is_placeholder_value(value) {
                return Err("secret-shaped key with a literal value is refused".into());
            }
        }
        if key == "replicas" {
            if let Ok(n) = value.parse::<u64>() {
                doc.replicas = Some(n.min(1_000_000));
            }
        }
        if key == "tls" && parent == "spec" {
            doc.has_tls = true;
        }
        if matches!(key.as_str(), "hostNetwork" | "hostPID" | "hostIPC")
            && yaml_bool(value) == Some(true)
        {
            bump_finding(&mut findings, F::HostNetwork);
        }
        if key == "type" && parent == "spec" && doc.kind.as_deref() == Some("Service") {
            if let Some(label) = structural_label(value, 32) {
                match label.as_str() {
                    "NodePort" => bump_finding(&mut findings, F::NodePortService),
                    "LoadBalancer" => bump_finding(&mut findings, F::LoadBalancerService),
                    _ => {}
                }
                bump(&mut service_types, &label);
            }
        }
        if parent == "volumes" || grandparent == "volumes" {
            if matches!(
                key.as_str(),
                "hostPath"
                    | "emptyDir"
                    | "secret"
                    | "configMap"
                    | "persistentVolumeClaim"
                    | "projected"
                    | "downwardAPI"
                    | "csi"
                    | "nfs"
                    | "awsElasticBlockStore"
                    | "gcePersistentDisk"
            ) {
                bump(&mut volume_types, &key);
                if key == "hostPath" {
                    bump_finding(&mut findings, F::HostPathVolume);
                }
                if key == "secret" {
                    bump_finding(&mut findings, F::SecretVolume);
                }
            }
        }
        match key.as_str() {
            "secretKeyRef" | "secretRef" => secret_ref_count += 1,
            "configMapKeyRef" | "configMapRef" => config_map_ref_count += 1,
            _ => {}
        }

        // Env entries: name first, then value/valueFrom.
        if parent == "env" && key == "name" {
            if env_pending_literal && secret_shaped_key(value) {
                return Err("secret-shaped env var with a literal value is refused".into());
            }
            env_name = Some(value.chars().take(80).collect());
            env_indent = effective_indent;
            if let Some(label) = structural_label(value, 80) {
                bump(&mut env_names, &label);
            }
            if let Some(draft) = container.as_mut() {
                draft.env_count += 1;
            }
        }
        if parent == "env" && key == "value" {
            bump_finding(&mut findings, F::EnvLiteralValue);
            if !is_placeholder_value(value) && !value.is_empty() {
                env_pending_literal = true;
                env_indent = effective_indent;
            }
            if let Some(name) = env_name.as_deref() {
                if secret_shaped_key(name) && !is_placeholder_value(value) {
                    return Err("secret-shaped env var with a literal value is refused".into());
                }
            }
        }

        if key == "runAsNonRoot" && parent == "securityContext" && !in_container_list {
            doc.pod_run_as_non_root = yaml_bool(value);
        }
        if in_container_list {
            if let Some(draft) = container.as_mut() {
                match key.as_str() {
                    "name" if parent.ends_with("ontainers") => {
                        draft.name = Some(value.chars().take(64).collect());
                    }
                    "image" => draft.image = Some(value.chars().take(256).collect()),
                    "imagePullPolicy" => draft.pull_always = value == "Always",
                    "containerPort" => draft.port_count += 1,
                    "limits" if parent == "resources" => draft.has_limits = true,
                    "requests" if parent == "resources" => draft.has_requests = true,
                    "livenessProbe" => draft.has_liveness = true,
                    "readinessProbe" => draft.has_readiness = true,
                    "privileged" => {
                        draft.privileged = yaml_bool(value) == Some(true);
                    }
                    "allowPrivilegeEscalation" => {
                        draft.allow_escalation = yaml_bool(value);
                    }
                    "runAsNonRoot" => draft.run_as_non_root = yaml_bool(value),
                    _ => {}
                }
            }
        }

        stack.push((effective_indent, key));
        if stack.len() > 64 {
            stack.remove(0);
        }
    }
    let before = documents.len();
    finish_doc!();
    if documents.len() > before {
        doc_container_counts.push(container_count - doc_container_start);
    }
    for (document, count) in documents.iter_mut().zip(doc_container_counts.iter()) {
        document.container_count = *count;
    }

    if documents.is_empty() {
        return Err("not a Kubernetes manifest".into());
    }
    Ok(K8sReport {
        document_count: documents.len(),
        documents,
        kinds: top_counts(&kinds, 32),
        api_versions: top_counts(&api_versions, 32),
        containers,
        container_count,
        label_keys: top_counts(&label_keys, 32),
        env_names: top_counts(&env_names, 32),
        volume_types: top_counts(&volume_types, 32),
        service_types: top_counts(&service_types, 16),
        secret_ref_count,
        config_map_ref_count,
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

fn looks_like_k8s(text: &str) -> bool {
    text.lines()
        .take(64)
        .any(|line| line.trim_start().starts_with("apiVersion:"))
        && text
            .lines()
            .take(64)
            .any(|line| line.trim_start().starts_with("kind:"))
}

report_entry_points!(k8s_report_text, k8s_report_entry, parse_k8s, K8sReport);

pub fn k8s_census_history(history: &History, limit: usize) -> Result<K8sCensus, String> {
    let mut census = K8sCensus::default();
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<K8sFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_k8s,
        parse_k8s,
        |report| {
            census.total_resources += report.document_count;
            census.total_containers += report.container_count;
            merge_counts(&mut kinds, &report.kinds);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| K8sHit {
            entry_id: entry.id,
            document_count: report.document_count,
            container_count: report.container_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.kinds = top_counts(&kinds, 32);
    census.findings = sorted_findings(&findings, K8sFindingKind::label);
    Ok(census)
}

pub fn k8s_summary_lines(report: &K8sReport) -> Vec<String> {
    let details = report
        .documents
        .iter()
        .take(16)
        .map(|document| {
            format!(
                "  {}/{} {} ({} containers)",
                document.api_version.as_deref().unwrap_or("(withheld)"),
                document.kind.as_deref().unwrap_or("(withheld)"),
                document.name.as_deref().unwrap_or("(withheld)"),
                document.container_count
            )
        })
        .collect();
    build_summary(
        format!(
            "Kubernetes: {} documents, {} containers",
            report.document_count, report.container_count
        ),
        details,
        &report.findings,
        K8sFindingKind::label,
    )
}

// -------------------------------------------------------------- Terraform

finding_kind!(TfFindingKind {
    MissingRequiredVersion => "missing-required-version", UnpinnedProviderVersion => "unpinned-provider-version", NoBackend => "no-backend",
    ProvisionerUsed => "provisioner-used", LocalExecProvisioner => "local-exec-provisioner", VariableNoType => "variable-no-type",
    VariableNoDefault => "variable-no-default", SensitiveVariable => "sensitive-variable", SensitiveOutput => "sensitive-output",
    InterpolationOnly => "interpolation-only", DeprecatedProviderVersion => "deprecated-provider-version", DuplicateResource => "duplicate-resource",
    CountAndForEach => "count-and-for-each", PreventDestroy => "prevent-destroy", IgnoreChanges => "ignore-changes",
    HardcodedRegion => "hardcoded-region", ModuleSourceUnpinned => "module-source-unpinned", DynamicBlock => "dynamic-block",
    UnbalancedBraces => "unbalanced-braces", HeredocUsed => "heredoc-used",
});

#[derive(Clone, Debug, PartialEq)]
pub struct TfBlock {
    pub block_kind: String,
    pub label: Option<String>,
    pub name: Option<String>,
    pub attribute_count: usize,
    pub nested_block_count: usize,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TfReport {
    pub block_count: usize,
    pub blocks: Vec<TfBlock>,
    pub block_kinds: Vec<(String, usize)>,
    pub resource_types: Vec<(String, usize)>,
    pub data_types: Vec<(String, usize)>,
    pub attribute_names: Vec<(String, usize)>,
    pub value_shapes: Vec<(String, usize)>,
    pub reference_roots: Vec<(String, usize)>,
    pub functions: Vec<(String, usize)>,
    pub backends: Vec<(String, usize)>,
    pub variable_count: usize,
    pub output_count: usize,
    pub interpolation_count: usize,
    pub findings: Vec<(TfFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TfHit {
    pub entry_id: u64,
    pub block_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct TfCensus {
    pub documents: usize,
    pub total_blocks: usize,
    pub resource_types: Vec<(String, usize)>,
    pub findings: Vec<(TfFindingKind, usize)>,
    pub hits: Vec<TfHit>,
}

#[derive(Clone, Debug, PartialEq)]
enum TfTok {
    Ident(String),
    Str(String),
    Number,
    Sym(char),
    Heredoc,
}

#[derive(Clone, Debug)]
struct TfToken {
    tok: TfTok,
    line: usize,
}

/// Bounded HCL tokenizer. Comments are dropped; heredoc
/// bodies are skipped wholesale (counted, never kept);
/// string contents are capped.
fn tokenize_tf(text: &str) -> Result<Vec<TfToken>, String> {
    let chars: Vec<char> = text.chars().take(256 * 1024).collect();
    let mut tokens: Vec<TfToken> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let push = |tokens: &mut Vec<TfToken>, tok: TfTok, line: usize| -> Result<(), String> {
        if tokens.len() >= MAX_LEAP23_TOKENS {
            return Err("document exceeds token cap".into());
        }
        tokens.push(TfToken { tok, line });
        Ok(())
    };
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' || (c == '/' && chars.get(i + 1) == Some(&'/')) {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars[i] == '\n' {
                    line += 1;
                }
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment".into());
            }
            continue;
        }
        if c == '<' && chars.get(i + 1) == Some(&'<') {
            // Heredoc: <<[-]MARKER ... MARKER on its own line.
            let mut j = i + 2;
            if chars.get(j) == Some(&'-') {
                j += 1;
            }
            while chars.get(j).is_some_and(|c| *c == ' ' || *c == '\t') {
                j += 1;
            }
            let start = j;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                j += 1;
            }
            let marker: String = chars[start..j].iter().collect();
            if marker.is_empty() {
                push(&mut tokens, TfTok::Sym('<'), line)?;
                i += 1;
                continue;
            }
            push(&mut tokens, TfTok::Heredoc, line)?;
            // Skip to end of the opening line, then whole
            // lines until the marker line.
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            loop {
                if i >= chars.len() {
                    break;
                }
                i += 1; // newline
                line += 1;
                let line_start = i;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                let text_line: String = chars[line_start..i].iter().collect();
                if text_line.trim() == marker {
                    break;
                }
            }
            continue;
        }
        if c == '"' {
            i += 1;
            let mut content = String::new();
            let mut closed = false;
            while i < chars.len() {
                match chars[i] {
                    '\\' if i + 1 < chars.len() => {
                        if content.chars().count() < 512 {
                            content.push(chars[i + 1]);
                        }
                        i += 2;
                    }
                    '"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    '\n' => break,
                    other => {
                        if content.chars().count() < 512 {
                            content.push(other);
                        }
                        i += 1;
                    }
                }
            }
            if !closed {
                return Err("unterminated string".into());
            }
            push(&mut tokens, TfTok::Str(content), line)?;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            push(&mut tokens, TfTok::Ident(ident), line)?;
            continue;
        }
        if c.is_ascii_digit() {
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
            {
                i += 1;
            }
            push(&mut tokens, TfTok::Number, line)?;
            continue;
        }
        push(&mut tokens, TfTok::Sym(c), line)?;
        i += 1;
    }
    Ok(tokens)
}

/// Classify a version constraint string by shape only.
fn version_constraint_shape(raw: &str) -> &'static str {
    let v = raw.trim();
    if v.is_empty() || v == "*" || v.eq_ignore_ascii_case("latest") {
        return "unpinned";
    }
    if v.starts_with("~>") {
        return "pessimistic";
    }
    if v.contains(">=") || v.contains("<=") || v.contains('>') || v.contains('<') {
        return "range";
    }
    if v.contains('x') || v.contains('*') {
        return "wildcard";
    }
    "exact"
}

struct TfBlockDraft {
    kind: String,
    label: Option<String>,
    name: Option<String>,
    attribute_count: usize,
    nested_block_count: usize,
    line: usize,
    has_count: bool,
    has_for_each: bool,
    has_type: bool,
    has_default: bool,
    has_sensitive_true: bool,
    top_level: bool,
}

fn parse_tf(text: &str) -> Result<TfReport, String> {
    use TfFindingKind as F;
    let tokens = tokenize_tf(text)?;
    let mut findings: HashMap<TfFindingKind, usize> = HashMap::new();
    let mut blocks: Vec<TfBlock> = Vec::new();
    let mut block_count = 0usize;
    let mut block_kinds: HashMap<String, usize> = HashMap::new();
    let mut resource_types: HashMap<String, usize> = HashMap::new();
    let mut data_types: HashMap<String, usize> = HashMap::new();
    let mut attribute_names: HashMap<String, usize> = HashMap::new();
    let mut value_shapes: HashMap<String, usize> = HashMap::new();
    let mut reference_roots: HashMap<String, usize> = HashMap::new();
    let mut functions: HashMap<String, usize> = HashMap::new();
    let mut backends: HashMap<String, usize> = HashMap::new();
    let mut variable_count = 0usize;
    let mut output_count = 0usize;
    let mut interpolation_count = 0usize;
    let mut identities: HashSet<u64> = HashSet::new();
    let mut saw_terraform_block = false;
    let mut saw_required_version = false;
    let mut saw_backend = false;
    let mut truncated = false;

    let mut stack: Vec<TfBlockDraft> = Vec::new();
    let mut i = 0usize;

    macro_rules! finish_block {
        ($draft:expr) => {{
            let draft = $draft;
            if draft.has_count && draft.has_for_each {
                bump_finding(&mut findings, F::CountAndForEach);
            }
            if draft.top_level {
                match draft.kind.as_str() {
                    "variable" => {
                        variable_count += 1;
                        if !draft.has_type {
                            bump_finding(&mut findings, F::VariableNoType);
                        }
                        if !draft.has_default {
                            bump_finding(&mut findings, F::VariableNoDefault);
                        }
                        if draft.has_sensitive_true {
                            bump_finding(&mut findings, F::SensitiveVariable);
                        }
                    }
                    "output" => {
                        output_count += 1;
                        if draft.has_sensitive_true {
                            bump_finding(&mut findings, F::SensitiveOutput);
                        }
                    }
                    _ => {}
                }
            }
            if blocks.len() < MAX_LEAP23_LISTED {
                blocks.push(TfBlock {
                    block_kind: draft.kind.clone(),
                    label: draft.label.as_deref().and_then(|l| structural_label(l, 80)),
                    name: draft.name.as_deref().and_then(|n| structural_label(n, 80)),
                    attribute_count: draft.attribute_count,
                    nested_block_count: draft.nested_block_count,
                    line: draft.line,
                });
            } else {
                truncated = true;
            }
        }};
    }

    while i < tokens.len() {
        let token = &tokens[i];
        match &token.tok {
            TfTok::Sym('}') => {
                match stack.pop() {
                    Some(draft) => finish_block!(draft),
                    None => bump_finding(&mut findings, F::UnbalancedBraces),
                }
                i += 1;
            }
            TfTok::Ident(ident) => {
                let next = tokens.get(i + 1).map(|t| &t.tok);
                if next == Some(&TfTok::Sym('=')) {
                    // Attribute: value tokens run to the end
                    // of the logical line, following bracket
                    // balance across lines.
                    let attr_name = ident.clone();
                    let attr_line = token.line;
                    let mut j = i + 2;
                    let mut balance = 0i64;
                    let mut value_tokens: Vec<&TfToken> = Vec::new();
                    while j < tokens.len() {
                        let t = &tokens[j];
                        match &t.tok {
                            TfTok::Sym('[') | TfTok::Sym('(') | TfTok::Sym('{') => {
                                balance += 1;
                            }
                            TfTok::Sym(']') | TfTok::Sym(')') => balance -= 1,
                            TfTok::Sym('}') => {
                                if balance == 0 {
                                    break;
                                }
                                balance -= 1;
                            }
                            _ => {}
                        }
                        if balance == 0
                            && t.line > attr_line
                            && !matches!(
                                value_tokens.last().map(|p: &&TfToken| &p.tok),
                                Some(TfTok::Sym(',')) | Some(TfTok::Sym('.'))
                            )
                        {
                            break;
                        }
                        if value_tokens.len() < 4_096 {
                            value_tokens.push(t);
                        }
                        j += 1;
                        if balance < 0 {
                            break;
                        }
                    }
                    // Shape + secret + reference analysis.
                    let shape = match value_tokens.first().map(|t| &t.tok) {
                        Some(TfTok::Str(_)) => "quoted",
                        Some(TfTok::Number) => "integer",
                        Some(TfTok::Heredoc) => {
                            bump_finding(&mut findings, F::HeredocUsed);
                            "heredoc"
                        }
                        Some(TfTok::Sym('[')) => "list",
                        Some(TfTok::Sym('{')) => "object",
                        Some(TfTok::Ident(name)) if matches!(name.as_str(), "true" | "false") => {
                            "boolean"
                        }
                        Some(TfTok::Ident(_)) => "reference",
                        _ => "text",
                    };
                    bump(&mut value_shapes, shape);
                    if let Some(label) = structural_label(&attr_name, 80) {
                        bump(&mut attribute_names, &label);
                    }
                    let parent_kind = stack.last().map(|d| d.kind.clone()).unwrap_or_default();
                    let parent_label = stack.last().and_then(|d| d.label.clone());
                    // Literal string value, when the whole
                    // value is one string.
                    let literal = match value_tokens.as_slice() {
                        [only] => match &only.tok {
                            TfTok::Str(s) => Some(s.clone()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if secret_shaped_key(&attr_name) {
                        if let Some(value) = literal.as_deref() {
                            if !is_placeholder_value(value) && !value.contains("${") {
                                return Err(
                                    "secret-shaped attribute with a literal value is refused"
                                        .into(),
                                );
                            }
                        }
                    }
                    if matches!(parent_kind.as_str(), "variable" | "output")
                        && matches!(attr_name.as_str(), "default" | "value")
                        && parent_label.as_deref().is_some_and(secret_shaped_key)
                    {
                        if let Some(value) = literal.as_deref() {
                            if !is_placeholder_value(value) && !value.contains("${") {
                                return Err(
                                    "secret-shaped variable with a literal value is refused".into(),
                                );
                            }
                        }
                    }
                    if let Some(value) = literal.as_deref() {
                        if value.starts_with("${") && value.ends_with('}') {
                            bump_finding(&mut findings, F::InterpolationOnly);
                        }
                        match attr_name.as_str() {
                            "required_version" => {
                                saw_required_version = true;
                                if version_constraint_shape(value) == "unpinned" {
                                    bump_finding(&mut findings, F::UnpinnedProviderVersion);
                                }
                            }
                            "version" if parent_kind == "provider" => {
                                bump_finding(&mut findings, F::DeprecatedProviderVersion);
                            }
                            "region" if parent_kind == "provider" => {
                                bump_finding(&mut findings, F::HardcodedRegion);
                            }
                            "source" if parent_kind == "module" => {
                                let pinned = value.contains("?ref=")
                                    || value.contains("&ref=")
                                    || !value.contains("://")
                                        && !value.starts_with("git@")
                                        && !value.contains(".git");
                                if !pinned {
                                    bump_finding(&mut findings, F::ModuleSourceUnpinned);
                                }
                            }
                            _ => {}
                        }
                    }
                    // required_providers entries: scan the
                    // object value for a version constraint.
                    if parent_kind == "required_providers" {
                        let mut saw_version = false;
                        let mut k = 0usize;
                        while k + 2 < value_tokens.len() {
                            if let (TfTok::Ident(name), TfTok::Sym('='), TfTok::Str(v)) = (
                                &value_tokens[k].tok,
                                &value_tokens[k + 1].tok,
                                &value_tokens[k + 2].tok,
                            ) {
                                if name == "version" {
                                    saw_version = true;
                                    if version_constraint_shape(v) == "unpinned" {
                                        bump_finding(&mut findings, F::UnpinnedProviderVersion);
                                    }
                                }
                            }
                            k += 1;
                        }
                        if !saw_version {
                            bump_finding(&mut findings, F::UnpinnedProviderVersion);
                        }
                    }
                    // References and function calls in the
                    // value expression.
                    let mut k = 0usize;
                    while k < value_tokens.len() {
                        if let TfTok::Ident(name) = &value_tokens[k].tok {
                            let chain_head =
                                k == 0 || !matches!(value_tokens[k - 1].tok, TfTok::Sym('.'));
                            match value_tokens.get(k + 1).map(|t| &t.tok) {
                                Some(TfTok::Sym('(')) => {
                                    if let Some(label) = structural_label(name, 48) {
                                        bump(&mut functions, &label);
                                    }
                                }
                                Some(TfTok::Sym('.')) if chain_head => {
                                    let root = if matches!(
                                        name.as_str(),
                                        "var"
                                            | "local"
                                            | "module"
                                            | "data"
                                            | "each"
                                            | "count"
                                            | "path"
                                            | "terraform"
                                            | "self"
                                    ) {
                                        name.clone()
                                    } else {
                                        "resource".to_string()
                                    };
                                    bump(&mut reference_roots, &root);
                                }
                                _ => {}
                            }
                        }
                        if let TfTok::Str(s) = &value_tokens[k].tok {
                            interpolation_count += s.matches("${").count().min(64);
                            if secret_shaped_key(&attr_name)
                                && !is_placeholder_value(s)
                                && !s.contains("${")
                                && value_tokens.len() > 1
                            {
                                // A secret-shaped attribute
                                // built from literal parts is
                                // still a literal.
                                return Err(
                                    "secret-shaped attribute with a literal value is refused"
                                        .into(),
                                );
                            }
                        }
                        k += 1;
                    }
                    if let Some(draft) = stack.last_mut() {
                        draft.attribute_count += 1;
                        match attr_name.as_str() {
                            "count" => draft.has_count = true,
                            "for_each" => draft.has_for_each = true,
                            "type" => draft.has_type = true,
                            "default" => draft.has_default = true,
                            "sensitive" => {
                                if matches!(
                                    value_tokens.first().map(|t| &t.tok),
                                    Some(TfTok::Ident(name)) if name == "true"
                                ) {
                                    draft.has_sensitive_true = true;
                                }
                            }
                            "prevent_destroy" => {
                                if parent_kind == "lifecycle" {
                                    bump_finding(&mut findings, F::PreventDestroy);
                                }
                            }
                            "ignore_changes" => {
                                if parent_kind == "lifecycle" {
                                    bump_finding(&mut findings, F::IgnoreChanges);
                                }
                            }
                            _ => {}
                        }
                    }
                    i = j;
                } else {
                    // Possible block header: Ident (label)*
                    // '{' where labels are strings or idents
                    // on the same logical line.
                    let mut j = i + 1;
                    let mut labels: Vec<String> = Vec::new();
                    while j < tokens.len() && labels.len() < 4 {
                        match &tokens[j].tok {
                            TfTok::Str(s) => labels.push(s.chars().take(80).collect()),
                            TfTok::Ident(name) => labels.push(name.clone()),
                            _ => break,
                        }
                        j += 1;
                    }
                    if tokens.get(j).map(|t| &t.tok) == Some(&TfTok::Sym('{')) {
                        let kind = ident.clone();
                        let top_level = stack.is_empty();
                        if top_level {
                            if let Some(label) = structural_label(&kind, 48) {
                                bump(&mut block_kinds, &label);
                            }
                            match kind.as_str() {
                                "resource" => {
                                    if let Some(type_name) = labels.first() {
                                        if let Some(label) = structural_label(type_name, 80) {
                                            bump(&mut resource_types, &label);
                                        }
                                    }
                                    let identity = fnv1a(&format!(
                                        "{}/{}",
                                        labels.first().map(String::as_str).unwrap_or(""),
                                        labels.get(1).map(String::as_str).unwrap_or("")
                                    ));
                                    if labels.len() >= 2 && !identities.insert(identity) {
                                        bump_finding(&mut findings, F::DuplicateResource);
                                    }
                                }
                                "data" => {
                                    if let Some(type_name) = labels.first() {
                                        if let Some(label) = structural_label(type_name, 80) {
                                            bump(&mut data_types, &label);
                                        }
                                    }
                                }
                                "terraform" => saw_terraform_block = true,
                                _ => {}
                            }
                        }
                        match kind.as_str() {
                            "backend" => {
                                saw_backend = true;
                                if let Some(label) =
                                    labels.first().and_then(|l| structural_label(l, 48))
                                {
                                    bump(&mut backends, &label);
                                }
                            }
                            "provisioner" => {
                                bump_finding(&mut findings, F::ProvisionerUsed);
                                if labels.first().map(String::as_str) == Some("local-exec") {
                                    bump_finding(&mut findings, F::LocalExecProvisioner);
                                }
                            }
                            "dynamic" => bump_finding(&mut findings, F::DynamicBlock),
                            _ => {}
                        }
                        if let Some(parent) = stack.last_mut() {
                            parent.nested_block_count += 1;
                        }
                        block_count += 1;
                        if block_count > MAX_TF_BLOCKS {
                            truncated = true;
                        }
                        if stack.len() < 32 {
                            stack.push(TfBlockDraft {
                                kind,
                                label: labels.first().cloned(),
                                name: labels.get(1).cloned(),
                                attribute_count: 0,
                                nested_block_count: 0,
                                line: token.line,
                                has_count: false,
                                has_for_each: false,
                                has_type: false,
                                has_default: false,
                                has_sensitive_true: false,
                                top_level,
                            });
                        }
                        i = j + 1;
                    } else {
                        i += 1;
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    if !stack.is_empty() {
        bump_finding(&mut findings, F::UnbalancedBraces);
        while let Some(draft) = stack.pop() {
            finish_block!(draft);
        }
    }
    if block_count == 0 {
        return Err("not a Terraform configuration".into());
    }
    if saw_terraform_block && !saw_required_version {
        bump_finding(&mut findings, F::MissingRequiredVersion);
    }
    if saw_terraform_block && !saw_backend {
        bump_finding(&mut findings, F::NoBackend);
    }
    // Deterministic block order: by opening line.
    blocks.sort_by_key(|block| block.line);
    Ok(TfReport {
        block_count,
        blocks,
        block_kinds: top_counts(&block_kinds, 32),
        resource_types: top_counts(&resource_types, 32),
        data_types: top_counts(&data_types, 32),
        attribute_names: top_counts(&attribute_names, 32),
        value_shapes: top_counts(&value_shapes, 16),
        reference_roots: top_counts(&reference_roots, 16),
        functions: top_counts(&functions, 32),
        backends: top_counts(&backends, 16),
        variable_count,
        output_count,
        interpolation_count,
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

fn looks_like_tf(text: &str) -> bool {
    [
        "resource \"",
        "terraform {",
        "provider \"",
        "variable \"",
        "module \"",
        "data \"",
        "output \"",
        "locals {",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

report_entry_points!(tf_report_text, tf_report_entry, parse_tf, TfReport);

pub fn tf_census_history(history: &History, limit: usize) -> Result<TfCensus, String> {
    let mut census = TfCensus::default();
    let mut resource_types: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<TfFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_tf,
        parse_tf,
        |report| {
            census.total_blocks += report.block_count;
            merge_counts(&mut resource_types, &report.resource_types);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| TfHit {
            entry_id: entry.id,
            block_count: report.block_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.resource_types = top_counts(&resource_types, 32);
    census.findings = sorted_findings(&findings, TfFindingKind::label);
    Ok(census)
}

pub fn tf_summary_lines(report: &TfReport) -> Vec<String> {
    let details = report
        .blocks
        .iter()
        .take(16)
        .map(|block| {
            format!(
                "  {} {} {} ({} attributes, line {})",
                block.block_kind,
                block.label.as_deref().unwrap_or(""),
                block.name.as_deref().unwrap_or(""),
                block.attribute_count,
                block.line
            )
        })
        .collect();
    build_summary(
        format!(
            "Terraform: {} blocks, {} variables, {} outputs",
            report.block_count, report.variable_count, report.output_count
        ),
        details,
        &report.findings,
        TfFindingKind::label,
    )
}

// ------------------------------------------------------------------ nginx

finding_kind!(NginxFindingKind {
    WeakTls => "weak-tls", ServerTokensOn => "server-tokens-on", NoListen => "no-listen",
    MultipleDefaultServer => "multiple-default-server", IfInLocation => "if-in-location", AuthBasic => "auth-basic",
    TlsWithoutCertificate => "tls-without-certificate", CertificateKeyPresent => "certificate-key-present", ProxyToHttp => "proxy-to-http",
    MissingSecurityHeaders => "missing-security-headers", ClientBodyUnlimited => "client-body-unlimited", AccessLogOff => "access-log-off",
    RegexLocation => "regex-location", NamedLocation => "named-location", UpstreamNoServers => "upstream-no-servers",
    DuplicateServer => "duplicate-server", UnbalancedBraces => "unbalanced-braces", DirectiveWrongContext => "directive-wrong-context",
    RateLimitPresent => "rate-limit-present", GzipOn => "gzip-on",
});

#[derive(Clone, Debug, PartialEq)]
pub struct NginxServer {
    pub listen_ports: Vec<u16>,
    pub listen_tls: bool,
    pub default_server: bool,
    pub server_name_count: usize,
    pub wildcard_name: bool,
    pub location_count: usize,
    pub has_certificate: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NginxUpstream {
    pub name: Option<String>,
    pub server_count: usize,
    pub method: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NginxReport {
    pub server_count: usize,
    pub servers: Vec<NginxServer>,
    pub upstreams: Vec<NginxUpstream>,
    pub directives: Vec<(String, usize)>,
    pub contexts: Vec<(String, usize)>,
    pub location_modifiers: Vec<(String, usize)>,
    pub security_headers: Vec<(String, usize)>,
    pub proxy_headers: Vec<(String, usize)>,
    pub return_codes: Vec<(String, usize)>,
    pub findings: Vec<(NginxFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NginxHit {
    pub entry_id: u64,
    pub server_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct NginxCensus {
    pub documents: usize,
    pub total_servers: usize,
    pub directives: Vec<(String, usize)>,
    pub findings: Vec<(NginxFindingKind, usize)>,
    pub hits: Vec<NginxHit>,
}

#[derive(Clone, Debug, PartialEq)]
enum NgTok {
    Word(String),
    Sym(char),
}

/// Bounded nginx tokenizer: words, quoted strings (kept
/// transiently for placeholder checks), `;{}` and `#`
/// comments.
fn tokenize_nginx(text: &str) -> Result<Vec<NgTok>, String> {
    let chars: Vec<char> = text.chars().take(256 * 1024).collect();
    let mut tokens: Vec<NgTok> = Vec::new();
    let mut i = 0usize;
    let push = |tokens: &mut Vec<NgTok>, tok: NgTok| -> Result<(), String> {
        if tokens.len() >= MAX_LEAP23_TOKENS {
            return Err("document exceeds token cap".into());
        }
        tokens.push(tok);
        Ok(())
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if matches!(c, ';' | '{' | '}') {
            push(&mut tokens, NgTok::Sym(c))?;
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut content = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    if content.chars().count() < 512 {
                        content.push(chars[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if content.chars().count() < 512 {
                    content.push(chars[i]);
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated quoted string".into());
            }
            push(&mut tokens, NgTok::Word(content))?;
            continue;
        }
        let start = i;
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], ';' | '{' | '}' | '#')
        {
            i += 1;
        }
        let word: String = chars[start..i].iter().take(512).collect();
        push(&mut tokens, NgTok::Word(word))?;
    }
    Ok(tokens)
}

const NGINX_SECURITY_HEADERS: [&str; 8] = [
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
    "cross-origin-opener-policy",
];

#[derive(Default)]
struct NginxServerDraft {
    listen_ports: Vec<u16>,
    listen_tls: bool,
    default_server: bool,
    default_ports: Vec<u16>,
    server_name_count: usize,
    wildcard_name: bool,
    location_count: usize,
    has_certificate: bool,
    identity_hash: u64,
}

#[derive(Default)]
struct NginxUpstreamDraft {
    name: Option<String>,
    server_count: usize,
    method: Option<String>,
}

fn parse_nginx(text: &str) -> Result<NginxReport, String> {
    use NginxFindingKind as F;
    let tokens = tokenize_nginx(text)?;
    let mut findings: HashMap<NginxFindingKind, usize> = HashMap::new();
    let mut directives: HashMap<String, usize> = HashMap::new();
    let mut contexts: HashMap<String, usize> = HashMap::new();
    let mut location_modifiers: HashMap<String, usize> = HashMap::new();
    let mut security_headers: HashMap<String, usize> = HashMap::new();
    let mut proxy_headers: HashMap<String, usize> = HashMap::new();
    let mut return_codes: HashMap<String, usize> = HashMap::new();
    let mut servers: Vec<NginxServer> = Vec::new();
    let mut upstreams: Vec<NginxUpstream> = Vec::new();
    let mut server_count = 0usize;
    let mut default_by_port: HashMap<u16, usize> = HashMap::new();
    let mut server_identities: HashSet<u64> = HashSet::new();
    let mut http_has_certificate = false;
    let mut saw_security_header = false;
    let mut truncated = false;

    // Context stack of block names; server/upstream drafts
    // ride alongside when their block is open.
    let mut stack: Vec<String> = Vec::new();
    let mut server: Option<NginxServerDraft> = None;
    let mut server_depth = 0usize;
    let mut upstream: Option<NginxUpstreamDraft> = None;
    let mut upstream_depth = 0usize;

    let mut statement: Vec<String> = Vec::new();
    for token in &tokens {
        match token {
            NgTok::Word(word) => {
                if statement.len() < 64 {
                    statement.push(word.clone());
                }
            }
            NgTok::Sym('{') => {
                // Block open: first word names the context.
                let name = statement.first().cloned().unwrap_or_default();
                let args: Vec<String> = statement.iter().skip(1).cloned().collect();
                statement.clear();
                if let Some(label) = structural_label(&name, 48) {
                    bump(&mut contexts, &label);
                }
                let parent = stack.last().map(String::as_str).unwrap_or("");
                match name.as_str() {
                    "server" if parent != "upstream" => {
                        server_count += 1;
                        if server.is_none() {
                            server = Some(NginxServerDraft::default());
                            server_depth = stack.len() + 1;
                        }
                    }
                    "upstream" => {
                        if upstream.is_none() {
                            upstream = Some(NginxUpstreamDraft {
                                name: args.first().cloned(),
                                ..Default::default()
                            });
                            upstream_depth = stack.len() + 1;
                        }
                    }
                    "location" => {
                        let modifier = match args.first().map(String::as_str) {
                            Some("=") => "=",
                            Some("~") => {
                                bump_finding(&mut findings, F::RegexLocation);
                                "~"
                            }
                            Some("~*") => {
                                bump_finding(&mut findings, F::RegexLocation);
                                "~*"
                            }
                            Some("^~") => "^~",
                            Some(arg) if arg.starts_with('@') => {
                                bump_finding(&mut findings, F::NamedLocation);
                                "named"
                            }
                            _ => "prefix",
                        };
                        bump(&mut location_modifiers, modifier);
                        if let Some(draft) = server.as_mut() {
                            draft.location_count += 1;
                        }
                    }
                    "if" => {
                        if parent == "location" {
                            bump_finding(&mut findings, F::IfInLocation);
                        }
                    }
                    _ => {}
                }
                if stack.len() < 32 {
                    stack.push(name);
                } else {
                    truncated = true;
                    stack.push(String::new());
                }
            }
            NgTok::Sym('}') => {
                statement.clear();
                let closing = stack.pop().unwrap_or_default();
                if closing.is_empty() && stack.is_empty() {
                    bump_finding(&mut findings, F::UnbalancedBraces);
                }
                if closing == "server" && stack.len() + 1 == server_depth {
                    if let Some(draft) = server.take() {
                        if draft.listen_ports.is_empty() && !draft.listen_tls {
                            bump_finding(&mut findings, F::NoListen);
                        }
                        if draft.listen_tls && !draft.has_certificate && !http_has_certificate {
                            bump_finding(&mut findings, F::TlsWithoutCertificate);
                        }
                        for port in &draft.default_ports {
                            *default_by_port.entry(*port).or_insert(0) += 1;
                        }
                        if draft.identity_hash != 0
                            && !server_identities.insert(draft.identity_hash)
                        {
                            bump_finding(&mut findings, F::DuplicateServer);
                        }
                        if servers.len() < MAX_NGINX_SERVERS.min(MAX_LEAP23_LISTED) {
                            servers.push(NginxServer {
                                listen_ports: draft.listen_ports,
                                listen_tls: draft.listen_tls,
                                default_server: draft.default_server,
                                server_name_count: draft.server_name_count,
                                wildcard_name: draft.wildcard_name,
                                location_count: draft.location_count,
                                has_certificate: draft.has_certificate,
                            });
                        } else {
                            truncated = true;
                        }
                    }
                }
                if closing == "upstream" && stack.len() + 1 == upstream_depth {
                    if let Some(draft) = upstream.take() {
                        if draft.server_count == 0 {
                            bump_finding(&mut findings, F::UpstreamNoServers);
                        }
                        if upstreams.len() < MAX_LEAP23_LISTED {
                            upstreams.push(NginxUpstream {
                                name: draft.name.as_deref().and_then(|n| structural_label(n, 64)),
                                server_count: draft.server_count,
                                method: draft
                                    .method
                                    .as_deref()
                                    .and_then(|m| structural_label(m, 32)),
                            });
                        } else {
                            truncated = true;
                        }
                    }
                }
            }
            NgTok::Sym(';') => {
                if statement.is_empty() {
                    continue;
                }
                let name = statement[0].clone();
                let args: Vec<String> = statement.iter().skip(1).cloned().collect();
                statement.clear();
                if let Some(label) = structural_label(&name, 64) {
                    bump(&mut directives, &label);
                }
                let context = stack.last().map(String::as_str).unwrap_or("");
                let arg0 = args.first().map(String::as_str).unwrap_or("");
                match name.as_str() {
                    "listen" => {
                        if context != "server" {
                            bump_finding(&mut findings, F::DirectiveWrongContext);
                        }
                        if let Some(draft) = server.as_mut() {
                            // Port is the digits after the last
                            // colon (or the whole argument);
                            // the address is never stored.
                            let port_part = arg0.rsplit(':').next().unwrap_or(arg0);
                            let port = port_part.parse::<u16>().ok();
                            if let Some(port) = port {
                                if draft.listen_ports.len() < 32 {
                                    draft.listen_ports.push(port);
                                }
                            }
                            if args.iter().any(|a| a == "ssl") {
                                draft.listen_tls = true;
                            }
                            if args.iter().any(|a| a == "default_server") {
                                draft.default_server = true;
                                // One default per listen
                                // socket is legitimate; only
                                // same-port defaults collide
                                // (proof19).
                                if draft.default_ports.len() < 32 {
                                    draft.default_ports.push(port.unwrap_or(0));
                                }
                            }
                            draft.identity_hash ^= fnv1a(arg0);
                        }
                    }
                    "server_name" => {
                        if context != "server" {
                            bump_finding(&mut findings, F::DirectiveWrongContext);
                        }
                        if let Some(draft) = server.as_mut() {
                            draft.server_name_count += args.len();
                            if args.iter().any(|a| a.starts_with("*.") || a == "_") {
                                draft.wildcard_name = true;
                            }
                            for arg in &args {
                                draft.identity_hash ^= fnv1a(arg);
                            }
                        }
                    }
                    "server" if context == "upstream" => {
                        if let Some(draft) = upstream.as_mut() {
                            draft.server_count += 1;
                        }
                    }
                    "least_conn" | "ip_hash" | "hash" | "random" | "least_time" => {
                        if let Some(draft) = upstream.as_mut() {
                            draft.method = Some(name.clone());
                        }
                    }
                    "ssl_protocols" => {
                        if args
                            .iter()
                            .any(|a| matches!(a.as_str(), "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1"))
                        {
                            bump_finding(&mut findings, F::WeakTls);
                        }
                    }
                    "ssl_certificate" => {
                        if context == "http" {
                            http_has_certificate = true;
                        }
                        if let Some(draft) = server.as_mut() {
                            draft.has_certificate = true;
                        }
                    }
                    "ssl_certificate_key" => {
                        bump_finding(&mut findings, F::CertificateKeyPresent);
                    }
                    "server_tokens" => {
                        if arg0 == "on" {
                            bump_finding(&mut findings, F::ServerTokensOn);
                        }
                    }
                    "auth_basic" => {
                        if arg0 != "off" && !arg0.is_empty() {
                            bump_finding(&mut findings, F::AuthBasic);
                        }
                    }
                    "proxy_pass" => {
                        if arg0.starts_with("http://") {
                            bump_finding(&mut findings, F::ProxyToHttp);
                        }
                    }
                    "add_header" => {
                        let header = arg0.to_ascii_lowercase();
                        if NGINX_SECURITY_HEADERS.contains(&header.as_str()) {
                            saw_security_header = true;
                            bump(&mut security_headers, &header);
                        }
                    }
                    "proxy_set_header" => {
                        if let Some(label) = structural_label(arg0, 64) {
                            bump(&mut proxy_headers, &label);
                        }
                        if arg0.eq_ignore_ascii_case("authorization") {
                            if let Some(value) = args.get(1) {
                                if !value.starts_with('$') && !is_placeholder_value(value) {
                                    return Err(
                                        "literal Authorization header value is refused".into()
                                    );
                                }
                            }
                        }
                    }
                    "set" => {
                        // set $name value; a secret-shaped
                        // variable with a literal value refuses.
                        if secret_shaped_key(arg0.trim_start_matches('$')) {
                            if let Some(value) = args.get(1) {
                                if !value.starts_with('$') && !is_placeholder_value(value) {
                                    return Err(
                                        "secret-shaped variable with a literal value is refused"
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                    "client_max_body_size" => {
                        if arg0 == "0" {
                            bump_finding(&mut findings, F::ClientBodyUnlimited);
                        }
                    }
                    "access_log" => {
                        if arg0 == "off" {
                            bump_finding(&mut findings, F::AccessLogOff);
                        }
                    }
                    "return" | "error_page" => {
                        if arg0.len() == 3 && arg0.bytes().all(|b| b.is_ascii_digit()) {
                            bump(&mut return_codes, arg0);
                        }
                    }
                    "limit_req" | "limit_conn" | "limit_req_zone" | "limit_conn_zone" => {
                        bump_finding(&mut findings, F::RateLimitPresent);
                    }
                    "gzip" => {
                        if arg0 == "on" {
                            bump_finding(&mut findings, F::GzipOn);
                        }
                    }
                    _ => {}
                }
            }
            NgTok::Sym(_) => {}
        }
    }
    if !stack.is_empty() {
        bump_finding(&mut findings, F::UnbalancedBraces);
    }
    if server_count == 0 && directives.is_empty() {
        return Err("not an nginx configuration".into());
    }
    for count in default_by_port.values() {
        for _ in 1..*count {
            bump_finding(&mut findings, F::MultipleDefaultServer);
        }
    }
    if server_count > 0 && !saw_security_header {
        bump_finding(&mut findings, F::MissingSecurityHeaders);
    }
    Ok(NginxReport {
        server_count,
        servers,
        upstreams,
        directives: top_counts(&directives, 32),
        contexts: top_counts(&contexts, 32),
        location_modifiers: top_counts(&location_modifiers, 16),
        security_headers: top_counts(&security_headers, 16),
        proxy_headers: top_counts(&proxy_headers, 32),
        return_codes: top_counts(&return_codes, 32),
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

fn looks_like_nginx(text: &str) -> bool {
    (text.contains("server {") || text.contains("http {") || text.contains("upstream "))
        && text.contains(';')
}

report_entry_points!(
    nginx_report_text,
    nginx_report_entry,
    parse_nginx,
    NginxReport
);

pub fn nginx_census_history(history: &History, limit: usize) -> Result<NginxCensus, String> {
    let mut census = NginxCensus::default();
    let mut directives: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<NginxFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_nginx,
        parse_nginx,
        |report| {
            census.total_servers += report.server_count;
            merge_counts(&mut directives, &report.directives);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| NginxHit {
            entry_id: entry.id,
            server_count: report.server_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.directives = top_counts(&directives, 32);
    census.findings = sorted_findings(&findings, NginxFindingKind::label);
    Ok(census)
}

pub fn nginx_summary_lines(report: &NginxReport) -> Vec<String> {
    let details = report
        .servers
        .iter()
        .take(16)
        .map(|server| {
            format!(
                "  listen {:?}{} ({} names, {} locations)",
                server.listen_ports,
                if server.listen_tls { " ssl" } else { "" },
                server.server_name_count,
                server.location_count
            )
        })
        .collect();
    build_summary(
        format!(
            "nginx: {} servers, {} upstreams",
            report.server_count,
            report.upstreams.len()
        ),
        details,
        &report.findings,
        NginxFindingKind::label,
    )
}

// -------------------------------------------------------------------- PGN

finding_kind!(PgnFindingKind {
    MissingRequiredTag => "missing-required-tag", DuplicateTag => "duplicate-tag", UnknownTag => "unknown-tag",
    InvalidSan => "invalid-san", MoveNumberMismatch => "move-number-mismatch", UnbalancedVariation => "unbalanced-variation",
    UnterminatedComment => "unterminated-comment", ResultMismatch => "result-mismatch", MissingResult => "missing-result",
    InvalidFen => "invalid-fen", InvalidDate => "invalid-date", UnterminatedTag => "unterminated-tag",
    NullMove => "null-move",
});

#[derive(Clone, Debug, PartialEq)]
pub struct PgnGame {
    pub result: Option<String>,
    pub eco: Option<String>,
    pub tag_count: usize,
    pub ply_count: usize,
    pub capture_count: usize,
    pub check_count: usize,
    pub mate_count: usize,
    pub castle_count: usize,
    pub promotion_count: usize,
    pub variation_count: usize,
    pub max_variation_depth: usize,
    pub comment_count: usize,
    pub nag_count: usize,
    pub has_fen: bool,
    pub fen_valid: bool,
    pub opening_moves: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PgnReport {
    pub game_count: usize,
    pub games: Vec<PgnGame>,
    pub tag_names: Vec<(String, usize)>,
    pub results: Vec<(String, usize)>,
    pub nags: Vec<(String, usize)>,
    pub total_plies: usize,
    pub findings: Vec<(PgnFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PgnHit {
    pub entry_id: u64,
    pub game_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct PgnCensus {
    pub documents: usize,
    pub total_games: usize,
    pub total_plies: usize,
    pub results: Vec<(String, usize)>,
    pub findings: Vec<(PgnFindingKind, usize)>,
    pub hits: Vec<PgnHit>,
}

const PGN_REQUIRED_TAGS: [&str; 7] = ["Event", "Site", "Date", "Round", "White", "Black", "Result"];
const PGN_KNOWN_TAGS: [&str; 24] = [
    "Event",
    "Site",
    "Date",
    "Round",
    "White",
    "Black",
    "Result",
    "WhiteElo",
    "BlackElo",
    "WhiteTitle",
    "BlackTitle",
    "ECO",
    "Opening",
    "Variation",
    "TimeControl",
    "Termination",
    "Annotator",
    "FEN",
    "SetUp",
    "UTCDate",
    "UTCTime",
    "WhiteClock",
    "BlackClock",
    "Variant",
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum SanKind {
    Normal,
    Capture,
    Castle,
    Promotion,
    Invalid,
}

/// Validate one SAN token's shape (not legality): piece,
/// disambiguation, capture marker, destination square,
/// promotion and check/mate suffix. Returns the move kind
/// and whether it gives check/mate.
fn classify_san(token: &str) -> (SanKind, bool, bool) {
    let mut body = token;
    let mut check = false;
    let mut mate = false;
    if let Some(stripped) = body.strip_suffix('#') {
        mate = true;
        body = stripped;
    } else if let Some(stripped) = body.strip_suffix('+') {
        check = true;
        body = stripped;
    }
    // Annotation glyphs (!, ?) may trail the suffix.
    body = body.trim_end_matches(['!', '?']);
    if body.ends_with('#') {
        mate = true;
        body = &body[..body.len() - 1];
    } else if body.ends_with('+') {
        check = true;
        body = &body[..body.len() - 1];
    }
    if matches!(body, "O-O" | "0-0" | "O-O-O" | "0-0-0") {
        return (SanKind::Castle, check, mate);
    }
    let bytes = body.as_bytes();
    if bytes.len() < 2 || bytes.len() > 7 {
        return (SanKind::Invalid, check, mate);
    }
    // Promotion: =Q / =N / =R / =B before the suffix.
    let mut promotion = false;
    if let Some(pos) = body.find('=') {
        let piece = &body[pos + 1..];
        if piece.len() != 1 || !matches!(piece, "Q" | "R" | "B" | "N") {
            return (SanKind::Invalid, check, mate);
        }
        promotion = true;
        body = &body[..pos];
    }
    let bytes = body.as_bytes();
    if bytes.len() < 2 {
        return (SanKind::Invalid, check, mate);
    }
    // Destination square is always the last two chars.
    let (file, rank) = (bytes[bytes.len() - 2], bytes[bytes.len() - 1]);
    if !(b'a'..=b'h').contains(&file) || !(b'1'..=b'8').contains(&rank) {
        return (SanKind::Invalid, check, mate);
    }
    let head = &body[..body.len() - 2];
    let capture = head.ends_with('x');
    let head = head.strip_suffix('x').unwrap_or(head);
    let valid_head = match head.len() {
        // Pawn push (e4) or pawn capture file (exd5).
        0 => !capture,
        1 => {
            let c = head.as_bytes()[0];
            matches!(c, b'K' | b'Q' | b'R' | b'B' | b'N') || (capture && (b'a'..=b'h').contains(&c))
        }
        // Disambiguation: Nbd7, R1e2, Qh4e1 handled below.
        2 => {
            let (piece, dis) = (head.as_bytes()[0], head.as_bytes()[1]);
            matches!(piece, b'K' | b'Q' | b'R' | b'B' | b'N')
                && ((b'a'..=b'h').contains(&dis) || (b'1'..=b'8').contains(&dis))
        }
        3 => {
            let b = head.as_bytes();
            matches!(b[0], b'K' | b'Q' | b'R' | b'B' | b'N')
                && (b'a'..=b'h').contains(&b[1])
                && (b'1'..=b'8').contains(&b[2])
        }
        _ => false,
    };
    if !valid_head {
        return (SanKind::Invalid, check, mate);
    }
    let kind = if promotion {
        SanKind::Promotion
    } else if capture {
        SanKind::Capture
    } else {
        SanKind::Normal
    };
    (kind, check, mate)
}

/// Structural FEN validation: six fields, eight ranks of
/// eight squares, exactly one king per side, side to move,
/// castling and en-passant shapes, move counters. Piece
/// placement itself is not stored.
fn fen_valid(fen: &str) -> bool {
    let fields: Vec<&str> = fen.split_whitespace().collect();
    if fields.len() != 6 {
        return false;
    }
    let ranks: Vec<&str> = fields[0].split('/').collect();
    if ranks.len() != 8 {
        return false;
    }
    let mut white_kings = 0usize;
    let mut black_kings = 0usize;
    for rank in ranks {
        let mut squares = 0usize;
        for c in rank.chars() {
            match c {
                '1'..='8' => squares += c as usize - '0' as usize,
                'K' => {
                    white_kings += 1;
                    squares += 1;
                }
                'k' => {
                    black_kings += 1;
                    squares += 1;
                }
                'Q' | 'R' | 'B' | 'N' | 'P' | 'q' | 'r' | 'b' | 'n' | 'p' => squares += 1,
                _ => return false,
            }
            if squares > 8 {
                return false;
            }
        }
        if squares != 8 {
            return false;
        }
    }
    if white_kings != 1 || black_kings != 1 {
        return false;
    }
    if !matches!(fields[1], "w" | "b") {
        return false;
    }
    if fields[2] != "-"
        && (fields[2].len() > 4
            || !fields[2]
                .chars()
                .all(|c| matches!(c, 'K' | 'Q' | 'k' | 'q')))
    {
        return false;
    }
    let ep = fields[3];
    if ep != "-"
        && !(ep.len() == 2
            && matches!(ep.as_bytes()[0], b'a'..=b'h')
            && matches!(ep.as_bytes()[1], b'3' | b'6'))
    {
        return false;
    }
    fields[4].parse::<u64>().is_ok() && fields[5].parse::<u64>().is_ok_and(|n| n >= 1)
}

fn pgn_date_valid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let year_ok = parts[0].len() == 4 && parts[0].chars().all(|c| c.is_ascii_digit() || c == '?');
    let month_ok = parts[1] == "??" || parts[1].parse::<u32>().is_ok_and(|m| (1..=12).contains(&m));
    let day_ok = parts[2] == "??" || parts[2].parse::<u32>().is_ok_and(|d| (1..=31).contains(&d));
    year_ok && month_ok && day_ok
}

#[derive(Default)]
struct PgnGameDraft {
    tags: HashSet<String>,
    tag_count: usize,
    result_tag: Option<String>,
    eco: Option<String>,
    has_fen: bool,
    fen_valid: bool,
    ply_count: usize,
    capture_count: usize,
    check_count: usize,
    mate_count: usize,
    castle_count: usize,
    promotion_count: usize,
    variation_count: usize,
    max_variation_depth: usize,
    comment_count: usize,
    nag_count: usize,
    opening_moves: Vec<String>,
    movetext_result: Option<String>,
    saw_movetext: bool,
}

fn parse_pgn(text: &str) -> Result<PgnReport, String> {
    use PgnFindingKind as F;
    let chars: Vec<char> = text.chars().take(256 * 1024).collect();
    let mut findings: HashMap<PgnFindingKind, usize> = HashMap::new();
    let mut games: Vec<PgnGame> = Vec::new();
    let mut game_count = 0usize;
    let mut tag_names: HashMap<String, usize> = HashMap::new();
    let mut results: HashMap<String, usize> = HashMap::new();
    let mut nags: HashMap<String, usize> = HashMap::new();
    let mut total_plies = 0usize;
    let mut truncated = false;

    let mut draft = PgnGameDraft::default();
    let mut variation_depth = 0usize;
    let mut at_line_start = true;
    let mut i = 0usize;

    macro_rules! finish_game {
        () => {
            if draft.tag_count > 0 || draft.saw_movetext {
                game_count += 1;
                for required in PGN_REQUIRED_TAGS {
                    if !draft.tags.contains(required) {
                        bump_finding(&mut findings, F::MissingRequiredTag);
                    }
                }
                if draft.movetext_result.is_none() {
                    bump_finding(&mut findings, F::MissingResult);
                } else if let (Some(tag), Some(movetext)) =
                    (&draft.result_tag, &draft.movetext_result)
                {
                    if tag != movetext {
                        bump_finding(&mut findings, F::ResultMismatch);
                    }
                }
                if variation_depth != 0 {
                    bump_finding(&mut findings, F::UnbalancedVariation);
                }
                total_plies += draft.ply_count;
                if let Some(result) = &draft.movetext_result {
                    bump(&mut results, result);
                }
                if games.len() < MAX_PGN_GAMES.min(MAX_LEAP23_LISTED) {
                    games.push(PgnGame {
                        result: draft.movetext_result.clone().or(draft.result_tag.clone()),
                        eco: draft.eco.clone(),
                        tag_count: draft.tag_count,
                        ply_count: draft.ply_count,
                        capture_count: draft.capture_count,
                        check_count: draft.check_count,
                        mate_count: draft.mate_count,
                        castle_count: draft.castle_count,
                        promotion_count: draft.promotion_count,
                        variation_count: draft.variation_count,
                        max_variation_depth: draft.max_variation_depth,
                        comment_count: draft.comment_count,
                        nag_count: draft.nag_count,
                        has_fen: draft.has_fen,
                        fen_valid: draft.fen_valid,
                        opening_moves: draft.opening_moves.clone(),
                    });
                } else {
                    truncated = true;
                }
            }
            draft = PgnGameDraft::default();
            variation_depth = 0;
        };
    }

    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            at_line_start = true;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Tag pair at line start. A tag after movetext
        // begins the next game.
        if c == '[' && at_line_start {
            if draft.saw_movetext {
                finish_game!();
            }
            i += 1;
            let name_start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let name: String = chars[name_start..i].iter().collect();
            while i < chars.len() && chars[i] == ' ' {
                i += 1;
            }
            let mut value = String::new();
            let mut closed = false;
            if i < chars.len() && chars[i] == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '\n' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        if value.chars().count() < 512 {
                            value.push(chars[i + 1]);
                        }
                        i += 2;
                        continue;
                    }
                    if chars[i] == '"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if value.chars().count() < 512 {
                        value.push(chars[i]);
                    }
                    i += 1;
                }
            }
            while i < chars.len() && chars[i] != '\n' {
                if chars[i] == ']' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            if name.is_empty() || !closed {
                bump_finding(&mut findings, F::UnterminatedTag);
                continue;
            }
            draft.tag_count += 1;
            if !draft.tags.insert(name.clone()) {
                bump_finding(&mut findings, F::DuplicateTag);
            }
            if !PGN_KNOWN_TAGS.contains(&name.as_str()) {
                bump_finding(&mut findings, F::UnknownTag);
            }
            if let Some(label) = structural_label(&name, 32) {
                bump(&mut tag_names, &label);
            }
            // Only allowlisted shapes survive; every other
            // value (names, sites, clocks) is dropped here.
            match name.as_str() {
                "Result" => {
                    if matches!(value.as_str(), "1-0" | "0-1" | "1/2-1/2" | "*") {
                        draft.result_tag = Some(value.clone());
                    }
                }
                "ECO" => {
                    let b = value.as_bytes();
                    if b.len() == 3
                        && matches!(b[0], b'A'..=b'E')
                        && b[1].is_ascii_digit()
                        && b[2].is_ascii_digit()
                    {
                        draft.eco = Some(value.clone());
                    }
                }
                "FEN" => {
                    draft.has_fen = true;
                    draft.fen_valid = fen_valid(&value);
                    if !draft.fen_valid {
                        bump_finding(&mut findings, F::InvalidFen);
                    }
                }
                "Date" | "UTCDate" => {
                    if !pgn_date_valid(&value) {
                        bump_finding(&mut findings, F::InvalidDate);
                    }
                }
                _ => {}
            }
            at_line_start = false;
            continue;
        }
        at_line_start = false;
        match c {
            '{' => {
                draft.comment_count += 1;
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '}' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    bump_finding(&mut findings, F::UnterminatedComment);
                }
            }
            ';' => {
                draft.comment_count += 1;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '(' => {
                variation_depth += 1;
                draft.variation_count += 1;
                draft.max_variation_depth = draft.max_variation_depth.max(variation_depth);
                i += 1;
            }
            ')' => {
                if variation_depth == 0 {
                    bump_finding(&mut findings, F::UnbalancedVariation);
                } else {
                    variation_depth -= 1;
                }
                i += 1;
            }
            '$' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                draft.nag_count += 1;
                let code: String = chars[start..i].iter().take(4).collect();
                if !code.is_empty() {
                    bump(&mut nags, &format!("${code}"));
                }
            }
            _ => {
                // One movetext token.
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], '{' | '}' | '(' | ')' | ';' | '$')
                {
                    i += 1;
                }
                let token: String = chars[start..i].iter().collect();
                if token.is_empty() {
                    i += 1;
                    continue;
                }
                draft.saw_movetext = true;
                if matches!(token.as_str(), "1-0" | "0-1" | "1/2-1/2" | "*") {
                    if variation_depth == 0 {
                        draft.movetext_result = Some(token);
                    }
                    continue;
                }
                // Move numbers: `12.` or `12...`, possibly
                // glued to the move (`12.e4`).
                let mut rest = token.as_str();
                let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                if digits > 0 && rest[digits..].starts_with('.') {
                    if let Ok(number) = rest[..digits].parse::<usize>() {
                        if variation_depth == 0 {
                            let expected = draft.ply_count / 2 + 1;
                            if number != expected {
                                bump_finding(&mut findings, F::MoveNumberMismatch);
                            }
                        }
                    }
                    rest = rest[digits..].trim_start_matches('.');
                    if rest.is_empty() {
                        continue;
                    }
                }
                if rest == "--" || rest == "Z0" {
                    bump_finding(&mut findings, F::NullMove);
                    if variation_depth == 0 {
                        draft.ply_count += 1;
                    }
                    continue;
                }
                let (kind, check, mate) = classify_san(rest);
                if kind == SanKind::Invalid {
                    bump_finding(&mut findings, F::InvalidSan);
                    continue;
                }
                if variation_depth == 0 {
                    draft.ply_count += 1;
                    match kind {
                        SanKind::Capture => draft.capture_count += 1,
                        SanKind::Castle => draft.castle_count += 1,
                        SanKind::Promotion => draft.promotion_count += 1,
                        _ => {}
                    }
                    if check {
                        draft.check_count += 1;
                    }
                    if mate {
                        draft.mate_count += 1;
                    }
                    if draft.opening_moves.len() < 12 {
                        draft.opening_moves.push(rest.to_string());
                    }
                }
            }
        }
    }
    finish_game!();
    if game_count == 0 {
        return Err("not a PGN document".into());
    }
    Ok(PgnReport {
        game_count,
        games,
        tag_names: top_counts(&tag_names, 32),
        results: top_counts(&results, 8),
        nags: top_counts(&nags, 32),
        total_plies,
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

fn looks_like_pgn(text: &str) -> bool {
    text.contains("[Event \"") || text.contains("[White \"") || text.contains("[Result \"")
}

report_entry_points!(pgn_report_text, pgn_report_entry, parse_pgn, PgnReport);

pub fn pgn_census_history(history: &History, limit: usize) -> Result<PgnCensus, String> {
    let mut census = PgnCensus::default();
    let mut results: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<PgnFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_pgn,
        parse_pgn,
        |report| {
            census.total_games += report.game_count;
            census.total_plies += report.total_plies;
            merge_counts(&mut results, &report.results);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| PgnHit {
            entry_id: entry.id,
            game_count: report.game_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.results = top_counts(&results, 8);
    census.findings = sorted_findings(&findings, PgnFindingKind::label);
    Ok(census)
}

pub fn pgn_summary_lines(report: &PgnReport) -> Vec<String> {
    let details = report
        .games
        .iter()
        .take(16)
        .map(|game| {
            format!(
                "  {} {} ({} plies, {} captures) {}",
                game.eco.as_deref().unwrap_or("---"),
                game.result.as_deref().unwrap_or("?"),
                game.ply_count,
                game.capture_count,
                game.opening_moves.join(" ")
            )
        })
        .collect();
    build_summary(
        format!(
            "PGN: {} games, {} mainline plies",
            report.game_count, report.total_plies
        ),
        details,
        &report.findings,
        PgnFindingKind::label,
    )
}

// -------------------------------------------------------------- subtitles

finding_kind!(SubtitleFindingKind {
    Overlap => "overlap", OutOfOrder => "out-of-order", ZeroDuration => "zero-duration",
    LongCue => "long-cue", ShortCue => "short-cue", FastReading => "fast-reading",
    LongLine => "long-line", ManyLines => "many-lines", IndexGap => "index-gap",
    MissingIndex => "missing-index", BadTimestamp => "bad-timestamp", EmptyCue => "empty-cue",
    DuplicateTiming => "duplicate-timing", StyleBlock => "style-block", NoteBlock => "note-block",
    RegionBlock => "region-block",
});

#[derive(Clone, Debug, PartialEq)]
pub struct SubtitleReport {
    pub format: String,
    pub cue_count: usize,
    pub runtime_ms: u64,
    pub total_cue_ms: u64,
    pub coverage_ratio: f64,
    pub median_duration_ms: u64,
    pub mean_duration_ms: u64,
    pub max_duration_ms: u64,
    pub median_gap_ms: u64,
    pub max_gap_ms: u64,
    pub word_count: usize,
    pub max_line_chars: usize,
    pub speaker_label_count: usize,
    pub music_cue_count: usize,
    pub sound_cue_count: usize,
    pub markup_tags: Vec<(String, usize)>,
    pub cue_settings: Vec<(String, usize)>,
    pub findings: Vec<(SubtitleFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SubtitleHit {
    pub entry_id: u64,
    pub cue_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct SubtitleCensus {
    pub documents: usize,
    pub total_cues: usize,
    pub formats: Vec<(String, usize)>,
    pub findings: Vec<(SubtitleFindingKind, usize)>,
    pub hits: Vec<SubtitleHit>,
}

/// Parse `HH:MM:SS,mmm`, `HH:MM:SS.mmm` or `MM:SS.mmm`
/// into milliseconds. Minutes/seconds must be `< 60` and
/// the fraction exactly three digits.
fn parse_subtitle_timestamp(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    let (clock, fraction) = raw.split_once([',', '.'])?;
    if fraction.len() != 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parts: Vec<&str> = clock.split(':').collect();
    let (hours, minutes, seconds) = match parts.as_slice() {
        [m, s] => (0u64, m.parse::<u64>().ok()?, s.parse::<u64>().ok()?),
        [h, m, s] => (
            h.parse::<u64>().ok()?,
            m.parse::<u64>().ok()?,
            s.parse::<u64>().ok()?,
        ),
        _ => return None,
    };
    if minutes >= 60 || seconds >= 60 || hours > 999 {
        return None;
    }
    let ms: u64 = fraction.parse().ok()?;
    Some(((hours * 60 + minutes) * 60 + seconds) * 1_000 + ms)
}

/// Strip `<...>` markup for measurement; returns the
/// visible character count and the tag names seen.
fn measure_cue_line(line: &str, tags: &mut HashMap<String, usize>) -> usize {
    let mut visible = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '<' {
            let mut tag = String::new();
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == '>' {
                    closed = true;
                    break;
                }
                if tag.chars().count() < 32 {
                    tag.push(inner);
                }
            }
            if closed {
                let name = tag
                    .trim_start_matches('/')
                    .split([' ', ':'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(label) = structural_label(&name, 24) {
                    bump(tags, &label);
                }
            } else {
                visible += 1;
            }
        } else if c == '{' {
            // ASS-style override block in SRT: {\an8}
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == '}' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                visible += 1;
            }
        } else {
            visible += 1;
        }
    }
    visible
}

fn parse_subtitles(text: &str) -> Result<SubtitleReport, String> {
    use SubtitleFindingKind as F;
    let is_vtt = text.trim_start_matches('\u{feff}').starts_with("WEBVTT");
    let mut findings: HashMap<SubtitleFindingKind, usize> = HashMap::new();
    let mut markup_tags: HashMap<String, usize> = HashMap::new();
    let mut cue_settings: HashMap<String, usize> = HashMap::new();
    let mut durations: Vec<u64> = Vec::new();
    let mut gaps: Vec<u64> = Vec::new();
    let mut cue_count = 0usize;
    let mut runtime_ms = 0u64;
    let mut total_cue_ms = 0u64;
    let mut word_count = 0usize;
    let mut max_line_chars = 0usize;
    let mut speaker_label_count = 0usize;
    let mut music_cue_count = 0usize;
    let mut sound_cue_count = 0usize;
    let mut truncated = false;
    let mut previous: Option<(u64, u64)> = None;
    let mut timings: HashSet<u64> = HashSet::new();
    let mut expected_index: Option<u64> = None;

    // Blocks separated by blank lines.
    let mut block: Vec<&str> = Vec::new();
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines().take(MAX_LEAP23_LINES) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            if !block.is_empty() {
                blocks.push(std::mem::take(&mut block));
            }
        } else if block.len() < 64 {
            block.push(line);
        }
    }
    if !block.is_empty() {
        blocks.push(block);
    }

    for block in &blocks {
        let first = block.first().map(|l| l.trim()).unwrap_or("");
        if first.starts_with("WEBVTT") {
            continue;
        }
        if is_vtt {
            if first == "STYLE" {
                bump_finding(&mut findings, F::StyleBlock);
                continue;
            }
            if first == "REGION" {
                bump_finding(&mut findings, F::RegionBlock);
                continue;
            }
            if first == "NOTE" || first.starts_with("NOTE ") {
                bump_finding(&mut findings, F::NoteBlock);
                continue;
            }
        }
        // Find the timing line; lines before it are the
        // SRT index or WebVTT cue identifier.
        let Some(timing_pos) = block.iter().position(|line| line.contains("-->")) else {
            continue;
        };
        if cue_count >= MAX_SUBTITLE_CUES {
            truncated = true;
            break;
        }
        if !is_vtt {
            match block[..timing_pos]
                .iter()
                .find_map(|line| line.trim().parse::<u64>().ok())
            {
                Some(index) => {
                    if let Some(expected) = expected_index {
                        if index != expected {
                            bump_finding(&mut findings, F::IndexGap);
                        }
                    }
                    expected_index = Some(index.saturating_add(1));
                }
                None => bump_finding(&mut findings, F::MissingIndex),
            }
        }
        let timing = block[timing_pos];
        let Some((start_raw, rest)) = timing.split_once("-->") else {
            continue;
        };
        let mut rest_parts = rest.trim().splitn(2, char::is_whitespace);
        let end_raw = rest_parts.next().unwrap_or("");
        let settings = rest_parts.next().unwrap_or("");
        for setting in settings.split_whitespace().take(16) {
            if let Some((key, _)) = setting.split_once(':') {
                if let Some(label) = structural_label(key, 24) {
                    bump(&mut cue_settings, &label);
                }
            }
        }
        let (Some(start), Some(end)) = (
            parse_subtitle_timestamp(start_raw),
            parse_subtitle_timestamp(end_raw),
        ) else {
            bump_finding(&mut findings, F::BadTimestamp);
            continue;
        };
        cue_count += 1;
        runtime_ms = runtime_ms.max(end);
        if !timings.insert(start ^ end.rotate_left(21)) {
            bump_finding(&mut findings, F::DuplicateTiming);
        }
        if let Some((prev_start, prev_end)) = previous {
            if start < prev_start {
                bump_finding(&mut findings, F::OutOfOrder);
            } else if start < prev_end {
                bump_finding(&mut findings, F::Overlap);
            } else {
                gaps.push(start - prev_end);
            }
        }
        previous = Some((start, end));
        let duration = end.saturating_sub(start);
        if end <= start {
            bump_finding(&mut findings, F::ZeroDuration);
        } else {
            durations.push(duration);
            total_cue_ms = total_cue_ms.saturating_add(duration);
            if duration > 7_000 {
                bump_finding(&mut findings, F::LongCue);
            }
            if duration < 800 {
                bump_finding(&mut findings, F::ShortCue);
            }
        }
        // Cue text: measured, never stored.
        let text_lines = &block[timing_pos + 1..];
        if text_lines.is_empty() {
            bump_finding(&mut findings, F::EmptyCue);
        }
        if text_lines.len() > 2 {
            bump_finding(&mut findings, F::ManyLines);
        }
        let mut visible_chars = 0usize;
        for line in text_lines.iter().take(16) {
            let visible = measure_cue_line(line, &mut markup_tags);
            visible_chars += visible;
            max_line_chars = max_line_chars.max(visible);
            if visible > 42 {
                bump_finding(&mut findings, F::LongLine);
            }
            word_count += line.split_whitespace().count();
            let trimmed = line.trim();
            if trimmed.contains('♪') || trimmed.contains('♫') {
                music_cue_count += 1;
            }
            if trimmed.starts_with('[') && trimmed.contains(']') {
                sound_cue_count += 1;
            }
            // Speaker label: short ALL-CAPS prefix + colon.
            // The name itself is never stored.
            if let Some((prefix, _)) = trimmed.split_once(':') {
                let prefix = prefix.trim().trim_start_matches('-').trim();
                if (2..=24).contains(&prefix.chars().count())
                    && prefix
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == ' ')
                    && prefix.chars().any(|c| c.is_ascii_uppercase())
                {
                    speaker_label_count += 1;
                }
            }
        }
        if duration > 0 {
            let cps = visible_chars as f64 / (duration as f64 / 1_000.0);
            if cps.is_finite() && cps > 21.0 {
                bump_finding(&mut findings, F::FastReading);
            }
        }
    }
    if cue_count == 0 {
        return Err("not a subtitle document".into());
    }
    Ok(SubtitleReport {
        format: if is_vtt { "webvtt" } else { "srt" }.to_string(),
        cue_count,
        runtime_ms,
        total_cue_ms,
        coverage_ratio: clamped_ratio(
            usize::try_from(total_cue_ms).unwrap_or(usize::MAX),
            usize::try_from(runtime_ms).unwrap_or(usize::MAX),
        ),
        median_duration_ms: median_u64(&durations),
        mean_duration_ms: mean_u64(&durations),
        max_duration_ms: durations.iter().copied().max().unwrap_or(0),
        median_gap_ms: median_u64(&gaps),
        max_gap_ms: gaps.iter().copied().max().unwrap_or(0),
        word_count,
        max_line_chars,
        speaker_label_count,
        music_cue_count,
        sound_cue_count,
        markup_tags: top_counts(&markup_tags, 16),
        cue_settings: top_counts(&cue_settings, 16),
        findings: sorted_findings(&findings, F::label),
        truncated,
    })
}

fn looks_like_subtitles(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').starts_with("WEBVTT")
        || text.lines().take(16).any(|line| {
            line.contains("-->") && line.contains(':') && (line.contains(',') || line.contains('.'))
        })
}

report_entry_points!(
    subtitle_report_text,
    subtitle_report_entry,
    parse_subtitles,
    SubtitleReport
);

pub fn subtitle_census_history(history: &History, limit: usize) -> Result<SubtitleCensus, String> {
    let mut census = SubtitleCensus::default();
    let mut formats: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<SubtitleFindingKind, usize> = HashMap::new();
    let (documents, hits) = run_census(
        history,
        limit,
        looks_like_subtitles,
        parse_subtitles,
        |report| {
            census.total_cues += report.cue_count;
            bump(&mut formats, &report.format);
            merge_findings(&mut findings, &report.findings);
        },
        |entry, report| SubtitleHit {
            entry_id: entry.id,
            cue_count: report.cue_count,
            finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
        },
    )?;
    census.documents = documents;
    census.hits = hits;
    census.formats = top_counts(&formats, 4);
    census.findings = sorted_findings(&findings, SubtitleFindingKind::label);
    Ok(census)
}

pub fn subtitle_summary_lines(report: &SubtitleReport) -> Vec<String> {
    build_summary(
        format!(
            "Subtitles ({}): {} cues, runtime {} ms, coverage {:.0}%",
            report.format,
            report.cue_count,
            report.runtime_ms,
            report.coverage_ratio * 100.0
        ),
        vec![format!(
            "  median cue {} ms, median gap {} ms, {} words",
            report.median_duration_ms, report.median_gap_ms, report.word_count
        )],
        &report.findings,
        SubtitleFindingKind::label,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }
    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(20_000);
        history.entries = entries;
        history
    }
    fn secret_entry(id: u64) -> Entry {
        let mut e = entry(id, SECRET);
        e.sensitive = false;
        assert!(e.is_sensitive());
        e
    }
    fn has<K: PartialEq>(findings: &[(K, usize)], kind: K) -> bool {
        findings.iter().any(|(k, _)| *k == kind)
    }
    fn count<K: PartialEq>(findings: &[(K, usize)], kind: K) -> usize {
        findings
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }

    const OPENAPI: &str = r##"{"openapi":"3.0.3","info":{"title":"Secret Pets Title","version":"1.0"},
    "servers":[{"url":"https://api.example.com/v1"},{"url":"http://insecure.example.com"}],
    "paths":{"/pets":{"get":{"operationId":"listPets","parameters":[{"name":"limit","in":"query","schema":{"type":"integer","format":"int32"}}],
    "responses":{"200":{"description":"ok","content":{"application/json":{}}},"default":{"description":"err"}}},
    "post":{"responses":{"201":{"description":"made"}}}},
    "/pets/{petId}":{"parameters":[{"name":"petId","in":"path","required":true,"schema":{"type":"string"}}],
    "get":{"operationId":"getPet","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Pet"}}}},"404":{"description":"no"}}},
    "delete":{"operationId":"getPet","deprecated":true,"responses":{"204":{"description":"gone"}}}}},
    "components":{"schemas":{"Pet":{"type":"object","properties":{"name":{"type":"string"}}}},
    "securitySchemes":{"apiKey":{"type":"apiKey","name":"X-Key","in":"query"}}}}"##;

    #[test]
    fn openapi_basic_inventory() {
        let report = openapi_report_text(OPENAPI).unwrap();
        assert_eq!(report.version_kind, "openapi-3.0");
        assert!(report.title_present && report.info_version_present);
        assert_eq!(report.path_count, 2);
        assert_eq!(report.operation_count, 4);
        assert_eq!(report.methods[0], ("GET".to_string(), 2));
        assert_eq!(report.required_parameters, 1);
        assert_eq!(report.ref_count, 1);
        assert_eq!(report.resolved_ref_count, 1);
        assert!(report
            .media_types
            .contains(&("application/json".to_string(), 2)));
        assert!(has(
            &report.findings,
            OpenApiFindingKind::DuplicateOperationId
        ));
        assert!(has(
            &report.findings,
            OpenApiFindingKind::MissingOperationId
        ));
        assert!(has(
            &report.findings,
            OpenApiFindingKind::DeprecatedOperation
        ));
        assert!(has(&report.findings, OpenApiFindingKind::InsecureServer));
        assert!(has(&report.findings, OpenApiFindingKind::ApiKeyInQuery));
        assert_eq!(
            count(&report.findings, OpenApiFindingKind::MissingErrorResponse),
            2
        );
        // Title and server hosts never reach the report.
        let debug = format!("{report:?}");
        assert!(!debug.contains("Secret Pets") && !debug.contains("example.com"));
        assert_eq!(report.operations[0].path.as_deref(), Some("/pets"));
        assert!(!openapi_summary_lines(&report).is_empty());
    }

    #[test]
    fn openapi_refs_params_and_versions() {
        let report = openapi_report_text(
            r##"{"swagger":"2.0","info":{"title":"t","version":"1"},"host":"api.example.com","schemes":["https"],
            "paths":{"/a/{id}":{"get":{"operationId":"a","parameters":[{"name":"other","in":"path","required":true}],
            "responses":{"200":{"description":"ok","schema":{"$ref":"#/definitions/Missing"}}}}},
            "/b":{"get":{"operationId":"b","responses":{"200":{"description":"ok","schema":{"$ref":"https://example.com/x.json#/Pet"}}}}}}}"##,
        )
        .unwrap();
        assert_eq!(report.version_kind, "swagger-2.0");
        assert!(has(
            &report.findings,
            OpenApiFindingKind::PathParamUndeclared
        ));
        assert!(has(&report.findings, OpenApiFindingKind::PathParamUnused));
        assert!(has(&report.findings, OpenApiFindingKind::UnresolvedRef));
        assert!(has(&report.findings, OpenApiFindingKind::ExternalRef));
        assert!(openapi_report_text(r#"{"hello":"world"}"#).is_err());
        assert!(openapi_report_text("not json").is_err());
        assert!(openapi_report_text(&"[".repeat(200)).is_err());
    }

    #[test]
    fn openapi_secret_example_refused_and_census_excludes() {
        let secret = r#"{"openapi":"3.0.0","info":{},"paths":{},
            "components":{"schemas":{"Cred":{"type":"object","properties":
            {"password":{"type":"string","example":"hunter2secret"}}}}}}"#;
        assert!(openapi_report_text(secret).is_err());
        assert!(openapi_report_entry(&secret_entry(1)).is_err());
        let census = openapi_census_history(
            &history(vec![secret_entry(1), entry(2, OPENAPI), entry(3, "plain")]),
            10,
        )
        .unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_operations, 4);
        assert_eq!(census.hits[0].entry_id, 2);
    }

    const K8S: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  labels:
    app: web
spec:
  replicas: 3
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: nginx
          image: registry.example.com/team/nginx:1.25
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 80
          env:
            - name: MODE
              value: prod
            - name: LOG_LEVEL
              valueFrom:
                configMapKeyRef:
                  name: cfg
                  key: level
          resources:
            requests:
              cpu: 100m
            limits:
              cpu: 500m
          livenessProbe:
            httpGet:
              path: /healthz
              port: 80
          readinessProbe:
            httpGet:
              path: /ready
              port: 80
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
      volumes:
        - name: data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: LoadBalancer
  ports:
    - port: 80
";

    #[test]
    fn k8s_basic_inventory() {
        let report = k8s_report_text(K8S).unwrap();
        assert_eq!(report.document_count, 2);
        assert_eq!(report.container_count, 1);
        assert_eq!(report.documents[0].kind.as_deref(), Some("Deployment"));
        assert_eq!(report.documents[0].replicas, Some(3));
        assert_eq!(report.documents[0].container_count, 1);
        let container = &report.containers[0];
        assert_eq!(container.image_name.as_deref(), Some("nginx"));
        assert_eq!(container.image_tag.as_deref(), Some("1.25"));
        assert!(container.has_registry && !container.digest_pinned);
        assert!(container.has_limits && container.has_requests);
        assert!(container.has_liveness_probe && container.has_readiness_probe);
        assert_eq!(report.config_map_ref_count, 1);
        assert!(report.env_names.contains(&("MODE".to_string(), 1)));
        assert!(has(&report.findings, K8sFindingKind::LoadBalancerService));
        assert!(has(&report.findings, K8sFindingKind::EnvLiteralValue));
        assert!(!has(
            &report.findings,
            K8sFindingKind::SelectorTemplateMismatch
        ));
        assert!(!has(&report.findings, K8sFindingKind::NoResourceLimits));
        // Registry host and env values never reach the report.
        assert!(!format!("{report:?}").contains("registry.example.com"));
        assert!(!k8s_summary_lines(&report).is_empty());
    }

    #[test]
    fn k8s_lint_findings() {
        let text = "\
apiVersion: extensions/v1beta1
kind: Deployment
metadata:
  name: bad
  namespace: default
spec:
  selector:
    matchLabels:
      app: a
  template:
    metadata:
      labels:
        app: b
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
      volumes:
        - name: host
          hostPath:
            path: /etc
        - name: creds
          secret: {}
---
apiVersion: example.com/v1
kind: Widget
metadata:
  name: w
";
        let report = k8s_report_text(text).unwrap();
        for kind in [
            K8sFindingKind::ApiVersionMismatch,
            K8sFindingKind::DefaultNamespace,
            K8sFindingKind::SelectorTemplateMismatch,
            K8sFindingKind::HostNetwork,
            K8sFindingKind::LatestImageTag,
            K8sFindingKind::PrivilegedContainer,
            K8sFindingKind::HostPathVolume,
            K8sFindingKind::SecretVolume,
            K8sFindingKind::UnknownKind,
            K8sFindingKind::NoResourceLimits,
            K8sFindingKind::RunAsNonRootUnset,
        ] {
            assert!(has(&report.findings, kind), "missing {kind:?}");
        }
    }

    #[test]
    fn k8s_secret_refused_and_census_excludes() {
        let secret = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  tls.key: aHVudGVyMnNlY3JldA==\n";
        assert!(k8s_report_text(secret).is_err());
        let env_secret = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: nginx:1.25\n      env:\n        - name: API_TOKEN\n          value: hunter2secret\n";
        assert!(k8s_report_text(env_secret).is_err());
        assert!(k8s_report_entry(&secret_entry(1)).is_err());
        let census =
            k8s_census_history(&history(vec![secret_entry(1), entry(2, K8S)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_resources, 2);
        assert!(k8s_report_text("just some prose\nwith lines").is_err());
    }

    const TF: &str = r#"
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  backend "s3" {
    bucket = "state-bucket"
    key    = "app.tfstate"
  }
}
provider "aws" {
  region = var.region
}
variable "region" {
  type    = string
  default = "us-east-1"
}
variable "api_key" {
  type      = string
  sensitive = true
}
resource "aws_s3_bucket" "assets" {
  bucket = "assets-${var.region}"
  count  = 2
  lifecycle {
    prevent_destroy = true
  }
  tags = merge(local.common, { Name = "assets" })
}
output "bucket_id" {
  value = aws_s3_bucket.assets.id
}
"#;

    #[test]
    fn tf_basic_inventory() {
        let report = tf_report_text(TF).unwrap();
        assert_eq!(report.block_count, 9);
        assert!(report
            .resource_types
            .contains(&("aws_s3_bucket".to_string(), 1)));
        assert!(report.backends.contains(&("s3".to_string(), 1)));
        assert_eq!(report.variable_count, 2);
        assert_eq!(report.output_count, 1);
        assert_eq!(report.interpolation_count, 1);
        assert!(report.functions.contains(&("merge".to_string(), 1)));
        assert!(report.reference_roots.contains(&("var".to_string(), 1)));
        assert!(report
            .reference_roots
            .contains(&("resource".to_string(), 1)));
        assert!(has(&report.findings, TfFindingKind::SensitiveVariable));
        assert!(has(&report.findings, TfFindingKind::VariableNoDefault));
        assert!(has(&report.findings, TfFindingKind::PreventDestroy));
        assert!(!has(&report.findings, TfFindingKind::NoBackend));
        assert!(!has(
            &report.findings,
            TfFindingKind::MissingRequiredVersion
        ));
        assert!(!format!("{report:?}").contains("state-bucket"));
        assert!(!tf_summary_lines(&report).is_empty());
    }

    #[test]
    fn tf_lint_findings_and_heredoc() {
        let text = r#"
terraform {
  required_providers {
    random = {
      source = "hashicorp/random"
    }
  }
}
module "vpc" {
  source = "git::https://example.com/vpc.git"
}
resource "aws_instance" "web" {
  count    = 1
  for_each = toset(["a"])
  user_data = <<-EOT
    #!/bin/bash
    echo heredoc-body-marker
  EOT
  provisioner "local-exec" {
    command = "echo hi"
  }
}
resource "aws_instance" "web" {
  ami = "ami-123"
}
"#;
        let report = tf_report_text(text).unwrap();
        for kind in [
            TfFindingKind::MissingRequiredVersion,
            TfFindingKind::NoBackend,
            TfFindingKind::UnpinnedProviderVersion,
            TfFindingKind::ModuleSourceUnpinned,
            TfFindingKind::CountAndForEach,
            TfFindingKind::ProvisionerUsed,
            TfFindingKind::LocalExecProvisioner,
            TfFindingKind::DuplicateResource,
            TfFindingKind::HeredocUsed,
        ] {
            assert!(has(&report.findings, kind), "missing {kind:?}");
        }
        assert!(!format!("{report:?}").contains("heredoc-body-marker"));
        assert!(has(
            &tf_report_text("resource \"a\" \"b\" {\n").unwrap().findings,
            TfFindingKind::UnbalancedBraces
        ));
    }

    #[test]
    fn tf_secret_refused_and_census_excludes() {
        assert!(
            tf_report_text("variable \"api_key\" {\n  default = \"hunter2secret\"\n}\n").is_err()
        );
        assert!(tf_report_text("locals {\n  password = \"hunter2secret\"\n}\n").is_err());
        assert!(tf_report_text("variable \"api_key\" {\n  default = \"${var.x}\"\n}\n").is_ok());
        assert!(tf_report_entry(&secret_entry(1)).is_err());
        let census = tf_census_history(&history(vec![secret_entry(1), entry(2, TF)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_blocks, 9);
    }

    const NGINX: &str = r#"
http {
  server_tokens off;
  ssl_protocols TLSv1.2 TLSv1.3;
  upstream backend {
    least_conn;
    server 127.0.0.1:8080 weight=5;
    server 127.0.0.1:8081 backup;
  }
  server {
    listen 443 ssl http2 default_server;
    server_name example.com www.example.com;
    ssl_certificate /etc/ssl/cert.pem;
    ssl_certificate_key /etc/ssl/key.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options nosniff;
    location / {
      proxy_pass https://backend;
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
    }
    location ~ \.php$ {
      return 404;
    }
    location = /health {
      access_log off;
      return 200;
    }
  }
  server {
    listen 80;
    server_name example.com;
    return 301 https://example.com$request_uri;
  }
}
"#;

    #[test]
    fn nginx_basic_inventory() {
        let report = nginx_report_text(NGINX).unwrap();
        assert_eq!(report.server_count, 2);
        assert_eq!(report.upstreams.len(), 1);
        assert_eq!(report.upstreams[0].server_count, 2);
        assert_eq!(report.upstreams[0].method.as_deref(), Some("least_conn"));
        assert_eq!(report.servers[0].listen_ports, vec![443]);
        assert!(report.servers[0].listen_tls && report.servers[0].default_server);
        assert_eq!(report.servers[0].server_name_count, 2);
        assert_eq!(report.servers[0].location_count, 3);
        assert_eq!(report.servers[1].listen_ports, vec![80]);
        assert!(report
            .location_modifiers
            .contains(&("prefix".to_string(), 1)));
        assert_eq!(report.security_headers.len(), 2);
        assert!(report.proxy_headers.contains(&("Host".to_string(), 1)));
        assert!(report.return_codes.contains(&("301".to_string(), 1)));
        assert!(has(&report.findings, NginxFindingKind::RegexLocation));
        assert!(has(&report.findings, NginxFindingKind::AccessLogOff));
        assert!(!has(&report.findings, NginxFindingKind::WeakTls));
        assert!(!has(
            &report.findings,
            NginxFindingKind::MissingSecurityHeaders
        ));
        assert!(!has(&report.findings, NginxFindingKind::DuplicateServer));
        // Server names and certificate paths never stored.
        let debug = format!("{report:?}");
        assert!(!debug.contains("example.com") && !debug.contains("/etc/ssl"));
        assert!(!nginx_summary_lines(&report).is_empty());
    }

    #[test]
    fn nginx_lint_findings() {
        let text = r#"
http {
  server_tokens on;
  upstream empty_pool {
  }
  server {
    listen 443 ssl default_server;
    server_name a.example.com;
    ssl_protocols TLSv1 TLSv1.2;
    auth_basic "Restricted";
    client_max_body_size 0;
    location / {
      if ($request_method = POST) {
        return 405;
      }
      proxy_pass http://backend;
    }
  }
  server {
    listen 443 ssl default_server;
    server_name a.example.com;
  }
}
"#;
        let report = nginx_report_text(text).unwrap();
        for kind in [
            NginxFindingKind::ServerTokensOn,
            NginxFindingKind::UpstreamNoServers,
            NginxFindingKind::WeakTls,
            NginxFindingKind::AuthBasic,
            NginxFindingKind::ClientBodyUnlimited,
            NginxFindingKind::IfInLocation,
            NginxFindingKind::ProxyToHttp,
            NginxFindingKind::TlsWithoutCertificate,
            NginxFindingKind::MultipleDefaultServer,
            NginxFindingKind::DuplicateServer,
            NginxFindingKind::MissingSecurityHeaders,
        ] {
            assert!(has(&report.findings, kind), "missing {kind:?}");
        }
    }

    #[test]
    fn nginx_secret_refused_and_census_excludes() {
        assert!(nginx_report_text(
            "http { server { listen 80; location / { proxy_set_header Authorization opaquevalue123; } } }"
        )
        .is_err());
        assert!(
            nginx_report_text("http { server { listen 80; set $api_token hunter2secret; } }")
                .is_err()
        );
        assert!(nginx_report_entry(&secret_entry(1)).is_err());
        let census =
            nginx_census_history(&history(vec![secret_entry(1), entry(2, NGINX)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_servers, 2);
    }

    const PGN: &str = "\
[Event \"Friendly\"]
[Site \"Home\"]
[Date \"2026.12.19\"]
[Round \"1\"]
[White \"Ada Lovelace\"]
[Black \"Alan Turing\"]
[Result \"1/2-1/2\"]
[ECO \"C50\"]

1. e4 e5 2. Nf3 Nc6 3. Bc4 Bc5 4. c3 Nf6 5. d3 (5. d4 exd4) O-O 6. O-O d6 {quiet} 1/2-1/2

[Event \"Casual\"]
[Site \"Home\"]
[Date \"2026.12.19\"]
[Round \"2\"]
[White \"Ada Lovelace\"]
[Black \"Alan Turing\"]
[Result \"1-0\"]
[SetUp \"1\"]
[FEN \"rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1\"]

1. e4 e5 2. Qh5 Nc6 3. Bc4 Nf6 4. Qxf7# 1-0
";

    #[test]
    fn pgn_basic_inventory() {
        let report = pgn_report_text(PGN).unwrap();
        assert_eq!(report.game_count, 2);
        assert_eq!(report.total_plies, 19);
        let first = &report.games[0];
        assert_eq!(first.eco.as_deref(), Some("C50"));
        assert_eq!(first.result.as_deref(), Some("1/2-1/2"));
        assert_eq!(first.ply_count, 12);
        assert_eq!(first.castle_count, 2);
        assert_eq!(first.variation_count, 1);
        assert_eq!(first.comment_count, 1);
        assert_eq!(first.opening_moves[0], "e4");
        let second = &report.games[1];
        assert!(second.has_fen && second.fen_valid);
        assert_eq!(second.mate_count, 1);
        assert_eq!(second.capture_count, 1);
        assert!(report.results.contains(&("1-0".to_string(), 1)));
        // Player names never reach the report.
        assert!(!format!("{report:?}").contains("Lovelace"));
        assert!(!pgn_summary_lines(&report).is_empty());
    }

    #[test]
    fn pgn_san_and_fen_validation() {
        assert_eq!(classify_san("exd5").0, SanKind::Capture);
        assert_eq!(classify_san("e8=Q+"), (SanKind::Promotion, true, false));
        assert_eq!(classify_san("Nbd7").0, SanKind::Normal);
        assert_eq!(classify_san("Qh4e1").0, SanKind::Normal);
        assert_eq!(classify_san("Qxf7#"), (SanKind::Capture, false, true));
        assert_eq!(classify_san("O-O-O").0, SanKind::Castle);
        assert_eq!(classify_san("e9").0, SanKind::Invalid);
        assert_eq!(classify_san("Xz9").0, SanKind::Invalid);
        assert_eq!(classify_san("exd").0, SanKind::Invalid);
        assert!(fen_valid(
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq e3 0 1"
        ));
        assert!(!fen_valid("8/8/8/8/8/8/8/8 w - - 0 1")); // no kings
        assert!(!fen_valid(
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR x - - 0 1"
        ));
        assert!(!fen_valid(
            "rnbqkbnr/ppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w - - 0 1"
        ));
    }

    #[test]
    fn pgn_lint_findings_and_census() {
        let text = "[Event \"X\"]\n[Result \"0-1\"]\n[Date \"2026.13.40\"]\n[FEN \"bogus\"]\n\n3. e4 Xz9 (2. Nf3) 1-0 (\n";
        let report = pgn_report_text(text).unwrap();
        for kind in [
            PgnFindingKind::MissingRequiredTag,
            PgnFindingKind::InvalidDate,
            PgnFindingKind::InvalidFen,
            PgnFindingKind::MoveNumberMismatch,
            PgnFindingKind::InvalidSan,
            PgnFindingKind::UnbalancedVariation,
            PgnFindingKind::ResultMismatch,
        ] {
            assert!(has(&report.findings, kind), "missing {kind:?}");
        }
        assert!(pgn_report_entry(&secret_entry(1)).is_err());
        let census =
            pgn_census_history(&history(vec![secret_entry(1), entry(2, PGN)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_games, 2);
    }

    const SRT: &str = "\
1
00:00:01,000 --> 00:00:03,000
<i>Hello</i> there.

2
00:00:03,500 --> 00:00:05,000
JOHN: General Kenobi.
[door creaks]

3
00:00:06,000 --> 00:00:09,000
♪ music playing ♪
";

    #[test]
    fn subtitle_srt_inventory() {
        let report = subtitle_report_text(SRT).unwrap();
        assert_eq!(report.format, "srt");
        assert_eq!(report.cue_count, 3);
        assert_eq!(report.runtime_ms, 9_000);
        assert_eq!(report.median_duration_ms, 2_000);
        assert_eq!(report.mean_duration_ms, 2_166);
        assert_eq!(report.median_gap_ms, 1_000);
        assert!((report.coverage_ratio - 0.722).abs() < 0.01);
        assert_eq!(report.speaker_label_count, 1);
        assert_eq!(report.sound_cue_count, 1);
        assert_eq!(report.music_cue_count, 1);
        assert!(report.markup_tags.contains(&("i".to_string(), 2)));
        assert!(!format!("{report:?}").contains("Kenobi"));
        assert!(!subtitle_summary_lines(&report).is_empty());
    }

    #[test]
    fn subtitle_webvtt_inventory() {
        let text = "\
WEBVTT

NOTE a comment block

STYLE
::cue { color: lime }

cue-1
00:01.000 --> 00:03.000 align:center position:50%
Hello world

00:04.000 --> 00:05.500
Second cue here
";
        let report = subtitle_report_text(text).unwrap();
        assert_eq!(report.format, "webvtt");
        assert_eq!(report.cue_count, 2);
        assert_eq!(report.runtime_ms, 5_500);
        assert!(report.cue_settings.contains(&("align".to_string(), 1)));
        assert!(has(&report.findings, SubtitleFindingKind::NoteBlock));
        assert!(has(&report.findings, SubtitleFindingKind::StyleBlock));
        assert_eq!(parse_subtitle_timestamp("01:02:03,004"), Some(3_723_004));
        assert_eq!(parse_subtitle_timestamp("02:03.004"), Some(123_004));
        assert_eq!(parse_subtitle_timestamp("00:99:00,000"), None);
        assert_eq!(parse_subtitle_timestamp("00:00:01,00"), None);
    }

    #[test]
    fn subtitle_lint_findings_and_census() {
        let text = "\
1
00:00:01,000 --> 00:00:04,000
First cue with quite a lot of text packed into a single very long line here

3
00:00:03,000 --> 00:00:03,000
Overlapping zero cue

4
00:00:03,000 --> 00:00:03,000
Duplicate timing

5
not-a-time --> 00:00:09,000
Broken
";
        let report = subtitle_report_text(text).unwrap();
        for kind in [
            SubtitleFindingKind::IndexGap,
            SubtitleFindingKind::Overlap,
            SubtitleFindingKind::ZeroDuration,
            SubtitleFindingKind::DuplicateTiming,
            SubtitleFindingKind::BadTimestamp,
            SubtitleFindingKind::LongLine,
        ] {
            assert!(has(&report.findings, kind), "missing {kind:?}");
        }
        assert!(subtitle_report_entry(&secret_entry(1)).is_err());
        let census =
            subtitle_census_history(&history(vec![secret_entry(1), entry(2, SRT)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.total_cues, 3);
    }

    #[test]
    fn hostile_inputs_are_capped_and_refused() {
        let oversize = "x".repeat(MAX_LEAP23_SCAN_BYTES + 1);
        assert!(openapi_report_text(&oversize).is_err());
        assert!(k8s_report_text(&oversize).is_err());
        assert!(tf_report_text(&oversize).is_err());
        assert!(nginx_report_text(&oversize).is_err());
        assert!(pgn_report_text(&oversize).is_err());
        assert!(subtitle_report_text(&oversize).is_err());
        // Deep/unbalanced structures never panic.
        let deep_tf = format!("resource \"a\" \"b\" {{ {}", "x { ".repeat(200));
        assert!(tf_report_text(&deep_tf).is_ok());
        let deep_nginx = format!("http {{ {}", "server { ".repeat(200));
        assert!(nginx_report_text(&deep_nginx).is_ok());
        let deep_pgn = format!("[Event \"x\"]\n\n1. e4 {} 1-0", "(".repeat(500));
        assert!(pgn_report_text(&deep_pgn).is_ok());
        // Unicode boundaries are safe everywhere.
        assert!(subtitle_report_text("1\n00:00:01,000 --> 00:00:02,000\nhéllo wörld ♪\n").is_ok());
        assert!(
            k8s_report_text("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: café\n").is_ok()
        );
        // Census limit validation.
        assert!(openapi_census_history(&history(vec![]), 0).is_err());
        assert!(k8s_census_history(&history(vec![]), MAX_LEAP23_LISTED + 1).is_err());
    }
}
