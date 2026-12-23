//! JMAP (RFC 8620 core + RFC 8621 mail) client planning layer.
//!
//! Honest scope: bounded, pure parsing/planning over JMAP session
//! objects, method-call requests/responses, Email/Mailbox/Thread/
//! Identity/EmailSubmission objects, blob URL templates, state
//! changes and push planning. It performs **no** network access,
//! holds no credentials and never sends anything: a host that owns
//! an authenticated HTTPS transport executes the plans built here.
//! Real-server proof (a live JMAP provider account) is owed and
//! not claimed; fixtures are hand-built from the RFC examples.
//! No telemetry, no new dependencies (reuses [`crate::Json`]).

use crate::{Address, Flags, Json};
use std::collections::BTreeMap;
use std::fmt;

pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
pub const CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const CAP_VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
/// RFC 9425 JMAP Quotas.
pub const CAP_QUOTA: &str = "urn:ietf:params:jmap:quota";
pub const MAX_JMAP_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_METHOD_CALLS: usize = 64;
pub const MAX_IDS: usize = 4096;
pub const MAX_FIELD_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JmapError {
    TooLarge,
    Malformed(String),
    MissingField(String),
    InvalidId(String),
    InvalidKeyword(String),
    CapabilityMissing(String),
    LimitExceeded(String),
    ControlCharacter,
}
impl fmt::Display for JmapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "JMAP input exceeds {MAX_JMAP_BYTES} bytes"),
            Self::Malformed(m) => write!(f, "malformed JMAP: {m}"),
            Self::MissingField(m) => write!(f, "missing JMAP field: {m}"),
            Self::InvalidId(m) => write!(f, "invalid JMAP id: {m}"),
            Self::InvalidKeyword(m) => write!(f, "invalid JMAP keyword: {m}"),
            Self::CapabilityMissing(m) => write!(f, "JMAP capability not offered: {m}"),
            Self::LimitExceeded(m) => write!(f, "JMAP limit exceeded: {m}"),
            Self::ControlCharacter => write!(f, "JMAP input contains control characters"),
        }
    }
}
impl std::error::Error for JmapError {}
pub type JmapResult<T> = Result<T, JmapError>;

fn bounded(s: &str) -> JmapResult<()> {
    if s.len() > MAX_JMAP_BYTES {
        return Err(JmapError::TooLarge);
    }
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(JmapError::ControlCharacter);
    }
    Ok(())
}
fn parse(s: &str) -> JmapResult<Json> {
    bounded(s)?;
    crate::parse_json(s).map_err(JmapError::Malformed)
}
fn req_str(j: &Json, k: &str) -> JmapResult<String> {
    j.get(k)
        .and_then(Json::as_str)
        .map(str::to_string)
        .ok_or_else(|| JmapError::MissingField(k.into()))
}
fn opt_str(j: &Json, k: &str) -> Option<String> {
    j.get(k).and_then(Json::as_str).map(str::to_string)
}
fn str_list(j: &Json, k: &str) -> Vec<String> {
    j.get(k)
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn obj_keys(j: Option<&Json>) -> Vec<String> {
    match j {
        Some(Json::Obj(p)) => p.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    }
}

/// RFC 8620 section 1.2: Id is 1-255 chars of A-Za-z0-9_- and must
/// not start with a digit? (servers may; client-generated creation
/// ids must not start with a digit). We validate the charset/length
/// for all ids and the leading-digit rule only for creation ids.
pub fn validate_id(id: &str) -> JmapResult<()> {
    if id.is_empty()
        || id.len() > 255
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(JmapError::InvalidId(id.chars().take(64).collect()));
    }
    Ok(())
}
pub fn validate_creation_id(id: &str) -> JmapResult<()> {
    validate_id(id)?;
    if id.as_bytes()[0].is_ascii_digit() {
        return Err(JmapError::InvalidId(format!(
            "creation id starts with digit: {id}"
        )));
    }
    Ok(())
}

/// RFC 8621 section 4.1.1 / RFC 3501 atom-ish keyword: printable
/// ASCII except (){%*\"\\] and controls; `$`-prefixed are system.
pub fn validate_keyword(kw: &str) -> JmapResult<()> {
    if kw.is_empty()
        || kw.len() > 255
        || !kw.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        })
    {
        return Err(JmapError::InvalidKeyword(kw.chars().take(64).collect()));
    }
    Ok(())
}
pub fn is_system_keyword(kw: &str) -> bool {
    kw.starts_with('$')
}

/// Keywords <-> local Flags. Unknown keywords are preserved by the
/// caller (returned separately), never silently dropped.
pub fn flags_from_keywords(keywords: &[String]) -> (Flags, Vec<String>) {
    let mut f = Flags::default();
    let mut unknown = Vec::new();
    for kw in keywords {
        match kw.as_str() {
            "$seen" => f.read = true,
            "$flagged" => f.flagged = true,
            "$answered" => f.answered = true,
            "$draft" => f.draft = true,
            "$deleted" => f.deleted = true,
            other => unknown.push(other.to_string()),
        }
    }
    (f, unknown)
}
pub fn keywords_from_flags(f: Flags) -> Vec<String> {
    let mut v = Vec::new();
    if f.read {
        v.push("$seen".into());
    }
    if f.flagged {
        v.push("$flagged".into());
    }
    if f.answered {
        v.push("$answered".into());
    }
    if f.draft {
        v.push("$draft".into());
    }
    if f.deleted {
        v.push("$deleted".into());
    }
    v
}

// ---------- Session (RFC 8620 section 2) ----------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CoreLimits {
    pub max_size_upload: u64,
    pub max_concurrent_upload: u64,
    pub max_size_request: u64,
    pub max_concurrent_requests: u64,
    pub max_calls_in_request: u64,
    pub max_objects_in_get: u64,
    pub max_objects_in_set: u64,
    pub collation_algorithms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JmapAccount {
    pub id: String,
    pub name: String,
    pub is_personal: bool,
    pub is_read_only: bool,
    pub capabilities: Vec<String>,
    /// RFC 8621 account capability values when present.
    pub max_mailboxes_per_email: Option<u64>,
    pub max_mailbox_depth: Option<u64>,
    pub max_size_mailbox_name: Option<u64>,
    pub max_size_attachments_per_email: Option<u64>,
    pub email_query_sort_options: Vec<String>,
    pub may_create_top_level_mailbox: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Session {
    pub capabilities: Vec<String>,
    pub accounts: Vec<JmapAccount>,
    pub primary_accounts: BTreeMap<String, String>,
    pub username: String,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    pub event_source_url: String,
    pub state: String,
    pub limits: CoreLimits,
}

impl Session {
    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == cap)
    }
    pub fn primary_account(&self, cap: &str) -> Option<&JmapAccount> {
        let id = self.primary_accounts.get(cap)?;
        self.accounts.iter().find(|a| &a.id == id)
    }
    pub fn account(&self, id: &str) -> Option<&JmapAccount> {
        self.accounts.iter().find(|a| a.id == id)
    }
}

fn https_url(j: &Json, k: &str) -> JmapResult<String> {
    let u = req_str(j, k)?;
    // Credentials and plaintext endpoints are refused: JMAP is
    // HTTPS-only (RFC 8620 section 2); userinfo would leak secrets
    // into logs/plans.
    if !u.starts_with("https://")
        || u.contains('@')
            && u.split('/')
                .nth(2)
                .map(|h| h.contains('@'))
                .unwrap_or(false)
    {
        return Err(JmapError::Malformed(format!(
            "{k} is not a credential-free https URL"
        )));
    }
    if u.len() > MAX_FIELD_BYTES {
        return Err(JmapError::TooLarge);
    }
    Ok(u)
}

pub fn parse_session(json: &str) -> JmapResult<Session> {
    let j = parse(json)?;
    let caps = j
        .get("capabilities")
        .ok_or_else(|| JmapError::MissingField("capabilities".into()))?;
    let capabilities = obj_keys(Some(caps));
    if !capabilities.iter().any(|c| c == CAP_CORE) {
        return Err(JmapError::CapabilityMissing(CAP_CORE.into()));
    }
    let core = caps.get(CAP_CORE).cloned().unwrap_or(Json::Null);
    let limits = CoreLimits {
        max_size_upload: core
            .get("maxSizeUpload")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_concurrent_upload: core
            .get("maxConcurrentUpload")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_size_request: core
            .get("maxSizeRequest")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_concurrent_requests: core
            .get("maxConcurrentRequests")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_calls_in_request: core
            .get("maxCallsInRequest")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_objects_in_get: core
            .get("maxObjectsInGet")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        max_objects_in_set: core
            .get("maxObjectsInSet")
            .and_then(Json::as_u64)
            .unwrap_or(0),
        collation_algorithms: str_list(&core, "collationAlgorithms"),
    };
    let mut accounts = Vec::new();
    if let Some(Json::Obj(pairs)) = j.get("accounts") {
        if pairs.len() > 256 {
            return Err(JmapError::LimitExceeded("accounts".into()));
        }
        for (id, a) in pairs {
            validate_id(id)?;
            let acaps = a.get("accountCapabilities");
            let mail = acaps
                .and_then(|c| c.get(CAP_MAIL))
                .cloned()
                .unwrap_or(Json::Null);
            accounts.push(JmapAccount {
                id: id.clone(),
                name: opt_str(a, "name").unwrap_or_default(),
                is_personal: a.get("isPersonal").and_then(Json::as_bool).unwrap_or(false),
                is_read_only: a.get("isReadOnly").and_then(Json::as_bool).unwrap_or(false),
                capabilities: obj_keys(acaps),
                max_mailboxes_per_email: mail.get("maxMailboxesPerEmail").and_then(Json::as_u64),
                max_mailbox_depth: mail.get("maxMailboxDepth").and_then(Json::as_u64),
                max_size_mailbox_name: mail.get("maxSizeMailboxName").and_then(Json::as_u64),
                max_size_attachments_per_email: mail
                    .get("maxSizeAttachmentsPerEmail")
                    .and_then(Json::as_u64),
                email_query_sort_options: str_list(&mail, "emailQuerySortOptions"),
                may_create_top_level_mailbox: mail
                    .get("mayCreateTopLevelMailbox")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
            });
        }
    }
    let mut primary_accounts = BTreeMap::new();
    if let Some(Json::Obj(pairs)) = j.get("primaryAccounts") {
        for (cap, id) in pairs {
            if let Some(id) = id.as_str() {
                primary_accounts.insert(cap.clone(), id.to_string());
            }
        }
    }
    Ok(Session {
        capabilities,
        accounts,
        primary_accounts,
        username: opt_str(&j, "username").unwrap_or_default(),
        api_url: https_url(&j, "apiUrl")?,
        download_url: https_url(&j, "downloadUrl")?,
        upload_url: https_url(&j, "uploadUrl")?,
        // Leap-24: some servers omit eventSourceUrl; that
        // means no push (labelled polling), not a broken
        // session. Present-but-plaintext is still refused.
        event_source_url: match j.get("eventSourceUrl") {
            None | Some(Json::Null) => String::new(),
            Some(_) => https_url(&j, "eventSourceUrl")?,
        },
        state: opt_str(&j, "state").unwrap_or_default(),
        limits,
    })
}

/// Capability negotiation: what we want vs what the session offers,
/// with honest degradation notes (never pretend mail works without
/// the mail capability).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiation {
    pub usable: Vec<String>,
    pub missing: Vec<String>,
    pub can_read_mail: bool,
    pub can_submit: bool,
    pub can_vacation: bool,
    pub can_quota: bool,
    pub notes: Vec<String>,
}
pub fn negotiate(session: &Session, wanted: &[&str]) -> Negotiation {
    let mut usable = Vec::new();
    let mut missing = Vec::new();
    for w in wanted {
        if session.has_capability(w) {
            usable.push(w.to_string());
        } else {
            missing.push(w.to_string());
        }
    }
    let can_read_mail =
        session.has_capability(CAP_MAIL) && session.primary_account(CAP_MAIL).is_some();
    let can_submit = session.has_capability(CAP_SUBMISSION);
    let mut notes = Vec::new();
    if session.has_capability(CAP_MAIL) && session.primary_account(CAP_MAIL).is_none() {
        notes.push("mail capability offered but no primary mail account".into());
    }
    if !can_submit {
        notes.push("no submission capability: sending must use SMTP or stay queued".into());
    }
    if let Some(a) = session.primary_account(CAP_MAIL) {
        if a.is_read_only {
            notes
                .push("primary mail account is read-only: set/submit plans will be refused".into());
        }
    }
    Negotiation {
        usable,
        missing,
        can_read_mail,
        can_submit,
        can_vacation: session.has_capability(CAP_VACATION),
        can_quota: session.has_capability(CAP_QUOTA),
        notes,
    }
}

// ---------- Blob URL templates (RFC 8620 sections 6.1/6.2) ----------

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
pub fn expand_download_url(
    template: &str,
    account_id: &str,
    blob_id: &str,
    name: &str,
    mime: &str,
) -> JmapResult<String> {
    validate_id(account_id)?;
    validate_id(blob_id)?;
    if name.len() > 255 || name.chars().any(|c| c.is_control()) {
        return Err(JmapError::Malformed("download name".into()));
    }
    Ok(template
        .replace("{accountId}", &pct_encode(account_id))
        .replace("{blobId}", &pct_encode(blob_id))
        .replace("{name}", &pct_encode(name))
        .replace("{type}", &pct_encode(mime)))
}
pub fn expand_upload_url(template: &str, account_id: &str) -> JmapResult<String> {
    validate_id(account_id)?;
    Ok(template.replace("{accountId}", &pct_encode(account_id)))
}
pub fn expand_event_source_url(
    template: &str,
    types: &[&str],
    close_after: &str,
    ping: u64,
) -> JmapResult<String> {
    if !matches!(close_after, "state" | "no") {
        return Err(JmapError::Malformed("closeafter must be state|no".into()));
    }
    Ok(template
        .replace("{types}", &pct_encode(&types.join(",")))
        .replace("{closeafter}", close_after)
        .replace("{ping}", &ping.to_string()))
}

/// Upload plan checked against session limits before any bytes move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPlan {
    pub url: String,
    pub size: u64,
    pub mime: String,
}
pub fn plan_upload(
    session: &Session,
    account_id: &str,
    size: u64,
    mime: &str,
) -> JmapResult<UploadPlan> {
    if session.limits.max_size_upload > 0 && size > session.limits.max_size_upload {
        return Err(JmapError::LimitExceeded(format!(
            "upload {size} > maxSizeUpload {}",
            session.limits.max_size_upload
        )));
    }
    if mime.is_empty() || !mime.contains('/') || mime.chars().any(|c| c.is_control() || c == ' ') {
        return Err(JmapError::Malformed("upload mime type".into()));
    }
    Ok(UploadPlan {
        url: expand_upload_url(&session.upload_url, account_id)?,
        size,
        mime: mime.into(),
    })
}

// ---------- Method calls (RFC 8620 section 3) ----------

#[derive(Debug, Clone, PartialEq)]
pub struct MethodCall {
    pub name: String,
    pub args: Json,
    pub call_id: String,
}

pub fn result_reference(call_id: &str, name: &str, path: &str) -> Json {
    Json::Obj(vec![
        ("resultOf".into(), Json::Str(call_id.into())),
        ("name".into(), Json::Str(name.into())),
        ("path".into(), Json::Str(path.into())),
    ])
}

/// Build a request body, enforcing maxCallsInRequest and unique
/// call ids. `using` must include core plus every capability the
/// calls need; unknown method namespaces are refused, not guessed.
pub fn build_request(
    session: &Session,
    using: &[&str],
    calls: &[MethodCall],
) -> JmapResult<String> {
    if calls.is_empty() || calls.len() > MAX_METHOD_CALLS {
        return Err(JmapError::LimitExceeded("method calls".into()));
    }
    if session.limits.max_calls_in_request > 0
        && calls.len() as u64 > session.limits.max_calls_in_request
    {
        return Err(JmapError::LimitExceeded("maxCallsInRequest".into()));
    }
    for cap in using {
        if !session.has_capability(cap) {
            return Err(JmapError::CapabilityMissing((*cap).into()));
        }
    }
    if !using.contains(&CAP_CORE) {
        return Err(JmapError::CapabilityMissing(
            "using must include core".into(),
        ));
    }
    let mut seen = Vec::new();
    for c in calls {
        if seen.contains(&c.call_id) {
            return Err(JmapError::Malformed(format!(
                "duplicate call id {}",
                c.call_id
            )));
        }
        seen.push(c.call_id.clone());
        let ok = c.name.contains('/')
            && c.name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-'));
        if !ok {
            return Err(JmapError::Malformed(format!("method name {}", c.name)));
        }
    }
    let body = Json::Obj(vec![
        (
            "using".into(),
            Json::Arr(using.iter().map(|u| Json::Str((*u).into())).collect()),
        ),
        (
            "methodCalls".into(),
            Json::Arr(
                calls
                    .iter()
                    .map(|c| {
                        Json::Arr(vec![
                            Json::Str(c.name.clone()),
                            c.args.clone(),
                            Json::Str(c.call_id.clone()),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    let text = body.to_string_pretty();
    if session.limits.max_size_request > 0 && text.len() as u64 > session.limits.max_size_request {
        return Err(JmapError::LimitExceeded("maxSizeRequest".into()));
    }
    Ok(text)
}

#[derive(Debug, Clone, PartialEq)]
pub struct MethodResponse {
    pub name: String,
    pub args: Json,
    pub call_id: String,
}
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Response {
    pub responses: Vec<MethodResponse>,
    pub session_state: String,
    pub created_ids: BTreeMap<String, String>,
}
impl Response {
    pub fn for_call(&self, call_id: &str) -> Vec<&MethodResponse> {
        self.responses
            .iter()
            .filter(|r| r.call_id == call_id)
            .collect()
    }
    /// Method-level errors (name == "error") for a call.
    pub fn error_for(&self, call_id: &str) -> Option<String> {
        self.responses
            .iter()
            .find(|r| r.call_id == call_id && r.name == "error")
            .map(|r| opt_str(&r.args, "type").unwrap_or_else(|| "unknown".into()))
    }
}
pub fn parse_response(json: &str) -> JmapResult<Response> {
    let j = parse(json)?;
    // Request-level error object (RFC 8620 section 3.6.1).
    if let Some(t) = j.get("type").and_then(Json::as_str) {
        if t.starts_with("urn:ietf:params:jmap:error:") {
            return Err(JmapError::Malformed(format!(
                "request error {t}: {}",
                opt_str(&j, "detail").unwrap_or_default()
            )));
        }
    }
    let mut responses = Vec::new();
    for item in j
        .get("methodResponses")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
    {
        let arr = item
            .as_arr()
            .ok_or_else(|| JmapError::Malformed("methodResponses entry".into()))?;
        if arr.len() != 3 {
            return Err(JmapError::Malformed("methodResponses triple".into()));
        }
        responses.push(MethodResponse {
            name: arr[0].as_str().unwrap_or_default().into(),
            args: arr[1].clone(),
            call_id: arr[2].as_str().unwrap_or_default().into(),
        });
        if responses.len() > MAX_METHOD_CALLS * 4 {
            return Err(JmapError::LimitExceeded("methodResponses".into()));
        }
    }
    let mut created_ids = BTreeMap::new();
    if let Some(Json::Obj(pairs)) = j.get("createdIds") {
        for (k, v) in pairs {
            if let Some(v) = v.as_str() {
                created_ids.insert(k.clone(), v.into());
            }
        }
    }
    Ok(Response {
        responses,
        session_state: opt_str(&j, "sessionState").unwrap_or_default(),
        created_ids,
    })
}

// ---------- /get, /changes, /query, /set argument planners ----------

fn ids_json(ids: &[String], limit: u64) -> JmapResult<Json> {
    if ids.len() > MAX_IDS || (limit > 0 && ids.len() as u64 > limit) {
        return Err(JmapError::LimitExceeded("ids".into()));
    }
    for id in ids {
        validate_id(id)?;
    }
    Ok(Json::Arr(
        ids.iter().map(|i| Json::Str(i.clone())).collect(),
    ))
}

pub fn plan_get(
    session: &Session,
    account_id: &str,
    ids: Option<&[String]>,
    properties: Option<&[&str]>,
) -> JmapResult<Json> {
    let mut pairs = vec![("accountId".into(), Json::Str(account_id.into()))];
    match ids {
        Some(ids) => pairs.push((
            "ids".into(),
            ids_json(ids, session.limits.max_objects_in_get)?,
        )),
        None => pairs.push(("ids".into(), Json::Null)),
    }
    if let Some(props) = properties {
        pairs.push((
            "properties".into(),
            Json::Arr(props.iter().map(|p| Json::Str((*p).into())).collect()),
        ));
    }
    Ok(Json::Obj(pairs))
}

pub fn plan_changes(
    account_id: &str,
    since_state: &str,
    max_changes: Option<u64>,
) -> JmapResult<Json> {
    if since_state.is_empty() || since_state.len() > MAX_FIELD_BYTES {
        return Err(JmapError::Malformed("sinceState".into()));
    }
    let mut pairs = vec![
        ("accountId".into(), Json::Str(account_id.into())),
        ("sinceState".into(), Json::Str(since_state.into())),
    ];
    if let Some(m) = max_changes {
        pairs.push(("maxChanges".into(), Json::Num(m as f64)));
    }
    Ok(Json::Obj(pairs))
}

/// Parsed /changes result; `has_more` drives the next round and
/// `cannotCalculateChanges` is surfaced, never hidden.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Changes {
    pub old_state: String,
    pub new_state: String,
    pub has_more: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    pub cannot_calculate: bool,
}
pub fn parse_changes(args: &Json) -> Changes {
    Changes {
        old_state: opt_str(args, "oldState").unwrap_or_default(),
        new_state: opt_str(args, "newState").unwrap_or_default(),
        has_more: args
            .get("hasMoreChanges")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        created: str_list(args, "created"),
        updated: str_list(args, "updated"),
        destroyed: str_list(args, "destroyed"),
        cannot_calculate: opt_str(args, "type").as_deref() == Some("cannotCalculateChanges"),
    }
}

/// Email/query filter validation (RFC 8621 section 4.4.1): known
/// condition keys only, operator trees bounded.
pub const EMAIL_FILTER_KEYS: &[&str] = &[
    "inMailbox",
    "inMailboxOtherThan",
    "before",
    "after",
    "minSize",
    "maxSize",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
    "noneInThreadHaveKeyword",
    "hasKeyword",
    "notKeyword",
    "hasAttachment",
    "text",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "body",
    "header",
];
pub fn validate_email_filter(filter: &Json, depth: usize) -> JmapResult<()> {
    if depth > 8 {
        return Err(JmapError::LimitExceeded("filter depth".into()));
    }
    let Json::Obj(pairs) = filter else {
        return Err(JmapError::Malformed("filter must be object".into()));
    };
    if let Some(op) = filter.get("operator").and_then(Json::as_str) {
        if !matches!(op, "AND" | "OR" | "NOT") {
            return Err(JmapError::Malformed(format!("filter operator {op}")));
        }
        for cond in filter
            .get("conditions")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
        {
            validate_email_filter(cond, depth + 1)?;
        }
        return Ok(());
    }
    for (k, v) in pairs {
        if !EMAIL_FILTER_KEYS.contains(&k.as_str()) {
            return Err(JmapError::Malformed(format!(
                "unknown Email filter key {k}"
            )));
        }
        if matches!(
            k.as_str(),
            "hasKeyword"
                | "notKeyword"
                | "allInThreadHaveKeyword"
                | "someInThreadHaveKeyword"
                | "noneInThreadHaveKeyword"
        ) {
            validate_keyword(v.as_str().unwrap_or_default())?;
        }
        if k == "header" {
            let arr = v
                .as_arr()
                .ok_or_else(|| JmapError::Malformed("header filter".into()))?;
            if arr.is_empty() || arr.len() > 2 {
                return Err(JmapError::Malformed("header filter arity".into()));
            }
        }
    }
    Ok(())
}

pub fn plan_email_query(
    session: &Session,
    account_id: &str,
    filter: Option<Json>,
    sort_property: &str,
    sort_ascending: bool,
    position: i64,
    limit: u64,
    collapse_threads: bool,
) -> JmapResult<Json> {
    if let Some(a) = session.account(account_id) {
        if !a.email_query_sort_options.is_empty()
            && !a
                .email_query_sort_options
                .iter()
                .any(|s| s == sort_property)
        {
            return Err(JmapError::Malformed(format!(
                "sort {sort_property} not in emailQuerySortOptions"
            )));
        }
    }
    if let Some(f) = &filter {
        validate_email_filter(f, 0)?;
    }
    let mut pairs = vec![
        ("accountId".into(), Json::Str(account_id.into())),
        (
            "sort".into(),
            Json::Arr(vec![Json::Obj(vec![
                ("property".into(), Json::Str(sort_property.into())),
                ("isAscending".into(), Json::Bool(sort_ascending)),
            ])]),
        ),
        ("position".into(), Json::Num(position as f64)),
        ("collapseThreads".into(), Json::Bool(collapse_threads)),
        ("calculateTotal".into(), Json::Bool(true)),
    ];
    if limit > 0 {
        pairs.push(("limit".into(), Json::Num(limit as f64)));
    }
    if let Some(f) = filter {
        pairs.push(("filter".into(), f));
    }
    Ok(Json::Obj(pairs))
}

/// Patch-object planner for Email/set update: keyword and mailbox
/// patches use RFC 8620 section 5.3 patch paths; a full-object
/// replace is never planned (it would clobber concurrent edits).
pub fn plan_email_patch(
    add_keywords: &[String],
    remove_keywords: &[String],
    add_mailboxes: &[String],
    remove_mailboxes: &[String],
) -> JmapResult<Json> {
    let mut pairs = Vec::new();
    for kw in add_keywords {
        validate_keyword(kw)?;
        pairs.push((format!("keywords/{kw}"), Json::Bool(true)));
    }
    for kw in remove_keywords {
        validate_keyword(kw)?;
        pairs.push((format!("keywords/{kw}"), Json::Null));
    }
    for mb in add_mailboxes {
        validate_id(mb)?;
        pairs.push((format!("mailboxIds/{mb}"), Json::Bool(true)));
    }
    for mb in remove_mailboxes {
        validate_id(mb)?;
        pairs.push((format!("mailboxIds/{mb}"), Json::Null));
    }
    if pairs.is_empty() {
        return Err(JmapError::Malformed("empty patch".into()));
    }
    Ok(Json::Obj(pairs))
}

pub fn plan_set(
    session: &Session,
    account_id: &str,
    if_in_state: Option<&str>,
    create: Vec<(String, Json)>,
    update: Vec<(String, Json)>,
    destroy: Vec<String>,
) -> JmapResult<Json> {
    if let Some(a) = session.account(account_id) {
        if a.is_read_only {
            return Err(JmapError::Malformed("account is read-only".into()));
        }
    }
    let total = create.len() + update.len() + destroy.len();
    if total == 0
        || total > MAX_IDS
        || (session.limits.max_objects_in_set > 0
            && total as u64 > session.limits.max_objects_in_set)
    {
        return Err(JmapError::LimitExceeded("set objects".into()));
    }
    for (cid, _) in &create {
        validate_creation_id(cid)?;
    }
    for (id, _) in &update {
        validate_id(id)?;
    }
    let mut pairs = vec![("accountId".into(), Json::Str(account_id.into()))];
    if let Some(s) = if_in_state {
        pairs.push(("ifInState".into(), Json::Str(s.into())));
    }
    if !create.is_empty() {
        pairs.push(("create".into(), Json::Obj(create)));
    }
    if !update.is_empty() {
        pairs.push(("update".into(), Json::Obj(update)));
    }
    if !destroy.is_empty() {
        pairs.push(("destroy".into(), ids_json(&destroy, 0)?));
    }
    Ok(Json::Obj(pairs))
}

/// Parsed /set result: per-object SetError types kept verbatim.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SetResult {
    pub old_state: Option<String>,
    pub new_state: String,
    pub created: BTreeMap<String, String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    pub not_created: BTreeMap<String, String>,
    pub not_updated: BTreeMap<String, String>,
    pub not_destroyed: BTreeMap<String, String>,
}
fn set_errors(args: &Json, key: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Json::Obj(pairs)) = args.get(key) {
        for (id, e) in pairs {
            out.insert(
                id.clone(),
                opt_str(e, "type").unwrap_or_else(|| "unknown".into()),
            );
        }
    }
    out
}
pub fn parse_set_result(args: &Json) -> SetResult {
    let mut created = BTreeMap::new();
    if let Some(Json::Obj(pairs)) = args.get("created") {
        for (cid, obj) in pairs {
            if let Some(id) = obj.get("id").and_then(Json::as_str) {
                created.insert(cid.clone(), id.into());
            }
        }
    }
    SetResult {
        old_state: opt_str(args, "oldState"),
        new_state: opt_str(args, "newState").unwrap_or_default(),
        created,
        updated: obj_keys(args.get("updated")),
        destroyed: str_list(args, "destroyed"),
        not_created: set_errors(args, "notCreated"),
        not_updated: set_errors(args, "notUpdated"),
        not_destroyed: set_errors(args, "notDestroyed"),
    }
}

// ---------- Mail objects (RFC 8621) ----------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JmapMailbox {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub role: Option<String>,
    pub sort_order: u64,
    pub total_emails: u64,
    pub unread_emails: u64,
    pub total_threads: u64,
    pub unread_threads: u64,
    pub is_subscribed: bool,
}
pub const MAILBOX_ROLES: &[&str] = &[
    "inbox",
    "archive",
    "drafts",
    "sent",
    "trash",
    "spam",
    "important",
    "flagged",
    "all",
    "junk",
];
pub fn parse_mailbox(j: &Json) -> JmapResult<JmapMailbox> {
    let id = req_str(j, "id")?;
    validate_id(&id)?;
    let role = opt_str(j, "role");
    if let Some(r) = &role {
        if !MAILBOX_ROLES.contains(&r.as_str()) {
            // Unknown roles preserved by caller via raw JSON; here
            // we keep them verbatim rather than dropping the box.
        }
    }
    Ok(JmapMailbox {
        id,
        name: opt_str(j, "name").unwrap_or_default(),
        parent_id: opt_str(j, "parentId"),
        role,
        sort_order: j.get("sortOrder").and_then(Json::as_u64).unwrap_or(0),
        total_emails: j.get("totalEmails").and_then(Json::as_u64).unwrap_or(0),
        unread_emails: j.get("unreadEmails").and_then(Json::as_u64).unwrap_or(0),
        total_threads: j.get("totalThreads").and_then(Json::as_u64).unwrap_or(0),
        unread_threads: j.get("unreadThreads").and_then(Json::as_u64).unwrap_or(0),
        is_subscribed: j
            .get("isSubscribed")
            .and_then(Json::as_bool)
            .unwrap_or(true),
    })
}
/// Map a JMAP role to the local folder kind name, honestly `None`
/// for roles with no local equivalent (important/flagged/all).
pub fn local_folder_for_role(role: &str) -> Option<&'static str> {
    match role {
        "inbox" => Some("Inbox"),
        "archive" => Some("Archive"),
        "drafts" => Some("Drafts"),
        "sent" => Some("Sent"),
        "trash" => Some("Trash"),
        "spam" | "junk" => Some("Spam"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JmapEmailSummary {
    pub id: String,
    pub blob_id: String,
    pub thread_id: String,
    pub mailbox_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub flags: Flags,
    pub unknown_keywords: Vec<String>,
    pub size: u64,
    pub received_at: String,
    pub message_id: Vec<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub subject: String,
    pub preview: String,
    pub has_attachment: bool,
    pub attachment_blob_ids: Vec<String>,
}
fn addrs(j: &Json, k: &str) -> Vec<Address> {
    j.get(k)
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|o| {
                    let email = o.get("email").and_then(Json::as_str)?;
                    Some(Address::new(o.get("name").and_then(Json::as_str), email))
                })
                .collect()
        })
        .unwrap_or_default()
}
pub fn parse_email_summary(j: &Json) -> JmapResult<JmapEmailSummary> {
    let id = req_str(j, "id")?;
    validate_id(&id)?;
    let keywords = match j.get("keywords") {
        Some(Json::Obj(pairs)) => pairs
            .iter()
            .filter(|(_, v)| v.as_bool() == Some(true))
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    let (flags, unknown_keywords) = flags_from_keywords(&keywords);
    let mailbox_ids = match j.get("mailboxIds") {
        Some(Json::Obj(pairs)) => pairs
            .iter()
            .filter(|(_, v)| v.as_bool() == Some(true))
            .map(|(k, _)| k.clone())
            .collect(),
        _ => Vec::new(),
    };
    let attachment_blob_ids = j
        .get("attachments")
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|o| o.get("blobId").and_then(Json::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(JmapEmailSummary {
        id,
        blob_id: opt_str(j, "blobId").unwrap_or_default(),
        thread_id: opt_str(j, "threadId").unwrap_or_default(),
        mailbox_ids,
        keywords,
        flags,
        unknown_keywords,
        size: j.get("size").and_then(Json::as_u64).unwrap_or(0),
        received_at: opt_str(j, "receivedAt").unwrap_or_default(),
        message_id: str_list(j, "messageId"),
        in_reply_to: str_list(j, "inReplyTo"),
        references: str_list(j, "references"),
        from: addrs(j, "from"),
        to: addrs(j, "to"),
        cc: addrs(j, "cc"),
        bcc: addrs(j, "bcc"),
        reply_to: addrs(j, "replyTo"),
        subject: opt_str(j, "subject").unwrap_or_default(),
        preview: opt_str(j, "preview").unwrap_or_default(),
        has_attachment: j
            .get("hasAttachment")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        attachment_blob_ids,
    })
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JmapThread {
    pub id: String,
    pub email_ids: Vec<String>,
}
pub fn parse_thread(j: &Json) -> JmapResult<JmapThread> {
    let id = req_str(j, "id")?;
    validate_id(&id)?;
    Ok(JmapThread {
        id,
        email_ids: str_list(j, "emailIds"),
    })
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JmapIdentity {
    pub id: String,
    pub name: String,
    pub email: String,
    pub reply_to: Vec<Address>,
    pub bcc: Vec<Address>,
    pub text_signature: String,
    pub html_signature: String,
    pub may_delete: bool,
}
pub fn parse_identity(j: &Json) -> JmapResult<JmapIdentity> {
    let id = req_str(j, "id")?;
    validate_id(&id)?;
    Ok(JmapIdentity {
        id,
        name: opt_str(j, "name").unwrap_or_default(),
        email: req_str(j, "email")?,
        reply_to: addrs(j, "replyTo"),
        bcc: addrs(j, "bcc"),
        text_signature: opt_str(j, "textSignature").unwrap_or_default(),
        html_signature: opt_str(j, "htmlSignature").unwrap_or_default(),
        may_delete: j.get("mayDelete").and_then(Json::as_bool).unwrap_or(false),
    })
}

/// EmailSubmission/set create plan (RFC 8621 section 7). Sending
/// is the host's act; this only shapes/validates the object and
/// refuses read-only accounts / missing submission capability.
pub fn plan_submission(
    session: &Session,
    account_id: &str,
    identity_id: &str,
    email_id: &str,
    envelope_mail_from: &str,
    envelope_rcpt_to: &[String],
    send_at_unix: Option<i64>,
) -> JmapResult<Json> {
    if !session.has_capability(CAP_SUBMISSION) {
        return Err(JmapError::CapabilityMissing(CAP_SUBMISSION.into()));
    }
    validate_id(identity_id)?;
    validate_id(email_id)?;
    if envelope_rcpt_to.is_empty() || envelope_rcpt_to.len() > 512 {
        return Err(JmapError::LimitExceeded("envelope recipients".into()));
    }
    if !crate::is_valid_smtp_address(envelope_mail_from) {
        return Err(JmapError::Malformed("envelope mailFrom".into()));
    }
    for r in envelope_rcpt_to {
        if !crate::is_valid_smtp_address(r) {
            return Err(JmapError::Malformed(format!("envelope rcptTo {r}")));
        }
    }
    let mut obj = vec![
        ("identityId".into(), Json::Str(identity_id.into())),
        ("emailId".into(), Json::Str(email_id.into())),
        (
            "envelope".into(),
            Json::Obj(vec![
                (
                    "mailFrom".into(),
                    Json::Obj(vec![("email".into(), Json::Str(envelope_mail_from.into()))]),
                ),
                (
                    "rcptTo".into(),
                    Json::Arr(
                        envelope_rcpt_to
                            .iter()
                            .map(|r| Json::Obj(vec![("email".into(), Json::Str(r.clone()))]))
                            .collect(),
                    ),
                ),
            ]),
        ),
    ];
    if let Some(t) = send_at_unix {
        obj.push(("sendAt".into(), Json::Num(t as f64)));
    }
    plan_set(
        session,
        account_id,
        None,
        vec![("submission".into(), Json::Obj(obj))],
        Vec::new(),
        Vec::new(),
    )
}

/// VacationResponse singleton plan (RFC 8621 section 8): dates are
/// UTCDate strings validated for shape only; enabling requires the
/// capability.
pub fn plan_vacation(
    session: &Session,
    account_id: &str,
    enabled: bool,
    from_date: Option<&str>,
    to_date: Option<&str>,
    subject: Option<&str>,
    text_body: Option<&str>,
) -> JmapResult<Json> {
    if !session.has_capability(CAP_VACATION) {
        return Err(JmapError::CapabilityMissing(CAP_VACATION.into()));
    }
    for d in [from_date, to_date].into_iter().flatten() {
        if d.len() != 20 || !d.ends_with('Z') || d.as_bytes().get(10) != Some(&b'T') {
            return Err(JmapError::Malformed(format!("vacation date {d}")));
        }
    }
    if let (Some(f), Some(t)) = (from_date, to_date) {
        if t <= f {
            return Err(JmapError::Malformed(
                "vacation toDate must be after fromDate".into(),
            ));
        }
    }
    let mut patch = vec![("isEnabled".into(), Json::Bool(enabled))];
    if let Some(v) = from_date {
        patch.push(("fromDate".into(), Json::Str(v.into())));
    }
    if let Some(v) = to_date {
        patch.push(("toDate".into(), Json::Str(v.into())));
    }
    if let Some(v) = subject {
        patch.push(("subject".into(), Json::Str(v.into())));
    }
    if let Some(v) = text_body {
        patch.push(("textBody".into(), Json::Str(v.into())));
    }
    plan_set(
        session,
        account_id,
        None,
        Vec::new(),
        vec![("singleton".into(), Json::Obj(patch))],
        Vec::new(),
    )
}

// ---------- Quotas (RFC 9425) ----------

/// One JMAP Quota object. `hard_limit`/`soft_limit` are
/// `None` when the server reports no limit of that kind;
/// a quota with neither is unlimited and must never be
/// presented as a zero limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapQuota {
    pub id: String,
    /// `octets` or `count` (other values preserved).
    pub resource_type: String,
    pub used: u64,
    pub soft_limit: Option<u64>,
    pub hard_limit: Option<u64>,
    /// `account`, `domain` or `global` (preserved verbatim).
    pub scope: String,
    pub name: String,
    pub description: String,
    /// Data types this quota applies to; `None` = all types.
    pub types: Option<Vec<String>>,
}

impl JmapQuota {
    /// Effective limit: hard limit when present, else soft.
    pub fn limit(&self) -> Option<u64> {
        self.hard_limit.or(self.soft_limit)
    }
    /// True when this quota governs Email data (all types,
    /// or Email named explicitly).
    pub fn applies_to_email(&self) -> bool {
        match &self.types {
            None => true,
            Some(types) => types.iter().any(|t| t == "Email"),
        }
    }
}

pub fn parse_quota(j: &Json) -> JmapResult<JmapQuota> {
    let id = req_str(j, "id")?;
    validate_id(&id)?;
    let bounded_str = |k: &str| -> String {
        opt_str(j, k)
            .filter(|v| v.len() <= MAX_FIELD_BYTES)
            .unwrap_or_default()
    };
    Ok(JmapQuota {
        id,
        resource_type: bounded_str("resourceType"),
        used: j.get("used").and_then(Json::as_u64).unwrap_or(0),
        soft_limit: j.get("softLimit").and_then(Json::as_u64),
        hard_limit: j.get("hardLimit").and_then(Json::as_u64),
        scope: bounded_str("scope"),
        name: bounded_str("name"),
        description: bounded_str("description"),
        types: j.get("types").and_then(Json::as_arr).map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .take(64)
                .map(str::to_string)
                .collect()
        }),
    })
}

// ---------- VacationResponse (RFC 8621 section 8) ----------

/// Parse the VacationResponse singleton object.
pub fn parse_vacation(j: &Json) -> crate::JmapVacation {
    let bounded =
        |k: &str, max: usize| -> Option<String> { opt_str(j, k).filter(|v| v.len() <= max) };
    crate::JmapVacation {
        enabled: j.get("isEnabled").and_then(Json::as_bool).unwrap_or(false),
        from_date: bounded("fromDate", 64),
        to_date: bounded("toDate", 64),
        subject: bounded("subject", 998),
        text_body: bounded("textBody", 65_536),
        html_body: bounded("htmlBody", 65_536),
    }
}

/// VacationResponse/set update plan with `ifInState`
/// conflict checking and explicit nulls for cleared
/// fields (a field the user cleared must not keep its old
/// server value). Dates are UTCDate strings; enabling
/// with a toDate before fromDate is refused by name.
pub fn plan_vacation_update(
    session: &Session,
    account_id: &str,
    if_in_state: Option<&str>,
    vacation: &crate::JmapVacation,
) -> JmapResult<Json> {
    if !session.has_capability(CAP_VACATION) {
        return Err(JmapError::CapabilityMissing(CAP_VACATION.into()));
    }
    for d in [&vacation.from_date, &vacation.to_date]
        .into_iter()
        .flatten()
    {
        if d.len() != 20 || !d.ends_with('Z') || d.as_bytes().get(10) != Some(&b'T') {
            return Err(JmapError::Malformed(format!("vacation date {d}")));
        }
    }
    if let (Some(f), Some(t)) = (&vacation.from_date, &vacation.to_date) {
        if t <= f {
            return Err(JmapError::Malformed(
                "vacation toDate must be after fromDate".into(),
            ));
        }
    }
    if vacation.enabled
        && vacation
            .text_body
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        && vacation
            .html_body
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
    {
        return Err(JmapError::Malformed(
            "vacation reply is enabled but has no message body".into(),
        ));
    }
    let opt = |v: &Option<String>| -> Json { v.clone().map(Json::Str).unwrap_or(Json::Null) };
    let patch = vec![
        ("isEnabled".into(), Json::Bool(vacation.enabled)),
        ("fromDate".into(), opt(&vacation.from_date)),
        ("toDate".into(), opt(&vacation.to_date)),
        ("subject".into(), opt(&vacation.subject)),
        ("textBody".into(), opt(&vacation.text_body)),
        ("htmlBody".into(), opt(&vacation.html_body)),
    ];
    plan_set(
        session,
        account_id,
        if_in_state,
        Vec::new(),
        vec![("singleton".into(), Json::Obj(patch))],
        Vec::new(),
    )
}

// ---------- State changes / push (RFC 8620 sections 7.1/7.2) ----------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateChange {
    /// accountId -> type name -> new state string
    pub changed: BTreeMap<String, BTreeMap<String, String>>,
}
pub fn parse_state_change(json: &str) -> JmapResult<StateChange> {
    let j = parse(json)?;
    if opt_str(&j, "@type").as_deref() != Some("StateChange") {
        return Err(JmapError::Malformed("not a StateChange".into()));
    }
    let mut changed = BTreeMap::new();
    if let Some(Json::Obj(accounts)) = j.get("changed") {
        for (acct, types) in accounts {
            let mut map = BTreeMap::new();
            if let Json::Obj(pairs) = types {
                for (ty, state) in pairs {
                    if let Some(s) = state.as_str() {
                        map.insert(ty.clone(), s.into());
                    }
                }
            }
            changed.insert(acct.clone(), map);
        }
    }
    Ok(StateChange { changed })
}
impl StateChange {
    /// Which local syncs a change triggers; unknown types ignored.
    pub fn needs_mail_sync(&self, account_id: &str) -> bool {
        self.changed
            .get(account_id)
            .map(|m| {
                m.keys()
                    .any(|t| matches!(t.as_str(), "Email" | "Mailbox" | "Thread"))
            })
            .unwrap_or(false)
    }
}

/// PushSubscription create plan: https endpoint only, expiry kept
/// as supplied (host owns keys; verification code never planned
/// here because it arrives out of band).
pub fn plan_push_subscription(
    url: &str,
    types: &[&str],
    expires: Option<&str>,
) -> JmapResult<Json> {
    if !url.starts_with("https://") || url.len() > MAX_FIELD_BYTES {
        return Err(JmapError::Malformed("push url must be https".into()));
    }
    let mut pairs = vec![
        ("url".into(), Json::Str(url.into())),
        (
            "types".into(),
            Json::Arr(types.iter().map(|t| Json::Str((*t).into())).collect()),
        ),
    ];
    if let Some(e) = expires {
        pairs.push(("expires".into(), Json::Str(e.into())));
    }
    Ok(Json::Obj(pairs))
}

/// SearchSnippet/get plan + parse (RFC 8621 section 5).
pub fn plan_search_snippets(
    account_id: &str,
    filter: Json,
    email_ids: &[String],
) -> JmapResult<Json> {
    validate_email_filter(&filter, 0)?;
    Ok(Json::Obj(vec![
        ("accountId".into(), Json::Str(account_id.into())),
        ("filter".into(), filter),
        ("emailIds".into(), ids_json(email_ids, 0)?),
    ]))
}
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SearchSnippet {
    pub email_id: String,
    pub subject: Option<String>,
    pub preview: Option<String>,
}
pub fn parse_search_snippet(j: &Json) -> SearchSnippet {
    SearchSnippet {
        email_id: opt_str(j, "emailId").unwrap_or_default(),
        subject: opt_str(j, "subject"),
        preview: opt_str(j, "preview"),
    }
}

/// Sync-round planner: given stored states and a StateChange (or
/// none), decide the ordered /changes calls to make. Pure: the
/// host executes and feeds results back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStep {
    pub type_name: String,
    pub since_state: String,
}
pub fn plan_sync_round(
    stored: &BTreeMap<String, String>,
    change: Option<&StateChange>,
    account_id: &str,
) -> Vec<SyncStep> {
    let mut steps = Vec::new();
    for ty in ["Mailbox", "Email", "Thread", "Identity"] {
        let since = stored.get(ty).cloned().unwrap_or_default();
        let changed = change
            .and_then(|c| c.changed.get(account_id))
            .map(|m| m.get(ty).map(|s| s != &since).unwrap_or(false))
            .unwrap_or(true);
        if changed {
            steps.push(SyncStep {
                type_name: ty.into(),
                since_state: since,
            });
        }
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_json() -> &'static str {
        r#"{
          "capabilities": {
            "urn:ietf:params:jmap:core": {"maxSizeUpload": 50000000, "maxConcurrentUpload": 4,
              "maxSizeRequest": 10000000, "maxConcurrentRequests": 4, "maxCallsInRequest": 16,
              "maxObjectsInGet": 500, "maxObjectsInSet": 500,
              "collationAlgorithms": ["i;ascii-numeric", "i;ascii-casemap", "i;unicode-casemap"]},
            "urn:ietf:params:jmap:mail": {},
            "urn:ietf:params:jmap:submission": {},
            "urn:ietf:params:jmap:vacationresponse": {}
          },
          "accounts": {"A1": {"name": "user@example.com", "isPersonal": true, "isReadOnly": false,
            "accountCapabilities": {
              "urn:ietf:params:jmap:mail": {"maxMailboxesPerEmail": null, "maxMailboxDepth": null,
                "maxSizeMailboxName": 490, "maxSizeAttachmentsPerEmail": 50000000,
                "emailQuerySortOptions": ["receivedAt", "size", "from", "to", "subject", "sentAt"],
                "mayCreateTopLevelMailbox": true},
              "urn:ietf:params:jmap:submission": {"maxDelayedSend": 442, "submissionExtensions": {}}}}},
          "primaryAccounts": {"urn:ietf:params:jmap:mail": "A1", "urn:ietf:params:jmap:submission": "A1"},
          "username": "user@example.com",
          "apiUrl": "https://jmap.example.com/api/",
          "downloadUrl": "https://jmap.example.com/download/{accountId}/{blobId}/{name}?type={type}",
          "uploadUrl": "https://jmap.example.com/upload/{accountId}/",
          "eventSourceUrl": "https://jmap.example.com/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
          "state": "75128aab4b1b"
        }"#
    }

    #[test]
    fn session_parses_and_negotiates() {
        let s = parse_session(session_json()).unwrap();
        assert_eq!(s.limits.max_calls_in_request, 16);
        assert_eq!(s.primary_account(CAP_MAIL).unwrap().id, "A1");
        assert_eq!(
            s.primary_account(CAP_MAIL).unwrap().max_size_mailbox_name,
            Some(490)
        );
        let n = negotiate(
            &s,
            &[CAP_CORE, CAP_MAIL, CAP_SUBMISSION, "urn:example:unknown"],
        );
        assert!(n.can_read_mail && n.can_submit && n.can_vacation);
        assert_eq!(n.missing, vec!["urn:example:unknown"]);
    }

    #[test]
    fn session_refuses_plaintext_and_missing_core() {
        let bad = session_json().replace(
            "https://jmap.example.com/api/",
            "http://jmap.example.com/api/",
        );
        assert!(parse_session(&bad).is_err());
        let bad2 = session_json().replace("urn:ietf:params:jmap:core", "urn:example:core");
        assert!(matches!(
            parse_session(&bad2),
            Err(JmapError::CapabilityMissing(_))
        ));
    }

    #[test]
    fn id_and_keyword_validation() {
        assert!(validate_id("M123_abc-XYZ").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id("a b").is_err());
        assert!(validate_creation_id("9abc").is_err());
        assert!(validate_keyword("$seen").is_ok());
        assert!(validate_keyword("bad kw").is_err());
        assert!(validate_keyword("bad%kw").is_err());
    }

    #[test]
    fn keyword_flag_round_trip_preserves_unknown() {
        let (f, unknown) = flags_from_keywords(&[
            "$seen".into(),
            "$flagged".into(),
            "$junk".into(),
            "custom".into(),
        ]);
        assert!(f.read && f.flagged && !f.draft);
        assert_eq!(unknown, vec!["$junk", "custom"]);
        assert_eq!(keywords_from_flags(f), vec!["$seen", "$flagged"]);
    }

    #[test]
    fn blob_and_event_urls_expand_encoded() {
        let s = parse_session(session_json()).unwrap();
        let u = expand_download_url(
            &s.download_url,
            "A1",
            "B2",
            "my file.pdf",
            "application/pdf",
        )
        .unwrap();
        assert_eq!(
            u,
            "https://jmap.example.com/download/A1/B2/my%20file.pdf?type=application%2Fpdf"
        );
        let e = expand_event_source_url(&s.event_source_url, &["Email", "Mailbox"], "state", 30)
            .unwrap();
        assert!(e.contains("types=Email%2CMailbox") && e.contains("ping=30"));
        assert!(expand_event_source_url(&s.event_source_url, &[], "later", 30).is_err());
        assert!(plan_upload(&s, "A1", 60_000_000, "text/plain").is_err());
        assert!(plan_upload(&s, "A1", 10, "text/plain").is_ok());
    }

    #[test]
    fn request_build_and_response_parse_with_result_reference() {
        let s = parse_session(session_json()).unwrap();
        let query = plan_email_query(&s, "A1", None, "receivedAt", false, 0, 50, true).unwrap();
        let get_args = Json::Obj(vec![
            ("accountId".into(), Json::Str("A1".into())),
            ("#ids".into(), result_reference("c0", "Email/query", "/ids")),
        ]);
        let body = build_request(
            &s,
            &[CAP_CORE, CAP_MAIL],
            &[
                MethodCall {
                    name: "Email/query".into(),
                    args: query,
                    call_id: "c0".into(),
                },
                MethodCall {
                    name: "Email/get".into(),
                    args: get_args,
                    call_id: "c1".into(),
                },
            ],
        )
        .unwrap();
        assert!(body.contains("resultOf"));
        assert!(build_request(
            &s,
            &[CAP_MAIL],
            &[MethodCall {
                name: "Email/query".into(),
                args: Json::Null,
                call_id: "x".into()
            }]
        )
        .is_err());
        let resp = parse_response(
            r#"{"methodResponses":[["Email/query",{"accountId":"A1","ids":["e1"],"total":1},"c0"],
            ["error",{"type":"invalidArguments"},"c1"]],"sessionState":"s2","createdIds":{"tmp":"e9"}}"#,
        )
        .unwrap();
        assert_eq!(resp.session_state, "s2");
        assert_eq!(resp.error_for("c1").as_deref(), Some("invalidArguments"));
        assert_eq!(resp.created_ids.get("tmp").map(String::as_str), Some("e9"));
        assert!(parse_response(
            r#"{"type":"urn:ietf:params:jmap:error:limit","detail":"too big"}"#
        )
        .is_err());
    }

    #[test]
    fn email_query_sort_and_filter_validation() {
        let s = parse_session(session_json()).unwrap();
        assert!(plan_email_query(&s, "A1", None, "bogusSort", true, 0, 0, false).is_err());
        let filter = crate::parse_json(
            r#"{"operator":"AND","conditions":[{"inMailbox":"mb1"},{"hasKeyword":"$seen"}]}"#,
        )
        .unwrap();
        assert!(validate_email_filter(&filter, 0).is_ok());
        let bad = crate::parse_json(r#"{"nonsense":1}"#).unwrap();
        assert!(validate_email_filter(&bad, 0).is_err());
    }

    #[test]
    fn patch_and_set_plans_and_result() {
        let s = parse_session(session_json()).unwrap();
        let patch =
            plan_email_patch(&["$seen".into()], &["$draft".into()], &["mb2".into()], &[]).unwrap();
        assert!(patch.get("keywords/$seen").is_some());
        assert_eq!(patch.get("keywords/$draft"), Some(&Json::Null));
        let set = plan_set(
            &s,
            "A1",
            Some("state1"),
            Vec::new(),
            vec![("e1".into(), patch)],
            vec!["e2".into()],
        )
        .unwrap();
        assert!(set.get("update").is_some() && set.get("destroy").is_some());
        let args = crate::parse_json(
            r#"{"oldState":"state1","newState":"state2","created":{"tmp":{"id":"e9"}},
               "updated":{"e1":null},"destroyed":["e2"],
               "notUpdated":{"e3":{"type":"notFound"}}}"#,
        )
        .unwrap();
        let r = parse_set_result(&args);
        assert_eq!(r.created.get("tmp").map(String::as_str), Some("e9"));
        assert_eq!(
            r.not_updated.get("e3").map(String::as_str),
            Some("notFound")
        );
    }

    #[test]
    fn mailbox_email_thread_identity_parse() {
        let mb = parse_mailbox(&crate::parse_json(r#"{"id":"mb1","name":"Inbox","role":"inbox","totalEmails":10,"unreadEmails":2,"isSubscribed":true}"#).unwrap()).unwrap();
        assert_eq!(
            local_folder_for_role(mb.role.as_deref().unwrap()),
            Some("Inbox")
        );
        assert_eq!(local_folder_for_role("important"), None);
        let em = parse_email_summary(
            &crate::parse_json(
                r#"{"id":"e1","blobId":"b1","threadId":"t1","mailboxIds":{"mb1":true},
                   "keywords":{"$seen":true,"$forwarded":true},"size":1234,
                   "from":[{"name":"Ann","email":"ann@example.com"}],
                   "to":[{"email":"me@example.com"}],"subject":"Hi","preview":"hello",
                   "hasAttachment":true,"attachments":[{"blobId":"att1"}]}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(em.flags.read);
        assert_eq!(em.unknown_keywords, vec!["$forwarded"]);
        assert_eq!(em.attachment_blob_ids, vec!["att1"]);
        let th = parse_thread(&crate::parse_json(r#"{"id":"t1","emailIds":["e1","e2"]}"#).unwrap())
            .unwrap();
        assert_eq!(th.email_ids.len(), 2);
        let idn = parse_identity(
            &crate::parse_json(
                r#"{"id":"i1","name":"Me","email":"me@example.com","mayDelete":false}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(idn.email, "me@example.com");
    }

    #[test]
    fn submission_and_vacation_plans() {
        let s = parse_session(session_json()).unwrap();
        let sub = plan_submission(
            &s,
            "A1",
            "i1",
            "e1",
            "me@example.com",
            &["you@example.com".into()],
            None,
        )
        .unwrap();
        assert!(sub.get("create").is_some());
        assert!(plan_submission(
            &s,
            "A1",
            "i1",
            "e1",
            "not-an-address",
            &["you@example.com".into()],
            None
        )
        .is_err());
        let vac = plan_vacation(
            &s,
            "A1",
            true,
            Some("2026-12-20T00:00:00Z"),
            Some("2026-12-27T00:00:00Z"),
            Some("Away"),
            Some("Back soon"),
        )
        .unwrap();
        assert!(vac.get("update").is_some());
        assert!(plan_vacation(
            &s,
            "A1",
            true,
            Some("2026-12-27T00:00:00Z"),
            Some("2026-12-20T00:00:00Z"),
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn state_change_and_sync_round() {
        let sc = parse_state_change(
            r#"{"@type":"StateChange","changed":{"A1":{"Email":"s9","Mailbox":"s3"}}}"#,
        )
        .unwrap();
        assert!(sc.needs_mail_sync("A1"));
        assert!(!sc.needs_mail_sync("other"));
        let mut stored = BTreeMap::new();
        stored.insert("Email".to_string(), "s8".to_string());
        stored.insert("Mailbox".to_string(), "s3".to_string());
        let steps = plan_sync_round(&stored, Some(&sc), "A1");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].type_name, "Email");
        let all = plan_sync_round(&stored, None, "A1");
        assert_eq!(all.len(), 4);
    }

    #[test]
    fn changes_and_snippets_and_push() {
        let args = crate::parse_json(r#"{"oldState":"a","newState":"b","hasMoreChanges":true,"created":["e1"],"updated":[],"destroyed":["e2"]}"#).unwrap();
        let c = parse_changes(&args);
        assert!(c.has_more && c.created == vec!["e1"]);
        let plan = plan_search_snippets(
            "A1",
            crate::parse_json(r#"{"text":"invoice"}"#).unwrap(),
            &["e1".into()],
        )
        .unwrap();
        assert!(plan.get("emailIds").is_some());
        assert!(plan_push_subscription("https://push.example.com/hook", &["Email"], None).is_ok());
        assert!(plan_push_subscription("http://push.example.com/hook", &["Email"], None).is_err());
    }
}
