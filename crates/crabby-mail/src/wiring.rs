//! Live wiring between the account-setup UI, the credential
//! source, IMAP sync, and the SMTP offline outbox.
//!
//! Credential rules (enforced here, not left to the UI):
//! - A password is held in memory for the session
//!   ([`SessionVault`]), read once from `CRABBY_MAIL_PASSWORD`,
//!   or — only when the user opts in — stored in the OS
//!   keychain (`crate::keychain`: Secret Service / Credential
//!   Manager / macOS Keychain, no file fallback). It is never
//!   written to the JSON store or logged, and its `Debug`
//!   output is redacted. The UI labels the source honestly.
//! - OAuth accounts authenticate with SASL XOAUTH2 /
//!   OAUTHBEARER (IMAP + SMTP). The refresh token lives in
//!   the OS keychain, the access token in memory only,
//!   refreshed proactively before a cycle; `invalid_grant`
//!   clears the credential and asks for a fresh sign-in
//!   instead of retrying forever. Provider sign-in itself is
//!   `crate::oauth::OAuthFlow` (loopback redirect + PKCE);
//!   it completes only with a configured client id (see
//!   docs/CRABBY_MAIL_OAUTH.md).
//! - Shared vault (Leap-20): the same grant mints Crabby
//!   Calendar CalDAV Bearer tokens
//!   ([`SessionVault::mint_calendar_token`]) when the
//!   sign-in granted calendar scopes. The calendar access
//!   token is cached separately in memory so minting never
//!   clobbers the mail token; a mail-only grant surfaces
//!   `invalid_scope` as an honest re-sign-in request and
//!   keeps mail working.
//! - Account setup refuses plaintext (`TlsMode::None`) server
//!   configs outright, matching the protocol layer's refusal to
//!   send credentials unencrypted.
//! - Saving an account never marks it Connected. Only a
//!   completed sync cycle does that; failures surface as
//!   Offline (network) or Failed with the server's scrubbed
//!   error text, and queued mail stays queued.
//!
//! One cycle: incremental multi-folder IMAP sync (CONDSTORE
//! flag refresh, expunge reconciliation, UIDVALIDITY relabel —
//! see `protocol::sync_with_client_auth`), SMTP outbox drain,
//! APPEND of sent mail to the server Sent folder via a
//! persisted pending-append queue (retried with backoff,
//! Message-ID dedupe before re-APPEND, TRYCREATE recovery),
//! and upload of changed compose drafts to server Drafts
//! (replacing the previous server copy). [`IdleWatch`] +
//! [`run_idle_session`] drive a persistent IDLE connection
//! (one login, re-IDLE rounds) with a labeled polling fallback
//! when the server has no IDLE.

use std::fmt;

use crate::keychain::{oauth_refresh_key, password_key, SecretStore, KEYCHAIN_SERVICE};
use crate::protocol::{
    refetch_attachment_with_client, scrub, send_queued_auth, send_queued_with_client,
    sync_account_auth, sync_with_client_auth, AttachmentRefetch, AuthCredential, DrainReport,
    ImapClient, ImapSearch, MailError, QueueState, Secret, SmtpClient, SyncReport, Transport,
};
use crate::{
    is_valid_email, Account, FolderKind, JmapAccountConfig, JmapAuthMode, MailStore, PendingAppend,
    Pop3AccountConfig, ServerConfig, SyncState, TlsMode,
};

/// Environment variable read once at startup for the account
/// password / app password. Session-only; never persisted.
pub const PASSWORD_ENV: &str = "CRABBY_MAIL_PASSWORD";

/// Newest messages imported per folder on each sync.
pub const SYNC_LIMIT_PER_FOLDER: usize = 100;

// ---------------------------------------------------------------- credentials

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSourceKind {
    None,
    Environment,
    Session,
    /// Password loaded from the OS keychain (user opted in).
    Keychain,
    /// OAuth sign-in; refresh token in the OS keychain, access
    /// token in memory only.
    OAuth,
    /// OAuth sign-in held for this session only (keychain
    /// unavailable or declined; sign-in repeats next launch).
    OAuthSession,
}

impl CredentialSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            CredentialSourceKind::None => "no credential yet",
            CredentialSourceKind::Environment => {
                "password from CRABBY_MAIL_PASSWORD (session only, not saved)"
            }
            CredentialSourceKind::Session => "password held for this session only (not saved)",
            CredentialSourceKind::Keychain => "password from the OS keychain",
            CredentialSourceKind::OAuth => {
                "OAuth sign-in (refresh token in OS keychain, access token in memory)"
            }
            CredentialSourceKind::OAuthSession => {
                "OAuth sign-in held for this session only (not saved)"
            }
        }
    }
}

enum VaultCredential {
    Password(String),
    OAuth(Box<OAuthCredential>),
}

struct OAuthCredential {
    provider: crate::oauth::OAuthProvider,
    client_id: String,
    tokens: crate::oauth::TokenSet,
    refresh_in_keychain: bool,
    /// Cached Calendar/CalDAV access token (Leap-20 shared
    /// vault), minted from the same refresh token with
    /// calendar scopes. Separate from the mail token so the
    /// two surfaces never invalidate each other's cache.
    calendar_tokens: Option<crate::oauth::TokenSet>,
}

/// In-memory credential holder: a password, or an OAuth token
/// set. Values are overwritten on clear/drop and never appear
/// in `Debug`, logs, or the store. Persistence, when the user
/// opts in, goes only to the OS keychain (`crate::keychain`) —
/// never to `mailbox.json`.
pub struct SessionVault {
    credential: Option<VaultCredential>,
    kind: CredentialSourceKind,
}

impl Default for SessionVault {
    fn default() -> Self {
        Self::empty()
    }
}

impl SessionVault {
    pub fn empty() -> Self {
        Self {
            credential: None,
            kind: CredentialSourceKind::None,
        }
    }

    /// Read `CRABBY_MAIL_PASSWORD` once. Empty counts as absent.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var(PASSWORD_ENV).ok())
    }

    pub fn from_env_value(value: Option<String>) -> Self {
        match value {
            Some(v) if !v.is_empty() => Self {
                credential: Some(VaultCredential::Password(v)),
                kind: CredentialSourceKind::Environment,
            },
            _ => Self::empty(),
        }
    }

    /// Hold a typed password for this session only.
    pub fn set_session(&mut self, value: String) {
        self.clear();
        if !value.is_empty() {
            self.credential = Some(VaultCredential::Password(value));
            self.kind = CredentialSourceKind::Session;
        }
    }

    /// Hold a password loaded from the OS keychain.
    pub fn set_keychain_password(&mut self, value: String) {
        self.clear();
        if !value.is_empty() {
            self.credential = Some(VaultCredential::Password(value));
            self.kind = CredentialSourceKind::Keychain;
        }
    }

    /// Hold an OAuth token set after provider sign-in (or after
    /// loading the refresh token from the keychain, in which
    /// case the access token starts empty and
    /// [`SessionVault::ensure_fresh`] mints one before use).
    pub fn set_oauth(
        &mut self,
        provider: crate::oauth::OAuthProvider,
        client_id: String,
        tokens: crate::oauth::TokenSet,
        refresh_in_keychain: bool,
    ) {
        self.clear();
        self.credential = Some(VaultCredential::OAuth(Box::new(OAuthCredential {
            provider,
            client_id,
            tokens,
            refresh_in_keychain,
            calendar_tokens: None,
        })));
        self.kind = if refresh_in_keychain {
            CredentialSourceKind::OAuth
        } else {
            CredentialSourceKind::OAuthSession
        };
    }

    pub fn clear(&mut self) {
        match self.credential.take() {
            Some(VaultCredential::Password(mut v)) => wipe(&mut v),
            Some(VaultCredential::OAuth(mut cred)) => {
                wipe(&mut cred.tokens.access_token);
                if let Some(refresh) = cred.tokens.refresh_token.as_mut() {
                    wipe(refresh);
                }
                if let Some(calendar) = cred.calendar_tokens.as_mut() {
                    wipe(&mut calendar.access_token);
                    if let Some(refresh) = calendar.refresh_token.as_mut() {
                        wipe(refresh);
                    }
                }
            }
            None => {}
        }
        self.kind = CredentialSourceKind::None;
    }

    pub fn has_credential(&self) -> bool {
        match &self.credential {
            Some(VaultCredential::Password(v)) => !v.is_empty(),
            Some(VaultCredential::OAuth(cred)) => {
                !cred.tokens.access_token.is_empty() || cred.tokens.can_refresh()
            }
            None => false,
        }
    }

    pub fn is_oauth(&self) -> bool {
        matches!(self.credential, Some(VaultCredential::OAuth(_)))
    }

    pub fn oauth_provider(&self) -> Option<crate::oauth::OAuthProvider> {
        match &self.credential {
            Some(VaultCredential::OAuth(cred)) => Some(cred.provider),
            _ => None,
        }
    }

    pub fn kind(&self) -> CredentialSourceKind {
        if self.has_credential() {
            self.kind
        } else {
            CredentialSourceKind::None
        }
    }

    /// A fresh password `Secret` for one connect attempt.
    /// `None` for OAuth credentials (use
    /// [`SessionVault::auth_credential`]).
    pub fn secret(&self) -> Option<Secret> {
        match &self.credential {
            Some(VaultCredential::Password(v)) if !v.is_empty() => Some(Secret::new(v.clone())),
            _ => None,
        }
    }

    /// The credential for one connect attempt, password or
    /// XOAUTH2. `None` when an OAuth access token still has to
    /// be minted by [`SessionVault::ensure_fresh`].
    pub fn auth_credential(&self) -> Option<AuthCredential> {
        match &self.credential {
            Some(VaultCredential::Password(v)) if !v.is_empty() => {
                Some(AuthCredential::password(v.clone()))
            }
            Some(VaultCredential::OAuth(cred)) if !cred.tokens.access_token.is_empty() => {
                Some(AuthCredential::xoauth2(cred.tokens.access_token.clone()))
            }
            _ => None,
        }
    }

    /// Refresh the OAuth access token when it is missing or
    /// near expiry. Returns true when a refresh happened. On
    /// `invalid_grant` the credential is cleared and the error
    /// tells the user to sign in again — retrying a dead
    /// refresh token forever would just hammer the provider.
    /// A rotated refresh token is written back to the keychain
    /// when it lives there.
    pub fn ensure_fresh(
        &mut self,
        endpoint: &dyn crate::oauth::TokenEndpoint,
        keychain: Option<&dyn SecretStore>,
        email: &str,
        now_unix: i64,
    ) -> Result<bool, String> {
        let Some(VaultCredential::OAuth(cred)) = &mut self.credential else {
            return Ok(false);
        };
        if !cred.tokens.access_token.is_empty() && !cred.tokens.needs_refresh(now_unix) {
            return Ok(false);
        }
        let provider = cred.provider;
        let client_id = cred.client_id.clone();
        let in_keychain = cred.refresh_in_keychain;
        match crate::oauth::refresh_tokens(endpoint, &provider, &client_id, &cred.tokens, now_unix)
        {
            Ok(fresh) => {
                let rotated = fresh.refresh_token.clone();
                cred.tokens = fresh;
                if in_keychain {
                    if let (Some(store), Some(refresh)) = (keychain, rotated) {
                        // Best-effort: the in-memory token works
                        // either way; a keychain write failure
                        // only means signing in again next launch
                        // if the provider invalidated the old one.
                        let _ = store.set(
                            KEYCHAIN_SERVICE,
                            &oauth_refresh_key(email, provider.id),
                            &refresh,
                        );
                    }
                }
                Ok(true)
            }
            Err(e) if crate::oauth::is_invalid_grant(&e) => {
                self.clear();
                Err("OAuth sign-in expired or was revoked; open Account and sign in again.".into())
            }
            Err(e) => Err(format!("refreshing the OAuth access token failed: {e}")),
        }
    }

    /// Mint (or reuse the cached) Calendar/CalDAV Bearer
    /// access token from this vault's OAuth grant — the
    /// shared-vault path Crabby Calendar sync uses instead
    /// of a pasted static token that dies in an hour.
    ///
    /// - Fresh cached calendar token: returned as-is, no
    ///   network call.
    /// - Otherwise a refresh grant with calendar scopes.
    ///   A rotated refresh token replaces the held one and
    ///   is written back to the keychain when it lives
    ///   there, exactly like [`SessionVault::ensure_fresh`].
    /// - `invalid_scope` (mail-only grant): honest error
    ///   asking for a re-sign-in granting calendar access;
    ///   the mail credential is kept.
    /// - `invalid_grant` (dead refresh token): credential
    ///   cleared, same as mail refresh.
    /// - Password / no credential / provider without
    ///   calendar scopes: honest error, nothing minted.
    pub fn mint_calendar_token(
        &mut self,
        endpoint: &dyn crate::oauth::TokenEndpoint,
        keychain: Option<&dyn SecretStore>,
        email: &str,
        now_unix: i64,
    ) -> Result<String, String> {
        let Some(VaultCredential::OAuth(cred)) = &mut self.credential else {
            return Err(
                "no OAuth sign-in held; Calendar Bearer tokens mint only from a \
                 provider sign-in (password accounts use Basic/Digest)"
                    .into(),
            );
        };
        if let Some(cached) = &cred.calendar_tokens {
            if !cached.access_token.is_empty() && !cached.needs_refresh(now_unix) {
                return Ok(cached.access_token.clone());
            }
        }
        let provider = cred.provider;
        // Refuse unsupported providers before any network.
        provider.scopes_for(crate::oauth::ScopeSet::Calendar)?;
        let client_id = cred.client_id.clone();
        let in_keychain = cred.refresh_in_keychain;
        match crate::oauth::refresh_tokens_for_scopes(
            endpoint,
            &provider,
            crate::oauth::ScopeSet::Calendar,
            &client_id,
            &cred.tokens,
            now_unix,
        ) {
            Ok(fresh) => {
                let access = fresh.access_token.clone();
                if let Some(rotated) = fresh.refresh_token.clone() {
                    cred.tokens.refresh_token = Some(rotated.clone());
                    if in_keychain {
                        if let Some(store) = keychain {
                            let _ = store.set(
                                KEYCHAIN_SERVICE,
                                &oauth_refresh_key(email, provider.id),
                                &rotated,
                            );
                        }
                    }
                }
                cred.calendar_tokens = Some(fresh);
                Ok(access)
            }
            Err(e) if crate::oauth::is_invalid_scope(&e) => Err(format!(
                "this {} sign-in granted mail access only; sign in again granting \
                 calendar access so Crabby Calendar can mint CalDAV tokens",
                provider.name
            )),
            Err(e) if crate::oauth::is_invalid_grant(&e) => {
                self.clear();
                Err("OAuth sign-in expired or was revoked; open Account and sign in again.".into())
            }
            Err(e) => Err(format!("minting the Calendar access token failed: {e}")),
        }
    }

    /// The cached calendar token when still fresh, without
    /// minting. `None` also when the vault holds no OAuth
    /// grant. Never returns an expired token as usable.
    pub fn cached_calendar_token(&self, now_unix: i64) -> Option<String> {
        match &self.credential {
            Some(VaultCredential::OAuth(cred)) => cred
                .calendar_tokens
                .as_ref()
                .filter(|t| !t.access_token.is_empty() && !t.needs_refresh(now_unix))
                .map(|t| t.access_token.clone()),
            _ => None,
        }
    }

    /// Load the account's credential from the OS keychain:
    /// a remembered password, or an OAuth refresh token (the
    /// access token is minted by `ensure_fresh` before the
    /// first connect). Returns false when the keychain holds
    /// nothing for this account. `client_id` is required for
    /// OAuth accounts (refresh needs it); without one the
    /// refresh token cannot be used and false is returned.
    pub fn load_from_keychain(
        &mut self,
        store: &dyn SecretStore,
        account: &Account,
        client_id: Option<String>,
    ) -> Result<bool, String> {
        match &account.auth_method {
            crate::AuthMethod::Password => {
                match store.get(KEYCHAIN_SERVICE, &password_key(&account.email)) {
                    Ok(Some(password)) => {
                        self.set_keychain_password(password);
                        Ok(true)
                    }
                    Ok(None) => Ok(false),
                    Err(e) => Err(e.to_string()),
                }
            }
            crate::AuthMethod::OAuth(provider_id) => {
                let Some(provider) = crate::oauth::provider_by_id(provider_id) else {
                    return Err(format!("unknown OAuth provider {provider_id:?}"));
                };
                let Some(client_id) = client_id.filter(|id| !id.trim().is_empty()) else {
                    return Ok(false);
                };
                match store.get(
                    KEYCHAIN_SERVICE,
                    &oauth_refresh_key(&account.email, provider.id),
                ) {
                    Ok(Some(refresh)) => {
                        self.set_oauth(
                            provider,
                            client_id,
                            crate::oauth::TokenSet {
                                access_token: String::new(),
                                refresh_token: Some(refresh),
                                expires_at_unix: 0,
                                scope: String::new(),
                            },
                            true,
                        );
                        Ok(true)
                    }
                    Ok(None) => Ok(false),
                    Err(e) => Err(e.to_string()),
                }
            }
        }
    }

    /// Persist the held credential to the OS keychain (password
    /// or OAuth refresh token). The caller surfaces errors
    /// honestly; nothing is written anywhere else.
    pub fn remember_in_keychain(
        &mut self,
        store: &dyn SecretStore,
        email: &str,
    ) -> Result<(), String> {
        match &mut self.credential {
            Some(VaultCredential::Password(value)) => {
                store
                    .set(KEYCHAIN_SERVICE, &password_key(email), value)
                    .map_err(|e| e.to_string())?;
                self.kind = CredentialSourceKind::Keychain;
                Ok(())
            }
            Some(VaultCredential::OAuth(cred)) => {
                let refresh = cred
                    .tokens
                    .refresh_token
                    .as_deref()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        "the provider issued no refresh token, so sign-in cannot be remembered"
                            .to_string()
                    })?;
                store
                    .set(
                        KEYCHAIN_SERVICE,
                        &oauth_refresh_key(email, cred.provider.id),
                        refresh,
                    )
                    .map_err(|e| e.to_string())?;
                cred.refresh_in_keychain = true;
                self.kind = CredentialSourceKind::OAuth;
                Ok(())
            }
            None => Err("no credential to remember".into()),
        }
    }

    /// Delete this account's keychain entries (password and
    /// OAuth refresh token). Used on disconnect; provider-side
    /// revocation is `oauth::revoke_token` where supported.
    pub fn forget_in_keychain(
        store: &dyn SecretStore,
        email: &str,
        provider_id: Option<&str>,
    ) -> Result<(), String> {
        store
            .delete(KEYCHAIN_SERVICE, &password_key(email))
            .map_err(|e| e.to_string())?;
        if let Some(provider_id) = provider_id {
            store
                .delete(KEYCHAIN_SERVICE, &oauth_refresh_key(email, provider_id))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

impl SessionVault {
    /// Apply the user's "Remember in OS keychain" choice.
    /// Remembering stores the held credential; *not*
    /// remembering deletes any previously stored entries for
    /// this email (password and every provider's refresh
    /// token), so opting out or switching auth method cannot
    /// leave a stale credential that the next launch silently
    /// loads. Returns a status-note suffix.
    pub fn apply_keychain_choice(
        &mut self,
        store: &dyn SecretStore,
        email: &str,
        remember: bool,
    ) -> Result<String, String> {
        if remember {
            self.remember_in_keychain(store, email)?;
            Ok(match self.kind {
                CredentialSourceKind::OAuth => " - refresh token in OS keychain".to_string(),
                _ => " - remembered in OS keychain".to_string(),
            })
        } else {
            Self::forget_all_in_keychain(store, email)?;
            match &mut self.credential {
                Some(VaultCredential::OAuth(cred)) => {
                    cred.refresh_in_keychain = false;
                    self.kind = CredentialSourceKind::OAuthSession;
                }
                Some(VaultCredential::Password(_)) => {
                    if self.kind == CredentialSourceKind::Keychain {
                        self.kind = CredentialSourceKind::Session;
                    }
                }
                None => {}
            }
            Ok(String::new())
        }
    }

    /// Delete the password entry and every provider's OAuth
    /// refresh-token entry for an email (account removed,
    /// email changed, or remember opted out).
    pub fn forget_all_in_keychain(store: &dyn SecretStore, email: &str) -> Result<(), String> {
        Self::forget_in_keychain(store, email, None)?;
        for provider in crate::oauth::PROVIDERS {
            store
                .delete(KEYCHAIN_SERVICE, &oauth_refresh_key(email, provider.id))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn wipe(value: &mut String) {
    // Best-effort overwrite of the live buffer.
    let bytes = unsafe { value.as_bytes_mut() };
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&*value);
}

impl fmt::Debug for SessionVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SessionVault {{ kind: {:?}, present: {} }}",
            self.kind(),
            self.has_credential()
        )
    }
}

impl Drop for SessionVault {
    fn drop(&mut self) {
        self.clear();
    }
}

// ---------------------------------------------------------------- account setup

/// Which transport an account uses. Applying one type clears
/// the other's configuration (see `Account::jmap`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountProtocol {
    #[default]
    ImapSmtp,
    /// POP3 download (UIDL-deduped into the local Inbox)
    /// plus SMTP submission.
    Pop3Smtp,
    Jmap,
}

impl AccountProtocol {
    pub fn label(self) -> &'static str {
        match self {
            AccountProtocol::ImapSmtp => "IMAP / SMTP",
            AccountProtocol::Pop3Smtp => "POP3 / SMTP",
            AccountProtocol::Jmap => "JMAP",
        }
    }
}

/// Editable account-setup form. `password` lives only in this
/// struct until `apply` moves it into a `Secret`; it is masked
/// in the UI and never serialized. For JMAP it holds the
/// Bearer token or app password, per `jmap_auth`.
#[derive(Clone)]
pub struct AccountSetupForm {
    pub protocol: AccountProtocol,
    /// JMAP session discovery URL; blank derives
    /// `https://<email domain>/.well-known/jmap` on apply.
    pub jmap_session_url: String,
    pub jmap_username: String,
    pub jmap_auth: JmapAuthMode,
    /// API endpoint recorded from the last session object
    /// (display only in the dialog; re-fetched every sync).
    pub jmap_api_url: String,
    pub display_name: String,
    pub email: String,
    pub imap_host: String,
    pub imap_port: String,
    pub imap_tls: TlsMode,
    pub imap_username: String,
    pub pop3_host: String,
    pub pop3_port: String,
    pub pop3_tls: TlsMode,
    pub pop3_username: String,
    /// POP3 only: delete each message on the server after a
    /// complete download. Default off (leave on server).
    pub pop3_delete_after_download: bool,
    pub smtp_host: String,
    pub smtp_port: String,
    pub smtp_tls: TlsMode,
    pub smtp_username: String,
    pub password: String,
    /// Validation / server errors to show in the dialog.
    pub errors: Vec<String>,
    /// Non-error note (e.g. credential source, honest limits).
    pub notice: String,
}

impl fmt::Debug for AccountSetupForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSetupForm")
            .field("email", &self.email)
            .field("imap_host", &self.imap_host)
            .field("smtp_host", &self.smtp_host)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Default for AccountSetupForm {
    fn default() -> Self {
        Self {
            protocol: AccountProtocol::ImapSmtp,
            jmap_session_url: String::new(),
            jmap_username: String::new(),
            jmap_auth: JmapAuthMode::Bearer,
            jmap_api_url: String::new(),
            display_name: String::new(),
            email: String::new(),
            imap_host: String::new(),
            imap_port: "993".into(),
            imap_tls: TlsMode::ImplicitTls,
            imap_username: String::new(),
            pop3_host: String::new(),
            pop3_port: "995".into(),
            pop3_tls: TlsMode::ImplicitTls,
            pop3_username: String::new(),
            pop3_delete_after_download: false,
            smtp_host: String::new(),
            smtp_port: "587".into(),
            smtp_tls: TlsMode::StartTls,
            smtp_username: String::new(),
            password: String::new(),
            errors: Vec::new(),
            notice: String::new(),
        }
    }
}

impl AccountSetupForm {
    /// Prefill from an existing account (password stays blank;
    /// blank means "keep the credential already held").
    pub fn from_account(account: Option<&Account>) -> Self {
        let mut form = Self::default();
        if let Some(acc) = account {
            if acc.sync_state != SyncState::DemoLocal {
                form.display_name = acc.display_name.clone();
                form.email = acc.email.clone();
            }
            if let Some(imap) = &acc.imap {
                form.imap_host = imap.host.clone();
                form.imap_port = imap.port.to_string();
                form.imap_tls = imap.tls;
                form.imap_username = imap.username.clone();
            }
            if let Some(pop3) = &acc.pop3 {
                form.protocol = AccountProtocol::Pop3Smtp;
                form.pop3_host = pop3.server.host.clone();
                form.pop3_port = pop3.server.port.to_string();
                form.pop3_tls = pop3.server.tls;
                form.pop3_username = pop3.server.username.clone();
                form.pop3_delete_after_download = pop3.delete_after_download;
            }
            if let Some(smtp) = &acc.smtp {
                form.smtp_host = smtp.host.clone();
                form.smtp_port = smtp.port.to_string();
                form.smtp_tls = smtp.tls;
                form.smtp_username = smtp.username.clone();
            }
            if let Some(jmap) = &acc.jmap {
                form.protocol = AccountProtocol::Jmap;
                form.jmap_session_url = jmap.session_url.clone();
                form.jmap_username = jmap.username.clone();
                form.jmap_auth = jmap.auth_mode;
                form.jmap_api_url = jmap.api_url.clone().unwrap_or_default();
            }
        }
        form
    }

    /// Deterministic fake values for screenshot QA. The password
    /// is an obvious fake and renders masked.
    pub fn demo() -> Self {
        Self {
            protocol: AccountProtocol::ImapSmtp,
            jmap_session_url: String::new(),
            jmap_username: String::new(),
            jmap_auth: JmapAuthMode::Bearer,
            jmap_api_url: String::new(),
            display_name: "Demo User".into(),
            email: "demo@example.com".into(),
            imap_host: "imap.example.com".into(),
            imap_port: "993".into(),
            imap_tls: TlsMode::ImplicitTls,
            imap_username: "demo@example.com".into(),
            pop3_host: "pop.example.com".into(),
            pop3_port: "995".into(),
            pop3_tls: TlsMode::ImplicitTls,
            pop3_username: "demo@example.com".into(),
            pop3_delete_after_download: false,
            smtp_host: "smtp.example.com".into(),
            smtp_port: "587".into(),
            smtp_tls: TlsMode::StartTls,
            smtp_username: "demo@example.com".into(),
            password: "demo-app-password".into(),
            errors: Vec::new(),
            notice: "Screenshot demo values - no real account is contacted.".into(),
        }
    }

    /// Deterministic fake JMAP values for screenshot QA. The
    /// token is an obvious fake and renders masked.
    pub fn demo_jmap() -> Self {
        Self {
            protocol: AccountProtocol::Jmap,
            jmap_session_url: "https://example.com/.well-known/jmap".into(),
            jmap_username: "demo@example.com".into(),
            jmap_auth: JmapAuthMode::Bearer,
            jmap_api_url: "https://jmap.example.com/api/".into(),
            display_name: "Demo User".into(),
            email: "demo@example.com".into(),
            password: "demo-jmap-token".into(),
            errors: Vec::new(),
            notice: "Screenshot demo values - no real account is contacted.".into(),
            ..Self::default()
        }
    }

    /// Leap-25: fill the server fields from an
    /// autodiscovery result. Only selectable (TLS, usable
    /// auth) servers are applied; IMAP is preferred when
    /// offered, otherwise a POP3 server fills a POP3/SMTP
    /// form. The password field is never touched, nothing
    /// is saved or contacted, and the notice names the
    /// source so the user can check the servers before
    /// saving. Returns the notice.
    pub fn apply_discovery(
        &mut self,
        result: &crate::autodiscovery::DiscoveryResult,
    ) -> Result<String, String> {
        use crate::autodiscovery::DiscoveredKind;
        let imap = result.best(DiscoveredKind::Imap);
        let pop3 = result.best(DiscoveredKind::Pop3);
        let smtp = result.best(DiscoveredKind::Smtp);
        if imap.is_none() && pop3.is_none() && smtp.is_none() {
            return Err(format!(
                "Discovery found no usable IMAP, POP3, or SMTP server. {}",
                result.warnings.join(" ")
            ));
        }
        if imap.is_none() {
            if let Some(server) = pop3 {
                self.protocol = AccountProtocol::Pop3Smtp;
                self.pop3_host = server.host.clone();
                self.pop3_port = server.port.to_string();
                self.pop3_tls = server.tls;
                if !server.username.is_empty() {
                    self.pop3_username = server.username.clone();
                }
            }
        } else {
            self.protocol = AccountProtocol::ImapSmtp;
        }
        if let Some(server) = imap {
            self.imap_host = server.host.clone();
            self.imap_port = server.port.to_string();
            self.imap_tls = server.tls;
            if !server.username.is_empty() {
                self.imap_username = server.username.clone();
            }
        }
        if let Some(server) = smtp {
            self.smtp_host = server.host.clone();
            self.smtp_port = server.port.to_string();
            self.smtp_tls = server.tls;
            if !server.username.is_empty() {
                self.smtp_username = server.username.clone();
            }
        }
        let mut notice = result.summary();
        let oauth_only = [imap, pop3, smtp].into_iter().flatten().any(|server| {
            !server.auth.is_empty()
                && server
                    .auth
                    .iter()
                    .all(|a| *a == crate::autodiscovery::DiscoveredAuth::OAuth2)
        });
        if oauth_only {
            notice.push_str(" This provider expects OAuth2 sign-in; a password may be refused.");
        }
        if !result.warnings.is_empty() {
            notice.push(' ');
            notice.push_str(&result.warnings.join(" "));
        }
        self.errors.clear();
        self.notice = notice.clone();
        Ok(notice)
    }

    /// Session URL that will be used: the typed value, or the
    /// RFC 8620 well-known derivation from the email domain.
    pub fn resolved_jmap_session_url(&self) -> String {
        let typed = self.jmap_session_url.trim();
        if !typed.is_empty() {
            return typed.to_string();
        }
        match self.email.trim().rsplit_once('@') {
            Some((_, domain)) if !domain.is_empty() => {
                format!("https://{domain}/.well-known/jmap")
            }
            _ => String::new(),
        }
    }

    fn username_or_email(&self, username: &str) -> String {
        let u = username.trim();
        if u.is_empty() {
            self.email.trim().to_string()
        } else {
            u.to_string()
        }
    }

    /// All validation errors, in field order. `has_credential`
    /// is true when the vault already holds a password, making
    /// the password field optional on re-save.
    pub fn validate(&self, has_credential: bool) -> Vec<String> {
        let mut errors = Vec::new();
        if !is_valid_email(self.email.trim()) {
            errors.push("Enter a valid email address.".into());
        }
        if self.protocol == AccountProtocol::Jmap {
            let url = self.resolved_jmap_session_url();
            if let Err(e) = validate_jmap_session_url(&url) {
                errors.push(e);
            }
            if self
                .jmap_username
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            {
                errors.push("JMAP username must not contain spaces.".into());
            }
            if self
                .password
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            {
                errors.push("The JMAP token / app password must not contain spaces.".into());
            }
            if self.password.is_empty() && !has_credential {
                errors.push(match self.jmap_auth {
                    JmapAuthMode::Bearer => {
                        "Enter the JMAP Bearer token (held for this session only, never saved), or set CRABBY_MAIL_PASSWORD."
                    }
                    JmapAuthMode::Basic => {
                        "Enter the JMAP app password (held for this session only, never saved), or set CRABBY_MAIL_PASSWORD."
                    }
                }
                .into());
            }
            return errors;
        }
        let incoming = if self.protocol == AccountProtocol::Pop3Smtp {
            ("POP3", &self.pop3_host, &self.pop3_port, self.pop3_tls)
        } else {
            ("IMAP", &self.imap_host, &self.imap_port, self.imap_tls)
        };
        for (label, host, port, tls) in [
            incoming,
            ("SMTP", &self.smtp_host, &self.smtp_port, self.smtp_tls),
        ] {
            if !is_valid_host(host.trim()) {
                errors.push(format!(
                    "{label} server must be a hostname like {}.example.com.",
                    label.to_ascii_lowercase()
                ));
            }
            match port.trim().parse::<u32>() {
                Ok(p) if (1..=65535).contains(&p) => {}
                _ => errors.push(format!("{label} port must be between 1 and 65535.")),
            }
            if tls == TlsMode::None {
                errors.push(format!(
                    "{label} must use STARTTLS or implicit TLS; plaintext login is refused."
                ));
            }
        }
        let incoming_user = if self.protocol == AccountProtocol::Pop3Smtp {
            ("POP3 username", &self.pop3_username)
        } else {
            ("IMAP username", &self.imap_username)
        };
        for (label, username) in [incoming_user, ("SMTP username", &self.smtp_username)] {
            if username
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            {
                errors.push(format!("{label} must not contain spaces."));
            }
        }
        if self.password.is_empty() && !has_credential {
            errors.push(
                "Enter the account password or app password (held for this session only, never saved), or set CRABBY_MAIL_PASSWORD."
                    .into(),
            );
        }
        errors
    }

    /// Write the account into the store. Updates `existing_id`
    /// when it names a configured account; a demo account is
    /// left untouched and a fresh account is created instead, so
    /// demo mail never mixes into a real mailbox. Returns the
    /// account id and the typed password (when present),
    /// clearing the form's copy either way. The caller must move
    /// the password straight into a [`SessionVault`] and never
    /// log or persist it.
    pub fn apply(
        &mut self,
        store: &mut MailStore,
        existing_id: Option<&str>,
        has_credential: bool,
    ) -> Result<(String, Option<String>), Vec<String>> {
        let errors = self.validate(has_credential);
        if !errors.is_empty() {
            self.errors = errors.clone();
            return Err(errors);
        }
        self.errors.clear();
        let email = self.email.trim().to_string();
        let display_name = {
            let name = self.display_name.trim();
            if name.is_empty() {
                email.split('@').next().unwrap_or("Mail").to_string()
            } else {
                name.to_string()
            }
        };
        let reusable = existing_id.filter(|id| {
            store
                .account(id)
                .is_some_and(|a| a.sync_state != SyncState::DemoLocal)
        });
        let account_id = match reusable {
            Some(id) => id.to_string(),
            None => store.add_account(&display_name, &email),
        };
        if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
            acc.display_name = display_name;
            acc.email = email;
            match self.protocol {
                AccountProtocol::ImapSmtp => {
                    acc.imap = Some(ServerConfig {
                        host: self.imap_host.trim().to_string(),
                        port: self.imap_port.trim().parse().unwrap_or(993),
                        tls: self.imap_tls,
                        username: self.username_or_email(&self.imap_username),
                    });
                    acc.smtp = Some(ServerConfig {
                        host: self.smtp_host.trim().to_string(),
                        port: self.smtp_port.trim().parse().unwrap_or(587),
                        tls: self.smtp_tls,
                        username: self.username_or_email(&self.smtp_username),
                    });
                    acc.pop3 = None;
                    acc.jmap = None;
                }
                AccountProtocol::Pop3Smtp => {
                    let server = ServerConfig {
                        host: self.pop3_host.trim().to_string(),
                        port: self.pop3_port.trim().parse().unwrap_or(995),
                        tls: self.pop3_tls,
                        username: self.username_or_email(&self.pop3_username),
                    };
                    // Seen UIDLs belong to one mailbox on one
                    // server: keep them across an edit that
                    // does not change host/username (dropping
                    // them would re-download everything), and
                    // reset them when it does (another mailbox's
                    // UIDLs must never suppress new mail).
                    let seen_uidls = acc
                        .pop3
                        .take()
                        .filter(|old| {
                            old.server.host == server.host && old.server.username == server.username
                        })
                        .map(|old| old.seen_uidls)
                        .unwrap_or_default();
                    acc.pop3 = Some(Pop3AccountConfig {
                        server,
                        delete_after_download: self.pop3_delete_after_download,
                        seen_uidls,
                    });
                    acc.smtp = Some(ServerConfig {
                        host: self.smtp_host.trim().to_string(),
                        port: self.smtp_port.trim().parse().unwrap_or(587),
                        tls: self.smtp_tls,
                        username: self.username_or_email(&self.smtp_username),
                    });
                    acc.imap = None;
                    acc.jmap = None;
                }
                AccountProtocol::Jmap => {
                    // Preserve recorded session state when the
                    // endpoint/username did not change, so an
                    // edit does not force a full resync; a
                    // changed endpoint resets it honestly.
                    let session_url = self.resolved_jmap_session_url();
                    let username = self.username_or_email(&self.jmap_username);
                    let previous = acc
                        .jmap
                        .take()
                        .filter(|old| old.session_url == session_url && old.username == username);
                    acc.jmap = Some(match previous {
                        Some(mut old) => {
                            old.auth_mode = self.jmap_auth;
                            old
                        }
                        None => JmapAccountConfig::new(&session_url, &username, self.jmap_auth),
                    });
                    acc.imap = None;
                    acc.smtp = None;
                    acc.pop3 = None;
                }
            }
            acc.auth_method = crate::AuthMethod::Password;
            // Configured, not connected: only a finished sync
            // cycle may claim Connected.
            acc.sync_state = SyncState::Offline;
        }
        let secret = if self.password.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.password))
        };
        Ok((account_id, secret))
    }
}

/// Hostname check for server fields: dot-separated labels of
/// letters/digits/hyphens (or `localhost`), no spaces, slashes,
/// or control characters that could break command framing.
pub fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host == "localhost" {
        return true;
    }
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// True when the account can sync: IMAP+SMTP, POP3+SMTP,
/// or a JMAP session endpoint configured.
pub fn account_is_configured(account: Option<&Account>) -> bool {
    account.is_some_and(|a| {
        a.jmap.is_some()
            || (a.imap.is_some() && a.smtp.is_some())
            || (a.pop3.is_some() && a.smtp.is_some())
    })
}

/// JMAP session URL rules (RFC 8620 section 2): HTTPS only,
/// no userinfo (credentials never ride in a URL that could
/// be logged), no whitespace/control characters, bounded.
pub fn validate_jmap_session_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("Enter the JMAP session URL, or a valid email so it can be derived.".into());
    }
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("JMAP session URL is too long or contains spaces.".into());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("JMAP session URL must start with https:// - plaintext is refused.".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("JMAP session URL must name a host without embedded credentials.".into());
    }
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority);
    if !is_valid_host(host.trim_matches(['[', ']'])) && host != "localhost" {
        return Err("JMAP session URL host must be a hostname like example.com.".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- queue status

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueStatus {
    pub queued: usize,
    pub due: usize,
    pub deferred: usize,
    pub failed: usize,
    pub next_attempt_unix: Option<i64>,
    pub last_error: Option<String>,
}

impl QueueStatus {
    pub fn summarize(store: &MailStore, account_id: &str, now_unix: i64) -> Self {
        let mut status = QueueStatus::default();
        for entry in store
            .outbox_queue
            .iter()
            .filter(|q| q.account_id == account_id)
        {
            match entry.state {
                QueueState::Queued | QueueState::Sending => {
                    status.queued += 1;
                    if entry.is_due(now_unix) {
                        status.due += 1;
                    } else {
                        status.deferred += 1;
                        status.next_attempt_unix = Some(
                            status
                                .next_attempt_unix
                                .map_or(entry.next_attempt_unix, |n| {
                                    n.min(entry.next_attempt_unix)
                                }),
                        );
                    }
                }
                QueueState::Failed => status.failed += 1,
                QueueState::Sent => {}
            }
            if status.last_error.is_none() {
                status.last_error = entry.last_error.clone();
            }
        }
        status
    }

    pub fn is_empty(&self) -> bool {
        self.queued == 0 && self.failed == 0
    }

    /// Footer-ready summary, e.g. "Outbox: 2 queued (1 due,
    /// next retry in 5m), 1 failed - kept for retry".
    pub fn label(&self, now_unix: i64) -> String {
        if self.is_empty() {
            return "Outbox empty".into();
        }
        let mut parts = Vec::new();
        if self.queued > 0 {
            let mut detail = Vec::new();
            if self.due > 0 {
                detail.push(format!("{} due", self.due));
            }
            if let Some(next) = self.next_attempt_unix {
                detail.push(format!("next retry {}", retry_label(next, now_unix)));
            }
            if detail.is_empty() {
                parts.push(format!("{} queued", self.queued));
            } else {
                parts.push(format!("{} queued ({})", self.queued, detail.join(", ")));
            }
        }
        if self.failed > 0 {
            parts.push(format!("{} failed - kept for retry", self.failed));
        }
        format!("Outbox: {}", parts.join(", "))
    }
}

fn retry_label(next_attempt_unix: i64, now_unix: i64) -> String {
    let delta = next_attempt_unix - now_unix;
    if delta <= 0 {
        "now".into()
    } else if delta < 60 {
        format!("in {delta}s")
    } else if delta < 3600 {
        format!("in {}m", (delta + 59) / 60)
    } else {
        format!("in {}h", (delta + 3599) / 3600)
    }
}

// ---------------------------------------------------------------- sync session

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPhase {
    NotConfigured,
    /// Configured with a credential; no cycle run yet.
    Ready,
    Connecting,
    Connected,
    Offline,
    Failed,
}

impl SyncPhase {
    pub fn label(self) -> &'static str {
        match self {
            SyncPhase::NotConfigured => "No account connected",
            SyncPhase::Ready => "Account configured - not synced yet",
            SyncPhase::Connecting => "Syncing...",
            // The cycle's connections close when it finishes
            // (IDLE is a separate watcher with its own label),
            // so this must not claim a live connection.
            SyncPhase::Connected => "Last sync succeeded",
            SyncPhase::Offline => "Offline - queued mail will retry",
            SyncPhase::Failed => "Sync failed - mail stays queued",
        }
    }
}

/// GUI-facing sync state machine. The window owns one of these;
/// a background thread runs the blocking cycle and reports a
/// [`CycleOutcome`] back, so the UI never blocks on the network
/// and never claims a state the cycle did not reach.
#[derive(Clone, Debug)]
pub struct SyncSession {
    pub phase: SyncPhase,
    pub last_error: Option<String>,
    pub last_summary: Option<String>,
    pub last_sync_unix: Option<i64>,
    pub queue: QueueStatus,
}

impl Default for SyncSession {
    fn default() -> Self {
        Self {
            phase: SyncPhase::NotConfigured,
            last_error: None,
            last_summary: None,
            last_sync_unix: None,
            queue: QueueStatus::default(),
        }
    }
}

impl SyncSession {
    pub fn refresh(&mut self, store: &MailStore, account_id: &str, now_unix: i64) {
        self.queue = QueueStatus::summarize(store, account_id, now_unix);
        if self.phase == SyncPhase::NotConfigured
            && account_is_configured(store.account(account_id))
        {
            self.phase = SyncPhase::Ready;
        }
    }

    /// Gate a cycle start. On refusal the phase/error describe
    /// exactly what is missing (setup vs credential).
    pub fn begin(
        &mut self,
        store: &MailStore,
        account_id: &str,
        has_credential: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        self.refresh(store, account_id, now_unix);
        if self.phase == SyncPhase::Connecting {
            return Err("A sync is already running.".into());
        }
        if !account_is_configured(store.account(account_id)) {
            self.phase = SyncPhase::NotConfigured;
            self.last_error = Some(
                "No mail account configured yet. Open Account to add IMAP/SMTP or POP3/SMTP servers, or a JMAP session.".into(),
            );
            return Err(self.last_error.clone().unwrap());
        }
        if !has_credential {
            self.phase = SyncPhase::Ready;
            self.last_error = Some(
                "No credential available for this session. Open Account to enter a password or sign in, or set CRABBY_MAIL_PASSWORD."
                    .into(),
            );
            return Err(self.last_error.clone().unwrap());
        }
        self.phase = SyncPhase::Connecting;
        self.last_error = None;
        Ok(())
    }

    pub fn finish(
        &mut self,
        store: &MailStore,
        account_id: &str,
        outcome: &CycleOutcome,
        now_unix: i64,
    ) {
        self.refresh(store, account_id, now_unix);
        self.last_summary = Some(outcome.summary());
        match (&outcome.error, outcome.offline) {
            (Some(err), true) => {
                self.phase = SyncPhase::Offline;
                self.last_error = Some(err.clone());
            }
            (Some(err), false) => {
                self.phase = SyncPhase::Failed;
                self.last_error = Some(err.clone());
            }
            (None, _) => {
                self.phase = SyncPhase::Connected;
                self.last_error = outcome.warning.clone();
                self.last_sync_unix = Some(now_unix);
            }
        }
    }

    /// One-line footer status: phase, queue, and last error.
    pub fn status_line(&self, now_unix: i64) -> String {
        let mut line = self.phase.label().to_string();
        if !self.queue.is_empty() {
            line.push_str(" - ");
            line.push_str(&self.queue.label(now_unix));
        }
        if let Some(err) = &self.last_error {
            line.push_str(" - ");
            line.push_str(err);
        } else if let Some(summary) = &self.last_summary {
            if self.phase == SyncPhase::Connected {
                line.push_str(" - ");
                line.push_str(summary);
            }
        }
        line
    }
}

// ---------------------------------------------------------------- cycle runner

#[derive(Clone, Debug, Default)]
pub struct CycleOutcome {
    pub sync: Option<SyncReport>,
    pub drain: Option<DrainReport>,
    /// Fatal for this cycle (sync failed; send not attempted,
    /// or send connect/auth failed after a good sync).
    pub error: Option<String>,
    /// Non-fatal: some queued entries failed and will retry.
    pub warning: Option<String>,
    /// True when the failure looks like no network link.
    pub offline: bool,
    /// True when SMTP was not contacted because nothing was due.
    pub smtp_skipped_nothing_due: bool,
    /// Sent messages APPENDed to the server Sent folder.
    pub appended_to_sent: usize,
    /// Compose drafts uploaded to the server Drafts folder.
    pub uploaded_drafts: usize,
    /// Sent messages still awaiting APPEND after this cycle.
    pub pending_appends: usize,
    /// Interpreted IMAP session profile summary (RFC 9051
    /// rev1/rev2, REPLACE, RFC 9738 limits) from the sync
    /// connection, when one was made. Shown in diagnostics;
    /// never fabricated for JMAP/demo accounts.
    pub imap_session: Option<String>,
}

impl CycleOutcome {
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(session) = &self.imap_session {
            parts.push(session.clone());
        }
        if let Some(sync) = &self.sync {
            parts.push(format!(
                "synced {} folders, {} new, {} already present",
                sync.folders_synced, sync.imported, sync.already_present
            ));
            if sync.removed > 0 {
                parts.push(format!("{} removed by another client", sync.removed));
            }
            if sync.flags_refreshed > 0 {
                parts.push(format!("{} flag update(s)", sync.flags_refreshed));
            }
            if sync.moves_pushed > 0 {
                parts.push(format!("moved {} on the server", sync.moves_pushed));
            }
            if sync.flags_pushed > 0 {
                parts.push(format!(
                    "pushed {} flag edit(s) to the server",
                    sync.flags_pushed
                ));
            }
            if sync.flag_conflicts > 0 {
                parts.push(format!(
                    "{} flag edit(s) conflicted with another client and stay pending",
                    sync.flag_conflicts
                ));
            }
            if sync.expunges_pushed > 0 {
                parts.push(format!(
                    "permanently deleted {} on the server",
                    sync.expunges_pushed
                ));
            }
            if !sync.server_change_errors.is_empty() {
                parts.push(format!(
                    "{} flag/deletion change(s) not pushed yet: {}",
                    sync.server_change_errors.len(),
                    sync.server_change_errors.join("; ")
                ));
            }
            if !sync.move_errors.is_empty() {
                parts.push(format!(
                    "{} move(s) not pushed yet: {}",
                    sync.move_errors.len(),
                    sync.move_errors.join("; ")
                ));
            }
            if sync.jmap_edits_pushed > 0 {
                parts.push(format!(
                    "pushed {} local edit(s) to the server",
                    sync.jmap_edits_pushed
                ));
            }
            if sync.jmap_destroys_pushed > 0 {
                parts.push(format!(
                    "permanently deleted {} on the server",
                    sync.jmap_destroys_pushed
                ));
            }
            if sync.jmap_edit_conflicts > 0 {
                parts.push(format!(
                    "{} local edit(s) conflicted with another client and stay queued",
                    sync.jmap_edit_conflicts
                ));
            }
            if sync.jmap_edits_pending > 0 {
                parts.push(format!(
                    "{} local edit(s) still queued for the server",
                    sync.jmap_edits_pending
                ));
            }
            if sync.folders_pruned > 0 {
                parts.push(format!(
                    "{} deleted server mailbox(es) pruned",
                    sync.folders_pruned
                ));
            }
            if sync.initial_sync_incomplete {
                parts.push("initial sync incomplete; older mail not fetched yet".into());
            }
            if sync.vacation_pushed {
                parts.push("vacation reply updated on the server".into());
            }
            if let Some(e) = &sync.vacation_error {
                parts.push(e.clone());
            }
            if let Some(e) = &sync.quota_error {
                parts.push(format!("quota not refreshed: {e}"));
            }
            if !sync.jmap_edit_errors.is_empty() {
                parts.push(sync.jmap_edit_errors.join("; "));
            }
            if !sync.folder_errors.is_empty() {
                parts.push(format!(
                    "{} folder(s) skipped: {}",
                    sync.folder_errors.len(),
                    sync.folder_errors.join("; ")
                ));
            }
        }
        if let Some(drain) = &self.drain {
            if !drain.sent_ids.is_empty() {
                parts.push(format!("sent {}", drain.sent_ids.len()));
            }
            if !drain.failed_ids.is_empty() {
                parts.push(format!(
                    "{} send(s) failed, will retry",
                    drain.failed_ids.len()
                ));
            }
            if drain.deferred > 0 {
                parts.push(format!("{} waiting for retry time", drain.deferred));
            }
        }
        if self.appended_to_sent > 0 {
            parts.push(format!("filed {} in server Sent", self.appended_to_sent));
        }
        if self.uploaded_drafts > 0 {
            parts.push(format!(
                "uploaded {} draft(s) to server Drafts",
                self.uploaded_drafts
            ));
        }
        if self.pending_appends > 0 {
            parts.push(format!(
                "{} sent message(s) still to file in server Sent",
                self.pending_appends
            ));
        }
        if self.smtp_skipped_nothing_due {
            parts.push("Outbox empty, SMTP not contacted".into());
        }
        if parts.is_empty() {
            match &self.error {
                Some(err) => err.clone(),
                None => "nothing to do".into(),
            }
        } else {
            parts.join("; ")
        }
    }
}

fn outcome_error(err: &MailError) -> CycleOutcome {
    CycleOutcome {
        error: Some(err.to_string()),
        offline: matches!(err, MailError::Io(_)),
        ..CycleOutcome::default()
    }
}

fn merge_warning(outcome: &mut CycleOutcome, warning: Option<String>) {
    if let Some(warning) = warning {
        outcome.warning = Some(match outcome.warning.take() {
            Some(existing) => format!("{existing}; {warning}"),
            None => warning,
        });
    }
}

/// Queue sent raw messages for APPEND to server Sent.
/// De-duplicated by Message-ID against entries already pending,
/// so a re-run cycle never files the same message twice.
pub fn enqueue_pending_appends(
    store: &mut MailStore,
    account_id: &str,
    raw_messages: &[String],
    now_unix: i64,
) -> usize {
    let mut queued = 0;
    for raw in raw_messages {
        let message_id = message_id_of_raw(raw);
        if let Some(mid) = &message_id {
            if store.pending_appends.iter().any(|q| {
                q.account_id == account_id && q.message_id.as_deref() == Some(mid.as_str())
            }) {
                continue;
            }
        }
        let id = format!(
            "append-{}-{}",
            now_unix,
            store.pending_appends.len() + queued + 1
        );
        store.pending_appends.push(PendingAppend {
            id,
            account_id: account_id.to_string(),
            folder_kind: FolderKind::Sent,
            raw_message: raw.clone(),
            message_id,
            queued_unix: now_unix,
            attempts: 0,
            next_attempt_unix: now_unix,
            last_error: None,
        });
        queued += 1;
    }
    queued
}

/// `Message-ID:` header value from a raw RFC 5322 message
/// (header block only, unfolding not needed for our own ids).
pub fn message_id_of_raw(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("message-id:") {
            let value = line[line.len() - rest.len()..].trim();
            let value = value.trim_matches(|c| c == '<' || c == '>');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Remote folder name for a system kind (special-use LIST
/// mapping), falling back to the conventional name.
fn remote_folder_name<T: Transport>(
    client: &mut ImapClient<T>,
    kind: FolderKind,
    fallback: &str,
) -> String {
    client
        .list_folders()
        .ok()
        .and_then(|folders| folders.into_iter().find(|f| f.kind == kind).map(|f| f.name))
        .unwrap_or_else(|| fallback.to_string())
}

/// APPEND with TRYCREATE recovery: when the server refuses
/// because the folder does not exist, CREATE it and retry once.
/// The synchronizing literal means the body was never sent on
/// the refused attempt.
fn append_with_trycreate<T: Transport>(
    client: &mut ImapClient<T>,
    folder: &str,
    flags: &crate::Flags,
    raw: &[u8],
) -> Result<crate::AppendResult, MailError> {
    match client.append(folder, flags, None, raw) {
        Ok(result) => Ok(result),
        Err(e) if e.to_string().to_ascii_uppercase().contains("TRYCREATE") => {
            client.create_folder(folder)?;
            client.append(folder, flags, None, raw)
        }
        Err(e) => Err(e),
    }
}

/// Attempt every due pending APPEND for the account on an
/// authenticated client. Retries (attempts > 0) first search
/// the target folder for the Message-ID: if a previous attempt
/// actually landed before a crash/disconnect, the entry is
/// retired instead of filing a duplicate. Failures back off
/// and stay queued; the mail is already delivered, so this is
/// never a send failure. Returns (filed, first warning).
pub fn attempt_pending_appends<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    now_unix: i64,
) -> (usize, Option<String>) {
    let due_ids: Vec<String> = store
        .pending_appends
        .iter()
        .filter(|q| q.account_id == account_id && q.is_due(now_unix))
        .map(|q| q.id.clone())
        .collect();
    if due_ids.is_empty() {
        return (0, None);
    }
    let sent_folder = remote_folder_name(client, FolderKind::Sent, "Sent");
    let flags = crate::Flags {
        read: true,
        ..crate::Flags::default()
    };
    let mut filed = 0usize;
    let mut first_warning = None;
    for id in due_ids {
        let Some(entry) = store.pending_appends.iter().find(|q| q.id == id).cloned() else {
            continue;
        };
        // Dedupe on retry: already on the server?
        if entry.attempts > 0 {
            if let Some(mid) = &entry.message_id {
                let already = client.select(&sent_folder).is_ok()
                    && client
                        .search(&ImapSearch {
                            header_message_id: Some(mid.clone()),
                            ..ImapSearch::default()
                        })
                        .map(|uids| !uids.is_empty())
                        .unwrap_or(false);
                if already {
                    store.pending_appends.retain(|q| q.id != id);
                    filed += 1;
                    continue;
                }
            }
        }
        match append_with_trycreate(client, &sent_folder, &flags, entry.raw_message.as_bytes()) {
            Ok(result) => {
                store.pending_appends.retain(|q| q.id != id);
                filed += 1;
                // Label the local Sent copy with its server UID
                // so expunge reconciliation can track it.
                if let (Some(uid), Some(mid)) = (result.uid, &entry.message_id) {
                    let remote = crate::RemoteFolder {
                        name: sent_folder.clone(),
                        delimiter: None,
                        attributes: Vec::new(),
                        kind: FolderKind::Sent,
                        status: None,
                    };
                    let label = crate::imap_label(&remote, result.uid_validity, uid);
                    if let Some(sent_local) = store
                        .system_folder(account_id, FolderKind::Sent)
                        .map(|f| f.id.clone())
                    {
                        if let Some(msg) = store.messages.iter_mut().find(|m| {
                            m.account_id == account_id
                                && m.folder_id == sent_local
                                && m.message_id_header.as_deref() == Some(mid.as_str())
                        }) {
                            if !msg.labels.contains(&label) {
                                msg.labels.push(label);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let warning =
                    format!("sent mail could not be filed in server {sent_folder} yet: {e}");
                if first_warning.is_none() {
                    first_warning = Some(warning.clone());
                }
                if let Some(pending) = store.pending_appends.iter_mut().find(|q| q.id == id) {
                    pending.attempts += 1;
                    pending.next_attempt_unix =
                        now_unix + PendingAppend::backoff_secs(pending.attempts);
                    pending.last_error = Some(warning);
                }
            }
        }
    }
    (filed, first_warning)
}

/// Upload changed compose drafts to the server Drafts folder.
/// A draft whose revision was already uploaded is skipped; an
/// edited draft with a known server UID is replaced
/// atomically with `UID REPLACE` (RFC 8508) when the server
/// advertises REPLACE, else APPENDs a fresh copy and
/// best-effort removes the previous server copy (UID STORE
/// \Deleted + UID EXPUNGE, UIDPLUS only — without it the old
/// copy stays rather than expunging other clients' deleted
/// mail). A REPLACE refusal falls back to the APPEND path in
/// the same cycle, with the refusal named in the warning.
/// Returns (uploaded, first warning).
pub fn upload_drafts_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    now_unix: i64,
) -> (usize, Option<String>) {
    let Some(account) = store.account(account_id).cloned() else {
        return (0, None);
    };
    let draft_ids: Vec<String> = store
        .drafts
        .iter()
        .filter(|d| {
            d.account_id == account_id
                && d.uploaded_revision != Some(d.revision)
                && !(d.to.is_empty() && d.subject.trim().is_empty() && d.body.trim().is_empty())
        })
        .map(|d| d.id.clone())
        .collect();
    if draft_ids.is_empty() {
        return (0, None);
    }
    let drafts_folder = remote_folder_name(client, FolderKind::Drafts, "Drafts");
    let from = crate::Address::new(Some(&account.display_name), &account.email);
    let mut uploaded = 0usize;
    let mut first_warning = None;
    for id in draft_ids {
        let Some(draft) = store.drafts.iter().find(|d| d.id == id).cloned() else {
            continue;
        };
        let old_uid = draft.remote_uid;
        // Atomic path: REPLACE names the old message in the
        // selected folder, so select Drafts first. Only when
        // the previous copy's UID is known and REPLACE is
        // advertised; anything else keeps the APPEND path.
        if let Some(old) = old_uid {
            if client.supports_replace() && client.select(&drafts_folder).is_ok() {
                match client.replace_draft(old, &drafts_folder, &draft, from.clone(), now_unix) {
                    Ok(result) => {
                        uploaded += 1;
                        if let Some(stored) = store.drafts.iter_mut().find(|d| d.id == id) {
                            // No APPENDUID (no UIDPLUS): the new
                            // UID is unknown, not the old one.
                            stored.remote_uid = result.uid;
                            stored.remote_uid_validity = result.uid_validity;
                            stored.uploaded_revision = Some(draft.revision);
                        }
                        continue;
                    }
                    Err(e) => {
                        if first_warning.is_none() {
                            first_warning = Some(format!(
                                "atomic draft replace refused ({e}); fell back to APPEND"
                            ));
                        }
                    }
                }
            }
        }
        match client.append_draft(&drafts_folder, &draft, from.clone(), now_unix) {
            Ok(result) => {
                uploaded += 1;
                if let Some(stored) = store.drafts.iter_mut().find(|d| d.id == id) {
                    stored.remote_uid = result.uid;
                    stored.remote_uid_validity = result.uid_validity;
                    stored.uploaded_revision = Some(draft.revision);
                }
                // Replace: remove the previous server copy.
                if let Some(old) = old_uid {
                    if Some(old) != result.uid && client.supports_uidplus() {
                        let deleted = crate::Flags {
                            deleted: true,
                            ..crate::Flags::default()
                        };
                        if client.select(&drafts_folder).is_ok()
                            && client
                                .store_flags(old, &deleted, &crate::Flags::default())
                                .is_ok()
                        {
                            let _ = client.uid_expunge(&old.to_string());
                        }
                    }
                }
            }
            Err(e) => {
                if first_warning.is_none() {
                    first_warning = Some(format!(
                        "draft could not be uploaded to server {drafts_folder}: {e}"
                    ));
                }
            }
        }
    }
    (uploaded, first_warning)
}

/// One full cycle over already-connected clients (the mock
/// integration path): IMAP sync first, then drain due outbox
/// entries through the authenticated SMTP client, APPEND sent
/// mail, and upload drafts. A sync failure skips the send so
/// queued mail is never half-tried against a link that just
/// proved dead.
pub fn perform_cycle_with_clients<T: Transport, U: Transport>(
    store: &mut MailStore,
    account_id: &str,
    secret: &Secret,
    now_unix: i64,
    imap: &mut ImapClient<T>,
    smtp: Option<&mut SmtpClient<U>>,
) -> CycleOutcome {
    perform_cycle_auth_with_clients(
        store,
        account_id,
        &AuthCredential::password(secret.expose().to_string()),
        now_unix,
        imap,
        smtp,
    )
}

/// Like [`perform_cycle_with_clients`], authenticating IMAP
/// with a password or XOAUTH2 credential. The SMTP client must
/// already be authenticated by the caller.
pub fn perform_cycle_auth_with_clients<T: Transport, U: Transport>(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
    imap: &mut ImapClient<T>,
    smtp: Option<&mut SmtpClient<U>>,
) -> CycleOutcome {
    let sync = match sync_with_client_auth(
        store,
        account_id,
        imap,
        auth,
        now_unix,
        SYNC_LIMIT_PER_FOLDER,
    ) {
        Ok(report) => report,
        Err(e) => return outcome_error(&e),
    };
    let mut outcome = CycleOutcome {
        sync: Some(sync),
        imap_session: Some(imap.session_profile().summary()),
        ..CycleOutcome::default()
    };
    match smtp {
        Some(client) => {
            // Capture raw messages before the drain removes them,
            // so sent mail can be APPENDed to server Sent.
            let raw_by_id: std::collections::HashMap<String, String> = store
                .outbox_queue
                .iter()
                .map(|q| (q.id.clone(), q.raw_message.clone()))
                .collect();
            let drain = send_queued_with_client(store, account_id, client, now_unix);
            if !drain.failed_ids.is_empty() {
                merge_warning(
                    &mut outcome,
                    QueueStatus::summarize(store, account_id, now_unix)
                        .last_error
                        .map(|e| format!("send failed, will retry: {e}")),
                );
            }
            let sent_raws: Vec<String> = drain
                .sent_ids
                .iter()
                .filter_map(|id| raw_by_id.get(id).cloned())
                .collect();
            enqueue_pending_appends(store, account_id, &sent_raws, now_unix);
            outcome.drain = Some(drain);
        }
        None => {
            outcome.smtp_skipped_nothing_due = true;
        }
    }
    // APPEND retries run even when nothing was just sent: a
    // previous cycle may have left entries pending.
    let (filed, warning) = attempt_pending_appends(store, account_id, imap, now_unix);
    outcome.appended_to_sent = filed;
    merge_warning(&mut outcome, warning);
    let (uploaded, warning) = upload_drafts_with_client(store, account_id, imap, now_unix);
    outcome.uploaded_drafts = uploaded;
    merge_warning(&mut outcome, warning);
    outcome.pending_appends = store
        .pending_appends
        .iter()
        .filter(|q| q.account_id == account_id)
        .count();
    outcome
}

/// Production cycle used by the GUI worker thread. Refreshes
/// the OAuth access token first when needed, then connects
/// IMAP (TLS per config) for sync, SMTP for the outbox drain,
/// and IMAP again for pending APPENDs + draft upload. Each leg
/// reconnects so a failure in one never leaves a half-open
/// client behind. The vault is borrowed mutably so a refreshed
/// token (and a cleared dead credential) survives the cycle.
pub fn perform_live_cycle(
    store: &mut MailStore,
    account_id: &str,
    vault: &mut SessionVault,
    now_unix: i64,
) -> CycleOutcome {
    perform_live_cycle_with_progress(store, account_id, vault, now_unix, &mut |_| true)
}

/// [`perform_live_cycle`] with JMAP initial-sync paging
/// progress/cancellation (Leap-24). The callback returns
/// `false` to cancel paging; IMAP cycles ignore it.
pub fn perform_live_cycle_with_progress(
    store: &mut MailStore,
    account_id: &str,
    vault: &mut SessionVault,
    now_unix: i64,
    progress: &mut dyn FnMut(&crate::jmap_sync::JmapSyncProgress) -> bool,
) -> CycleOutcome {
    let email = store
        .account(account_id)
        .map(|a| a.email.clone())
        .unwrap_or_default();
    let keychain = crate::SystemSecretStore::new();
    if let Err(e) = vault.ensure_fresh(
        &crate::oauth::HttpsTokenEndpoint,
        Some(&keychain),
        &email,
        now_unix,
    ) {
        return CycleOutcome {
            error: Some(e),
            ..CycleOutcome::default()
        };
    }
    let Some(auth) = vault.auth_credential() else {
        return CycleOutcome {
            error: Some(
                "No credential available for this session. Open Account and enter it, \
                 sign in, or set CRABBY_MAIL_PASSWORD."
                    .into(),
            ),
            ..CycleOutcome::default()
        };
    };
    perform_live_cycle_auth_with_progress(store, account_id, &auth, now_unix, progress)
}

/// Build the per-cycle JMAP credential from the vault
/// credential without exposing the secret outside the
/// crate (Leap-24 GUI event watcher).
pub fn jmap_auth_for(
    config: &JmapAccountConfig,
    auth: &AuthCredential,
) -> crate::jmap_sync::JmapAuth {
    crate::jmap_sync::JmapAuth::from_secret(
        config.auth_mode,
        &config.username,
        auth.secret().expose(),
        auth.is_oauth(),
    )
}

/// One JMAP cycle: sync, then drain due outbox entries via
/// EmailSubmission. A submission refusal (no capability,
/// read-only, no identity) is a warning with mail left
/// queued, never a fake send; a sync failure is fatal for
/// the cycle like the IMAP leg.
fn perform_jmap_cycle_auth(
    store: &mut MailStore,
    account_id: &str,
    config: &JmapAccountConfig,
    auth: &AuthCredential,
    now_unix: i64,
    progress: &mut dyn FnMut(&crate::jmap_sync::JmapSyncProgress) -> bool,
) -> CycleOutcome {
    let jmap_auth = crate::jmap_sync::JmapAuth::from_secret(
        config.auth_mode,
        &config.username,
        auth.secret().expose(),
        auth.is_oauth(),
    );
    let transport = crate::jmap_sync::HttpsJmapTransport;
    let sync = match crate::jmap_sync::sync_jmap_account_with_progress(
        store,
        account_id,
        &transport,
        jmap_auth.clone(),
        now_unix,
        progress,
    ) {
        Ok(report) => report,
        Err(e) => {
            return CycleOutcome {
                error: Some(e),
                offline: false,
                ..CycleOutcome::default()
            }
        }
    };
    let due_before = store
        .outbox_queue
        .iter()
        .any(|q| q.account_id == account_id && q.is_due(now_unix));
    let mut outcome = CycleOutcome {
        sync: Some(sync),
        smtp_skipped_nothing_due: !due_before,
        ..CycleOutcome::default()
    };
    if due_before {
        match crate::jmap_sync::submit_jmap_queued(
            store, account_id, &transport, jmap_auth, now_unix,
        ) {
            Ok(drain) => {
                if !drain.failed_ids.is_empty() {
                    merge_warning(
                        &mut outcome,
                        QueueStatus::summarize(store, account_id, now_unix)
                            .last_error
                            .map(|e| format!("send failed, will retry: {e}")),
                    );
                }
                outcome.drain = Some(drain);
            }
            Err(e) => merge_warning(&mut outcome, Some(e)),
        }
    }
    outcome
}

/// One POP3 download pass on an already-connected client:
/// authenticate, fetch only messages whose UIDL is not in
/// the account's persisted seen set, import them into the
/// local Inbox (labelled `pop3:<uidl>`, local rules run as
/// for IMAP imports), and record their UIDLs as seen.
/// Seen state is persisted only for messages actually
/// imported here: if the pass aborts mid-download, nothing
/// new is marked seen, so the next pass re-fetches instead
/// of losing mail. Deletion on the server happens only
/// when the account opted in, and commits on `QUIT`.
pub fn perform_pop3_download_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
    client: &mut crate::pop3::Pop3Client<T>,
) -> Result<(SyncReport, Option<String>), MailError> {
    let account = store
        .account(account_id)
        .cloned()
        .ok_or_else(|| MailError::NotConfigured("unknown account"))?;
    let config = account
        .pop3
        .clone()
        .ok_or_else(|| MailError::NotConfigured("no POP3 server configured".into()))?;
    client.authenticate(
        &config.server.username,
        auth,
        &config.server.host,
        config.server.port,
    )?;
    let mut seen = config.seen_set();
    let options = crate::pop3::Pop3FetchOptions {
        delete_after_download: config.delete_after_download,
        max_messages: SYNC_LIMIT_PER_FOLDER,
        ..Default::default()
    };
    let report = client.fetch_new(&mut seen, &options)?;
    let committed = client.quit()?;
    let inbox_id = store
        .system_folder(account_id, FolderKind::Inbox)
        .map(|f| f.id.clone())
        .ok_or_else(|| MailError::NotConfigured("account has no Inbox folder".into()))?;
    let mut imported = 0usize;
    let mut imported_uidls: Vec<String> = Vec::new();
    for downloaded in &report.downloaded {
        // A UIDL already imported (e.g. seen state was reset
        // by a server change) is not duplicated locally.
        let label = format!("pop3:{}", downloaded.uidl);
        if store
            .messages
            .iter()
            .any(|m| m.account_id == account_id && m.labels.contains(&label))
        {
            imported_uidls.push(downloaded.uidl.clone());
            continue;
        }
        let text = String::from_utf8_lossy(&downloaded.raw);
        let mut msg =
            crate::parse_mime_message(&text).into_message(account_id, &inbox_id, now_unix);
        msg.labels.push(label);
        let new_id = store.add_message(msg);
        let _ = crate::apply_rules(store, &new_id);
        imported += 1;
        imported_uidls.push(downloaded.uidl.clone());
    }
    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
        if let Some(pop3) = acc.pop3.as_mut() {
            pop3.record_seen(imported_uidls.iter().map(String::as_str));
        }
        acc.sync_state = SyncState::Connected;
    }
    let mut warnings: Vec<String> = Vec::new();
    if !report.failures.is_empty() {
        warnings.push(format!(
            "{} POP3 message(s) could not be downloaded and will retry: {}",
            report.failures.len(),
            report
                .failures
                .iter()
                .map(|(uidl, why)| format!("{uidl}: {why}"))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if report.deferred > 0 {
        warnings.push(format!(
            "{} more POP3 message(s) waiting; sync again to continue",
            report.deferred
        ));
    }
    if !report.delete_failures.is_empty() {
        warnings.push(format!(
            "{} downloaded message(s) could not be deleted on the server and remain there",
            report.delete_failures.len()
        ));
    }
    if committed > 0 {
        warnings.push(format!(
            "deleted {committed} downloaded message(s) on the POP3 server (opt-in)"
        ));
    }
    let sync = SyncReport {
        folders_seen: 1,
        folders_synced: 1,
        inbox_exists: (report.downloaded.len() + report.skipped_seen) as u32,
        imported,
        already_present: report.skipped_seen,
        ..SyncReport::default()
    };
    Ok((
        sync,
        if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        },
    ))
}

/// One POP3/SMTP cycle: POP3 download into the Inbox, then
/// the SMTP outbox drain. There is no server Sent/Drafts to
/// file into (POP3 has no folders), so sent mail stays in
/// the local Sent folder only and no APPEND is queued.
fn perform_pop3_cycle_auth(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
) -> CycleOutcome {
    let Some(config) = store.account(account_id).and_then(|a| a.pop3.clone()) else {
        return CycleOutcome {
            error: Some("no POP3 server configured".into()),
            ..CycleOutcome::default()
        };
    };
    let mut client = match crate::pop3::Pop3Client::connect(&config.server) {
        Ok(client) => client,
        Err(e) => return outcome_error(&e),
    };
    let (sync, warning) =
        match perform_pop3_download_with_client(store, account_id, auth, now_unix, &mut client) {
            Ok(pair) => pair,
            Err(e) => return outcome_error(&e),
        };
    let due_before = store
        .outbox_queue
        .iter()
        .any(|q| q.account_id == account_id && q.is_due(now_unix));
    let mut outcome = CycleOutcome {
        sync: Some(sync),
        smtp_skipped_nothing_due: !due_before,
        ..CycleOutcome::default()
    };
    merge_warning(&mut outcome, warning);
    if due_before {
        match send_queued_auth(store, account_id, auth, now_unix) {
            Ok(drain) => {
                if !drain.failed_ids.is_empty() {
                    merge_warning(
                        &mut outcome,
                        QueueStatus::summarize(store, account_id, now_unix)
                            .last_error
                            .map(|e| format!("send failed, will retry: {e}")),
                    );
                }
                outcome.drain = Some(drain);
            }
            Err(e) => {
                outcome.error = Some(format!("POP3 downloaded, but SMTP failed: {e}"));
                outcome.offline = matches!(e, MailError::Io(_));
            }
        }
    }
    outcome
}

/// [`perform_live_cycle`] with an explicit credential (mock /
/// caller-managed refresh).
pub fn perform_live_cycle_auth(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
) -> CycleOutcome {
    perform_live_cycle_auth_with_progress(store, account_id, auth, now_unix, &mut |_| true)
}

/// [`perform_live_cycle_auth`] with JMAP paging progress.
pub fn perform_live_cycle_auth_with_progress(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
    progress: &mut dyn FnMut(&crate::jmap_sync::JmapSyncProgress) -> bool,
) -> CycleOutcome {
    // JMAP accounts (Leap-23) run the JMAP cycle instead:
    // session discovery + Mailbox/Email sync, then outbox
    // submission. The vault secret is the Bearer token or
    // app password per the account's configured mode; an
    // OAuth access token is always Bearer.
    if let Some(config) = store.account(account_id).and_then(|a| a.jmap.clone()) {
        return perform_jmap_cycle_auth(store, account_id, &config, auth, now_unix, progress);
    }
    // POP3/SMTP accounts download by UIDL and send by SMTP;
    // there is no IMAP leg (no server folders to file into).
    if store.account(account_id).is_some_and(|a| a.pop3.is_some()) {
        return perform_pop3_cycle_auth(store, account_id, auth, now_unix);
    }
    let sync = match sync_account_auth(store, account_id, auth, now_unix) {
        Ok(report) => report,
        Err(e) => return outcome_error(&e),
    };
    let due_before = store
        .outbox_queue
        .iter()
        .any(|q| q.account_id == account_id && q.is_due(now_unix));
    let mut outcome = CycleOutcome {
        sync: Some(sync),
        smtp_skipped_nothing_due: !due_before,
        ..CycleOutcome::default()
    };
    let raw_by_id: std::collections::HashMap<String, String> = store
        .outbox_queue
        .iter()
        .map(|q| (q.id.clone(), q.raw_message.clone()))
        .collect();
    match send_queued_auth(store, account_id, auth, now_unix) {
        Ok(drain) => {
            if !drain.failed_ids.is_empty() {
                merge_warning(
                    &mut outcome,
                    QueueStatus::summarize(store, account_id, now_unix)
                        .last_error
                        .map(|e| format!("send failed, will retry: {e}")),
                );
            }
            let sent_raws: Vec<String> = drain
                .sent_ids
                .iter()
                .filter_map(|id| raw_by_id.get(id).cloned())
                .collect();
            enqueue_pending_appends(store, account_id, &sent_raws, now_unix);
            outcome.drain = Some(drain);
        }
        Err(e) => {
            // Sync succeeded; only the send leg failed. Queued
            // entries are untouched and retry next cycle.
            outcome.error = Some(format!("IMAP synced, but SMTP failed: {e}"));
            outcome.offline = matches!(e, MailError::Io(_));
        }
    }
    // APPEND + draft leg on a fresh IMAP connection, whenever
    // there is anything due (including retries from earlier
    // cycles) — not only when this cycle sent mail.
    let append_due = store
        .pending_appends
        .iter()
        .any(|q| q.account_id == account_id && q.is_due(now_unix));
    let drafts_due = store
        .drafts
        .iter()
        .any(|d| d.account_id == account_id && d.uploaded_revision != Some(d.revision));
    if append_due || drafts_due {
        match append_and_drafts_live(store, account_id, auth, now_unix) {
            Ok((filed, uploaded, warning)) => {
                outcome.appended_to_sent = filed;
                outcome.uploaded_drafts = uploaded;
                merge_warning(&mut outcome, warning);
            }
            Err(error) => merge_warning(&mut outcome, Some(error)),
        }
    }
    outcome.pending_appends = store
        .pending_appends
        .iter()
        .filter(|q| q.account_id == account_id)
        .count();
    outcome
}

/// Production APPEND/draft leg: fresh IMAP connection,
/// authenticate, file pending sent mail + upload drafts, logout.
fn append_and_drafts_live(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
) -> Result<(usize, usize, Option<String>), String> {
    let account = store
        .account(account_id)
        .ok_or_else(|| format!("unknown account {account_id}"))?;
    let config = account
        .imap
        .clone()
        .ok_or_else(|| "no IMAP server configured for APPEND".to_string())?;
    let mut client = ImapClient::connect(&config)
        .map_err(|e| format!("sent mail not filed in server Sent yet: {e}"))?;
    auth.authenticate_imap(&mut client, &config.username)
        .map_err(|e| format!("sent mail not filed in server Sent yet: {e}"))?;
    let (filed, warning) = attempt_pending_appends(store, account_id, &mut client, now_unix);
    let (uploaded, draft_warning) =
        upload_drafts_with_client(store, account_id, &mut client, now_unix);
    let _ = client.logout();
    let warning = match (warning, draft_warning) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    Ok((filed, uploaded, warning))
}

/// Honest one-line status for a failed attachment re-fetch:
/// offline is named as offline (retry when back), everything
/// else keeps the scrubbed server/protocol reason. The
/// attachment stays metadata-only either way; nothing is
/// presented as saved.
pub fn attachment_refetch_error_label(err: &MailError) -> String {
    match err {
        MailError::Io(_) => {
            format!("offline / network error ({err}) - attachment not fetched, click it to retry")
        }
        MailError::NotConfigured(m) => {
            format!("not configured: {m} - attachment not fetched")
        }
        _ => format!("{err} - attachment not fetched"),
    }
}

/// Production on-demand attachment re-fetch used by the GUI
/// worker thread: refresh OAuth if needed, connect IMAP (TLS
/// per config, never plaintext), authenticate, fetch the single
/// MIME part, log out. The store is borrowed mutably so a
/// discovered MIME section (legacy imports) and a small fetched
/// body persist; oversized bytes are returned transiently for
/// the caller to save to disk. Errors are secret-scrubbed.
pub fn perform_live_attachment_refetch(
    store: &mut MailStore,
    account_id: &str,
    message_id: &str,
    attachment_index: usize,
    vault: &mut SessionVault,
    now_unix: i64,
) -> Result<AttachmentRefetch, String> {
    let account = store
        .account(account_id)
        .cloned()
        .ok_or_else(|| format!("unknown account {account_id}"))?;
    // JMAP accounts fetch the recorded blob instead of an
    // IMAP MIME part (Leap-23).
    if let Some(jmap_config) = account.jmap.clone() {
        let keychain = crate::SystemSecretStore::new();
        vault
            .ensure_fresh(
                &crate::oauth::HttpsTokenEndpoint,
                Some(&keychain),
                &account.email,
                now_unix,
            )
            .map_err(|e| format!("{e} - attachment not fetched"))?;
        let auth = vault.auth_credential().ok_or_else(|| {
            "no credential available for this session - open Account and enter it, \
             then click the attachment again"
                .to_string()
        })?;
        let jmap_auth = crate::jmap_sync::JmapAuth::from_secret(
            jmap_config.auth_mode,
            &jmap_config.username,
            auth.secret().expose(),
            auth.is_oauth(),
        );
        return crate::jmap_sync::fetch_jmap_attachment(
            store,
            account_id,
            message_id,
            attachment_index,
            &crate::jmap_sync::HttpsJmapTransport,
            jmap_auth,
        );
    }
    let config = account.imap.clone().ok_or_else(|| {
        "no IMAP server configured for this account - open Account to set one up".to_string()
    })?;
    let keychain = crate::SystemSecretStore::new();
    vault
        .ensure_fresh(
            &crate::oauth::HttpsTokenEndpoint,
            Some(&keychain),
            &account.email,
            now_unix,
        )
        .map_err(|e| format!("{e} - attachment not fetched"))?;
    let auth = vault.auth_credential().ok_or_else(|| {
        "no credential available for this session - open Account and enter it, \
         sign in, or set CRABBY_MAIL_PASSWORD, then click the attachment again"
            .to_string()
    })?;
    let result = (|| -> Result<AttachmentRefetch, MailError> {
        let mut client = ImapClient::connect(&config)?;
        auth.authenticate_imap(&mut client, &config.username)?;
        let fetched = refetch_attachment_with_client(
            store,
            account_id,
            message_id,
            attachment_index,
            &mut client,
        );
        let _ = client.logout();
        fetched
    })();
    result.map_err(|e| {
        let label = attachment_refetch_error_label(&e);
        scrub(&label, Some(auth.secret()))
    })
}

/// Production VacationResponse refresh for the GUI dialog
/// (Leap-24): refresh OAuth if needed, discover the JMAP
/// session, fetch the singleton and cache it on the store.
/// Refuses by name for non-JMAP accounts and sessions
/// without the vacation capability; a queued update is
/// left for the sync cycle to push.
pub fn perform_live_vacation_refresh(
    store: &mut MailStore,
    account_id: &str,
    vault: &mut SessionVault,
    now_unix: i64,
) -> Result<crate::JmapVacation, String> {
    let account = store
        .account(account_id)
        .cloned()
        .ok_or_else(|| format!("unknown account {account_id}"))?;
    let Some(jmap_config) = account.jmap.clone() else {
        return Err(
            "VacationResponse needs a JMAP account; this account has no JMAP configuration".into(),
        );
    };
    let keychain = crate::SystemSecretStore::new();
    vault.ensure_fresh(
        &crate::oauth::HttpsTokenEndpoint,
        Some(&keychain),
        &account.email,
        now_unix,
    )?;
    let auth = vault.auth_credential().ok_or_else(|| {
        "no credential available for this session - open Account and enter it, then reopen the vacation reply dialog"
            .to_string()
    })?;
    let jmap_auth = crate::jmap_sync::JmapAuth::from_secret(
        jmap_config.auth_mode,
        &jmap_config.username,
        auth.secret().expose(),
        auth.is_oauth(),
    );
    crate::jmap_sync::refresh_jmap_vacation(
        store,
        account_id,
        &crate::jmap_sync::HttpsJmapTransport,
        jmap_auth,
        now_unix,
    )
}

/// Write an OAuth-signed-in account into the store: provider
/// server presets, XOAUTH2 auth method, configured-not-connected
/// state. A demo account is left untouched (fresh account
/// created), mirroring the password form. Returns the account
/// id. Tokens are the caller's to vault/keychain; nothing
/// secret is stored here.
pub fn apply_oauth_account(
    store: &mut MailStore,
    existing_id: Option<&str>,
    provider: &crate::oauth::OAuthProvider,
    email: &str,
    display_name: &str,
) -> Result<String, String> {
    let email = email.trim().to_string();
    if !is_valid_email(&email) {
        return Err("Enter a valid email address before signing in.".into());
    }
    let display_name = {
        let name = display_name.trim();
        if name.is_empty() {
            email.split('@').next().unwrap_or("Mail").to_string()
        } else {
            name.to_string()
        }
    };
    let reusable = existing_id.filter(|id| {
        store
            .account(id)
            .is_some_and(|a| a.sync_state != SyncState::DemoLocal)
    });
    let account_id = match reusable {
        Some(id) => id.to_string(),
        None => store.add_account(&display_name, &email),
    };
    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
        acc.display_name = display_name;
        acc.email = email.clone();
        acc.imap = Some(ServerConfig {
            host: provider.imap_host.to_string(),
            port: 993,
            tls: TlsMode::ImplicitTls,
            username: email.clone(),
        });
        acc.smtp = Some(ServerConfig {
            host: provider.smtp_host.to_string(),
            port: 587,
            tls: TlsMode::StartTls,
            username: email,
        });
        acc.auth_method = crate::AuthMethod::OAuth(provider.id.to_string());
        acc.sync_state = SyncState::Offline;
    }
    Ok(account_id)
}

/// Run one provider sign-in: bind the loopback listener, hand
/// the authorization URL to `open_browser` (system browser in
/// the GUI, a scripted GET in tests), wait for the redirect,
/// exchange the code. Identity verification (IMAP XOAUTH2
/// login) happens on the first sync cycle; a token for the
/// wrong account fails there with the server's error.
pub fn complete_oauth_sign_in(
    provider: crate::oauth::OAuthProvider,
    client_id: String,
    email_hint: Option<&str>,
    open_browser: &dyn Fn(&str) -> Result<(), String>,
    endpoint: &dyn crate::oauth::TokenEndpoint,
    cancel: &std::sync::atomic::AtomicBool,
    now_unix: i64,
) -> Result<crate::oauth::TokenSet, String> {
    complete_oauth_sign_in_for_scopes(
        provider,
        crate::oauth::ScopeSet::Mail,
        client_id,
        email_hint,
        open_browser,
        endpoint,
        cancel,
        now_unix,
    )
}

/// [`complete_oauth_sign_in`] granting one scope set; the
/// combined mail + calendar grant is what lets the shared
/// vault mint CalDAV tokens without a second sign-in.
#[allow(clippy::too_many_arguments)]
pub fn complete_oauth_sign_in_for_scopes(
    provider: crate::oauth::OAuthProvider,
    scope_set: crate::oauth::ScopeSet,
    client_id: String,
    email_hint: Option<&str>,
    open_browser: &dyn Fn(&str) -> Result<(), String>,
    endpoint: &dyn crate::oauth::TokenEndpoint,
    cancel: &std::sync::atomic::AtomicBool,
    now_unix: i64,
) -> Result<crate::oauth::TokenSet, String> {
    let flow = crate::oauth::OAuthFlow::begin_with_scopes(provider, scope_set, client_id)?;
    open_browser(&flow.authorization_url(email_hint))?;
    flow.complete(
        endpoint,
        std::time::Duration::from_secs(300),
        cancel,
        now_unix,
    )
}

// ---------------------------------------------------------------- IDLE watch

/// How long the watcher lets one IDLE session run before
/// re-issuing (RFC 2177: servers may drop idle connections
/// after 30 min; the protocol layer's own cap is
/// `crate::protocol::IDLE_REISSUE_SECS` = 29 min).
pub const IDLE_WATCH_REISSUE_SECS: i64 = 25 * 60;
/// Polling fallback interval when the server has no IDLE.
pub const POLL_FALLBACK_SECS: i64 = 5 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleState {
    Stopped,
    Watching,
    /// Folder changed; caller should run a sync cycle.
    ResyncNeeded,
    /// Connection lost; reconnect after the backoff.
    Backoff,
    /// Server has no IDLE; caller polls instead.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleAction {
    Wait,
    Resync,
    Reissue,
    Reconnect { delay_secs: i64 },
    PollInstead,
}

/// Pure IDLE watch state machine: the GUI thread owns the
/// socket, this decides what events/deadlines mean. Backoff is
/// exponential (30s doubling, 5 min cap) and resets on a clean
/// IDLE session.
#[derive(Clone, Debug)]
pub struct IdleWatch {
    pub state: IdleState,
    pub watching_since_unix: Option<i64>,
    pub failures: u32,
    pub last_event: Option<String>,
}

impl Default for IdleWatch {
    fn default() -> Self {
        Self {
            state: IdleState::Stopped,
            watching_since_unix: None,
            failures: 0,
            last_event: None,
        }
    }
}

impl IdleWatch {
    pub fn start(&mut self, now_unix: i64) {
        self.state = IdleState::Watching;
        self.watching_since_unix = Some(now_unix);
    }

    pub fn stop(&mut self) {
        self.state = IdleState::Stopped;
        self.watching_since_unix = None;
    }

    pub fn mark_unsupported(&mut self) {
        self.state = IdleState::Unsupported;
        self.watching_since_unix = None;
    }

    /// Deadline check while watching.
    pub fn tick(&self, now_unix: i64) -> IdleAction {
        match self.state {
            IdleState::Watching => {
                let since = self.watching_since_unix.unwrap_or(now_unix);
                if now_unix - since >= IDLE_WATCH_REISSUE_SECS {
                    IdleAction::Reissue
                } else {
                    IdleAction::Wait
                }
            }
            IdleState::ResyncNeeded => IdleAction::Resync,
            IdleState::Unsupported => IdleAction::PollInstead,
            IdleState::Backoff => IdleAction::Reconnect {
                delay_secs: Self::backoff_secs(self.failures),
            },
            IdleState::Stopped => IdleAction::Wait,
        }
    }

    pub fn on_events(&mut self, events: &[crate::protocol::IdleEvent]) -> IdleAction {
        if events.iter().any(|e| e.needs_resync()) {
            self.state = IdleState::ResyncNeeded;
            self.last_event = Some(format!("{} update(s) via IDLE", events.len()));
            self.failures = 0;
            return IdleAction::Resync;
        }
        if events
            .iter()
            .any(|e| matches!(e, crate::protocol::IdleEvent::Bye(_)))
        {
            return self.on_failure("server closed the IDLE connection");
        }
        IdleAction::Wait
    }

    pub fn on_failure(&mut self, error: &str) -> IdleAction {
        self.failures = self.failures.saturating_add(1);
        self.state = IdleState::Backoff;
        self.watching_since_unix = None;
        self.last_event = Some(error.to_string());
        IdleAction::Reconnect {
            delay_secs: Self::backoff_secs(self.failures),
        }
    }

    pub fn backoff_secs(failures: u32) -> i64 {
        let shift = failures.saturating_sub(1).min(4);
        (30i64 << shift).min(300)
    }

    pub fn label(&self) -> &'static str {
        match self.state {
            IdleState::Stopped => "Push (IDLE) off",
            IdleState::Watching => "Watching for new mail (IDLE)",
            IdleState::ResyncNeeded => "New mail arrived (IDLE)",
            IdleState::Backoff => "IDLE reconnecting",
            IdleState::Unsupported => "Server has no IDLE; polling instead",
        }
    }
}

/// One IDLE round on an authenticated client: select the
/// folder, wait for an update or `timeout`, DONE. Returns the
/// events; `MailError::Unsupported` when the server has no IDLE
/// (caller falls back to polling and labels it).
pub fn idle_round<T: Transport>(
    client: &mut ImapClient<T>,
    folder: &str,
    timeout: std::time::Duration,
) -> Result<Vec<crate::protocol::IdleEvent>, MailError> {
    if !client.capabilities().is_empty() && !client.supports_idle() {
        return Err(MailError::Unsupported(
            "server does not advertise IDLE; fall back to polling".into(),
        ));
    }
    // Best-effort QRESYNC so expunges arrive as VANISHED
    // (stable UIDs) instead of EXPUNGE (shifting sequence
    // numbers) during IDLE; a refusal just keeps EXPUNGE.
    if client.supports_qresync() {
        let _ = client.enable_qresync();
    }
    client.select(folder)?;
    client.idle_wait(timeout)
}

/// Append sent messages to the server Sent folder on an
/// authenticated client (one-shot helper; the cycle path uses
/// the persisted pending-append queue instead). Best-effort by
/// design: the mail is already delivered and filed locally, so
/// failures are reported as a warning, never as a send
/// failure. Returns (appended, first error).
pub fn append_sent_with_client<T: Transport>(
    client: &mut ImapClient<T>,
    raw_messages: &[String],
) -> (usize, Option<String>) {
    if raw_messages.is_empty() {
        return (0, None);
    }
    let sent_folder = remote_folder_name(client, FolderKind::Sent, "Sent");
    let flags = crate::Flags {
        read: true,
        ..crate::Flags::default()
    };
    let mut appended = 0usize;
    let mut first_error = None;
    for raw in raw_messages {
        match append_with_trycreate(client, &sent_folder, &flags, raw.as_bytes()) {
            Ok(_) => appended += 1,
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(format!(
                        "sent mail could not be filed in server {sent_folder}: {e}"
                    ));
                }
            }
        }
    }
    (appended, first_error)
}

/// How a persistent IDLE session ended.
#[derive(Debug)]
pub enum IdleSessionOutcome {
    /// Folder changed; run a sync cycle.
    Resync(Vec<crate::protocol::IdleEvent>),
    /// Server has no IDLE; poll instead (labeled in the UI).
    Unsupported,
    /// Stop flag set between rounds.
    Stopped,
    /// Connection lost / server BYE; reconnect after backoff.
    Failed(MailError),
}

/// Persistent IDLE session on one authenticated connection:
/// SELECT once, then IDLE rounds (`DONE` + re-IDLE) until the
/// folder changes, the stop flag is set, or the connection
/// dies. This replaces reconnect-and-login every round, which
/// hammered servers with a fresh login a minute. `on_round`
/// fires after each quiet round (heartbeat/label refresh).
/// `max_rounds` bounds the session for tests; production
/// passes `None` and relies on resync/stop/failure.
pub fn run_idle_session<T: Transport>(
    client: &mut ImapClient<T>,
    folder: &str,
    round_timeout: std::time::Duration,
    max_rounds: Option<usize>,
    stop: &std::sync::atomic::AtomicBool,
    on_round: &mut dyn FnMut(),
) -> IdleSessionOutcome {
    use std::sync::atomic::Ordering;
    if !client.capabilities().is_empty() && !client.supports_idle() {
        return IdleSessionOutcome::Unsupported;
    }
    // Best-effort QRESYNC before SELECT (see idle_round).
    if client.supports_qresync() {
        let _ = client.enable_qresync();
    }
    if let Err(e) = client.select(folder) {
        return IdleSessionOutcome::Failed(e);
    }
    let mut rounds = 0usize;
    loop {
        if stop.load(Ordering::Relaxed) {
            return IdleSessionOutcome::Stopped;
        }
        if let Some(max) = max_rounds {
            if rounds >= max {
                return IdleSessionOutcome::Stopped;
            }
        }
        rounds += 1;
        match client.idle_wait(round_timeout) {
            Ok(events) => {
                if events.iter().any(|e| e.needs_resync()) {
                    return IdleSessionOutcome::Resync(events);
                }
                if events
                    .iter()
                    .any(|e| matches!(e, crate::protocol::IdleEvent::Bye(_)))
                {
                    return IdleSessionOutcome::Failed(MailError::Server(
                        "server closed the IDLE connection".into(),
                    ));
                }
                on_round();
            }
            Err(MailError::Unsupported(_)) => return IdleSessionOutcome::Unsupported,
            Err(e) => return IdleSessionOutcome::Failed(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{OutgoingMessage, QueuedMessage};
    use crate::{demo_mailbox, Address, ComposeDraft, FolderKind};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    const NOW: i64 = 1_767_225_600;
    const FAKE_PASSWORD: &str = "fake-app-password-123";

    fn valid_form() -> AccountSetupForm {
        AccountSetupForm {
            display_name: "Demo User".into(),
            email: "demo@example.com".into(),
            imap_host: "imap.example.com".into(),
            imap_port: "993".into(),
            imap_tls: TlsMode::ImplicitTls,
            imap_username: String::new(),
            smtp_host: "smtp.example.com".into(),
            smtp_port: "587".into(),
            smtp_tls: TlsMode::StartTls,
            smtp_username: String::new(),
            password: FAKE_PASSWORD.into(),
            errors: Vec::new(),
            notice: String::new(),
            ..AccountSetupForm::default()
        }
    }

    #[test]
    fn attachment_refetch_error_label_names_offline() {
        let offline = attachment_refetch_error_label(&MailError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )));
        assert!(offline.contains("offline"), "{offline}");
        assert!(offline.contains("not fetched"), "{offline}");
        let refused = attachment_refetch_error_label(&MailError::Server("NO no such part".into()));
        assert!(refused.contains("no such part"), "{refused}");
        assert!(refused.contains("not fetched"), "{refused}");
    }

    #[test]
    fn setup_validation_rejects_plaintext_bad_host_port_and_email() {
        let mut form = valid_form();
        assert!(
            form.validate(false).is_empty(),
            "{:?}",
            form.validate(false)
        );
        form.imap_tls = TlsMode::None;
        form.smtp_host = "not a host".into();
        form.smtp_port = "70000".into();
        form.email = "nope".into();
        form.password.clear();
        let errors = form.validate(false);
        assert_eq!(errors.len(), 5, "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("plaintext")));
        // Existing credential makes the password field optional.
        let mut form = valid_form();
        form.password.clear();
        assert!(form.validate(true).is_empty());
        assert!(!form.validate(false).is_empty());
        assert!(is_valid_host("imap.example.com"));
        assert!(is_valid_host("localhost"));
        assert!(!is_valid_host("-bad.example.com"));
        assert!(!is_valid_host("exa mple.com"));
        assert!(!is_valid_host("example"));
    }

    #[test]
    fn setup_apply_never_persists_password_and_never_claims_connected() {
        let mut store = demo_mailbox(NOW);
        let demo_id = store.accounts[0].id.clone();
        let mut form = valid_form();
        let (account_id, secret) = form.apply(&mut store, Some(&demo_id), false).unwrap();
        // Demo account untouched; a fresh account was created.
        assert_ne!(account_id, demo_id);
        assert_eq!(store.accounts.len(), 2);
        let acc = store.account(&account_id).unwrap();
        assert_eq!(acc.sync_state, SyncState::Offline);
        assert_eq!(acc.imap.as_ref().unwrap().username, "demo@example.com");
        assert_eq!(acc.smtp.as_ref().unwrap().port, 587);
        assert!(secret.is_some());
        assert!(form.password.is_empty(), "form copy cleared on apply");
        let serialized = store.serialize();
        assert!(
            !serialized.contains(FAKE_PASSWORD),
            "password must never reach the store"
        );
        // Re-apply updates the same configured account in place.
        let mut form = AccountSetupForm::from_account(store.account(&account_id));
        form.display_name = "Renamed".into();
        let (again, secret) = form.apply(&mut store, Some(&account_id), true).unwrap();
        assert_eq!(again, account_id);
        assert!(secret.is_none());
        assert_eq!(store.accounts.len(), 2);
        assert_eq!(store.account(&account_id).unwrap().display_name, "Renamed");
    }

    #[test]
    fn html_safe_text_strips_scripts_links_and_decodes_entities() {
        let html = "<html><head><title>Hi</title><style>p{}</style></head><body>            <h1>Report &amp; figures</h1><p>See <a href=\"https://evil.example/x\">the report</a> &lt;now&gt;.</p>            <ul><li>One</li><li>Two &#8212; done</li></ul>            <img src=\"https://evil.example/track.png\">            <script>steal()</script></body></html>";
        let text = crate::html_to_safe_text(html);
        assert!(text.contains("Report & figures"), "{text}");
        assert!(text.contains("See the report <now>."), "{text}");
        assert!(text.contains("- One"), "{text}");
        assert!(text.contains("- Two \u{2014} done"), "{text}");
        assert!(!text.contains("evil.example"), "{text}");
        assert!(!text.contains("steal"), "{text}");
        assert!(!text.contains("Hi"), "title dropped: {text}");
    }

    #[test]
    fn vault_sources_are_redacted_and_session_only() {
        let mut vault = SessionVault::from_env_value(Some(FAKE_PASSWORD.into()));
        assert_eq!(vault.kind(), CredentialSourceKind::Environment);
        assert!(vault.has_credential());
        let debug = format!("{vault:?}");
        assert!(!debug.contains(FAKE_PASSWORD), "{debug}");
        assert_eq!(
            format!("{:?}", vault.secret().unwrap()),
            "Secret(<redacted>)"
        );
        vault.set_session("other-fake".into());
        assert_eq!(vault.kind(), CredentialSourceKind::Session);
        vault.clear();
        assert!(!vault.has_credential());
        assert!(vault.secret().is_none());
        assert!(!SessionVault::from_env_value(Some(String::new())).has_credential());
        assert!(!SessionVault::from_env_value(None).has_credential());
    }

    #[test]
    fn queue_status_and_session_gates_are_honest() {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@example.com");
        let outgoing = OutgoingMessage {
            from: Address::new(Some("Demo"), "demo@example.com"),
            to: vec![Address::new(None, "maya@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: "Hi".into(),
            body: "Body".into(),
            in_reply_to: None,
            references: Vec::new(),
            extra_headers: Vec::new(),
            message_id: Some("q-1@example.com".into()),
            date_unix: NOW,
            attachments: Vec::new(),
            pgp_mime_content_type: None,
            imip_content_type: None,
            autocrypt_header: None,
        };
        let mut entry = QueuedMessage::new("q1", &acc, "d1", &outgoing, NOW).unwrap();
        entry.next_attempt_unix = NOW + 300;
        store.outbox_queue.push(entry);
        let mut failed = QueuedMessage::new("q2", &acc, "d2", &outgoing, NOW).unwrap();
        failed.state = QueueState::Failed;
        failed.last_error = Some("server refused: mailbox unavailable".into());
        store.outbox_queue.push(failed);

        let status = QueueStatus::summarize(&store, &acc, NOW);
        assert_eq!(status.queued, 1);
        assert_eq!(status.due, 0);
        assert_eq!(status.deferred, 1);
        assert_eq!(status.failed, 1);
        let label = status.label(NOW);
        assert!(label.contains("next retry in 5m"), "{label}");
        assert!(label.contains("1 failed"), "{label}");

        // Session refuses to start without config, then without
        // a credential, naming the missing piece each time.
        let mut session = SyncSession::default();
        let err = session.begin(&store, &acc, true, NOW).unwrap_err();
        assert!(err.contains("No mail account configured"), "{err}");
        assert_eq!(session.phase, SyncPhase::NotConfigured);
        store.accounts[0].imap = Some(ServerConfig {
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::ImplicitTls,
            username: "demo@example.com".into(),
        });
        store.accounts[0].smtp = Some(ServerConfig {
            host: "smtp.example.com".into(),
            port: 587,
            tls: TlsMode::StartTls,
            username: "demo@example.com".into(),
        });
        let err = session.begin(&store, &acc, false, NOW).unwrap_err();
        assert!(err.contains("No credential available"), "{err}");
        session.begin(&store, &acc, true, NOW).unwrap();
        assert_eq!(session.phase, SyncPhase::Connecting);
        assert!(session.begin(&store, &acc, true, NOW).is_err());
    }

    // ---- mock servers (loopback only, fake credentials) ----

    struct MockTransport {
        tcp: TcpStream,
        encrypted: bool,
    }
    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.tcp.read(buf)
        }
    }
    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tcp.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.tcp.flush()
        }
    }
    impl Transport for MockTransport {
        fn is_encrypted(&self) -> bool {
            self.encrypted
        }
        fn set_read_timeout(&mut self, timeout: Option<Duration>) -> crate::MailResult<()> {
            self.tcp
                .set_read_timeout(timeout)
                .map_err(crate::MailError::Io)
        }
        fn start_tls(&mut self, _host: &str) -> crate::MailResult<()> {
            self.encrypted = true;
            Ok(())
        }
    }

    fn mock_server<F>(handler: F) -> (u16, std::thread::JoinHandle<()>)
    where
        F: FnOnce(&mut BufReader<TcpStream>, &mut TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            handler(&mut reader, &mut writer);
        });
        (port, handle)
    }

    fn connect_mock(port: u16) -> MockTransport {
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // Simulated completed TLS upgrade, like protocol tests.
        MockTransport {
            tcp,
            encrypted: true,
        }
    }

    fn send(w: &mut TcpStream, s: &str) {
        w.write_all(s.as_bytes()).unwrap();
        w.flush().unwrap();
    }
    fn recv(r: &mut BufReader<TcpStream>) -> String {
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        line.trim_end_matches(['\r', '\n']).to_string()
    }

    const FULL_MSG: &str = "From: Maya Chen <maya@example.com>\r\n\
        To: demo@example.com\r\n\
        Subject: Wiring works\r\n\
        Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
        Message-ID: <wire-1@example.com>\r\n\
        Content-Type: text/html; charset=utf-8\r\n\
        \r\n\
        <html><body><p>Hello <b>wired</b> world.</p>\
        <script>alert(1)</script></body></html>\r\n";

    fn imap_handler(auth_ok: bool) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream) {
        move |r, w| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock ready\r\n");
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("a000").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    if auth_ok {
                        send(w, &format!("{tag} OK logged in\r\n"));
                    } else {
                        // Hostile echo of the password.
                        send(w, &format!("{tag} NO bad password in: {line}\r\n"));
                        return;
                    }
                } else if upper.contains(" LIST") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(w, "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SEARCH") {
                    send(w, "* SEARCH 7\r\n");
                    send(w, &format!("{tag} OK search done\r\n"));
                } else if upper.contains("UID FETCH") {
                    send(
                        w,
                        &format!(
                            "* 1 FETCH (UID 7 FLAGS () BODY[] {{{}}}\r\n",
                            FULL_MSG.len()
                        ),
                    );
                    send(w, FULL_MSG);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" APPEND") {
                    // Literal: {n} then continuation, raw, CRLF.
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|t| t.trim_end_matches('}').parse().ok())
                        .unwrap_or(0);
                    send(w, "+ ready for literal\r\n");
                    let mut buf = vec![0u8; n + 2];
                    use std::io::Read as _;
                    let _ = r.read_exact(&mut buf);
                    send(w, &format!("{tag} OK [APPENDUID 55 42] append done\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE UIDPLUS AUTH=XOAUTH2\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        }
    }

    fn smtp_handler() -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream) {
        move |r, w| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    send(w, "250-mock.example.com greets you\r\n");
                    send(w, "250 AUTH PLAIN LOGIN\r\n");
                } else if upper.starts_with("AUTH PLAIN") {
                    send(w, "235 authentication successful\r\n");
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    send(w, "250 ok\r\n");
                } else if upper == "DATA" {
                    send(w, "354 go ahead\r\n");
                    loop {
                        if recv(r) == "." {
                            break;
                        }
                    }
                    send(w, "250 queued as WIRE1\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 not implemented\r\n");
                }
            }
        }
    }

    fn configured_store_with_queue() -> (MailStore, String) {
        let mut store = MailStore::new();
        let mut form = valid_form();
        let (acc, secret) = form.apply(&mut store, None, false).unwrap();
        assert!(secret.is_some());
        // Queue one outgoing message + its Outbox placeholder,
        // exactly as the compose path does.
        let draft = ComposeDraft::new("draft-wire", &acc, NOW);
        let outgoing = OutgoingMessage::from_draft(
            &{
                let mut d = draft.clone();
                d.to = vec!["maya@example.com".into()];
                d.subject = "Queued hello".into();
                d.body = "Sent through the mock.".into();
                d
            },
            Address::new(Some("Demo User"), "demo@example.com"),
            NOW,
        );
        store.outbox_queue.push(
            QueuedMessage::new("queue-draft-wire", &acc, "draft-wire", &outgoing, NOW).unwrap(),
        );
        let outbox = store
            .system_folder(&acc, FolderKind::Outbox)
            .unwrap()
            .id
            .clone();
        let mut msg = draft.to_message(
            &outbox,
            Address::new(Some("Demo User"), "demo@example.com"),
            NOW,
        );
        msg.id = "outbox-draft-wire".into();
        store.add_message(msg);
        (store, acc)
    }

    #[test]
    fn full_cycle_syncs_folders_and_drains_outbox_through_mocks() {
        let (mut store, acc) = configured_store_with_queue();
        let (imap_port, imap_server) = mock_server(imap_handler(true));
        let (smtp_port, smtp_server) = mock_server(smtp_handler());
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(imap_port)).unwrap();
        let mut smtp = SmtpClient::new(connect_mock(smtp_port), "example.com").unwrap();
        smtp.authenticate("demo@example.com", &secret).unwrap();

        let mut session = SyncSession::default();
        session.begin(&store, &acc, true, NOW).unwrap();
        let outcome =
            perform_cycle_with_clients(&mut store, &acc, &secret, NOW, &mut imap, Some(&mut smtp));
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        let sync = outcome.sync.as_ref().unwrap();
        assert_eq!(sync.folders_synced, 2, "Inbox and Sent both sync");
        assert_eq!(sync.imported, 2);
        assert_eq!(outcome.drain.as_ref().unwrap().sent_ids.len(), 1);
        assert_eq!(
            outcome.appended_to_sent, 1,
            "sent mail APPENDed to server Sent"
        );
        assert!(outcome.warning.is_none(), "{:?}", outcome.warning);
        assert!(store.outbox_queue.is_empty());
        // Queued placeholder moved Outbox -> Sent.
        let sent_id = store
            .system_folder(&acc, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        assert_eq!(
            store.message("outbox-draft-wire").unwrap().folder_id,
            sent_id
        );
        // HTML-only import renders as safe text, script gone.
        let inbox_id = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let imported = &store.folder_messages(&inbox_id)[0];
        assert!(imported.is_html_only());
        let body = imported.display_body();
        assert!(body.contains("Hello wired world."), "{body}");
        assert!(!body.contains("alert"), "{body}");

        session.finish(&store, &acc, &outcome, NOW);
        assert_eq!(session.phase, SyncPhase::Connected);
        assert_eq!(
            store.account(&acc).unwrap().sync_state,
            SyncState::Connected
        );
        let line = session.status_line(NOW);
        assert!(line.contains("Last sync succeeded"), "{line}");
        assert!(line.contains("sent 1"), "{line}");
        assert!(line.contains("filed 1 in server Sent"), "{line}");
        assert!(!store.serialize().contains(FAKE_PASSWORD));

        let _ = imap.logout();
        smtp.quit();
        imap_server.join().unwrap();
        smtp_server.join().unwrap();
    }

    #[test]
    fn auth_failure_surfaces_scrubbed_error_and_keeps_queue() {
        let (mut store, acc) = configured_store_with_queue();
        let (imap_port, imap_server) = mock_server(imap_handler(false));
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(imap_port)).unwrap();
        let outcome = perform_cycle_with_clients::<_, MockTransport>(
            &mut store, &acc, &secret, NOW, &mut imap, None,
        );
        let error = outcome.error.clone().unwrap();
        assert!(!error.contains(FAKE_PASSWORD), "leaked secret: {error}");
        assert_eq!(store.outbox_queue.len(), 1, "queue retained on failure");
        let mut session = SyncSession::default();
        session.finish(&store, &acc, &outcome, NOW);
        assert_eq!(session.phase, SyncPhase::Failed);
        assert!(session.status_line(NOW).contains("Outbox: 1 queued"));
        drop(imap);
        imap_server.join().unwrap();
    }

    #[test]
    fn idle_watch_state_machine() {
        use crate::protocol::IdleEvent;
        let mut watch = IdleWatch::default();
        assert_eq!(watch.tick(NOW), IdleAction::Wait);
        watch.start(NOW);
        assert_eq!(watch.tick(NOW + 60), IdleAction::Wait);
        assert_eq!(
            watch.tick(NOW + IDLE_WATCH_REISSUE_SECS),
            IdleAction::Reissue
        );
        assert_eq!(watch.on_events(&[IdleEvent::Exists(3)]), IdleAction::Resync);
        assert_eq!(watch.state, IdleState::ResyncNeeded);
        watch.start(NOW);
        assert_eq!(
            watch.on_failure("connection reset"),
            IdleAction::Reconnect { delay_secs: 30 }
        );
        assert_eq!(
            watch.on_failure("again"),
            IdleAction::Reconnect { delay_secs: 60 }
        );
        assert_eq!(IdleWatch::backoff_secs(99), 300);
        watch.mark_unsupported();
        assert_eq!(watch.tick(NOW), IdleAction::PollInstead);
        assert!(watch.label().contains("polling"));
    }

    // ---------------- vault / keychain / OAuth ----------------

    struct MockTokenEndpoint {
        response: String,
    }
    impl crate::oauth::TokenEndpoint for MockTokenEndpoint {
        fn post_form(&self, _url: &str, _body: &str) -> Result<String, String> {
            Ok(self.response.clone())
        }
    }

    #[test]
    fn vault_oauth_refresh_rotation_and_invalid_grant() {
        let keychain = crate::MemorySecretStore::new();
        let mut vault = SessionVault::empty();
        vault.set_oauth(
            crate::oauth::GOOGLE,
            "client-123".into(),
            crate::oauth::TokenSet {
                access_token: String::new(),
                refresh_token: Some("refresh-old".into()),
                expires_at_unix: 0,
                scope: String::new(),
            },
            false,
        );
        assert!(vault.has_credential());
        assert!(
            vault.auth_credential().is_none(),
            "access token not minted yet"
        );
        assert_eq!(vault.kind(), CredentialSourceKind::OAuthSession);
        // Remember in keychain, then refresh rotates the token
        // and the rotation is written back.
        vault
            .remember_in_keychain(&keychain, "demo@gmail.com")
            .unwrap();
        assert_eq!(vault.kind(), CredentialSourceKind::OAuth);
        let endpoint = MockTokenEndpoint {
            response:
                r#"{"access_token":"ya29.fake","expires_in":3600,"refresh_token":"refresh-new"}"#
                    .into(),
        };
        assert!(vault
            .ensure_fresh(&endpoint, Some(&keychain), "demo@gmail.com", NOW)
            .unwrap());
        assert!(vault.auth_credential().is_some_and(|a| a.is_oauth()));
        assert_eq!(
            keychain
                .get(
                    crate::KEYCHAIN_SERVICE,
                    &crate::oauth_refresh_key("demo@gmail.com", "google")
                )
                .unwrap()
                .as_deref(),
            Some("refresh-new")
        );
        // Fresh token: no second refresh.
        assert!(!vault
            .ensure_fresh(&endpoint, Some(&keychain), "demo@gmail.com", NOW)
            .unwrap());
        // invalid_grant clears the credential with honest UX.
        let endpoint = MockTokenEndpoint {
            response: r#"{"error":"invalid_grant","error_description":"revoked"}"#.into(),
        };
        let err = vault
            .ensure_fresh(&endpoint, Some(&keychain), "demo@gmail.com", NOW + 7200)
            .unwrap_err();
        assert!(err.contains("sign in again"), "{err}");
        assert!(!vault.has_credential());
    }

    #[test]
    fn vault_mints_calendar_token_from_shared_grant() {
        use std::sync::Mutex;
        struct CountingEndpoint {
            calls: Mutex<Vec<String>>,
            response: String,
        }
        impl crate::oauth::TokenEndpoint for CountingEndpoint {
            fn post_form(&self, _url: &str, body: &str) -> Result<String, String> {
                self.calls.lock().unwrap().push(body.to_string());
                Ok(self.response.clone())
            }
        }
        let keychain = crate::MemorySecretStore::new();
        let mut vault = SessionVault::empty();
        vault.set_oauth(
            crate::oauth::GOOGLE,
            "client-123".into(),
            crate::oauth::TokenSet {
                access_token: "ya29.mail".into(),
                refresh_token: Some("refresh-old".into()),
                expires_at_unix: NOW + 3600,
                scope: "https://mail.google.com/ https://www.googleapis.com/auth/calendar".into(),
            },
            false,
        );
        vault
            .remember_in_keychain(&keychain, "demo@gmail.com")
            .unwrap();
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"access_token":"ya29.calendar","expires_in":3600,"refresh_token":"refresh-rotated","scope":"https://www.googleapis.com/auth/calendar"}"#
                .into(),
        };
        let token = vault
            .mint_calendar_token(&endpoint, Some(&keychain), "demo@gmail.com", NOW)
            .unwrap();
        assert_eq!(token, "ya29.calendar");
        {
            let calls = endpoint.calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert!(
                calls[0].contains("auth%2Fcalendar"),
                "calendar scope requested: {}",
                calls[0]
            );
            assert!(
                !calls[0].contains("mail.google.com"),
                "mail scope not re-requested: {}",
                calls[0]
            );
        }
        // Rotation persisted; mail token untouched.
        assert_eq!(
            keychain
                .get(
                    crate::KEYCHAIN_SERVICE,
                    &crate::oauth_refresh_key("demo@gmail.com", "google")
                )
                .unwrap()
                .as_deref(),
            Some("refresh-rotated")
        );
        assert_eq!(
            vault.cached_calendar_token(NOW).as_deref(),
            Some("ya29.calendar")
        );
        // Cached: second mint is free.
        assert_eq!(
            vault
                .mint_calendar_token(&endpoint, Some(&keychain), "demo@gmail.com", NOW)
                .unwrap(),
            "ya29.calendar"
        );
        assert_eq!(endpoint.calls.lock().unwrap().len(), 1);
        // Near expiry the cache stops counting as usable.
        assert!(vault.cached_calendar_token(NOW + 3600).is_none());

        // Mail-only grant: invalid_scope keeps mail working.
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"error":"invalid_scope","error_description":"calendar not granted"}"#
                .into(),
        };
        let err = vault
            .mint_calendar_token(&endpoint, Some(&keychain), "demo@gmail.com", NOW + 7200)
            .unwrap_err();
        assert!(err.contains("mail access only"), "{err}");
        assert!(
            vault.has_credential(),
            "mail credential kept on invalid_scope"
        );

        // Password vault and Yahoo refuse honestly, no network.
        let mut password_vault = SessionVault::empty();
        password_vault.set_session(FAKE_PASSWORD.into());
        assert!(password_vault
            .mint_calendar_token(&endpoint, None, "demo@example.com", NOW)
            .is_err());
        let mut yahoo_vault = SessionVault::empty();
        yahoo_vault.set_oauth(
            crate::oauth::YAHOO,
            "client-123".into(),
            crate::oauth::TokenSet {
                access_token: "yahoo-access".into(),
                refresh_token: Some("yahoo-refresh".into()),
                expires_at_unix: NOW + 3600,
                scope: "mail-w".into(),
            },
            false,
        );
        let err = yahoo_vault
            .mint_calendar_token(&endpoint, None, "demo@yahoo.com", NOW)
            .unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
    }

    #[test]
    fn keychain_opt_out_deletes_stored_entries() {
        let keychain = crate::MemorySecretStore::new();
        let mut vault = SessionVault::empty();
        vault.set_session(FAKE_PASSWORD.into());
        vault
            .apply_keychain_choice(&keychain, "demo@example.com", true)
            .unwrap();
        assert_eq!(vault.kind(), CredentialSourceKind::Keychain);
        // A stale OAuth entry from a previous auth method.
        keychain
            .set(
                crate::KEYCHAIN_SERVICE,
                &crate::oauth_refresh_key("demo@example.com", "google"),
                "refresh-old",
            )
            .unwrap();
        // Opting out removes both and downgrades the label.
        vault
            .apply_keychain_choice(&keychain, "demo@example.com", false)
            .unwrap();
        assert_eq!(vault.kind(), CredentialSourceKind::Session);
        assert!(keychain
            .get(
                crate::KEYCHAIN_SERVICE,
                &crate::password_key("demo@example.com")
            )
            .unwrap()
            .is_none());
        assert!(keychain
            .get(
                crate::KEYCHAIN_SERVICE,
                &crate::oauth_refresh_key("demo@example.com", "google")
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn vault_keychain_round_trip_password_and_oauth() {
        let keychain = crate::MemorySecretStore::new();
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@example.com");
        store.accounts[0].imap = Some(ServerConfig {
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::ImplicitTls,
            username: "demo@example.com".into(),
        });
        store.accounts[0].smtp = Some(ServerConfig {
            host: "smtp.example.com".into(),
            port: 587,
            tls: TlsMode::StartTls,
            username: "demo@example.com".into(),
        });
        // Nothing remembered yet.
        let mut vault = SessionVault::empty();
        assert!(!vault
            .load_from_keychain(&keychain, store.account(&acc).unwrap(), None)
            .unwrap());
        // Remember a password, load it in a fresh vault.
        vault.set_session(FAKE_PASSWORD.into());
        vault
            .remember_in_keychain(&keychain, "demo@example.com")
            .unwrap();
        assert_eq!(vault.kind(), CredentialSourceKind::Keychain);
        let mut vault2 = SessionVault::empty();
        assert!(vault2
            .load_from_keychain(&keychain, store.account(&acc).unwrap(), None)
            .unwrap());
        assert_eq!(vault2.kind(), CredentialSourceKind::Keychain);
        assert!(vault2.secret().is_some());
        assert!(!store.serialize().contains(FAKE_PASSWORD));
        // OAuth account: refresh token loads, access token is
        // minted on ensure_fresh.
        let acc2 = apply_oauth_account(
            &mut store,
            None,
            &crate::oauth::GOOGLE,
            "demo@gmail.com",
            "Demo",
        )
        .unwrap();
        let account = store.account(&acc2).unwrap().clone();
        assert_eq!(account.imap.as_ref().unwrap().host, "imap.gmail.com");
        assert_eq!(account.smtp.as_ref().unwrap().host, "smtp.gmail.com");
        assert_eq!(
            account.auth_method,
            crate::AuthMethod::OAuth("google".into())
        );
        keychain
            .set(
                crate::KEYCHAIN_SERVICE,
                &crate::oauth_refresh_key("demo@gmail.com", "google"),
                "refresh-fake",
            )
            .unwrap();
        let mut vault3 = SessionVault::empty();
        // Without a client id the refresh token cannot be used.
        assert!(!vault3
            .load_from_keychain(&keychain, &account, None)
            .unwrap());
        assert!(vault3
            .load_from_keychain(&keychain, &account, Some("client-123".into()))
            .unwrap());
        assert!(vault3.is_oauth());
        assert_eq!(vault3.kind(), CredentialSourceKind::OAuth);
        // Forget removes both entries.
        SessionVault::forget_in_keychain(&keychain, "demo@example.com", None).unwrap();
        SessionVault::forget_in_keychain(&keychain, "demo@gmail.com", Some("google")).unwrap();
        assert!(keychain.is_empty());
    }

    #[test]
    fn oauth_sign_in_flow_with_scripted_browser() {
        let endpoint = MockTokenEndpoint {
            response: r#"{"access_token":"ya29.fake","expires_in":3600,"refresh_token":"1//fake"}"#
                .into(),
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let tokens = complete_oauth_sign_in(
            crate::oauth::GOOGLE,
            "client-123".into(),
            Some("demo@gmail.com"),
            &|url| {
                // Scripted browser: extract redirect + state and
                // GET the loopback callback like the provider.
                assert!(url.starts_with("https://accounts.google.com/"));
                let redirect = url
                    .split("redirect_uri=")
                    .nth(1)
                    .and_then(|rest| rest.split('&').next())
                    .unwrap()
                    .replace("%3A", ":")
                    .replace("%2F", "/");
                let state = url
                    .split("state=")
                    .nth(1)
                    .and_then(|rest| rest.split('&').next())
                    .unwrap()
                    .to_string();
                let authority = redirect
                    .strip_prefix("http://")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap()
                    .to_string();
                std::thread::spawn(move || {
                    use std::io::Write;
                    let mut stream = std::net::TcpStream::connect(authority.as_str()).unwrap();
                    let _ = stream.write_all(
                        format!(
                            "GET /oauth/callback?code=code-1&state={state} HTTP/1.1\r\n\
                             Host: {authority}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                });
                Ok(())
            },
            &endpoint,
            &cancel,
            NOW,
        )
        .unwrap();
        assert_eq!(tokens.refresh_token.as_deref(), Some("1//fake"));
        assert!(!format!("{tokens:?}").contains("ya29.fake"));
    }

    // ---------------- pending APPEND + drafts ----------------

    #[test]
    fn pending_append_retry_dedupes_by_message_id() {
        let (mut store, acc) = configured_store_with_queue();
        let raw = "From: Demo <demo@example.com>\r\n\
                   Message-ID: <wire-1@example.com>\r\n\
                   Subject: Queued hello\r\n\r\nSent through the mock.\r\n"
            .to_string();
        assert_eq!(
            enqueue_pending_appends(&mut store, &acc, std::slice::from_ref(&raw), NOW),
            1
        );
        // Re-enqueue of the same Message-ID is a no-op.
        assert_eq!(enqueue_pending_appends(&mut store, &acc, &[raw], NOW), 0);
        assert_eq!(store.pending_appends.len(), 1);
        // Simulate a previous attempt that may have landed.
        store.pending_appends[0].attempts = 1;
        // The wiring mock SEARCH returns UID 7: already filed.
        let (imap_port, imap_server) = mock_server(imap_handler(true));
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(imap_port)).unwrap();
        imap.login("demo@example.com", &secret).unwrap();
        let (filed, warning) = attempt_pending_appends(&mut store, &acc, &mut imap, NOW);
        assert_eq!(filed, 1);
        assert!(warning.is_none(), "{warning:?}");
        assert!(store.pending_appends.is_empty());
        let _ = imap.logout();
        imap_server.join().unwrap();
        // Pending state survives a store round trip.
        enqueue_pending_appends(
            &mut store,
            &acc,
            &["Message-ID: <x@example.com>\r\n\r\nbody\r\n".to_string()],
            NOW,
        );
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.pending_appends.len(), 1);
        assert_eq!(
            back.pending_appends[0].message_id.as_deref(),
            Some("x@example.com")
        );
    }

    #[test]
    fn append_trycreate_creates_folder_and_retries() {
        let (mut store, acc) = configured_store_with_queue();
        enqueue_pending_appends(
            &mut store,
            &acc,
            &["Message-ID: <tc@example.com>\r\nSubject: Hi\r\n\r\nbody\r\n".to_string()],
            NOW,
        );
        let (port, server) = mock_server(|r, w| {
            send(w, "* OK mock ready\r\n");
            let mut appends = 0;
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("a000").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" LIST") {
                    send(w, "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" APPEND") {
                    appends += 1;
                    if appends == 1 {
                        // Refused before the literal: body never sent.
                        send(w, &format!("{tag} NO [TRYCREATE] no such folder\r\n"));
                    } else {
                        let n: usize = line
                            .rsplit('{')
                            .next()
                            .and_then(|t| t.trim_end_matches('}').parse().ok())
                            .unwrap_or(0);
                        send(w, "+ ready\r\n");
                        let mut buf = vec![0u8; n + 2];
                        use std::io::Read as _;
                        let _ = r.read_exact(&mut buf);
                        send(w, &format!("{tag} OK [APPENDUID 55 43] done\r\n"));
                    }
                } else if upper.contains(" CREATE") {
                    send(w, &format!("{tag} OK created\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(port)).unwrap();
        imap.login("demo@example.com", &secret).unwrap();
        let (filed, warning) = attempt_pending_appends(&mut store, &acc, &mut imap, NOW);
        assert_eq!(filed, 1, "{warning:?}");
        assert!(store.pending_appends.is_empty());
        let _ = imap.logout();
        server.join().unwrap();
    }

    #[test]
    fn draft_upload_replaces_previous_server_copy() {
        let (mut store, acc) = configured_store_with_queue();
        let mut draft = ComposeDraft::new("draft-1", &acc, NOW);
        draft.to = vec!["maya@example.com".into()];
        draft.subject = "Draft subject".into();
        draft.body = "Draft body".into();
        draft.revision = 3;
        store.drafts.push(draft);
        let (port, server) = mock_server(|r, w| {
            send(w, "* OK mock ready\r\n");
            let mut appends = 0u64;
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("a000").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE UIDPLUS\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LIST") {
                    send(w, "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" APPEND") {
                    appends += 1;
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|t| t.trim_end_matches('}').parse().ok())
                        .unwrap_or(0);
                    send(w, "+ ready\r\n");
                    let mut buf = vec![0u8; n + 2];
                    use std::io::Read as _;
                    let _ = r.read_exact(&mut buf);
                    assert!(
                        String::from_utf8_lossy(&buf).contains("Draft subject"),
                        "draft raw uploaded"
                    );
                    send(
                        w,
                        &format!("{tag} OK [APPENDUID 55 {}] done\r\n", 40 + appends),
                    );
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] v\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains("UID STORE") {
                    send(w, "* 1 FETCH (UID 41 FLAGS (\\Draft \\Deleted))\r\n");
                    send(w, &format!("{tag} OK store done\r\n"));
                } else if upper.contains("UID EXPUNGE") {
                    send(w, "* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK expunge done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(port)).unwrap();
        imap.login("demo@example.com", &secret).unwrap();
        let (uploaded, warning) = upload_drafts_with_client(&mut store, &acc, &mut imap, NOW);
        assert_eq!(uploaded, 1, "{warning:?}");
        assert_eq!(store.drafts[0].remote_uid, Some(41));
        assert_eq!(store.drafts[0].uploaded_revision, Some(3));
        // Unchanged revision: no re-upload.
        let (uploaded, _) = upload_drafts_with_client(&mut store, &acc, &mut imap, NOW);
        assert_eq!(uploaded, 0);
        // Edited draft: APPEND new copy, expunge the old UID.
        store.drafts[0].revision = 4;
        store.drafts[0].body = "Edited body".into();
        let (uploaded, warning) = upload_drafts_with_client(&mut store, &acc, &mut imap, NOW);
        assert_eq!(uploaded, 1, "{warning:?}");
        assert_eq!(store.drafts[0].remote_uid, Some(42));
        assert_eq!(store.drafts[0].uploaded_revision, Some(4));
        let _ = imap.logout();
        server.join().unwrap();
    }

    #[test]
    fn draft_upload_uses_atomic_replace_when_advertised() {
        let (mut store, acc) = configured_store_with_queue();
        let mut draft = ComposeDraft::new("draft-1", &acc, NOW);
        draft.to = vec!["maya@example.com".into()];
        draft.subject = "Draft subject".into();
        draft.body = "Edited body".into();
        draft.revision = 4;
        draft.uploaded_revision = Some(3);
        draft.remote_uid = Some(41);
        draft.remote_uid_validity = Some(55);
        store.drafts.push(draft);
        let (port, server) = mock_server(|r, w| {
            send(w, "* OK [CAPABILITY IMAP4rev1 IMAP4rev2 REPLACE] ready\r\n");
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("a000").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IMAP4rev2 REPLACE\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" ENABLE") {
                    send(w, "* ENABLED IMAP4rev2\r\n");
                    send(w, &format!("{tag} OK enabled\r\n"));
                } else if upper.contains(" LIST") {
                    send(w, "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] v\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains("UID REPLACE") {
                    assert!(line.contains("UID REPLACE 41"), "{line}");
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|x| x.trim_end_matches(['}', '+']).parse().ok())
                        .unwrap_or(0);
                    let mut buf = vec![0u8; n + 2];
                    use std::io::Read as _;
                    let _ = r.read_exact(&mut buf);
                    assert!(String::from_utf8_lossy(&buf).contains("Edited body"));
                    send(w, "* OK [APPENDUID 55 42] Replacement Message ready\r\n");
                    send(w, "* 2 EXISTS\r\n* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK Replace completed\r\n"));
                } else if upper.contains(" APPEND")
                    || upper.contains("UID STORE")
                    || upper.contains("UID EXPUNGE")
                {
                    panic!("atomic REPLACE path must not APPEND/STORE/EXPUNGE: {line}");
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(port)).unwrap();
        imap.login("demo@example.com", &secret).unwrap();
        assert!(imap.imap4rev2_enabled());
        let (uploaded, warning) = upload_drafts_with_client(&mut store, &acc, &mut imap, NOW);
        assert_eq!(uploaded, 1, "{warning:?}");
        assert!(warning.is_none(), "{warning:?}");
        assert_eq!(store.drafts[0].remote_uid, Some(42));
        assert_eq!(store.drafts[0].remote_uid_validity, Some(55));
        assert_eq!(store.drafts[0].uploaded_revision, Some(4));
        let _ = imap.logout();
        server.join().unwrap();
    }

    // ---------------- persistent IDLE session ----------------

    #[test]
    fn idle_session_reuses_one_login_across_rounds() {
        let (port, server) = mock_server(|r, w| {
            send(w, "* OK mock ready\r\n");
            let mut logins = 0;
            let mut idles = 0;
            loop {
                let line = recv(r);
                if line.is_empty() {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("a000").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    logins += 1;
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE UIDPLUS\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] v\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains(" IDLE") {
                    idles += 1;
                    send(w, "+ idling\r\n");
                    if idles == 2 {
                        // New mail on the second round.
                        send(w, "* 2 EXISTS\r\n");
                    }
                    let done = recv(r);
                    assert_eq!(done, "DONE");
                    send(w, &format!("{tag} OK idle done\r\n"));
                    if idles == 2 {
                        assert_eq!(logins, 1, "one login for the whole session");
                    }
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let secret = Secret::new(FAKE_PASSWORD);
        let mut imap = ImapClient::new(connect_mock(port)).unwrap();
        imap.login("demo@example.com", &secret).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut rounds = 0;
        let outcome = run_idle_session(
            &mut imap,
            "INBOX",
            Duration::from_millis(300),
            None,
            &stop,
            &mut || rounds += 1,
        );
        assert!(
            matches!(outcome, IdleSessionOutcome::Resync(_)),
            "{outcome:?}"
        );
        assert_eq!(rounds, 1, "first round quiet, second resyncs");
        let _ = imap.logout();
        server.join().unwrap();
    }

    #[test]
    fn apply_discovery_fills_servers_and_never_touches_password() {
        let mut form = AccountSetupForm::default();
        form.email = "ada@example.com".into();
        form.password = "keep-me".into();
        let result = crate::autodiscovery::parse_autoconfig(
            br#"<?xml version="1.0"?>
<clientConfig version="1.1"><emailProvider id="example.com">
<domain>example.com</domain><displayName>Example Mail</displayName>
<incomingServer type="imap"><hostname>imap.example.com</hostname><port>993</port>
<socketType>SSL</socketType><authentication>password-cleartext</authentication>
<username>%EMAILADDRESS%</username></incomingServer>
<outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>587</port>
<socketType>STARTTLS</socketType><authentication>password-cleartext</authentication>
<username>%EMAILLOCALPART%</username></outgoingServer>
</emailProvider></clientConfig>"#,
            "ada@example.com",
            "https://autoconfig.example.com/mail/config-v1.1.xml",
        )
        .unwrap();
        let notice = form.apply_discovery(&result).unwrap();
        assert_eq!(form.imap_host, "imap.example.com");
        assert_eq!(form.imap_port, "993");
        assert_eq!(form.smtp_host, "smtp.example.com");
        assert_eq!(form.smtp_username, "ada");
        assert_eq!(form.password, "keep-me");
        assert!(notice.contains("nothing was contacted with your password"));
    }

    fn pop3_form() -> AccountSetupForm {
        AccountSetupForm {
            protocol: AccountProtocol::Pop3Smtp,
            display_name: "Demo User".into(),
            email: "demo@example.com".into(),
            pop3_host: "pop.example.com".into(),
            pop3_port: "995".into(),
            pop3_tls: TlsMode::ImplicitTls,
            pop3_username: String::new(),
            smtp_host: "smtp.example.com".into(),
            smtp_port: "587".into(),
            smtp_tls: TlsMode::StartTls,
            smtp_username: String::new(),
            password: FAKE_PASSWORD.into(),
            ..AccountSetupForm::default()
        }
    }

    #[test]
    fn pop3_setup_applies_clears_other_kinds_and_preserves_seen() {
        let mut store = MailStore::new();
        let mut form = pop3_form();
        assert!(
            form.validate(false).is_empty(),
            "{:?}",
            form.validate(false)
        );
        let (id, secret) = form.apply(&mut store, None, false).unwrap();
        assert!(secret.is_some());
        let acc = store.account(&id).unwrap();
        assert!(acc.pop3.is_some() && acc.imap.is_none() && acc.jmap.is_none());
        assert!(acc.smtp.is_some());
        assert!(account_is_configured(Some(acc)));
        assert_eq!(
            acc.pop3.as_ref().unwrap().server.username,
            "demo@example.com"
        );
        assert!(!acc.pop3.as_ref().unwrap().delete_after_download);
        // Seen UIDLs survive a re-save with the same server,
        // and reset when the host changes.
        store.accounts[0]
            .pop3
            .as_mut()
            .unwrap()
            .record_seen(["uidl-1", "uidl-2"]);
        let mut form = AccountSetupForm::from_account(store.account(&id));
        assert_eq!(form.protocol, AccountProtocol::Pop3Smtp);
        assert_eq!(form.pop3_host, "pop.example.com");
        form.apply(&mut store, Some(&id), true).unwrap();
        assert_eq!(
            store
                .account(&id)
                .unwrap()
                .pop3
                .as_ref()
                .unwrap()
                .seen_uidls,
            vec!["uidl-1".to_string(), "uidl-2".to_string()]
        );
        let mut form = AccountSetupForm::from_account(store.account(&id));
        form.pop3_host = "pop.other.example.com".into();
        form.apply(&mut store, Some(&id), true).unwrap();
        assert!(store
            .account(&id)
            .unwrap()
            .pop3
            .as_ref()
            .unwrap()
            .seen_uidls
            .is_empty());
        // Plaintext POP3 is refused like plaintext IMAP.
        let mut form = pop3_form();
        form.pop3_tls = TlsMode::None;
        assert!(form
            .validate(false)
            .iter()
            .any(|e| e.contains("POP3 must use")));
    }

    #[test]
    fn apply_discovery_selects_pop3_when_no_imap_offered() {
        let mut form = AccountSetupForm::default();
        form.email = "ada@example.com".into();
        form.password = "keep-me".into();
        let result = crate::autodiscovery::parse_autoconfig(
            br#"<?xml version="1.0"?>
<clientConfig version="1.1"><emailProvider id="example.com">
<domain>example.com</domain><displayName>Example Mail</displayName>
<incomingServer type="pop3"><hostname>pop.example.com</hostname><port>995</port>
<socketType>SSL</socketType><authentication>password-cleartext</authentication>
<username>%EMAILADDRESS%</username></incomingServer>
<outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>587</port>
<socketType>STARTTLS</socketType><authentication>password-cleartext</authentication>
<username>%EMAILADDRESS%</username></outgoingServer>
</emailProvider></clientConfig>"#,
            "ada@example.com",
            "https://autoconfig.example.com/mail/config-v1.1.xml",
        )
        .unwrap();
        let notice = form.apply_discovery(&result).unwrap();
        assert_eq!(form.protocol, AccountProtocol::Pop3Smtp);
        assert_eq!(form.pop3_host, "pop.example.com");
        assert_eq!(form.pop3_port, "995");
        assert_eq!(form.smtp_host, "smtp.example.com");
        assert_eq!(form.password, "keep-me");
        assert!(notice.contains("POP3 pop.example.com:995"), "{notice}");
    }

    struct Pop3Script {
        incoming: std::io::Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Pop3Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.incoming.read(buf)
        }
    }
    impl Write for Pop3Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Transport for Pop3Script {
        fn is_encrypted(&self) -> bool {
            true
        }
        fn start_tls(&mut self, _host: &str) -> crate::MailResult<()> {
            Ok(())
        }
    }

    #[test]
    fn pop3_download_imports_new_only_and_persists_seen_uidls() {
        let mut store = MailStore::new();
        let mut form = pop3_form();
        let (id, _) = form.apply(&mut store, None, false).unwrap();
        store.accounts[0]
            .pop3
            .as_mut()
            .unwrap()
            .record_seen(["seen-1"]);
        // Greeting, CAPA (no SASL: USER/PASS), auth, UIDL with
        // one seen + one new, RETR the new one, QUIT. No DELE:
        // leave-on-server is the default.
        let script = concat!(
            "+OK ready\r\n",
            "+OK caps\r\nTOP\r\nUIDL\r\nUSER\r\n.\r\n",
            "+OK user\r\n+OK ready\r\n",
            "+OK 2 messages\r\n1 seen-1\r\n2 new-2\r\n.\r\n",
            "+OK 120 octets\r\n",
            "From: Maya <maya@example.com>\r\n",
            "To: demo@example.com\r\n",
            "Subject: POP3 hello\r\n",
            "Message-ID: <pop3-hello@example.com>\r\n",
            "\r\n",
            "Downloaded by POP3.\r\n",
            ".\r\n",
            "+OK bye\r\n",
        );
        let mut client = crate::pop3::Pop3Client::new(Pop3Script {
            incoming: std::io::Cursor::new(script.as_bytes().to_vec()),
            sent: Vec::new(),
        })
        .unwrap();
        let auth = AuthCredential::password(FAKE_PASSWORD.to_string());
        let (sync, warning) =
            perform_pop3_download_with_client(&mut store, &id, &auth, NOW, &mut client).unwrap();
        assert_eq!(sync.imported, 1);
        assert_eq!(sync.already_present, 1);
        assert!(warning.is_none(), "{warning:?}");
        let inbox = store
            .system_folder(&id, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let msg = store
            .messages
            .iter()
            .find(|m| m.folder_id == inbox)
            .expect("imported into Inbox");
        assert_eq!(msg.subject, "POP3 hello");
        assert!(msg.labels.contains(&"pop3:new-2".to_string()));
        assert_eq!(
            store
                .account(&id)
                .unwrap()
                .pop3
                .as_ref()
                .unwrap()
                .seen_uidls,
            vec!["new-2".to_string(), "seen-1".to_string()]
        );
        // Seen state survives a store round-trip, so the next
        // launch does not re-download.
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        let pop3 = back.account(&id).unwrap().pop3.as_ref().unwrap();
        assert_eq!(pop3.server.host, "pop.example.com");
        assert_eq!(pop3.seen_uidls.len(), 2);
        assert!(!pop3.delete_after_download);
    }
}
