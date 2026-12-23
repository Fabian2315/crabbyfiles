//! Proof/depth round 20 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-19. Seeded first:
//! the tests below failed on proof19 code before the fixes.
//!
//! Gaps: plain-alpha prose passwords and code labels the
//! detector's credential-shape gate let through (and every
//! export/persist/share/transform path that trusted it),
//! comment/markdown-split secret keywords, Ansible Vault
//! headers, shell-lint verdicts that called destructive
//! infra commands clean, and vCard rendering of unsafe
//! URL schemes.

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn check(sens: &[String], benign: &[String]) {
        let mut bad = Vec::new();
        for t in sens {
            if !looks_sensitive(t) {
                bad.push(format!("MISS {t:?}"));
            }
        }
        for t in benign {
            if looks_sensitive(t) {
                bad.push(format!("FALSEPOS {t:?}"));
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_000 + id as i64,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn history_of(texts: &[&str]) -> History {
        let mut h = History::new(200);
        h.entries = texts
            .iter()
            .enumerate()
            .map(|(i, t)| entry(i as u64 + 1, t))
            .collect();
        h
    }

    fn wifi() -> String {
        format!("wifi password is {}", "huntertwo")
    }

    // ---- prose passwords / codes ----

    #[test]
    fn proof20_plain_alpha_prose_password() {
        check(
            &[
                "password is huntertwo".into(),
                "my password is huntertwo".into(),
                "the password is correcthorsebatterystaple".into(),
                "passphrase is purplemonkeydishwasher".into(),
            ],
            &[
                "the password is required for all accounts".into(),
                "the password is incorrect, try again".into(),
                "your password is expired".into(),
                "the password is weak".into(),
                "password is enabled on this account".into(),
            ],
        );
    }

    #[test]
    fn proof20_wifi_prose_password() {
        check(
            &[
                wifi(),
                format!("wi-fi password is {}", "huntertwo"),
                format!("the wifi password is {}", "sunshine"),
                format!("network password is {}", "huntertwo"),
            ],
            &[
                "the wifi password is on the router sticker".into(),
                "wifi password is required to join".into(),
            ],
        );
    }

    #[test]
    fn proof20_otp_code_prose() {
        check(
            &[
                "otp code is 482913".into(),
                "your otp code is 482913".into(),
                "totp code is 482913".into(),
                "authenticator code: 482913".into(),
                "authenticator code is 482913".into(),
            ],
            &[
                "otp code is sent by text message".into(),
                "authenticator code page is broken".into(),
            ],
        );
    }

    #[test]
    fn proof20_verification_code_value_first_and_google() {
        check(
            &[
                "482913 is your verification code".into(),
                "482913 is your one-time code".into(),
                "G-482913".into(),
                format!("your code is G-{}", "482913"),
            ],
            &[
                "482913 is your order number".into(),
                "G-482913 is the gate label".into(),
            ],
        );
    }

    #[test]
    fn proof20_recovery_backup_codes_alpha_groups() {
        check(
            &[
                "recovery code: ABCD-EFGH-IJKL".into(),
                "backup codes: aaaa-bbbb cccc-dddd eeee-ffff".into(),
                "recovery codes\nabcd-efgh\nijkl-mnop".into(),
            ],
            &[
                "recovery codes are in the vault".into(),
                "backup codes are stored safely".into(),
            ],
        );
    }

    #[test]
    fn proof20_comment_split_keyword() {
        let value = "huntertwo";
        check(
            &[
                format!("pass/**/word={value}"),
                format!("pass<!--x-->word={value}"),
                format!("pass**word**={value}"),
                format!("sec/**/ret={value}"),
                format!("api/**/key={value}"),
            ],
            &[
                "pass/**/word field is required".into(),
                "the **password** field is required".into(),
            ],
        );
    }

    #[test]
    fn proof20_ansible_vault_header() {
        let body = "0123456789abcdef".repeat(8);
        check(
            &[
                format!("$ANSIBLE_VAULT;1.1;AES256\n{body}"),
                format!("$ANSIBLE_VAULT;1.2;AES256;prod\n{body}"),
            ],
            &["ansible vault documentation link".into()],
        );
    }

    #[test]
    fn proof20_encoded_prose_password() {
        // base64 of the wifi prose shape, built at runtime.
        let plain = wifi();
        let encoded = crate::transform::base64_encode(plain.as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    // ---- anti-laundering propagation ----

    #[test]
    fn proof20_export_withholds_prose_password() {
        let h = history_of(&[&wifi(), "plain note"]);
        for format in [
            crate::exchange::ExportFormat::Text,
            crate::exchange::ExportFormat::Json,
            crate::exchange::ExportFormat::Csv,
        ] {
            let out = crate::exchange::export_history(&h, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert_eq!(out.withheld_sensitive, 1, "{format:?}");
            assert!(!out.text.contains("huntertwo"), "{format:?}");
        }
    }

    #[test]
    fn proof20_import_refuses_prose_password() {
        let mut h = History::new(200);
        let report = crate::exchange::import_into(
            &mut h,
            &wifi(),
            crate::exchange::ExportFormat::Text,
            2_000,
        )
        .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
        assert!(h.entries.is_empty());
    }

    #[test]
    fn proof20_persist_never_writes_prose_password() {
        let h = history_of(&[&wifi(), "plain note"]);
        let (text, _) = crate::persist::serialize_history(&h);
        assert!(!text.contains("huntertwo"), "{text}");
        assert!(text.contains("plain note"));
    }

    #[test]
    fn proof20_bundle_refuses_prose_password() {
        let h = history_of(&[&wifi()]);
        let packed = crate::bundle::pack_bundle(
            &h.entries,
            &[crate::bundle::Representation::Plain],
            1_000,
        );
        assert!(packed.is_err(), "{packed:?}");
    }

    #[test]
    fn proof20_template_and_redact_refuse_prose_password() {
        let h = history_of(&[]);
        assert!(
            crate::share::expand_template("note: {{x}}", &[("x", wifi().as_str())], &h, 1_000)
                .is_err()
        );
        assert!(
            crate::share::redact_text(&wifi(), crate::share::RedactionPolicy::default()).is_err()
        );
        assert!(crate::vault::scan_text(&wifi())
            .map(|p| !p.spans.is_empty())
            .unwrap_or(true));
    }

    #[test]
    fn proof20_transform_refuses_prose_password() {
        assert!(crate::transform::apply_text(&wifi(), crate::transform::Transform::Slugify)
            .is_err());
        assert!(crate::transform::apply_text(
            "otp code is 482913",
            crate::transform::Transform::LinesToJsonArray
        )
        .is_err());
    }

    #[test]
    fn proof20_merge_diff_topic_do_not_leak_prose_password() {
        let h = history_of(&[&wifi(), "plain note about cats"]);
        assert!(crate::collections::merge_entries(
            &h.entries[0],
            &h.entries[1],
            crate::collections::MergeStrategy::Concatenate
        )
        .is_err());
        assert!(crate::collections::diff_entries(&h.entries[0], &h.entries[1]).is_err());
        let topics = crate::leap15::topic_report(&h, 10).unwrap();
        assert!(
            !format!("{topics:?}").contains("huntertwo"),
            "{topics:?}"
        );
    }

    #[test]
    fn proof20_privacy_audit_counts_prose_password() {
        let h = history_of(&[&wifi()]);
        let audit = crate::analytics::privacy_audit(&h, 2_000);
        assert_eq!(audit.withheld, 1, "{audit:?}");
    }

    // ---- shell lint false-ready ----

    fn shell_verdict(cmd: &str) -> crate::leap16::ShellVerdict {
        crate::leap16::shell_lint_text(cmd).unwrap().verdict
    }

    #[test]
    fn proof20_shell_firewall_and_power() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(shell_verdict("iptables -F"), NoFindings);
        assert_ne!(shell_verdict("iptables --flush"), NoFindings);
        assert_ne!(shell_verdict("nft flush ruleset"), NoFindings);
        assert_ne!(shell_verdict("shutdown -h now"), NoFindings);
        assert_ne!(shell_verdict("reboot"), NoFindings);
        assert_ne!(shell_verdict("poweroff"), NoFindings);
        assert_eq!(shell_verdict("iptables -L"), NoFindings);
        assert_eq!(shell_verdict("ls -la"), NoFindings);
    }

    #[test]
    fn proof20_shell_kill_and_ownership() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(shell_verdict("killall -9 python"), NoFindings);
        assert_ne!(shell_verdict("pkill -9 -f worker"), NoFindings);
        assert_ne!(shell_verdict("kill -9 -1"), NoFindings);
        assert_ne!(shell_verdict("chown -R nobody /"), NoFindings);
        assert_ne!(shell_verdict("chown -R www-data /etc"), NoFindings);
        assert_eq!(shell_verdict("kill 1234"), NoFindings);
        assert_eq!(shell_verdict("chown user file.txt"), NoFindings);
    }

    #[test]
    fn proof20_shell_system_path_tamper() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(shell_verdict("mv /etc/passwd /tmp/x"), NoFindings);
        assert_ne!(shell_verdict("cp /tmp/evil /etc/cron.d/job"), NoFindings);
        assert_ne!(shell_verdict("> /var/log/syslog"), NoFindings);
        assert_ne!(shell_verdict("echo x > /etc/hosts"), NoFindings);
        assert_ne!(shell_verdict("truncate -s 0 /var/log/auth.log"), NoFindings);
        assert_eq!(shell_verdict("mv notes.txt archive.txt"), NoFindings);
        assert_eq!(shell_verdict("echo x > notes.txt"), NoFindings);
    }

    #[test]
    fn proof20_shell_git_force_push() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(shell_verdict("git push --force origin main"), NoFindings);
        assert_ne!(shell_verdict("git push -f origin main"), NoFindings);
        assert_ne!(shell_verdict("git reset --hard HEAD~3"), NoFindings);
        assert_ne!(shell_verdict("git clean -fdx"), NoFindings);
        assert_eq!(shell_verdict("git push origin main"), NoFindings);
        assert_eq!(shell_verdict("git status"), NoFindings);
    }

    #[test]
    fn proof20_shell_container_escape() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(
            shell_verdict("docker run --privileged -v /:/host alpine"),
            NoFindings
        );
        assert_ne!(
            shell_verdict("docker run --cap-add=SYS_ADMIN alpine"),
            NoFindings
        );
        assert_ne!(
            shell_verdict("podman run --privileged alpine"),
            NoFindings
        );
        assert_eq!(shell_verdict("docker run alpine echo hi"), NoFindings);
        assert_eq!(shell_verdict("docker ps"), NoFindings);
    }

    #[test]
    fn proof20_shell_infra_destroy() {
        use crate::leap16::ShellVerdict::*;
        assert_ne!(shell_verdict("kubectl delete namespace prod"), NoFindings);
        assert_ne!(shell_verdict("kubectl delete pods --all"), NoFindings);
        assert_ne!(
            shell_verdict("aws s3 rm s3://bucket --recursive"),
            NoFindings
        );
        assert_ne!(
            shell_verdict("terraform destroy -auto-approve"),
            NoFindings
        );
        assert_ne!(shell_verdict("helm uninstall prod"), NoFindings);
        assert_eq!(shell_verdict("kubectl get pods"), NoFindings);
        assert_eq!(shell_verdict("terraform plan"), NoFindings);
        assert_eq!(shell_verdict("aws s3 ls"), NoFindings);
    }

    #[test]
    fn proof20_shell_findings_have_labels() {
        for cmd in [
            "iptables -F",
            "git push --force origin main",
            "docker run --privileged alpine",
            "terraform destroy",
        ] {
            let report = crate::leap16::shell_lint_text(cmd).unwrap();
            assert!(!report.findings.is_empty(), "{cmd}");
            for finding in &report.findings {
                assert!(!finding.kind.label().is_empty());
                assert!(!finding.detail.is_empty());
            }
            assert!(report.risk_score > 0, "{cmd}");
        }
    }

    // ---- vCard URL schemes ----

    fn card_with_url(url: &str) -> crate::cards::VCard {
        crate::cards::VCard {
            version: "4.0".into(),
            full_name: "Ada Example".into(),
            family_name: String::new(),
            given_name: String::new(),
            org: String::new(),
            title: String::new(),
            emails: vec![],
            phones: vec![],
            urls: vec![url.into()],
            note: String::new(),
            other_properties: 0,
            warnings: vec![],
        }
    }

    #[test]
    fn proof20_vcard_render_refuses_unsafe_url_schemes() {
        for url in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "vbscript:msgbox",
            "file:///etc/passwd",
        ] {
            assert!(
                crate::cards::render_vcard(&card_with_url(url)).is_err(),
                "{url}"
            );
        }
        for url in ["https://example.com/ada", "http://example.com"] {
            let out = crate::cards::render_vcard(&card_with_url(url)).unwrap();
            assert!(out.contains(&format!("URL:{url}")), "{out}");
        }
    }

    #[test]
    fn proof20_vcard_parse_warns_unsafe_url() {
        let card = crate::cards::parse_vcard(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada\r\nURL:javascript:alert(1)\r\nEND:VCARD",
        )
        .unwrap();
        // A parsed unsafe URL must not round-trip back out.
        assert!(crate::cards::render_vcard(&card).is_err(), "{card:?}");
    }

    #[test]
    fn proof20_history_add_flags_and_masks_prose_password() {
        let mut h = History::new(200);
        h.add(&wifi(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("huntertwo"));
        assert_eq!(h.sensitive_count(), 1);
        assert_eq!(h.clear_sensitive(), 1);
        assert!(h.entries.is_empty());
    }

    #[test]
    fn proof20_agent_import_and_list_mask_prose_password() {
        let perms = crate::agent::AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = crate::agent::AgentApi::new(History::new(200), perms);
        let report = api
            .import(&wifi(), crate::exchange::ExportFormat::Text, true, 1_000)
            .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
        assert!(api.list("huntertwo").unwrap().is_empty());
    }

    #[test]
    fn proof20_dlp_blocks_prose_password() {
        let h = history_of(&[&wifi()]);
        let decision = crate::dlp::balanced_policy().evaluate(
            &h.entries[0],
            crate::dlp::Destination::ExternalApp,
            crate::dlp::Channel::Paste,
        );
        assert_eq!(decision.action, crate::dlp::DlpAction::Block, "{decision:?}");
    }

    #[test]
    fn proof20_search_does_not_surface_prose_password() {
        let h = history_of(&[&wifi(), "plain note about cats"]);
        let report = crate::query::search_history(&h, "huntertwo").unwrap();
        assert!(report.hits.is_empty(), "{report:?}");
        let ranked = crate::ranksearch::bm25_search(&h, "huntertwo", 10).unwrap();
        assert!(ranked.hits.is_empty(), "{ranked:?}");
    }

    #[test]
    fn proof20_shell_elevated_infra_destroy_is_block() {
        use crate::leap16::ShellVerdict::*;
        assert_eq!(shell_verdict("sudo terraform destroy -auto-approve"), Block);
        assert_eq!(shell_verdict("sudo iptables -F"), Block);
        assert_ne!(shell_verdict("systemctl stop nginx"), NoFindings);
        assert_ne!(shell_verdict("service postgresql stop"), NoFindings);
        assert_eq!(shell_verdict("systemctl status nginx"), NoFindings);
    }
}
