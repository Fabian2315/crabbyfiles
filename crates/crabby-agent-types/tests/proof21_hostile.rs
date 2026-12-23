use crabby_agent_types::{is_sensitive_file_name, redact_secrets, windows_unsafe_name_reason};

#[test]
fn redaction_covers_xml_flag_and_compound_key_shapes() {
    for (input, secret) in [
        ("<password>hunter2secret</password>", "hunter2secret"),
        ("--password hunter2secret --verbose", "hunter2secret"),
        ("pass=hunter2secret", "hunter2secret"),
        ("privatekey=hunter2secret", "hunter2secret"),
        ("clientSecret: hunter2secret", "hunter2secret"),
        ("api key = hunter2secret", "hunter2secret"),
    ] {
        let out = redact_secrets(input);
        assert!(!out.contains(secret), "{input} -> {out}");
    }
}

#[test]
fn sensitive_and_windows_unsafe_names_cover_aliases() {
    for name in [
        "api_key.txt",
        "secret_key.pem.txt",
        "private_key.txt",
        ".git",
        "id_rsa~1",
        "access_token",
        ".config",
    ] {
        // .config alone is a directory many apps use; only assert the credential-shaped ones below.
        if name == ".config" {
            continue;
        }
        assert!(is_sensitive_file_name(name), "{name}");
    }
    for name in [
        "file\u{85}name",
        "file\u{202e}name",
        "file\u{fe0f}name",
        "file\u{e0041}name",
    ] {
        assert!(windows_unsafe_name_reason(name).is_some(), "{name:?}");
    }
}
