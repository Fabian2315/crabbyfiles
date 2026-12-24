//! QMP Unix-socket client transport.
//!
//! [`crate::qmp`] plans and validates QMP conversations but opens
//! no socket. This module is the client half: connect to a QEMU
//! QMP Unix socket, read the greeting, negotiate
//! `qmp_capabilities`, send one allowlisted command, and collect
//! its id-matched response plus any async events that arrive in
//! between. Every inbound line goes through the same capped
//! parser and [`QmpSession`] validator as the transcript checker,
//! so a desynced or hostile stream is refused, never partially
//! trusted.
//!
//! Honesty rules:
//! - Allowlisted commands only (the [`QmpCommand`] enum); there is
//!   still no `human-monitor-command` escape hatch.
//! - Connecting and sending is consequential (`quit` hard-stops
//!   QEMU, `system_powerdown` asks the guest to shut down), so the
//!   CLI is dry-run by default and requires an explicit
//!   `--execute`. This module itself only runs when called.
//! - Lines are capped at [`MAX_QMP_LINE_BYTES`] *before*
//!   allocation grows past the cap, total messages per exchange
//!   are capped, and reads carry a timeout: a silent or flooding
//!   peer cannot hang or exhaust the client.
//! - Evidence is fixture Unix-socket servers in tests. No real
//!   QEMU QMP session has been verified on this VM (no QEMU).

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::qmp::{
    json_string, parse_message, Json, QmpCommand, QmpMessage, QmpSession, MAX_QMP_LINE_BYTES,
};

/// Most inbound messages accepted in one exchange (greeting +
/// negotiation + command response + events). Bounds an event
/// flood from a hostile or broken peer.
pub const MAX_QMP_MESSAGES: usize = 1024;

/// Result of one completed QMP exchange.
#[derive(Clone, Debug, PartialEq)]
pub struct QmpOutcome {
    /// QEMU version from the greeting, e.g. `9.1.0`.
    pub greeting_version: String,
    /// Capability names advertised in the greeting.
    pub capabilities: Vec<String>,
    /// Async event names seen during the exchange, in order.
    pub events: Vec<String>,
    /// The command's response: `Return` or `Error`. An `Error`
    /// response is a completed exchange, not a transport failure;
    /// callers decide what it means (the CLI exits non-zero).
    pub response: QmpMessage,
}

impl QmpOutcome {
    /// One-line human summary plus the rendered return value or
    /// error. Event names are listed, never hidden.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "QEMU {} ({} capabilit{}), {} event(s)",
            self.greeting_version,
            self.capabilities.len(),
            if self.capabilities.len() == 1 {
                "y"
            } else {
                "ies"
            },
            self.events.len()
        );
        if !self.events.is_empty() {
            out.push_str(&format!(" [{}]", self.events.join(", ")));
        }
        match &self.response {
            QmpMessage::Return { value, .. } => {
                out.push_str(&format!("; return {}", render_json(value)));
            }
            QmpMessage::Error { class, desc, .. } => {
                out.push_str(&format!("; error {class}: {desc}"));
            }
            _ => out.push_str("; unexpected response kind"),
        }
        out
    }
}

/// Render a parsed JSON value back to compact JSON for display.
/// Input already passed the capped parser, so recursion depth is
/// bounded by [`crate::qmp::MAX_QMP_DEPTH`].
pub fn render_json(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.clone(),
        Json::String(s) => json_string(s),
        Json::Array(items) => {
            let inner: Vec<String> = items.iter().map(render_json).collect();
            format!("[{}]", inner.join(","))
        }
        Json::Object(pairs) => {
            let inner: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{}:{}", json_string(k), render_json(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

/// Read one `\n`-terminated line, refusing to buffer more than
/// [`MAX_QMP_LINE_BYTES`]. Returns `Ok(None)` on clean EOF before
/// any byte; EOF mid-line is an error (a truncated message must
/// not be parsed as if complete).
/// `deadline` (when set) bounds the whole
/// exchange, not each read: before every blocking fill the
/// remaining time is recomputed and handed to `set_timeout`
/// (the socket read timeout), so a peer trickling one event
/// per just-under-the-timeout interval cannot stretch the
/// exchange past the total deadline.
fn read_line_capped_deadline<R: BufRead>(
    reader: &mut R,
    deadline: Option<Instant>,
    set_timeout: &mut dyn FnMut(Duration) -> Result<(), String>,
) -> Result<Option<String>, String> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("QMP total exchange deadline exceeded (read failed: deadline)".into());
            }
            set_timeout(remaining)?;
        }
        let chunk = reader
            .fill_buf()
            .map_err(|e| format!("QMP read failed: {e}"))?;
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("QMP stream ended mid-line (truncated message)".into());
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (chunk.len(), false),
        };
        if buf.len() + take > MAX_QMP_LINE_BYTES + 1 {
            return Err(format!(
                "QMP line exceeds the {MAX_QMP_LINE_BYTES}-byte cap"
            ));
        }
        buf.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if done {
            break;
        }
    }
    if buf.len() > MAX_QMP_LINE_BYTES + 1 {
        return Err(format!(
            "QMP line exceeds the {MAX_QMP_LINE_BYTES}-byte cap"
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| "QMP line is not valid UTF-8".to_string())?;
    Ok(Some(text.trim_end_matches(['\n', '\r']).to_string()))
}

/// Run one QMP exchange over an already-connected stream: greeting,
/// `qmp_capabilities` negotiation (id 1), then `command` (id 2;
/// skipped when `command` is itself `Capabilities`). Events may
/// arrive at any point after the greeting and are collected.
///
/// Refuses: a first message that is not the greeting, negotiation
/// failure, responses with unknown ids, oversized/truncated
/// lines, and more than [`MAX_QMP_MESSAGES`] inbound messages.
#[cfg(unix)]
pub fn qmp_exchange(
    stream: std::os::unix::net::UnixStream,
    command: &QmpCommand,
) -> Result<QmpOutcome, String> {
    qmp_exchange_deadline(stream, command, None)
}

#[cfg(unix)]
fn qmp_exchange_deadline(
    stream: std::os::unix::net::UnixStream,
    command: &QmpCommand,
    deadline: Option<Instant>,
) -> Result<QmpOutcome, String> {
    let mut writer = stream;
    let reader_stream = writer
        .try_clone()
        .map_err(|e| format!("cannot clone QMP socket: {e}"))?;
    let mut reader = BufReader::new(reader_stream);
    // Separate handle for read-timeout updates (same socket), so
    // the deadline setter does not borrow the reader.
    let timeout_stream = writer.try_clone().ok();
    let mut session = QmpSession::new();
    let mut seen = 0usize;
    let mut events: Vec<String> = Vec::new();

    let mut next_message = |reader: &mut BufReader<std::os::unix::net::UnixStream>,
                            session: &mut QmpSession,
                            events: &mut Vec<String>|
     -> Result<QmpMessage, String> {
        loop {
            seen += 1;
            if seen > MAX_QMP_MESSAGES {
                return Err(format!(
                    "more than {MAX_QMP_MESSAGES} QMP messages in one exchange"
                ));
            }
            let mut set_timeout = |remaining: Duration| match &timeout_stream {
                // >=1ms: sub-microsecond remainder is a zero
                // timeval, EINVAL on macOS (see guest client).
                Some(stream) => stream
                    .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                    .map_err(|e| format!("cannot set QMP socket timeouts: {e}")),
                None => Ok(()),
            };
            let line = read_line_capped_deadline(reader, deadline, &mut set_timeout)?
                .ok_or("QMP stream closed before the exchange completed")?;
            if line.trim().is_empty() {
                continue;
            }
            let message = parse_message(&line)?;
            session.on_receive(&message)?;
            if let QmpMessage::Event { name, .. } = &message {
                events.push(name.clone());
                continue;
            }
            return Ok(message);
        }
    };

    // Greeting must be first; the session validator refuses
    // events/responses before it, and we additionally require the
    // greeting itself here.
    let greeting = next_message(&mut reader, &mut session, &mut events)?;
    let (greeting_version, capabilities) = match greeting {
        QmpMessage::Greeting {
            version,
            capabilities,
        } => (version, capabilities),
        _ => return Err("first QMP message was not the greeting".into()),
    };

    let send = |writer: &mut std::os::unix::net::UnixStream,
                session: &mut QmpSession,
                cmd: &QmpCommand,
                id: u64|
     -> Result<(), String> {
        let line = session.on_send(cmd, id)?;
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("QMP total exchange deadline exceeded before write".into());
            }
            writer
                .set_write_timeout(Some(remaining))
                .map_err(|e| format!("cannot set QMP socket timeouts: {e}"))?;
        }
        writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush())
            .map_err(|e| format!("QMP write failed: {e}"))
    };

    send(&mut writer, &mut session, &QmpCommand::Capabilities, 1)?;
    let negotiation = next_message(&mut reader, &mut session, &mut events)?;
    if !session.is_negotiated() {
        return Err("QMP negotiation did not complete".into());
    }
    if matches!(command, QmpCommand::Capabilities) {
        return Ok(QmpOutcome {
            greeting_version,
            capabilities,
            events,
            response: negotiation,
        });
    }

    send(&mut writer, &mut session, command, 2)?;
    let response = next_message(&mut reader, &mut session, &mut events)?;
    Ok(QmpOutcome {
        greeting_version,
        capabilities,
        events,
        response,
    })
}

/// Connect to a QMP Unix socket and run one exchange. The path
/// must exist and be a socket (a regular file, a symlink, or a
/// missing path is refused with the reason, never created).
/// `timeout` bounds the *whole exchange* (greeting, negotiation,
/// command, and any events in between), not each read; zero and
/// over-cap values are refused.
#[cfg(unix)]
pub fn qmp_exec_unix(
    socket_path: &Path,
    command: &QmpCommand,
    timeout: Duration,
) -> Result<QmpOutcome, String> {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    if timeout.is_zero() {
        return Err("QMP timeout must be non-zero".into());
    }
    const MAX_QMP_TIMEOUT: Duration = Duration::from_secs(600);
    if timeout > MAX_QMP_TIMEOUT {
        return Err(format!(
            "QMP timeout {timeout:?} exceeds the {MAX_QMP_TIMEOUT:?} cap"
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| format!("QMP timeout {timeout:?} overflows the clock"))?;
    let metadata = std::fs::symlink_metadata(socket_path).map_err(|e| {
        format!(
            "QMP socket {} is not accessible: {e}",
            socket_path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "QMP path {} is a symlink; refusing to connect through it",
            socket_path.display()
        ));
    }
    if !metadata.file_type().is_socket() {
        return Err(format!(
            "QMP path {} exists but is not a socket",
            socket_path.display()
        ));
    }
    let stream = UnixStream::connect(socket_path).map_err(|e| {
        format!(
            "cannot connect to QMP socket {}: {e}",
            socket_path.display()
        )
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("cannot set QMP socket timeouts: {e}"))?;
    qmp_exchange_deadline(stream, command, Some(deadline))
}

#[cfg(not(unix))]
pub fn qmp_exec_unix(
    _socket_path: &Path,
    _command: &QmpCommand,
    _timeout: Duration,
) -> Result<QmpOutcome, String> {
    Err("QMP Unix-socket transport is only available on Unix hosts".into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const GREETING: &str =
        r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":["oob"]}}"#;

    /// Spawn a fake QMP server on a temp Unix socket. `script`
    /// receives each line the client sends and returns lines to
    /// send back (the greeting is sent first, unless
    /// `greeting` overrides it).
    fn fake_server<F>(greeting: Option<&str>, mut script: F) -> std::path::PathBuf
    where
        F: FnMut(&str) -> Vec<String> + Send + 'static,
    {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-qmp-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("qmp.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let greeting = greeting.map(str::to_string);
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            if let Some(g) = &greeting {
                let _ = writeln!(writer, "{g}");
                let _ = writer.flush();
            }
            let reader = BufReader::new(stream);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                for reply in script(&line) {
                    if writeln!(writer, "{reply}").is_err() {
                        return;
                    }
                }
                let _ = writer.flush();
            }
        });
        path
    }

    #[test]
    fn exchange_negotiates_and_collects_events() {
        let path = fake_server(Some(GREETING), |line| {
            if line.contains("qmp_capabilities") {
                vec![
                    r#"{"event":"RESET","timestamp":{"seconds":10,"microseconds":0}}"#.into(),
                    r#"{"return":{},"id":1}"#.into(),
                ]
            } else if line.contains("query-status") {
                vec![r#"{"return":{"running":true,"status":"running"},"id":2}"#.into()]
            } else {
                vec![]
            }
        });
        let outcome =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_secs(5)).unwrap();
        assert_eq!(outcome.greeting_version, "9.1.0");
        assert_eq!(outcome.capabilities, vec!["oob".to_string()]);
        assert_eq!(outcome.events, vec!["RESET".to_string()]);
        assert!(outcome.describe().contains("\"running\":true"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn error_response_is_a_completed_exchange() {
        let path = fake_server(Some(GREETING), |line| {
            if line.contains("qmp_capabilities") {
                vec![r#"{"return":{},"id":1}"#.into()]
            } else {
                vec![
                    r#"{"error":{"class":"GenericError","desc":"no such snapshot"},"id":2}"#.into(),
                ]
            }
        });
        let outcome = qmp_exec_unix(
            &path,
            &QmpCommand::SnapshotDelete {
                tag: "before-update".into(),
                vmstate: "disk0".into(),
            },
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(outcome.response, QmpMessage::Error { .. }));
        assert!(outcome.describe().contains("GenericError"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn hostile_streams_are_refused() {
        // Response before any greeting.
        let path = fake_server(Some(r#"{"return":{},"id":1}"#), |_| vec![]);
        let err =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("before the greeting"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Negotiation error.
        let path = fake_server(Some(GREETING), |line| {
            if line.contains("qmp_capabilities") {
                vec![r#"{"error":{"class":"CommandNotFound","desc":"no"},"id":1}"#.into()]
            } else {
                vec![]
            }
        });
        let err =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("negotiation failed"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Wrong response id (desynced stream).
        let path = fake_server(Some(GREETING), |line| {
            if line.contains("qmp_capabilities") {
                vec![r#"{"return":{},"id":99}"#.into()]
            } else {
                vec![]
            }
        });
        let err =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("unknown id 99"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Oversized line refused from the cap, not buffered whole.
        let big = "x".repeat(MAX_QMP_LINE_BYTES + 10);
        let path = fake_server(Some(&big), |_| vec![]);
        let err =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("cap"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn socket_path_validation() {
        let missing = std::env::temp_dir().join("crabby-qmp-missing-does-not-exist.sock");
        let err =
            qmp_exec_unix(&missing, &QmpCommand::QueryStatus, Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("not accessible"), "{err}");

        let regular =
            std::env::temp_dir().join(format!("crabby-qmp-regular-{}", std::process::id()));
        std::fs::write(&regular, b"not a socket").unwrap();
        let err =
            qmp_exec_unix(&regular, &QmpCommand::QueryStatus, Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("not a socket"), "{err}");
        let _ = std::fs::remove_file(&regular);

        let err = qmp_exec_unix(&missing, &QmpCommand::QueryStatus, Duration::ZERO).unwrap_err();
        assert!(err.contains("non-zero"), "{err}");
    }

    #[test]
    fn silent_peer_times_out() {
        let path = fake_server(Some(GREETING), |_| vec![]);
        let err =
            qmp_exec_unix(&path, &QmpCommand::QueryStatus, Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("read failed"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn render_json_round_trips() {
        let value = crate::qmp::parse_json(r#"{"a":[1,true,null,"x\"y"],"b":{}}"#).unwrap();
        assert_eq!(render_json(&value), r#"{"a":[1,true,null,"x\"y"],"b":{}}"#);
        // UnixStream pair smoke: exchange over a connected pair.
        let (client, server) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut writer = server.try_clone().unwrap();
            writeln!(writer, "{GREETING}").unwrap();
            let reader = BufReader::new(server);
            for line in reader.lines() {
                let line = line.unwrap();
                if line.contains("qmp_capabilities") {
                    writeln!(writer, r#"{{"return":{{}},"id":1}}"#).unwrap();
                }
                writer.flush().unwrap();
            }
        });
        let outcome = qmp_exchange(client, &QmpCommand::Capabilities).unwrap();
        assert_eq!(outcome.greeting_version, "9.1.0");
    }
    #[test]
    fn symlinked_socket_refused_and_total_deadline_bounds_trickle() {
        // Symlink to a real QMP socket: refused, never connected.
        let path = fake_server(Some(GREETING), |_| vec![]);
        let link = path.parent().unwrap().join("link.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let err =
            qmp_exec_unix(&link, &QmpCommand::QueryStatus, Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Over-cap timeout refuses before connecting.
        let err = qmp_exec_unix(
            Path::new("/nonexistent/qmp.sock"),
            &QmpCommand::QueryStatus,
            Duration::MAX,
        )
        .unwrap_err();
        assert!(err.contains("cap"), "{err}");

        // Trickling peer: an event every 120ms, response only
        // after ~600ms. Each read is well under a 400ms
        // per-read timeout, but the total exchange deadline
        // must still cut it off.
        let dir = std::env::temp_dir().join(format!("crabby-qmp-trickle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("qmp.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let _ = writeln!(writer, "{GREETING}");
            let _ = writer.flush();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line); // qmp_capabilities
            for _ in 0..5 {
                std::thread::sleep(Duration::from_millis(120));
                if writeln!(
                    writer,
                    r#"{{"event":"RESET","timestamp":{{"seconds":1,"microseconds":0}}}}"#
                )
                .is_err()
                {
                    return;
                }
                let _ = writer.flush();
            }
            let _ = writeln!(writer, r#"{{"return":{{}},"id":1}}"#);
            let _ = writer.flush();
        });
        let started = Instant::now();
        let err =
            qmp_exec_unix(&sock, &QmpCommand::QueryStatus, Duration::from_millis(400)).unwrap_err();
        assert!(
            err.contains("deadline") || err.contains("read failed"),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "total deadline must cut the trickle: {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
