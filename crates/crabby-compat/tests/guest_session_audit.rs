//! Deterministic out-of-order / hostile-sequence audit of the
//! guest-agent session validators (`AgentSession::accept` plus
//! the host-side `note_file_*` / accept / resume / abort
//! methods), driving constructed [`AgentMessage`] values
//! directly — no socket, no live guest.
//!
//! Contract as read from `guest_agent.rs` / `guest_transport.rs`
//! before writing these tests:
//! - `AwaitingHello`: only a version-pinned `Hello` is accepted;
//!   negotiated caps are `offered & caps::KNOWN`.
//! - `Ready`: every message is held to the negotiated caps,
//!   clipboard/file policy, window lifecycle, and per-transfer
//!   state (both directions; ids unique across directions).
//! - An `accept` error does NOT close or mutate the session
//!   (observable state is unchanged and later valid messages
//!   still succeed). The transport layer is what ends the
//!   session on a protocol violation.
//! - `Shutdown` closes: windows/focus/transfers are cleared and
//!   every later `accept` is refused.
//!
//! Holes this audit found in `guest_agent.rs` are fixed in the
//! same bundle and pinned here as refusals: `accept` re-runs
//! the codec's structural validation (constructed oversize /
//! control-char titles, path-like drag or file-offer names,
//! over-cap counts, empty or over-`MAX_CHUNK_BYTES` chunks are
//! refused exactly as the wire decoder refuses them),
//! `note_file_offer_sent` requires a Ready session, and a
//! second `note_file_complete_sent` is refused.

use crabby_compat::guest_agent::{
    caps, encode_message, AgentMessage, AgentSession, ClipboardFormat, FileTransferPolicy,
    SessionState, MAX_CHUNK_BYTES, MAX_CONCURRENT_TRANSFERS, MAX_DRAG_FILES, MAX_FILE_BYTES,
    MAX_NAME_BYTES, MAX_TITLE_BYTES, MAX_WINDOWS, PROTOCOL_VERSION,
};
use crabby_compat::vm::ClipboardPolicy;

fn policy() -> ClipboardPolicy {
    ClipboardPolicy {
        enabled: true,
        host_to_guest: true,
        guest_to_host: true,
        max_bytes: 1024,
    }
}

fn files() -> FileTransferPolicy {
    FileTransferPolicy::permissive()
}

fn hello(caps_offered: u32) -> AgentMessage {
    AgentMessage::Hello {
        version: PROTOCOL_VERSION,
        agent_name: "audit-agent".into(),
        caps: caps_offered,
    }
}

fn ready(caps_offered: u32) -> AgentSession {
    let mut session = AgentSession::new();
    session
        .accept(&hello(caps_offered), &policy(), &files())
        .unwrap();
    assert_eq!(session.state(), SessionState::Ready);
    session
}

/// Observable session state, for "error mutated nothing" checks.
fn snapshot(session: &AgentSession) -> (SessionState, u32, usize, Option<u32>, usize) {
    (
        session.state(),
        session.negotiated_caps(),
        session.open_windows(),
        session.focused_window(),
        session.active_transfers(),
    )
}

fn acc(session: &mut AgentSession, msg: &AgentMessage) -> Result<Option<AgentMessage>, String> {
    session.accept(msg, &policy(), &files())
}

/// Assert `msg` is refused and the refusal changed nothing.
fn refused(session: &mut AgentSession, msg: &AgentMessage) -> String {
    let before = snapshot(session);
    let err = acc(session, msg).unwrap_err();
    assert_eq!(
        snapshot(session),
        before,
        "refused {} mutated the session",
        msg.describe()
    );
    err
}

fn offer(id: u32, size: u64) -> AgentMessage {
    AgentMessage::FileOffer {
        transfer_id: id,
        guest_to_host: true,
        name: "a.bin".into(),
        size,
        // Empty files carry the exact empty digest (the codec
        // refuses any other hash for size 0).
        sha256: if size == 0 {
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        } else {
            [7u8; 32]
        },
    }
}

fn chunk(id: u32, offset: u64, data: &[u8]) -> AgentMessage {
    AgentMessage::FileChunk {
        transfer_id: id,
        offset,
        data: data.to_vec(),
    }
}

/// One constructed value of every non-hello kind, field-valid
/// so only sequencing/caps can refuse them.
fn all_non_hello_kinds() -> Vec<AgentMessage> {
    vec![
        AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::KNOWN,
            clipboard_max_bytes: 1024,
        },
        AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
        AgentMessage::WindowFocused { id: 1 },
        AgentMessage::WindowClosed { id: 1 },
        AgentMessage::WindowFocusCleared,
        AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"hi".to_vec(),
        },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["a.txt".into()],
        },
        AgentMessage::Heartbeat { seq: 1 },
        AgentMessage::Shutdown {
            reason: "bye".into(),
        },
        AgentMessage::Error {
            code: 1,
            message: "boom".into(),
        },
        offer(1, 3),
        AgentMessage::FileAccept { transfer_id: 1 },
        AgentMessage::FileResume {
            transfer_id: 1,
            offset: 1,
        },
        chunk(1, 0, b"abc"),
        AgentMessage::FileComplete { transfer_id: 1 },
        AgentMessage::FileAbort {
            transfer_id: 1,
            reason: "no".into(),
        },
        AgentMessage::FileStored { transfer_id: 1 },
        AgentMessage::WindowFocusRequest { id: 1 },
        AgentMessage::WindowCloseRequest { id: 1 },
    ]
}

#[test]
fn everything_before_hello_is_refused_and_hello_still_works_after() {
    for msg in all_non_hello_kinds() {
        let mut session = AgentSession::new();
        let err = refused(&mut session, &msg);
        assert!(
            err.contains("must be hello"),
            "{} before hello: {err}",
            msg.describe()
        );
        assert_eq!(session.state(), SessionState::AwaitingHello);
        // A refused first message does not poison the session.
        acc(&mut session, &hello(caps::KNOWN)).unwrap();
        assert_eq!(session.state(), SessionState::Ready);
    }
    // Wrong versions, including the extremes, never negotiate.
    for version in [0u16, PROTOCOL_VERSION + 1, u16::MAX] {
        let mut session = AgentSession::new();
        let bad = AgentMessage::Hello {
            version,
            agent_name: "audit-agent".into(),
            caps: caps::KNOWN,
        };
        refused(&mut session, &bad);
        assert_eq!(session.negotiated_caps(), 0);
        acc(&mut session, &hello(caps::WINDOWS)).unwrap();
        assert_eq!(session.negotiated_caps(), caps::WINDOWS);
    }
}

#[test]
fn double_hello_and_caps_escalation_are_refused() {
    // Unknown cap bits are masked, never granted.
    let mut session = AgentSession::new();
    let ack = acc(&mut session, &hello(caps::KNOWN | (1 << 30) | (1 << 31)))
        .unwrap()
        .unwrap();
    assert_eq!(session.negotiated_caps(), caps::KNOWN);
    assert!(matches!(
        ack,
        AgentMessage::HelloAck { caps: granted, .. } if granted == caps::KNOWN
    ));

    // Negotiate only WINDOWS; a second hello offering everything
    // is refused and grants nothing.
    let mut session = ready(caps::WINDOWS);
    let err = refused(&mut session, &hello(caps::KNOWN));
    assert!(err.contains("duplicate hello"), "{err}");
    assert_eq!(session.negotiated_caps(), caps::WINDOWS);

    // Every message needing an unnegotiated cap is refused,
    // including clipboard/drag/file kinds in both directions.
    for msg in [
        AgentMessage::Heartbeat { seq: 1 },
        AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"hi".to_vec(),
        },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["a.txt".into()],
        },
        offer(1, 3),
        AgentMessage::FileAccept { transfer_id: 1 },
        AgentMessage::FileResume {
            transfer_id: 1,
            offset: 1,
        },
        chunk(1, 0, b"abc"),
        AgentMessage::FileComplete { transfer_id: 1 },
        AgentMessage::FileAbort {
            transfer_id: 1,
            reason: "no".into(),
        },
        AgentMessage::FileStored { transfer_id: 1 },
    ] {
        let err = refused(&mut session, &msg);
        assert!(
            err.contains("not negotiated"),
            "{} without cap: {err}",
            msg.describe()
        );
    }
    // The negotiated cap still works after all those refusals.
    acc(
        &mut session,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
    )
    .unwrap();

    // Zero negotiated caps: window kinds refused too, but the
    // cap-free kinds (Error, Shutdown) remain available.
    let mut bare = ready(0);
    for msg in [
        AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
        AgentMessage::WindowFocused { id: 1 },
        AgentMessage::WindowClosed { id: 1 },
        AgentMessage::WindowFocusCleared,
        AgentMessage::Heartbeat { seq: 1 },
    ] {
        refused(&mut bare, &msg);
    }
    acc(
        &mut bare,
        &AgentMessage::Error {
            code: 1,
            message: "still here".into(),
        },
    )
    .unwrap();
    acc(
        &mut bare,
        &AgentMessage::Shutdown {
            reason: "bye".into(),
        },
    )
    .unwrap();
    assert_eq!(bare.state(), SessionState::Closed);

    // HelloAck is host-originated and refused inbound even with
    // every cap negotiated.
    let mut session = ready(caps::KNOWN);
    refused(
        &mut session,
        &AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::KNOWN,
            clipboard_max_bytes: 1,
        },
    );
}

#[test]
fn window_hostile_sequences() {
    let mut session = ready(caps::WINDOWS);
    // Focus/close for never-opened ids.
    refused(&mut session, &AgentMessage::WindowFocused { id: 42 });
    refused(&mut session, &AgentMessage::WindowClosed { id: 42 });
    // Clearing focus with nothing focused (and no windows at
    // all) is an accepted idempotent assertion per contract.
    acc(&mut session, &AgentMessage::WindowFocusCleared).unwrap();

    let open = |id: u32| AgentMessage::WindowOpened {
        id,
        title: format!("W{id}"),
    };
    acc(&mut session, &open(1)).unwrap();
    refused(&mut session, &open(1)); // duplicate open
    acc(&mut session, &AgentMessage::WindowFocused { id: 1 }).unwrap();
    assert_eq!(session.focused_window(), Some(1));
    acc(&mut session, &AgentMessage::WindowClosed { id: 1 }).unwrap();
    assert_eq!(session.focused_window(), None);
    refused(&mut session, &AgentMessage::WindowFocused { id: 1 }); // focus after close
    refused(&mut session, &AgentMessage::WindowClosed { id: 1 }); // double close
    acc(&mut session, &open(1)).unwrap(); // id reuse after close is fine

    // Fill to the cap: ids 1 (open) + 2..=MAX_WINDOWS.
    for id in 2..=MAX_WINDOWS as u32 {
        acc(&mut session, &open(id)).unwrap();
    }
    assert_eq!(session.open_windows(), MAX_WINDOWS);
    // The next distinct id, and a flood of further ids, refuse.
    for id in [MAX_WINDOWS as u32 + 1, MAX_WINDOWS as u32 + 2, u32::MAX] {
        let err = refused(&mut session, &open(id));
        assert!(err.contains("open-window cap"), "{err}");
    }
    assert_eq!(session.open_windows(), MAX_WINDOWS);
    // Closing one frees exactly one slot.
    acc(&mut session, &AgentMessage::WindowClosed { id: 7 }).unwrap();
    acc(&mut session, &open(9999)).unwrap();
    refused(&mut session, &open(10_000));
}

#[test]
fn clipboard_and_drag_policy_and_direction() {
    let mut session = ready(caps::CLIPBOARD | caps::DRAG_DROP);
    let clip = |guest_to_host: bool, data: Vec<u8>| AgentMessage::Clipboard {
        guest_to_host,
        format: ClipboardFormat::Text,
        data,
    };
    // Host->guest direction refused inbound for both kinds.
    refused(&mut session, &clip(false, b"hi".to_vec()));
    refused(
        &mut session,
        &AgentMessage::DragDropOffer {
            guest_to_host: false,
            names: vec!["a.txt".into()],
        },
    );
    // Oversize and structurally invalid clipboard payloads.
    refused(&mut session, &clip(true, vec![b'x'; 1025]));
    refused(&mut session, &clip(true, vec![b'x'; 2 * 1024 * 1024]));
    refused(&mut session, &clip(true, b"\x1b[31mred".to_vec()));
    refused(
        &mut session,
        &AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Png,
            data: b"not a png".to_vec(),
        },
    );
    refused(
        &mut session,
        &AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::FileList,
            data: b"../etc/passwd".to_vec(),
        },
    );
    // Policy switched off / direction off refuses even valid data.
    let off = ClipboardPolicy {
        enabled: false,
        host_to_guest: false,
        guest_to_host: false,
        max_bytes: 0,
    };
    let before = snapshot(&session);
    assert!(session
        .accept(&clip(true, b"hi".to_vec()), &off, &files())
        .is_err());
    assert!(session
        .accept(
            &AgentMessage::DragDropOffer {
                guest_to_host: true,
                names: vec!["a.txt".into()],
            },
            &off,
            &files()
        )
        .is_err());
    assert_eq!(snapshot(&session), before);
    // Valid forms still flow after the refusals.
    acc(&mut session, &clip(true, b"hi".to_vec())).unwrap();
    acc(
        &mut session,
        &AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["a.txt".into()],
        },
    )
    .unwrap();
}

#[test]
fn inbound_transfer_hostile_matrix() {
    let mut session = ready(caps::FILE_TRANSFER | caps::FILE_RESUME);
    // Every transfer verb for an unknown id.
    for msg in [
        chunk(9, 0, b"abc"),
        AgentMessage::FileComplete { transfer_id: 9 },
        AgentMessage::FileAbort {
            transfer_id: 9,
            reason: "no".into(),
        },
        AgentMessage::FileStored { transfer_id: 9 },
        AgentMessage::FileAccept { transfer_id: 9 },
        AgentMessage::FileResume {
            transfer_id: 9,
            offset: 1,
        },
    ] {
        refused(&mut session, &msg);
    }
    assert!(session.accept_file_transfer(9).is_err());
    assert!(session.resume_file_transfer(9, 1).is_err());
    assert!(!session.abort_file_transfer(9));

    // Oversize offers: past the protocol cap and u64::MAX.
    refused(&mut session, &offer(1, MAX_FILE_BYTES + 1));
    refused(&mut session, &offer(1, u64::MAX));
    // Host->guest offer arriving inbound.
    refused(
        &mut session,
        &AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: false,
            name: "a.bin".into(),
            size: 3,
            sha256: [0u8; 32],
        },
    );

    acc(&mut session, &offer(1, 5)).unwrap();
    refused(&mut session, &offer(1, 5)); // duplicate id while active
    refused(&mut session, &chunk(1, 0, b"he")); // before host accept
    refused(&mut session, &AgentMessage::FileComplete { transfer_id: 1 }); // before accept
                                                                           // Guest-side verbs against an inbound id are wrong-direction.
    refused(&mut session, &AgentMessage::FileAccept { transfer_id: 1 });
    refused(
        &mut session,
        &AgentMessage::FileResume {
            transfer_id: 1,
            offset: 2,
        },
    );
    refused(&mut session, &AgentMessage::FileStored { transfer_id: 1 });
    assert_eq!(session.active_transfers(), 1);

    session.accept_file_transfer(1).unwrap();
    assert!(session.accept_file_transfer(1).is_err()); // double accept
    assert!(session.resume_file_transfer(1, 2).is_err()); // resume after accept
                                                          // Gap, overlap/replay, overflow past size, absurd offset.
    refused(&mut session, &chunk(1, 2, b"llo")); // gap
    refused(&mut session, &chunk(1, 0, b"hello!")); // past size
    refused(&mut session, &chunk(1, u64::MAX, b"x"));
    refused(&mut session, &chunk(1, u64::MAX - 1, b"xy"));
    acc(&mut session, &chunk(1, 0, b"he")).unwrap();
    refused(&mut session, &chunk(1, 0, b"he")); // replay/overlap
    refused(&mut session, &chunk(1, 1, b"ell")); // overlap
    refused(&mut session, &chunk(1, 3, b"lo")); // gap
    refused(&mut session, &chunk(1, 2, b"llo!")); // ends past size
                                                  // Early complete refused; the transfer survives it.
    refused(&mut session, &AgentMessage::FileComplete { transfer_id: 1 });
    assert_eq!(session.active_transfers(), 1);
    acc(&mut session, &chunk(1, 2, b"llo")).unwrap();
    refused(&mut session, &chunk(1, 5, b"!")); // past full size
    acc(&mut session, &AgentMessage::FileComplete { transfer_id: 1 }).unwrap();
    assert_eq!(session.active_transfers(), 0);
    // After completion the id is dead for every verb...
    for msg in [
        chunk(1, 5, b"!"),
        AgentMessage::FileComplete { transfer_id: 1 },
        AgentMessage::FileAbort {
            transfer_id: 1,
            reason: "late".into(),
        },
        AgentMessage::FileStored { transfer_id: 1 },
    ] {
        refused(&mut session, &msg);
    }
    // ...but may be re-offered as a fresh transfer.
    acc(&mut session, &offer(1, 0)).unwrap();
    session.accept_file_transfer(1).unwrap();
    refused(&mut session, &chunk(1, 0, b"x")); // zero-size takes no chunks
    acc(&mut session, &AgentMessage::FileComplete { transfer_id: 1 }).unwrap();

    // Abort kills an inbound transfer; later chunks refuse and
    // the id can be reused.
    acc(&mut session, &offer(2, 4)).unwrap();
    session.accept_file_transfer(2).unwrap();
    acc(&mut session, &chunk(2, 0, b"ab")).unwrap();
    acc(
        &mut session,
        &AgentMessage::FileAbort {
            transfer_id: 2,
            reason: "changed my mind".into(),
        },
    )
    .unwrap();
    refused(&mut session, &chunk(2, 2, b"cd"));
    refused(&mut session, &AgentMessage::FileComplete { transfer_id: 2 });
    acc(&mut session, &offer(2, 4)).unwrap();
    assert!(session.abort_file_transfer(2)); // host-side local abort
    refused(&mut session, &chunk(2, 0, b"ab"));
}

#[test]
fn outbound_transfer_hostile_matrix() {
    let mut session = ready(caps::FILE_TRANSFER | caps::FILE_RESUME);
    // Host-side recording refuses oversize / disabled direction.
    assert!(session
        .note_file_offer_sent(7, MAX_FILE_BYTES + 1, &files())
        .is_err());
    assert!(session.note_file_offer_sent(7, u64::MAX, &files()).is_err());
    let mut no_send = files();
    no_send.host_to_guest = false;
    assert!(session.note_file_offer_sent(7, 3, &no_send).is_err());
    assert_eq!(session.active_transfers(), 0);

    session.note_file_offer_sent(7, 3, &files()).unwrap();
    assert!(session.note_file_offer_sent(7, 3, &files()).is_err()); // dup id
    refused(&mut session, &offer(7, 3)); // inbound id collides with outbound
                                         // Stored/accept ordering.
    refused(&mut session, &AgentMessage::FileStored { transfer_id: 7 });
    assert!(session.note_file_chunk_sent(7, 1).is_err()); // before accept
    assert!(session.note_file_complete_sent(7).is_err()); // before accept
    acc(&mut session, &AgentMessage::FileAccept { transfer_id: 7 }).unwrap();
    refused(&mut session, &AgentMessage::FileAccept { transfer_id: 7 }); // dup
    refused(
        &mut session,
        &AgentMessage::FileResume {
            transfer_id: 7,
            offset: 1,
        },
    ); // resume after accept
    refused(&mut session, &chunk(7, 0, b"abc")); // chunk is wrong-direction
    refused(&mut session, &AgentMessage::FileComplete { transfer_id: 7 });
    refused(&mut session, &AgentMessage::FileStored { transfer_id: 7 }); // before complete
                                                                         // Sent-byte bookkeeping: past size and overflow refused.
    assert!(session.note_file_chunk_sent(7, 4).is_err());
    assert!(session.note_file_chunk_sent(7, u64::MAX).is_err());
    assert!(session.note_file_complete_sent(7).is_err()); // 0 of 3 sent
    session.note_file_chunk_sent(7, 3).unwrap();
    assert!(session.note_file_chunk_sent(7, 1).is_err()); // past size
    session.note_file_complete_sent(7).unwrap();
    assert!(session.note_file_chunk_sent(7, 1).is_err()); // after complete
                                                          // A second note_file_complete_sent is refused; stored
                                                          // still validates afterwards.
    assert!(session.note_file_complete_sent(7).is_err());
    acc(&mut session, &AgentMessage::FileStored { transfer_id: 7 }).unwrap();
    assert_eq!(session.active_transfers(), 0);
    refused(&mut session, &AgentMessage::FileStored { transfer_id: 7 }); // dup stored

    // Guest abort of an outbound transfer; replies after refuse.
    session.note_file_offer_sent(8, 3, &files()).unwrap();
    acc(
        &mut session,
        &AgentMessage::FileAbort {
            transfer_id: 8,
            reason: "no room".into(),
        },
    )
    .unwrap();
    refused(&mut session, &AgentMessage::FileAccept { transfer_id: 8 });
    refused(&mut session, &AgentMessage::FileStored { transfer_id: 8 });

    // Host forgets an outbound transfer; guest replies refuse.
    session.note_file_offer_sent(9, 3, &files()).unwrap();
    assert!(session.forget_outbound_transfer(9));
    assert!(!session.forget_outbound_transfer(9));
    refused(&mut session, &AgentMessage::FileAccept { transfer_id: 9 });
    assert!(session.note_file_chunk_sent(9, 1).is_err());
    assert!(session.note_file_complete_sent(9).is_err());
}

#[test]
fn resume_hostile_both_directions() {
    // FILE_TRANSFER without FILE_RESUME: resume refused both
    // ways, plain accept still works.
    let mut session = ready(caps::FILE_TRANSFER);
    acc(&mut session, &offer(1, 5)).unwrap();
    assert!(session
        .resume_file_transfer(1, 3)
        .unwrap_err()
        .contains("not negotiated"));
    session.note_file_offer_sent(7, 5, &files()).unwrap();
    refused(
        &mut session,
        &AgentMessage::FileResume {
            transfer_id: 7,
            offset: 3,
        },
    );

    let mut session = ready(caps::FILE_TRANSFER | caps::FILE_RESUME);
    // Inbound (host resumes a guest offer): 0, past size, and
    // absurd offsets refused; the offer survives each.
    acc(&mut session, &offer(1, 5)).unwrap();
    for offset in [0, 6, MAX_FILE_BYTES + 1, u64::MAX] {
        assert!(session.resume_file_transfer(1, offset).is_err(), "{offset}");
    }
    assert_eq!(session.active_transfers(), 1);
    session.resume_file_transfer(1, 3).unwrap();
    assert!(session.resume_file_transfer(1, 3).is_err()); // dup resume
    refused(&mut session, &chunk(1, 0, b"hel")); // chunks start at offset
    refused(&mut session, &chunk(1, 2, b"llo")); // overlap of retained prefix
    refused(&mut session, &AgentMessage::FileComplete { transfer_id: 1 }); // short
    acc(&mut session, &chunk(1, 3, b"lo")).unwrap();
    acc(&mut session, &AgentMessage::FileComplete { transfer_id: 1 }).unwrap();
    // Resume at exactly size completes with no chunks.
    acc(&mut session, &offer(2, 5)).unwrap();
    session.resume_file_transfer(2, 5).unwrap();
    refused(&mut session, &chunk(2, 5, b"!"));
    acc(&mut session, &AgentMessage::FileComplete { transfer_id: 2 }).unwrap();

    // Outbound (guest resumes a host offer): same bounds.
    session.note_file_offer_sent(7, 5, &files()).unwrap();
    for offset in [0, 6, MAX_FILE_BYTES + 1, u64::MAX] {
        refused(
            &mut session,
            &AgentMessage::FileResume {
                transfer_id: 7,
                offset,
            },
        );
    }
    acc(
        &mut session,
        &AgentMessage::FileResume {
            transfer_id: 7,
            offset: 5,
        },
    )
    .unwrap();
    session.note_file_complete_sent(7).unwrap(); // suffix is empty
    acc(&mut session, &AgentMessage::FileStored { transfer_id: 7 }).unwrap();
}

#[test]
fn concurrent_transfer_cap_both_directions_and_policy_clamps() {
    let mut session = ready(caps::FILE_TRANSFER);
    // Mix directions up to the hard cap.
    acc(&mut session, &offer(1, 3)).unwrap();
    acc(&mut session, &offer(2, 3)).unwrap();
    session.note_file_offer_sent(3, 3, &files()).unwrap();
    session.note_file_offer_sent(4, 3, &files()).unwrap();
    assert_eq!(session.active_transfers(), MAX_CONCURRENT_TRANSFERS);
    let err = refused(&mut session, &offer(5, 3));
    assert!(err.contains("concurrent"), "{err}");
    assert!(session.note_file_offer_sent(5, 3, &files()).is_err());
    // A policy claiming more concurrency / bigger files than
    // the protocol ceilings is clamped to them.
    let mut inflated = files();
    inflated.max_concurrent = 1000;
    inflated.max_file_bytes = u64::MAX;
    let before = snapshot(&session);
    assert!(session.accept(&offer(5, 3), &policy(), &inflated).is_err());
    assert!(session
        .accept(&offer(6, MAX_FILE_BYTES + 1), &policy(), &inflated)
        .is_err());
    assert_eq!(snapshot(&session), before);
    // Freeing one slot (either direction) admits exactly one.
    assert!(session.abort_file_transfer(1));
    acc(&mut session, &offer(5, 3)).unwrap();
    refused(&mut session, &offer(6, 3));

    // Narrower policy caps bind below the protocol ceilings,
    // including zero concurrency and a small size cap.
    let mut narrow = files();
    narrow.max_concurrent = 1;
    narrow.max_file_bytes = 4;
    let mut session = ready(caps::FILE_TRANSFER);
    assert!(session.accept(&offer(1, 5), &policy(), &narrow).is_err());
    session.accept(&offer(1, 4), &policy(), &narrow).unwrap();
    assert!(session.accept(&offer(2, 4), &policy(), &narrow).is_err());
    let mut zero = files();
    zero.max_concurrent = 0;
    let mut session = ready(caps::FILE_TRANSFER);
    assert!(session.accept(&offer(1, 1), &policy(), &zero).is_err());
    assert!(session.note_file_offer_sent(1, 1, &zero).is_err());
    // File policy disabled / direction off.
    let mut session = ready(caps::FILE_TRANSFER);
    assert!(session
        .accept(&offer(1, 1), &policy(), &FileTransferPolicy::disabled())
        .is_err());
    let mut no_in = files();
    no_in.guest_to_host = false;
    assert!(session.accept(&offer(1, 1), &policy(), &no_in).is_err());
}

#[test]
fn after_shutdown_everything_is_refused() {
    let mut session = ready(caps::KNOWN);
    acc(
        &mut session,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
    )
    .unwrap();
    acc(&mut session, &AgentMessage::WindowFocused { id: 1 }).unwrap();
    acc(&mut session, &offer(1, 3)).unwrap();
    session.note_file_offer_sent(2, 3, &files()).unwrap();
    acc(
        &mut session,
        &AgentMessage::Shutdown {
            reason: "bye".into(),
        },
    )
    .unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    assert_eq!(session.open_windows(), 0);
    assert_eq!(session.focused_window(), None);
    assert_eq!(session.active_transfers(), 0);
    // Hello, a second shutdown, Error, and every other kind.
    refused(&mut session, &hello(caps::KNOWN));
    for msg in all_non_hello_kinds() {
        let err = refused(&mut session, &msg);
        assert!(
            err.contains("closed"),
            "{} after bye: {err}",
            msg.describe()
        );
    }
    // Host-side note methods check session state: noting an
    // offer on a closed session is refused, and `accept`
    // stays refused afterwards.
    assert!(session.note_file_offer_sent(3, 3, &files()).is_err());
    assert_eq!(session.active_transfers(), 0);
    refused(&mut session, &AgentMessage::FileAccept { transfer_id: 3 });
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn heartbeat_replay_and_error_do_not_close_the_session() {
    let mut session = ready(caps::HEARTBEAT | caps::WINDOWS);
    acc(&mut session, &AgentMessage::Heartbeat { seq: 10 }).unwrap();
    refused(&mut session, &AgentMessage::Heartbeat { seq: 10 }); // replay
    refused(&mut session, &AgentMessage::Heartbeat { seq: 9 }); // backwards
    refused(&mut session, &AgentMessage::Heartbeat { seq: 0 });
    acc(&mut session, &AgentMessage::Heartbeat { seq: 11 }).unwrap();
    // Guest Error is an accepted no-op in Ready (no cap needed)
    // and does not close or mutate the session.
    let before = snapshot(&session);
    acc(
        &mut session,
        &AgentMessage::Error {
            code: 7,
            message: "guest complaint".into(),
        },
    )
    .unwrap();
    assert_eq!(snapshot(&session), before);
    // Session fully usable after errors and refusals.
    acc(
        &mut session,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
    )
    .unwrap();
    acc(&mut session, &AgentMessage::Heartbeat { seq: u64::MAX }).unwrap();
    refused(&mut session, &AgentMessage::Heartbeat { seq: u64::MAX });
}

#[test]
fn huge_constructed_values_codec_refuses_session_stays_bounded() {
    // Structural caps the codec enforces on encode (and decode):
    // these constructed values can never arrive over the wire.
    let drag_huge = AgentMessage::DragDropOffer {
        guest_to_host: true,
        names: (0..MAX_DRAG_FILES + 1)
            .map(|i| format!("f{i}.txt"))
            .collect(),
    };
    assert!(encode_message(&drag_huge).is_err());
    let drag_flood = AgentMessage::DragDropOffer {
        guest_to_host: true,
        names: vec!["a.txt".to_string(); 10_000],
    };
    assert!(encode_message(&drag_flood).is_err());
    for msg in [
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["../etc/passwd".into()],
        },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["x".repeat(MAX_NAME_BYTES + 1)],
        },
        AgentMessage::WindowOpened {
            id: 1,
            title: "t".repeat(MAX_TITLE_BYTES + 1),
        },
        AgentMessage::WindowOpened {
            id: 1,
            title: "evil\u{1b}[31m".into(),
        },
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "n".repeat(MAX_NAME_BYTES + 1),
            caps: caps::KNOWN,
        },
        AgentMessage::Shutdown {
            reason: "r".repeat(MAX_TITLE_BYTES + 1),
        },
        AgentMessage::FileAbort {
            transfer_id: 1,
            reason: "r".repeat(MAX_TITLE_BYTES + 1),
        },
        AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: true,
            name: "../evil".into(),
            size: 3,
            sha256: [0u8; 32],
        },
        chunk(1, 0, &[]),
        AgentMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            data: vec![0u8; MAX_CHUNK_BYTES + 1],
        },
    ] {
        assert!(
            encode_message(&msg).is_err(),
            "codec must refuse {}",
            msg.describe()
        );
    }

    // `accept` re-runs the codec's structural validation, so
    // feeding the constructed values straight to the session
    // is refused exactly as the wire decoder refuses them,
    // with no state mutation.
    let mut session = ready(caps::KNOWN);
    for msg in [
        &drag_huge,
        &drag_flood,
        &AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["../etc/passwd".into()],
        },
        &AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: Vec::new(),
        },
    ] {
        refused(&mut session, msg);
        assert_eq!(session.active_transfers(), 0);
        assert_eq!(session.open_windows(), 0);
    }
    refused(
        &mut session,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "t".repeat(100_000),
        },
    );
    assert_eq!(session.open_windows(), 0);
    // Empty and over-cap chunks against a live transfer.
    acc(&mut session, &offer(1, (MAX_CHUNK_BYTES + 1) as u64)).unwrap();
    session.accept_file_transfer(1).unwrap();
    refused(&mut session, &chunk(1, 0, &[]));
    refused(
        &mut session,
        &AgentMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            data: vec![0u8; MAX_CHUNK_BYTES + 1],
        },
    );
    assert_eq!(session.active_transfers(), 1);
    assert!(session.abort_file_transfer(1));
    acc(
        &mut session,
        &AgentMessage::Shutdown {
            reason: "done".into(),
        },
    )
    .unwrap();
    assert_eq!(session.state(), SessionState::Closed);
}

/// xorshift64* — fixed seed, no external RNG, fully
/// deterministic across runs and platforms.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Small hostile alphabet: ids collide constantly (windows and
/// transfers drawn from 0..4), offsets/sizes straddle the valid
/// range, directions and caps flip, hello/shutdown recur.
fn random_message(rng: &mut Rng) -> AgentMessage {
    let id = rng.below(4) as u32;
    let offset = [0u64, 1, 2, 3, 4, 5, 8, u64::MAX][rng.below(8) as usize];
    match rng.below(24) {
        0 => hello((rng.next() as u32) & (caps::KNOWN | (1 << 30))),
        1 => AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::KNOWN,
            clipboard_max_bytes: 1,
        },
        2 | 3 => AgentMessage::WindowOpened {
            id,
            title: format!("W{id}"),
        },
        4 => AgentMessage::WindowFocused { id },
        5 => AgentMessage::WindowClosed { id },
        6 => AgentMessage::WindowFocusCleared,
        7 => AgentMessage::Clipboard {
            guest_to_host: rng.below(4) != 0,
            format: ClipboardFormat::Text,
            data: vec![b'x'; rng.below(20) as usize],
        },
        8 => AgentMessage::DragDropOffer {
            guest_to_host: rng.below(4) != 0,
            names: vec!["a.txt".into()],
        },
        9 => AgentMessage::Heartbeat { seq: rng.below(8) },
        // Shutdown is rare so sequences stay interesting; the
        // dedicated test covers post-close exhaustively.
        10 if rng.below(16) == 0 => AgentMessage::Shutdown {
            reason: "bye".into(),
        },
        10 => AgentMessage::Error {
            code: 1,
            message: "noise".into(),
        },
        11 | 12 => AgentMessage::FileOffer {
            transfer_id: id,
            guest_to_host: rng.below(8) != 0,
            name: "a.bin".into(),
            size: [0u64, 1, 3, 5, 8, MAX_FILE_BYTES + 1][rng.below(6) as usize],
            sha256: [3u8; 32],
        },
        13 => AgentMessage::FileAccept { transfer_id: id },
        14 => AgentMessage::FileResume {
            transfer_id: id,
            offset,
        },
        15 | 16 => AgentMessage::FileChunk {
            transfer_id: id,
            offset,
            data: vec![b'd'; 1 + rng.below(4) as usize],
        },
        17 => AgentMessage::FileComplete { transfer_id: id },
        18 => AgentMessage::FileAbort {
            transfer_id: id,
            reason: "no".into(),
        },
        19 => AgentMessage::FileStored { transfer_id: id },
        _ => AgentMessage::Heartbeat {
            seq: rng.below(1000),
        },
    }
}

#[test]
fn deterministic_random_sequences_keep_session_consistent() {
    // Rotate policies: permissive, and a narrow one whose
    // concurrency/size/clipboard caps must bind in the fuzz too.
    let mut narrow_files = files();
    narrow_files.max_concurrent = 2;
    narrow_files.max_file_bytes = 8;
    let narrow_clip = ClipboardPolicy {
        max_bytes: 8,
        ..policy()
    };
    let cap_sets = [
        caps::KNOWN,
        0,
        caps::WINDOWS | caps::HEARTBEAT,
        caps::FILE_TRANSFER,
        caps::FILE_TRANSFER | caps::FILE_RESUME,
        caps::CLIPBOARD | caps::DRAG_DROP,
    ];

    let mut rng = Rng(0xC0FF_EE15_600D_F00D);
    let (mut steps, mut accepted, mut refused_count, mut closed_sequences) = (0, 0, 0, 0);
    for seq_no in 0..400u64 {
        let narrow = seq_no % 2 == 1;
        let owned_clip = if narrow { narrow_clip } else { policy() };
        let owned_files = if narrow { narrow_files } else { files() };
        let transfer_cap = if narrow { 2 } else { MAX_CONCURRENT_TRANSFERS };

        let mut session = AgentSession::new();
        // Half the sequences start with a proper hello (rotating
        // caps); the rest must fight their way in via the
        // alphabet's hello, exercising pre-hello refusals.
        if seq_no % 2 == 0 {
            let caps_offered = cap_sets[(seq_no as usize / 2) % cap_sets.len()];
            session
                .accept(&hello(caps_offered), &owned_clip, &owned_files)
                .unwrap();
        }
        let mut granted_caps = session.negotiated_caps();
        for _ in 0..120 {
            steps += 1;
            let before = snapshot(&session);
            // ~1 step in 5 is a host-side action instead of an
            // inbound message (only while not Closed; the
            // note-after-close refusal is probed separately
            // above).
            if session.state() != SessionState::Closed && rng.below(5) == 0 {
                let id = rng.below(4) as u32;
                let result = match rng.below(6) {
                    0 => session.accept_file_transfer(id),
                    1 => session.resume_file_transfer(id, rng.below(9)),
                    2 => {
                        session.abort_file_transfer(id);
                        Ok(())
                    }
                    3 => session.note_file_offer_sent(id, rng.below(9), &owned_files),
                    4 => session.note_file_chunk_sent(id, rng.below(9)),
                    _ => {
                        if rng.below(2) == 0 {
                            session.note_file_complete_sent(id)
                        } else {
                            session.forget_outbound_transfer(id);
                            Ok(())
                        }
                    }
                };
                if result.is_err() {
                    assert_eq!(
                        snapshot(&session),
                        before,
                        "failed host action mutated session (seq {seq_no})"
                    );
                }
            } else {
                let msg = random_message(&mut rng);
                match session.accept(&msg, &owned_clip, &owned_files) {
                    Ok(_) => accepted += 1,
                    Err(_) => {
                        refused_count += 1;
                        assert_eq!(
                            snapshot(&session),
                            before,
                            "refused {} mutated session (seq {seq_no})",
                            msg.describe()
                        );
                        if before.0 == SessionState::Closed {
                            assert_eq!(session.state(), SessionState::Closed);
                        }
                    }
                }
            }
            // Invariants after every step, whatever happened.
            assert!(session.open_windows() <= MAX_WINDOWS, "seq {seq_no}");
            assert!(
                session.active_transfers() <= transfer_cap,
                "seq {seq_no}: {} active over cap {transfer_cap}",
                session.active_transfers()
            );
            assert_eq!(session.negotiated_caps() & !caps::KNOWN, 0);
            if granted_caps != 0 {
                assert_eq!(
                    session.negotiated_caps(),
                    granted_caps,
                    "caps changed after negotiation (seq {seq_no})"
                );
            } else {
                granted_caps = session.negotiated_caps();
            }
            if session.focused_window().is_some() {
                assert!(session.open_windows() >= 1, "seq {seq_no}");
                assert_eq!(session.state(), SessionState::Ready);
            }
            if session.state() == SessionState::Closed {
                assert_eq!(session.open_windows(), 0);
                assert_eq!(session.focused_window(), None);
                assert_eq!(session.active_transfers(), 0, "seq {seq_no}");
            }
        }
        if session.state() == SessionState::Closed {
            closed_sequences += 1;
        }
    }
    // Prove the fuzz actually drove a hostile mix, not a
    // trivially-refused stream. Bounds are loose so a future
    // validation fix does not flip them.
    assert_eq!(steps, 400 * 120);
    assert!(accepted > 1_000, "only {accepted} accepted");
    assert!(refused_count > 5_000, "only {refused_count} refused");
    assert!(closed_sequences > 0, "no sequence ever closed");
}

#[test]
fn window_control_validator_audit() {
    let focus = AgentMessage::WindowFocusRequest { id: 1 };
    let close = AgentMessage::WindowCloseRequest { id: 1 };
    // Before hello and after shutdown: not Ready.
    let mut session = AgentSession::new();
    assert!(session
        .check_window_control_request(&focus)
        .unwrap_err()
        .contains("ready"));
    // Negotiated cap + known-open window is the only pass.
    let mut session = ready(caps::WINDOWS | caps::WINDOW_CONTROL);
    assert!(session
        .check_window_control_request(&focus)
        .unwrap_err()
        .contains("unknown"));
    acc(
        &mut session,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
    )
    .unwrap();
    session.check_window_control_request(&focus).unwrap();
    session.check_window_control_request(&close).unwrap();
    // Inbound requests are host-originated even now.
    let err = refused(&mut session, &focus);
    assert!(err.contains("host-originated"), "{err}");
    // Constructed id 0 refused structurally, both directions.
    assert!(session
        .check_window_control_request(&AgentMessage::WindowCloseRequest { id: 0 })
        .unwrap_err()
        .contains("id 0"));
    refused(&mut session, &AgentMessage::WindowFocusRequest { id: 0 });
    // Closed window is unknown again; shutdown ends Ready.
    acc(&mut session, &AgentMessage::WindowClosed { id: 1 }).unwrap();
    assert!(session.check_window_control_request(&close).is_err());
    acc(
        &mut session,
        &AgentMessage::Shutdown {
            reason: "bye".into(),
        },
    )
    .unwrap();
    assert!(session
        .check_window_control_request(&focus)
        .unwrap_err()
        .contains("ready"));
    // WINDOWS without WINDOW_CONTROL never passes.
    let mut bare = ready(caps::WINDOWS);
    acc(
        &mut bare,
        &AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        },
    )
    .unwrap();
    assert!(bare
        .check_window_control_request(&focus)
        .unwrap_err()
        .contains("not negotiated"));
}
