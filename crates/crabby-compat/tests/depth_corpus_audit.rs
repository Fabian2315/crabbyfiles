//! Seeded corpus / mutation audit for the guest-agent client
//! validator and the compat text-store parsers.
//!
//! Deterministic xorshift mutations of valid store texts must
//! never panic, must respect every collection cap, and must
//! round-trip: whatever a parser accepts, its `to_text` form
//! re-parses with zero skipped lines and identical counts.
//! Targeted regressions cover the holes this round closed:
//! client-session direct-API validation, chunk-offset desync
//! on a codec-refused chunk, header-only PNGs, clipboard
//! file-list floods, window id 0, profile section leakage,
//! and unbounded store collections.

use crabby_compat::encode_message;
use crabby_compat::guest_agent::{caps, AgentMessage, ClipboardFormat, PROTOCOL_VERSION};
use crabby_compat::guest_agent_client::ClientSession;
use crabby_compat::learning::FailureStore;
use crabby_compat::prefix::PrefixRegistry;
use crabby_compat::profile::ProfileStore;
use crabby_compat::vmimage::VmImageRegistry;
use crabby_compat::vmstore::VmRegistry;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// One seeded mutation: byte replace/insert/delete, line
/// duplicate/delete, or truncation.
fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..=rng.below(4) {
        if bytes.is_empty() {
            break;
        }
        match rng.below(5) {
            0 => {
                let i = rng.below(bytes.len());
                const ALPHABET: &[u8] = b" \t\n\\|=-x09afACEFKSXPGRD";
                bytes[i] = ALPHABET[rng.below(ALPHABET.len())];
            }
            1 => {
                let i = rng.below(bytes.len());
                bytes.insert(i, b"\t\n\\=x"[rng.below(5)]);
            }
            2 => {
                let i = rng.below(bytes.len());
                bytes.remove(i);
            }
            3 => {
                // Duplicate a random line.
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let lines: Vec<&str> = text.lines().collect();
                if !lines.is_empty() {
                    let line = lines[rng.below(lines.len())].to_string();
                    bytes.extend_from_slice(line.as_bytes());
                    bytes.push(b'\n');
                }
            }
            _ => {
                let keep = rng.below(bytes.len());
                bytes.truncate(keep);
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

const PROFILE_SEED: &str = "# crabby-compat profiles v1\nG\nK\tdxvk\t1\nE\tDXVK_HUD\tfps\n\
A\tgame\tGame\tname\tgame.exe\tnotes\nK\truntime\tproton\nD\td3d11\tn,b\nE\tMANGOHUD\t1\nR\t-novid\n\
A\ttool\tTool\text\texe\t\nK\tdesktop\t1920x1080\n";
const LEARNING_SEED: &str = "# crabby-compat failure learning v1\nC\ton\nX\twork.exe\n\
F\tgame.exe\tproton:P\tmissing-dll\t1700000000\tlibrary a.dll not found\n\
S\tgame.exe\twine:wine\t3\nS\ttool.exe\tproton:P\t1\n";
const PREFIX_SEED: &str = "# crabby-compat prefix registry v1\n\
P\tgame\tGame\t/home/u/prefixes/game\twine\twin64\twine-9\t1700000000\t1700000100\n\
P\ttool\tTool\t/home/u/prefixes/tool\tproton\twin64\t-\t1700000000\t-\n";
const VM_SEED: &str = "# crabby-compat VM registry v1\n\
vm\twindows-apps\twindows\t4\t8192\t64\tnat\t1111\t/vm/windows-apps.qcow2\n\
share\twindows-apps\tdocs\t1\t9p\t/home/user/Documents\n\
guest-agent-socket\twindows-apps\t/run/user/1000/crabby-agent.sock\n";
const IMAGE_SEED: &str = "# crabby-compat vm images v1\n\
I\twin\tWindows\t/vm/win.qcow2\twindows\t1700000000\tnotes\n\
S\tsnap1\twin\tbase\t-\tinternal\t-\t1700000100\tdesc\n";

#[test]
fn seeded_store_mutations_never_panic_and_round_trip() {
    let mut rng = Rng(0xc0ffee_1234_5678);
    for _ in 0..3000 {
        let text = mutate(&mut rng, PROFILE_SEED);
        let (store, _) = ProfileStore::parse(&text);
        assert!(store.profiles().len() <= 256);
        for settings in
            std::iter::once(&store.global).chain(store.profiles().iter().map(|p| &p.settings))
        {
            assert!(settings.env.len() <= 63, "env cap: {}", settings.env.len());
            assert!(settings.dll_overrides.len() <= 64);
            assert!(settings.args.len() <= 256);
        }
        let (again, skipped) = ProfileStore::parse(&store.to_text());
        assert_eq!(skipped, 0, "profile round-trip: {:?}", store.to_text());
        assert_eq!(again.profiles().len(), store.profiles().len());
    }
    for _ in 0..3000 {
        let text = mutate(&mut rng, LEARNING_SEED);
        let (store, _) = FailureStore::parse(&text);
        assert!(store.records().len() <= 512);
        assert!(store.excluded_programs().len() <= 512);
        assert!(store.success_entries() <= 512);
        assert!(store.records().iter().all(|r| r.signature.len() <= 120));
        let (again, skipped) = FailureStore::parse(&store.to_text());
        assert_eq!(skipped, 0, "learning round-trip: {:?}", store.to_text());
        assert_eq!(again.records().len(), store.records().len());
        assert_eq!(again.success_entries(), store.success_entries());
    }
    for _ in 0..1500 {
        let text = mutate(&mut rng, PREFIX_SEED);
        let (reg, _) = PrefixRegistry::parse(&text);
        assert!(reg.prefixes().len() <= 512);
        let (again, skipped) = PrefixRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0, "prefix round-trip: {:?}", reg.to_text());
        assert_eq!(again.prefixes().len(), reg.prefixes().len());
    }
    for _ in 0..2000 {
        let text = mutate(&mut rng, VM_SEED);
        let (reg, _) = VmRegistry::parse(&text);
        assert!(reg.vms.len() <= 64);
        assert!(reg.vms.iter().all(|v| v.shared_folders.len() <= 16));
        let (again, skipped) = VmRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0, "vm round-trip: {:?}", reg.to_text());
        assert_eq!(again.vms.len(), reg.vms.len());
    }
    for _ in 0..2000 {
        let text = mutate(&mut rng, IMAGE_SEED);
        let (reg, _) = VmImageRegistry::parse(&text);
        assert!(reg.images().len() <= 256);
        assert!(reg.snapshots().len() <= 1024);
        let (again, skipped) = VmImageRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0, "image round-trip: {:?}", reg.to_text());
        assert_eq!(again.images().len(), reg.images().len());
        assert_eq!(again.snapshots().len(), reg.snapshots().len());
    }
}

fn client() -> ClientSession {
    let mut s = ClientSession::new(caps::KNOWN);
    s.accept_ack(&AgentMessage::HelloAck {
        version: PROTOCOL_VERSION,
        caps: caps::KNOWN,
        clipboard_max_bytes: 1024,
    })
    .unwrap();
    s
}

#[test]
fn client_inbound_is_held_to_the_wire_contract() {
    let mut s = client();
    // Path-like drag-drop / file-offer names refuse inbound,
    // exactly as the wire decoder refuses them.
    assert!(s
        .accept_inbound(&AgentMessage::DragDropOffer {
            guest_to_host: false,
            names: vec!["../etc/passwd".into()],
        })
        .is_err());
    assert!(s
        .accept_inbound(&AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: false,
            name: "../evil".into(),
            size: 3,
            sha256: [0; 32],
        })
        .is_err());
    assert_eq!(s.active_transfers(), 0);
    // Empty/oversize inbound chunks and control-char abort
    // reasons refuse without touching transfer state.
    s.accept_inbound(&AgentMessage::FileOffer {
        transfer_id: 2,
        guest_to_host: false,
        name: "a.bin".into(),
        size: 600_000,
        sha256: [7; 32],
    })
    .unwrap();
    s.check_outbound(&AgentMessage::FileAccept { transfer_id: 2 })
        .unwrap();
    assert!(s
        .accept_inbound(&AgentMessage::FileChunk {
            transfer_id: 2,
            offset: 0,
            data: Vec::new(),
        })
        .is_err());
    assert!(s
        .accept_inbound(&AgentMessage::FileChunk {
            transfer_id: 2,
            offset: 0,
            data: vec![0u8; 300_000],
        })
        .is_err());
    // Offset 0 is still the expected continuation.
    s.accept_inbound(&AgentMessage::FileChunk {
        transfer_id: 2,
        offset: 0,
        data: vec![0u8; 10],
    })
    .unwrap();
    assert!(s
        .accept_inbound(&AgentMessage::FileAbort {
            transfer_id: 2,
            reason: "bad\u{1b}[31m".into(),
        })
        .is_err());
    assert_eq!(s.active_transfers(), 1);
    // A constructed Error ack with escapes must not ride into
    // the refusal string.
    let mut fresh = ClientSession::new(caps::KNOWN);
    let err = fresh
        .accept_ack(&AgentMessage::Error {
            code: 1,
            message: "no\u{1b}[31m\nready: yes".into(),
        })
        .unwrap_err();
    assert!(!err.contains('\u{1b}'), "{err:?}");
}

#[test]
fn client_refused_outbound_chunk_does_not_consume_its_offset() {
    let mut s = client();
    s.check_outbound(&AgentMessage::FileOffer {
        transfer_id: 7,
        guest_to_host: true,
        name: "a.bin".into(),
        size: 600_000,
        sha256: [7; 32],
    })
    .unwrap();
    s.accept_inbound(&AgentMessage::FileAccept { transfer_id: 7 })
        .unwrap();
    assert!(s
        .check_outbound(&AgentMessage::FileChunk {
            transfer_id: 7,
            offset: 0,
            data: vec![0u8; 300_000],
        })
        .is_err());
    s.check_outbound(&AgentMessage::FileChunk {
        transfer_id: 7,
        offset: 0,
        data: vec![0u8; 10],
    })
    .unwrap();
}

#[test]
fn seeded_client_sequences_stay_bounded() {
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    for _ in 0..200 {
        let mut s = client();
        for _ in 0..60 {
            let id = (rng.below(6)) as u32;
            let msg = match rng.below(10) {
                0 => AgentMessage::WindowOpened {
                    id,
                    title: "t".repeat(rng.below(600)),
                },
                1 => AgentMessage::WindowFocused { id },
                2 => AgentMessage::WindowClosed { id },
                3 => AgentMessage::Heartbeat {
                    seq: rng.next() % 8,
                },
                4 => AgentMessage::FileOffer {
                    transfer_id: id,
                    guest_to_host: rng.below(2) == 0,
                    name: ["a.bin", "../evil", "CON", ""][rng.below(4)].into(),
                    size: (rng.next() % 700_000),
                    sha256: [0; 32],
                },
                5 => AgentMessage::FileChunk {
                    transfer_id: id,
                    offset: rng.next() % 700_000,
                    data: vec![0u8; rng.below(300_000)],
                },
                6 => AgentMessage::FileAccept { transfer_id: id },
                7 => AgentMessage::FileComplete { transfer_id: id },
                8 => AgentMessage::DragDropOffer {
                    guest_to_host: rng.below(2) == 0,
                    names: vec!["a.txt".into(); rng.below(70)],
                },
                _ => AgentMessage::Clipboard {
                    guest_to_host: rng.below(2) == 0,
                    format: ClipboardFormat::Text,
                    data: vec![b'x'; rng.below(2048)],
                },
            };
            if rng.below(2) == 0 {
                let _ = s.check_outbound(&msg);
            } else {
                let _ = s.accept_inbound(&msg);
            }
            assert!(s.active_transfers() <= 4);
        }
    }
}

#[test]
fn codec_refuses_header_only_png_filelist_flood_and_window_zero() {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&2u32.to_be_bytes());
    png.extend_from_slice(&3u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    assert!(encode_message(&AgentMessage::Clipboard {
        guest_to_host: true,
        format: ClipboardFormat::Png,
        data: png,
    })
    .is_err());
    let flood = vec!["a.txt"; 500].join("\n").into_bytes();
    assert!(encode_message(&AgentMessage::Clipboard {
        guest_to_host: true,
        format: ClipboardFormat::FileList,
        data: flood,
    })
    .is_err());
    for msg in [
        AgentMessage::WindowOpened {
            id: 0,
            title: "x".into(),
        },
        AgentMessage::WindowFocused { id: 0 },
        AgentMessage::WindowClosed { id: 0 },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["CONIN$".into()],
        },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["conout$.txt".into()],
        },
    ] {
        assert!(encode_message(&msg).is_err(), "{}", msg.describe());
    }
}

#[test]
fn profile_corrupt_section_does_not_leak_and_caps_hold() {
    // Settings after a corrupt profile header must not leak
    // into the global section.
    let text = "G\nK\tdxvk\t1\nA\tbad\tBad\tbogus\t*.exe\t\nE\tDXVK_HUD\tfps\n";
    let (store, skipped) = ProfileStore::parse(text);
    assert!(
        store.global.env.is_empty(),
        "leaked: {:?}",
        store.global.env
    );
    assert!(skipped >= 2);
    // Duplicate id: the second section's settings must not
    // leak into the first profile.
    let text =
        "G\nA\ta\tA\tname\ta.exe\t\nE\tDXVK_HUD\tfps\nA\ta\tA2\tname\tb.exe\t\nE\tMANGOHUD\t1\n";
    let (store, _) = ProfileStore::parse(text);
    assert_eq!(store.profiles().len(), 1);
    assert_eq!(store.profiles()[0].settings.env.len(), 1);
    // A second global section does not overwrite/append.
    let text = "G\nE\tDXVK_HUD\tfps\nG\nE\tMANGOHUD\t1\n";
    let (store, skipped) = ProfileStore::parse(text);
    assert_eq!(store.global.env.len(), 1);
    assert_eq!(skipped, 2);
    // Env flood in one section is capped at parse.
    let mut text = String::from("G\n");
    for i in 0..5000 {
        text.push_str(&format!("E\tKEY_{i}\tv\n"));
    }
    let (store, skipped) = ProfileStore::parse(&text);
    assert!(store.global.env.len() <= 63, "{}", store.global.env.len());
    assert!(skipped > 0);
}

#[test]
fn learning_and_prefix_collections_are_capped() {
    let mut text = String::from("C\ton\nC\toff\n");
    for i in 0..5000 {
        text.push_str(&format!("X\tprog{i}.exe\n"));
        text.push_str(&format!("S\tprog{i}.exe\twine\t3\n"));
    }
    text.push_str(&format!("F\ta.exe\twine\tcrash\t1\t{}\n", "x".repeat(5000)));
    let (store, skipped) = FailureStore::parse(&text);
    assert_eq!(
        store.consent(),
        crabby_compat::learning::LearningConsent::On,
        "second consent line must not flip the first"
    );
    assert!(store.excluded_programs().len() <= 512);
    assert!(store.success_entries() <= 512);
    assert!(store.records().iter().all(|r| r.signature.len() <= 120));
    assert!(skipped > 0);

    // Corrupt last_used skips the line, never silently None.
    let (reg, skipped) =
        PrefixRegistry::parse("P\tgame\tGame\t/home/u/game\twine\twin64\t-\t10\tgarbage\n");
    assert_eq!(reg.prefixes().len(), 0);
    assert_eq!(skipped, 1);
    // Relative paths and the root never register.
    for path in ["relative/game", "/", ""] {
        let (reg, _) =
            PrefixRegistry::parse(&format!("P\tgame\tGame\t{path}\twine\twin64\t-\t10\t-\n"));
        assert_eq!(reg.prefixes().len(), 0, "path {path:?}");
    }
}

#[test]
fn store_saves_refuse_invalid_or_oversize_serialization() {
    let dir = std::env::temp_dir().join(format!("crabby-depth-corpus-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Profile store with a loader env key in the global layer
    // (pub field, never passed add) refuses at save.
    let mut store = ProfileStore::new();
    store
        .global
        .env
        .push(("LD_PRELOAD".into(), "/tmp/evil.so".into()));
    let path = dir.join("profiles.txt");
    assert!(crabby_compat::profile::save_profile_store_file(&path, &store).is_err());
    assert!(!path.exists());

    // Prefix registry whose serialized form exceeds the load
    // cap refuses at save instead of stranding the registry.
    let mut reg = PrefixRegistry::new();
    for i in 0..512 {
        reg.add(crabby_compat::ManagedPrefix {
            id: format!("p{i}"),
            name: format!("P{i}"),
            path: std::path::PathBuf::from(format!("/home/u/{}/p{i}", "x".repeat(3000))),
            kind: crabby_compat::PrefixKind::Wine,
            arch: crabby_compat::PrefixArch::Win64,
            runtime_id: None,
            created_unix: 0,
            last_used_unix: None,
        })
        .unwrap();
    }
    let path = dir.join("prefixes.txt");
    assert!(crabby_compat::save_registry_file(&path, &reg).is_err());
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
