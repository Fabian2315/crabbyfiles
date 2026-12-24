//! Host-testable core logic for the Crabby kernel research prototype.
//!
//! Everything in this crate is `no_std`, allocation-free, and free of
//! inline asm / port I/O / raw-pointer dereferences of hardware, so it
//! compiles and unit-tests on the host (`cargo test`) while also being
//! linked into the UEFI image (`crabby-boot-uefi`). The split is the
//! point: logic that *can* be tested without booting *is* tested
//! without booting; the thin hardware-touching shell lives in the boot
//! crate and is only verified by actually booting (QEMU/OVMF smoke
//! script, see `../../scripts/qemu-smoke.sh`).
//!
//! Honest scope: this is a research prototype, not a kernel.
//! Userspace is a subset (static ELF64, `int 0x80` syscalls,
//! timer preemption between ring-3 processes — see
//! `../../docs/USERSPACE.md`); the scheduler and heap are subsets
//! (see `../../docs/SCHED_HEAP.md`), and PCI drivers probe but do
//! not operate devices yet. See `../../README.md`.

#![no_std]
#![forbid(unsafe_code)]

pub mod acpi;
pub mod apic;
pub mod bootinfo;
pub mod console;
pub mod driver;
pub mod elf;
pub mod frame_alloc;
pub mod heap;
pub mod log;
pub mod memmap;
pub mod paging;
pub mod pci;
pub mod personality;
pub mod process;
pub mod ps2;
pub mod sched;
pub mod x86;

#[cfg(test)]
mod audit_round_tests {
    extern crate std;
    use std::vec;

    #[test]
    fn heap_misaligned_arena_alloc_free_round_trip() {
        // Every arena residue: padding 1..=7 used to corrupt the
        // delta words so the allocation could never be freed.
        for off in 0..16usize {
            let mut backing = vec![0u8; 8192 + 16];
            let mut heap = crate::heap::Heap::new(&mut backing[off..off + 8192]).unwrap();
            for align in [16usize, 64, 4096] {
                let p = heap.alloc(64, align).unwrap().expect("alloc");
                assert!(heap.payload_mut(p, 64).is_some(), "off {off} align {align}");
                heap.free(p).expect("free");
            }
            assert!(heap.validate().is_ok());
        }
    }

    #[test]
    fn ring_log_short_read_gets_newest() {
        let mut log = crate::log::RingLog::<8>::new();
        log.write_str("abcdefgh");
        let mut out = [0u8; 3];
        assert_eq!(log.read_into(&mut out), 3);
        assert_eq!(&out, b"fgh");
    }

    #[test]
    fn memmap_runtime_attribute_not_usable() {
        let mut desc = [0u8; 40];
        desc[0..4].copy_from_slice(&7u32.to_le_bytes()); // Conventional
        desc[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
        desc[24..32].copy_from_slice(&16u64.to_le_bytes());
        desc[32..40].copy_from_slice(&(1u64 << 63).to_le_bytes());
        let mut out = [crate::memmap::MemoryRegion {
            start: 0,
            len: 0,
            kind: crate::memmap::MemoryKind::Reserved,
        }; 1];
        assert_eq!(
            crate::memmap::decode_uefi_memory_map(&desc, 40, &mut out),
            Ok(1)
        );
        assert_eq!(out[0].kind, crate::memmap::MemoryKind::ReservedRuntime);
    }

    #[test]
    fn x86_encoders_fail_closed() {
        use crate::x86::*;
        assert!(!IdtGate::interrupt(0x8000_0000_0000, SEL_KERNEL_CODE, 0).is_present());
        assert!(!IdtGate::interrupt(0x1000, SEL_KERNEL_DATA, 0).is_present());
        assert!(!IdtGate::interrupt(0x1000, SEL_TSS, 0).is_present());
        assert_eq!(gdt_tss_descriptor(0, 103), [0, 0]);
        assert_eq!(gdt_tss_descriptor(0x8000_0000_0000, 103), [0, 0]);
        assert_eq!(gdt_tss_descriptor(0x1000, 50), [0, 0]);
        assert!(DescriptorTablePointer::checked(0, 56, 8).is_none());
        assert!(DescriptorTablePointer::checked(0x1000, 55, 8).is_none());
        assert!(DescriptorTablePointer::checked(0x10_0000, 56, 8).is_some());
    }

    #[test]
    fn ps2_ctrl_error_reset_keypad() {
        let mut d = crate::ps2::ScancodeDecoder::new();
        d.feed(0x1D); // Ctrl make
        assert_eq!(d.feed(0x2E).unwrap().ascii, Some(0x03)); // Ctrl-C
        d.feed(0xFF); // error resets held modifiers
        assert_eq!(d.feed(0x2E).unwrap().ascii, Some(b'c'));
        d.feed(0x2A); // shift make
        d.feed(0x00); // error: shift must not stick
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        // Keypad digit needs NumLock; operator does not.
        assert_eq!(d.feed(0x47).unwrap().ascii, None);
        d.feed(0x45); // NumLock on
        assert_eq!(d.feed(0x47).unwrap().ascii, Some(b'7'));
        assert_eq!(d.feed(0x4E).unwrap().ascii, Some(b'+'));
        // Extended Enter.
        d.feed(0xE0);
        assert_eq!(d.feed(0x1C).unwrap().ascii, Some(b'\n'));
    }

    struct DirtyStore {
        frames: [[u64; 512]; 16],
        next: usize,
    }
    impl crate::paging::TableStore for DirtyStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= self.frames.len() {
                return None;
            }
            let phys = self.next as u64 * 4096;
            self.next += 1;
            Some(phys) // deliberately NOT zeroed
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / 4096) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / 4096) as usize]
        }
    }

    #[test]
    fn paging_dirty_tables_zeroed_and_level_masks() {
        use crate::paging::*;
        let mut store = DirtyStore {
            frames: [[0xFFFF_FFFF_FFFF_FFFF; 512]; 16],
            next: 0,
        };
        let stats = build_identity(&mut store, 4).unwrap();
        // Beyond 4 GiB nothing may translate (stale entries gone).
        assert!(translate(&store, stats.root_phys, 8 * GIB).is_none());
        assert!(translate(&store, stats.root_phys, 0x1000).is_some());
        // Available bit on an intermediate is legal; DIRTY there
        // is reserved and must not vouch.
        map_page_4k(
            &mut store,
            stats.root_phys,
            0x40_0000,
            0x20_0000,
            flags::USER | flags::WRITABLE,
        )
        .unwrap();
        let e4 = store.table(stats.root_phys)[0];
        store.table_mut(stats.root_phys)[0] = e4 | (1 << 9) | flags::USER;
        assert!(user_accessible(
            &store,
            stats.root_phys,
            0x40_0000,
            true,
            false
        ));
        store.table_mut(stats.root_phys)[0] = e4 | flags::DIRTY | flags::USER;
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x40_0000,
            true,
            false
        ));
        assert!(translate(&store, stats.root_phys, 0x40_0000).is_none());
    }
}

#[cfg(test)]
mod audit_round2_tests {
    extern crate std;
    use crate::elf::*;
    use crate::process::*;

    fn seg(vaddr: u64, flags: u32) -> LoadSegment {
        LoadSegment {
            vaddr,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags,
        }
    }
    fn image(segs: &[LoadSegment]) -> ElfImage {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        for (i, s) in segs.iter().enumerate() {
            segments[i] = Some(*s);
        }
        ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: segs.len(),
            map_start: 0x400000,
            map_end: 0x402000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 2,
        }
    }

    #[test]
    fn elf_page_info_never_wx_and_auxv_not_root() {
        let img = image(&[seg(0x400000, pf::R | pf::X), seg(0x400000, pf::R | pf::W)]);
        assert!(page_info(&img, 0x400000).is_none());
        let img = image(&[seg(0x400000, pf::R | pf::X)]);
        let mut buf = [0u8; 4096];
        let rsp = build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init").unwrap();
        let off = (rsp - (0x7FFF_0000 - 4096)) as usize;
        let words: std::vec::Vec<u64> = buf[off..]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert!(!words.contains(&auxv::AT_PHDR)); // unmapped phdrs omitted
        let uid_pos = words.iter().position(|&w| w == auxv::AT_UID).unwrap();
        assert_eq!(words[uid_pos + 1], 65534);
    }

    #[test]
    fn process_forged_image_vma_and_spanning() {
        let img = image(&[seg(0x400000, pf::R | pf::X), seg(0x401000, pf::R | pf::W)]);
        let mut space = AddressSpace::from_image_checked(&img).unwrap();
        // Buffer spanning adjacent RW VMAs: grow brk to 0x402000+
        assert_eq!(space.brk(0x403000), 0x403000);
        assert!(space.validate_range(0x401FF0, 32, pf::R));
        // Forged RW Image VMA over text cannot widen it.
        let slot = space.vma_count;
        space.vmas[slot] = Some(Vma {
            start: 0x400000,
            end: 0x401000,
            flags: pf::R | pf::W,
            kind: VmaKind::Image,
        });
        space.vma_count += 1;
        assert!(!space.validate_range(0x400000, 16, pf::W));
        // RX Image over stack/guard vouches for nothing.
        space.vmas[slot] = Some(Vma {
            start: USER_STACK_TOP - PAGE_SIZE,
            end: USER_STACK_TOP,
            flags: pf::R | pf::X,
            kind: VmaKind::Image,
        });
        assert!(!space.validate_range(USER_STACK_TOP - PAGE_SIZE, 16, pf::X));
        // Segment overlapping guard: checked construction refuses.
        let guard = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE - PAGE_SIZE;
        let bad = image(&[seg(guard, pf::R | pf::X)]);
        assert!(AddressSpace::from_image_checked(&bad).is_none());
        // rsp at non-canonical boundary and DF both invalid.
        let mut ctx = UserContext::for_entry(0x400000, USER_VA_MAX);
        assert!(!ctx.validate());
        ctx.rsp = USER_STACK_TOP - 64;
        ctx.rflags |= 1 << 10;
        assert!(!ctx.validate());
        assert_eq!(sanitize_user_rflags(1 << 10) & (1 << 10), 0);
    }

    #[test]
    fn sched_reap_kill_all_exited() {
        use crate::sched::*;
        let mut s = Scheduler::<2>::new();
        for _ in 0..10 {
            let a = s.spawn("a", 3).unwrap();
            s.set_current(a).unwrap();
            s.exit_current().unwrap();
            s.reap(a).unwrap();
        }
        let a = s.spawn("a", 3).unwrap();
        let b = s.spawn("b", 3).unwrap();
        // kill before first pick returns the survivor.
        assert_eq!(s.kill(a).unwrap(), Some(b));
        // Blocked except-task is not "all exited".
        s.set_current(b).unwrap();
        s.block_current().unwrap();
        assert!(!s.all_exited_except(b));
    }
}

#[cfg(test)]
mod audit_round3_tests {
    extern crate std;
    use crate::personality::agent::*;
    use crate::personality::*;

    const LINUX: ProcessBinding = ProcessBinding::new(10, Personality::Linux);
    const AGENT: ProcessBinding = ProcessBinding::new(50, Personality::Native);

    fn setup() -> (PersonalityKernel, CapabilityToken, KernelObjectId) {
        let mut k = PersonalityKernel::new(42);
        k.register_process(LINUX).unwrap();
        k.register_process(AGENT).unwrap();
        let root = k
            .register_object(ObjectKind::Directory, None, Personality::Native, true)
            .unwrap();
        let dir = k
            .mint_capability(
                LINUX,
                root,
                Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::CREATE)
                    .union(Rights::SPAWN),
            )
            .unwrap();
        (k, dir, root)
    }
    fn open(
        k: &mut PersonalityKernel,
        dir: CapabilityToken,
        name: &[u8],
        create: bool,
    ) -> DispatchOutcome {
        k.dispatch(
            LINUX,
            Some(dir),
            CommonRequest::Open {
                name: normalize_posix_path(name).unwrap(),
                access: AccessMode::ReadWrite,
                create,
                create_exclusive: false,
                truncate: false,
            },
            &mut NullAuditSink,
        )
        .unwrap()
    }

    #[test]
    fn windows_paths_unc_device_case() {
        let w = |s: &str| s.encode_utf16().collect::<std::vec::Vec<u16>>();
        assert!(normalize_windows_path(&w(r"\\server\share\file")).is_err());
        assert!(normalize_windows_path(&w(r"\Device\HarddiskVolume1\file")).is_err());
        assert_eq!(
            normalize_windows_path(&w(r"\\?\C:\Notes.TXT"))
                .unwrap()
                .as_bytes(),
            normalize_windows_path(&w(r"C:\notes.txt"))
                .unwrap()
                .as_bytes()
        );
    }

    #[test]
    fn create_right_only_for_creation_and_query_close_policy() {
        let (mut k, dir, root) = setup();
        let opened = open(&mut k, dir, b"a.txt", true);
        // WRITE-only directory token opens existing with create flag.
        let write_dir = k.mint_capability(LINUX, root, Rights::WRITE).unwrap();
        assert!(k
            .dispatch(
                LINUX,
                Some(write_dir),
                CommonRequest::Open {
                    name: normalize_posix_path(b"a.txt").unwrap(),
                    access: AccessMode::Write,
                    create: true,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut NullAuditSink,
            )
            .is_ok());
        // QUERY token can query but not close.
        let cap = opened.capability.unwrap();
        let handle = opened.handle.unwrap();
        let query_only = k.attenuate(LINUX, cap, Rights::QUERY).unwrap();
        assert!(k
            .dispatch(
                LINUX,
                Some(query_only),
                CommonRequest::Query { handle },
                &mut NullAuditSink
            )
            .is_ok());
        assert!(k
            .dispatch(
                LINUX,
                Some(query_only),
                CommonRequest::Close { handle },
                &mut NullAuditSink
            )
            .is_err());
        // Audit: open-create was mutating with object set.
        let last = k.last_audit().unwrap();
        assert_eq!(last.op, "close");
    }

    #[test]
    fn spawn_exit_wait_cycles_reap() {
        let (mut k, dir, _root) = setup();
        open(&mut k, dir, b"init", true);
        for _ in 0..20 {
            let spawned = k
                .dispatch(
                    LINUX,
                    Some(dir),
                    CommonRequest::Spawn {
                        image: normalize_posix_path(b"init").unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            let child = ProcessBinding::new(spawned.value as u32, Personality::Linux);
            k.dispatch(
                child,
                None,
                CommonRequest::Exit { code: 7 },
                &mut NullAuditSink,
            )
            .unwrap();
            let waited = k
                .dispatch(
                    LINUX,
                    spawned.capability,
                    CommonRequest::Wait {
                        handle: spawned.handle.unwrap(),
                    },
                    &mut NullAuditSink,
                )
                .unwrap();
            assert_eq!(waited.value, 7);
        }
    }

    #[test]
    fn attenuate_dedupe_delegate_and_duplicate_names() {
        let (mut k, dir, root) = setup();
        for _ in 0..50 {
            k.attenuate(LINUX, dir, Rights::READ).unwrap();
        }
        // Delegation to agent (shared root) works, wider unchanged.
        let delegated = k
            .delegate(LINUX, dir, AGENT, Rights::READ, &mut NullAuditSink)
            .unwrap();
        assert_eq!(delegated.rights(), Rights::READ);
        assert!(k
            .dispatch(
                AGENT,
                Some(delegated),
                CommonRequest::Open {
                    name: normalize_posix_path(b"nope").unwrap(),
                    access: AccessMode::Read,
                    create: false,
                    create_exclusive: false,
                    truncate: false,
                },
                &mut NullAuditSink,
            )
            .is_err()); // NotFound, but token accepted
        let name = normalize_posix_path(b"dup").unwrap();
        k.register_object(ObjectKind::File, Some(name), Personality::Linux, false)
            .unwrap();
        assert_eq!(
            k.register_object(ObjectKind::Directory, Some(name), Personality::Linux, false)
                .err(),
            Some(KernelError::AlreadyExists)
        );
        let _ = root;
    }

    #[test]
    fn agent_confirmation_not_burned_by_invalid_and_bound() {
        let (mut k, _dir, root) = setup();
        let agent_dir = k
            .mint_capability(
                AGENT,
                root,
                Rights::READ.union(Rights::WRITE).union(Rights::CREATE),
            )
            .unwrap();
        let mut host = HostAuthority::new(7);
        let mut gw = AgentGateway::new(AGENT, 7);
        gw.grant_directory(agent_dir);
        let write = SemanticAction::WriteFile {
            name: b"../x",
            len: 1,
        };
        let conf = host.confirm_bound(write, AGENT, root);
        assert!(gw
            .execute(&mut k, write, Some(conf), &mut NullAuditSink)
            .is_err());
        // Same confirmation still unspent for... it was for the
        // invalid action; a valid action needs its own. The
        // point: invalid attempt audited Failed, nonce unspent
        // is proven by re-presenting and getting InvalidArgument
        // again rather than AccessDenied.
        assert_eq!(
            gw.execute(&mut k, write, Some(conf), &mut NullAuditSink)
                .err(),
            Some(KernelError::InvalidArgument)
        );
        // Cross-gateway: confirmation bound to AGENT/root denied
        // at a gateway with a different binding.
        let other_binding = ProcessBinding::new(51, Personality::Native);
        k.register_process(other_binding).unwrap();
        let other_dir = k
            .mint_capability(other_binding, root, Rights::WRITE.union(Rights::CREATE))
            .unwrap();
        let mut gw2 = AgentGateway::new(other_binding, 7);
        gw2.grant_directory(other_dir);
        let good = SemanticAction::WriteFile {
            name: b"a.txt",
            len: 1,
        };
        let conf2 = host.confirm_bound(good, AGENT, root);
        assert!(gw2
            .execute(&mut k, good, Some(conf2), &mut NullAuditSink)
            .is_err());
        assert!(gw
            .execute(&mut k, good, Some(conf2), &mut NullAuditSink)
            .is_ok());
    }
}
