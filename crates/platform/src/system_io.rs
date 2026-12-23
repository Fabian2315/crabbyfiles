//! Windows system I/O counters for Task Manager's Resource
//! Monitor: per-interface network octets and per-physical-drive
//! disk bytes, the Windows counterparts of Linux `/proc/net/dev`
//! and `/proc/diskstats`.
//!
//! Network uses IP Helper `GetIfTable2` (netioapi.h, Vista+),
//! resolved from `iphlpapi.dll` at call time with
//! `LoadLibraryW` + `GetProcAddress` — the same runtime pattern
//! as the ntdll resolution in [`crate::process_sampler`] /
//! [`crate::process_control`], so a missing export is an honest
//! error, never a load-time failure. `MIB_IF_ROW2` carries
//! 64-bit `InOctets`/`OutOctets` (the old `GetIfTable` row is
//! 32-bit and wraps), the interface `Type` (loopback is
//! `IF_TYPE_SOFTWARE_LOOPBACK` = 24) and `MediaConnectState`.
//! Disconnected interfaces are dropped: their counters are
//! frozen, so including them would report a measured-looking
//! `0 B/s` for a link that is not there. Loopback is kept as a
//! row and flagged; the caller excludes it from totals, matching
//! the Linux `lo` handling. Virtual adapters (VPN, Hyper-V,
//! WSL) are reported alongside physical ones, exactly as
//! `/proc/net/dev` reports bridges/veth pairs — totals can
//! therefore double-count traffic that crosses both a virtual
//! and a physical interface; no attempt is made to guess which
//! rows are "real".
//!
//! Disk uses the documented `IOCTL_DISK_PERFORMANCE`
//! (ntdddisk.h/winioctl.h) against `\\.\PhysicalDriveN`, opened
//! with zero desired access and read/write sharing (least
//! privilege; the query needs no read/write rights), probing
//! `PhysicalDrive0..63`. This is the PDH-free route: PDH
//! (`PdhAddEnglishCounterW` etc.) would mean counter-path
//! localization, instance-name matching and a second runtime
//! DLL for the same cumulative numbers `DISK_PERFORMANCE`
//! returns directly (`BytesRead`/`BytesWritten`/`ReadCount`/
//! `WriteCount`/`QueueDepth` plus read/write/idle service
//! times). Physical drives only, never volumes, so bytes are
//! not double-counted per partition. A drive index that does
//! not exist (`ERROR_FILE_NOT_FOUND`) is absent; a drive that
//! exists but cannot be opened or queried (access denied,
//! counters disabled on some server installs, a not-ready
//! removable device) fails the whole disk source with the
//! reason, because publishing the remaining drives would make
//! the headline total silently understate the machine.
//!
//! The parsers below are pure, bounds-checked field-by-field,
//! compiled and unit-tested on every OS with synthetic buffers;
//! only the FFI that fills the buffers is `cfg(windows)`, and
//! off Windows sampling refuses honestly. Counter wrap/reset is
//! the caller's rate model (`None` for one interval, then
//! re-prime); the 32-bit `ReadCount`/`WriteCount` wrap after
//! 4 billion operations and surface the same way. Nothing here
//! has run on real Windows yet: evidence is the synthetic-buffer
//! tests plus a windows-gnu compile check.
//!
//! macOS network uses the `NET_RT_IFLIST2` sysctl
//! (`CTL_NET`/`PF_ROUTE`), whose `if_msghdr2` records carry
//! 64-bit `if_data64` counters — `getifaddrs` would expose the
//! 32-bit `if_data` and wrap at 4 GiB. Interfaces that are not
//! `IFF_UP` are dropped (frozen counters, as with disconnected
//! Windows adapters); loopback is kept and flagged. macOS disk
//! uses IOKit `IOBlockStorageDriver` `Statistics` dictionaries
//! (`Bytes/Operations/Total Time (Read|Write)`, times in ns)
//! read through CoreFoundation FFI; driver-level rows only, so
//! partitions are not double-counted, though virtual disk
//! images report alongside physical drives exactly as virtual
//! adapters do on the network side. A driver whose statistics
//! are missing or malformed fails the whole disk source rather
//! than understating the total. Nothing here has run on a real
//! Mac yet: evidence is synthetic-buffer parser tests plus
//! apple-darwin compile checks.

/// `sizeof(MIB_IF_ROW2)` on 64-bit Windows. The field offsets in
/// [`parse_mib_if_table2`] follow the documented member order in
/// netioapi.h with natural alignment (`IF_MAX_STRING_SIZE` = 256,
/// so `Alias`/`Description` are 257 `WCHAR`s;
/// `IF_MAX_PHYS_ADDRESS_LENGTH` = 32).
pub const MIB_IF_ROW2_SIZE: usize = 1352;
/// Bytes before the first row in `MIB_IF_TABLE2`: `NumEntries`
/// (ULONG) plus alignment padding for the 8-aligned row array.
pub const MIB_IF_TABLE2_HEADER: usize = 8;
/// Hard cap on reported interfaces, so a corrupt `NumEntries`
/// cannot make us slice unboundedly. Real machines report tens.
pub const MAX_INTERFACES: u32 = 4096;
/// `IF_TYPE_SOFTWARE_LOOPBACK` (ipifcons.h).
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// `MediaConnectStateDisconnected` (ifdef.h
/// `NET_IF_MEDIA_CONNECT_STATE`: Unknown = 0, Connected = 1,
/// Disconnected = 2).
pub const MEDIA_CONNECT_DISCONNECTED: u32 = 2;

/// `sizeof(DISK_PERFORMANCE)` (ntdddisk.h): five `LARGE_INTEGER`
/// times/byte counts, four `ULONG` counts, `QueryTime`,
/// `StorageDeviceNumber`, `StorageManagerName[8]`, tail padding.
pub const DISK_PERFORMANCE_SIZE: usize = 88;
/// `IOCTL_DISK_PERFORMANCE` =
/// `CTL_CODE(IOCTL_DISK_BASE = 7, 0x0008, METHOD_BUFFERED = 0,
/// FILE_ANY_ACCESS = 0)`.
pub const IOCTL_DISK_PERFORMANCE: u32 = (7 << 16) | (0x0008 << 2);
/// Physical-drive indices probed per sample. There is no count
/// API short of SetupDi enumeration; 64 is far past any desktop
/// and absent indices fail fast with `ERROR_FILE_NOT_FOUND`.
pub const MAX_PHYSICAL_DRIVES: u32 = 64;

/// One network interface from a `MIB_IF_TABLE2` snapshot.
/// Counters are cumulative since the interface came up, as the
/// kernel reports them; a reset (adapter bounce, driver reload)
/// sends them backwards and the caller's rate model treats that
/// as unmeasured for one interval.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsNetInterface {
    /// `Alias` (the friendly name, e.g. "Ethernet"), falling
    /// back to `Description`, then `Interface {index}`.
    /// Duplicate aliases are disambiguated with the interface
    /// index so rows stay individually trackable.
    pub name: String,
    pub interface_index: u32,
    /// IANA interface type (`IF_TYPE_*`).
    pub if_type: u32,
    pub loopback: bool,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Cumulative counters for one physical drive from
/// `DISK_PERFORMANCE`. Times are 100 ns service times as
/// reported; `read_time_100ns + write_time_100ns` is the busy
/// basis Windows' own "% Disk Time" uses (it can exceed wall
/// time under queued parallelism, so callers cap the percent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsDiskCounters {
    /// `PhysicalDrive{device_number}` — the path that was
    /// queried, not a volume label.
    pub name: String,
    pub device_number: u32,
    pub read_bytes: u64,
    pub write_bytes: u64,
    /// 32-bit in the kernel struct; wraps after 4 billion ops.
    pub read_count: u64,
    pub write_count: u64,
    /// Requests queued/in service at query time (a snapshot,
    /// not cumulative).
    pub queue_depth: u64,
    pub read_time_100ns: u64,
    pub write_time_100ns: u64,
    pub idle_time_100ns: u64,
}

impl WindowsDiskCounters {
    /// Cumulative busy milliseconds (read + write service time).
    pub fn busy_ms(&self) -> u64 {
        self.read_time_100ns.saturating_add(self.write_time_100ns) / 10_000
    }
    pub fn read_ms(&self) -> u64 {
        self.read_time_100ns / 10_000
    }
    pub fn write_ms(&self) -> u64 {
        self.write_time_100ns / 10_000
    }
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}
fn u64_at(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}
fn i64_at(buf: &[u8], off: usize) -> Option<i64> {
    buf.get(off..off + 8)
        .map(|b| i64::from_le_bytes(b.try_into().unwrap()))
}

/// Strip control/bidi characters from kernel/driver-supplied
/// names (interface aliases are user-renamable; disk names come
/// from the registry) and cap length, so they are safe in UI/logs.
pub fn sanitize_io_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !crate::dnd::is_format_char(*c))
        .take(256)
        .collect()
}

/// NUL-terminated UTF-16 field of `units` code units at `off`.
/// Lossy: a lone surrogate in an alias becomes U+FFFD rather
/// than dropping the whole interface row.
fn wide_at(buf: &[u8], off: usize, units: usize) -> String {
    let mut v: Vec<u16> = Vec::new();
    for i in 0..units {
        let Some(b) = buf.get(off + i * 2..off + i * 2 + 2) else {
            break;
        };
        let u = u16::from_le_bytes(b.try_into().unwrap());
        if u == 0 {
            break;
        }
        v.push(u);
    }
    sanitize_io_name(String::from_utf16_lossy(&v).trim())
}

/// Parse a `MIB_IF_TABLE2` buffer as filled by `GetIfTable2`.
/// Disconnected interfaces are omitted (frozen counters — see
/// module docs); loopback is included and flagged. A truncated
/// or implausibly large table is an error, never a partial row
/// set: a partial set would understate the network total.
pub fn parse_mib_if_table2(buf: &[u8]) -> Result<Vec<WindowsNetInterface>, String> {
    // MIB_IF_ROW2 field offsets (documented member order,
    // natural alignment; see MIB_IF_ROW2_SIZE).
    const OFF_INDEX: usize = 8;
    const OFF_ALIAS: usize = 28;
    const OFF_DESCRIPTION: usize = 542;
    const OFF_TYPE: usize = 1128;
    const OFF_MEDIA_STATE: usize = 1164;
    const OFF_IN_OCTETS: usize = 1208;
    const OFF_IN_UCAST_PKTS: usize = 1216;
    const OFF_IN_NUCAST_PKTS: usize = 1224;
    const OFF_IN_DISCARDS: usize = 1232;
    const OFF_IN_ERRORS: usize = 1240;
    const OFF_OUT_OCTETS: usize = 1280;
    const OFF_OUT_UCAST_PKTS: usize = 1288;
    const OFF_OUT_NUCAST_PKTS: usize = 1296;
    const OFF_OUT_DISCARDS: usize = 1304;
    const OFF_OUT_ERRORS: usize = 1312;

    let num = u32_at(buf, 0)
        .ok_or_else(|| format!("MIB_IF_TABLE2 buffer too short: {} bytes", buf.len()))?;
    if num > MAX_INTERFACES {
        return Err(format!(
            "MIB_IF_TABLE2 reports {num} interfaces (cap {MAX_INTERFACES}); refusing"
        ));
    }
    let need = MIB_IF_TABLE2_HEADER + num as usize * MIB_IF_ROW2_SIZE;
    if buf.len() < need {
        return Err(format!(
            "MIB_IF_TABLE2 truncated: {num} interfaces need {need} bytes, got {}",
            buf.len()
        ));
    }
    let mut out: Vec<WindowsNetInterface> = Vec::new();
    for i in 0..num as usize {
        let row = &buf[MIB_IF_TABLE2_HEADER + i * MIB_IF_ROW2_SIZE..][..MIB_IF_ROW2_SIZE];
        // Bounds are proven by the length check above; the
        // Option helpers keep every read checked regardless.
        let get32 = |off: usize| u32_at(row, off).unwrap_or(0);
        let get64 = |off: usize| u64_at(row, off).unwrap_or(0);
        if get32(OFF_MEDIA_STATE) == MEDIA_CONNECT_DISCONNECTED {
            continue;
        }
        let interface_index = get32(OFF_INDEX);
        if out
            .iter()
            .any(|r: &WindowsNetInterface| r.interface_index == interface_index)
        {
            return Err(format!(
                "MIB_IF_TABLE2 reports duplicate interface index {interface_index}"
            ));
        }
        let alias = wide_at(row, OFF_ALIAS, 257);
        let name = if !alias.is_empty() {
            alias
        } else {
            let description = wide_at(row, OFF_DESCRIPTION, 257);
            if description.is_empty() {
                format!("Interface {interface_index}")
            } else {
                description
            }
        };
        // Aliases are user-renamable and can collide; the rate
        // tracker keys rows by name, so disambiguate duplicates
        // with the (stable within a boot) interface index.
        let mut name = name;
        if out.iter().any(|r: &WindowsNetInterface| r.name == name) {
            let base = format!("{name} ({interface_index})");
            name = base.clone();
            let mut n = 2;
            while out.iter().any(|r: &WindowsNetInterface| r.name == name) {
                name = format!("{base} #{n}");
                n += 1;
            }
        }
        let if_type = get32(OFF_TYPE);
        out.push(WindowsNetInterface {
            name,
            interface_index,
            if_type,
            loopback: if_type == IF_TYPE_SOFTWARE_LOOPBACK,
            rx_bytes: get64(OFF_IN_OCTETS),
            rx_packets: get64(OFF_IN_UCAST_PKTS).saturating_add(get64(OFF_IN_NUCAST_PKTS)),
            rx_errors: get64(OFF_IN_ERRORS),
            rx_drops: get64(OFF_IN_DISCARDS),
            tx_bytes: get64(OFF_OUT_OCTETS),
            tx_packets: get64(OFF_OUT_UCAST_PKTS).saturating_add(get64(OFF_OUT_NUCAST_PKTS)),
            tx_errors: get64(OFF_OUT_ERRORS),
            tx_drops: get64(OFF_OUT_DISCARDS),
        });
    }
    Ok(out)
}

/// Parse one `DISK_PERFORMANCE` buffer as filled by
/// `IOCTL_DISK_PERFORMANCE` on `\\.\PhysicalDrive{device_number}`.
/// Negative cumulative values are corruption, not counters, and
/// are refused rather than wrapped into huge unsigned totals.
pub fn parse_disk_performance(
    buf: &[u8],
    device_number: u32,
) -> Result<WindowsDiskCounters, String> {
    if buf.len() < DISK_PERFORMANCE_SIZE {
        return Err(format!(
            "DISK_PERFORMANCE buffer too short: {} bytes (need {DISK_PERFORMANCE_SIZE})",
            buf.len()
        ));
    }
    let nonneg = |off: usize, what: &str| -> Result<u64, String> {
        let v = i64_at(buf, off).unwrap_or(-1);
        u64::try_from(v).map_err(|_| {
            format!("PhysicalDrive{device_number} reports negative {what} ({v}); refusing")
        })
    };
    let count = |off: usize| u64::from(u32_at(buf, off).unwrap_or(0));
    Ok(WindowsDiskCounters {
        name: format!("PhysicalDrive{device_number}"),
        device_number,
        read_bytes: nonneg(0, "BytesRead")?,
        write_bytes: nonneg(8, "BytesWritten")?,
        read_time_100ns: nonneg(16, "ReadTime")?,
        write_time_100ns: nonneg(24, "WriteTime")?,
        idle_time_100ns: nonneg(32, "IdleTime")?,
        read_count: count(40),
        write_count: count(44),
        queue_depth: count(48),
    })
}

/// Outcome of probing one `PhysicalDriveN` index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskProbe {
    /// No such drive (`ERROR_FILE_NOT_FOUND` on open).
    Absent,
    Present(WindowsDiskCounters),
    /// The drive exists but its counters could not be read.
    Failed {
        device_number: u32,
        error: String,
    },
}

/// Combine per-index probes into the disk row set. Any
/// present-but-unreadable drive fails the whole source: the
/// remaining rows would sum to a total that silently omits a
/// real disk. No present drives at all is likewise an error
/// with a reason, never an empty "available" set.
pub fn combine_disk_probes(
    probes: impl IntoIterator<Item = DiskProbe>,
) -> Result<Vec<WindowsDiskCounters>, String> {
    let mut rows: Vec<WindowsDiskCounters> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for probe in probes.into_iter().take(1024) {
        match probe {
            DiskProbe::Absent => {}
            DiskProbe::Present(c) => {
                // Duplicate index: first wins (probes are our own
                // enumeration; a repeat is not a missing disk).
                if !rows.iter().any(|r| r.device_number == c.device_number) {
                    rows.push(c);
                }
            }
            DiskProbe::Failed {
                device_number,
                error,
            } => {
                if failures.len() < 16 {
                    failures.push(format!(
                        "PhysicalDrive{device_number}: {}",
                        sanitize_io_name(&error)
                    ));
                }
            }
        }
    }
    if !failures.is_empty() {
        return Err(format!(
            "{} (partial disk total not shown)",
            failures.join("; ")
        ));
    }
    if rows.is_empty() {
        return Err(format!(
            "no physical drives reported counters (probed PhysicalDrive0..{})",
            MAX_PHYSICAL_DRIVES - 1
        ));
    }
    rows.sort_by_key(|r| r.device_number);
    Ok(rows)
}

/// Sample per-interface network counters. Windows only; elsewhere
/// an honest refusal (Linux reads `/proc/net/dev`, macOS uses
/// `NET_RT_IFLIST2`).
pub fn sample_windows_network() -> Result<Vec<WindowsNetInterface>, String> {
    #[cfg(windows)]
    {
        win::network()
    }
    #[cfg(not(windows))]
    {
        Err("Windows network counters (GetIfTable2) are not available on this platform".into())
    }
}

/// Sample per-physical-drive disk counters. Windows only;
/// elsewhere an honest refusal (Linux reads `/proc/diskstats`,
/// macOS uses IOKit statistics).
pub fn sample_windows_disks() -> Result<Vec<WindowsDiskCounters>, String> {
    #[cfg(windows)]
    {
        win::disks()
    }
    #[cfg(not(windows))]
    {
        Err(
            "Windows disk counters (IOCTL_DISK_PERFORMANCE) are not available on this platform"
                .into(),
        )
    }
}

// ---------- macOS ----------

/// `sizeof(struct if_msghdr2)` on 64-bit Darwin: 32-byte header
/// (msglen/version/type/addrs/flags/index/snd_*/timer) plus the
/// 128-byte `if_data64` (`#pragma pack(4)` in net/if_var.h).
/// The `sockaddr_dl` naming the interface follows it.
pub const IF_MSGHDR2_SIZE: usize = 160;
/// `RTM_IFINFO2` (net/route.h), the record type NET_RT_IFLIST2
/// emits per interface.
pub const RTM_IFINFO2: u8 = 0x12;
/// `AF_LINK` (sys/socket.h), `sockaddr_dl.sdl_family`.
pub const AF_LINK: u8 = 18;
/// `IFF_UP` / `IFF_LOOPBACK` (net/if.h).
pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;
/// Hard cap on routing-message records per dump, so a corrupt
/// length chain cannot loop unboundedly.
pub const MAX_ROUTE_MESSAGES: usize = 65_536;

/// One network interface from a `NET_RT_IFLIST2` dump.
/// Counters are cumulative 64-bit kernel totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacNetInterface {
    /// BSD name from the trailing `sockaddr_dl` (`en0`, `lo0`),
    /// falling back to `Interface {index}`; duplicates are
    /// disambiguated with the index.
    pub name: String,
    pub interface_index: u16,
    pub flags: u32,
    pub loopback: bool,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Cumulative counters for one `IOBlockStorageDriver`.
/// `Total Time` values are nanoseconds of service time;
/// read + write is the busy basis (can exceed wall time under
/// queued parallelism, so callers cap the percent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacDiskCounters {
    /// Whole-device BSD name (`disk0`) when the registry
    /// subtree reports one, else the driver registry name;
    /// duplicates are disambiguated by the sampler.
    pub name: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_count: u64,
    pub write_count: u64,
    pub read_time_ns: u64,
    pub write_time_ns: u64,
}

impl MacDiskCounters {
    pub fn busy_ms(&self) -> u64 {
        self.read_time_ns.saturating_add(self.write_time_ns) / 1_000_000
    }
    pub fn read_ms(&self) -> u64 {
        self.read_time_ns / 1_000_000
    }
    pub fn write_ms(&self) -> u64 {
        self.write_time_ns / 1_000_000
    }
}

/// Parse a `NET_RT_IFLIST2` sysctl buffer: a chain of routing
/// messages, each `ifm_msglen` long. Only `RTM_IFINFO2`
/// records are read; address records are skipped by length.
/// A truncated or zero-length record is an error, never a
/// partial row set (a partial set understates the total).
/// Interfaces without `IFF_UP` are omitted (frozen counters).
pub fn parse_iflist2(buf: &[u8]) -> Result<Vec<MacNetInterface>, String> {
    // if_msghdr2 / if_data64 field offsets (documented member
    // order, pack(4); see IF_MSGHDR2_SIZE).
    const OFF_FLAGS: usize = 8;
    const OFF_INDEX: usize = 12;
    const OFF_IPACKETS: usize = 56;
    const OFF_IERRORS: usize = 64;
    const OFF_OPACKETS: usize = 72;
    const OFF_OERRORS: usize = 80;
    const OFF_IBYTES: usize = 96;
    const OFF_OBYTES: usize = 104;
    const OFF_IQDROPS: usize = 128;

    let mut out: Vec<MacNetInterface> = Vec::new();
    let mut off = 0usize;
    let mut messages = 0usize;
    while off < buf.len() {
        messages += 1;
        if messages > MAX_ROUTE_MESSAGES {
            return Err(format!(
                "NET_RT_IFLIST2 dump exceeds {MAX_ROUTE_MESSAGES} messages; refusing"
            ));
        }
        let head = &buf[off..];
        if head.len() < 4 {
            return Err(format!(
                "NET_RT_IFLIST2 truncated at message {messages}: {} bytes left",
                head.len()
            ));
        }
        let msglen = u16::from_le_bytes(head[0..2].try_into().unwrap()) as usize;
        let msg_type = head[3];
        if msglen == 0 || msglen > head.len() {
            return Err(format!(
                "NET_RT_IFLIST2 message {messages} has length {msglen} \
                 with {} bytes left; refusing",
                head.len()
            ));
        }
        let msg = &head[..msglen];
        off += msglen;
        if msg_type != RTM_IFINFO2 {
            continue;
        }
        if msglen < IF_MSGHDR2_SIZE {
            return Err(format!(
                "RTM_IFINFO2 record is {msglen} bytes (need {IF_MSGHDR2_SIZE}); refusing"
            ));
        }
        let flags = u32_at(msg, OFF_FLAGS).unwrap_or(0);
        if flags & IFF_UP == 0 {
            continue;
        }
        let interface_index = u16::from_le_bytes(msg[OFF_INDEX..OFF_INDEX + 2].try_into().unwrap());
        if out
            .iter()
            .any(|r: &MacNetInterface| r.interface_index == interface_index)
        {
            return Err(format!(
                "NET_RT_IFLIST2 reports duplicate interface index {interface_index}"
            ));
        }
        // sockaddr_dl follows the header: len, family, index,
        // type, nlen, alen, slen, then the name bytes.
        let mut name = String::new();
        if msglen > IF_MSGHDR2_SIZE + 8 {
            let sdl = &msg[IF_MSGHDR2_SIZE..];
            // sdl_len must cover the fixed part + name and fit the
            // record; otherwise the name bytes are not trustworthy.
            if sdl[1] == AF_LINK && (sdl[0] as usize) <= sdl.len() && sdl[0] >= 8 {
                let nlen = sdl[5] as usize;
                if nlen > 0 && 8 + nlen <= (sdl[0] as usize) {
                    name = sanitize_io_name(String::from_utf8_lossy(&sdl[8..8 + nlen]).trim());
                }
            }
        }
        if name.is_empty() {
            name = format!("Interface {interface_index}");
        }
        if out.iter().any(|r: &MacNetInterface| r.name == name) {
            let base = format!("{name} ({interface_index})");
            name = base.clone();
            let mut n = 2;
            while out.iter().any(|r: &MacNetInterface| r.name == name) {
                name = format!("{base} #{n}");
                n += 1;
            }
        }
        let get64 = |o: usize| u64_at(msg, o).unwrap_or(0);
        out.push(MacNetInterface {
            name,
            interface_index,
            flags,
            loopback: flags & IFF_LOOPBACK != 0,
            rx_bytes: get64(OFF_IBYTES),
            rx_packets: get64(OFF_IPACKETS),
            rx_errors: get64(OFF_IERRORS),
            // if_data64 has no output-drop counter; input queue
            // drops are the only drop total it reports.
            rx_drops: get64(OFF_IQDROPS),
            tx_bytes: get64(OFF_OBYTES),
            tx_packets: get64(OFF_OPACKETS),
            tx_errors: get64(OFF_OERRORS),
            tx_drops: 0,
        });
        if out.len() > MAX_INTERFACES as usize {
            return Err(format!(
                "NET_RT_IFLIST2 reports over {MAX_INTERFACES} interfaces; refusing"
            ));
        }
    }
    Ok(out)
}

/// `IOBlockStorageDriver` Statistics dictionary keys.
pub const MAC_DISK_STAT_KEYS: [&str; 6] = [
    "Bytes (Read)",
    "Bytes (Write)",
    "Operations (Read)",
    "Operations (Write)",
    "Total Time (Read)",
    "Total Time (Write)",
];

/// Build one disk row from a Statistics dictionary flattened
/// to key/value pairs (the FFI layer extracts CFNumbers; this
/// stays pure and testable). Every key must be present and
/// non-negative: a driver missing counters is unreadable, not
/// a zero row that would understate the total.
pub fn mac_disk_counters(name: String, stats: &[(String, i64)]) -> Result<MacDiskCounters, String> {
    let name = sanitize_io_name(&name);
    if stats.len() > 1024 {
        return Err(format!("{name}: Statistics dictionary implausibly large"));
    }
    for key in MAC_DISK_STAT_KEYS {
        if stats.iter().filter(|(k, _)| k == key).count() > 1 {
            return Err(format!("{name}: Statistics has duplicate \"{key}\""));
        }
    }
    let get = |key: &str| -> Result<u64, String> {
        let v = stats
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
            .ok_or_else(|| format!("{name}: Statistics is missing \"{key}\""))?;
        u64::try_from(v)
            .map_err(|_| format!("{name}: Statistics \"{key}\" is negative ({v}); refusing"))
    };
    Ok(MacDiskCounters {
        read_bytes: get(MAC_DISK_STAT_KEYS[0])?,
        write_bytes: get(MAC_DISK_STAT_KEYS[1])?,
        read_count: get(MAC_DISK_STAT_KEYS[2])?,
        write_count: get(MAC_DISK_STAT_KEYS[3])?,
        read_time_ns: get(MAC_DISK_STAT_KEYS[4])?,
        write_time_ns: get(MAC_DISK_STAT_KEYS[5])?,
        name,
    })
}

/// Sample per-interface network counters. macOS only.
pub fn sample_macos_network() -> Result<Vec<MacNetInterface>, String> {
    #[cfg(target_os = "macos")]
    {
        mac::network()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("macOS network counters (NET_RT_IFLIST2) are not available on this platform".into())
    }
}

/// Sample per-driver disk counters. macOS only.
pub fn sample_macos_disks() -> Result<Vec<MacDiskCounters>, String> {
    #[cfg(target_os = "macos")]
    {
        mac::disks()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("macOS disk counters (IOBlockStorageDriver) are not available on this platform".into())
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{
        mac_disk_counters, parse_iflist2, MacDiskCounters, MacNetInterface, MAC_DISK_STAT_KEYS,
    };
    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    extern "C" {
        fn sysctl(
            name: *const c_int,
            namelen: u32,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
        fn __error() -> *mut c_int;
    }

    fn errno() -> c_int {
        // SAFETY: __error returns this thread's errno slot.
        unsafe { *__error() }
    }

    pub fn network() -> Result<Vec<MacNetInterface>, String> {
        // CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0
        let mib: [c_int; 6] = [4, 17, 0, 0, 6, 0];
        // Two-call sizing, retrying if the table grows between
        // calls (ENOMEM); cap the buffer so a corrupt size
        // cannot force a huge allocation.
        for _ in 0..4 {
            let mut len: usize = 0;
            // SAFETY: null oldp with a live length pointer is
            // the documented size query.
            let rc = unsafe {
                sysctl(
                    mib.as_ptr(),
                    mib.len() as u32,
                    std::ptr::null_mut(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "NET_RT_IFLIST2 size query failed: errno {}",
                    errno()
                ));
            }
            if len == 0 || len > 16 * 1024 * 1024 {
                return Err(format!("NET_RT_IFLIST2 reports {len} bytes; refusing"));
            }
            let mut buf = vec![0u8; len];
            let mut filled = len;
            // SAFETY: buf has `len` writable bytes and `filled`
            // is the live in/out length.
            let rc = unsafe {
                sysctl(
                    mib.as_ptr(),
                    mib.len() as u32,
                    buf.as_mut_ptr() as *mut c_void,
                    &mut filled,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                buf.truncate(filled.min(len));
                return parse_iflist2(&buf);
            }
            let e = errno();
            if e != 12 {
                // ENOMEM: table grew; re-size and retry.
                return Err(format!("NET_RT_IFLIST2 query failed: errno {e}"));
            }
        }
        Err("NET_RT_IFLIST2 table kept growing between size queries".into())
    }

    // ---- IOKit / CoreFoundation ----
    type IoObject = u32;
    type KernReturn = i32;
    type CfTypeRef = *const c_void;
    type CfStringRef = *const c_void;
    type CfDictionaryRef = *const c_void;

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingServices(
            main_port: u32,
            matching: *mut c_void,
            existing: *mut IoObject,
        ) -> KernReturn;
        fn IOIteratorNext(iterator: IoObject) -> IoObject;
        fn IOObjectRelease(object: IoObject) -> KernReturn;
        fn IORegistryEntryCreateCFProperty(
            entry: IoObject,
            key: CfStringRef,
            allocator: *const c_void,
            options: u32,
        ) -> CfTypeRef;
        fn IORegistryEntrySearchCFProperty(
            entry: IoObject,
            plane: *const c_char,
            key: CfStringRef,
            allocator: *const c_void,
            options: u32,
        ) -> CfTypeRef;
        fn IORegistryEntryGetName(entry: IoObject, name: *mut c_char) -> KernReturn;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            cstr: *const c_char,
            encoding: u32,
        ) -> CfStringRef;
        fn CFStringGetCString(
            s: CfStringRef,
            buffer: *mut c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValue(dict: CfDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFNumberGetValue(number: *const c_void, ty: isize, value: *mut c_void) -> u8;
        fn CFGetTypeID(cf: CfTypeRef) -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFRelease(cf: CfTypeRef);
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64: isize = 4;
    /// kIORegistryIterateRecursively.
    const REGISTRY_RECURSIVE: u32 = 1;
    const MAX_DRIVERS: usize = 1024;

    struct CfOwned(CfTypeRef);
    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: owned +1 reference from a Create call.
                unsafe { CFRelease(self.0) }
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfOwned, String> {
        let c = CString::new(s).map_err(|_| format!("invalid CFString key {s:?}"))?;
        // SAFETY: NUL-terminated UTF-8; null allocator = default.
        let r = unsafe {
            CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), K_CF_STRING_ENCODING_UTF8)
        };
        if r.is_null() {
            Err(format!("CFStringCreateWithCString failed for {s:?}"))
        } else {
            Ok(CfOwned(r))
        }
    }

    fn cf_string_value(cf: CfTypeRef) -> Option<String> {
        if cf.is_null() {
            return None;
        }
        // SAFETY: type-checked before reading as a string.
        unsafe {
            if CFGetTypeID(cf) != CFStringGetTypeID() {
                return None;
            }
            let mut buf = [0 as c_char; 256];
            if CFStringGetCString(
                cf,
                buf.as_mut_ptr(),
                buf.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
            ) == 0
            {
                return None;
            }
            Some(
                CStr::from_ptr(buf.as_ptr())
                    .to_string_lossy()
                    .trim()
                    .to_string(),
            )
        }
    }

    pub fn disks() -> Result<Vec<MacDiskCounters>, String> {
        let class = CString::new("IOBlockStorageDriver").unwrap();
        // SAFETY: NUL-terminated class name; the matching
        // dictionary is consumed by IOServiceGetMatchingServices.
        let matching = unsafe { IOServiceMatching(class.as_ptr()) };
        if matching.is_null() {
            return Err("IOServiceMatching(IOBlockStorageDriver) failed".into());
        }
        let mut iter: IoObject = 0;
        // SAFETY: kIOMainPortDefault is 0; `iter` is a live
        // out-pointer and the matching dict is consumed here.
        let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) };
        if kr != 0 {
            return Err(format!(
                "IOServiceGetMatchingServices failed: kern_return {kr}"
            ));
        }
        let stats_key = cf_string("Statistics")?;
        let bsd_key = cf_string("BSD Name")?;
        let plane = CString::new("IOService").unwrap();
        let stat_keys: Vec<CfOwned> = MAC_DISK_STAT_KEYS
            .iter()
            .map(|k| cf_string(k))
            .collect::<Result<_, _>>()?;

        let mut rows: Vec<MacDiskCounters> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        loop {
            // SAFETY: iter is a live iterator; 0 ends it. Each
            // returned object is released below exactly once.
            let entry = unsafe { IOIteratorNext(iter) };
            if entry == 0 {
                break;
            }
            if rows.len() + failures.len() >= MAX_DRIVERS {
                // SAFETY: releasing the just-returned object and
                // the iterator before refusing.
                unsafe {
                    IOObjectRelease(entry);
                    IOObjectRelease(iter);
                }
                return Err(format!(
                    "over {MAX_DRIVERS} IOBlockStorageDrivers; refusing"
                ));
            }
            // Name: whole-device BSD name from the subtree when
            // present, else the driver registry name.
            let mut name = String::new();
            // SAFETY: entry is live; returned property is +1.
            let bsd = CfOwned(unsafe {
                IORegistryEntrySearchCFProperty(
                    entry,
                    plane.as_ptr(),
                    bsd_key.0,
                    std::ptr::null(),
                    REGISTRY_RECURSIVE,
                )
            });
            if let Some(s) = cf_string_value(bsd.0) {
                // Only a whole-device name (diskN) names the row;
                // a partition name (diskNsM) would mislabel it.
                let whole = s
                    .strip_prefix("disk")
                    .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()));
                if whole {
                    name = s;
                }
            }
            if name.is_empty() {
                let mut buf = [0 as c_char; 128];
                // SAFETY: entry live; buf is io_name_t-sized.
                let kr = unsafe { IORegistryEntryGetName(entry, buf.as_mut_ptr()) };
                if kr == 0 {
                    // SAFETY: NUL-terminated on success.
                    name = unsafe { CStr::from_ptr(buf.as_ptr()) }
                        .to_string_lossy()
                        .trim()
                        .to_string();
                }
            }
            if name.is_empty() {
                name = "IOBlockStorageDriver".to_string();
            }
            if rows.iter().any(|r: &MacDiskCounters| r.name == name) {
                let base = name.clone();
                let mut n = 2;
                while rows.iter().any(|r: &MacDiskCounters| r.name == name) {
                    name = format!("{base} #{n}");
                    n += 1;
                }
            }

            // SAFETY: entry live; returned property is +1.
            let stats = CfOwned(unsafe {
                IORegistryEntryCreateCFProperty(entry, stats_key.0, std::ptr::null(), 0)
            });
            // SAFETY: entry released exactly once.
            unsafe { IOObjectRelease(entry) };

            let mut pairs: Vec<(String, i64)> = Vec::new();
            let mut bad: Option<String> = None;
            if stats.0.is_null() {
                bad = Some(format!("{name}: no Statistics property"));
            } else {
                // SAFETY: type-checked as a dictionary before
                // any GetValue; values type-checked as numbers.
                unsafe {
                    if CFGetTypeID(stats.0) != CFDictionaryGetTypeID() {
                        bad = Some(format!("{name}: Statistics is not a dictionary"));
                    } else {
                        for (key, cf_key) in MAC_DISK_STAT_KEYS.iter().zip(&stat_keys) {
                            let v = CFDictionaryGetValue(stats.0, cf_key.0);
                            if v.is_null() {
                                continue; // mac_disk_counters names it
                            }
                            if CFGetTypeID(v) != CFNumberGetTypeID() {
                                bad = Some(format!("{name}: Statistics \"{key}\" is not a number"));
                                break;
                            }
                            let mut n: i64 = 0;
                            if CFNumberGetValue(
                                v,
                                K_CF_NUMBER_SINT64,
                                &mut n as *mut i64 as *mut c_void,
                            ) == 0
                            {
                                bad =
                                    Some(format!("{name}: Statistics \"{key}\" does not fit i64"));
                                break;
                            }
                            pairs.push((key.to_string(), n));
                        }
                    }
                }
            }
            match bad {
                Some(e) => failures.push(e),
                None => match mac_disk_counters(name, &pairs) {
                    Ok(row) => rows.push(row),
                    Err(e) => failures.push(e),
                },
            }
        }
        // SAFETY: iterator released exactly once.
        unsafe { IOObjectRelease(iter) };
        if !failures.is_empty() {
            return Err(format!(
                "{} (partial disk total not shown)",
                failures.join("; ")
            ));
        }
        if rows.is_empty() {
            return Err("no IOBlockStorageDriver reported Statistics".into());
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(rows)
    }
}

#[cfg(windows)]
mod win {
    use super::{
        combine_disk_probes, parse_disk_performance, parse_mib_if_table2, DiskProbe,
        WindowsDiskCounters, WindowsNetInterface, DISK_PERFORMANCE_SIZE, IOCTL_DISK_PERFORMANCE,
        MAX_INTERFACES, MAX_PHYSICAL_DRIVES, MIB_IF_ROW2_SIZE, MIB_IF_TABLE2_HEADER,
    };
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Dword = u32;
    type Bool = i32;
    type GetIfTable2Fn = unsafe extern "system" fn(*mut *mut u8) -> Dword;
    type FreeMibTableFn = unsafe extern "system" fn(*mut u8);

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_SHARE_READ: Dword = 0x0000_0001;
    const FILE_SHARE_WRITE: Dword = 0x0000_0002;
    const OPEN_EXISTING: Dword = 3;
    const ERROR_FILE_NOT_FOUND: Dword = 2;
    const ERROR_PATH_NOT_FOUND: Dword = 3;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn GetLastError() -> Dword;
        fn CreateFileW(
            name: *const u16,
            access: Dword,
            share: Dword,
            security: *mut c_void,
            disposition: Dword,
            flags: Dword,
            template: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            device: Handle,
            code: Dword,
            in_buf: *mut c_void,
            in_len: Dword,
            out_buf: *mut c_void,
            out_len: Dword,
            returned: *mut Dword,
            overlapped: *mut c_void,
        ) -> Bool;
        fn CloseHandle(handle: Handle) -> Bool;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The parsers' offsets are the documented 64-bit layouts;
    /// on 32-bit Windows they are unverified, so refuse rather
    /// than risk reading counters at wrong offsets.
    fn require_64bit() -> Result<(), String> {
        if cfg!(target_pointer_width = "64") {
            Ok(())
        } else {
            Err("Windows I/O counters are only implemented for 64-bit Windows".into())
        }
    }

    /// Resolve one `iphlpapi.dll` export at call time (same
    /// pattern as ntdll in `process_sampler`). The library
    /// handle is deliberately not freed; iphlpapi stays mapped
    /// for the life of the process once loaded.
    fn iphlpapi_fn(name: &[u8]) -> Result<*mut c_void, String> {
        // SAFETY: NUL-terminated strings; a non-null result is
        // the named export, whose signature the caller states.
        unsafe {
            let dll = LoadLibraryW(wide("iphlpapi.dll").as_ptr());
            if dll.is_null() {
                return Err(format!(
                    "could not load iphlpapi.dll: Windows error {}",
                    GetLastError()
                ));
            }
            let addr = GetProcAddress(dll, name.as_ptr());
            if addr.is_null() {
                return Err(format!(
                    "{} is not exported by iphlpapi.dll on this Windows version",
                    String::from_utf8_lossy(&name[..name.len() - 1])
                ));
            }
            Ok(addr)
        }
    }

    pub fn network() -> Result<Vec<WindowsNetInterface>, String> {
        require_64bit()?;
        // Resolve the free function first: if it were missing we
        // must not allocate a table we cannot release.
        // SAFETY: both names are the documented netioapi exports
        // with the signatures stated in the type aliases.
        let (get_table, free_table) = unsafe {
            (
                std::mem::transmute::<*mut c_void, GetIfTable2Fn>(iphlpapi_fn(b"GetIfTable2\0")?),
                std::mem::transmute::<*mut c_void, FreeMibTableFn>(iphlpapi_fn(b"FreeMibTable\0")?),
            )
        };
        let mut table: *mut u8 = std::ptr::null_mut();
        // SAFETY: `table` is a live out-pointer; on success the
        // API allocates the MIB_IF_TABLE2 it points to, freed
        // below on every path.
        let status = unsafe { get_table(&mut table) };
        if status != 0 {
            return Err(format!("GetIfTable2 failed: Windows error {status}"));
        }
        if table.is_null() {
            return Err("GetIfTable2 returned no table".into());
        }
        // SAFETY: the table starts with the ULONG NumEntries;
        // the row array follows at MIB_IF_TABLE2_HEADER. The
        // count is capped before slicing, and the slice is only
        // read (by the pure parser) before FreeMibTable.
        let result = unsafe {
            let num = u32::from_le_bytes(std::slice::from_raw_parts(table, 4).try_into().unwrap());
            if num > MAX_INTERFACES {
                Err(format!(
                    "GetIfTable2 reports {num} interfaces (cap {MAX_INTERFACES}); refusing"
                ))
            } else {
                let len = MIB_IF_TABLE2_HEADER + num as usize * MIB_IF_ROW2_SIZE;
                parse_mib_if_table2(std::slice::from_raw_parts(table, len))
            }
        };
        // SAFETY: `table` came from GetIfTable2 and is freed
        // exactly once, after the parse above copied what it
        // needs into owned rows.
        unsafe { free_table(table) };
        result
    }

    pub fn disks() -> Result<Vec<WindowsDiskCounters>, String> {
        require_64bit()?;
        let probes = (0..MAX_PHYSICAL_DRIVES).map(|n| {
            let path = wide(&format!(r"\\.\PhysicalDrive{n}"));
            // SAFETY: NUL-terminated path; zero desired access
            // with read/write sharing is the documented
            // least-privilege open for device queries, and
            // OPEN_EXISTING never creates anything.
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                // SAFETY: GetLastError has no preconditions; read
                // it before any other call can overwrite it.
                let err = unsafe { GetLastError() };
                return if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                    DiskProbe::Absent
                } else {
                    DiskProbe::Failed {
                        device_number: n,
                        error: format!("open failed: Windows error {err}"),
                    }
                };
            }
            let mut buf = [0u8; DISK_PERFORMANCE_SIZE];
            let mut returned: Dword = 0;
            // SAFETY: `handle` is a live device handle; the
            // output buffer is DISK_PERFORMANCE-sized and
            // `returned` is a live DWORD. No input buffer, as
            // the IOCTL takes none.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_DISK_PERFORMANCE,
                    std::ptr::null_mut(),
                    0,
                    buf.as_mut_ptr() as *mut c_void,
                    DISK_PERFORMANCE_SIZE as Dword,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            // SAFETY: read the error before CloseHandle; the
            // handle is closed exactly once on this path.
            let err = unsafe { GetLastError() };
            unsafe { CloseHandle(handle) };
            if ok == 0 {
                return DiskProbe::Failed {
                    device_number: n,
                    error: format!(
                        "IOCTL_DISK_PERFORMANCE failed: Windows error {err} \
                         (disk performance counters may be disabled)"
                    ),
                };
            }
            if (returned as usize) < DISK_PERFORMANCE_SIZE {
                return DiskProbe::Failed {
                    device_number: n,
                    error: format!(
                        "IOCTL_DISK_PERFORMANCE returned {returned} bytes \
                         (need {DISK_PERFORMANCE_SIZE})"
                    ),
                };
            }
            match parse_disk_performance(&buf, n) {
                Ok(c) => DiskProbe::Present(c),
                Err(error) => DiskProbe::Failed {
                    device_number: n,
                    error,
                },
            }
        });
        combine_disk_probes(probes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_wide(buf: &mut [u8], off: usize, s: &str) {
        for (i, u) in s.encode_utf16().enumerate() {
            buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    /// One MIB_IF_ROW2 at the documented offsets.
    fn if_row(index: u32, alias: &str, if_type: u32, media_state: u32) -> Vec<u8> {
        let mut row = vec![0u8; MIB_IF_ROW2_SIZE];
        put_u32(&mut row, 8, index);
        put_wide(&mut row, 28, alias);
        put_wide(&mut row, 542, "Some Adapter Description");
        put_u32(&mut row, 1128, if_type);
        put_u32(&mut row, 1164, media_state);
        put_u64(&mut row, 1208, 5_000_000); // InOctets
        put_u64(&mut row, 1216, 20_000); // InUcastPkts
        put_u64(&mut row, 1224, 300); // InNUcastPkts
        put_u64(&mut row, 1232, 1); // InDiscards
        put_u64(&mut row, 1240, 2); // InErrors
        put_u64(&mut row, 1280, 2_000_000); // OutOctets
        put_u64(&mut row, 1288, 10_000); // OutUcastPkts
        put_u64(&mut row, 1296, 40); // OutNUcastPkts
        put_u64(&mut row, 1304, 0); // OutDiscards
        put_u64(&mut row, 1312, 3); // OutErrors
        row
    }
    fn if_table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = vec![0u8; MIB_IF_TABLE2_HEADER];
        put_u32(&mut buf, 0, rows.len() as u32);
        for r in rows {
            buf.extend_from_slice(r);
        }
        buf
    }

    #[test]
    fn if_table_parses_counters_and_flags_loopback() {
        let buf = if_table(&[
            if_row(7, "Ethernet", 6, 1),
            if_row(
                1,
                "Loopback Pseudo-Interface 1",
                IF_TYPE_SOFTWARE_LOOPBACK,
                1,
            ),
        ]);
        let rows = parse_mib_if_table2(&buf).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Ethernet");
        assert!(!rows[0].loopback);
        assert_eq!(
            (
                rows[0].rx_bytes,
                rows[0].tx_bytes,
                rows[0].rx_packets,
                rows[0].tx_packets,
                rows[0].rx_errors,
                rows[0].tx_errors,
                rows[0].rx_drops
            ),
            (5_000_000, 2_000_000, 20_300, 10_040, 2, 3, 1)
        );
        assert!(rows[1].loopback);
    }

    #[test]
    fn if_table_drops_disconnected_keeps_unknown() {
        let buf = if_table(&[
            if_row(7, "Ethernet", 6, 1),     // connected
            if_row(8, "Wi-Fi", 71, 2),       // disconnected: frozen counters
            if_row(9, "VPN Tunnel", 131, 0), // unknown: may carry traffic
        ]);
        let rows = parse_mib_if_table2(&buf).unwrap();
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Ethernet", "VPN Tunnel"]);
    }

    #[test]
    fn if_table_name_fallbacks_and_duplicate_aliases() {
        let mut no_alias = if_row(11, "", 6, 1);
        no_alias[542..1056].fill(0); // clear description too
        let buf = if_table(&[
            if_row(7, "Ethernet", 6, 1),
            if_row(8, "Ethernet", 6, 1), // duplicate alias
            if_row(10, "", 6, 1),        // description fallback
            no_alias,                    // index fallback
        ]);
        let rows = parse_mib_if_table2(&buf).unwrap();
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Ethernet",
                "Ethernet (8)",
                "Some Adapter Description",
                "Interface 11"
            ]
        );
    }

    #[test]
    fn if_table_refuses_truncated_or_implausible() {
        // Header alone, claiming one row.
        let mut buf = vec![0u8; MIB_IF_TABLE2_HEADER];
        put_u32(&mut buf, 0, 1);
        assert!(parse_mib_if_table2(&buf).unwrap_err().contains("truncated"));
        // Shorter than the header.
        assert!(parse_mib_if_table2(&[0u8; 4]).is_err());
        assert!(parse_mib_if_table2(&[]).is_err());
        // Implausible count refused before slicing.
        let mut buf = vec![0u8; MIB_IF_TABLE2_HEADER];
        put_u32(&mut buf, 0, MAX_INTERFACES + 1);
        assert!(parse_mib_if_table2(&buf).unwrap_err().contains("cap"));
        // An empty table is a valid parse (caller maps it to
        // unavailable-with-reason); trailing bytes are ignored.
        let mut buf = if_table(&[]);
        buf.extend_from_slice(&[0xFF; 16]);
        assert_eq!(parse_mib_if_table2(&buf).unwrap(), []);
    }

    fn disk_buf() -> Vec<u8> {
        let mut buf = vec![0u8; DISK_PERFORMANCE_SIZE];
        put_u64(&mut buf, 0, 40_960_000); // BytesRead
        put_u64(&mut buf, 8, 81_920_000); // BytesWritten
        put_u64(&mut buf, 16, 3_000_000); // ReadTime 100ns = 300ms
        put_u64(&mut buf, 24, 7_000_000); // WriteTime = 700ms
        put_u64(&mut buf, 32, 90_000_000); // IdleTime
        put_u32(&mut buf, 40, 1000); // ReadCount
        put_u32(&mut buf, 44, 2000); // WriteCount
        put_u32(&mut buf, 48, 3); // QueueDepth
        buf
    }

    #[test]
    fn disk_performance_parses() {
        let c = parse_disk_performance(&disk_buf(), 0).unwrap();
        assert_eq!(c.name, "PhysicalDrive0");
        assert_eq!(
            (
                c.read_bytes,
                c.write_bytes,
                c.read_count,
                c.write_count,
                c.queue_depth
            ),
            (40_960_000, 81_920_000, 1000, 2000, 3)
        );
        assert_eq!((c.read_ms(), c.write_ms(), c.busy_ms()), (300, 700, 1000));
    }

    #[test]
    fn disk_performance_refuses_short_and_negative() {
        assert!(parse_disk_performance(&disk_buf()[..87], 0).is_err());
        let mut buf = disk_buf();
        put_u64(&mut buf, 0, (-1i64) as u64); // BytesRead = -1
        let err = parse_disk_performance(&buf, 2).unwrap_err();
        assert!(
            err.contains("PhysicalDrive2") && err.contains("BytesRead"),
            "{err}"
        );
    }

    #[test]
    fn combine_probes_absent_present_failed() {
        let c = |n: u32| parse_disk_performance(&disk_buf(), n).unwrap();
        // Absent indices are skipped; rows come back sorted.
        let rows = combine_disk_probes([
            DiskProbe::Present(c(2)),
            DiskProbe::Absent,
            DiskProbe::Present(c(0)),
            DiskProbe::Present(c(0)), // duplicate index: first wins
        ])
        .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.device_number).collect::<Vec<_>>(),
            [0, 2]
        );
        // A present-but-unreadable drive fails the whole source
        // rather than understating the total.
        let err = combine_disk_probes([
            DiskProbe::Present(c(0)),
            DiskProbe::Failed {
                device_number: 1,
                error: "open failed: Windows error 5".into(),
            },
        ])
        .unwrap_err();
        assert!(
            err.contains("PhysicalDrive1") && err.contains("partial"),
            "{err}"
        );
        // Nothing present: unavailable with a reason, not empty-ok.
        assert!(combine_disk_probes([DiskProbe::Absent])
            .unwrap_err()
            .contains("no physical drives"));
    }

    #[test]
    fn ioctl_code_is_ctl_code_disk_performance() {
        // CTL_CODE(IOCTL_DISK_BASE=7, 0x0008, METHOD_BUFFERED=0,
        // FILE_ANY_ACCESS=0) from winioctl.h/ntdddisk.h.
        assert_eq!(IOCTL_DISK_PERFORMANCE, 0x0007_0020);
    }

    #[cfg(not(windows))]
    #[test]
    fn sampling_refuses_off_windows() {
        assert!(sample_windows_network()
            .unwrap_err()
            .contains("not available"));
        assert!(sample_windows_disks()
            .unwrap_err()
            .contains("not available"));
    }

    /// One RTM_IFINFO2 record at the documented offsets, with a
    /// trailing sockaddr_dl naming the interface.
    fn ifinfo2(index: u16, name: &str, flags: u32) -> Vec<u8> {
        let sdl_len = 8 + name.len();
        let msglen = IF_MSGHDR2_SIZE + sdl_len;
        let mut msg = vec![0u8; msglen];
        msg[0..2].copy_from_slice(&(msglen as u16).to_le_bytes());
        msg[2] = 5; // RTM_VERSION
        msg[3] = RTM_IFINFO2;
        put_u32(&mut msg, 8, flags);
        msg[12..14].copy_from_slice(&index.to_le_bytes());
        put_u64(&mut msg, 56, 20_000); // ifi_ipackets
        put_u64(&mut msg, 64, 2); // ifi_ierrors
        put_u64(&mut msg, 72, 10_000); // ifi_opackets
        put_u64(&mut msg, 80, 3); // ifi_oerrors
        put_u64(&mut msg, 96, 5_000_000_000); // ifi_ibytes (>4 GiB)
        put_u64(&mut msg, 104, 2_000_000_000); // ifi_obytes
        put_u64(&mut msg, 128, 7); // ifi_iqdrops
        let sdl = &mut msg[IF_MSGHDR2_SIZE..];
        sdl[0] = sdl_len as u8;
        sdl[1] = AF_LINK;
        sdl[2..4].copy_from_slice(&index.to_le_bytes());
        sdl[5] = name.len() as u8;
        sdl[8..8 + name.len()].copy_from_slice(name.as_bytes());
        msg
    }

    #[test]
    fn iflist2_parses_counters_flags_and_names() {
        let mut buf = ifinfo2(4, "en0", IFF_UP);
        buf.extend(ifinfo2(1, "lo0", IFF_UP | IFF_LOOPBACK));
        // A non-IFINFO2 record (e.g. RTM_NEWADDR) is skipped.
        let mut addr = vec![0u8; 32];
        addr[0..2].copy_from_slice(&32u16.to_le_bytes());
        addr[3] = 0x0c;
        buf.extend(addr);
        let rows = parse_iflist2(&buf).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "en0");
        assert!(!rows[0].loopback);
        assert_eq!(
            (
                rows[0].rx_bytes,
                rows[0].tx_bytes,
                rows[0].rx_packets,
                rows[0].tx_packets,
                rows[0].rx_errors,
                rows[0].tx_errors,
                rows[0].rx_drops
            ),
            (5_000_000_000, 2_000_000_000, 20_000, 10_000, 2, 3, 7)
        );
        assert_eq!(rows[1].name, "lo0");
        assert!(rows[1].loopback);
    }

    #[test]
    fn iflist2_drops_down_interfaces_and_dedupes_names() {
        let mut buf = ifinfo2(4, "en0", IFF_UP);
        buf.extend(ifinfo2(5, "en1", 0)); // down: frozen counters
        buf.extend(ifinfo2(6, "en0", IFF_UP)); // duplicate name
        let rows = parse_iflist2(&buf).unwrap();
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["en0", "en0 (6)"]);
    }

    #[test]
    fn iflist2_refuses_truncated_and_zero_length() {
        assert_eq!(parse_iflist2(&[]).unwrap(), []);
        // Zero msglen would loop forever; refuse.
        assert!(parse_iflist2(&[0u8; 16]).is_err());
        // msglen beyond the buffer.
        let mut buf = ifinfo2(4, "en0", IFF_UP);
        buf.truncate(100);
        assert!(parse_iflist2(&buf).is_err());
        // IFINFO2 shorter than the header.
        let mut short = vec![0u8; 64];
        short[0..2].copy_from_slice(&64u16.to_le_bytes());
        short[3] = RTM_IFINFO2;
        assert!(parse_iflist2(&short).unwrap_err().contains("RTM_IFINFO2"));
        // Trailing partial record.
        let mut buf = ifinfo2(4, "en0", IFF_UP);
        buf.extend([1u8, 2]);
        assert!(parse_iflist2(&buf).is_err());
    }

    #[test]
    fn mac_disk_counters_from_statistics_pairs() {
        let pairs: Vec<(String, i64)> = vec![
            ("Bytes (Read)".into(), 40_960_000),
            ("Bytes (Write)".into(), 81_920_000),
            ("Operations (Read)".into(), 1000),
            ("Operations (Write)".into(), 2000),
            ("Total Time (Read)".into(), 300_000_000),
            ("Total Time (Write)".into(), 700_000_000),
        ];
        let c = mac_disk_counters("disk0".into(), &pairs).unwrap();
        assert_eq!(
            (c.read_bytes, c.write_bytes, c.read_count, c.write_count),
            (40_960_000, 81_920_000, 1000, 2000)
        );
        assert_eq!((c.read_ms(), c.write_ms(), c.busy_ms()), (300, 700, 1000));
        // Missing key: unreadable, named, never zero-filled.
        let err = mac_disk_counters("disk0".into(), &pairs[..5]).unwrap_err();
        assert!(err.contains("Total Time (Write)"), "{err}");
        // Negative counter refused.
        let mut bad = pairs.clone();
        bad[0].1 = -1;
        assert!(mac_disk_counters("disk0".into(), &bad)
            .unwrap_err()
            .contains("negative"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn mac_sampling_refuses_off_macos() {
        assert!(sample_macos_network()
            .unwrap_err()
            .contains("not available"));
        assert!(sample_macos_disks().unwrap_err().contains("not available"));
    }

    #[test]
    fn hostile_system_io_inputs() {
        assert_eq!(sanitize_io_name("eth\u{1b}[31m0\u{202e}"), "eth[31m0");
        // Duplicate disk probe: first wins, one row.
        let row = WindowsDiskCounters {
            device_number: 0,
            ..Default::default()
        };
        assert_eq!(
            combine_disk_probes([DiskProbe::Present(row.clone()), DiskProbe::Present(row)])
                .unwrap()
                .len(),
            1
        );
        // Duplicate statistics keys refused.
        let mut stats: Vec<(String, i64)> = MAC_DISK_STAT_KEYS
            .iter()
            .map(|k| (k.to_string(), 1))
            .collect();
        stats.push((MAC_DISK_STAT_KEYS[0].to_string(), 2));
        assert!(mac_disk_counters("disk0".into(), &stats).is_err());
        // Undersized routing record refused; truncations no panic.
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(&161u16.to_le_bytes());
        buf[3] = RTM_IFINFO2;
        assert!(parse_iflist2(&buf).is_err());
        for len in 0..buf.len() {
            let _ = parse_iflist2(&buf[..len]);
            let _ = parse_mib_if_table2(&buf[..len]);
            let _ = parse_disk_performance(&buf[..len], 0);
        }
        let junk = vec![0xffu8; 4096];
        let _ = parse_iflist2(&junk);
        let _ = parse_mib_if_table2(&junk);
    }
}
