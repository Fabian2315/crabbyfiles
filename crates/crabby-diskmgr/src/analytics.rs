//! Disk analytics depth: `/proc/diskstats` I/O rates + history,
//! `/proc/self/mountinfo` parsing (bind-mount aware), and
//! sortable/filterable volume rollups. Pure std, read-only: nothing
//! here mounts, formats, or writes to a device.

use crate::{DiskSnapshot, Usage, Volume};
use std::collections::{HashMap, HashSet, VecDeque};

/// Fixed-capacity history ring (oldest falls off; flat memory).
#[derive(Clone, Debug, PartialEq)]
pub struct RingBuffer {
    cap: usize,
    buf: VecDeque<f64>,
}
impl RingBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            buf: VecDeque::new(),
        }
    }
    pub fn push(&mut self, v: f64) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf
            .push_back(if v.is_finite() { v.max(0.0) } else { 0.0 });
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn peak(&self) -> f64 {
        self.buf.iter().copied().fold(0.0, f64::max)
    }
    pub fn values(&self) -> Vec<f64> {
        self.buf.iter().copied().collect()
    }
    pub fn scaled_pct(&self) -> Vec<f32> {
        let peak = self.peak().max(1.0);
        self.buf.iter().map(|v| (v / peak * 100.0) as f32).collect()
    }
}
impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(60)
    }
}

// ---------- /proc/diskstats ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskIo {
    pub name: String,
    pub reads: u64,
    pub sectors_read: u64,
    pub writes: u64,
    pub sectors_written: u64,
    pub io_ms: u64,
    pub weighted_io_ms: u64,
}
impl DiskIo {
    pub fn read_bytes(&self) -> u64 {
        self.sectors_read.saturating_mul(512)
    }
    pub fn write_bytes(&self) -> u64 {
        self.sectors_written.saturating_mul(512)
    }
    pub fn is_whole_disk(&self) -> bool {
        let n = &self.name;
        if n.starts_with("loop") || n.starts_with("ram") || n.starts_with("dm-") {
            return false;
        }
        if n.starts_with("nvme") || n.starts_with("mmcblk") {
            return !n.contains('p');
        }
        !n.chars().last().is_some_and(|c| c.is_ascii_digit())
    }
}
pub fn parse_diskstats(text: &str) -> Vec<DiskIo> {
    let mut out: Vec<DiskIo> = Vec::new();
    for line in text.split('\n').take(8192) {
        // Kernel shape only (proof143): ASCII-space separators with
        // optional leading padding; tab/NBSP/CR/trailing padding
        // mint no record.
        if line.is_empty()
            || line.ends_with(' ')
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            continue;
        }
        let f: Vec<&str> = line.split(' ').filter(|x| !x.is_empty()).collect();
        if !(14..=20).contains(&f.len())
            || crate::canonical_u64(f[0]).is_none()
            || crate::canonical_u64(f[1]).is_none()
            || !crate::clean_device_name(f[2])
            || out.iter().any(|d| d.name == f[2])
            || f[3..].iter().any(|v| crate::canonical_u64(v).is_none())
        {
            continue;
        }
        let num = |i: usize| crate::canonical_u64(f[i]).unwrap_or(0);
        out.push(DiskIo {
            name: f[2].to_string(),
            reads: num(3),
            sectors_read: num(5),
            writes: num(7),
            sectors_written: num(9),
            io_ms: num(12),
            weighted_io_ms: num(13),
        });
    }
    out
}
pub fn sample_disk_io() -> Vec<DiskIo> {
    #[cfg(target_os = "linux")]
    {
        crate::read_bounded_text(std::path::Path::new("/proc/diskstats"), 4 * 1024 * 1024)
            .map(|s| parse_diskstats(&s))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskIoRate {
    pub name: String,
    pub read_bps: f64,
    pub write_bps: f64,
    pub busy_pct: f32,
    /// Average queue depth proxy: weighted_io_ms delta / wall ms.
    pub avg_queue: f32,
}
fn rate(now: u64, prev: u64, dt: f64) -> f64 {
    if now < prev || !dt.is_finite() || dt <= 0.0 {
        0.0
    } else {
        (now - prev) as f64 / dt
    }
}

#[derive(Clone, Debug, Default)]
pub struct IoTracker {
    prev: HashMap<String, DiskIo>,
    pub rates: Vec<DiskIoRate>,
    pub read_history: RingBuffer,
    pub write_history: RingBuffer,
    primed: bool,
}
impl IoTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, now: &[DiskIo], dt_secs: f32) {
        // A non-positive/non-finite interval has no honest rate:
        // clamping it to a floor would mint inflated throughput.
        let dt = if dt_secs.is_finite() && dt_secs > 0.0 {
            dt_secs as f64
        } else {
            0.0
        };
        // Duplicate device rows: first wins, never double-counted
        // in rates, totals or the next sample's baseline.
        let mut seen: HashSet<&str> = HashSet::new();
        let now: Vec<&DiskIo> = now
            .iter()
            .filter(|d| seen.insert(d.name.as_str()))
            .collect();
        self.rates = now
            .iter()
            .copied()
            .map(|d| {
                let p = self.prev.get(&d.name);
                DiskIoRate {
                    name: d.name.clone(),
                    read_bps: p
                        .map(|p| rate(d.read_bytes(), p.read_bytes(), dt))
                        .unwrap_or(0.0),
                    write_bps: p
                        .map(|p| rate(d.write_bytes(), p.write_bytes(), dt))
                        .unwrap_or(0.0),
                    busy_pct: p
                        .map(|p| (rate(d.io_ms, p.io_ms, dt) / 10.0).min(100.0) as f32)
                        .unwrap_or(0.0),
                    avg_queue: p
                        .map(|p| (rate(d.weighted_io_ms, p.weighted_io_ms, dt) / 1000.0) as f32)
                        .unwrap_or(0.0),
                }
            })
            .collect();
        if self.primed {
            self.read_history.push(self.total_read_bps());
            self.write_history.push(self.total_write_bps());
        }
        self.prev = now.iter().map(|d| (d.name.clone(), (*d).clone())).collect();
        self.primed = true;
    }
    fn whole(&self) -> impl Iterator<Item = &DiskIoRate> {
        self.rates.iter().filter(|r| {
            DiskIo {
                name: r.name.clone(),
                ..Default::default()
            }
            .is_whole_disk()
        })
    }
    pub fn total_read_bps(&self) -> f64 {
        self.whole().map(|r| r.read_bps).sum()
    }
    pub fn total_write_bps(&self) -> f64 {
        self.whole().map(|r| r.write_bps).sum()
    }
    pub fn rate_for(&self, name: &str) -> Option<&DiskIoRate> {
        self.rates.iter().find(|r| r.name == name)
    }
}
pub fn human_rate(bps: f64) -> String {
    if !bps.is_finite() {
        return "unknown".into();
    }
    const UNITS: [&str; 5] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    let mut v = bps.max(0.0);
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

// ---------- /proc/self/mountinfo ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_id: u32,
    pub parent_id: u32,
    pub major_minor: String,
    pub root: String,
    pub mount_point: String,
    pub options: String,
    pub filesystem: String,
    pub source: String,
    pub super_options: String,
}
impl MountInfo {
    /// A bind mount exposes a subdirectory of another mount.
    pub fn is_bind(&self) -> bool {
        self.root != "/"
    }
}
/// Parse mountinfo. Optional fields sit between mount options and
/// the ` - ` separator; paths use octal escapes (`\040` = space).
pub fn parse_mountinfo(text: &str) -> Vec<MountInfo> {
    let mut out: Vec<MountInfo> = Vec::new();
    for line in text.split('\n').take(8192) {
        // Kernel shape only (proof143): single ASCII spaces, no
        // leading/trailing padding, tab/NBSP/CR mint no record.
        if line.starts_with(' ')
            || line.ends_with(' ')
            || line.contains("  ")
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            continue;
        }
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let h: Vec<&str> = head.split(' ').collect();
        let t: Vec<&str> = tail.split(' ').collect();
        let ids = (
            h.first()
                .and_then(|v| crate::canonical_u64(v))
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0),
            h.get(1)
                .and_then(|v| crate::canonical_u64(v))
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0),
        );
        let major_minor_ok = h.get(2).is_some_and(|mm| {
            mm.split_once(':').is_some_and(|(a, b)| {
                [a, b]
                    .iter()
                    .all(|v| crate::canonical_u64(v).is_some_and(|n| n <= u32::MAX as u64))
            })
        });
        // Optional fields are a closed grammar (shared/master/
        // propagate_from peer ids, unbindable), each kind at most
        // once; junk there means the record is not kernel-shaped.
        let mut opt_kinds: Vec<&str> = Vec::new();
        let optional_ok = h.len() >= 6
            && h[6..].iter().all(|f| {
                let (kind, id_ok) = if *f == "unbindable" {
                    ("unbindable", true)
                } else if let Some((k, v)) = f.split_once(':') {
                    (
                        k,
                        matches!(k, "shared" | "master" | "propagate_from")
                            && crate::canonical_u64(v)
                                .is_some_and(|n| n > 0 && n <= u32::MAX as u64),
                    )
                } else {
                    (*f, false)
                };
                id_ok && !opt_kinds.contains(&kind) && {
                    opt_kinds.push(kind);
                    true
                }
            });
        fn clean_abs_path(s: &str) -> bool {
            (s == "/"
                || (s.starts_with('/')
                    && !s.ends_with('/')
                    && !s.contains("//")
                    && s.split('/').all(|c| c != "." && c != "..")))
                && crate::sanitize_untrusted(s, s.chars().count()) == s
        }
        fn options_ok(s: &str) -> bool {
            let toks: Vec<&str> = s.split(',').collect();
            !toks.is_empty()
                && toks.iter().all(|t| {
                    !t.is_empty()
                        && t.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "._-=:/+".contains(c))
                })
                && {
                    let mut seen: Vec<&str> = Vec::new();
                    toks.iter().all(|t| {
                        !seen.contains(t) && {
                            seen.push(t);
                            true
                        }
                    })
                }
                && !(toks.contains(&"ro") && toks.contains(&"rw"))
        }
        let root = crate::unescape_mount_field(h.get(3).copied().unwrap_or(""));
        let mount_point = crate::unescape_mount_field(h.get(4).copied().unwrap_or(""));
        let source = crate::unescape_mount_field(t.get(1).copied().unwrap_or(""));
        let fs_ok = t.first().is_some_and(|fs| {
            !fs.is_empty()
                && fs.len() <= 64
                && fs
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
        });
        let source_ok = !source.is_empty()
            && source.len() <= 4096
            && crate::sanitize_untrusted(&source, source.chars().count()) == source;
        if h.len() < 6
            || t.len() != 3
            || ids.0.is_none()
            || ids.1.is_none()
            || !major_minor_ok
            || !optional_ok
            || !fs_ok
            || !source_ok
            || !options_ok(h[5])
            || !options_ok(t[2])
            || out.iter().any(|m| Some(m.mount_id) == ids.0)
            || !clean_abs_path(&mount_point)
            || !clean_abs_path(&root)
        {
            continue;
        }
        out.push(MountInfo {
            mount_id: ids.0.unwrap_or(0),
            parent_id: ids.1.unwrap_or(0),
            major_minor: h[2].to_string(),
            root,
            mount_point,
            options: h[5].to_string(),
            filesystem: t[0].to_string(),
            source,
            super_options: t[2].to_string(),
        });
    }
    out
}
pub fn sample_mountinfo() -> Vec<MountInfo> {
    #[cfg(target_os = "linux")]
    {
        crate::read_bounded_text(
            std::path::Path::new("/proc/self/mountinfo"),
            4 * 1024 * 1024,
        )
        .map(|s| parse_mountinfo(&s))
        .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

// ---------- volume rollup / sort / filter ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeSort {
    UsedPct,
    Total,
    Free,
    MountPoint,
}
impl VolumeSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::UsedPct => "Used %",
            Self::Total => "Size",
            Self::Free => "Free",
            Self::MountPoint => "Mount",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::UsedPct => Self::Total,
            Self::Total => Self::Free,
            Self::Free => Self::MountPoint,
            Self::MountPoint => Self::UsedPct,
        }
    }
}
pub fn sort_volumes(vols: &mut [&Volume], key: VolumeSort, descending: bool) {
    vols.sort_by(|a, b| {
        let ord = match key {
            VolumeSort::UsedPct => a
                .usage
                .map(|u| u.used_pct())
                .unwrap_or(-1.0)
                .partial_cmp(&b.usage.map(|u| u.used_pct()).unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal),
            VolumeSort::Total => a
                .usage
                .map(|u| u.total_bytes)
                .unwrap_or(0)
                .cmp(&b.usage.map(|u| u.total_bytes).unwrap_or(0)),
            VolumeSort::Free => a
                .usage
                .map(|u| u.available_bytes)
                .unwrap_or(0)
                .cmp(&b.usage.map(|u| u.available_bytes).unwrap_or(0)),
            VolumeSort::MountPoint => a.mount_point.cmp(&b.mount_point),
        }
        .then_with(|| a.mount_point.cmp(&b.mount_point));
        if descending {
            ord.reverse()
        } else {
            ord
        }
    });
}
pub fn filter_volumes<'a>(vols: &[&'a Volume], q: &str) -> Vec<&'a Volume> {
    let q = q.trim().to_lowercase();
    vols.iter()
        .copied()
        .filter(|v| {
            q.is_empty()
                || v.mount_point.to_lowercase().contains(&q)
                || v.source.to_lowercase().contains(&q)
                || v.filesystem.to_lowercase().contains(&q)
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapacitySummary {
    pub volumes: usize,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub warning: usize,
    pub critical: usize,
}
impl CapacitySummary {
    pub fn used_pct(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64 * 100.0) as f32
        }
    }
}
/// Sum mounted-volume usage, de-duplicated by source device so bind
/// mounts / container overlays of one volume are counted once.
/// Pseudo filesystems are excluded (snapshot already filters them,
/// but be defensive for hand-built snapshots in tests/callers).
pub fn capacity_summary(snap: &DiskSnapshot) -> CapacitySummary {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut s = CapacitySummary::default();
    for v in &snap.volumes {
        if v.is_pseudo() || !seen.insert(v.source.as_str()) {
            continue;
        }
        if let Some(u) = v.usage {
            s.volumes += 1;
            s.total_bytes = s.total_bytes.saturating_add(u.total_bytes);
            s.used_bytes = s.used_bytes.saturating_add(u.used_bytes());
            s.available_bytes = s.available_bytes.saturating_add(u.available_bytes);
            match u.pressure() {
                crate::Pressure::Warning => s.warning += 1,
                crate::Pressure::Critical => s.critical += 1,
                crate::Pressure::Normal => {}
            }
        }
    }
    s
}
/// Filesystem mix: (fs, volume count, total bytes), largest first.
pub fn filesystem_mix(snap: &DiskSnapshot) -> Vec<(String, usize, u64)> {
    let mut map: HashMap<String, (usize, u64)> = HashMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for v in &snap.volumes {
        if v.is_pseudo() || !seen.insert(v.source.as_str()) {
            continue;
        }
        let e = map.entry(v.filesystem.clone()).or_default();
        e.0 += 1;
        e.1 =
            e.1.saturating_add(v.usage.map(|u: Usage| u.total_bytes).unwrap_or(0));
    }
    let mut out: Vec<_> = map.into_iter().map(|(f, (c, b))| (f, c, b)).collect();
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const DISK: &str = "   8 0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n   8 1 sda1 900 0 70000 400 1800 0 150000 800 0 1000 1200\n 259 0 nvme0n1 5000 0 400000 2000 6000 0 480000 3000 2 4000 5000\n";
    #[test]
    fn diskstats_and_whole() {
        let v = parse_diskstats(DISK);
        assert_eq!(v.len(), 3);
        assert!(v[0].is_whole_disk() && !v[1].is_whole_disk() && v[2].is_whole_disk());
        assert_eq!(v[0].write_bytes(), 160_000 * 512);
    }
    #[test]
    fn io_tracker_rates_and_busy() {
        let mut t = IoTracker::new();
        t.update(&parse_diskstats(DISK), 1.0);
        assert_eq!(t.total_read_bps(), 0.0);
        let mut now = parse_diskstats(DISK);
        now[0].sectors_read += 2048;
        now[0].io_ms += 500;
        now[0].weighted_io_ms += 1000;
        now[1].sectors_read += 999_999;
        t.update(&now, 1.0);
        assert_eq!(t.total_read_bps(), 1024.0 * 1024.0);
        let r = t.rate_for("sda").unwrap();
        assert_eq!(r.busy_pct, 50.0);
        assert_eq!(r.avg_queue, 1.0);
        assert_eq!(t.read_history.len(), 1);
    }
    #[test]
    fn mountinfo_with_optional_fields_and_escapes() {
        let text = "36 25 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n37 36 8:1 /home/user /mnt/my\\040dir rw,relatime shared:2 - ext4 /dev/sda1 rw\nbad line\n";
        let v = parse_mountinfo(text);
        assert_eq!(v.len(), 2);
        assert!(!v[0].is_bind());
        assert!(v[1].is_bind());
        assert_eq!(v[1].mount_point, "/mnt/my dir");
        assert_eq!(v[1].source, "/dev/sda1");
    }
    fn vol(mp: &str, src: &str, fs: &str, total: u64, free: u64) -> Volume {
        Volume {
            mount_point: mp.into(),
            source: src.into(),
            filesystem: fs.into(),
            usage: Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: free,
            }),
            ..Default::default()
        }
    }
    #[test]
    fn capacity_dedupes_bind_mounts() {
        let snap = DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            volumes: vec![
                vol("/", "/dev/sda1", "ext4", 1000, 100),
                vol("/bind", "/dev/sda1", "ext4", 1000, 100),
                vol("/data", "/dev/sdb1", "xfs", 2000, 1500),
                vol("/proc", "proc", "proc", 0, 0),
            ],
            ..Default::default()
        };
        let s = capacity_summary(&snap);
        assert_eq!((s.volumes, s.total_bytes, s.used_bytes), (2, 3000, 1400));
        assert_eq!(s.warning, 1); // / at 90%
        assert_eq!(filesystem_mix(&snap)[0].0, "xfs");
    }
    #[test]
    fn sort_and_filter_volumes() {
        let a = vol("/", "/dev/sda1", "ext4", 1000, 900);
        let b = vol("/data", "/dev/sdb1", "xfs", 5000, 500);
        let mut v = vec![&a, &b];
        sort_volumes(&mut v, VolumeSort::UsedPct, true);
        assert_eq!(v[0].mount_point, "/data");
        assert_eq!(filter_volumes(&v, "XFS").len(), 1);
        assert_eq!(VolumeSort::UsedPct.next(), VolumeSort::Total);
    }
    #[test]
    fn ring_and_rate_format() {
        let mut r = RingBuffer::new(2);
        r.push(1.0);
        r.push(3.0);
        r.push(2.0);
        assert_eq!(r.values(), [3.0, 2.0]);
        assert_eq!(human_rate(1536.0), "1.5 KB/s");
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_diskstats_mountinfo_strict() {
        let good = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n";
        assert_eq!(parse_diskstats(good).len(), 1);
        assert!(parse_diskstats("8 0 sda 1 0 x 0 3 0 4 0 0 5 6\n").is_empty());
        assert!(parse_diskstats(&format!("{good}{good}")).len() == 1);
        assert!(parse_diskstats("8 0 ../evil 1 0 2 0 3 0 4 0 0 5 6\n").is_empty());
        assert_eq!(human_rate(f64::NAN), "unknown");
        assert_eq!(human_rate(f64::INFINITY), "unknown");
        let mi = "36 25 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(mi).len(), 1);
        assert!(parse_mountinfo(&format!("{mi}{mi}")).len() == 1);
        assert!(parse_mountinfo("x 25 8:1 / / rw - ext4 /dev/sda1 rw\n").is_empty());
        assert!(parse_mountinfo("36 25 bogus / / rw - ext4 /dev/sda1 rw\n").is_empty());
        assert!(parse_mountinfo("36 25 8:1 / relative rw - ext4 /dev/sda1 rw\n").is_empty());
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    const DISK: &str = "   8 0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n";
    #[test]
    fn proof72_mountinfo_hostile_fields_refused() {
        let base = |opt: &str, root: &str, mp: &str, opts: &str, fs: &str, src: &str, sup: &str| {
            format!("36 25 8:1 {root} {mp} {opts} {opt} - {fs} {src} {sup}\n")
        };
        let good = base(
            "shared:1",
            "/",
            "/",
            "rw,relatime",
            "ext4",
            "/dev/sda1",
            "rw",
        );
        assert_eq!(parse_mountinfo(&good).len(), 1);
        for bad in [
            base("bogus", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:0", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:01", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1 shared:2",
                "/",
                "/",
                "rw",
                "ext4",
                "/dev/sda1",
                "rw",
            ),
            base("shared:1", "/../etc", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:1", "/", "//etc", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:1", "/", "/mnt/", "rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1",
                "/",
                "/mnt\\011x",
                "rw",
                "ext4",
                "/dev/sda1",
                "rw",
            ),
            base(
                "shared:1",
                "/",
                "/",
                "rw,,relatime",
                "ext4",
                "/dev/sda1",
                "rw",
            ),
            base("shared:1", "/", "/", "ro,rw", "ext4", "/dev/sda1", "rw"),
            base("shared:1", "/", "/", "rw,rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1",
                "/",
                "/",
                "rw",
                "ext4\u{202e}",
                "/dev/sda1",
                "rw",
            ),
            base(
                "shared:1",
                "/",
                "/",
                "rw",
                "ext4",
                "/dev/sda1\u{200b}",
                "rw",
            ),
            base("shared:1", "/", "/", "rw", "ext4", "/dev/sda1", "rw,,x"),
            "36 25 4294967296:1 / / rw shared:1 - ext4 /dev/sda1 rw\n".into(),
        ] {
            assert!(parse_mountinfo(&bad).is_empty(), "{bad:?}");
        }
    }
    #[test]
    fn proof72_io_tracker_bad_dt_and_duplicates() {
        for dt in [0.0f32, -1.0, f32::NAN, f32::INFINITY] {
            let mut t = IoTracker::new();
            t.update(&parse_diskstats(DISK), 1.0);
            let mut now = parse_diskstats(DISK);
            now[0].sectors_read += 2048;
            now[0].io_ms += 500;
            t.update(&now, dt);
            assert_eq!(t.total_read_bps(), 0.0, "dt={dt}");
            assert_eq!(t.rate_for("sda").unwrap().busy_pct, 0.0, "dt={dt}");
        }
        let mut t = IoTracker::new();
        t.update(&parse_diskstats(DISK), 1.0);
        let mut now = parse_diskstats(DISK);
        now[0].sectors_read += 2048;
        let dup = now[0].clone();
        now.push(dup);
        t.update(&now, 1.0);
        assert_eq!(t.rates.iter().filter(|r| r.name == "sda").count(), 1);
        assert_eq!(t.total_read_bps(), 1024.0 * 1024.0);
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_kernel_records_ascii_space_separators_only() {
        let good = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n";
        assert_eq!(parse_diskstats(good).len(), 1);
        assert_eq!(parse_diskstats(&format!("   {good}")).len(), 1);
        for bad in [
            good.replace(' ', "\t"),
            good.replace(' ', "\u{a0}"),
            good.replace("sda", "sda\u{200b}"),
            good.replace('\n', "\r\n"),
            good.replace('\n', " \n"),
        ] {
            assert!(parse_diskstats(&bad).is_empty(), "{bad:?}");
        }
        let mi = "36 25 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(mi).len(), 1);
        for bad in [
            mi.replace(' ', "\t"),
            mi.replace("36 25", "36\u{a0}25"),
            mi.replace("36 25", "36  25"),
            mi.replace('\n', "\r\n"),
            format!(" {mi}"),
            mi.replace(" - ", "  -  "),
        ] {
            assert!(parse_mountinfo(&bad).is_empty(), "{bad:?}");
        }
    }
}
