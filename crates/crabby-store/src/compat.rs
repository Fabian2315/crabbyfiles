//! Install size + device compatibility check (Leap-38):
//! recorded per-app requirements (download/install bytes,
//! OS, architectures, memory, display, touch) checked
//! against a recorded device profile, shared by the detail
//! dialog, the `--compat` CLI and the `app_compat_check` /
//! `app_compat_record` agent verbs.
//!
//! Honest scope: requirements and the device profile are
//! what was recorded in this model — no store server,
//! manifest signing or device probe backs them, so a
//! compatible verdict is a check of recorded facts, never a
//! guarantee an install will succeed (the verified-install
//! preflight still runs before any download). Checking
//! downloads and installs nothing. Persistence is strict
//! atomic owner-only (0600); symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const COMPAT_FILE: &str = "compat.txt";
pub const MAX_COMPAT_BYTES: usize = 256 * 1024;
pub const MAX_REQUIREMENTS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 120;
pub const MAX_BYTES: u64 = 1 << 42;
pub const MAX_RAM_MB: u64 = 1 << 20;
pub const MAX_DISPLAY_PX: u64 = 65_536;
pub const MAX_ARCHS: usize = 8;

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("compat {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "compat {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("compat {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "compat {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_app_id(text: &str) -> Result<(), String> {
    valid_label(text, "app id")?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "compat app id {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

/// Parse `major.minor.patch` (minor/patch optional).
pub fn parse_version(text: &str) -> Result<(u64, u64, u64), String> {
    // Canonical dotted numerics only: no trim, sign or leading
    // zeros, matching the spec numerics around it (proof107).
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(format!(
            "compat version {text:?} wants major[.minor[.patch]]"
        ));
    }
    let mut numbers = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        numbers[i] = crate::parse_canonical_u64(part)
            .ok_or_else(|| format!("compat version {text:?} has a bad number"))?;
        if numbers[i] > 9999 {
            return Err(format!(
                "compat version {text:?} is out of bounds; refusing"
            ));
        }
    }
    Ok((numbers[0], numbers[1], numbers[2]))
}

pub fn version_label(version: (u64, u64, u64)) -> String {
    format!("{}.{}.{}", version.0, version.1, version.2)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceProfile {
    pub os: String,
    pub os_version: (u64, u64, u64),
    pub arch: String,
    pub ram_mb: u64,
    pub free_bytes: u64,
    pub display_w: u64,
    pub display_h: u64,
    pub touch: bool,
}

impl DeviceProfile {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.os, "device os")?;
        valid_label(&self.arch, "device arch")?;
        if self.ram_mb == 0 || self.ram_mb > MAX_RAM_MB {
            return Err(format!(
                "compat device ram {} MB outside 1..={MAX_RAM_MB}; refusing",
                self.ram_mb
            ));
        }
        if self.free_bytes > MAX_BYTES {
            return Err("compat device free bytes out of bounds; refusing".into());
        }
        if self.display_w == 0
            || self.display_h == 0
            || self.display_w > MAX_DISPLAY_PX
            || self.display_h > MAX_DISPLAY_PX
        {
            return Err(format!(
                "compat device display {}x{} out of bounds; refusing",
                self.display_w, self.display_h
            ));
        }
        Ok(())
    }

    /// Spec: `os|version|arch|ram_mb|free_bytes|width|height|touch(yes/no)`.
    pub fn parse_spec(spec: &str) -> Result<DeviceProfile, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "compat device spec {spec:?} wants os|version|arch|ram_mb|free_bytes|width|height|touch"
            ));
        }
        let num = |i: usize, what: &str| -> Result<u64, String> {
            crate::parse_canonical_u64(parts[i])
                .ok_or_else(|| format!("compat device spec {spec:?} has a bad {what}"))
        };
        let device = DeviceProfile {
            os: parts[0].trim().to_string(),
            os_version: parse_version(parts[1])?,
            arch: parts[2].trim().to_string(),
            ram_mb: num(3, "ram_mb")?,
            free_bytes: num(4, "free_bytes")?,
            display_w: num(5, "width")?,
            display_h: num(6, "height")?,
            touch: match parts[7].trim() {
                "yes" => true,
                "no" => false,
                other => {
                    return Err(format!(
                        "compat device touch wants yes or no, got {other:?}"
                    ))
                }
            },
        };
        device.validate()?;
        Ok(device)
    }

    pub fn line(&self) -> String {
        format!(
            "device: {} {} on {}, {} MB RAM, {} free, {}x{} display{}",
            self.os,
            version_label(self.os_version),
            self.arch,
            self.ram_mb,
            crate::format_bytes(self.free_bytes),
            self.display_w,
            self.display_h,
            if self.touch { ", touch" } else { "" }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRequirements {
    pub app_id: String,
    pub os: String,
    pub min_os_version: (u64, u64, u64),
    pub archs: Vec<String>,
    pub download_bytes: u64,
    pub install_bytes: u64,
    pub min_ram_mb: u64,
    pub min_display_w: u64,
    pub min_display_h: u64,
    pub requires_touch: bool,
}

impl AppRequirements {
    pub fn validate(&self) -> Result<(), String> {
        valid_app_id(&self.app_id)?;
        valid_label(&self.os, "app os")?;
        if self.archs.is_empty() || self.archs.len() > MAX_ARCHS {
            return Err(format!(
                "compat requirements for {:?} name {} arch(s); refusing (1..={MAX_ARCHS})",
                self.app_id,
                self.archs.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for arch in &self.archs {
            valid_label(arch, "arch")?;
            let key = arch.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "compat requirements for {:?} repeat arch {arch:?}; refusing",
                    self.app_id
                ));
            }
            seen.push(key);
        }
        if self.download_bytes > MAX_BYTES || self.install_bytes > MAX_BYTES {
            return Err(format!(
                "compat sizes for {:?} out of bounds; refusing",
                self.app_id
            ));
        }
        if self.install_bytes == 0 {
            return Err(format!(
                "compat install size for {:?} is zero; refusing",
                self.app_id
            ));
        }
        if self.min_ram_mb > MAX_RAM_MB {
            return Err(format!(
                "compat min ram for {:?} out of bounds; refusing",
                self.app_id
            ));
        }
        if self.min_display_w > MAX_DISPLAY_PX || self.min_display_h > MAX_DISPLAY_PX {
            return Err(format!(
                "compat min display for {:?} out of bounds; refusing",
                self.app_id
            ));
        }
        Ok(())
    }

    /// Peak bytes while installing: the downloaded artifact
    /// and the installed copy coexist (same model as the
    /// verified-install disk preflight).
    pub fn peak_bytes(&self) -> u64 {
        self.download_bytes.saturating_add(self.install_bytes)
    }

    /// Spec: `app_id|os|min_version|arch,arch|download|install|min_ram_mb|min_w|min_h|touch`.
    pub fn parse_spec(spec: &str) -> Result<AppRequirements, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 10 {
            return Err(format!(
                "compat requirements spec {spec:?} wants app_id|os|min_version|archs|download|install|min_ram_mb|min_w|min_h|touch"
            ));
        }
        let num = |i: usize, what: &str| -> Result<u64, String> {
            crate::parse_canonical_u64(parts[i])
                .ok_or_else(|| format!("compat requirements spec {spec:?} has a bad {what}"))
        };
        let requirements = AppRequirements {
            app_id: parts[0].trim().to_string(),
            os: parts[1].trim().to_string(),
            min_os_version: parse_version(parts[2])?,
            archs: parts[3]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            download_bytes: num(4, "download bytes")?,
            install_bytes: num(5, "install bytes")?,
            min_ram_mb: num(6, "min ram")?,
            min_display_w: num(7, "min width")?,
            min_display_h: num(8, "min height")?,
            requires_touch: match parts[9].trim() {
                "yes" => true,
                "no" => false,
                other => {
                    return Err(format!(
                        "compat requirements touch wants yes or no, got {other:?}"
                    ))
                }
            },
        };
        requirements.validate()?;
        Ok(requirements)
    }

    pub fn line(&self) -> String {
        format!(
            "{}: {} {}+, arch [{}], download {}, install {} (peak {}), {} MB RAM+, {}x{}+{}",
            self.app_id,
            self.os,
            version_label(self.min_os_version),
            self.archs.join(", "),
            crate::format_bytes(self.download_bytes),
            crate::format_bytes(self.install_bytes),
            crate::format_bytes(self.peak_bytes()),
            self.min_ram_mb,
            self.min_display_w,
            self.min_display_h,
            if self.requires_touch { ", touch" } else { "" }
        )
    }

    /// Compatibility verdict lines against a device. Every
    /// blocker is named with exact numbers; a compatible
    /// verdict is over recorded facts only.
    pub fn check(&self, device: &DeviceProfile) -> Vec<String> {
        let mut blockers: Vec<String> = Vec::new();
        if !self.os.eq_ignore_ascii_case(&device.os) {
            blockers.push(format!(
                "operating system: app wants {}, device records {}",
                self.os, device.os
            ));
        } else if device.os_version < self.min_os_version {
            blockers.push(format!(
                "OS version: app wants {} {} or newer, device records {}",
                self.os,
                version_label(self.min_os_version),
                version_label(device.os_version)
            ));
        }
        if !self
            .archs
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&device.arch))
        {
            blockers.push(format!(
                "architecture: app ships [{}], device records {}",
                self.archs.join(", "),
                device.arch
            ));
        }
        if device.free_bytes < self.peak_bytes() {
            blockers.push(format!(
                "free space: install peak is {} (download {} + installed {}), device records {} free",
                crate::format_bytes(self.peak_bytes()),
                crate::format_bytes(self.download_bytes),
                crate::format_bytes(self.install_bytes),
                crate::format_bytes(device.free_bytes)
            ));
        }
        if device.ram_mb < self.min_ram_mb {
            blockers.push(format!(
                "memory: app wants {} MB RAM, device records {} MB",
                self.min_ram_mb, device.ram_mb
            ));
        }
        if device.display_w < self.min_display_w || device.display_h < self.min_display_h {
            blockers.push(format!(
                "display: app wants {}x{} or larger, device records {}x{}",
                self.min_display_w, self.min_display_h, device.display_w, device.display_h
            ));
        }
        if self.requires_touch && !device.touch {
            blockers.push("touch: app requires touch, device records none".into());
        }
        let mut lines = vec![
            format!("Compatibility check for {}:", self.app_id),
            format!("  {}", self.line()),
            format!("  {}", device.line()),
        ];
        if blockers.is_empty() {
            lines.push(format!(
                "Compatible on recorded facts: download {}, install {}, peak {} against {} free.",
                crate::format_bytes(self.download_bytes),
                crate::format_bytes(self.install_bytes),
                crate::format_bytes(self.peak_bytes()),
                crate::format_bytes(device.free_bytes)
            ));
        } else {
            lines.push(format!(
                "Not compatible: {} blocker(s) on recorded facts.",
                blockers.len()
            ));
            for blocker in blockers {
                lines.push(format!("  blocked: {blocker}"));
            }
        }
        lines.push(
            "Recorded facts only: no device was probed and nothing was downloaded or installed; the verified-install preflight still runs before any download."
                .into(),
        );
        lines
    }

    pub fn is_compatible(&self, device: &DeviceProfile) -> bool {
        self.check(device)
            .iter()
            .any(|l| l.starts_with("Compatible on recorded facts"))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompatBook {
    pub device: Option<DeviceProfile>,
    pub requirements: Vec<AppRequirements>,
}

impl CompatBook {
    pub fn record_device(&mut self, device: DeviceProfile) -> Result<String, String> {
        device.validate()?;
        let line = device.line();
        self.device = Some(device);
        Ok(line)
    }

    pub fn record_requirements(&mut self, requirements: AppRequirements) -> Result<String, String> {
        requirements.validate()?;
        if self
            .requirements
            .iter()
            .any(|r| r.app_id.eq_ignore_ascii_case(&requirements.app_id))
        {
            return Err(format!(
                "compat book already records requirements for {:?}; refusing a duplicate",
                requirements.app_id
            ));
        }
        if self.requirements.len() >= MAX_REQUIREMENTS {
            return Err(format!(
                "compat book already records {MAX_REQUIREMENTS} apps; refusing"
            ));
        }
        let line = requirements.line();
        self.requirements.push(requirements);
        Ok(line)
    }

    pub fn get(&self, app_id: &str) -> Option<&AppRequirements> {
        self.requirements.iter().find(|r| r.app_id == app_id)
    }

    /// Check plan for one app: exact verdict over the
    /// recorded device. Refuses when either side is missing
    /// rather than guessing a device or requirements.
    pub fn check_plan(&self, app_id: &str) -> Result<Vec<String>, String> {
        valid_app_id(app_id)?;
        let requirements = self.get(app_id).ok_or_else(|| {
            format!("no compat requirements recorded for {app_id:?}; refusing to guess them")
        })?;
        let device = self.device.as_ref().ok_or_else(|| {
            "no device profile recorded; refusing to guess this device".to_string()
        })?;
        Ok(requirements.check(device))
    }

    pub fn summary(&self) -> String {
        format!(
            "compat: {} app requirement(s), device {}",
            self.requirements.len(),
            if self.device.is_some() {
                "recorded"
            } else {
                "not recorded"
            }
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        match &self.device {
            Some(device) => lines.push(device.line()),
            None => lines.push("No device profile recorded yet.".into()),
        }
        if self.requirements.is_empty() {
            lines.push("No app requirements recorded yet.".into());
        }
        for requirements in self.requirements.iter().take(max) {
            lines.push(requirements.line());
            if let Some(device) = &self.device {
                lines.push(format!(
                    "  verdict: {}",
                    if requirements.is_compatible(device) {
                        "compatible on recorded facts"
                    } else {
                        "not compatible (see check for blockers)"
                    }
                ));
            }
        }
        lines.push(
            "Recorded facts only: checking downloads and installs nothing and probes no device."
                .into(),
        );
        lines
    }

    pub fn demo() -> CompatBook {
        let mut book = CompatBook::default();
        let _ = book.record_device(DeviceProfile {
            os: "CrabbyOS".into(),
            os_version: (1, 4, 0),
            arch: "x86_64".into(),
            ram_mb: 8192,
            free_bytes: 42_000_000_000,
            display_w: 1920,
            display_h: 1080,
            touch: false,
        });
        let _ = book.record_requirements(AppRequirements {
            app_id: "com.example.photo-editor".into(),
            os: "CrabbyOS".into(),
            min_os_version: (1, 2, 0),
            archs: vec!["x86_64".into(), "aarch64".into()],
            download_bytes: 84_000_000,
            install_bytes: 210_000_000,
            min_ram_mb: 2048,
            min_display_w: 1280,
            min_display_h: 720,
            requires_touch: false,
        });
        let _ = book.record_requirements(AppRequirements {
            app_id: "com.example.field-notes".into(),
            os: "CrabbyOS".into(),
            min_os_version: (2, 0, 0),
            archs: vec!["aarch64".into()],
            download_bytes: 12_000_000,
            install_bytes: 30_000_000,
            min_ram_mb: 1024,
            min_display_w: 800,
            min_display_h: 600,
            requires_touch: true,
        });
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-compat v1\n");
        if let Some(device) = &self.device {
            out.push_str(&format!(
                "device: {}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&device.os),
                version_label(device.os_version),
                esc(&device.arch),
                device.ram_mb,
                device.free_bytes,
                device.display_w,
                device.display_h,
                if device.touch { "yes" } else { "no" }
            ));
        }
        for r in &self.requirements {
            out.push_str(&format!(
                "app: {}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&r.app_id),
                esc(&r.os),
                version_label(r.min_os_version),
                r.archs.iter().map(|a| esc(a)).collect::<Vec<_>>().join(","),
                r.download_bytes,
                r.install_bytes,
                r.min_ram_mb,
                r.min_display_w,
                r.min_display_h,
                if r.requires_touch { "yes" } else { "no" }
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<CompatBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-compat v1") {
            return Err("compat file has an unknown header".into());
        }
        let mut book = CompatBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("device: ") {
                if book.device.is_some() {
                    return Err("compat file records two device profiles; refusing".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 8 {
                    return Err(format!("compat device record {line:?} is malformed"));
                }
                let spec = format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}",
                    unesc(parts[0])?,
                    parts[1],
                    unesc(parts[2])?,
                    parts[3],
                    parts[4],
                    parts[5],
                    parts[6],
                    parts[7]
                );
                book.record_device(DeviceProfile::parse_spec(&spec)?)?;
            } else if let Some(rest) = line.strip_prefix("app: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 10 {
                    return Err(format!("compat app record {line:?} is malformed"));
                }
                let archs = parts[3]
                    .split(',')
                    .map(unesc)
                    .collect::<Result<Vec<_>, _>>()?
                    .join(",");
                let spec = format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    unesc(parts[0])?,
                    unesc(parts[1])?,
                    parts[2],
                    archs,
                    parts[4],
                    parts[5],
                    parts[6],
                    parts[7],
                    parts[8],
                    parts[9]
                );
                book.record_requirements(AppRequirements::parse_spec(&spec)?)?;
            } else {
                return Err(format!("compat file has an unknown record {line:?}"));
            }
        }
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, true)
}

pub fn compat_path(home: &Path) -> PathBuf {
    home.join(COMPAT_FILE)
}

pub fn load_compat(home: &Path) -> Result<Option<CompatBook>, String> {
    let path = compat_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "compat {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_COMPAT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_COMPAT_BYTES {
        return Err(format!("compat file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("compat file {} is not UTF-8", path.display()))?;
    CompatBook::decode(&text).map(Some)
}

pub fn save_compat(home: &Path, book: &CompatBook) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = compat_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "compat {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".compat.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(home) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_name_exact_blockers_and_sizes() {
        let book = CompatBook::demo();
        let ok = book
            .check_plan("com.example.photo-editor")
            .unwrap()
            .join("\n");
        assert!(ok.contains("Compatible on recorded facts"), "{ok}");
        assert!(ok.contains("peak"), "{ok}");
        let blocked = book
            .check_plan("com.example.field-notes")
            .unwrap()
            .join("\n");
        assert!(
            blocked.contains("Not compatible: 3 blocker(s)"),
            "{blocked}"
        );
        assert!(blocked.contains("OS version"), "{blocked}");
        assert!(blocked.contains("architecture"), "{blocked}");
        assert!(blocked.contains("touch"), "{blocked}");
    }

    #[test]
    fn missing_sides_duplicates_and_bounds_refuse() {
        let mut book = CompatBook::default();
        assert!(book.check_plan("com.example.x").is_err());
        let requirements =
            AppRequirements::parse_spec("com.example.x|CrabbyOS|1.0|x86_64|100|200|512|800|600|no")
                .unwrap();
        book.record_requirements(requirements.clone()).unwrap();
        assert!(book.record_requirements(requirements).is_err());
        assert!(book.check_plan("com.example.x").is_err(), "no device yet");
        assert!(AppRequirements::parse_spec(
            "com.example.x|CrabbyOS|1.0|x86_64|100|0|512|800|600|no"
        )
        .is_err());
        assert!(DeviceProfile::parse_spec("CrabbyOS|1.0|x86_64|0|100|800|600|no").is_err());
        assert!(parse_version("1.x").is_err());
    }

    #[test]
    fn parse_spec_round_trip() {
        let device =
            DeviceProfile::parse_spec("CrabbyOS|1.4|x86_64|8192|42000000000|1920|1080|yes")
                .unwrap();
        assert!(device.touch);
        assert_eq!(device.os_version, (1, 4, 0));
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = CompatBook::demo();
        assert_eq!(CompatBook::decode(&book.encode()).unwrap(), book);
        assert!(CompatBook::decode("nope\n").is_err());
        assert!(CompatBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-store-compat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_compat(&dir).unwrap(), None);
        save_compat(&dir, &book).unwrap();
        assert_eq!(load_compat(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(compat_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(compat_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, compat_path(&dir)).unwrap();
            assert!(load_compat(&dir).is_err());
            assert!(save_compat(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
