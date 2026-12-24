//! Slides animation and triggers (Leap-43): recorded
//! per-object animations with on-click / with-previous /
//! after-previous triggers, a timing/order audit and a
//! preview timeline plan, shared by the Slides panel, the
//! `--slide-animation` CLI and the `slide_animation` /
//! `_record` agent verbs.
//!
//! Honest scope: recorded editor model only. Nothing is
//! played or exported; the timeline is a plan over the
//! recorded timings. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';') {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16).map_err(|_| format!("bad escape %{hex} in file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "file is not UTF-8".to_string())
}

pub const EFFECTS: [&str; 6] = ["appear", "fade", "fly-in", "zoom", "spin", "wipe"];
pub const TRIGGERS: [&str; 3] = ["on-click", "with-previous", "after-previous"];
pub const MAX_SLIDE: u64 = 10_000;
pub const MAX_MS: u64 = 600_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideAnimation {
    pub slide: u64,
    pub object: String,
    pub effect: String,
    pub trigger: String,
    pub start_ms: u64,
    pub duration_ms: u64,
    pub order: u64,
}
impl SlideAnimation {
    pub fn validate(&self) -> Result<(), String> {
        if self.slide == 0 || self.slide > MAX_SLIDE {
            return Err(format!(
                "animation slide {} wants 1..={MAX_SLIDE}; refusing",
                self.slide
            ));
        }
        valid_text(&self.object, "animation object", 80)?;
        if !EFFECTS.contains(&self.effect.as_str()) {
            return Err(format!(
                "animation effect {:?} wants one of {}; refusing",
                self.effect,
                EFFECTS.join("|")
            ));
        }
        if !TRIGGERS.contains(&self.trigger.as_str()) {
            return Err(format!(
                "animation trigger {:?} wants one of {}; refusing",
                self.trigger,
                TRIGGERS.join("|")
            ));
        }
        if self.start_ms > MAX_MS || self.duration_ms > MAX_MS {
            return Err("animation timing over 600000 ms; refusing".into());
        }
        if self.effect == "appear" && self.duration_ms != 0 {
            return Err(format!(
                "animation {:?} appear must have 0 ms duration; refusing",
                self.object
            ));
        }
        if self.effect != "appear" && self.duration_ms == 0 {
            return Err(format!(
                "animation {:?} {} needs a positive duration; refusing",
                self.object, self.effect
            ));
        }
        if self.order == 0 || self.order > 1000 {
            return Err(format!(
                "animation order {} wants 1..=1000; refusing",
                self.order
            ));
        }
        Ok(())
    }
    /// Spec: `slide|object|effect|trigger|start-ms|duration-ms|order`.
    pub fn parse_spec(spec: &str) -> Result<SlideAnimation, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "animation spec {spec:?} wants slide|object|effect|trigger|start-ms|duration-ms|order"
            ));
        }
        let animation = SlideAnimation {
            slide: num(parts[0], "animation slide")?,
            object: parts[1].trim().into(),
            effect: parts[2].trim().into(),
            trigger: parts[3].trim().into(),
            start_ms: num(parts[4], "animation start-ms")?,
            duration_ms: num(parts[5], "animation duration-ms")?,
            order: num(parts[6], "animation order")?,
        };
        animation.validate()?;
        Ok(animation)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.slide,
            self.object,
            self.effect,
            self.trigger,
            self.start_ms,
            self.duration_ms,
            self.order
        )
    }
    pub fn line(&self) -> String {
        format!(
            "slide {} #{} {:?} {} {} at {} ms for {} ms",
            self.slide,
            self.order,
            self.object,
            self.effect,
            self.trigger,
            self.start_ms,
            self.duration_ms
        )
    }
    pub fn end_ms(&self) -> u64 {
        self.start_ms + self.duration_ms
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideAnimationBook {
    pub deck: String,
    pub slide_count: u64,
    pub animations: Vec<SlideAnimation>,
}
impl Default for SlideAnimationBook {
    fn default() -> Self {
        SlideAnimationBook {
            deck: "deck".into(),
            slide_count: 1,
            animations: Vec::new(),
        }
    }
}
impl SlideAnimationBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "animation deck", 120)?;
        if self.slide_count == 0 || self.slide_count > MAX_SLIDE {
            return Err(format!(
                "animation slide count {} wants 1..={MAX_SLIDE}; refusing",
                self.slide_count
            ));
        }
        if self.animations.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} animations; refusing"));
        }
        for (i, animation) in self.animations.iter().enumerate() {
            animation.validate()?;
            if self.animations[..i].iter().any(|a| {
                a.slide == animation.slide
                    && a.object.eq_ignore_ascii_case(&animation.object)
                    && a.order == animation.order
            }) {
                return Err(format!(
                    "animation {:?} on slide {} order {} is recorded twice; refusing",
                    animation.object, animation.slide, animation.order
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.deck.clone(), self.slide_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<SlideAnimationBook, String> {
        if parts.len() != 2 {
            return Err("slide animation book record is malformed".into());
        }
        Ok(SlideAnimationBook {
            deck: parts[0].clone(),
            slide_count: num(&parts[1], "animation slide count")?,
            animations: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.animations.iter().map(|a| a.spec()).collect()
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let animation = SlideAnimation::parse_spec(spec)?;
        if self.animations.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} animations; refusing"));
        }
        if self.animations.iter().any(|a| {
            a.slide == animation.slide
                && a.object.eq_ignore_ascii_case(&animation.object)
                && a.order == animation.order
        }) {
            return Err(format!(
                "animation {:?} on slide {} order {} already recorded; refusing duplicate",
                animation.object, animation.slide, animation.order
            ));
        }
        let line = animation.line();
        self.animations.push(animation);
        Ok(line)
    }
    /// Header: slide count; animations:
    /// `slide|object|effect|trigger|start|duration|order;...`.
    pub fn parse_spec(
        deck: &str,
        header: &str,
        animations: &str,
    ) -> Result<SlideAnimationBook, String> {
        let mut book = SlideAnimationBook {
            deck: deck.trim().into(),
            ..SlideAnimationBook::default()
        };
        if !header.trim().is_empty() {
            book.slide_count = num(header, "animation slide count")?;
        }
        for part in animations.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one animation, or
    /// `retime:<slide>:<object>:<start-ms>:<duration-ms>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("retime:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 4 {
                return Err(
                    "animation retime wants retime:<slide>:<object>:<start-ms>:<duration-ms>"
                        .into(),
                );
            }
            let slide = num(parts[0], "animation slide")?;
            let start_ms = num(parts[2], "animation start-ms")?;
            let duration_ms = num(parts[3], "animation duration-ms")?;
            let animation = self
                .animations
                .iter_mut()
                .find(|a| a.slide == slide && a.object.eq_ignore_ascii_case(parts[1].trim()))
                .ok_or_else(|| {
                    format!(
                        "animation {:?} on slide {slide} is not recorded; refusing",
                        parts[1]
                    )
                })?;
            let mut candidate = animation.clone();
            candidate.start_ms = start_ms;
            candidate.duration_ms = duration_ms;
            candidate.validate()?;
            *animation = candidate;
            let line = animation.line();
            self.validate()?;
            return Ok(vec![
                format!("Retimed {line} in deck {:?}.", self.deck),
                "Editor model only: nothing was played or exported.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in deck {:?}.", self.deck),
            "Editor model only: nothing was played or exported.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&SlideAnimation> {
        let mut animations: Vec<&SlideAnimation> = self.animations.iter().collect();
        animations.sort_by_key(|a| (a.slide, a.order));
        animations
    }
    /// Timing/order audit: orphan triggers, click delays,
    /// duplicate order, beyond-deck slides, long effects.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.animations.is_empty() {
            lines.push("empty: no slide animations recorded".into());
        }
        let ordered = self.ordered();
        for (i, a) in ordered.iter().enumerate() {
            if a.slide > self.slide_count {
                lines.push(format!(
                    "beyond-deck: animation {:?} is on slide {} of a {}-slide deck",
                    a.object, a.slide, self.slide_count
                ));
            }
            let first_on_slide = !ordered[..i].iter().any(|b| b.slide == a.slide);
            if first_on_slide && a.trigger != "on-click" {
                lines.push(format!(
                    "orphan-trigger: {:?} on slide {} is {} with no previous animation",
                    a.object, a.slide, a.trigger
                ));
            }
            if a.trigger == "on-click" && a.start_ms > 0 {
                lines.push(format!(
                    "click-delay: {:?} on slide {} waits {} ms after its click",
                    a.object, a.slide, a.start_ms
                ));
            }
            if a.duration_ms > 10_000 {
                lines.push(format!(
                    "long-effect: {:?} on slide {} runs {} ms",
                    a.object, a.slide, a.duration_ms
                ));
            }
            for b in &ordered[i + 1..] {
                if a.slide == b.slide && a.order == b.order {
                    lines.push(format!(
                        "duplicate-order: {:?} and {:?} share order {} on slide {}",
                        a.object, b.object, a.order, a.slide
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Animation audit clean: {} animation(s) over {} slide(s).",
                self.animations.len(),
                self.slide_count
            ));
        }
        lines
    }
    /// Preview timeline: click steps per slide and the
    /// recorded end time. A plan, never a playback.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Preview timeline for deck {:?} ({} slide(s)):",
            self.deck, self.slide_count
        )];
        let mut current_slide = 0;
        let mut click_step = 0u64;
        for a in self.ordered() {
            if a.slide != current_slide {
                current_slide = a.slide;
                click_step = 0;
                lines.push(format!("  slide {}:", a.slide));
            }
            if a.trigger == "on-click" {
                click_step += 1;
            }
            lines.push(format!(
                "    click {}: {:?} {} {}..{} ms",
                click_step.max(1),
                a.object,
                a.effect,
                a.start_ms,
                a.end_ms()
            ));
        }
        let total = self
            .animations
            .iter()
            .map(|a| a.end_ms())
            .max()
            .unwrap_or(0);
        lines.push(format!(
            "Plan only: latest recorded end {total} ms; nothing was played or exported."
        ));
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "slide animation: {:?}, {} slide(s), {} animation(s)",
            self.deck,
            self.slide_count,
            self.animations.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|a| format!("  {}", a.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded editor model only: nothing was played or exported.".into());
        lines
    }
    pub fn demo() -> SlideAnimationBook {
        SlideAnimationBook::parse_spec(
            "Q1 Review",
            "3",
            "1|Title|fade|on-click|0|600|1;1|Chart|zoom|with-previous|200|800|2;\
             2|Bullets|fly-in|after-previous|0|500|1;2|Logo|spin|on-click|1500|12000|1",
        )
        .expect("demo slide animation book is valid")
    }
}

impl SlideAnimationBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-slide-animation v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for spec in self.entry_specs() {
            out.push_str(&format!("entry: {}\n", esc(&spec)));
        }
        out
    }
    pub fn decode(text: &str) -> Result<SlideAnimationBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-slide-animation v1") {
            return Err("slide-animation file has an unknown header".into());
        }
        let mut book: Option<SlideAnimationBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("slide-animation file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(SlideAnimationBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("slide-animation entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "slide-animation file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("slide-animation file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const SLIDE_ANIMATION_FILE: &str = "slide-animation.txt";
pub fn slide_animation_path(dir: &Path) -> PathBuf {
    dir.join(SLIDE_ANIMATION_FILE)
}
pub fn load_slide_animation(dir: &Path) -> Result<Option<SlideAnimationBook>, String> {
    let path = slide_animation_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "slide-animation {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "slide-animation file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("slide-animation file {} is not UTF-8", path.display()))?;
    SlideAnimationBook::decode(&text).map(Some)
}
pub fn save_slide_animation(dir: &Path, book: &SlideAnimationBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = slide_animation_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "slide-animation {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".slide-animation.tmp-{}-{}",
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
            if let Ok(d) = fs::File::open(dir) {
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
    fn demo_audit_and_plan() {
        let book = SlideAnimationBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("orphan-trigger:"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(SlideAnimationBook::parse_spec("D", "3", "1|A|wild|on-click|0|100|1").is_err());
        assert!(SlideAnimationBook::parse_spec("D", "3", "1|A|appear|on-click|0|100|1").is_err());
        assert!(SlideAnimationBook::parse_spec("D", "3", "1|A|fade|whenever|0|100|1").is_err());
        let mut book = SlideAnimationBook::demo();
        assert!(
            book.apply_record("1|Title|fade|on-click|0|600|1").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("retime:9:Nope:0:100").is_err());
        book.apply_record("retime:2:Logo:0:900").unwrap();
        assert!(!book.findings().join("\n").contains("long-effect: \"Logo\""));
        assert!(book.plan().join("\n").contains("click 1: \"Title\""));
        let beyond = SlideAnimationBook::parse_spec("D", "3", "5|A|appear|on-click|0|0|1").unwrap();
        assert!(beyond.findings().join("\n").contains("beyond-deck:"));
        assert!(
            SlideAnimationBook::parse_spec("password=x", "3", "1|A|fade|on-click|0|100|1").is_err()
        );
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SlideAnimationBook::demo();
        assert_eq!(SlideAnimationBook::decode(&book.encode()).unwrap(), book);
        assert!(SlideAnimationBook::decode("nope\n").is_err());
        assert!(SlideAnimationBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-slide-animation-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_slide_animation(&dir).unwrap(), None);
        save_slide_animation(&dir, &book).unwrap();
        assert_eq!(load_slide_animation(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(slide_animation_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(slide_animation_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, slide_animation_path(&dir)).unwrap();
            assert!(load_slide_animation(&dir).is_err());
            assert!(save_slide_animation(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
