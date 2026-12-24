//! Live tail/follow for plain log files: poll-based append reader.
//! Detects truncation/rotation (file shrank, or inode changed on
//! Unix) and restarts from the beginning, labelled via `rotated`.
//! Partial last lines are held until their newline arrives, so an
//! event is never emitted half-written. Read-only: never writes to
//! or truncates the followed file.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::{parse_log_text, Event};

pub struct TailWatcher {
    path: PathBuf,
    source_id: String,
    offset: u64,
    inode: Option<u64>,
    // Held as bytes: a multi-byte UTF-8 sequence split across
    // polls must decode whole, never as replacement chars.
    partial: Vec<u8>,
    next_id: u64,
}

#[derive(Debug, Default)]
pub struct TailBatch {
    pub events: Vec<Event>,
    /// True when rotation/truncation was detected this poll.
    pub rotated: bool,
}

fn inode_of(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

impl TailWatcher {
    /// Start following at end-of-file (only new lines), or from the
    /// start when `from_start` is set.
    pub fn open(path: &Path, source_id: &str, from_start: bool) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot follow {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "cannot follow {}: not a regular file",
                path.display()
            ));
        }
        Ok(TailWatcher {
            path: path.to_path_buf(),
            source_id: source_id.to_string(),
            offset: if from_start { 0 } else { meta.len() },
            inode: inode_of(path),
            partial: Vec::new(),
            next_id: 1,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read any appended complete lines. Missing file (mid-rotation)
    /// is an empty batch, not an error; other IO errors surface.
    pub fn poll(&mut self) -> Result<TailBatch, String> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TailBatch::default()),
            Err(e) => return Err(format!("cannot stat {}: {e}", self.path.display())),
        };
        if !meta.is_file() {
            return Err(format!(
                "cannot follow {}: not a regular file",
                self.path.display()
            ));
        }
        let mut rotated = false;
        let inode = inode_of(&self.path);
        if meta.len() < self.offset || (self.inode.is_some() && inode != self.inode) {
            // Truncated or replaced: start over, drop held partial.
            self.offset = 0;
            self.partial.clear();
            rotated = true;
        }
        self.inode = inode;
        if meta.len() == self.offset {
            return Ok(TailBatch {
                events: Vec::new(),
                rotated,
            });
        }
        // Open nonblocking + fstat: a FIFO swapped in after the
        // metadata check must not block the poll.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // O_NONBLOCK raw value (no libc dep): Linux/Android
            // 0o4000, macOS/BSD 0x0004. The Linux value is
            // O_EXCL on macOS, so a FIFO would block the open.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let nonblock = 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let nonblock = 0x0004;
            opts.custom_flags(nonblock);
        }
        let mut f = opts
            .open(&self.path)
            .map_err(|e| format!("cannot open {}: {e}", self.path.display()))?;
        match f.metadata() {
            Ok(m) if m.is_file() => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if self.inode.is_some() && Some(m.ino()) != self.inode {
                        // Swapped between stat and open: treat as
                        // rotation and re-read from the start.
                        self.offset = 0;
                        self.partial.clear();
                        rotated = true;
                        self.inode = Some(m.ino());
                    }
                }
            }
            _ => {
                return Err(format!(
                    "cannot follow {}: not a regular file",
                    self.path.display()
                ))
            }
        }
        f.seek(SeekFrom::Start(self.offset))
            .map_err(|e| format!("cannot seek {}: {e}", self.path.display()))?;
        // Bounded per poll: a burst/rotation to a huge file is
        // drained over successive polls, never one giant read.
        const MAX_POLL_BYTES: u64 = 1024 * 1024;
        const MAX_PARTIAL: usize = 64 * 1024;
        let mut buf = Vec::new();
        f.take(MAX_POLL_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", self.path.display()))?;
        self.offset += buf.len() as u64;
        let mut data = std::mem::take(&mut self.partial);
        data.extend_from_slice(&buf);
        let (complete_bytes, mut rest) = match data.iter().rposition(|b| *b == b'\n') {
            Some(i) => (data[..=i].to_vec(), data[i + 1..].to_vec()),
            None => (Vec::new(), data),
        };
        let mut complete = String::from_utf8_lossy(&complete_bytes).into_owned();
        // A never-terminated line must not grow without bound across
        // polls: flush MAX_PARTIAL-sized chunks as events and retain
        // at most MAX_PARTIAL bytes of partial line. Cuts back off
        // UTF-8 continuation bytes so a sequence is never split.
        while rest.len() > MAX_PARTIAL {
            let mut cut = MAX_PARTIAL;
            while cut > 0 && (rest[cut] & 0xc0) == 0x80 {
                cut -= 1;
            }
            if cut == 0 {
                break;
            }
            complete.push_str(&String::from_utf8_lossy(&rest[..cut]));
            complete.push('\n');
            rest = rest[cut..].to_vec();
        }
        self.partial = rest;
        let mut events = parse_log_text(&complete, &self.source_id);
        for e in &mut events {
            e.id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
        }
        Ok(TailBatch { events, rotated })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-{}-{name}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn append_partial_and_rotation() {
        let p = tmp("a");
        std::fs::write(&p, "Jan  1 00:00:01 host sshd[1]: first\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", false).unwrap();
        assert!(w.poll().unwrap().events.is_empty(), "starts at EOF");

        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "Jan  1 00:00:02 host sshd[1]: second error").unwrap();
        write!(f, "Jan  1 00:00:03 host sshd[1]: partial").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("second"));
        assert!(!b.rotated);

        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, " completed").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("partial completed"));

        // Truncation = rotation restart.
        std::fs::write(&p, "Jan  1 00:00:04 host sshd[1]: after rotate\n").unwrap();
        let b = w.poll().unwrap();
        assert!(b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("after rotate"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn partial_line_is_bounded() {
        let p = tmp("c");
        std::fs::write(&p, "x".repeat(200_000)).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert!(!b.events.is_empty(), "oversized partial flushed, not held");
        assert!(b.events.iter().all(|e| e.message.len() <= 64 * 1024 + 64));
        assert!(w.partial.len() <= 64 * 1024);
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_refused() {
        let p = tmp("fifo");
        let _ = std::fs::remove_file(&p);
        let ok = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert!(TailWatcher::open(&p, "file:test", true).is_err());
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn missing_file_is_empty_batch() {
        let p = tmp("b");
        std::fs::write(&p, "x\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        std::fs::remove_file(&p).unwrap();
        assert!(w.poll().unwrap().events.is_empty());
    }
}

#[cfg(test)]
mod chunk3_tail_tests {
    use super::*;
    use std::io::Write as _;
    #[test]
    fn partial_line_never_grows_across_polls() {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-partial-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, "x".repeat(200_000)).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        assert!(!b.events.is_empty());
        // Append another huge unterminated chunk; still bounded.
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all("y".repeat(200_000).as_bytes()).unwrap();
        drop(f);
        let _ = w.poll().unwrap();
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        let _ = std::fs::remove_file(&p);
    }
}

#[cfg(test)]
mod proof132_tail_tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn proof132_utf8_split_across_polls() {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-utf8-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, b"").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        // 'é' = 0xC3 0xA9 split across two polls must decode as é,
        // never as replacement chars minted from half a sequence.
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"caf\xc3").unwrap();
        drop(f);
        assert!(w.poll().unwrap().events.is_empty());
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"\xa9 open\n").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(
            b.events[0].message.contains("café open"),
            "{}",
            b.events[0].message
        );
        assert!(
            !b.events[0].message.contains('\u{fffd}'),
            "{}",
            b.events[0].message
        );
        let _ = std::fs::remove_file(&p);
    }
}
