//! Bounded whole-file reads for media inputs.
//!
//! Several decoders/extractors need a whole file in memory.
//! Reading an unbounded file is a memory DoS from a planted
//! or corrupt giant file, and opening a FIFO/device can block
//! or stream forever, so every whole-file read here:
//!
//! - refuses non-regular files (checked via metadata *before*
//!   opening, so a FIFO is never opened and cannot block),
//! - refuses files whose metadata length exceeds the cap
//!   before allocating/reading, and
//! - still reads through `take(cap + 1)` so a file that grows
//!   between the metadata check and the read is caught too.
//!
//! Caps are generous for real media: 1 GiB for audio files
//! decoded from an in-memory image, 4 GiB for video files
//! demuxed from an in-memory image, 16 MiB for subtitle
//! sidecars. Streaming paths (WAV) are not capped here.

use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

/// Whole-file cap for audio decoded from an in-memory image
/// (FLAC/MP3/Ogg/ADTS/AIFF/ALAC/MP4-AAC branches).
pub const MAX_AUDIO_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Whole-file cap for video demuxed from an in-memory image
/// (AVI/MP4/Matroska) and embedded-subtitle extraction.
pub const MAX_VIDEO_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Whole-file cap for subtitle sidecars (SRT/WebVTT/ASS).
pub const MAX_SUBTITLE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Path for an error message: control characters (a planted
/// filename can carry newlines) must not forge log lines.
fn safe_path(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// The honest over-cap error returned by the capped reads.
pub fn too_large(path: &Path, len: u64, cap: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} is too large to load into memory ({len} bytes exceeds {cap} byte cap)",
            safe_path(path)
        ),
    )
}

fn not_regular(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} is not a regular file; refusing to read it",
            safe_path(path)
        ),
    )
}

/// Refuse non-regular files before opening them: opening a
/// FIFO for reading blocks until a writer appears, and a
/// device can stream without end. Symlinks to regular files
/// are fine (`metadata` follows them). Returns the length.
pub fn regular_file_len(path: &Path) -> io::Result<u64> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(not_regular(path));
    }
    Ok(meta.len())
}

/// Open `path` after the regular-file check, re-checking the
/// opened handle in case the path was swapped in between.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    regular_file_len(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // O_NONBLOCK closes the metadata/open race on Unix (same
    // guard as crabby-pdf's capped read): if the path was
    // swapped for a FIFO after the metadata check, the open
    // returns instead of blocking until a writer appears,
    // and the fstat below refuses it. Harmless for regular
    // files, which never block on read.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(0o4000);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(0x0004);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular(path));
    }
    Ok(file)
}

/// Read an already-open regular file from its current
/// position, capped at `cap` bytes. The metadata length is
/// checked first (when reading from the start it is the
/// whole file); `take(cap + 1)` catches growth after that.
pub fn read_open_file_capped(file: &mut File, path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(not_regular(path));
    }
    // The cap applies to the bytes this call would read
    // (from the current position), not the whole file: a
    // caller that seeked near the end of a large file is
    // not refused for bytes it never asked for.
    let pos = file.stream_position()?;
    let remaining = meta.len().saturating_sub(pos);
    if remaining > cap {
        return Err(too_large(path, remaining, cap));
    }
    let mut buf = Vec::new();
    // saturating: cap == u64::MAX must not overflow (panic
    // in debug, take(0) false-empty in release).
    file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(too_large(path, buf.len() as u64, cap));
    }
    Ok(buf)
}

/// Read a whole regular file, capped at `cap` bytes.
pub fn read_file_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let len = regular_file_len(path)?;
    if len > cap {
        return Err(too_large(path, len, cap));
    }
    let mut file = open_regular_file(path)?;
    read_open_file_capped(&mut file, path, cap)
}

/// Read a whole regular text file, capped at `cap` bytes.
pub fn read_text_capped(path: &Path, cap: u64) -> io::Result<String> {
    let bytes = read_file_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-bounded-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn capped_read_accepts_at_cap_and_rejects_over() {
        let dir = temp_dir("cap");
        let path = dir.join("data.bin");
        std::fs::write(&path, b"12345678").unwrap();
        assert_eq!(read_file_capped(&path, 8).unwrap(), b"12345678");
        let err = read_file_capped(&path, 7).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
        assert!(err.to_string().contains("7 byte cap"), "{err}");
        // Sparse oversized file: rejected from metadata,
        // without reading gigabytes into memory.
        let sparse = dir.join("sparse.bin");
        let f = File::create(&sparse).unwrap();
        f.set_len(MAX_VIDEO_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = read_file_capped(&sparse, MAX_VIDEO_FILE_BYTES).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capped_read_refuses_non_regular_files() {
        let dir = temp_dir("nonregular");
        // A directory is not a regular file.
        assert!(read_file_capped(&dir, 1024).is_err());
        assert!(open_regular_file(&dir).is_err());
        #[cfg(unix)]
        {
            // A FIFO must be refused from metadata, never
            // opened (opening would block for a writer).
            let fifo = dir.join("pipe");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let err = read_file_capped(&fifo, 1024).unwrap_err();
            assert!(err.to_string().contains("not a regular file"), "{err}");
            // A symlink to a regular file still reads.
            let real = dir.join("real.bin");
            std::fs::write(&real, b"data").unwrap();
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(read_file_capped(&link, 1024).unwrap(), b"data");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "crabby-media-bounded-proof19-{}-{name}",
            std::process::id()
        ));
        let mut f = File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }

    #[test]
    fn proof19_cap_u64_max_does_not_overflow() {
        let path = temp_file("maxcap", b"hello");
        assert_eq!(read_file_capped(&path, u64::MAX).unwrap(), b"hello");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn proof19_open_file_cap_applies_to_remaining_bytes() {
        let path = temp_file("seeked", b"0123456789");
        let mut f = open_regular_file(&path).unwrap();
        f.seek(SeekFrom::Start(8)).unwrap();
        assert_eq!(read_open_file_capped(&mut f, &path, 2).unwrap(), b"89");
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_error_path_cannot_forge_log_lines() {
        let err = too_large(Path::new("/tmp/a\nFORGED ok"), 10, 1);
        assert!(!err.to_string().contains('\n'), "{err}");
        assert!(err.to_string().contains("FORGED"));
    }
}
