//! Exercise the Archive application's public create/open/extract path for ZIP.

use crabby_archive::{
    create_archive, ArchiveDoc, ArchiveFormat, ArchiveKind, CompressionLevel, CreateFormat,
    CreateItem, CreateSpec, Overwrite,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

struct ExtractDir(PathBuf);

impl ExtractDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("crabby-zip-1041-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory {}: {err}", path.display()),
            }
        }
    }
}

impl Drop for ExtractDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Vec<CreateItem> {
    fn entry(name: impl Into<String>, data: Vec<u8>, is_dir: bool) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data,
            is_dir,
            modified_unix: None,
        }
    }

    vec![
        entry("資料/", vec![], true),
        entry("資料/empty folder/", vec![], true),
        entry("資料/ø-🚀.txt", b"multibyte filename".to_vec(), false),
        entry(
            "two spaces  here.txt",
            b"repeated body for a deflated entry\n".repeat(32),
            false,
        ),
        entry(
            // A 240-byte basename: long, but within the 255-byte component limit.
            format!("nested/second level/{}.bin", "x".repeat(236)),
            (0..=u8::MAX).collect(),
            false,
        ),
        entry("nested/second level/zero bytes.bin", vec![], false),
    ]
}

fn create_zip(level: CompressionLevel, items: &[CreateItem]) -> Vec<u8> {
    create_archive(
        CreateSpec {
            format: CreateFormat::Zip,
            level,
        },
        items,
    )
    .unwrap_or_else(|err| panic!("create {level:?} ZIP: {err}"))
}

#[test]
fn edge_filenames_and_payloads_round_trip() {
    for level in [
        CompressionLevel::Store,
        CompressionLevel::Fast,
        CompressionLevel::Normal,
        CompressionLevel::Maximum,
    ] {
        for reverse in [false, true] {
            let case = format!("{level:?}, reverse input order: {reverse}");
            let mut items = fixture();
            if reverse {
                items.reverse();
            }
            let original_file_count = items.iter().filter(|item| !item.is_dir).count();
            let original_size = items.iter().map(|item| item.data.len() as u64).sum::<u64>();
            let bytes = create_zip(level, &items);
            let doc = ArchiveDoc::open_bytes("edge-filenames.zip".into(), bytes)
                .unwrap_or_else(|err| panic!("open ZIP ({case}): {err}"));
            assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Zip), "{case}");
            assert_eq!(doc.entries.len(), items.len(), "{case}");
            let listed: BTreeMap<_, _> = doc
                .entries
                .iter()
                .map(|row| (row.name.as_str(), row))
                .collect();
            assert_eq!(listed.len(), items.len(), "duplicate ZIP entries ({case})");

            let dest = ExtractDir::new();
            let extracted = doc
                .extract_all(&dest.0, Overwrite::Fail)
                .unwrap_or_else(|err| panic!("extract ZIP ({case}): {err}"));
            assert!(extracted.skipped.is_empty(), "{case}");
            assert_eq!(extracted.written.len(), original_file_count, "{case}");
            assert_eq!(extracted.bytes_written, original_size, "{case}");

            for original in &items {
                let name = &original.archive_name;
                let row = listed
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("exact filename {name:?} missing in ZIP ({case})"));
                assert_eq!(
                    row.is_dir, original.is_dir,
                    "entry type for {name:?} ({case})"
                );
                assert_eq!(
                    row.size,
                    original.data.len() as u64,
                    "size for {name:?} ({case})"
                );
                let path = dest.0.join(name);
                if original.is_dir {
                    assert!(path.is_dir(), "missing directory {name:?} ({case})");
                    continue;
                }
                let in_memory = doc
                    .read_entry(row.index)
                    .unwrap_or_else(|err| panic!("read {name:?} from ZIP ({case}): {err}"));
                assert_eq!(
                    in_memory, original.data,
                    "archive bytes for {name:?} ({case})"
                );
                let on_disk = fs::read(&path)
                    .unwrap_or_else(|err| panic!("read extracted {name:?} ({case}): {err}"));
                assert_eq!(
                    on_disk, original.data,
                    "extracted bytes for {name:?} ({case})"
                );
            }

            // The regular payload forces both ZIP storage paths to be covered.
            assert_eq!(
                listed["two spaces  here.txt"].method,
                if level == CompressionLevel::Store {
                    "Stored"
                } else {
                    "Deflate"
                },
                "compression method ({case})",
            );
        }
    }
}

#[test]
fn incomplete_edge_filename_zips_return_an_error() {
    for level in [CompressionLevel::Store, CompressionLevel::Normal] {
        let bytes = create_zip(level, &fixture());
        let doc = ArchiveDoc::open_bytes("edge-filenames.zip".into(), bytes.clone())
            .unwrap_or_else(|err| panic!("open complete {level:?} ZIP: {err}"));
        assert_eq!(doc.entries.len(), 6, "complete {level:?} ZIP");
        // The writer puts the ZIP end record last, with no trailing comment.
        for cut in 0..bytes.len() {
            let result = ArchiveDoc::open_bytes("edge-filenames.zip".into(), bytes[..cut].to_vec());
            assert!(
                result.is_err(),
                "opened {level:?} ZIP at {cut}/{} bytes",
                bytes.len()
            );
        }
    }
}
