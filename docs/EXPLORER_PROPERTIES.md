# Explorer Properties service (`crates/core/src/properties.rs`)

The writable half of Explorer's Properties dialog. Read-only
metadata extraction already lived in `preview.rs`; this module
adds everything the General/Details tabs need to *change* things,
plus the snapshots those tabs render. Pure `std`, no new
dependencies, no telemetry.

## Snapshots (General tab)

- `properties_for` / `properties_for_with_options`: name, kind,
  location, extension, size (bounded recursive folder totals with
  file/folder/link counts and an honest `truncated` flag),
  size-on-disk, created/modified/accessed, read-only/hidden,
  symlink target + broken flag, and on Unix mode (numeric +
  symbolic), owner uid/gid, hard-link count, inode/device.
  Platform fields are `None` where the OS does not expose them.
- `selection_properties`: multi-selection aggregate — counts,
  total bytes/on-disk, deepest common parent, read-only/hidden
  counts, tri-state mode aggregate (from `permissions`), modified
  range, extension histogram.
- `format_properties_text` / `format_selection_text`: plain-text
  rendering for the details pane and "copy properties".

## Attributes editor

`apply_attribute_edits(paths, AttributeEdit)` applies read-only,
modified/accessed timestamps, and Unix mode to a batch with a
per-item report; before-values are captured for
`undo_attribute_edits`. Symlink targets are refused (editing
through a link would silently change another file), invalid mode
bits are rejected, and nothing is chmodded behind the user's back
to force a write.

## Embedded-metadata editors (Details tab)

`read_tags` / `edit_tags` / `batch_edit_tags` over eight fields
(Title, Artist, Album, Year, Track, Genre, Composer, Comment),
dispatched by magic bytes:

| Format | Native keys | Preservation |
| --- | --- | --- |
| ID3v2.2 / v2.3 / v2.4 (+ bare MP3) | TIT2/TPE1/TALB/TYER+TDRC/TRCK/TCON/TCOM/COMM (v2.2 TT2/TP1/TAL/TYE/TRK/TCO/TCM/COM) | Unknown frames byte-exact with frame flags preserved; v2.2 upgrades to v2.3 on write (three-char ids mapped, PIC->APIC MIME conversion, LNK->LINK), v2.3 stays v2.3 (UTF-16 text), v2.4 UTF-8; unsynchronisation decoded (whole-tag v2.2/v2.3, per-frame v2.4), extended headers skipped, v2.4 footer accounted so audio is preserved exactly; tag created for bare frame streams |
| FLAC | Vorbis TITLE/ARTIST/ALBUM/DATE/TRACKNUMBER/GENRE/COMPOSER/COMMENT | Unknown keys, vendor, all other blocks and audio frames preserved; padding rebuilt to keep file size stable when it fits |
| Ogg Vorbis / Opus | Vorbis-comment TITLE/ARTIST/ALBUM/DATE/TRACKNUMBER/GENRE/COMPOSER/COMMENT (DESCRIPTION read as Comment) in the comment header packet (`\x03vorbis` / `OpusTags`) | Packet-preserving repagination: packet bytes/order, serial, BOS/EOS and observable granule positions kept; unknown entries (incl. Opus `METADATA_BLOCK_PICTURE`), vendor and OpusTags trailing padding byte-exact; multiplexed/chained/sequence-gap/bad-CRC streams refuse rewrites |
| PNG | iTXt Title/Author/Album/Creation Time/Track/Genre/Composer/Comment (reads tEXt/zTXt too) | CRC-validated chunk walk; IDAT untouched; bad CRC refuses the rewrite |
| JPEG | COM comment only | Scan data verbatim; other fields refused honestly |
| PDF | Info-dict Title/Author/Subject/Keywords/CreationDate (Title/Artist/Comment/Genre/Year) + XMP `xmpDM:album`/`trackNumber`/`composer` (Album/Track/Composer) | Incremental update appended — original bytes untouched, unknown info keys and unknown RDF preserved, `/ID` carried, `/ModDate` stamped; info object and XMP packet created when absent; classic-xref and xref-stream trailers; PDFDocEncoding + UTF-16BE strings |
| JPEG | EXIF Title/Artist/Year/Comment (XP tags + legacy `ImageDescription`/`Artist`, `DateTimeOriginal`, `UserComment` read fallback, COM synced); Album/Track/Genre/Composer refused (no EXIF equivalent) | TIFF graph rebuilt with recomputed offsets: unmanaged entries, Exif/GPS/Interop/SubIFDs, IFD1 thumbnail and strip/tile blobs preserved byte-exact, XMP/scan data verbatim; BigTIFF/MakerNote/unknown types/cycles/duplicate EXIF refused |
| PDF | Info-dict Title/Author/Subject/Keywords/CreationDate (Title/Artist/Comment/Genre/Year; Album/Track/Composer refused) | Incremental update appended — original bytes untouched, unknown info keys preserved, `/ID` carried, `/ModDate` stamped; info object created when absent; classic-xref and xref-stream trailers; PDFDocEncoding + UTF-16BE strings |

Rewrites are atomic (temp file in the same folder, same
permissions, fsync, rename), can preserve the modification time
(`TagEditOptions::preserve_modified`), refuse read-only files and
files over `MAX_TAG_EDIT_BYTES` (1 GiB), and validate values
(non-empty, bounded, no control characters, year/track shapes).

`strip_metadata` is the "remove properties and personal
information" action: EXIF/XMP (`APP1`, PNG `eXIf`, PDF catalog
`/Metadata` reference), comments (PDF `/Subject`), or
all embedded tags (whole ID3 tag, whole Vorbis comment block
including unknown keys, Ogg comment entries cleared (the header
packet itself must remain, vendor kept), PNG text chunks, JPEG APP1/APP2/APP13/COM,
PDF info dictionary emptied + XMP reference removed),
reporting exactly what was removed. PDF strip is also an appended
incremental update, so earlier revisions still contain the old
values until the file is rewritten/linearized by another tool —
the report names what the newest revision no longer carries.

## Folder customization (Customize tab + listing)

Single-folder Properties gains a Customize tab over core
`folder_custom` (`desktop.ini` merged over `.directory`):
display name, info tip, icon reference (`path,index`), and
folder type, written back merge-preservingly to `desktop.ini`
on Apply. Only fields the user actually edited write, so
`@module,-id` resource references (shown verbatim, never
resolved) and unknown keys survive unrelated edits; emptying
a field removes its key, and Restore defaults clears all
four. The tab reports its sources, icon classification
(escaping/UNC/env-var/resource icons are named, never
loaded), localized names, and parse diagnostics. Explorer
list/grid/columns/gallery rows show the customized display
name (exact locale > language subtag > plain, via core
`resolved_display_name` over a bounded listing scan) with a
custom-icon badge; the real folder name stays authoritative
for operations, sort, search, and rename.

## Honest gaps

- PDF: encrypted PDFs refuse (info strings are encrypted) and
  signed PDFs refuse edits/strips (an appended revision would
  alter a signed document; detection is a `/ByteRange` scan, so a
  content stream merely containing that text also refuses).
  Album/Track/Composer have no info-dictionary equivalent and
  live only in XMP Dynamic Media (`xmpDM:album` /
  `xmpDM:trackNumber` / `xmpDM:composer`; track is a bare
  integer, so an N/M total is refused rather than truncated,
  and hostile track shapes read as absent). XMP packet contents
  are read (filling fields the info dictionary lacks, with
  `xmpDM:artist`/`genre`/`releaseDate` behind info and
  `dc:`/`pdf:`/`xmp:`) and kept in sync on edit — managed
  properties rewritten, unknown RDF properties preserved, packet
  created when absent — and comments-only strip removes
  `dc:description` only; all-tags/EXIF strip removes the catalog
  reference and names the Dynamic Media fields dropped. The XMP stream object itself remains in earlier
  revisions, and a metadata stream that cannot be decoded
  (unknown filter/decode parameters) refuses edits rather than
  going stale. Verified against
  one real producer: a Ghostscript 10.02 PDF edited/stripped
  here reads back correctly in poppler `pdfinfo`
  (Title/Author/Keywords set, Producer preserved, Metadata
  Stream removed on strip, text intact); a broader producer
  corpus is still owed;
  GUI/agent surfaces gain PDF through the existing
  `read_tags`/`edit_tags`/`strip_metadata` dispatch.
- JPEG EXIF: Title/Artist/Year/Comment are writable (above);
  Album/Track/Genre/Composer have no EXIF equivalent and refuse
  per-file (Genre is not mapped onto XPKeywords). Year is
  `DateTimeOriginal` (CreateDate read fallback, removed with it);
  IFD0 `DateTime` is a modification stamp and is not read/written
  as Year. Year-only edits preserve month/day/time (day clamped
  into shorter months). Non-ASCII Title/Artist drop the stale
  ASCII legacy tag instead of leaving a conflicting value.
  MakerNote, BigTIFF, unknown TIFF field types, pointer/blob
  tags without byte counts, IFD cycles/shared IFDs, duplicate
  EXIF APP1 segments, and rebuilds past the APP1 size limit
  refuse before writing; a corrupt EXIF segment does not block
  a Comment-only edit (COM updates, segment untouched) and reads
  fall back to COM. Comments-only strip removes COM +
  XPComment + UserComment. Verified on synthetic little/big-
  endian fixtures with GPS/thumbnail/XMP preservation and a
  seeded unmanaged-entry model; no real camera-file corpus or
  Windows Explorer / macOS Finder proof yet.
- ID3: v2.2 whole-tag compression and v2.2 frames with no
  v2.3 equivalent (e.g. CRM) refuse rewrites by name rather
  than being dropped (reads and whole-tag strip still work);
  unknown header flag bits and a footer flag without a 3DI
  footer refuse; a declared tag size running past the file
  refuses strict reads/edits instead of silently losing
  audio. Written tags are clean (no unsynchronisation,
  extended header, or footer). No real-world v2.2/unsync
  corpus or Windows Explorer / macOS Finder proof yet
  (TESTING_BACKLOG).
- ID3v2.2 and tags using unsynchronisation/extended
  header/footer are refused rather than rewritten.
- Ogg: Vorbis and Opus comment headers are writable (above);
  Theora/FLAC-in-Ogg/Speex and other Ogg codecs refuse by name.
  Multiplexed (multi-serial) and chained streams, page sequence
  gaps, bad page CRCs, inconsistent continuation flags and
  truncated tails refuse rewrites (reads/preview stay lenient and
  surface the first stream). Repagination flushes a page when a
  packet with an observable granule completes, so granule
  positions are preserved; packets whose granule the original
  pagination did not expose keep riding with their page. No
  real-world encoder corpus (libvorbis/opusenc/ffmpeg) or
  Windows Explorer / Finder proof yet.
- Properties dialog and agent `files.properties` call these APIs;
  real-Windows/Mac proof is still owed (VM tests only).
- Folder customization: resource strings unresolved; custom
  icons are decoded and rendered in list/grid/columns/gallery
  and previewed on the Customize tab, but only for relative
  references staying inside the folder (core `folder_icon`:
  ICO/CUR nearest-size entry, DIB/BMP decode with AND mask,
  PNG/GIF/JPEG/WebP/SVG passthrough; absolute/UNC/env-var/
  escaping/resource/theme-name references and PE/DLL icon
  resources refuse by name and keep the badge). Windows
  hidden/system attributes + folder read-only bit not set on
  non-Windows hosts, listing scan capped (512 reads / 8192
  examined children); real-Windows Explorer / Dolphin proof
  still owed.
