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
| ID3v2.3 / v2.4 (+ bare MP3) | TIT2/TPE1/TALB/TYER+TDRC/TRCK/TCON/TCOM/COMM | Unknown frames byte-exact; v2.3 stays v2.3 (UTF-16 text), v2.4 UTF-8; tag created for bare frame streams |
| FLAC | Vorbis TITLE/ARTIST/ALBUM/DATE/TRACKNUMBER/GENRE/COMPOSER/COMMENT | Unknown keys, vendor, all other blocks and audio frames preserved; padding rebuilt to keep file size stable when it fits |
| PNG | iTXt Title/Author/Album/Creation Time/Track/Genre/Composer/Comment (reads tEXt/zTXt too) | CRC-validated chunk walk; IDAT untouched; bad CRC refuses the rewrite |
| JPEG | COM comment only | Scan data verbatim; other fields refused honestly |
| PDF | Info-dict Title/Author/Subject/Keywords/CreationDate (Title/Artist/Comment/Genre/Year) + XMP `xmpDM:album`/`trackNumber`/`composer` (Album/Track/Composer) | Incremental update appended — original bytes untouched, unknown info keys and unknown RDF preserved, `/ID` carried, `/ModDate` stamped; info object and XMP packet created when absent; classic-xref and xref-stream trailers; PDFDocEncoding + UTF-16BE strings |

Rewrites are atomic (temp file in the same folder, same
permissions, fsync, rename), can preserve the modification time
(`TagEditOptions::preserve_modified`), refuse read-only files and
files over `MAX_TAG_EDIT_BYTES` (1 GiB), and validate values
(non-empty, bounded, no control characters, year/track shapes).

`strip_metadata` is the "remove properties and personal
information" action: EXIF/XMP (`APP1`, PNG `eXIf`, PDF catalog
`/Metadata` reference), comments (PDF `/Subject`), or
all embedded tags (whole ID3 tag, whole Vorbis comment block
including unknown keys, PNG text chunks, JPEG APP1/APP2/APP13/COM,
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
- JPEG fields beyond Comment are read-only (EXIF writing is a
  separate surface); stripping is supported.
- ID3v2.2 and tags using unsynchronisation/extended
  header/footer are refused rather than rewritten.
- Properties dialog and agent `files.properties` call these APIs;
  real-Windows/Mac proof is still owed (VM tests only).
- Folder customization: resource strings unresolved, icons
  badge-only (classified, never decoded/rendered), Windows
  hidden/system attributes + folder read-only bit not set on
  non-Windows hosts, listing scan capped (512 reads / 8192
  examined children); real-Windows Explorer / Dolphin proof
  still owed.
