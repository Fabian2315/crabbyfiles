# Crabby Image Viewer

Standalone photo viewer on the Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks,
no webview). Gallery/filmstrip, recent-photos reopening from the empty state
(persisted, pruned when files vanish; `--recent` lists them),
zoom/pan/rotate, A/B compare (`C` pins a photo, canvas
splits pinned|current), animated GIF/WebP/APNG
playback (authored delays and loop counts honoured, `P`
pauses/replays, `;`/`'` step frames, canvas chip + Info
rows), EXIF + XMP (title/description/keywords/rating/label
from JPEG APP1, PNG iTXt compressed or not, WebP, TIFF/
BigTIFF tag 700) and IPTC-IIM (JPEG APP13, TIFF tags
33723/34377) info panel with aggregate
analysis (dominant palette + swatches, sharpness, exposure,
dHash/aHash duplicate hashes — `src/analysis.rs`), slideshow, an Albums surface (folder/month/favorites/
top-rated/user groupings over a ratings/tags/favorites library
model, with a search/filter/sort control bar — text, favorites,
minimum stars, tag, five sort orders — and Info-panel curation:
favorite toggle, star rating, tag entry, add-to-album, New Album.
Curation persists in a `.crabby-library` text sidecar in the
photo folder (atomic write, planted symlinks refused,
bounded read; demo curation is in-memory and labelled),
and a non-destructive editor (crop aspect presets, rotate/flip,
straighten, exposure/brightness/contrast/highlights/shadows/
saturation/temperature/tint/vignette/blacks/whites sliders, histogram with
clipping readout, auto-enhance, labeled undo/redo, before/after
compare). EXIF orientation (all 8 values, incl. mirrored) is
applied to the displayed image and thumbnails — portrait phone
photos show upright; the file itself is never rewritten. Edits
persist in a `<photo>.crabbyedit` text sidecar and export writes
a new copy — PNG by default (shared crabby-suite-ui encoder);
JPEG, PPM, BMP, QOI, GIF, TGA, PCX, farbfeld, PAM and TIFF
selectable (farbfeld/PAM/TIFF lossless with alpha), with
filter/resize options — the
original is never modified. TIFF photos open too (own decoder, `src/tiff.rs`):
classic and BigTIFF, both byte orders, strips or tiles,
chunky or planar,
uncompressed/LZW/PackBits/Deflate/JPEG (predictors 1/2/3
honoured),
grayscale (incl. WhiteIsZero, 1-bit, 16-bit, signed and float
samples), RGB, palette, CMYK, YCbCr (4:4:4 and chunky
subsampled blocks), CIELAB and ICCLAB, alpha from extra
samples. EXIF/orientation, ICC (tag 34675) and XMP/IPTC read
from BigTIFF as well as classic TIFF.
QOI and TGA photos open too (own decoders, `src/formats.rs`:
QOI full op stream; TGA colormapped/truecolor/grayscale + RLE,
all origins; SVG joins the gallery scan since the engine
decodes it), as do ICO/CUR icons (largest entry, PNG or
DIB 1/4/8/24/32bpp + AND mask), Netpbm PAM (P7, up to
16-bit), PFM float maps (clamped to 0..=1, no tone mapping)
and farbfeld. PCX photos open too (own decoder: mono/CGA/EGA
planar, 256-colour trailer palette, 24-bit planar RGB) and
PCX joins the export cycle (24-bit, alpha flattened on
white). PNG, JPEG and WebP stills, BMP, PPM/PGM and SVG
open through the engine's sniffing decoder (PBM does not
decode yet, though the gallery lists .pbm files — a known
gap); PDF first pages
render too. The extension only decides gallery listing, never
decoding: magic bytes always win, so an extension that
disagrees with the bytes is opened as what the bytes say,
never refused for the mismatch. XMP can be written, not just read: `embed_xmp`
replaces/inserts the packet in a JPEG/PNG/WebP copy (a
simple WebP is promoted with a synthesized VP8X canvas)
preserving image data/EXIF/ICC, exposed to agents as the
always-confirm `write_metadata_copy` verb (new file only,
audit carries field counts, never values). The editor
gained Hue (-180..180), Grayscale and Sepia sliders
(sidecar keys `hue`/`grayscale`/`sepia`, old sidecars parse
neutral). Theme/sort/export defaults and the Info
panel state persist in `image-viewer-prefs.txt`
(`--theme`/env still win). Embedded ICC profiles (PNG iCCP, JPEG APP2,
WebP ICCP, TIFF 34675) are colour-managed: matrix/TRC profiles
convert to sRGB for display (canvas, thumbnails, animation
frames and exports agree), sRGB passes through, A2B0 LUT
profiles (lut8/lut16, XYZ or Lab PCS) convert via matrix ->
input tables -> trilinear CLUT -> output tables, and mAB
A2B0 profiles convert via A curves -> CLUT -> M curves ->
matrix -> B curves; mBA (wrong direction) and non-RGB
profiles are named in Info and left unconverted;
QOI-linear converts too. AVIF/HEIC are not
decoded (no AV1/HEVC decoder): the gallery never lists them
and an explicit open is a named refusal. Chrome labels are
localized en/fr/de/es, 56 keys (`--locale`,
`CRABBY_VIEWER_LOCALE`): toolbar, panels, status hints,
empty/error and compare labels; long status prose with
embedded counts remains English. Multi-page files page through every IFD with `[` / `]`
(clamped, canvas chip + Pages row in Info, `--info` lists
every page); thumbnails and edit sidecars stay on page 0, and
EXIF orientation is honoured on page 0 only. CCITT/JBIG/
old-JPEG compression, planar/predictor subsampled YCbCr and
LogLuv/CFA photometrics are named unsupported errors, not
silent failures. `--audit photo` runs the strict structural
audit (container/CRC/size findings, exit 1 on errors). JPEG export is
an own baseline
encoder (`src/jpeg_encode.rs`, ITU T.81/JFIF, pure Rust, no new
deps): standard Annex K quant/Huffman tables, quality 1–100
(90 default; the Edit panel's Q chip cycles 60/75/85/90/95/100),
4:2:0 chroma subsampling by default (4:4:4 and restart markers
available in the library API), alpha flattened onto white since
JPEG has no alpha channel. Progressive/arithmetic/CMYK JPEG
encode is not claimed. The library half is window-free and
unit-tested (all modules under `src/` except the `main.rs`
chrome).

```sh
cargo run -p crabby-image-viewer -- [photo-or-folder ...]
```

## Hardening (Leap-4 shared/security)

Capped reads are race-safe: `O_NONBLOCK` + fstat regular-file
re-check, so a FIFO/device swapped into a photo/sidecar path
can neither block nor be materialised; sidecars in untrusted
photo folders (`.crabbyedit`, `.crabby-library`,
`.crabby-duplicates`) are read `O_NOFOLLOW` and written
atomically 0600 with planted symlinks refused, while
user-chosen photo/prefs paths still follow symlinks. Saves
refuse contents past the load cap, so prefs/library/edit
sidecars can never persist unloadable. Aggregate budgets bound
whole actions, not just files: duplicate scans (4 GiB input /
2 Gpx decoded, skipped photos reported), batch export (4 GiB
written), contact sheets (64 Mpx), animation retention
(10k frames / 128 Mpx), TIFF samples (pixels x spp) and tile
geometry, EXIF/XMP field sizes, library sidecar apply
(indexed, tag/album caps matching the round-trip), and agent
search tokens/audit detail length. Exports are new-files-only
0600 into a verified-real `crabby-export` directory.

Honest limits: decoder pixel caps still allow a single
100 Mpx still (400 MB ARGB) and GIF/WebP frames are allocated
by the render decoders before the viewer's retention cap
applies; budgets are generous usability bounds, not a sandbox
— a confirmed batch export can still write 4 GiB. Parent
directories of sidecars/exports are the folder the user
opened; only the final component is symlink-checked. No
network, share or wallpaper surface exists to harden.

## Release readiness (Leap-5)

Corrupt state is preserved, never clobbered: `.crabbyedit`,
`.crabby-library` and `.crabby-duplicates` sidecars are
structurally validated on load (exact version header, known
records, field/tag/album/member caps mirroring the writer, no
duplicates, valid escapes); a present-but-invalid,
oversized or symlinked sidecar blocks saving over it with a
status explanation, in the GUI and in the agent edit verbs
(undo included). Library saves validate the serialized text
against the loader before writing. Unknown prefs/slideshow
keys are preserved verbatim across saves, and recents
round-trip `#`-leading, space-padded and CR-bearing paths.
Hostile-input coverage now includes every-byte mutation and
truncation sweeps of valid QOI/TGA/ICO/PAM/PFM/farbfeld/JPEG/
XMP seeds through all parsers; QOI/TGA preflight pixel counts
against input size before allocating, PAM TUPLTYPE must agree
with DEPTH, ICO entries must match their directory size, and
NaN edit/filter values clamp to neutral instead of panicking
(`crop 0 0 NaN 1` in a sidecar previously panicked on open).
Draw paths borrow the current/compare/preview/thumbnail
images instead of cloning them per frame, and the edit
preview/analysis caches key on image generation so frame
steps and pastes cannot serve stale results.

Honest limits: validation is synthetic-fixture based — no
real camera corpus, screen-reader pass, or Windows/macOS run
backs this bundle; AVIF/HEIC, CCITT/JBIG TIFF, LogLuv/CFA
TIFF, mBA/non-RGB ICC and progressive JPEG encode remain
named refusals (external codecs / wrong-direction transforms,
not stubs); TIFF XMP/IPTC/ICC are read but metadata
strip/embed writes cover JPEG/PNG/WebP only; a corrupt sidecar now requires manual
repair/removal before curation or edits save again (by
design); stale library records for deleted photos are still
dropped on the next save; recents for missing files are
still pruned on load.

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern:
explicit permissions, confirmation, audit; library only, no
MCP/network transport). Default grant is read-only gallery
metadata and view state. EXIF needs the separate
`can_read_exif` grant (audited, field values never in audit
details), and GPS coordinates additionally need
`can_read_location`. `health` (counts/flags only) and `search_images` (metadata
tokens) are plain reads; `read_metadata` (XMP) and
`analyze_image` (aggregate palette/sharpness/hashes, never
pixels) share the EXIF grant and audit trail, as does
`read_color_profile` on the bus. Control is navigation/view
state plus the always-confirm rename/edit/copy verbs;
`find_duplicates` and `audit_image` (structural findings)
share the EXIF grant/audit (hashes/findings, never pixels,
deletes nothing) and `batch_export`/`contact_sheet`
are always-confirm, new-files-only (favorites scope reads
the folder's `.crabby-library` sidecar; corrupt sidecars
refuse). `current_edit`/`restore_edit` complete the edit
undo path and are in the `actions()` catalog;
rotation never writes the file. No delete/wallpaper/
pixel-read verbs — see `actions()` for the full catalog.

## Listing long description (apps/viewer/app.toml)

Crabby Viewer opens photos fast and keeps them honest: gallery
and albums over your folders, zoom/pan/rotate, EXIF and ICC
colour management (matrix/TRC and A2B0 LUT profiles converted
to sRGB), animated GIF/WebP/APNG, multi-page TIFF,
QOI/TGA/SVG/ICO/PAM/PFM/farbfeld, XMP metadata, palette/
sharpness analysis, A/B compare, non-destructive edits with
sidecar undo, duplicate detection with keepers, batch export, contact sheets, slideshow, recents, remembered preferences,
and Light/Dark/Glass themes. Pure Rust on
the Crabby engine — no frameworks, no webview, no telemetry.
