# Crabby Office — honest gaps

What exists (all in `crates/crabby-office`, pure Rust, no new
external dependencies, no telemetry):

- **Writer**: paragraph/run rich-text model (bold/italic/
  underline/strike, size, colour), paragraph styles
  (Title/Heading 1–3/Quote/Caption/Normal), alignment,
  bullet/numbered lists with restart numbering, tables
  (header row, column weights), find/replace, undo/redo,
  plain-text and Markdown-subset import/export, and the own
  sealed line format `CRABDOC 2` (`.crabdoc`; legacy `CRABDOC 1` still read).
- **Sheets**: sparse cells, formula lexer/parser/evaluator
  (refs, `$` refs, ranges, `+ - * / ^ % &`, comparisons,
  parentheses), functions SUM, AVERAGE/AVG, MIN, MAX, COUNT,
  COUNTA, PRODUCT, ABS, SQRT, ROUND, POWER, MOD, IF, IFERROR,
  AND, OR, NOT, LEN, UPPER, LOWER, TRIM, CONCAT, LEFT, RIGHT,
  MID, INDEX, PI, COUNTIF, SUMIF, AVERAGEIF, COUNTIFS,
  SUMIFS, AVERAGEIFS, MAXIFS, MINIFS (multi-criteria, Excel
  argument order, same-shape ranges or `#VALUE!`, at most 127
  criteria pairs, numeric-only aggregation; COUNTIF-family
  criteria support comparison strings, `*`/`?` wildcards with
  `~` escapes on text cells, `=` empty and `<>` non-empty),
  defined names / named ranges (sheet-scoped, case-insensitive,
  `=SUM(LineTotals)`, single-cell names in scalar context,
  INDEX/VLOOKUP/HLOOKUP/COUNTIFS-family resolution, rename
  rewrites formulas, insert/delete row/column shifts/shrinks,
  own-format + .xlsx sheet-local `definedNames` export/import,
  inspector chips select/insert; Leap-3), VLOOKUP
  (exact/approximate), MEDIAN, STDEV/STDEVP, VAR/VARP,
  LARGE/SMALL, SUMPRODUCT (same-length arrays, non-numeric
  entries count as 0), SUMSQ, GEOMEAN/HARMEAN (non-positive
  is `#NUM!`), MODE/MODE.SNGL (first-encountered tie, no
  repeat is `#N/A`), AVEDEV/DEVSQ, PERCENTILE/PERCENTILE.INC/
  PERCENTILE.EXC and QUARTILE/QUARTILE.INC/QUARTILE.EXC
  (linear interpolation, EXC refuses out-of-data ranks),
  RANK/RANK.EQ/RANK.AVG (absent number ranks as if inserted)
  (Leap-5; the dotted 2010 names carry `_xlfn.` in .xlsx and
  `COM.MICROSOFT.` in .ods, both stripped back on import;
  LibreOffice recalculation of the ODS spelling is
  unverified; MODE.MULT array return landed in Leap-25),
  paired-data statistics and linear regression CORREL,
  COVAR/COVARIANCE.P/COVARIANCE.S, SLOPE, INTERCEPT, RSQ,
  STEYX, FORECAST/FORECAST.LINEAR (text/bool/empty pairs
  ignored, errors propagate; length mismatch `#N/A`, except
  SLOPE/INTERCEPT `#DIV/0!` as in Excel; zero x-variance
  `#DIV/0!`), SKEW/KURT (Excel sample definitions, n>=3/n>=4),
  financial family FV/PV/PMT/NPER/RATE (Newton, guess
  supported)/NPV/IRR (Newton + bisection fallback; optional
  IRR guess unsupported — flattened values cannot tell it
  from a final cash flow; Excel sign convention, type 0/1;
  pre-2007 names, bare in .xlsx and plain OpenFormula in
  .ods; Leap-7; inspector chips PMT/NPV/IRR),
  TRIMMEAN (excluded count rounds down to a multiple of two)
  and the 2010 STDEV.S/STDEV.P/VAR.S/VAR.P spellings (Leap-6;
  dotted names carry `_xlfn.`/`COM.MICROSOFT.` as above,
  LibreOffice recalculation unverified; TREND array return
  landed in Leap-25; LINEST landed in Leap-26 (see spill
  section), LOGEST/GROWTH + matrix family in Swoop-D below),
  HLOOKUP (exact/approximate), MATCH
  (exact with wildcards, approximate largest-<= /
  smallest->=), INDEX (one- and two-dimensional) and
  XLOOKUP/XMATCH (exact, next smaller/larger, wildcard,
  reverse/binary search modes, lazy if-not-found for
  XLOOKUP; Leap-25 adds whole-row/column spill return),
  TEXTJOIN/IFS/IFNA (lazy branches, `_xlfn.` in .xlsx),
  ROUNDUP/ROUNDDOWN/TRUNC/INT/SIGN/CEILING/FLOOR/GCD/LCM,
  SUBSTITUTE/REPLACE/REPT/EXACT/FIND/SEARCH/PROPER/CHAR/CODE/
  UNICHAR/UNICODE/VALUE (VALUE also reads currency, date and
  time text; string indexing counts Unicode scalar values,
  so LEN of an astral character is 1 where Excel's UTF-16
  count is 2 — deliberate, a scalar never splits a surrogate
  pair; combining marks count separately in both),
  COUNTBLANK/ISBLANK/ISNUMBER/ISTEXT/ISERROR/ISNA/ISLOGICAL
  and DATE/YEAR/MONTH/DAY/WEEKDAY on Excel 1900 serials
  (overflow normalisation, fictitious 1900-02-29 = serial 60;
  Leap-2), TIME/HOUR/MINUTE/SECOND, EDATE/EOMONTH (month-end
  clamping), DAYS, NETWORKDAYS/WORKDAY and their .INTL forms
  (weekend codes and 7-char masks, holiday ranges, negative
  ranges), WEEKNUM (types 1/2/21), ISOWEEKNUM, DATEDIF
  (Y/M/D/YM/YD/MD, month-end clamping like EDATE),
  DATEVALUE (ISO, MM/DD/YYYY, DD-Mon-YYYY, Mon DD YYYY;
  strict calendar validation, two-digit years in the
  1930-2029 window, trailing time ignored, locale pinned
  month-first) and TIMEVALUE (HH:MM[:SS[.fraction]], AM/PM,
  leading date ignored) (Leap-4; TEXT format codes cover
  sections, conditionals, colour codes ignored, scientific,
  trailing-comma scaling, weekday/month names, elapsed
  [h]/[m]/[s] — fraction formats, `?`/`_` digit-pad codes
  and the fourth text section are refused as #VALUE!
  rather than rendered wrong; issue #848 corpus pins this),
  ISOWEEKNUM/DAYS/.INTL forms carry the `_xlfn.` prefix in
  .xlsx; no NOW/TODAY — the model has no clock, and ODS
  writing passes the new names through unconverted, so
  LibreOffice recalculation of them is unverified); cycle detection (`#CYCLE!`), spreadsheet
  error codes (incl. `#REF!` literals after deletes), number
  formats (General/0.00/Percent/Currency/thousands),
  merged cells (model + own format + .xlsx `<mergeCells>` and
  .ods span/covered-cell round-trip, Shift+click/Shift+arrow
  range selection with Merge/Unmerge ribbon actions and
  merged-span grid rendering), copy/paste of a selected
  rectangle (internal clipboard, Ctrl+C/Ctrl+V and ribbon
  Copy/Paste; input + format travel, empty source cells clear
  the destination, fully-inside merges travel, a destination
  partly overlapped by a merge refuses; formula refs
  translate on relative axes, `$`-anchored axes stay, refs
  pushed off-grid become `#REF!`) and fill down/right
  (Ctrl+D/Ctrl+R and ribbon buttons, top row / left column
  copied with per-target ref translation; one undo step
  each), insert/delete row and column with
  formula-ref shifting (merges shift/shrink with them),
  row sort by evaluated values, undo/redo, CSV import/export,
  sealed own format `CRABSHEET 2` (`.crabsheet`; legacy `CRABSHEET 1` still read), frozen panes +
  AutoFilter (Leap-16 model, Leap-17 completion: per-column
  checkbox values + include-blanks *or* comparison/custom
  criteria (`>100`, `>=20 and <30`, contains/begins/ends/
  not-contains, type-aware like COUNTIF criteria), hidden-row
  evaluation, distinct value lists; own-format
  `freeze`/`filter`/`filtercustom`/`filtercrit` records;
  .xlsx `<pane state="frozen">` + `<autoFilter>` incl.
  `<customFilters>` with hidden rows, imported back
  plus Leap-18 top-10/colour/dynamic, below); .ods
  `table:database-ranges` conditions incl. match/not-match
  text tests exported/imported, and ODS freeze panes via
  `settings.xml` split config exported/imported (movable
  splits reported, not approximated); Data ribbon
  Filter/Clear filter/Freeze buttons, criterion prompt,
  frozen-pane grid rendering with hidden rows removed and
  header filter markers. LibreOffice recalculation of the
  ODS match conditions and split config is unverified).
  Leap-18 top-10/colour/dynamic filters: top/bottom items
  (1-500) and percent (1-100, rounds up, threshold ties
  all shown, numeric only), fill/font colour incl.
  no-fill/automatic, dynamic above/below-average (live
  column average) and date kinds (today/yesterday/
  tomorrow, this/last/next week Sun-Sat, month, quarter,
  year, year-to-date, Q1-Q4, M1-M12) evaluated against an
  explicit reference date (`dynamic:today@2026-12-18`;
  the model has no clock, so nothing guesses "today") or
  an imported file's Excel `val`/`maxVal` bounds, over
  numeric serials and ISO text dates; prompt forms
  `top:10`, `bottom:10%`, `colour:FF0000`,
  `fontcolour:none`, `above-average`; own-format
  `filtertop`/`filtercolour`/`filterdynamic` records;
  .xlsx `<top10>`/`<colorFilter dxfId>` (+ `<dxfs>` in
  styles)/`<dynamicFilter>` export and import; .ods
  top/bottom values/percent conditions export/import,
  while colour/dynamic have no ODF database-range
  condition and are omitted from .ods (left unfiltered
  there, never approximated). LibreOffice recalculation
  of the ODS top conditions is unverified; dynamic
  filters do not re-anchor to the current date on open
  (re-apply with a new reference date).
- **Slides**: decks of slides (Title / Title+Content /
  Two Column / Section / Blank layouts, applied from the
  inspector cards preserving title/body/notes/shapes), ordered shapes
  (text box, rect, rounded rect, ellipse, triangle, line,
  arrow, bar chart with data), z-order reorder, duplicate/
  move/delete slides, speaker notes, outline export, undo/
  redo, sealed own format `CRABDECK 2` (`.crabdeck`; legacy `CRABDECK 1` still read).
- **UI**: one window, app switcher + ribbon (File/Home/
  Insert/… tabs with grouped tools), Writer ruler + navigation
  + style gallery + computed page count/thumbnails/scrollbar
  and scroll-to-current-paragraph, in-window Find prompt
  (Ctrl+F, cycles matches), Sheets formula bar + grid whose
  viewport follows the selection beyond A1:F15 + chart/stats/
  clickable function-chip inspector, Slides thumbnail rail
  (windowed for long decks) + canvas + click-to-edit speaker
  notes + layout/shape inspector, unsaved-changes confirmation
  before New/Open discards edits (dirty dot in title/status),
  in Light/Dark/Glass on `crabby-suite-ui`. Every ribbon
  button, layout card, function chip, style, nav entry, sheet
  tab, slide thumbnail and shape is wired to a real action;
  AutoSum sums the contiguous numeric run above/left (never a
  self-reference) and Sort sorts the used range below the
  header by the selected column, toggling direction.
- **OOXML/ODF import (read-only)**: `.docx`, `.xlsx`, `.pptx`
  and `.odt`, `.ods`, `.odp` (plus macro-enabled/template
  variants; macros are never run) import into the three models
  via `src/import.rs`, reusing `crabby-core`'s ZIP reader
  (path dependency in this crate's `Cargo.toml` only) and a
  small namespace-agnostic XML parser (UTF-8/UTF-16, entity
  declarations refused, no external relationships fetched).
  Imported: paragraph styles, run formatting, lists (incl.
  DOCX numbering definitions), tables, alignment; workbook
  sheets (all of them, active tab honoured), shared/inline
  strings, numbers/booleans/errors, formulas incl. XLSX
  shared-formula translation and ODS `of:` conversion, cell
  bold/italic/fill/ink/number formats, column widths, merged
  ranges (.xlsx `<mergeCell>` and .ods spans; invalid/
  overlapping ranges and covered-cell values are reported in
  the warnings, not silently kept), Excel
  serial dates as ISO text; `_xlfn.XLOOKUP`, `_xlfn.XMATCH` and
  `_xlfn.MAXIFS`/`_xlfn.MINIFS` formulas import as live
  functions (other `_xlfn.`/external formulas keep
  cached values with a warning); slide order, shape geometry/fills/
  strokes/text, backgrounds, speaker notes. Unsupported parts
  (images, charts, SmartArt, headers/footers, footnotes,
  comments, transitions, embedded objects, conditional formatting beyond the Leap-20/21 kinds, ...) are listed in the import
  report's warnings and the UI status line instead of being
  faked; slide pictures become labelled placeholder shapes.
  `crabby-office --open <file>` (or `CRABBY_OFFICE_OPEN`)
  imports into the matching surface. Package caps (parts,
  part/total expanded size, XML depth/nodes, blocks/cells/
  slides/shapes) refuse hostile files with honest errors.
- **OOXML/ODF writing (.docx / .odt / .xlsx / .ods / .pptx / .odp)**: Export
  (File ribbon / Ctrl+E) writes a real OPC package from the
  Writer / Sheets / Slides models via `src/export.rs` and
  `crabby-core`'s
  `ZipWriter`:
  content types, relationships, core properties (title),
  `word/document.xml` + `styles.xml` + `numbering.xml`
  (paragraph styles, explicit run bold/italic/strike/
  underline/size/colour, alignment, spacing, bullet and
  restarting numbered lists, tables with header row and
  column weights). Writer Export also writes the same
  document as `.odt`: stored-first `mimetype`,
  `META-INF/manifest.xml`, `content.xml` (deduplicated
  automatic paragraph/text/list/table styles, headings as
  `text:h` with outline levels, explicit run
  bold/italic/underline/strike/size/colour at the effective
  paragraph-style size/boldness, alignment and space-after,
  nested bullet/numbered lists with one list style per
  contiguous group so numbering restarts where the model
  restarts it, tables with column widths from the model
  weights and the header row in `table:table-header-rows`),
  `styles.xml` (Standard/Title/Heading 1-3/Quotations/Caption
  named styles, Letter page layout, Default master page),
  `meta.xml` (title) and `settings.xml`. The `.odt` importer
  reads table column widths back as weights. Round-trip is
  unit-tested (styles, runs, lists incl. level jumps and
  mixed bullet/numbered levels, tables, whitespace), the
  package passes the same independent zip/XML validation as
  `.ods`/`.odp`, and LibreOffice headless conversion to PDF,
  text and `.docx` was checked 2026-12-17 (demo document
  rendered with title/headings, bullets, numbered steps,
  shaded header table and caption intact); it has not been
  opened in real Word. And `xl/workbook.xml` with every worksheet
  tab (active tab preserved, sheet names sanitised to Excel's
  rules), shared strings, deduplicated fonts/fills/number
  formats, column widths, typed cells (number/text/boolean/
  error, apostrophe text preserved), formulas with cached
  values plus `fullCalcOnLoad` (XLOOKUP, XMATCH and MAXIFS/MINIFS
  written with the `_xlfn.` future-function prefix Excel
  expects; COUNTIFS/SUMIFS/AVERAGEIFS native), and merged ranges as
  `<mergeCells>` after `<sheetData>` (covered cells style-only,
  dimension spans merges). LibreOffice headless opened a
  Crabby-written merged workbook 2026-12-17, preserved the
  3-column and 3-row spans into `.ods`, re-saved the same
  `<mergeCell>` refs as `.xlsx`, and that file re-imported
  with both merges and no warnings; not opened in real Excel. Sheets Export also writes the
  workbook as `.ods`: stored-first `mimetype`,
  `META-INF/manifest.xml`, `content.xml` (automatic cell/column
  styles, data styles for 0.00/thousands/percent/currency,
  typed cells incl. boolean/error, formulas converted to
  OpenFormula `of:=SUM([.A1:.A3])` with `;` separators,
  `AVG` -> `AVERAGE` and `MAXIFS`/`MINIFS` ->
  `COM.MICROSOFT.MAXIFS`/`MINIFS` (the spelling LibreOffice
  writes; plain names are `#NAME?` there), calculation
  settings declaring case-insensitive wildcard criteria
  (without them LibreOffice recalcs COUNTIF `"ap*"` to 0),
  cached values, merged-cell spans with
  covered cells, column widths in cm, repeated empty
  rows/columns), `styles.xml`, `meta.xml` (title) and
  `settings.xml` (active table). The `.ods` importer reads
  spans back as merges, column widths, right alignment,
  error cells and `COM.MICROSOFT.MAXIFS`/`MINIFS` formulas,
  and warns when a workbook declares regular-expression or
  case-sensitive search criteria (evaluated as
  case-insensitive wildcards). LibreOffice headless
  recalculated a Crabby-written COUNTIFS/SUMIFS/AVERAGEIFS/
  MAXIFS/MINIFS workbook (wildcard criteria included) to the
  same values from both `.xlsx` and `.ods` 2026-12-17; not
  opened in real Excel. Exported files round-trip through the importer
  above in unit tests, and the `.ods` package is also checked
  by hand-rolled zip/XML validation in the tests. Slides
  Export writes `.pptx` (and the outline text next to it):
  content types, relationships, core properties (title),
  `ppt/presentation.xml` (16:9 slide size, slide order), one
  slide master with the five Crabby layouts (Title /
  Title+Content / Two Column / Section / Blank) and a minimal
  theme, one slide part per slide linked to its layout, and a
  notes master + notes slide per slide with speaker notes.
  Shapes are written in z-order with explicit geometry, fill,
  stroke and text (size/bold/alignment/ink); the title and
  body/subtitle text boxes also carry placeholder types for
  the slide's layout. Bar charts are expanded into labelled
  shapes (background, gridlines, bars, category and value
  labels as text; an empty chart is a labelled fallback), not
  an editable chart part. Slide backgrounds are written. The
  `.pptx` package round-trips through the importer in unit
  tests (all shape kinds, z-order, backgrounds, notes, chart
  labels/values), every part passes zip/XML validation in the
  tests, and LibreOffice headless conversion to PDF and
  re-save as `.pptx` was checked 2026-12-16 (5 demo slides
  rendered with chart bars/labels and speaker notes intact);
  it has not been opened in real PowerPoint. Slides Export
  also writes the same deck as `.odp`: stored-first
  `mimetype`, manifest, `content.xml` (one `draw:page` per
  slide on a 28 x 15.75 cm 16:9 layout, deduplicated graphic/
  paragraph/drawing-page automatic styles, shapes in z-order
  with geometry/fill/stroke/text, title/subtitle/outline
  placeholder classes, slide backgrounds, `presentation:notes`
  speaker notes, bar charts expanded into labelled shapes as
  in `.pptx`), `styles.xml` (page layout + Default master
  page), `meta.xml` (title) and `settings.xml`. Rounded rects
  use `draw:corner-radius`; triangle/arrow use
  `draw:custom-shape` enhanced geometry with an explicit path;
  lines use endpoint geometry (a line's text label, which ODF
  cannot carry on `draw:line`, becomes an overlay text frame).
  The `.odp` importer reads back kinds (incl. corner-radius
  rounded rects and arrow presets), geometry, fills, stroke
  width, backgrounds and notes. Round-trip is unit-tested,
  and LibreOffice headless conversion to PDF and re-save as
  `.pptx` was checked 2026-12-16 (demo deck rendered with
  backgrounds, chart bars/labels, line/arrow/triangle shapes
  and speaker notes intact); it has not been opened in real
  Impress/PowerPoint.

- **Accessibility**: every control registers semantic hits
  (human label, role, selected state, group) over the same
  registry the pointer uses; Tab/Shift+Tab move keyboard
  focus with a visible ring and status-line naming,
  Enter/Space activate the focused control, Ctrl+Tab cycles
  Writer/Sheets/Slides, high-contrast/reduced-transparency
  palettes resolve through `SuiteA11y`, and the semantics
  tree publishes to the AT-SPI bridge snapshot with
  activate/focus/set-text/select commands routed through the
  same activation paths. No real screen reader has verified
  this yet.
- **Document lint** (`src/lint.rs`, Leap-14; CLI+GUI Leap-15):
  Writer/Sheets/Slides accessibility + draft-quality findings
  with score, via agent `lint.plan`, headless
  `crabby-office --lint <file>` (OOXML/ODF import, own
  formats, .md/.txt/.csv; `--lint-policy`, `--lint-limit`;
  exit 1 on error findings) and the in-window Review > Lint
  panel (Ctrl+L; current surface, modal findings list,
  read-only).
- **Agent facade** (`src/agent.rs`): typed actions over the
  three models (summaries, find, cell read/write, append
  paragraph/slide, replace-all, notes), deny-by-default
  read-only until the host grants write, bounded text, every
  attempt audited in-memory, and deliberately no file,
  network or shell action. Registered on the crabby-agent bus
  as 11 `office.*` verbs (catalog 392 after Store union) over in-process models
  (demo documents in `register_suite`); writes are
  confirmation-gated and not undoable through the bus. Live
  host-state wiring (the running window's documents) and the
  capability-grant UX are still owed.
- **i18n** (`src/i18n.rs`): chrome message catalog in
  English/Spanish/German/French with English fallback
  (`CRABBY_OFFICE_LOCALE`, else `LC_ALL`, else `LANG`); wired strings are
  the app subtitles, demo/new status, presenter status,
  ribbon tabs/groups/buttons/badges (70 chrome labels,
  incl. a11y semantic labels) and the Open/Find/Replace/
  unsaved-changes prompt and result statuses (Leap-1).
  Long action-result statuses (save/export/sort/merge
  details) are still English-only, and document content is
  never translated.

- **Pivot tables** (`src/pivot.rs`, Leap-19): aggregation
  engine over evaluated cell values — multi-field row
  groups, optional cross-tab column field, filters,
  sum/count/count-numbers/average/min/max/median/sample
  stddev/distinct/product, true-aggregate row/column/grand
  totals (not averages of averages), percent-of-grand,
  label/value sorting (numeric-aware, blank last), top-N
  with the remainder folded into an explicit `(other)` row,
  non-numeric values counted and reported rather than
  coerced, text + CSV renderings, and `pivot_from_sheet`
  over a live rectangle (formulas contribute evaluated
  values). Leap-23 adds date grouping (row/column field
  of ISO date/datetime text or Excel serials grouped by
  year/quarter/month/ISO week/day, grouped-label filters,
  non-dates kept under their own label and counted,
  blanks stay `(blank)`) and calculated value fields
  (arithmetic over `[Field]` bucket sums with comparisons
  and ABS/SQRT/MIN/MAX/ROUND/lazy IF, Excel semantics;
  undefined buckets blank and counted, unknown/ambiguous
  fields refuse). Leap-25 adds the pivot builder: a spec
  grammar (`rows:`/`cols:`/`values:sum:Field|count`/
  `calc:`/`filter:`/`date:`/`sort:`/`top:`/`percent:`/
  `grand:`, quoted field names, unknown/ambiguous fields
  refuse with a reason), percent-of-row/column and running
  totals, materialisation into a fresh sheet (overwrite of
  a non-empty rectangle refused whole; values are
  materialised, not a live pivotTable — rebuild after
  source edits), a Data-ribbon Pivot prompt in the window
  (Light/Dark/Glass), and a read-only agent verb
  `sheets.pivot` returning summary + CSV. Leap-26 adds the
  agent materialise verb `sheets.pivot_materialise`
  (read-write grant required even to plan; `confirm:false`
  returns the target rectangle + empty/non-empty verdict and
  writes nothing, `confirm:true` materialises values into an
  existing sheet, overwrite refused whole; it is not a live
  pivotTable; the same verb landed as Leap-32 on the
  bos-next branch, below). Still owed: XLSX/ODS pivotTable
  parts;
  calculated fields are a
  single value field (no extra calculated columns beside a
  plain aggregate, no calculated items), and date grouping
  has no start/end range or multi-level auto-expansion
  (group two fields explicitly for year+month).
- **Dynamic-array spill (Leap-25)** (`src/spill.rs` +
  sheet integration): SORT/SORTBY/UNIQUE/FILTER/SEQUENCE/
  TAKE/DROP/HSTACK/VSTACK/TOCOL/TOROW/WRAPROWS/WRAPCOLS/
  EXPAND/CHOOSECOLS/CHOOSEROWS/TEXTSPLIT/MODE.MULT/TREND,
  whole-row/column INDEX (0 index) and XLOOKUP, broadcast
  arithmetic/comparisons and an elementwise whitelist
  (ABS/ROUND/UPPER/IF/IFERROR/IS*/...), `A1#` spill-range
  references, ghost cells (not stored, not persisted;
  typing into one obstructs), `#SPILL!` on obstruction
  (stored cell, merge, earlier spill, grid edge; address
  order wins), `#CALC!` for empty FILTER/DROP, accent/
  danger outlines + semantic labels in the grid
  (Light/Dark/Glass). XLSX writes `_xlfn._xlws.`/`_xlfn.`
  spellings and ODS `COM.MICROSOFT.*`, both stripped back
  on import; ghost cells are not written (the anchor
  formula + cached value travel, the reader recalcs).
  Leap-26 closes the named spill gaps: implicit
  intersection (`@` operator plus legacy scalar-context
  intersection for ranges/names/spill refs/array calls,
  host-cell relative, out-of-extent `#VALUE!`), broadcast
  shape mismatch pads `#N/A` to the larger extent,
  omitted-argument `,,` syntax (missing = parameter default
  in scalar/optional positions, empty in aggregate lists),
  cross-sheet `Sheet!A1#` references (linked spill
  rectangles, obstructed `#SPILL!`, missing `#REF!`), bare
  range/name/spill-ref anchors, lazy array branches
  (IF/CHOOSE/IFS/SWITCH/IFERROR/IFNA), `ROW()`/`COLUMN()`
  host-cell forms, RAND/RANDBETWEEN/RANDARRAY (volatile per
  recalc, coherent across anchor/ghosts/dependents;
  SplitMix64 seeded from time/PID/counter — deterministic
  stream, not a cryptographic or high-quality statistical
  RNG claim), and LINEST (OLS normal equations, optional
  known-x, forced-zero intercept, Excel five-row stats
  block; unified with Swoop-D `src/regress.rs` in the merge,
  so collinear x drops Excel-style rather than Leap-26's
  `#NUM!` refusal). Import maps `_xlfn.SINGLE(x)` to `@(x)` and
  `_xlfn.ANCHORARRAY(A1)` to `A1#`; export writes `@`/`A1#`
  literally and `_xlfn.RANDARRAY` /
  `COM.MICROSOFT.RANDARRAY`. Honest limits: spill capped at
  100,000 cells; Excel/LibreOffice acceptance and
  recalculation of literal `@`/`A1#` export and the ODS
  spellings are unverified (testing backlog); no live
  pivotTable part (materialise verb above).
- **BOS refill depth (2026-12-18)**: Sheets gained the math/
  trig/text/info family (SIN..ATANH, EXP/LN/LOG/LOG10,
  DEGREES/RADIANS, EVEN/ODD/MROUND/QUOTIENT/CEILING.MATH/
  FLOOR.MATH, XOR/TRUE/FALSE/NA, CONCATENATE/TEXT (documented
  format subset: sections, percent/currency/thousands,
  ISO date/time codes, quoted literals; unknown formats are
  `#VALUE!`, not guessed)/FIXED/DOLLAR/T/N/TYPE/ISNONTEXT/
  CLEAN/ADDRESS, lazy CHOOSE/SWITCH, ROW/COLUMN/ROWS/COLUMNS,
  ISREF/ISFORMULA/FORMULATEXT; SWITCH/XOR/CEILING.MATH/
  FLOOR.MATH/ISFORMULA/FORMULATEXT/CONCAT carry `_xlfn.` in
  .xlsx and strip back on import; MOD now takes the divisor's
  sign as in Excel). Writer gained table-of-contents
  generation/insertion and document statistics (words/chars/sentences/reading and
  speaking minutes). Slides gained deck-wide find/replace
  (shape text + notes, one undo step) and a presenter timing
  plan from notes word counts. Chunk-4 wired the GUI (Writer
  Contents/Stats ribbon, Slides Find/Replace prompts + Timing)
  and agent verbs writer.toc/stats/insert_toc,
  slides.find/replace_all/timing. Leap-27 wires the GUI
  further:
  Writer Insert > Contents (one undo step, honest no-heading
  no-op) and Review > Stats panel, Slides Show/Review >
  Timing panel, and deck-wide Find/Replace prompts cycling
  shape-text/notes hits. Leap-28 (chief/bos-next13) wires
  agent/bus verbs for them: `office.writer_contents` /
  `writer_insert_contents` (write, confirmation) /
  `writer_stats` / `slides_timing` / `slides_replace_all`
  (write, confirmation) plus the previously facade-only
  `office.sheets_pivot`; reads are sensitive, writes are
  confirmation-gated and audited, catalog pin measured on
  the bos-next12 base (730 measured on base, stale 691 pin corrected, + 16 BOS verbs = 746).
  Leap-29 adds deterministic model pagination for Writer:
  US Letter, 1-inch margins, documented glyph-class width
  estimates, greedy wrap, heading space/keep-with-next,
  widow/orphan control and row-wise table splits. TOC
  entries and navigation headings carry model page numbers;
  inserted TOC lines use dot leaders and iterate to a fixed
  point because the TOC itself shifts later headings. This
  is explicitly not print/PDF pagination: real font metrics
  and printer output are not modelled, and the inserted
  TOC remains ordinary text refreshed by re-running
  Contents. Leap-30 adds repeated table headers (a
  splitting table reserves its header height on every
  continuation page and never strands the header alone;
  `repeat_header` persists in CRABDOC and imported header
  rows repeat by default), live fields (Contents heading +
  TOC field paragraph, page-number and page-count fields;
  cached rendering in the runs, fixed-point refresh in
  place via Insert > Live contents / Review > Refresh
  fields, persisted field kind in CRABDOC), and a
  print/PDF model (`src/print.rs`): Letter/A4/Legal page
  setup with orientation/margins/header-footer templates,
  a preview honesty surface (Review > Print/PDF modal,
  paper cycling, Export PDF; CLI `--print-preview` /
  `--export-pdf` for .crabdoc/.md/.txt) and a pure-Rust
  PDF 1.4 writer (core Helvetica, no embedded fonts,
  WinAnsi replacements counted before writing, repeated
  headers drawn, fields print their cache). It is still
  not print fidelity: no printer/spooler, no embedded
  fonts, model line breaks.
  ROW()/COLUMN() with no argument and bracket-relative R1C1
  ADDRESS need a host cell the evaluator does not carry and
  are honest `#VALUE!`.

- **Leap-20 conditional formatting**: priority-ordered rules
  over ranges (cell-is with formula operands, text
  contains/begins/ends/equal, duplicate/unique, top/bottom
  items/percent, above/below-average, and relative formula
  rules), differential fill/ink/bold/italic styles with
  per-property priority cascade and stop-if-true, evaluated
  live in the grid (`Sheet::effective_format`), Data >
  Conditional prompt (`>100 fill:FFC7CE ink:9C0006 bold`,
  `between`, `contains:`, `duplicate`, `top:10`,
  `above-average`, `formula:$A1>50`, `clear`) + Clear cond.,
  undo/redo and insert/delete row/column shifting, own-format
  `cf` records, `.xlsx` `<conditionalFormatting>` + `<dxfs>`
  export and import (priority order, sqref multi-ranges;
  colour scales/data bars/icon sets/time-period rules are
  reported as warnings, not approximated), and lint findings
  for low-contrast rule styles and rules matching nothing.
  ODS conditional formatting landed in Leap-24 (below).
  Leap-31 wires agent/bus CF/DV rules verbs (below).
- **Leap-21 visual/time conditional formatting**: 2/3-stop
  colour scales (min/max/num/percent/percentile/formula
  CFVO thresholds, interpolated fill in priority cascade),
  data bars (clamped fraction, colour, show/hide value) and
  icon sets (17 Excel sets, percent thresholds from the
  prompt, reverse, show/hide value) evaluated live
  (`Sheet::cf_visual`, grid bar + bucket glyph in
  Light/Dark/Glass, semantic label carries the visual), plus
  time-period rules (today/yesterday/tomorrow/last7Days/
  this/last/next week/month) against an explicit anchor
  date — prompt `scale:F8696B-FFEB84-63BE7B`, `bar:638EC6`,
  `icons:3traffic`, `time:this-month@2026-12-18` (bare
  `time:today` anchors to real UTC today in the UI, stored
  in the label). Own-format `cf` scale/bar/icons/time
  records, `.xlsx` `<colorScale>`/`<dataBar>`/`<iconSet>`/
  `timePeriod` export and import (priority order; imported
  time-period rules have no anchor and match nothing until
  Data > Re-anchor, which now re-anchors them with dynamic
  filters; lint names unanchored rules). ODS visual rules
  landed in Leap-24 (below); icon glyphs are bucket
  shapes, not Excel's artwork; agent/bus verbs landed in Leap-31 (below).

- **Leap-23 data validation**: whole/decimal/date/time/
  text-length comparison rules (formula operands relative
  to the rule top-left), fixed and range-sourced list
  rules, and custom-formula rules, with allow-blank,
  dropdown, stop/warning/information error styles and
  error/prompt text. Data > Validate prompt (`whole
  between 1 10`, `list:Red,Green,Blue`, `list:$F$1:$F$3`,
  `date >=2026-01-01`, `textlen <=20`, `custom:$A1>0`,
  `no-blank warn msg:<text>`, `clear`) + Clear valid.;
  typed entry is enforced in the grid (Stop rejects and
  keeps the edit up, Warning/Information accept with the
  message in the status line; formula entry is not judged,
  matching Excel), invalid cells are circled in
  Light/Dark/Glass with the violation in the semantic
  label, undo/redo and insert/delete row/column shifting
  cover the rules, own-format `dv` records round-trip,
  `.xlsx` `<dataValidations>` export and import (sqref
  multi-ranges, inverted `showDropDown` flipped both ways,
  ISO date operands written as Excel serials; cross-sheet
  list sources reported, not approximated), and lint
  findings for invalid cells and blank list sources.
  ODS data validation landed in Leap-24 (below). Leap-26 adds the
  dropdown picker model backend (`dv_dropdown_choices` —
  fixed order / live range values, blanks skipped,
  case-insensitive dedup, bounded — and `dv_apply_choice`,
  exact listed spelling only, Stop rules honoured, one undo
  step). Leap-27 (chief/bos-next12) wires the in-window
  picker: Data > Pick opens a modal list (current value
  highlighted, Up/Down + Enter or click applies through
  `dv_apply_choice`, Esc closes unchanged, honest refusal
  with no list rule or an empty list, en/es/de/fr chrome,
  Light/Dark/Glass). Leap-28 wires agent/bus
  `office.sheets_dv_choices` (sensitive read, current value
  + bounded choices, honest no-rule/empty refusal) and
  `office.sheets_dv_apply_choice` (write + confirmation,
  exact listed spelling only, Stop rules honoured, audited)
  and localises the picker (current) marker en/es/de/fr.

- **Leap-24 ODS conditional formatting + data validation**:
  `.ods` export writes standard `style:map` conditions
  (cell-is/between/formula, materialised on the range cells,
  capped at 100,000 cells per rule) plus LibreOffice
  `calcext:conditional-formats` inside each table for every
  rule kind (text, duplicate/unique, top/bottom,
  above/below-average, colour scales, data bars, icon sets,
  date-is), and `table:content-validations` for every
  validation kind (whole/decimal/date/time/text-length,
  fixed and range lists, custom formula; allow-blank,
  dropdown display-list, error/prompt title+message+style),
  with cells referencing their validation by name. Import
  reads calcext when present, else reconstructs cell-is/
  between/formula rules from style:map cell groups, and
  joins validation definitions to the bounding box of
  referencing cells; unsupported conditions and cross-sheet
  list sources are warnings, not approximations. Syntax was
  grounded in LibreOffice's own ODS output and verified
  2026-12-18 by LibreOffice headless conversion of a
  Crabby-written `.ods` (11 CF rules incl. scale/bar/icons/
  time-period and 8 validation rules) to `.xlsx` with all
  rules surviving; not opened in real Excel. Honest losses:
  stop-if-true has no ODF carrier (LibreOffice drops it
  too), time-period anchors do not travel (re-anchor after
  import, as with .xlsx), equal-text rides as calcext
  `equal-text` (LibreOffice writes contains-text for it),
  icon-set reverse/show-value round-trip in Crabby but
  LibreOffice conversion dropped them, and CF/DV ranges
  past the materialisation cap keep their calcext/
  validation definition without per-cell references.
  Agent/bus verbs landed in Leap-31 (below).

- **Swoop-D regression + matrix family** (`src/regress.rs`):
  `LINEST` (multi-variable, `const`/`stats` five-row block:
  coefficients reversed, standard errors, R^2/se-y, F/df,
  SSreg/SSresid, `#N/A` padding), `LOGEST` (exponential fit,
  stats in log space, non-positive y `#NUM!`), `GROWTH`,
  multi-variable `TREND` with `const` argument, and
  `MMULT`/`MINVERSE`/`MDETERM`, all spilling through the
  Leap-25 engine and composing with INDEX/aggregates.
  Collinear variables drop Excel-style (coefficient and
  standard error 0, df counts only retained variables);
  perfect fits report se 0 and F `#DIV/0!`. `TREND` data is
  now strict like Excel (text/blank `#VALUE!`, errors
  propagate; Leap-25 silently dropped non-numeric pairs).
  All seven names are pre-2007, so `.xlsx` writes them bare
  and `.ods` plain OpenFormula. Solver is normal equations
  with partial pivoting (less stable than QR on badly
  scaled data — named limit). Verification is unit tests
  against hand-computed values; not recalculated in real
  Excel/LibreOffice for this swoop.

- **Chief 01:41 function family**: thirty pre-2007 names the
  evaluator previously answered `#NAME?` for — `FACT`,
  `FACTDOUBLE`, `COMBIN`, `PERMUT`, `MULTINOMIAL`, `FISHER`,
  `FISHERINV`, `ROMAN` (forms 0-4), `DELTA`, `GESTEP`,
  `SUMX2MY2`, `SUMX2PY2`, `SUMXMY2`, `SERIESSUM`, `SLN`,
  `SYD`, `DDB`, `DB`, `VDB`, `IPMT`, `PPMT`, `CUMIPMT`,
  `CUMPRINC`, `EFFECT`, `NOMINAL`, `DOLLARDE`, `DOLLARFR`,
  `MIRR`, `XNPV`, `XIRR`. All bare in `.xlsx`, plain
  OpenFormula in `.ods`. Limits: `ROMAN` forms 1-4 use a
  greedy widest-subtractive-pair rule matching the
  documented 499 examples, not verified against Excel for
  every value; `XNPV`/`XIRR` dates must be serial numbers
  (imported date cells are ISO text, so those are `#VALUE!`);
  depreciation/loan iteration
  is capped (periods past 1,000,000 are `#NUM!`). Unit tests
  against documented Excel examples; not recalculated in
  real Excel/LibreOffice for this bundle.
- **Database function family**: `DSUM`, `DAVERAGE`, `DCOUNT`,
  `DCOUNTA`, `DMAX`, `DMIN`, `DPRODUCT`, `DSTDEV`, `DSTDEVP`,
  `DVAR`, `DVARP`, `DGET` over a header-row database range
  with a label-or-index field and a criteria range (repeated
  criteria headers AND, criteria rows OR, blank criteria
  cells unconstrained, a blank condition row matching every
  record). Plain text criteria match by prefix with
  wildcards (Excel's database rule); `="=text"` demands exact
  text; comparison criteria reuse the COUNTIF engine.
  `DGET` is `#VALUE!` on no match and `#NUM!` on several;
  no-match aggregates follow Excel (sum/count/extremes/
  product 0, average/variance `#DIV/0!`). All pre-2007
  names, bare in `.xlsx`, plain OpenFormula in `.ods`.
  Limits: computed criteria (a criteria header naming no
  database column) are `#VALUE!`, not evaluated; an error
  cell in a tested column or in the aggregated field
  propagates (except `DCOUNTA`, which counts it); the
  record x criteria scan is capped. Unit tests only; not
  recalculated in real Excel/LibreOffice for this bundle.

- **Array constants**: `{1,2;3,4}` (comma = column,
  semicolon = row) parse as a first-class array value —
  bare `={1,2;3,4}` spills through the Leap-25 engine
  (`#SPILL!` on obstruction), aggregates and paired/matrix
  functions take them (`SUM`, `SUMPRODUCT`, `SUMXMY2`,
  `MMULT`, `MDETERM`, database criteria), broadcast
  arithmetic/comparisons and the elementwise whitelist
  apply, and `INDEX`/`MATCH`/`XMATCH`/`XLOOKUP`/`VLOOKUP`/
  `HLOOKUP`/`ROWS`/`COLUMNS`/`COUNTIFS`-family shapes read
  them (including scalar-nested `INDEX` and the classic
  `VLOOKUP(x,{0,"low";5,"mid"},2,TRUE)` banding table).
  Elements are constants only — signed/percent numbers,
  text, `TRUE`/`FALSE`, error literals; a ref, name, call,
  nested array, empty element or ragged row is `#VALUE!`,
  and total elements are capped at the 100,000 spill cap.
  `;` still separates function arguments outside braces.
  Copy/fill translation, insert/delete-row shifting and
  defined-name rename leave constants verbatim (including
  ref-shaped string elements). `.xlsx` carries the Excel
  spelling verbatim both ways; `.ods` converts to/from the
  OpenFormula `{1|2;3|4}` spelling (TRUE/FALSE bare inside
  the braces; `TRUE()` on import normalises), and a
  malformed ODS array refuses to the cached value with a
  warning. Limits: scalar context is `#VALUE!` (no implicit
  intersection, as for ranges); scalar functions outside
  the elementwise whitelist flatten their arguments as they
  already did for ranges, so e.g. `SIN({0,1})` does not
  spill; LibreOffice recalculation of the ODS spelling is
  unverified for this bundle (unit round-trips only).
- **Leap-19 dynamic-filter clock re-anchor**: date-kind
  dynamic filters can be re-anchored to a host-supplied
  today (`Sheet::reanchor_dynamic_filters`, Data >
  Re-anchor across workbook tabs, exact changed/current/
  imported-bounds counts); the filter prompt accepts bare
  `dynamic:today` anchored to the real UTC date at apply
  time (anchor stored in the label, explicit `@date` still
  wins, no-anchor parse still refuses). Anchor is UTC, not
  host-local — the platform layer exposes no zone here —
  and re-anchoring is a user action, not automatic on open.

- **Leap-23 cross-sheet formulas**: `Sheet2!A1`,
  `'My Sheet'!A1:B2`, `SUM(Sheet2!A1:A9)`,
  `Sheet2!DefinedName`, and 3-D `SUM(Jan:Feb!A1)` evaluate
  via `recalc_workbook` (linked value snapshots, fixpoint
  rounds bounded by sheet count + 2, Tarjan SCC cycle
  detection across sheets forced to `#CYCLE!` with error
  propagation, missing sheets `#REF!` and named in the
  report, duplicate sheet names named). Wired into the GUI
  (recalc after every Sheets edit, tab switch, add-sheet),
  the agent set-cell verb, XLSX/ODS import (ODS
  `[$Sheet.$A$1]` / `['My Sheet'.A1]` / 3-D convert; XLSX
  qualified refs pass through, external `[Book]` still
  refused to cached values), XLSX/ODS export (workbook
  recalc on clones for cached values; ODS writes
  `[$Sheet.A1:.B2]` / 3-D bracket form), own-format
  workbook round-trip, insert/delete-row ref rewriting
  (qualified refs never moved by a local insert; a
  self-qualified ref is likewise left alone) and copy/fill
  translation (relative qualified refs shift). Honest
  limits: single-sheet `recalc()` reuses the last linked
  snapshot (stale until workbook recalc), 3-D ranges expand
  only in aggregate/argument contexts (INDEX/VLOOKUP/ROW
  over a 3-D range is `#VALUE!`), FORMULATEXT/ISFORMULA of
  a cross-sheet cell is `#VALUE!` (formula text is not in
  the value snapshot), sheet-qualified defined names export
  to ODS as the bare name (ODF names are document-scoped),
  cross-sheet data-validation list sources are still
  reported not imported, and there is no external-workbook
  reference support. Verification is unit tests only; not
  opened in real Excel/LibreOffice for this leap.

- **Leap-31 CF/DV rules manager + agent/bus verbs**: Data >
  Rules opens a modal manager over every conditional-
  formatting and data-validation rule on the active sheet
  (CF match counts, DV error style/blank policy and invalid
  total, Up/Down + click selection, two-step Delete with
  the exact rule named, one undo step, honest empty state,
  en/es/de/fr, Light/Dark/Glass opaque modal). Agent/bus
  verbs `office.sheets_cf_list` / `sheets_cf_apply` /
  `sheets_cf_clear` / `sheets_dv_list` / `sheets_dv_apply`
  / `sheets_dv_clear` use the same prompt spellings as the
  GUI (reads sensitive, writes confirmation-gated and
  audited, bounded rows with exact totals, clear-by-range
  or whole sheet with honest 0). Bare `time:<period>` CF
  specs refuse on the agent surface (no clock there; an
  explicit `@YYYY-MM-DD` anchor is required), and DV apply
  counts existing invalid cells without fixing them.

- **Leap-32 pivot materialise agent/bus verb**:
  `office.sheets_pivot_materialise` (write,
  confirmation-gated, audited) builds the pivot with the
  same range/spec spellings as the `sheets.pivot` read
  verb and writes its values into an empty target
  rectangle (`target_sheet` + `anchor`; the agent models
  are a fixed sheet slice, so no new tab is created on
  this surface — the GUI builder still opens a fresh
  Pivot tab). A non-empty or source-overlapping target
  refuses whole, the source sheet is never modified, the
  range is capped at 1M cells, and the result is
  materialised values, not a live pivotTable part
  (XLSX/ODS pivotTable parts remain owed).

- **Leap-33 chart analytics** (`src/chart.rs`):
  trendlines (linear/log/exp/power/poly2/moving-average),
  forecast, error bars (fixed/percent/std-dev/std-err)
  and data labels over a sheet range from one shared
  model behind the Sheets Data > Chart modal (drawn
  bars/trendline/error caps, preset cycling, en/es/fr/de,
  sheet never edited), CLI `--chart <file.csv|.crabsheet>
  --range A1:B7 --spec '...'`, and bus
  `office.sheets_chart` (sensitive read). Bounds refuse,
  never clamp; non-numeric/empty value cells refuse with
  the cell named. Analytics only: no editable chart part
  is written to .xlsx/.ods/.pptx and no chart object is
  stored in the sheet model; Excel/LibreOffice chart
  interop remains owed.

What does **not** exist — no compatibility is claimed:

- **No fidelity claim**: import stays read-only (the
  imported file is never overwritten); Export writes new
  files next to it. `.docx` / `.odt` / `.xlsx` /
  `.ods` / `.pptx` / `.odp` export writes only what the Crabby
  models hold — no images, headers/footers, footnotes,
  comments, hyperlinks, editable chart parts/objects;
  conditional formatting is written to `.xlsx` only (Leap-20,
  omitted from `.ods`); the `.pptx`
  master/layouts/theme and the `.odp` master page are
  minimal-but-valid (one master, five layouts, Calibri theme
  fonts / one Default master page, Liberation Sans), with no
  transitions/animations (the model has none), no rotation
  and no grouped shapes — chart shapes come back from the
  importer as ordinary shapes with their labels as text, and
  the Crabby layout name itself is not recovered on import
  (the importer infers a layout). In `.odt`, one list style
  carries one bullet/numbered kind per level, so a kind
  change at an already-used level starts a new list, and a
  list starting above level 0 (or jumping levels) nests
  through paragraph-less wrapper items that LibreOffice
  shows as empty bullets; heading/title runs export at the
  paragraph style's size/boldness, as the Writer surface
  renders them. XLSX formula text is translated to Excel's
  file spellings (Crabby-only `AVG` becomes `AVERAGE`;
  post-2007 functions including `MODE.MULT`/`UNICHAR`/
  `UNICODE` carry `_xlfn.`, and the importer strips it back
  to a live formula; ODS uses OpenFormula with
  `COM.MICROSOFT.` for the 2010 family incl. `MODE.MULT`);
  other Crabby-only spellings, if added, would still show
  `#NAME?` in Excel until mapped. Cells
  past the grid are dropped and XML-1.0-illegal characters
  stripped. The OOXML packages open and recalculate in
  LibreOffice (headless conversion checked 2026-12-16) and
  round-trip through the Crabby importer in unit tests, but
  have not been opened in real Word/Excel/PowerPoint. `.ods` writing is
  verified by importer round-trip, independent zip/XML checks
  in unit tests, and LibreOffice headless conversion
  (2026-12-16: demo workbook recalculated correctly, merged
  title preserved on re-save). Save (File ribbon / Ctrl+S)
  writes the Crabby own format into the working directory
  (stem taken from the imported file name). Crabby own formats
  and `.md`/`.txt`/`.csv` open back in. There
  is no native file dialog yet: opening is via `--open`, a
  positional file argument (`.desktop %F`), or the in-window
  File > Open / Ctrl+O path prompt; a failed import shows an
  in-window error state and leaves the document untouched.
  Crabby Office is registered in the shell `SUITE_APPS`
  launcher registry, the launcher catalog, the shared suite
  icons and the Store catalog, matching
  `packaging/suite-apps.tsv`. Legacy OLE binaries (`.doc`/`.xls`/`.ppt`) and
  password-encrypted documents are refused, not opened.
  Import fidelity is partial by design (see the warning list
  above): theme colours/fonts, exact layout/pagination,
  per-run slide text styling (one style per shape),
  grouped-shape transforms, and
  functions outside the Sheets evaluator (newer/external
  Excel functions and cross-sheet ODS formulas keep their
  cached values) are approximated or reported. Imported
  worksheets all appear on the bottom sheet tabs and are
  editable; Save writes all of them as `.crabworkbook`,
  Export writes all of them as `.xlsx` and `.ods`.
- Writer editing is append-oriented in the window: typing goes
  to the current paragraph (click a heading/style to target
  it); there is no mouse text selection, no drag, no spell
  check, no images, no headers/footers beyond the drawn hints,
  no print-fidelity pagination (Leap-29 page count,
  current page, thumbnails, navigation and TOC page
  numbers come from the model pagination engine above,
  Leap-30 adds the model print/PDF path described there,
  while the editing canvas remains a scrolling block flow),
  no track changes or comments.
  Find and Replace are wired (Ctrl+F / Ctrl+H, two-field
  replace-all prompt with match count, one undo step).
- Sheets cross-sheet formulas landed in Leap-23 (below);
  Save writes the whole
  workbook (`.crabworkbook` for multi-tab, `.crabsheet` for a
  single sheet, both reopen in-app) and Export writes
  .xlsx/.ods; no
  charts as
  cell objects (the inspector chart is derived from D2:D7),
  no live pivotTable part (builder materialises values,
  below), no legacy CSE array formulas (dynamic arrays
  below), a date/time cell type
  (imported dates become ISO text).
  Formula range expansion is capped. Range selection exists
  (Shift+click / Shift+arrows, with sum/count/average in the
  status line) drives Merge/Unmerge, copy/paste and fill
  down/right. Copy/paste uses an internal clipboard only (no
  system clipboard, so nothing pastes into other apps yet),
  fill is the Ctrl+D/Ctrl+R copy form (no drag fill-handle,
  no series extrapolation), and there is no drag selection or
  column resize in the window; Delete clears the selected
  cell.
- Slides has no transitions/animations, no image shapes, no
  rotation (shapes are axis-aligned), no
  freeform paths, no drag move/resize, and text editing appends
  to the selected shape rather than offering an in-place caret.
  Speaker notes are click-to-edit (append/backspace).
  Presenter view exists (F5 / Present / From start: slide
  fills the content area, arrows/Enter/click advance,
  Previous/Next/Exit bar, Esc exits, notes never drawn on
  the audience surface; it is in-window, not a second-screen
  presenter console).
- No collaboration, cloud sync, macros, or plug-ins.
- Verification is VM/CI only: unit tests plus headless
  screenshot renders. Nothing here has been run on real
  Windows or macOS hardware.

- Leap-34 mail merge is preview/plan only: no merged
  documents are written, sent or printed, and there is no
  address-book/contacts backend (CSV file or sheet rows
  are the sources). Saved merge jobs store mapping +
  labels only, never record values. Excel/Word mail-merge
  interop (MERGEFIELD parts) is not implemented.

- Leap-35 tracked changes are a local redline model:
  accept/reject one/all/by author over insert/delete/
  replace/format changes with a 0600 sidecar, but
  Word/LibreOffice revision interop (w:ins/w:del,
  tracked formatting runs, comments anchored to ranges)
  is not implemented, and the GUI reviews a labelled
  demo revision (real revisions arrive via CLI/agent).

- Leap-36 what-if analysis is a local formula model
  (scenarios, goal seek by bisection, data tables,
  0600 sidecar): Excel/LibreOffice scenario, goal-seek
  and data-table interop is not implemented, applying a
  scenario writes model variable values only (not sheet
  cells), and the GUI panel seeds a labelled demo model
  (real models arrive via CLI/agent).

- Leap-37 document inspector and external links manager
  are recorded models (0600 sidecars): the importer does
  not yet extract hidden metadata/comments/revisions or
  link parts from OOXML/ODF packages, removing findings
  or breaking/retargeting a link does not rewrite a
  source file, and nothing is fetched to verify a link
  target (updated links are stale). Excel/Word
  inspector and link-part interop is not implemented;
  the GUI panels seed labelled demo data (real findings
  and links arrive via CLI/agent).

- Leap-38 bibliography/citations and PDF export options
  are recorded models (0600 sidecars): the importer does
  not yet extract bibliography fields from OOXML/ODF
  packages, citing rewrites no document file, and the
  model PDF exporter writes core Helvetica only, so
  tagged structure and embedded fonts are labelled plans,
  never claimed as written. Password protection refuses
  (no secret accepted). The GUI panels seed labelled demo
  data (real sources/options arrive via CLI/agent).

- Leap-39 table of figures + index and autocorrect/
  autotext are recorded models (0600 sidecars): the
  importer does not yet extract caption/index fields or
  autocorrect entries from OOXML/ODF packages, inserting
  records the plan in the model only (source file
  unchanged, nothing scanned or paginated), and the
  autocorrect preview edits no document and learns
  nothing automatically. The GUI panels seed labelled
  demo data (real captions/entries arrive via CLI/agent).

- Leap-40 readability + writing goals and subtotals +
  outline groups are recorded models (0600 sidecars):
  readability analyses supplied text only (counts-only
  snapshots, syllables are a labelled vowel-group
  estimate, no document is scanned or edited, no
  OOXML/ODF extraction) and subtotals compute over
  recorded rows (no sheet cells are read, inserted,
  hidden or rewritten; outline collapse is a model plan).
  The GUI panels seed labelled demo data (real
  text/rows arrive via CLI/agent).

- Leap-41 defined-names manager, data consolidation and
  slide handouts are recorded models (0600 sidecars):
  the manager audits recorded names over the existing
  sheet name model but rewrites no cells/formulas,
  consolidation combines recorded rows and writes no
  target cells, and handouts are a layout/page-plan
  preview (nothing rendered, printed or exported; no
  OOXML/ODF extraction for any of the three). The GUI
  panels seed labelled demo data (real entries/rows/
  slides arrive via CLI/agent). Slide master editing and
  print titles remain open.

- Leap-43 theme variants, conditional-format manager,
  cross-references/bookmarks and slide animation/
  triggers are recorded models (0600 sidecars): variants
  audit missing slots/contrast over the existing styles
  but render/export nothing, the CF manager orders and
  previews recorded rules over supplied values but reads
  or formats no cells, cross-references plan exact
  insert text but leave the source unchanged, and
  animation plans a preview timeline but plays/exports
  nothing. The GUI panels seed labelled demo data (real
  entries arrive via CLI/agent). OOXML/ODF interop for
  all four remains open.

- Leap-42 slide master editor and print titles are
  recorded models (0600 sidecars): the master editor
  audits recorded layouts/placeholders/theme over the
  existing fixed export master but renders/changes/
  exports nothing, and print titles record repeat
  rows/columns, print area and page setup with a preview
  page plan (nothing printed; per-page counts are a
  stated estimate). The GUI panels seed labelled demo
  data (real layouts/setup arrive via CLI/agent). OOXML/
  ODF master and print-title interop remain open.

Leap-44 closed: slide transitions, writer
sections/headers-footers, footnote/endnote manager
and document properties/custom fields as recorded
editor models (GUI panels, CLI, agent verbs, 0600
sidecars). Real OOXML/ODF interop for transitions,
sections, notes and properties remains open; nothing
is played, exported or written into files yet.

Leap-45 closed: sheets DV manager depth, sheets
external data connections and slides presenter view
as recorded editor models over the Leap-22 DV rules,
Writer external links and presenter drawing/timing
estimate (GUI panels, CLI, agent verbs, 0600
sidecars). Real workbook/deck interop remains open:
no cell is read or changed, nothing is fetched or
contacted, and nothing is played.

Leap-46 closed: writer master document, slides
custom shows and sheets sparklines manager as
recorded editor models (fresh audit: all three were
absent) with GUI panels, CLI, agent verbs and 0600
sidecars. Real OOXML/ODF interop remains open: no
subdocument is read/merged/expanded, nothing is
played, and no cell is read or sparkline drawn.

Leap-47 closed: sheets solver, writer text boxes, equations and sheets array formulas as recorded editor models (GUI panels, CLI, agent verbs, 0600 sidecars). Real interop remains open: nothing is solved, placed, typeset or evaluated.

Leap-48 closed (chief lane 4, 2026-12-22): Sheets
`TEXTBEFORE`/`TEXTAFTER` and `VALUETOTEXT`/`ARRAYTOTEXT`
as real evaluated functions (previously absent). Delimiter
may be a scalar, range or array constant (a delimiter list;
longest wins at one position, occurrences never overlap,
negative instance scans from the end so overlapping
delimiters segment in reverse), `instance_num` (0 or beyond
text length is `#VALUE!`, beyond occurrences `#N/A`),
`match_mode` case folding (Unicode lowercase), `match_end`
virtual end occurrence, lazy `if_not_found` of any type,
empty delimiter matches immediately and empty text returns
empty, per Microsoft's documented semantics. An array text
broadcasts/spills while an array delimiter stays a list.
`VALUETOTEXT` concise/strict (strict quotes text, doubling
embedded quotes; blanks coerce to `0`; an error value
becomes its code as text, a cycle still propagates) and
broadcasts elementwise; `ARRAYTOTEXT` concise is the
row-major `, `-joined list, strict the `{a,b;c,d}`
array-constant spelling, both capped at 32,767 chars with
`#VALUE!`. All four carry `_xlfn.` in .xlsx and
`COM.MICROSOFT.*` in .ods and strip back on import;
Excel/LibreOffice recalculation of those spellings is
unverified (testing backlog), and no GUI function-picker
entry was added (formulas type and evaluate as written).

Leap-49 closed (chief lane 4, 2026-12-22): Sheets
`REGEXTEST`/`REGEXEXTRACT`/`REGEXREPLACE` as real evaluated
functions (previously absent: no evaluation and no
`_xlfn.`/`COM.MICROSOFT.*` spellings, so Excel regex formulas
imported as dead names). Own bounded backtracking engine in
`src/regex_funcs.rs` (classes/POSIX, `\d\w\s`, anchors/`\b`,
named groups, greedy/lazy `{n,m}`, backreferences, lookahead,
inline flags, `\Q...\E`; step budget makes catastrophic
patterns `#VALUE!`, never a hang). `REGEXEXTRACT` return_mode
0 first match (broadcasts over array text/pattern), 1 all
matches as a spill column, 2 capture groups as a spill row
(non-participating group `#N/A`, no groups `#VALUE!`);
`REGEXREPLACE` occurrence 0/n/-n with `$1`/`$&`/`$$`/`${name}`
refs; `case_sensitivity` 0/1 on all three. Still open:
lookbehind refused as `#VALUE!`, atomic groups parse as plain
groups, possessive quantifiers as greedy, forward named
backreferences refused, Excel/LibreOffice recalculation of
the spellings and edge semantics unverified (testing
backlog), no GUI function-picker entry.

Leap-50 closed (chief lane 4, 2026-12-22): Sheets
`GROUPBY`/`PIVOTBY` as real evaluated spill functions
(previously absent: no evaluation and no
`_xlfn.`/`COM.MICROSOFT.*` spellings, so Excel grouping
formulas imported as dead names), plus standalone
`PERCENTOF`. New `src/groupby.rs`: multi-level row/column
fields, eta aggregators (`SUM`/`AVERAGE`/`COUNT`/`COUNTA`/
`MAX`/`MIN`/`PRODUCT`/`MEDIAN`/`MODE.SNGL`/`STDEV.S`/
`STDEV.P`/`VAR.S`/`VAR.P`/`PERCENTOF`, single or
`HSTACK(...)` of several), `field_headers` 0/1/2/3 plus
automatic detection, `total_depth` grand/subtotals with
negative totals-first placement, scalar and vector
`sort_order`, `filter_array`, GROUPBY `field_relationship`
(hierarchy/table), PIVOTBY omitted `col_fields` and
`relative_to` 0-4 PERCENTOF bases. Totals aggregate the
underlying records, empty PIVOTBY intersections are blank,
blank group keys count as `0`, text keys compare
case-insensitively. Still open: a `LAMBDA(...)` or
`VSTACK(...)` aggregator is refused `#VALUE!` (LAMBDA
aggregators not wired into GROUPBY/PIVOTBY yet, never a
silent wrong result);
exact Excel header-row layout for multi-aggregation
PIVOTBY, automatic-mode corner cases and eta-name storage
in XLSX/ODS are unverified against real Excel/LibreOffice
(testing backlog); no GUI function-picker entry.
`LET`/`LAMBDA`/`MAP`/`REDUCE`/`SCAN`/`BYROW`/`BYCOL`/
`MAKEARRAY`/`ISOMITTED` as real evaluated functions
(previously absent: no evaluation, no spill registration,
no `_xlfn.`/`COM.MICROSOFT.*` spellings, so modern Excel
LET/LAMBDA formulas imported as dead names). Closure by
substitution: LET binds sequentially (scalar/array/LAMBDA
values, shadowing of outer bindings and defined names,
error values bound so `IFERROR` catches them and an
unused error binding does not poison the result, 126-pair
cap); LAMBDA invocation is postfix (`LAMBDA(x,x+1)(5)`,
bound-variable `f(5)`), with captured bindings, optional
`[x]` parameters + `ISOMITTED`, currying, branch-selected
lambdas, and recursive LET-bound lambdas (self-reference
marker substituted per invocation) under nested-depth
96 / total-call 2,000,000 caps refusing `#NUM!`. MAP
takes several same-shape arrays, BYROW/BYCOL pass
row/column slices, MAKEARRAY passes 1-based row/column,
REDUCE folds row-major with scalar/array/LAMBDA
accumulators (omitted initial seeds from the first
element), SCAN spills the running accumulator in the
array's shape; element errors are error cells in landed
spills. Uncalled LAMBDA is `#CALC!`; wrong arity, shape
mismatch, duplicate/cell-reference parameters and
non-LAMBDA callables are `#VALUE!`. All nine carry
`_xlfn.` in `.xlsx` and `COM.MICROSOFT.*` in `.ods` and
strip back on import. Still open: defined-name (Name
Manager) LAMBDAs cannot be stored (defined names are
ranges here), bare eta function names (`MAP(a,SUM)`) are
not callables, optional-parameter ODS spelling and
Excel/LibreOffice recalculation of all spellings/edge
semantics unverified (testing backlog), no GUI
function-picker entry.
Complex-number family closed (chief lane 4, 2026-12-22):
Sheets `COMPLEX` and all 25 `IM*` functions
(`IMABS`/`IMAGINARY`/`IMARGUMENT`/`IMCONJUGATE`/`IMCOS`/
`IMCOSH`/`IMCOT`/`IMCSC`/`IMCSCH`/`IMDIV`/`IMEXP`/`IMLN`/
`IMLOG10`/`IMLOG2`/`IMPOWER`/`IMPRODUCT`/`IMREAL`/`IMSEC`/
`IMSECH`/`IMSIN`/`IMSINH`/`IMSQRT`/`IMSUB`/`IMSUM`/`IMTAN`)
as real evaluated functions (previously entirely absent,
so engineering workbooks imported them as dead names).
Excel `a+bi`/`a+bj` text parse/format in
`src/complex_funcs.rs` (pure-real/pure-imaginary spellings,
scientific coefficients, suffix preserved, mixed suffixes
`#VALUE!`), principal-branch roots/logs/powers, poles and
overflow `#NUM!`, `IMARGUMENT(0)` `#DIV/0!`, logicals
refused, elementwise array broadcast/spill. Pre-2007
built-in names, so bare spelling in both .xlsx and .ods,
round-tripped on import/export. Still open: lowercase
`i`/`j` suffixes only, interior spaces refused,
coefficients print at 15 significant digits (last-bit
round-trip loss), `IMABS` via `hypot` can return finite
where Excel might overflow at ~1e308 components,
Excel/LibreOffice recalculation unverified (testing
backlog), no GUI function-picker entry.
Engineering base-conversion + CONVERT family closed
(chief lane 4 NEXT, 2026-12-22): Sheets `BIN2DEC`/
`BIN2HEX`/`BIN2OCT`, `DEC2BIN`/`DEC2HEX`/`DEC2OCT`,
`HEX2BIN`/`HEX2DEC`/`HEX2OCT`, `OCT2BIN`/`OCT2DEC`/
`OCT2HEX` and `CONVERT` as real evaluated functions
(previously entirely absent, so engineering workbooks
imported them as dead names). Excel fixed-width model in
`src/convert_funcs.rs`: 10-character spellings with the
sign bit at 10/30/40 bits, two's-complement negatives,
result constrained to the destination signed range
(`HEX2BIN` only -512..=511), `places` padding 1..=10
ignored for negatives, invalid digits/over-long
spellings `#NUM!`, decimal input truncated toward zero.
`CONVERT` covers the Excel unit table (mass, distance,
time with a 365.25-day year, pressure, force, energy,
power, magnetism, temperature incl. Rankine/Reaumur
with below-absolute-zero `#NUM!`, volume, area,
information, speed), case-sensitive codes with aliases,
SI prefixes on metric units (squared/cubed for
`m2`/`m3`), binary prefixes on `bit`/`byte`, unknown or
cross-category units `#N/A`, elementwise broadcast.
Pre-2007 built-ins, bare spelling in both .xlsx and
.ods. Still open: Excel/LibreOffice recalculation of
edge semantics unverified (places error precedence,
exact prefixable-unit set, mmHg factor, `ms`-style
prefix readings), no GUI function-picker entry, no
real Windows/macOS proof.

Securities/bond family closed (chief lane 4, 2026-12-22):
`DAYS360`, `YEARFRAC`, `COUPDAYBS`/`COUPDAYS`/`COUPDAYSNC`/
`COUPNCD`/`COUPNUM`/`COUPPCD`, `ACCRINT`/`ACCRINTM`,
`PRICE`/`PRICEDISC`/`PRICEMAT`, `YIELD`/`YIELDDISC`/
`YIELDMAT`, `DURATION`/`MDURATION`, `DISC`/`INTRATE`/
`RECEIVED`, `TBILLEQ`/`TBILLPRICE`/`TBILLYIELD` and
`AMORLINC` as real evaluated functions (previously absent:
zero occurrences, so fixed-income workbooks imported them
as dead names). New `src/bond_funcs.rs`: day-count bases
0-4 (US/European 30/360 with their distinct month-end and
February rules, actual/360, actual/365, ISDA actual/actual
split by calendar year), coupon schedules anchored on
maturity at frequency 1/2/4 with month-end anchoring,
quasi-coupon accrued interest incl. calc_method, clean
price with Excel's one-coupon-period special formula,
yield by bisection inversion, Macaulay/modified duration,
discount-security and T-bill formulas (TBILLEQ
semiannual form beyond 182 days), linear depreciation
prorated over the first period, elementwise broadcast,
bare .xlsx/.ods spelling round-trip. Still open:
`ODDFPRICE`/`ODDFYIELD`/`ODDLPRICE`/`ODDLYIELD` and
`AMORDEGRC` absent; Excel/LibreOffice recalculation of
edge semantics (basis-1 denominators, TBILLEQ beyond 182
days, February 30/360 corners, ACCRINT calc-method
corners, YEARFRAC reversed dates) unverified (testing
backlog); no GUI function-picker entry.

Odd-coupon + AMORDEGRC family closed (chief lane 4,
2026-12-22 16:41 EST): `ODDFPRICE`/`ODDFYIELD`/
`ODDLPRICE`/`ODDLYIELD` and `AMORDEGRC` as real
evaluated functions (previously absent, the documented
remainder of the securities family). One quasi-coupon
cashflow model in `src/bond_funcs.rs`: quasi periods
anchored on the first-coupon (ODDF) or last-interest
(ODDL) date, each overlapped quasi period contributing
overlap days over its normal length, which reduces to
Excel's DFC/E + A/E + DSC/E short-first form and the
Nq + DSC/E long-first form; first/final coupons scaled
by the issue-to-first / last-to-maturity fraction,
accrued subtracted, regular coupons to maturity,
ODDFYIELD by bisection inversion, ODDL with Excel's
simple-interest final-period discount and algebraic
ODDLYIELD inverse. Date order
(maturity > first_coupon > settlement > issue;
maturity > settlement > last_interest), negative
rate/yield and non-positive price/redemption refuse
`#NUM!`. `AMORDEGRC`: French degressive depreciation,
coefficient by rounded-up life (1.5 for 3-4 years, 2
for 5-6, 2.5 beyond), prorated rounded period 0,
declining book with whole-unit rounding, 50% of book
in the preceding-last period and 100% in the last
(total can exceed cost minus salvage), zero past the
last period, basis 2 and life rounding under 3 years
refuse `#NUM!`. Elementwise broadcast; pre-2007
built-ins, bare .xlsx/.ods spelling. Still open:
Excel/LibreOffice recalculation of quasi-period
month-end corners and AMORDEGRC salvage interaction in
the final periods unverified (testing backlog); no GUI
function-picker entry; no real Windows/macOS proof.

Probability-distribution family closed (chief lane 4,
2026-12-22 23:11 EST): the modern dotted names
(`NORM.DIST`/`NORM.S.DIST`/`NORM.INV`/`NORM.S.INV`,
`LOGNORM.DIST`/`LOGNORM.INV`, `EXPON.DIST`,
`WEIBULL.DIST`, `BINOM.DIST`/`BINOM.INV`/
`BINOM.DIST.RANGE`, `POISSON.DIST`, `HYPGEOM.DIST`,
`NEGBINOM.DIST`, `GAMMA.DIST`/`GAMMA.INV`/
`GAMMALN.PRECISE`, `BETA.DIST`/`BETA.INV`,
`CHISQ.DIST`/`CHISQ.DIST.RT`/`CHISQ.INV`/
`CHISQ.INV.RT`, `F.DIST`/`F.DIST.RT`/`F.INV`/
`F.INV.RT`, `T.DIST`/`T.DIST.2T`/`T.DIST.RT`/`T.INV`/
`T.INV.2T`, `CONFIDENCE.NORM`/`CONFIDENCE.T`,
`ERF.PRECISE`/`ERFC.PRECISE`) and every legacy
compatibility name (`NORMDIST`, `NORMSDIST`, `NORMINV`,
`NORMSINV`, `LOGNORMDIST`, `EXPONDIST`, `WEIBULL`,
`BINOMDIST`, `CRITBINOM`, `POISSON`, `HYPGEOMDIST`,
`NEGBINOMDIST`, `GAMMADIST`, `GAMMAINV`, `GAMMALN`,
`BETADIST`, `BETAINV`, `CHIDIST`, `CHIINV`, `FDIST`,
`FINV`, `TDIST`, `TINV`, `CONFIDENCE`, `ERF`, `ERFC`)
as real evaluated functions (previously absent: zero
occurrences, so statistical workbooks imported them as
dead names). Pure-Rust numerics in `src/dist_funcs.rs`:
Lanczos log-gamma, regularized incomplete gamma/beta
via series + continued fractions computed on the
tail-accurate side, erf/erfc through the incomplete
gamma, normal inverse by rational approximation +
Halley refinement, gamma/beta/chi-square/F/t inverses
by bisection on the monotone CDF. Count and
degrees-of-freedom arguments truncate, out-of-domain
arguments refuse `#NUM!`, elementwise broadcast/spill.
Dotted names carry `_xlfn.` in .xlsx and
`COM.MICROSOFT.*` in .ods and strip back on import;
legacy names are bare in both. Still open:
`HYPGEOM.DIST` cumulative sums a bounded pmf
recurrence and refuses `#NUM!` past 2,000,000 terms
instead of running unbounded on a hostile population;
hypothesis-test functions and Bessel functions were
absent then and have since landed (Bessel below;
hypothesis tests at the end of this file); Excel/LibreOffice recalculation of edge
semantics (endpoint densities, `CONFIDENCE.T` size 1,
extreme-tail underflow) unverified (testing backlog);
no GUI function-picker entry; no real Windows/macOS
proof.
- Engineering completion (chief lane 4, 2026-12-23):
  `BESSELI`/`BESSELJ`/`BESSELK`/`BESSELY` and
  `BITAND`/`BITOR`/`BITXOR`/`BITLSHIFT`/`BITRSHIFT`
  as real evaluated functions (previously absent;
  with COMPLEX/IM*, base conversions, CONVERT, DELTA
  and GESTEP this completes Excel's engineering
  category). `src/eng_funcs.rs`: J by Miller backward
  recurrence normalised by J0+2*sum J2k=1 (Hankel
  asymptotics for very large x at small order), I by
  positive series summed in log space, Y/K from
  logarithmic Y0/Y1/K0/K1 series at small x and
  Hankel asymptotics at large x plus stable forward
  recurrence. Order truncates, negative order and
  K/Y of non-positive x refuse `#NUM!`, J/I of
  negative x take parity sign, overflow `#NUM!`,
  underflow 0; order and x both beyond 2,000,000 in
  the transition region refuse `#NUM!` rather than
  guess. Bitwise operands truncate into 0..=2^48-1
  (`#NUM!` outside), negative shift reverses, left
  shift past the ceiling `#NUM!`, right shift past
  the width 0. Elementwise broadcast; BESSEL* bare
  .xlsx/.ods, BIT* `_xlfn.`/`COM.MICROSOFT.` stripped
  back on import. Still open: Excel/LibreOffice
  recalculation of edge semantics (negative-order
  truncation corner, BESSELY(0,0), oversize shifts,
  extreme orders) unverified (testing backlog); no
  GUI function-picker entry; no real Windows/macOS
  proof.
Math & Trig completion (chief lane 4, 2026-12-23):
`ACOT`/`ACOTH`/`COT`/`COTH`/`CSC`/`CSCH`/`SEC`/`SECH`,
`BASE`/`DECIMAL`, `FLOOR.PRECISE`/`CEILING.PRECISE`/
`ISO.CEILING`, `ARABIC`, `COMBINA`/`PERMUTATIONA` as
real evaluated functions (previously absent; with these
every Excel Math & Trig name evaluates), plus `MUNIT`
spilling identity matrix and `SUBTOTAL`/`AGGREGATE`.
`src/math_funcs.rs`: stable hyperbolic reciprocals,
BASE 2^53 limit / DECIMAL 255-char cap, precise rounding
with significance sign ignored and zero `#DIV/0!`,
subtractive-scan ARABIC, COMBINA empty-set corners.
SUBTOTAL ignores filter-hidden rows and nested SUBTOTAL
cells in same-sheet refs; AGGREGATE options 0-7 ignore
nested SUBTOTAL/AGGREGATE, hidden rows and errors as
selected, functions 14-19 take one array plus k. Still
open: the sheet model has no manual row-hide state, so
SUBTOTAL 101-111 coincide with 1-11 and AGGREGATE
"hidden" means filter-hidden; cross-sheet/3-D refs are
values-only snapshots, so hidden/nested exclusion does
not apply there; direct scalar logical/text arguments
follow house aggregate semantics (ignored, not coerced);
Excel/LibreOffice recalculation of spellings and edge
semantics unverified (testing backlog); no GUI
function-picker entry; no real Windows/macOS proof.

- Hypothesis-test family closed (chief lane 4,
  2026-12-23 12:11 EST cycle): `T.TEST`/`TTEST`
  (paired / equal-variance pooled / unequal-variance
  Welch, one-tailed = half the two-tailed probability,
  tails/type truncate, paired length mismatch `#N/A`),
  `F.TEST`/`FTEST` (two-tailed variance-ratio
  probability, both beta tails on their accurate side),
  `CHISQ.TEST`/`CHITEST` (grid shape fixes df: one-
  dimensional n-1, r x c (r-1)(c-1); shape mismatch
  `#N/A`, zero expected `#DIV/0!`, negative counts
  `#NUM!`) and `Z.TEST`/`ZTEST` (sample sd when sigma
  omitted, sigma <= 0 `#NUM!`) as real evaluated
  functions (previously absent: the documented remainder
  of the statistical family). `dist_funcs::eval_test_family`
  reuses the distribution module's incomplete-beta /
  incomplete-gamma / erfc numerics, so small p-values do
  not cancel; text/logical/empty cells are ignored and
  errors propagate, too few points or a zero standard
  error refuses `#DIV/0!` instead of inventing a
  p-value. Dotted names carry `_xlfn.` in .xlsx and
  `COM.MICROSOFT.` in .ods and strip back on import;
  legacy names are bare in both. Still open:
  Excel/LibreOffice recalculation of edge semantics
  (exact vs truncated Welch df, constant-sample
  refusals, one-row CHISQ.TEST df, non-numeric pairs in
  CHISQ.TEST) unverified (testing backlog); no GUI
  function-picker entry; no real Windows/macOS proof.
- Text + information completion (chief lane 4,
  2026-12-23): `ASC`/`DBCS`/`JIS`, `BAHTTEXT`,
  `NUMBERVALUE`, `PHONETIC`, `CELL`, `ERROR.TYPE`,
  `INFO`, `ISERR`, `ISEVEN`, `ISODD`, `SHEET` and
  `SHEETS` as real evaluated functions (previously
  absent; with the existing text and IS* families this
  completes Excel's text and information categories).
  `src/text_info_funcs.rs` plus reference-aware dispatch
  in `sheet.rs`: full/half-width conversion incl.
  katakana dakuten decomposition/recombination, Thai
  baht spelling (million grouping, เอ็ด/ยี่สิบ/สิบ
  irregulars, satang rounding), NUMBERVALUE separator
  rules (spaces ignored, group-after-decimal and second
  decimal refused, trailing percents divide by 100),
  ISEVEN/ISODD truncation, ERROR.TYPE codes 1-8.
  CELL/INFO/SHEET(S) answer from the sheet/workbook
  model (tab order from workbook recalc). Elementwise
  broadcast; NUMBERVALUE/SHEET/SHEETS `_xlfn.`/
  `COM.MICROSOFT.` stripped back on import, rest bare.
  Still open: no phonetic-guide storage, so PHONETIC
  returns the cell text itself; CELL filename and INFO
  directory are empty and INFO origin is $A:$A$1 (no
  saved-path/startup-directory/scroll state in the
  model), CELL width is approximate character units
  from pixel width, cross-sheet CELL format/width
  refuse `#VALUE!` (linked snapshot is values-only);
  Excel/LibreOffice recalculation of edge semantics
  unverified (testing backlog); no GUI function-picker
  entry; no real Windows/macOS proof.
