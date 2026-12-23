# Crabby Office

Writer, Sheets and Slides in one window on the Crabby UI engine —
pure Rust, no webview, no telemetry. Real document, spreadsheet
and presentation models (not a viewer): rich-text paragraphs with
styles/lists/tables, a formula engine with 40+ functions including
the `*IFS` family, XLOOKUP/XMATCH and
TEXTBEFORE/TEXTAFTER/VALUETOTEXT/ARRAYTOTEXT and
REGEXTEST/REGEXEXTRACT/REGEXREPLACE and
GROUPBY/PIVOTBY/PERCENTOF and the
LET/LAMBDA/MAP/REDUCE/SCAN/BYROW/BYCOL/MAKEARRAY family and
the securities/bond family (DAYS360/YEARFRAC, COUP*,
ACCRINT/PRICE/YIELD/DURATION, DISC/TBILL*, ODDF*/ODDL*
odd-coupon, AMORLINC/AMORDEGRC) and the
probability-distribution family (NORM/LOGNORM/EXPON/
WEIBULL/BINOM/POISSON/HYPGEOM/NEGBINOM/GAMMA/BETA/
CHISQ/F/T distributions with inverses, CONFIDENCE.*,
ERF/ERFC, plus legacy NORMSDIST/CHIDIST/TDIST-style
names),
odd-coupon, AMORLINC/AMORDEGRC), the Bessel +
bitwise engineering family (BESSELI/J/K/Y,
BITAND/BITOR/BITXOR/BITLSHIFT/BITRSHIFT) and the
text + information completion (ASC/DBCS/JIS, BAHTTEXT,
NUMBERVALUE, PHONETIC, CELL, ERROR.TYPE, INFO, ISERR,
ISEVEN, ISODD, SHEET, SHEETS),
and decks with layouts,
REGEXTEST/REGEXEXTRACT/REGEXREPLACE and the
COMPLEX/IM* complex-number family, and decks with layouts,
REGEXTEST/REGEXEXTRACT/REGEXREPLACE and the engineering
base-conversion + CONVERT family, the complete Math & Trig
category (SUBTOTAL/AGGREGATE/MUNIT, BASE/DECIMAL,
precise rounding, reciprocal trig), and decks with layouts,
shapes, speaker notes and presenter view.

Formats: imports `.docx` / `.xlsx` / `.pptx` and `.odt` / `.ods` /
`.odp` read-only (unsupported parts are reported in the import
warnings, never faked; macros never run; legacy OLE `.doc`/`.xls`/
`.ppt` and encrypted files are refused). Export writes real
`.docx`+`.odt`, `.xlsx`+`.ods` (all tabs) and `.pptx`+`.odp`
packages from the Crabby models. Save writes the Crabby own
formats (`.crabdoc`, `.crabsheet`/`.crabworkbook`, `.crabdeck`),
which reopen in-app; `.md`/`.txt`/`.csv` open too.

Run: `crabby-office [--app writer|sheets|slides]
[--theme light|dark|glass] [--demo] [--open <file>] [file]`;
`--help` lists keys, `--version` prints the version,
`--render <path>` renders one frame headlessly (screenshot QA).

Agent surface: 11 typed `office.*` verbs on the crabby-agent bus
(summaries, find, cell read/write, append paragraph/slide,
replace-all, notes) over in-process models; writes are
confirmation-gated, text is bounded, every attempt is audited,
and there is deliberately no file, network or shell action.

Standalone-app identity lives in `apps/office/app.toml`
(manifest check: `python3 tools/app-manifest/app_manifest.py
check`); generated listing/website JSON is in
`apps/office/generated/`. Honest limits — partial import
fidelity, no images/headers/footnotes/comments/track changes,
append-oriented Writer editing, no system clipboard, VM/CI-only
verification — are in [GAPS.md](GAPS.md). Not yet released as a
standalone download.
