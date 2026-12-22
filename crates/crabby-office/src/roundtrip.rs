//! Seeded round-trip + hostile-input depth (chief lane 4,
//! AI-assisted). Generated documents are written through
//! every export path (`.docx`/`.odt`, `.xlsx`/`.ods`,
//! `.pptx`/`.odp`, and the sealed own formats) and re-read,
//! asserting semantic equality: same text/styles, same cell
//! displays, same slide shape texts/notes, and byte-identical
//! own-format re-serialisation. Truncated packages must fail
//! explicitly; mutated packages must never panic. Truncated
//! or single-character-mutated sealed own-format files must
//! fail explicitly (the v2 `end` seal), while legacy unsealed
//! v1 files still load.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::export::{
        export_docx, export_odp, export_ods, export_odt, export_pptx, export_xlsx,
    };
    use crate::import::{import_office, ImportedOffice};
    use crate::sheet::{
        AutoFilter, CellAddr, CellFormat, CfKind, CfOp, CfRule, CfStyle, ColourFilter,
        ColumnFilter, CustomCriterion, DvErrorStyle, DvKind, DvRule, FilterOp, NumFmt, Sheet,
        TopFilter,
    };
    use crate::slides::{Deck, Layout, Shape, ShapeKind, Slide};
    use crate::writer::{Block, Document, ParaStyle, Paragraph, Run, Table};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const TEXTS: &[&str] = &[
        "plain",
        "a < b & c > d \"q\" 'apos'",
        "unicode caf\u{e9} crab \u{4e2d}\u{6587}",
        "tab\there",
        "line1\nline2",
        "  leading and trailing  ",
        "pipe | backslash \\ end",
        "=SUM(A1:A2) not a formula here",
        "",
        "0042",
        "TRUE",
        "-17.25",
    ];

    fn gen_doc(r: &mut Rng) -> Document {
        let mut doc = Document::new(format!("Doc {}", r.below(1000)));
        doc.blocks.clear();
        for _ in 0..1 + r.below(6) {
            if r.below(4) == 0 {
                let rows = 1 + r.below(3);
                let cols = 1 + r.below(3);
                let mut t = Table::new(rows, cols);
                for i in 0..rows {
                    for j in 0..cols {
                        t.set(i, j, TEXTS[r.below(TEXTS.len())]);
                    }
                }
                doc.blocks.push(Block::Table(t));
            } else {
                let mut p = Paragraph::new("");
                p.runs.clear();
                for _ in 0..1 + r.below(3) {
                    let mut run = Run::new(TEXTS[r.below(TEXTS.len())]);
                    run.style.bold = r.below(2) == 0;
                    run.style.italic = r.below(2) == 0;
                    p.runs.push(run);
                }
                p.style = [ParaStyle::Normal, ParaStyle::Heading1, ParaStyle::Quote][r.below(3)];
                doc.blocks.push(Block::Para(p));
            }
        }
        doc
    }

    fn gen_sheets(r: &mut Rng) -> Vec<Sheet> {
        let mut sheets = Vec::new();
        for s in 0..1 + r.below(3) {
            let mut sh = Sheet::new(format!("Sheet{}", s + 1));
            for row in 0..4u32 {
                for col in 0..3u32 {
                    match r.below(5) {
                        0 => sh.set(CellAddr::new(col, row), TEXTS[r.below(TEXTS.len())]),
                        1 => sh.set(
                            CellAddr::new(col, row),
                            format!("{}", r.below(10000) as f64 / 8.0),
                        ),
                        2 => sh.set(CellAddr::new(col, row), "=1+2*3"),
                        3 => sh.set(CellAddr::new(col, row), "'0042"),
                        _ => {}
                    }
                }
            }
            sheets.push(sh);
        }
        sheets
    }

    /// A sheet exercising every own-format record family,
    /// including a filter column whose allowed values, custom
    /// criteria, top and colour facets must compose (the old
    /// reader let the later records replace the column).
    fn rich_sheet() -> Sheet {
        let mut sh = Sheet::new("Rich | Sheet");
        sh.set(CellAddr::new(0, 0), "Name");
        sh.set(CellAddr::new(1, 0), "Qty");
        sh.set(CellAddr::new(0, 1), "apples | green");
        sh.set(CellAddr::new(1, 1), "12.5");
        sh.set(CellAddr::new(1, 2), "=SUM(B2:B2)");
        sh.set_format(
            CellAddr::new(0, 0),
            CellFormat {
                bold: true,
                fill: Some(0x122A47),
                ink: Some(0xFFFFFF),
                num_fmt: NumFmt::General,
                ..Default::default()
            },
        );
        sh.set_format(
            CellAddr::new(1, 1),
            CellFormat {
                num_fmt: NumFmt::Currency,
                align_right: true,
                ..Default::default()
            },
        );
        sh.col_widths.insert(0, 180.0);
        sh.col_widths.insert(1, 90.0);
        assert!(sh.merge_cells(CellAddr::new(0, 4), CellAddr::new(1, 4)));
        sh.define_name("QtyRange", CellAddr::new(1, 1), CellAddr::new(1, 2))
            .unwrap();
        assert!(sh.set_freeze(1, 1));
        let mut column = ColumnFilter::values(vec!["apples | green".into()], true);
        column.custom = vec![CustomCriterion::new(FilterOp::Contains, "app")];
        column.custom_and = false;
        column.top = TopFilter::new(10, false, false);
        column.colour = Some(ColourFilter {
            colour: Some(0xFF0000),
            font: true,
        });
        let mut criteria = BTreeMap::new();
        criteria.insert(0, column);
        assert!(sh.set_filter(AutoFilter {
            lo: CellAddr::new(0, 0),
            hi: CellAddr::new(1, 2),
            criteria,
        }));
        assert!(sh.add_cf_rule_quiet(CfRule {
            lo: CellAddr::new(1, 1),
            hi: CellAddr::new(1, 2),
            kind: CfKind::CellIs {
                op: CfOp::GreaterThan,
                value: "10".into(),
                value2: None,
            },
            style: CfStyle {
                fill: Some(0x00FF00),
                ink: None,
                bold: Some(true),
                italic: None,
            },
            stop_if_true: false,
        }));
        assert!(sh.add_dv_rule_quiet(DvRule {
            lo: CellAddr::new(1, 1),
            hi: CellAddr::new(1, 2),
            kind: DvKind::Decimal {
                op: CfOp::GreaterEqual,
                formula1: "0".into(),
                formula2: None,
            },
            allow_blank: true,
            show_dropdown: true,
            error_style: DvErrorStyle::Stop,
            show_error: true,
            show_prompt: false,
            error_title: "Qty".into(),
            error_message: "must be >= 0".into(),
            prompt_title: String::new(),
            prompt_message: String::new(),
        }));
        sh
    }

    fn gen_deck(r: &mut Rng) -> Deck {
        let mut deck = Deck::new(format!("Deck {}", r.below(100)));
        deck.slides.clear();
        for _ in 0..1 + r.below(3) {
            let mut slide = Slide::new(Layout::TitleContent);
            slide.notes = TEXTS[r.below(TEXTS.len())].into();
            for i in 0..1 + r.below(3) {
                // Whitespace-only shape text is real content and
                // must survive; truly empty unfilled text boxes
                // are the documented placeholder normalisation.
                let text = match TEXTS[r.below(TEXTS.len())] {
                    "" => "   ",
                    t => t,
                };
                let mut sh = Shape::text_box(
                    (i + 1) as u64,
                    10.0 + i as f32 * 50.0,
                    20.0,
                    300.0,
                    60.0,
                    text,
                    18.0,
                    i == 0,
                );
                if r.below(3) == 0 {
                    sh.kind = ShapeKind::Rect;
                    sh.fill = Some(0x336699);
                }
                slide.shapes.push(sh);
            }
            deck.slides.push(slide);
        }
        deck
    }

    #[test]
    fn generated_documents_round_trip_all_formats() {
        for seed in 1..25u64 {
            let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1));
            let doc = gen_doc(&mut r);
            for (name, bytes) in [("docx", export_docx(&doc)), ("odt", export_odt(&doc))] {
                let Ok(ImportedOffice::Writer { document, .. }) = import_office(&bytes) else {
                    panic!("seed {seed} {name} re-import failed");
                };
                assert_eq!(
                    document.plain_text(),
                    doc.plain_text(),
                    "seed {seed} {name}"
                );
                assert_eq!(
                    document.blocks.len(),
                    doc.blocks.len(),
                    "seed {seed} {name}"
                );
            }
            let own = doc.to_own_format();
            let back = Document::from_own_format(&own).unwrap();
            assert_eq!(back.plain_text(), doc.plain_text(), "seed {seed} crabdoc");
            assert_eq!(back.title, doc.title, "seed {seed} crabdoc title");

            let mut sheets = gen_sheets(&mut r);
            sheets.push(rich_sheet());
            for (name, bytes) in [
                ("xlsx", export_xlsx(&sheets, 0)),
                ("ods", export_ods(&sheets, 0)),
            ] {
                let Ok(ImportedOffice::Sheets { sheets: back, .. }) = import_office(&bytes) else {
                    panic!("seed {seed} {name} re-import failed");
                };
                assert_eq!(back.len(), sheets.len(), "seed {seed} {name} count");
                for (a, b) in sheets.iter().zip(back.iter()) {
                    assert_eq!(a.name, b.name, "seed {seed} {name} name");
                    for row in 0..5u32 {
                        for col in 0..3u32 {
                            let addr = CellAddr::new(col, row);
                            assert_eq!(
                                a.display(addr),
                                b.display(addr),
                                "seed {seed} {name} {} {col},{row}",
                                a.name
                            );
                        }
                    }
                }
            }
            // Own format: byte-identical re-serialisation is
            // the semantic-equality check (records, facets,
            // rules and formats all preserved).
            let own = Sheet::workbook_to_own_format(&sheets, 0);
            let (back, active) = Sheet::workbook_from_own_format(&own).unwrap();
            assert_eq!(active, 0);
            assert_eq!(
                Sheet::workbook_to_own_format(&back, 0),
                own,
                "seed {seed} workbook re-serialisation"
            );

            let deck = gen_deck(&mut r);
            for (name, bytes) in [("pptx", export_pptx(&deck)), ("odp", export_odp(&deck))] {
                let Ok(ImportedOffice::Slides { deck: back, .. }) = import_office(&bytes) else {
                    panic!("seed {seed} {name} re-import failed");
                };
                assert_eq!(back.slides.len(), deck.slides.len(), "seed {seed} {name}");
                for (i, (a, b)) in deck.slides.iter().zip(back.slides.iter()).enumerate() {
                    let at: Vec<&str> = a.shapes.iter().map(|s| s.text.as_str()).collect();
                    let bt: Vec<&str> = b.shapes.iter().map(|s| s.text.as_str()).collect();
                    assert_eq!(at, bt, "seed {seed} {name} slide {i} shape texts");
                    assert_eq!(a.notes, b.notes, "seed {seed} {name} slide {i} notes");
                }
            }
            let own = deck.to_own_format();
            let back = Deck::from_own_format(&own).unwrap();
            assert_eq!(back.to_own_format(), own, "seed {seed} crabdeck");
        }
    }

    #[test]
    fn truncated_packages_fail_and_mutations_never_panic() {
        let mut r = Rng(0x5eed);
        let doc = gen_doc(&mut r);
        let sheets = gen_sheets(&mut r);
        let deck = gen_deck(&mut r);
        let pkgs: Vec<(&str, Vec<u8>)> = vec![
            ("docx", export_docx(&doc)),
            ("odt", export_odt(&doc)),
            ("xlsx", export_xlsx(&sheets, 0)),
            ("ods", export_ods(&sheets, 0)),
            ("pptx", export_pptx(&deck)),
            ("odp", export_odp(&deck)),
        ];
        for (name, bytes) in &pkgs {
            // Every sampled truncation is an explicit error
            // (the ZIP end-of-central-directory is gone).
            let mut cut = 0;
            while cut < bytes.len() {
                assert!(
                    import_office(&bytes[..cut]).is_err(),
                    "{name} truncation at {cut}/{} accepted",
                    bytes.len()
                );
                cut += 13;
            }
            assert!(
                import_office(&bytes[..bytes.len() - 1]).is_err(),
                "{name} tail cut"
            );
            // Single-bit mutations: Ok (a text byte flipped)
            // or an explicit error, never a panic or hang.
            for _ in 0..300 {
                let mut m = bytes.clone();
                let pos = r.below(m.len());
                m[pos] ^= 1 << r.below(8);
                let _ = import_office(&m);
            }
        }
    }

    #[test]
    fn sealed_own_formats_refuse_truncation_and_mutation() {
        let mut r = Rng(0xbeef);
        let doc = gen_doc(&mut r);
        let sheets = vec![rich_sheet()];
        let deck = gen_deck(&mut r);
        let owns: Vec<(&str, String, fn(&str) -> bool)> = vec![
            ("crabdoc", doc.to_own_format(), |s| {
                Document::from_own_format(s).is_ok()
            }),
            ("crabsheet", sheets[0].to_own_format(), |s| {
                Sheet::from_own_format(s).is_ok()
            }),
            (
                "crabworkbook",
                Sheet::workbook_to_own_format(&sheets, 0),
                |s| Sheet::workbook_from_own_format(s).is_ok(),
            ),
            ("crabdeck", deck.to_own_format(), |s| {
                Deck::from_own_format(s).is_ok()
            }),
        ];
        for (name, text, parse) in &owns {
            assert!(parse(text), "{name} sealed original parses");
            for cut in 0..text.len() {
                if text.is_char_boundary(cut) {
                    assert!(!parse(&text[..cut]), "{name} truncation at {cut} accepted");
                }
            }
            // Any single-character change breaks the seal (or
            // the grammar) and is refused explicitly.
            for _ in 0..400 {
                let mut m = text.clone().into_bytes();
                let pos = r.below(m.len());
                let orig = m[pos];
                m[pos] = if orig == b'x' { b'y' } else { b'x' };
                if let Ok(s) = std::str::from_utf8(&m) {
                    assert!(!parse(s), "{name} mutation at {pos} accepted");
                }
            }
            // Legacy unsealed v1 (header downgraded, seal
            // stripped) still loads: old files keep working,
            // they just cannot be truncation-checked.
            let legacy = text
                .replacen(" 2\n", " 1\n", 1)
                .rsplit_once("end|")
                .map(|(head, _)| head.to_string())
                .unwrap();
            if *name != "crabworkbook" {
                assert!(parse(&legacy), "{name} legacy v1 still loads");
            }
        }
    }

    #[test]
    fn crabsheet_hostile_records_fail_closed() {
        let good = rich_sheet().to_own_format();
        // Downgrade to legacy v1 so grammar (not the seal) is
        // what refuses each mutated record below.
        let legacy = good
            .replacen("CRABSHEET 2\n", "CRABSHEET 1\n", 1)
            .rsplit_once("end|")
            .map(|(head, _)| head.to_string())
            .unwrap();
        assert!(Sheet::from_own_format(&legacy).is_ok());
        for bad in [
            format!("{legacy}macro|run-me\n"),
            format!("{legacy}\n"),
            legacy.replacen("name|", "name|extra|", 1),
            legacy.replacen("cell|0|0|", "cell|x|0|", 1),
            legacy.replacen("cell|0|0|1|", "cell|0|0|2|", 1),
            legacy.replacen("colw|0|180", "colw|0|NaN", 1),
            legacy.replacen("colw|0|180", "colw|0|-5", 1),
            legacy.replacen("colw|0|180\n", "colw|0|180\ncolw|0|90\n", 1),
            // Duplicate cell overwriting the first.
            legacy.replacen(
                "input|Name\n",
                "input|Name\ncell|0|0|0|0|||0|General\ninput|Evil\n",
                1,
            ),
            // Orphan input / cell without its input.
            legacy.replacen("input|Name\n", "", 1),
            format!("{legacy}input|orphan\n"),
            // Unknown number format / token spellings.
            legacy.replacen("|General\n", "|Banana\n", 1),
            legacy.replacen("filtercrit|contains|", "filtercrit|banana|", 1),
            legacy.replacen("filtercrit|contains|", "filtercrit|!=|", 1),
            // Overlapping merge, invalid defined name.
            format!("{legacy}merge|0|4|1|5\n"),
            legacy.replacen("defined|QtyRange|", "defined|1bad name|", 1),
            // Bad escape, raw control, duplicate freeze.
            legacy.replacen("Rich \\| Sheet", "Rich \\q Sheet", 1),
            format!("{legacy}freeze|1|1\n"),
        ] {
            assert!(Sheet::from_own_format(&bad).is_err(), "accepted: {bad:?}");
        }
    }
}
