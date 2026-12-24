//! Corpus-style hostile depth (chunk-6 depth round 2, PDF):
//! deterministic generated/mutated/truncated inputs across the
//! xref/trailer/object-stream/page-tree/content-stream/CMap/
//! signature/merge-split surfaces. No external files or deps:
//! every document is built here or from the in-crate samples,
//! and mutation is a seeded xorshift so failures reproduce.
//!
//! The specific tests pin defects this corpus reproduced
//! (false-complete scans, false-signed fields, encryption and
//! signature detection escapes through `#xx` name escapes and
//! duplicate trailer keys, silent filter/Index fallbacks, and
//! amplification caps). The sweep tests assert invariants that
//! must hold for *every* variant, not just no-panic.

use crabby_pdf::cmap::parse_cmap;
use crabby_pdf::extract::extract_runs;
use crabby_pdf::forms::FieldValue;
use crabby_pdf::sample;
use crabby_pdf::scan::{extract_text, extract_text_with_fonts, scan};
use crabby_pdf::sign::SignRequest;
use crabby_pdf::{
    decrypt_pdf, merge_pdfs, organize_pages, parse_form, sign_pdf, split_every_page, split_pdf,
    verify_pdf_signatures, PagePlan,
};
use std::collections::HashMap;

// ------------------------------------------------------------ builder

/// Assemble a plain xref-table PDF from `(num, body)` objects.
/// `trailer_extra` is spliced into the trailer dictionary.
fn build(objects: &[(u32, Vec<u8>)], root: u32, trailer_extra: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: HashMap<u32, usize> = HashMap::new();
    for (num, body) in objects {
        offsets.insert(*num, out.len());
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let size = objects.iter().map(|(n, _)| *n).max().unwrap_or(0) + 1;
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for num in 1..size {
        match offsets.get(&num) {
            Some(at) => out.extend_from_slice(format!("{at:010} 00000 n \n").as_bytes()),
            None => out.extend_from_slice(b"0000000000 65535 f \n"),
        }
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {root} 0 R {trailer_extra} >>\n\
             startxref\n{xref_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

fn stream_obj(dict_extra: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!("<< /Length {} {dict_extra} >>\nstream\n", data.len()).into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\nendstream");
    body
}

/// Minimal one-page document; `pages_dict`/`page_dict` are the
/// full bodies of objects 2 and 3, `extra` adds more objects.
fn one_page(pages_dict: &str, page_dict: &str, extra: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut objects: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, pages_dict.as_bytes().to_vec()),
        (3, page_dict.as_bytes().to_vec()),
        (4, stream_obj("", b"BT /F1 12 Tf 56 700 Td (Hello) Tj ET")),
    ];
    objects.extend_from_slice(extra);
    build(&objects, 1, "")
}

fn plain_one_page() -> Vec<u8> {
    one_page(
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        &[],
    )
}

/// zlib stream using stored (uncompressed) DEFLATE blocks, so
/// tests can craft FlateDecode data without a compressor.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    for (i, chunk) in data.chunks(65535).enumerate() {
        let last = (i + 1) * 65535 >= data.len();
        out.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    // Adler-32.
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn replace_once(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = data
        .windows(from.len())
        .position(|w| w == from)
        .unwrap_or_else(|| panic!("{from:?} not found"));
    let mut out = data[..at].to_vec();
    out.extend_from_slice(to);
    out.extend_from_slice(&data[at + from.len()..]);
    out
}

// ------------------------------------------------------------ page tree

#[test]
fn page_tree_count_mismatch_is_not_complete() {
    // /Count claims five pages, /Kids holds one: four pages are
    // missing and the scan must say so, not report complete.
    let pdf = one_page(
        "<< /Type /Pages /Kids [3 0 R] /Count 5 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        &[],
    );
    let s = scan(&pdf);
    assert_eq!(s.page_objects.len(), 1);
    assert!(!s.complete, "count mismatch must not be complete: {s:?}");
    assert!(
        s.error.as_deref().is_some_and(|e| e.contains("/Count")),
        "{:?}",
        s.error
    );
    // Merge/split refuse a false-complete source.
    assert!(merge_pdfs(&[&pdf]).is_err());
    assert!(split_every_page(&pdf).is_err());
}

#[test]
fn page_tree_non_page_leaf_is_not_a_page() {
    // A /Kids leaf that declares a non-page /Type is corrupt,
    // not a page with no contents.
    let pdf = one_page(
        "<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        &[(
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        )],
    );
    let s = scan(&pdf);
    assert_eq!(s.page_objects, vec![3]);
    assert!(!s.complete, "{s:?}");
    assert!(s.error.is_some());
}

#[test]
fn type_name_prefix_is_not_the_type() {
    // /Type /CatalogEvil is not a catalog: with no trailer
    // /Root pointing at it, the fallback must not adopt it.
    let pdf = build(
        &[
            (1, b"<< /Type /CatalogEvil /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
        ],
        9, // trailer root names a missing object
        "",
    );
    let s = scan(&pdf);
    assert!(s.page_objects.is_empty(), "{s:?}");
    assert!(!s.complete);
    // The escaped spelling of the real name still is a catalog.
    let pdf = build(
        &[
            (1, b"<< /Type /Catal#6fg /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
        ],
        9,
        "",
    );
    let s = scan(&pdf);
    assert_eq!(s.page_objects, vec![3], "{s:?}");
    assert!(s.complete, "{:?}", s.error);
}

// ------------------------------------------------------------ xref stream / objstm

/// PDF whose xref is a stream object (9) with the given extra
/// dictionary entries; entries cover objects 0..=4 and 9.
fn xref_stream_pdf(extra_dict: &str) -> Vec<u8> {
    let bodies: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
        ),
        (4, stream_obj("", b"BT (Hello) Tj ET")),
    ];
    let mut out = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: HashMap<u32, usize> = HashMap::new();
    for (num, body) in &bodies {
        offsets.insert(*num, out.len());
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    offsets.insert(9, xref_at);
    // /W [1 4 2] entries for objects 0..=9.
    let mut entries = Vec::new();
    for num in 0..=9u32 {
        match offsets.get(&num) {
            Some(at) => {
                entries.push(1u8);
                entries.extend_from_slice(&(*at as u32).to_be_bytes());
                entries.extend_from_slice(&[0, 0]);
            }
            None => entries.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]),
        }
    }
    let dict = format!(
        "<< /Type /XRef /Size 10 /Root 1 0 R /W [1 4 2] /Length {} {extra_dict} >>",
        entries.len()
    );
    out.extend_from_slice(format!("9 0 obj\n{dict}\nstream\n").as_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    out
}

#[test]
fn xref_stream_invalid_index_is_an_error_not_a_default() {
    // A present-but-invalid /Index must not silently fall back
    // to [0 /Size]: that reads entries the producer never
    // declared and reports a complete document.
    for extra in [
        "/Index [0 bogus]",
        "/Index []",
        "/Index 5",
        "/Index [0 5 7]",
    ] {
        let pdf = xref_stream_pdf(extra);
        let s = scan(&pdf);
        assert!(!s.complete, "{extra}: {s:?}");
        assert!(
            s.error.as_deref().is_some_and(|e| e.contains("/Index")),
            "{extra}: {:?}",
            s.error
        );
    }
    // The well-formed spelling still scans complete.
    let s = scan(&xref_stream_pdf("/Index [0 10]"));
    assert!(s.complete, "{:?}", s.error);
    assert_eq!(s.page_objects, vec![3]);
}

#[test]
fn object_stream_fractional_header_counts_are_refused() {
    // /N 1.9 and /First 8.5 are not the integers 1 and 8.
    let contained = b"1 0 << /Type /Catalog /Pages 2 0 R >>";
    for header in ["/N 1.9 /First 4", "/N 1 /First 4.5", "/N 1 0 R /First 4"] {
        let pdf = one_page(
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            &[(7, stream_obj(&format!("/Type /ObjStm {header}"), contained))],
        );
        let s = scan(&pdf);
        assert!(!s.complete, "{header}: {s:?}");
        assert!(s.error.is_some(), "{header}");
    }
}

#[test]
fn stream_filter_indirect_or_escaped_is_not_silently_raw() {
    // Content stream behind an indirect /Filter: the raw bytes
    // are not decoded text and must not extract as if plain.
    let pdf = build(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("/Filter 9 0 R", b"BT (Hello) Tj ET")),
            (9, b"/FlateDecode".to_vec()),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert!(
        !s.page_texts.join(" ").contains("Hello"),
        "indirect-filter stream extracted raw: {:?}",
        s.page_texts
    );
    // A non-Flate filter likewise never extracts raw bytes.
    let pdf = replace_once(&pdf, b"/Filter 9 0 R", b"/Filter /LZWDecode");
    let s = scan(&pdf);
    assert!(
        !s.page_texts.join(" ").contains("Hello"),
        "{:?}",
        s.page_texts
    );
    // The escaped spelling of FlateDecode over real flate data
    // decodes: /Flate#44ecode is the same name.
    let pdf = build(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (
                4,
                stream_obj("/Filter /Flate#44ecode", &zlib_stored(b"BT (Hello) Tj ET")),
            ),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert!(
        s.page_texts.join(" ").contains("Hello"),
        "{:?}",
        s.page_texts
    );
}

#[test]
fn object_stream_indirect_filter_is_an_error() {
    // Strict path (object streams): /Filter as a reference is
    // not "no filter" — the contained objects must not be read
    // out of undecoded bytes as a complete document.
    let contained = b"5 0 << /Note (x) >>";
    let pdf = one_page(
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        &[
            (
                7,
                stream_obj("/Type /ObjStm /N 1 /First 4 /Filter 9 0 R", contained),
            ),
            (9, b"/FlateDecode".to_vec()),
        ],
    );
    let s = scan(&pdf);
    assert!(!s.complete, "{s:?}");
    assert!(
        s.error.as_deref().is_some_and(|e| e.contains("Filter")),
        "{:?}",
        s.error
    );
}

// ------------------------------------------------------------ encryption

#[test]
fn duplicate_encrypt_null_does_not_mask_encryption() {
    // A planted `/Encrypt null` after the real entry: the scan
    // layer already treats any non-null /Encrypt as encrypted;
    // decrypt must agree instead of reporting "not encrypted".
    let pdf = sample::encrypted_sample_pdf();
    let masked = replace_once(&pdf, b"/Encrypt 20 0 R", b"/Encrypt 20 0 R /Encrypt null");
    let decrypted = decrypt_pdf(&masked, b"").expect("decrypt must not error");
    assert!(
        decrypted.is_some(),
        "duplicate /Encrypt null masked encryption"
    );
    assert!(scan(&masked).error.is_some());
    // And the null-first spelling decrypts too.
    let masked = replace_once(&pdf, b"/Encrypt 20 0 R", b"/Encrypt null /Encrypt 20 0 R");
    assert!(decrypt_pdf(&masked, b"").unwrap().is_some());
}

// ------------------------------------------------------------ signatures

fn signed_sample() -> Vec<u8> {
    sign_pdf(
        &sample::sample_pdf(),
        &SignRequest {
            seed: [7u8; 32],
            signer_name: "Corpus Signer".into(),
            reason: None,
            location: None,
            field_name: "Signature1".into(),
            page: 0,
            rect: crabby_pdf::annotations::PageRect::new(56.0, 640.0, 260.0, 64.0),
            signing_time_unix: 1_767_225_600,
        },
    )
    .expect("sign sample")
}

#[test]
fn escaped_byterange_signature_is_found_not_unsigned() {
    let signed = signed_sample();
    assert_eq!(verify_pdf_signatures(&signed).unwrap().len(), 1);
    // Same dictionary, `#xx`-escaped key spelling. The covered
    // bytes change, so the digest no longer matches — but the
    // document is signed-and-invalid, never "unsigned".
    let mut escaped = replace_once(&signed, b"/ByteRange [", b"/Byte#52ange [");
    // The escape inserted two bytes before /Contents; patch the
    // fixed-width ByteRange slots so the ranges still bracket it.
    let at = escaped
        .windows(b"/Byte#52ange [".len())
        .position(|w| w == b"/Byte#52ange [")
        .unwrap()
        + b"/Byte#52ange [".len();
    for (slot, delta) in [(1usize, 2usize), (2, 2)] {
        let start = at + slot * 11;
        let value: usize = std::str::from_utf8(&escaped[start..start + 10])
            .unwrap()
            .parse()
            .unwrap();
        escaped[start..start + 10].copy_from_slice(format!("{:010}", value + delta).as_bytes());
    }
    let reports = verify_pdf_signatures(&escaped).unwrap();
    assert_eq!(reports.len(), 1, "escaped /ByteRange read as unsigned");
    assert!(reports[0].covers_whole_file, "{:?}", reports[0]);
    assert!(!reports[0].valid(), "tampered spelling must not validate");
}

#[test]
fn escaped_signature_dict_blocks_merge_and_organize() {
    let signed = signed_sample();
    let escaped = replace_once(&signed, b"/ByteRange", b"/Byte#52ange");
    let escaped = replace_once(&escaped, b"/Type /Sig", b"/Type /S#69g");
    let err = merge_pdfs(&[&escaped]).unwrap_err();
    assert!(err.0.contains("signed"), "{err}");
    // Non-identity plan (reverse) must refuse too.
    let pages = scan(&escaped).page_objects.len();
    let plan = PagePlan::extract(&(0..pages).rev().collect::<Vec<_>>());
    let err = organize_pages(&escaped, &plan).unwrap_err();
    assert!(err.0.contains("signed"), "{err}");
    assert!(split_pdf(&escaped, "1").is_err());
}

#[test]
fn signature_field_value_must_look_like_a_signature() {
    // /ByteRange and /Contents as mere mentions (string content,
    // empty hex, non-array range) are not a signature.
    let form_pdf = |value: &str| {
        build(
            &[
                (
                    1,
                    b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>".to_vec(),
                ),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
                (
                    3,
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>"
                        .to_vec(),
                ),
                (4, stream_obj("", b"BT (Hello) Tj ET")),
                (
                    5,
                    format!("<< /FT /Sig /T (sig) /V {value} >>").into_bytes(),
                ),
            ],
            1,
            "",
        )
    };
    for value in [
        "<< /Note (/ByteRange /Contents) >>",
        "<< /Type /Sig /ByteRange [0 1 2 3] /Contents <> >>",
        "<< /Type /Sig /ByteRange (0 1 2 3) /Contents <00> >>",
        "<< /Type /Sig /ByteRange [0 1 2] /Contents <00> >>",
        "<< /Type /Sig /ByteRange [0 1 2 -3] /Contents <00> >>",
    ] {
        let form = parse_form(&form_pdf(value)).expect("form parses");
        assert_eq!(form.fields.len(), 1, "{value}");
        assert_eq!(
            form.fields[0].value,
            FieldValue::Signed(false),
            "{value} read as signed"
        );
    }
    let form = parse_form(&form_pdf(
        "<< /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >>",
    ))
    .unwrap();
    assert_eq!(form.fields[0].value, FieldValue::Signed(true));
    // Escaped key spellings count the same.
    let form = parse_form(&form_pdf(
        "<< /Type /S#69g /Byte#52ange [0 1 2 3] /Cont#65nts <00> >>",
    ))
    .unwrap();
    assert_eq!(form.fields[0].value, FieldValue::Signed(true));
}

// ------------------------------------------------------------ merge

#[test]
fn merge_copies_objstm_lookalike_object() {
    // /Type /ObjStmEvil is an ordinary object, not an object
    // stream to skip: dropping it leaves a dangling reference
    // in a merge that reports success.
    let pdf = one_page(
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
          /Resources << /XObject << /Im1 5 0 R >> >> >>",
        &[(5, b"<< /Type /ObjStmEvil /Note (keep me) >>".to_vec())],
    );
    let outcome = merge_pdfs(&[&pdf]).expect("merge");
    let text = String::from_utf8_lossy(&outcome.bytes);
    assert!(text.contains("ObjStmEvil"), "lookalike object dropped");
    assert!(scan(&outcome.bytes).complete);
}

#[test]
fn merge_survives_unterminated_fake_objects() {
    // Thousands of `N 0 obj` lines with no endobj after the
    // real document: rescanning to EOF per header is quadratic.
    let mut pdf = plain_one_page();
    for _ in 0..1500 {
        pdf.extend_from_slice(b"\n999 0 obj\n<< /Note (unterminated) >>");
    }
    let outcome = merge_pdfs(&[&pdf]).expect("merge still works");
    assert_eq!(outcome.pages, 1);
}

#[test]
fn decrypt_plain_scan_work_is_bounded() {
    // Repeated unterminated array objects: each plain-scan
    // candidate lexes to EOF before failing, so an unbounded
    // retry per header is quadratic. The /Encrypt token forces
    // the plain scan; with no trailer the answer is Ok(None).
    let mut pdf = b"%PDF-1.7\n/Encrypt\n".to_vec();
    for i in 0..800 {
        pdf.extend_from_slice(format!("\n{} 0 obj\n<< /A [", i + 1).as_bytes());
        for _ in 0..20 {
            pdf.extend_from_slice(b"1 ");
        }
    }
    assert!(matches!(decrypt_pdf(&pdf, b""), Ok(None)));
}

// ------------------------------------------------------------ content / CMap caps

#[test]
fn cmap_destination_amplification_is_capped() {
    // One source byte expanding to 32 UTF-16 units: a 1 MiB
    // shown string must not become tens of MiB of extracted
    // text per page.
    let dst = "0041".repeat(32);
    let cmap = parse_cmap(
        format!(
            "1 begincodespacerange <00> <FF> endcodespacerange \
             1 beginbfchar <41> <{dst}> endbfchar"
        )
        .as_bytes(),
    );
    let decoded = cmap.decode(&vec![b'A'; 1_000_000]);
    assert!(
        decoded.len() <= 16 * 1024 * 1024,
        "decoded {} bytes",
        decoded.len()
    );
    let mut fonts = HashMap::new();
    fonts.insert("F1".to_string(), cmap);
    let mut content = b"BT /F1 12 Tf (".to_vec();
    content.extend_from_slice(&vec![b'A'; 1_000_000]);
    content.extend_from_slice(b") Tj ET");
    let text = extract_text_with_fonts(&content, &fonts);
    assert!(text.len() <= 16 * 1024 * 1024, "extracted {}", text.len());
}

#[test]
fn content_operand_and_run_floods_are_capped() {
    // Operand flood before one operator, then a run flood.
    let mut content = Vec::new();
    for _ in 0..500_000 {
        content.extend_from_slice(b"/A ");
    }
    content.extend_from_slice(b"(x) Tj");
    assert_eq!(extract_text(&content).trim(), "x");

    let mut content = Vec::new();
    for _ in 0..1_100_000 {
        content.extend_from_slice(b"(x) Tj ");
    }
    let runs = extract_runs(&content, &HashMap::new());
    assert!(runs.len() <= 1_000_000, "{} runs", runs.len());
}

#[test]
fn cmap_token_flood_still_parses_prefix() {
    // Millions of tiny tokens: parsing stops at the token cap
    // instead of materialising every token, and mappings from
    // before the flood survive.
    let mut data = b"1 beginbfchar <41> <0042> endbfchar ".to_vec();
    for _ in 0..600_000 {
        data.extend_from_slice(b"<00> ");
    }
    let cmap = parse_cmap(&data);
    assert_eq!(cmap.decode(b"A"), "B");
}

#[test]
fn escaped_dictionary_keys_are_the_same_keys() {
    // `#xx` escapes in key names: /Pag#65s is /Pages, /K#69ds
    // is /Kids, /Cont#65nts is /Contents. A reader that only
    // searches the literal spelling sees an empty document.
    let pdf = build(
        &[
            (1, b"<< /Type /Catalog /Pag#65s 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /K#69ds [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Cont#65nts 4 0 R >>"
                    .to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert_eq!(s.page_objects, vec![3], "{s:?}");
    assert!(s.complete, "{:?}", s.error);
    assert!(
        s.page_texts.join(" ").contains("Hello"),
        "{:?}",
        s.page_texts
    );
    // A key mentioned inside a literal string is not a key:
    // the real /Pages wins over a planted string mention.
    let pdf = build(
        &[
            (
                1,
                b"<< /Note (/Pages 9 0 R) /Type /Catalog /Pages 2 0 R >>".to_vec(),
            ),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert_eq!(s.page_objects, vec![3], "{s:?}");
    assert!(s.complete, "{:?}", s.error);
}

// ------------------------------------------------------------ seeded corpus sweep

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
        (self.next() % n.max(1) as u64) as usize
    }
}

fn corpus_seeds() -> Vec<Vec<u8>> {
    vec![
        sample::sample_pdf(),
        sample::outline_sample_pdf(),
        sample::compressed_sample_pdf(),
        sample::hybrid_sample_pdf(),
        sample::layered_sample_pdf(),
        sample::linearized_sample_pdf(),
        sample::links_sample_pdf(),
        sample::attachments_sample_pdf(),
        plain_one_page(),
        xref_stream_pdf("/Index [0 10]"),
    ]
}

/// Invariants every variant must satisfy, whatever it parses as.
fn check_invariants(bytes: &[u8], label: &str) {
    let s = scan(bytes);
    if s.complete {
        assert!(s.error.is_none(), "complete with error {:?}", s.error);
        assert!(!s.page_objects.is_empty());
    }
    assert_eq!(
        s.page_texts.len(),
        s.page_objects.len(),
        "text slots must match pages"
    );
    assert_eq!(s.page_runs.len(), s.page_objects.len());
    if let Ok(reports) = verify_pdf_signatures(bytes) {
        for report in &reports {
            if report.valid() {
                assert!(report.digest_matches && report.signature_valid);
                assert!(report.certificate_self_signed && report.unsupported.is_none());
            }
        }
    }
    if let Ok(outcome) = merge_pdfs(&[bytes]) {
        let merged = scan(&outcome.bytes);
        assert_eq!(
            merged.page_objects.len(),
            outcome.pages,
            "{label}: merge output pages {:?} error {:?}",
            merged.page_objects,
            merged.error
        );
        assert!(
            merged.error.is_none(),
            "{label}: merge output: {:?}",
            merged.error
        );
        assert!(merged.complete, "{label}");
    }
    if let Ok(outcome) = split_every_page(bytes) {
        for output in &outcome.outputs {
            let part = scan(output);
            assert_eq!(part.page_objects.len(), 1, "{label}: split output");
            assert!(part.complete, "{label}: {:?}", part.error);
        }
    }
    let _ = parse_form(bytes);
}

#[test]
fn merge_preserves_non_utf8_dict_bytes() {
    // A page-dict string byte >= 0x80 is not valid UTF-8; the
    // merge page-dict rewrite must carry it through as the
    // same single byte, not a replacement character or a
    // UTF-8 expansion.
    let mut page =
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Note (caf".to_vec();
    page.push(0xE9);
    page.extend_from_slice(b") >>");
    let pdf = build(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (3, page),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
        ],
        1,
        "",
    );
    let outcome = merge_pdfs(&[&pdf]).expect("merge");
    assert!(
        outcome
            .bytes
            .windows(4)
            .any(|w| w == [b'c', b'a', b'f', 0xE9]),
        "latin-1 byte preserved"
    );
    assert!(scan(&outcome.bytes).complete);
}

#[test]
fn seeded_mutation_corpus_invariants() {
    let seeds = corpus_seeds();
    let mut rng = Rng(0xC0FF_EE15_600D_F00D);
    for round in 0..120 {
        let seed = &seeds[round % seeds.len()];
        let mut variant = seed.clone();
        match round % 4 {
            // Truncation at a seeded point.
            0 => variant.truncate(rng.below(seed.len() + 1)),
            // Seeded byte flips.
            1 => {
                for _ in 0..1 + rng.below(16) {
                    let at = rng.below(variant.len());
                    variant[at] ^= 1 << rng.below(8);
                }
            }
            // Seeded digit inflation: counts/offsets/lengths
            // are where hostile values live.
            2 => {
                let digits: Vec<usize> = variant
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.is_ascii_digit())
                    .map(|(i, _)| i)
                    .collect();
                if !digits.is_empty() {
                    for _ in 0..1 + rng.below(8) {
                        let at = digits[rng.below(digits.len())];
                        variant[at] = b'9';
                    }
                }
            }
            // Token splicing: duplicate a seeded slice elsewhere
            // (duplicate keys/objects/trailers).
            _ => {
                let start = rng.below(variant.len());
                let len = rng.below(256).min(variant.len() - start);
                let slice = variant[start..start + len].to_vec();
                let at = rng.below(variant.len() + 1);
                variant.splice(at..at, slice);
            }
        }
        check_invariants(
            &variant,
            &format!("round {round} seed {}", round % seeds.len()),
        );
    }
    // Every seed itself is a well-formed complete document.
    for (i, seed) in seeds.iter().enumerate() {
        check_invariants(seed, &format!("seed {i}"));
    }
}

// ------------------------------------------------------------ round 3

fn round3_form(names: &[&str]) -> crabby_pdf::forms::Form {
    crabby_pdf::forms::Form {
        fields: names
            .iter()
            .map(|name| crabby_pdf::forms::FormField {
                name: name.to_string(),
                kind: crabby_pdf::forms::FieldKind::Text,
                value: FieldValue::Text("original".into()),
                default_value: None,
                tooltip: None,
                read_only: false,
                required: false,
                multiline: true,
                password: false,
                comb: false,
                max_len: None,
                options: Vec::new(),
                editable_choice: false,
                radio: false,
                widgets: Vec::new(),
                unresolved_widgets: 0,
                font_size: None,
                text_color: None,
                alignment: 0,
            })
            .collect(),
        has_xfa: false,
        need_appearances: false,
    }
}

#[test]
fn round3_xfdf_spelling_variants_and_entities() {
    // XFDF from other tools: single-quoted attributes, spaces
    // around '=', value attributes, numeric character
    // references and CDATA must import as written, not be
    // silently skipped or applied literally.
    let mut form = round3_form(&["a", "b", "c", "d"]);
    let xfdf = "<xfdf><fields>\
        <field name='a'><value>one</value></field>\
        <field name = \"b\"><value xml:space=\"preserve\">two</value></field>\
        <field name=\"c\"><value>&#65;&#x42;&amp;lt;</value></field>\
        <field name=\"d\"><value><![CDATA[x < y & z]]></value></field>\
        </fields></xfdf>";
    let (applied, skipped) = form.import_xfdf(xfdf);
    assert_eq!(applied, 4, "skipped {skipped:?}");
    assert_eq!(form.field("a").unwrap().value.as_text(), "one");
    assert_eq!(form.field("b").unwrap().value.as_text(), "two");
    assert_eq!(form.field("c").unwrap().value.as_text(), "AB&lt;");
    assert_eq!(form.field("d").unwrap().value.as_text(), "x < y & z");
}

#[test]
fn round3_xfdf_valueless_and_comment_fields_do_not_apply() {
    // A self-closing / value-less field must not clear the
    // field (counted as applied) or steal the next field's
    // value; a field inside an XML comment is not a field.
    let mut form = round3_form(&["a", "b", "c"]);
    let xfdf = "<xfdf><fields>\
        <!-- <field name=\"c\"><value>commented</value></field> -->\
        <field name=\"a\"/>\
        <field name=\"b\"><value>bee</value></field>\
        </fields></xfdf>";
    let (applied, skipped) = form.import_xfdf(xfdf);
    assert_eq!(applied, 1, "skipped {skipped:?}");
    assert_eq!(form.field("a").unwrap().value.as_text(), "original");
    assert_eq!(form.field("b").unwrap().value.as_text(), "bee");
    assert_eq!(form.field("c").unwrap().value.as_text(), "original");
    assert!(skipped.iter().any(|s| s == "a"), "skipped {skipped:?}");
}

#[test]
fn round3_xfdf_long_name_does_not_apply_to_prefix_field() {
    // Names were truncated to 1025 chars before lookup, so an
    // XFDF entry for a longer name applied to a different
    // field whose name is exactly that prefix.
    let prefix = "n".repeat(1025);
    let mut form = round3_form(&[&prefix]);
    let xfdf = format!(
        "<xfdf><fields><field name=\"{}x\"><value>wrong</value></field></fields></xfdf>",
        prefix
    );
    let (applied, _skipped) = form.import_xfdf(&xfdf);
    assert_eq!(applied, 0);
    assert_eq!(form.fields[0].value.as_text(), "original");
}

#[test]
fn round3_embedded_file_truncation_is_reported() {
    // More name-tree pairs than the retained cap: the excess
    // was silently dropped and the scan still claimed
    // complete.
    let mut names = String::new();
    for i in 0..300 {
        names.push_str(&format!("(f{i}.txt) 5 0 R "));
    }
    let catalog = format!(
        "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [{names}] >> >> >>"
    );
    let pdf = build(
        &[
            (1, catalog.into_bytes()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
            (
                5,
                b"<< /Type /Filespec /F (x.txt) /EF << /F 6 0 R >> >>".to_vec(),
            ),
            (6, stream_obj("", b"data")),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert_eq!(s.embedded_files.len(), 256);
    assert!(!s.complete, "truncated attachments claimed complete");
    assert!(
        s.error.as_deref().unwrap_or("").contains("embedded"),
        "{:?}",
        s.error
    );
}

#[test]
fn round3_objstm_implausible_count_refused_before_alloc() {
    // /N past the contained-object budget must be refused
    // up front, not after reserving per-object vectors.
    let header = b"1 0 ";
    let mut body = format!(
        "<< /Type /ObjStm /N 2000000 /First {} /Length {} >>\nstream\n",
        header.len(),
        header.len()
    )
    .into_bytes();
    body.extend_from_slice(header);
    body.extend_from_slice(b"\nendstream");
    let pdf = build(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            ),
            (4, stream_obj("", b"BT (Hello) Tj ET")),
            (7, body),
        ],
        1,
        "",
    );
    let s = scan(&pdf);
    assert!(
        s.error.as_deref().unwrap_or("").contains("implausibly"),
        "{:?}",
        s.error
    );
}

#[test]
fn round3_xref_stream_overlapping_index_is_an_error() {
    // Overlapping /Index subsections claim object 1 twice in
    // one section; first-wins silently picked one.
    let bodies: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
        ),
        (4, stream_obj("", b"BT (Hello) Tj ET")),
    ];
    let mut out = b"%PDF-1.5\n".to_vec();
    let mut offsets: HashMap<u32, usize> = HashMap::new();
    for (num, body) in &bodies {
        offsets.insert(*num, out.len());
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    offsets.insert(9, xref_at);
    let entry = |num: u32| -> Vec<u8> {
        match offsets.get(&num) {
            Some(at) => {
                let mut e = vec![1u8];
                e.extend_from_slice(&(*at as u32).to_be_bytes());
                e.extend_from_slice(&[0, 0]);
                e
            }
            None => vec![0; 7],
        }
    };
    // Subsections [0..5] and [1..3]: objects 1 and 2 twice.
    let mut entries = Vec::new();
    for num in 0..5 {
        entries.extend(entry(num));
    }
    for num in 1..3 {
        entries.extend(entry(num));
    }
    let dict = format!(
        "<< /Type /XRef /Size 10 /Root 1 0 R /W [1 4 2] /Index [0 5 1 2] /Length {} >>",
        entries.len()
    );
    out.extend_from_slice(format!("9 0 obj\n{dict}\nstream\n").as_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    let s = scan(&out);
    assert!(!s.complete, "overlapping /Index claimed complete: {s:?}");
    assert!(
        s.error.as_deref().unwrap_or("").contains("twice"),
        "{:?}",
        s.error
    );
}

#[test]
fn round3_signature_scan_window_work_is_budgeted() {
    // Planted /ByteRange tokens after megabytes of filler
    // with no object bounds: each token rescanned the whole
    // 4 MiB window three times (quadratic CPU). The scan
    // must stop at a work budget and report the remainder
    // unverified instead of grinding through every token.
    let mut data = b"%PDF-1.7\n".to_vec();
    data.extend(vec![b'x'; 4 * 1024 * 1024]);
    for _ in 0..300 {
        data.extend_from_slice(b"/ByteRange [0 1 2 3] ");
    }
    let reports = verify_pdf_signatures(&data).unwrap();
    assert!(
        reports
            .iter()
            .any(|r| r.unsupported.as_deref().unwrap_or("").contains("budget")),
        "{reports:?}"
    );
}

#[test]
fn round3_form_nested_option_array_does_not_recurse_forever() {
    // /Opt as deeply nested arrays: pair parsing is
    // depth-capped and option materialisation is capped
    // during the parse, not after it.
    let depth = 50_000;
    let opt = format!("{} (x) {}", "[".repeat(depth), "]".repeat(depth));
    let field = format!("<< /FT /Ch /T (color) /Opt {opt} >>");
    let pdf = build(
        &[
            (
                1,
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>".to_vec(),
            ),
            (2, b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_vec()),
            (3, b"<< /Fields [5 0 R] >>".to_vec()),
            (
                4,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            ),
            (5, field.into_bytes()),
        ],
        1,
        "",
    );
    let form = parse_form(&pdf).unwrap();
    assert_eq!(form.fields.len(), 1);
    assert!(form.fields[0].options.len() <= 10_000);
}

#[test]
fn round3_seeded_xfdf_corpus_invariants() {
    let seed = b"<xfdf><fields><field name=\"a\"><value>one</value></field><field name='b'><value>&#65;</value></field><!-- <field name=\"c\"><value>x</value></field> --></fields></xfdf>";
    let mut rng = Rng(0x33AA_600D);
    for _ in 0..300 {
        let mut variant = seed.to_vec();
        match rng.below(3) {
            0 => variant.truncate(rng.below(variant.len() + 1)),
            1 => {
                for _ in 0..1 + rng.below(12) {
                    let at = rng.below(variant.len());
                    variant[at] ^= 1 << rng.below(8);
                }
            }
            _ => {
                let start = rng.below(variant.len());
                let len = rng.below(64).min(variant.len() - start);
                let slice = variant[start..start + len].to_vec();
                let at = rng.below(variant.len() + 1);
                variant.splice(at..at, slice);
            }
        }
        let text = String::from_utf8_lossy(&variant);
        let mut form = round3_form(&["a", "b", "c"]);
        let (applied, skipped) = form.import_xfdf(&text);
        assert!(applied <= 10_000);
        assert!(skipped.len() <= 10_001);
        for field in &form.fields {
            assert!(field.value.as_text().chars().count() <= 262_144);
        }
    }
}
