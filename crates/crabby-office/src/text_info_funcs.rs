//! Excel text + information functions, completion (chief
//! lane 4, 2026-12-23): `ASC` / `DBCS` / `JIS` (full/half
//! width), `BAHTTEXT` (Thai baht words), `NUMBERVALUE`
//! (locale-independent text-to-number), `PHONETIC`,
//! `CELL`, `ERROR.TYPE`, `INFO`, `ISERR`, `ISEVEN`,
//! `ISODD`, `SHEET` and `SHEETS`.
//!
//! All fourteen names were entirely absent (zero
//! occurrences in this crate), so workbooks using them
//! imported dead names. With the existing text family
//! (LEFT/MID/TEXT/TEXTJOIN/TEXTBEFORE/.../UNICHAR) and
//! information family (ISBLANK/ISERROR/ISNA/ISREF/
//! ISFORMULA/TYPE/N/T/NA) this completes Excel's text
//! and information categories. This module is the pure
//! value-in / value-out layer (like [`crate::eng_funcs`]);
//! the reference-aware names (`CELL`, `SHEET`, `SHEETS`,
//! `PHONETIC`, `INFO`) are dispatched in `sheet.rs`,
//! which owns sheet/workbook facts. Scalar names broadcast
//! elementwise over array arguments via the elementwise
//! path in `sheet.rs`.
//!
//! Semantics follow Microsoft's documented contract:
//! - `ASC` turns full-width ASCII (U+FF01..=U+FF5E),
//!   the ideographic space and full-width katakana into
//!   half-width forms (voiced katakana decompose into
//!   base + half-width dakuten/handakuten); `DBCS` and
//!   `JIS` are the exact inverse (half-width katakana
//!   plus a dakuten mark recombine). Characters with no
//!   counterpart pass through unchanged.
//! - `BAHTTEXT` rounds to satang (hundredths), spells the
//!   baht part in Thai with million (ล้าน) grouping and
//!   the เอ็ด / ยี่สิบ / สิบ irregulars, appends บาทถ้วน
//!   for a whole amount or the satang words + สตางค์
//!   otherwise (a sub-baht amount has no บาท part), and
//!   prefixes ลบ for negatives.
//! - `NUMBERVALUE(text[, decimal[, group]])` ignores
//!   spaces anywhere, uses only the first character of
//!   each separator (defaults `.` and `,` in this
//!   locale-independent model), ignores group separators
//!   before the decimal separator, refuses a group
//!   separator after it or a second decimal separator
//!   with `#VALUE!`, divides by 100 per trailing `%`,
//!   and reads empty text as 0.
//! - `ISEVEN` / `ISODD` truncate toward zero first.
//! - `ERROR.TYPE` maps #NULL!/#DIV/0!/#VALUE!/#REF!/
//!   #NAME?/#NUM!/#N/A/#GETTING_DATA to 1..=8 and is
//!   `#N/A` for a non-error; this engine's own #SPILL! /
//!   #CALC! / #CYCLE! have no documented Excel code, so
//!   they are `#N/A` here rather than an invented number.
//!
//! Honest limits: no phonetic-guide storage exists in the
//! sheet model, so `PHONETIC` returns the cell text
//! itself (Excel's no-furigana behaviour, unverified);
//! `CELL`/`INFO` answer from the sheet model only (no
//! saved filename, startup directory, scroll origin,
//! protection or label-prefix state — see `sheet.rs`);
//! Excel/LibreOffice recalculation of edge semantics is
//! unverified (testing backlog); no GUI function-picker
//! entry.

use crate::sheet::CellValue;

type R = Result<CellValue, String>;

fn arity(values: &[CellValue], lo: usize, hi: usize) -> Result<(), String> {
    if values.len() < lo || values.len() > hi {
        Err("#VALUE!".into())
    } else {
        Ok(())
    }
}

fn text_of(v: &CellValue) -> Result<String, String> {
    match v {
        CellValue::Text(s) => Ok(s.clone()),
        CellValue::Number(n) => Ok(crate::sheet::format_number(*n)),
        CellValue::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.into()),
        CellValue::Empty => Ok(String::new()),
        CellValue::Error(e) => Err(e.clone()),
    }
}

/// Full-width katakana and punctuation with a half-width
/// form, as (full, half). Voiced/semi-voiced katakana are
/// handled by decomposition below, not listed here.
const KATAKANA: &[(char, char)] = &[
    ('。', '｡'),
    ('「', '｢'),
    ('」', '｣'),
    ('、', '､'),
    ('・', '･'),
    ('ヲ', 'ｦ'),
    ('ァ', 'ｧ'),
    ('ィ', 'ｨ'),
    ('ゥ', 'ｩ'),
    ('ェ', 'ｪ'),
    ('ォ', 'ｫ'),
    ('ャ', 'ｬ'),
    ('ュ', 'ｭ'),
    ('ョ', 'ｮ'),
    ('ッ', 'ｯ'),
    ('ー', 'ｰ'),
    ('ア', 'ｱ'),
    ('イ', 'ｲ'),
    ('ウ', 'ｳ'),
    ('エ', 'ｴ'),
    ('オ', 'ｵ'),
    ('カ', 'ｶ'),
    ('キ', 'ｷ'),
    ('ク', 'ｸ'),
    ('ケ', 'ｹ'),
    ('コ', 'ｺ'),
    ('サ', 'ｻ'),
    ('シ', 'ｼ'),
    ('ス', 'ｽ'),
    ('セ', 'ｾ'),
    ('ソ', 'ｿ'),
    ('タ', 'ﾀ'),
    ('チ', 'ﾁ'),
    ('ツ', 'ﾂ'),
    ('テ', 'ﾃ'),
    ('ト', 'ﾄ'),
    ('ナ', 'ﾅ'),
    ('ニ', 'ﾆ'),
    ('ヌ', 'ﾇ'),
    ('ネ', 'ﾈ'),
    ('ノ', 'ﾉ'),
    ('ハ', 'ﾊ'),
    ('ヒ', 'ﾋ'),
    ('フ', 'ﾌ'),
    ('ヘ', 'ﾍ'),
    ('ホ', 'ﾎ'),
    ('マ', 'ﾏ'),
    ('ミ', 'ﾐ'),
    ('ム', 'ﾑ'),
    ('メ', 'ﾒ'),
    ('モ', 'ﾓ'),
    ('ヤ', 'ﾔ'),
    ('ユ', 'ﾕ'),
    ('ヨ', 'ﾖ'),
    ('ラ', 'ﾗ'),
    ('リ', 'ﾘ'),
    ('ル', 'ﾙ'),
    ('レ', 'ﾚ'),
    ('ロ', 'ﾛ'),
    ('ワ', 'ﾜ'),
    ('ン', 'ﾝ'),
];

/// Voiced katakana as (voiced, unvoiced full-width base,
/// mark): mark is the half-width dakuten (ﾞ) or
/// handakuten (ﾟ).
const VOICED: &[(char, char, char)] = &[
    ('ガ', 'カ', 'ﾞ'),
    ('ギ', 'キ', 'ﾞ'),
    ('グ', 'ク', 'ﾞ'),
    ('ゲ', 'ケ', 'ﾞ'),
    ('ゴ', 'コ', 'ﾞ'),
    ('ザ', 'サ', 'ﾞ'),
    ('ジ', 'シ', 'ﾞ'),
    ('ズ', 'ス', 'ﾞ'),
    ('ゼ', 'セ', 'ﾞ'),
    ('ゾ', 'ソ', 'ﾞ'),
    ('ダ', 'タ', 'ﾞ'),
    ('ヂ', 'チ', 'ﾞ'),
    ('ヅ', 'ツ', 'ﾞ'),
    ('デ', 'テ', 'ﾞ'),
    ('ド', 'ト', 'ﾞ'),
    ('バ', 'ハ', 'ﾞ'),
    ('ビ', 'ヒ', 'ﾞ'),
    ('ブ', 'フ', 'ﾞ'),
    ('ベ', 'ヘ', 'ﾞ'),
    ('ボ', 'ホ', 'ﾞ'),
    ('ヴ', 'ウ', 'ﾞ'),
    ('ヷ', 'ワ', 'ﾞ'),
    ('ヸ', 'ヰ', 'ﾞ'),
    ('ヹ', 'ヱ', 'ﾞ'),
    ('ヺ', 'ヲ', 'ﾞ'),
    ('パ', 'ハ', 'ﾟ'),
    ('ピ', 'ヒ', 'ﾟ'),
    ('プ', 'フ', 'ﾟ'),
    ('ペ', 'ヘ', 'ﾟ'),
    ('ポ', 'ホ', 'ﾟ'),
];

fn half_of(full: char) -> Option<char> {
    KATAKANA.iter().find(|(f, _)| *f == full).map(|(_, h)| *h)
}

fn full_of(half: char) -> Option<char> {
    KATAKANA.iter().find(|(_, h)| *h == half).map(|(f, _)| *f)
}

/// `ASC`: full-width to half-width.
pub fn asc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{ff01}'..='\u{ff5e}' => {
                out.push(char::from_u32(c as u32 - 0xfee0).unwrap_or(c));
            }
            '\u{3000}' => out.push(' '),
            _ => {
                if let Some((_, base, mark)) = VOICED.iter().find(|(v, _, _)| *v == c) {
                    // ヸ/ヹ bases ヰ/ヱ have no half-width form;
                    // keep the voiced char whole rather than
                    // emitting a full-width base + mark.
                    match half_of(*base) {
                        Some(half) => {
                            out.push(half);
                            out.push(*mark);
                        }
                        None => out.push(c),
                    }
                } else if let Some(half) = half_of(c) {
                    out.push(half);
                } else {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// `DBCS` / `JIS`: half-width to full-width.
pub fn jis(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // Half-width katakana + dakuten/handakuten mark
        // recombines into the voiced full-width char.
        if let Some(full) = full_of(c) {
            if let Some(mark) = chars.get(i + 1).filter(|m| matches!(m, 'ﾞ' | 'ﾟ')) {
                if let Some((voiced, _, _)) = VOICED
                    .iter()
                    .find(|(_, base, m)| *base == full && m == mark)
                {
                    out.push(*voiced);
                    i += 2;
                    continue;
                }
            }
            out.push(full);
            i += 1;
            continue;
        }
        match c {
            '!'..='~' => out.push(char::from_u32(c as u32 + 0xfee0).unwrap_or(c)),
            ' ' => out.push('\u{3000}'),
            'ﾞ' => out.push('゛'),
            'ﾟ' => out.push('゜'),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

const THAI_DIGITS: [&str; 10] = [
    "ศูนย์",
    "หนึ่ง",
    "สอง",
    "สาม",
    "สี่",
    "ห้า",
    "หก",
    "เจ็ด",
    "แปด",
    "เก้า",
];
/// Places inside one six-digit (ล้าน) group, unit first.
const THAI_PLACES: [&str; 6] = ["", "สิบ", "ร้อย", "พัน", "หมื่น", "แสน"];

/// Spell a non-negative integer given as decimal digits
/// (no sign, no leading zeros unless the value is "0").
fn thai_integer(digits: &str) -> String {
    if digits == "0" {
        return THAI_DIGITS[0].into();
    }
    let bytes: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    thai_integer_groups(&bytes)
}

/// Group-wise Thai spelling (six digits per ล้าน group).
fn thai_integer_groups(bytes: &[u8]) -> String {
    let len = bytes.len();
    let groups = len.div_ceil(6);
    let mut out = String::new();
    for g in (0..groups).rev() {
        // Digit slice for group g (0 = lowest).
        let hi = len - g * 6;
        let lo = hi.saturating_sub(6);
        let slice = &bytes[lo..hi];
        if slice.iter().all(|&d| d == 0) {
            continue;
        }
        for (j, &d) in slice.iter().enumerate() {
            if d == 0 {
                continue;
            }
            let place = slice.len() - 1 - j;
            match place {
                0 => {
                    // เอ็ด when anything higher was spoken,
                    // in this group or a higher one.
                    if d == 1 && (!out.is_empty() || j > 0) {
                        out.push_str("เอ็ด");
                    } else {
                        out.push_str(THAI_DIGITS[d as usize]);
                    }
                }
                1 => {
                    match d {
                        1 => {}
                        2 => out.push_str("ยี่"),
                        _ => out.push_str(THAI_DIGITS[d as usize]),
                    }
                    out.push_str(THAI_PLACES[1]);
                }
                _ => {
                    out.push_str(THAI_DIGITS[d as usize]);
                    out.push_str(THAI_PLACES[place]);
                }
            }
        }
        for _ in 0..g {
            out.push_str("ล้าน");
        }
    }
    out
}

/// `BAHTTEXT(number)`.
pub fn bahttext(number: f64) -> Result<String, String> {
    if !number.is_finite() {
        return Err("#NUM!".into());
    }
    // Round to satang via fixed formatting so very large
    // amounts keep their digit string (f64 integer satang
    // would overflow long before the spelling does).
    let fixed = format!("{:.2}", number.abs());
    let (baht, satang) = fixed.split_once('.').unwrap_or((&fixed, "00"));
    let baht = baht.trim_start_matches('0');
    let baht = if baht.is_empty() { "0" } else { baht };
    let satang: u32 = satang.parse().unwrap_or(0);
    if baht == "0" && satang == 0 {
        return Ok("ศูนย์บาทถ้วน".into());
    }
    let mut out = String::new();
    if number < 0.0 {
        out.push_str("ลบ");
    }
    if baht != "0" {
        out.push_str(&thai_integer(baht));
        out.push_str("บาท");
        if satang == 0 {
            out.push_str("ถ้วน");
            return Ok(out);
        }
    }
    out.push_str(&thai_integer(&satang.to_string()));
    out.push_str("สตางค์");
    Ok(out)
}

/// `NUMBERVALUE(text[, decimal_separator[, group_separator]])`.
pub fn numbervalue(values: &[CellValue]) -> R {
    arity(values, 1, 3)?;
    // A numeric argument passes through, as in Excel; an
    // empty cell / empty text is 0.
    let text = match &values[0] {
        CellValue::Number(n) => return Ok(CellValue::Number(*n)),
        CellValue::Empty => return Ok(CellValue::Number(0.0)),
        CellValue::Error(e) => return Err(e.clone()),
        CellValue::Bool(_) => return Err("#VALUE!".into()),
        CellValue::Text(s) => s.clone(),
    };
    let separator = |idx: usize, default: char| -> Result<char, String> {
        match values.get(idx) {
            None | Some(CellValue::Empty) => Ok(default),
            Some(v) => text_of(v)?
                .chars()
                .next()
                .ok_or_else(|| "#VALUE!".to_string()),
        }
    };
    let decimal = separator(1, '.')?;
    let group = separator(2, ',')?;
    if decimal == group {
        return Err("#VALUE!".into());
    }
    // Spaces are ignored anywhere in the text.
    let cleaned: String = text.chars().filter(|c| *c != ' ').collect();
    if cleaned.is_empty() {
        return Ok(CellValue::Number(0.0));
    }
    let (sign, rest) = match cleaned.strip_prefix('-') {
        Some(r) => (-1.0, r),
        None => (1.0, cleaned.strip_prefix('+').unwrap_or(&cleaned)),
    };
    // Trailing percent signs each divide by 100.
    let percents = rest.chars().rev().take_while(|c| *c == '%').count();
    let body = &rest[..rest.len() - percents];
    if body.is_empty() {
        return Err("#VALUE!".into());
    }
    let mut seen_decimal = false;
    let mut digits = String::new();
    let mut any_digit = false;
    for c in body.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            any_digit = true;
        } else if c == decimal {
            if seen_decimal {
                return Err("#VALUE!".into());
            }
            seen_decimal = true;
            digits.push('.');
        } else if c == group {
            if seen_decimal {
                return Err("#VALUE!".into());
            }
            // Group separators before the decimal point are
            // ignored, wherever they sit.
        } else {
            return Err("#VALUE!".into());
        }
    }
    if !any_digit {
        return Err("#VALUE!".into());
    }
    let value: f64 = digits.parse().map_err(|_| "#VALUE!".to_string())?;
    let value = sign * value / 100f64.powi(percents as i32);
    if value.is_finite() {
        Ok(CellValue::Number(value))
    } else {
        Err("#NUM!".into())
    }
}

/// `ERROR.TYPE(error_val)`: documented codes 1..=8, else
/// `#N/A` (including this engine's own #SPILL!/#CALC!/
/// #CYCLE!, which have no documented Excel code).
pub fn error_type(value: &CellValue) -> R {
    let CellValue::Error(e) = value else {
        return Err("#N/A".into());
    };
    let code = match e.as_str() {
        "#NULL!" => 1.0,
        "#DIV/0!" => 2.0,
        "#VALUE!" => 3.0,
        "#REF!" => 4.0,
        "#NAME?" => 5.0,
        "#NUM!" => 6.0,
        "#N/A" => 7.0,
        "#GETTING_DATA" => 8.0,
        _ => return Err("#N/A".into()),
    };
    Ok(CellValue::Number(code))
}

/// Scalar dispatch for the value-only names.
pub fn eval_text_info(name: &str, values: &[CellValue]) -> R {
    match name {
        "ASC" | "DBCS" | "JIS" => {
            arity(values, 1, 1)?;
            let text = text_of(&values[0])?;
            Ok(CellValue::Text(if name == "ASC" {
                asc(&text)
            } else {
                jis(&text)
            }))
        }
        "BAHTTEXT" => {
            arity(values, 1, 1)?;
            Ok(CellValue::Text(bahttext(values[0].as_number()?)?))
        }
        "NUMBERVALUE" => numbervalue(values),
        "ISEVEN" | "ISODD" => {
            arity(values, 1, 1)?;
            let n = values[0].as_number()?.trunc();
            let even = n % 2.0 == 0.0;
            Ok(CellValue::Bool(even == (name == "ISEVEN")))
        }
        _ => Err("#NAME?".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(name: &str, arg: &str) -> String {
        match eval_text_info(name, &[CellValue::Text(arg.into())]).unwrap() {
            CellValue::Text(s) => s,
            other => panic!("{name}({arg:?}) = {other:?}"),
        }
    }

    fn num(name: &str, values: &[CellValue]) -> f64 {
        match eval_text_info(name, values).unwrap() {
            CellValue::Number(n) => n,
            other => panic!("{name} = {other:?}"),
        }
    }

    #[test]
    fn asc_jis_width_conversion() {
        // Full-width ASCII and ideographic space.
        assert_eq!(text("ASC", "Ｅｘｃｅｌ　１２３！"), "Excel 123!");
        assert_eq!(text("JIS", "Excel 123!"), "Ｅｘｃｅｌ　１２３！");
        assert_eq!(text("DBCS", "Excel"), "Ｅｘｃｅｌ");
        // Katakana both ways, voiced decomposition/recombine.
        assert_eq!(text("ASC", "カタカナ"), "ｶﾀｶﾅ");
        assert_eq!(text("JIS", "ｶﾀｶﾅ"), "カタカナ");
        assert_eq!(text("ASC", "ガンバッテ"), "ｶﾞﾝﾊﾞｯﾃ");
        assert_eq!(text("JIS", "ｶﾞﾝﾊﾞｯﾃ"), "ガンバッテ");
        assert_eq!(text("ASC", "パピプペポ"), "ﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟ");
        assert_eq!(text("JIS", "ﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟ"), "パピプペポ");
        assert_eq!(text("ASC", "ヲー・、。"), "ｦｰ･､｡");
        assert_eq!(text("JIS", "ｦｰ･､｡"), "ヲー・、。");
        // No counterpart: unchanged. Round trip is identity
        // on convertible text.
        assert_eq!(text("ASC", "漢字abc"), "漢字abc");
        let sample = "ＡＢＣａｂｃ１２３ガンバッテ　パピプ";
        assert_eq!(jis(&asc(sample)), sample);
        let half = "ABCabc123ｶﾞﾝﾊﾞｯﾃ ﾊﾟﾋﾟﾌﾟ";
        assert_eq!(asc(&jis(half)), half);
    }

    #[test]
    fn bahttext_documented_examples() {
        // Microsoft's documented example.
        assert_eq!(bahttext(1234.0).unwrap(), "หนึ่งพันสองร้อยสามสิบสี่บาทถ้วน");
        assert_eq!(bahttext(2500.75).unwrap(), "สองพันห้าร้อยบาทเจ็ดสิบห้าสตางค์");
        assert_eq!(bahttext(2.5).unwrap(), "สองบาทห้าสิบสตางค์");
        assert_eq!(bahttext(0.75).unwrap(), "เจ็ดสิบห้าสตางค์");
        assert_eq!(bahttext(125.0).unwrap(), "หนึ่งร้อยยี่สิบห้าบาทถ้วน");
        assert_eq!(bahttext(0.0).unwrap(), "ศูนย์บาทถ้วน");
        assert_eq!(bahttext(1.0).unwrap(), "หนึ่งบาทถ้วน");
        assert_eq!(bahttext(10.0).unwrap(), "สิบบาทถ้วน");
        assert_eq!(bahttext(11.0).unwrap(), "สิบเอ็ดบาทถ้วน");
        assert_eq!(bahttext(21.0).unwrap(), "ยี่สิบเอ็ดบาทถ้วน");
        assert_eq!(bahttext(101.0).unwrap(), "หนึ่งร้อยเอ็ดบาทถ้วน");
        assert_eq!(bahttext(0.01).unwrap(), "หนึ่งสตางค์");
        assert_eq!(bahttext(0.11).unwrap(), "สิบเอ็ดสตางค์");
        assert_eq!(bahttext(-5.0).unwrap(), "ลบห้าบาทถ้วน");
        // Million grouping, incl. a group with zero unit.
        assert_eq!(bahttext(1_000_000.0).unwrap(), "หนึ่งล้านบาทถ้วน");
        assert_eq!(bahttext(10_000_000.0).unwrap(), "สิบล้านบาทถ้วน");
        assert_eq!(bahttext(1_000_001.0).unwrap(), "หนึ่งล้านเอ็ดบาทถ้วน");
        assert_eq!(
            bahttext(12_345_678.0).unwrap(),
            "สิบสองล้านสามแสนสี่หมื่นห้าพันหกร้อยเจ็ดสิบแปดบาทถ้วน"
        );
        // Satang rounding carries into baht.
        assert_eq!(bahttext(1.999).unwrap(), "สองบาทถ้วน");
        assert_eq!(bahttext(0.004).unwrap(), "ศูนย์บาทถ้วน");
    }

    #[test]
    fn numbervalue_documented_examples() {
        let t = |s: &str| CellValue::Text(s.into());
        // Microsoft's documented examples.
        assert_eq!(
            num("NUMBERVALUE", &[t("2.500,27"), t(","), t(".")]),
            2500.27
        );
        assert_eq!(num("NUMBERVALUE", &[t("3.5%")]), 0.035);
        assert_eq!(num("NUMBERVALUE", &[t("1,234.56")]), 1234.56);
        assert_eq!(
            num("NUMBERVALUE", &[t("1.234,56"), t(","), t(".")]),
            1234.56
        );
        // Spaces ignored anywhere; empty is 0; sign; percents.
        assert_eq!(num("NUMBERVALUE", &[t(" 30 0 0 ")]), 3000.0);
        assert_eq!(num("NUMBERVALUE", &[t("")]), 0.0);
        assert_eq!(num("NUMBERVALUE", &[t("-1,250.5")]), -1250.5);
        assert_eq!(num("NUMBERVALUE", &[t("10%%")]), 0.001);
        assert_eq!(num("NUMBERVALUE", &[t(".5")]), 0.5);
        // Only the first separator character counts.
        assert_eq!(num("NUMBERVALUE", &[t("1,5"), t(",x"), t(".y")]), 1.5);
        // Group separator after decimal / second decimal /
        // junk / same separators refuse.
        for bad in ["1.234,56", "1.2.3", "abc", "1a", "-", "%", "1E5"] {
            assert_eq!(
                eval_text_info("NUMBERVALUE", &[t(bad)]),
                Err("#VALUE!".into()),
                "NUMBERVALUE({bad:?})"
            );
        }
        assert_eq!(
            eval_text_info("NUMBERVALUE", &[t("1,5"), t(","), t(",")]),
            Err("#VALUE!".into())
        );
        // Numeric passthrough and empty cell.
        assert_eq!(num("NUMBERVALUE", &[CellValue::Number(7.0)]), 7.0);
        assert_eq!(num("NUMBERVALUE", &[CellValue::Empty]), 0.0);
    }

    #[test]
    fn iseven_isodd_and_error_type() {
        let b = |name: &str, v: CellValue| match eval_text_info(name, &[v]).unwrap() {
            CellValue::Bool(b) => b,
            other => panic!("{name} = {other:?}"),
        };
        assert!(b("ISEVEN", CellValue::Number(2.0)));
        assert!(b("ISEVEN", CellValue::Number(2.9))); // truncates
        assert!(b("ISODD", CellValue::Number(-3.0)));
        assert!(b("ISEVEN", CellValue::Empty));
        assert!(!b("ISODD", CellValue::Number(0.0)));
        for (err, code) in [
            ("#NULL!", 1.0),
            ("#DIV/0!", 2.0),
            ("#VALUE!", 3.0),
            ("#REF!", 4.0),
            ("#NAME?", 5.0),
            ("#NUM!", 6.0),
            ("#N/A", 7.0),
            ("#GETTING_DATA", 8.0),
        ] {
            assert_eq!(
                error_type(&CellValue::Error(err.into())),
                Ok(CellValue::Number(code))
            );
        }
        assert_eq!(error_type(&CellValue::Number(1.0)), Err("#N/A".into()));
        assert_eq!(
            error_type(&CellValue::Error("#SPILL!".into())),
            Err("#N/A".into())
        );
    }
}
