//! Leap-13 transcription for accessibility and dictation:
//! English braille (grade 1, plus a documented grade-2
//! contraction subset) with back-translation, Morse code
//! with a timed element schedule (including Farnsworth
//! spacing), and NATO/ICAO spelling with a spoken-form
//! renderer for screen-reader dictation.
//!
//! Honest limits: this is not full UEB. Grade 2 covers the
//! strong contractions (and/for/the/with as whole words)
//! and the common groupsigns (ch/sh/th/wh/ed/er/ou/ow/st/
//! ing/ar); lower groupsigns whose cells collide with
//! punctuation are intentionally omitted so back-translation
//! stays unambiguous. Unsupported characters are reported
//! by position, never silently dropped without a trace.
//!
//! Privacy: entry wrappers refuse sensitive entries.
//! Transcription is exactly the kind of transform that
//! would launder a secret into another alphabet, so it
//! follows the same refusal rule as every other export.
//!
//! Hostile-input stance: input length, output length,
//! unsupported-position lists and Morse schedules are all
//! capped; timing arithmetic is checked.

use crate::model::{looks_sensitive, Entry};

pub const MAX_TRANSCRIBE_BYTES: usize = 65_536;
pub const MAX_TRANSCRIBE_OUTPUT_CHARS: usize = 262_144;
pub const MAX_MORSE_ELEMENTS: usize = 10_000;
const MAX_UNSUPPORTED_POSITIONS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscribeMode {
    Braille,
    BrailleGrade2,
    Unbraille,
    Morse,
    Unmorse,
    Nato,
    Unnato,
    Spoken,
}

impl TranscribeMode {
    pub fn from_token(token: &str) -> Option<TranscribeMode> {
        match token {
            "braille" => Some(TranscribeMode::Braille),
            "braille2" => Some(TranscribeMode::BrailleGrade2),
            "unbraille" => Some(TranscribeMode::Unbraille),
            "morse" => Some(TranscribeMode::Morse),
            "unmorse" => Some(TranscribeMode::Unmorse),
            "nato" => Some(TranscribeMode::Nato),
            "unnato" => Some(TranscribeMode::Unnato),
            "spoken" => Some(TranscribeMode::Spoken),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            TranscribeMode::Braille => "braille",
            TranscribeMode::BrailleGrade2 => "braille2",
            TranscribeMode::Unbraille => "unbraille",
            TranscribeMode::Morse => "morse",
            TranscribeMode::Unmorse => "unmorse",
            TranscribeMode::Nato => "nato",
            TranscribeMode::Unnato => "unnato",
            TranscribeMode::Spoken => "spoken",
        }
    }
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for Transcription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transcription")
            .field("mode", &self.mode)
            .field("output_bytes", &self.output.len())
            .field("input_chars", &self.input_chars)
            .field("output_chars", &self.output_chars)
            .field("unsupported", &self.unsupported)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct Transcription {
    pub mode: TranscribeMode,
    pub output: String,
    pub input_chars: usize,
    pub output_chars: usize,
    /// Characters with no mapping (skipped in output).
    pub unsupported: usize,
    /// Char indices of unsupported characters, capped.
    pub unsupported_positions: Vec<usize>,
}

// ---------------------------------------------------------------- braille

const CAPITAL_SIGN: u8 = 0b10_0000; // dot 6
const NUMBER_SIGN: u8 = 0b11_1100; // dots 3-4-5-6
const LETTER_SIGN: u8 = 0b11_0000; // dots 5-6

fn dots(spec: &[u8]) -> u8 {
    spec.iter().fold(0u8, |acc, d| acc | (1 << (d - 1)))
}

fn braille_letter(letter: char) -> Option<u8> {
    let spec: &[u8] = match letter {
        'a' => &[1],
        'b' => &[1, 2],
        'c' => &[1, 4],
        'd' => &[1, 4, 5],
        'e' => &[1, 5],
        'f' => &[1, 2, 4],
        'g' => &[1, 2, 4, 5],
        'h' => &[1, 2, 5],
        'i' => &[2, 4],
        'j' => &[2, 4, 5],
        'k' => &[1, 3],
        'l' => &[1, 2, 3],
        'm' => &[1, 3, 4],
        'n' => &[1, 3, 4, 5],
        'o' => &[1, 3, 5],
        'p' => &[1, 2, 3, 4],
        'q' => &[1, 2, 3, 4, 5],
        'r' => &[1, 2, 3, 5],
        's' => &[2, 3, 4],
        't' => &[2, 3, 4, 5],
        'u' => &[1, 3, 6],
        'v' => &[1, 2, 3, 6],
        'w' => &[2, 4, 5, 6],
        'x' => &[1, 3, 4, 6],
        'y' => &[1, 3, 4, 5, 6],
        'z' => &[1, 3, 5, 6],
        _ => return None,
    };
    Some(dots(spec))
}

fn braille_punctuation(c: char, _grade2: bool) -> Option<u8> {
    let spec: &[u8] = match c {
        ',' => &[2],
        ';' => &[2, 3],
        ':' => &[2, 5],
        '.' => &[2, 5, 6],
        '?' => &[2, 3, 6],
        '!' => &[2, 3, 5],
        '\'' => &[3],
        '-' => &[3, 6],
        // The dots-3-4 cell is the grade-2 "st" groupsign
        // and dots-1-2-3-4-6 is the "and" contraction;
        // from_braille takes no grade, so emitting either
        // cell for '/' or '&' would silently read back as
        // "st"/"and". Both are unsupported in both grades
        // rather than colliding (proof19).
        '/' | '&' => return None,
        _ => return None,
    };
    Some(dots(spec))
}

/// Grade-2 groupsigns, longest first for greedy matching.
const GROUPSIGNS: [(&str, &[u8]); 12] = [
    ("ing", &[3, 4, 6]),
    ("and", &[1, 2, 3, 4, 6]),
    ("for", &[1, 2, 3, 4, 5, 6]),
    ("the", &[2, 3, 4, 6]),
    ("with", &[2, 3, 4, 5, 6]),
    ("ch", &[1, 6]),
    ("sh", &[1, 4, 6]),
    ("th", &[1, 4, 5, 6]),
    ("wh", &[1, 5, 6]),
    ("ed", &[1, 2, 4, 6]),
    ("er", &[1, 2, 4, 5, 6]),
    ("ou", &[1, 2, 5, 6]),
];
const GROUPSIGNS2: [(&str, &[u8]); 3] = [("ow", &[2, 4, 6]), ("st", &[3, 4]), ("ar", &[3, 4, 5])];
/// Whole-word-only contractions.
const WHOLE_WORD: [&str; 4] = ["and", "for", "the", "with"];

fn cell_char(bits: u8) -> char {
    char::from_u32(0x2800 + u32::from(bits)).unwrap_or('\u{2800}')
}

pub fn to_braille(text: &str, grade2: bool) -> Result<Transcription, String> {
    check_input(text)?;
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    let mut in_number = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == ' ' || c == '\t' {
            out.push(' ');
            in_number = false;
            i += 1;
            continue;
        }
        if c == '\n' {
            out.push('\n');
            in_number = false;
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            if !in_number {
                out.push(cell_char(NUMBER_SIGN));
                in_number = true;
            }
            let letter = match c {
                '1'..='9' => (b'a' + (c as u8 - b'1')) as char,
                _ => 'j',
            };
            out.push(cell_char(braille_letter(letter).unwrap_or(0)));
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() {
            // Grade-2 contractions on the lowercase run.
            if grade2 {
                let rest: String = chars[i..]
                    .iter()
                    .take(4)
                    .collect::<String>()
                    .to_ascii_lowercase();
                let word_start = i == 0 || !chars[i - 1].is_ascii_alphabetic();
                let mut matched: Option<(&str, &[u8])> = None;
                for (word, spec) in GROUPSIGNS.iter().chain(GROUPSIGNS2.iter()) {
                    if !rest.starts_with(word) {
                        continue;
                    }
                    if WHOLE_WORD.contains(word) {
                        let after = i + word.len();
                        let word_end = after >= chars.len() || !chars[after].is_ascii_alphabetic();
                        if !word_start || !word_end {
                            continue;
                        }
                    }
                    if matched.map(|(w, _)| w.len()).unwrap_or(0) < word.len() {
                        matched = Some((word, spec));
                    }
                }
                if let Some((word, spec)) = matched {
                    if in_number {
                        out.push(cell_char(LETTER_SIGN));
                        in_number = false;
                    }
                    // An all-caps contraction takes the
                    // double capital sign, so back-
                    // translation restores the whole word
                    // (`THE`, not `The`).
                    let matched_text = &chars[i..i + word.len()];
                    if matched_text.len() > 1 && matched_text.iter().all(|c| c.is_ascii_uppercase())
                    {
                        out.push(cell_char(CAPITAL_SIGN));
                        out.push(cell_char(CAPITAL_SIGN));
                    } else if chars[i].is_ascii_uppercase() {
                        out.push(cell_char(CAPITAL_SIGN));
                    }
                    out.push(cell_char(dots(spec)));
                    i += word.len();
                    continue;
                }
            }
            if in_number && ('a'..='j').contains(&c.to_ascii_lowercase()) {
                out.push(cell_char(LETTER_SIGN));
            }
            in_number = false;
            if c.is_ascii_uppercase() {
                out.push(cell_char(CAPITAL_SIGN));
            }
            let bits = braille_letter(c.to_ascii_lowercase()).unwrap_or(0);
            out.push(cell_char(bits));
            i += 1;
            continue;
        }
        in_number = false;
        match braille_punctuation(c, grade2) {
            Some(bits) => out.push(cell_char(bits)),
            None => {
                unsupported += 1;
                if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                    positions.push(i);
                }
            }
        }
        i += 1;
    }
    finish(
        if grade2 {
            TranscribeMode::BrailleGrade2
        } else {
            TranscribeMode::Braille
        },
        text,
        out,
        unsupported,
        positions,
    )
}

pub fn from_braille(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut out = String::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    let mut capital_next = false;
    let mut capital_word = false;
    let mut in_number = false;
    let cells: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < cells.len() {
        let c = cells[i];
        if c == ' ' || c == '\n' || c == '\t' {
            out.push(c);
            capital_next = false;
            capital_word = false;
            in_number = false;
            i += 1;
            continue;
        }
        let code = c as u32;
        if !(0x2800..=0x28FF).contains(&code) {
            unsupported += 1;
            if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                positions.push(i);
            }
            i += 1;
            continue;
        }
        let bits = (code - 0x2800) as u8;
        if bits == CAPITAL_SIGN {
            // Double capital sign = whole word capitalised.
            if capital_next {
                capital_word = true;
                capital_next = false;
            } else {
                capital_next = true;
            }
            i += 1;
            continue;
        }
        if bits == NUMBER_SIGN {
            in_number = true;
            i += 1;
            continue;
        }
        if bits == LETTER_SIGN {
            in_number = false;
            i += 1;
            continue;
        }
        if bits == 0 {
            out.push(' ');
            in_number = false;
            capital_word = false;
            i += 1;
            continue;
        }
        // Contractions first (their cells are not letters).
        let contraction = GROUPSIGNS
            .iter()
            .chain(GROUPSIGNS2.iter())
            .find(|(_, spec)| dots(spec) == bits)
            .map(|(word, _)| *word);
        if let Some(word) = contraction {
            if in_number {
                in_number = false;
            }
            push_cased(&mut out, word, capital_next, capital_word);
            capital_next = false;
            i += 1;
            continue;
        }
        let letter = ('a'..='z').find(|&l| braille_letter(l) == Some(bits));
        if let Some(letter) = letter {
            if in_number && ('a'..='j').contains(&letter) {
                let digit = if letter == 'j' {
                    '0'
                } else {
                    (b'1' + (letter as u8 - b'a')) as char
                };
                out.push(digit);
            } else {
                in_number = false;
                push_cased(&mut out, &letter.to_string(), capital_next, capital_word);
            }
            capital_next = false;
            i += 1;
            continue;
        }
        let punct = [',', ';', ':', '.', '?', '!', '\'', '-']
            .into_iter()
            .find(|&p| braille_punctuation(p, false) == Some(bits));
        match punct {
            Some(p) => {
                out.push(p);
                in_number = false;
                capital_next = false;
                // Capital-word state ends at punctuation:
                // the next word is a new word.
                capital_word = false;
            }
            None => {
                unsupported += 1;
                if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                    positions.push(i);
                }
            }
        }
        i += 1;
    }
    finish(TranscribeMode::Unbraille, text, out, unsupported, positions)
}

fn push_cased(out: &mut String, word: &str, capitalise: bool, all_caps: bool) {
    if all_caps {
        out.extend(word.chars().flat_map(|c| c.to_uppercase()));
        return;
    }
    if capitalise {
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.extend(chars);
            return;
        }
    }
    out.push_str(word);
}

// ------------------------------------------------------------------ morse

fn morse_code(c: char) -> Option<&'static str> {
    Some(match c.to_ascii_uppercase() {
        'A' => ".-",
        'B' => "-...",
        'C' => "-.-.",
        'D' => "-..",
        'E' => ".",
        'F' => "..-.",
        'G' => "--.",
        'H' => "....",
        'I' => "..",
        'J' => ".---",
        'K' => "-.-",
        'L' => ".-..",
        'M' => "--",
        'N' => "-.",
        'O' => "---",
        'P' => ".--.",
        'Q' => "--.-",
        'R' => ".-.",
        'S' => "...",
        'T' => "-",
        'U' => "..-",
        'V' => "...-",
        'W' => ".--",
        'X' => "-..-",
        'Y' => "-.--",
        'Z' => "--..",
        '1' => ".----",
        '2' => "..---",
        '3' => "...--",
        '4' => "....-",
        '5' => ".....",
        '6' => "-....",
        '7' => "--...",
        '8' => "---..",
        '9' => "----.",
        '0' => "-----",
        '.' => ".-.-.-",
        ',' => "--..--",
        '?' => "..--..",
        '\'' => ".----.",
        '!' => "-.-.--",
        '/' => "-..-.",
        '(' => "-.--.",
        ')' => "-.--.-",
        '&' => ".-...",
        ':' => "---...",
        ';' => "-.-.-.",
        '=' => "-...-",
        '+' => ".-.-.",
        '-' => "-....-",
        '_' => "..--.-",
        '"' => ".-..-.",
        '$' => "...-..-",
        '@' => ".--.-.",
        _ => return None,
    })
}

pub fn to_morse(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut words: Vec<String> = Vec::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    for (index, word) in text.split_whitespace().enumerate() {
        let _ = index;
        let mut codes: Vec<&str> = Vec::new();
        for c in word.chars() {
            match morse_code(c) {
                Some(code) => codes.push(code),
                None => unsupported += 1,
            }
        }
        if !codes.is_empty() {
            words.push(codes.join(" "));
        }
    }
    // Positions need a second pass over char indices.
    for (i, c) in text.chars().enumerate() {
        if !c.is_whitespace()
            && morse_code(c).is_none()
            && positions.len() < MAX_UNSUPPORTED_POSITIONS
        {
            positions.push(i);
        }
    }
    finish(
        TranscribeMode::Morse,
        text,
        words.join(" / "),
        unsupported,
        positions,
    )
}

pub fn from_morse(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut out = String::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    // Token-aware: a standalone "/" token is the word
    // separator, while "-..-." is the slash character
    // itself (splitting on every '/' corrupted it).
    let mut first_word = true;
    for token in text.split_whitespace() {
        if token == "/" {
            if !first_word && !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            first_word = false;
            continue;
        }
        first_word = false;
        {
            let found = (0u8..128)
                .map(|b| b as char)
                .find(|&c| morse_code(c) == Some(token));
            match found {
                Some(c) => out.push(c),
                None => {
                    unsupported += 1;
                    if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                        positions.push(out.chars().count());
                    }
                    out.push('\u{FFFD}');
                }
            }
        }
    }
    finish(
        TranscribeMode::Unmorse,
        text,
        out.trim().to_string(),
        unsupported,
        positions,
    )
}

#[derive(Clone, Debug, PartialEq)]
pub struct MorseTiming {
    pub wpm: u32,
    pub farnsworth_wpm: Option<u32>,
    pub unit_ms: u32,
    pub total_ms: u64,
    pub elements: usize,
    /// (key_down, duration_ms) schedule, capped.
    pub schedule: Vec<(bool, u32)>,
    pub truncated: bool,
}

/// Timed keying schedule for Morse text. Character speed is
/// `wpm`; when `farnsworth_wpm` is slower, letter/word gaps
/// stretch so the overall rate matches it (the standard
/// learning method). PARIS timing: unit = 1200 / wpm ms.
pub fn morse_timing(
    text: &str,
    wpm: u32,
    farnsworth_wpm: Option<u32>,
) -> Result<MorseTiming, String> {
    check_input(text)?;
    if !(3..=60).contains(&wpm) {
        return Err("morse speed out of range (3..=60 wpm)".into());
    }
    if let Some(fw) = farnsworth_wpm {
        if fw < 3 || fw >= wpm {
            return Err("farnsworth speed must be slower than character speed".into());
        }
    }
    let unit = 1200 / wpm;
    // Gap unit under Farnsworth: total PARIS word time at
    // the slow rate minus the mark/intra time at fast rate,
    // spread over the 19 gap units of PARIS.
    let gap_unit = match farnsworth_wpm {
        Some(fw) => {
            let slow_total = 50 * 1200 / fw;
            let fast_marks = 31 * unit;
            ((slow_total.saturating_sub(fast_marks)) / 19).max(unit)
        }
        None => unit,
    };
    let mut schedule: Vec<(bool, u32)> = Vec::new();
    let mut truncated = false;
    let mut push = |schedule: &mut Vec<(bool, u32)>, down: bool, ms: u32| {
        if schedule.len() >= MAX_MORSE_ELEMENTS {
            truncated = true;
            return;
        }
        schedule.push((down, ms));
    };
    // Unsupported characters change the timing if
    // silently dropped, and empty input has no schedule
    // to report ready: refuse both.
    if text
        .chars()
        .any(|c| !c.is_whitespace() && morse_code(c).is_none())
    {
        return Err("morse timing input has unsupported characters".into());
    }
    if !text.chars().any(|c| morse_code(c).is_some()) {
        return Err("morse timing input has no encodable characters".into());
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    for (wi, word) in words.iter().enumerate() {
        if wi > 0 {
            push(&mut schedule, false, gap_unit * 7);
        }
        let letters: Vec<char> = word.chars().filter(|c| morse_code(*c).is_some()).collect();
        for (li, letter) in letters.iter().enumerate() {
            if li > 0 {
                push(&mut schedule, false, gap_unit * 3);
            }
            let code = morse_code(*letter).unwrap_or("");
            for (ei, element) in code.chars().enumerate() {
                if ei > 0 {
                    push(&mut schedule, false, unit);
                }
                push(
                    &mut schedule,
                    true,
                    if element == '-' { unit * 3 } else { unit },
                );
            }
        }
    }
    let total_ms: u64 = schedule.iter().map(|(_, ms)| u64::from(*ms)).sum();
    Ok(MorseTiming {
        wpm,
        farnsworth_wpm,
        unit_ms: unit,
        total_ms,
        elements: schedule.len(),
        schedule,
        truncated,
    })
}

// ------------------------------------------------------------------- nato

const NATO: [(&str, char); 26] = [
    ("alfa", 'a'),
    ("bravo", 'b'),
    ("charlie", 'c'),
    ("delta", 'd'),
    ("echo", 'e'),
    ("foxtrot", 'f'),
    ("golf", 'g'),
    ("hotel", 'h'),
    ("india", 'i'),
    ("juliett", 'j'),
    ("kilo", 'k'),
    ("lima", 'l'),
    ("mike", 'm'),
    ("november", 'n'),
    ("oscar", 'o'),
    ("papa", 'p'),
    ("quebec", 'q'),
    ("romeo", 'r'),
    ("sierra", 's'),
    ("tango", 't'),
    ("uniform", 'u'),
    ("victor", 'v'),
    ("whiskey", 'w'),
    ("xray", 'x'),
    ("yankee", 'y'),
    ("zulu", 'z'),
];

fn digit_word(digit: char) -> Option<&'static str> {
    Some(match digit {
        '0' => "zero",
        '1' => "one",
        '2' => "two",
        '3' => "three",
        '4' => "four",
        '5' => "five",
        '6' => "six",
        '7' => "seven",
        '8' => "eight",
        '9' => "nine",
        _ => return None,
    })
}

fn punctuation_word(c: char) -> Option<&'static str> {
    Some(match c {
        '.' => "dot",
        ',' => "comma",
        '-' => "dash",
        '_' => "underscore",
        '/' => "slash",
        '@' => "at",
        '#' => "hash",
        ':' => "colon",
        ';' => "semicolon",
        '+' => "plus",
        '=' => "equals",
        '*' => "star",
        '?' => "question mark",
        '!' => "exclamation mark",
        '\'' => "apostrophe",
        '"' => "quote",
        '(' => "open paren",
        ')' => "close paren",
        '[' => "open bracket",
        ']' => "close bracket",
        '%' => "percent",
        '&' => "ampersand",
        '$' => "dollar",
        _ => return None,
    })
}

/// Spell text in NATO words, digit by digit for numbers.
/// Word boundaries become "space".
pub fn to_nato(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut words: Vec<String> = Vec::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    for (i, c) in text.chars().enumerate() {
        if c == ' ' {
            words.push("space".into());
        } else if c.is_ascii_alphabetic() {
            let index = (c.to_ascii_lowercase() as u8 - b'a') as usize;
            let (word, _) = NATO[index];
            let mut spelled = word.to_string();
            if c.is_ascii_uppercase() {
                spelled = format!("capital {spelled}");
            }
            words.push(spelled);
        } else if let Some(word) = digit_word(c) {
            words.push(word.into());
        } else if let Some(word) = punctuation_word(c) {
            words.push(word.into());
        } else {
            unsupported += 1;
            if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                positions.push(i);
            }
        }
    }
    finish(
        TranscribeMode::Nato,
        text,
        words.join(" "),
        unsupported,
        positions,
    )
}

/// Parse NATO spelling back to text. Accepts "alpha" for
/// alfa, "x-ray", and the punctuation/digit words emitted
/// by [`to_nato`]; unknown words are reported, not guessed.
pub fn from_nato(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut out = String::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    let tokens: Vec<String> = text
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let mut i = 0usize;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token == "capital" && i + 1 < tokens.len() {
            let next = tokens[i + 1].as_str();
            if let Some(&(_, letter)) = NATO
                .iter()
                .find(|(w, _)| *w == next || (next == "alpha" && *w == "alfa"))
            {
                out.extend(letter.to_uppercase());
                i += 2;
                continue;
            }
        }
        if token == "space" {
            out.push(' ');
            i += 1;
            continue;
        }
        if let Some(&(_, letter)) = NATO
            .iter()
            .find(|(w, _)| *w == token || (token == "alpha" && *w == "alfa"))
        {
            out.push(letter);
            i += 1;
            continue;
        }
        if token == "x" && tokens.get(i + 1).map(|t| t.as_str()) == Some("ray") {
            out.push('x');
            i += 2;
            continue;
        }
        if let Some(digit) = ('0'..='9').find(|&d| digit_word(d) == Some(token)) {
            out.push(digit);
            i += 1;
            continue;
        }
        // Two-word punctuation: "question mark", "open paren".
        if i + 1 < tokens.len() {
            let pair = format!("{} {}", token, tokens[i + 1]);
            if let Some(p) = (0u8..128)
                .map(|b| b as char)
                .find(|&c| punctuation_word(c) == Some(pair.as_str()))
            {
                out.push(p);
                i += 2;
                continue;
            }
        }
        if let Some(p) = (0u8..128)
            .map(|b| b as char)
            .find(|&c| punctuation_word(c) == Some(token))
        {
            out.push(p);
            i += 1;
            continue;
        }
        unsupported += 1;
        if positions.len() < MAX_UNSUPPORTED_POSITIONS {
            positions.push(i);
        }
        i += 1;
    }
    finish(TranscribeMode::Unnato, text, out, unsupported, positions)
}

/// Spoken form for dictation: words stay words, but digit
/// runs are spelled digit-by-digit and punctuation is named
/// so a listener can reconstruct the exact text.
pub fn spoken_form(text: &str) -> Result<Transcription, String> {
    check_input(text)?;
    let mut parts: Vec<String> = Vec::new();
    let mut unsupported = 0usize;
    let mut positions: Vec<usize> = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphabetic() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_alphabetic() {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if word.chars().all(|c| c.is_ascii_uppercase()) && word.len() > 1 {
                parts.push(format!("all caps {word}"));
            } else if word
                .chars()
                .next()
                .map(|c| c.is_ascii_uppercase())
                .unwrap_or(false)
            {
                parts.push(format!("capital {word}"));
            } else {
                parts.push(word);
            }
            continue;
        }
        if c.is_ascii_digit() {
            let mut digits: Vec<&str> = Vec::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                digits.push(digit_word(chars[i]).unwrap_or(""));
                i += 1;
            }
            parts.push(digits.join(" "));
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match punctuation_word(c) {
            Some(word) => parts.push(word.into()),
            None => {
                unsupported += 1;
                if positions.len() < MAX_UNSUPPORTED_POSITIONS {
                    positions.push(i);
                }
            }
        }
        i += 1;
    }
    finish(
        TranscribeMode::Spoken,
        text,
        parts.join(" "),
        unsupported,
        positions,
    )
}

// --------------------------------------------------------------- wrappers

fn check_input(text: &str) -> Result<(), String> {
    if text.len() > MAX_TRANSCRIBE_BYTES {
        return Err("transcription input exceeds cap".into());
    }
    // The text APIs follow the entry wrapper's rule:
    // transcription must not launder a secret into
    // another alphabet (or, decoding, back out of one —
    // `finish` re-checks the output).
    if looks_sensitive(text) {
        return Err("refused: sensitive-looking text is never transcribed".into());
    }
    Ok(())
}

fn finish(
    mode: TranscribeMode,
    input: &str,
    output: String,
    unsupported: usize,
    unsupported_positions: Vec<usize>,
) -> Result<Transcription, String> {
    let output_chars = output.chars().count();
    if output_chars > MAX_TRANSCRIBE_OUTPUT_CHARS {
        return Err("transcription output exceeds cap".into());
    }
    if looks_sensitive(&output) {
        return Err("refused: transcription would reconstruct sensitive text".into());
    }
    Ok(Transcription {
        mode,
        output,
        input_chars: input.chars().count(),
        output_chars,
        unsupported,
        unsupported_positions,
    })
}

pub fn transcribe_text(text: &str, mode: TranscribeMode) -> Result<Transcription, String> {
    match mode {
        TranscribeMode::Braille => to_braille(text, false),
        TranscribeMode::BrailleGrade2 => to_braille(text, true),
        TranscribeMode::Unbraille => from_braille(text),
        TranscribeMode::Morse => to_morse(text),
        TranscribeMode::Unmorse => from_morse(text),
        TranscribeMode::Nato => to_nato(text),
        TranscribeMode::Unnato => from_nato(text),
        TranscribeMode::Spoken => spoken_form(text),
    }
}

/// Transcribe one entry; sensitive entries are refused in
/// every mode, including the decoding modes.
pub fn transcribe_entry(entry: &Entry, mode: TranscribeMode) -> Result<Transcription, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never transcribed".into());
    }
    transcribe_text(&entry.text, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    #[test]
    fn braille_grade1_roundtrip() {
        let braille = to_braille("Hello, world 123!", false).unwrap();
        assert_eq!(braille.unsupported, 0);
        let back = from_braille(&braille.output).unwrap();
        assert_eq!(back.output, "Hello, world 123!");
    }

    #[test]
    fn braille_known_cells() {
        // a = dot1, b = dots12, capital sign = dot6.
        assert_eq!(to_braille("ab", false).unwrap().output, "\u{2801}\u{2803}");
        assert_eq!(to_braille("A", false).unwrap().output, "\u{2820}\u{2801}");
        // Number sign then a-j for 1-0.
        assert_eq!(
            to_braille("10", false).unwrap().output,
            "\u{283C}\u{2801}\u{281A}"
        );
    }

    #[test]
    fn braille_number_letter_boundary() {
        // "3a" needs a letter sign so a is not read as 1.
        let braille = to_braille("3a", false).unwrap();
        assert_eq!(from_braille(&braille.output).unwrap().output, "3a");
        let braille = to_braille("3z", false).unwrap();
        assert_eq!(from_braille(&braille.output).unwrap().output, "3z");
    }

    #[test]
    fn braille_grade2_contractions() {
        let braille = to_braille("the church and singing", true).unwrap();
        // the(1) space church: ch+u+r+ch = 5 cells...
        let back = from_braille(&braille.output).unwrap();
        assert_eq!(back.output, "the church and singing");
        // Grade 2 is shorter than grade 1 here.
        let grade1 = to_braille("the church and singing", false).unwrap();
        assert!(braille.output_chars < grade1.output_chars);
        // "and" inside a word is not the whole-word sign.
        let braille = to_braille("candle", true).unwrap();
        assert_eq!(from_braille(&braille.output).unwrap().output, "candle");
    }

    #[test]
    fn braille_unsupported_reported() {
        let result = to_braille("a~b", false).unwrap();
        assert_eq!(result.unsupported, 1);
        assert_eq!(result.unsupported_positions, vec![1]);
    }

    #[test]
    fn morse_roundtrip_and_known() {
        assert_eq!(to_morse("SOS").unwrap().output, "... --- ...");
        assert_eq!(
            to_morse("hi there").unwrap().output,
            ".... .. / - .... . .-. ."
        );
        assert_eq!(from_morse("... --- ... / -.. .").unwrap().output, "SOS DE");
        let bad = from_morse("... ..--..-- ...").unwrap();
        assert_eq!(bad.unsupported, 1);
    }

    #[test]
    fn morse_timing_paris() {
        // PARIS at 20 wpm: unit 60ms, word = 50 units incl.
        // trailing word gap; without it 43 units.
        let timing = morse_timing("PARIS", 20, None).unwrap();
        assert_eq!(timing.unit_ms, 60);
        assert_eq!(timing.total_ms, 43 * 60);
        // Farnsworth stretches gaps: same marks, longer total.
        let farnsworth = morse_timing("PARIS PARIS", 20, Some(10)).unwrap();
        let plain = morse_timing("PARIS PARIS", 20, None).unwrap();
        assert!(farnsworth.total_ms > plain.total_ms);
        assert!(morse_timing("PARIS", 2, None).is_err());
        assert!(morse_timing("PARIS", 20, Some(20)).is_err());
    }

    #[test]
    fn nato_roundtrip() {
        let nato = to_nato("Ab3 x-ray").unwrap();
        assert!(nato.output.starts_with("capital alfa bravo three"));
        let back = from_nato(&nato.output).unwrap();
        assert_eq!(back.output, "Ab3 x-ray");
        assert_eq!(from_nato("alpha x-ray").unwrap().output, "ax");
        let bad = from_nato("alfa wibble bravo").unwrap();
        assert_eq!(bad.unsupported, 1);
        assert_eq!(bad.output, "ab");
    }

    #[test]
    fn spoken_form_spells_digits_and_punctuation() {
        let spoken = spoken_form("Room 101, NASA wing").unwrap();
        assert_eq!(
            spoken.output,
            "capital Room one zero one comma all caps NASA wing"
        );
    }

    #[test]
    fn caps_enforced() {
        let big = "a".repeat(MAX_TRANSCRIBE_BYTES + 1);
        assert!(to_braille(&big, false).is_err());
        assert!(to_morse(&big).is_err());
        assert!(to_nato(&big).is_err());
    }

    #[test]
    fn entry_wrapper_refuses_sensitive() {
        let entry = |text: &str, sensitive: bool| Entry {
            id: 5,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        };
        for mode in [
            TranscribeMode::Braille,
            TranscribeMode::Morse,
            TranscribeMode::Nato,
            TranscribeMode::Spoken,
        ] {
            assert!(transcribe_entry(&entry("hello", true), mode).is_err());
            assert!(transcribe_entry(&entry("api_key = abc123secret", false), mode).is_err());
            assert!(transcribe_entry(&entry("hello", false), mode).is_ok());
        }
        assert_eq!(
            TranscribeMode::from_token("braille2"),
            Some(TranscribeMode::BrailleGrade2)
        );
        assert_eq!(TranscribeMode::from_token("smoke"), None);
    }
}
