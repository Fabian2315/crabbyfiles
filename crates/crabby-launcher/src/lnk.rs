//! Pure-Rust parser for the Windows Shell Link (`.lnk`) binary
//! format (MS-SHLLINK), with no new dependencies.
//!
//! Only the parts the launcher needs are decoded: the header and
//! its CLSID, the optional LinkTargetIDList (skipped, never
//! interpreted), LinkInfo (local base path / network name plus
//! the common path suffix), and the StringData fields (name /
//! comment, relative path, working directory, arguments, icon
//! location) honouring the `IsUnicode` flag. ExtraData blocks
//! after StringData are ignored.
//!
//! The parser is defensive by construction: every offset, size
//! and count is bounds-checked against the input, file and
//! string sizes are capped, and any malformed or truncated
//! input yields `None` rather than a partial guess. It never
//! panics on hostile bytes. ANSI strings are decoded as
//! Windows-1252 (the on-disk code page is not recorded in the
//! file, so this is an approximation, stated in the README);
//! undefined Windows-1252 bytes are refused instead of being
//! silently replaced in a path.

/// Largest `.lnk` file the parser will look at. Real shortcuts
/// are a few kilobytes; anything bigger is refused, not read
/// into memory unboundedly by discovery.
pub const MAX_LNK_BYTES: usize = 4 * 1024 * 1024;

/// Largest single string (in characters) accepted from LinkInfo
/// or StringData. Matches the Windows command-line ceiling.
pub const MAX_LNK_STRING_CHARS: usize = 32_768;

const HEADER_SIZE: usize = 76;
/// `{00021401-0000-0000-C000-000000000046}` in on-disk byte order.
const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

// LinkFlags bits (MS-SHLLINK 2.1.1).
const FLAG_HAS_ID_LIST: u32 = 0x0000_0001;
const FLAG_HAS_LINK_INFO: u32 = 0x0000_0002;
const FLAG_HAS_NAME: u32 = 0x0000_0004;
const FLAG_HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const FLAG_HAS_WORKING_DIR: u32 = 0x0000_0010;
const FLAG_HAS_ARGUMENTS: u32 = 0x0000_0020;
const FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0040;
const FLAG_IS_UNICODE: u32 = 0x0000_0080;
const FLAG_FORCE_NO_LINK_INFO: u32 = 0x0000_0100;
const FLAG_HAS_DARWIN_ID: u32 = 0x0000_1000;
const FLAG_RUN_AS_USER: u32 = 0x0000_2000;

// LinkInfoFlags bits (MS-SHLLINK 2.3).
const LINK_INFO_LOCAL: u32 = 0x0000_0001;
const LINK_INFO_NETWORK: u32 = 0x0000_0002;

/// The decoded fields of one Shell Link file. Every string is
/// `None` when the corresponding field is absent or empty; a
/// present-but-malformed field makes the whole parse fail
/// instead of returning a half-trusted shortcut.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LnkShortcut {
    /// StringData NAME_STRING: the shortcut comment/description.
    pub name: Option<String>,
    /// LinkInfo target: local base path (or network name) joined
    /// with the common path suffix. `None` for ID-list-only or
    /// relative-only shortcuts.
    pub target: Option<String>,
    /// True when `target` came from a CommonNetworkRelativeLink
    /// (a UNC-style network path) rather than a local base path.
    pub target_is_network: bool,
    /// StringData RELATIVE_PATH, as stored (not resolved).
    pub relative_path: Option<String>,
    /// StringData WORKING_DIR, as stored.
    pub working_directory: Option<String>,
    /// StringData COMMAND_LINE_ARGUMENTS, as stored (one string;
    /// splitting into argv is the caller's job).
    pub arguments: Option<String>,
    /// StringData ICON_LOCATION, as stored.
    pub icon_location: Option<String>,
    /// `RunAsUser` flag: the shortcut asks for elevation, which
    /// the launcher does not perform.
    pub run_as_user: bool,
    /// `HasDarwinID` flag: an advertised (MSI) shortcut whose
    /// stored target may be a placeholder resolved by Windows
    /// Installer at launch time.
    pub has_darwin_id: bool,
}

impl LnkShortcut {
    /// Best target path stored in the file: the LinkInfo target
    /// when present, otherwise the relative path as stored.
    pub fn effective_target(&self) -> Option<&str> {
        self.target.as_deref().or(self.relative_path.as_deref())
    }
}

fn u16_at(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn usize_at(bytes: &[u8], off: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, off)?).ok()
}

/// Decode one ANSI byte as Windows-1252. Undefined slots return
/// `None` so a path is never silently rewritten.
fn cp1252_char(b: u8) -> Option<char> {
    Some(match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        0x81 | 0x8D | 0x8F | 0x90 | 0x9D => return None,
        _ => b as char,
    })
}

fn decode_ansi(raw: &[u8]) -> Option<String> {
    if raw.len() > MAX_LNK_STRING_CHARS {
        return None;
    }
    raw.iter().map(|&b| cp1252_char(b)).collect()
}

fn decode_utf16(raw: &[u8]) -> Option<String> {
    if raw.len() % 2 != 0 || raw.len() / 2 > MAX_LNK_STRING_CHARS {
        return None;
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    // Strict: a lone surrogate in a path is malformed input,
    // not something to paper over with a replacement character
    // that would point at a different file.
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

/// Validate a decoded field: strip trailing NULs some writers
/// count into the string, refuse interior NULs and control
/// characters (tab is allowed only where `allow_tab`), and map
/// empty to `None`.
fn clean_field(s: String, allow_tab: bool) -> Option<Option<String>> {
    let s = s.trim_end_matches('\0');
    if s.chars().any(|c| {
        c == '\0'
            || (c.is_control() && !(allow_tab && c == '\t'))
            // Bidi overrides/isolates and friends can make the
            // displayed target differ from the real one.
            || crate::is_format_spoof(c)
    }) {
        return None;
    }
    if s.is_empty() {
        Some(None)
    } else {
        Some(Some(s.to_string()))
    }
}

/// Read a NUL-terminated ANSI string inside `region` (a slice of
/// the file) at `off`, refusing unterminated or over-long data.
fn ansi_cstr(region: &[u8], off: usize) -> Option<String> {
    let rest = region.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    decode_ansi(&rest[..end])
}

/// Read a NUL-terminated UTF-16LE string inside `region`.
fn utf16_cstr(region: &[u8], off: usize) -> Option<String> {
    let rest = region.get(off..)?;
    let mut end = None;
    let mut i = 0;
    while i + 1 < rest.len() {
        if rest[i] == 0 && rest[i + 1] == 0 {
            end = Some(i);
            break;
        }
        i += 2;
        if i / 2 > MAX_LNK_STRING_CHARS {
            return None;
        }
    }
    decode_utf16(&rest[..end?])
}

/// Join a LinkInfo base path and common path suffix the way the
/// format defines: the suffix is appended to the base.
fn join_suffix(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        return base.to_string();
    }
    if base.is_empty() {
        return suffix.to_string();
    }
    if base.ends_with(['\\', '/']) {
        format!("{base}{}", suffix.trim_start_matches(['\\', '/']))
    } else if suffix.starts_with(['\\', '/']) {
        format!("{base}{suffix}")
    } else {
        format!("{base}\\{suffix}")
    }
}

/// Parse the LinkInfo structure starting at `start`; returns the
/// joined target (if any), whether it is a network target, and
/// the offset just past the structure.
fn parse_link_info(bytes: &[u8], start: usize) -> Option<(Option<String>, bool, usize)> {
    let size = usize_at(bytes, start)?;
    let header_size = usize_at(bytes, start.checked_add(4)?)?;
    if size < 0x1C || header_size < 0x1C || header_size > size {
        return None;
    }
    let end = start.checked_add(size)?;
    let region = bytes.get(start..end)?;
    let flags = u32_at(region, 8)?;
    // Both local and network claimed (or unknown flag bits) is
    // ambiguous/malformed, never silently resolved as local.
    if flags & !(LINK_INFO_LOCAL | LINK_INFO_NETWORK) != 0
        || (flags & LINK_INFO_LOCAL != 0 && flags & LINK_INFO_NETWORK != 0)
    {
        return None;
    }
    let volume_id_off = usize_at(region, 12)?;
    let local_base_off = usize_at(region, 16)?;
    let network_off = usize_at(region, 20)?;
    let suffix_off = usize_at(region, 24)?;
    let (local_base_off_u, suffix_off_u) = if header_size >= 0x24 {
        (usize_at(region, 28)?, usize_at(region, 32)?)
    } else {
        (0, 0)
    };

    // Any nonzero offset must land inside the structure, past
    // its header; a wild offset is malformed, not ignored.
    let check_off = |off: usize| -> Option<()> {
        if off == 0 || (off >= header_size && off < size) {
            Some(())
        } else {
            None
        }
    };
    check_off(volume_id_off)?;
    check_off(local_base_off)?;
    check_off(network_off)?;
    check_off(suffix_off)?;
    check_off(local_base_off_u)?;
    check_off(suffix_off_u)?;

    let suffix = if suffix_off_u != 0 {
        utf16_cstr(region, suffix_off_u)?
    } else if suffix_off != 0 {
        ansi_cstr(region, suffix_off)?
    } else {
        String::new()
    };
    let suffix = clean_field(suffix, false)?.unwrap_or_default();

    if flags & LINK_INFO_LOCAL != 0 {
        if local_base_off == 0 && local_base_off_u == 0 {
            return None;
        }
        let base = if local_base_off_u != 0 {
            utf16_cstr(region, local_base_off_u)?
        } else {
            ansi_cstr(region, local_base_off)?
        };
        let base = clean_field(base, false)??;
        let target = join_suffix(&base, &suffix);
        if target.chars().count() > MAX_LNK_STRING_CHARS {
            return None;
        }
        return Some((Some(target), false, end));
    }

    if flags & LINK_INFO_NETWORK != 0 {
        if network_off == 0 {
            return None;
        }
        let net = region.get(network_off..)?;
        let net_size = usize_at(net, 0)?;
        if net_size < 0x14 || network_off.checked_add(net_size)? > size {
            return None;
        }
        let net = &net[..net_size];
        let net_name_off = usize_at(net, 8)?;
        let device_name_off = usize_at(net, 12)?;
        // The Unicode offsets are present only when the strings
        // start past the 0x1C header that carries them; an
        // ANSI-only structure has its name at 0x14 even though
        // its total size then exceeds 0x1C.
        let (net_name_off_u, device_name_off_u) = if net_size >= 0x1C && net_name_off >= 0x1C {
            (usize_at(net, 20)?, usize_at(net, 24)?)
        } else {
            (0, 0)
        };
        for off in [
            net_name_off,
            device_name_off,
            net_name_off_u,
            device_name_off_u,
        ] {
            if off != 0 && (off < 0x14 || off >= net_size) {
                return None;
            }
        }
        if net_name_off == 0 && net_name_off_u == 0 {
            return None;
        }
        let name = if net_name_off_u != 0 {
            utf16_cstr(net, net_name_off_u)?
        } else {
            ansi_cstr(net, net_name_off)?
        };
        let name = clean_field(name, false)??;
        let target = join_suffix(&name, &suffix);
        if target.chars().count() > MAX_LNK_STRING_CHARS {
            return None;
        }
        return Some((Some(target), true, end));
    }

    // LinkInfo present but claims neither a local nor a network
    // target: the suffix alone is not a target. StringData may
    // still carry a relative path.
    Some((None, false, end))
}

/// Read one StringData field at `pos`: a u16 character count
/// followed by that many ANSI bytes or UTF-16LE code units.
fn parse_string_data(
    bytes: &[u8],
    pos: &mut usize,
    unicode: bool,
    allow_tab: bool,
) -> Option<Option<String>> {
    let count = usize::from(u16_at(bytes, *pos)?);
    if count > MAX_LNK_STRING_CHARS {
        return None;
    }
    let start = pos.checked_add(2)?;
    let byte_len = if unicode {
        count.checked_mul(2)?
    } else {
        count
    };
    let raw = bytes.get(start..start.checked_add(byte_len)?)?;
    let decoded = if unicode {
        decode_utf16(raw)?
    } else {
        decode_ansi(raw)?
    };
    *pos = start + byte_len;
    clean_field(decoded, allow_tab)
}

/// Parse a complete `.lnk` file. Returns `None` for anything
/// malformed, truncated, over the size caps, or not a Shell
/// Link at all; never panics.
pub fn parse_lnk(bytes: &[u8]) -> Option<LnkShortcut> {
    if bytes.len() < HEADER_SIZE || bytes.len() > MAX_LNK_BYTES {
        return None;
    }
    if u32_at(bytes, 0)? != HEADER_SIZE as u32 {
        return None;
    }
    if bytes.get(4..20)? != LINK_CLSID {
        return None;
    }
    let flags = u32_at(bytes, 20)?;
    let unicode = flags & FLAG_IS_UNICODE != 0;

    let mut pos = HEADER_SIZE;

    if flags & FLAG_HAS_ID_LIST != 0 {
        // IDListSize covers the IDList field itself, whose last
        // two bytes are the terminal ID; the item IDs inside are
        // shell namespace data this parser deliberately does not
        // interpret.
        let id_list_size = usize::from(u16_at(bytes, pos)?);
        if id_list_size < 2 {
            return None;
        }
        pos = pos.checked_add(2)?.checked_add(id_list_size)?;
        if pos > bytes.len() {
            return None;
        }
    }

    let mut out = LnkShortcut {
        run_as_user: flags & FLAG_RUN_AS_USER != 0,
        has_darwin_id: flags & FLAG_HAS_DARWIN_ID != 0,
        ..LnkShortcut::default()
    };

    if flags & FLAG_HAS_LINK_INFO != 0 && flags & FLAG_FORCE_NO_LINK_INFO == 0 {
        let (target, is_network, next) = parse_link_info(bytes, pos)?;
        out.target = target;
        out.target_is_network = is_network;
        pos = next;
    }

    // StringData, in the fixed order the format defines.
    if flags & FLAG_HAS_NAME != 0 {
        out.name = parse_string_data(bytes, &mut pos, unicode, true)?;
    }
    if flags & FLAG_HAS_RELATIVE_PATH != 0 {
        out.relative_path = parse_string_data(bytes, &mut pos, unicode, false)?;
    }
    if flags & FLAG_HAS_WORKING_DIR != 0 {
        out.working_directory = parse_string_data(bytes, &mut pos, unicode, false)?;
    }
    if flags & FLAG_HAS_ARGUMENTS != 0 {
        out.arguments = parse_string_data(bytes, &mut pos, unicode, true)?;
    }
    if flags & FLAG_HAS_ICON_LOCATION != 0 {
        out.icon_location = parse_string_data(bytes, &mut pos, unicode, false)?;
    }

    // ExtraData blocks may follow; they are not needed to show
    // or launch the target and are intentionally not decoded.
    let _ = pos;
    Some(out)
}

/// A synthetic `.lnk` built byte by byte for the demo registry,
/// so the demo entry is produced by the real parser above
/// rather than hand-built. Unicode StringData, a LinkInfo local
/// base path, working directory, quoted arguments and an icon
/// location, pointing at a clearly-labelled example program.
pub(crate) fn demo_lnk_bytes() -> Vec<u8> {
    build_lnk(&LnkFixture {
        unicode: true,
        id_list: true,
        local_base: Some("C:\\Program Files\\Example\\shortcut.exe"),
        common_suffix: Some(""),
        name: Some("Example Shortcut (parsed .lnk demo fixture)"),
        relative_path: Some(".\\shortcut.exe"),
        working_directory: Some("C:\\Program Files\\Example"),
        arguments: Some("--profile \"My Notes\""),
        icon_location: Some("C:\\Program Files\\Example\\shortcut.exe,0"),
        ..LnkFixture::default()
    })
}

/// Fields for the synthetic-fixture builder below. Tests build
/// every fixture through this; no binary blobs are checked in.
#[derive(Default)]
pub(crate) struct LnkFixture<'a> {
    pub unicode: bool,
    pub id_list: bool,
    pub local_base: Option<&'a str>,
    pub network_name: Option<&'a str>,
    pub common_suffix: Option<&'a str>,
    pub name: Option<&'a str>,
    pub relative_path: Option<&'a str>,
    pub working_directory: Option<&'a str>,
    pub arguments: Option<&'a str>,
    pub icon_location: Option<&'a str>,
    pub run_as_user: bool,
    pub has_darwin_id: bool,
    pub force_no_link_info: bool,
}

/// Assemble a spec-shaped `.lnk` from fixture fields. StringData
/// honours `unicode`; LinkInfo strings are written ANSI, with
/// Unicode variants added when `unicode` is set (header 0x24).
pub(crate) fn build_lnk(fx: &LnkFixture<'_>) -> Vec<u8> {
    let mut flags = 0u32;
    if fx.id_list {
        flags |= FLAG_HAS_ID_LIST;
    }
    let has_link_info =
        (fx.local_base.is_some() || fx.network_name.is_some()) && !fx.force_no_link_info;
    if fx.local_base.is_some() || fx.network_name.is_some() {
        flags |= FLAG_HAS_LINK_INFO;
    }
    if fx.force_no_link_info {
        flags |= FLAG_FORCE_NO_LINK_INFO;
    }
    if fx.name.is_some() {
        flags |= FLAG_HAS_NAME;
    }
    if fx.relative_path.is_some() {
        flags |= FLAG_HAS_RELATIVE_PATH;
    }
    if fx.working_directory.is_some() {
        flags |= FLAG_HAS_WORKING_DIR;
    }
    if fx.arguments.is_some() {
        flags |= FLAG_HAS_ARGUMENTS;
    }
    if fx.icon_location.is_some() {
        flags |= FLAG_HAS_ICON_LOCATION;
    }
    if fx.unicode {
        flags |= FLAG_IS_UNICODE;
    }
    if fx.run_as_user {
        flags |= FLAG_RUN_AS_USER;
    }
    if fx.has_darwin_id {
        flags |= FLAG_HAS_DARWIN_ID;
    }

    let mut out = Vec::new();
    out.extend_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&LINK_CLSID);
    out.extend_from_slice(&flags.to_le_bytes());
    out.resize(HEADER_SIZE, 0);

    if fx.id_list {
        // One dummy item ID plus the terminal ID.
        let id_list: [u8; 6] = [4, 0, 0x2F, 0x00, 0, 0];
        out.extend_from_slice(&(id_list.len() as u16).to_le_bytes());
        out.extend_from_slice(&id_list);
    }

    if has_link_info {
        out.extend_from_slice(&build_link_info(fx));
    }

    let mut push_string = |s: &str| {
        if fx.unicode {
            let units: Vec<u16> = s.encode_utf16().collect();
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                out.extend_from_slice(&u.to_le_bytes());
            }
        } else {
            out.extend_from_slice(&(s.len() as u16).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    };
    if let Some(s) = fx.name {
        push_string(s);
    }
    if let Some(s) = fx.relative_path {
        push_string(s);
    }
    if let Some(s) = fx.working_directory {
        push_string(s);
    }
    if let Some(s) = fx.arguments {
        push_string(s);
    }
    if let Some(s) = fx.icon_location {
        push_string(s);
    }
    // ExtraData terminal block.
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn build_link_info(fx: &LnkFixture<'_>) -> Vec<u8> {
    let header_size: usize = if fx.unicode { 0x24 } else { 0x1C };
    let mut strings: Vec<u8> = Vec::new();
    let push_ansi = |strings: &mut Vec<u8>, s: &str| -> usize {
        let off = header_size + strings.len();
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    };
    let push_utf16 = |strings: &mut Vec<u8>, s: &str| -> usize {
        let off = header_size + strings.len();
        for u in s.encode_utf16() {
            strings.extend_from_slice(&u.to_le_bytes());
        }
        strings.extend_from_slice(&[0, 0]);
        off
    };

    // A minimal VolumeID when a local base path is present.
    let volume_off = if fx.local_base.is_some() {
        let off = header_size + strings.len();
        strings.extend_from_slice(&0x10u32.to_le_bytes()); // size
        strings.extend_from_slice(&3u32.to_le_bytes()); // fixed drive
        strings.extend_from_slice(&0u32.to_le_bytes()); // serial
        strings.extend_from_slice(&0x10u32.to_le_bytes()); // label offset (empty)
        strings.push(0);
        off
    } else {
        0
    };

    let local_off = fx
        .local_base
        .map(|s| push_ansi(&mut strings, s))
        .unwrap_or(0);
    let suffix = fx.common_suffix.unwrap_or("");
    let suffix_off = if fx.common_suffix.is_some() {
        push_ansi(&mut strings, suffix)
    } else {
        0
    };

    let network_off = if let Some(net_name) = fx.network_name {
        let off = header_size + strings.len();
        let net_header: usize = if fx.unicode { 0x1C } else { 0x14 };
        let mut net: Vec<u8> = Vec::new();
        let name_off = net_header;
        net.extend_from_slice(net_name.as_bytes());
        net.push(0);
        let name_off_u = if fx.unicode {
            let o = net_header + net.len();
            for u in net_name.encode_utf16() {
                net.extend_from_slice(&u.to_le_bytes());
            }
            net.extend_from_slice(&[0, 0]);
            o
        } else {
            0
        };
        let mut head = Vec::new();
        head.extend_from_slice(&((net_header + net.len()) as u32).to_le_bytes());
        head.extend_from_slice(&2u32.to_le_bytes()); // ValidNetType
        head.extend_from_slice(&(name_off as u32).to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes()); // device name
        head.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // provider type
        if fx.unicode {
            head.extend_from_slice(&(name_off_u as u32).to_le_bytes());
            head.extend_from_slice(&0u32.to_le_bytes());
        }
        strings.extend_from_slice(&head);
        strings.extend_from_slice(&net);
        off
    } else {
        0
    };

    let (local_off_u, suffix_off_u) = if fx.unicode {
        (
            fx.local_base
                .map(|s| push_utf16(&mut strings, s))
                .unwrap_or(0),
            if fx.common_suffix.is_some() {
                push_utf16(&mut strings, suffix)
            } else {
                0
            },
        )
    } else {
        (0, 0)
    };

    let info_flags = if fx.local_base.is_some() {
        LINK_INFO_LOCAL
    } else {
        LINK_INFO_NETWORK
    };
    let mut out = Vec::new();
    out.extend_from_slice(&((header_size + strings.len()) as u32).to_le_bytes());
    out.extend_from_slice(&(header_size as u32).to_le_bytes());
    out.extend_from_slice(&info_flags.to_le_bytes());
    out.extend_from_slice(&(volume_off as u32).to_le_bytes());
    out.extend_from_slice(&(local_off as u32).to_le_bytes());
    out.extend_from_slice(&(network_off as u32).to_le_bytes());
    out.extend_from_slice(&(suffix_off as u32).to_le_bytes());
    if fx.unicode {
        out.extend_from_slice(&(local_off_u as u32).to_le_bytes());
        out.extend_from_slice(&(suffix_off_u as u32).to_le_bytes());
    }
    out.extend_from_slice(&strings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unicode_link_info_and_string_data() {
        let bytes = build_lnk(&LnkFixture {
            unicode: true,
            id_list: true,
            local_base: Some("C:\\Program Files\\Café\\app.exe"),
            common_suffix: Some(""),
            name: Some("Café App — comment"),
            relative_path: Some("..\\Café\\app.exe"),
            working_directory: Some("C:\\Program Files\\Café"),
            arguments: Some("--profile \"My Notes\"\t--safe"),
            icon_location: Some("C:\\Program Files\\Café\\app.exe,0"),
            ..LnkFixture::default()
        });
        let lnk = parse_lnk(&bytes).unwrap();
        assert_eq!(
            lnk.target.as_deref(),
            Some("C:\\Program Files\\Café\\app.exe")
        );
        assert!(!lnk.target_is_network);
        assert_eq!(lnk.name.as_deref(), Some("Café App — comment"));
        assert_eq!(lnk.relative_path.as_deref(), Some("..\\Café\\app.exe"));
        assert_eq!(
            lnk.working_directory.as_deref(),
            Some("C:\\Program Files\\Café")
        );
        assert_eq!(
            lnk.arguments.as_deref(),
            Some("--profile \"My Notes\"\t--safe")
        );
        assert_eq!(
            lnk.icon_location.as_deref(),
            Some("C:\\Program Files\\Café\\app.exe,0")
        );
        assert!(!lnk.run_as_user && !lnk.has_darwin_id);
    }

    #[test]
    fn parses_ansi_and_joins_common_suffix() {
        let bytes = build_lnk(&LnkFixture {
            unicode: false,
            local_base: Some("C:\\Apps"),
            common_suffix: Some("Tool\\tool.exe"),
            arguments: Some("/quiet"),
            ..LnkFixture::default()
        });
        let lnk = parse_lnk(&bytes).unwrap();
        assert_eq!(lnk.target.as_deref(), Some("C:\\Apps\\Tool\\tool.exe"));
        assert_eq!(lnk.arguments.as_deref(), Some("/quiet"));
        assert_eq!(lnk.name, None);

        // ANSI bytes decode as Windows-1252, not Latin-1/UTF-8:
        // 0x93/0x94 are curly quotes, 0xE9 is é.
        let mut bytes = build_lnk(&LnkFixture {
            unicode: false,
            name: Some("x"),
            ..LnkFixture::default()
        });
        // Name StringData sits right after the 76-byte header:
        // count u16 then the bytes. Rewrite it in place.
        bytes[HEADER_SIZE] = 4;
        bytes[HEADER_SIZE + 1] = 0;
        bytes.splice(HEADER_SIZE + 2..HEADER_SIZE + 3, [0x93, b'C', 0xE9, 0x94]);
        let lnk = parse_lnk(&bytes).unwrap();
        assert_eq!(lnk.name.as_deref(), Some("\u{201C}Cé\u{201D}"));
    }

    #[test]
    fn parses_network_target_and_flags() {
        let bytes = build_lnk(&LnkFixture {
            unicode: true,
            network_name: Some("\\\\server\\share"),
            common_suffix: Some("Apps\\tool.exe"),
            run_as_user: true,
            has_darwin_id: true,
            ..LnkFixture::default()
        });
        let lnk = parse_lnk(&bytes).unwrap();
        assert_eq!(
            lnk.target.as_deref(),
            Some("\\\\server\\share\\Apps\\tool.exe")
        );
        assert!(lnk.target_is_network);
        assert!(lnk.run_as_user);
        assert!(lnk.has_darwin_id);
    }

    #[test]
    fn relative_only_and_force_no_link_info() {
        let bytes = build_lnk(&LnkFixture {
            unicode: false,
            local_base: Some("C:\\Should\\Not\\Appear.exe"),
            force_no_link_info: true,
            relative_path: Some(".\\tool.exe"),
            ..LnkFixture::default()
        });
        let lnk = parse_lnk(&bytes).unwrap();
        assert_eq!(lnk.target, None);
        assert_eq!(lnk.effective_target(), Some(".\\tool.exe"));
    }

    #[test]
    fn rejects_malformed_and_truncated() {
        let good = build_lnk(&LnkFixture {
            unicode: true,
            id_list: true,
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            name: Some("Tool"),
            arguments: Some("--safe"),
            ..LnkFixture::default()
        });
        assert!(parse_lnk(&good).is_some());

        // Not a Shell Link at all / too short / empty.
        assert!(parse_lnk(b"binary").is_none());
        assert!(parse_lnk(&[]).is_none());
        assert!(parse_lnk(&vec![0u8; HEADER_SIZE]).is_none());

        // Every truncation of a valid file must refuse or, once
        // StringData is complete, still parse — never panic.
        for cut in 0..good.len() {
            let _ = parse_lnk(&good[..cut]);
        }
        // Truncations inside the header / IDList / LinkInfo refuse.
        assert!(parse_lnk(&good[..HEADER_SIZE - 1]).is_none());
        assert!(parse_lnk(&good[..HEADER_SIZE + 4]).is_none());

        // Corrupt header size and CLSID.
        let mut bad = good.clone();
        bad[0] = 0x4D;
        assert!(parse_lnk(&bad).is_none());
        let mut bad = good.clone();
        bad[10] ^= 0xFF;
        assert!(parse_lnk(&bad).is_none());

        // Wild LinkInfo size.
        let mut bad = good.clone();
        let info = HEADER_SIZE + 2 + 6;
        bad[info..info + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_lnk(&bad).is_none());

        // Wild local-base offset.
        let mut bad = good.clone();
        bad[info + 16..info + 20].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        assert!(parse_lnk(&bad).is_none());

        // Over-cap input refuses before any parsing.
        assert!(parse_lnk(&vec![0u8; MAX_LNK_BYTES + 1]).is_none());
    }

    #[test]
    fn rejects_bad_strings() {
        // Interior NUL in a StringData field.
        let bytes = build_lnk(&LnkFixture {
            unicode: false,
            arguments: Some("--a\0--b"),
            ..LnkFixture::default()
        });
        assert!(parse_lnk(&bytes).is_none());

        // Lone surrogate in a Unicode field.
        let mut bytes = build_lnk(&LnkFixture {
            unicode: true,
            name: Some("A"),
            ..LnkFixture::default()
        });
        bytes[HEADER_SIZE + 2] = 0x00;
        bytes[HEADER_SIZE + 3] = 0xD8; // U+D800 alone
        assert!(parse_lnk(&bytes).is_none());

        // Undefined Windows-1252 byte in an ANSI field.
        let mut bytes = build_lnk(&LnkFixture {
            unicode: false,
            name: Some("A"),
            ..LnkFixture::default()
        });
        bytes[HEADER_SIZE + 2] = 0x81;
        assert!(parse_lnk(&bytes).is_none());

        // StringData count claiming more than the file holds.
        let mut bytes = build_lnk(&LnkFixture {
            unicode: true,
            name: Some("A"),
            ..LnkFixture::default()
        });
        bytes[HEADER_SIZE] = 0xFF;
        bytes[HEADER_SIZE + 1] = 0x7F;
        assert!(parse_lnk(&bytes).is_none());
    }

    #[test]
    fn demo_fixture_parses() {
        let lnk = parse_lnk(&demo_lnk_bytes()).unwrap();
        assert_eq!(
            lnk.target.as_deref(),
            Some("C:\\Program Files\\Example\\shortcut.exe")
        );
        assert_eq!(lnk.arguments.as_deref(), Some("--profile \"My Notes\""));
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_ambiguous_link_info_and_bidi_fields_refused() {
        // LinkInfo claiming both a local and a network target is
        // ambiguous: it must not silently resolve as local.
        let mut bytes = build_lnk(&LnkFixture {
            local_base: Some("C:\\Apps\\tool.exe"),
            common_suffix: Some(""),
            ..LnkFixture::default()
        });
        let info = HEADER_SIZE; // no ID list in this fixture
        bytes[info + 8..info + 12]
            .copy_from_slice(&(LINK_INFO_LOCAL | LINK_INFO_NETWORK).to_le_bytes());
        assert!(parse_lnk(&bytes).is_none());
        // Bidi-override characters in a displayed name or target
        // can spoof what will run; refuse the shortcut.
        let bytes = build_lnk(&LnkFixture {
            unicode: true,
            name: Some("Tool\u{202e}exe.txt"),
            ..LnkFixture::default()
        });
        assert!(parse_lnk(&bytes).is_none());
        let bytes = build_lnk(&LnkFixture {
            unicode: true,
            local_base: Some("C:\\Apps\\tool\u{202e}exe"),
            common_suffix: Some(""),
            ..LnkFixture::default()
        });
        assert!(parse_lnk(&bytes).is_none());
    }
}
