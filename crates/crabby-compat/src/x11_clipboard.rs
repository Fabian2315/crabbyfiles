//! Native X11 clipboard client (Leap 8): the in-guest
//! clipboard the seam bridge was missing.
//!
//! Until now the clipboard seam was produced by piping a
//! reader tool (`xclip -o`, `xsel --output`, `wl-paste`)
//! through [`crate::clipboard_bridge`], and host-originated
//! seam bytes were applied by printing the matching writer
//! command for an operator to run. This module speaks the
//! X11 selection protocol directly over the display socket
//! — pure std, no spawn, no libX11, reusing the
//! [`crate::x11_enum`] connection/auth rules (local displays
//! only, TCP refused, cookie never printed):
//!
//! - Read: `ConvertSelection` on `CLIPBOARD` with `TARGETS`
//!   negotiation — `image/png` preferred, then
//!   `UTF8_STRING`, `text/plain;charset=utf-8`,
//!   `text/plain`, then Latin-1 `STRING` (converted to
//!   UTF-8). Owners that refuse `TARGETS` get a direct
//!   `UTF8_STRING`/`STRING` attempt. `INCR` incremental
//!   transfers are reassembled chunk by chunk. The result
//!   must pass exactly the daemon's announce validation
//!   ([`crate::clipboard_bridge::validate_clipboard_bytes`]:
//!   non-empty, 1 MiB seam cap, validated text or PNG) —
//!   an over-cap value is refused whole via the reply's
//!   bytes-after count, never truncated into the seam.
//! - Serve: own `CLIPBOARD` and answer `SelectionRequest`
//!   for a bounded window with validated seam bytes
//!   (`TARGETS` plus the format target; text also answers
//!   the `text/plain`/`STRING` aliases). Values over the
//!   INCR threshold transfer incrementally. Serving ends
//!   on the deadline or when another client takes the
//!   selection (`SelectionClear`) — the sync loop replaces
//!   the serve process when the seam changes, exactly like
//!   `xclip -i` staying resident.
//!
//! Clipboard contents are never printed or logged here —
//! only byte counts, formats, and request tallies — because
//! seam bytes are whatever the user last copied. Every wait
//! is deadline-bounded; a hostile or broken owner/server
//! can refuse or stall a transfer, never hang it or grow
//! it past the seam cap.

use crate::clipboard_bridge::validate_clipboard_bytes;
use crate::guest_agent::ClipboardFormat;
use crate::guest_agent_daemon::MAX_CLIPBOARD_FILE_BYTES;
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use crate::x11_enum::{connect_x11, connect_x11_at, XConn, XEvent, DEFAULT_X11_TIMEOUT};
#[cfg(unix)]
use std::time::Instant;

/// Values larger than this are served via INCR instead of
/// one `ChangeProperty` (well under any server's maximum
/// request length, and the seam cap is 1 MiB).
pub const INCR_THRESHOLD_BYTES: usize = 64 * 1024;
const INCR_CHUNK_BYTES: usize = 64 * 1024;
const MAX_INCR_CHUNKS: usize = 100_000;
const MAX_QUEUED_REQUESTS: usize = 16;

// Predefined atoms (X11 protocol appendix).
const XA_ATOM: u32 = 4;
const XA_STRING: u32 = 31;

const OP_CREATE_WINDOW: u8 = 1;
const OP_CHANGE_WINDOW_ATTRS: u8 = 2;
const OP_CHANGE_PROPERTY: u8 = 18;
const OP_DELETE_PROPERTY: u8 = 19;
const OP_SET_SELECTION_OWNER: u8 = 22;
const OP_GET_SELECTION_OWNER: u8 = 23;
const OP_CONVERT_SELECTION: u8 = 24;
const OP_SEND_EVENT: u8 = 25;

const CW_EVENT_MASK: u32 = 0x800;
const PROPERTY_CHANGE_MASK: u32 = 1 << 22;

/// Outcome of a bounded serve window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServeStats {
    /// Requests answered with the seam bytes (or TARGETS).
    pub served: usize,
    /// Requests refused (unknown target / selection).
    pub refused: usize,
    /// Another client took the selection; serving ended.
    pub cleared: bool,
}

/// Read the guest `CLIPBOARD` selection on the display
/// named by `spec` (a `DISPLAY` value). Returns validated
/// seam bytes; contents are the caller's to write to the
/// seam, never printed here.
#[cfg(unix)]
pub fn read_x11_clipboard(spec: &str) -> Result<Vec<u8>, String> {
    let (mut conn, root) = connect_x11(spec)?;
    read_clipboard(&mut conn, root, DEFAULT_X11_TIMEOUT)
}

#[cfg(not(unix))]
pub fn read_x11_clipboard(_spec: &str) -> Result<Vec<u8>, String> {
    Err("X11 clipboard is only available on Unix guests".into())
}

/// Read over an already-located X socket (fixture tests).
#[cfg(unix)]
pub fn read_x11_clipboard_at(
    socket: &Path,
    screen: usize,
    cookie: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (mut conn, root) = connect_x11_at(socket, screen, cookie, timeout)?;
    read_clipboard(&mut conn, root, timeout)
}

/// Own `CLIPBOARD` on the display named by `spec` and
/// answer selection requests with `data` (validated seam
/// bytes) for at most `serve_for`, ending early if another
/// client takes the selection.
#[cfg(unix)]
pub fn serve_x11_clipboard(
    spec: &str,
    data: &[u8],
    serve_for: Duration,
) -> Result<ServeStats, String> {
    let (mut conn, root) = connect_x11(spec)?;
    serve_clipboard(&mut conn, root, data, serve_for)
}

#[cfg(not(unix))]
pub fn serve_x11_clipboard(
    _spec: &str,
    _data: &[u8],
    _serve_for: Duration,
) -> Result<ServeStats, String> {
    Err("X11 clipboard is only available on Unix guests".into())
}

/// Serve over an already-located X socket (fixture tests).
#[cfg(unix)]
pub fn serve_x11_clipboard_at(
    socket: &Path,
    screen: usize,
    cookie: Option<&[u8]>,
    data: &[u8],
    serve_for: Duration,
) -> Result<ServeStats, String> {
    let (mut conn, root) = connect_x11_at(socket, screen, cookie, DEFAULT_X11_TIMEOUT)?;
    serve_clipboard(&mut conn, root, data, serve_for)
}

#[cfg(unix)]
struct Atoms {
    clipboard: u32,
    targets: u32,
    png: u32,
    utf8: u32,
    text_plain_utf8: u32,
    text_plain: u32,
    incr: u32,
    prop: u32,
}

#[cfg(unix)]
fn intern_atoms(conn: &mut XConn, create: bool) -> Result<Atoms, String> {
    // Target/property atoms are created if needed (they
    // are just names; a fresh server may not have them yet
    // even though an owner would answer to them). Only
    // CLIPBOARD itself is existence-checked on read, so a
    // display where nothing was ever copied reports that
    // honestly instead of a refused conversion.
    Ok(Atoms {
        clipboard: conn.intern_atom_mode("CLIPBOARD", !create)?,
        targets: conn.intern_atom_mode("TARGETS", false)?,
        png: conn.intern_atom_mode("image/png", false)?,
        utf8: conn.intern_atom_mode("UTF8_STRING", false)?,
        text_plain_utf8: conn.intern_atom_mode("text/plain;charset=utf-8", false)?,
        text_plain: conn.intern_atom_mode("text/plain", false)?,
        incr: conn.intern_atom_mode("INCR", false)?,
        prop: conn.intern_atom_mode("CRABBY_CLIPBOARD", false)?,
    })
}

#[cfg(unix)]
fn create_window(conn: &mut XConn, root: u32) -> Result<u32, String> {
    let wid = conn.alloc_id()?;
    let mut req = Vec::with_capacity(36);
    req.push(OP_CREATE_WINDOW);
    req.push(0); // depth: CopyFromParent
    req.extend_from_slice(&9u16.to_le_bytes());
    req.extend_from_slice(&wid.to_le_bytes());
    req.extend_from_slice(&root.to_le_bytes());
    req.extend_from_slice(&[0u8; 8]); // x, y, width, height
    req.extend_from_slice(&0u16.to_le_bytes()); // border width
    req.extend_from_slice(&2u16.to_le_bytes()); // class: InputOnly
    req.extend_from_slice(&0u32.to_le_bytes()); // visual: CopyFromParent
    req.extend_from_slice(&CW_EVENT_MASK.to_le_bytes());
    req.extend_from_slice(&PROPERTY_CHANGE_MASK.to_le_bytes());
    conn.send(&req)?;
    Ok(wid)
}

#[cfg(unix)]
fn convert_selection(
    conn: &mut XConn,
    selection: u32,
    target: u32,
    prop: u32,
    requestor: u32,
) -> Result<(), String> {
    let mut req = Vec::with_capacity(24);
    req.push(OP_CONVERT_SELECTION);
    req.push(0);
    req.extend_from_slice(&6u16.to_le_bytes());
    req.extend_from_slice(&selection.to_le_bytes());
    req.extend_from_slice(&target.to_le_bytes());
    req.extend_from_slice(&prop.to_le_bytes());
    req.extend_from_slice(&requestor.to_le_bytes());
    req.extend_from_slice(&0u32.to_le_bytes()); // CurrentTime
    conn.send(&req)
}

#[cfg(unix)]
fn delete_property(conn: &mut XConn, window: u32, prop: u32) -> Result<(), String> {
    let mut req = Vec::with_capacity(12);
    req.push(OP_DELETE_PROPERTY);
    req.push(0);
    req.extend_from_slice(&3u16.to_le_bytes());
    req.extend_from_slice(&window.to_le_bytes());
    req.extend_from_slice(&prop.to_le_bytes());
    conn.send(&req)
}

#[cfg(unix)]
fn change_property(
    conn: &mut XConn,
    window: u32,
    prop: u32,
    ty: u32,
    format: u8,
    data: &[u8],
) -> Result<(), String> {
    let units = match format {
        8 => data.len(),
        32 => data.len() / 4,
        _ => return Err(format!("unsupported property format {format}")),
    };
    let padded = data.len().div_ceil(4) * 4;
    let mut req = Vec::with_capacity(24 + padded);
    req.push(OP_CHANGE_PROPERTY);
    req.push(0); // mode: Replace
    req.extend_from_slice(&(((24 + padded) / 4) as u16).to_le_bytes());
    req.extend_from_slice(&window.to_le_bytes());
    req.extend_from_slice(&prop.to_le_bytes());
    req.extend_from_slice(&ty.to_le_bytes());
    req.push(format);
    req.extend_from_slice(&[0, 0, 0]);
    req.extend_from_slice(&(units as u32).to_le_bytes());
    req.extend_from_slice(data);
    req.resize(24 + padded, 0);
    conn.send(&req)
}

#[cfg(unix)]
fn send_selection_notify(
    conn: &mut XConn,
    requestor: u32,
    selection: u32,
    target: u32,
    prop: u32,
) -> Result<(), String> {
    let mut event = [0u8; 32];
    event[0] = 31; // SelectionNotify
    event[8..12].copy_from_slice(&requestor.to_le_bytes());
    event[12..16].copy_from_slice(&selection.to_le_bytes());
    event[16..20].copy_from_slice(&target.to_le_bytes());
    event[20..24].copy_from_slice(&prop.to_le_bytes());
    let mut req = Vec::with_capacity(44);
    req.push(OP_SEND_EVENT);
    req.push(0); // propagate: false
    req.extend_from_slice(&11u16.to_le_bytes());
    req.extend_from_slice(&requestor.to_le_bytes());
    req.extend_from_slice(&0u32.to_le_bytes()); // event mask: none
    req.extend_from_slice(&event);
    conn.send(&req)
}

/// Wait for the SelectionNotify answering one conversion.
/// Returns the property the owner wrote, or 0 when the
/// conversion was refused (no owner, unsupported target).
#[cfg(unix)]
fn wait_notify(
    conn: &mut XConn,
    deadline: Instant,
    selection: u32,
    target: u32,
) -> Result<u32, String> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for the clipboard owner".into());
        }
        conn.set_read_timeout(remaining)?;
        match conn.read_event()? {
            Some(XEvent::SelectionNotify {
                selection: s,
                target: t,
                property,
            }) if s == selection && t == target => return Ok(property),
            Some(_) => continue,
            None => return Err("timed out waiting for the clipboard owner".into()),
        }
    }
}

/// Fetch the converted value from our window's property,
/// reassembling INCR transfers. The seam cap is enforced
/// whole: bytes-after or an INCR total past the cap
/// refuses, never truncates.
/// Read a whole property value in bounded slices (a
/// single reply is capped well under the seam cap), with
/// the delete flag on every slice: the server deletes the
/// property only once the final slice is read, which is
/// what drives the next INCR chunk. Refuses whole past
/// `cap` total bytes.
#[cfg(unix)]
fn read_property_sliced(
    conn: &mut XConn,
    window: u32,
    prop: u32,
    cap: usize,
    delete: bool,
) -> Result<(u8, u32, Vec<u8>), String> {
    const SLICE: u32 = 256 * 1024;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let want = SLICE.min((cap + 1 - out.len().min(cap + 1)) as u32);
        let (f, t, bytes_after, slice) =
            conn.get_property_full(window, prop, want, out.len() as u32, delete)?;
        if f == 0 {
            return Ok((0, 0, Vec::new()));
        }
        out.extend_from_slice(&slice);
        if out.len() > cap {
            return Err(format!(
                "clipboard value is over the {cap}-byte seam cap; refusing whole"
            ));
        }
        if bytes_after == 0 {
            return Ok((f, t, out));
        }
        if slice.is_empty() {
            return Err("clipboard owner made no progress on a sliced read".into());
        }
    }
}

#[cfg(unix)]
fn fetch_value(
    conn: &mut XConn,
    window: u32,
    atoms: &Atoms,
    deadline: Instant,
) -> Result<(u32, Vec<u8>), String> {
    let cap = MAX_CLIPBOARD_FILE_BYTES as usize;
    // Peek first: an INCR announcement is a small format-32
    // value; anything else is the value itself, read sliced
    // so an over-cap value refuses by count, not by reply
    // size.
    let (format, ty, _bytes_after, peek) =
        conn.get_property_full(window, atoms.prop, 4, 0, false)?;
    if format == 0 {
        return Err("clipboard owner wrote no value".into());
    }
    if ty != atoms.incr {
        let (_format, ty, value) = read_property_sliced(conn, window, atoms.prop, cap, true)?;
        return Ok((ty, value));
    }
    let _ = peek;
    // INCR: deleting the property starts the transfer; the
    // owner then sets one chunk at a time, each announced
    // by PropertyNotify, ending with a zero-length chunk.
    delete_property(conn, window, atoms.prop)?;
    let mut out: Vec<u8> = Vec::new();
    let mut value_type = 0u32;
    for _ in 0..MAX_INCR_CHUNKS {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("timed out during INCR clipboard transfer".into());
            }
            conn.set_read_timeout(remaining)?;
            match conn.read_event()? {
                Some(XEvent::PropertyNotify {
                    window: w,
                    atom,
                    state: 0,
                }) if w == window && atom == atoms.prop => break,
                Some(_) => continue,
                None => return Err("timed out during INCR clipboard transfer".into()),
            }
        }
        let room = cap - out.len().min(cap);
        let (_format, ty, chunk) = read_property_sliced(conn, window, atoms.prop, room, true)?;
        if chunk.is_empty() {
            return Ok((value_type, out));
        }
        value_type = ty;
        out.extend_from_slice(&chunk);
    }
    Err("INCR clipboard transfer exceeded the chunk bound".into())
}

#[cfg(unix)]
fn read_clipboard(conn: &mut XConn, root: u32, timeout: Duration) -> Result<Vec<u8>, String> {
    let atoms = intern_atoms(conn, false)?;
    if atoms.clipboard == 0 {
        return Err("no CLIPBOARD selection exists on this display (nothing copied yet?)".into());
    }
    let window = create_window(conn, root)?;
    let deadline = Instant::now() + timeout;

    // TARGETS negotiation first; owners that refuse it get
    // a direct UTF8_STRING, then STRING, attempt.
    let mut chosen: Option<u32> = None;
    if atoms.targets != 0 {
        convert_selection(conn, atoms.clipboard, atoms.targets, atoms.prop, window)?;
        let prop = wait_notify(conn, deadline, atoms.clipboard, atoms.targets)?;
        if prop != 0 {
            let (_format, _ty, targets) = conn.get_property(window, atoms.prop, 4096)?;
            let _ = delete_property(conn, window, atoms.prop);
            let offered: Vec<u32> = targets
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            for want in [
                atoms.png,
                atoms.utf8,
                atoms.text_plain_utf8,
                atoms.text_plain,
                XA_STRING,
            ] {
                if want != 0 && offered.contains(&want) {
                    chosen = Some(want);
                    break;
                }
            }
            if chosen.is_none() {
                return Err(
                    "clipboard owner offers no image/png or text target the seam can carry".into(),
                );
            }
        }
    }
    let candidates: Vec<u32> = match chosen {
        Some(target) => vec![target],
        None => [atoms.utf8, XA_STRING]
            .into_iter()
            .filter(|t| *t != 0)
            .collect(),
    };
    let mut last_err = String::from("clipboard owner refused the conversion");
    for target in candidates {
        convert_selection(conn, atoms.clipboard, target, atoms.prop, window)?;
        let prop = wait_notify(conn, deadline, atoms.clipboard, target)?;
        if prop == 0 {
            last_err = "clipboard owner refused the conversion (no owner or \
                        unsupported target)"
                .into();
            continue;
        }
        let (ty, value) = fetch_value(conn, window, &atoms, deadline)?;
        // STRING is Latin-1; the seam carries UTF-8 text.
        // Convert on the type the owner actually returned:
        // an owner answering a STRING request with UTF8_STRING
        // bytes must not be double-encoded.
        let bytes = if ty == XA_STRING {
            value
                .iter()
                .flat_map(|b| {
                    let mut buf = [0u8; 4];
                    (*b as char).encode_utf8(&mut buf).as_bytes().to_vec()
                })
                .collect()
        } else {
            value
        };
        validate_clipboard_bytes(&bytes)?;
        return Ok(bytes);
    }
    Err(last_err)
}

/// UTF-8 text as Latin-1 bytes, when every character is
/// representable. `STRING` is Latin-1 by definition, so
/// non-Latin-1 text is not offered under that alias at all
/// rather than served as mislabelled UTF-8.
#[cfg(unix)]
fn latin1_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        out.push(u8::try_from(ch as u32).ok()?);
    }
    Some(out)
}

#[cfg(unix)]
struct Transfer {
    requestor: u32,
    prop: u32,
    ty: u32,
    /// Payload for this transfer (the seam bytes, or their
    /// Latin-1 transcode for a `STRING` request).
    payload: Vec<u8>,
    offset: usize,
}

#[cfg(unix)]
fn serve_clipboard(
    conn: &mut XConn,
    root: u32,
    data: &[u8],
    serve_for: Duration,
) -> Result<ServeStats, String> {
    let format = validate_clipboard_bytes(data)?;
    let atoms = intern_atoms(conn, true)?;
    let window = create_window(conn, root)?;
    let serve_target = match format {
        ClipboardFormat::Png => atoms.png,
        _ => atoms.utf8,
    };
    // SetSelectionOwner, then verify we really own it (a
    // racing owner means our bytes are not the clipboard).
    let mut req = Vec::with_capacity(16);
    req.push(OP_SET_SELECTION_OWNER);
    req.push(0);
    req.extend_from_slice(&4u16.to_le_bytes());
    req.extend_from_slice(&window.to_le_bytes());
    req.extend_from_slice(&atoms.clipboard.to_le_bytes());
    req.extend_from_slice(&0u32.to_le_bytes()); // CurrentTime
    conn.send(&req)?;
    let mut req = Vec::with_capacity(8);
    req.push(OP_GET_SELECTION_OWNER);
    req.push(0);
    req.extend_from_slice(&2u16.to_le_bytes());
    req.extend_from_slice(&atoms.clipboard.to_le_bytes());
    let (_byte1, body) = conn.request(&req)?;
    let owner = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    if owner != window {
        return Err("another client owns CLIPBOARD; not serving".into());
    }

    let mut stats = ServeStats::default();
    let deadline = Instant::now() + serve_for;
    let mut transfer: Option<Transfer> = None;
    let mut queued: Vec<(u32, u32, u32, u32)> = Vec::new(); // requestor, selection, target, prop

    // Answer one request; may start an INCR transfer.
    let answer = |conn: &mut XConn,
                  stats: &mut ServeStats,
                  transfer: &mut Option<Transfer>,
                  requestor: u32,
                  selection: u32,
                  target: u32,
                  prop: u32|
     -> Result<(), String> {
        let prop = if prop == 0 { target } else { prop };
        if selection != atoms.clipboard {
            stats.refused += 1;
            return send_selection_notify(conn, requestor, selection, target, 0);
        }
        if target == atoms.targets {
            let mut list: Vec<u32> = vec![atoms.targets, serve_target];
            if format == ClipboardFormat::Text {
                list.extend([atoms.text_plain_utf8, atoms.text_plain]);
                if latin1_bytes(data).is_some() {
                    list.push(XA_STRING);
                }
            }
            let bytes: Vec<u8> = list.iter().flat_map(|a| a.to_le_bytes()).collect();
            change_property(conn, requestor, prop, XA_ATOM, 32, &bytes)?;
            stats.served += 1;
            return send_selection_notify(conn, requestor, selection, target, prop);
        }
        let text_alias = format == ClipboardFormat::Text
            && [
                atoms.utf8,
                atoms.text_plain_utf8,
                atoms.text_plain,
                XA_STRING,
            ]
            .contains(&target);
        if target != serve_target && !text_alias {
            stats.refused += 1;
            return send_selection_notify(conn, requestor, selection, target, 0);
        }
        // STRING requests get Latin-1 bytes or a refusal,
        // never UTF-8 bytes under a Latin-1 type.
        let payload: Vec<u8> = if target == XA_STRING {
            match latin1_bytes(data) {
                Some(bytes) => bytes,
                None => {
                    stats.refused += 1;
                    return send_selection_notify(conn, requestor, selection, target, 0);
                }
            }
        } else {
            data.to_vec()
        };
        if payload.len() > INCR_THRESHOLD_BYTES {
            // INCR: announce the size, select property
            // changes on the requestor, send chunks as it
            // deletes each one.
            let mut req = Vec::with_capacity(16);
            req.push(OP_CHANGE_WINDOW_ATTRS);
            req.push(0);
            req.extend_from_slice(&4u16.to_le_bytes());
            req.extend_from_slice(&requestor.to_le_bytes());
            req.extend_from_slice(&CW_EVENT_MASK.to_le_bytes());
            req.extend_from_slice(&PROPERTY_CHANGE_MASK.to_le_bytes());
            conn.send(&req)?;
            change_property(
                conn,
                requestor,
                prop,
                atoms.incr,
                32,
                &(payload.len() as u32).to_le_bytes(),
            )?;
            *transfer = Some(Transfer {
                requestor,
                prop,
                ty: target,
                payload,
                offset: 0,
            });
        } else {
            change_property(conn, requestor, prop, target, 8, &payload)?;
        }
        stats.served += 1;
        send_selection_notify(conn, requestor, selection, target, prop)
    };

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        conn.set_read_timeout(remaining.min(Duration::from_secs(1)))?;
        let event = match conn.read_event()? {
            Some(event) => event,
            None => continue,
        };
        match event {
            XEvent::SelectionClear { selection } if selection == atoms.clipboard => {
                stats.cleared = true;
                break;
            }
            XEvent::SelectionRequest {
                requestor,
                selection,
                target,
                property,
            } => {
                if transfer.is_some() {
                    if queued.len() < MAX_QUEUED_REQUESTS {
                        queued.push((requestor, selection, target, property));
                    } else {
                        stats.refused += 1;
                        send_selection_notify(conn, requestor, selection, target, 0)?;
                    }
                } else {
                    answer(
                        conn,
                        &mut stats,
                        &mut transfer,
                        requestor,
                        selection,
                        target,
                        property,
                    )?;
                }
            }
            XEvent::PropertyNotify {
                window: w,
                atom,
                state: 1, // Deleted: requestor consumed a chunk
            } => {
                let advance = match &transfer {
                    Some(t) if t.requestor == w && t.prop == atom => {
                        let end = (t.offset + INCR_CHUNK_BYTES).min(t.payload.len());
                        Some((
                            t.requestor,
                            t.prop,
                            t.ty,
                            t.offset,
                            end,
                            t.payload.len(),
                            t.payload[t.offset..end].to_vec(),
                        ))
                    }
                    _ => None,
                };
                if let Some((requestor, prop, ty, offset, end, total, chunk)) = advance {
                    if offset >= total {
                        // Final zero-length chunk ends INCR.
                        change_property(conn, requestor, prop, ty, 8, &[])?;
                        transfer = None;
                        while transfer.is_none() && !queued.is_empty() {
                            let (r, s, t, p) = queued.remove(0);
                            answer(conn, &mut stats, &mut transfer, r, s, t, p)?;
                        }
                    } else {
                        change_property(conn, requestor, prop, ty, 8, &chunk)?;
                        if let Some(t) = &mut transfer {
                            t.offset = end;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(stats)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    fn png_bytes() -> Vec<u8> {
        crate::guest_agent::test_png(2, 3)
    }

    /// Canned selection owner answered by the fixture server
    /// itself (no second client): TARGETS list plus one
    /// payload target, optionally INCR-chunked.
    struct Canned {
        targets: Vec<&'static str>,
        payload_target: &'static str,
        payload: Vec<u8>,
        incr_chunk: Option<usize>,
        refuse_targets: bool,
    }

    #[derive(Default)]
    struct Shared {
        atoms: HashMap<String, u32>,
        next_atom: u32,
        props: HashMap<(u32, u32), (u8, u32, Vec<u8>)>,
        owners: HashMap<u32, (u32, usize)>, // selection -> (window, conn)
        windows: HashMap<u32, usize>,       // window -> conn
        conns: HashMap<usize, Arc<Mutex<UnixStream>>>,
        incr_pending: HashMap<(u32, u32), VecDeque<(u32, Vec<u8>)>>,
    }

    impl Shared {
        fn atom(&mut self, name: &str, only_if_exists: bool) -> u32 {
            if let Some(a) = self.atoms.get(name) {
                return *a;
            }
            if only_if_exists {
                return 0;
            }
            self.next_atom += 1;
            let atom = 100 + self.next_atom;
            self.atoms.insert(name.to_string(), atom);
            atom
        }
        fn send_to(&mut self, conn: usize, bytes: &[u8]) {
            if let Some(stream) = self.conns.get(&conn) {
                let _ = stream.lock().unwrap().write_all(bytes);
            }
        }
        fn notify_property(&mut self, window: u32, atom: u32, state: u8) {
            if let Some(conn) = self.windows.get(&window).copied() {
                let mut event = [0u8; 32];
                event[0] = 28;
                event[4..8].copy_from_slice(&window.to_le_bytes());
                event[8..12].copy_from_slice(&atom.to_le_bytes());
                event[16] = state;
                self.send_to(conn, &event);
            }
        }
        fn selection_notify(
            &mut self,
            conn: usize,
            requestor: u32,
            selection: u32,
            target: u32,
            prop: u32,
        ) {
            let mut event = [0u8; 32];
            event[0] = 31;
            event[8..12].copy_from_slice(&requestor.to_le_bytes());
            event[12..16].copy_from_slice(&selection.to_le_bytes());
            event[16..20].copy_from_slice(&target.to_le_bytes());
            event[20..24].copy_from_slice(&prop.to_le_bytes());
            self.send_to(conn, &event);
        }
        /// A property was deleted: advance a canned INCR
        /// transfer, else tell the selection owner (INCR
        /// serving chunk acknowledgement).
        fn property_deleted(&mut self, window: u32, prop: u32) {
            if let Some(queue) = self.incr_pending.get_mut(&(window, prop)) {
                if let Some((ty, chunk)) = queue.pop_front() {
                    self.props.insert((window, prop), (8, ty, chunk));
                    self.notify_property(window, prop, 0);
                    return;
                }
            }
            let clipboard = self.atoms.get("CLIPBOARD").copied().unwrap_or(0);
            if let Some((_, owner_conn)) = self.owners.get(&clipboard).copied() {
                let mut event = [0u8; 32];
                event[0] = 28;
                event[4..8].copy_from_slice(&window.to_le_bytes());
                event[8..12].copy_from_slice(&prop.to_le_bytes());
                event[16] = 1;
                self.send_to(owner_conn, &event);
            }
        }
    }

    fn pad4(len: usize) -> usize {
        len.div_ceil(4) * 4
    }

    fn handle_conn(
        mut stream: UnixStream,
        conn_id: usize,
        shared: Arc<Mutex<Shared>>,
        canned: Option<Arc<Canned>>,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut head = [0u8; 12];
        if stream.read_exact(&mut head).is_err() {
            return;
        }
        let name_len = u16::from_le_bytes([head[6], head[7]]) as usize;
        let data_len = u16::from_le_bytes([head[8], head[9]]) as usize;
        let mut auth = vec![0u8; pad4(name_len) + pad4(data_len)];
        if stream.read_exact(&mut auth).is_err() {
            return;
        }
        {
            let mut sh = shared.lock().unwrap();
            sh.conns
                .insert(conn_id, Arc::new(Mutex::new(stream.try_clone().unwrap())));
        }
        let vendor = b"FakeX";
        let mut extra = vec![0u8; 32];
        let rid_base = 0x400000 + (conn_id as u32) * 0x200000;
        extra[4..8].copy_from_slice(&rid_base.to_le_bytes());
        extra[8..12].copy_from_slice(&0x1fffffu32.to_le_bytes());
        extra[16..18].copy_from_slice(&(vendor.len() as u16).to_le_bytes());
        extra[20] = 1;
        extra[21] = 1;
        extra.extend_from_slice(vendor);
        extra.resize(extra.len() + pad4(vendor.len()) - vendor.len(), 0);
        extra.extend_from_slice(&[0u8; 8]);
        let mut root_rec = [0u8; 40];
        root_rec[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        extra.extend_from_slice(&root_rec);
        let mut reply = vec![1u8, 0];
        reply.extend_from_slice(&11u16.to_le_bytes());
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&((extra.len() / 4) as u16).to_le_bytes());
        reply.extend_from_slice(&extra);
        if stream.write_all(&reply).is_err() {
            return;
        }
        let u32at = |req: &[u8], at: usize| {
            u32::from_le_bytes([req[at], req[at + 1], req[at + 2], req[at + 3]])
        };
        let mut seq = 0u16;
        loop {
            let mut req_head = [0u8; 4];
            if stream.read_exact(&mut req_head).is_err() {
                break;
            }
            seq = seq.wrapping_add(1);
            let len = u16::from_le_bytes([req_head[2], req_head[3]]) as usize * 4;
            let mut req = req_head.to_vec();
            req.resize(len.max(4), 0);
            if stream.read_exact(&mut req[4..]).is_err() {
                break;
            }
            let mut sh = shared.lock().unwrap();
            match req[0] {
                OP_CREATE_WINDOW => {
                    sh.windows.insert(u32at(&req, 4), conn_id);
                }
                OP_CHANGE_WINDOW_ATTRS => {}
                16 => {
                    let name_len = u16::from_le_bytes([req[4], req[5]]) as usize;
                    let name = String::from_utf8_lossy(&req[8..8 + name_len]).into_owned();
                    let atom = sh.atom(&name, req[1] != 0);
                    let mut out = vec![0u8; 32];
                    out[0] = 1;
                    out[2..4].copy_from_slice(&seq.to_le_bytes());
                    out[8..12].copy_from_slice(&atom.to_le_bytes());
                    sh.send_to(conn_id, &out);
                }
                OP_CHANGE_PROPERTY => {
                    let (window, prop, ty) = (u32at(&req, 4), u32at(&req, 8), u32at(&req, 12));
                    let format = req[16];
                    let units = u32at(&req, 20) as usize;
                    let byte_len = match format {
                        8 => units,
                        16 => units * 2,
                        32 => units * 4,
                        _ => 0,
                    };
                    let data = req[24..24 + byte_len.min(req.len() - 24)].to_vec();
                    sh.props.insert((window, prop), (format, ty, data));
                    sh.notify_property(window, prop, 0);
                }
                OP_DELETE_PROPERTY => {
                    let (window, prop) = (u32at(&req, 4), u32at(&req, 8));
                    sh.props.remove(&(window, prop));
                    sh.property_deleted(window, prop);
                }
                20 => {
                    let (window, prop) = (u32at(&req, 4), u32at(&req, 8));
                    let delete = req[1] != 0;
                    let offset = u32at(&req, 16) as usize * 4;
                    let max_bytes = u32at(&req, 20) as usize * 4;
                    let mut out = vec![0u8; 32];
                    out[0] = 1;
                    out[2..4].copy_from_slice(&seq.to_le_bytes());
                    let mut fully_read = false;
                    if let Some((format, ty, value)) = sh.props.get(&(window, prop)).cloned() {
                        let available = value.len().saturating_sub(offset);
                        let shown = available.min(max_bytes);
                        fully_read = shown == available;
                        out[1] = format;
                        out[8..12].copy_from_slice(&ty.to_le_bytes());
                        out[12..16].copy_from_slice(&((available - shown) as u32).to_le_bytes());
                        let units = match format {
                            8 => shown,
                            16 => shown / 2,
                            32 => shown / 4,
                            _ => 0,
                        };
                        out[16..20].copy_from_slice(&(units as u32).to_le_bytes());
                        let padded = pad4(shown);
                        out[4..8].copy_from_slice(&((padded / 4) as u32).to_le_bytes());
                        out.extend_from_slice(&value[offset..offset + shown]);
                        out.resize(32 + padded, 0);
                    }
                    sh.send_to(conn_id, &out);
                    // Delete lands only once the value is
                    // fully read (X GetProperty semantics).
                    if delete && fully_read && sh.props.remove(&(window, prop)).is_some() {
                        sh.property_deleted(window, prop);
                    }
                }
                OP_SET_SELECTION_OWNER => {
                    let (owner, selection) = (u32at(&req, 4), u32at(&req, 8));
                    if let Some((_, prev_conn)) = sh.owners.insert(selection, (owner, conn_id)) {
                        if prev_conn != conn_id {
                            let mut event = [0u8; 32];
                            event[0] = 29;
                            event[12..16].copy_from_slice(&selection.to_le_bytes());
                            sh.send_to(prev_conn, &event);
                        }
                    }
                }
                OP_GET_SELECTION_OWNER => {
                    let selection = u32at(&req, 4);
                    let owner = sh.owners.get(&selection).map(|(w, _)| *w).unwrap_or(0);
                    let mut out = vec![0u8; 32];
                    out[0] = 1;
                    out[2..4].copy_from_slice(&seq.to_le_bytes());
                    out[8..12].copy_from_slice(&owner.to_le_bytes());
                    sh.send_to(conn_id, &out);
                }
                OP_CONVERT_SELECTION => {
                    let (selection, target, prop, requestor) = (
                        u32at(&req, 4),
                        u32at(&req, 8),
                        u32at(&req, 12),
                        u32at(&req, 16),
                    );
                    let owner = sh.owners.get(&selection).copied();
                    match owner {
                        Some((owner_window, owner_conn)) if owner_conn != conn_id => {
                            let mut event = [0u8; 32];
                            event[0] = 30;
                            event[8..12].copy_from_slice(&owner_window.to_le_bytes());
                            event[12..16].copy_from_slice(&requestor.to_le_bytes());
                            event[16..20].copy_from_slice(&selection.to_le_bytes());
                            event[20..24].copy_from_slice(&target.to_le_bytes());
                            event[24..28].copy_from_slice(&prop.to_le_bytes());
                            sh.send_to(owner_conn, &event);
                        }
                        _ => match &canned {
                            Some(canned) => {
                                let targets_atom = sh.atom("TARGETS", false);
                                let payload_atom = sh.atom(canned.payload_target, false);
                                if target == targets_atom && !canned.refuse_targets {
                                    let list: Vec<u32> = canned
                                        .targets
                                        .iter()
                                        .map(|name| {
                                            if *name == "STRING" {
                                                XA_STRING
                                            } else {
                                                sh.atom(name, false)
                                            }
                                        })
                                        .collect();
                                    let bytes: Vec<u8> =
                                        list.iter().flat_map(|a| a.to_le_bytes()).collect();
                                    sh.props.insert((requestor, prop), (32, XA_ATOM, bytes));
                                    sh.selection_notify(
                                        conn_id, requestor, selection, target, prop,
                                    );
                                } else if target == payload_atom
                                    || (canned.payload_target == "STRING" && target == XA_STRING)
                                {
                                    match canned.incr_chunk {
                                        Some(chunk) => {
                                            let incr = sh.atom("INCR", false);
                                            sh.props.insert(
                                                (requestor, prop),
                                                (
                                                    32,
                                                    incr,
                                                    (canned.payload.len() as u32)
                                                        .to_le_bytes()
                                                        .to_vec(),
                                                ),
                                            );
                                            let mut queue: VecDeque<(u32, Vec<u8>)> = canned
                                                .payload
                                                .chunks(chunk)
                                                .map(|c| (payload_atom, c.to_vec()))
                                                .collect();
                                            queue.push_back((payload_atom, Vec::new()));
                                            sh.incr_pending.insert((requestor, prop), queue);
                                        }
                                        None => {
                                            sh.props.insert(
                                                (requestor, prop),
                                                (8, payload_atom, canned.payload.clone()),
                                            );
                                        }
                                    }
                                    sh.selection_notify(
                                        conn_id, requestor, selection, target, prop,
                                    );
                                } else {
                                    sh.selection_notify(conn_id, requestor, selection, target, 0);
                                }
                            }
                            None => sh.selection_notify(conn_id, requestor, selection, target, 0),
                        },
                    }
                }
                OP_SEND_EVENT => {
                    let dest = u32at(&req, 4);
                    let event = req[12..44].to_vec();
                    if let Some(dest_conn) = sh.windows.get(&dest).copied() {
                        sh.send_to(dest_conn, &event);
                    }
                }
                _other => break,
            }
        }
    }

    fn start_server(tag: &str, canned: Option<Canned>) -> (std::path::PathBuf, std::path::PathBuf) {
        // Short dir name + counter, not a nanosecond stamp:
        // macOS caps socket paths at 104 bytes (SUN_LEN) and
        // its temp prefix alone is ~49, so long fixture names
        // fail to bind there.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cb-x11c-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("X0");
        let listener = UnixListener::bind(&socket).unwrap();
        let shared = Arc::new(Mutex::new(Shared::default()));
        if canned.is_some() {
            // A canned owner implies CLIPBOARD exists.
            shared.lock().unwrap().atom("CLIPBOARD", false);
        }
        let canned = canned.map(Arc::new);
        std::thread::spawn(move || {
            let mut conn_id = 0usize;
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        conn_id += 1;
                        let shared = Arc::clone(&shared);
                        let canned = canned.clone();
                        std::thread::spawn(move || handle_conn(stream, conn_id, shared, canned));
                    }
                    Err(_) => break,
                }
            }
        });
        (dir, socket)
    }

    #[test]
    fn reads_text_via_targets_negotiation() {
        let (dir, socket) = start_server(
            "text",
            Some(Canned {
                targets: vec!["TARGETS", "UTF8_STRING", "STRING"],
                payload_target: "UTF8_STRING",
                payload: "héllo clipboard".as_bytes().to_vec(),
                incr_chunk: None,
                refuse_targets: false,
            }),
        );
        let bytes = read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)).unwrap();
        assert_eq!(bytes, "héllo clipboard".as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefers_png_and_reassembles_incr() {
        let png = png_bytes();
        let (dir, socket) = start_server(
            "png",
            Some(Canned {
                targets: vec!["UTF8_STRING", "image/png"],
                payload_target: "image/png",
                payload: png.clone(),
                incr_chunk: Some(7),
                refuse_targets: false,
            }),
        );
        let bytes = read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)).unwrap();
        assert_eq!(bytes, png);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn targets_refusal_falls_back_and_no_owner_refuses() {
        let (dir, socket) = start_server(
            "fallback",
            Some(Canned {
                targets: vec!["UTF8_STRING"],
                payload_target: "UTF8_STRING",
                payload: b"fallback text".to_vec(),
                incr_chunk: None,
                refuse_targets: true,
            }),
        );
        let bytes = read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)).unwrap();
        assert_eq!(bytes, b"fallback text");
        let _ = std::fs::remove_dir_all(&dir);

        let (dir, socket) = start_server("noowner", None);
        // CLIPBOARD atom does not exist yet on a fresh
        // server: honest no-selection error, no hang.
        let err = read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("no CLIPBOARD"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_value_refuses_whole() {
        let (dir, socket) = start_server(
            "oversize",
            Some(Canned {
                targets: vec!["UTF8_STRING"],
                payload_target: "UTF8_STRING",
                payload: vec![b'a'; MAX_CLIPBOARD_FILE_BYTES as usize + 1],
                incr_chunk: None,
                refuse_targets: false,
            }),
        );
        let err = read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("seam cap"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_answers_reader_and_ends_cleared() {
        let (dir, socket) = start_server("serve", None);
        let serve_socket = socket.clone();
        let server = std::thread::spawn(move || {
            serve_x11_clipboard_at(
                &serve_socket,
                0,
                None,
                b"served seam bytes",
                Duration::from_secs(10),
            )
        });
        // Wait until the serve side owns CLIPBOARD: poll the
        // read until it succeeds (early reads refuse).
        let mut bytes = Vec::new();
        for _ in 0..100 {
            match read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(2)) {
                Ok(b) => {
                    bytes = b;
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        assert_eq!(bytes, b"served seam bytes");
        // A second serve takes ownership; the first ends
        // cleared instead of fighting over the selection.
        let serve2_socket = socket.clone();
        let server2 = std::thread::spawn(move || {
            serve_x11_clipboard_at(
                &serve2_socket,
                0,
                None,
                b"second owner",
                Duration::from_millis(300),
            )
        });
        let stats = server.join().unwrap().unwrap();
        assert!(stats.cleared, "{stats:?}");
        assert!(stats.served >= 2, "{stats:?}"); // TARGETS + data
        let stats2 = server2.join().unwrap().unwrap();
        assert!(!stats2.cleared);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_large_value_via_incr() {
        let (dir, socket) = start_server("serve-incr", None);
        let data = vec![b'x'; INCR_THRESHOLD_BYTES + 5000];
        let serve_socket = socket.clone();
        let serve_data = data.clone();
        let server = std::thread::spawn(move || {
            serve_x11_clipboard_at(&serve_socket, 0, None, &serve_data, Duration::from_secs(10))
        });
        let mut bytes = Vec::new();
        for _ in 0..100 {
            match read_x11_clipboard_at(&socket, 0, None, Duration::from_secs(5)) {
                Ok(b) => {
                    bytes = b;
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        assert!(
            bytes == data,
            "incr serve bytes differ: {} vs {}",
            bytes.len(),
            data.len()
        );
        // Take ownership to end the serve window promptly.
        let _ = serve_x11_clipboard_at(&socket, 0, None, b"done", Duration::from_millis(100));
        let stats = server.join().unwrap().unwrap();
        assert!(stats.cleared, "{stats:?}");
        assert!(stats.served >= 2, "{stats:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latin1_alias_only_when_representable() {
        assert_eq!(
            latin1_bytes("café".as_bytes()),
            Some(vec![b'c', b'a', b'f', 0xe9])
        );
        assert_eq!(latin1_bytes("plain".as_bytes()), Some(b"plain".to_vec()));
        // Beyond Latin-1: not offered as STRING at all.
        assert_eq!(latin1_bytes("snowman ☃".as_bytes()), None);
        assert_eq!(latin1_bytes(&[0xff, 0xfe]), None);
    }
}
