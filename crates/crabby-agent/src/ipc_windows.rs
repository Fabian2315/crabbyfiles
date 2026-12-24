//! Windows named-pipe IPC server/client. Included from
//! `ipc.rs` only on Windows; see that module for the security
//! model. Raw `kernel32`/`advapi32` FFI, no new dependency
//! (the same pattern as `platform::single_instance`).
//!
//! Design points that differ from the Unix socket:
//! - The pipe name is derived from the canonical server
//!   directory ([`super::pipe_name_for_dir`]), so the client
//!   finds it from `--dir` alone. Predictability is safe
//!   because creation uses `FILE_FLAG_FIRST_PIPE_INSTANCE`:
//!   if any process already created a pipe with that name,
//!   bind fails instead of adopting a squatted endpoint.
//! - An explicit protected DACL grants only the current user
//!   (plus SYSTEM/administrators). The default named-pipe
//!   DACL grants Everyone/anonymous read, which would let
//!   other local users connect and probe the token check.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: no SMB/remote pipe access.
//! - A spare instance is always kept open, so the pipe name
//!   never becomes free for another process to squat between
//!   connections (max instances = 2: current + spare).
//! - Overlapped I/O with timeouts, mirroring the Unix read
//!   timeout: a connected client that stalls cannot wedge
//!   the sequential server forever.
//!
//! Not yet verified on real Windows hardware; CI's Windows
//! job runs the round-trip test in `tests/bus.rs`.

use super::{generate_token, handle_request, pipe_name_for_dir};
use crate::host::{Host, SessionId};
use crate::json::{frame_trim, Json, MAX_JSON_BYTES};
use std::ffi::c_void;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

type Handle = *mut c_void;

const INVALID_HANDLE: usize = usize::MAX;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_PIPE_CONNECTED: u32 = 535;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_TYPE_BYTE: u32 = 0;
const PIPE_READMODE_BYTE: u32 = 0;
const PIPE_WAIT: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const INFINITE: u32 = u32::MAX;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

/// `OVERLAPPED`: Internal/InternalHigh, the Offset union
/// (two u32s), hEvent. Zeroed except for the event.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

impl Overlapped {
    fn new(event: Handle) -> Overlapped {
        Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event,
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer: u32,
        in_buffer: u32,
        default_timeout: u32,
        attrs: *mut SecurityAttributes,
    ) -> Handle;
    fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
    fn DisconnectNamedPipe(pipe: Handle) -> i32;
    fn ReadFile(
        file: Handle,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: Handle,
        buffer: *const c_void,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        attrs: *mut c_void,
        creation_disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
    fn CreateEventW(
        attrs: *mut c_void,
        manual_reset: i32,
        initial: i32,
        name: *const u16,
    ) -> Handle;
    fn WaitForSingleObject(handle: Handle, timeout: u32) -> u32;
    fn GetOverlappedResult(
        file: Handle,
        overlapped: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: Handle, overlapped: *mut Overlapped) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(context: &str) -> io::Error {
    let code = unsafe { GetLastError() };
    io::Error::new(
        io::ErrorKind::Other,
        format!("{context}: Windows error {code}"),
    )
}

/// Owned handle, closed on drop. Stored as `usize` so the
/// server can move handles between current/spare slots.
struct OwnedHandle(usize);

impl OwnedHandle {
    fn raw(&self) -> Handle {
        self.0 as Handle
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE {
            unsafe {
                CloseHandle(self.0 as Handle);
            }
        }
    }
}

fn new_event() -> io::Result<OwnedHandle> {
    let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error("CreateEventW"));
    }
    Ok(OwnedHandle(event as usize))
}

/// Current user's SID as a string (`S-1-5-21-...`), for the
/// pipe DACL.
fn current_user_sid() -> io::Result<String> {
    let mut token: Handle = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let token = OwnedHandle(token as usize);
    // Size query first (expected to fail with
    // ERROR_INSUFFICIENT_BUFFER), then the real call.
    let mut len: u32 = 0;
    unsafe {
        GetTokenInformation(token.raw(), TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut len);
    }
    if len == 0 {
        return Err(last_error("GetTokenInformation size query"));
    }
    let mut buf = vec![0u8; len as usize];
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        )
    } == 0
    {
        return Err(last_error("GetTokenInformation"));
    }
    // TOKEN_USER { SID_AND_ATTRIBUTES { Sid, Attributes } }:
    // the SID pointer is the first field.
    let sid = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const *mut c_void) };
    let mut string_sid: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut string_sid) } == 0 {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let mut units = Vec::new();
    let mut p = string_sid;
    while unsafe { *p } != 0 {
        units.push(unsafe { *p });
        p = unsafe { p.add(1) };
    }
    unsafe {
        LocalFree(string_sid as *mut c_void);
    }
    String::from_utf16(&units).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Security descriptor granting full access to SYSTEM,
/// administrators, and the current user only, protected from
/// inheritance. Caller frees with `LocalFree` after the pipe
/// is created (the descriptor is copied into the pipe).
fn pipe_security_descriptor() -> io::Result<*mut c_void> {
    let sid = current_user_sid()?;
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"));
    let mut descriptor: *mut c_void = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(last_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    Ok(descriptor)
}

fn create_pipe_instance(name: &str, first: bool) -> io::Result<OwnedHandle> {
    let descriptor = pipe_security_descriptor()?;
    let mut attrs = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit_handle: 0,
    };
    let name_wide = wide(name);
    let open_mode = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    let pipe = unsafe {
        CreateNamedPipeW(
            name_wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            2, // current + spare; see module docs
            64 * 1024,
            64 * 1024,
            5_000,
            &mut attrs,
        )
    };
    let error = unsafe { GetLastError() };
    unsafe {
        LocalFree(descriptor);
    }
    if pipe.is_null() || pipe as usize == INVALID_HANDLE {
        if first && error == ERROR_ACCESS_DENIED {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "named pipe {name} already exists (another crabby-agent \
                     server, or a squatted pipe); refusing to adopt it"
                ),
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("CreateNamedPipeW {name}: Windows error {error}"),
        ));
    }
    Ok(OwnedHandle(pipe as usize))
}

/// Wait for an overlapped operation that returned
/// ERROR_IO_PENDING, with a timeout. On timeout the operation
/// is cancelled and awaited before returning, so the caller's
/// buffer/overlapped are never freed under a pending I/O.
fn wait_overlapped(
    handle: Handle,
    overlapped: &mut Overlapped,
    event: &OwnedHandle,
    timeout_ms: u32,
    context: &str,
) -> io::Result<u32> {
    match unsafe { WaitForSingleObject(event.raw(), timeout_ms) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            unsafe {
                CancelIoEx(handle, overlapped);
                // Let the cancellation complete before the
                // stack buffer/overlapped go away.
                WaitForSingleObject(event.raw(), INFINITE);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{context}: timed out after {timeout_ms} ms"),
            ));
        }
        _ => return Err(last_error(context)),
    }
    let mut transferred: u32 = 0;
    if unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) } == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_BROKEN_PIPE {
            return Ok(0);
        }
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("{context}: Windows error {code}"),
        ));
    }
    Ok(transferred)
}

fn read_chunk(handle: Handle, buf: &mut [u8], timeout_ms: u32) -> io::Result<usize> {
    let event = new_event()?;
    let mut overlapped = Overlapped::new(event.raw());
    let mut read: u32 = 0;
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut read,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(read as usize);
    }
    match unsafe { GetLastError() } {
        ERROR_IO_PENDING => {
            wait_overlapped(handle, &mut overlapped, &event, timeout_ms, "pipe read")
                .map(|n| n as usize)
        }
        ERROR_BROKEN_PIPE => Ok(0),
        _ => Err(last_error("ReadFile")),
    }
}

fn write_all(handle: Handle, mut data: &[u8], timeout_ms: u32) -> io::Result<()> {
    // Total deadline, not per-chunk: a peer that accepts one
    // chunk per timeout window must not park the writer.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    while !data.is_empty() {
        let timeout_ms = remaining_ms(deadline)?;
        let event = new_event()?;
        let mut overlapped = Overlapped::new(event.raw());
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                &mut written,
                &mut overlapped,
            )
        };
        let n = if ok != 0 {
            written as usize
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            wait_overlapped(handle, &mut overlapped, &event, timeout_ms, "pipe write")? as usize
        } else {
            return Err(last_error("WriteFile"));
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pipe write wrote 0 bytes",
            ));
        }
        data = &data[n..];
    }
    Ok(())
}

fn remaining_ms(deadline: Instant) -> io::Result<u32> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "pipe operation timed out",
        ));
    }
    Ok(left.as_millis().min(u32::MAX as u128) as u32)
}

/// Read one bounded JSON line (up to the frame cap + slack)
/// under a total deadline, mirroring the Unix transport: a
/// trickling peer cannot reset the timeout per chunk, and
/// invalid UTF-8 yields an unparseable sentinel line instead
/// of an I/O error that would kill the server loop.
fn read_line_bounded(handle: Handle, timeout_ms: u32) -> io::Result<String> {
    let cap = MAX_JSON_BYTES + 2;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = read_chunk(handle, &mut chunk, remaining_ms(deadline)?)?;
        if n == 0 {
            break;
        }
        let found_newline = chunk[..n].contains(&b'\n');
        buf.extend_from_slice(&chunk[..n]);
        if found_newline || buf.len() >= cap {
            break;
        }
    }
    buf.truncate(cap);
    Ok(match String::from_utf8(buf) {
        Ok(text) => text,
        Err(_) => "\u{0}".to_string(),
    })
}

fn connect_pipe(handle: Handle) -> io::Result<()> {
    let event = new_event()?;
    let mut overlapped = Overlapped::new(event.raw());
    if unsafe { ConnectNamedPipe(handle, &mut overlapped) } != 0 {
        return Ok(());
    }
    match unsafe { GetLastError() } {
        // Client connected between create and connect.
        ERROR_PIPE_CONNECTED => Ok(()),
        ERROR_IO_PENDING => {
            wait_overlapped(handle, &mut overlapped, &event, INFINITE, "pipe connect").map(|_| ())
        }
        _ => Err(last_error("ConnectNamedPipe")),
    }
}

/// Bound IPC server. Dropping closes the pipe instances
/// (the name disappears) and removes the token file.
pub struct IpcServer {
    // RefCell: serve() takes &self like the Unix server, but
    // pipe instances rotate between current/spare slots. The
    // registry/host are single-threaded, so the server is too.
    current: std::cell::RefCell<Option<OwnedHandle>>,
    spare: std::cell::RefCell<Option<OwnedHandle>>,
    pipe_name: String,
    socket_path: PathBuf,
    token_path: PathBuf,
    token: String,
}

impl IpcServer {
    /// Create the pipe for `dir` and write `dir/crabby-agent.token`.
    /// The directory is created if missing; the host must keep
    /// it user-private (the token file inherits its ACL).
    /// Fails if the pipe name is already taken.
    pub fn bind(dir: &Path) -> io::Result<IpcServer> {
        std::fs::create_dir_all(dir)?;
        let pipe_name = pipe_name_for_dir(dir);
        let current = create_pipe_instance(&pipe_name, true)?;
        let token = generate_token()?;
        let token_path = dir.join("crabby-agent.token");
        // Never write the token through a planted link, and
        // never truncate an existing file in place: replace a
        // stale regular file, refuse anything else.
        if let Ok(meta) = std::fs::symlink_metadata(&token_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to write IPC token over {}", token_path.display()),
                ));
            }
            std::fs::remove_file(&token_path)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&token_path)?;
        file.write_all(token.as_bytes())?;
        drop(file);
        Ok(IpcServer {
            current: std::cell::RefCell::new(Some(current)),
            spare: std::cell::RefCell::new(None),
            socket_path: PathBuf::from(&pipe_name),
            pipe_name,
            token_path,
            token,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
    pub fn token_path(&self) -> &Path {
        &self.token_path
    }
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Serve until `max_requests` handled (None = forever).
    /// Sequential by design, like the Unix socket.
    pub fn serve(
        &self,
        host: &mut Host,
        session: &SessionId,
        max_requests: Option<usize>,
        now: &dyn Fn() -> i64,
    ) -> io::Result<()> {
        let mut handled = 0usize;
        loop {
            if max_requests.is_some_and(|max| handled >= max) {
                return Ok(());
            }
            // Keep a spare instance open before connecting the
            // current one, so the pipe name is never free for
            // another process to squat (see module docs).
            if self.spare.borrow().is_none() {
                *self.spare.borrow_mut() = Some(create_pipe_instance(&self.pipe_name, false)?);
            }
            let current = self
                .current
                .borrow_mut()
                .take()
                .expect("current pipe instance present while serving");
            let result = connect_pipe(current.raw())
                .and_then(|()| self.handle_conn(host, session, current.raw(), now));
            if result.is_ok() {
                // Wait (bounded) for the client to read the
                // reply and close, instead of FlushFileBuffers,
                // which has no timeout and would let a client
                // that never reads wedge the sequential server.
                // Disconnecting with unread data in the pipe
                // would discard the reply for a cooperating
                // client; the EOF wait is the delivery proof.
                // Bounded drain: a client trickling bytes
                // forever must not wedge the server here.
                let mut sink = [0u8; 4096];
                let mut drained = 0usize;
                loop {
                    match read_chunk(current.raw(), &mut sink, 10_000) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            drained += n;
                            if drained > MAX_JSON_BYTES {
                                break;
                            }
                        }
                    }
                }
            }
            unsafe {
                DisconnectNamedPipe(current.raw());
            }
            drop(current);
            *self.current.borrow_mut() = self.spare.borrow_mut().take();
            // A broken/hostile connection must not kill the
            // server for later clients (mirrors Unix serve).
            match result {
                Ok(()) => handled += 1,
                Err(e) => {
                    let actor = host
                        .session_actor(session)
                        .unwrap_or("ipc-client")
                        .to_string();
                    host.registry_mut().record_external_denial(
                        &actor,
                        "<transport>",
                        format!("IPC connection failed and was dropped: {e}"),
                        now(),
                    );
                }
            }
        }
    }

    fn handle_conn(
        &self,
        host: &mut Host,
        session: &SessionId,
        pipe: Handle,
        now: &dyn Fn() -> i64,
    ) -> io::Result<()> {
        // Bounded frame, 10 s read timeout: mirrors Unix.
        let line = read_line_bounded(pipe, 10_000)?;
        let response = match Json::parse(frame_trim(&line)) {
            Ok(request) => handle_request(host, session, &self.token, &request, now()),
            Err(e) => {
                if !frame_trim(&line).is_empty() {
                    let actor = host
                        .session_actor(session)
                        .unwrap_or("ipc-client")
                        .to_string();
                    host.registry_mut().record_external_denial(
                        &actor,
                        "<malformed>",
                        format!("malformed IPC frame refused ({} bytes)", line.len()),
                        now(),
                    );
                }
                Json::obj(vec![
                    ("ok", Json::Bool(false)),
                    (
                        "error",
                        Json::obj(vec![
                            ("code", Json::s("invalid_input")),
                            ("message", Json::s(format!("bad request frame: {e}"))),
                        ]),
                    ),
                ])
            }
        };
        let mut text = response.to_string_compact();
        if text.len() > MAX_JSON_BYTES {
            text = Json::obj(vec![
                ("ok", Json::Bool(false)),
                (
                    "error",
                    Json::obj(vec![
                        ("code", Json::s("response_too_large")),
                        (
                            "message",
                            Json::s(
                                "result exceeded the IPC frame cap; the request may \
                                 have executed -- do not retry blindly",
                            ),
                        ),
                    ]),
                ),
            ])
            .to_string_compact();
        }
        write_all(pipe, format!("{text}\n").as_bytes(), 10_000)
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        // Closing the instances removes the pipe name.
        self.current.borrow_mut().take();
        self.spare.borrow_mut().take();
        let _ = std::fs::remove_file(&self.token_path);
    }
}

/// Send one request to a bound server and read its reply.
/// `pipe_path` is [`super::endpoint_path`] for the server dir.
pub fn client_call(pipe_path: &Path, request: &Json) -> io::Result<Json> {
    let text = request.to_string_compact();
    if text.len() > MAX_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC request exceeds the frame cap; refusing to send a truncated frame",
        ));
    }
    let name = pipe_path.to_string_lossy().into_owned();
    let name_wide = wide(&name);
    let deadline = Instant::now() + Duration::from_secs(30);
    let pipe = loop {
        let handle = unsafe {
            CreateFileW(
                name_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if !handle.is_null() && handle as usize != INVALID_HANDLE {
            break OwnedHandle(handle as usize);
        }
        if unsafe { GetLastError() } == ERROR_PIPE_BUSY && Instant::now() < deadline {
            unsafe {
                WaitNamedPipeW(name_wide.as_ptr(), 500);
            }
            continue;
        }
        return Err(last_error(&format!("connect named pipe {name}")));
    };
    write_all(pipe.raw(), format!("{text}\n").as_bytes(), 30_000)?;
    let line = read_line_bounded(pipe.raw(), 30_000)?;
    if line.len() > MAX_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC reply exceeds the frame cap",
        ));
    }
    Json::parse(frame_trim(&line)).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
