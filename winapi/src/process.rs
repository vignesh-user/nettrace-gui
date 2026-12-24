//! Process details straight from Windows.

use std::ffi::c_void;
use windows::core::{PCWSTR, PWSTR};
use windows::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
    PROCESSINFOCLASS,
};
use windows::Win32::Foundation::{
    LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, HLOCAL, LUID, PSID, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_SESSION_DATA,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    AdjustTokenPrivileges, EqualSid, GetTokenInformation, LookupAccountSidW, TokenElevation, TokenStatistics,
    TokenUser, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_INFORMATION_CLASS, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::Owned;

/// Longest path or command line Windows allows, in UTF-16 units.
const MAX_UNITS: usize = 32_768;

/// One line of the system process list.
#[derive(Clone, Debug)]
pub struct Entry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
}

/// Details of a running process. `None` means Windows would not say.
#[derive(Clone, Debug)]
pub struct Details {
    /// Exact creation time, FILETIME.
    pub start: u64,
    pub parent_pid: Option<u32>,
    /// NT path, e.g. `\Device\HarddiskVolume3\Windows\explorer.exe`.
    pub nt_path: Option<String>,
    /// The original command line, unmodified.
    pub cmdline: Option<String>,
    /// `DOMAIN\name`, or the SID if no local name is available.
    pub user: Option<String>,
}

/// Why a process has no details.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Unread {
    /// No process has this PID.
    Gone,
    Denied,
    Failed,
}

/// Lets an administrator read the details of processes that belong to other
/// accounts, such as `csrss.exe`. Windows gives administrators this right
/// switched off. It is switched off again when this is dropped.
pub struct DebugPrivilege(());

impl DebugPrivilege {
    /// Without administrator rights nothing changes.
    pub fn enable() -> Self {
        set_debug_privilege(true);
        Self(())
    }
}

impl Drop for DebugPrivilege { fn drop(&mut self) { set_debug_privilege(false); } }

fn set_debug_privilege(on: bool) {
    /// SE_DEBUG_PRIVILEGE, the same number on every Windows.
    const DEBUG: LUID = LUID { LowPart: 20, HighPart: 0 };
    let attributes = if on { SE_PRIVILEGE_ENABLED } else { TOKEN_PRIVILEGES_ATTRIBUTES(0) };
    let new = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: DEBUG, Attributes: attributes }] };
    let mut t = HANDLE::default();
    // SAFETY: valid output pointer; the handle is owned. `new` holds the one
    // privilege it counts and outlives the call.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut t).is_err() { return; }
        let t = Owned(t);
        let _ = AdjustTokenPrivileges(t.0, false, Some(&new), 0, None, None);
    }
}

pub fn list() -> Vec<Entry> {
    let mut out = Vec::new();
    // SAFETY: plain call; the handle is owned below.
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else { return out };
    let snap = Owned(snap);
    let mut e = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snap` is a valid snapshot and `e` has its size set.
    let mut more = unsafe { Process32FirstW(snap.0, &mut e) }.is_ok();
    while more {
        let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
        out.push(Entry {
            pid: e.th32ProcessID,
            parent_pid: e.th32ParentProcessID,
            name: String::from_utf16_lossy(&e.szExeFile[..len]),
        });
        // SAFETY: as above.
        more = unsafe { Process32NextW(snap.0, &mut e) }.is_ok();
    }
    out
}

/// All details are read through one handle, so they describe one process even if the
/// PID is reused meanwhile.
pub fn query(pid: u32) -> Result<Details, Unread> {
    // SAFETY: plain call; the handle is owned.
    let h = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map_err(|e| {
        if e.code() == ERROR_INVALID_PARAMETER.to_hresult() { Unread::Gone }
        else if e.code() == ERROR_ACCESS_DENIED.to_hresult() { Unread::Denied }
        else { Unread::Failed }
    })?);
    let mut t = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut t;
    // SAFETY: four valid, distinct output pointers.
    unsafe { GetProcessTimes(h.0, created, exited, kernel, user) }.map_err(|_| Unread::Failed)?;
    Ok(Details {
        start: (created.dwHighDateTime as u64) << 32 | created.dwLowDateTime as u64,
        parent_pid: parent_pid(h.0),
        nt_path: nt_path(h.0),
        cmdline: cmdline(h.0),
        user: token(h.0).and_then(|t| user_name(&t)),
    })
}

/// Is this process running as Administrator?
pub fn is_elevated() -> bool {
    // SAFETY: returns a pseudo-handle that needs no closing.
    let Some(t) = token(unsafe { GetCurrentProcess() }) else { return false };
    let Some(buf) = token_info(&t, TokenElevation) else { return false };
    // SAFETY: Windows filled `buf` with a TOKEN_ELEVATION.
    unsafe { read::<TOKEN_ELEVATION>(&buf) }.is_some_and(|e| e.TokenIsElevated != 0)
}

fn nt_path(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; MAX_UNITS];
    let mut len = buf.len() as u32;
    // SAFETY: `len` is the buffer's size in characters.
    unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, PWSTR(buf.as_mut_ptr()), &mut len) }
        .ok()?;
    let s = String::from_utf16_lossy(buf.get(..len as usize)?);
    (!s.is_empty()).then_some(s)
}

/// Copy a `T` out of a buffer, or `None` if the buffer is too small.
///
/// # Safety
/// The bytes must be a valid `T`.
unsafe fn read<T: Copy>(buf: &[u64]) -> Option<T> {
    if std::mem::size_of_val(buf) < std::mem::size_of::<T>() { return None; }
    // SAFETY: size checked above; validity is the caller's promise.
    Some(unsafe { buf.as_ptr().cast::<T>().read_unaligned() })
}

fn nt_query(h: HANDLE, class: PROCESSINFOCLASS) -> Option<Vec<u64>> {
    let mut bytes = 512u32;
    for _ in 0..6 {
        let mut buf = vec![0u64; bytes as usize / 8 + 1];
        let mut needed = 0u32;
        // SAFETY: `buf` holds at least `bytes` bytes.
        let st = unsafe {
            NtQueryInformationProcess(h, class, buf.as_mut_ptr().cast(), bytes, &mut needed)
        };
        if st.is_ok() { return Some(buf); }
        let too_small = [STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL, STATUS_BUFFER_OVERFLOW]
            .contains(&st);
        if !too_small { return None; }
        bytes = needed.max(bytes * 4).min(4 * MAX_UNITS as u32);
    }
    None
}

fn cmdline(h: HANDLE) -> Option<String> {
    let buf = nt_query(h, ProcessCommandLineInformation)?;
    // SAFETY: this class returns a UNICODE_STRING followed by its text.
    let s = unsafe { read::<UNICODE_STRING>(&buf) }?;
    let base = buf.as_ptr() as usize;
    let start = (s.Buffer.0 as usize).checked_sub(base)?;
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let text = bytes.get(start..start.checked_add(s.Length as usize)?)?;
    let units: Vec<u16> = text.as_chunks::<2>().0.iter().map(|c| u16::from_ne_bytes(*c)).collect();
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

fn parent_pid(h: HANDLE) -> Option<u32> {
    /// `PROCESS_BASIC_INFORMATION`; the crate's version needs more features.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Basic {
        exit_status: i32,
        peb: usize,
        affinity: usize,
        priority: i32,
        pid: usize,
        parent_pid: usize,
    }
    let mut b = std::mem::MaybeUninit::<Basic>::zeroed();
    let size = std::mem::size_of::<Basic>() as u32;
    // This class demands the exact size.
    // SAFETY: the pointer covers `size` bytes; all-zero is a valid `Basic`.
    let st = unsafe {
        NtQueryInformationProcess(
            h, ProcessBasicInformation, b.as_mut_ptr().cast(), size, std::ptr::null_mut())
    };
    // SAFETY: zero-initialized, and any bit pattern is valid.
    st.is_ok().then(|| unsafe { b.assume_init() }.parent_pid as u32)
}

fn token(process: HANDLE) -> Option<Owned> {
    let mut t = HANDLE::default();
    // SAFETY: valid output pointer; the handle is owned.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut t) }.ok()?;
    Some(Owned(t))
}

fn token_info(token: &Owned, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut size = 0u32;
    // SAFETY: a null buffer of size 0 only asks for the size.
    let _ = unsafe { GetTokenInformation(token.0, class, None, 0, &mut size) };
    if size == 0 { return None; }
    let mut buf = vec![0u64; size as usize / 8 + 1];
    // SAFETY: `buf` holds at least `size` bytes.
    unsafe {
        GetTokenInformation(token.0, class, Some(buf.as_mut_ptr().cast::<c_void>()), size, &mut size)
    }.ok()?;
    Some(buf)
}

fn user_name(token: &Owned) -> Option<String> {
    let buf = token_info(token, TokenUser)?;
    // SAFETY: Windows filled `buf` with a TOKEN_USER; its SID points into `buf`,
    // which stays alive and unmoved below.
    let sid = unsafe { read::<TOKEN_USER>(&buf) }?.User.Sid;
    let text = sid_string(sid)?;
    // Real accounts: use the logon session. Asking for the SID's name could
    // contact a domain controller.
    let is_account = text.starts_with("S-1-5-21-") || text.starts_with("S-1-12-1-");
    let name = if is_account {
        let stats = token_info(token, TokenStatistics)?;
        // SAFETY: Windows filled `stats` with a TOKEN_STATISTICS.
        let stats = unsafe { read::<TOKEN_STATISTICS>(&stats) }?;
        logon_name(&stats.AuthenticationId, sid)
    } else {
        builtin_name(sid)
    };
    name.or(Some(text))
}

fn sid_string(sid: PSID) -> Option<String> {
    let mut p = PWSTR::null();
    // SAFETY: `sid` is valid; on success `p` is a string we must LocalFree.
    unsafe {
        ConvertSidToStringSidW(sid, &mut p).ok()?;
        let s = p.to_string().ok();
        LocalFree(HLOCAL(p.0.cast()));
        s
    }
}

fn logon_name(id: &LUID, sid: PSID) -> Option<String> {
    let mut p: *mut SECURITY_LOGON_SESSION_DATA = std::ptr::null_mut();
    // SAFETY: on success `p` points to data we must free with LsaFreeReturnBuffer.
    unsafe {
        if LsaGetLogonSessionData(id, &mut p).is_err() || p.is_null() { return None; }
        let d = &*p;
        let text = |s: &windows::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING| {
            if s.Buffer.is_null() { return String::new(); }
            String::from_utf16_lossy(std::slice::from_raw_parts(s.Buffer.0, s.Length as usize / 2))
        };
        // The session must belong to the account the token names.
        let same = !d.Sid.0.is_null() && EqualSid(d.Sid, sid).is_ok();
        let name = same.then(|| join_account(&text(&d.LogonDomain), &text(&d.UserName))).flatten();
        let _ = LsaFreeReturnBuffer(p.cast());
        name
    }
}

/// Built-in and service identities, which Windows resolves locally.
fn builtin_name(sid: PSID) -> Option<String> {
    let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
    let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: `sid` is valid and the sizes match the buffers.
    unsafe {
        LookupAccountSidW(PCWSTR::null(), sid, PWSTR(name.as_mut_ptr()), &mut n,
            PWSTR(domain.as_mut_ptr()), &mut d, &mut kind)
    }.ok()?;
    join_account(
        &String::from_utf16_lossy(domain.get(..d as usize)?),
        &String::from_utf16_lossy(name.get(..n as usize)?),
    )
}

fn join_account(domain: &str, name: &str) -> Option<String> {
    match (domain, name) {
        (_, "") => None,
        ("", n) => Some(n.to_string()),
        (d, n) => Some(format!("{d}\\{n}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn own_process_has_all_details() {
        let pid = std::process::id();
        let d = query(pid).unwrap();
        assert!(d.start > 0);
        assert!(d.nt_path.unwrap().starts_with(r"\Device\"));
        let user = d.user.unwrap();
        let expected = std::env::var("USERNAME").unwrap();
        assert!(user.to_lowercase().ends_with(&format!("\\{}", expected.to_lowercase())), "{user}");
        let e = list().into_iter().find(|e| e.pid == pid).unwrap();
        assert_eq!(d.parent_pid, Some(e.parent_pid));
    }

    #[test]
    fn command_line_is_exact_including_quotes_and_length() {
        let raw = format!(r#"/k rem "two  words" "" é😀 {}"#, "x".repeat(7000));
        let mut c = Command::new("cmd").raw_arg(&raw)
            .stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let got = query(c.id()).ok().and_then(|d| d.cmdline);
        let _ = c.kill();
        let _ = c.wait();
        assert!(got.unwrap().ends_with(&raw));
    }

    #[test]
    fn says_why_a_process_cannot_be_read() {
        assert_eq!(query(0xFFFF_FFF0).unwrap_err(), Unread::Gone);
        let csrss = list().into_iter().find(|e| e.name.eq_ignore_ascii_case("csrss.exe")).unwrap().pid;
        // Another account's process: refused, unless the test runs as Administrator.
        let privilege = DebugPrivilege::enable();
        match query(csrss) {
            Ok(d) => assert!(is_elevated() && d.nt_path.is_some()),
            Err(why) => assert_eq!((why, is_elevated()), (Unread::Denied, false)),
        }
        drop(privilege);
        assert!(query(std::process::id()).is_ok());
        assert_eq!(query(csrss).unwrap_err(), Unread::Denied);
    }
}
