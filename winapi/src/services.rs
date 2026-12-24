//! Which Windows services run in which process.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::Security::SC_HANDLE;
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};

#[derive(Clone, Debug, PartialEq)]
pub struct Running { pub pid: u32, pub name: String, pub display_name: String }

struct Manager(SC_HANDLE);

impl Drop for Manager {
    fn drop(&mut self) {
        // SAFETY: only built from a handle we opened, and closed once.
        unsafe { let _ = CloseServiceHandle(self.0); }
    }
}

/// The services that run now, on this computer only. Works without
/// Administrator rights. Empty if Windows gives no answer.
pub fn running() -> Vec<Running> {
    // SAFETY: no names means the local service manager.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    let Ok(manager) = manager.map(Manager) else { return Vec::new() };
    // The most Windows accepts at once. As u64, so that it is aligned for the
    // structures at its start.
    let mut buf = vec![0u64; 32 * 1024];
    let mut all = Vec::new();
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        // SAFETY: the bytes are those of `buf`, borrowed only for this call.
        let result = unsafe {
            let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8);
            EnumServicesStatusExW(manager.0, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                Some(bytes), &mut needed, &mut count, Some(&mut resume), PCWSTR::null())
        };
        let more = matches!(&result, Err(e) if e.code() == ERROR_MORE_DATA.to_hresult());
        if result.is_err() && !more { break; }
        // SAFETY: Windows wrote `count` structures at the start of `buf`.
        let found = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize)
        };
        all.extend(found.iter().filter(|s| s.ServiceStatusProcess.dwProcessId != 0).map(|s| Running {
            pid: s.ServiceStatusProcess.dwProcessId,
            name: text(s.lpServiceName),
            display_name: text(s.lpDisplayName),
        }));
        if !more || count == 0 { break; }
    }
    all
}

fn text(p: PWSTR) -> String {
    if p.is_null() { return String::new(); }
    // SAFETY: points to a null-terminated string that Windows put in the
    // buffer, which the caller still holds.
    String::from_utf16_lossy(unsafe { p.as_wide() })
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_the_services_of_running_processes() {
        let all = super::running();
        let pids: Vec<_> = crate::process::list().into_iter().map(|p| p.pid).collect();
        // The event log service runs on every Windows computer.
        let log = all.iter().find(|s| s.name.eq_ignore_ascii_case("EventLog")).unwrap();
        assert!(pids.contains(&log.pid) && !log.display_name.is_empty());
        assert!(all.len() > 20 && all.iter().all(|s| !s.name.is_empty()), "{}", all.len());
    }

    /// Prints the list, to compare with that of another tool.
    #[test]
    #[ignore]
    fn survey_of_services() {
        let start = std::time::Instant::now();
        let all = super::running();
        println!("TIME {:?}", start.elapsed());
        for s in all { println!("SERVICE\t{}\t{}\t{}", s.pid, s.name, s.display_name); }
    }
}
