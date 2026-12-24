//! Host name and drive letters.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};

pub fn host_name() -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `len` is the buffer's size in characters.
    unsafe {
        GetComputerNameExW(ComputerNamePhysicalDnsHostname, PWSTR(buf.as_mut_ptr()), &mut len)
    }.ok()?;
    Some(String::from_utf16_lossy(buf.get(..len as usize)?))
}

/// `(NT device, drive)` pairs, e.g. `(\Device\HarddiskVolume3, C:)`.
pub fn drives() -> Vec<(String, String)> {
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8).filter(|i| mask & (1 << i) != 0).filter_map(|i| {
        let drive = format!("{}:", (b'A' + i) as char);
        let name: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let mut buf = [0u16; 1024];
        // SAFETY: `name` is null-terminated; the slice carries its length.
        let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) } as usize;
        let text = buf.get(..n)?;
        let end = text.iter().position(|c| *c == 0)?;
        Some((String::from_utf16_lossy(&text[..end]), drive))
    }).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_host_and_system_drive() {
        assert!(!super::host_name().unwrap().is_empty());
        let c = std::env::var("SystemDrive").unwrap();
        assert!(super::drives().iter().any(|(d, l)| *l == c && d.starts_with(r"\Device\")));
    }
}
