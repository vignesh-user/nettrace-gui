//! NT image paths, e.g. `\Device\HarddiskVolume3\Windows\explorer.exe`.

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).filter(|p| p.eq_ignore_ascii_case(prefix))?;
    s.get(prefix.len()..)
}

pub fn file_name(path: &str) -> &str { path.rsplit(['\\', '/']).next().unwrap_or(path) }

/// The familiar form (`C:\...` or `\\server\share\...`), or the NT path
/// itself if the volume has no drive letter.
pub fn to_win32(nt: &str, drives: &[(String, String)]) -> String {
    for (device, drive) in drives {
        if let Some(rest) = strip_prefix_ci(nt, device).filter(|r| r.starts_with('\\')) {
            return format!("{drive}{rest}");
        }
    }
    match strip_prefix_ci(nt, r"\Device\Mup\") {
        Some(rest) => format!(r"\\{rest}"),
        None => nt.to_string(),
    }
}

/// Only files on local disks may be opened. Opening a network path would
/// make this elevated process connect and authenticate to a server chosen
/// by whoever started the program.
pub fn openable(nt: &str) -> Option<String> {
    [r"\Device\HarddiskVolume", r"\Device\CdRom"].iter()
        .any(|p| strip_prefix_ci(nt, p).is_some())
        .then(|| format!(r"\\?\GLOBALROOT{nt}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_only_whole_device_names() {
        let d = vec![(r"\Device\HarddiskVolume1".to_string(), "C:".to_string())];
        assert_eq!(to_win32(r"\device\harddiskvolume1\a.exe", &d), r"C:\a.exe");
        assert_eq!(to_win32(r"\Device\HarddiskVolume12\a.exe", &d), r"\Device\HarddiskVolume12\a.exe");
        assert_eq!(to_win32(r"\Device\Mup\srv\share\a.exe", &d), r"\\srv\share\a.exe");
    }

    #[test]
    fn only_local_disks_are_openable() {
        assert!(openable(r"\Device\HarddiskVolume3\a.exe").is_some());
        for bad in [r"\Device\Mup\srv\s\a.exe", r"\\srv\s\a.exe", r"C:\a.exe", "Registry", ""] {
            assert!(openable(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn file_name_handles_bare_names() {
        assert_eq!(file_name(r"\Device\X\é.exe"), "é.exe");
        assert_eq!(file_name("Registry"), "Registry");
    }
}
