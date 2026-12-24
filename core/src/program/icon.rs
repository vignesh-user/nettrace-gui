//! The icon inside a program file.
//!
//! The file may be hostile and this process is elevated, so Windows' own icon
//! functions are not used. This only finds the bytes of one image, with every
//! offset checked, and never decodes them. The window does that, in WebView2's
//! sandbox. An icon says nothing about what a program really is.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, OnceLock};

/// Shown at 16 pixels, so this is still sharp on a 200% display.
const WANTED: u32 = 32;
const LARGEST_SIDE: u32 = 256;
const MAX_BYTES: u32 = 64 * 1024;
const MAX_ENTRIES: usize = 4096;
const ICON: u32 = 3;
const ICON_GROUP: u32 = 14;

/// An `.ico` file with one image, in base64.
pub fn of(path: &str, file: &mut File) -> Option<Arc<str>> {
    let ico = extract(file, None)
        .or_else(|| extract(&mut File::open(resource_file(path)?).ok()?, None))?;
    Some(base64(&ico).into())
}

/// What Windows shows for programs without an icon, from its own files.
pub fn windows_default() -> Option<&'static str> {
    /// Its number in `user32.dll`. TCPView and Process Explorer show it too.
    const PROGRAM: u32 = 100;
    static ICON: OnceLock<Option<String>> = OnceLock::new();
    ICON.get_or_init(|| {
        // Some versions of Windows keep icons apart from the library.
        [r"System32\user32.dll", r"SystemResources\user32.dll.mun"].iter().find_map(|file| {
            let mut file = File::open(format!(r"\\?\GLOBALROOT\SystemRoot\{file}")).ok()?;
            Some(base64(&extract(&mut file, Some(PROGRAM))?))
        })
    }).as_deref()
}

/// Windows keeps the icons of its own programs in separate files. Only for
/// programs directly in its folders, so that a program elsewhere cannot get
/// the icon of the Windows program it is named after.
fn resource_file(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('\\').collect();
    let windows = parts.iter().position(|p| p.eq_ignore_ascii_case("windows"))?;
    let volume = parts[..windows].join("\\");
    // `\\?\GLOBALROOT\Device\HarddiskVolume3` or `C:`
    if !(volume.ends_with(':') || parts.get(windows.checked_sub(2)?) == Some(&"Device")) { return None; }
    let name = match parts[windows + 1..] {
        [name] => name,
        [dir, name] if ["system32", "syswow64"].iter().any(|d| dir.eq_ignore_ascii_case(d)) => name,
        _ => return None,
    };
    Some(format!(r"{volume}\Windows\SystemResources\{name}.mun"))
}

fn read_at(f: &mut (impl Read + Seek), at: u64, len: usize) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(at)).ok()?;
    let mut buf = vec![0; len];
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn u16_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?).into())
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

struct Section { address: u32, size: u32, offset: u32 }

struct Resources<'a, F> { file: &'a mut F, sections: Vec<Section>, base: u64 }

impl<'a, F: Read + Seek> Resources<'a, F> {
    fn open(file: &'a mut F) -> Option<Self> {
        let dos = read_at(file, 0, 64)?;
        if &dos[..2] != b"MZ" { return None; }
        let pe = u64::from(u32_at(&dos, 60)?);
        let head = read_at(file, pe, 24)?;
        if &head[..4] != b"PE\0\0" { return None; }
        let (count, optional_len) = (u16_at(&head, 6)? as usize, u16_at(&head, 20)? as usize);
        let optional = read_at(file, pe + 24, optional_len)?;
        let directories = match u16_at(&optional, 0)? { 0x10b => 96, 0x20b => 112, _ => return None };
        // The third directory is the resources.
        if u32_at(&optional, directories - 4)? < 3 { return None; }
        let root = u32_at(&optional, directories + 16)?;
        if root == 0 { return None; }
        let table = read_at(file, pe + 24 + optional_len as u64, count.min(96) * 40)?;
        let sections = table.chunks(40).map(|s| Some(Section {
            address: u32_at(s, 12)?, size: u32_at(s, 16)?, offset: u32_at(s, 20)?,
        })).collect::<Option<Vec<_>>>()?;
        let mut r = Self { file, sections, base: 0 };
        r.base = r.offset(root)?;
        Some(r)
    }

    /// Where a loaded address is in the file.
    fn offset(&self, address: u32) -> Option<u64> {
        self.sections.iter().find_map(|s| {
            let within = address.checked_sub(s.address)?;
            (within < s.size).then(|| u64::from(s.offset) + u64::from(within))
        })
    }

    /// The names or numbers in a directory, and where each leads.
    fn entries(&mut self, directory: u32) -> Option<Vec<(u32, u32)>> {
        let at = self.base + u64::from(directory);
        let head = read_at(self.file, at, 16)?;
        let count = (u16_at(&head, 12)? + u16_at(&head, 14)?) as usize;
        let list = read_at(self.file, at + 16, count.min(MAX_ENTRIES) * 8)?;
        list.chunks(8).map(|e| Some((u32_at(e, 0)?, u32_at(e, 4)?))).collect()
    }

    /// The resource with this number, or the first one, in its first language.
    fn get(&mut self, kind: u32, number: Option<u32>) -> Option<Vec<u8>> {
        const DIRECTORY: u32 = 1 << 31;
        let below = |to: u32| (to & DIRECTORY != 0).then_some(to & !DIRECTORY);
        let of_kind = self.entries(0)?.into_iter().find(|e| e.0 == kind)?.1;
        let named = self.entries(below(of_kind)?)?.into_iter()
            .find(|e| number.is_none_or(|n| e.0 == n))?.1;
        let leaf = self.entries(below(named)?)?.first()?.1;
        if leaf & DIRECTORY != 0 { return None; }
        let data = read_at(self.file, self.base + u64::from(leaf), 16)?;
        let (address, len) = (u32_at(&data, 0)?, u32_at(&data, 4)?);
        if len > MAX_BYTES { return None; }
        let at = self.offset(address)?;
        read_at(self.file, at, len as usize)
    }
}

/// `group` is the number of the icon, or none for the first.
fn extract(file: &mut (impl Read + Seek), group: Option<u32>) -> Option<Vec<u8>> {
    let mut resources = Resources::open(file)?;
    // The first group is what Explorer shows for the file.
    let group = resources.get(ICON_GROUP, group)?;
    let count = u16_at(&group, 4)? as usize;
    let mut images: Vec<&[u8]> = group.get(6..)?.as_chunks::<14>().0.iter().take(count)
        .map(|e| e.as_slice()).filter(|e| u32_at(e, 8).is_some_and(|len| len <= MAX_BYTES)).collect();
    let side = |e: &[u8]| if e[0] == 0 { LARGEST_SIDE } else { u32::from(e[0]) };
    // The smallest that is large enough, else the largest. Then most colours.
    images.sort_by_key(|e| {
        let s = side(e);
        let depth = std::cmp::Reverse(u16_at(e, 6));
        if s >= WANTED { (0, s, depth) } else { (1, WANTED - s, depth) }
    });
    images.iter().find_map(|e| {
        let image = resources.get(ICON, Some(u16_at(e, 12)?))?;
        if !is_small(&image) { return None; }
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend_from_slice(&e[..8]);
        ico.extend_from_slice(&(image.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&image);
        Some(ico)
    })
}

/// Goes by the size in the image itself, since a few bytes can unpack to an
/// enormous picture.
fn is_small(image: &[u8]) -> bool {
    let size = if image.starts_with(b"\x89PNG\r\n\x1a\n") {
        let side = |at: usize| u32_at(image, at).map(u32::swap_bytes);
        (side(16), side(20))
    } else {
        // Holds the picture and its mask, so twice as high.
        (u32_at(image, 4), u32_at(image, 8).map(|h| h / 2))
    };
    matches!(size, (Some(1..=LARGEST_SIDE), Some(1..=LARGEST_SIDE)))
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let n = group.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - group.len()));
        for i in 0..4 {
            out.push(if i <= group.len() { DIGITS[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const EXPLORER: &str = r"C:\Windows\explorer.exe";
    /// Its icon is in a separate file.
    const REMOTE_DESKTOP: &str = r"C:\Windows\System32\mstsc.exe";

    #[test]
    fn base64_digits_and_padding() {
        for (from, to) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")] {
            assert_eq!(base64(from.as_bytes()), to);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn windows_programs_have_icons_and_plain_files_do_not() {
        for path in [EXPLORER, REMOTE_DESKTOP] {
            let icon = of(path, &mut File::open(path).unwrap()).unwrap();
            assert!(icon.starts_with("AAABAAEA"), "{icon}");
        }
        assert!(extract(&mut File::open(REMOTE_DESKTOP).unwrap(), None).is_none());
        let exe = std::env::current_exe().unwrap();
        assert!(of(&exe.to_string_lossy(), &mut File::open(&exe).unwrap()).is_none());
        assert!(extract(&mut Cursor::new(b"no program".to_vec()), None).is_none());
        assert!(windows_default().unwrap().starts_with("AAABAAEA"));
    }

    #[test]
    fn only_programs_in_windows_own_folders_use_its_icon_files() {
        let volume = r"\\?\GLOBALROOT\Device\HarddiskVolume3";
        let to = Some(format!(r"{volume}\Windows\SystemResources\a.exe.mun"));
        assert_eq!(resource_file(&format!(r"{volume}\Windows\a.exe")), to);
        assert_eq!(resource_file(&format!(r"{volume}\WINDOWS\system32\a.exe")), to);
        for other in [r"\Windows\Temp\a.exe", r"\Users\x\Windows\a.exe", r"\a.exe", r"\Windows"] {
            assert_eq!(resource_file(&format!("{volume}{other}")), None, "{other}");
        }
    }

    #[test]
    fn enormous_pictures_are_refused() {
        let png = |w: u32, h: u32| [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".as_slice(), &w.to_be_bytes(), &h.to_be_bytes()].concat();
        assert!(is_small(&png(32, 256)));
        assert!(!is_small(&png(32, 60_000)) && !is_small(&png(0, 32)) && !is_small(b"\x89PNG\r\n\x1a\n"));
        assert!(!is_small(&[0xff; 40]) && !is_small(&[]));
    }

    /// Damaged files must neither panic nor hang.
    #[test]
    fn damaged_files_are_survived() {
        let file = resource_file(REMOTE_DESKTOP).unwrap();
        let mut f = File::open(file).unwrap();
        let base = Resources::open(&mut f).unwrap().base as usize;
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut good = Vec::new();
        f.read_to_end(&mut good).unwrap();
        assert!(extract(&mut Cursor::new(&good), None).is_some());
        let mut seed = 1u64;
        let mut random = |below: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let mut file = Cursor::new(good);
        for round in 0..20_000 {
            // The headers, or the start of the resources.
            let at = if round % 2 == 0 { random(1024) } else { base + random(2048) };
            let Some(old) = file.get_ref().get(at).copied() else { continue };
            file.get_mut()[at] = [0, 0xff, 0x80, random(256) as u8][random(4)];
            extract(&mut file, None);
            file.get_mut()[at] = old;
        }
        for len in 0..2048 { extract(&mut Cursor::new(&file.get_ref()[..len]), None); }
    }

    /// Prints the icon of every running program, to look at.
    #[test]
    #[ignore]
    fn survey_of_running_programs() {
        let paths: std::collections::BTreeSet<String> = nettrace_winapi::process::list().iter()
            .filter_map(|e| nettrace_winapi::process::query(e.pid).ok()?.nt_path).collect();
        println!("ICON\tdefault\t0\t{}", windows_default().unwrap());
        for path in paths.iter().filter_map(|p| crate::program::paths::openable(p)) {
            let Ok(mut f) = File::open(&path) else { continue };
            let start = std::time::Instant::now();
            let icon = of(&path, &mut f);
            println!("ICON\t{path}\t{}\t{}", start.elapsed().as_micros(), icon.as_deref().unwrap_or(""));
        }
    }
}
