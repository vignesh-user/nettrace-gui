//! Single-instance check, message boxes, the window's icon, and the Windows dialogs that choose
//! a file.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_FILEMUSTEXIST,
    OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, LoadImageW, MessageBoxW, SendMessageW, ICON_BIG, ICON_SMALL, IDI_APPLICATION, IDYES,
    IMAGE_ICON, LR_DEFAULTCOLOR, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_YESNO, SM_CXICON,
    SM_CXSMICON, WM_SETICON,
};

use crate::Owned;

/// From now on, a DLL asked for by name comes only from System32, never from
/// the folder of the `.exe` or the current one, where anybody may have planted
/// it. Call this before anything else. DLLs asked for by full path, such as
/// those of WebView2, still load. The DLLs the `.exe` is linked to are loaded
/// earlier: the linker flag in `src-tauri/build.rs` protects those.
pub fn load_only_system_dlls() -> Result<(), String> {
    // SAFETY: the string is a constant. Both calls only change how this
    // process looks for DLLs.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)
            // An empty name takes the current folder out of the older search order.
            .and_then(|()| SetDllDirectoryW(w!("")))
    }
    .map_err(|e| format!("Windows could not limit where DLLs are loaded from: {e}"))
}

/// Replaces the function of this name in advapi32, which Windows forwards to
/// CRYPTBASE.dll and would load from beside the `.exe` before `main` runs. Only
/// `getrandom` 0.2, which ferrisetw brings along, refers to it, for the case that
/// `BCryptGenRandom` fails. Zero means failure, which it then reports. Release
/// builds only: without link-time optimization the linker finds both and stops.
#[cfg(not(debug_assertions))]
#[no_mangle]
extern "system" fn SystemFunction036(_buffer: *mut std::ffi::c_void, _size: u32) -> u8 { 0 }

/// Held for as long as this copy of the app runs.
pub struct OnlyCopy(#[allow(dead_code)] Owned);

/// `None` if another copy is running, for any user, since they would share
/// one ETW session. Any program can create this name, so treat `None` as a
/// reason to ask, not to refuse.
pub fn only_copy() -> Option<OnlyCopy> { claim(w!("Global\\NetTraceGUI-app")) }

fn claim(name: PCWSTR) -> Option<OnlyCopy> {
    // SAFETY: callers pass a null-terminated name. The last error is read
    // straight after the call that sets it.
    let (handle, error) = unsafe { (CreateMutexW(None, false, name), GetLastError()) };
    // Creation fails if the other copy is elevated and this one is not.
    let handle = Owned(handle.ok()?);
    (error != ERROR_ALREADY_EXISTS).then(|| OnlyCopy(handle))
}

pub fn show_error(text: &str) {
    // SAFETY: both strings are null-terminated and outlive the call.
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("NetTrace"), MB_OK | MB_ICONERROR); }
}

/// A Yes/No question. "No" is the default. `owner` is the handle of the
/// window it belongs to, which is disabled until there is an answer.
pub fn ask(text: &str, owner: Option<isize>) -> bool {
    let owner = HWND(owner.unwrap_or(0));
    let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
    // SAFETY: as above. An owner that no longer exists makes the call fail.
    unsafe { MessageBoxW(owner, &HSTRING::from(text), w!("NetTrace"), style) == IDYES }
}

/// Ask for a file to save to, starting with the name in `suggested`, or for a
/// capture to open if there is none. Saving offers `.jsonl` as well. Asks before
/// replacing a file. `None` if the analyst cancels.
pub fn choose_file(suggested: Option<&str>, owner: Option<isize>) -> Result<Option<PathBuf>, String> {
    // The longest path Windows allows.
    let mut path = vec![0u16; 32_768];
    for (to, from) in path.iter_mut().take(255).zip(suggested.unwrap_or("").encode_utf16()) { *to = from; }
    let common = OFN_DONTADDTORECENT | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: HWND(owner.unwrap_or(0)),
        lpstrFilter: if suggested.is_some() {
            w!("NetTrace capture (*.json)\0*.json\0Events for Splunk, Elastic and others (*.jsonl)\0*.jsonl\0")
        } else {
            w!("NetTrace capture (*.json)\0*.json\0")
        },
        lpstrDefExt: w!("json"),
        lpstrFile: PWSTR(path.as_mut_ptr()),
        nMaxFile: path.len() as u32,
        Flags: common | if suggested.is_some() { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST },
        ..Default::default()
    };
    // SAFETY: the strings are constants, the filter ending in two nulls, and
    // `path` outlives the calls, which write no more than `nMaxFile`.
    let (chosen, error) = unsafe {
        let chosen = if suggested.is_some() { GetSaveFileNameW(&mut dialog) } else { GetOpenFileNameW(&mut dialog) };
        (chosen.as_bool(), CommDlgExtendedError().0)
    };
    if chosen {
        let end = path.iter().position(|c| *c == 0).unwrap_or(0);
        let chosen = PathBuf::from(OsString::from_wide(&path[..end]));
        if suggested.is_none() || dialog.nFilterIndex != 2 { return Ok(Some(chosen)); }
        // The dialog may leave the ending as it was, and asked about that name.
        let events = as_events(&chosen);
        let name = events.file_name().unwrap_or_default().to_string_lossy();
        let agreed = events == chosen || !events.exists()
            || ask(&format!("{name} already exists.\nDo you want to replace it?"), owner);
        return Ok(agreed.then_some(events));
    }
    if error == 0 { Ok(None) } else { Err(format!("Windows could not show the file dialog (error {error:#x}).")) }
}

/// The path with the ending `.jsonl`, in place of `.json` if it has that.
fn as_events(path: &Path) -> PathBuf {
    let ending = path.extension().unwrap_or_default();
    if ending.eq_ignore_ascii_case("jsonl") { return path.into(); }
    if ending.eq_ignore_ascii_case("json") { return path.with_extension("jsonl"); }
    let mut name = OsString::from(path);
    name.push(".jsonl");
    name.into()
}

/// Give the title bar the colours of the app's header. Without this, Windows
/// 11 may keep the old background after a theme change, with unreadable text.
/// Older versions do not support it and ignore the call.
pub fn color_title_bar(window: isize, dark: bool) {
    // Greys, so the byte order does not matter. In dark mode those of TCPView, in light mode --bar and --text of style.css.
    let (bar, text): (u32, u32) = if dark { (0x1f1f1f, 0xececec) } else { (0xf5f5f5, 0x1f1f1f) };
    for (attribute, color) in [(DWMWA_CAPTION_COLOR, bar), (DWMWA_TEXT_COLOR, text)] {
        // SAFETY: the pointer and size describe `color`, which outlives the
        // call. A handle that is no longer valid only makes it fail.
        let _ = unsafe {
            DwmSetWindowAttribute(HWND(window), attribute, (&raw const color).cast(), 4)
        };
    }
}

/// Give the window the pictures from our own program file that fit the title
/// bar and the taskbar. Tauri shrinks the largest one instead, which blurs it
/// and skips the simpler drawing made for small sizes. Only ever our own icon:
/// those of other programs are read in safe code, see `icon.rs` in `core`.
pub fn use_own_icon(window: isize) {
    // The taskbar shows the big icon at three quarters of its official size,
    // such as 30 of 40 pixels at 125% scaling. Without that size it shrinks one.
    for (kind, metric, quarters) in [(ICON_SMALL, SM_CXSMICON, 4), (ICON_BIG, SM_CXICON, 3)] {
        // SAFETY: the icon has the number of `IDI_APPLICATION` in our file. It
        // is never destroyed, since the window uses it until the app ends.
        // Without it, or with a handle that is no longer valid, nothing changes.
        unsafe {
            let size = GetSystemMetrics(metric) * quarters / 4;
            let Ok(module) = GetModuleHandleW(None) else { return };
            if let Ok(icon) = LoadImageW(module, IDI_APPLICATION, IMAGE_ICON, size, size, LR_DEFAULTCOLOR) {
                SendMessageW(HWND(window), WM_SETICON, WPARAM(kind as usize), LPARAM(icon.0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_claim_fails_until_the_first_is_released() {
        let name = HSTRING::from(format!("Local\\NetTraceGUI-test-{}", std::process::id()));
        let name = PCWSTR(name.as_ptr());
        let first = claim(name);
        assert!(first.is_some() && claim(name).is_none());
        drop(first);
        assert!(claim(name).is_some());
    }

    #[test]
    fn events_get_their_own_ending() {
        for (from, to) in [("a.json", "a.jsonl"), ("a.JSON", "a.jsonl"), ("a.jsonl", "a.jsonl"), ("a", "a.jsonl"),
            (r"C:\x.y\case 1.2", r"C:\x.y\case 1.2.jsonl")] {
            assert_eq!(as_events(Path::new(from)), Path::new(to));
        }
    }
}
