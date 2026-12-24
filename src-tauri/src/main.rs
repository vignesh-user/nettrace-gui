//! The app shell: one window and eight commands. No capture logic.
#![windows_subsystem = "windows"]
#![forbid(unsafe_code)]

use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nettrace_core::{is_elevated, Changes, Engine, Limits, RowKind, Saved, Status};
use nettrace_winapi::app;
use tauri::window::Color;
use tauri::{Manager, RunEvent, State, Theme, WebviewUrl, WebviewWindow, WebviewWindowBuilder, Window, WindowEvent};

struct Capture(Mutex<Engine>);

impl Capture {
    fn engine(&self) -> MutexGuard<'_, Engine> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(serde::Serialize)]
struct Update { status: Status, changes: Changes, elevated: bool }

// `async` runs a command off the UI thread, so the window stays responsive.

#[tauri::command(async)]
fn start_capture(c: State<'_, Capture>) -> Result<(), String> {
    c.engine().start().map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn stop_capture(c: State<'_, Capture>) -> Result<(), String> {
    c.engine().stop().map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn clear_capture(c: State<'_, Capture>) { c.engine().clear(); }

/// Everything new since the last call, or the whole capture if `all`. The
/// window asks when it is ready, so a slow window never builds up a backlog.
#[tauri::command(async)]
fn poll(c: State<'_, Capture>, all: bool) -> Update {
    let mut e = c.engine();
    if all { e.resend_all(); }
    Update { status: e.status(), changes: e.take_changes(), elevated: is_elevated() }
}

fn owner(window: &Window) -> Option<isize> { window.hwnd().ok().map(|h| h.0 as isize) }

// The window never names a file: only the analyst does, in a Windows dialog.

/// `None` if the analyst cancels.
#[tauri::command(async)]
fn save_capture(window: Window, c: State<'_, Capture>) -> Result<Option<Saved>, String> {
    let name = c.engine().suggested_name();
    let Some(path) = app::choose_file(Some(&name), owner(&window))? else { return Ok(None) };
    c.engine().save(&path).map(Some)
}

/// `false` if the analyst cancels.
#[tauri::command(async)]
fn open_capture(window: Window, c: State<'_, Capture>) -> Result<bool, String> {
    let Some(path) = app::choose_file(None, owner(&window))? else { return Ok(false) };
    c.engine().open(&path).map(|()| true)
}

/// Marks a row or changes its note. Without a note, removes the mark.
#[tauri::command(async)]
fn set_bookmark(c: State<'_, Capture>, kind: RowKind, row: u64, note: Option<String>) -> Result<(), String> {
    c.engine().set_bookmark(kind, row, note)
}

/// Matches the title bar to the theme chosen in the window. `None` follows
/// Windows; `dark` is what that comes to at the moment. The page calls this as
/// soon as it is ready, so the window is shown then.
#[tauri::command]
fn set_theme(window: WebviewWindow, theme: Option<Theme>, dark: bool) {
    let _ = window.set_theme(theme);
    if let Ok(h) = window.hwnd() { app::color_title_bar(h.0 as isize, dark); }
    // As --bg in style.css. Seen for a moment where the page is not drawn yet.
    let shade = if dark { 0x1d } else { 0xff };
    let _ = window.set_background_color(Some(Color(shade, shade, shade, 0xff)));
    show(&window);
}

/// Longest time the window stays hidden if the page never gets ready.
const SHOW_LIMIT: Duration = Duration::from_secs(5);

/// Shows the window for the first time. Not again later, since that would put
/// it in front of other programs.
fn show(window: &WebviewWindow) {
    static SHOWN: Once = Once::new();
    SHOWN.call_once(|| { let _ = window.show(); });
}

const FOLDER_PREFIX: &str = "webview-";
/// Longest time from closing the window to the end of the app.
const EXIT_LIMIT: Duration = Duration::from_secs(8);

/// The folder WebView2 works in, the only thing written that the analyst did
/// not ask for: `%LOCALAPPDATA%\NetTrace\webview-<id>`. Each run gets a new
/// one, deleted at exit, so nothing is left behind and nobody can prepare its
/// contents.
struct WebviewFolder(PathBuf);

impl WebviewFolder {
    /// `clean` removes folders left by a crash. Not safe while another copy
    /// is running, which may be using one.
    fn create(clean: bool) -> Result<Self, Box<dyn Error>> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
        let base = PathBuf::from(base).join("NetTrace");
        std::fs::create_dir_all(&base)?;
        if clean {
            for old in std::fs::read_dir(&base)?.flatten() {
                if old.file_name().to_string_lossy().starts_with(FOLDER_PREFIX) {
                    let _ = std::fs::remove_dir_all(old.path());
                }
            }
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = base.join(format!("{FOLDER_PREFIX}{}-{now}", std::process::id()));
        // Fails if it exists already.
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for WebviewFolder {
    fn drop(&mut self) {
        // The browser processes need a moment to end and release their files.
        for _ in 0..30 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() { return; }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Closes the window, which ends the app. Asks first if that loses a capture.
fn close(window: &Window) {
    static CLOSING: AtomicBool = AtomicBool::new(false);
    if CLOSING.swap(true, Ordering::SeqCst) { return; }
    let capture = window.state::<Capture>();
    let unsaved = capture.engine().is_unsaved();
    if unsaved && !app::ask("This capture has changes that are not saved. Closing NetTrace \
        discards them.\n\nClose anyway?", owner(window)) {
        CLOSING.store(false, Ordering::SeqCst);
        return;
    }
    let _ = window.destroy();
    // The app was once seen running on without a window, capture and all, so
    // make sure. Normally the process ends during this wait.
    std::thread::sleep(EXIT_LIMIT);
    let _ = capture.engine().stop();
    std::process::exit(0);
}

/// The first line repeats the defaults of wry, which this setting replaces.
/// The rest turns off the browser's own background traffic. It does not stop
/// WebView2's diagnostic data, which bypasses these switches: see docs/architecture.md.
const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
    --disable-background-networking --disable-component-update --disable-sync \
    --disable-domain-reliability --no-pings --no-proxy-server \
    --host-resolver-rules=\"MAP * ~NOTFOUND\"";

fn run(only_copy: bool) -> Result<(), Box<dyn Error>> {
    // These variables can point WebView2 at another program or change its
    // options. Anything running as this user could have set them.
    let names: Vec<_> = std::env::vars_os().map(|(k, _)| k)
        .filter(|k| k.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_")).collect();
    for n in names { std::env::remove_var(n); }

    if tauri::webview_version().is_err() {
        return Err("NetTrace needs the Microsoft Edge WebView2 Runtime, which is not \
                    installed on this computer.".into());
    }
    let folder = WebviewFolder::create(only_copy)?;
    let data = folder.0.clone();
    let engine = Engine::new(Limits::default())?;
    let app = tauri::Builder::default()
        .manage(Capture(Mutex::new(engine)))
        .invoke_handler(tauri::generate_handler![
            start_capture, stop_capture, clear_capture, save_capture, open_capture, set_bookmark, poll, set_theme])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let window = window.clone();
                std::thread::spawn(move || close(&window));
            }
        })
        .setup(move |app| {
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title(if is_elevated() { "NetTrace (Administrator)" } else { "NetTrace" })
                // The size after leaving the maximized state.
                .inner_size(1360.0, 740.0)
                .maximized(true)
                // Otherwise it is seen small, then empty, then finished.
                .visible(false)
                .min_inner_size(880.0, 420.0)
                .data_directory(data)
                .incognito(true)
                .additional_browser_args(BROWSER_ARGS)
                .on_navigation(|url| url.host_str() == Some("tauri.localhost"))
                .on_download(|_, _| false)
                .build()?;
            if let Ok(h) = window.hwnd() { app::use_own_icon(h.0 as isize); }
            std::thread::spawn(move || {
                std::thread::sleep(SHOW_LIMIT);
                show(&window);
            });
            Ok(())
        })
        .build(tauri::generate_context!())?;
    app.run_return(|app, event| {
        if let RunEvent::Exit = event {
            // The ETW session would otherwise outlive the app.
            let _ = app.state::<Capture>().engine().stop();
        }
    });
    Ok(())
}

fn main() {
    // First of all, and never run without it: this program has administrator rights.
    if let Err(e) = app::load_only_system_dlls() {
        app::show_error(&format!("NetTrace could not start.\n\n{e}"));
        return;
    }
    let only_copy = app::only_copy();
    if only_copy.is_none() && !app::ask("NetTrace seems to be open already. Starting a capture \
        here would end a capture running there.\n\nOpen another window anyway?", None) {
        return;
    }
    if let Err(e) = run(only_copy.is_some()) { app::show_error(&format!("NetTrace could not start.\n\n{e}")); }
}
