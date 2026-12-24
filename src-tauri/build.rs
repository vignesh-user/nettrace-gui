fn main() {
    // Windows loads the DLLs this program is linked to before any of our code
    // runs, and looks beside the .exe first. This makes it look only in
    // System32 (0x800), so a DLL planted in Downloads is not run as
    // Administrator. `app::load_only_system_dlls` covers those loaded later.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    // The flag does not cover functions that a DLL forwards to another one:
    // secur32 would still load SSPICLI.dll from beside the .exe. So load it at
    // first use, after `main` has set its own rule. Never do this to advapi32:
    // it is linked under two spellings, and the program crashes at start.
    // `SystemFunction036` in winapi/src/app.rs takes care of that one.
    println!("cargo:rustc-link-arg-bins=/DELAYLOAD:secur32.dll");
    println!("cargo:rustc-link-arg-bins=delayimp.lib");
    println!("cargo:rerun-if-changed=../ui/dist");
    println!("cargo:rerun-if-changed=../assets/nettrace.ico");
    // Only these commands exist, and each must be allowed in capabilities/.
    let manifest = tauri_build::AppManifest::new()
        .commands(&["start_capture", "stop_capture", "clear_capture", "save_capture", "open_capture",
            "set_bookmark", "poll", "set_theme"]);
    let windows = tauri_build::WindowsAttributes::new().window_icon_path("../assets/nettrace.ico");
    let attributes = tauri_build::Attributes::new().app_manifest(manifest).windows_attributes(windows);
    tauri_build::try_build(attributes).expect("Tauri build step failed");
}
