//! Authenticode signatures, embedded in the file or in a Windows catalog.
//!
//! Entirely offline: revocation is not checked and nothing is downloaded. A
//! signature whose root certificate this computer does not have yet is
//! therefore reported as not trusted.

use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows::core::{w, GUID, HRESULT, HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT,
    ERROR_NOT_FOUND, HANDLE, HWND, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows::Win32::Security::WinTrust::*;

/// Who signed, by the names in the certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct Signer { pub name: String, pub issuer: String }

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Signed, unchanged since, and trusted by this computer.
    Valid { signer: Signer, catalog: bool },
    Unsigned,
    /// Signed, but the signature does not hold.
    Invalid { why: String, signer: Option<Signer> },
    /// Windows could not tell.
    Unknown { why: String },
}

/// `path` must name the open `file`, which is what is actually read.
pub fn verify(path: &str, file: &File) -> Verdict {
    let path = HSTRING::from(path);
    let handle = HANDLE(file.as_raw_handle() as isize);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: handle,
        pgKnownSubject: null_mut(),
    };
    let (code, detail, signer) = check(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info });
    if let (0, Some(signer)) = (code.0, &signer) {
        return Verdict::Valid { signer: signer.clone(), catalog: false };
    }
    // Most Windows files have no signature inside. A catalog lists their
    // hashes instead.
    let catalog = in_catalog(&path, handle);
    if let Ok(Some(valid @ Verdict::Valid { .. })) = catalog { return valid; }

    let absent = [TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN];
    if !absent.contains(&code) { return failed(code, signer); }
    if code == TRUST_E_NOSIGNATURE && detail.0 != 0 && !absent.contains(&detail) {
        return Verdict::Unknown { why: describe(detail) };
    }
    match catalog {
        Ok(found) => found.unwrap_or(Verdict::Unsigned),
        Err(code) => Verdict::Unknown { why: describe(code) },
    }
}

fn failed(code: HRESULT, signer: Option<Signer>) -> Verdict {
    if code.0 == 0 { return Verdict::Unknown { why: "signer could not be read".into() }; }
    Verdict::Invalid { why: describe(code), signer }
}

fn describe(code: HRESULT) -> String {
    match code {
        TRUST_E_BAD_DIGEST => "the file was changed after it was signed".into(),
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => "issuer is not trusted by this computer".into(),
        CERT_E_EXPIRED => "certificate had expired".into(),
        CERT_E_REVOKED => "certificate was revoked".into(),
        TRUST_E_EXPLICIT_DISTRUST => "certificate is blocked on this computer".into(),
        c => format!("Windows error 0x{:08X}", c.0),
    }
}

/// Runs WinVerifyTrust. Returns its result, the last error, and the signer.
fn check(
    choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0,
) -> (HRESULT, HRESULT, Option<Signer>) {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    // No window: never show anything.
    let nobody = HWND(-1);
    let p: *mut WINTRUST_DATA = &mut data;
    // SAFETY: `data` and what `subject` points to live until the end of this
    // function's caller, and the state is closed exactly once, after its
    // last use.
    unsafe {
        let code = HRESULT(WinVerifyTrust(nobody, &mut action, p.cast()));
        let detail = HRESULT(GetLastError().0 as i32);
        let signer = signer((*p).hWVTStateData);
        (*p).dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nobody, &mut action, p.cast());
        (code, detail, signer)
    }
}

/// # Safety
/// `state` must come from WinVerifyTrust and not be closed yet.
unsafe fn signer(state: HANDLE) -> Option<Signer> {
    if state.is_invalid() || state.0 == 0 { return None; }
    // SAFETY: each pointer is checked before it is used, and belongs to
    // `state`, which outlives this function.
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() { return None; }
        let signer = WTHelperGetProvSignerFromChain(data, 0, false, 0);
        if signer.is_null() { return None; }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() { return None; }
        let cert = (*cert).pCert;
        Some(Signer { name: name(cert, 0), issuer: name(cert, CERT_NAME_ISSUER_FLAG) })
    }
}

/// # Safety
/// `cert` must be a valid certificate.
unsafe fn name(cert: *const CERT_CONTEXT, flags: u32) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: Windows writes at most the length of `buf`.
    let n = unsafe {
        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, Some(&mut buf))
    };
    // The count includes the terminating null.
    String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1).min(buf.len())])
}

/// A handle to the catalog database, for one hash algorithm.
struct Catalogs(isize);

impl Drop for Catalogs {
    fn drop(&mut self) {
        // SAFETY: opened by us, closed once.
        unsafe { let _ = CryptCATAdminReleaseContext(self.0, 0); }
    }
}

/// `None` if no catalog lists the file.
fn in_catalog(path: &HSTRING, file: HANDLE) -> Result<Option<Verdict>, HRESULT> {
    let mut bad = None;
    // Older catalogs list SHA-1 only.
    for algorithm in [w!("SHA256"), w!("SHA1")] {
        match lookup(algorithm, path, file)? {
            Some(v @ Verdict::Valid { .. }) => return Ok(Some(v)),
            Some(v) => bad = bad.or(Some(v)),
            None => {}
        }
    }
    Ok(bad)
}

fn lookup(algorithm: PCWSTR, path: &HSTRING, file: HANDLE) -> Result<Option<Verdict>, HRESULT> {
    let mut admin = 0;
    // SAFETY: `admin` receives a handle, owned by `Catalogs` from here on.
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, 0) }
        .map_err(|e| e.code())?;
    let admin = Catalogs(admin);

    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    // SAFETY: `len` is the size of `hash`. The file stays open.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, Some(hash.as_mut_ptr()), 0)
    }.map_err(|e| e.code())?;
    let hash = &mut hash[..len as usize];

    // SAFETY: the handle is open. The returned one is released below.
    let found = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, 0, None) };
    if found == 0 {
        // SAFETY: reads the error of the call above.
        let e = unsafe { GetLastError() };
        return if e == ERROR_NOT_FOUND { Ok(None) } else { Err(e.to_hresult()) };
    }
    let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
    // SAFETY: `found` is open and released exactly once.
    let read = unsafe {
        let r = CryptCATCatalogInfoFromContext(found, &mut info, 0);
        let _ = CryptCATAdminReleaseCatalogContext(admin.0, found, 0);
        r
    };
    read.map_err(|e| e.code())?;

    let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
    let mut subject = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path.as_ptr()),
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    let (code, _, signer) = check(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut subject });
    Ok(Some(match (code.0, signer) {
        (0, Some(signer)) => Verdict::Valid { signer, catalog: true },
        (_, signer) => failed(code, signer),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn run(p: &Path) -> Verdict { verify(&p.to_string_lossy(), &File::open(p).unwrap()) }

    /// A program with a signature of its own that every test computer has,
    /// because NetTrace needs it.
    fn webview() -> PathBuf {
        let base = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application";
        std::fs::read_dir(base).unwrap().flatten()
            .map(|d| d.path().join("msedgewebview2.exe")).find(|p| p.exists()).unwrap()
    }

    #[test]
    fn windows_file_is_signed_by_a_catalog() {
        match run(Path::new(r"C:\Windows\System32\cmd.exe")) {
            Verdict::Valid { signer, catalog: true } => {
                assert_eq!(signer.name, "Microsoft Windows");
                assert!(signer.issuer.starts_with("Microsoft"), "{}", signer.issuer);
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn embedded_signature_breaks_when_the_file_changes() {
        let original = webview();
        match run(&original) {
            Verdict::Valid { signer, catalog: false } => assert_eq!(signer.name, "Microsoft Corporation"),
            v => panic!("{v:?}"),
        }
        let mut bytes = std::fs::read(&original).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let copy = std::env::temp_dir().join(format!("nettrace-signed-{}.exe", std::process::id()));
        std::fs::write(&copy, bytes).unwrap();
        let v = run(&copy);
        std::fs::remove_file(&copy).unwrap();
        match v {
            Verdict::Invalid { why, .. } => assert!(why.contains("changed after"), "{why}"),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn our_own_test_program_and_plain_text_are_unsigned() {
        assert_eq!(run(&std::env::current_exe().unwrap()), Verdict::Unsigned);
        let text = std::env::temp_dir().join(format!("nettrace-text-{}.txt", std::process::id()));
        std::fs::write(&text, "no program").unwrap();
        let v = run(&text);
        std::fs::remove_file(&text).unwrap();
        assert_eq!(v, Verdict::Unsigned);
    }

    /// Prints a verdict for every running program, to compare with
    /// PowerShell's Get-AuthenticodeSignature. Waits so that the loaded
    /// modules and connections of this process can be looked at.
    #[test]
    #[ignore]
    fn survey_of_running_programs() {
        let paths: std::collections::BTreeSet<String> = crate::process::list().iter()
            .filter_map(|e| crate::process::query(e.pid).ok()?.nt_path).collect();
        let (mut total, mut longest) = (0, 0);
        for nt in &paths {
            let path = format!(r"\\?\GLOBALROOT{nt}");
            let Ok(f) = File::open(&path) else { continue };
            let start = std::time::Instant::now();
            let v = verify(&path, &f);
            let ms = start.elapsed().as_millis();
            total += ms;
            longest = longest.max(ms);
            println!("FILE\t{nt}\t{v:?}");
        }
        println!("{} files, {total} ms, longest {longest} ms", paths.len());
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
}