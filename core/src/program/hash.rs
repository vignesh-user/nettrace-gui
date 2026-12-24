//! SHA-256, signature and icon of process images, on a thread of its own because
//! one large file can take seconds.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use nettrace_winapi::signature::{self, Verdict};

use crate::store::{lock, Store};
use crate::types::{FileHash, ProcessId, Signature};

use super::{icon, paths};

const QUEUE_DEPTH: usize = 8192;
/// Files wait for the one before them, so there has to be a limit.
const MAX_BYTES: u64 = 2 << 30;
const CACHE_MAX: usize = 4096;
/// Icons held by the cache. Beyond this it starts over.
const CACHE_ICON_BYTES: usize = 16 * 1024 * 1024;

const UNREADABLE: &str = "file could not be read";

struct Job { process: ProcessId, nt_path: String }

#[derive(Clone)]
pub struct Hasher(SyncSender<Job>);

impl Hasher {
    pub fn start(store: Arc<Mutex<Store>>) -> std::io::Result<Self> {
        let (tx, rx) = sync_channel(QUEUE_DEPTH);
        std::thread::Builder::new().name("hasher".into()).spawn(move || run(rx, store))?;
        Ok(Self(tx))
    }

    /// Queue a file. Returns the state to show until the result arrives.
    pub fn request(&self, process: ProcessId, nt_path: &str) -> (FileHash, Signature) {
        if paths::openable(nt_path).is_none() { return unavailable("not on a local disk"); }
        match self.0.try_send(Job { process, nt_path: nt_path.to_string() }) {
            Ok(()) => (FileHash::Pending, Signature::Pending),
            Err(_) => unavailable("too many files waiting"),
        }
    }
}

fn unavailable(why: &str) -> (FileHash, Signature) {
    (FileHash::Unavailable(why.into()), Signature::Unavailable { reason: why.into() })
}

fn signature(path: &str, f: &File) -> Signature {
    match signature::verify(path, f) {
        Verdict::Valid { signer, catalog } =>
            Signature::Valid { signer: signer.name, issuer: signer.issuer, catalog },
        Verdict::Unsigned => Signature::Unsigned,
        Verdict::Invalid { why, signer } =>
            Signature::Invalid { reason: why, signer: signer.map(|s| s.name) },
        Verdict::Unknown { why } => Signature::Unavailable { reason: why },
    }
}

fn run(rx: Receiver<Job>, store: Arc<Mutex<Store>>) {
    let mut cache = Cache::default();
    while let Ok(job) = rx.recv() {
        // The capture it was for may be gone.
        if lock(&store).nt_path(job.process) != Some(&job.nt_path) { continue; }
        let result = match paths::openable(&job.nt_path) {
            // One hostile file must not end the checks of all others.
            Some(p) => catch_unwind(AssertUnwindSafe(|| cache.examine(&p))).unwrap_or(Err(UNREADABLE)),
            None => Err("not on a local disk"),
        };
        let (hash, signature, icon) = match result {
            Ok(p) => (FileHash::Sha256(p.hash), p.signature, p.icon),
            Err(why) => {
                let (hash, signature) = unavailable(why);
                (hash, signature, None)
            }
        };
        lock(&store).set_file(job.process, &job.nt_path, hash, signature, icon);
    }
}

/// If size or modified time changes, the file is read again.
#[derive(Clone, Copy, PartialEq)]
struct Stamp { len: u64, modified: SystemTime }

fn stamp(f: &File) -> Option<Stamp> {
    let m = f.metadata().ok()?;
    if !m.is_file() { return None; }
    Some(Stamp { len: m.len(), modified: m.modified().ok()? })
}

#[derive(Clone)]
struct Program { hash: String, signature: Signature, icon: Option<Arc<str>> }

#[derive(Default)]
struct Cache { files: HashMap<String, (Stamp, Program)>, icon_bytes: usize }

impl Cache {
    fn examine(&mut self, path: &str) -> Result<Program, &'static str> {
        let mut f = File::open(path).map_err(|_| UNREADABLE)?;
        let before = stamp(&f).ok_or(UNREADABLE)?;
        if let Some((s, p)) = self.files.get(path) {
            if *s == before { return Ok(p.clone()); }
        }
        if before.len > MAX_BYTES { return Err("file is larger than 2 GB"); }

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => return Err(UNREADABLE),
            }
        }
        let signature = signature(path, &f);
        let icon = icon::of(path, &mut f);
        // Otherwise the results would describe no real version of the file.
        if stamp(&f) != Some(before) { return Err("file changed while being read"); }

        let program = Program { hash: format!("{:x}", hasher.finalize()), signature, icon };
        self.icon_bytes += program.icon.as_ref().map_or(0, |i| i.len());
        if self.files.len() >= CACHE_MAX || self.icon_bytes > CACHE_ICON_BYTES {
            self.files.clear();
            self.icon_bytes = 0;
        }
        self.files.insert(path.to_string(), (before, program.clone()));
        Ok(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn signature_is_checked_after_the_file_was_read_to_its_end() {
        let s = Cache::default().examine(r"C:\Windows\System32\cmd.exe").unwrap().signature;
        assert!(matches!(&s, Signature::Valid { signer, catalog: true, .. } if signer == "Microsoft Windows"), "{s:?}");
    }

    #[test]
    fn changed_file_is_hashed_again() {
        let file = std::env::temp_dir().join(format!("nettrace-hash-{}.bin", std::process::id()));
        let path = file.to_string_lossy();
        let mut c = Cache::default();
        std::fs::write(&file, "abc").unwrap();
        let Program { hash: first, signature, .. } = c.examine(&path).unwrap();
        assert_eq!(signature, Signature::Unsigned);
        assert_eq!(first, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::fs::write(&file, "abcd").unwrap();
        let resized = c.examine(&path).unwrap().hash;
        assert_ne!(first, resized);
        // Same size, different modified time.
        std::fs::write(&file, "wxyz").unwrap();
        File::options().write(true).open(&file).unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
        assert_ne!(resized, c.examine(&path).unwrap().hash);
        std::fs::remove_file(&file).unwrap();
        assert!(c.examine(&path).is_err());
    }
}
