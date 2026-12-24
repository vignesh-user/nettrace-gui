//! NetTrace capture core. No UI code.
//!
//! `ETW callbacks -> bounded queue -> worker -> store -> Engine::take_changes`
//!
//! "Capture" means connection and DNS events from ETW, each tied to the
//! process behind it. It is not a packet sniffer.
#![forbid(unsafe_code)]

mod complete;
mod engine;
mod etw;
mod file;
mod program;
mod store;
mod time;
mod types;
mod worker;

pub use engine::{CaptureState, Engine, Status};
pub use file::{About, FileInfo, HashCheck, Saved};
pub use etw::session::{SessionError, SESSION_NAME};
pub use store::{Changes, Limits};
pub use types::*;

/// Is this process running as Administrator? Capturing requires it.
pub fn is_elevated() -> bool { nettrace_winapi::process::is_elevated() }
