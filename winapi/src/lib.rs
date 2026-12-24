//! Safe wrappers for the Windows API calls NetTrace needs. This is the
//! only crate in the workspace where `unsafe` is allowed.
//!
//! Nothing here contacts another computer. In particular, account names
//! for local and domain users come from the logon session, not from a SID
//! lookup, which could query a domain controller.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod app;
pub mod etw;
pub mod net;
pub mod process;
pub mod services;
pub mod signature;
pub mod system;

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// Closes the handle when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `Owned` is only built from handles we opened, and closes once.
        unsafe { let _ = CloseHandle(self.0); }
    }
}
