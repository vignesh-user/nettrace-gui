//! The ETW session, `NetTraceGUI`, carrying all three providers.
//!
//! Only `NetTraceGUI` is ever stopped here, never the CLI's `NetTrace`.
//! If `NetTraceGUI` already exists it is taken to be left over from a
//! crash and is replaced. A second running copy of the tool looks
//! identical, so the app shell must allow only one instance.

use ferrisetw::native::{EvntraceNativeError, TraceHandle};
use ferrisetw::trace::{stop_trace_by_name, TraceError, TraceProperties, TraceTrait, UserTrace};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{dns, network, process, Sender};

pub const SESSION_NAME: &str = "NetTraceGUI";

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_NO_SYSTEM_RESOURCES: i32 = 1450;

#[derive(Debug, PartialEq)]
pub enum SessionError {
    AlreadyCapturing,
    AccessDenied,
    TooManySessions,
    /// `NetTraceGUI` exists and could not be replaced.
    NameInUse,
    Other(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyCapturing => f.write_str("A capture is already running."),
            Self::AccessDenied => f.write_str("Access denied. Run as Administrator to capture."),
            Self::TooManySessions => f.write_str(
                "Windows has no free ETW sessions. Close another tracing tool and try again."),
            Self::NameInUse => write!(f,
                "The ETW session '{SESSION_NAME}' is in use and could not be replaced."),
            Self::Other(e) => write!(f, "The capture failed: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<std::io::Error> for SessionError {
    fn from(e: std::io::Error) -> Self { Self::Other(e.to_string()) }
}

impl From<TraceError> for SessionError {
    fn from(e: TraceError) -> Self {
        match e {
            TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist) => Self::NameInUse,
            TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => {
                match io.raw_os_error().map(win32_code) {
                    Some(ERROR_ACCESS_DENIED) => Self::AccessDenied,
                    Some(ERROR_NO_SYSTEM_RESOURCES) => Self::TooManySessions,
                    _ => io.into(),
                }
            }
            other => Self::Other(format!("{other:?}")),
        }
    }
}

/// ferrisetw reports Win32 errors as HRESULTs (0x8007xxxx).
fn win32_code(raw: i32) -> i32 {
    if (raw as u32) >> 16 == 0x8007 { raw & 0xFFFF } else { raw }
}

/// The session name is system-wide, so one capture per process.
struct ActiveGuard;
static ACTIVE: AtomicBool = AtomicBool::new(false);

impl ActiveGuard {
    fn acquire() -> Result<Self, SessionError> {
        if ACTIVE.swap(true, Ordering::SeqCst) { return Err(SessionError::AlreadyCapturing); }
        Ok(Self)
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) { ACTIVE.store(false, Ordering::SeqCst); }
}

/// Dropping it stops the session.
pub struct Session {
    trace: Option<UserTrace>,
    pump: Option<JoinHandle<()>>,
    _active: ActiveGuard,
}

impl Session {
    pub fn start(out: &Sender) -> Result<Self, SessionError> {
        let active = ActiveGuard::acquire()?;
        let (trace, handle) = match start_trace(out) {
            Err(SessionError::NameInUse) => {
                stop_trace_by_name(SESSION_NAME)?;
                start_trace(out)?
            }
            other => other?,
        };
        let mut session = Self { trace: Some(trace), pump: None, _active: active };
        // If this fails, dropping `session` stops the trace.
        session.pump = Some(std::thread::Builder::new().name("etw".into()).spawn(move || {
            // However it ends, the capture then counts as interrupted.
            let _ = UserTrace::process_from_handle(handle);
        })?);
        Ok(session)
    }

    /// False if Windows or another tool ended the session.
    pub fn is_running(&self) -> bool { self.pump.as_ref().is_some_and(|h| !h.is_finished()) }

    pub fn stop(mut self) -> Result<(), SessionError> { self.shutdown() }

    fn shutdown(&mut self) -> Result<(), SessionError> {
        let Some(trace) = self.trace.take() else { return Ok(()) };
        let ended_early = !self.is_running();
        let mut result = trace.stop().map_err(SessionError::from);
        if result.is_err() {
            // ferrisetw gives up before stopping the session if closing it
            // failed. Make sure ours does not keep running.
            let stopped = stop_trace_by_name(SESSION_NAME).is_ok();
            if ended_early || stopped { result = Ok(()); }
        }
        if let Some(h) = self.pump.take() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !h.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) { let _ = self.shutdown(); }
}

fn start_trace(out: &Sender) -> Result<(UserTrace, TraceHandle), SessionError> {
    UserTrace::new()
        .named(SESSION_NAME.to_string())
        // Room for bursts: up to 8 MB, where the default is far less.
        .set_trace_properties(TraceProperties {
            buffer_size: 64, min_buffer: 16, max_buffer: 128, ..Default::default()
        })
        .enable(process::make(out.clone()))
        .enable(dns::make(out.clone()))
        .enable(network::make(out.clone()))
        .start()
        .map_err(|e| {
            let e = SessionError::from(e);
            // If a provider could not be enabled, ferrisetw returns the error
            // but leaves the new session running. With NameInUse the session
            // is not the one just created.
            if e != SessionError::NameInUse { let _ = stop_trace_by_name(SESSION_NAME); }
            e
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io(code: i32) -> SessionError {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(code))).into()
    }

    #[test]
    fn windows_errors_become_clear_messages() {
        assert_eq!(io(0x8007_0005_u32 as i32), SessionError::AccessDenied);
        assert_eq!(io(5), SessionError::AccessDenied);
        assert_eq!(io(0x8007_05AA_u32 as i32), SessionError::TooManySessions);
        assert!(SessionError::AccessDenied.to_string().contains("Administrator"));
        assert_ne!(SESSION_NAME, "NetTrace");
    }
}
