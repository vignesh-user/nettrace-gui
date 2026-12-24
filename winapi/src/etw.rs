//! ETW session control that `ferrisetw` does not offer.

use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
};

/// What ETW itself failed to deliver.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Lost {
    pub events: u32,
    /// Whole buffers, each holding an unknown number of events.
    pub buffers: u32,
}

const NAME_CHARS: usize = 1024;

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    session_name: [u16; NAME_CHARS],
    log_file: [u16; NAME_CHARS],
}

fn control(session: &str, code: EVENT_TRACE_CONTROL) -> Option<Box<Properties>> {
    let name: Vec<u16> = session.encode_utf16().chain([0]).collect();
    let mut p = Box::new(Properties {
        head: EVENT_TRACE_PROPERTIES::default(),
        session_name: [0; NAME_CHARS],
        log_file: [0; NAME_CHARS],
    });
    p.head.Wnode.BufferSize = std::mem::size_of::<Properties>() as u32;
    p.head.LoggerNameOffset = std::mem::offset_of!(Properties, session_name) as u32;
    p.head.LogFileNameOffset = std::mem::offset_of!(Properties, log_file) as u32;
    // SAFETY: `name` is null-terminated. The pointer is derived from the whole
    // `Properties` allocation, whose size and name offsets are set above.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(name.as_ptr()),
            (&mut *p as *mut Properties).cast(),
            code,
        )
    };
    (status == ERROR_SUCCESS).then_some(p)
}

/// Deliver events still held in the session's buffers.
pub fn flush(session: &str) -> bool { control(session, EVENT_TRACE_CONTROL_FLUSH).is_some() }

/// Loss counters, or `None` if there is no such session.
pub fn lost(session: &str) -> Option<Lost> {
    control(session, EVENT_TRACE_CONTROL_QUERY).map(|p| Lost {
        events: p.head.EventsLost,
        buffers: p.head.RealTimeBuffersLost.saturating_add(p.head.LogBuffersLost),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_session_is_reported_as_missing() {
        assert_eq!(super::lost("NetTrace-no-such-session"), None);
        assert!(!super::flush("NetTrace-no-such-session"));
    }
}
