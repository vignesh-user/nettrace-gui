//! The rows a capture consists of. All times are Unix milliseconds, UTC.
//!
//! Text fields come from the captured machine and may be chosen by an
//! attacker. Treat them as plain text only.
//!
//! They are written for the window with times as numbers, and read only from
//! saved files, which have them as text. See `file.rs`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use crate::time::{parse, parse_optional};

pub type ProcessId = u64;
pub type RowId = u64;
pub type IconId = u64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "value", try_from = "SavedHash")]
pub enum FileHash {
    Pending,
    Sha256(String),
    /// Why there is no hash. Saved files have the reason in `missing`.
    Unavailable(String),
}

#[derive(Deserialize)]
struct SavedHash { state: String, value: Option<String> }

impl TryFrom<SavedHash> for FileHash {
    type Error = &'static str;
    fn try_from(h: SavedHash) -> Result<Self, Self::Error> {
        match (h.state.as_str(), h.value) {
            ("sha256", Some(value)) => Ok(Self::Sha256(value)),
            ("unavailable", value) => Ok(Self::Unavailable(value.unwrap_or_default())),
            ("pending", _) => Ok(Self::Pending),
            _ => Err("not a hash"),
        }
    }
}

/// The Authenticode signature of the program file. Checked offline, so a
/// certificate revoked since is not noticed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Signature {
    Pending,
    /// Trusted by this computer. `catalog`: listed in a signed Windows
    /// catalog instead of signed itself.
    Valid { signer: String, issuer: String, catalog: bool },
    Unsigned,
    /// Signed, but the signature does not hold.
    Invalid { reason: String, signer: Option<String> },
    /// Why it is not known.
    Unavailable { reason: String },
}

/// A Windows service, which can share its process with others.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub display_name: String,
}

/// One process: a PID together with its start time.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Process {
    /// Unique for the life of the app. Rows refer to processes by this,
    /// never by PID.
    pub id: ProcessId,
    pub pid: u32,
    /// `None` if Windows would not say.
    #[serde(default, deserialize_with = "parse_optional")]
    pub start_time: Option<u64>,
    #[serde(default, deserialize_with = "parse_optional")]
    pub exit_time: Option<u64>,
    pub parent_pid: Option<u32>,
    /// `None` if the parent is not known. Its PID may have been reused.
    pub parent: Option<ProcessId>,
    pub name: String,
    pub path: Option<String>,
    /// `None` if the process ended before it could be read.
    pub command_line: Option<String>,
    /// `DOMAIN\name`, or a SID.
    pub user: Option<String>,
    pub hash: FileHash,
    pub signature: Signature,
    /// Those seen running in it during the capture. They are looked up every
    /// few seconds, so one that ran only briefly can be missing.
    #[serde(default)]
    pub services: Vec<Service>,
    /// Why details that Windows gives are `None`, by the name of the field.
    #[serde(default)]
    pub missing: BTreeMap<String, String>,
    /// From the program file, which can show any icon it likes.
    #[serde(skip_deserializing)]
    pub icon: Option<IconId>,
}

/// An `.ico` file in base64, shared by all processes that show it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Icon { pub id: IconId, pub data: String }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "UDP")]
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    /// The connection was already open when capture started.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Open,
    Closed,
    /// UDP has no connection state.
    Stateless,
}

/// The lookup that explains a connection's remote address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsLink {
    pub name: String,
    pub lookup: RowId,
    /// False if a different process made the lookup.
    pub same_process: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub id: RowId,
    pub process: ProcessId,
    /// For a connection that was already open: when capture started.
    #[serde(deserialize_with = "parse")]
    pub time: u64,
    pub protocol: Protocol,
    pub direction: Direction,
    pub state: ConnectionState,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// TCP: when it closed. UDP: the latest datagram.
    #[serde(default, deserialize_with = "parse_optional")]
    pub end_time: Option<u64>,
    /// UDP datagrams sent. Always 0 for TCP.
    pub datagrams: u64,
    pub existed_at_start: bool,
    pub dns: Option<DnsLink>,
}

impl Connection {
    /// The side that started the connection, or the local side if unknown.
    pub fn source(&self) -> SocketAddr {
        if self.direction == Direction::Inbound { self.remote } else { self.local }
    }
    pub fn destination(&self) -> SocketAddr {
        if self.direction == Direction::Inbound { self.local } else { self.remote }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub record_type: Option<String>,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DnsLookup {
    pub id: RowId,
    pub process: ProcessId,
    #[serde(deserialize_with = "parse")]
    pub time: u64,
    pub query: String,
    pub record_type: String,
    /// Windows DNS status code; 0 is success.
    pub status: u32,
    pub answers: Vec<DnsAnswer>,
}

impl DnsLookup {
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.answers.iter().filter_map(|a| a.value.parse().ok())
    }
}

/// A port that was open for incoming traffic when capture started.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Listener {
    pub process: ProcessId,
    pub protocol: Protocol,
    pub local: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowKind { Connection, Lookup }

/// A row the analyst marked.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bookmark {
    pub kind: RowKind,
    pub row: RowId,
    pub note: String,
    /// When the row was marked.
    #[serde(deserialize_with = "parse")]
    pub time: u64,
}
