// What the core sends. Mirrors core/src/types.rs, store/mod.rs and engine.rs.
// Times are Unix milliseconds, UTC.

export interface Process {
  id: number;
  pid: number;
  name: string;
  start_time: number | null;
  exit_time: number | null;
  parent_pid: number | null;
  parent: number | null;
  path: string | null;
  command_line: string | null;
  user: string | null;
  hash: { state: "pending" } | { state: "sha256" | "unavailable"; value: string };
  signature: { state: "pending" | "unsigned" }
    | { state: "valid"; signer: string; issuer: string; catalog: boolean }
    | { state: "invalid"; reason: string; signer: string | null }
    | { state: "unavailable"; reason: string };
  /** Windows services seen running in it. */
  services: { name: string; display_name: string }[];
  /** Why some of the fields above are null, by name. */
  missing: Record<string, string>;
  /** From the program file, which can show any icon it likes. */
  icon: number | null;
}

export interface Connection {
  id: number;
  process: number;
  time: number;
  protocol: "TCP" | "UDP";
  direction: "outbound" | "inbound" | "unknown";
  state: "open" | "closed" | "stateless";
  /** `1.2.3.4:80` or `[::1]:80` */
  local: string;
  remote: string;
  end_time: number | null;
  datagrams: number;
  existed_at_start: boolean;
  dns: { name: string; lookup: number; same_process: boolean } | null;
}

export interface Lookup {
  id: number;
  process: number;
  time: number;
  query: string;
  record_type: string;
  /** Windows DNS status code; 0 is success. */
  status: number;
  answers: { record_type: string | null; value: string }[];
}

/** A port that was open for incoming traffic when the capture started. */
export interface Listener {
  process: number;
  protocol: "TCP" | "UDP";
  local: string;
}

/** A row the analyst marked. */
export interface Bookmark {
  kind: "connection" | "lookup";
  row: number;
  note: string;
  time: number;
}

export interface Changes {
  reset: boolean;
  processes: Process[];
  /** Base64 of an `.ico` file. */
  icons: { id: number; data: string }[];
  /** For processes without one. */
  default_icon: string | null;
  connections: Connection[];
  lookups: Lookup[];
  /** Null if unchanged. */
  listeners: Listener[] | null;
  /** All of them, or null if unchanged. */
  bookmarks: Bookmark[] | null;
  removed_processes: number[];
  first_connection: number;
  first_lookup: number;
}

export interface Status {
  state: "idle" | "running" | "interrupted";
  host: string;
  analyst: string | null;
  /** The saved capture that is shown, if it is one. */
  file: { name: string; sha256: string; check: "match" | "mismatch" | "missing" } | null;
  /** There is something that closing would lose. */
  unsaved: boolean;
  own_pid: number;
  started: number | null;
  stopped: number | null;
  saved: number | null;
  events: number;
  lost_events: number;
  lost_buffers: number;
  dropped_events: number;
  evicted: number;
}

export interface Update {
  status: Status;
  changes: Changes;
  elevated: boolean;
}

/** The files written by Save. `events` are for other tools and cannot be opened again. */
export interface Saved { path: string; sha256: string; events: boolean }

export type Command = "start_capture" | "stop_capture" | "clear_capture" | "save_capture" | "open_capture";
/** These replace what is on screen. */
export type Discarding = "start_capture" | "clear_capture" | "open_capture";
