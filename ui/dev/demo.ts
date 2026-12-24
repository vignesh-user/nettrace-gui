// Runs the window in a normal browser with made-up data, for working on the
// UI without Administrator rights. Not part of the built app.
//   npm run demo, then open http://127.0.0.1:5183/dev/demo.html
// ?rows=100000 sets the starting size, ?fail=1 makes Start fail, and
// ?check=mismatch or missing says what Open finds. ?events saves as .jsonl.
import type { Bookmark, Changes, Connection, Listener, Lookup, Process, Status, Update } from "../src/capture/types.ts";

const query = new URLSearchParams(location.search);
const LIMIT = 100_000;
const OWN = 9000;
const WEBVIEW = "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\1\\msedgewebview2.exe";
const make = (id: number, name: string, more: Partial<Process> = {}): Process => ({
  id, pid: 1000 + id * 412, name, start_time: Date.now() - id * 3_600_000, exit_time: null,
  parent_pid: 1000, parent: null, path: `C:\\Program Files\\Demo\\${name}`,
  command_line: `"C:\\Program Files\\Demo\\${name}" --flag "two  words"`,
  user: "DEMO-PC\\analyst", hash: { state: "sha256", value: "ab12".repeat(16) },
  signature: { state: "valid", signer: "Demo Corporation", issuer: "Demo Code Signing CA", catalog: false },
  services: [], missing: {}, icon: id < 20 && id % 3 ? id % 3 - 1 : id === 9 ? 2 : null, ...more,
});
const processes: Process[] = [
  make(1, "chrome.exe", { parent: 8, command_line: '"C:\\Program Files\\Demo\\chrome.exe" --type=utility --user-data-dir="C:\\Users\\a b" ' + Array.from({ length: 20 }, (_, i) => `--option-${i}=value`).join(" ") }),
  make(2, "svchost.exe", { parent: 9, services: [{ name: "Dnscache", display_name: "DNS Client" },
    { name: "nsi", display_name: "Network Store Interface Service" }], user: "NT AUTHORITY\\SYSTEM",
    signature: { state: "valid", signer: "Microsoft Windows", issuer: "Microsoft Windows PCA", catalog: true } }),
  make(3, "powershell.exe", { parent: 10, signature: { state: "invalid", signer: "Demo \u202Ecorp",
    reason: "the file was changed after it was signed" }, command_line: `powershell.exe -enc ${"QUJD".repeat(300)}` }),
  make(4, "invoice\u202Efdp.exe", { hash: { state: "pending" }, signature: { state: "pending" } }),
  make(5, "<img src=x onerror=alert(1)>.exe", { command_line: null, user: null,
    missing: { command_line: "The process ended before it could be read", user: "The process ended before it could be read" },
    exit_time: Date.now(), hash: { state: "unavailable", value: "file not found" },
    signature: { state: "unavailable", reason: "file not found" } }),
  make(6, "msedgewebview2.exe", { parent: 7, path: WEBVIEW }),
  make(7, "NetTrace.exe", { pid: OWN, parent: 8 }),
  make(8, "explorer.exe", { parent_pid: 700 }),
  make(9, "services.exe", { user: "NT AUTHORITY\\SYSTEM" }),
  make(10, "winword.exe", { parent: 11, signature: { state: "unsigned" } }),
  make(11, "outlook.exe", { parent: 8 }),
  ...Array.from({ length: Number(query.get("idle") ?? 40) }, (_, i) => make(20 + i, `idle${i}.exe`, { parent: 9 })),
];
const REMOTES = ["203.0.113.7:443", "[2001:db8:10::6814:179a]:443", "192.168.1.1:53",
  "198.51.100.20:8080", "239.255.255.250:1900", "127.0.0.1:5432"];
const status: Status = {
  state: "idle", host: "DEMO-PC", own_pid: OWN, started: null, stopped: null, events: 0, lost_events: 0,
  lost_buffers: 0, dropped_events: 0, evicted: 0, analyst: "DEMO-PC\\analyst", saved: null, file: null, unsaved: false,
};
/** Two icons, and one that is damaged. */
const icons = ["#c33", "#38c"].map((colour, id) => {
  const c = Object.assign(document.createElement("canvas"), { width: 32, height: 32 });
  const pen = c.getContext("2d")!;
  pen.fillStyle = colour;
  pen.arc(16, 16, 15, 0, 7);
  pen.fill();
  return { id, data: c.toDataURL().split(",")[1] };
}).concat({ id: 2, data: "AAAB" });
/** The one of Windows is not part of this project, but can be put in localStorage. */
const DEFAULT_ICON = localStorage.getItem("icon") ?? icons[1].data;
const listeners: Listener[] = [
  { process: 2, protocol: "TCP", local: "0.0.0.0:135" }, { process: 2, protocol: "UDP", local: "[::]:5353" },
];
const lookups: Lookup[] = [];
let sentLookups = 0;
const rows = new Map<number, Connection>();
let next = 1;
let lookupId = 0;
let first = 1;
let reset = true;
let fresh = new Set<number>();
let bookmarks: Bookmark[] = [];
let bookmarksChanged = true;

function add(old: boolean) {
  const i = next++;
  const remote = REMOTES[i % REMOTES.length];
  const udp = remote.endsWith(":53") || remote.endsWith(":1900");
  const named = i % 3 === 0;
  if (named) {
    const failed = i % 5 === 0;
    lookups.push({
      id: ++lookupId, process: (i % 6) + 1, time: Date.now() - 20, query: `host${i}.example.com`,
      record_type: "AAAA", status: failed ? 9003 : 0,
      answers: failed ? [] : [{ record_type: "CNAME", value: "edge.example.net" },
        { record_type: "A", value: remote.slice(0, remote.lastIndexOf(":")).replace(/[[\]]/g, "") }],
    });
  }
  rows.set(i, {
    id: i, process: (i % 6) + 1, time: Date.now(), protocol: udp ? "UDP" : "TCP",
    direction: old ? "unknown" : i % 8 === 0 ? "inbound" : "outbound",
    state: udp ? "stateless" : "open",
    local: remote.startsWith("[") ? "[2001:db8:85a3::8a2e:370:7334]:51544" : `192.168.1.20:${49152 + (i % 9000)}`,
    remote, end_time: udp ? Date.now() : null, datagrams: udp ? 3 : 0, existed_at_start: old,
    dns: named && i % 5 !== 0 ? { name: `host${i}.example.com`, lookup: lookupId, same_process: i % 2 === 0 } : null,
  });
  fresh.add(i);
  status.events++;
  status.unsaved = true;
  const done = rows.get(i - 12);
  if (!old && done?.state === "open") {
    rows.set(done.id, { ...done, state: "closed", end_time: Date.now() });
    fresh.add(done.id);
  }
}

function clear() {
  first = next;
  rows.clear();
  lookups.length = sentLookups = 0;
  fresh = new Set();
  reset = true;
  bookmarks = [];
  bookmarksChanged = true;
  Object.assign(status, { file: null, unsaved: false });
}

const commands: Record<string, (args: any) => unknown> = {
  start_capture() {
    if (query.has("fail")) throw "Access denied. Run as Administrator to capture.";
    clear();
    Object.assign(status, { state: "running", started: Date.now(), stopped: null, events: 0, evicted: 0 });
    for (let i = Number(query.get("rows") ?? 30); i > 0; i--) add(true);
  },
  stop_capture() { Object.assign(status, { state: "idle", stopped: Date.now() }); },
  clear_capture: clear,
  save_capture() {
    status.unsaved = false;
    return { path: "C:\\Cases\\DEMO-PC_2026-12-23_042149Z.json", sha256: "5e".repeat(32), events: query.has("events") };
  },
  open_capture() {
    clear();
    for (let i = 30; i > 0; i--) add(true);
    Object.assign(status, { started: Date.now() - 200_000, stopped: Date.now(), unsaved: false, file: {
      name: "DEMO-PC_2026-12-23_042149Z.json", sha256: "5e".repeat(32), check: query.get("check") ?? "match" } });
    return true;
  },
  set_bookmark({ kind, row, note }: { kind: Bookmark["kind"]; row: number; note: string | null }) {
    bookmarks = bookmarks.filter((b) => b.kind !== kind || b.row !== row);
    if (note !== null) bookmarks.push({ kind, row, note, time: Date.now() });
    bookmarksChanged = status.unsaved = true;
  },
  poll(): Update {
    if (status.state === "running") for (let i = 0; i < 3; i++) add(false);
    while (next - first > LIMIT) {
      rows.delete(first++);
      status.evicted++;
    }
    const changes: Changes = {
      bookmarks: bookmarksChanged ? bookmarks : null, listeners: reset ? listeners : null, first_lookup: lookups[0]?.id ?? 1, lookups: lookups.slice(sentLookups),
      reset, processes: reset ? processes : [], icons: reset ? icons : [], default_icon: reset ? DEFAULT_ICON : null, removed_processes: [], first_connection: first,
      connections: [...fresh].filter((id) => id >= first).sort((a, b) => a - b).map((id) => rows.get(id)!),
    };
    sentLookups = lookups.length;
    reset = bookmarksChanged = false;
    fresh = new Set();
    return { status: { ...status }, changes, elevated: !query.has("fail") };
  },
};

Object.assign(window, {
  __TAURI_INTERNALS__: {
    invoke: async (name: string, args: unknown) => structuredClone(commands[name]?.(args)),
  },
});
await import("../src/main.tsx");
