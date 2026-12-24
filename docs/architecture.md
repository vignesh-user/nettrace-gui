# How NetTrace works

```
ETW callbacks -> bounded queue -> worker -> store -> batches of changes -> window
```

- **Callbacks** only read the event and put it in the queue. They never wait, write files or call the window.
- **The worker** applies events in order, looks up process details and services, and hands program files to a separate thread for the hash, signature and icon.
- **The store** keeps the capture in memory, up to a limit. Whatever is dropped is counted.
- **The window** asks four times a second for what has changed, and draws only if something has.

## Folders

| Folder | Contents |
|---|---|
| `core/src/etw/` | The ETW session and the process, network and DNS providers |
| `core/src/store/` | The capture: process records, connections, DNS links, bookmarks |
| `core/src/program/` | What a program file tells: path, hash, signature, icon |
| `core/src/engine.rs` | Start, stop, clear, save and open |
| `core/src/worker.rs` | Applies events and collects process details |
| `core/src/file.rs` | Saved files. Captures are checked in full when opened |
| `core/src/complete.rs` | Makes each saved row complete, with a reason for every empty field |
| `core/tests/live_capture.rs` | A test with real events. Needs Administrator |
| `winapi/src/` | All calls to Windows. The only place where `unsafe` is allowed |
| `src-tauri/` | The window and its eight commands. No capture logic |
| `ui/src/App.tsx` | What is chosen, filtered and sorted, and the menus |
| `ui/src/capture/` | The capture as the window sees it |
| `ui/src/components/` | The parts of the window |
| `ui/src/lib/` | Filters, sorting, addresses and text |
| `ui/dev/` | The window with made-up data in a browser: `npm run demo` |

## Rules for evidence

- **A process is PID and start time together,** never a PID alone, because Windows reuses PIDs.
- **Details are added only to the same process.** A command line, service or hash that arrives late is dropped if the PID, start time or path no longer match.
- **A file is hashed again** when its size or modified time has changed. Files over 2 GB are not hashed, and the details say so.
- **Times come from the event,** not from when NetTrace received it.
- **Domain names are never guessed.** A name is shown only if an earlier lookup returned that address, preferably one by the same process. There are no reverse lookups.
- **Source is the side that started the connection.** If that is not known, it is the local side, and the details say so.
- **A UDP row** covers one process and one pair of addresses, and ends after 60 seconds without a datagram.
- **Services can share a process.** Then nothing shows which one made a connection, and NetTrace does not suggest otherwise.

## Rules for security

- Process names, paths, command lines and domains come from an attacker. They are shown as text only, and characters that hide or reorder text are shown as codes.
- The window has a strict content security policy, loads nothing remote, and may call only eight commands.
- The window never passes a file path. Only the Windows dialog names files.
- Opened captures are checked in full before anything is shown.
- NetTrace makes no network calls of its own. WebView2, which draws the window, may still contact Microsoft: no switch was found that stops it. A capture shows these connections like all others, with a `NetTrace` tag.
- While it captures, NetTrace switches on `SeDebugPrivilege`, which administrators have, to read the details of processes of other accounts. It opens them only with `PROCESS_QUERY_LIMITED_INFORMATION`, and switches the right off again at Stop.

## What ETW really sends

Tested on Windows 11, build 26300. Other versions can differ.

| Provider | Event | Findings |
|---|---|---|
| Kernel-Process | 1, start | `ImageName` is an NT path (`\Device\HarddiskVolume3\…`). There is no command line, so it is read from the running process |
| Kernel-Process | 1, start | `CreateTime` equals the start time from `GetProcessTimes` |
| Kernel-Network | 15, 31, accept | `saddr` and `sport` are the local side, as for connects. The PID is the accepting process |
| Kernel-Network | 13, 29, disconnect | Logged once for each end |
| DNS-Client | 3008, finished | Logged by the program that asked, so the PID in the header is the right one |
| DNS-Client | 3008, finished | One `getaddrinfo` call gives one event of type AAAA with both A and AAAA answers. Before it comes an event with status 87, which is ignored |
| DNS-Client | 3008, finished | `QueryResults` is separated by `;`, with IPv4 as `::ffff:a.b.c.d`. A name that does not exist has status 9003 |

CNAME answers come before the addresses in `QueryResults`. Not yet seen live: connections from another computer.

## Saved captures

One file and one `.sha256` file. Save offers two types:

| Type | For |
|---|---|
| `.json` | NetTrace, and tools that read one JSON document |
| `.jsonl` | Splunk, Elastic and others that read one event per line. NetTrace cannot open it |

Both have the same fields. A line of a `.jsonl` file also has `host` and `event_type`: `capture`, `process`, `connection`, `dns_lookup`, `listening_port` or `bookmark`.

- `format_version` is 1. Raise it when an older NetTrace could misread the file.
- Times are ISO 8601 in UTC with milliseconds. The window shows them in the timezone of the computer, with the offset.
- Everything is saved, whatever is filtered. Icons are left out.
- Connections, DNS lookups and listening ports repeat the process: `process_name`, `pid`, `path`, `command_line`, `user`, `sha256` and `signer`. Connections also have `domain_name`, `source_ip`, `source_port`, `destination_ip` and `destination_port`. NetTrace ignores these when it opens a file, and uses the `processes` list.
- An empty field is `null`, and `missing` in the same row says why, by the name of the field.
- A path or command line of more than 2,000 bytes is only in the process, not in its other rows, so that a file never becomes too large to open.
- `signer` is filled only if the signature is valid. `signature` in the process has the rest.
- `host` and `analyst` stay those of the capture. `saved_by` is who saved it last.
- The file is first written as `.part` and then renamed, so a failure never leaves half a capture.

### Importing the `.jsonl` file

- **Elastic:** use an index of its own. In indexes with the Elastic Common Schema, `host`, `process` and `user` are objects, while here they are text or numbers.
- **Splunk:** it cuts events at 10,000 bytes unless `TRUNCATE` is raised. Only a process with a very long command line reaches that.

## Tests

```powershell
cd ui
npm test
```

```powershell
cargo test -p nettrace-core -p nettrace-winapi
```

From a terminal opened as Administrator, with real events:

```powershell
cargo test -p nettrace-core --test live_capture -- --ignored --nocapture
```

## Building a release

A normal build stores the folder of your user account inside the `.exe`. For a public release, leave it out:

```powershell
cargo build --release -p nettrace-gui --config "target.x86_64-pc-windows-msvc.rustflags=['--remap-path-prefix=$env:USERPROFILE=~']"
```
