<div align="center">

<img src="assets/logo.svg" width="110" alt="NetTrace logo">

# NetTrace

**See which process is behind every connection and DNS lookup, live.**

A portable Windows tool for incident response, malware analysis and security research.<br>
**📦 No installation  •  🧩 No driver  •  🔄 No restart**

[![Rust](https://img.shields.io/badge/built%20with-Rust-b7410e?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-6b6b6b)](LICENSE)

[Download](../../releases/latest) · [Why NetTrace](#why-nettrace) · [Features](#features) · [Installation](#installation) · [Screenshots](#screenshots) · [Comparison](#comparison-with-wireshark) · [Limitations](#limitations)

</div>

---

## Why NetTrace

An alert says that a computer contacted a strange IP address. The address is the easy part. The real questions are:

- **Which program** made the connection?
- **What started it?** The user, a service, or a Word document?
- **Can I trust it?** Is it signed, and which folder does it run from?
- **Which domain name** did it look up first?

Answering them usually takes several tools. **NetTrace shows the answers in one window.** It puts the process first: every connection and DNS lookup is tied to the program behind it.

### See it in action

You check a computer and find `notepad.exe` in the list. The name looks normal. But Notepad only writes notes, **so why is it connecting to port 4444?** 🤨

<img width="1000" alt="notepad_meme" src="https://github.com/user-attachments/assets/75a01c9f-1685-49df-9ac9-6da70d3bc73f" />

### What makes it different

- **Plug and play.** One `.exe`. Run it as administrator, press **Start**, and watch.
- **No driver.** It uses Event Tracing for Windows (ETW), which is already part of Windows.
- **The full story of a process.** Parent processes, command line, user, path, SHA-256 and signature are one click away.
- **One row per connection,** not thousands of packets.
- **It does not guess.** If something is unknown, NetTrace leaves it blank and tells you why.

## Features

- **Live connections:** TCP in and out, and sent UDP, over IPv4 and IPv6
- **DNS lookups:** successful and failed, tied to the program that asked
- **Process details:** parent processes, command line, user, path, SHA-256 and signature
- **Windows services:** see which services run inside each `svchost.exe`
- **Filters:** for example `process == powershell.exe`
- **Bookmarks and notes:** mark what matters while you investigate
- **Save and reopen:** JSON for NetTrace, JSONL for tools such as Splunk and Elastic

## Requirements

| | |
|---|---|
| **System** | Windows 10, Windows 11, or Windows Server 2016 and later (64-bit) |
| **Rights** | Administrator to capture. Not needed to open a saved capture |
| **Runtime** | [Microsoft Edge WebView2](https://developer.microsoft.com/microsoft-edge/webview2/). Windows 11 includes it. Some older systems, mainly servers, need it installed |

## Installation

There is nothing to install.

1. Download `NetTrace-v1.0.0.exe` from the [latest release](../../releases/latest).
2. Right-click it and choose **Run as administrator**.
3. Press **Start**.
4. Click a connection to see its details.
5. Press **Stop**, then **Save** if you want to keep the capture.

## Screenshots

**Timeline:** only the programs signed by Sophos

<img width="1000" alt="sophos_con_list" src="https://github.com/user-attachments/assets/b3de4141-cbee-48ac-b1bd-cf80b414ce54" />

<br>

**Connection:** direction, state, addresses and times

<img width="1000" alt="sophos_connection" src="https://github.com/user-attachments/assets/a9cd7d1a-d2f1-420a-8168-aa220c85bcf4" />

<br>

**DNS:** the domain name, who asked for it, and every answer

<img width="1000" alt="sophos_dns" src="https://github.com/user-attachments/assets/9ef7ff41-5791-4221-8f46-b50fbe5beed2" />

<br>

**Process:** parents, command line, user, path, SHA-256 and signature

<img width="1000" alt="sophos_process" src="https://github.com/user-attachments/assets/16424d89-43b3-4c32-8853-e703ee84b6b7" />

<br>

**Browser:** everything Brave connects to

<img width="1000" alt="brave_connections" src="https://github.com/user-attachments/assets/0cdf378d-91a5-45a5-a7bd-8f69abf4ad71" />

## Filters

Type a filter and press Enter. The bar turns green when the filter is on, and red with the reason if there is a mistake.

| To find | Filter |
|---|---|
| Everything one program did | `process == powershell.exe` |
| Unsigned programs that contact the internet | `signature == unsigned and scope == external` |
| Programs that run from user folders | `path contains AppData or path contains Downloads` |
| External traffic on unusual ports | `scope == external and port != 443 and port != 80` |
| Connections that came from other computers | `direction == inbound` |
| Everything signed by one company | `signer == "Microsoft Corporation"` |
| One Windows service | `service == BITS` |
| An address range | `ip == 10.0.0.0/8` |

Use `==`, `!=` and `contains`, join them with `and`, `or` and brackets, and use `*` for any text. Press **Help** beside the filter for all fields.

## Use cases

| Use case | How NetTrace helps |
|---|---|
| **Malware analysis** | Run a sample in an isolated VM and get a quick first look at its addresses, domains, child processes and hashes |
| **Incident response** | On a suspicious computer, especially one without an EDR, see which program is talking now, what started it and whether it is signed. Then save the result |
| **Detection engineering** | Run an attack technique in a lab, see which process connects where, and use that to write a detection rule |
| **Security research** | Learn which servers an application or a Windows service talks to |
| **Threat hunting** | Look closely at a computer that your hunt has pointed to: unsigned programs, unusual parents, unexpected connections |
| **Digital forensics** | Record the live connections of a running computer before it is switched off |

NetTrace works on one computer at a time and shows what happens while it runs. It does not replace an EDR or a SIEM.

## ETW providers

NetTrace uses **Event Tracing for Windows (ETW)**, the event system built into Windows. It listens to three providers:

| Provider | Event IDs | What it reports |
|---|---|---|
| `Microsoft-Windows-Kernel-Network` | 12, 13, 15, 28, 29, 31, 42, 58 | TCP connections opened, accepted and closed, and UDP data sent |
| `Microsoft-Windows-DNS-Client` | 3008 | DNS lookups, successful and failed |
| `Microsoft-Windows-Kernel-Process` | 1, 2 | Processes started and ended |

## Comparison with Wireshark

They answer different questions. **NetTrace tells you who is talking. Wireshark tells you what is being said.**

| | NetTrace | Wireshark |
|---|---|---|
| **Main question** | Which process is talking, and can I trust it? | What is inside the traffic? |
| **Data source on Windows** | ETW events | Network packets |
| **Capture driver** | Not needed | Npcap |
| **One row is** | A connection | A packet |
| **Packet contents and PCAP** | No | **Yes** |
| **Process name and PID** | Yes | Yes, optional since 5.0 |
| **Command line, path and user** | Yes | Yes, with the `full` option since 5.0 |
| **Chain of parent processes** | **Yes** | Parent only, with the `full` option |
| **SHA-256 and signature of the program** | **Yes** | Not documented |
| **Names of services in `svchost.exe`** | **Yes** | Not documented |
| **Other systems** | Windows only | **Linux, macOS and more** |

**Use them together:** find the process and the address with NetTrace, then use that address as a filter in Wireshark.

<sub>"Not documented" means that the release notes do not mention it. Checked in December 2026: <a href="https://www.wireshark.org/update/relnotes/wireshark-5.0.0.html">Wireshark 5.0 release notes</a>. Found a mistake? Please open an issue.</sub>

## Limitations

**Encrypted DNS inside a program.** Some programs send their own DNS lookups with DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT), for example Chrome with its "Use secure DNS" setting. Windows does not see these lookups, so NetTrace **cannot show the domain names**. It still shows:

- the program's connection to the **DNS server**, usually on port 443 for DoH or 853 for DoT
- the program's connections to the websites, with the address but without a name

The same applies to a program that sends ordinary DNS by itself, without asking Windows.

**Other limits**

- **Very short processes.** If a program ends within milliseconds, its command line may be missing. Its name and path are still recorded.
- **No revocation check.** Signatures are checked offline, so a revoked certificate is not noticed.
- **Not tamper-proof.** Malware with administrator rights can interfere with ETW. An empty capture does not prove that a computer is clean.

## Privacy

- **WebView2 may contact Microsoft.** It is the Microsoft component that draws the window, and we found no way to turn this off. You can see these connections in your capture, marked with a `NetTrace` tag.
- **Captures are sensitive.** They hold computer names, user names and command lines, which can include passwords. Check them before you share them.

## Build from source

You need [Rust](https://www.rust-lang.org/tools/install) with the MSVC build tools, and [Node.js](https://nodejs.org/). Build the window first, because it goes inside the `.exe`.

```powershell
cd ui
npm ci --ignore-scripts
npm run build
cd ..
cargo build --release -p nettrace-gui
```

The result is `target\release\NetTrace.exe`.

## License

[MIT](LICENSE) © Vignesh Subramanian. The licenses of the libraries inside the `.exe` are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
