process.env.TZ = "Asia/Kolkata";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { asksDnsItself, Capture, position } from "../src/capture/capture.ts";
import { tree } from "../src/capture/tree.ts";
import type { Changes, Connection, Lookup, Process } from "../src/capture/types.ts";
import { remoteScope, scope, toItself } from "../src/lib/address.ts";
import {
  cells, COLUMNS, commandParts, dnsResult, duration, fullTime, localTime, LOOKUP_COLUMNS, lookupCells, offset, pasteable, rawJson, remoteColumn, visible,
} from "../src/lib/format.ts";

const T = Date.UTC(2026, 11, 22, 14, 32, 52, 321);
const row = (id: number, more: Partial<Connection> = {}): Connection => ({
  id, process: 1, time: T, protocol: "TCP", direction: "outbound", state: "open",
  local: "10.0.0.5:50000", remote: "9.9.9.9:443", end_time: null, datagrams: 0,
  existed_at_start: false, dns: null, ...more,
});
const proc = (id: number, more: Partial<Process> = {}): Process => ({
  id, pid: id * 10, name: "app.exe", start_time: T, exit_time: null, parent_pid: null,
  parent: null, path: null, command_line: null, user: null, hash: { state: "pending" }, signature: { state: "pending" }, services: [], missing: {}, icon: null, ...more,
});
const lookup = (id: number, more: Partial<Lookup> = {}): Lookup => ({
  id, process: 1, time: T, query: "a.example", record_type: "A", status: 0,
  answers: [{ record_type: "A", value: "9.9.9.9" }], ...more,
});
const changes = (more: Partial<Changes>): Changes => ({
  reset: false, processes: [], icons: [], default_icon: null, connections: [], lookups: [], listeners: null, bookmarks: null,
  removed_processes: [], first_connection: 1, first_lookup: 1, ...more,
});
const dns = (name: string) => ({ name, lookup: 1, same_process: true });
const ids = (c: Capture) => c.connections.all.map((r) => r.id);

test("rows are added, updated in place and dropped from the front", () => {
  const c = new Capture();
  c.apply(changes({ reset: true, first_connection: 5, connections: [row(5), row(6), row(7)] }));
  c.apply(changes({ first_connection: 6, connections: [row(6, { dns: dns("a") }), row(8)] }));
  assert.deepEqual(ids(c), [6, 7, 8]);
  assert.equal(c.connections.all[0].dns?.name, "a");
  assert.equal(c.connections.get(8)?.id, 8);
  assert.equal(c.connections.get(5) ?? c.connections.get(9), undefined);
});

test("a batch that replaces every row leaves no gaps", () => {
  const c = new Capture();
  c.apply(changes({ connections: [row(1), row(2)] }));
  c.apply(changes({ first_connection: 50, connections: [row(50), row(51)] }));
  assert.deepEqual(ids(c), [50, 51]);
});

test("icons arrive once and go with a reset", () => {
  const c = new Capture();
  c.apply(changes({ icons: [{ id: 0, data: "AAAB" }], default_icon: "AAAC" }));
  c.apply(changes({}));
  assert.equal(c.icons.get(0), "data:image/x-icon;base64,AAAB");
  c.apply(changes({ reset: true }));
  assert.equal(c.icons.size, 0);
  assert.equal(c.defaultIcon, "data:image/x-icon;base64,AAAC");
});

test("the window is told whether anything changed", () => {
  const c = new Capture();
  assert.equal(c.apply(changes({})), false);
  for (const more of [{ reset: true }, { processes: [proc(1)] }, { icons: [{ id: 0, data: "A" }] }, { connections: [row(1)] },
    { lookups: [lookup(1)] }, { listeners: [] }, { bookmarks: [] }, { removed_processes: [1] }]) {
    assert.equal(c.apply(changes(more)), true, Object.keys(more)[0]);
  }
});

test("bookmarks replace the earlier ones, per kind of row", () => {
  const c = new Capture();
  c.apply(changes({ bookmarks: [{ kind: "lookup", row: 4, note: "odd", time: T }] }));
  c.apply(changes({}));
  assert.equal(c.bookmarks.lookup.get(4)?.note, "odd");
  assert.equal(c.bookmarks.connection.size, 0);
  c.apply(changes({ bookmarks: [] }));
  assert.equal(c.bookmarks.lookup.size, 0);
});

test("programs that ask DNS servers themselves", () => {
  const c = new Capture();
  const dnscache = [{ name: "Dnscache", display_name: "DNS Client" }];
  c.apply(changes({
    processes: [proc(1), proc(2, { services: dnscache }), proc(3), proc(4)],
    connections: [row(1, { remote: "[2001:db8::2]:53" }), row(2, { process: 2, remote: "9.9.9.9:53" }),
      row(3, { process: 3, remote: "9.9.9.9:5353" }), row(4, { process: 4, direction: "inbound", remote: "9.9.9.9:53" })],
  }));
  assert.deepEqual([1, 2, 3, 4, 5].filter((id) => asksDnsItself(c, c.processes.get(id))), [1]);
});

test("saved files explain a missing domain name in the words of the window", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  const [window, core] = [read("../src/components/DetailsTabs.tsx"), read("../../core/src/complete.rs")];
  for (const name of ["OWN_ADDRESS", "ASKS_ITSELF", "NO_LOOKUP"]) {
    const sentence = core.match(new RegExp(`const ${name}: &str = "(.*)";`))?.[1];
    assert.ok(sentence && window.includes(`"${sentence}"`), name);
  }
});

test("copied rows cannot become formulas in a spreadsheet", () => {
  assert.equal(pasteable(["a.exe", "", "=cmd|x", "+1", "-1", "@a", "1=2"]), "a.exe\t\t'=cmd|x\t'+1\t'-1\t'@a\t1=2");
  const shown = cells(row(1), proc(1, { name: "a\tb\r\nc.exe" }));
  assert.equal(pasteable(shown).split("\t").length, COLUMNS.length);
  assert.ok(!/[\r\n]/.test(pasteable(shown)));
});

test("where the remote side is", () => {
  assert.equal(remoteScope(row(1)), "external");
  assert.equal(remoteScope(row(1, { remote: "[fe80::1%12]:9" })), "internal");
  assert.equal(toItself(row(1)), false);
  assert.equal(toItself(row(1, { remote: "10.0.0.5:80" })), true);
});

test("reset and removal", () => {
  const c = new Capture();
  c.apply(changes({ processes: [proc(1), proc(2)], connections: [row(1)] }));
  c.apply(changes({ removed_processes: [1] }));
  assert.deepEqual([...c.processes.keys()], [2]);
  c.apply(changes({ reset: true, first_connection: 2 }));
  assert.equal(c.processes.size + c.connections.all.length + c.connections.counts.size, 0);
  assert.equal(c.connections.get(1), undefined);
});

test("cells follow the column order and Source is the initiator", () => {
  assert.equal(COLUMNS.join(" | "), "Timestamp | Process Name | PID | Domain Name | Source IP | "
    + "Source Port | Destination IP | Destination Port | Protocol");
  const out = row(1, { dns: dns("quad9.net") });
  assert.deepEqual(cells(out, proc(7)), ["20:02:52.321 2026-12-22", "app.exe", "70", "quad9.net",
    "10.0.0.5", "50000", "9.9.9.9", "443", "TCP"]);
  assert.equal(cells(out, undefined)[remoteColumn(out)], "9.9.9.9");
  const inbound = row(1, { direction: "inbound", local: "[::1]:80", remote: "[fe80::1%12]:9" });
  const shown = cells(inbound, undefined);
  assert.deepEqual(shown.slice(1, 8), ["unknown", "", "", "fe80::1%12", "9", "::1", "80"]);
  assert.equal(shown[remoteColumn(inbound)], "fe80::1%12");
});

test("times are local with a known offset", () => {
  assert.equal(offset(T), "UTC+05:30");
  assert.equal(localTime(T), "20:02:52.321 2026-12-22");
  assert.equal(fullTime(T), "20:02:52.321 2026-12-22 UTC+05:30");
});

test("address ranges", () => {
  const check = (want: string, list: string) => {
    for (const ip of list.split(" ")) assert.equal(scope(ip), want, ip);
  };
  check("internal", "10.1.2.3 127.0.0.1 172.16.0.1 172.31.9.9 192.168.1.1 169.254.1.1 100.64.0.1 "
    + "0.0.0.0 :: ::1 fc00::1 fdab::1 fe80::1%12 febf::1");
  check("external", "8.8.8.8 172.15.0.1 172.32.0.1 192.169.0.1 100.63.0.1 100.128.0.1 "
    + "2606:4700::1 fec0::1 64:ff9b::1");
  check("multicast", "224.0.0.251 239.255.255.250 255.255.255.255 ff02::fb");
});

test("only NetTrace and its real WebView2 count as our own", () => {
  const webview = "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\1\\msedgewebview2.exe";
  const c = new Capture();
  c.apply(changes({ processes: [
    proc(1, { pid: 500 }),
    proc(2, { parent: 1, path: webview }),
    proc(3, { parent: 2, path: webview }),
    proc(4, { parent: 1, path: "C:\\Temp\\msedgewebview2.exe" }),
    proc(5, { path: webview }),
    proc(6, { parent: 6, path: webview }),
  ] }));
  const own = [1, 2, 3, 4, 5, 6].filter((id) => c.isOwn(c.processes.get(id), 500));
  assert.deepEqual(own, [1, 2, 3]);
  assert.equal(c.isOwn(undefined, 500), false);
});

test("the version shown under About is that of the program", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  assert.equal(JSON.parse(read("../package.json")).version, /^version = "(.+)"/m.exec(read("../../Cargo.toml"))?.[1]);
});

test("command lines are cut before options only, and lose nothing", () => {
  const check = (parts: string[]) => {
    assert.deepEqual(commandParts(parts.join("")), parts);
  };
  check(['"C:\\Program Files\\a -b\\x.exe" ', "--type=utility ", '--dir="C:\\a --b" ', "-enc QUJD  ", "/prefetch:11"]);
  check(["cmd.exe  ", "/c echo a-b c/d - "]);
  check(['a.exe "x \\" --still quoted" ', '--not-quoted "never closed --quoted ']);
  check([""]);
  check(["--only"]);
});

test("deceptive characters are shown as codes", () => {
  assert.equal(visible("a\u202Egpj.exe"), "a\\u{202E}gpj.exe");
  assert.equal(visible("x\n\u200By"), "x\\u{000A}\\u{200B}y");
  assert.equal(visible("<b>é 日本 😀</b>"), "<b>é 日本 😀</b>");
});

test("rows are counted per process through updates and drops", () => {
  const c = new Capture();
  c.apply(changes({ connections: [row(1), row(2, { process: 2 }), row(3)], lookups: [lookup(1)] }));
  c.apply(changes({ connections: [row(3, { state: "closed" })] }));
  assert.deepEqual([...c.connections.counts], [[1, 2], [2, 1]]);
  c.apply(changes({ first_connection: 3 }));
  assert.deepEqual([...c.connections.counts], [[1, 1]]);
  c.apply(changes({ first_connection: 9, connections: [row(9, { process: 5 })] }));
  assert.deepEqual([...c.connections.counts], [[5, 1]]);
  assert.equal(c.lookups.counts.get(1), 1);
});

/** 1 > 2 > 3, 1 > 4, and 5 on its own. Connections by 3, a lookup by 5. */
function family(): Capture {
  const c = new Capture();
  c.apply(changes({
    processes: [proc(4, { parent: 1, start_time: 5 }), proc(3, { parent: 2, start_time: 3 }),
      proc(2, { parent: 1, start_time: 2 }), proc(1, { start_time: 1 }),
      proc(5, { start_time: null, parent: 99 })],
    connections: [row(1, { process: 3 })], lookups: [lookup(1, { process: 5 })],
  }));
  return c;
}
const lines = (c: Capture, all: boolean, closed: number[] = []) =>
  tree(c, all, new Set(closed)).map((n) => `${n.depth}:${n.process.id}`).join(" ");

test("the tree shows active processes and their ancestors in start order", () => {
  const c = family();
  assert.equal(lines(c, false), "0:5 0:1 1:2 2:3");
  assert.equal(lines(c, true), "0:5 0:1 1:2 2:3 1:4");
  assert.equal(lines(c, true, [2]), "0:5 0:1 1:2 1:4");
  assert.equal(lines(c, true, [1]), "0:5 0:1");
  assert.deepEqual(tree(c, false, new Set([2])).map((n) => [n.hasChildren, n.open]),
    [[false, true], [true, true], [true, false]]);
});

test("parents that form a loop neither hang the tree nor hide a process", () => {
  const c = new Capture();
  c.apply(changes({ processes: [proc(1, { parent: 2 }), proc(2, { parent: 1 }), proc(3, { parent: 3 })] }));
  assert.equal(lines(c, true), "0:1 1:2 0:3");
  assert.deepEqual([...c.family(1)], [1, 2]);
  assert.equal(c.ancestry(c.processes.get(1)!).length, 2);
});

test("ancestry and descendants", () => {
  const c = family();
  assert.deepEqual(c.ancestry(c.processes.get(3)!).map((p) => p.id), [1, 2, 3]);
  assert.deepEqual([...c.family(1)].sort(), [1, 2, 3, 4]);
  assert.deepEqual([...c.family(3)], [3]);
});

test("position finds rows in a filtered list", () => {
  const list = [{ id: 3 }, { id: 7 }, { id: 9 }];
  assert.deepEqual([1, 3, 4, 9, 10].map((id) => position(list, id)), [0, 0, 1, 2, 3]);
});

test("lookups: columns, results and the addresses they returned", () => {
  assert.equal(LOOKUP_COLUMNS.length, lookupCells(lookup(1), undefined).length);
  assert.deepEqual(lookupCells(lookup(1), proc(7)).slice(1),
    ["app.exe", "70", "a.example", "A", "OK", "9.9.9.9"]);
  assert.equal(dnsResult(lookup(1, { answers: [] })), "OK, no answers");
  assert.equal(dnsResult(lookup(1, { status: 9003 })), "Name does not exist");
  assert.equal(dnsResult(lookup(1, { status: 12345 })), "Error 12345");
  const c = new Capture();
  c.apply(changes({ lookups: [lookup(1), lookup(2, { answers: [] }), lookup(3)] }));
  assert.deepEqual(c.lookupsOf("9.9.9.9").map((l) => l.id), [3, 1]);
});

test("raw JSON stays valid and shows deceptive characters", () => {
  const value = { name: "a\u202Eb\u{E0001}", line: "x\ny" };
  const json = rawJson(value);
  assert.deepEqual(JSON.parse(rawJson({ connection: { time: T, end_time: null }, pid: 5 })),
    { connection: { time: fullTime(T), end_time: null }, pid: 5 });
  assert.deepEqual(JSON.parse(json), value);
  assert.ok(json.includes("a\\u202eb\\udb40\\udc01") && json.includes("x\\ny"));
});

test("capture time", () => {
  assert.equal(duration(252_900), "00:04:12");
  assert.equal(duration(100 * 3_600_000), "100:00:00");
  assert.equal(duration(-5), "00:00:00");
});
