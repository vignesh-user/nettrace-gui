import assert from "node:assert/strict";
import test from "node:test";
import { clause, Filter, narrow } from "../src/lib/filter.ts";
import type { Connection, Lookup, Process } from "../src/capture/types.ts";
import { defang } from "../src/lib/format.ts";

const process: Process = {
  id: 1, pid: 7720, name: "PowerShell.exe", start_time: 1, exit_time: null, parent_pid: null, parent: null,
  path: "C:\\Program Files\\x\\powershell.exe", command_line: 'powershell.exe -c "a (b)"', user: "PC\\ann",
  hash: { state: "sha256", value: "ab12" },
  signature: { state: "valid", signer: "Microsoft Windows", issuer: "Microsoft PCA", catalog: true }, icon: null,
  services: [{ name: "Dnscache", display_name: "DNS Client" }, { name: "nsi", display_name: "Network Store" }],
};
const connection: Connection = {
  id: 1, process: 1, time: 1, protocol: "TCP", direction: "inbound", state: "open",
  local: "10.1.2.3:443", remote: "203.0.113.5:50000", end_time: null, datagrams: 0,
  existed_at_start: false, dns: null,
};
const lookup: Lookup = {
  id: 1, process: 1, time: 1, query: "files.example.net", record_type: "AAAA", status: 0,
  answers: [{ record_type: "CNAME", value: "edge.example.org" }, { record_type: "AAAA", value: "2001:db8::1" }],
};
const on = (row: Connection | Lookup, text: string, p: Process | undefined = process) =>
  new Filter(text).matches(row, p);
const yes = (row: Connection | Lookup, ...list: string[]) => {
  for (const f of list) assert.equal(on(row, f), true, f);
};
const no = (row: Connection | Lookup, ...list: string[]) => {
  for (const f of list) assert.equal(on(row, f), false, f);
};

test("comparisons ignore case, and != is the opposite of ==", () => {
  yes(connection, "process == powershell.exe", "PROCESS contains SHELL", "pid == 7720", "protocol == tcp",
    'user == "pc\\ANN"', "direction == inbound", "signer contains microsoft", "signature == valid", "sha256 == AB12");
  no(connection, "process != powershell.exe", "process == powershell", "pid == 77", "port != 443", "port != 50000");
});

test("source and destination follow the initiator, port and ip mean either side", () => {
  yes(connection, "source_ip == 203.0.113.5", "destination_port == 443", "port == 443", "port == 50000", "ip == 10.1.2.3");
  no(connection, "source_port == 443", "destination_ip == 203.0.113.5");
});

test("a service is found by either name", () => {
  yes(connection, "service == dnscache", 'service == "dns client"', "service contains store", "service != EventLog");
  no(connection, "service != nsi", 'service == ""');
  assert.equal(on(connection, 'service == ""', { ...process, services: [] }), true);
});

test("scope is where the remote side is", () => {
  yes(connection, "scope == external", "scope != internal");
  no({ ...connection, remote: "239.1.1.1:9" }, "scope == internal", "scope == external");
});

test("and binds tighter than or, brackets change that", () => {
  yes(connection, "port == 443 or port == 1 and port == 2", "pid == 1 or (port == 443 and protocol == TCP)");
  no(connection, "(port == 443 or port == 1) and port == 2");
});

test("address ranges", () => {
  yes(connection, "ip == 10.0.0.0/8", "ip == 203.0.113.0/24", "ip == 0.0.0.0/0", "source_ip != 10.0.0.0/8", "ip == 203.*");
  no(connection, "ip == 11.0.0.0/8", "ip == ::/0", "ip == 10.1.2.4/32");
  yes(lookup, "ip == 2001:DB8:0:0::1", "ip == 2001:db8::/32", "answer == edge.example.org", "ip != ::1");
  yes({ ...connection, remote: "[fe80::1%12]:9" }, "ip == fe80::/10", "ip == fe80::1", "ip == fe80::1%12");
  yes({ ...connection, remote: "[::ffff:1.2.3.4]:9" }, "ip == ::ffff:102:304");
});

test("wildcards work unquoted, a quoted value is exact", () => {
  yes(connection, "process == power*.exe", "path == *\\powershell.exe", "process == *", "process == p*w*r*exe");
  no(connection, 'process == "power*.exe"', "process == *.dll", "process == power*shell.exe.exe");
  yes({ ...lookup, query: "*.a b" }, 'domain == "*.a b"');
});

test("blank values can be found, and are not equal to anything", () => {
  yes(connection, 'domain == ""', "domain != a.example", "type != A");
  no(connection, "domain == a.example", "type == A");
  assert.equal(new Filter('pid == "" and user == ""').matches(connection, undefined), true);
});

test("fields of a lookup", () => {
  yes(lookup, "domain == files.example.net", "type == aaaa", "result == OK", "answer contains edge");
  no(lookup, "port == 443", "answer != 2001:db8::1");
});

test("mistakes are explained", () => {
  const says = (text: string, message: RegExp) => assert.throws(() => new Filter(text), message, text);
  says("process", /After process, one of/);
  says("process ==", /a value is expected/);
  says("process == )", /a value is expected/);
  says("name == x", /Unknown field: name/);
  says("constructor == x", /Unknown field/);
  says("port == http", /port needs a number/);
  says("ip == 10.0.0.0/33", /needs an address/);
  says("ip == 1.2.3", /needs an address/);
  says("ip == 1::2::3", /needs an address/);
  says('process == "a', /quote is not closed/);
  says("(pid == 1", /closing bracket/);
  says("pid == 1 pid == 2", /"and" or "or" is expected before pid/);
  says("pid == 1 and", /field name is expected/);
  says("(".repeat(5000), /Too many brackets/);
});

test("clauses made from evidence match exactly that evidence", () => {
  for (const name of ["a.exe", "a b.exe", 'q"uo"te.exe', "and", "(x)*.exe", "a==b", "", "a\u202Eb.exe", "contains"]) {
    const shown = name.replace("\u202E", "\\u{202E}");
    const p = { ...process, name };
    assert.equal(on(connection, clause("process", "==", shown), p), true, name);
    assert.equal(on(connection, clause("process", "!=", shown), p), false, name);
    assert.equal(on(connection, clause("process", "==", shown)), false, name);
  }
});

test("narrowing keeps the meaning of what was there", () => {
  assert.equal(narrow(" ", "pid == 1"), "pid == 1");
  assert.equal(narrow("pid == 1", "pid == 1"), "pid == 1");
  assert.equal(narrow("a == 1", "b == 2"), "a == 1 and b == 2");
  assert.equal(narrow("a == 1 or b == 2", "c == 3"), "(a == 1 or b == 2) and c == 3");
});

test("an answer is remembered until the row or its process changes", () => {
  const f = new Filter("signature == valid");
  assert.equal(f.matches(connection, process), true);
  assert.equal(f.matches(connection, { ...process, signature: { state: "unsigned" } }), false);
  assert.equal(f.matches({ ...connection }, process), true);
});

test("safe copy", () => {
  assert.equal(defang("203.0.113.5"), "203[.]0[.]113[.]5");
  assert.equal(defang("2001:db8::1"), "2001[:]db8[:][:]1");
  assert.equal(defang("a.example, 1.2.3.4"), "a[.]example, 1[.]2[.]3[.]4");
});
