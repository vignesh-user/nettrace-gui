import assert from "node:assert/strict";
import test from "node:test";
import type { Connection, Lookup, Process } from "../src/capture/types.ts";
import { nextSort, Sorter, type Sort } from "../src/lib/sort.ts";

const proc = (id: number, name: string): Process => ({
  id, pid: 1000 - id, name, start_time: 1, exit_time: null, parent_pid: null, parent: null, path: null,
  command_line: null, user: null, hash: { state: "pending" }, signature: { state: "pending" }, icon: null,
});
const row = (id: number, more: Partial<Connection> = {}): Connection => ({
  id, process: 1, time: id, protocol: "TCP", direction: "outbound", state: "open", local: "10.0.0.5:50000",
  remote: "9.9.9.9:443", end_time: null, datagrams: 0, existed_at_start: false, dns: null, ...more,
});
const processes = new Map([[1, proc(1, "b.exe")], [2, proc(2, "A.exe")]]);
const by = (rows: (Connection | Lookup)[], column: number, descending = false) =>
  new Sorter().apply(rows, { column, descending }, processes).map((r) => r.id);

test("clicks go up, down, and back to the order of events", () => {
  const up = nextSort(undefined, 3);
  assert.deepEqual(up, { column: 3, descending: false });
  const down = nextSort(up, 3);
  assert.deepEqual(down, { column: 3, descending: true });
  assert.equal(nextSort(down, 3), undefined);
  assert.deepEqual(nextSort(down, 5), { column: 5, descending: false });
  assert.deepEqual(nextSort(undefined, 0), { column: 0, descending: true });
  assert.equal(nextSort({ column: 0, descending: true }, 0), undefined);
});

test("addresses and ports sort by number, on the side that is shown", () => {
  const rows = [row(1, { remote: "10.0.0.1:80" }), row(2, { remote: "[2001:db8::1]:443" }), row(3, { remote: "9.0.0.200:8080" }),
    row(4, { direction: "inbound", local: "100.0.0.1:443", remote: "1.1.1.1:9" }), row(5, { remote: "[::1]:443" })];
  assert.deepEqual(by(rows, 6), [3, 1, 4, 5, 2]);
  assert.deepEqual(by(rows, 6, true), [2, 5, 4, 1, 3]);
  assert.deepEqual(by(rows, 7), [1, 2, 4, 5, 3]);
  assert.deepEqual(by(rows, 4)[0], 4);
  assert.deepEqual(by(rows, 5)[0], 4);
});

test("names ignore case, blanks come last both ways, equal rows stay in time order", () => {
  const name = (n: string) => ({ dns: { name: n, lookup: 1, same_process: true } });
  const rows = [row(1), row(2, name("B")), row(3, name("a")), row(4), row(5, name("b"))];
  assert.deepEqual(by(rows, 3), [3, 2, 5, 1, 4]);
  assert.deepEqual(by(rows, 3, true), [2, 5, 3, 1, 4]);
  assert.deepEqual(by([row(1), row(2, { process: 2 })], 1), [2, 1]);
  assert.deepEqual(by([row(1), row(2, { process: 2 })], 2), [2, 1]);
  assert.deepEqual(by(rows, 0, true), [5, 4, 3, 2, 1]);
});

test("lookups", () => {
  const l = (id: number, query: string, status: number, value: string): Lookup =>
    ({ id, process: 1, time: id, query, record_type: "A", status, answers: value ? [{ record_type: "A", value }] : [] });
  const rows = [l(1, "b", 0, "2.2.2.2"), l(2, "a", 9003, ""), l(3, "c", 0, "1.1.1.1")];
  assert.deepEqual(by(rows, 3), [2, 1, 3]);
  assert.deepEqual(by(rows, 5), [2, 1, 3]);
  assert.deepEqual(by(rows, 6), [3, 1, 2]);
});

test("updating gives the same order as sorting again", () => {
  const sorter = new Sorter<Connection>();
  const sort: Sort = { column: 7, descending: true };
  const names = new Map(processes);
  let seed = 7;
  const random = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  let rows: Connection[] = [];
  let next = 1;
  for (let round = 0; round < 60; round++) {
    rows = rows.slice(random(4)).map((r) => (random(9) === 0 ? { ...r, remote: `9.9.9.9:${random(20)}` } : r));
    for (let i = random(12); i > 0; i--) rows.push(row(next++, { process: 1 + random(2), remote: `9.9.9.9:${random(20)}` }));
    if (round % 10 === 0) names.set(1, { ...names.get(1)! });
    assert.deepEqual(sorter.apply(rows, sort, names), new Sorter<Connection>().apply(rows, sort, names));
  }
});
