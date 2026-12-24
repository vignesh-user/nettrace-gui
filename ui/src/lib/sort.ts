// Sorting a table by a column while rows keep arriving.
import type { Connection, Lookup, Process } from "../capture/types.ts";
import { destination, parseIp, source, split, withoutZone } from "./address.ts";
import { dnsResult, visible } from "./format.ts";

type Row = Connection | Lookup;
/** Null is a blank cell. */
type Key = string | number | null;

export interface Sort { column: number; descending: boolean }

/** What a click on a column name leads to. Undefined is the order of events,
 *  so for the timestamp that is already the ascending one. */
export function nextSort(now: Sort | undefined, column: number): Sort | undefined {
  if (now?.column !== column) return { column, descending: column === 0 };
  return now.descending ? undefined : { column, descending: true };
}

const plain = (t: string) => visible(t).toLowerCase();

/** IPv4 before IPv6, each by its number. */
function byNumber(ip: string): Key {
  const [value, width] = parseIp(withoutZone(ip)) ?? [];
  return value === undefined ? plain(ip) : width === 32
    ? `4${value.toString(16).padStart(8, "0")}` : `6${value.toString(16).padStart(32, "0")}`;
}

/** Most rows repeat the same few values, so each is worked out once. */
function once(make: (text: string) => Key): (text: string | null | undefined) => Key {
  const known = new Map<string, Key>();
  return (t) => {
    if (!t) return null;
    let key = known.get(t);
    if (key === undefined) known.set(t, key = make(t));
    return key;
  };
}

type Make = ReturnType<typeof once>;

function keyOf(row: Row, p: Process | undefined, column: number, text: Make, address: Make): Key {
  if (column === 0) return row.time;
  if (column === 1) return text(p?.name ?? "unknown");
  if (column === 2) return p?.pid ?? null;
  if ("query" in row) {
    if (column === 3) return text(row.query);
    if (column === 4) return text(row.record_type);
    if (column === 5) return text(dnsResult(row));
    return text(row.answers.map((a) => a.value).join(", "));
  }
  if (column === 3) return text(row.dns?.name);
  if (column === 8) return row.protocol;
  const [ip, port] = split(column < 6 ? source(row) : destination(row));
  return column % 2 === 0 ? address(ip) : Number(port);
}

interface Entry<T> { row: T; process: Process | undefined; key: Key }

/** Keeps the previous order, so that an update costs little. */
export class Sorter<T extends Row> {
  private sort?: Sort;
  private order: Entry<T>[] = [];

  apply(rows: T[], sort: Sort, processes: Map<number, Process>): T[] {
    if (sort !== this.sort) this.order = [];
    this.sort = sort;
    const left = new Set(rows);
    const kept = this.order.filter((e) =>
      // Updated rows and processes are new objects.
      e.process === processes.get(e.row.process) && left.delete(e.row));
    const [text, address] = [once(plain), once(byNumber)];
    const added: Entry<T>[] = [];
    for (const row of left) {
      const process = processes.get(row.process);
      added.push({ row, process, key: keyOf(row, process, sort.column, text, address) });
    }
    const way = sort.descending ? -1 : 1;
    const compare = (a: Entry<T>, b: Entry<T>) => {
      // Blank cells last either way, and equal ones in order of events.
      if (a.key === b.key) return a.row.id - b.row.id;
      if (a.key === null) return 1;
      if (b.key === null) return -1;
      return a.key < b.key ? -way : way;
    };
    added.sort(compare);
    this.order = merge(kept, added, compare);
    return this.order.map((e) => e.row);
  }
}

function merge<E>(a: E[], b: E[], compare: (a: E, b: E) => number): E[] {
  if (a.length === 0) return b;
  const all: E[] = [];
  let j = 0;
  for (const x of a) {
    while (j < b.length && compare(b[j], x) < 0) all.push(b[j++]);
    all.push(x);
  }
  while (j < b.length) all.push(b[j++]);
  return all;
}
