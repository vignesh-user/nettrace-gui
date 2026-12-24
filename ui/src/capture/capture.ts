// The capture as the window sees it, kept up to date by batches of changes.
import type { Bookmark, Changes, Connection, Listener, Lookup, Process } from "./types.ts";

/** Rows with consecutive ids, oldest first. */
export class Rows<T extends { id: number; process: number }> {
  all: T[] = [];
  /** How many rows each process has. */
  counts = new Map<number, number>();

  get(id: number): T | undefined {
    return this.all[id - (this.all[0]?.id ?? 0)];
  }

  /** `first` is the lowest id still kept. */
  apply(first: number, changed: T[]) {
    const oldest = this.all[0]?.id;
    if (oldest !== undefined && oldest < first) {
      for (const row of this.all.splice(0, first - oldest)) this.count(row.process, -1);
    }
    for (const row of changed) {
      const i = row.id - (this.all[0]?.id ?? row.id);
      if (!this.all[i]) this.count(row.process, 1);
      this.all[i] = row;
    }
  }

  private count(process: number, by: number) {
    const n = (this.counts.get(process) ?? 0) + by;
    if (n > 0) this.counts.set(process, n);
    else this.counts.delete(process);
  }
}

const image = (base64: string) => `data:image/x-icon;base64,${base64}`;

export class Capture {
  processes = new Map<number, Process>();
  connections = new Rows<Connection>();
  lookups = new Rows<Lookup>();
  listeners: Listener[] = [];
  /** By row id. */
  bookmarks = { connection: new Map<number, Bookmark>(), lookup: new Map<number, Bookmark>() };
  /** As addresses for an image. */
  icons = new Map<number, string>();
  defaultIcon?: string;

  /** Says whether anything changed. */
  apply(c: Changes): boolean {
    if (c.reset) {
      this.processes.clear();
      this.icons.clear();
      this.connections = new Rows();
      this.lookups = new Rows();
    }
    for (const i of c.icons) this.icons.set(i.id, image(i.data));
    if (c.default_icon) this.defaultIcon = image(c.default_icon);
    for (const p of c.processes) this.processes.set(p.id, p);
    for (const id of c.removed_processes) this.processes.delete(id);
    this.connections.apply(c.first_connection, c.connections);
    this.lookups.apply(c.first_lookup, c.lookups);
    if (c.listeners) this.listeners = c.listeners;
    if (c.bookmarks) {
      this.bookmarks = { connection: new Map(), lookup: new Map() };
      for (const b of c.bookmarks) this.bookmarks[b.kind].set(b.row, b);
    }
    return c.reset || !!c.listeners || !!c.bookmarks
      || [c.processes, c.icons, c.connections, c.lookups, c.removed_processes].some((list) => list.length > 0);
  }

  parentOf(p: Process): Process | undefined {
    return p.parent === null ? undefined : this.processes.get(p.parent);
  }

  /** The process and its ancestors, oldest first. */
  ancestry(p: Process): Process[] {
    const chain = new Set<Process>();
    for (let q: Process | undefined = p; q && !chain.has(q); q = this.parentOf(q)) chain.add(q);
    return [...chain].reverse();
  }

  /** The process and everything it started, directly or not. */
  family(id: number): Set<number> {
    const children = new Map<number, number[]>();
    for (const p of this.processes.values()) {
      if (p.parent === null) continue;
      const list = children.get(p.parent);
      if (list) list.push(p.id);
      else children.set(p.parent, [p.id]);
    }
    const found = new Set([id]);
    // A set also visits what is added on the way.
    for (const next of found) for (const child of children.get(next) ?? []) found.add(child);
    return found;
  }

  /** Lookups that returned this address, newest first. */
  lookupsOf(ip: string): Lookup[] {
    return this.lookups.all.filter((l) => l.answers.some((a) => a.value === ip)).reverse();
  }

  /** Is this NetTrace itself, or the WebView2 that draws its window? A process
   *  can fake its parent, so WebView2 must also run from the folder that only
   *  administrators can write to. */
  isOwn(p: Process | undefined, ownPid: number): boolean {
    if (p?.pid === ownPid) return true;
    if (!p?.path || !WEBVIEW_FOLDER.test(p.path)) return false;
    return this.ancestry(p).some((a) => a.pid === ownPid);
  }
}

const WEBVIEW_FOLDER = /^[A-Z]:\\Program Files( \(x86\))?\\Microsoft\\EdgeWebView\\/i;

/** Position of the first row whose id is not below `id`. Rows are in id order. */
export function position(rows: { id: number }[], id: number): number {
  let low = 0;
  let high = rows.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (rows[middle].id < id) low = middle + 1;
    else high = middle;
  }
  return low;
}

/** Does this program ask DNS servers itself? Windows does not record those
 *  lookups. Not said of the DNS Client service, which asks for everyone. */
export function asksDnsItself(capture: Capture, p: Process | undefined): boolean {
  return !!p && !p.services.some((s) => s.name.toLowerCase() === "dnscache")
    && capture.connections.all.some((c) => c.process === p.id && c.direction !== "inbound" && c.remote.endsWith(":53"));
}
