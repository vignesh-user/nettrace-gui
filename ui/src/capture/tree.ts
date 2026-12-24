import type { Capture } from "./capture.ts";
import type { Process } from "./types.ts";

/** A process as one line of the tree. */
export interface Node {
  process: Process;
  depth: number;
  hasChildren: boolean;
  open: boolean;
}

/** Processes under their parents, in the order they started, so that lines
 *  do not move while the capture runs. Unless `all`, only those with network
 *  activity and their ancestors. Children of `closed` ones are left out. */
export function tree(capture: Capture, all: boolean, closed: Set<number>): Node[] {
  const { processes, connections, lookups } = capture;
  const shown = new Set<Process>();
  const active = all ? processes.keys() : [...connections.counts.keys(), ...lookups.counts.keys()];
  for (const id of active) {
    for (let p = processes.get(id); p && !shown.has(p); p = capture.parentOf(p)) shown.add(p);
  }
  const sorted = [...shown].sort((a, b) => (a.start_time ?? 0) - (b.start_time ?? 0) || a.id - b.id);
  const children = new Map<Process | undefined, Process[]>();
  for (const p of sorted) {
    const parent = capture.parentOf(p);
    const list = children.get(parent);
    if (list) list.push(p);
    else children.set(parent, [p]);
  }
  const nodes: Node[] = [];
  const done = new Set<Process>();
  const add = (top: Process) => {
    const todo = [{ process: top, depth: 0, hidden: false }];
    for (let next = todo.pop(); next; next = todo.pop()) {
      const { process, depth, hidden } = next;
      if (done.has(process)) continue;
      done.add(process);
      const below = children.get(process) ?? [];
      const open = !closed.has(process.id);
      if (!hidden) nodes.push({ process, depth, hasChildren: below.length > 0, open });
      for (const child of [...below].reverse()) {
        todo.push({ process: child, depth: depth + 1, hidden: hidden || !open });
      }
    }
  };
  for (const p of children.get(undefined) ?? []) add(p);
  // Parents that form a loop. Impossible in a live capture, but never hide a process.
  for (const p of sorted) if (!done.has(p)) add(p);
  return nodes;
}
