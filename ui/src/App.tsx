import { invoke } from "@tauri-apps/api/core";
import { useCallback, useMemo, useRef, useState } from "react";
import { position, type Rows } from "./capture/capture.ts";
import type { Command, Connection, Discarding, Lookup, Process, Saved } from "./capture/types.ts";
import { useCapture } from "./capture/useCapture.ts";
import { Details } from "./components/Details.tsx";
import { FilterBar } from "./components/FilterBar.tsx";
import { Grip } from "./components/Grip.tsx";
import { copyItems, copyText, Menu, type Item, type Point } from "./components/Menu.tsx";
import { ConfirmDiscard, ErrorNotice, FileBar, OnlyBar, PausedBar, SavedNotice } from "./components/Notices.tsx";
import { ProcessTree } from "./components/ProcessTree.tsx";
import { StatusBar } from "./components/StatusBar.tsx";
import { Lookups, Timeline } from "./components/Table.tsx";
import { Toolbar } from "./components/Toolbar.tsx";
import { ViewBar, type ScopeChoice, type View } from "./components/ViewBar.tsx";
import { remoteScope } from "./lib/address.ts";
import { clause, Filter, narrow } from "./lib/filter.ts";
import {
  cells, COLUMNS, counted, defang, fullTime, LOOKUP_COLUMNS, lookupCells, number, offset, pasteable, visible,
} from "./lib/format.ts";
import { nextSort, Sorter, type Sort } from "./lib/sort.ts";
import { useShortcuts } from "./useShortcuts.ts";

/** Narrowest width of the process tree. */
const NARROWEST = 160;
const KINDS = { timeline: "connection", dns: "lookup" } as const;

/** The filter field for each column. An address is looked for on both sides
 *  and in DNS answers, so the DNS tab shows the lookups behind it. */
const FIELDS: Record<View, (string | undefined)[]> = {
  timeline: [undefined, "process", "pid", "domain", "ip", "source_port", "ip", "destination_port", "protocol"],
  dns: [undefined, "process", "pid", "domain", "type", "result", "answer"],
};
/** Values that could be opened by accident when pasted into a report. */
const UNSAFE = ["ip", "domain", "answer"];
/** Most answers of one lookup offered in a menu. */
const MOST = 4;

/** The rows of the chosen processes. */
function pick<T extends { id: number; process: number }>(rows: Rows<T>, only: Set<number> | undefined): T[] {
  return only ? rows.all.filter((r) => only.has(r.process)) : rows.all;
}

export function App() {
  const [error, setError] = useState("");
  const { capture, update, version } = useCapture(setError);
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState<Discarding>();
  const [saved, setSaved] = useState<Saved>();

  const [view, setView] = useState<View>("timeline");
  const [selected, setSelected] = useState<Partial<Record<View, number>>>({});
  /** The process whose rows are shown, or all if undefined. */
  const [only, setOnly] = useState<number>();
  const [children, setChildren] = useState(false);
  const [scope, setScope] = useState<ScopeChoice>("all");
  const [marked, setMarked] = useState(false);
  /** While paused: the newest ids on screen. */
  const [paused, setPaused] = useState<Record<View, number>>();
  const [follow, setFollow] = useState(true);
  /** Undefined: in the order of events. */
  const [sorts, setSorts] = useState<Partial<Record<View, Sort>>>({});
  const sorters = useRef({ timeline: new Sorter<Connection>(), dns: new Sorter<Lookup>() }).current;
  const [details, setDetails] = useState(true);
  const [filter, setFilter] = useState<{ text: string; rows: Filter }>();
  const [menu, setMenu] = useState<{ at: Point; groups: Item[][] }>();
  const filterBox = useRef<HTMLInputElement>(null);
  const [side, setSide] = useState(false);
  const [sideWidth, setSideWidth] = useState(250);

  const run = useCallback(async (command: Command) => {
    setAsking(undefined);
    setError("");
    setSaved(undefined);
    setBusy(true);
    try {
      // For Save and Open: nothing, if the analyst cancelled.
      const result = await invoke<Saved | boolean | null>(command);
      if (command === "save_capture") setSaved(result as Saved | null ?? undefined);
      else if (command === "open_capture" ? result : command !== "stop_capture") {
        // The rows these refer to are gone.
        setPaused(undefined);
        setSelected({});
        // Read a saved capture from its beginning.
        setFollow(command !== "open_capture");
        // Its processes have numbers of their own.
        if (command === "open_capture") setOnly(undefined);
      }
    } catch (e) {
      setError(String(e));
    }
    setBusy(false);
  }, []);

  const status = update?.status;
  const ownPid = status?.own_pid ?? -1;
  const active = status !== undefined && status.state !== "idle";
  const total = { timeline: capture.connections.all.length, dns: capture.lookups.all.length };
  const held = total.timeline + total.dns;
  const confirmFirst = (c: Discarding) => (status?.unsaved ? setAsking(c) : run(c));
  const canSave = !busy && held > 0;
  const canOpen = !busy && !!status && !active;
  useShortcuts(filterBox, (key) => {
    if (key === "row" && row) copyText(pasteable(copied(row)));
    if (key === "s" && canSave) run("save_capture");
    if (key === "o" && canOpen) confirmFirst("open_capture");
  }, (text, at) => setMenu({ at, groups: [copyItems(text, true)] }));
  const setBookmark = (kind: "connection" | "lookup", row: number, note: string | null) => {
    invoke("set_bookmark", { kind, row, note }).catch((e) => setError(String(e)));
  };

  const process = only === undefined ? undefined : capture.processes.get(only);
  const chosen = useMemo(() => {
    if (!process) return undefined;
    return children ? capture.family(process.id) : new Set([process.id]);
  }, [version, process, children]);
  const { connections, lookups, ofProcess, matching, newer } = useMemo(() => {
    const passes = (r: Connection | Lookup) => filter!.rows.matches(r, capture.processes.get(r.process));
    let c = pick(capture.connections, chosen);
    let l = pick(capture.lookups, chosen);
    const ofProcess = { timeline: c.length, dns: l.length };
    // Multicast stays inside the network.
    if (scope !== "all") c = c.filter((r) => (remoteScope(r) === "external") === (scope === "external"));
    if (marked) {
      c = c.filter((r) => capture.bookmarks.connection.has(r.id));
      l = l.filter((r) => capture.bookmarks.lookup.has(r.id));
    }
    if (filter) {
      c = c.filter(passes);
      l = l.filter(passes);
    }
    const shown = {
      connections: paused ? c.slice(0, position(c, paused.timeline + 1)) : c,
      lookups: paused ? l.slice(0, position(l, paused.dns + 1)) : l,
    };
    return {
      ...shown,
      ofProcess,
      matching: { timeline: c.length, dns: l.length },
      newer: { timeline: c.length - shown.connections.length, dns: l.length - shown.lookups.length },
    };
  }, [version, chosen, paused, filter, scope, marked]);

  const sort = sorts[view];
  const ordered = useMemo(() => ({
    connections: sort && view === "timeline"
      ? sorters.timeline.apply(connections, sort, capture.processes) : connections,
    lookups: sort && view === "dns" ? sorters.dns.apply(lookups, sort, capture.processes) : lookups,
  }), [connections, lookups, version, view, sort]);

  const inView = <T extends Connection | Lookup>(row: T | undefined) =>
    (row && (!chosen || chosen.has(row.process))
      && (!filter || filter.rows.matches(row, capture.processes.get(row.process))) ? row : undefined);
  // The row stays selected, and its details open, when a button hides it.
  const connection = view === "timeline" && selected.timeline !== undefined
    ? inView(capture.connections.get(selected.timeline)) : undefined;
  const lookup = view === "dns" && selected.dns !== undefined
    ? inView(capture.lookups.get(selected.dns)) : undefined;
  const row = connection ?? lookup;

  const choose = (id: number | undefined) => {
    setOnly(id);
    if (id !== undefined) setDetails(true);
  };
  const applyFilter = (text: string) => setFilter(text ? { text, rows: new Filter(text) } : undefined);
  const filterItems = (field: string, values: string[]): Item[] =>
    ([["Show only", "=="], ["Exclude", "!="]] as const).flatMap(([label, operator]) => values.map((v) => {
      const code = clause(field, operator, v);
      return { label, code, run: () => applyFilter(narrow(filter?.text ?? "", code)) };
    }));
  const processItems = (p: Process | undefined): Item[] => (p ? [false, true].map((family) => ({
    label: family ? "Show only this process and its child processes" : `Show only this process, PID ${p.pid}`,
    run: () => {
      choose(p.id);
      setChildren(family);
    },
  })) : []);
  const valuesOf = (r: Connection | Lookup) => {
    const p = capture.processes.get(r.process);
    return "query" in r ? lookupCells(r, p) : cells(r, p);
  };
  /** On its own, a copied time has no column header to give its offset. */
  const copied = (r: Connection | Lookup) => [fullTime(r.time), ...valuesOf(r).slice(1)];
  const isUnsafe = (column: number) => UNSAFE.includes(FIELDS[view][column] ?? "");
  const copyShown = () => {
    const [name, ...names] = view === "timeline" ? COLUMNS : LOOKUP_COLUMNS;
    const list: (Connection | Lookup)[] = ordered[view === "timeline" ? "connections" : "lookups"];
    copyText([`${name} (${offset(list.at(-1)?.time ?? Date.now())})\t${names.join("\t")}`,
      ...list.map((r) => pasteable(valuesOf(r)))].join("\r\n"));
  };
  const cellMenu = (row: Connection | Lookup, column: number, at: Point) => {
    const p = capture.processes.get(row.process);
    const all = copied(row);
    const text = all[column];
    const shown = ordered[view === "timeline" ? "connections" : "lookups"].length;
    const field = FIELDS[view][column];
    const values = field === "answer" && "query" in row
      ? [...new Set(row.answers.map((a) => visible(a.value)))].slice(0, MOST) : [text];
    const kind = KINDS[view];
    const has = capture.bookmarks[kind].has(row.id);
    setMenu({ at, groups: [
      [{ label: has ? "Remove bookmark" : "Bookmark", run: () => {
        setBookmark(kind, row.id, has ? null : "");
        setDetails(true);
      } }],
      field ? filterItems(field, values) : [],
      field === "process" || field === "pid" ? processItems(p) : [],
      copyItems(text, isUnsafe(column)),
      [
        { label: "Copy row", code: "Ctrl+Shift+C", run: () => copyText(pasteable(all)) },
        { label: "Copy row safely", run: () => copyText(pasteable(all.map((t, i) => (isUnsafe(i) ? defang(t) : t)))) },
        ...(shown > 1 ? [{ label: `Copy all ${number(shown)} rows shown, with column names`, run: copyShown }] : []),
      ],
    ] });
  };
  const treeMenu = (p: Process, at: Point) => {
    const name = visible(p.name);
    const [, exclude] = filterItems("process", [name]);
    const [, excludePid] = filterItems("pid", [String(p.pid)]);
    setMenu({ at, groups: [processItems(p), [exclude, excludePid], copyItems(name, false)] });
  };

  const grid = {
    capture, ownPid, onMenu: cellMenu, sort,
    onSort: (column: number) => setSorts((s) => ({ ...s, [view]: nextSort(s[view], column) })),
    // The newest row is only at the end in the order of events.
    follow: follow && !sort,
    onFollow: (f: boolean) => { if (!sort) setFollow(f); },
    selected: row?.id,
    onSelect: (id: number) => {
      setSelected((s) => ({ ...s, [view]: id }));
      setFollow(false);
      setDetails(true);
    },
  };
  const narrowed = !!filter || marked || (view === "timeline" && scope !== "all");
  const nothing = (what: string) => {
    if (narrowed && ofProcess[view] > 0) {
      return marked ? `No bookmarked ${what} to show.` : `No ${what} match the ${filter ? "filter" : "chosen scope"}.`;
    }
    if (process && total[view] > 0) return `No ${what} by this process.`;
    if (status?.file) return `This capture has no ${what}.`;
    return active ? `Waiting for ${what}…` : `No ${what} yet. Press Start to capture, or Open for a saved capture.`;
  };
  const what = view === "timeline" ? "connection" : "DNS lookup";

  return (
    <>
      <Toolbar status={status} elevated={update?.elevated} busy={busy} active={active} side={side}
        canClear={!busy && held > 0} canSave={canSave} canOpen={canOpen}
        onSide={() => setSide(!side)} onRun={run} onDiscard={confirmFirst} />
      <FilterBar applied={filter?.text ?? ""} onApply={applyFilter} input={filterBox}
        count={`${number(matching[view])} of ${counted(total[view], what)}`} />
      {asking && (
        <ConfirmDiscard command={asking} connections={total.timeline} lookups={total.dns}
          onDiscard={() => run(asking)} onKeep={() => setAsking(undefined)} />
      )}
      {saved && <SavedNotice saved={saved} onDismiss={() => setSaved(undefined)} />}
      {status?.file && <FileBar status={status} file={status.file} />}
      {error && <ErrorNotice error={error} onDismiss={() => setError("")} />}
      <div className="body">
        {side && (
          <aside style={{ width: sideWidth }} aria-label="Processes">
            <ProcessTree capture={capture} ownPid={ownPid} selected={process?.id} onSelect={choose} onMenu={treeMenu}
              counts={(view === "timeline" ? capture.connections : capture.lookups).counts} />
            <Grip vertical label="Resize processes" size={sideWidth}
              onSize={(w) => setSideWidth(Math.min(Math.max(w, NARROWEST), window.innerWidth / 2))} />
          </aside>
        )}
        <main>
          <ViewBar view={view} onView={setView} scope={scope} onScope={setScope}
            count={narrowed && !filter ? `${number(matching[view])} of ${counted(total[view], what)}` : undefined}
            marked={marked} onMarked={() => setMarked(!marked)}
            sorted={!!sort} follow={follow} onFollow={() => setFollow(!follow)}
            paused={!!paused} active={active} onPause={() => setPaused(paused ? undefined : {
              timeline: capture.connections.all.at(-1)?.id ?? 0,
              dns: capture.lookups.all.at(-1)?.id ?? 0,
            })} />
          {paused && (
            <PausedBar active={active} newer={counted(newer[view], `newer ${what}`)}
              onResume={() => setPaused(undefined)} />
          )}
          {process && (
            <OnlyBar process={process} family={children} what={what}
              count={`${number(ofProcess[view])} of ${counted(total[view], what)}${narrowed ? ", before other filters" : ""}`}
              onFamily={() => setChildren(!children)} onAll={() => setOnly(undefined)} />
          )}
          {view === "timeline"
            ? <Timeline key="timeline" {...grid} rows={ordered.connections} empty={nothing("connections")} />
            : <Lookups key="dns" {...grid} rows={ordered.lookups} empty={nothing("DNS lookups")} />}
          {details && (row || process) && (
            <Details capture={capture} connection={connection} lookup={lookup}
              process={row ? capture.processes.get(row.process) : process}
              bookmark={row && capture.bookmarks[KINDS[view]].get(row.id)}
              onBookmark={(note) => row && setBookmark(KINDS[view], row.id, note)}
              onOnly={choose} onClose={() => setDetails(false)} />
          )}
        </main>
      </div>
      {menu && <Menu {...menu} onClose={() => setMenu(undefined)} />}
      {status && <StatusBar status={status} connections={total.timeline} lookups={total.dns} />}
    </>
  );
}
