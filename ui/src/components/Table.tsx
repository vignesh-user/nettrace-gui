// The two tables: connections, and DNS lookups.
import { Grid, type Column, type Extras } from "./Grid.tsx";
import { Flag } from "./icons.tsx";
import type { Point } from "./Menu.tsx";
import { OwnTag, ProcessIcon, Services } from "./ProcessParts.tsx";
import type { Capture } from "../capture/capture.ts";
import type { Bookmark, Connection, Lookup } from "../capture/types.ts";
import { remoteScope } from "../lib/address.ts";
import {
  cells, COLUMNS, fullTime, LOOKUP_COLUMNS, lookupCells, offset, remoteColumn, serviceNames, visible,
} from "../lib/format.ts";
import type { Sort } from "../lib/sort.ts";

const SCOPES = {
  external: "External: a public address",
  internal: "Internal: a private, loopback or link-local address",
  multicast: "Internal: multicast or broadcast",
};

type Layout = Omit<Column, "name">[];
const TIME = { min: 210, mono: true };
const PROCESS = { min: 190, grow: 1.4 };
const PID = { min: 60 };
const LAYOUT: Layout = [
  TIME, PROCESS, PID, { min: 114, grow: 2 },
  { min: 130, grow: 1, mono: true }, { min: 104 },
  { min: 160, grow: 1, mono: true }, { min: 128 }, { min: 84 },
];
const LOOKUP_LAYOUT: Layout = [
  TIME, PROCESS, PID, { min: 180, grow: 2 }, { min: 70 }, { min: 170 }, { min: 200, grow: 2.5, mono: true },
];

const named = (names: readonly string[], layout: Layout, rows: { time: number }[]): Column[] =>
  names.map((name, i) => ({
    name, ...layout[i], note: i === 0 ? `(${offset(rows.at(-1)?.time ?? Date.now())})` : undefined,
  }));

interface Props<T> {
  capture: Capture;
  ownPid: number;
  rows: T[];
  selected: number | undefined;
  onSelect: (id: number) => void;
  onMenu: (row: T, column: number, at: Point) => void;
  sort: Sort | undefined;
  onSort: (column: number) => void;
  follow: boolean;
  onFollow: (follow: boolean) => void;
  empty: string;
}

/** What stands around the name of the program. */
function aroundName(capture: Capture, ownPid: number, id: number, name: string): Extras {
  const process = capture.processes.get(id);
  return {
    title: process?.services.length ? `${name}\nServices: ${serviceNames(process)}` : name,
    before: <ProcessIcon capture={capture} process={process} />,
    after: <><Services process={process} /><OwnTag capture={capture} process={process} ownPid={ownPid} /></>,
  };
}

/** Shows that the analyst marked the row. */
function Mark({ bookmark: b }: { bookmark: Bookmark | undefined }) {
  if (!b) return null;
  return <span className="mark" title={`Bookmark${b.note && `: ${visible(b.note)}`}`}><Flag /></span>;
}

export function Timeline({ capture, ownPid, ...rest }: Props<Connection>) {
  return (
    <Grid label="Connections" columns={named(COLUMNS, LAYOUT, rest.rows)} {...rest}
      text={(c) => cells(c, capture.processes.get(c.process))}
      dim={(c) => c.existed_at_start}
      extras={(c, i, text) => {
        if (i === 0) {
          return {
            title: fullTime(c.time) + (c.existed_at_start ? "\nAlready open when the capture started" : ""),
            after: <Mark bookmark={capture.bookmarks.connection.get(c.id)} />,
          };
        }
        if (i === 1) return aroundName(capture, ownPid, c.process, text[1]);
        if (i !== remoteColumn(c)) return {};
        return { title: `${text[i]}\n${SCOPES[remoteScope(c)]}` };
      }} />
  );
}

export function Lookups({ capture, ownPid, ...rest }: Props<Lookup>) {
  return (
    <Grid label="DNS lookups" columns={named(LOOKUP_COLUMNS, LOOKUP_LAYOUT, rest.rows)} {...rest}
      text={(l) => lookupCells(l, capture.processes.get(l.process))}
      extras={(l, i, text) => {
        if (i === 0) {
          return { title: fullTime(l.time), after: <Mark bookmark={capture.bookmarks.lookup.get(l.id)} /> };
        }
        if (i === 1) return aroundName(capture, ownPid, l.process, text[1]);
        if (i === 5 && l.status !== 0) {
          return { title: `Windows DNS status ${l.status}`, before: <i className="dot" /> };
        }
        return {};
      }} />
  );
}
