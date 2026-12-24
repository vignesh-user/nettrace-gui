import { useVirtualizer } from "@tanstack/react-virtual";
import {
  useEffect, useLayoutEffect, useRef, useState,
  type CSSProperties, type KeyboardEvent, type MouseEvent, type PointerEvent, type ReactNode,
} from "react";
import { menuPoint, type Point } from "./Menu.tsx";
import { position } from "../capture/capture.ts";
import type { Sort } from "../lib/sort.ts";

/** Heights set in style.css. */
const ROW = 24;
const HEAD = 30;
const NARROWEST = 40;

export interface Column {
  name: string;
  /** Small text after the name. */
  note?: string;
  /** Least width in pixels. */
  min: number;
  /** Share of the space left over. */
  grow?: number;
  mono?: boolean;
}

/** What a cell shows besides its text. */
export interface Extras { before?: ReactNode; after?: ReactNode; title?: string }

interface Props<T> {
  /** Also the key under which widths and scroll position are remembered. */
  label: string;
  columns: Column[];
  rows: T[];
  text: (row: T) => string[];
  extras: (row: T, column: number, text: string[]) => Extras;
  dim?: (row: T) => boolean;
  selected: number | undefined;
  onSelect: (id: number) => void;
  /** Right-click on a cell, or the menu key. */
  onMenu: (row: T, column: number, at: Point) => void;
  /** Undefined: by rising id. */
  sort: Sort | undefined;
  /** Click on a column name. */
  onSort: (column: number) => void;
  /** Stay at the newest row. */
  follow: boolean;
  onFollow: (follow: boolean) => void;
  empty: string;
}

/** For the life of the window, so that switching tabs loses nothing. */
const remembered = new Map<string, { widths?: number[]; top: number; column: number }>();

/** A table of rows. Only the rows on screen exist in the page,
 *  so its size does not matter. */
export function Grid<T extends { id: number }>(props: Props<T>) {
  const { label, columns, rows, text, extras, dim, selected, onSelect, onMenu, sort, onSort, follow, onFollow, empty } = props;
  const [memory] = useState(() => {
    const m = remembered.get(label) ?? { top: 0, column: 0 };
    remembered.set(label, m);
    return m;
  });
  const [widths, setWidths] = useState(memory.widths);
  /** The cell that Ctrl+C copies, in the selected row. */
  const [column, setColumn] = useState(memory.column);
  memory.widths = widths;
  memory.column = column;

  const box = useRef<HTMLDivElement>(null);
  /** Bring the selected row back if the details panel opens over it. */
  const reveal = useRef(false);
  const view = useVirtualizer({
    count: rows.length,
    getScrollElement: () => box.current,
    estimateSize: () => ROW,
    scrollMargin: HEAD,
    // Keep rows clear of the fixed header when scrolling to them.
    scrollPaddingStart: HEAD,
    overscan: 10,
  });
  const height = view.scrollRect?.height;
  const newest = rows.at(-1)?.id;

  const find = () => {
    if (selected === undefined) return -1;
    return indexOf(selected);
  };
  const indexOf = (id: number) => {
    if (sort) return rows.findIndex((r) => r.id === id);
    const i = position(rows, id);
    return rows[i]?.id === id ? i : -1;
  };

  useLayoutEffect(() => {
    if (!follow) box.current!.scrollTop = memory.top;
  }, []);
  useLayoutEffect(() => {
    const b = box.current!;
    if (follow) b.scrollTop = b.scrollHeight;
  }, [newest, follow, height]);
  // Rows can come and go above the ones on screen. Hold the selected row still if
  // it is on screen, or else the top one. At the very top, show what comes in.
  const held = useRef<{ id: number; index: number; sort: Sort | undefined }>(undefined);
  useLayoutEffect(() => {
    const b = box.current!;
    const before = held.current;
    if (before && before.sort !== sort) {
      if (!follow) b.scrollTop = 0;
    } else if (before && !follow) {
      const now = indexOf(before.id);
      if (now >= 0 && now !== before.index) b.scrollTop += (now - before.index) * ROW;
    }
    hold();
  });
  const hold = () => {
    const b = box.current!;
    const top = Math.floor(b.scrollTop / ROW);
    const chosen = find();
    const visible = chosen >= top && (chosen + 1) * ROW <= b.scrollTop + b.clientHeight - HEAD;
    const index = visible ? chosen : b.scrollTop > 0 ? top : -1;
    held.current = { id: rows[index]?.id ?? -1, index, sort };
  };
  useEffect(() => {
    const i = find();
    if (!follow && reveal.current && i >= 0) view.scrollToIndex(i);
    reveal.current = false;
  }, [height]);

  // The browser sends "copy" to wherever its text selection is, not to the
  // focused element, so listen on the whole page.
  useEffect(() => {
    const copy = (e: ClipboardEvent) => {
      const i = find();
      if (i < 0 || document.activeElement !== box.current) return;
      e.clipboardData?.setData("text/plain", text(rows[i])[column]);
      e.preventDefault();
    };
    document.addEventListener("copy", copy);
    return () => document.removeEventListener("copy", copy);
  });

  const onScroll = () => {
    const b = box.current!;
    memory.top = b.scrollTop;
    hold();
    const atEnd = b.scrollHeight - b.scrollTop - b.clientHeight < ROW;
    if (atEnd !== follow) onFollow(atEnd);
  };

  const select = (i: number) => {
    reveal.current = true;
    onSelect(rows[i].id);
    // Otherwise new rows would push the selected one out of sight.
    if (follow) onFollow(false);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      const next = column + (e.key === "ArrowRight" ? 1 : -1);
      setColumn(Math.min(Math.max(next, 0), columns.length - 1));
      return;
    }
    const last = rows.length - 1;
    const page = Math.max(1, Math.floor(((height ?? 0) - HEAD) / ROW) - 1);
    const now = find();
    const to = {
      ArrowDown: now + 1, ArrowUp: now - 1, PageDown: now + page, PageUp: now - page, Home: 0, End: last,
    }[e.key];
    if (to === undefined || last < 0) return;
    e.preventDefault();
    const next = now < 0 && e.key !== "Home" ? last : Math.min(Math.max(to, 0), last);
    select(next);
    view.scrollToIndex(next);
  };

  const onClick = (e: MouseEvent, i: number) => {
    const cell = (e.target as Element).closest("[role=gridcell]");
    if (cell) setColumn(Number(cell.getAttribute("aria-colindex")) - 1);
    select(i);
  };

  const onContextMenu = (e: MouseEvent) => {
    e.preventDefault();
    const cell = (e.target as Element).closest("[role=gridcell]");
    // From the keyboard it is sent to the table, for the cell chosen there.
    if (!cell && e.button === 2) return;
    const i = cell ? Number(cell.parentElement!.getAttribute("aria-rowindex")) - 2 : find();
    if (!rows[i]) return;
    const c = cell ? Number(cell.getAttribute("aria-colindex")) - 1 : column;
    const at = menuPoint(e);
    if (cell) {
      setColumn(c);
      select(i);
    }
    onMenu(rows[i], c, at);
  };

  const style = {
    "--columns": columns.map((c, i) => (widths
      ? i === columns.length - 1 ? `minmax(${widths[i]}px, 1fr)` : `${widths[i]}px`
      : `minmax(${c.min}px, ${c.grow ? `${c.grow}fr` : `${c.min}px`})`)).join(" "),
    "--width": `${columns.reduce((sum, c, i) => sum + (widths?.[i] ?? c.min), 0)}px`,
  } as CSSProperties;
  const classes = columns.map((c) => (c.mono ? "mono" : ""));
  /** Also marks the order of events, which is by the first column. */
  const direction = (i: number) => (i !== (sort?.column ?? 0) ? undefined
    : sort?.descending ? "descending" : "ascending");

  return (
    <div className="table" ref={box} style={style} onScroll={onScroll} onKeyDown={onKeyDown}
      onContextMenu={onContextMenu}
      onWheel={() => { reveal.current = false; }} tabIndex={0}
      role="grid" aria-label={label} aria-rowcount={rows.length + 1} aria-colcount={columns.length}>
      <div className="row head" role="row" aria-rowindex={1}>
        {columns.map((c, i) => (
          <span key={c.name} role="columnheader" aria-sort={direction(i)}>
            <button title={`Sort by ${c.name}`} onClick={() => onSort(i)}
              // Keep the keyboard in the table.
              onMouseDown={(e) => { e.preventDefault(); box.current?.focus(); }}>
              <span className="text">{c.name}{c.note && <small> {c.note}</small>}</span>
              {direction(i) && <i className={`arrow ${direction(i)}`} />}
            </button>
            <ColumnGrip index={i} widths={widths} onWidths={setWidths} />
          </span>
        ))}
      </div>
      {rows.length === 0 && <p className="empty">{empty}</p>}
      <div className="rows" role="rowgroup" style={{ height: view.getTotalSize() }}>
        {view.getVirtualItems().map((item) => {
          const row = rows[item.index];
          const isSelected = row.id === selected;
          const values = text(row);
          return (
            <div key={row.id} role="row" aria-rowindex={item.index + 2} aria-selected={isSelected}
              className={dim?.(row) ? "row old" : "row"} onClick={(e) => onClick(e, item.index)}
              style={{ transform: `translateY(${item.start - HEAD}px)` }}>
              {values.map((t, i) => {
                const x = extras(row, i, values);
                return (
                  <span key={i} role="gridcell" aria-colindex={i + 1} title={x.title ?? t}
                    className={isSelected && i === column ? `${classes[i]} cell` : classes[i]}>
                    {x.before}<span className="text">{t}</span>{x.after}
                  </span>
                );
              })}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** The right edge of a column heading. */
function ColumnGrip({ index, widths, onWidths }: {
  index: number;
  widths: number[] | undefined;
  onWidths: (widths: number[] | undefined) => void;
}) {
  const from = useRef({ x: 0, widths: [] as number[] });
  const down = (e: PointerEvent<HTMLElement>) => {
    e.currentTarget.setPointerCapture(e.pointerId);
    const heads = [...e.currentTarget.closest(".head")!.children] as HTMLElement[];
    from.current = { x: e.clientX, widths: heads.map((h) => h.offsetWidth) };
  };
  const move = (e: PointerEvent<HTMLElement>) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
    const { x, widths: before } = from.current;
    if (!widths && e.clientX === x) return;
    onWidths(before.map((w, i) => (i === index ? Math.max(NARROWEST, w + e.clientX - x) : w)));
  };
  return (
    <i className="edge" title="Drag to resize, double-click to reset all columns"
      onPointerDown={down} onPointerMove={move} onDoubleClick={() => onWidths(undefined)} />
  );
}
