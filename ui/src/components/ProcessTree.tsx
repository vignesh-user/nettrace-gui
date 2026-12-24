import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { menuPoint, type Point } from "./Menu.tsx";
import { OwnTag, ProcessIcon } from "./ProcessParts.tsx";
import type { Capture } from "../capture/capture.ts";
import { tree } from "../capture/tree.ts";
import type { Process } from "../capture/types.ts";
import { counted, number, serviceNames, visible } from "../lib/format.ts";

/** Set in style.css. */
const ROW = 24;
const INDENT = 14;
/** Deeper levels are not indented further, so names stay readable. */
const DEEPEST = 10;

/** The panel on the left. Choosing a process limits the tables to it. */
export function ProcessTree({ capture, counts, ownPid, selected, onSelect, onMenu }: {
  capture: Capture;
  /** Rows per process in the current view. */
  counts: Map<number, number>;
  ownPid: number;
  selected: number | undefined;
  onSelect: (id: number | undefined) => void;
  onMenu: (process: Process, at: Point) => void;
}) {
  const [all, setAll] = useState(false);
  const [closed, setClosed] = useState<Set<number>>(new Set());
  const box = useRef<HTMLDivElement>(null);
  const nodes = tree(capture, all, closed);
  const view = useVirtualizer({
    count: nodes.length,
    getScrollElement: () => box.current,
    estimateSize: () => ROW,
    getItemKey: (i) => nodes[i].process.id,
    overscan: 10,
  });

  const toggle = (id: number) => {
    const next = new Set(closed);
    if (!next.delete(id)) next.add(id);
    setClosed(next);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const now = nodes.findIndex((n) => n.process.id === selected);
    const node = nodes[now];
    const go = (i: number) => {
      if (!nodes[i]) return;
      onSelect(nodes[i].process.id);
      view.scrollToIndex(i);
    };
    switch (e.key) {
      case "ArrowDown": go(now + 1); break;
      case "ArrowUp": go(now < 0 ? nodes.length - 1 : now - 1); break;
      case "Home": go(0); break;
      case "End": go(nodes.length - 1); break;
      case "Escape": onSelect(undefined); break;
      case "ArrowRight":
        if (node?.hasChildren) { if (node.open) go(now + 1); else toggle(node.process.id); }
        break;
      case "ArrowLeft":
        if (node?.hasChildren && node.open) toggle(node.process.id);
        else if (node) go(nodes.findIndex((n) => n.process.id === node.process.parent));
        break;
      default: return;
    }
    e.preventDefault();
  };

  const onContextMenu = (e: MouseEvent) => {
    e.preventDefault();
    const line = (e.target as Element).closest("[role=treeitem]");
    if (!line && e.button === 2) return;
    const id = line ? Number(line.getAttribute("data-id")) : selected;
    const p = id === undefined ? undefined : capture.processes.get(id);
    if (p) onMenu(p, menuPoint(e));
  };

  return (
    <>
      <div className="side-head">
        <b>Processes</b>
        <button className="link" onClick={() => setAll(!all)}
          title={all ? "Show only processes with connections or DNS lookups, and their parents"
            : "Also show processes without network activity"}>
          {all ? "Active only" : "Show all"}
        </button>
      </div>
      <div className="tree" ref={box} role="tree" aria-label="Processes" tabIndex={0} onKeyDown={onKeyDown}
        onContextMenu={onContextMenu}>
        {nodes.length === 0 && <p className="empty">No network activity yet</p>}
        <div role="presentation" style={{ height: view.getTotalSize() }}>
          {view.getVirtualItems().map((item) => {
            const { process: p, depth, hasChildren, open } = nodes[item.index];
            const connections = capture.connections.counts.get(p.id) ?? 0;
            const lookups = capture.lookups.counts.get(p.id) ?? 0;
            const count = counts.get(p.id);
            const name = visible(p.name);
            const services = serviceNames(p);
            return (
              <div key={item.key} data-id={p.id} role="treeitem" aria-level={depth + 1} aria-selected={p.id === selected}
                aria-expanded={hasChildren ? open : undefined}
                className={p.exit_time === null ? "node" : "node exited"}
                title={`${name} (PID ${p.pid})${p.exit_time === null ? "" : ", exited"}\n${p.path ? `${visible(p.path)}\n` : ""}`
                  + (services && `Services: ${services}\n`)
                  + `${counted(connections, "connection")}, ${counted(lookups, "DNS lookup")}`}
                style={{ transform: `translateY(${item.start}px)`, paddingLeft: 4 + Math.min(depth, DEEPEST) * INDENT }}
                onClick={() => onSelect(p.id === selected ? undefined : p.id)}>
                <i className={open ? "twist open" : "twist"} hidden={!hasChildren}
                  onClick={(e) => { e.stopPropagation(); toggle(p.id); }} />
                <ProcessIcon capture={capture} process={p} />
                <span className="text">{name}</span>
                <em>{p.pid}{p.exit_time !== null && " exited"}</em>
                {services && <em className="services">{services}</em>}
                <OwnTag capture={capture} process={p} ownPid={ownPid} />
                {count && <span className="count">{number(count)}</span>}
              </div>
            );
          })}
        </div>
      </div>
    </>
  );
}
