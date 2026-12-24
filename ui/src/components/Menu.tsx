import { useLayoutEffect, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { defang } from "../lib/format.ts";

export interface Item {
  label: string;
  /** The exact filter or text, after the label. */
  code?: string;
  run: () => void;
}
export interface Point { x: number; y: number }

/** Where to open the menu: at the mouse, or below the selected line if it was
 *  opened with the keyboard. */
export function menuPoint(e: MouseEvent): Point {
  if (e.button === 2) return { x: e.clientX, y: e.clientY };
  const line = e.currentTarget.querySelector(".cell") ?? e.currentTarget.querySelector('[aria-selected="true"]');
  const at = (line ?? e.currentTarget).getBoundingClientRect();
  return { x: at.left + 10, y: line ? at.bottom : at.top };
}

/** A right-click menu. Groups are separated by a line. */
export function Menu({ at, groups, onClose }: { at: Point; groups: Item[][]; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [before] = useState(() => document.activeElement as HTMLElement | null);
  const buttons = () => [...box.current!.querySelectorAll("button")];

  useLayoutEffect(() => {
    const b = box.current!;
    b.style.left = `${Math.max(4, Math.min(at.x, window.innerWidth - b.offsetWidth - 4))}px`;
    b.style.top = `${Math.max(4, Math.min(at.y, window.innerHeight - b.offsetHeight - 4))}px`;
    buttons()[0]?.focus();
  }, [at]);

  const close = () => {
    onClose();
    before?.focus();
  };
  const onKeyDown = (e: KeyboardEvent) => {
    const all = buttons();
    const now = all.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "Escape" || e.key === "Tab") close();
    else if (e.key === "ArrowDown") all[(now + 1) % all.length].focus();
    else if (e.key === "ArrowUp") all[(now - 1 + all.length) % all.length].focus();
    else if (e.key === "Home") all[0].focus();
    else if (e.key === "End") all[all.length - 1].focus();
    else return;
    e.preventDefault();
  };

  return (
    <div className="context" role="menu" ref={box} onKeyDown={onKeyDown}
      onContextMenu={(e) => e.preventDefault()}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) onClose(); }}>
      {groups.filter((g) => g.length > 0).map((group, i) => (
        <div role="group" key={i}>
          {group.map((item) => (
            <button key={item.label + item.code} role="menuitem" tabIndex={-1}
              onMouseEnter={(e) => e.currentTarget.focus()}
              onClick={() => { close(); item.run(); }}>
              {item.label}{item.code !== undefined && <code>{item.code}</code>}
            </button>
          ))}
        </div>
      ))}
    </div>
  );
}

/** Works without asking for clipboard permission. */
export function copyText(text: string) {
  const set = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", text);
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  document.addEventListener("copy", set, true);
  document.execCommand("copy");
  document.removeEventListener("copy", set, true);
}

/** Menu items that copy a value, and if it is `unsafe`, also without live links. */
export function copyItems(text: string, unsafe: boolean): Item[] {
  if (!text) return [];
  const items: Item[] = [{ label: "Copy", run: () => copyText(text) }];
  const safe = defang(text);
  if (unsafe && safe !== text) {
    items.push({ label: "Copy safely", code: safe.length > 60 ? `${safe.slice(0, 60)}…` : safe, run: () => copyText(safe) });
  }
  return items;
}
