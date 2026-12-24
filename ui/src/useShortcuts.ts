import { useEffect, useRef, type RefObject } from "react";
import type { Point } from "./components/Menu.tsx";

/** Save, Open, or copy the selected row. */
export type Shortcut = "s" | "o" | "row";

/** Keys that work everywhere in the window, and the right-click outside the
 *  tables. */
export function useShortcuts(
  filter: RefObject<HTMLInputElement | null>, onKey: (key: Shortcut) => void,
  /** Right-click while text is selected, for example in the details. */
  onText: (text: string, at: Point) => void,
) {
  // The listeners are set up once, but call what was passed last.
  const latest = useRef(onKey);
  latest.current = onKey;
  const onSelection = useRef(onText);
  onSelection.current = onText;

  useEffect(() => {
    const keys = (e: KeyboardEvent) => {
      if ((e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) && !(e.target instanceof HTMLInputElement)) {
        e.preventDefault();
        document.activeElement?.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true }));
        return;
      }
      if (!e.ctrlKey || e.altKey) return;
      const key = e.key.toLowerCase();
      if (e.shiftKey) {
        if (key !== "c" || !document.activeElement?.classList.contains("table")) return;
        e.preventDefault();
        latest.current("row");
        return;
      }
      if (key === "f") filter.current?.select();
      else if (key === "s" || key === "o") {
        // A note still being typed is part of the capture.
        if (document.activeElement instanceof HTMLInputElement) document.activeElement.blur();
        if (!e.repeat) latest.current(key);
      } else return;
      // The browser's own search only sees the rows on screen.
      e.preventDefault();
    };
    const context = (e: globalThis.MouseEvent) => {
      if (e.defaultPrevented || e.target instanceof HTMLInputElement) return;
      e.preventDefault();
      const text = window.getSelection()?.toString() ?? "";
      if (text) onSelection.current(text, { x: e.clientX, y: e.clientY });
    };
    document.addEventListener("keydown", keys);
    document.addEventListener("contextmenu", context);
    return () => {
      document.removeEventListener("keydown", keys);
      document.removeEventListener("contextmenu", context);
    };
  }, []);
}
