import { useRef } from "react";

/** An edge that resizes a panel, with the mouse or the arrow keys. */
export function Grip({ label, vertical, size, onSize }: {
  label: string;
  /** Dragging changes the width of the panel to the left, not the height of
   *  the one below. */
  vertical?: boolean;
  size: number;
  onSize: (size: number) => void;
}) {
  const from = useRef({ at: 0, size });
  return (
    <div className={vertical ? "grip vertical" : "grip"} role="separator" tabIndex={0}
      aria-label={label} title={label} aria-valuenow={Math.round(size)}
      aria-orientation={vertical ? "vertical" : "horizontal"}
      onPointerDown={(e) => {
        e.currentTarget.setPointerCapture(e.pointerId);
        from.current = { at: vertical ? e.clientX : -e.clientY, size };
      }}
      onPointerMove={(e) => {
        if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
        onSize(from.current.size + (vertical ? e.clientX : -e.clientY) - from.current.at);
      }}
      onKeyDown={(e) => {
        if (e.key === (vertical ? "ArrowRight" : "ArrowUp")) onSize(size + 20);
        if (e.key === (vertical ? "ArrowLeft" : "ArrowDown")) onSize(size - 20);
      }} />
  );
}
