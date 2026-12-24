import { useState } from "react";
import type { Command, Discarding, Status } from "../capture/types.ts";
import { duration, STATES } from "../lib/format.ts";
import { About } from "./About.tsx";
import { Bin, Disk, Folder, Info, Play, Side, Stop } from "./icons.tsx";
import { ThemeMenu } from "./ThemeMenu.tsx";

export function Toolbar({
  status, elevated, busy, active, canClear, canSave, canOpen, side, onSide, onRun, onDiscard,
}: {
  status: Status | undefined;
  elevated: boolean | undefined;
  busy: boolean;
  /** A capture is running. */
  active: boolean;
  canClear: boolean;
  canSave: boolean;
  canOpen: boolean;
  /** The process tree is shown. */
  side: boolean;
  onSide: () => void;
  onRun: (command: Command) => void;
  /** Asks first, if something would be lost. */
  onDiscard: (command: Discarding) => void;
}) {
  const [about, setAbout] = useState(false);
  return (
    <header>
      <button className="start" disabled={busy || !status || active}
        onClick={() => onDiscard("start_capture")}><Play />Start</button>
      <button className="stop" disabled={busy || !active}
        onClick={() => onRun("stop_capture")}><Stop />Stop</button>
      <button disabled={!canClear}
        onClick={() => onDiscard("clear_capture")}><Bin />Clear</button>
      <i className="gap" />
      <button disabled={!canSave} title="Save the whole capture, whatever is filtered (Ctrl+S)"
        onClick={() => onRun("save_capture")}><Disk />Save</button>
      <button disabled={!canOpen} title={active ? "Stop the capture first" : "Open a saved capture (Ctrl+O)"}
        onClick={() => onDiscard("open_capture")}><Folder />Open</button>
      <i className="gap" />
      <button aria-expanded={side} onClick={onSide}>
        <Side />{side ? "Hide processes" : "Show processes"}
      </button>
      <span className="end" />
      {status?.started && status.state !== "interrupted" && (
        <span className={status.state} title="Length of the capture">
          {status.file ? "Saved capture" : STATES[status.state]} <span className="mono">
            {duration((status.stopped ?? (status.file ? status.saved : null) ?? Date.now()) - status.started)}
          </span>
        </span>
      )}
      {elevated !== undefined && (elevated ? <span className="admin">Administrator</span>
        : <span className="caution" title="Restart NetTrace as Administrator to capture">Not Administrator</span>)}
      <ThemeMenu />
      <button aria-label="About NetTrace" title="About NetTrace" onClick={() => setAbout(true)}><Info /></button>
      {about && <About onClose={() => setAbout(false)} />}
    </header>
  );
}
