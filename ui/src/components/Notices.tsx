// The lines that appear above the tables when there is something to say.
import type { Discarding, Process, Saved, Status } from "../capture/types.ts";
import { counted, fullTime, visible } from "../lib/format.ts";
import { Bin, Check, Close, Copy, Folder, Funnel, Pause, Warning } from "./icons.tsx";
import { copyText } from "./Menu.tsx";

const DISCARD: Record<Discarding, string> = {
  start_capture: "Start a new capture and discard",
  clear_capture: "Discard",
  open_capture: "Open another capture and discard",
};

/** Asks before something unsaved is lost. */
export function ConfirmDiscard({ command, connections, lookups, onDiscard, onKeep }: {
  command: Discarding;
  connections: number;
  lookups: number;
  onDiscard: () => void;
  onKeep: () => void;
}) {
  return (
    <div className="notice discard" role="alertdialog" aria-label="Confirm">
      <Warning />
      <span>
        {DISCARD[command]}{" "}
        {counted(connections, "connection")} and {counted(lookups, "DNS lookup")}? Not all of it is saved, and this cannot be undone.
      </span>
      <button onClick={onDiscard}><Bin />Discard</button>
      <button autoFocus onClick={onKeep}><Check />Keep</button>
    </div>
  );
}

export function SavedNotice({ saved, onDismiss }: { saved: Saved; onDismiss: () => void }) {
  return (
    <div className="notice" role="status">
      <Check />
      <span>
        Saved to <b>{visible(saved.path)}</b>. SHA-256 <span className="mono">{saved.sha256}</span>
        {saved.events && <><br />These are events for other tools. NetTrace cannot open them, so save the capture as .json too.</>}
        <br /><em>The file has full command lines, which can include passwords. Share it with care.</em>
      </span>
      <button onClick={() => copyText(saved.sha256)}><Copy />Copy hash</button>
      <button onClick={onDismiss}><Close />Dismiss</button>
    </div>
  );
}

export function ErrorNotice({ error, onDismiss }: { error: string; onDismiss: () => void }) {
  return (
    <div className="notice error" role="alert">
      <Warning />
      <span>{visible(error)}</span>
      <button onClick={onDismiss}><Close />Dismiss</button>
    </div>
  );
}

/** Says that this is not a live capture, and whether its file is intact. */
export function FileBar({ status: s, file }: { status: Status; file: NonNullable<Status["file"]> }) {
  const name = visible(file.name);
  return (
    <div className={file.check === "mismatch" ? "notice error" : "notice"} role="status">
      {file.check === "match" ? <Folder /> : <Warning />}
      <span>
        Viewing <b>{name}</b>, captured on {visible(s.host)}
        {s.analyst && ` by ${visible(s.analyst)}`}{s.started && `, ${fullTime(s.started)}`}.{" "}
        {file.check === "match" && "It matches its SHA-256 file."}
        {file.check === "missing" && <span className="caution">Its .sha256 file is missing, so changes to it cannot be noticed.</span>}
        {file.check === "mismatch" && <b>It does not match its .sha256 file: one of the two was changed or damaged.</b>}
      </span>
      <button title={file.sha256} onClick={() => copyText(file.sha256)}><Copy />Copy hash</button>
    </div>
  );
}

export function PausedBar({ active, newer, onResume }: {
  active: boolean;
  /** What is not shown, e.g. `3 newer connections`. */
  newer: string;
  onResume: () => void;
}) {
  return (
    <div className="only" role="status">
      <Pause />
      <span>
        View paused, capture {active ? "still running" : "stopped"}:{" "}
        {newer} not shown
      </span>
      <button className="link" onClick={onResume}>Resume view</button>
    </div>
  );
}

/** Always shown while the tables are limited to one process. */
export function OnlyBar({ process, family, count, what, onFamily, onAll }: {
  process: Process;
  /** Its child processes are included. */
  family: boolean;
  count: string;
  /** `connection` or `DNS lookup` */
  what: string;
  onFamily: () => void;
  onAll: () => void;
}) {
  return (
    <div className="only" role="status">
      <Funnel />
      <span>
        Showing only <b>{visible(process.name)}</b> (PID {process.pid})
        {family && " and its child processes"}:{" "}
        {count}
      </span>
      <button className="link" onClick={onFamily}>
        {family ? "Exclude child processes" : "Include child processes"}
      </button>
      <button className="link" onClick={onAll}>Show all {what}s</button>
    </div>
  );
}
