import { useEffect, useState } from "react";
import { ConnectionTab, LookupTab, MatchTab, ProcessTab } from "./DetailsTabs.tsx";
import { Grip } from "./Grip.tsx";
import { Close, Flag } from "./icons.tsx";
import type { Capture } from "../capture/capture.ts";
import type { Bookmark, Connection, Lookup, Process } from "../capture/types.ts";
import { rawJson } from "../lib/format.ts";

type Tab = "Connection" | "DNS" | "Process" | "Raw event";

/** Least height. */
const MIN = 120;
/** As in core/src/store/saving.rs. */
const LONGEST_NOTE = 2000;
/** The panel below the table: a connection, a lookup, or only a process. */
export function Details({ capture, connection, lookup, process: p, bookmark, onBookmark, onOnly, onClose }: {
  capture: Capture;
  connection?: Connection;
  lookup?: Lookup;
  process: Process | undefined;
  bookmark: Bookmark | undefined;
  /** Mark the row or change its note. Null removes the mark. */
  onBookmark: (note: string | null) => void;
  /** Limit the tables to one process. */
  onOnly: (id: number) => void;
  onClose: () => void;
}) {
  const [chosen, setTab] = useState<Tab>("Connection");
  const [height, setHeight] = useState(260);
  const tabs: Tab[] = connection ? ["Connection", "DNS", "Process", "Raw event"]
    : lookup ? ["DNS", "Process", "Raw event"] : ["Process", "Raw event"];
  const tab = tabs.includes(chosen) ? chosen : tabs[0];
  // The icon is a number that means nothing outside this window.
  const raw = p && { ...p, icon: undefined };
  const row = connection ?? lookup;

  return (
    <section className="details" style={{ height }} aria-label="Details">
      <Grip label="Resize details" size={height}
        onSize={(h) => setHeight(Math.min(Math.max(h, MIN), window.innerHeight - 260))} />
      <div className="tabs">
        <div role="tablist" aria-label="Details">
          {tabs.map((t) => (
            <button key={t} role="tab" aria-selected={t === tab} onClick={() => setTab(t)}>{t}</button>
          ))}
        </div>
        <div className="tools">
          {row && (
            <button aria-pressed={!!bookmark} onClick={() => onBookmark(bookmark ? null : "")}>
              <Flag />{bookmark ? "Remove bookmark" : "Bookmark"}
            </button>
          )}
          <button className="plain" aria-label="Close details" title="Close details" onClick={onClose}><Close /></button>
        </div>
      </div>
      {row && bookmark && (
        <Note key={`${bookmark.kind}${bookmark.row}`} text={bookmark.note} onChange={onBookmark} />
      )}
      <div className="panel" role="tabpanel" aria-label={tab} tabIndex={0}>
        {tab === "Raw event" ? (
          <pre>{rawJson({ connection, lookup, process: raw })}</pre>
        ) : (
          <dl>
            {tab === "Connection" && connection && <ConnectionTab c={connection} p={p} capture={capture} />}
            {tab === "Process" && <ProcessTab p={p} capture={capture} onOnly={onOnly} />}
            {tab === "DNS" && connection && <MatchTab c={connection} capture={capture} />}
            {tab === "DNS" && lookup && <LookupTab l={lookup} p={p} capture={capture} />}
          </dl>
        )}
      </div>
    </section>
  );
}

/** Saved on Enter, or on leaving the field. Escape undoes. */
function Note({ text: saved, onChange }: { text: string; onChange: (note: string) => void }) {
  const [draft, setDraft] = useState(saved);
  useEffect(() => setDraft(saved), [saved]);
  const save = () => { if (draft.trim() !== saved) onChange(draft.trim()); };
  return (
    <label className="note">
      <Flag />Note
      <input value={draft} maxLength={LONGEST_NOTE} placeholder="Why this row matters" spellCheck={false}
        onChange={(e) => setDraft(e.target.value)} onBlur={save}
        onKeyDown={(e) => {
          if (e.key === "Enter") save();
          else if (e.key === "Escape") setDraft(saved);
        }} />
    </label>
  );
}
