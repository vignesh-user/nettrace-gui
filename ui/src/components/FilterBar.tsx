import { useEffect, useState, type KeyboardEvent, type ReactNode, type RefObject } from "react";
import { FIELD_NAMES, problem } from "../lib/filter.ts";
import { Check, Close, Funnel } from "./icons.tsx";

/** The fields from one up to another, in the order of filter.ts. */
const fields = (first: string, next?: string) =>
  <code>{FIELD_NAMES.slice(FIELD_NAMES.indexOf(first), next ? FIELD_NAMES.indexOf(next) : undefined).join("  ")}</code>;

const HELP: [topic: string, text: ReactNode, example: string][] = [
  ["Process fields", fields("process", "domain"), "process == powershell.exe"],
  ["Name and address", fields("domain", "source_ip"), "domain contains microsoft"],
  ["Connection fields", fields("source_ip", "type"), "protocol == UDP"],
  ["DNS fields", fields("type"), "type == AAAA"],
  ["Compare", <><code>==</code> equal, <code>!=</code> not equal, <code>contains</code> part of the text. Case is ignored.</>,
    "path contains temp"],
  ["Combine", <><code>and</code>, <code>or</code>, and brackets. <code>and</code> is applied before <code>or</code>.</>,
    "pid == 1412 and (port == 80 or port == 443)"],
  ["Any text", <><code>*</code> stands for any text.</>, "domain == *.example.com"],
  ["Address range", "An address with the length of its network part.", "ip != 10.0.0.0/8"],
  ["Spaces", "Put quotes around a value with spaces.", 'user == "NT AUTHORITY\\SYSTEM"'],
  ["Blank", "Empty quotes find rows without a value.", 'domain == ""'],
  ["Either side", <><code>ip</code> and <code>port</code> match the source or the destination. <code>ip</code> also matches DNS answers.</>,
    "port == 443"],
  ["Service", "A Windows service in the process, by either of its names.", "service == Dnscache"],
  ["Scope", "external, internal or multicast", "scope == external and port != 443"],
  ["Signature", "valid, unsigned, invalid, pending or unavailable", "signature != valid"],
];

/** The filter in use, and the text being typed, which takes effect on Enter. */
export function FilterBar({ applied, count, onApply, input }: {
  applied: string;
  /** How many rows are shown, e.g. `3 of 20 connections`. */
  count: string;
  onApply: (text: string) => void;
  input: RefObject<HTMLInputElement | null>;
}) {
  const [draft, setDraft] = useState(applied);
  const [help, setHelp] = useState(false);
  useEffect(() => setDraft(applied), [applied]);

  const wrong = problem(draft);
  const changed = draft.trim() !== applied;
  const apply = () => { if (!wrong) onApply(draft.trim()); };
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Enter") apply();
    else if (e.key === "Escape") setDraft(applied);
  };

  return (
    <>
      <div className={wrong ? "filter wrong" : applied ? "filter on" : "filter"}>
        <Funnel />
        <input ref={input} className="mono" value={draft} spellCheck={false} autoComplete="off" maxLength={4000}
          aria-label="Filter" aria-invalid={!!wrong}
          placeholder="Filter, for example: process == powershell.exe and port != 443"
          onChange={(e) => setDraft(e.target.value)} onKeyDown={onKeyDown} />
        {wrong ? <span className="caution" role="status">{wrong}</span>
          : changed && <span role="status">Press Enter to apply</span>}
        {applied && <b role="status">{count}</b>}
        {changed && <button disabled={!!wrong} onClick={apply}><Check />Apply</button>}
        {applied && <button onClick={() => { setDraft(""); onApply(""); }}><Close />Clear filter</button>}
        <button aria-expanded={help} onClick={() => setHelp(!help)}>{help ? "Hide help" : "Help"}</button>
      </div>
      {help && (
        <div className="help">
          <table>
            <thead><tr><th>Topic</th><th>How it works</th><th>Example</th></tr></thead>
            <tbody>
              {HELP.map(([topic, text, example]) => (
                <tr key={topic}><th scope="row">{topic}</th><td>{text}</td><td><code>{example}</code></td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
