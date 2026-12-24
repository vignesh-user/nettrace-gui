// What the tabs of the details panel say, one field per line.
import { useMemo, useState, type ReactNode } from "react";
import { copyText } from "./Menu.tsx";
import { Services } from "./ProcessParts.tsx";
import { asksDnsItself, type Capture } from "../capture/capture.ts";
import type { Connection, Lookup, Process } from "../capture/types.ts";
import { destination, remoteScope, source, split, toItself, withoutZone } from "../lib/address.ts";
import { commandParts, counted, dnsResult, fullTime, number, visible } from "../lib/format.ts";

const DIRECTIONS = {
  outbound: "Outbound: started by this computer",
  inbound: "Inbound: started by the remote host",
  unknown: "Direction unknown: already open when the capture started",
};
const STATES = { open: "Open", closed: "Closed", stateless: "Not applicable to UDP" };
/** Longest list shown in a field. */
const LONGEST = 100;
/** What is shown of a long command line at first: lines, and characters of each. */
const FEW = 6;
const SHORT = 500;

function Field({ name, mono, children }: { name: string; mono?: boolean; children: ReactNode }) {
  return <><dt>{name}</dt><dd className={mono ? "mono" : ""}>{children}</dd></>;
}

const NONE = <em>Not available</em>;
/** A detail Windows gives, or why it is not there. */
const detail = (p: Process, name: "path" | "user") => p[name] ? visible(p[name]) : absent(p, name);
const absent = (p: Process, name: string) =>
  p.missing[name] ? <em>Not available: {visible(p.missing[name])}</em> : NONE;
const label = (p: Process | undefined) => (p ? `${visible(p.name)} (PID ${p.pid})` : "unknown process");

/** One line per option. Whatever is left out at first is counted, since an
 *  attacker chooses the text and could put something at its end. */
function Command({ text }: { text: string }) {
  const [all, setAll] = useState(false);
  const parts = useMemo(() => commandParts(text), [text]);
  const long = parts.length > FEW || parts.some((t) => t.length > SHORT);
  return (
    <>
      {(all ? parts : parts.slice(0, FEW)).map((t, i) => (
        <div key={i}>{visible(all ? t : t.slice(0, SHORT))}{!all && t.length > SHORT && <em>…</em>}</div>
      ))}
      <div className="more">
        {long && (
          <button className="link" onClick={() => setAll(!all)}>
            {all ? "Show less" : `Show all ${counted(parts.length, "line")}, ${counted(text.length, "character")}`}
          </button>
        )}
        <button className="link" onClick={() => copyText(visible(text))}>Copy command line</button>
      </div>
    </>
  );
}

/** One line per item, up to a limit that is stated. */
function List<T>({ items, line, none }: { items: T[]; line: (item: T) => ReactNode; none: string }) {
  if (items.length === 0) return <em>{none}</em>;
  return (
    <>
      {items.slice(0, LONGEST).map((item, i) => <div key={i}>{line(item)}</div>)}
      {items.length > LONGEST && <em>and {number(items.length - LONGEST)} more</em>}
    </>
  );
}

export function ConnectionTab({ c, p, capture }: { c: Connection; p: Process | undefined; capture: Capture }) {
  const udp = c.protocol === "UDP";
  return (
    <>
      <Field name="Process">{label(p)} <Services process={p} /></Field>
      <Field name="Direction">{DIRECTIONS[c.direction]}</Field>
      <Field name="Protocol">{c.protocol}</Field>
      <Field name="State">{STATES[c.state]}</Field>
      <Field name="Domain name">
        {c.dns ? visible(c.dns.name) : <em>{noName(c, p, capture, "No matching lookup seen")}</em>}
        {c.dns && !c.dns.same_process && <em> Looked up by a different process</em>}
      </Field>
      <Field name="Source" mono>{source(c)}</Field>
      <Field name="Destination" mono>{destination(c)}</Field>
      <Field name="Remote address">{SCOPE_TEXT[remoteScope(c)]}</Field>
      <Field name={c.existed_at_start ? "Open since before" : "Started"} mono>{fullTime(c.time)}</Field>
      {c.end_time !== null && (
        <Field name={udp ? "Latest datagram" : "Ended"} mono>{fullTime(c.end_time)}</Field>
      )}
      {udp && <Field name="Datagrams sent">{number(c.datagrams)}</Field>}
    </>
  );
}

/** Why the domain name is blank. Saved files say the same: see complete.rs. */
function noName(c: Connection, p: Process | undefined, capture: Capture, otherwise: string): string {
  if (toItself(c)) return "Not shown, because this is the computer's own address";
  if (asksDnsItself(capture, p)) {
    return "Not known. This program contacts DNS servers directly, and Windows does not record those lookups";
  }
  return otherwise;
}

const SCOPE_TEXT = {
  external: "External (public address)",
  internal: "Internal (private, loopback or link-local address)",
  multicast: "Multicast or broadcast",
};

function SignatureText({ s }: { s: Process["signature"] }) {
  switch (s.state) {
    case "pending": return <em>Checking…</em>;
    case "unsigned": return "Not signed";
    case "unavailable": return <em>Not available: {visible(s.reason)}</em>;
    case "invalid":
      return (
        <>
          <span className="caution">Not valid: {visible(s.reason)}</span>
          {s.signer && <em> Claims to be signed by {visible(s.signer)}</em>}
        </>
      );
    case "valid":
      return (
        <>
          Valid, signed by <b>{visible(s.signer)}</b>{" "}
          <em>
            issued by {visible(s.issuer)}{s.catalog && ", through a Windows catalog"}.
            Revocation not checked
          </em>
        </>
      );
  }
}

export function ProcessTab({ p, capture, onOnly }: {
  p: Process | undefined;
  capture: Capture;
  onOnly: (id: number) => void;
}) {
  if (!p) return <Field name="Process">{NONE}</Field>;
  const chain = capture.ancestry(p);
  const oldest = chain[0];
  const ports = capture.listeners.filter((l) => l.process === p.id);
  return (
    <>
      <Field name="Name">{label(p)}</Field>
      <Field name="Ancestry">
        {oldest.parent === null && oldest.parent_pid
          ? <em>PID {oldest.parent_pid}, no longer running, name not known › </em> : null}
        {chain.map((a, i) => (
          <span key={a.id}>{i > 0 && " › "}{a === p ? <b>{label(a)}</b> : label(a)}</span>
        ))}
      </Field>
      <Field name="Command line" mono>
        {p.command_line ? <Command key={p.id} text={p.command_line} /> : absent(p, "command_line")}
      </Field>
      {p.services.length > 0 && (
        <Field name="Services">
          <List items={p.services} none="" line={(s) => <>{visible(s.name)} <em>{visible(s.display_name)}</em></>} />
        </Field>
      )}
      <Field name="User">{detail(p, "user")}</Field>
      <Field name="Path" mono>{detail(p, "path")}</Field>
      <Field name="SHA-256" mono>
        {p.hash.state === "sha256" ? p.hash.value
          : p.hash.state === "pending" ? <em>Calculating…</em>
          : <em>Not available: {visible(p.hash.value)}</em>}
      </Field>
      <Field name="Signature"><SignatureText s={p.signature} /></Field>
      <Field name="Started" mono>{p.start_time === null ? absent(p, "start_time") : fullTime(p.start_time)}</Field>
      <Field name="Exited" mono>{p.exit_time === null ? <em>No exit seen</em> : fullTime(p.exit_time)}</Field>
      <Field name="Listening ports">
        <List items={ports} none="None when the capture started"
          line={(l) => <><span className="mono">{l.local}</span> {l.protocol}</>} />
        {ports.length > 0 && <em>When the capture started</em>}
      </Field>
      <Field name="Activity">
        {counted(capture.connections.counts.get(p.id) ?? 0, "connection")},{" "}
        {counted(capture.lookups.counts.get(p.id) ?? 0, "DNS lookup")}{" "}
        <button className="link" onClick={() => onOnly(p.id)}>Show only this process</button>
      </Field>
    </>
  );
}

const answers = (l: Lookup) => (
  <List items={l.answers} none="None"
    line={(a) => <>{visible(a.value)} {a.record_type && <em>{visible(a.record_type)}</em>}</>} />
);

/** The names behind a connection's remote address. */
export function MatchTab({ c, capture }: { c: Connection; capture: Capture }) {
  const ip = withoutZone(split(c.remote)[0]);
  const newest = capture.lookups.all.at(-1)?.id;
  const found = useMemo(() => capture.lookupsOf(ip), [capture.lookups, ip, newest]);
  const match = c.dns ? capture.lookups.get(c.dns.lookup) : undefined;
  const others = found.filter((l) => l !== match);
  return (
    <>
      <Field name="Domain name">
        {c.dns ? visible(c.dns.name)
          : <em>{noName(c, capture.processes.get(c.process), capture, `No lookup before this connection returned ${ip}`)}</em>}
        {c.dns && !c.dns.same_process && <em> Looked up by a different process</em>}
      </Field>
      {match && (
        <>
          <Field name="Requested by">{label(capture.processes.get(match.process))}</Field>
          <Field name="Looked up" mono>{fullTime(match.time)}</Field>
          <Field name="Type">{visible(match.record_type)}</Field>
          <Field name="Answers" mono>{answers(match)}</Field>
        </>
      )}
      {c.dns && !match && <Field name="Lookup"><em>Removed to limit memory use</em></Field>}
      <Field name="Other lookups">
        <List items={others} none={`None returned ${ip}`}
          line={(l) => <>{visible(l.query)} <em>{fullTime(l.time)}, {label(capture.processes.get(l.process))}</em></>} />
      </Field>
    </>
  );
}

export function LookupTab({ l, p, capture }: { l: Lookup; p: Process | undefined; capture: Capture }) {
  const used = capture.connections.all.filter((c) => c.dns?.lookup === l.id);
  return (
    <>
      <Field name="Domain name">{visible(l.query)}</Field>
      <Field name="Requested by">{label(p)} <Services process={p} /></Field>
      <Field name="Looked up" mono>{fullTime(l.time)}</Field>
      <Field name="Type">{visible(l.record_type)}</Field>
      <Field name="Result">{dnsResult(l)} <em>status {l.status}</em></Field>
      <Field name="Answers" mono>{answers(l)}</Field>
      <Field name="Connections">
        <List items={used} none="None seen that used this lookup"
          line={(c) => <><span className="mono">{c.remote}</span> {c.protocol} <em>{fullTime(c.time)}, {label(capture.processes.get(c.process))}</em></>} />
      </Field>
    </>
  );
}
