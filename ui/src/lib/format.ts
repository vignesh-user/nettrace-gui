// Everything that turns captured values into text for the window.
import type { Connection, Lookup, Process } from "../capture/types.ts";
import { destination, source, split } from "./address.ts";

export const number = (n: number) => n.toLocaleString("en");
export const counted = (n: number, one: string) => `${number(n)} ${one}${n === 1 ? "" : "s"}`;

export const STATES = {
  idle: "Stopped",
  running: "Capturing",
  interrupted: "Ended by Windows or another tool",
};

/** `Dnscache, nsi`, or blank. */
export const serviceNames = (p: Process | undefined) => visible(p?.services.map((s) => s.name).join(", ") ?? "");

/** Characters that are invisible or reorder text, e.g. to make a file named
 *  `invoice` + RLO + `fdp.exe` read as `invoiceexe.pdf`. Shown as codes. */
const DECEPTIVE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

export function visible(text: string): string {
  return text.replace(DECEPTIVE, (c) =>
    `\\u{${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}}`);
}

const TIMES = ["time", "start_time", "exit_time", "end_time"];

/** JSON that stays valid and hides nothing: deceptive characters inside it
 *  become JSON's own escapes. Times are shown as everywhere in the window. */
export function rawJson(value: unknown): string {
  const readable = (name: string, v: unknown) => (typeof v === "number" && TIMES.includes(name) ? fullTime(v) : v);
  return JSON.stringify(value, readable, 2).split("\n").map((line) =>
    line.replace(DECEPTIVE, (c) => c.split("").map((unit) =>
      `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""))).join("\n");
}

/** A command line cut before each option, such as `--type` or `/c`, for
 *  reading. Joined again, the parts are the same text. Nothing is cut inside
 *  quotes, and what follows an option stays with it. */
export function commandParts(line: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let quoted = false;
  let slashes = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    // A quote after an odd number of backslashes is an ordinary character.
    if (c === '"' && slashes % 2 === 0) quoted = !quoted;
    slashes = c === "\\" ? slashes + 1 : 0;
    if (i > start && !quoted && /[-/]/.test(c) && /\s/.test(line[i - 1]) && /\S/.test(line[i + 1] ?? "")) {
      parts.push(line.slice(start, i));
      start = i;
    }
  }
  return [...parts, line.slice(start)];
}

const DNS_ERRORS: Record<number, string> = {
  1460: "Timed out",
  9001: "Format error",
  9002: "Server failure",
  9003: "Name does not exist",
  9005: "Refused by server",
  9501: "No records of this type",
  9560: "Timed out",
};

export function dnsResult(l: Lookup): string {
  if (l.status === 0) return l.answers.length > 0 ? "OK" : "OK, no answers";
  return DNS_ERRORS[l.status] ?? `Error ${l.status}`;
}

/** An address or domain that no program turns into a link, for reports. */
export const defang = (text: string) => text.replaceAll(".", "[.]").replaceAll(":", "[:]");

/** Cells as one line that a spreadsheet splits into columns. It would run
 *  text that looks like a formula, and names come from an attacker, so those
 *  get an apostrophe, which marks plain text. */
export const pasteable = (values: string[]) => values.map((t) => (/^[=+\-@]/.test(t) ? `'${t}` : t)).join("\t");

const pad = (n: number, width = 2) => String(n).padStart(width, "0");

/** The computer's offset from UTC at that moment, e.g. `UTC+05:30`. */
export function offset(time: number): string {
  const minutes = -new Date(time).getTimezoneOffset();
  const abs = Math.abs(minutes);
  return `UTC${minutes < 0 ? "-" : "+"}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** In the computer's own timezone. The time comes first, since a capture
 *  rarely spans days. Saved files have UTC in ISO 8601 instead. */
export function localTime(time: number): string {
  const d = new Date(time);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)} `
    + `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** With the offset, for wherever no column header says it. */
export const fullTime = (time: number) => `${localTime(time)} ${offset(time)}`;

/** Hours, minutes and seconds, e.g. `00:04:12`. */
export function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${pad(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`;
}

export const COLUMNS = ["Timestamp", "Process Name", "PID", "Domain Name", "Source IP",
  "Source Port", "Destination IP", "Destination Port", "Protocol"] as const;

/** One value per column. */
export function cells(c: Connection, p: Process | undefined): string[] {
  return [
    localTime(c.time),
    visible(p?.name ?? "unknown"),
    p ? String(p.pid) : "",
    visible(c.dns?.name ?? ""),
    ...split(source(c)),
    ...split(destination(c)),
    c.protocol,
  ];
}

/** The column that holds the remote address. */
export const remoteColumn = (c: Connection) => (c.direction === "inbound" ? 4 : 6);

export const LOOKUP_COLUMNS = ["Timestamp", "Process Name", "PID", "Domain Name", "Type",
  "Result", "Answers"] as const;

export function lookupCells(l: Lookup, p: Process | undefined): string[] {
  return [
    localTime(l.time),
    visible(p?.name ?? "unknown"),
    p ? String(p.pid) : "",
    visible(l.query),
    visible(l.record_type),
    dnsResult(l),
    visible(l.answers.map((a) => a.value).join(", ")),
  ];
}
