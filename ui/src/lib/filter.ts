// The filter box:  process == powershell.exe and (port == 443 or domain contains cdn)
//
// A field can have several values: `ip` is both addresses of a connection.
// `==` and `contains` are true if any of them matches, and `!=` is always the
// opposite of `==`. Case is ignored. Text is compared as it is shown, so a
// name with a hidden character is found by the code the table shows for it.
import type { Connection, Lookup, Process } from "../capture/types.ts";
import { destination, parseIp, remoteScope, source, split, withoutZone } from "./address.ts";
import { dnsResult, visible } from "./format.ts";

type Row = Connection | Lookup;
type Values = (row: Row, p: Process | undefined) => (string | null | undefined)[];

const connection = (get: (c: Connection) => string[]): Values => (row) => ("query" in row ? [] : get(row));
const lookup = (get: (l: Lookup) => string[]): Values => (row) => ("query" in row ? get(row) : []);

interface Field { kind: "text" | "number" | "ip"; values: Values }
const field = (kind: Field["kind"], values: Values): Field => ({ kind, values });

const FIELDS: Record<string, Field> = {
  process: field("text", (_, p) => [p?.name ?? "unknown"]),
  pid: field("number", (_, p) => [p && String(p.pid)]),
  service: field("text", (_, p) => p?.services.flatMap((s) => [s.name, s.display_name]) ?? []),
  user: field("text", (_, p) => [p?.user]),
  path: field("text", (_, p) => [p?.path]),
  command: field("text", (_, p) => [p?.command_line]),
  sha256: field("text", (_, p) => [p?.hash.state === "sha256" ? p.hash.value : ""]),
  signature: field("text", (_, p) => [p?.signature.state]),
  signer: field("text", (_, p) => [p && "signer" in p.signature ? p.signature.signer : ""]),
  domain: field("text", (row) => ["query" in row ? row.query : row.dns?.name]),
  ip: field("ip", (row) => ("query" in row ? row.answers.map((a) => a.value)
    : [split(row.local)[0], split(row.remote)[0]])),
  source_ip: field("ip", connection((c) => [split(source(c))[0]])),
  destination_ip: field("ip", connection((c) => [split(destination(c))[0]])),
  scope: field("text", connection((c) => [remoteScope(c)])),
  port: field("number", connection((c) => [split(c.local)[1], split(c.remote)[1]])),
  source_port: field("number", connection((c) => [split(source(c))[1]])),
  destination_port: field("number", connection((c) => [split(destination(c))[1]])),
  protocol: field("text", connection((c) => [c.protocol])),
  direction: field("text", connection((c) => [c.direction])),
  state: field("text", connection((c) => [c.state])),
  type: field("text", lookup((l) => [l.record_type])),
  result: field("text", lookup((l) => [dnsResult(l)])),
  answer: field("text", lookup((l) => l.answers.map((a) => a.value))),
};
export const FIELD_NAMES = Object.keys(FIELDS);

type Test = (row: Row, p: Process | undefined) => boolean;
interface Token { text: string; quoted: boolean }

const TOKEN = /\s*(?:"((?:[^"]|"")*)"|(==|!=|[()])|((?:(?!==|!=)[^\s"()])+)|(\S))/y;

function tokens(text: string): Token[] {
  const found: Token[] = [];
  const all = text.trimEnd();
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < all.length) {
    const [, quoted, symbol, word] = TOKEN.exec(all)!;
    if (quoted !== undefined) found.push({ text: quoted.replaceAll('""', '"'), quoted: true });
    else if (symbol ?? word) found.push({ text: symbol ?? word, quoted: false });
    else throw new Error("A quote is not closed");
  }
  return found;
}

/** Nesting deeper than this is a mistake, and could exhaust the stack. */
const DEEPEST = 100;

/** Throws an Error with a message for the analyst. */
function parse(text: string): Test {
  const list = tokens(text);
  let at = 0;
  let depth = 0;
  const is = (word: string) => !list[at]?.quoted && list[at]?.text.toLowerCase() === word;
  const accept = (word: string) => is(word) && ++at > 0;

  const chain = (word: string, part: () => Test, join: (tests: Test[]) => Test) => () => {
    const tests = [part()];
    while (accept(word)) tests.push(part());
    return tests.length === 1 ? tests[0] : join(tests);
  };
  const one = (): Test => {
    if (accept("(")) {
      if (++depth > DEEPEST) throw new Error("Too many brackets");
      const inside = either();
      if (!accept(")")) throw new Error("A closing bracket is missing");
      depth--;
      return inside;
    }
    return comparison();
  };
  const all = chain("and", one, (tests) => (r, p) => tests.every((t) => t(r, p)));
  const either = chain("or", all, (tests) => (r, p) => tests.some((t) => t(r, p)));

  const comparison = (): Test => {
    const name = list[at++];
    if (!name) throw new Error("A field name is expected, such as process");
    const wanted = Object.hasOwn(FIELDS, name.text.toLowerCase()) && !name.quoted
      ? FIELDS[name.text.toLowerCase()] : undefined;
    if (!wanted) throw new Error(`Unknown field: ${visible(name.text)}`);
    const operator = ["==", "!=", "contains"].find(accept);
    if (!operator) throw new Error(`After ${name.text}, one of == != contains is expected`);
    const value = list[at++];
    if (!value || (!value.quoted && /^(==|!=|[()])$/.test(value.text))) {
      throw new Error(`After ${name.text} ${operator}, a value is expected`);
    }
    const same = matcher(name.text, wanted.kind, operator, value);
    const any: Test = (r, p) => {
      const values = wanted.values(r, p);
      return values.length === 0 ? same("") : values.some((v) => same(visible(v ?? "")));
    };
    return operator === "!=" ? (r, p) => !any(r, p) : any;
  };

  const whole = either();
  if (at < list.length) throw new Error(`"and" or "or" is expected before ${visible(list[at].text)}`);
  return whole;
}

function matcher(name: string, kind: Field["kind"], operator: string, value: Token): (text: string) => boolean {
  const wanted = value.text.toLowerCase();
  if (operator === "contains") return (t) => t.toLowerCase().includes(wanted);
  if (wanted === "") return (t) => t === "";
  if (!value.quoted && wanted.includes("*")) {
    const parts = wanted.split("*");
    return (t) => glob(parts, t.toLowerCase());
  }
  if (kind === "number" && !/^\d+$/.test(wanted)) throw new Error(`${name} needs a number`);
  if (kind === "ip") {
    const inside = range(wanted);
    if (!inside) throw new Error(`${name} needs an address, such as 10.0.0.5 or 10.0.0.0/8`);
    return inside;
  }
  return (t) => t.toLowerCase() === wanted;
}

/** `parts` is the pattern split at its `*`. Takes the first place each part
 *  fits, so it cannot become slow the way a regular expression can. */
function glob(parts: string[], text: string): boolean {
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (text.length < first.length + last.length || !text.startsWith(first) || !text.endsWith(last)) return false;
  const end = text.length - last.length;
  let from = first.length;
  for (const part of parts.slice(1, -1)) {
    const i = text.indexOf(part, from);
    if (i < 0 || i + part.length > end) return false;
    from = i + part.length;
  }
  return true;
}

/** `10.0.0.0/8`, or a single address. */
function range(text: string): ((ip: string) => boolean) | undefined {
  const [ip, prefix, more] = text.split("/");
  const base = parseIp(withoutZone(ip));
  if (!base || more !== undefined) return undefined;
  const [value, width] = base;
  if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > width)) return undefined;
  const shift = BigInt(width - Number(prefix ?? width));
  return (t) => {
    const other = parseIp(withoutZone(t));
    return !!other && other[1] === width && other[0] >> shift === value >> shift;
  };
}

/** A filter that can be applied. Remembers its answer for each row until the
 *  row or its process changes, since it is asked four times a second. */
export class Filter {
  private test: Test;
  private known = new WeakMap<Row, { process: Process | undefined; matches: boolean }>();

  /** Throws an Error with a message for the analyst. */
  constructor(text: string) { this.test = parse(text); }

  matches(row: Row, process: Process | undefined): boolean {
    const k = this.known.get(row);
    if (k && k.process === process) return k.matches;
    const matches = this.test(row, process);
    this.known.set(row, { process, matches });
    return matches;
  }
}

/** What is wrong with a filter, or nothing. Blank is not wrong. */
export function problem(text: string): string {
  if (text.trim() === "") return "";
  try {
    parse(text);
    return "";
  } catch (e) {
    return (e as Error).message;
  }
}

/** One comparison, with the value quoted if it needs to be. */
export function clause(name: string, operator: "==" | "!=", value: string): string {
  const plain = /^[^\s"()*=!]+$/.test(value);
  return `${name} ${operator} ${plain ? value : `"${value.replaceAll('"', '""')}"`}`;
}

/** Narrow a filter down further. */
export function narrow(filter: string, by: string): string {
  const now = filter.trim();
  if (now === "" || now === by) return by;
  return /\sor\s/i.test(now) ? `(${now}) and ${by}` : `${now} and ${by}`;
}
