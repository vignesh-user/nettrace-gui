// Addresses as the core writes them: `1.2.3.4:80` or `[::1]:80`.
import type { Connection } from "../capture/types.ts";

export function split(address: string): [ip: string, port: string] {
  const colon = address.lastIndexOf(":");
  const ip = address.startsWith("[") ? address.slice(1, colon - 1) : address.slice(0, colon);
  return [ip, address.slice(colon + 1)];
}

/** The side that started the connection, or the local side if not known. */
export const source = (c: Connection) => (c.direction === "inbound" ? c.remote : c.local);
export const destination = (c: Connection) => (c.direction === "inbound" ? c.local : c.remote);

/** An address without a zone such as `%12`. */
export const withoutZone = (ip: string) => ip.replace(/%.*/, "");

/** An address as a number and its width in bits. */
export function parseIp(text: string): [value: bigint, width: number] | undefined {
  const v4 = (t: string) => {
    const n = t.split(".");
    if (n.length !== 4 || !n.every((x) => /^\d{1,3}$/.test(x) && Number(x) < 256)) return undefined;
    return n.reduce((sum, x) => sum * 256n + BigInt(x), 0n);
  };
  if (!text.includes(":")) {
    const value = v4(text);
    return value === undefined ? undefined : [value, 32];
  }
  // An IPv4 ending, as in ::ffff:1.2.3.4, stands for two groups.
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (tail) {
    const n = v4(tail[2]);
    if (n === undefined) return undefined;
    text = `${tail[1]}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const [head, rest] = halves.map((h) => (h === "" ? [] : h.split(":")));
  const missing = 8 - head.length - (rest?.length ?? 0);
  if (rest ? missing < 1 : missing !== 0) return undefined;
  const groups = [...head, ...Array(missing).fill("0"), ...(rest ?? [])];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return undefined;
  return [groups.reduce((sum, g) => sum * 65536n + BigInt(`0x${g}`), 0n), 128];
}

export type Scope = "internal" | "external" | "multicast";

/** Where an address is, going by its range alone. */
export function scope(ip: string): Scope {
  if (ip.includes(":")) {
    if (ip === "::" || ip === "::1") return "internal";
    const top = parseInt(ip.split(":")[0] || "0", 16);
    if (top >> 8 === 0xff) return "multicast";
    // Unique local (fc00::/7) and link-local (fe80::/10).
    return top >> 9 === 0x7e || top >> 6 === 0x3fa ? "internal" : "external";
  }
  const [a, b] = ip.split(".").map(Number);
  if (a >= 224) return "multicast"; // and broadcast
  const internal = a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32)
    || (a === 192 && b === 168) || (a === 169 && b === 254)
    || (a === 100 && b >= 64 && b < 128); // carrier NAT
  return internal ? "internal" : "external";
}

const scopes = new WeakMap<Connection, Scope>();

/** Where the remote side is. Remembered, since it is asked for every row. */
export function remoteScope(c: Connection): Scope {
  let s = scopes.get(c);
  if (!s) scopes.set(c, s = scope(split(c.remote)[0]));
  return s;
}

/** Between two programs on this computer, through one of its own addresses. */
export const toItself = (c: Connection) => split(c.local)[0] === split(c.remote)[0];
