import type { UnauthError } from "../../error.ts";
import { malformed } from "./errors.ts";
import { isToken } from "./grammar.ts";

export type KeySegment = readonly [level: string, value: string];

export function readKey(key: unknown): KeySegment[] | undefined {
  const segments: KeySegment[] = [];
  return scanKey(key, segments) ? segments : undefined;
}

export function isCanonicalKey(key: unknown): key is string {
  return scanKey(key);
}

export function assertKey(key: unknown): string {
  if (!isCanonicalKey(key)) throw keyMalformed(key);
  return key;
}

export function keyMalformed(key: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The key of the place is not canonical.", { what: "place", value: key });
}

export function levelsOf(key: string): string[] {
  const levels: string[] = [];
  for (let start = 1; start < key.length;) {
    const equals = key.indexOf("=", start);
    levels.push(key.slice(start, equals));
    const slash = key.indexOf("/", start);
    start = slash < 0 ? key.length : slash + 1;
  }
  return levels;
}

export function encodeValue(value: unknown): string {
  if (typeof value !== "string" || value === "" || LONE_SURROGATE.test(value)) {
    throw malformed("The value of a place is not usable.", { what: "value", value });
  }
  let out = "";
  for (const octet of encoder.encode(value)) {
    out += LITERAL[octet] ? String.fromCharCode(octet) : `%${HEX[octet >> 4]}${HEX[octet & 15]}`;
  }
  return out;
}

export function segmentKey(under: string, level: string, value: unknown): string {
  return `${under === "/" ? "" : under}/${level}=${encodeValue(value)}`;
}

export function chainOf(key: string): string[] {
  const chain = [key];
  let current = key;
  while (current !== "/") {
    current = current.slice(0, current.lastIndexOf("/")) || "/";
    chain.push(current);
  }
  return chain;
}

export function covers(outer: string, inner: string): boolean {
  return outer === "/" || inner === outer || inner.startsWith(`${outer}/`);
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const HEX = "0123456789ABCDEF";
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const LITERAL: readonly boolean[] = Array.from({ length: 256 }, (_, octet) =>
  /^[A-Za-z0-9\-._~!$&'()*+,;=:@]$/.test(String.fromCharCode(octet)),
);

function scanKey(key: unknown, segments?: KeySegment[]): key is string {
  if (typeof key !== "string" || !key.startsWith("/")) return false;
  if (key === "/") return true;
  for (let start = 1; start <= key.length;) {
    const slash = key.indexOf("/", start);
    const end = slash < 0 ? key.length : slash;
    const equals = key.indexOf("=", start);
    if (equals < 0 || equals > end) return false;
    const level = key.slice(start, equals);
    if (!isToken(level)) return false;
    const value = decodeValue(key.slice(equals + 1, end));
    if (value === undefined) return false;
    segments?.push([level, value]);
    start = end + 1;
  }
  return true;
}

function decodeValue(text: string): string | undefined {
  if (text === "") return undefined;
  if (!text.includes("%")) return isLiteral(text) ? text : undefined;
  const octets: number[] = [];
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code === 0x25) {
      const octet =
        upperHex(text.charCodeAt(index + 1)) * 16 + upperHex(text.charCodeAt(index + 2));
      if (!(octet >= 0) || LITERAL[octet]) return undefined;
      octets.push(octet);
      index += 2;
    } else if (code < 0x80 && LITERAL[code]) {
      octets.push(code);
    } else {
      return undefined;
    }
  }
  try {
    return decoder.decode(new Uint8Array(octets));
  } catch {
    return undefined;
  }
}

function isLiteral(text: string): boolean {
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code >= 0x80 || !LITERAL[code]) return false;
  }
  return true;
}

function upperHex(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  return Number.NaN;
}
