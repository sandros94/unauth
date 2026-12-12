export interface EntryParts {
  exclude: boolean;
  kind: "pattern" | "role";
  name: string;
}

export function isToken(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  if (!TOKEN_START[value.charCodeAt(0)]) return false;
  for (let index = 1; index < value.length; index++) {
    if (!TOKEN_PART[value.charCodeAt(index)]) return false;
  }
  return true;
}

export function isRoleName(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value.charCodeAt(0) === DASH) return false;
  let digitsAlone = true;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (!NAME_PART[code]) return false;
    if (!DIGIT[code]) digitsAlone = false;
  }
  return !digitsAlone;
}

export function isPermission(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const colon = value.indexOf(":");
  return colon > 0 && isToken(value.slice(0, colon)) && isToken(value.slice(colon + 1));
}

export function isPattern(value: unknown): value is string {
  if (value === "*") return true;
  if (typeof value !== "string") return false;
  const colon = value.indexOf(":");
  if (colon < 0) return false;
  const resource = value.slice(0, colon);
  const action = value.slice(colon + 1);
  if (resource === "*") return isToken(action);
  return isToken(resource) && (action === "*" || isToken(action));
}

export function readEntry(entry: unknown): EntryParts | undefined {
  if (typeof entry !== "string") return undefined;
  const exclude = entry.startsWith("-");
  const name = exclude ? entry.slice(1) : entry;
  if (name === "*" || name.includes(":")) {
    return isPattern(name) ? { exclude, kind: "pattern", name } : undefined;
  }
  return isRoleName(name) ? { exclude, kind: "role", name } : undefined;
}

export function compareBytes(a: string, b: string): number {
  const length = Math.min(a.length, b.length);
  for (let index = 0; index < length; index++) {
    const x = a.codePointAt(index) ?? 0;
    const y = b.codePointAt(index) ?? 0;
    if (x !== y) return x < y ? -1 : 1;
    if (x > 0xffff) index++;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

export function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].toSorted(compareBytes);
}

const TOKEN_START = asciiTable(/[a-z]/);
const TOKEN_PART = asciiTable(/[a-z0-9_-]/);
const NAME_PART = asciiTable(/[A-Za-z0-9_-]/);
const DIGIT = asciiTable(/[0-9]/);
const DASH = 0x2d;

function asciiTable(allowed: RegExp): readonly boolean[] {
  return Array.from({ length: 128 }, (_, code) => allowed.test(String.fromCharCode(code)));
}
