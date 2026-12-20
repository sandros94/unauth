import { describe, expect, it } from "vitest";
import {
  isPattern,
  isPermission,
  isRoleName,
  isWord,
  readRoleEntry,
} from "../../../src/z/_internal/vocabulary.ts";

describe("isWord", () => {
  it.each(["r", "r0", "r-a_b2"])('accepts "%s"', (word) => {
    expect(isWord(word)).toBe(true);
  });

  it.each(["", "_r", "-r", "0r", "R", "r/a", "é", "r\n", "a b"])('refuses "%s"', (word) => {
    expect(isWord(word)).toBe(false);
  });
});

describe("isPermission", () => {
  it("accepts one pair of words", () => {
    expect(isPermission("r-a:a_b2")).toBe(true);
  });

  it.each(["r", "r:", ":a", "r:A", "r:a:b", "*", "r:*", "*:a", "*:*", "r:a\n"])(
    'refuses "%s"',
    (value) => {
      expect(isPermission(value)).toBe(false);
    },
  );
});

describe("isPattern", () => {
  it.each(["*", "r:*", "*:a", "r:a"])('matches "%s"', (value) => {
    expect(isPattern(value)).toBe(true);
    expect(isRoleName(value)).toBe(false);
  });

  it.each(["*:*", "r*:a", "r:*a", "**", "r:*:*", "*:1a", "R:*", "-r:a"])(
    'refuses "%s"',
    (value) => {
      expect(isPattern(value)).toBe(false);
    },
  );
});

describe("isRoleName", () => {
  it.each(["Role", "0-", "000X", "1_", "_", "__proto__", "constructor", "toString"])(
    'accepts "%s"',
    (name) => {
      expect(isRoleName(name)).toBe(true);
      expect(isPattern(name)).toBe(false);
    },
  );

  it.each(["", "-", "-Role", "1", "0000", "01.0", "α", "r/a", "x\n"])('refuses "%s"', (name) => {
    expect(isRoleName(name)).toBe(false);
  });
});

describe("readRoleEntry", () => {
  it.each(["X", "r:abc", "*", "*:abc", "r:*", "1-"])(
    'distinguishes "%s" and its subtraction',
    (value) => {
      expect(readRoleEntry(value)).toEqual({ value, subtract: false });
      expect(readRoleEntry(`-${value}`)).toEqual({ value, subtract: true });
    },
  );

  it.each(["--x", "-", "-123", "-*:*", "- r:a", "-r:1", "-r:"])('refuses "%s"', (entry) => {
    expect(readRoleEntry(entry)).toBeUndefined();
  });
});
