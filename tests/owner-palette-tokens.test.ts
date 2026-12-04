import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * A1-02 · Owner palette targets declared alongside the existing system.
 *
 * This node is deliberately additive: the tokens must exist at their exact brief
 * values, and no pre-existing token may change until the later migration nodes.
 * The second property is the one worth guarding — an "additive" change that
 * quietly repoints an existing token is the failure mode here.
 */

const cssPath = resolve(import.meta.dirname, "../app/globals.css");
const css = readFileSync(cssPath, "utf8");

const rootStart = css.indexOf(":root");
const rootBlock = css.slice(rootStart, css.indexOf("}", rootStart));

function readTokens(block: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const match of block.matchAll(/(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{3,8})/g)) {
    const name = match[1];
    const value = match[2];
    if (name === undefined || value === undefined) continue;
    found.set(name, value.toLowerCase());
  }
  return found;
}

const declared = readTokens(rootBlock);

/** The warm system exactly as it stood at the frozen snapshot, before A1-02. */
const FROZEN_TOKENS = new Map<string, string>([
  ["--ink", "#17211f"],
  ["--muted", "#66716d"],
  ["--paper", "#f6f4ee"],
  ["--surface", "#fffef9"],
  ["--line", "#d8ddd7"],
  ["--soft", "#edf1eb"],
  ["--moss", "#274c43"],
  ["--moss-deep", "#18342e"],
  ["--moss-light", "#dce8e1"],
  ["--signal", "#a6452d"],
  ["--gold", "#b28a44"],
  ["--danger", "#8f2f2f"],
  ["--warning", "#8f641f"],
]);

describe("A1-02 declares the Owner palette targets", () => {
  it("declares canvas, ink-900 and magenta-600 at the exact brief values", () => {
    expect(declared.get("--canvas")).toBe("#ffffff");
    expect(declared.get("--ink-900")).toBe("#111111");
    expect(declared.get("--magenta-600")).toBe("#b23882");
  });

  it("gives magenta-600 a declaration, which the frozen snapshot had nowhere", () => {
    // At the freeze #b23882 appeared in none of the 118 UI files. A1-02 only
    // declares it; giving it a consumer is still open work.
    expect(css.toLowerCase()).toContain("#b23882");
  });
});

describe("A1-02 is additive and changes no existing consumer", () => {
  it("leaves every frozen token at its original value", () => {
    const drifted = [...FROZEN_TOKENS.entries()]
      .filter(([name, value]) => declared.get(name) !== value)
      .map(([name, value]) => ({
        token: name,
        expected: value,
        actual: declared.get(name),
      }));

    expect(drifted).toEqual([]);
  });

  it("adds only accounted-for tokens, each traceable to a node", () => {
    // A1-02 declared the three Owner brief targets. A1-10 added one accessible
    // gold derivative because --gold measures 2.78:1 against its actual
    // background, below the 3:1 visual-indicator floor. Any token beyond these
    // four is unaccounted for and fails.
    const added = [...declared.keys()].filter((t) => !FROZEN_TOKENS.has(t));
    expect(added.sort()).toEqual(["--canvas", "--gold-accessible", "--ink-900", "--magenta-600"]);
  });

  it("does not retire --gold or --warning yet: that is A1-03's job", () => {
    expect(declared.get("--gold")).toBe("#b28a44");
    expect(declared.get("--warning")).toBe("#8f641f");
  });

  it("keeps --signal and --danger, which the Owner ruled stay", () => {
    expect(declared.get("--signal")).toBe("#a6452d");
    expect(declared.get("--danger")).toBe("#8f2f2f");
  });
});
