import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import {
  ACCESSIBILITY_EVIDENCE,
  MIN_REFLOW_WIDTH_CSS_PX,
  MIN_TARGET_SIZE_CSS_PX,
  accessibilityFullyEvidenced,
  contrastRatio,
  evidenceNotAvailable,
  meetsTargetSize,
  relativeLuminance,
} from "../lib/accessibility-evidence";

const css = readFileSync(resolve(import.meta.dirname, "../app/globals.css"), "utf8");

function token(name: string): string {
  const match = css.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{3,8})`));
  if (!match?.[1]) throw new Error(`token ${name} not found`);
  return match[1];
}

describe("A1-09 contrast arithmetic is correct against known anchors", () => {
  it("computes the canonical black-on-white ratio as 21", () => {
    expect(contrastRatio("#000000", "#ffffff").ratio).toBe(21);
  });

  it("computes identical colours as 1", () => {
    expect(contrastRatio("#b23882", "#b23882").ratio).toBe(1);
  });

  it("puts white at luminance 1 and black at 0", () => {
    expect(relativeLuminance("#ffffff")).toBeCloseTo(1, 5);
    expect(relativeLuminance("#000000")).toBeCloseTo(0, 5);
  });

  it("expands three-digit hex correctly", () => {
    expect(relativeLuminance("#fff")).toBeCloseTo(relativeLuminance("#ffffff"), 10);
  });
});

describe("A1-09 the Owner palette meets WCAG 2.2 AA where it must", () => {
  it("passes normal-text contrast for ink-900 on canvas", () => {
    const r = contrastRatio(token("--ink-900"), token("--canvas"));
    expect(r.passesNormalText).toBe(true);
    expect(r.ratio).toBeGreaterThanOrEqual(4.5);
  });

  it("passes normal-text contrast for the existing ink on canvas", () => {
    expect(contrastRatio(token("--ink"), token("--canvas")).passesNormalText).toBe(true);
  });

  it("clears normal-text contrast for magenta-600, the operant interactive hue", () => {
    const r = contrastRatio(token("--magenta-600"), token("--canvas"));
    expect(r.ratio).toBeCloseTo(5.55, 1);
    expect(r.passesNormalText).toBe(true);
  });

  it("records that --gold cannot carry a visual indicator on its ACTUAL background", () => {
    // The pairing that matters is --gold against --soft, the background it is
    // actually drawn on, not against canvas. Measured 2.78:1, which is below
    // the WCAG 2.2 1.4.11 3:1 floor for a visual indicator. Testing the token
    // against canvas alone reported 3.18:1 and would have hidden this.
    const onActualBackground = contrastRatio(token("--gold"), token("--soft"));
    expect(onActualBackground.ratio).toBeLessThan(3);
    expect(onActualBackground.passesNonText).toBe(false);
  });

  it("gives --gold-accessible enough contrast on every actual background", () => {
    for (const background of ["--soft", "--paper", "--canvas"]) {
      const r = contrastRatio(token("--gold-accessible"), token(background));
      expect(r.passesNonText, background).toBe(true);
      expect(r.ratio, background).toBeGreaterThanOrEqual(3);
    }
  });

  it("draws the disclosure border with the accessible derivative, not raw --gold", () => {
    // Locate the rule that actually declares the border rather than the first
    // selector mentioning the class — several rules now reference it.
    const borderRule = css
      .split("}")
      .map((block) => `${block}}`)
      .find(
        (block) => block.includes(".product-truth-disclosure") && block.includes("border-left"),
      );
    expect(borderRule, "no .product-truth-disclosure border rule found").toBeDefined();
    expect(borderRule).toContain("var(--gold-accessible)");
    expect(borderRule).not.toMatch(/border-left:[^;]*var\(--gold\)[^-]/);
  });

  it("leaves no semantic indicator drawn with raw --gold anywhere", () => {
    // --gold is retained for decorative use only. Any border, outline or
    // background-carrying-meaning must use the accessible derivative.
    const indicatorUses = css.match(/(border|outline)[^;]*var\(--gold\)/g) ?? [];
    expect(indicatorUses).toEqual([]);
  });

  it("keeps danger and signal legible as non-text boundaries on canvas", () => {
    for (const name of ["--danger", "--signal"]) {
      expect(contrastRatio(token(name), token("--canvas")).passesNonText, name).toBe(true);
    }
  });
});

describe("A1-09 WCAG 2.2 dimensional rules", () => {
  it("uses the 24 CSS pixel target minimum", () => {
    expect(MIN_TARGET_SIZE_CSS_PX).toBe(24);
    expect(meetsTargetSize(24, 24)).toBe(true);
    expect(meetsTargetSize(23, 24)).toBe(false);
    expect(meetsTargetSize(24, 23)).toBe(false);
  });

  it("uses the 320 CSS pixel reflow width", () => {
    expect(MIN_REFLOW_WIDTH_CSS_PX).toBe(320);
  });

  it("keeps the stylesheet's declared min-width within the reflow bound", () => {
    const min = css.match(/min-width:\s*(\d+)px/);
    expect(min?.[1]).toBeDefined();
    expect(Number(min?.[1])).toBeLessThanOrEqual(MIN_REFLOW_WIDTH_CSS_PX);
  });
});

describe("A1-09 the evidence ledger does not overclaim", () => {
  it("reports that accessibility is NOT fully evidenced", () => {
    // The honest answer here is false. If this ever flips to true it must be
    // because a harness was actually installed, not because a row was quietly
    // relabelled.
    expect(accessibilityFullyEvidenced()).toBe(false);
  });

  it("gives every unavailable check a concrete missing-dependency reason", () => {
    const missing = evidenceNotAvailable();
    expect(missing.length).toBeGreaterThan(0);
    for (const row of missing) {
      expect(row.reason.length, row.check).toBeGreaterThan(10);
      expect(row.reason, row.check).toMatch(/absent|not installed|no |only/i);
    }
  });

  it("records the specific checks a reviewer would expect to be run", () => {
    const checks = ACCESSIBILITY_EVIDENCE.map((r) => r.check);
    expect(checks).toContain("automated_wcag_scan");
    expect(checks).toContain("real_screen_reader_run");
    expect(checks).toContain("component_render_and_accessibility_tree_inspection");
    expect(checks).toContain("cross_browser_visual_baseline");
  });

  it("marks the screen-reader run unavailable rather than claiming it", () => {
    const row = ACCESSIBILITY_EVIDENCE.find((r) => r.check === "real_screen_reader_run");
    expect(row?.status).toBe("NOT_AVAILABLE");
  });
});
