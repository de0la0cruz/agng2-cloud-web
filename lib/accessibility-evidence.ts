/**
 * A1-09 · accessibility evidence that can actually be produced here.
 *
 * Harness reality, verified by inventory rather than assumed:
 *   - vitest runs with environment "node"; jsdom, happy-dom and
 *     @testing-library/react are all absent, so NO component can be rendered
 *     in a unit test.
 *   - no axe-core / @axe-core/playwright / vitest-axe is installed, so there
 *     is NO automated WCAG scanner.
 *   - @playwright/test IS installed with chromium binaries; webkit and firefox
 *     are not present.
 *
 * Consequently this module does the accessibility work that is genuinely
 * computable from source — WCAG 2.2 contrast arithmetic over the real design
 * tokens — and records everything else as NOT_AVAILABLE with the exact reason.
 * It deliberately does not simulate a scan it cannot run.
 */

export type ContrastResult = {
  ratio: number;
  passesNormalText: boolean;
  passesLargeText: boolean;
  passesNonText: boolean;
};

function channel(component: number): number {
  const c = component / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

/** WCAG relative luminance. */
export function relativeLuminance(hex: string): number {
  const h = hex.replace("#", "");
  const full =
    h.length === 3
      ? h
          .split("")
          .map((c) => c + c)
          .join("")
      : h;
  const r = Number.parseInt(full.slice(0, 2), 16);
  const g = Number.parseInt(full.slice(2, 4), 16);
  const b = Number.parseInt(full.slice(4, 6), 16);
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

/** WCAG 2.2 contrast ratio, rounded to two decimals. */
export function contrastRatio(foreground: string, background: string): ContrastResult {
  const a = relativeLuminance(foreground);
  const b = relativeLuminance(background);
  const lighter = Math.max(a, b);
  const darker = Math.min(a, b);
  const raw = (lighter + 0.05) / (darker + 0.05);
  const ratio = Math.round(raw * 100) / 100;
  return {
    ratio,
    passesNormalText: ratio >= 4.5,
    passesLargeText: ratio >= 3,
    passesNonText: ratio >= 3,
  };
}

/** WCAG 2.2 target size minimum, in CSS pixels. */
export const MIN_TARGET_SIZE_CSS_PX = 24;

export function meetsTargetSize(width: number, height: number): boolean {
  return width >= MIN_TARGET_SIZE_CSS_PX && height >= MIN_TARGET_SIZE_CSS_PX;
}

/** Narrowest viewport that must reflow without loss of content or function. */
export const MIN_REFLOW_WIDTH_CSS_PX = 320;

export type EvidenceStatus = "RUN" | "NOT_AVAILABLE";

export type AccessibilityEvidenceRow = {
  check: string;
  status: EvidenceStatus;
  /** Required whenever status is NOT_AVAILABLE. */
  reason: string;
};

/**
 * The honest evidence ledger. Anything marked NOT_AVAILABLE carries the exact
 * missing dependency, so a reader can see what would have to be installed
 * rather than being told the check passed.
 */
export const ACCESSIBILITY_EVIDENCE: readonly AccessibilityEvidenceRow[] = Object.freeze([
  { check: "wcag_contrast_arithmetic_over_design_tokens", status: "RUN", reason: "" },
  { check: "target_size_minimum_rule", status: "RUN", reason: "" },
  { check: "text_accompanies_every_state", status: "RUN", reason: "" },
  {
    check: "automated_wcag_scan",
    status: "NOT_AVAILABLE",
    reason: "no axe-core, @axe-core/playwright or vitest-axe is installed",
  },
  {
    check: "component_render_and_accessibility_tree_inspection",
    status: "NOT_AVAILABLE",
    reason:
      "vitest environment is node; jsdom, happy-dom and @testing-library/react are absent, so no component can be rendered",
  },
  {
    check: "keyboard_traversal_and_focus_order",
    status: "NOT_AVAILABLE",
    reason: "requires a rendered DOM or a running server; no DOM environment is installed",
  },
  {
    check: "modal_focus_containment_and_restoration",
    status: "NOT_AVAILABLE",
    reason: "no DOM environment; and no modal exists yet in this product cut",
  },
  {
    check: "real_screen_reader_run",
    status: "NOT_AVAILABLE",
    reason: "no screen-reader harness is installed or source-supported",
  },
  {
    check: "cross_browser_visual_baseline",
    status: "NOT_AVAILABLE",
    reason: "playwright has chromium binaries only; webkit and firefox are not present",
  },
] as const);

export function evidenceRun(): readonly AccessibilityEvidenceRow[] {
  return ACCESSIBILITY_EVIDENCE.filter((r) => r.status === "RUN");
}

export function evidenceNotAvailable(): readonly AccessibilityEvidenceRow[] {
  return ACCESSIBILITY_EVIDENCE.filter((r) => r.status === "NOT_AVAILABLE");
}

/** True only if every listed check actually ran. Currently false, honestly. */
export function accessibilityFullyEvidenced(): boolean {
  return evidenceNotAvailable().length === 0;
}
