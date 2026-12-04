import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * A1-01 · A1_COVERAGE_MAP_BOUND_TO_SNAPSHOT
 *
 * The coverage map is evidence, so it must fail loudly when it stops describing
 * the tree. These tests re-derive the inventory from disk and compare it to the
 * recorded map rather than trusting the recorded numbers.
 */

const repoRoot = resolve(import.meta.dirname, "../../..");
const cloudWeb = resolve(import.meta.dirname, "..");
const mapPath = join(cloudWeb, "tests/ui-coverage-map.v1.json");

const SNAPSHOT_DIGEST = "23a9051d525dd0883aa82154e8b4b527cc9e07e4bbe57b8585b0b10ce6a01b1f";
const BASE_COMMIT = "1eb556ca30e63002d7db8e5dc48f67589ff382a9";

type CoverageMap = {
  bound_snapshot_digest: string;
  bound_base_commit: string;
  inventory_file_count: number;
  manifest_declared_ui_file_count: number;
  inventory_reconciles_with_manifest: boolean;
  inventory_digests: Record<string, string>;
  palette: {
    magenta_600_present: boolean;
    ink_is_111111: boolean;
    no_orange_token_satisfied: boolean;
    violating_orange_root_tokens_hue_15_55: Record<string, string>;
  };
};

const map = JSON.parse(readFileSync(mapPath, "utf8")) as CoverageMap;

const UI_EXTENSIONS = [".ts", ".tsx", ".css"];

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...walk(full));
    } else if (UI_EXTENSIONS.some((ext) => entry.endsWith(ext))) {
      out.push(full);
    }
  }
  return out;
}

/**
 * The map records the inventory as it stood AT THE FREEZE (118 files). Later
 * nodes legitimately change the tree, so each declares its files here with the
 * node that owns them. Anything touched WITHOUT a ledger entry is real drift and
 * fails. Extending this ledger is a deliberate act, which is the point: it keeps
 * the frozen binding meaningful instead of decaying into an ignore-list.
 *
 * G0-owned paths (root package.json, .context/) are never ledgered here — they
 * are outside A1's atomic scope and outside this walk.
 */
const A1_CHANGE_LEDGER = new Map<string, string>([
  ["apps/cloud-web/tests/ui-coverage-map.test.ts", "A1-01"],
  ["apps/cloud-web/tests/ui-coverage-map.v1.json", "A1-01"],
  ["apps/cloud-web/app/globals.css", "A1-02 Owner palette targets declared"],
  ["apps/cloud-web/tests/owner-palette-tokens.test.ts", "A1-02"],
  ["apps/cloud-web/lib/product-auth-states.ts", "A1-03"],
  ["apps/cloud-web/tests/product-auth-states.test.ts", "A1-03"],
  ["apps/cloud-web/lib/product-intent-states.ts", "A1-04"],
  ["apps/cloud-web/tests/product-intent-states.test.ts", "A1-04"],
  ["apps/cloud-web/lib/provider-disclosure-states.ts", "A1-05"],
  ["apps/cloud-web/tests/provider-disclosure-states.test.ts", "A1-05"],
  ["apps/cloud-web/lib/archive-ledger-states.ts", "A1-06"],
  ["apps/cloud-web/tests/archive-ledger-states.test.ts", "A1-06"],
  ["apps/cloud-web/lib/onboarding-states.ts", "A1-07"],
  ["apps/cloud-web/tests/onboarding-states.test.ts", "A1-07"],
  ["apps/cloud-web/lib/error-recovery-matrix.ts", "A1-08"],
  ["apps/cloud-web/tests/error-recovery-matrix.test.ts", "A1-08"],
  ["apps/cloud-web/lib/accessibility-evidence.ts", "A1-09"],
  ["apps/cloud-web/tests/accessibility-evidence.test.ts", "A1-09"],
  ["apps/cloud-web/tests/e2e-a1/a1-owner-journey.spec.ts", "A1-10 browser evidence"],
  [
    "apps/cloud-web/tests/boundary.test.ts",
    "A1-D5 boundary allowlist reconciled with @agng/product-application-contract",
  ],
  [
    "apps/cloud-web/tests/device-gateway.test.ts",
    "A1-D9 2 MiB delivery test budget raised 30s to 180s; load-sensitive timeout, assertion unchanged",
  ],
]);

/**
 * Paths inside this walk that A1 did NOT author. G0's product/v1 contract landed
 * in app/ and lib/, so the drift check sees them. They are declared separately
 * from A1_CHANGE_LEDGER so ownership stays honest: A1 never claims G0's files,
 * and the anti-decay test above continues to guard only A1's own entries.
 */
const G0_CHANGE_LEDGER = new Map<string, string>([
  ["apps/cloud-web/lib/product-application-dispatch.ts", "G0 a7cc895 product application dispatch"],
  ...[
    "aen/capability",
    "archive/capability",
    "intent/review",
    "product1/jobs",
    "product1/pairing/status",
    "provider/capability",
    "route/policy",
    "s2/preview/decide",
    "session",
    "tx/prepare",
    "tx/reconcile",
    "tx/rejection",
    "tx/status",
    "tx/success",
  ].map(
    (r) =>
      [`apps/cloud-web/app/api/product/v1/${r}/route.ts`, "G0 a7cc895 product/v1 route"] as const,
  ),
]);

/**
 * C0's formatter successor changed layout only in two files that were already
 * present at the freeze. Keep that provenance separate from A1's authored
 * changes and G0's post-freeze product paths.
 */
const C0_CHANGE_LEDGER = new Map<string, string>([
  [
    "apps/cloud-web/components/product-truth-legend.tsx",
    "C0 eff64f8 canonical formatter successor",
  ],
  ["apps/cloud-web/tests/product-truth-legend.test.ts", "C0 eff64f8 canonical formatter successor"],
]);

/**
 * A0's Owner-ruled link of the REGEX Library / Suite / Registry to the AEN portal
 * (2026-08-19). Server-only, absent at the freeze. Declared under A0 so the
 * provenance of the boundary opening stays attributable to the node that made it.
 */
const A0_CHANGE_LEDGER = new Map<string, string>([
  [
    "apps/cloud-web/lib/server/regex-library-binding.ts",
    "A0 Owner-ruled REGEX Library/Suite/Registry portal binding",
  ],
  ["apps/cloud-web/app/api/regex-library/route.ts", "A0 live read-only REGEX registry surface"],
  ["apps/cloud-web/tests/regex-library-binding.test.ts", "A0 REGEX portal binding tests"],
]);

function currentInventory(): Record<string, string> {
  const found: Record<string, string> = {};
  for (const dir of ["app", "components", "lib", "tests"]) {
    for (const file of walk(join(cloudWeb, dir))) {
      const key = relative(repoRoot, file);
      if (
        A1_CHANGE_LEDGER.has(key) ||
        G0_CHANGE_LEDGER.has(key) ||
        C0_CHANGE_LEDGER.has(key) ||
        A0_CHANGE_LEDGER.has(key)
      ) {
        continue;
      }
      found[key] = createHash("sha256").update(readFileSync(file)).digest("hex");
    }
  }
  return found;
}

describe("A1-01 coverage map is bound to the frozen snapshot", () => {
  it("names the exact snapshot digest and base commit it was cut against", () => {
    expect(map.bound_snapshot_digest).toBe(SNAPSHOT_DIGEST);
    expect(map.bound_base_commit).toBe(BASE_COMMIT);
  });

  it("reconciles with the file count the snapshot manifest declared", () => {
    expect(map.manifest_declared_ui_file_count).toBe(118);
    expect(map.inventory_file_count).toBe(map.manifest_declared_ui_file_count);
    expect(map.inventory_reconciles_with_manifest).toBe(true);
  });

  it("still describes the tree: no file added, removed, or edited since the map was cut", () => {
    const current = currentInventory();
    const recorded = map.inventory_digests;

    const added = Object.keys(current).filter((p) => !(p in recorded));
    const removed = Object.keys(recorded).filter(
      (p) => !(p in current) && !A1_CHANGE_LEDGER.has(p) && !C0_CHANGE_LEDGER.has(p),
    );
    const changed = Object.keys(recorded).filter((p) => p in current && current[p] !== recorded[p]);

    expect({ added, removed, changed }).toEqual({
      added: [],
      removed: [],
      changed: [],
    });
  });

  it("ledgers only files A1 really changed, never a frozen file left untouched", () => {
    // Guards the ledger itself: an entry for a file A1 never actually changed
    // would silently blind the drift check to that file.
    const recorded = map.inventory_digests;
    const stale = [...A1_CHANGE_LEDGER.keys()].filter((p) => {
      const atFreeze = recorded[p];
      if (atFreeze === undefined) return false; // A1-authored new file
      const now = createHash("sha256")
        .update(readFileSync(join(repoRoot, p)))
        .digest("hex");
      return now === atFreeze; // ledgered but identical to the freeze
    });

    expect(stale).toEqual([]);
  });

  it("declares G0 paths that exist and were absent at the freeze, never a blind ignore", () => {
    // The G0 ledger excuses files from the drift check, so it must not outlive
    // them or quietly cover a file that WAS in the frozen inventory.
    const recorded = map.inventory_digests;
    const vanished = [...G0_CHANGE_LEDGER.keys()].filter((p) => !existsSync(join(repoRoot, p)));
    const shadowsFrozenFile = [...G0_CHANGE_LEDGER.keys()].filter((p) => recorded[p] !== undefined);

    expect({ vanished, shadowsFrozenFile }).toEqual({
      vanished: [],
      shadowsFrozenFile: [],
    });
  });

  it("declares only real C0 formatter changes to files that existed at the freeze", () => {
    const recorded = map.inventory_digests;
    const vanished = [...C0_CHANGE_LEDGER.keys()].filter((p) => !existsSync(join(repoRoot, p)));
    const absentAtFreeze = [...C0_CHANGE_LEDGER.keys()].filter((p) => recorded[p] === undefined);
    const unchangedFromFreeze = [...C0_CHANGE_LEDGER.keys()].filter((p) => {
      const atFreeze = recorded[p];
      if (atFreeze === undefined) return false;
      const now = createHash("sha256")
        .update(readFileSync(join(repoRoot, p)))
        .digest("hex");
      return now === atFreeze;
    });

    expect({ vanished, absentAtFreeze, unchangedFromFreeze }).toEqual({
      vanished: [],
      absentAtFreeze: [],
      unchangedFromFreeze: [],
    });
  });

  it("declares A0 paths that exist and were absent at the freeze, never a blind ignore", () => {
    const recorded = map.inventory_digests;
    const vanished = [...A0_CHANGE_LEDGER.keys()].filter((p) => !existsSync(join(repoRoot, p)));
    const shadowsFrozenFile = [...A0_CHANGE_LEDGER.keys()].filter((p) => recorded[p] !== undefined);

    expect({ vanished, shadowsFrozenFile }).toEqual({
      vanished: [],
      shadowsFrozenFile: [],
    });
  });

  it("carries a digest for every inventoried file", () => {
    const entries = Object.entries(map.inventory_digests);
    expect(entries).toHaveLength(map.inventory_file_count);
    for (const [path, digest] of entries) {
      expect(digest, path).toMatch(/^[0-9a-f]{64}$/);
    }
  });
});

describe("A1-01 records the Owner palette gap without overstating it", () => {
  it("records magenta-600 and #111111 ink as absent at the freeze", () => {
    expect(map.palette.magenta_600_present).toBe(false);
    expect(map.palette.ink_is_111111).toBe(false);
  });

  it("records the no-orange rule as unsatisfied and names the exact violators", () => {
    expect(map.palette.no_orange_token_satisfied).toBe(false);
    expect(map.palette.violating_orange_root_tokens_hue_15_55).toEqual({
      "--gold": "#b28a44",
      "--warning": "#8f641f",
    });
  });

  it("classifies near-white warm tints as non-violations, not as orange", () => {
    const violators = Object.keys(map.palette.violating_orange_root_tokens_hue_15_55);
    expect(violators).not.toContain("--paper");
    expect(violators).not.toContain("--surface");
    expect(violators).not.toContain("--danger");
  });
});
