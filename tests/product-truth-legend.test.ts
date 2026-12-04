import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const componentPath = resolve(import.meta.dirname, "../components/product-truth-legend.tsx");
const statusPath = resolve(import.meta.dirname, "../app/(public)/status/page.tsx");

describe("ProductTruthLegend static copy invariants", () => {
  const source = readFileSync(componentPath, "utf8");
  const status = readFileSync(statusPath, "utf8");

  it("is mounted on the public status page", () => {
    expect(status).toContain("ProductTruthLegend");
    expect(status).toContain('from "../../../components/product-truth-legend"');
  });

  it("separates session auth, product-intent, S2 approval, and final signature", () => {
    expect(source).toMatch(/Session authentication/i);
    expect(source).toMatch(/Product-intent authorization/i);
    expect(source).toMatch(/S2 artifact preview approval/i);
    expect(source).toMatch(/Final typed-transaction/i);
  });

  it("states CheckTx pending, unknown reconciliation, nonzero rejection, success only after code zero", () => {
    expect(source).toMatch(/CheckTx\s*\/\s*mempool:<\/strong>\s*pending/i);
    expect(source).toMatch(/pending — not success/i);
    expect(source).toMatch(/Unknown\s*\/\s*ambiguous:<\/strong>\s*reconciliation held/i);
    expect(source).toMatch(/no blind retry/i);
    expect(source).toMatch(/Committed nonzero execution:<\/strong>\s*terminal rejection/i);
    expect(source).toMatch(/no replay/i);
    expect(source).toMatch(/Success:<\/strong>\s*only after committed code zero/i);
    expect(source).toMatch(/readback/i);
  });

  it("never claims success from a pending or unknown ledger state", () => {
    expect(source).not.toMatch(/CheckTx[^<]*confirmed/i);
    expect(source).not.toMatch(/pending[^<]*success(?!\b)/i);
    expect(source).not.toMatch(/(committed|confirmed|final)[^<]*because[^<]*HTTP/i);
  });

  it("names every non-commit surface: HTTP response, UI badge, hash display, queue state", () => {
    expect(source).toMatch(/HTTP response/i);
    expect(source).toMatch(/UI badge/i);
    expect(source).toMatch(/hash display/i);
    expect(source).toMatch(/queue state/i);
    expect(source).toMatch(/is <strong>not<\/strong> an AEN commit/i);
  });

  it("discloses single-validator topology with zero independent BFT fault tolerance", () => {
    expect(source).toMatch(/Single-validator topology/i);
    expect(source).toMatch(/Independent BFT fault tolerance is <strong>0<\/strong>/i);
    expect(source).toMatch(/not\s*\n?\s*multi-validator attestation or high availability/i);
  });

  it("exposes the panel as an accessible labelled region", () => {
    expect(source).toMatch(/<section/);
    expect(source).toMatch(/aria-labelledby="product-truth-heading"/);
    expect(source).toMatch(/id="product-truth-heading"/);
  });
});
