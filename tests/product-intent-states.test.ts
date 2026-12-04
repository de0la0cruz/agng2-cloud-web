import { describe, expect, it } from "vitest";

import {
  DRAFT_CEILINGS,
  PREFLIGHT_EFFECTS,
  preflightDraft,
  reviewCanonicalIntent,
} from "../lib/product-intent-states";

const ADMITTED = { state: "PRODUCT_AUTH_ADMITTED" as const, intentControlEligible: true };
const NOT_ADMITTED = {
  state: "PRODUCT_AUTH_REJECTED" as const,
  intentControlEligible: false,
};

describe("A1-04 preflight is non-persisting", () => {
  it("declares zero effects across every mutation surface", () => {
    expect(PREFLIGHT_EFFECTS).toEqual({
      database: false,
      provider: false,
      archive: false,
      outbox: false,
      queue: false,
      node: false,
    });
    // Guards against a later edit flipping one to true.
    expect(Object.values(PREFLIGHT_EFFECTS).some(Boolean)).toBe(false);
  });
});

describe("A1-04 preflight bounds the draft before any intent exists", () => {
  it("rejects an empty draft", () => {
    const r = preflightDraft({ text: "   ", requestKind: "source_bounded_question" });
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.reason).toBe("draft_empty");
  });

  it("rejects a draft over the source-derived ceiling and states the bound", () => {
    const r = preflightDraft({
      text: "x".repeat(DRAFT_CEILINGS.maxCharacters + 1),
      requestKind: "source_bounded_question",
    });
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.reason).toBe("draft_over_ceiling");
    // The Owner is told the limit, not silently truncated.
    expect(r.ok === false && r.detail).toContain(DRAFT_CEILINGS.maxCharacters.toLocaleString());
  });

  it("requires an artifact type for a generation request", () => {
    const r = preflightDraft({ text: "hello", requestKind: "artifact_generation" });
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.reason).toBe("artifact_type_required");
  });

  it("refuses an artifact type that is not on the authoritative allowlist", () => {
    const r = preflightDraft({
      text: "hello",
      requestKind: "artifact_generation",
      artifactType: "medical_diagnosis",
    });
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.reason).toBe("operation_not_allowlisted");
  });

  it("accepts each allowlisted artifact type", () => {
    for (const artifactType of [
      "monograph",
      "dictionary_entry",
      "summary",
      "synthesis",
      "mental_map",
      "conceptual_framework",
      "schema",
      "outline",
      "flowchart",
    ]) {
      const r = preflightDraft({ text: "hello", requestKind: "artifact_generation", artifactType });
      expect(r.ok, artifactType).toBe(true);
    }
  });
});

describe("A1-04 an admitted session never by itself authorizes an operation", () => {
  it("refuses the intent outright when the auth claim was not admitted", () => {
    const r = reviewCanonicalIntent({
      auth: NOT_ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: "cloud-privacy-v1",
    });
    expect(r.authorizationEligible).toBe(false);
    expect(r.refusalReason).toBe("auth_claim_not_admitted");
  });

  it("still refuses an admitted session when the privacy version is absent", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: null,
    });
    expect(r.authorizationEligible).toBe(false);
    expect(r.refusalReason).toBe("privacy_version_required");
  });

  it("still refuses an admitted session when the privacy version mismatches", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: "cloud-privacy-v0",
    });
    expect(r.authorizationEligible).toBe(false);
    expect(r.refusalReason).toBe("privacy_version_mismatch");
  });
});

describe("A1-04 seals PRODUCT_1 privacy and refuses an on-chain destination", () => {
  it("refuses a request for an on-chain ledger destination", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: "cloud-privacy-v1",
      requestsOnChainLedgerDestination: true,
    });
    expect(r.authorizationEligible).toBe(false);
    expect(r.refusalReason).toBe("on_chain_ledger_not_product_1");
    expect(r.disclosure).toContain("does not open an on-chain ledger destination");
  });

  it("requires private object storage", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: "cloud-privacy-v1",
      usesPrivateObjectStorage: false,
    });
    expect(r.authorizationEligible).toBe(false);
    expect(r.refusalReason).toBe("private_storage_required");
  });

  it("reaches CANONICAL_INTENT_READY only with the full conjunction", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "source_bounded_question",
      privacyVersion: "cloud-privacy-v1",
    });
    expect(r.state).toBe("CANONICAL_INTENT_READY");
    expect(r.authorizationEligible).toBe(true);
    expect(r.operationId).toBe("source_bounded_question");
    expect(r.workKind).toBe("chat");
    expect(r.privacyModes).toEqual([
      "no_on_chain_ledger_destination",
      "private_object_storage_only",
    ]);
  });

  it("states that authorizing is a separate single-use action", () => {
    const r = reviewCanonicalIntent({
      auth: ADMITTED,
      requestKind: "artifact_generation",
      artifactType: "monograph",
      privacyVersion: "cloud-privacy-v1",
    });
    expect(r.operationId).toBe("artifact_generation:monograph");
    expect(r.disclosure).toMatch(/separate, single-use action/);
  });
});
