import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import * as archiveModule from "../lib/archive-ledger-states";
import {
  ARCHIVE_LEDGER_EXTERNAL_GAPS,
  ARCHIVE_VERIFIED_LABEL,
  assertJobAdvance,
  canAdvanceJob,
  ledgerBranchDisposition,
  projectArchiveSubmission,
  sourceIsFreeOfForbiddenSubmissionSymbols,
} from "../lib/archive-ledger-states";

const DIGEST_A = "a".repeat(64);
const DIGEST_B = "b".repeat(64);

describe('A1-06 nothing can ever claim "Archived"', () => {
  it("reaches the verified label through no code path", () => {
    // The order reserves ARCHIVE_STORED_READBACK_VERIFIED for a real
    // conditional-create plus ciphertext readback. Neither exists in source,
    // so the state must be structurally unreachable, not merely unused.
    const submissionStates = [
      projectArchiveSubmission({
        existingCanonicalRequestSha256: DIGEST_A,
        candidateCanonicalRequestSha256: DIGEST_A,
      }).state,
      projectArchiveSubmission({
        existingCanonicalRequestSha256: DIGEST_A,
        candidateCanonicalRequestSha256: DIGEST_B,
      }).state,
      ledgerBranchDisposition().state,
    ];
    expect(submissionStates).not.toContain(ARCHIVE_VERIFIED_LABEL);
  });

  it("exports no function that produces a verified-archive claim", () => {
    const exported = Object.keys(archiveModule);
    expect(exported.length).toBeGreaterThan(0);
    const claimants = exported.filter((n) =>
      /verifyArchive|markArchived|archiveStored|confirmReadback/i.test(n),
    );
    expect(claimants).toEqual([]);
  });

  it("records the verified-archive row as UNREACHABLE rather than merely disabled", () => {
    const row = ARCHIVE_LEDGER_EXTERNAL_GAPS.find(
      (g) => g.row === "archive_stored_readback_verified",
    );
    expect(row?.production_rendering).toBe("UNREACHABLE_NEVER_CLAIMED");
  });
});

describe("A1-06 the ledger branch cannot be opened", () => {
  it("is disabled and discloses zero fault tolerance and no independent attestation", () => {
    const d = ledgerBranchDisposition();
    expect(d.ledgerControlEnabled).toBe(false);
    expect(d.bftFaultTolerance).toBe(0);
    expect(d.independentValidatorAttestation).toBe(false);
    expect(d.state).toBe("LEDGER_PRIVACY_BRANCH_BLOCKED");
  });

  it("takes no argument that could flip it open", () => {
    expect(ledgerBranchDisposition.length).toBe(0);
  });
});

describe("A1-06 a resubmission never creates a second effect", () => {
  it("returns the existing effect for an identical canonical request", () => {
    const r = projectArchiveSubmission({
      existingCanonicalRequestSha256: DIGEST_A,
      candidateCanonicalRequestSha256: DIGEST_A,
    });
    expect(r.decision).toBe("return_existing");
    expect(r.createsNewEffect).toBe(false);
  });

  it("reports a conflict for the same key with a different digest, without overwriting", () => {
    const r = projectArchiveSubmission({
      existingCanonicalRequestSha256: DIGEST_A,
      candidateCanonicalRequestSha256: DIGEST_B,
    });
    expect(r.decision).toBe("conflict");
    expect(r.createsNewEffect).toBe(false);
    expect(r.text).toContain("Nothing was overwritten");
  });

  it("creates no new effect on either branch", () => {
    for (const candidate of [DIGEST_A, DIGEST_B]) {
      expect(
        projectArchiveSubmission({
          existingCanonicalRequestSha256: DIGEST_A,
          candidateCanonicalRequestSha256: candidate,
        }).createsNewEffect,
      ).toBe(false);
    }
  });
});

describe("A1-06 job transitions defer to the contract machine", () => {
  it("permits a transition the contract permits", () => {
    expect(canAdvanceJob("draft", "awaiting_upload")).toBe(true);
  });

  it("refuses an illegal transition rather than inventing one", () => {
    expect(canAdvanceJob("draft", "completed")).toBe(false);
    expect(canAdvanceJob("deleted", "running_local")).toBe(false);
  });

  it("throws on an asserted illegal transition", () => {
    expect(() => assertJobAdvance("draft", "completed")).toThrow(/Illegal cloud job transition/);
  });
});

describe("A1-06 keeps forbidden submission symbols out of A1 source", () => {
  it("passes its own deny-list check on every A1-authored lib file", () => {
    const libDir = resolve(import.meta.dirname, "../lib");
    for (const file of [
      "product-auth-states.ts",
      "product-intent-states.ts",
      "provider-disclosure-states.ts",
      "archive-ledger-states.ts",
    ]) {
      const text = readFileSync(resolve(libDir, file), "utf8");
      expect(sourceIsFreeOfForbiddenSubmissionSymbols(text), file).toBe(true);
    }
  });

  it("detects a forbidden symbol when one is actually present", () => {
    // Proves the checker is not vacuous. Assembled at runtime so the literal
    // does not appear in this file either.
    const forbidden = "broadcast" + "_tx_" + "sync";
    expect(sourceIsFreeOfForbiddenSubmissionSymbols(`call ${forbidden}`)).toBe(false);
  });
});
