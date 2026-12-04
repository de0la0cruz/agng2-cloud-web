import { describe, expect, it } from "vitest";

import {
  ERROR_MATRIX,
  findErrorRow,
  retryIsSafe,
  rowsWhereRetryIsUnsafe,
} from "../lib/error-recovery-matrix";

describe("A1-08 no row offers retry when an effect may exist", () => {
  it("withholds retry from every PENDING, UNKNOWN and COMMITTED row", () => {
    const unsafe = rowsWhereRetryIsUnsafe();
    expect(unsafe.length).toBeGreaterThan(0);
    for (const row of unsafe) {
      expect(row.controlsEnabled, row.id).not.toContain("retry");
      expect(row.controlsEnabled, row.id).not.toContain("submit");
      expect(row.controlsDisabled, row.id).toContain("retry");
    }
  });

  it("classifies retry safety strictly by effect status", () => {
    expect(retryIsSafe({ effectStatus: "NONE" })).toBe(true);
    for (const status of ["PENDING", "UNKNOWN", "COMMITTED"] as const) {
      expect(retryIsSafe({ effectStatus: status }), status).toBe(false);
    }
  });

  it("never shows a bare Try again on a row where an effect may exist", () => {
    for (const row of rowsWhereRetryIsUnsafe()) {
      expect(row.safeNextAction.toLowerCase(), row.id).not.toBe("try again.");
      expect(row.safeNextAction.length, row.id).toBeGreaterThan(0);
    }
  });
});

describe("A1-08 the uncertain row is the strictest", () => {
  const row = findErrorRow("provider_uncertain");

  it("exists and is UNKNOWN", () => {
    expect(row).toBeDefined();
    expect(row?.effectStatus).toBe("UNKNOWN");
  });

  it("enables no control at all and permits no network call", () => {
    expect(row?.controlsEnabled).toEqual([]);
    expect(row?.networkCallsPermitted).toBe(false);
  });

  it("tells the Owner not to resubmit, and announces assertively", () => {
    expect(row?.safeNextAction).toMatch(/do not resubmit/i);
    expect(row?.liveRegion).toBe("assertive");
  });

  it("never describes the outcome as failed or as not having happened", () => {
    const text = `${row?.title} ${row?.text}`.toLowerCase();
    expect(text).toContain("may have");
    expect(text).not.toContain("failed");
    expect(text).not.toContain("did not");
  });
});

describe("A1-08 every row is completely specified", () => {
  it("has unique ids", () => {
    const ids = ERROR_MATRIX.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("fills every required field on every row", () => {
    for (const row of ERROR_MATRIX) {
      expect(row.trigger.length, row.id).toBeGreaterThan(0);
      expect(row.title.length, row.id).toBeGreaterThan(0);
      expect(row.text.length, row.id).toBeGreaterThan(0);
      expect(row.safeNextAction.length, row.id).toBeGreaterThan(0);
      expect(row.reconstructionRoute.length, row.id).toBeGreaterThan(0);
      expect(["NONE", "PENDING", "UNKNOWN", "COMMITTED"], row.id).toContain(row.effectStatus);
      expect(["polite", "assertive", "none"], row.id).toContain(row.liveRegion);
    }
  });

  it("identifies the problem in text, never leaning on colour", () => {
    for (const row of ERROR_MATRIX) {
      // Title must carry meaning on its own, not e.g. "Error" with a red dot.
      expect(row.title.toLowerCase(), row.id).not.toBe("error");
      expect(row.title.toLowerCase(), row.id).not.toBe("warning");
    }
  });

  it("gives a server reconstruction route to every row whose effect is unknown", () => {
    for (const row of ERROR_MATRIX.filter((r) => r.effectStatus === "UNKNOWN")) {
      expect(row.reconstructionRoute, row.id).not.toBe("none required");
    }
  });

  it("never enables submit on a row that disables it", () => {
    for (const row of ERROR_MATRIX) {
      const overlap = row.controlsEnabled.filter((c) => row.controlsDisabled.includes(c));
      expect(overlap, row.id).toEqual([]);
    }
  });
});

describe("A1-08 covers the required trigger classes", () => {
  it("covers session, authorization, budget, uncertainty, offline and duplicate", () => {
    for (const id of [
      "no_session",
      "auth_class_refused",
      "bridge_timestamp_stale",
      "provider_spend_paused",
      "provider_budget_exhausted",
      "provider_uncertain",
      "response_lost_offline",
      "duplicate_submission_same_digest",
      "submission_conflict_different_digest",
      "job_illegal_transition",
      "ledger_branch_unavailable",
    ]) {
      expect(findErrorRow(id), id).toBeDefined();
    }
  });

  it("keeps both duplicate branches non-retryable", () => {
    for (const id of ["duplicate_submission_same_digest", "submission_conflict_different_digest"]) {
      const row = findErrorRow(id);
      expect(row?.controlsDisabled, id).toContain("retry");
    }
  });
});
