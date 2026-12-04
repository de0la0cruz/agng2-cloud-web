import { describe, expect, it } from "vitest";

import * as providerModule from "../lib/provider-disclosure-states";
import {
  closedBetaPermitsProviderSpend,
  PROVIDER_EXTERNAL_GAPS,
  PROVIDER_UNCERTAINTY_REASONS,
  projectProviderBudget,
  projectProviderDisclosure,
  projectProviderUncertainty,
  projectExecutionOutcome,
} from "../lib/provider-disclosure-states";

const ACTIVE_BUDGET = {
  used: 0,
  allocation: 100,
  providerSpendPaused: false,
  intakeMode: "active" as const,
};

const DISCLOSURE = {
  policyId: "policy-a",
  model: "test-model",
  policyChecksum: "a".repeat(64),
  maxResponseBytes: 1024,
  timeoutMilliseconds: 30_000,
  retainsProviderBodiesInLogs: false as const,
  retainsProviderSecretsInLogs: false as const,
};

describe("A1-05 uncertainty always pauses spend and never offers retry", () => {
  it("pauses spend for every one of the six contract reasons", () => {
    expect(PROVIDER_UNCERTAINTY_REASONS).toHaveLength(6);
    for (const reason of PROVIDER_UNCERTAINTY_REASONS) {
      const r = projectProviderUncertainty(reason);
      expect(r.providerSpendPaused, reason).toBe(true);
      expect(r.retryControlEnabled, reason).toBe(false);
      expect(r.effectStatus, reason).toBe("UNKNOWN");
    }
  });

  it("never describes an uncertain call as failed or as not having happened", () => {
    for (const reason of PROVIDER_UNCERTAINTY_REASONS) {
      const text = projectProviderUncertainty(reason).text.toLowerCase();
      expect(text, reason).toContain("may have");
      expect(text, reason).not.toContain("failed");
      expect(text, reason).not.toContain("did not");
    }
  });
});

describe("A1-05 budget states fail closed", () => {
  it("disables the call control when spend is paused", () => {
    const r = projectProviderBudget({ ...ACTIVE_BUDGET, providerSpendPaused: true });
    expect(r.state).toBe("PROVIDER_SPEND_PAUSED");
    expect(r.callControlEnabled).toBe(false);
  });

  it("disables the call control for every non-active intake mode", () => {
    for (const intakeMode of ["read_only", "maintenance", "budget_paused"] as const) {
      const r = projectProviderBudget({ ...ACTIVE_BUDGET, intakeMode });
      expect(r.callControlEnabled, intakeMode).toBe(false);
    }
  });

  it("disables the call control at the exhausted and intake_paused watermarks", () => {
    expect(
      projectProviderBudget({ ...ACTIVE_BUDGET, used: 100, allocation: 100 }).callControlEnabled,
    ).toBe(false);
    expect(
      projectProviderBudget({ ...ACTIVE_BUDGET, used: 95, allocation: 100 }).callControlEnabled,
    ).toBe(false);
  });

  it("permits the call control only below the pause thresholds", () => {
    expect(projectProviderBudget(ACTIVE_BUDGET).callControlEnabled).toBe(true);
  });

  it("reports that the shipped closed-beta profile permits no provider spend", () => {
    // monthlyProviderAllowanceCents and dailyProviderTokenAllowance are both 0
    // in INITIAL_CLOSED_BETA_QUOTA_LIMITS. The UI must not imply otherwise.
    expect(closedBetaPermitsProviderSpend()).toBe(false);
  });
});

describe("A1-05 disclosure is shown before any provider call", () => {
  it("carries the exact policy identity and a computed cost estimate", () => {
    const r = projectProviderDisclosure({
      disclosure: DISCLOSURE,
      inputTokens: 1_000_000,
      outputTokens: 0,
      inputMicrousdPerMillionTokens: 500,
      outputMicrousdPerMillionTokens: 1_500,
      budget: ACTIVE_BUDGET,
    });
    expect(r.state).toBe("PROVIDER_DISCLOSURE_REQUIRED");
    expect(r.disclosure?.policyChecksum).toBe("a".repeat(64));
    expect(r.estimatedMicrousd).toBe(500);
    expect(r.callControlEnabled).toBe(true);
  });

  it("suppresses the disclosure and the control entirely when spend is paused", () => {
    const r = projectProviderDisclosure({
      disclosure: DISCLOSURE,
      inputTokens: 1_000,
      outputTokens: 1_000,
      inputMicrousdPerMillionTokens: 500,
      outputMicrousdPerMillionTokens: 1_500,
      budget: { ...ACTIVE_BUDGET, providerSpendPaused: true },
    });
    expect(r.callControlEnabled).toBe(false);
    expect(r.estimatedMicrousd).toBeUndefined();
  });
});

describe("A1-05 execution outcomes map to contract literals only", () => {
  it("treats idempotent as a replay at every step", () => {
    for (const step of ["start", "settle", "abort", "release"] as const) {
      expect(projectExecutionOutcome(step, "idempotent")).toBe(
        "PROVIDER_EXECUTION_IDEMPOTENT_REPLAY",
      );
    }
  });

  it("maps each affirmative outcome to its own state", () => {
    expect(projectExecutionOutcome("start", "started")).toBe("PROVIDER_EXECUTION_STARTED");
    expect(projectExecutionOutcome("settle", "settled")).toBe("PROVIDER_EXECUTION_SETTLED");
    expect(projectExecutionOutcome("abort", "aborted")).toBe(
      "PROVIDER_EXECUTION_ABORTED_BEFORE_CALL",
    );
    expect(projectExecutionOutcome("release", "released")).toBe("PROVIDER_AUTHORIZATION_RELEASED");
    expect(projectExecutionOutcome("expire", "expired_unused")).toBe(
      "PROVIDER_AUTHORIZATION_EXPIRED_UNUSED",
    );
  });
});

describe("A1-05 records absent concepts as typed gaps instead of inventing them", () => {
  it("names S2, approval, privacy test and archive readback with evidence", () => {
    const rows = PROVIDER_EXTERNAL_GAPS.map((g) => g.row);
    expect(rows).toContain("s2_derivation_and_preview");
    expect(rows).toContain("s2_approve_reject");
    expect(rows).toContain("privacy_test");
    expect(rows).toContain("archive_create_and_readback");
    for (const gap of PROVIDER_EXTERNAL_GAPS) {
      expect(gap.contract_evidence.length).toBeGreaterThan(0);
      expect(gap.production_rendering).toBe("DISABLED_TRUTHFUL");
    }
  });

  it("exports no approve/reject or S2 control from the real module surface", () => {
    // Guards against a later edit adding one: the portal e2e spec asserts the
    // product does not grant artifact approval. Checks the ACTUAL exported
    // names, not an empty object.
    const exported = Object.keys(providerModule);
    expect(exported.length).toBeGreaterThan(0);
    const forbidden = exported.filter((name) =>
      /^(approve|reject)|S2(Approval|Preview|Derivation)|archiveCreate|readback/i.test(name),
    );
    expect(forbidden).toEqual([]);
  });
});
