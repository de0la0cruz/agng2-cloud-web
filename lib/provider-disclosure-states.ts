import {
  evaluateCloudWatermark,
  INITIAL_CLOSED_BETA_QUOTA_LIMITS,
  providerUsageMicrousd,
} from "@agng/cloud-contracts";

/**
 * A1-05 · provider disclosure, execution lifecycle, and budget truth.
 *
 * Scope note. A source inventory of packages/cloud-contracts found NO typed
 * S2 derivation, artifact preview, approve/reject, or privacy-test concept —
 * and tests/e2e/cloud-portal.spec.ts asserts the portal "does not grant
 * artifact approval". Building an approval flow would contradict both the
 * contracts and an existing test, so those rows are typed external gaps in
 * PROVIDER_EXTERNAL_GAPS rather than invented surfaces.
 *
 * What IS source-confirmed, and therefore what this module implements: the
 * provider model policy and its disclosure binding, the per-step execution
 * outcomes, the uncertainty path, and the quota/watermark budget states.
 */

export type ProviderDisclosureState =
  | "PROVIDER_NOT_REQUESTED"
  | "PROVIDER_DISCLOSURE_REQUIRED"
  | "PROVIDER_BUDGET_EXHAUSTED"
  | "PROVIDER_SPEND_PAUSED"
  | "PROVIDER_EXECUTION_STARTED"
  | "PROVIDER_EXECUTION_IDEMPOTENT_REPLAY"
  | "PROVIDER_EXECUTION_SETTLED"
  | "PROVIDER_EXECUTION_ABORTED_BEFORE_CALL"
  | "PROVIDER_AUTHORIZATION_RELEASED"
  | "PROVIDER_AUTHORIZATION_EXPIRED_UNUSED"
  | "PROVIDER_UNCERTAIN_SPEND_PAUSED";

/**
 * The exact six uncertainty reasons from ProviderExecutionUncertaintyReasonSchema.
 * Every one of them means a call MAY have happened — none may present as a
 * clean failure, and none permits a blind retry.
 */
export const PROVIDER_UNCERTAINTY_REASONS = Object.freeze([
  "network_or_timeout_after_start",
  "provider_usage_missing",
  "provider_usage_outside_authorization",
  "provider_response_lost_after_start",
  "local_crash_after_provider_response",
  "canonical_persistence_failed_after_response",
] as const);

export type ProviderUncertaintyReason = (typeof PROVIDER_UNCERTAINTY_REASONS)[number];

/** Rows the order specifies that this product cut does not type. */
export const PROVIDER_EXTERNAL_GAPS = Object.freeze([
  {
    row: "s2_derivation_and_preview",
    absent_capability: "S2 artifact derivation, preview, and canonical S2 bytes",
    contract_evidence: "no S2 / derivation / preview symbol exists in cloud-contracts",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "s2_approve_reject",
    absent_capability: "artifact approve / reject decision",
    contract_evidence:
      "no approval schema; tests/e2e/cloud-portal.spec.ts asserts the portal does not grant artifact approval",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "privacy_test",
    absent_capability: "S2 privacy test pass/fail",
    contract_evidence:
      "evaluatePrivacyModeForProduct1 is a seal-check with two reasons, not a privacy test",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "archive_create_and_readback",
    absent_capability: "archive create and ciphertext readback verification",
    contract_evidence:
      "evaluateArchiveSubmissionIdempotency classifies duplicate submissions; it creates and reads back nothing",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "provider_retention_training_region_posture",
    absent_capability: "provider retention / training / region disclosure",
    contract_evidence:
      "no retention, training or region field exists on the provider policy; only two hardcoded log-retention false literals",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "cost_reservation",
    absent_capability: "provider cost reservation before a call",
    contract_evidence:
      "no reservation schema in cloud-contracts; reservations exist only in SQL/runtime",
    production_rendering: "DISABLED_TRUTHFUL",
  },
] as const);

export type ProviderDisclosure = {
  /** Exact policy identity the Owner is shown. */
  policyId: string;
  model: string;
  policyChecksum: string;
  maxResponseBytes: number;
  timeoutMilliseconds: number;
  /** Both are hardcoded false literals in the sealed binding. */
  retainsProviderBodiesInLogs: false;
  retainsProviderSecretsInLogs: false;
};

export type ProviderDisclosureProjection = {
  state: ProviderDisclosureState;
  disclosure?: ProviderDisclosure;
  /** Estimated spend for the quoted token counts, in micro-USD. */
  estimatedMicrousd?: number;
  reason?: string;
  /** True only when a provider call may legitimately be offered. */
  callControlEnabled: boolean;
  text: string;
};

/**
 * Budget truth. The closed-beta profile ships
 * monthlyProviderAllowanceCents = 0 and dailyProviderTokenAllowance = 0, so
 * the honest default is that provider work is unavailable, not merely
 * throttled. Surfacing that is the point.
 */
export function projectProviderBudget(input: {
  used: number;
  allocation: number;
  providerSpendPaused: boolean;
  intakeMode: "active" | "read_only" | "maintenance" | "budget_paused";
}): { state: ProviderDisclosureState; callControlEnabled: boolean; text: string } {
  if (input.providerSpendPaused) {
    return {
      state: "PROVIDER_SPEND_PAUSED",
      callControlEnabled: false,
      text: "Provider spend is paused. No new provider work can start.",
    };
  }
  if (input.intakeMode !== "active") {
    return {
      state: "PROVIDER_BUDGET_EXHAUSTED",
      callControlEnabled: false,
      text: `Intake is ${input.intakeMode.replace("_", " ")}. No new provider work can start.`,
    };
  }
  const watermark = evaluateCloudWatermark({
    used: input.used,
    allocation: input.allocation,
  });
  if (watermark === "exhausted" || watermark === "intake_paused") {
    return {
      state: "PROVIDER_BUDGET_EXHAUSTED",
      callControlEnabled: false,
      text:
        watermark === "exhausted"
          ? "The provider allowance is exhausted."
          : "Intake is paused because the provider allowance is nearly exhausted.",
    };
  }
  return {
    state: "PROVIDER_DISCLOSURE_REQUIRED",
    callControlEnabled: true,
    text: "Review what leaves this device before any provider request.",
  };
}

/** True when the shipped closed-beta profile permits no provider spend at all. */
export function closedBetaPermitsProviderSpend(): boolean {
  return (
    INITIAL_CLOSED_BETA_QUOTA_LIMITS.monthlyProviderAllowanceCents > 0 &&
    INITIAL_CLOSED_BETA_QUOTA_LIMITS.dailyProviderTokenAllowance > 0
  );
}

export function projectProviderDisclosure(input: {
  disclosure: ProviderDisclosure;
  inputTokens: number;
  outputTokens: number;
  inputMicrousdPerMillionTokens: number;
  outputMicrousdPerMillionTokens: number;
  budget: {
    used: number;
    allocation: number;
    providerSpendPaused: boolean;
    intakeMode: "active" | "read_only" | "maintenance" | "budget_paused";
  };
}): ProviderDisclosureProjection {
  const budget = projectProviderBudget(input.budget);
  if (!budget.callControlEnabled) {
    return {
      state: budget.state,
      callControlEnabled: false,
      text: budget.text,
    };
  }

  const estimatedMicrousd = providerUsageMicrousd(
    {
      policyVersion: "agng-model-policy-v1",
      id: input.disclosure.policyId,
      model: input.disclosure.model,
      inputMicrousdPerMillionTokens: input.inputMicrousdPerMillionTokens,
      outputMicrousdPerMillionTokens: input.outputMicrousdPerMillionTokens,
    },
    input.inputTokens,
    input.outputTokens,
  );

  return {
    state: "PROVIDER_DISCLOSURE_REQUIRED",
    disclosure: input.disclosure,
    estimatedMicrousd,
    callControlEnabled: true,
    text: `${input.disclosure.model} will receive this request. Estimated cost ${estimatedMicrousd} micro-USD.`,
  };
}

/**
 * The uncertainty path. Every reason means the provider MAY have been called,
 * so spend is paused and no retry control is offered. This mirrors
 * ProviderExecutionUncertaintySchema, which carries providerSpendPaused as a
 * literal `true` — uncertainty and spend-pause are inseparable in the contract.
 */
export function projectProviderUncertainty(reason: ProviderUncertaintyReason): {
  state: ProviderDisclosureState;
  reason: ProviderUncertaintyReason;
  providerSpendPaused: true;
  retryControlEnabled: false;
  effectStatus: "UNKNOWN";
  text: string;
} {
  return {
    state: "PROVIDER_UNCERTAIN_SPEND_PAUSED",
    reason,
    providerSpendPaused: true,
    retryControlEnabled: false,
    effectStatus: "UNKNOWN",
    text: "This request may have reached the provider. Spend is paused and it will be reconciled before anything else runs.",
  };
}

/** Maps the contract's per-step outcomes onto UI states without inventing any. */
export function projectExecutionOutcome(
  step: "start" | "settle" | "abort" | "release" | "expire",
  outcome: string,
): ProviderDisclosureState {
  if (outcome === "idempotent") return "PROVIDER_EXECUTION_IDEMPOTENT_REPLAY";
  switch (step) {
    case "start":
      return outcome === "started" ? "PROVIDER_EXECUTION_STARTED" : "PROVIDER_NOT_REQUESTED";
    case "settle":
      return outcome === "settled" ? "PROVIDER_EXECUTION_SETTLED" : "PROVIDER_NOT_REQUESTED";
    case "abort":
      return outcome === "aborted"
        ? "PROVIDER_EXECUTION_ABORTED_BEFORE_CALL"
        : "PROVIDER_NOT_REQUESTED";
    case "release":
      return outcome === "released" ? "PROVIDER_AUTHORIZATION_RELEASED" : "PROVIDER_NOT_REQUESTED";
    case "expire":
      return "PROVIDER_AUTHORIZATION_EXPIRED_UNUSED";
  }
}
