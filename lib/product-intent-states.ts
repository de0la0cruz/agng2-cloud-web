import {
  evaluatePrivacyModeForProduct1,
  evaluateProductIntent,
  isAuthoritativeProductOperation,
  rejectNonAllowlistedOperation,
} from "@agng/cloud-contracts";

import type { ProductAuthProjection } from "./product-auth-states";

/**
 * A1-04 · bounded draft, non-persisting preflight, and product-intent review.
 *
 * The invariant this file exists to hold: an admitted auth claim NEVER
 * authorises a product operation. Authorisation is a separate evaluation
 * against the authoritative allowlist plus a bound privacy version, and it is
 * recomputed here rather than carried forward from the session.
 */

export type DraftState =
  | "DRAFT_EMPTY"
  | "DRAFT_READY"
  | "PREFLIGHT_VALIDATING"
  | "PREFLIGHT_REJECTED"
  | "CANONICAL_INTENT_READY"
  | "PRODUCT_INTENT_AUTHORIZED"
  | "PRODUCT_INTENT_REJECTED_OR_CANCELLED";

/**
 * Preflight is explicitly non-persisting. This constant is asserted by test so
 * the guarantee cannot be quietly dropped by a later edit.
 */
export const PREFLIGHT_EFFECTS = Object.freeze({
  database: false,
  provider: false,
  archive: false,
  outbox: false,
  queue: false,
  node: false,
} as const);

export type PreflightVerdict =
  | { ok: true; state: "DRAFT_READY" }
  | { ok: false; state: "PREFLIGHT_REJECTED"; reason: string; detail: string };

/**
 * Source-derived ceilings. Kept explicit so the UI can state the bound rather
 * than silently truncating the Owner's text.
 */
export const DRAFT_CEILINGS = Object.freeze({
  maxCharacters: 32_000,
});

export function preflightDraft(input: {
  text: string;
  requestKind: string;
  artifactType?: string;
}): PreflightVerdict {
  const trimmed = input.text.trim();
  if (trimmed.length === 0) {
    return {
      ok: false,
      state: "PREFLIGHT_REJECTED",
      reason: "draft_empty",
      detail: "Write something before continuing.",
    };
  }
  if (trimmed.length > DRAFT_CEILINGS.maxCharacters) {
    return {
      ok: false,
      state: "PREFLIGHT_REJECTED",
      reason: "draft_over_ceiling",
      detail: `This draft is ${trimmed.length.toLocaleString()} characters. The limit is ${DRAFT_CEILINGS.maxCharacters.toLocaleString()}.`,
    };
  }

  // Reject a non-allowlisted operation before any canonical intent is built.
  if (input.requestKind === "artifact_generation") {
    if (input.artifactType === undefined || input.artifactType.length === 0) {
      return {
        ok: false,
        state: "PREFLIGHT_REJECTED",
        reason: "artifact_type_required",
        detail: "Choose what kind of artifact to generate.",
      };
    }
    const operationId = `artifact_generation:${input.artifactType}`;
    if (!isAuthoritativeProductOperation(operationId)) {
      const refusal = rejectNonAllowlistedOperation(operationId);
      return {
        ok: false,
        state: "PREFLIGHT_REJECTED",
        reason: "operation_not_allowlisted",
        detail: describeRefusal(refusal),
      };
    }
  }

  return { ok: true, state: "DRAFT_READY" };
}

function describeRefusal(refusal: unknown): string {
  // The contract owns the refusal shape; render it without asserting fields
  // that may not exist.
  if (
    typeof refusal === "object" &&
    refusal !== null &&
    "reason" in refusal &&
    typeof refusal.reason === "string"
  ) {
    return `This operation is not on the authoritative allowlist (${refusal.reason}).`;
  }
  return "This operation is not on the authoritative allowlist.";
}

export type CanonicalIntentReview = {
  state: DraftState;
  operationId?: string;
  workKind?: string;
  /** Exact privacy modes the contract sealed, or undefined when unsealed. */
  privacyModes?: readonly string[];
  /** True only when every independent predicate passed. */
  authorizationEligible: boolean;
  refusalReason?: string;
  disclosure: string;
};

/**
 * Builds the human-readable intent review.
 *
 * `auth` is required but is NOT sufficient: even a fully admitted auth claim
 * yields authorizationEligible=false unless the operation is allowlisted, the
 * privacy version matches, and the privacy mode seals. That conjunction is the
 * whole guard.
 */
export function reviewCanonicalIntent(input: {
  auth: Pick<ProductAuthProjection, "state" | "intentControlEligible">;
  requestKind: string;
  artifactType?: string;
  privacyVersion: string | null | undefined;
  requestsOnChainLedgerDestination?: boolean;
  usesPrivateObjectStorage?: boolean;
}): CanonicalIntentReview {
  if (!input.auth.intentControlEligible) {
    return {
      state: "PRODUCT_INTENT_REJECTED_OR_CANCELLED",
      authorizationEligible: false,
      refusalReason: "auth_claim_not_admitted",
      disclosure: "This session has not been admitted, so no product action can be authorized.",
    };
  }

  const intent = evaluateProductIntent({
    requestKind: input.requestKind,
    ...(input.artifactType === undefined ? {} : { artifactType: input.artifactType }),
    privacyVersion: input.privacyVersion,
  });

  if (!intent.green) {
    return {
      state: "PRODUCT_INTENT_REJECTED_OR_CANCELLED",
      authorizationEligible: false,
      refusalReason: intent.reason,
      disclosure: "This product intent cannot be authorized as written.",
    };
  }

  // PRODUCT_1 seals privacy as private object storage with no on-chain
  // destination. A request for an on-chain destination is refused here rather
  // than rendered as an available option.
  const privacy = evaluatePrivacyModeForProduct1({
    requestsOnChainLedgerDestination: input.requestsOnChainLedgerDestination ?? false,
    usesPrivateObjectStorage: input.usesPrivateObjectStorage ?? true,
    paddedBatchOrMixProven: false,
  });

  if (!privacy.sealed) {
    return {
      state: "PRODUCT_INTENT_REJECTED_OR_CANCELLED",
      authorizationEligible: false,
      refusalReason: privacy.reason,
      disclosure:
        privacy.reason === "on_chain_ledger_not_product_1"
          ? "This product does not open an on-chain ledger destination."
          : "Private object storage is required before an intent can be sealed.",
    };
  }

  return {
    state: "CANONICAL_INTENT_READY",
    operationId: intent.operation_id,
    workKind: intent.work_kind,
    privacyModes: privacy.modes,
    authorizationEligible: true,
    disclosure: `Review ${intent.operation_id} before authorizing. Authorizing is a separate, single-use action.`,
  };
}
