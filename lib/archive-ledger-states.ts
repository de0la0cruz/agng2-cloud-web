import {
  assertJobTransitionAllowed,
  evaluateArchiveSubmissionIdempotency,
  isJobTransitionAllowed,
  PRODUCT_1_FORBIDDEN_AEN_SYMBOLS,
} from "@agng/cloud-contracts";

/**
 * A1-06 · submission idempotency, job lifecycle truth, and the ledger path.
 *
 * The order specifies a full archive → transaction → CheckTx → commit →
 * readback chain. A source inventory found none of it: there is no archive
 * create, no readback, no transaction, no CheckTx, and no commit concept in
 * typed source, and PRODUCT_1 seals privacy as no_on_chain_ledger_destination.
 *
 * The honest consequence is that ARCHIVE_STORED_READBACK_VERIFIED — the only
 * state the order permits to say "Archived" — is UNREACHABLE in this product
 * cut. This module makes that structural rather than incidental: there is no
 * code path that can produce it, and a test asserts none exists.
 */

export type ArchiveSubmissionState =
  /** No submission has been made. */
  | "ARCHIVE_NOT_REQUESTED"
  /** An identical canonical request already exists; the prior effect stands. */
  | "SUBMISSION_RETURNED_EXISTING"
  /** Same key, different digest. Never silently overwritten. */
  | "SUBMISSION_CONFLICT"
  /** The ledger branch is sealed shut for PRODUCT_1. */
  | "LEDGER_PRIVACY_BRANCH_BLOCKED";

/**
 * The single label the order reserves for a verified archive. Exported as a
 * constant so the guard test can prove no code path returns it.
 */
export const ARCHIVE_VERIFIED_LABEL = "ARCHIVE_STORED_READBACK_VERIFIED" as const;

export const ARCHIVE_LEDGER_EXTERNAL_GAPS = Object.freeze([
  {
    row: "archive_stored_readback_verified",
    absent_capability:
      "immutable conditional-create plus ciphertext-envelope readback verification",
    contract_evidence:
      "no archive create or readback symbol exists in cloud-contracts; evaluateArchiveSubmissionIdempotency only classifies duplicates",
    production_rendering: "UNREACHABLE_NEVER_CLAIMED",
  },
  {
    row: "transaction_draft_fee_and_final_signature",
    absent_capability: "typed transaction drafting, fee quoting, and final signature",
    contract_evidence:
      "ProductPrivacyModeSchema seals no_on_chain_ledger_destination for PRODUCT_1",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "mempool_precheck_and_commit_states",
    absent_capability:
      "mempool precheck acceptance, commit pending, committed execution result, and finality",
    contract_evidence:
      "the corresponding submission symbols are on the PRODUCT_1 deny-list and asserted absent from product source",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "ledger_state_readback",
    absent_capability: "committed application-state delta readback",
    contract_evidence: "no readback symbol exists anywhere in the repository",
    production_rendering: "DISABLED_TRUTHFUL",
  },
] as const);

/**
 * The ledger branch never opens in this product cut. Exposed as a function so
 * callers cannot pass a flag that flips it.
 */
export function ledgerBranchDisposition(): {
  state: ArchiveSubmissionState;
  ledgerControlEnabled: false;
  bftFaultTolerance: 0;
  independentValidatorAttestation: false;
  text: string;
} {
  return {
    state: "LEDGER_PRIVACY_BRANCH_BLOCKED",
    ledgerControlEnabled: false,
    bftFaultTolerance: 0,
    independentValidatorAttestation: false,
    text: "This product stores results in private object storage and opens no ledger destination.",
  };
}

export type SubmissionProjection = {
  state: ArchiveSubmissionState;
  decision?: "return_existing" | "conflict";
  /** A duplicate never creates a second effect. */
  createsNewEffect: boolean;
  text: string;
};

/**
 * Classifies a resubmission. A duplicate click, reload, or retry must return
 * the existing effect rather than creating a second one; a same-key different-
 * digest submission is a conflict the Owner has to resolve, never an
 * overwrite.
 */
export function projectArchiveSubmission(input: {
  existingCanonicalRequestSha256: string;
  candidateCanonicalRequestSha256: string;
}): SubmissionProjection {
  const decision = evaluateArchiveSubmissionIdempotency(input);
  if (decision === "return_existing") {
    return {
      state: "SUBMISSION_RETURNED_EXISTING",
      decision,
      createsNewEffect: false,
      text: "This request was already submitted. Showing the existing result rather than submitting again.",
    };
  }
  return {
    state: "SUBMISSION_CONFLICT",
    decision,
    createsNewEffect: false,
    text: "A different request already exists under this key. Nothing was overwritten.",
  };
}

/**
 * Job lifecycle transitions are guarded by the contract's own machine.
 * LEGAL_JOB_TRANSITIONS is module-private, so this must ask rather than
 * reimplement the graph — reimplementing it would let the UI drift from the
 * server's notion of legality.
 */
export function canAdvanceJob(from: string, to: string): boolean {
  return isJobTransitionAllowed(
    from as Parameters<typeof isJobTransitionAllowed>[0],
    to as Parameters<typeof isJobTransitionAllowed>[1],
  );
}

export function assertJobAdvance(from: string, to: string): void {
  assertJobTransitionAllowed(
    from as Parameters<typeof assertJobTransitionAllowed>[0],
    to as Parameters<typeof assertJobTransitionAllowed>[1],
  );
}

/**
 * Guards A1 source against reintroducing a submission symbol the product
 * forbids. The deny-list itself comes from the contract.
 */
export function sourceIsFreeOfForbiddenSubmissionSymbols(sourceText: string): boolean {
  return !PRODUCT_1_FORBIDDEN_AEN_SYMBOLS.some((symbol) => sourceText.includes(symbol));
}
