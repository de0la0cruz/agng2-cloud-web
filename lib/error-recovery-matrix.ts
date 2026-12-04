/**
 * A1-08 · error, offline, reconciliation, and idempotency matrix.
 *
 * Each row is frozen data rather than scattered conditionals so the whole
 * matrix can be asserted at once. The invariant that matters: a row whose
 * effect status is PENDING, UNKNOWN, or COMMITTED must never offer a plain
 * retry, because retrying an effect that may already have happened is how you
 * get a double charge or a duplicate record.
 */

export type EffectStatus = "NONE" | "PENDING" | "UNKNOWN" | "COMMITTED";

export type ErrorRow = {
  /** Stable identifier for the row. */
  id: string;
  /** What produced this state. */
  trigger: string;
  /** Visible heading. Identifies the problem in text, never by colour alone. */
  title: string;
  /** Explanatory body. */
  text: string;
  /** Whether a durable effect may exist. Drives everything else. */
  effectStatus: EffectStatus;
  /** Controls the Owner may use. */
  controlsEnabled: readonly string[];
  /** Controls that must be unavailable in this state. */
  controlsDisabled: readonly string[];
  /** The one safe thing to do next. */
  safeNextAction: string;
  /** How server truth is re-established when the client cannot know. */
  reconstructionRoute: string;
  /** What a repeat submission must do. */
  idempotencyExpectation: "no_effect" | "return_existing" | "conflict" | "not_applicable";
  /** Whether the client may make network calls in this state. */
  networkCallsPermitted: boolean;
  /** Whether local draft data survives. */
  dataRetained: boolean;
  /** Live-region politeness for announcement. */
  liveRegion: "polite" | "assertive" | "none";
};

/** Retry is only ever safe when no durable effect can exist. */
export function retryIsSafe(row: Pick<ErrorRow, "effectStatus">): boolean {
  return row.effectStatus === "NONE";
}

export const ERROR_MATRIX: readonly ErrorRow[] = Object.freeze([
  {
    id: "no_session",
    trigger: "No admitted pairing or bridge signature",
    title: "Not paired",
    text: "This device is not paired, so no product action can be authorized.",
    effectStatus: "NONE",
    controlsEnabled: ["pair_device"],
    controlsDisabled: ["submit", "authorize_intent"],
    safeNextAction: "Pair this device.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "auth_class_refused",
    trigger: "A wallet session, SIWE signature, or HTTP 200 offered as authorization",
    title: "Not a valid authorization",
    text: "That is not product authorization in this product.",
    effectStatus: "NONE",
    controlsEnabled: ["pair_device"],
    controlsDisabled: ["submit", "authorize_intent"],
    safeNextAction: "Use device pairing or a bridge-signed request.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "bridge_timestamp_stale",
    trigger: "Bridge signature outside the admitted freshness window",
    title: "Signature expired",
    text: "This signature is outside the freshness window and cannot be used.",
    effectStatus: "NONE",
    controlsEnabled: ["resign_request"],
    controlsDisabled: ["submit"],
    safeNextAction: "Sign the request again.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "draft_over_ceiling",
    trigger: "Draft exceeds the source-derived character ceiling",
    title: "Draft too long",
    text: "This draft is longer than the limit. Nothing was sent or truncated.",
    effectStatus: "NONE",
    controlsEnabled: ["edit_draft"],
    controlsDisabled: ["submit"],
    safeNextAction: "Shorten the draft.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "operation_not_allowlisted",
    trigger: "Requested operation is not on the authoritative allowlist",
    title: "Operation unavailable",
    text: "This operation is not one this product performs.",
    effectStatus: "NONE",
    controlsEnabled: ["choose_operation"],
    controlsDisabled: ["submit"],
    safeNextAction: "Choose a supported operation.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "privacy_version_mismatch",
    trigger: "Bound privacy version differs from the current policy",
    title: "Privacy policy changed",
    text: "The privacy policy version changed. Review it before continuing.",
    effectStatus: "NONE",
    controlsEnabled: ["review_policy"],
    controlsDisabled: ["submit", "authorize_intent"],
    safeNextAction: "Review the current privacy policy.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "provider_spend_paused",
    trigger: "providerSpendPaused is set, or intake is not active",
    title: "Provider work paused",
    text: "Provider work is paused. Nothing was sent.",
    effectStatus: "NONE",
    controlsEnabled: [],
    controlsDisabled: ["submit", "request_provider"],
    safeNextAction: "Wait until provider work resumes.",
    reconstructionRoute: "server admission state",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "provider_budget_exhausted",
    trigger: "Allowance watermark reached exhausted or intake_paused",
    title: "Allowance reached",
    text: "The provider allowance is used up. Nothing was sent.",
    effectStatus: "NONE",
    controlsEnabled: [],
    controlsDisabled: ["submit", "request_provider"],
    safeNextAction: "Wait for the allowance to reset.",
    reconstructionRoute: "server watermark state",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "provider_execution_started",
    trigger: "Execution began and has not settled",
    title: "Working",
    text: "This request is running.",
    effectStatus: "PENDING",
    controlsEnabled: ["cancel_request"],
    controlsDisabled: ["submit", "retry"],
    safeNextAction: "Wait, or cancel.",
    reconstructionRoute: "poll job events by job id",
    idempotencyExpectation: "return_existing",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "provider_uncertain",
    trigger: "Any of the six uncertainty reasons",
    title: "Outcome unknown",
    text: "This request may have reached the provider. Spend is paused until it is reconciled.",
    effectStatus: "UNKNOWN",
    controlsEnabled: [],
    controlsDisabled: ["submit", "retry", "request_provider"],
    safeNextAction: "Wait for reconciliation. Do not resubmit.",
    reconstructionRoute: "server uncertainty record and incident id",
    idempotencyExpectation: "return_existing",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "response_lost_offline",
    trigger: "Network lost after a submission left the device",
    title: "Connection lost",
    text: "The connection dropped after this was sent. Whether it arrived is not yet known.",
    effectStatus: "UNKNOWN",
    controlsEnabled: [],
    controlsDisabled: ["submit", "retry"],
    safeNextAction: "Reconnect and let the state reconcile.",
    reconstructionRoute: "re-read job state by id on reconnect",
    idempotencyExpectation: "return_existing",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "duplicate_submission_same_digest",
    trigger: "Duplicate click, reload, or second tab with an identical request",
    title: "Already submitted",
    text: "This request was already submitted. Showing the existing one.",
    effectStatus: "COMMITTED",
    controlsEnabled: ["view_existing"],
    controlsDisabled: ["submit", "retry"],
    safeNextAction: "Open the existing result.",
    reconstructionRoute: "existing effect by canonical request digest",
    idempotencyExpectation: "return_existing",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "submission_conflict_different_digest",
    trigger: "Same idempotency key with a different canonical digest",
    title: "Conflicting request",
    text: "A different request already exists under this key. Nothing was overwritten.",
    effectStatus: "COMMITTED",
    controlsEnabled: ["view_existing", "start_new_request"],
    controlsDisabled: ["retry"],
    safeNextAction: "Review the existing request before starting another.",
    reconstructionRoute: "existing effect by canonical request digest",
    idempotencyExpectation: "conflict",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "assertive",
  },
  {
    id: "job_illegal_transition",
    trigger: "A state change the contract machine refuses",
    title: "Cannot continue from here",
    text: "This step is not available from the current state.",
    effectStatus: "NONE",
    controlsEnabled: ["refresh_state"],
    controlsDisabled: ["submit"],
    safeNextAction: "Refresh to see the current state.",
    reconstructionRoute: "re-read job state by id",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: true,
    dataRetained: true,
    liveRegion: "polite",
  },
  {
    id: "ledger_branch_unavailable",
    trigger: "A ledger destination was requested",
    title: "Not available",
    text: "This product stores results in private object storage and opens no ledger destination.",
    effectStatus: "NONE",
    controlsEnabled: [],
    controlsDisabled: ["open_ledger", "sign_transaction"],
    safeNextAction: "Continue without a ledger destination.",
    reconstructionRoute: "none required",
    idempotencyExpectation: "not_applicable",
    networkCallsPermitted: false,
    dataRetained: true,
    liveRegion: "polite",
  },
] as const);

export function findErrorRow(id: string): ErrorRow | undefined {
  return ERROR_MATRIX.find((row) => row.id === id);
}

/** Rows where a durable effect may exist and a plain retry must be withheld. */
export function rowsWhereRetryIsUnsafe(): readonly ErrorRow[] {
  return ERROR_MATRIX.filter((row) => !retryIsSafe(row));
}
