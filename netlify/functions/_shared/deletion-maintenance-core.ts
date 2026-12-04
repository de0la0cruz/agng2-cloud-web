import type { DeletionMaintenanceRuntime } from "../../../lib/server/portal-adapters";

export interface DeletionMaintenanceCounts {
  processed: number;
  applied: number;
  alreadyAbsent: number;
  idempotent: number;
  retryScheduled: number;
}

const MAXIMUM_CLAIMS_PER_INVOCATION = 3;
const EXECUTION_DEADLINE_MILLISECONDS = 24_000;
// A fresh database claim may spend up to four seconds connecting and executing. Provider adapters
// abort after five seconds; keep three more seconds for the exact acknowledgement or retry.
const REQUIRED_NEW_CLAIM_MILLISECONDS = 12_000;
const REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS = 8_000;

type MonotonicClock = () => number;

function monotonicNow(clock: MonotonicClock): number {
  const value = clock();
  if (!Number.isFinite(value) || value < 0) {
    throw new Error("Deletion maintenance clock is invalid");
  }
  return value;
}

/** Claims and reconciles a bounded number of exact deletion phases; no target data is returned. */
export async function runDeletionMaintenance(
  runtime: DeletionMaintenanceRuntime,
  maximumClaims = MAXIMUM_CLAIMS_PER_INVOCATION,
  clock: MonotonicClock = () => performance.now(),
): Promise<DeletionMaintenanceCounts> {
  if (
    !Number.isInteger(maximumClaims) ||
    maximumClaims < 1 ||
    maximumClaims > MAXIMUM_CLAIMS_PER_INVOCATION
  ) {
    throw new Error("Deletion maintenance claim bound must be 1-3");
  }
  const deadline = monotonicNow(clock) + EXECUTION_DEADLINE_MILLISECONDS;
  const counts: DeletionMaintenanceCounts = {
    processed: 0,
    applied: 0,
    alreadyAbsent: 0,
    idempotent: 0,
    retryScheduled: 0,
  };
  for (let index = 0; index < maximumClaims; index += 1) {
    if (deadline - monotonicNow(clock) < REQUIRED_NEW_CLAIM_MILLISECONDS) break;
    const claim = await runtime.queue.claimDeletionWork(120);
    if (!claim) break;
    counts.processed += 1;
    if (deadline - monotonicNow(clock) < REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS) {
      const result = await runtime.queue.failDeletionWork({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: `${claim.phase}_reconciliation_budget_exhausted`,
      });
      if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
      break;
    }
    try {
      const outcome =
        claim.phase === "identity_mapping"
          ? await runtime.identityDeletion.deleteExactIdentity(
              claim.immutableIdentitySubject!,
              claim.claimId,
            )
          : await runtime.storageDeletion.deleteExactObject(
              claim.phase === "ingress_storage" ? "ingress" : "egress",
              claim.opaqueObjectKey!,
            );
      const result = await runtime.queue.acknowledgeDeletionWork({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        outcome,
        safeCode:
          outcome === "applied" ? `${claim.phase}_deleted` : `${claim.phase}_already_absent`,
      });
      if (result.outcome === "applied") counts.applied += 1;
      else if (result.outcome === "already_absent") counts.alreadyAbsent += 1;
      else if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
    } catch {
      const result = await runtime.queue.failDeletionWork({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: `${claim.phase}_retry_required`,
      });
      if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
    }
  }
  return counts;
}
