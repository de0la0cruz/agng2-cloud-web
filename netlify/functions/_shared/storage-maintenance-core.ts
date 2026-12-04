import type { StorageMaintenanceRuntime } from "../../../lib/server/portal-adapters";

export interface StorageMaintenanceCounts {
  processed: number;
  applied: number;
  alreadyAbsent: number;
  idempotent: number;
  retryScheduled: number;
}

const MAXIMUM_CLAIMS_PER_INVOCATION = 3;
const EXECUTION_DEADLINE_MILLISECONDS = 24_000;
const REQUIRED_NEW_CLAIM_MILLISECONDS = 12_000;
const REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS = 8_000;

type MonotonicClock = () => number;
type WallClock = () => number;

function monotonicNow(clock: MonotonicClock): number {
  const value = clock();
  if (!Number.isFinite(value) || value < 0) throw new Error("Storage maintenance clock is invalid");
  return value;
}

/** Reconciles a bounded set of database-authorized exact objects without listing either bucket. */
export async function runStorageMaintenance(
  runtime: StorageMaintenanceRuntime,
  maximumClaims = MAXIMUM_CLAIMS_PER_INVOCATION,
  clock: MonotonicClock = () => performance.now(),
  wallClock: WallClock = () => Date.now(),
): Promise<StorageMaintenanceCounts> {
  if (
    !Number.isInteger(maximumClaims) ||
    maximumClaims < 1 ||
    maximumClaims > MAXIMUM_CLAIMS_PER_INVOCATION
  ) {
    throw new Error("Storage maintenance claim bound must be 1-3");
  }
  const deadline = monotonicNow(clock) + EXECUTION_DEADLINE_MILLISECONDS;
  const counts: StorageMaintenanceCounts = {
    processed: 0,
    applied: 0,
    alreadyAbsent: 0,
    idempotent: 0,
    retryScheduled: 0,
  };
  for (let index = 0; index < maximumClaims; index += 1) {
    if (deadline - monotonicNow(clock) < REQUIRED_NEW_CLAIM_MILLISECONDS) break;
    const claim = await runtime.queue.claimStorageCleanup(120);
    if (!claim) break;
    counts.processed += 1;
    if (deadline - monotonicNow(clock) < REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS) {
      const result = await runtime.queue.failStorageCleanup({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: `${claim.reason}_reconciliation_budget_exhausted`,
      });
      if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
      break;
    }
    try {
      if (Date.parse(claim.writeBarrierNotBefore) > wallClock()) {
        throw new Error("Storage cleanup write barrier has not elapsed");
      }
      const outcome = await runtime.storageDeletion.deleteExactObject(
        claim.storageBucket,
        claim.opaqueObjectKey,
      );
      const result = await runtime.queue.acknowledgeStorageCleanup({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        outcome,
        safeCode:
          outcome === "applied" ? `${claim.reason}_deleted` : `${claim.reason}_already_absent`,
      });
      if (result.outcome === "applied") counts.applied += 1;
      else if (result.outcome === "already_absent") counts.alreadyAbsent += 1;
      else if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
    } catch {
      const result = await runtime.queue.failStorageCleanup({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: `${claim.reason}_retry_required`,
      });
      if (result.outcome === "idempotent") counts.idempotent += 1;
      else counts.retryScheduled += 1;
    }
  }
  return counts;
}
