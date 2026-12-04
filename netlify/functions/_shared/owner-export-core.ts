import {
  OwnerMemberExportClaimSchema,
  OwnerMemberExportFinalizeResultSchema,
  type OwnerMemberExportClaim,
  type OwnerMemberExportFinalizeResult,
} from "@agng/cloud-contracts";

import type { OwnerExportRuntime } from "../../../lib/server/portal-adapters";

export interface OwnerExportCounts {
  processed: number;
  created: number;
  alreadyPresent: number;
  finalized: number;
  idempotent: number;
  deletionCleanupRequired: number;
  retryScheduled: number;
  failedTerminal: number;
}

const MAXIMUM_CLAIMS_PER_INVOCATION = 1;
const EXECUTION_DEADLINE_MILLISECONDS = 24_000;
const REQUIRED_NEW_CLAIM_MILLISECONDS = 22_000;
const REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS = 18_000;

type MonotonicClock = () => number;
type WallClock = () => number;

function now(clock: MonotonicClock): number {
  const value = clock();
  if (!Number.isFinite(value) || value < 0) throw new Error("Owner export clock is invalid");
  return value;
}

function assertResultBoundToClaim(
  candidate: OwnerMemberExportFinalizeResult,
  claim: OwnerMemberExportClaim,
): OwnerMemberExportFinalizeResult {
  const result = OwnerMemberExportFinalizeResultSchema.parse(candidate);
  if (
    result.commandId !== claim.commandId ||
    result.exportId !== claim.exportId ||
    result.internalMemberId !== claim.internalMemberId ||
    result.opaqueObjectKey !== claim.opaqueObjectKey ||
    result.mediaType !== claim.mediaType ||
    result.documentSha256 !== claim.documentSha256 ||
    result.documentBytes !== claim.documentBytes ||
    result.recordCount !== claim.recordCount
  ) {
    throw new Error("Owner export result does not match its exact claim");
  }
  return result;
}

function tallyResult(counts: OwnerExportCounts, result: OwnerMemberExportFinalizeResult): void {
  if (result.outcome === "finalized") counts.finalized += 1;
  else if (result.outcome === "idempotent") counts.idempotent += 1;
  else if (result.outcome === "deletion_cleanup_required") {
    counts.deletionCleanupRequired += 1;
  } else if (result.outcome === "retry_scheduled") counts.retryScheduled += 1;
  else counts.failedTerminal += 1;
}

/** Claims at most one canonical export and reconciles its exact create-only object before finalize. */
export async function runOwnerExport(
  runtime: OwnerExportRuntime,
  maximumClaims = MAXIMUM_CLAIMS_PER_INVOCATION,
  monotonicClock: MonotonicClock = () => performance.now(),
  wallClock: WallClock = () => Date.now(),
): Promise<OwnerExportCounts> {
  if (
    !Number.isInteger(maximumClaims) ||
    maximumClaims < 1 ||
    maximumClaims > MAXIMUM_CLAIMS_PER_INVOCATION
  ) {
    throw new Error("Owner export claim bound must be exactly 1");
  }
  const deadline = now(monotonicClock) + EXECUTION_DEADLINE_MILLISECONDS;
  const counts: OwnerExportCounts = {
    processed: 0,
    created: 0,
    alreadyPresent: 0,
    finalized: 0,
    idempotent: 0,
    deletionCleanupRequired: 0,
    retryScheduled: 0,
    failedTerminal: 0,
  };

  if (deadline - now(monotonicClock) < REQUIRED_NEW_CLAIM_MILLISECONDS) return counts;
  const claimed = await runtime.queue.claimExport(120);
  if (!claimed) return counts;
  const claim = OwnerMemberExportClaimSchema.parse(claimed);
  counts.processed = 1;

  if (deadline - now(monotonicClock) < REQUIRED_CLAIM_RECONCILIATION_MILLISECONDS) {
    const result = assertResultBoundToClaim(
      await runtime.queue.failExport({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: "owner_export_reconciliation_budget_exhausted",
      }),
      claim,
    );
    tallyResult(counts, result);
    return counts;
  }

  if (Date.parse(claim.expiresAt) <= wallClock()) {
    const result = assertResultBoundToClaim(
      await runtime.queue.failExport({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: "owner_export_claim_expired",
      }),
      claim,
    );
    tallyResult(counts, result);
    return counts;
  }

  const exactBytes = new TextEncoder().encode(claim.canonicalDocument);
  let write: { outcome: "created" | "already_present" };
  try {
    write = await runtime.storage.writeOrVerifyExactExportObject(claim, exactBytes);
  } catch {
    const result = assertResultBoundToClaim(
      await runtime.queue.failExport({
        claimId: claim.claimId,
        claimToken: claim.claimToken,
        safeCode: "owner_export_storage_unverified",
      }),
      claim,
    );
    tallyResult(counts, result);
    return counts;
  }

  if (write.outcome === "created") counts.created = 1;
  else counts.alreadyPresent = 1;

  // Finalization is commit-ambiguous. Never issue a conflicting fail after attempting it: a later
  // signed command replay or lease retry reconciles the database's persisted outcome.
  const result = assertResultBoundToClaim(
    await runtime.queue.finalizeExport({
      claimId: claim.claimId,
      claimToken: claim.claimToken,
      observedObjectKey: claim.opaqueObjectKey,
      observedMediaType: claim.mediaType,
      observedBytes: claim.documentBytes,
      observedSha256: claim.documentSha256,
    }),
    claim,
  );
  tallyResult(counts, result);
  return counts;
}
