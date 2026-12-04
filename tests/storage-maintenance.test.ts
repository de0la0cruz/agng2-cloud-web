import type {
  OrdinaryStorageCleanupClaim,
  OrdinaryStorageCleanupResult,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import type { StorageMaintenanceRuntime } from "../lib/server/portal-adapters";
import { runStorageMaintenance } from "../netlify/functions/_shared/storage-maintenance-core";

const baseClaim = {
  claimVersion: "agng-ordinary-storage-cleanup-claim-v1" as const,
  cleanupId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  internalMemberId: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
  resourceId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  expectedResourceRowVersion: 2,
  expectedCleanupRowVersion: 1,
  attempt: 1,
  pass: "prompt_delete" as const,
  claimToken: "AZaz09_-AZaz09_-AZaz09_-",
  writeBarrierNotBefore: "2026-07-16T15:59:00.000Z",
  expiresAt: "2026-07-16T16:02:00.000Z",
};

function result(
  claim: OrdinaryStorageCleanupClaim,
  outcome: OrdinaryStorageCleanupResult["outcome"],
): OrdinaryStorageCleanupResult {
  return {
    resultVersion: "agng-ordinary-storage-cleanup-result-v1",
    claimId: claim.claimId,
    cleanupId: claim.cleanupId,
    resourceId: claim.resourceId,
    storageBucket: claim.storageBucket,
    objectType: claim.objectType,
    outcome,
    safeCode: "bounded_result",
    rowVersion: 3,
    ...(outcome === "retry_scheduled" ? {} : { completedAt: "2026-07-16T16:00:00.000Z" }),
  };
}

function runtimeFor(claims: OrdinaryStorageCleanupClaim[]) {
  let current: OrdinaryStorageCleanupClaim | undefined;
  const acknowledgeStorageCleanup = vi.fn(
    async (input: Parameters<StorageMaintenanceRuntime["queue"]["acknowledgeStorageCleanup"]>[0]) =>
      result(current!, input.outcome),
  );
  const failStorageCleanup = vi.fn(async () => result(current!, "retry_scheduled"));
  const deleteExactObject = vi.fn(async (): Promise<"applied" | "already_absent"> => "applied");
  const runtime: StorageMaintenanceRuntime = {
    queue: {
      async claimStorageCleanup() {
        current = claims.shift();
        return current ?? null;
      },
      acknowledgeStorageCleanup,
      failStorageCleanup,
    },
    storageDeletion: { deleteExactObject },
    adapterIdentity: {
      kind: "test",
      queue: "test_storage_cleanup_queue",
      storage: "test_storage_deleter",
      buildIdentity: "agng-test-build-0001",
    },
  };
  return { runtime, acknowledgeStorageCleanup, failStorageCleanup, deleteExactObject };
}

describe("bounded ordinary Storage maintenance", () => {
  it("deletes prompt post-import ingress and expired egress by exact claimed key", async () => {
    const ingress: OrdinaryStorageCleanupClaim = {
      ...baseClaim,
      claimId: "7643992c-1451-4418-b5be-9a2277c59ab8",
      storageBucket: "ingress",
      objectType: "member_upload",
      reason: "import_completed",
      opaqueObjectKey: "member/upload/opaque-source",
    };
    const egress: OrdinaryStorageCleanupClaim = {
      ...baseClaim,
      claimId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
      cleanupId: "7cfb7e18-3d8d-4a99-a86d-68e94d331022",
      resourceId: "44f876ef-7263-48bc-a564-aab88c92d254",
      storageBucket: "egress",
      objectType: "result_artifact",
      reason: "retention_expired",
      opaqueObjectKey: "member/job/opaque-result",
    };
    const fixture = runtimeFor([ingress, egress]);
    fixture.deleteExactObject
      .mockResolvedValueOnce("applied")
      .mockResolvedValueOnce("already_absent");
    await expect(
      runStorageMaintenance(
        fixture.runtime,
        3,
        () => 0,
        () => Date.parse("2026-07-16T16:00:00Z"),
      ),
    ).resolves.toEqual({
      processed: 2,
      applied: 1,
      alreadyAbsent: 1,
      idempotent: 0,
      retryScheduled: 0,
    });
    expect(fixture.deleteExactObject).toHaveBeenNthCalledWith(
      1,
      "ingress",
      ingress.opaqueObjectKey,
    );
    expect(fixture.deleteExactObject).toHaveBeenNthCalledWith(2, "egress", egress.opaqueObjectKey);
    expect(fixture.acknowledgeStorageCleanup).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ safeCode: "import_completed_deleted" }),
    );
    expect(fixture.acknowledgeStorageCleanup).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ safeCode: "retention_expired_already_absent" }),
    );
  });

  it("fails a premature claim without touching Storage and schedules provider failures", async () => {
    const premature: OrdinaryStorageCleanupClaim = {
      ...baseClaim,
      claimId: "7643992c-1451-4418-b5be-9a2277c59ab8",
      storageBucket: "ingress",
      objectType: "member_upload",
      reason: "import_completed",
      opaqueObjectKey: "member/upload/opaque-source",
      writeBarrierNotBefore: "2026-07-16T16:01:00.000Z",
      expiresAt: "2026-07-16T16:03:00.000Z",
    };
    const fixture = runtimeFor([premature]);
    await expect(
      runStorageMaintenance(
        fixture.runtime,
        1,
        () => 0,
        () => Date.parse("2026-07-16T16:00:00Z"),
      ),
    ).resolves.toMatchObject({ processed: 1, retryScheduled: 1 });
    expect(fixture.deleteExactObject).not.toHaveBeenCalled();
    expect(fixture.acknowledgeStorageCleanup).not.toHaveBeenCalled();
    expect(fixture.failStorageCleanup).toHaveBeenCalledWith(
      expect.objectContaining({ safeCode: "import_completed_retry_required" }),
    );
  });

  it("stops before leasing work without an exact delete-and-ack budget", async () => {
    let elapsed = 0;
    let claims = 0;
    const claim: OrdinaryStorageCleanupClaim = {
      ...baseClaim,
      claimId: "7643992c-1451-4418-b5be-9a2277c59ab8",
      storageBucket: "ingress",
      objectType: "member_upload",
      reason: "quarantined",
      opaqueObjectKey: "member/upload/quarantined-source",
    };
    const runtime: StorageMaintenanceRuntime = {
      queue: {
        async claimStorageCleanup() {
          claims += 1;
          elapsed += 10_000;
          return claim;
        },
        async acknowledgeStorageCleanup(input) {
          elapsed += 2_000;
          return result(claim, input.outcome);
        },
        async failStorageCleanup() {
          throw new Error("unexpected failure");
        },
      },
      storageDeletion: {
        async deleteExactObject() {
          elapsed += 5_000;
          return "already_absent";
        },
      },
      adapterIdentity: {
        kind: "test",
        queue: "test_storage_cleanup_queue",
        storage: "test_storage_deleter",
        buildIdentity: "agng-test-build-0001",
      },
    };
    await expect(
      runStorageMaintenance(
        runtime,
        3,
        () => elapsed,
        () => Date.parse("2026-07-16T16:00:00Z"),
      ),
    ).resolves.toEqual({
      processed: 1,
      applied: 0,
      alreadyAbsent: 1,
      idempotent: 0,
      retryScheduled: 0,
    });
    expect(claims).toBe(1);
    expect(elapsed).toBe(17_000);
  });

  it("retries a late-resolving claim without deleting or leasing another object", async () => {
    let elapsed = 0;
    let resolveClaim!: (claim: OrdinaryStorageCleanupClaim) => void;
    const lateClaim = new Promise<OrdinaryStorageCleanupClaim>((resolve) => {
      resolveClaim = resolve;
    });
    const claim: OrdinaryStorageCleanupClaim = {
      ...baseClaim,
      claimId: "7643992c-1451-4418-b5be-9a2277c59ab8",
      storageBucket: "ingress",
      objectType: "member_upload",
      reason: "quarantined",
      opaqueObjectKey: "member/upload/quarantined-source",
    };
    const claimStorageCleanup = vi.fn(() => lateClaim);
    const failStorageCleanup = vi.fn(async () => result(claim, "retry_scheduled"));
    const deleteExactObject = vi.fn(async () => "applied" as const);
    const runtime: StorageMaintenanceRuntime = {
      queue: {
        claimStorageCleanup,
        async acknowledgeStorageCleanup(input) {
          return result(claim, input.outcome);
        },
        failStorageCleanup,
      },
      storageDeletion: { deleteExactObject },
      adapterIdentity: {
        kind: "test",
        queue: "test_storage_cleanup_queue",
        storage: "test_storage_deleter",
        buildIdentity: "agng-test-build-0001",
      },
    };

    const execution = runStorageMaintenance(
      runtime,
      3,
      () => elapsed,
      () => Date.parse("2026-07-16T16:00:00Z"),
    );
    await vi.waitFor(() => expect(claimStorageCleanup).toHaveBeenCalledOnce());
    elapsed = 17_000;
    resolveClaim(claim);
    await expect(execution).resolves.toMatchObject({ processed: 1, retryScheduled: 1 });
    expect(deleteExactObject).not.toHaveBeenCalled();
    expect(failStorageCleanup).toHaveBeenCalledWith(
      expect.objectContaining({ safeCode: "quarantined_reconciliation_budget_exhausted" }),
    );
    expect(claimStorageCleanup).toHaveBeenCalledOnce();
  });

  it("rejects claim counts outside the hard invocation bound", async () => {
    await expect(runStorageMaintenance({} as StorageMaintenanceRuntime, 4)).rejects.toThrow(
      "Storage maintenance claim bound must be 1-3",
    );
  });
});
