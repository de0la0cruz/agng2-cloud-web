import type { DeletionMaintenanceClaim, DeletionMaintenanceResult } from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import type { DeletionMaintenanceRuntime } from "../lib/server/portal-adapters";
import {
  ExactStorageDeletionUnavailableError,
  SupabaseExactStorageDeletionAdapter,
} from "../lib/server/supabase-exact-storage-deletion-adapter";
import { runDeletionMaintenance } from "../netlify/functions/_shared/deletion-maintenance-core";

const baseClaim = {
  claimVersion: "agng-deletion-maintenance-claim-v1" as const,
  deletionId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  internalMemberId: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
  expectedRowVersion: 1,
  attempt: 1,
  claimToken: "AZaz09_-AZaz09_-AZaz09_-",
  expiresAt: new Date(Date.now() + 120_000).toISOString(),
};

function result(
  claim: DeletionMaintenanceClaim,
  outcome: DeletionMaintenanceResult["outcome"],
): DeletionMaintenanceResult {
  return {
    resultVersion: "agng-deletion-maintenance-result-v1",
    claimId: claim.claimId,
    deletionId: claim.deletionId,
    phase: claim.phase,
    outcome,
    safeCode: "bounded_result",
    rowVersion: 2,
    ...(outcome === "retry_scheduled" ? {} : { completedAt: new Date().toISOString() }),
  };
}

describe("bounded deletion maintenance", () => {
  it("reconciles applied, already-absent, and partial failure without exposing targets", async () => {
    const claims: DeletionMaintenanceClaim[] = [
      {
        ...baseClaim,
        claimId: "37958a5c-67a0-45d9-9156-465bf28a0990",
        phase: "ingress_storage",
        opaqueObjectKey: "member/opaque-one/source",
      },
      {
        ...baseClaim,
        claimId: "7643992c-1451-4418-b5be-9a2277c59ab8",
        phase: "identity_mapping",
        immutableIdentitySubject: "identity-subject-one",
      },
      {
        ...baseClaim,
        claimId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
        phase: "egress_storage",
        opaqueObjectKey: "member/opaque-result/file",
      },
    ];
    const acknowledged: DeletionMaintenanceClaim[] = [];
    const failed: DeletionMaintenanceClaim[] = [];
    let currentClaim: DeletionMaintenanceClaim | undefined;
    const runtime: DeletionMaintenanceRuntime = {
      queue: {
        async claimDeletionWork() {
          currentClaim = claims.shift();
          return currentClaim ?? null;
        },
        async acknowledgeDeletionWork(input) {
          acknowledged.push(currentClaim!);
          return result(currentClaim!, input.outcome);
        },
        async failDeletionWork() {
          failed.push(currentClaim!);
          return result(currentClaim!, "retry_scheduled");
        },
      },
      storageDeletion: {
        async deleteExactObject(bucket) {
          if (bucket === "ingress") return "already_absent";
          throw new Error("temporary provider failure");
        },
      },
      identityDeletion: {
        async deleteExactIdentity() {
          return "applied";
        },
      },
      adapterIdentity: {
        kind: "test",
        queue: "test_deletion_queue",
        storage: "test_storage_deleter",
        identity: "test_identity_deleter",
        buildIdentity: "agng-test-build-0001",
      },
    };
    await expect(runDeletionMaintenance(runtime, 3)).resolves.toEqual({
      processed: 3,
      applied: 1,
      alreadyAbsent: 1,
      idempotent: 0,
      retryScheduled: 1,
    });
    expect(acknowledged).toHaveLength(2);
    expect(failed).toHaveLength(1);
  });

  it("stops before leasing work that cannot retain the provider-and-ack budget", async () => {
    let elapsed = 0;
    let claimCalls = 0;
    const claim: DeletionMaintenanceClaim = {
      ...baseClaim,
      claimId: "37958a5c-67a0-45d9-9156-465bf28a0990",
      phase: "ingress_storage",
      opaqueObjectKey: "member/opaque-one/source",
    };
    const runtime: DeletionMaintenanceRuntime = {
      queue: {
        async claimDeletionWork() {
          claimCalls += 1;
          elapsed += 10_000;
          return claim;
        },
        async acknowledgeDeletionWork(input) {
          elapsed += 2_000;
          return result(claim, input.outcome);
        },
        async failDeletionWork() {
          throw new Error("unexpected failure reconciliation");
        },
      },
      storageDeletion: {
        async deleteExactObject() {
          // Exercise the provider adapter's full timeout budget without sleeping in the test.
          elapsed += 5_000;
          return "applied";
        },
      },
      identityDeletion: {
        async deleteExactIdentity() {
          throw new Error("unexpected identity deletion");
        },
      },
      adapterIdentity: {
        kind: "test",
        queue: "test_deletion_queue",
        storage: "test_storage_deleter",
        identity: "test_identity_deleter",
        buildIdentity: "agng-test-build-0001",
      },
    };

    await expect(runDeletionMaintenance(runtime, 3, () => elapsed)).resolves.toEqual({
      processed: 1,
      applied: 1,
      alreadyAbsent: 0,
      idempotent: 0,
      retryScheduled: 0,
    });
    expect(claimCalls).toBe(1);
    expect(elapsed).toBe(17_000);
  });

  it("fails a late-resolving claim without provider work or another claim", async () => {
    let elapsed = 0;
    let resolveClaim!: (claim: DeletionMaintenanceClaim) => void;
    const lateClaim = new Promise<DeletionMaintenanceClaim>((resolve) => {
      resolveClaim = resolve;
    });
    const claim: DeletionMaintenanceClaim = {
      ...baseClaim,
      claimId: "37958a5c-67a0-45d9-9156-465bf28a0990",
      phase: "ingress_storage",
      opaqueObjectKey: "member/opaque-one/source",
    };
    const claimDeletionWork = vi.fn(() => lateClaim);
    const failDeletionWork = vi.fn(async () => result(claim, "retry_scheduled"));
    const deleteExactObject = vi.fn(async () => "applied" as const);
    const runtime: DeletionMaintenanceRuntime = {
      queue: {
        claimDeletionWork,
        async acknowledgeDeletionWork(input) {
          return result(claim, input.outcome);
        },
        failDeletionWork,
      },
      storageDeletion: { deleteExactObject },
      identityDeletion: {
        async deleteExactIdentity() {
          return "applied";
        },
      },
      adapterIdentity: {
        kind: "test",
        queue: "test_deletion_queue",
        storage: "test_storage_deleter",
        identity: "test_identity_deleter",
        buildIdentity: "agng-test-build-0001",
      },
    };

    const execution = runDeletionMaintenance(runtime, 3, () => elapsed);
    await vi.waitFor(() => expect(claimDeletionWork).toHaveBeenCalledOnce());
    elapsed = 17_000;
    resolveClaim(claim);
    await expect(execution).resolves.toMatchObject({ processed: 1, retryScheduled: 1 });
    expect(deleteExactObject).not.toHaveBeenCalled();
    expect(failDeletionWork).toHaveBeenCalledWith(
      expect.objectContaining({ safeCode: "ingress_storage_reconciliation_budget_exhausted" }),
    );
    expect(claimDeletionWork).toHaveBeenCalledOnce();
  });

  it("does not start a second claim while a database timeout settles a stuck first claim", async () => {
    let rejectClaim!: (error: Error) => void;
    const stuckUntilStatementTimeout = new Promise<DeletionMaintenanceClaim | null>(
      (_resolve, reject) => {
        rejectClaim = reject;
      },
    );
    const claimDeletionWork = vi.fn(() => stuckUntilStatementTimeout);
    const runtime = {
      queue: { claimDeletionWork },
    } as unknown as DeletionMaintenanceRuntime;
    const execution = runDeletionMaintenance(runtime, 3, () => 0);
    await vi.waitFor(() => expect(claimDeletionWork).toHaveBeenCalledOnce());
    rejectClaim(new Error("canceling statement due to statement timeout"));
    await expect(execution).rejects.toThrow("statement timeout");
    expect(claimDeletionWork).toHaveBeenCalledOnce();
  });

  it("rejects claim counts that cannot fit the hard invocation bound", async () => {
    const runtime = {} as DeletionMaintenanceRuntime;
    await expect(runDeletionMaintenance(runtime, 4)).rejects.toThrow(
      "Deletion maintenance claim bound must be 1-3",
    );
  });

  it("keeps the production Storage deleter exact and already-absent idempotent", async () => {
    const baseConfig = {
      CLOUD_PORTAL_ENVIRONMENT: "preview" as const,
      CLOUD_PORTAL_RUNTIME: "postgres_supabase" as const,
      CLOUD_PORTAL_BUILD_ID: "agng-preview-build-0001",
      CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME:
        "postgresql://agng_preview_deletion_login.abcdefghijklmnopqrst:secret@" +
        "aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
      CLOUD_SUPABASE_PROJECT_URL: "https://abcdefghijklmnopqrst.supabase.co",
      CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
      CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
      CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
    };
    const absent = new SupabaseExactStorageDeletionAdapter(
      baseConfig,
      vi.fn<typeof fetch>(async (_input, init) => {
        expect(init?.cache).toBe("no-store");
        expect(init?.redirect).toBe("error");
        expect(init?.signal).toBeInstanceOf(AbortSignal);
        return Response.json([]);
      }),
    );
    await expect(absent.deleteExactObject("ingress", "member/opaque-one/source")).resolves.toBe(
      "already_absent",
    );
    const unrelated = new SupabaseExactStorageDeletionAdapter(
      baseConfig,
      vi.fn<typeof fetch>(async () => Response.json([{ name: "member/other/source" }])),
    );
    await expect(
      unrelated.deleteExactObject("ingress", "member/opaque-one/source"),
    ).rejects.toBeInstanceOf(ExactStorageDeletionUnavailableError);
    expect(Object.getOwnPropertyNames(SupabaseExactStorageDeletionAdapter.prototype)).toEqual([
      "constructor",
      "deleteExactObject",
    ]);
  });

  it("bounds chunked deletion responses and maps aborted requests to safe failure", async () => {
    const config = {
      CLOUD_PORTAL_ENVIRONMENT: "preview" as const,
      CLOUD_PORTAL_RUNTIME: "postgres_supabase" as const,
      CLOUD_PORTAL_BUILD_ID: "agng-preview-build-0001",
      CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME:
        "postgresql://agng_preview_deletion_login.abcdefghijklmnopqrst:secret@" +
        "aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
      CLOUD_SUPABASE_PROJECT_URL: "https://abcdefghijklmnopqrst.supabase.co",
      CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
      CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
      CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
    };
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(5 * 1024));
        controller.enqueue(new Uint8Array(5 * 1024));
        controller.close();
      },
    });
    for (const request of [
      vi.fn<typeof fetch>(
        async () => new Response(stream, { headers: { "content-type": "application/json" } }),
      ),
      vi.fn<typeof fetch>(async () => {
        throw new DOMException("timed out", "AbortError");
      }),
    ]) {
      const adapter = new SupabaseExactStorageDeletionAdapter(config, request);
      await expect(
        adapter.deleteExactObject("ingress", "member/opaque-one/source"),
      ).rejects.toBeInstanceOf(ExactStorageDeletionUnavailableError);
    }
  });
});
