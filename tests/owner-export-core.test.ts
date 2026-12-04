import {
  canonicalizeJson,
  sha256Hex,
  type OwnerMemberExportClaim,
  type OwnerMemberExportFinalizeResult,
  type OwnerMemberExportReceipt,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import { ownerActionResultDigest } from "../lib/server/owner-action-result-integrity";
import type { OwnerExportRuntime } from "../lib/server/portal-adapters";
import { runOwnerExport } from "../netlify/functions/_shared/owner-export-core";

const document = {
  exportVersion: "agng-member-export-v1",
  exportId: "7643992c-1451-4418-b5be-9a2277c59ab8",
  internalMemberId: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
  generatedAt: "2026-07-16T16:00:00.000Z",
  profile: {
    displayName: "Member",
    locale: "en-US",
    timezone: "America/Detroit",
    accessibilityPreferences: {},
  },
  settings: {
    conversationProjectionEnabled: false,
    memoryEnabled: false,
    defaultRetentionDays: 30,
    preferences: {},
  },
  policyAcceptance: {
    privacyVersionAccepted: null,
    termsVersionAccepted: null,
    acceptedAt: null,
  },
  uploads: [],
  jobs: [],
  artifacts: [],
  namedMemory: [],
  deletionState: [],
  safeAuditHistory: [],
  localItemsDisclosure:
    "Canonical local-only request, source, and result bodies are unavailable while the owner station is offline.",
};
const canonicalDocument = canonicalizeJson(document);
const documentBytes = new TextEncoder().encode(canonicalDocument);
const claim: OwnerMemberExportClaim = {
  claimVersion: "agng-owner-member-export-claim-v1",
  claimId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  commandId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  exportId: document.exportId,
  internalMemberId: document.internalMemberId,
  opaqueObjectKey: "member/exports/opaque-export.json",
  mediaType: "application/json",
  canonicalDocument,
  documentSha256: sha256Hex(documentBytes),
  documentBytes: documentBytes.byteLength,
  recordCount: 4,
  expectedActionRowVersion: 1,
  expectedMemberRowVersion: 1,
  attempt: 1,
  claimToken: "AZaz09_-AZaz09_-AZaz09_-",
  expiresAt: "2099-01-01T00:00:00.000Z",
};

function result(
  outcome: OwnerMemberExportFinalizeResult["outcome"],
): OwnerMemberExportFinalizeResult {
  const state =
    outcome === "finalized" || outcome === "idempotent"
      ? "finalized"
      : outcome === "deletion_cleanup_required"
        ? "deleting"
        : outcome === "retry_scheduled"
          ? "failed_retryable"
          : "failed_terminal";
  let ownerActionResult: OwnerMemberExportReceipt | undefined;
  if (state === "finalized") {
    ownerActionResult = {
      resultVersion: "agng-owner-action-result-v1",
      commandId: claim.commandId,
      resultSha256: "0".repeat(64),
      completedAt: "2026-07-16T16:00:01.000Z",
      actionKind: "export_member_data",
      memberId: claim.internalMemberId,
      exportId: claim.exportId,
      state: "finalized",
      opaqueObjectKey: claim.opaqueObjectKey,
      mediaType: claim.mediaType,
      documentSha256: claim.documentSha256,
      documentBytes: claim.documentBytes,
      recordCount: claim.recordCount,
      writeNotAfter: "2099-01-01T00:00:00.000Z",
      rowVersion: 2,
    };
    ownerActionResult.resultSha256 = ownerActionResultDigest(ownerActionResult);
  }
  return {
    resultVersion: "agng-owner-member-export-finalize-v1",
    commandId: claim.commandId,
    exportId: claim.exportId,
    internalMemberId: claim.internalMemberId,
    outcome,
    state,
    opaqueObjectKey: claim.opaqueObjectKey,
    mediaType: "application/json",
    documentSha256: claim.documentSha256,
    documentBytes: claim.documentBytes,
    recordCount: claim.recordCount,
    actionRowVersion: 2,
    preparationRowVersion: 2,
    ...(ownerActionResult === undefined ? {} : { ownerActionResult }),
    completedAt: "2026-07-16T16:00:01.000Z",
  };
}

function runtime(candidate: OwnerMemberExportClaim | null = claim): {
  runtime: OwnerExportRuntime;
  claimExport: ReturnType<typeof vi.fn>;
  write: ReturnType<typeof vi.fn>;
  finalize: ReturnType<typeof vi.fn>;
  fail: ReturnType<typeof vi.fn>;
} {
  const claimExport = vi.fn(async () => candidate);
  const write = vi.fn(async () => ({ outcome: "created" as const }));
  const finalize = vi.fn(async () => result("finalized"));
  const fail = vi.fn(async () => result("retry_scheduled"));
  return {
    runtime: {
      queue: {
        claimExport,
        finalizeExport: finalize,
        failExport: fail,
      },
      storage: { writeOrVerifyExactExportObject: write },
      adapterIdentity: {
        kind: "test",
        queue: "test_owner_export_queue",
        storage: "test_export_writer",
        buildIdentity: "agng-test-build-0001",
      },
    },
    claimExport,
    write,
    finalize,
    fail,
  };
}

describe("bounded owner export worker", () => {
  it("does nothing when no database-authorized export is available", async () => {
    const fixture = runtime(null);
    await expect(runOwnerExport(fixture.runtime)).resolves.toEqual({
      processed: 0,
      created: 0,
      alreadyPresent: 0,
      finalized: 0,
      idempotent: 0,
      deletionCleanupRequired: 0,
      retryScheduled: 0,
      failedTerminal: 0,
    });
    expect(fixture.write).not.toHaveBeenCalled();
  });

  it("writes exact canonical bytes before finalizing the same claim", async () => {
    const fixture = runtime();
    await expect(runOwnerExport(fixture.runtime)).resolves.toMatchObject({
      processed: 1,
      created: 1,
      finalized: 1,
    });
    expect(fixture.write).toHaveBeenCalledWith(claim, documentBytes);
    expect(fixture.finalize).toHaveBeenCalledWith({
      claimId: claim.claimId,
      claimToken: claim.claimToken,
      observedObjectKey: claim.opaqueObjectKey,
      observedMediaType: "application/json",
      observedBytes: claim.documentBytes,
      observedSha256: claim.documentSha256,
    });
    expect(fixture.fail).not.toHaveBeenCalled();
    expect(fixture.write.mock.invocationCallOrder[0]).toBeLessThan(
      fixture.finalize.mock.invocationCallOrder[0]!,
    );
  });

  it("fails the exact claim safely when Storage reconciliation cannot be proven", async () => {
    const fixture = runtime();
    fixture.write.mockRejectedValueOnce(new Error("provider copy mismatch"));
    await expect(runOwnerExport(fixture.runtime)).resolves.toMatchObject({
      processed: 1,
      retryScheduled: 1,
      finalized: 0,
    });
    expect(fixture.finalize).not.toHaveBeenCalled();
    expect(fixture.fail).toHaveBeenCalledWith({
      claimId: claim.claimId,
      claimToken: claim.claimToken,
      safeCode: "owner_export_storage_unverified",
    });
  });

  it("counts exact existing-object, idempotent, and deletion-race outcomes distinctly", async () => {
    const existing = runtime();
    existing.write.mockResolvedValueOnce({ outcome: "already_present" });
    existing.finalize.mockResolvedValueOnce(result("idempotent"));
    await expect(runOwnerExport(existing.runtime)).resolves.toMatchObject({
      alreadyPresent: 1,
      idempotent: 1,
      created: 0,
    });

    const deletionRace = runtime();
    deletionRace.finalize.mockResolvedValueOnce(result("deletion_cleanup_required"));
    await expect(runOwnerExport(deletionRace.runtime)).resolves.toMatchObject({
      deletionCleanupRequired: 1,
      finalized: 0,
    });
  });

  it("rejects tampered finalize binding without a commit-conflicting failure acknowledgement", async () => {
    const fixture = runtime();
    const tampered = result("finalized");
    tampered.recordCount += 1;
    if (!tampered.ownerActionResult) throw new Error("Expected finalized receipt");
    tampered.ownerActionResult.recordCount += 1;
    tampered.ownerActionResult.resultSha256 = ownerActionResultDigest(tampered.ownerActionResult);
    fixture.finalize.mockResolvedValueOnce(tampered);
    await expect(runOwnerExport(fixture.runtime)).rejects.toThrow(
      "Owner export result does not match its exact claim",
    );
    expect(fixture.fail).not.toHaveBeenCalled();
  });

  it("does not claim when the 24-second budget cannot cover exact reconciliation", async () => {
    const fixture = runtime();
    const readings = [0, 7_000];
    await expect(
      runOwnerExport(fixture.runtime, 1, () => readings.shift() ?? 7_000),
    ).resolves.toMatchObject({ processed: 0 });
    expect(fixture.claimExport).not.toHaveBeenCalled();
  });

  it("fails a late-resolving claim without writing Storage or starting another claim", async () => {
    let elapsed = 0;
    let resolveClaim!: (candidate: OwnerMemberExportClaim) => void;
    const lateClaim = new Promise<OwnerMemberExportClaim>((resolve) => {
      resolveClaim = resolve;
    });
    const fixture = runtime();
    fixture.claimExport.mockImplementationOnce(() => lateClaim);
    const execution = runOwnerExport(fixture.runtime, 1, () => elapsed);
    await vi.waitFor(() => expect(fixture.claimExport).toHaveBeenCalledOnce());
    elapsed = 7_000;
    resolveClaim(claim);
    await expect(execution).resolves.toMatchObject({ processed: 1, retryScheduled: 1 });
    expect(fixture.write).not.toHaveBeenCalled();
    expect(fixture.finalize).not.toHaveBeenCalled();
    expect(fixture.fail).toHaveBeenCalledWith({
      claimId: claim.claimId,
      claimToken: claim.claimToken,
      safeCode: "owner_export_reconciliation_budget_exhausted",
    });
    expect(fixture.claimExport).toHaveBeenCalledOnce();
  });
});
