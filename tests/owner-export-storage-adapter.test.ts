import { canonicalizeJson, sha256Hex, type OwnerMemberExportClaim } from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import {
  OwnerExportExactStorageUnavailableError,
  SupabaseExactOwnerExportAdapter,
  type ExactOwnerExportStorageConfig,
} from "../lib/server/supabase-exact-owner-export-adapter";

const config: ExactOwnerExportStorageConfig = {
  CLOUD_SUPABASE_PROJECT_URL: "https://abcdefghijklmnopqrst.supabase.co",
  CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
  CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
};
const exportDocument = {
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
    privacyVersionAccepted: "privacy-v1",
    termsVersionAccepted: "terms-v1",
    acceptedAt: "2026-07-16T15:00:00.000Z",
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
const canonicalDocument = canonicalizeJson(exportDocument);
const exactBytes = new TextEncoder().encode(canonicalDocument);
const claim: OwnerMemberExportClaim = {
  claimVersion: "agng-owner-member-export-claim-v1",
  claimId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  commandId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  exportId: exportDocument.exportId,
  internalMemberId: exportDocument.internalMemberId,
  opaqueObjectKey: "member/exports/opaque-export.json",
  mediaType: "application/json",
  canonicalDocument,
  documentBytes: exactBytes.byteLength,
  documentSha256: sha256Hex(exactBytes),
  recordCount: 4,
  expectedActionRowVersion: 1,
  expectedMemberRowVersion: 1,
  attempt: 1,
  claimToken: "AZaz09_-AZaz09_-AZaz09_-",
  expiresAt: "2099-01-01T00:00:00.000Z",
};
function fetchUrl(input: string | URL | Request): string {
  return input instanceof Request ? input.url : input.toString();
}

function exactResponse(bytes = exactBytes, contentType = "application/json"): Response {
  return new Response(bytes, {
    status: 200,
    headers: { "content-length": String(bytes.byteLength), "content-type": contentType },
  });
}

describe("owner export exact Storage writer", () => {
  it("creates without upsert and verifies the exact provider copy", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      const url = fetchUrl(input);
      if (init?.method === "POST") {
        expect(url).toContain(
          "/storage/v1/object/agng-preview-egress/member/exports/opaque-export.json",
        );
        expect(new Headers(init.headers).get("x-upsert")).toBe("false");
        expect(new Uint8Array(init.body as ArrayBuffer)).toEqual(exactBytes);
        return Response.json({ Key: "opaque" });
      }
      expect(url).toContain(
        "/storage/v1/object/authenticated/agng-preview-egress/member/exports/opaque-export.json",
      );
      return exactResponse();
    });
    const adapter = new SupabaseExactOwnerExportAdapter(config, request);
    await expect(adapter.writeOrVerifyExactExportObject(claim, exactBytes)).resolves.toEqual({
      outcome: "created",
    });
    expect(request).toHaveBeenCalledTimes(2);
    expect(Object.getOwnPropertyNames(SupabaseExactOwnerExportAdapter.prototype)).toEqual([
      "constructor",
      "writeOrVerifyExactExportObject",
    ]);
  });

  it("recovers a lost create response by exact readback", async () => {
    const request = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new TypeError("connection lost after commit"))
      .mockResolvedValueOnce(exactResponse());
    const adapter = new SupabaseExactOwnerExportAdapter(config, request);
    await expect(adapter.writeOrVerifyExactExportObject(claim, exactBytes)).resolves.toEqual({
      outcome: "already_present",
    });
    expect(request.mock.calls.map(([, init]) => init?.method)).toEqual(["POST", "GET"]);
  });

  it("rejects expiry, local tampering, and conflicting provider bytes", async () => {
    const noRequest = vi.fn<typeof fetch>();
    const adapter = new SupabaseExactOwnerExportAdapter(config, noRequest);
    await expect(
      adapter.writeOrVerifyExactExportObject(
        { ...claim, expiresAt: "2026-07-16T16:00:00.000Z" },
        exactBytes,
      ),
    ).rejects.toBeInstanceOf(OwnerExportExactStorageUnavailableError);
    await expect(
      adapter.writeOrVerifyExactExportObject(claim, new TextEncoder().encode('{"tampered":true}')),
    ).rejects.toBeInstanceOf(OwnerExportExactStorageUnavailableError);
    expect(noRequest).not.toHaveBeenCalled();

    const different = new Uint8Array(exactBytes.byteLength).fill(0x21);
    const conflictRequest = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 409 }))
      .mockResolvedValueOnce(exactResponse(different));
    await expect(
      new SupabaseExactOwnerExportAdapter(config, conflictRequest).writeOrVerifyExactExportObject(
        claim,
        exactBytes,
      ),
    ).rejects.toBeInstanceOf(OwnerExportExactStorageUnavailableError);
  });

  it("rejects wrong metadata and a chunked overflow", async () => {
    for (const inspected of [
      exactResponse(exactBytes, "text/plain"),
      new Response(exactBytes, {
        headers: {
          "content-length": String(exactBytes.byteLength + 1),
          "content-type": "application/json",
        },
      }),
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(exactBytes);
            controller.enqueue(new Uint8Array([0x21]));
            controller.close();
          },
        }),
        {
          headers: {
            "content-length": String(exactBytes.byteLength),
            "content-type": "application/json",
          },
        },
      ),
    ]) {
      const request = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(new Response(null, { status: 409 }))
        .mockResolvedValueOnce(inspected);
      await expect(
        new SupabaseExactOwnerExportAdapter(config, request).writeOrVerifyExactExportObject(
          claim,
          exactBytes,
        ),
      ).rejects.toBeInstanceOf(OwnerExportExactStorageUnavailableError);
    }
  });
});
