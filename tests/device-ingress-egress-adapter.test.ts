import {
  sha256Hex,
  type JobDeliveryPreparation,
  type IngressDownloadAuthorization,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import type { DeviceIngressEgressConfig } from "../lib/server/config";
import {
  DeviceIngressEgressUnavailableError,
  SupabaseDeviceIngressEgressAdapter,
} from "../lib/server/supabase-device-ingress-egress-adapter";

const config: DeviceIngressEgressConfig = {
  CLOUD_SUPABASE_PROJECT_URL: "https://abcdefghijklmnopqrst.supabase.co",
  CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
  CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
  CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
};
const authorization: IngressDownloadAuthorization = {
  authorizationVersion: "agng-ingress-download-authorization-v1",
  authorizationId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  deviceId: "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0",
  jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  uploadId: "7643992c-1451-4418-b5be-9a2277c59ab8",
  objectId: "7643992c-1451-4418-b5be-9a2277c59ab8",
  opaqueObjectKey: "member/opaque/source.txt",
  expectedBytes: 14,
  expectedSha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
  expectedMediaType: "text/plain",
  expiresAt: new Date(Date.now() + 60_000).toISOString(),
};
const egressBytes = new TextEncoder().encode("# Bounded result\n");
const egressAuthorization: JobDeliveryPreparation = {
  preparationVersion: "agng-egress-delivery-preparation-v1",
  operationId: "7643992c-1451-4418-b5be-9a2277c59ab8",
  requestSha256: "1".repeat(64),
  deliveryId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  artifactId: "37958a5c-67a0-45d9-9156-465bf28a0990",
  jobId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
  opaqueObjectKey: "member/job/opaque-result.md",
  contentType: "text/markdown",
  bytes: egressBytes.byteLength,
  sha256: sha256Hex(egressBytes),
  state: "pending_write",
  preparedAt: "2098-12-31T23:00:00.000Z",
  writeNotAfter: "2099-01-01T00:00:00.000Z",
};

function exactEgressResponse(bytes = egressBytes, contentType = "text/markdown"): Response {
  return new Response(bytes, {
    status: 200,
    headers: { "content-length": String(bytes.byteLength), "content-type": contentType },
  });
}

function requestUrl(input: string | URL | Request): string {
  return input instanceof Request ? input.url : input.toString();
}

describe("device exact ingress egress adapter", () => {
  it("mints one same-project read-only exact-object capability", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(requestUrl(input)).toContain(
        "/storage/v1/object/sign/agng-preview-ingress/member/opaque/source.txt",
      );
      expect(init?.method).toBe("POST");
      expect(init?.body).toContain("expiresIn");
      expect(init?.cache).toBe("no-store");
      expect(init?.redirect).toBe("error");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      return new Response(
        JSON.stringify({
          signedURL:
            "/object/sign/agng-preview-ingress/member/opaque/source.txt?token=one-use-provider-token",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.createExactIngressDownloadCapability(authorization),
    ).resolves.toMatchObject({
      capabilityVersion: "agng-ingress-download-capability-v1",
      method: "GET",
      jobId: authorization.jobId,
      uploadId: authorization.uploadId,
      expectedSha256: authorization.expectedSha256,
    });
    expect(Object.getOwnPropertyNames(SupabaseDeviceIngressEgressAdapter.prototype)).toEqual([
      "constructor",
      "createExactIngressDownloadCapability",
      "writeOrVerifyExactEgressObject",
    ]);
  });

  it("creates one exact egress object without upsert and verifies the provider copy", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      const url = requestUrl(input);
      if (init?.method === "POST") {
        expect(url).toContain("/storage/v1/object/agng-preview-egress/member/job/opaque-result.md");
        expect(new Headers(init.headers).get("x-upsert")).toBe("false");
        expect(new Headers(init.headers).get("content-type")).toBe("text/markdown");
        expect(new Uint8Array(init.body as ArrayBuffer)).toEqual(egressBytes);
        return Response.json({ Key: "opaque" }, { status: 200 });
      }
      expect(url).toContain(
        "/storage/v1/object/authenticated/agng-preview-egress/member/job/opaque-result.md",
      );
      expect(init?.method).toBe("GET");
      return exactEgressResponse();
    });
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(egressAuthorization, egressBytes),
    ).resolves.toEqual({ outcome: "created" });
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("recovers a lost create response only by inspecting the exact existing bytes", async () => {
    const request = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new TypeError("connection lost after commit"))
      .mockResolvedValueOnce(exactEgressResponse());
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(egressAuthorization, egressBytes),
    ).resolves.toEqual({ outcome: "already_present" });
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls[1]?.[1]?.method).toBe("GET");
  });

  it("never overwrites or accepts an existing egress object with different exact bytes", async () => {
    const different = new TextEncoder().encode("# Different text\n");
    const request = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 409 }))
      .mockResolvedValueOnce(exactEgressResponse(different));
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(egressAuthorization, egressBytes),
    ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  });

  it("rejects existing egress metadata with the wrong length or content type", async () => {
    for (const inspected of [
      new Response(egressBytes, {
        headers: {
          "content-length": String(egressBytes.byteLength + 1),
          "content-type": "text/markdown",
        },
      }),
      exactEgressResponse(egressBytes, "text/plain"),
    ]) {
      const request = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(new Response(null, { status: 409 }))
        .mockResolvedValueOnce(inspected);
      const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
      await expect(
        adapter.writeOrVerifyExactEgressObject(egressAuthorization, egressBytes),
      ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
      expect(request.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
    }
  });

  it("rejects non-authorized local bytes before any create or inspection request", async () => {
    const request = vi.fn<typeof fetch>();
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(
        egressAuthorization,
        new TextEncoder().encode("# Regenerated differently\n"),
      ),
    ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
    expect(request).not.toHaveBeenCalled();
  });

  it("bounds a chunked exact-object inspection to the prepared byte length", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(egressBytes);
        controller.enqueue(new Uint8Array([0x21]));
        controller.close();
      },
    });
    const request = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 409 }))
      .mockResolvedValueOnce(
        new Response(stream, {
          headers: {
            "content-length": String(egressBytes.byteLength),
            "content-type": "text/markdown",
          },
        }),
      );
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(egressAuthorization, egressBytes),
    ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
  });

  it("replays a finalized preparation by inspection without attempting another write", async () => {
    const request = vi.fn<typeof fetch>(async () => exactEgressResponse());
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(
        { ...egressAuthorization, state: "finalized" },
        egressBytes,
      ),
    ).resolves.toEqual({ outcome: "already_present" });
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0]?.[1]?.method).toBe("GET");
  });

  it("does not create after the database write window expires but may verify a committed copy", async () => {
    const request = vi.fn<typeof fetch>(async () => exactEgressResponse());
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.writeOrVerifyExactEgressObject(
        {
          ...egressAuthorization,
          preparedAt: "2026-07-16T15:00:00.000Z",
          writeNotAfter: "2026-07-16T16:00:00.000Z",
        },
        egressBytes,
      ),
    ).resolves.toEqual({ outcome: "already_present" });
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0]?.[1]?.method).toBe("GET");
  });

  it("rejects a provider capability for any other object or origin", async () => {
    for (const signedURL of [
      "https://other.example.test/storage/v1/object/sign/agng-preview-ingress/member/opaque/source.txt?token=x",
      "/storage/v1/object/sign/agng-preview-ingress/member/other/source.txt?token=x",
      "/object/sign/agng-preview-ingress/member/opaque/source.txt?token=x&download=1",
    ]) {
      const adapter = new SupabaseDeviceIngressEgressAdapter(
        config,
        vi.fn<typeof fetch>(async () => Response.json({ signedURL })),
      );
      await expect(
        adapter.createExactIngressDownloadCapability(authorization),
      ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
    }
  });

  it("fails before provider access when the database authorization is expired", async () => {
    const request = vi.fn<typeof fetch>();
    const adapter = new SupabaseDeviceIngressEgressAdapter(config, request);
    await expect(
      adapter.createExactIngressDownloadCapability({
        ...authorization,
        expiresAt: new Date(Date.now() - 1_000).toISOString(),
      }),
    ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
    expect(request).not.toHaveBeenCalled();
  });

  it("rejects an oversized chunked provider body without buffering it unbounded", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(12 * 1024));
        controller.enqueue(new Uint8Array(12 * 1024));
        controller.close();
      },
    });
    const adapter = new SupabaseDeviceIngressEgressAdapter(
      config,
      vi.fn<typeof fetch>(
        async () =>
          new Response(stream, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    await expect(
      adapter.createExactIngressDownloadCapability(authorization),
    ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
  });

  it("fails closed on a redirect or aborted provider request", async () => {
    for (const providerResponse of [
      vi.fn<typeof fetch>(
        async () =>
          new Response(null, { status: 302, headers: { location: "https://other.example" } }),
      ),
      vi.fn<typeof fetch>(async () => {
        throw new DOMException("timed out", "AbortError");
      }),
    ]) {
      const adapter = new SupabaseDeviceIngressEgressAdapter(config, providerResponse);
      await expect(
        adapter.createExactIngressDownloadCapability(authorization),
      ).rejects.toBeInstanceOf(DeviceIngressEgressUnavailableError);
    }
  });
});
