import { describe, expect, it, vi } from "vitest";

import type { CloudStorageSignerConfig } from "../lib/server/config";
import {
  detectIngressMediaType,
  PrivateStorageUnavailableError,
  SupabasePrivateStorageAdapter,
} from "../lib/server/supabase-private-storage-adapter";

const memberId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const objectKey = `${memberId}/opaque-upload-0001/source.txt`;
const signedUploadToken = "header.payload.signature-test";

const config: CloudStorageSignerConfig = {
  CLOUD_SUPABASE_PROJECT_URL: "https://abcdefghijklmnopqrst.supabase.co",
  CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
  CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
  CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
};

function requestUrl(input: string | URL | Request): string {
  return input instanceof Request ? input.url : input.toString();
}

describe("private Supabase Storage adapter", () => {
  it("detects supported ingress bytes independently of declared metadata", () => {
    const encode = (value: string) => new TextEncoder().encode(value);
    expect(detectIngressMediaType(encode("<script>alert(1)</script>"), "text/plain")).toBe(
      "text/html",
    );
    expect(detectIngressMediaType(encode("%PDF-1.7\nbody"), "application/pdf")).toBe(
      "application/octet-stream",
    );
    expect(detectIngressMediaType(encode("%PDF-1.7\nbody\n%%EOF"), "application/pdf")).toBe(
      "application/pdf",
    );
    expect(detectIngressMediaType(encode('{"bounded":true}'), "application/json")).toBe(
      "application/json",
    );
    expect(detectIngressMediaType(encode('{"bounded":'), "application/json")).toBe(
      "application/octet-stream",
    );

    const docxBytes = Uint8Array.from([
      0x50,
      0x4b,
      0x03,
      0x04,
      ...encode("[Content_Types].xml _rels/.rels word/document.xml"),
    ]);
    expect(
      detectIngressMediaType(
        docxBytes,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      ),
    ).toBe("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    const activeDocxBytes = Uint8Array.from([...docxBytes, ...encode(" word/vbaProject.bin")]);
    expect(
      detectIngressMediaType(
        activeDocxBytes,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      ),
    ).toBe("application/zip");
  });

  it("reports provider metadata separately from byte-detected ingress media type", async () => {
    const body = "<html><body>active markup</body></html>";
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(
        async () =>
          new Response(body, {
            headers: {
              "content-length": String(new TextEncoder().encode(body).byteLength),
              "content-type": "text/plain",
            },
          }),
      ),
    );
    await expect(
      adapter.readExactPendingIngressObject({
        authorizationVersion: "agng-upload-validation-authorization-v1",
        uploadId: "37958a5c-67a0-45d9-9156-465bf28a0990",
        opaqueObjectKey: objectKey,
        expectedBytes: new TextEncoder().encode(body).byteLength,
        expectedSha256: "0".repeat(64),
        declaredMediaType: "text/plain",
        rowVersion: 1,
        expiresAt: "2099-01-01T00:00:00.000Z",
      }),
    ).resolves.toMatchObject({
      providerContentType: "text/plain",
      detectedMediaType: "text/html",
    });
  });

  it("issues only a same-project create-only signed ingress capability", async () => {
    const providerFetch = vi.fn<typeof fetch>(async (_input, init) => {
      expect(init?.method).toBe("POST");
      expect(init?.body).toBe("{}");
      expect(new Headers(init?.headers).get("x-upsert")).toBe("false");
      return Response.json({
        url: `/object/upload/sign/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}?token=${signedUploadToken}`,
      });
    });
    const adapter = new SupabasePrivateStorageAdapter(config, providerFetch);
    const result = await adapter.createCreateOnlyIngressCapability({
      opaqueObjectKey: objectKey,
      contentType: "text/plain",
      maximumBytes: 1_024,
      reservationExpiresAt: "2099-01-01T00:00:00.000Z",
    });

    expect(result.url).toMatch(
      /^https:\/\/abcdefghijklmnopqrst\.supabase\.co\/storage\/v1\/object\/upload\/sign\//u,
    );
    expect(result.token).toBe(signedUploadToken);
    const headers = new Headers(providerFetch.mock.calls[0]?.[1]?.headers);
    expect(headers.get("authorization")).toBeTruthy();
    expect(headers.get("apikey")).toBeTruthy();
  });

  it("rejects a provider response that points the capability at another origin", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(async () =>
        Response.json({
          url: `https://attacker.example/upload/${objectKey}`,
          token: "AZaz09_-AZaz09_-AZaz09_-",
        }),
      ),
    );
    await expect(
      adapter.createCreateOnlyIngressCapability({
        opaqueObjectKey: objectKey,
        contentType: "text/plain",
        maximumBytes: 1_024,
        reservationExpiresAt: "2099-01-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
  });

  it("rejects a signed ingress capability whose path or token is not exact", async () => {
    for (const url of [
      `/object/upload/sign/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}-suffix?token=${signedUploadToken}`,
      `/object/upload/sign/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}?token=x`,
      `/object/upload/sign/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}?token=${signedUploadToken}&download=1`,
    ]) {
      const adapter = new SupabasePrivateStorageAdapter(
        config,
        vi.fn<typeof fetch>(async () => Response.json({ url })),
      );
      await expect(
        adapter.createCreateOnlyIngressCapability({
          opaqueObjectKey: objectKey,
          contentType: "text/plain",
          maximumBytes: 1_024,
          reservationExpiresAt: "2099-01-01T00:00:00.000Z",
        }),
      ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
    }
  });

  it("rejects a conflicting sibling upload token", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(async () =>
        Response.json({
          url: `/object/upload/sign/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}?token=${signedUploadToken}`,
          token: "different-sibling-token-value",
        }),
      ),
    );
    await expect(
      adapter.createCreateOnlyIngressCapability({
        opaqueObjectKey: objectKey,
        contentType: "text/plain",
        maximumBytes: 1_024,
        reservationExpiresAt: "2099-01-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
  });

  it("uses Supabase's authenticated HEAD route for exact object metadata", async () => {
    const providerFetch = vi.fn<typeof fetch>(async (input, init) => {
      expect(init?.method).toBe("HEAD");
      expect(new URL(requestUrl(input)).pathname).toBe(
        `/storage/v1/object/authenticated/${config.CLOUD_SUPABASE_INGRESS_BUCKET}/${objectKey}`,
      );
      return new Response(null, {
        headers: { "content-length": "17", "content-type": "text/plain", etag: '"opaque"' },
      });
    });
    const adapter = new SupabasePrivateStorageAdapter(config, providerFetch);
    await expect(adapter.inspectExactPrivateObject("ingress", objectKey)).resolves.toEqual({
      bytes: 17,
      contentType: "text/plain",
      etag: '"opaque"',
    });
  });

  it("rejects an egress body whose provider metadata does not match the authorization", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(
        async () =>
          new Response("tampered", {
            headers: { "content-length": "8", "content-type": "text/markdown" },
          }),
      ),
    );
    await expect(
      adapter.readExactPrivateObject({
        opaqueObjectKey: `${memberId}/artifact/result.txt`,
        contentType: "text/plain",
        displayName: "result.txt",
        sha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
        bytes: 8,
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
  });

  it("rejects an egress body whose exact bytes do not match the authorized checksum", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(
        async () =>
          new Response("tampered", {
            headers: { "content-length": "8", "content-type": "text/plain" },
          }),
      ),
    );
    await expect(
      adapter.readExactPrivateObject({
        opaqueObjectKey: `${memberId}/artifact/result.txt`,
        contentType: "text/plain",
        displayName: "result.txt",
        sha256: "0".repeat(64),
        bytes: 8,
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
  });

  it("rejects unsupported ingress types and oversized capabilities before provider access", async () => {
    const providerFetch = vi.fn<typeof fetch>();
    const adapter = new SupabasePrivateStorageAdapter(config, providerFetch);
    await expect(
      adapter.createCreateOnlyIngressCapability({
        opaqueObjectKey: objectKey,
        contentType: "image/png" as "text/plain",
        maximumBytes: 1_024,
        reservationExpiresAt: "2099-01-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
    await expect(
      adapter.createCreateOnlyIngressCapability({
        opaqueObjectKey: objectKey,
        contentType: "text/plain",
        maximumBytes: 10 * 1024 * 1024 + 1,
        reservationExpiresAt: "2099-01-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(PrivateStorageUnavailableError);
    expect(providerFetch).not.toHaveBeenCalled();
  });

  it("verifies both buckets are private without listing member objects", async () => {
    const providerFetch = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(requestUrl(input));
      const name = decodeURIComponent(url.pathname.split("/").at(-1) ?? "");
      const ingress = name === config.CLOUD_SUPABASE_INGRESS_BUCKET;
      return Response.json({
        id: name,
        name,
        public: false,
        file_size_limit: ingress ? 10 * 1024 * 1024 : 2 * 1024 * 1024,
        allowed_mime_types: ingress
          ? ["text/plain", "application/pdf"]
          : ["text/plain", "application/json"],
      });
    });
    const adapter = new SupabasePrivateStorageAdapter(config, providerFetch);
    await expect(adapter.getSafeHealth()).resolves.toEqual({
      ready: true,
      storage: "private_supabase_storage",
    });
    expect(providerFetch).toHaveBeenCalledTimes(2);
    expect(
      providerFetch.mock.calls.every(([input]) => !requestUrl(input).includes("/object/list")),
    ).toBe(true);
  });

  it("rejects traversal before an exact-object deletion reaches Storage", async () => {
    const providerFetch = vi.fn<typeof fetch>();
    const adapter = new SupabasePrivateStorageAdapter(config, providerFetch);
    await expect(
      adapter.deleteExactPrivateObjects("ingress", [`${memberId}/../other/source.txt`]),
    ).rejects.toThrow();
    expect(providerFetch).not.toHaveBeenCalled();
  });

  it("treats an already-absent exact object as idempotent success", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(async () => Response.json([])),
    );
    await expect(adapter.deleteExactPrivateObjects("ingress", [objectKey])).resolves.toEqual({
      deleted: 0,
    });
  });

  it("rejects a delete response naming an unrelated object", async () => {
    const adapter = new SupabasePrivateStorageAdapter(
      config,
      vi.fn<typeof fetch>(async () => Response.json([{ name: `${memberId}/other/source.txt` }])),
    );
    await expect(adapter.deleteExactPrivateObjects("ingress", [objectKey])).rejects.toBeInstanceOf(
      PrivateStorageUnavailableError,
    );
  });
});
