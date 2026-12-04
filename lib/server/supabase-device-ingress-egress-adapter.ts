import {
  JobDeliveryPreparationSchema,
  IngressDownloadAuthorizationSchema,
  IngressDownloadCapabilitySchema,
  OpaqueStorageObjectKeySchema,
  sha256Hex,
  type JobDeliveryPreparation,
  type IngressDownloadAuthorization,
  type IngressDownloadCapability,
} from "@agng/cloud-contracts";
import { z } from "zod";

import type { DeviceIngressEgressConfig } from "./config";
import type { DeviceIngressEgressAdapter } from "./portal-adapters";
import {
  providerTimeoutSignal,
  readBoundedProviderBytes,
  readBoundedProviderJson,
} from "./bounded-provider-io";

const SignedDownloadResponseSchema = z
  .object({ signedURL: z.string().min(1).max(2_048) })
  .passthrough();

function encodeObjectKey(value: string): string {
  return OpaqueStorageObjectKeySchema.parse(value).split("/").map(encodeURIComponent).join("/");
}

export class DeviceIngressEgressUnavailableError extends Error {
  constructor() {
    super("The exact private device Storage operation could not be reconciled");
    this.name = "DeviceIngressEgressUnavailableError";
  }
}

/**
 * Device-only exact object boundary. There is intentionally no listing, overwrite, delete, signed
 * member egress, bucket administration, or arbitrary-key API on this class.
 */
export class SupabaseDeviceIngressEgressAdapter implements DeviceIngressEgressAdapter {
  readonly #origin: URL;
  readonly #secretKey: string;
  readonly #ingressBucket: string;
  readonly #egressBucket: string;
  readonly #request: typeof fetch;

  constructor(config: DeviceIngressEgressConfig, request: typeof fetch = fetch) {
    this.#origin = new URL(config.CLOUD_SUPABASE_PROJECT_URL);
    this.#secretKey = config.CLOUD_SUPABASE_SECRET_KEY;
    this.#ingressBucket = config.CLOUD_SUPABASE_INGRESS_BUCKET;
    this.#egressBucket = config.CLOUD_SUPABASE_EGRESS_BUCKET;
    this.#request = request;
  }

  async createExactIngressDownloadCapability(
    candidate: IngressDownloadAuthorization,
  ): Promise<IngressDownloadCapability> {
    const authorization = IngressDownloadAuthorizationSchema.parse(candidate);
    const remainingSeconds = Math.floor((Date.parse(authorization.expiresAt) - Date.now()) / 1_000);
    if (remainingSeconds < 1 || remainingSeconds > 120) {
      throw new DeviceIngressEgressUnavailableError();
    }
    const key = encodeObjectKey(authorization.opaqueObjectKey);
    const expectedPath = `/storage/v1/object/sign/${encodeURIComponent(this.#ingressBucket)}/${key}`;
    let response: Response;
    try {
      response = await this.#request(new URL(expectedPath, this.#origin), {
        method: "POST",
        redirect: "error",
        cache: "no-store",
        signal: providerTimeoutSignal(),
        headers: {
          accept: "application/json",
          apikey: this.#secretKey,
          authorization: `Bearer ${this.#secretKey}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ expiresIn: remainingSeconds }),
      });
    } catch {
      throw new DeviceIngressEgressUnavailableError();
    }
    if (!response.ok) throw new DeviceIngressEgressUnavailableError();
    let payload: unknown;
    try {
      payload = await readBoundedProviderJson(response, 16 * 1024);
    } catch {
      throw new DeviceIngressEgressUnavailableError();
    }
    const parsed = SignedDownloadResponseSchema.safeParse(payload);
    if (!parsed.success) throw new DeviceIngressEgressUnavailableError();
    // The Storage API returns `/object/sign/...`; the official SDK joins that provider-relative
    // path to the `/storage/v1` base rather than resolving it as an origin-root URL.
    const providerPath = parsed.data.signedURL.startsWith("/object/")
      ? `/storage/v1${parsed.data.signedURL}`
      : parsed.data.signedURL;
    const signedUrl = new URL(providerPath, this.#origin);
    if (
      signedUrl.protocol !== "https:" ||
      signedUrl.origin !== this.#origin.origin ||
      signedUrl.pathname !== expectedPath ||
      signedUrl.username !== "" ||
      signedUrl.password !== "" ||
      signedUrl.hash !== "" ||
      signedUrl.searchParams.size !== 1 ||
      !signedUrl.searchParams.has("token")
    ) {
      throw new DeviceIngressEgressUnavailableError();
    }
    return IngressDownloadCapabilitySchema.parse({
      capabilityVersion: "agng-ingress-download-capability-v1",
      authorizationId: authorization.authorizationId,
      method: "GET",
      url: signedUrl.toString(),
      expiresAt: authorization.expiresAt,
      jobId: authorization.jobId,
      uploadId: authorization.uploadId,
      objectId: authorization.objectId,
      expectedBytes: authorization.expectedBytes,
      expectedSha256: authorization.expectedSha256,
      expectedMediaType: authorization.expectedMediaType,
    });
  }

  async writeOrVerifyExactEgressObject(
    candidate: JobDeliveryPreparation,
    exactBytes: Uint8Array,
  ): Promise<{ outcome: "created" | "already_present" }> {
    const authorization = JobDeliveryPreparationSchema.parse(candidate);
    if (
      exactBytes.byteLength !== authorization.bytes ||
      sha256Hex(exactBytes) !== authorization.sha256
    ) {
      throw new DeviceIngressEgressUnavailableError();
    }
    const key = encodeObjectKey(authorization.opaqueObjectKey);
    const objectUrl = new URL(
      `/storage/v1/object/${encodeURIComponent(this.#egressBucket)}/${key}`,
      this.#origin,
    );
    const authenticatedObjectUrl = new URL(
      `/storage/v1/object/authenticated/${encodeURIComponent(this.#egressBucket)}/${key}`,
      this.#origin,
    );
    const headers = {
      apikey: this.#secretKey,
      authorization: `Bearer ${this.#secretKey}`,
    } as const;

    let createAccepted = false;
    if (
      authorization.state === "pending_write" &&
      Date.parse(authorization.writeNotAfter) > Date.now()
    ) {
      const requestBody = new Uint8Array(exactBytes.byteLength);
      requestBody.set(exactBytes);
      try {
        const response = await this.#request(objectUrl, {
          method: "POST",
          redirect: "error",
          cache: "no-store",
          signal: providerTimeoutSignal(15_000),
          headers: {
            ...headers,
            "content-type": authorization.contentType,
            "x-upsert": "false",
          },
          body: requestBody.buffer,
        });
        createAccepted = response.ok;
        // Provider success/error bodies are never trusted, but always bounded and drained before
        // the authoritative read-back. A duplicate or a response-lost-after-commit is recovered
        // only by the exact object inspection below.
        await readBoundedProviderBytes(response, 64 * 1024);
      } catch {
        // The provider may have committed before the connection failed. Do not retry or overwrite;
        // proceed directly to an authenticated exact-object read and accept only an exact match.
      }
    }

    let inspected: Response;
    try {
      inspected = await this.#request(authenticatedObjectUrl, {
        method: "GET",
        redirect: "error",
        cache: "no-store",
        signal: providerTimeoutSignal(15_000),
        headers,
      });
    } catch {
      throw new DeviceIngressEgressUnavailableError();
    }
    if (!inspected.ok) throw new DeviceIngressEgressUnavailableError();
    const declaredHeader = inspected.headers.get("content-length");
    const declared = declaredHeader === null ? Number.NaN : Number(declaredHeader);
    const mediaType = inspected.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
    if (declared !== authorization.bytes || mediaType !== authorization.contentType) {
      throw new DeviceIngressEgressUnavailableError();
    }
    let providerBytes: Uint8Array;
    try {
      providerBytes = await readBoundedProviderBytes(inspected, authorization.bytes);
    } catch {
      throw new DeviceIngressEgressUnavailableError();
    }
    if (
      providerBytes.byteLength !== authorization.bytes ||
      sha256Hex(providerBytes) !== authorization.sha256
    ) {
      throw new DeviceIngressEgressUnavailableError();
    }
    return { outcome: createAccepted ? "created" : "already_present" };
  }
}
