import {
  OpaqueStorageObjectKeySchema,
  OwnerMemberExportClaimSchema,
  sha256Hex,
  type OwnerMemberExportClaim,
} from "@agng/cloud-contracts";

import type { OwnerExportStorageAdapter } from "./portal-adapters";
import { providerTimeoutSignal, readBoundedProviderBytes } from "./bounded-provider-io";

const EXPORT_PROVIDER_TIMEOUT_MILLISECONDS = 8_000;

export interface ExactOwnerExportStorageConfig {
  readonly CLOUD_SUPABASE_PROJECT_URL: string;
  readonly CLOUD_SUPABASE_SECRET_KEY: string;
  readonly CLOUD_SUPABASE_EGRESS_BUCKET: string;
}

function encodeObjectKey(value: string): string {
  return OpaqueStorageObjectKeySchema.parse(value).split("/").map(encodeURIComponent).join("/");
}

function exactBytesMatch(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  return left.every((value, index) => value === right[index]);
}

export class OwnerExportExactStorageUnavailableError extends Error {
  constructor() {
    super("The exact private owner export operation could not be reconciled");
    this.name = "OwnerExportExactStorageUnavailableError";
  }
}

/** Export-only private Storage boundary: one claimed key, no list, overwrite, delete, or URL mint. */
export class SupabaseExactOwnerExportAdapter implements OwnerExportStorageAdapter {
  readonly #origin: URL;
  readonly #secretKey: string;
  readonly #egressBucket: string;
  readonly #request: typeof fetch;

  constructor(config: ExactOwnerExportStorageConfig, request: typeof fetch = fetch) {
    this.#origin = new URL(config.CLOUD_SUPABASE_PROJECT_URL);
    this.#secretKey = config.CLOUD_SUPABASE_SECRET_KEY;
    this.#egressBucket = config.CLOUD_SUPABASE_EGRESS_BUCKET;
    this.#request = request;
  }

  async writeOrVerifyExactExportObject(
    candidate: OwnerMemberExportClaim,
    exactBytes: Uint8Array,
  ): Promise<{ outcome: "created" | "already_present" }> {
    let claim: OwnerMemberExportClaim;
    try {
      claim = OwnerMemberExportClaimSchema.parse(candidate);
    } catch {
      throw new OwnerExportExactStorageUnavailableError();
    }
    const canonicalBytes = new TextEncoder().encode(claim.canonicalDocument);
    if (
      Date.parse(claim.expiresAt) <= Date.now() ||
      exactBytes.byteLength !== claim.documentBytes ||
      sha256Hex(exactBytes) !== claim.documentSha256 ||
      !exactBytesMatch(exactBytes, canonicalBytes)
    ) {
      throw new OwnerExportExactStorageUnavailableError();
    }

    const key = encodeObjectKey(claim.opaqueObjectKey);
    const bucket = encodeURIComponent(this.#egressBucket);
    const objectUrl = new URL(`/storage/v1/object/${bucket}/${key}`, this.#origin);
    const authenticatedObjectUrl = new URL(
      `/storage/v1/object/authenticated/${bucket}/${key}`,
      this.#origin,
    );
    const headers = {
      apikey: this.#secretKey,
      authorization: `Bearer ${this.#secretKey}`,
    } as const;

    let createAccepted = false;
    try {
      const requestBody = Uint8Array.from(exactBytes);
      const response = await this.#request(objectUrl, {
        method: "POST",
        redirect: "error",
        cache: "no-store",
        signal: providerTimeoutSignal(EXPORT_PROVIDER_TIMEOUT_MILLISECONDS),
        headers: {
          ...headers,
          "content-type": claim.mediaType,
          "x-upsert": "false",
        },
        body: requestBody.buffer,
      });
      createAccepted = response.ok;
      await readBoundedProviderBytes(response, 64 * 1024);
    } catch {
      // The provider may commit before its response is lost. Never retry or overwrite; read back.
    }

    let inspected: Response;
    try {
      inspected = await this.#request(authenticatedObjectUrl, {
        method: "GET",
        redirect: "error",
        cache: "no-store",
        signal: providerTimeoutSignal(EXPORT_PROVIDER_TIMEOUT_MILLISECONDS),
        headers,
      });
    } catch {
      throw new OwnerExportExactStorageUnavailableError();
    }
    if (!inspected.ok) throw new OwnerExportExactStorageUnavailableError();
    const declaredHeader = inspected.headers.get("content-length");
    const declared = declaredHeader === null ? Number.NaN : Number(declaredHeader);
    const mediaType = inspected.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
    if (declared !== claim.documentBytes || mediaType !== claim.mediaType) {
      throw new OwnerExportExactStorageUnavailableError();
    }
    let providerBytes: Uint8Array;
    try {
      providerBytes = await readBoundedProviderBytes(inspected, claim.documentBytes);
    } catch {
      throw new OwnerExportExactStorageUnavailableError();
    }
    if (
      providerBytes.byteLength !== claim.documentBytes ||
      sha256Hex(providerBytes) !== claim.documentSha256 ||
      !exactBytesMatch(providerBytes, exactBytes)
    ) {
      throw new OwnerExportExactStorageUnavailableError();
    }
    return { outcome: createAccepted ? "created" : "already_present" };
  }
}
