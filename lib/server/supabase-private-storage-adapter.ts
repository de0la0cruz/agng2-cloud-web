import {
  OpaqueSignedTokenSchema,
  OpaqueStorageObjectKeySchema,
  PendingUploadValidationAuthorizationSchema,
  sha256Hex,
  type PendingUploadValidationAuthorization,
} from "@agng/cloud-contracts";
import { z } from "zod";

import type { CloudStorageSignerConfig } from "./config";
import type {
  ArtifactDownloadAuthorization,
  CloudPrivateStorageAdapter,
  IngressUploadAuthorization,
  PrivateObjectInspection,
} from "./portal-adapters";

const BucketInspectionSchema = z
  .object({
    id: z.string().min(3).max(63),
    name: z.string().min(3).max(63),
    public: z.literal(false),
    file_size_limit: z.number().int().positive(),
    allowed_mime_types: z.array(z.string().min(3).max(100)).min(1).max(16),
  })
  .passthrough();

const SignedUploadResponseSchema = z.union([
  z.object({ url: z.string().min(1), token: OpaqueSignedTokenSchema.optional() }).passthrough(),
  z
    .object({ signedURL: z.string().min(1), token: OpaqueSignedTokenSchema.optional() })
    .passthrough(),
]);

export class PrivateStorageUnavailableError extends Error {
  constructor() {
    super("Private object storage did not accept the bounded operation");
    this.name = "PrivateStorageUnavailableError";
  }
}

type StorageFetch = typeof fetch;

const SUPPORTED_INGRESS_MEDIA_TYPES = new Set([
  "application/json",
  "application/pdf",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "text/csv",
  "text/markdown",
  "text/plain",
]);
const SUPPORTED_EGRESS_MEDIA_TYPES = new Set(["application/json", "text/markdown", "text/plain"]);

function encodeObjectKey(value: string): string {
  return OpaqueStorageObjectKeySchema.parse(value).split("/").map(encodeURIComponent).join("/");
}

function exactMediaType(value: string | null): string | undefined {
  return value?.split(";", 1)[0]?.trim().toLowerCase();
}

function startsWithAscii(bytes: Uint8Array, value: string): boolean {
  if (bytes.byteLength < value.length) return false;
  for (let index = 0; index < value.length; index += 1) {
    if (bytes[index] !== value.charCodeAt(index)) return false;
  }
  return true;
}

function includesAscii(bytes: Uint8Array, value: string): boolean {
  const encoded = new TextEncoder().encode(value);
  outer: for (let index = 0; index <= bytes.byteLength - encoded.byteLength; index += 1) {
    for (let offset = 0; offset < encoded.byteLength; offset += 1) {
      if (bytes[index + offset] !== encoded[offset]) continue outer;
    }
    return true;
  }
  return false;
}

function safeUtf8Text(bytes: Uint8Array): string | undefined {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (text.length === 0 || /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/u.test(text)) {
      return undefined;
    }
    return text;
  } catch {
    return undefined;
  }
}

/** Bounded, conservative cloud preflight. Deeper parser safety still runs at local import. */
export function detectIngressMediaType(bytes: Uint8Array, declaredMediaType: string): string {
  if (startsWithAscii(bytes, "%PDF-")) {
    const tail = bytes.slice(Math.max(0, bytes.byteLength - 1_024));
    return includesAscii(tail, "%%EOF") ? "application/pdf" : "application/octet-stream";
  }
  if (
    bytes.byteLength >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    const isDocx =
      includesAscii(bytes, "[Content_Types].xml") &&
      includesAscii(bytes, "_rels/.rels") &&
      includesAscii(bytes, "word/") &&
      !includesAscii(bytes, "vbaProject.bin") &&
      !includesAscii(bytes, "word/embeddings/");
    return isDocx
      ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
      : "application/zip";
  }
  const text = safeUtf8Text(bytes);
  if (text === undefined) return "application/octet-stream";
  const trimmed = text.trimStart();
  if (
    /^<(?:!doctype\s+html|html|head|body|script|iframe|svg|object|embed|form|meta|link)\b/iu.test(
      trimmed,
    )
  ) {
    return "text/html";
  }
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      return "application/json";
    } catch {
      if (declaredMediaType === "application/json") return "application/octet-stream";
    }
  }
  return declaredMediaType === "text/plain" ||
    declaredMediaType === "text/markdown" ||
    declaredMediaType === "text/csv"
    ? declaredMediaType
    : "application/octet-stream";
}

async function boundedResponseBytes(response: Response, maximumBytes: number): Promise<Uint8Array> {
  const declaredHeader = response.headers.get("content-length");
  const declared = declaredHeader === null ? Number.NaN : Number(declaredHeader);
  if (Number.isFinite(declared) && declared > maximumBytes) {
    throw new PrivateStorageUnavailableError();
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (response.body) {
    const reader = response.body.getReader();
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      total += chunk.value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel("private object limit exceeded");
        throw new PrivateStorageUnavailableError();
      }
      chunks.push(chunk.value);
    }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function boundedJson(response: Response, maximumBytes = 64 * 1024): Promise<unknown> {
  const bytes = await boundedResponseBytes(response, maximumBytes);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new PrivateStorageUnavailableError();
  }
}

export class SupabasePrivateStorageAdapter implements CloudPrivateStorageAdapter {
  readonly #origin: URL;
  readonly #secretKey: string;
  readonly #ingressBucket: string;
  readonly #egressBucket: string;
  readonly #fetch: StorageFetch;

  constructor(config: CloudStorageSignerConfig, fetchImplementation: StorageFetch = fetch) {
    this.#origin = new URL(config.CLOUD_SUPABASE_PROJECT_URL);
    this.#secretKey = config.CLOUD_SUPABASE_SECRET_KEY;
    this.#ingressBucket = config.CLOUD_SUPABASE_INGRESS_BUCKET;
    this.#egressBucket = config.CLOUD_SUPABASE_EGRESS_BUCKET;
    this.#fetch = fetchImplementation;
  }

  #headers(contentType?: string): Headers {
    const headers = new Headers({
      apikey: this.#secretKey,
      authorization: `Bearer ${this.#secretKey}`,
    });
    if (contentType) headers.set("content-type", contentType);
    return headers;
  }

  #endpoint(path: string): URL {
    const url = new URL(`/storage/v1${path}`, this.#origin);
    if (url.origin !== this.#origin.origin) throw new PrivateStorageUnavailableError();
    return url;
  }

  #bucket(kind: "ingress" | "egress"): string {
    return kind === "ingress" ? this.#ingressBucket : this.#egressBucket;
  }

  async #request(url: URL, init: RequestInit): Promise<Response> {
    let response: Response;
    try {
      response = await this.#fetch(url, {
        ...init,
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
    } catch {
      throw new PrivateStorageUnavailableError();
    }
    if (!response.ok) throw new PrivateStorageUnavailableError();
    return response;
  }

  async getSafeHealth(): Promise<{ ready: true; storage: "private_supabase_storage" }> {
    for (const [kind, bucket] of [
      ["ingress", this.#ingressBucket],
      ["egress", this.#egressBucket],
    ] as const) {
      const response = await this.#request(
        this.#endpoint(`/bucket/${encodeURIComponent(bucket)}`),
        { method: "GET", headers: this.#headers() },
      );
      const inspected = BucketInspectionSchema.safeParse(await boundedJson(response));
      if (!inspected.success || inspected.data.id !== bucket || inspected.data.name !== bucket) {
        throw new PrivateStorageUnavailableError();
      }
      const maximum = kind === "ingress" ? 10 * 1024 * 1024 : 2 * 1024 * 1024;
      const allowlist =
        kind === "ingress" ? SUPPORTED_INGRESS_MEDIA_TYPES : SUPPORTED_EGRESS_MEDIA_TYPES;
      if (
        inspected.data.file_size_limit > maximum ||
        inspected.data.allowed_mime_types.some((mediaType) => !allowlist.has(mediaType))
      ) {
        throw new PrivateStorageUnavailableError();
      }
    }
    return { ready: true, storage: "private_supabase_storage" };
  }

  async createCreateOnlyIngressCapability(
    authorization: IngressUploadAuthorization,
  ): Promise<{ url: string; token: string; expiresAt: string }> {
    const key = encodeObjectKey(authorization.opaqueObjectKey);
    if (
      !Number.isSafeInteger(authorization.maximumBytes) ||
      authorization.maximumBytes < 1 ||
      authorization.maximumBytes > 10 * 1024 * 1024 ||
      !SUPPORTED_INGRESS_MEDIA_TYPES.has(authorization.contentType)
    ) {
      throw new PrivateStorageUnavailableError();
    }
    const response = await this.#request(
      this.#endpoint(`/object/upload/sign/${encodeURIComponent(this.#ingressBucket)}/${key}`),
      {
        method: "POST",
        headers: new Headers({
          ...Object.fromEntries(this.#headers("application/json")),
          "x-upsert": "false",
        }),
        // Upsert is intentionally false: every authorized key is create-only.
        body: "{}",
      },
    );
    const parsed = SignedUploadResponseSchema.safeParse(await boundedJson(response));
    if (!parsed.success) throw new PrivateStorageUnavailableError();
    const path = "url" in parsed.data ? String(parsed.data.url) : parsed.data.signedURL;
    const providerPath = path.startsWith("/object/") ? `/storage/v1${path}` : path;
    const signedUrl = new URL(providerPath, this.#origin);
    if (signedUrl.origin !== this.#origin.origin) throw new PrivateStorageUnavailableError();
    const expectedPath = `/storage/v1/object/upload/sign/${encodeURIComponent(this.#ingressBucket)}/${key}`;
    const urlToken = OpaqueSignedTokenSchema.safeParse(signedUrl.searchParams.get("token"));
    if (
      signedUrl.pathname !== expectedPath ||
      signedUrl.searchParams.getAll("token").length !== 1 ||
      !urlToken.success ||
      [...signedUrl.searchParams.keys()].some((name) => name !== "token") ||
      (parsed.data.token !== undefined && parsed.data.token !== urlToken.data)
    ) {
      throw new PrivateStorageUnavailableError();
    }
    const providerExpiresAt = Date.now() + 2 * 60 * 60 * 1_000;
    const reservationExpiresAt = Date.parse(authorization.reservationExpiresAt);
    if (!Number.isFinite(reservationExpiresAt) || reservationExpiresAt <= Date.now()) {
      throw new PrivateStorageUnavailableError();
    }
    return {
      url: signedUrl.toString(),
      token: urlToken.data,
      // Supabase signed upload URLs are provider-bounded to two hours. Admission remains shorter
      // if the database reservation expires first; callers must return that earlier expiry.
      expiresAt: new Date(Math.min(providerExpiresAt, reservationExpiresAt)).toISOString(),
    };
  }

  async inspectExactPrivateObject(
    bucketKind: "ingress" | "egress",
    opaqueObjectKey: string,
  ): Promise<PrivateObjectInspection> {
    const bucket = this.#bucket(bucketKind);
    const response = await this.#request(
      this.#endpoint(
        `/object/authenticated/${encodeURIComponent(bucket)}/${encodeObjectKey(opaqueObjectKey)}`,
      ),
      { method: "HEAD", headers: this.#headers() },
    );
    const contentLength = response.headers.get("content-length");
    const bytes = contentLength === null ? Number.NaN : Number(contentLength);
    const contentType = exactMediaType(response.headers.get("content-type"));
    if (!Number.isSafeInteger(bytes) || bytes < 0 || !contentType) {
      throw new PrivateStorageUnavailableError();
    }
    const etag = response.headers.get("etag") ?? undefined;
    return { bytes, contentType, ...(etag ? { etag } : {}) };
  }

  async readExactPrivateObject(authorization: ArtifactDownloadAuthorization): Promise<Uint8Array> {
    const response = await this.#request(
      this.#endpoint(
        `/object/authenticated/${encodeURIComponent(this.#egressBucket)}/${encodeObjectKey(authorization.opaqueObjectKey)}`,
      ),
      { method: "GET", headers: this.#headers() },
    );
    const contentLength = response.headers.get("content-length");
    const declared = contentLength === null ? Number.NaN : Number(contentLength);
    const contentType = exactMediaType(response.headers.get("content-type"));
    if (
      !Number.isSafeInteger(declared) ||
      declared !== authorization.bytes ||
      contentType !== authorization.contentType ||
      declared > 2 * 1024 * 1024
    ) {
      throw new PrivateStorageUnavailableError();
    }
    const bytes = await boundedResponseBytes(response, authorization.bytes);
    if (bytes.byteLength !== declared || sha256Hex(bytes) !== authorization.sha256) {
      throw new PrivateStorageUnavailableError();
    }
    return bytes;
  }

  async readExactPendingIngressObject(candidate: PendingUploadValidationAuthorization): Promise<{
    bytes: Uint8Array;
    providerContentType: string;
    detectedMediaType: string;
  }> {
    const authorization = PendingUploadValidationAuthorizationSchema.parse(candidate);
    if (Date.parse(authorization.expiresAt) <= Date.now()) {
      throw new PrivateStorageUnavailableError();
    }
    const response = await this.#request(
      this.#endpoint(
        `/object/authenticated/${encodeURIComponent(this.#ingressBucket)}/${encodeObjectKey(authorization.opaqueObjectKey)}`,
      ),
      { method: "GET", headers: this.#headers() },
    );
    const contentLength = response.headers.get("content-length");
    const declared = contentLength === null ? Number.NaN : Number(contentLength);
    const providerContentType = exactMediaType(response.headers.get("content-type"));
    if (
      !Number.isSafeInteger(declared) ||
      declared < 0 ||
      declared > 10 * 1024 * 1024 ||
      !providerContentType ||
      !SUPPORTED_INGRESS_MEDIA_TYPES.has(providerContentType)
    ) {
      throw new PrivateStorageUnavailableError();
    }
    const bytes = await boundedResponseBytes(response, 10 * 1024 * 1024);
    if (bytes.byteLength !== declared) throw new PrivateStorageUnavailableError();
    return {
      bytes,
      providerContentType,
      detectedMediaType: detectIngressMediaType(bytes, authorization.declaredMediaType),
    };
  }

  async deleteExactPrivateObjects(
    bucketKind: "ingress" | "egress",
    opaqueObjectKeys: readonly string[],
  ): Promise<{ deleted: number }> {
    if (opaqueObjectKeys.length < 1 || opaqueObjectKeys.length > 100) {
      throw new PrivateStorageUnavailableError();
    }
    const uniqueKeys = [
      ...new Set(opaqueObjectKeys.map((key) => OpaqueStorageObjectKeySchema.parse(key))),
    ];
    if (uniqueKeys.length !== opaqueObjectKeys.length) throw new PrivateStorageUnavailableError();
    const bucket = this.#bucket(bucketKind);
    const response = await this.#request(this.#endpoint(`/object/${encodeURIComponent(bucket)}`), {
      method: "DELETE",
      headers: this.#headers("application/json"),
      body: JSON.stringify({ prefixes: uniqueKeys }),
    });
    const deleted = z
      .array(z.object({ name: z.string() }).passthrough())
      .max(100)
      .safeParse(await boundedJson(response));
    if (!deleted.success) {
      throw new PrivateStorageUnavailableError();
    }
    const returned = deleted.data.map((item) => item.name);
    if (
      new Set(returned).size !== returned.length ||
      returned.some((key) => !uniqueKeys.includes(key))
    ) {
      throw new PrivateStorageUnavailableError();
    }
    // Supabase omits already-absent objects from the delete response. Absence is the desired
    // idempotent state; unrelated or duplicate response objects above remain fail-closed.
    return { deleted: returned.length };
  }
}
