import { randomBytes, timingSafeEqual } from "node:crypto";

import { CLOUD_PROTOCOL_VERSION, type JsonValue } from "@agng/cloud-contracts";

const RESPONSE_HEADERS = {
  "Cache-Control": "private, no-store, max-age=0",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-AGNG-Protocol-Version": CLOUD_PROTOCOL_VERSION,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
} as const;

export class GatewayRequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly stage: string,
    readonly retryable: boolean,
    message: string,
  ) {
    super(message);
    this.name = "GatewayRequestError";
  }
}

export function jsonResponse(value: JsonValue, init: ResponseInit = {}): Response {
  const headers = new Headers(init.headers);
  for (const [key, headerValue] of Object.entries(RESPONSE_HEADERS)) {
    headers.set(key, headerValue);
  }
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Vary", "Cookie, Origin");
  return new Response(JSON.stringify(value), { ...init, headers });
}

export function bytesResponse(
  bytes: Uint8Array,
  contentType: string,
  displayName: string,
  sha256: string,
): Response {
  const safeName = displayName.replace(/[^A-Za-z0-9._ -]/gu, "_").slice(0, 120);
  const headers = new Headers(RESPONSE_HEADERS);
  headers.set("Content-Type", contentType);
  headers.set("Content-Length", String(bytes.byteLength));
  headers.set("Content-Disposition", `attachment; filename="${safeName.replaceAll('"', "_")}"`);
  headers.set("X-Content-SHA256", sha256);
  headers.set("Vary", "Cookie, Origin");
  return new Response(Uint8Array.from(bytes).buffer, { status: 200, headers });
}

export function errorResponse(error: unknown): Response {
  if (error instanceof GatewayRequestError) {
    return jsonResponse(
      {
        error: {
          code: error.code,
          stage: error.stage,
          retryable: error.retryable,
          message: error.message,
        },
      },
      { status: error.status },
    );
  }

  return jsonResponse(
    {
      error: {
        code: "gateway_unavailable",
        stage: "gateway",
        retryable: true,
        message: "The portal gateway is temporarily unavailable.",
      },
    },
    { status: 503 },
  );
}

export async function readBoundedJson(
  request: Request,
  maximumBytes: number,
): Promise<{ rawBytes: Uint8Array; value: unknown }> {
  const contentType = request.headers.get("content-type")?.split(";", 1)[0]?.trim();
  if (contentType !== "application/json") {
    throw new GatewayRequestError(
      415,
      "content_type_invalid",
      "request_validation",
      false,
      "Expected application/json.",
    );
  }

  const contentLength = request.headers.get("content-length");
  if (contentLength) {
    const declared = Number(contentLength);
    if (!Number.isSafeInteger(declared) || declared < 0 || declared > maximumBytes) {
      throw new GatewayRequestError(
        413,
        "body_too_large",
        "request_validation",
        false,
        "The request body exceeds the permitted size.",
      );
    }
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      total += chunk.value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel("request limit exceeded");
        throw new GatewayRequestError(
          413,
          "body_too_large",
          "request_validation",
          false,
          "The request body exceeds the permitted size.",
        );
      }
      chunks.push(chunk.value);
    }
  }
  const rawBytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    rawBytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return {
      rawBytes,
      value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes)) as unknown,
    };
  } catch {
    throw new GatewayRequestError(
      400,
      "json_invalid",
      "request_validation",
      false,
      "The request body is not valid JSON.",
    );
  }
}

const CSRF_COOKIE = "__Host-agng_cloud_csrf";

function cookieValue(request: Request, name: string): string | undefined {
  const cookie = request.headers.get("cookie");
  if (!cookie) return undefined;
  for (const part of cookie.split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return undefined;
}

export function issueCsrfToken(): { token: string; cookie: string } {
  const token = randomBytes(32).toString("base64url");
  return {
    token,
    cookie: `${CSRF_COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600`,
  };
}

export function verifyDoubleSubmitCsrf(request: Request): void {
  const cookie = cookieValue(request, CSRF_COOKIE);
  const header = request.headers.get("x-agng-csrf");
  if (!cookie || !header || cookie.length !== header.length) {
    throw new GatewayRequestError(
      403,
      "csrf_invalid",
      "request_authentication",
      false,
      "The request could not be authenticated.",
    );
  }
  const cookieBytes = Buffer.from(cookie);
  const headerBytes = Buffer.from(header);
  if (!timingSafeEqual(cookieBytes, headerBytes)) {
    throw new GatewayRequestError(
      403,
      "csrf_invalid",
      "request_authentication",
      false,
      "The request could not be authenticated.",
    );
  }
}

export function requireNoQuery(url: URL): void {
  if (url.search !== "") {
    throw new GatewayRequestError(
      400,
      "query_not_allowed",
      "request_validation",
      false,
      "Query parameters are not accepted on this route.",
    );
  }
}
