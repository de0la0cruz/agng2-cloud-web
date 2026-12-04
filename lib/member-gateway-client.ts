"use client";

import {
  MemberProfileProjectionSchema,
  MemberArtifactDetailProjectionSchema,
  MemberUploadProjectionSchema,
  PublicArtifactProjectionSchema,
  PublicJobProjectionSchema,
  PublicMemoryProjectionSchema,
  PublicProcessingProfileProjectionSchema,
  type MemberProfileProjection,
  type MemberArtifactDetailProjection,
  type MemberUploadProjection,
  type PublicArtifactProjection,
  type PublicJobProjection,
  type PublicMemoryProjection,
  type PublicProcessingProfileProjection,
} from "@agng/cloud-contracts/public-models";
import { z } from "zod";

export const portalProtocolVersion = process.env.NEXT_PUBLIC_CLOUD_PROTOCOL_ID ?? "1.0.0";

const JobListSchema = z
  .object({
    projectionVersion: z.literal("agng-job-list-v1"),
    jobs: z.array(PublicJobProjectionSchema).max(50),
  })
  .strict();
const ArtifactListSchema = z
  .object({
    projectionVersion: z.literal("agng-artifact-list-v1"),
    artifacts: z.array(PublicArtifactProjectionSchema).max(50),
  })
  .strict();
const UploadListSchema = z
  .object({
    projectionVersion: z.literal("agng-upload-list-v1"),
    uploads: z.array(MemberUploadProjectionSchema).max(50),
  })
  .strict();
const MemoryListSchema = z
  .object({
    projectionVersion: z.literal("agng-memory-list-v1"),
    memories: z.array(PublicMemoryProjectionSchema).max(100),
  })
  .strict();

const IngressCapabilitySchema = z
  .object({
    capabilityVersion: z.literal("agng-ingress-upload-capability-v1"),
    method: z.literal("PUT"),
    url: z.url(),
    token: z.string().min(16).max(4_096),
    expiresAt: z.iso.datetime(),
    contentType: z.string().min(3).max(100),
    maximumBytes: z
      .number()
      .int()
      .positive()
      .max(10 * 1024 * 1024),
  })
  .strict();

const MutationResultSchema = z.discriminatedUnion("operation", [
  z
    .object({
      operation: z.literal("initiate_upload"),
      uploadId: z.uuid(),
      created: z.boolean(),
      rowVersion: z.number().int().nonnegative(),
      ingress: IngressCapabilitySchema,
    })
    .strict(),
  z
    .object({
      operation: z.enum(["pin_artifact", "unpin_artifact"]),
      artifactId: z.uuid(),
      pinned: z.boolean(),
      state: z.literal("available"),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("request_artifact_deletion"),
      artifactId: z.uuid(),
      state: z.literal("deleting"),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("complete_upload"),
      uploadId: z.uuid(),
      state: z.enum(["ready", "quarantined"]),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("accept_policies"),
      currentPolicyAccepted: z.literal(true),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z.object({ operation: z.literal("submit_job"), jobId: z.uuid(), created: z.boolean() }).strict(),
  z
    .object({
      operation: z.literal("cancel_job"),
      jobId: z.uuid(),
      state: z.enum(["cancel_requested", "cancelled"]),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("save_named_memory"),
      memoryId: z.uuid(),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("forget_named_memory"),
      memoryId: z.uuid(),
      rowVersion: z.number().int().nonnegative(),
    })
    .strict(),
  z
    .object({
      operation: z.literal("request_account_deletion"),
      deletionId: z.uuid(),
      created: z.boolean(),
    })
    .strict(),
]);

const GatewayErrorSchema = z
  .object({
    error: z
      .object({
        code: z.string().min(1).max(100),
        stage: z.string().min(1).max(100),
        retryable: z.boolean(),
        message: z.string().min(1).max(300),
      })
      .strict(),
  })
  .strict();

export type MemberMutationResult = z.infer<typeof MutationResultSchema>;

export class MemberGatewayError extends Error {
  constructor(
    readonly code: string,
    readonly stage: string,
    readonly retryable: boolean,
    message: string,
  ) {
    super(message);
    this.name = "MemberGatewayError";
  }
}

async function parseResponse<T>(response: Response, schema: z.ZodType<T>): Promise<T> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const parsed = GatewayErrorSchema.safeParse(payload);
    if (parsed.success) {
      throw new MemberGatewayError(
        parsed.data.error.code,
        parsed.data.error.stage,
        parsed.data.error.retryable,
        parsed.data.error.message,
      );
    }
    throw new MemberGatewayError(
      "gateway_unavailable",
      "gateway",
      true,
      "The portal request failed.",
    );
  }
  return schema.parse(payload);
}

async function get<T>(path: string, schema: z.ZodType<T>): Promise<T> {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  return parseResponse(response, schema);
}

export const getMemberJobs = (): Promise<{ jobs: readonly PublicJobProjection[] }> =>
  get("/api/v1/jobs", JobListSchema);
export const getMemberArtifacts = (): Promise<{ artifacts: readonly PublicArtifactProjection[] }> =>
  get("/api/v1/artifacts", ArtifactListSchema);
export async function getMemberArtifactDetail(
  artifactId: string,
): Promise<MemberArtifactDetailProjection> {
  const detail = await get(
    `/api/v1/artifacts/${encodeURIComponent(artifactId)}/detail`,
    MemberArtifactDetailProjectionSchema,
  );
  if (detail.artifactId !== artifactId) {
    throw new MemberGatewayError(
      "artifact_detail_identity_invalid",
      "artifact_detail",
      false,
      "The private result detail did not match the requested artifact.",
    );
  }
  return detail;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const exact = new Uint8Array(bytes.byteLength);
  exact.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", exact.buffer);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function getMemberArtifactText(
  detail: MemberArtifactDetailProjection,
): Promise<string> {
  const response = await fetch(
    `/api/v1/artifacts/${encodeURIComponent(detail.artifactId)}/download`,
    { credentials: "same-origin", cache: "no-store", redirect: "error" },
  );
  if (!response.ok) {
    throw new MemberGatewayError(
      "artifact_download_unavailable",
      "artifact_download",
      true,
      "The verified private result copy is unavailable.",
    );
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const mediaType = response.headers.get("content-type")?.split(";", 1)[0]?.trim();
  const declaredLength = Number(response.headers.get("content-length"));
  if (
    bytes.byteLength !== detail.bytes ||
    declaredLength !== detail.bytes ||
    response.headers.get("x-content-sha256") !== detail.sha256 ||
    (mediaType !== "text/markdown" && mediaType !== "application/json") ||
    (await sha256HexBytes(bytes)) !== detail.sha256
  ) {
    throw new MemberGatewayError(
      "artifact_download_integrity_invalid",
      "artifact_download",
      false,
      "The verified private result copy failed integrity validation.",
    );
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new MemberGatewayError(
      "artifact_download_encoding_invalid",
      "artifact_download",
      false,
      "The private result copy is not valid UTF-8 text.",
    );
  }
}
export const getMemberUploads = (): Promise<{ uploads: readonly MemberUploadProjection[] }> =>
  get("/api/v1/uploads", UploadListSchema);
export const getMemberMemories = (): Promise<{ memories: readonly PublicMemoryProjection[] }> =>
  get("/api/v1/memories", MemoryListSchema);
export const getMemberProfile = (): Promise<MemberProfileProjection> =>
  get("/api/v1/profile", MemberProfileProjectionSchema);
export const getProcessingProfile = (): Promise<PublicProcessingProfileProjection | null> =>
  get("/api/v1/processing-profile", PublicProcessingProfileProjectionSchema.nullable());

export async function submitMemberMutation(
  csrfToken: string,
  mutation: Readonly<Record<string, unknown>>,
): Promise<MemberMutationResult> {
  const response = await fetch("/api/v1/mutations", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", "x-agng-csrf": csrfToken },
    body: JSON.stringify(mutation),
  });
  return parseResponse(response, MutationResultSchema);
}

export type MemberArtifactMutationOperation =
  | "pin_artifact"
  | "unpin_artifact"
  | "request_artifact_deletion";

export async function submitMemberArtifactMutation(
  csrfToken: string,
  input: {
    operation: MemberArtifactMutationOperation;
    idempotencyKey: string;
    artifactId: string;
    expectedRowVersion: number;
  },
): Promise<
  Extract<
    MemberMutationResult,
    { operation: "pin_artifact" | "unpin_artifact" | "request_artifact_deletion" }
  >
> {
  const result = await submitMemberMutation(csrfToken, {
    protocolVersion: portalProtocolVersion,
    operation: input.operation,
    idempotencyKey: input.idempotencyKey,
    artifactId: input.artifactId,
    expectedRowVersion: input.expectedRowVersion,
    ...(input.operation === "request_artifact_deletion"
      ? { confirmation: "DELETE_THIS_ARTIFACT" }
      : {}),
  });
  if (
    (result.operation !== "pin_artifact" &&
      result.operation !== "unpin_artifact" &&
      result.operation !== "request_artifact_deletion") ||
    result.operation !== input.operation ||
    result.artifactId !== input.artifactId
  ) {
    throw new MemberGatewayError(
      "artifact_mutation_identity_invalid",
      "artifact_mutation",
      false,
      "The artifact action result did not match the request.",
    );
  }
  return result;
}

export async function updateMemberProfile(
  csrfToken: string,
  input: {
    displayName: string;
    locale: string;
    timezone: string;
    expectedRowVersion: number;
  },
): Promise<MemberProfileProjection> {
  const response = await fetch("/api/v1/profile", {
    method: "PATCH",
    credentials: "same-origin",
    headers: { "content-type": "application/json", "x-agng-csrf": csrfToken },
    body: JSON.stringify({
      operation: "update_profile",
      idempotencyKey: crypto.randomUUID(),
      ...input,
    }),
  });
  return parseResponse(response, MemberProfileProjectionSchema);
}

export function currentPolicyAcceptance(
  policy: {
    privacyVersion: string;
    termsVersion: string;
  },
  uploadRightsAffirmed: true,
) {
  return {
    privacyVersion: policy.privacyVersion,
    termsVersion: policy.termsVersion,
    acceptedAt: new Date().toISOString(),
    uploadRightsAffirmed,
  };
}

async function sha256Hex(file: Blob): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function uploadMemberFile(input: {
  csrfToken: string;
  file: File;
  maximumBytes: number;
  policy: { privacyVersion: string; termsVersion: string };
  uploadRightsAffirmed: boolean;
}): Promise<Extract<MemberMutationResult, { operation: "complete_upload" }>> {
  const { file } = input;
  if (input.uploadRightsAffirmed !== true) {
    throw new MemberGatewayError(
      "upload_rights_affirmation_required",
      "client_validation",
      false,
      "Affirm that you have the right to upload this file before continuing.",
    );
  }
  if (file.size < 1 || file.size > Math.min(input.maximumBytes, 10 * 1024 * 1024)) {
    throw new MemberGatewayError(
      "file_size_invalid",
      "client_validation",
      false,
      "The file is outside the permitted size.",
    );
  }
  const allowedTypes = new Set([
    "application/json",
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/csv",
    "text/markdown",
    "text/plain",
  ]);
  if (!allowedTypes.has(file.type)) {
    throw new MemberGatewayError(
      "file_type_invalid",
      "client_validation",
      false,
      "This file type is not supported.",
    );
  }
  const uploadId = crypto.randomUUID();
  const initiated = await submitMemberMutation(input.csrfToken, {
    protocolVersion: portalProtocolVersion,
    operation: "initiate_upload",
    idempotencyKey: crypto.randomUUID(),
    uploadId,
    displayName: file.name.slice(0, 240),
    declaredBytes: file.size,
    declaredSha256: await sha256Hex(file),
    declaredMediaType: file.type,
    uploadRightsAffirmation: "I_HAVE_RIGHTS_TO_UPLOAD_THIS_CONTENT",
    policyAcceptance: currentPolicyAcceptance(input.policy, true),
  });
  if (initiated.operation !== "initiate_upload") throw new Error("Upload reservation mismatch");
  if (file.size > initiated.ingress.maximumBytes) {
    throw new MemberGatewayError(
      "file_size_invalid",
      "client_validation",
      false,
      "The reservation is smaller than the file.",
    );
  }
  const target = new URL(initiated.ingress.url);
  if (target.protocol !== "https:") throw new Error("Signed upload target is not HTTPS");
  target.searchParams.set("token", initiated.ingress.token);
  const uploaded = await fetch(target, {
    method: "PUT",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    headers: { "content-type": initiated.ingress.contentType, "x-upsert": "false" },
    body: file,
  });
  if (!uploaded.ok) {
    throw new MemberGatewayError(
      "private_upload_failed",
      "ingress_upload",
      true,
      "The private upload did not complete.",
    );
  }
  const completed = await submitMemberMutation(input.csrfToken, {
    protocolVersion: portalProtocolVersion,
    operation: "complete_upload",
    idempotencyKey: crypto.randomUUID(),
    uploadId,
    expectedRowVersion: initiated.rowVersion,
  });
  if (completed.operation !== "complete_upload") throw new Error("Upload completion mismatch");
  return completed;
}
