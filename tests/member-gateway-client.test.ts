import { createHash } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  getMemberArtifactDetail,
  getMemberArtifactText,
  getMemberJobs,
  submitMemberArtifactMutation,
  submitMemberMutation,
  uploadMemberFile,
} from "../lib/member-gateway-client";

const artifactId = "7643992c-1451-4418-b5be-9a2277c59ab8";
const otherArtifactId = "37958a5c-67a0-45d9-9156-465bf28a0990";

function artifactDetail(text: string) {
  const bytes = new TextEncoder().encode(text);
  return {
    projectionVersion: "agng-member-artifact-detail-v1" as const,
    artifactId,
    jobId: otherArtifactId,
    type: "summary" as const,
    displayName: "Bounded result",
    sha256: createHash("sha256").update(bytes).digest("hex"),
    bytes: bytes.byteLength,
    cloudProjectionState: "available" as const,
    pinned: false,
    retainedUntil: "2030-01-31T10:30:00.000Z",
    rowVersion: 1,
    createdAt: "2030-01-01T10:30:00.000Z",
    citations: [],
    provenance: {
      processingProfileId: "f909287b-3ca0-48b6-9f43-8df25df96ee2",
      processingProfileVersion: 1,
      processingProfileChecksum: "5617c5076ed66fbb24dd8e71d7aada347a1ec57dfd6b942c348929feafe424dd",
      sourceCount: 1,
    },
  };
}

function jsonRequestBody(body: BodyInit | null | undefined): unknown {
  if (typeof body !== "string") {
    throw new TypeError("Expected a JSON string request body");
  }
  return JSON.parse(body) as unknown;
}

function requestUrl(input: string | URL | Request): string {
  return input instanceof Request ? input.url : input.toString();
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("member browser gateway client", () => {
  it("binds strict artifact detail to the exact requested identifier", async () => {
    const detail = artifactDetail("bounded result");
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(input).toBe(`/api/v1/artifacts/${artifactId}/detail`);
      expect(init).toMatchObject({ credentials: "same-origin", cache: "no-store" });
      return Response.json(detail);
    });
    vi.stubGlobal("fetch", request);
    await expect(getMemberArtifactDetail(artifactId)).resolves.toEqual(detail);

    request.mockResolvedValueOnce(Response.json({ ...detail, artifactId: otherArtifactId }));
    await expect(getMemberArtifactDetail(artifactId)).rejects.toMatchObject({
      code: "artifact_detail_identity_invalid",
      retryable: false,
    });
  });

  it("hashes exact artifact bytes before displaying the verified text", async () => {
    const text = "A bounded result with source-backed evidence.";
    const detail = artifactDetail(text);
    const bytes = new TextEncoder().encode(text);
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(input).toBe(`/api/v1/artifacts/${artifactId}/download`);
      expect(init).toMatchObject({
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      return new Response(bytes, {
        headers: {
          "content-length": String(bytes.byteLength),
          "content-type": "text/markdown",
          "x-content-sha256": detail.sha256,
        },
      });
    });
    vi.stubGlobal("fetch", request);
    await expect(getMemberArtifactText(detail)).resolves.toBe(text);
  });

  it("rejects same-length artifact tampering even when provider metadata claims the expected hash", async () => {
    const detail = artifactDetail("safe");
    const tampered = new TextEncoder().encode("evil");
    vi.stubGlobal(
      "fetch",
      vi.fn<typeof fetch>(
        async () =>
          new Response(tampered, {
            headers: {
              "content-length": String(tampered.byteLength),
              "content-type": "application/json",
              "x-content-sha256": detail.sha256,
            },
          }),
      ),
    );
    await expect(getMemberArtifactText(detail)).rejects.toMatchObject({
      code: "artifact_download_integrity_invalid",
      retryable: false,
    });
  });

  it("builds the exact confirmed artifact-deletion envelope and binds its result", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(input).toBe("/api/v1/mutations");
      expect(new Headers(init?.headers).get("x-agng-csrf")).toBe("bounded-csrf-token");
      expect(jsonRequestBody(init?.body)).toEqual({
        protocolVersion: "1.0.0",
        operation: "request_artifact_deletion",
        idempotencyKey: "artifact-deletion-attempt-0001",
        artifactId,
        expectedRowVersion: 7,
        confirmation: "DELETE_THIS_ARTIFACT",
      });
      return Response.json({
        operation: "request_artifact_deletion",
        artifactId,
        state: "deleting",
        rowVersion: 8,
      });
    });
    vi.stubGlobal("fetch", request);
    await expect(
      submitMemberArtifactMutation("bounded-csrf-token", {
        operation: "request_artifact_deletion",
        idempotencyKey: "artifact-deletion-attempt-0001",
        artifactId,
        expectedRowVersion: 7,
      }),
    ).resolves.toMatchObject({ operation: "request_artifact_deletion", rowVersion: 8 });
  });

  it("loads a strict bounded job list through the same-origin member route", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(input).toBe("/api/v1/jobs");
      expect(init).toMatchObject({ credentials: "same-origin", cache: "no-store" });
      return Response.json({
        projectionVersion: "agng-job-list-v1",
        jobs: [
          {
            projectionVersion: "agng-job-v1",
            jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
            state: "queued_cloud",
            eventSequence: 1,
            safeStatusMessage: "Waiting for the owner station.",
            retryable: false,
            rowVersion: 1,
            updatedAt: "2026-07-16T16:00:00.000Z",
          },
        ],
      });
    });
    vi.stubGlobal("fetch", request);
    await expect(getMemberJobs()).resolves.toMatchObject({ jobs: [{ state: "queued_cloud" }] });
  });

  it("sends the session CSRF token and rejects unknown response fields", async () => {
    const request = vi.fn<typeof fetch>(async (_input, init) => {
      const headers = new Headers(init?.headers);
      expect(headers.get("x-agng-csrf")).toBe("bounded-csrf-token");
      expect(init?.credentials).toBe("same-origin");
      return Response.json({
        operation: "submit_job",
        jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
        created: true,
        leakedProviderId: "must-be-rejected",
      });
    });
    vi.stubGlobal("fetch", request);
    await expect(
      submitMemberMutation("bounded-csrf-token", { operation: "test" }),
    ).rejects.toThrow();
  });

  it("surfaces only the gateway's safe error projection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn<typeof fetch>(async () =>
        Response.json(
          {
            error: {
              code: "owner_approval_required",
              stage: "admission",
              retryable: false,
              message: "Owner approval is required.",
            },
          },
          { status: 403 },
        ),
      ),
    );
    await expect(getMemberJobs()).rejects.toMatchObject({
      code: "owner_approval_required",
      stage: "admission",
      retryable: false,
    });
  });

  it("does not initiate an upload until rights are explicitly affirmed", async () => {
    const request = vi.fn<typeof fetch>();
    vi.stubGlobal("fetch", request);
    const file = new File(["bounded source"], "source.txt", { type: "text/plain" });

    await expect(
      uploadMemberFile({
        csrfToken: "bounded-csrf-token",
        file,
        maximumBytes: 1_024,
        policy: { privacyVersion: "privacy-v1", termsVersion: "terms-v1" },
        uploadRightsAffirmed: false,
      }),
    ).rejects.toMatchObject({
      code: "upload_rights_affirmation_required",
      stage: "client_validation",
      retryable: false,
    });
    expect(request).not.toHaveBeenCalled();
  });

  it("binds the explicit rights literal into the exact upload reservation", async () => {
    const request = vi.fn<typeof fetch>(async (input, init) => {
      if (request.mock.calls.length === 1) {
        expect(input).toBe("/api/v1/mutations");
        expect(jsonRequestBody(init?.body)).toMatchObject({
          operation: "initiate_upload",
          uploadRightsAffirmation: "I_HAVE_RIGHTS_TO_UPLOAD_THIS_CONTENT",
          policyAcceptance: { uploadRightsAffirmed: true },
        });
        return Response.json({
          operation: "initiate_upload",
          uploadId: "37958a5c-67a0-45d9-9156-465bf28a0990",
          created: true,
          rowVersion: 1,
          ingress: {
            capabilityVersion: "agng-ingress-upload-capability-v1",
            method: "PUT",
            url: "https://project.example.test/storage/v1/object/upload/sign/opaque",
            token: "opaque-signed-upload-token-0001",
            expiresAt: "2099-01-01T00:00:00.000Z",
            contentType: "text/plain",
            maximumBytes: 1_024,
          },
        });
      }
      if (request.mock.calls.length === 2) {
        expect(requestUrl(input)).toContain("token=opaque-signed-upload-token-0001");
        expect(init).toMatchObject({ method: "PUT", credentials: "omit" });
        return new Response(null, { status: 200 });
      }
      expect(input).toBe("/api/v1/mutations");
      expect(jsonRequestBody(init?.body)).toMatchObject({
        operation: "complete_upload",
        expectedRowVersion: 1,
      });
      return Response.json({
        operation: "complete_upload",
        uploadId: "37958a5c-67a0-45d9-9156-465bf28a0990",
        state: "ready",
        rowVersion: 2,
      });
    });
    vi.stubGlobal("fetch", request);
    vi.spyOn(crypto, "randomUUID").mockReturnValue("37958a5c-67a0-45d9-9156-465bf28a0990");

    await expect(
      uploadMemberFile({
        csrfToken: "bounded-csrf-token",
        file: new File(["bounded source"], "source.txt", { type: "text/plain" }),
        maximumBytes: 1_024,
        policy: { privacyVersion: "privacy-v1", termsVersion: "terms-v1" },
        uploadRightsAffirmed: true,
      }),
    ).resolves.toMatchObject({ operation: "complete_upload", state: "ready" });
    expect(request).toHaveBeenCalledTimes(3);
  });
});
