import { generateKeyPairSync, verify } from "node:crypto";

import {
  CLOUD_PROTOCOL_VERSION,
  ClaimedJobPayloadSchema,
  canonicalBridgeSigningPayload,
  canonicalizeJson,
  controlSnapshotChecksum,
  ownerControlCommandChecksum,
  sha256Hex,
  type ClaimedJobPayload,
  type JsonValue,
  type MemberMutationEnvelope,
  type OwnerControlCommand,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import { parseCloudBridgeConfig } from "../../cloud-bridge/src/config";
import { downloadExactIngressBody } from "../../cloud-bridge/src/ingress-download";
import { createInMemoryCloudRelayForTests } from "../../cloud-bridge/src/local-relay";
import { runBridgeCycle } from "../../cloud-bridge/src/runtime";
import { createSignedBridgeClient } from "../../cloud-bridge/src/signed-client";
import type {
  DeviceControlPlaneAdapter,
  DeviceGatewayRuntime,
  DeviceOperationResult,
  MemberControlPlaneAdapter,
  MemberGatewayRuntime,
} from "../lib/server/portal-adapters";
import { createDeviceGatewayHandler } from "../netlify/functions/_shared/device-gateway-core";
import { GatewayRequestError } from "../netlify/functions/_shared/http";
import { createMemberGatewayHandler } from "../netlify/functions/_shared/member-gateway-core";

const portalOrigin = "https://portal.example.test";
const deviceId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const memberId = "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4";
const quotaProfileId = "37958a5c-67a0-45d9-9156-465bf28a0990";
const profileId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
const uploadId = "7643992c-1451-4418-b5be-9a2277c59ab8";
const jobId = "469454f8-713a-4555-b583-fbe38a18f3cf";
const deliveryId = "0b130871-674d-4e6e-af6e-9251cb0bf1f8";
const artifactId = "dd49e55f-3ed0-47b7-916d-383e65839fc9";
const privateSourceBytes = new TextEncoder().encode("bounded private source");
const privateSourceSha256 = sha256Hex(privateSourceBytes);

interface JourneyState {
  readonly keyPair: ReturnType<typeof generateKeyPairSync>;
  readonly consumedNonces: Set<string>;
  readonly audit: Array<{ action: string; reasonCode: string; commandSha256: string }>;
  memberStatus: "pending_owner_approval" | "active" | "suspended";
  memberRowVersion: number;
  quotaAssigned: boolean;
  job?: {
    claim: ClaimedJobPayload;
    state: "queued_cloud" | "leased" | "accepted_local" | "completed";
    rowVersion: number;
  };
  artifact?: { artifactId: string; resultSha256: string };
  upload?: {
    uploadId: string;
    opaqueObjectKey: string;
    expectedBytes: number;
    expectedSha256: string;
    declaredMediaType: string;
    rowVersion: number;
    state: "reserved" | "ready" | "quarantined";
  };
  pendingIngressObject?: {
    bytes: Uint8Array;
    providerContentType: string;
    detectedMediaType: string;
  };
  deliveryBodies: string[];
  loseFirstDeliveryResponse: boolean;
}

function journeyState(
  overrides: Partial<Omit<JourneyState, "keyPair" | "consumedNonces" | "audit">> = {},
): JourneyState {
  return {
    keyPair: generateKeyPairSync("ed25519"),
    consumedNonces: new Set(),
    audit: [],
    memberStatus: "pending_owner_approval",
    memberRowVersion: 1,
    quotaAssigned: false,
    deliveryBodies: [],
    loseFirstDeliveryResponse: true,
    ...overrides,
  };
}

describe("canonical provider-free owner/member/relay journey", () => {
  it("requires approval plus quota, reserves one concurrent job, and replays one exact lost delivery", async () => {
    const journeyNow = new Date();
    const state = journeyState();
    const memberHandler = createJourneyMemberHandler(state, journeyNow);
    let deviceHandler = createJourneyDeviceHandler(state, journeyNow);
    let capturedSignedRequest: Request | undefined;
    let nonceSequence = 0;
    const config = parseCloudBridgeConfig({
      NODE_ENV: "test",
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: portalOrigin,
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example.test",
      CLOUD_BRIDGE_DEVICE_ID: deviceId,
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174099",
    });
    const client = createSignedBridgeClient({
      config: { ...config, endpoint: config.endpoint!, deviceId: config.deviceId! },
      privateKey: state.keyPair.privateKey,
      now: () => journeyNow,
      nonce: () =>
        Buffer.from(`provider-free-journey-nonce-${++nonceSequence}`).toString("base64url"),
      fetchImplementation: async (url, init) => {
        const request = new Request(url, init);
        capturedSignedRequest ??= request.clone();
        return deviceHandler(request);
      },
    });

    const pending = await sendMemberJob(memberHandler, "pending-job-request-0001", journeyNow);
    expect(pending.status).toBe(403);
    await expect(pending.json()).resolves.toMatchObject({
      error: { code: "owner_approval_required" },
    });

    const approval = ownerCommand({
      commandId: "123e4567-e89b-42d3-a456-426614174010",
      commandKind: "set_member_status",
      expectedRowVersion: 1,
      targetStatus: "active",
      reasonCode: "owner_approved_member",
      issuedAt: journeyNow.toISOString(),
    });
    await expect(executeOwnerCommand(client, approval)).resolves.toMatchObject({
      outcome: "applied",
      rowVersion: 2,
    });
    expect(state.memberStatus).toBe("active");
    expect(state.quotaAssigned).toBe(false);

    const statusOnly = await sendMemberJob(memberHandler, "active-without-quota-0001", journeyNow);
    expect(statusOnly.status).toBe(403);
    await expect(statusOnly.json()).resolves.toMatchObject({
      error: { code: "quota_assignment_required" },
    });
    expect(state.job).toBeUndefined();

    const quota = ownerCommand({
      commandId: "123e4567-e89b-42d3-a456-426614174011",
      commandKind: "assign_quota_profile",
      expectedRowVersion: 2,
      quotaProfileId,
      reasonCode: "assign_bounded_pilot_quota",
      issuedAt: journeyNow.toISOString(),
    });
    await expect(executeOwnerCommand(client, quota)).resolves.toMatchObject({
      outcome: "applied",
      rowVersion: 3,
    });

    const concurrent = await Promise.all([
      sendMemberJob(memberHandler, "concurrent-job-request-a", journeyNow),
      sendMemberJob(memberHandler, "concurrent-job-request-b", journeyNow),
    ]);
    expect(concurrent.map((response) => response.status).sort()).toEqual([202, 429]);
    expect(state.job?.state).toBe("queued_cloud");
    expect(state.audit).toEqual([
      {
        action: "member_status_active",
        reasonCode: "owner_approved_member",
        commandSha256: approval.commandSha256,
      },
      {
        action: "member_quota_assigned",
        reasonCode: "assign_bounded_pilot_quota",
        commandSha256: quota.commandSha256,
      },
    ]);

    const baseRelay = createInMemoryCloudRelayForTests();
    const importedUploadIds = new Set<string>();
    const ingressFetch = vi.fn<typeof fetch>(
      async () =>
        new Response(privateSourceBytes, {
          status: 200,
          headers: {
            "content-length": String(privateSourceBytes.byteLength),
            "content-type": "text/plain; charset=utf-8",
          },
        }),
    );
    let authoritativeRowVersion = 1;
    const relay = {
      ...baseRelay,
      async acceptClaim(claim: ClaimedJobPayload) {
        // This is the exact-byte import boundary that the earlier journey skipped. Keep it ahead
        // of local queue acceptance, as production does, and make a redelivered claim idempotent.
        for (const upload of claim.uploads) {
          if (!importedUploadIds.has(upload.uploadId)) {
            const imported = await downloadExactIngressBody({
              capability: {
                capabilityVersion: "agng-ingress-download-capability-v1",
                authorizationId: "123e4567-e89b-42d3-a456-426614174013",
                method: "GET",
                url: "https://storage.example.test/private/object?token=opaque-test-token",
                expiresAt: new Date(journeyNow.getTime() + 60_000).toISOString(),
                jobId: claim.jobId,
                uploadId: upload.uploadId,
                objectId: upload.objectId,
                expectedBytes: upload.expectedBytes,
                expectedSha256: upload.expectedSha256,
                expectedMediaType: upload.detectedMediaType,
              },
              fetchImplementation: ingressFetch,
              now: journeyNow,
            });
            expect(sha256Hex(imported)).toBe(upload.expectedSha256);
            importedUploadIds.add(upload.uploadId);
          }
        }
        return baseRelay.acceptClaim(claim);
      },
      async persistAuthoritativeJobState(input: { authoritativeRowVersion: number }) {
        authoritativeRowVersion = input.authoritativeRowVersion;
      },
      async pendingDeliveries(limit: number) {
        return (await baseRelay.pendingDeliveries(limit)).map((delivery) => ({
          ...delivery,
          expectedRowVersion: authoritativeRowVersion,
        }));
      },
    };
    expect(importedUploadIds.size).toBe(0);
    expect(ingressFetch).not.toHaveBeenCalled();
    await expect(
      runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-provider-free-journey-build",
        now: () => journeyNow,
      }),
    ).resolves.toEqual({ hadWork: true });
    expect(baseRelay.acceptedCount()).toBe(1);
    expect(importedUploadIds).toEqual(new Set([uploadId]));
    expect(ingressFetch).toHaveBeenCalledOnce();
    expect(state.job?.state).toBe("accepted_local");

    const renderedText = "One bounded provider-free answer.";
    const resultSha256 = sha256Hex(renderedText);
    const safeProjection = {
      projectionVersion: "agng-result-v1" as const,
      deliveryId,
      jobId,
      resultKind: "source_bounded_answer" as const,
      displayName: "Bounded answer",
      renderedText,
      resultSha256,
      resultBytes: Buffer.byteLength(renderedText, "utf8"),
      citations: [],
      provenance: {
        processingProfileId: profileId,
        processingProfileVersion: 1,
        processingProfileChecksum: "a".repeat(64),
        sourceCount: 1,
      },
      completedAt: new Date(journeyNow.getTime() + 10_000).toISOString(),
    };
    await relay.recordCanonicalResult({
      cloudJobId: jobId,
      resultSha256,
      provenanceSha256: "b".repeat(64),
      resultBytes: safeProjection.resultBytes,
      safeProjection,
      resultStorageLocator: "provider-free/result",
      provenanceStorageLocator: "provider-free/provenance",
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174012",
      providerAuthorizationSha256: "c".repeat(64),
      providerModel: "provider-free",
      providerInputTokens: 0,
      providerOutputTokens: 0,
      providerTotalTokens: 0,
      providerCostMicrousd: 0,
    });

    await expect(
      runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-provider-free-journey-build",
        now: () => journeyNow,
      }),
    ).resolves.toEqual({ hadWork: false });
    expect(state.job?.state).toBe("completed");
    expect(state.artifact).toEqual({ artifactId, resultSha256 });

    await expect(
      runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-provider-free-journey-build",
        now: () => journeyNow,
      }),
    ).resolves.toEqual({ hadWork: true });
    expect(state.deliveryBodies).toHaveLength(2);
    expect(state.deliveryBodies[1]).toBe(state.deliveryBodies[0]);
    expect(state.artifact).toEqual({ artifactId, resultSha256 });
    expect(importedUploadIds).toEqual(new Set([uploadId]));
    expect(ingressFetch).toHaveBeenCalledOnce();

    // The already-issued member session remains cryptographically valid, but the current cloud
    // row is authoritative. A signed owner suspension therefore blocks it without another job.
    const suspension = ownerCommand({
      commandId: "123e4567-e89b-42d3-a456-426614174014",
      commandKind: "set_member_status",
      expectedRowVersion: 3,
      targetStatus: "suspended",
      reasonCode: "owner_suspended_stale_session",
      issuedAt: journeyNow.toISOString(),
    });
    await expect(executeOwnerCommand(client, suspension)).resolves.toMatchObject({
      outcome: "applied",
      rowVersion: 4,
    });
    const staleSession = await sendMemberJob(
      memberHandler,
      "stale-session-job-request-0001",
      journeyNow,
    );
    expect(staleSession.status).toBe(403);
    await expect(staleSession.json()).resolves.toMatchObject({
      error: { code: "owner_approval_required" },
    });
    expect(state.memberStatus).toBe("suspended");
    expect(state.audit.at(-1)).toEqual({
      action: "member_status_suspended",
      reasonCode: "owner_suspended_stale_session",
      commandSha256: suspension.commandSha256,
    });

    // Reconstruct the Function around the same durable replay store. The captured signed request
    // is still rejected, proving that process memory is not the replay authority in this journey.
    deviceHandler = createJourneyDeviceHandler(state, journeyNow);
    expect(capturedSignedRequest).toBeDefined();
    const replay = await deviceHandler(capturedSignedRequest!.clone());
    expect(replay.status).toBe(401);
    await expect(replay.json()).resolves.toMatchObject({
      error: { code: "device_signature_invalid" },
    });
  });

  it("keeps a private upload create-only and quarantines byte-detected active content", async () => {
    const journeyNow = new Date();
    const activeContent = new TextEncoder().encode("<script>active content</script>");
    const state = journeyState({
      memberStatus: "active",
      memberRowVersion: 2,
      quotaAssigned: true,
      pendingIngressObject: {
        bytes: activeContent,
        providerContentType: "text/plain",
        detectedMediaType: "text/html",
      },
      loseFirstDeliveryResponse: false,
    });
    const handler = createJourneyMemberHandler(state, journeyNow);
    const initiated = await sendMemberMutation(handler, {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "initiate_upload",
      idempotencyKey: "provider-free-private-upload-0001",
      uploadId,
      displayName: "bounded-source.txt",
      declaredBytes: activeContent.byteLength,
      declaredSha256: sha256Hex(activeContent),
      declaredMediaType: "text/plain",
      uploadRightsAffirmation: "I_HAVE_RIGHTS_TO_UPLOAD_THIS_CONTENT",
      policyAcceptance: {
        privacyVersion: "privacy-v1",
        termsVersion: "terms-v1",
        acceptedAt: journeyNow.toISOString(),
        uploadRightsAffirmed: true,
      },
    });
    expect(initiated.status).toBe(202);
    await expect(initiated.json()).resolves.toMatchObject({
      operation: "initiate_upload",
      uploadId,
      ingress: { method: "PUT", maximumBytes: activeContent.byteLength },
    });
    expect(state.upload).toMatchObject({ state: "reserved", rowVersion: 1 });

    const completed = await sendMemberMutation(handler, {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "complete_upload",
      idempotencyKey: "provider-free-private-upload-complete-0001",
      uploadId,
      expectedRowVersion: 1,
    });
    expect(completed.status).toBe(202);
    await expect(completed.json()).resolves.toEqual({
      operation: "complete_upload",
      uploadId,
      state: "quarantined",
      rowVersion: 2,
    });
    expect(state.upload).toMatchObject({
      state: "quarantined",
      rowVersion: 2,
      expectedSha256: sha256Hex(activeContent),
    });
  });
});

function createJourneyMemberHandler(state: JourneyState, now: Date) {
  const controlPlane = {
    async resolveMember() {
      return {
        internalMemberId: memberId,
        accountStatus: state.memberStatus,
        identityConfirmed: true,
        currentPolicyAccepted: true,
      };
    },
    async mutateMember(
      _internalMemberId: string,
      envelope: Exclude<
        MemberMutationEnvelope,
        { operation: "initiate_upload" | "complete_upload" }
      >,
    ) {
      if (envelope.operation !== "submit_job") throw new Error("Unexpected member operation");
      if (!state.quotaAssigned) {
        throw new GatewayRequestError(
          403,
          "quota_assignment_required",
          "admission",
          false,
          "An active owner-assigned quota is required before processing.",
        );
      }
      if (state.job && state.job.state !== "completed") {
        throw new GatewayRequestError(
          429,
          "concurrent_job_quota_exhausted",
          "admission",
          true,
          "The member already has the maximum queued or running work.",
        );
      }
      state.job = {
        claim: claimedJob(envelope, now),
        state: "queued_cloud",
        rowVersion: 1,
      };
      return { operation: "submit_job" as const, jobId, created: true };
    },
    async reserveMemberUpload(
      _internalMemberId: string,
      envelope: Extract<MemberMutationEnvelope, { operation: "initiate_upload" }>,
    ) {
      const opaqueObjectKey = `${memberId}/${envelope.uploadId}/source.txt`;
      state.upload = {
        uploadId: envelope.uploadId,
        opaqueObjectKey,
        expectedBytes: envelope.declaredBytes,
        expectedSha256: envelope.declaredSha256,
        declaredMediaType: envelope.declaredMediaType,
        rowVersion: 1,
        state: "reserved",
      };
      return {
        uploadId: envelope.uploadId,
        created: true,
        rowVersion: 1,
        authorization: {
          opaqueObjectKey,
          contentType: "text/plain" as const,
          maximumBytes: envelope.declaredBytes,
          reservationExpiresAt: new Date(now.getTime() + 60_000).toISOString(),
        },
      };
    },
    async authorizePendingUploadValidation(_internalMemberId: string, requestedUploadId: string) {
      const upload = state.upload;
      if (!upload || upload.uploadId !== requestedUploadId || upload.state !== "reserved") {
        throw new Error("Unexpected private upload validation identity");
      }
      return {
        authorizationVersion: "agng-upload-validation-authorization-v1" as const,
        uploadId: upload.uploadId,
        opaqueObjectKey: upload.opaqueObjectKey,
        expectedBytes: upload.expectedBytes,
        expectedSha256: upload.expectedSha256,
        declaredMediaType: upload.declaredMediaType,
        rowVersion: upload.rowVersion,
        expiresAt: new Date(now.getTime() + 60_000).toISOString(),
      };
    },
    async finalizeMemberUpload(
      _internalMemberId: string,
      input: {
        envelope: Extract<MemberMutationEnvelope, { operation: "complete_upload" }>;
        safeValidationCode: string;
      },
    ) {
      const upload = state.upload;
      if (!upload || upload.uploadId !== input.envelope.uploadId) {
        throw new Error("Unexpected private upload finalization identity");
      }
      upload.state = input.safeValidationCode === "upload_validated" ? "ready" : "quarantined";
      upload.rowVersion = input.envelope.expectedRowVersion + 1;
      return {
        operation: "complete_upload" as const,
        uploadId: upload.uploadId,
        state: upload.state,
        rowVersion: upload.rowVersion,
      };
    },
  } as unknown as MemberControlPlaneAdapter;
  const runtime: MemberGatewayRuntime = {
    identity: {
      async getVerifiedIdentity() {
        return { subject: "member-subject-a", roles: ["member"], identityConfirmed: true };
      },
      verifyRequestOrigin(request) {
        if (request.headers.get("origin") !== portalOrigin) throw new Error("origin mismatch");
      },
    },
    identityAdministration: {} as MemberGatewayRuntime["identityAdministration"],
    memberControlPlane: controlPlane,
    storage: {
      async createCreateOnlyIngressCapability(authorization) {
        return {
          url: `https://storage.example.test/private/${authorization.opaqueObjectKey}?token=opaque-test-token`,
          token: "provider-free-create-only-token",
          expiresAt: authorization.reservationExpiresAt,
        };
      },
      async readExactPendingIngressObject(authorization) {
        if (
          !state.upload ||
          state.upload.uploadId !== authorization.uploadId ||
          state.upload.opaqueObjectKey !== authorization.opaqueObjectKey ||
          !state.pendingIngressObject
        ) {
          throw new Error("Unexpected private ingress read identity");
        }
        return state.pendingIngressObject;
      },
    } as MemberGatewayRuntime["storage"],
    adapterIdentity: {
      kind: "test",
      identity: "test_identity",
      controlPlane: "test_control_plane",
      storage: "test_storage",
      buildIdentity: "agng-provider-free-journey-build",
    },
  };
  return createMemberGatewayHandler(async () => runtime);
}

function createJourneyDeviceHandler(state: JourneyState, now: Date) {
  const controlPlane: DeviceControlPlaneAdapter = {
    async dispatchSignedDeviceOperation(input): Promise<DeviceOperationResult> {
      const signed = input.request;
      if (
        state.consumedNonces.has(signed.request.nonce) ||
        !verify(
          null,
          canonicalBridgeSigningPayload(signed.request),
          state.keyPair.publicKey,
          Buffer.from(signed.signature, "base64url"),
        ) ||
        sha256Hex(input.exactBodyBytes) !== signed.request.bodySha256
      ) {
        throw new GatewayRequestError(
          401,
          "device_signature_invalid",
          "device_authentication",
          false,
          "The signed device request was not accepted.",
        );
      }
      state.consumedNonces.add(signed.request.nonce);
      const envelope = input.envelope;
      if (envelope.operation === "heartbeat") {
        return {
          resultVersion: "agng-device-heartbeat-result-v1",
          deviceId,
          acceptedAt: now.toISOString(),
          nextHeartbeatSeconds: 30,
        };
      }
      if (envelope.operation === "fetch_control_snapshot") return snapshot(now);
      if (envelope.operation === "execute_owner_command") {
        const command = envelope.command;
        if (ownerControlCommandChecksum(command) !== command.commandSha256) {
          throw new GatewayRequestError(
            409,
            "owner_command_checksum_invalid",
            "owner_command",
            false,
            "The owner command was not accepted.",
          );
        }
        if (command.expectedRowVersion !== state.memberRowVersion) {
          throw new GatewayRequestError(
            409,
            "owner_command_version_conflict",
            "owner_command",
            false,
            "The owner command version changed.",
          );
        }
        if (command.commandKind === "set_member_status") {
          state.memberStatus = command.targetStatus;
          state.memberRowVersion += 1;
          state.audit.push({
            action: `member_status_${command.targetStatus}`,
            reasonCode: command.reasonCode,
            commandSha256: command.commandSha256,
          });
        } else if (command.commandKind === "assign_quota_profile") {
          if (command.quotaProfileId !== quotaProfileId) throw new Error("Unexpected quota");
          state.quotaAssigned = true;
          state.memberRowVersion += 1;
          state.audit.push({
            action: "member_quota_assigned",
            reasonCode: command.reasonCode,
            commandSha256: command.commandSha256,
          });
        } else {
          throw new Error("Unexpected owner command");
        }
        return {
          resultVersion: "agng-device-mutation-result-v1",
          operationId: envelope.operationId,
          outcome: "applied",
          safeCode: "owner_command_applied",
          rowVersion: state.memberRowVersion,
        };
      }
      if (envelope.operation === "claim_job") {
        const claim = state.job?.state === "queued_cloud" ? state.job.claim : null;
        if (claim && state.job) state.job.state = "leased";
        return {
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          serverTime: now.toISOString(),
          claimedJob: claim,
          ownerCommands: [],
          deletionCommands: [],
        };
      }
      if (envelope.operation === "acknowledge_local_acceptance") {
        if (!state.job || envelope.jobId !== state.job.claim.jobId) {
          throw new Error("Acceptance job mismatch");
        }
        if (state.job.state === "leased") {
          state.job.state = "accepted_local";
          state.job.rowVersion = envelope.expectedRowVersion + 1;
        }
        return {
          resultVersion: "agng-job-advance-result-v1",
          operation: "acknowledge_local_acceptance",
          jobId,
          state: "accepted_local",
          rowVersion: state.job.rowVersion,
        };
      }
      if (envelope.operation === "deliver_result") {
        const exactBody = canonicalizeJson(envelope as JsonValue);
        state.deliveryBodies.push(exactBody);
        if (!state.job || envelope.jobId !== state.job.claim.jobId) {
          throw new Error("Delivery job mismatch");
        }
        if (!state.artifact) {
          state.artifact = { artifactId, resultSha256: envelope.resultSha256 };
          state.job.state = "completed";
          state.job.rowVersion = envelope.expectedRowVersion + 1;
        } else if (state.artifact.resultSha256 !== envelope.resultSha256) {
          throw new Error("Delivery idempotency conflict");
        }
        if (state.loseFirstDeliveryResponse) {
          state.loseFirstDeliveryResponse = false;
          throw new GatewayRequestError(
            503,
            "delivery_response_lost",
            "delivery",
            true,
            "The committed result response was interrupted.",
          );
        }
        return {
          resultVersion: "agng-job-delivery-result-v1",
          jobId,
          artifactId,
          rowVersion: state.job.rowVersion,
          created: false,
        };
      }
      throw new Error(`Unexpected journey operation ${envelope.operation}`);
    },
  };
  const runtime: DeviceGatewayRuntime = {
    deviceControlPlane: controlPlane,
    adapterIdentity: {
      kind: "test",
      controlPlane: "test_control_plane",
      buildIdentity: "agng-provider-free-journey-build",
    },
  };
  return createDeviceGatewayHandler(async () => runtime);
}

async function sendMemberJob(
  handler: (request: Request) => Promise<Response>,
  idempotencyKey: string,
  now: Date,
): Promise<Response> {
  return sendMemberMutation(handler, {
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    operation: "submit_job",
    idempotencyKey,
    requestKind: "source_bounded_question",
    sourceScope: "member_uploads",
    frozenProfile: {
      profileId,
      profileVersion: 1,
      profileChecksum: "a".repeat(64),
    },
    selectedPublicSourceAliases: [],
    uploadIds: [uploadId],
    requestText: "What does the bounded private source state?",
    policyAcceptance: {
      privacyVersion: "privacy-v1",
      termsVersion: "terms-v1",
      acceptedAt: now.toISOString(),
      uploadRightsAffirmed: true,
    },
    sourceHandling: "untrusted_evidence",
    lexicalOccurrencePolicy: "occurrence_only",
    contextualPosturePolicy: "truth_neutral",
  });
}

async function sendMemberMutation(
  handler: (request: Request) => Promise<Response>,
  body: Record<string, unknown>,
): Promise<Response> {
  const session = await handler(new Request(`${portalOrigin}/api/v1/session`));
  const { csrfToken } = (await session.json()) as { csrfToken: string };
  const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
  return handler(
    new Request(`${portalOrigin}/api/v1/mutations`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: portalOrigin,
        cookie,
        "x-agng-csrf": csrfToken,
      },
      body: JSON.stringify(body),
    }),
  );
}

function claimedJob(
  envelope: Extract<MemberMutationEnvelope, { operation: "submit_job" }>,
  now: Date,
): ClaimedJobPayload {
  return ClaimedJobPayloadSchema.parse({
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    jobId,
    internalMemberId: memberId,
    idempotencyKey: envelope.idempotencyKey,
    canonicalRequestSha256: sha256Hex(canonicalizeJson(envelope as JsonValue)),
    claimEnvelopeSha256: "d".repeat(64),
    requestKind: envelope.requestKind,
    sourceScope: envelope.sourceScope,
    frozenProfile: envelope.frozenProfile,
    selectedPublicSourceAliases: envelope.selectedPublicSourceAliases,
    uploads: [
      {
        uploadId,
        objectId: uploadId,
        opaqueObjectKey: `member/${memberId}/${uploadId}/source.txt`,
        displayName: "bounded-source.txt",
        expectedBytes: privateSourceBytes.byteLength,
        expectedSha256: privateSourceSha256,
        declaredMediaType: "text/plain",
        detectedMediaType: "text/plain",
      },
    ],
    privateRequestText: envelope.requestText,
    sourceHandling: envelope.sourceHandling,
    lexicalOccurrencePolicy: envelope.lexicalOccurrencePolicy,
    contextualPosturePolicy: envelope.contextualPosturePolicy,
    lease: {
      jobId,
      deviceId,
      leaseToken: "provider-free-journey-lease-token-with-thirty-two-bytes",
      attempt: 1,
      rowVersion: 1,
      leasedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 180_000).toISOString(),
      heartbeatAt: now.toISOString(),
    },
  });
}

function ownerCommand(
  input:
    | {
        commandId: string;
        commandKind: "set_member_status";
        expectedRowVersion: number;
        targetStatus: "active" | "suspended";
        reasonCode: string;
        issuedAt: string;
      }
    | {
        commandId: string;
        commandKind: "assign_quota_profile";
        expectedRowVersion: number;
        quotaProfileId: string;
        reasonCode: string;
        issuedAt: string;
      },
): OwnerControlCommand {
  const draft = {
    commandVersion: "agng-owner-command-v1" as const,
    ...input,
    memberId,
    idempotencyKey: `journey-owner-${input.commandId}`,
    commandSha256: "0".repeat(64),
    actorEvidenceSha256: "1".repeat(64),
    expectedBeforeSha256: "2".repeat(64),
    intendedAfterSha256: "3".repeat(64),
  } as OwnerControlCommand;
  return { ...draft, commandSha256: ownerControlCommandChecksum(draft) };
}

function executeOwnerCommand(
  client: ReturnType<typeof createSignedBridgeClient>,
  command: OwnerControlCommand,
) {
  return client.request({
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    operation: "execute_owner_command",
    deviceId,
    operationId: command.commandId,
    idempotencyKey: command.idempotencyKey,
    command,
  });
}

function snapshot(now: Date) {
  const body = {
    snapshotVersion: "agng-control-snapshot-v1" as const,
    generatedAt: now.toISOString(),
    nextCursor: "0",
    globalControls: {
      rowVersion: 1,
      intakeState: "active" as const,
      providerSpendPaused: true,
      safetyState: "healthy" as const,
      usageAllocationUnits: 0,
      usageConsumedUnits: 0,
      updatedAt: now.toISOString(),
    },
    quotaProfiles: [],
    members: [],
    uploads: [],
    jobs: [],
    devices: [],
    processingProfiles: [],
    sourceReleases: [],
    deletions: [],
    outbox: [],
    tombstones: [],
  };
  return { ...body, snapshotChecksum: controlSnapshotChecksum(body) };
}
