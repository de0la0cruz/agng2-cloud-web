import { generateKeyPairSync, sign, verify } from "node:crypto";

import {
  CLOUD_PROTOCOL_VERSION,
  MAX_RESULT_BYTES,
  canonicalizeJson,
  canonicalBridgeSigningPayload,
  controlSnapshotChecksum,
  sha256Hex,
  providerModelPolicyChecksum,
  type BridgeCanonicalRequest,
  type BridgeOperationEnvelope,
  type JsonValue,
  type SignedBridgeRequest,
} from "@agng/cloud-contracts";
import { beforeEach, describe, expect, it } from "vitest";

import type {
  DeviceControlPlaneAdapter,
  DeviceGatewayRuntime,
  DeviceOperationResult,
  DeviceOperation,
} from "../lib/server/portal-adapters";
import {
  createDeviceGatewayHandler,
  DEVICE_DELIVERY_BODY_LIMIT_BYTES,
  DEVICE_METADATA_BODY_LIMIT_BYTES,
  DEVICE_OWNER_EXPORT_DOCUMENT_LIMIT_BYTES,
} from "../netlify/functions/_shared/device-gateway-core";
import { GatewayRequestError } from "../netlify/functions/_shared/http";
import { parseCloudBridgeConfig } from "../../cloud-bridge/src/config";
import { createSignedBridgeClient } from "../../cloud-bridge/src/signed-client";
import { ownerActionResultDigest } from "../lib/server/owner-action-result-integrity";

const deviceId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const operationId = "37958a5c-67a0-45d9-9156-465bf28a0990";
const modelPolicyCore = {
  policyVersion: "agng-model-policy-v1" as const,
  id: "acceptance-model-v1",
  model: "gpt-5-mini",
  inputMicrousdPerMillionTokens: 250_000,
  outputMicrousdPerMillionTokens: 2_000_000,
};
const modelPolicyChecksum = providerModelPolicyChecksum(modelPolicyCore);

function projectionSha256(
  projection: Extract<BridgeOperationEnvelope, { operation: "deliver_result" }>["safeProjection"],
): string {
  return sha256Hex(canonicalizeJson(projection as JsonValue));
}

class VerifyingControlPlane implements DeviceControlPlaneAdapter {
  readonly keyPair = generateKeyPairSync("ed25519");
  readonly nonces = new Set<string>();
  readonly idempotencyKeys = new Set<string>();
  resolveProviderStartAsExpiredUnused = false;
  resolveProviderReleaseAsAlreadyUnused = false;
  settlementAuthoritativeJobState: "running_local" | "cancel_requested" = "running_local";
  dispatchCount = 0;
  exactDeliveryBytes?: Uint8Array;
  ownerActionResult?: DeviceOperationResult;
  snapshotChecksumOverride?: string;

  async dispatchSignedDeviceOperation(input: {
    request: SignedBridgeRequest;
    envelope: BridgeOperationEnvelope;
    exactBodyBytes: Uint8Array;
    exactDeliveryBytes?: Uint8Array;
    operation: DeviceOperation;
  }): Promise<DeviceOperationResult> {
    const { request: signedRequest, envelope, operation } = input;
    if (this.nonces.has(signedRequest.request.nonce)) {
      throw new GatewayRequestError(
        401,
        "device_signature_invalid",
        "device_authentication",
        false,
        "The signed device request was not accepted.",
      );
    }
    const signature = Buffer.from(signedRequest.signature, "base64url");
    if (
      !verify(
        null,
        canonicalBridgeSigningPayload(signedRequest.request),
        this.keyPair.publicKey,
        signature,
      )
    ) {
      throw new GatewayRequestError(
        401,
        "device_signature_invalid",
        "device_authentication",
        false,
        "The signed device request was not accepted.",
      );
    }
    this.nonces.add(signedRequest.request.nonce);
    if (sha256Hex(input.exactBodyBytes) !== signedRequest.request.bodySha256) {
      throw new GatewayRequestError(
        401,
        "device_signature_invalid",
        "device_authentication",
        false,
        "The signed device request was not accepted.",
      );
    }
    this.dispatchCount += 1;
    if (input.exactDeliveryBytes !== undefined) {
      this.exactDeliveryBytes = input.exactDeliveryBytes;
    }
    if (envelope.operation !== operation) throw new Error("operation mismatch");
    if (operation === "heartbeat") {
      return {
        resultVersion: "agng-device-heartbeat-result-v1",
        deviceId,
        acceptedAt: "2026-07-16T16:00:00.000Z",
        nextHeartbeatSeconds: 30,
      };
    }
    if (operation === "claim_job") {
      return {
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        serverTime: "2026-07-16T16:00:00.000Z",
        claimedJob: null,
        ownerCommands: [],
        deletionCommands: [],
      };
    }
    if (operation === "authorize_ingress_download") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "authorize_ingress_download" }
      >;
      return {
        capabilityVersion: "agng-ingress-download-capability-v1",
        authorizationId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
        method: "GET",
        url: "https://project.example.test/storage/v1/object/sign/ingress/member/source?token=opaque",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        jobId: candidate.jobId,
        uploadId: candidate.uploadId,
        objectId: candidate.objectId,
        expectedBytes: candidate.expectedBytes,
        expectedSha256: candidate.expectedSha256,
        expectedMediaType: candidate.expectedMediaType,
      };
    }
    if (operation === "authorize_provider_execution") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "authorize_provider_execution" }
      >;
      return {
        authorizationVersion: "agng-provider-execution-authorization-v1",
        authorizationId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
        deviceId,
        jobId: candidate.jobId,
        internalMemberId: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
        leaseTokenSha256: candidate.leaseTokenSha256,
        authorizedJobRowVersion: candidate.expectedRowVersion,
        claimEnvelopeSha256: candidate.claimEnvelopeSha256,
        frozenProfile: candidate.frozenProfile,
        requestKind: candidate.requestKind,
        modelPolicy: { ...modelPolicyCore, checksum: modelPolicyChecksum },
        maximumInputTokens: candidate.maximumInputTokens,
        maximumOutputTokens: candidate.maximumOutputTokens,
        maximumTotalTokens: candidate.maximumTotalTokens,
        maximumMicrousd: candidate.maximumMicrousd,
        authorizationSha256: "3".repeat(64),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
    }
    if (operation === "begin_provider_execution") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "begin_provider_execution" }
      >;
      if (this.resolveProviderStartAsExpiredUnused) {
        return {
          startVersion: "agng-provider-execution-start-resolution-v1",
          authorizationId: candidate.providerAuthorizationId,
          jobId: candidate.jobId,
          providerRequestSha256: candidate.providerRequestSha256,
          outcome: "expired_unused",
          resolvedAt: "2026-07-16T16:00:00.000Z",
        };
      }
      const key = `${operation}:${candidate.idempotencyKey}`;
      const idempotent = this.idempotencyKeys.has(key);
      this.idempotencyKeys.add(key);
      return {
        startVersion: "agng-provider-execution-start-v1",
        authorizationId: candidate.providerAuthorizationId,
        jobId: candidate.jobId,
        outcome: idempotent ? "idempotent" : "started",
        providerRequestSha256: candidate.providerRequestSha256,
        startedAt: "2026-07-16T16:00:00.000Z",
      };
    }
    if (operation === "abort_provider_execution_before_call") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "abort_provider_execution_before_call" }
      >;
      const key = `${operation}:${candidate.idempotencyKey}`;
      const idempotent = this.idempotencyKeys.has(key);
      this.idempotencyKeys.add(key);
      return {
        abortVersion: "agng-provider-execution-abort-v1",
        authorizationId: candidate.providerAuthorizationId,
        jobId: candidate.jobId,
        outcome: idempotent ? "idempotent" : "aborted",
        abortReason: candidate.abortReason,
        abortEvidenceSha256: candidate.abortEvidenceSha256,
        abortedAt: "2026-07-16T16:00:00.000Z",
      };
    }
    if (operation === "release_provider_authorization") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "release_provider_authorization" }
      >;
      if (this.resolveProviderReleaseAsAlreadyUnused) {
        return {
          releaseVersion: "agng-provider-authorization-release-v1",
          authorizationId: candidate.providerAuthorizationId,
          jobId: candidate.jobId,
          outcome: "already_released_unused",
          releaseReason: candidate.releaseReason,
          releaseEvidenceSha256: candidate.releaseEvidenceSha256,
          releasedAt: "2026-07-16T16:00:00.000Z",
        };
      }
      const key = `${operation}:${candidate.idempotencyKey}`;
      const idempotent = this.idempotencyKeys.has(key);
      this.idempotencyKeys.add(key);
      return {
        releaseVersion: "agng-provider-authorization-release-v1",
        authorizationId: candidate.providerAuthorizationId,
        jobId: candidate.jobId,
        outcome: idempotent ? "idempotent" : "released",
        releaseReason: candidate.releaseReason,
        releaseEvidenceSha256: candidate.releaseEvidenceSha256,
        releasedAt: "2026-07-16T16:00:00.000Z",
      };
    }
    if (operation === "settle_provider_execution") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "settle_provider_execution" }
      >;
      const key = `${operation}:${candidate.idempotencyKey}`;
      const idempotent = this.idempotencyKeys.has(key);
      this.idempotencyKeys.add(key);
      return {
        settlementVersion: "agng-provider-execution-settlement-v1",
        authorizationId: candidate.providerAuthorizationId,
        jobId: candidate.jobId,
        authorizationSha256: candidate.providerAuthorizationSha256,
        authorizedJobRowVersion: candidate.authorizedJobRowVersion,
        settlementJobRowVersion: candidate.expectedRowVersion + 1,
        authoritativeJobState: this.settlementAuthoritativeJobState,
        outcome: idempotent ? "idempotent" : "settled",
        inputTokens: candidate.inputTokens,
        outputTokens: candidate.outputTokens,
        totalTokens: candidate.totalTokens,
        actualMicrousd: candidate.actualMicrousd,
        providerResultSha256: candidate.providerResultSha256,
        settledAt: "2026-07-16T16:00:00.000Z",
      };
    }
    if (operation === "fetch_control_snapshot") {
      const snapshot = {
        snapshotVersion: "agng-control-snapshot-v1" as const,
        generatedAt: new Date().toISOString(),
        nextCursor: "0",
        globalControls: {
          rowVersion: 0,
          intakeState: "active" as const,
          providerSpendPaused: false,
          safetyState: "healthy" as const,
          usageAllocationUnits: 0,
          usageConsumedUnits: 0,
          updatedAt: new Date().toISOString(),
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
      return {
        ...snapshot,
        snapshotChecksum: this.snapshotChecksumOverride ?? controlSnapshotChecksum(snapshot),
      };
    }
    if (operation === "deliver_result") {
      const candidate = envelope as Extract<
        BridgeOperationEnvelope,
        { operation: "deliver_result" }
      >;
      return {
        resultVersion: "agng-job-delivery-result-v1",
        jobId: candidate.jobId,
        artifactId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
        rowVersion: candidate.expectedRowVersion + 1,
        created: true,
      };
    }
    if (operation === "execute_owner_command" && this.ownerActionResult !== undefined) {
      return this.ownerActionResult;
    }
    return {
      resultVersion: "agng-device-mutation-result-v1",
      operationId,
      outcome: "applied",
      safeCode: "accepted",
    };
  }
}

function heartbeatBody(protocolVersion: string = CLOUD_PROTOCOL_VERSION): string {
  return JSON.stringify({
    protocolVersion,
    operation: "heartbeat",
    deviceId,
    operationId,
    idempotencyKey: "heartbeat-request-0001",
    buildIdentity: "agng-test-build-0001",
    availability: "online",
    capacity: "available",
    queueSummary: { queued: 0, leased: 0, running: 0, deliveryPending: 0 },
    heartbeatAt: "2026-07-16T12:00:00.000Z",
  });
}

function ownerExportRetrieval(commandId: string) {
  const exportId = "469454f8-713a-4555-b583-fbe38a18f3cf";
  const internalMemberId = "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4";
  const document = {
    exportVersion: "agng-member-export-v1" as const,
    exportId,
    internalMemberId,
    generatedAt: "2026-07-16T16:00:00.000Z",
    profile: {
      displayName: "Member",
      locale: "en-US",
      timezone: "UTC",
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
      "Canonical local-only request, source, and result bodies are unavailable while the owner station is offline." as const,
  };
  const canonicalDocument = canonicalizeJson(document);
  return {
    resultVersion: "agng-owner-member-export-retrieval-v1" as const,
    commandId,
    exportId,
    internalMemberId,
    state: "finalized" as const,
    canonicalDocument,
    documentSha256: sha256Hex(canonicalDocument),
    documentBytes: new TextEncoder().encode(canonicalDocument).byteLength,
    recordCount: 4,
    rowVersion: 3,
    finalizedAt: "2026-07-16T16:01:00.000Z",
    retentionExpiresAt: "2026-07-23T16:01:00.000Z",
  };
}

function signedRequest(
  controlPlane: VerifyingControlPlane,
  options: {
    signingBody?: string;
    transportedBody?: string;
    nonce?: string;
    protocolVersion?: string;
    path?: string;
    timestamp?: string;
    deviceId?: string;
  } = {},
): Request {
  const protocolVersion = options.protocolVersion ?? CLOUD_PROTOCOL_VERSION;
  const signingBody = options.signingBody ?? heartbeatBody(protocolVersion);
  const transportedBody = options.transportedBody ?? signingBody;
  const path = options.path ?? "/bridge/v1/heartbeat";
  const requestUrl = new URL(path, "https://portal.example.test");
  const timestamp = options.timestamp ?? new Date().toISOString();
  const signedDeviceId = options.deviceId ?? deviceId;
  const nonce = options.nonce ?? "AZaz09_-AZaz09_-AZaz09_-";
  const canonical: BridgeCanonicalRequest = {
    protocolVersion,
    keyVersion: 1,
    method: "POST",
    canonicalPath: requestUrl.pathname,
    canonicalQuery: [],
    bodySha256: sha256Hex(new TextEncoder().encode(signingBody)),
    timestamp,
    nonce,
    deviceId: signedDeviceId,
  };
  const signature = sign(
    null,
    canonicalBridgeSigningPayload(canonical),
    controlPlane.keyPair.privateKey,
  ).toString("base64url");
  return new Request(requestUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-agng-protocol-version": protocolVersion,
      "x-agng-key-version": "1",
      "x-agng-device-id": signedDeviceId,
      "x-agng-timestamp": timestamp,
      "x-agng-nonce": nonce,
      "x-agng-signature": signature,
    },
    body: transportedBody,
  });
}

describe("device gateway", () => {
  let controlPlane: VerifyingControlPlane;
  let runtime: DeviceGatewayRuntime;
  let handler: (request: Request) => Promise<Response>;

  beforeEach(() => {
    controlPlane = new VerifyingControlPlane();
    runtime = {
      deviceControlPlane: controlPlane,
      adapterIdentity: {
        kind: "test",
        controlPlane: "test_control_plane",
        buildIdentity: "agng-test-build-0001",
      },
    };
    handler = createDeviceGatewayHandler(async () => runtime);
  });

  it("accepts one exact signed body without obtaining a member Identity session", async () => {
    const response = await handler(signedRequest(controlPlane));
    expect(response.status).toBe(200);
    expect(controlPlane.dispatchCount).toBe(1);
    expect(response.headers.get("cache-control")).toContain("no-store");
  });

  it("accepts a heartbeat produced by the real outbound signed client", async () => {
    const config = parseCloudBridgeConfig({
      NODE_ENV: "test",
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example.test",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://project.example.test",
      CLOUD_BRIDGE_DEVICE_ID: deviceId,
      CLOUD_BRIDGE_OWNER_TENANT_ID: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
    });
    const client = createSignedBridgeClient({
      config: { ...config, endpoint: config.endpoint!, deviceId: config.deviceId! },
      privateKey: controlPlane.keyPair.privateKey,
      fetchImplementation: async (url, init) => handler(new Request(url, init)),
    });

    const envelope = JSON.parse(heartbeatBody()) as BridgeOperationEnvelope;
    await expect(client.request(envelope)).resolves.toMatchObject({
      resultVersion: "agng-device-heartbeat-result-v1",
      deviceId,
    });
    expect(controlPlane.dispatchCount).toBe(1);
  });

  it("returns only a strict one-object ingress read capability after signed dispatch", async () => {
    const uploadId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "authorize_ingress_download",
      deviceId,
      operationId,
      idempotencyKey: "authorize-ingress-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 1,
      uploadId,
      objectId: uploadId,
      opaqueObjectKey: "member/opaque/source.txt",
      expectedBytes: 14,
      expectedSha256: "2".repeat(64),
      expectedMediaType: "text/plain",
      capabilityLifetimeSeconds: 60,
    };
    const body = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/uploads/${uploadId}/download-authorizations`;
    const response = await handler(signedRequest(controlPlane, { signingBody: body, path }));
    expect(response.status).toBe(200);
    const result = await response.json();
    expect(result).toMatchObject({
      capabilityVersion: "agng-ingress-download-capability-v1",
      method: "GET",
      uploadId,
      expectedSha256: "2".repeat(64),
    });
    expect(result).not.toHaveProperty("opaqueObjectKey");
  });

  it("returns a credential-free spend authorization immediately before provider work", async () => {
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "authorize_provider_execution",
      deviceId,
      operationId,
      idempotencyKey: "authorize-provider-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      claimEnvelopeSha256: "2".repeat(64),
      frozenProfile: {
        profileId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
        profileVersion: 1,
        profileChecksum: "3".repeat(64),
      },
      requestKind: "source_bounded_question",
      modelPolicyId: "acceptance-model-v1",
      modelPolicyChecksum,
      maximumInputTokens: 1_000,
      maximumOutputTokens: 500,
      maximumTotalTokens: 1_500,
      maximumMicrousd: 12_000,
      authorizationLifetimeSeconds: 60,
    };
    const path = `/bridge/v1/jobs/${operationId}/provider-authorizations`;
    const response = await handler(
      signedRequest(controlPlane, { signingBody: JSON.stringify(envelope), path }),
    );
    expect(response.status).toBe(200);
    const result = await response.json();
    expect(result).toMatchObject({
      authorizationVersion: "agng-provider-execution-authorization-v1",
      jobId: operationId,
      maximumMicrousd: 12_000,
    });
    expect(result).not.toHaveProperty("apiKey");
    expect(result).not.toHaveProperty("providerCredential");
  });

  it("starts provider execution on the exact route and returns the persisted idempotent result", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "begin_provider_execution",
      deviceId,
      operationId,
      idempotencyKey: "begin-provider-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
    };
    const body = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/provider-starts`;
    expect(Buffer.byteLength(body)).toBeLessThan(DEVICE_METADATA_BODY_LIMIT_BYTES);

    const first = await handler(signedRequest(controlPlane, { signingBody: body, path }));
    expect(first.status).toBe(200);
    await expect(first.json()).resolves.toMatchObject({
      startVersion: "agng-provider-execution-start-v1",
      authorizationId,
      outcome: "started",
      providerRequestSha256: "3".repeat(64),
    });
    const replay = await handler(
      signedRequest(controlPlane, {
        signingBody: body,
        path,
        nonce: Buffer.from("begin-provider-retry-0001").toString("base64url"),
      }),
    );
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ outcome: "idempotent" });
  });

  it("returns the cloud-locked cancellation state on exact provider settlement replay", async () => {
    controlPlane.settlementAuthoritativeJobState = "cancel_requested";
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "settle_provider_execution",
      deviceId,
      operationId,
      idempotencyKey: "settle-provider-race-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 8,
      authorizedJobRowVersion: 7,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
      modelPolicyChecksum,
      inputTokens: 100,
      outputTokens: 50,
      totalTokens: 150,
      actualMicrousd: 125,
      providerResultSha256: "4".repeat(64),
    };
    const body = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/provider-settlements`;

    const first = await handler(signedRequest(controlPlane, { signingBody: body, path }));
    expect(first.status).toBe(200);
    await expect(first.json()).resolves.toMatchObject({
      outcome: "settled",
      authoritativeJobState: "cancel_requested",
      settlementJobRowVersion: 9,
    });
    const replay = await handler(
      signedRequest(controlPlane, {
        signingBody: body,
        path,
        nonce: Buffer.from("settle-provider-race-replay-0001").toString("base64url"),
      }),
    );
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({
      outcome: "idempotent",
      authoritativeJobState: "cancel_requested",
      settlementJobRowVersion: 9,
    });
    expect(controlPlane.dispatchCount).toBe(2);
  });

  it("releases only an exact unused provider authorization with metadata-only evidence", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "release_provider_authorization",
      deviceId,
      operationId,
      idempotencyKey: "release-provider-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      releaseReason: "expired_unused",
      releaseEvidenceSha256: "3".repeat(64),
    };
    const body = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/provider-authorizations/${authorizationId}/release`;
    expect(Buffer.byteLength(body)).toBeLessThan(DEVICE_METADATA_BODY_LIMIT_BYTES);
    const response = await handler(signedRequest(controlPlane, { signingBody: body, path }));
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      releaseVersion: "agng-provider-authorization-release-v1",
      authorizationId,
      outcome: "released",
      releaseReason: "expired_unused",
      releaseEvidenceSha256: "3".repeat(64),
    });
  });

  it("returns typed lost-response resolutions for expired starts and maintenance-first releases", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const start: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "begin_provider_execution",
      deviceId,
      operationId,
      idempotencyKey: "begin-provider-expired-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
    };
    controlPlane.resolveProviderStartAsExpiredUnused = true;
    const startResponse = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(start),
        path: `/bridge/v1/jobs/${operationId}/provider-starts`,
      }),
    );
    await expect(startResponse.json()).resolves.toMatchObject({
      startVersion: "agng-provider-execution-start-resolution-v1",
      outcome: "expired_unused",
      providerRequestSha256: "3".repeat(64),
    });

    const release: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "release_provider_authorization",
      deviceId,
      operationId,
      idempotencyKey: "release-provider-maintenance-first-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      releaseReason: "expired_unused",
      releaseEvidenceSha256: "4".repeat(64),
    };
    controlPlane.resolveProviderReleaseAsAlreadyUnused = true;
    const releaseResponse = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(release),
        path: `/bridge/v1/jobs/${operationId}/provider-authorizations/${authorizationId}/release`,
        nonce: Buffer.from("release-maintenance-first-0001").toString("base64url"),
      }),
    );
    await expect(releaseResponse.json()).resolves.toMatchObject({
      releaseVersion: "agng-provider-authorization-release-v1",
      outcome: "already_released_unused",
      releaseEvidenceSha256: "4".repeat(64),
    });
  });

  it("aborts an exact committed start before the provider call and replays its receipt", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "abort_provider_execution_before_call",
      deviceId,
      operationId,
      idempotencyKey: "abort-provider-before-call-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
      abortReason: "aborted_before_provider_call",
      abortEvidenceSha256: "4".repeat(64),
    };
    const body = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/provider-starts/${authorizationId}/abort`;
    expect(Buffer.byteLength(body)).toBeLessThan(DEVICE_METADATA_BODY_LIMIT_BYTES);

    const first = await handler(signedRequest(controlPlane, { signingBody: body, path }));
    expect(first.status).toBe(200);
    await expect(first.json()).resolves.toMatchObject({
      abortVersion: "agng-provider-execution-abort-v1",
      authorizationId,
      outcome: "aborted",
      abortReason: "aborted_before_provider_call",
      abortEvidenceSha256: "4".repeat(64),
    });
    const replay = await handler(
      signedRequest(controlPlane, {
        signingBody: body,
        path,
        nonce: Buffer.from("abort-provider-retry-0001").toString("base64url"),
      }),
    );
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ outcome: "idempotent" });
  });

  it("rejects abort evidence tampering and route/authorization confusion before dispatch", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "abort_provider_execution_before_call",
      deviceId,
      operationId,
      idempotencyKey: "abort-provider-tamper-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: authorizationId,
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
      abortReason: "aborted_before_provider_call",
      abortEvidenceSha256: "4".repeat(64),
    };
    const original = JSON.stringify(envelope);
    const path = `/bridge/v1/jobs/${operationId}/provider-starts/${authorizationId}/abort`;
    const tampered = await handler(
      signedRequest(controlPlane, {
        signingBody: original,
        transportedBody: original.replace(`"${"4".repeat(64)}"`, `"${"5".repeat(64)}"`),
        path,
      }),
    );
    expect(tampered.status).toBe(401);

    const wrongAuthorizationPath = `/bridge/v1/jobs/${operationId}/provider-starts/7643992c-1451-4418-b5be-9a2277c59ab8/abort`;
    const confused = await handler(
      signedRequest(controlPlane, {
        signingBody: original,
        path: wrongAuthorizationPath,
        nonce: Buffer.from("abort-route-confusion-0001").toString("base64url"),
      }),
    );
    expect(confused.status).toBe(400);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("serves a bounded signed Cloud Control snapshot without member content", async () => {
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "fetch_control_snapshot",
      deviceId,
      operationId,
      idempotencyKey: "control-snapshot-0001",
      limit: 25,
    };
    const response = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: "/bridge/v1/control/snapshot",
      }),
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      snapshotVersion: "agng-control-snapshot-v1",
      members: [],
      jobs: [],
      outbox: [],
    });
  });

  it("rejects a snapshot whose canonical body checksum does not match", async () => {
    controlPlane.snapshotChecksumOverride = "0".repeat(64);
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "fetch_control_snapshot",
      deviceId,
      operationId,
      idempotencyKey: "control-snapshot-checksum-0001",
      limit: 25,
    };
    const response = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: "/bridge/v1/control/snapshot",
        nonce: Buffer.from("control-snapshot-checksum").toString("base64url"),
      }),
    );
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain("snapshotChecksum");
  });

  it("rejects exact-body tampering before dispatch", async () => {
    const original = heartbeatBody();
    const tampered = original.replace("heartbeat-request-0001", "heartbeat-request-0002");
    const response = await handler(
      signedRequest(controlPlane, { signingBody: original, transportedBody: tampered }),
    );
    expect(response.status).toBe(401);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects provider-start body tampering before dispatch", async () => {
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "begin_provider_execution",
      deviceId,
      operationId,
      idempotencyKey: "begin-provider-tamper-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 2,
      authorizedJobRowVersion: 2,
      providerAuthorizationId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
    };
    const original = JSON.stringify(envelope);
    const response = await handler(
      signedRequest(controlPlane, {
        signingBody: original,
        transportedBody: original.replace(`"${"3".repeat(64)}"`, `"${"4".repeat(64)}"`),
        path: `/bridge/v1/jobs/${operationId}/provider-starts`,
      }),
    );
    expect(response.status).toBe(401);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects query parameters before dispatch on every bridge route shape", async () => {
    const authorizationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
    const uploadId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const paths = [
      "/bridge/v1/heartbeat",
      "/bridge/v1/jobs/claim",
      "/bridge/v1/control/snapshot",
      `/bridge/v1/jobs/${operationId}/uploads/${uploadId}/download-authorizations`,
      `/bridge/v1/jobs/${operationId}/provider-authorizations`,
      `/bridge/v1/jobs/${operationId}/provider-starts`,
      `/bridge/v1/jobs/${operationId}/provider-starts/${authorizationId}/abort`,
      `/bridge/v1/jobs/${operationId}/provider-authorizations/${authorizationId}/release`,
      `/bridge/v1/jobs/${operationId}/provider-settlements`,
      `/bridge/v1/jobs/${operationId}/lease`,
      `/bridge/v1/jobs/${operationId}/accept`,
      `/bridge/v1/jobs/${operationId}/progress`,
      `/bridge/v1/jobs/${operationId}/complete`,
      "/bridge/v1/commands/execute",
      `/bridge/v1/commands/${operationId}/ack`,
      `/bridge/v1/deletions/${operationId}/ack`,
    ];
    for (const path of paths) {
      const response = await handler(
        signedRequest(controlPlane, { path: `${path}?unexpected=value` }),
      );
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: { code: "query_not_allowed" } });
    }
    expect(controlPlane.dispatchCount).toBe(0);
  });

  // Builds and hashes a full 2 MiB payload: ~23s on an idle host, and measured at 117s
  // under heavy load. The former 30s budget passed in isolation but failed on every loaded
  // run, so the budget was the defect, not the assertion. 180s is ~1.5x the worst observed.
  it("admits the maximum rendered delivery projection beyond 256 KiB but keeps a hard 2 MiB cap", async () => {
    const renderedText = "a".repeat(MAX_RESULT_BYTES);
    const resultSha256 = sha256Hex(renderedText);
    const deliveryId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "deliver_result",
      deviceId,
      operationId,
      idempotencyKey: "deliver-maximum-rendered-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 3,
      deliveryId,
      resultSha256,
      acceptanceEvidenceSha256: "3".repeat(64),
      deliveryEvidenceSha256: "4".repeat(64),
      safeProjectionSha256: "5".repeat(64),
      safeProjection: {
        projectionVersion: "agng-result-v1",
        deliveryId,
        jobId: operationId,
        resultKind: "source_bounded_answer",
        displayName: "Bounded result",
        renderedText,
        resultSha256,
        resultBytes: renderedText.length,
        citations: [],
        provenance: {
          processingProfileId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
          processingProfileVersion: 1,
          processingProfileChecksum: "6".repeat(64),
          sourceCount: 1,
        },
        completedAt: "2026-07-16T16:00:00.000Z",
      },
      resultBytes: renderedText.length,
    };
    envelope.safeProjectionSha256 = projectionSha256(envelope.safeProjection);
    const body = JSON.stringify(envelope);
    expect(Buffer.byteLength(body)).toBeGreaterThan(DEVICE_METADATA_BODY_LIMIT_BYTES);
    expect(Buffer.byteLength(body)).toBeLessThan(DEVICE_DELIVERY_BODY_LIMIT_BYTES);
    const response = await handler(
      signedRequest(controlPlane, {
        signingBody: body,
        path: `/bridge/v1/jobs/${operationId}/complete`,
      }),
    );
    expect(response.status).toBe(200);
    expect(controlPlane.exactDeliveryBytes).toEqual(new TextEncoder().encode(renderedText));

    const overQuotaText = `${renderedText}a`;
    const overQuotaProjection = {
      ...envelope.safeProjection,
      renderedText: overQuotaText,
      resultSha256: sha256Hex(overQuotaText),
      resultBytes: MAX_RESULT_BYTES + 1,
    };
    const overQuotaEnvelope = {
      ...envelope,
      idempotencyKey: "deliver-over-result-quota-0001",
      resultSha256: overQuotaProjection.resultSha256,
      resultBytes: overQuotaProjection.resultBytes,
      safeProjection: overQuotaProjection,
      safeProjectionSha256: sha256Hex(
        canonicalizeJson(overQuotaProjection as unknown as JsonValue),
      ),
    };
    const rejectedQuota = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(overQuotaEnvelope),
        path: `/bridge/v1/jobs/${operationId}/complete`,
        nonce: Buffer.from("over-result-quota-0001").toString("base64url"),
      }),
    );
    expect(rejectedQuota.status).toBe(400);
    expect(controlPlane.dispatchCount).toBe(1);
    expect(controlPlane.exactDeliveryBytes).toEqual(new TextEncoder().encode(renderedText));

    const oversized = `${" ".repeat(DEVICE_DELIVERY_BODY_LIMIT_BYTES)}${body}`;
    const rejected = await handler(
      signedRequest(controlPlane, {
        signingBody: oversized,
        path: `/bridge/v1/jobs/${operationId}/complete`,
        nonce: Buffer.from("oversized-delivery-0001").toString("base64url"),
      }),
    );
    expect(rejected.status).toBe(413);
  }, 180_000);

  it("rejects rendered delivery declarations whose UTF-8 length or hash is tampered", async () => {
    const renderedText = "bounded result";
    const exactBytes = new TextEncoder().encode(renderedText);
    const deliveryId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const base = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "deliver_result" as const,
      deviceId,
      operationId,
      idempotencyKey: "deliver-integrity-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 3,
      deliveryId,
      acceptanceEvidenceSha256: "3".repeat(64),
      deliveryEvidenceSha256: "4".repeat(64),
      safeProjectionSha256: "5".repeat(64),
      safeProjection: {
        projectionVersion: "agng-result-v1" as const,
        deliveryId,
        jobId: operationId,
        resultKind: "source_bounded_answer" as const,
        displayName: "Bounded result",
        renderedText,
        citations: [],
        provenance: {
          processingProfileId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
          processingProfileVersion: 1,
          processingProfileChecksum: "6".repeat(64),
          sourceCount: 1,
        },
        completedAt: "2026-07-16T16:00:00.000Z",
      },
    };
    const candidates = [
      {
        ...base,
        resultSha256: sha256Hex(exactBytes),
        resultBytes: exactBytes.byteLength + 1,
        safeProjection: {
          ...base.safeProjection,
          resultSha256: sha256Hex(exactBytes),
          resultBytes: exactBytes.byteLength + 1,
        },
      },
      {
        ...base,
        idempotencyKey: "deliver-integrity-0002",
        resultSha256: "9".repeat(64),
        resultBytes: exactBytes.byteLength,
        safeProjection: {
          ...base.safeProjection,
          resultSha256: "9".repeat(64),
          resultBytes: exactBytes.byteLength,
        },
      },
    ] satisfies BridgeOperationEnvelope[];
    for (const candidate of candidates) {
      candidate.safeProjectionSha256 = projectionSha256(candidate.safeProjection);
    }
    candidates.push({
      ...candidates[1]!,
      idempotencyKey: "deliver-integrity-0003",
      safeProjectionSha256: "9".repeat(64),
    });
    const expectedCodes = [
      "device_envelope_invalid",
      "device_delivery_bytes_invalid",
      "device_delivery_projection_invalid",
    ] as const;
    for (const [index, candidate] of candidates.entries()) {
      const response = await handler(
        signedRequest(controlPlane, {
          signingBody: JSON.stringify(candidate),
          path: `/bridge/v1/jobs/${operationId}/complete`,
          nonce: Buffer.from(`delivery-integrity-${index}`).toString("base64url"),
        }),
      );
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toMatchObject({
        error: {
          code: expectedCodes[index],
        },
      });
    }
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects object-reference-only delivery without a separately proven byte transfer", async () => {
    const deliveryId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "deliver_result",
      deviceId,
      operationId,
      idempotencyKey: "deliver-object-only-0001",
      jobId: operationId,
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 3,
      deliveryId,
      resultSha256: "2".repeat(64),
      acceptanceEvidenceSha256: "3".repeat(64),
      deliveryEvidenceSha256: "4".repeat(64),
      safeProjectionSha256: "5".repeat(64),
      safeProjection: {
        projectionVersion: "agng-result-v1",
        deliveryId,
        jobId: operationId,
        resultKind: "artifact",
        artifactType: "summary",
        displayName: "Bounded result",
        objectId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
        resultSha256: "2".repeat(64),
        resultBytes: 14,
        citations: [],
        provenance: {
          processingProfileId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
          processingProfileVersion: 1,
          processingProfileChecksum: "6".repeat(64),
          sourceCount: 1,
        },
        completedAt: "2026-07-16T16:00:00.000Z",
      },
      resultBytes: 14,
    };
    envelope.safeProjectionSha256 = projectionSha256(envelope.safeProjection);
    const response = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: `/bridge/v1/jobs/${operationId}/complete`,
      }),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: "device_delivery_bytes_unproven" },
    });
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("returns only a strict bounded owner-action result and rejects extra content fields", async () => {
    const targetId = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "execute_owner_command",
      deviceId,
      operationId,
      idempotencyKey: "owner-audit-result-0001",
      command: {
        commandVersion: "agng-owner-command-v1",
        commandId: operationId,
        commandKind: "inspect_bounded_audit",
        idempotencyKey: "owner-audit-command-0001",
        commandSha256: "1".repeat(64),
        actorEvidenceSha256: "2".repeat(64),
        expectedBeforeSha256: "3".repeat(64),
        intendedAfterSha256: "4".repeat(64),
        reasonCode: "owner_review",
        issuedAt: "2026-07-16T16:00:00.000Z",
        targetKind: "job",
        targetId,
        expectedRowVersion: 3,
      },
    };
    const safeResult = {
      resultVersion: "agng-owner-action-result-v1" as const,
      commandId: operationId,
      actionKind: "inspect_bounded_audit" as const,
      resultSha256: "5".repeat(64),
      completedAt: "2026-07-16T16:00:01.000Z",
      targetKind: "job" as const,
      targetId,
      targetRowVersion: 3,
      safeFields: [
        { name: "state" as const, value: "result_pending_delivery" },
        { name: "attempt_count" as const, value: 1 },
      ],
    };
    safeResult.resultSha256 = ownerActionResultDigest(safeResult);
    controlPlane.ownerActionResult = safeResult;
    const accepted = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-audit-result-accepted").toString("base64url"),
      }),
    );
    expect(accepted.status).toBe(200);
    await expect(accepted.json()).resolves.toEqual(safeResult);

    const replay = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-audit-result-replay").toString("base64url"),
      }),
    );
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toEqual(safeResult);

    controlPlane.ownerActionResult = {
      ...safeResult,
      resultSha256: "9".repeat(64),
    };
    const tampered = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify({
          ...envelope,
          operationId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
          idempotencyKey: "owner-audit-result-tampered-0001",
        }),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-audit-result-tampered").toString("base64url"),
      }),
    );
    expect(tampered.ok).toBe(false);

    controlPlane.ownerActionResult = {
      ...safeResult,
      rawBody: "must never leave the server",
    } as unknown as DeviceOperationResult;
    const rejected = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify({
          ...envelope,
          operationId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
          idempotencyKey: "owner-audit-result-0002",
        }),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-audit-result-rejected").toString("base64url"),
      }),
    );
    expect(rejected.ok).toBe(false);
    expect(await rejected.text()).not.toContain("must never leave the server");
  });

  it("returns an exact finalized owner export and fail-closes on tampering or oversize", async () => {
    const envelope: BridgeOperationEnvelope = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "execute_owner_command",
      deviceId,
      operationId,
      idempotencyKey: "owner-export-result-0001",
      command: {
        commandVersion: "agng-owner-command-v1",
        commandId: operationId,
        commandKind: "export_member_data",
        idempotencyKey: "owner-export-command-0001",
        commandSha256: "1".repeat(64),
        actorEvidenceSha256: "2".repeat(64),
        expectedBeforeSha256: "3".repeat(64),
        intendedAfterSha256: "4".repeat(64),
        reasonCode: "owner_review",
        issuedAt: "2026-07-16T16:00:00.000Z",
        memberId: "5c4e77ef-7f4a-4ac3-a7cf-f1667d2570f4",
        expectedRowVersion: 2,
        exportFormat: "agng-member-export-v1",
      },
    };
    const retrieval = ownerExportRetrieval(operationId);
    controlPlane.ownerActionResult = retrieval;
    const accepted = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify(envelope),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-export-result-accepted").toString("base64url"),
      }),
    );
    expect(accepted.status).toBe(200);
    await expect(accepted.json()).resolves.toEqual(retrieval);

    controlPlane.ownerActionResult = {
      ...retrieval,
      documentSha256: "9".repeat(64),
    };
    const tampered = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify({
          ...envelope,
          operationId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
          idempotencyKey: "owner-export-result-tampered-0001",
        }),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-export-result-tampered").toString("base64url"),
      }),
    );
    expect(tampered.status).toBe(503);
    expect(await tampered.text()).not.toContain(retrieval.canonicalDocument);

    const marker = "must-never-leak-owner-export-body";
    controlPlane.ownerActionResult = {
      ...retrieval,
      canonicalDocument: marker.repeat(
        Math.ceil((DEVICE_OWNER_EXPORT_DOCUMENT_LIMIT_BYTES + 1) / marker.length),
      ),
      documentBytes: DEVICE_OWNER_EXPORT_DOCUMENT_LIMIT_BYTES,
    };
    const oversized = await handler(
      signedRequest(controlPlane, {
        signingBody: JSON.stringify({
          ...envelope,
          operationId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
          idempotencyKey: "owner-export-result-oversized-0001",
        }),
        path: "/bridge/v1/commands/execute",
        nonce: Buffer.from("owner-export-result-oversized").toString("base64url"),
      }),
    );
    expect(oversized.status).toBe(503);
    expect(await oversized.text()).not.toContain(marker);
  });

  it("keeps metadata routes at the 256 KiB request cap", async () => {
    const oversized = `${heartbeatBody().slice(0, -1)},"padding":"${"a".repeat(DEVICE_METADATA_BODY_LIMIT_BYTES)}"}`;
    const response = await handler(signedRequest(controlPlane, { signingBody: oversized }));
    expect(response.status).toBe(413);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects nonce replay", async () => {
    const nonce = Buffer.from("replay-nonce-0001").toString("base64url");
    expect((await handler(signedRequest(controlPlane, { nonce }))).status).toBe(200);
    const replay = await handler(signedRequest(controlPlane, { nonce }));
    expect(replay.status).toBe(401);
    expect(controlPlane.dispatchCount).toBe(1);
  });

  it("rejects an unsupported protocol major before dispatch", async () => {
    const body = heartbeatBody("2.0.0");
    const request = new Request("https://portal.example.test/bridge/v1/heartbeat", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-agng-protocol-version": "2.0.0",
        "x-agng-device-id": deviceId,
        "x-agng-timestamp": new Date().toISOString(),
        "x-agng-nonce": "unsupported_version_nonce",
        "x-agng-signature": "AZaz09_-AZaz09_-AZaz09_-",
      },
      body,
    });
    const response = await handler(request);
    expect(response.status).toBe(401);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects stale, future, and differently bound device requests before dispatch", async () => {
    const stale = await handler(
      signedRequest(controlPlane, {
        timestamp: new Date(Date.now() - 10 * 60_000).toISOString(),
        nonce: Buffer.from("stale-device-request-0001").toString("base64url"),
      }),
    );
    const future = await handler(
      signedRequest(controlPlane, {
        timestamp: new Date(Date.now() + 10 * 60_000).toISOString(),
        nonce: Buffer.from("future-device-request-0001").toString("base64url"),
      }),
    );
    const wrongDevice = await handler(
      signedRequest(controlPlane, {
        deviceId: "bc9e06ca-1bf7-4d35-a1d8-2900d94391fb",
        nonce: Buffer.from("wrong-device-request-0001").toString("base64url"),
      }),
    );
    expect([stale.status, future.status, wrongDevice.status]).toEqual([401, 401, 400]);
    expect(controlPlane.dispatchCount).toBe(0);
  });

  it("rejects route and envelope operation confusion", async () => {
    const response = await handler(signedRequest(controlPlane, { path: "/bridge/v1/jobs/claim" }));
    expect(response.status).toBe(400);
    expect(controlPlane.dispatchCount).toBe(0);
  });
});
