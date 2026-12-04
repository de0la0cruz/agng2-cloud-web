import {
  CLOUD_PROTOCOL_VERSION,
  sha256Hex,
  type BridgeOperationEnvelope,
  type JobDeliveryPreparation,
  type SignedBridgeRequest,
} from "@agng/cloud-contracts";
import type { CloudBridgeDatabase } from "@agng/cloud-db";
import { describe, expect, it, vi } from "vitest";

import { PostgresDeviceControlPlaneAdapter } from "../lib/server/postgres-device-control-plane-adapter";
import { ownerActionResultDigest } from "../lib/server/owner-action-result-integrity";
import type { DeviceIngressEgressAdapter } from "../lib/server/portal-adapters";

const deviceId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const operationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
const jobId = "37958a5c-67a0-45d9-9156-465bf28a0990";
const deliveryId = "7643992c-1451-4418-b5be-9a2277c59ab8";
const renderedText = "# Canonical bounded result\n";
const renderedBytes = new TextEncoder().encode(renderedText);
const requestSha256 = "7".repeat(64);

const envelope: Extract<BridgeOperationEnvelope, { operation: "deliver_result" }> = {
  protocolVersion: CLOUD_PROTOCOL_VERSION,
  operation: "deliver_result",
  deviceId,
  operationId,
  idempotencyKey: "deliver-egress-exact-0001",
  jobId,
  leaseTokenSha256: "1".repeat(64),
  expectedRowVersion: 4,
  deliveryId,
  resultSha256: sha256Hex(renderedBytes),
  acceptanceEvidenceSha256: "2".repeat(64),
  deliveryEvidenceSha256: "3".repeat(64),
  safeProjectionSha256: "4".repeat(64),
  safeProjection: {
    projectionVersion: "agng-result-v1",
    deliveryId,
    jobId,
    resultKind: "source_bounded_answer",
    displayName: "Bounded result",
    renderedText,
    resultSha256: sha256Hex(renderedBytes),
    resultBytes: renderedBytes.byteLength,
    citations: [],
    provenance: {
      processingProfileId: operationId,
      processingProfileVersion: 1,
      processingProfileChecksum: "5".repeat(64),
      sourceCount: 1,
    },
    completedAt: "2026-07-16T16:00:00.000Z",
  },
  resultBytes: renderedBytes.byteLength,
};

const signed: SignedBridgeRequest = {
  request: {
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    keyVersion: 1,
    method: "POST",
    canonicalPath: `/bridge/v1/jobs/${jobId}/complete`,
    canonicalQuery: [],
    bodySha256: requestSha256,
    timestamp: new Date().toISOString(),
    nonce: Buffer.alloc(16, 1).toString("base64url"),
    deviceId,
  },
  signature: Buffer.alloc(64, 2).toString("base64url"),
};

const preparation: JobDeliveryPreparation = {
  preparationVersion: "agng-egress-delivery-preparation-v1",
  operationId,
  requestSha256,
  deliveryId,
  artifactId: deliveryId,
  jobId,
  opaqueObjectKey: `${operationId}/${jobId}/${deliveryId}/result`,
  contentType: "text/markdown",
  bytes: renderedBytes.byteLength,
  sha256: sha256Hex(renderedBytes),
  state: "pending_write",
  preparedAt: "2026-07-16T16:00:00.000Z",
  writeNotAfter: "2099-01-01T00:00:00.000Z",
};

const ownerEnvelope: Extract<BridgeOperationEnvelope, { operation: "execute_owner_command" }> = {
  protocolVersion: CLOUD_PROTOCOL_VERSION,
  operation: "execute_owner_command",
  deviceId,
  operationId,
  idempotencyKey: "execute-owner-action-0001",
  command: {
    commandVersion: "agng-owner-command-v1",
    commandId: operationId,
    commandKind: "inspect_bounded_audit",
    idempotencyKey: "inspect-bounded-audit-0001",
    commandSha256: "1".repeat(64),
    actorEvidenceSha256: "2".repeat(64),
    expectedBeforeSha256: "3".repeat(64),
    intendedAfterSha256: "4".repeat(64),
    reasonCode: "owner_review",
    issuedAt: "2026-07-16T16:00:00.000Z",
    targetKind: "job",
    targetId: jobId,
    expectedRowVersion: 4,
  },
};

const ownerSigned: SignedBridgeRequest = {
  request: {
    ...signed.request,
    canonicalPath: "/bridge/v1/commands/execute",
  },
  signature: signed.signature,
};

function runtime() {
  const finalizePreparedDelivery = vi.fn(async () => ({
    resultVersion: "agng-job-delivery-result-v1" as const,
    jobId,
    artifactId: deliveryId,
    rowVersion: 5,
    created: true,
  }));
  const database: CloudBridgeDatabase = {
    close: vi.fn(async () => {}),
    dispatchSignedRequest: vi.fn(async () => ({
      operation: "deliver_result" as const,
      preparation,
    })),
    finalizePreparedDelivery,
  };
  const writeOrVerifyExactEgressObject = vi.fn(async () => ({ outcome: "created" as const }));
  const storage: DeviceIngressEgressAdapter = {
    createExactIngressDownloadCapability: vi.fn(async () => {
      throw new Error("unused");
    }),
    writeOrVerifyExactEgressObject,
  };
  return {
    database,
    finalizePreparedDelivery,
    storage,
    writeOrVerifyExactEgressObject,
  };
}

describe("Postgres device delivery orchestration", () => {
  it("prepares, writes or exact-verifies, and only then finalizes one canonical result", async () => {
    const fixture = runtime();
    const adapter = new PostgresDeviceControlPlaneAdapter(fixture.database, fixture.storage);
    await expect(
      adapter.dispatchSignedDeviceOperation({
        request: signed,
        envelope,
        exactBodyBytes: new TextEncoder().encode("signed exact request"),
        exactDeliveryBytes: renderedBytes,
        operation: "deliver_result",
      }),
    ).resolves.toMatchObject({ artifactId: deliveryId, created: true });
    expect(fixture.writeOrVerifyExactEgressObject).toHaveBeenCalledWith(preparation, renderedBytes);
    expect(fixture.finalizePreparedDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deviceId,
        operationId,
        idempotencyKey: envelope.idempotencyKey,
        deliveryId,
        requestSha256,
        observedObjectKey: preparation.opaqueObjectKey,
        observedContentType: "text/markdown",
        observedBytes: renderedBytes.byteLength,
        observedSha256: sha256Hex(renderedBytes),
      }),
    );
    expect(fixture.writeOrVerifyExactEgressObject.mock.invocationCallOrder[0]).toBeLessThan(
      fixture.finalizePreparedDelivery.mock.invocationCallOrder[0]!,
    );
  });

  it("never finalizes when exact Storage write/read-back proof fails", async () => {
    const fixture = runtime();
    fixture.writeOrVerifyExactEgressObject.mockRejectedValueOnce(new Error("object mismatch"));
    const adapter = new PostgresDeviceControlPlaneAdapter(fixture.database, fixture.storage);
    await expect(
      adapter.dispatchSignedDeviceOperation({
        request: signed,
        envelope,
        exactBodyBytes: new TextEncoder().encode("signed exact request"),
        exactDeliveryBytes: renderedBytes,
        operation: "deliver_result",
      }),
    ).rejects.toThrow("object mismatch");
    expect(fixture.finalizePreparedDelivery).not.toHaveBeenCalled();
  });

  it("returns a strict completed owner action instead of its generic mutation receipt", async () => {
    const fixture = runtime();
    const ownerAction = {
      resultVersion: "agng-owner-action-result-v1" as const,
      commandId: operationId,
      actionKind: "inspect_bounded_audit" as const,
      resultSha256: "5".repeat(64),
      completedAt: "2026-07-16T16:00:01.000Z",
      targetKind: "job" as const,
      targetId: jobId,
      targetRowVersion: 4,
      safeFields: [{ name: "state" as const, value: "queued_cloud" }],
    };
    ownerAction.resultSha256 = ownerActionResultDigest(ownerAction);
    fixture.database.dispatchSignedRequest = vi.fn(async () => ({
      operation: "execute_owner_command" as const,
      mutation: {
        resultVersion: "agng-device-mutation-result-v1" as const,
        operationId,
        outcome: "applied" as const,
        safeCode: "owner_command_applied",
        rowVersion: 4,
      },
      ownerAction,
    }));
    const adapter = new PostgresDeviceControlPlaneAdapter(fixture.database, fixture.storage);
    await expect(
      adapter.dispatchSignedDeviceOperation({
        request: ownerSigned,
        envelope: ownerEnvelope,
        exactBodyBytes: new TextEncoder().encode("signed exact owner request"),
        operation: "execute_owner_command",
      }),
    ).resolves.toEqual(ownerAction);

    fixture.database.dispatchSignedRequest = vi.fn(async () => ({
      operation: "execute_owner_command" as const,
      mutation: {
        resultVersion: "agng-device-mutation-result-v1" as const,
        operationId,
        outcome: "idempotent" as const,
        safeCode: "owner_command_idempotent",
      },
      ownerAction: { ...ownerAction, resultSha256: "9".repeat(64) },
    }));
    await expect(
      adapter.dispatchSignedDeviceOperation({
        request: ownerSigned,
        envelope: ownerEnvelope,
        exactBodyBytes: new TextEncoder().encode("signed exact owner request"),
        operation: "execute_owner_command",
      }),
    ).rejects.toThrow("Owner action result checksum does not match its canonical body");
  });

  it("returns the strict generic receipt when an owner command has no action projection", async () => {
    const fixture = runtime();
    fixture.database.dispatchSignedRequest = vi.fn(async () => ({
      operation: "execute_owner_command" as const,
      mutation: {
        resultVersion: "agng-device-mutation-result-v1" as const,
        operationId,
        outcome: "idempotent" as const,
        safeCode: "owner_command_idempotent",
      },
    }));
    const adapter = new PostgresDeviceControlPlaneAdapter(fixture.database, fixture.storage);
    await expect(
      adapter.dispatchSignedDeviceOperation({
        request: ownerSigned,
        envelope: ownerEnvelope,
        exactBodyBytes: new TextEncoder().encode("signed exact owner request"),
        operation: "execute_owner_command",
      }),
    ).resolves.toMatchObject({ outcome: "idempotent", safeCode: "owner_command_idempotent" });
  });
});
