import {
  BridgeOperationEnvelopeSchema,
  ClaimMailboxResponseSchema,
  DeviceHeartbeatResultSchema,
  DeviceMutationResultSchema,
  JobDeliveryPreparationSchema,
  OwnerMemberExportRetrievalSchema,
  sha256Hex,
  SignedBridgeRequestSchema,
} from "@agng/cloud-contracts";
import type { CloudBridgeDatabase } from "@agng/cloud-db/runtime";

import type {
  DeviceControlPlaneAdapter,
  DeviceIngressEgressAdapter,
  DeviceOperationResult,
} from "./portal-adapters";
import { verifyOwnerActionResult } from "./owner-action-result-integrity";

/**
 * Device-only adapter. This module deliberately imports only CloudBridgeDatabase and has no
 * Identity, Storage, portal database, or member-control-plane dependency.
 */
export class PostgresDeviceControlPlaneAdapter implements DeviceControlPlaneAdapter {
  readonly #bridge: CloudBridgeDatabase;
  readonly #ingressEgress: DeviceIngressEgressAdapter;

  constructor(bridge: CloudBridgeDatabase, ingressEgress: DeviceIngressEgressAdapter) {
    this.#bridge = bridge;
    this.#ingressEgress = ingressEgress;
  }

  async dispatchSignedDeviceOperation(
    input: Parameters<DeviceControlPlaneAdapter["dispatchSignedDeviceOperation"]>[0],
  ): Promise<DeviceOperationResult> {
    const signed = SignedBridgeRequestSchema.parse(input.request);
    const envelope = BridgeOperationEnvelopeSchema.parse(input.envelope);
    if (envelope.operation !== input.operation || envelope.deviceId !== signed.request.deviceId) {
      throw new Error("Signed device operation binding mismatch");
    }
    const result = await this.#bridge.dispatchSignedRequest({
      envelope,
      exactBodyBytes: input.exactBodyBytes,
      signature: signed.signature,
      timestamp: signed.request.timestamp,
      nonce: signed.request.nonce,
      keyVersion: signed.request.keyVersion,
      canonicalQuery: signed.request.canonicalQuery,
    });
    if (result.operation !== envelope.operation) throw new Error("Device result mismatch");
    if (result.operation === "heartbeat") {
      return DeviceHeartbeatResultSchema.parse({
        resultVersion: "agng-device-heartbeat-result-v1",
        deviceId: envelope.deviceId,
        acceptedAt: new Date().toISOString(),
        nextHeartbeatSeconds: 30,
      });
    }
    if (result.operation === "claim_job") {
      return ClaimMailboxResponseSchema.parse(result.mailbox);
    }
    if (result.operation === "authorize_ingress_download") {
      return this.#ingressEgress.createExactIngressDownloadCapability(result.authorization);
    }
    if (result.operation === "authorize_provider_execution") return result.authorization;
    if (result.operation === "begin_provider_execution") return result.start;
    if (result.operation === "report_provider_execution_uncertain") return result.uncertainty;
    if (result.operation === "abort_provider_execution_before_call") return result.abort;
    if (result.operation === "release_provider_authorization") return result.release;
    if (result.operation === "settle_provider_execution") return result.settlement;
    if (result.operation === "fetch_control_snapshot") return result.snapshot;
    if (result.operation === "renew_lease") return result.renewal;
    if ("advance" in result) return result.advance;
    if (result.operation === "execute_owner_command") {
      if (result.ownerExportDocument !== undefined) {
        const document = OwnerMemberExportRetrievalSchema.parse(result.ownerExportDocument);
        const ownerEnvelope = envelope as Extract<
          typeof envelope,
          { operation: "execute_owner_command" }
        >;
        if (document.commandId !== ownerEnvelope.command.commandId) {
          throw new Error("Owner export retrieval command binding mismatch");
        }
        return document;
      }
      if (result.ownerAction === undefined) return result.mutation;
      const ownerAction = verifyOwnerActionResult(result.ownerAction);
      const ownerEnvelope = envelope as Extract<
        typeof envelope,
        { operation: "execute_owner_command" }
      >;
      if (ownerAction.commandId !== ownerEnvelope.command.commandId) {
        throw new Error("Owner action result command binding mismatch");
      }
      return ownerAction;
    }
    if (result.operation === "deliver_result") {
      const preparation = JobDeliveryPreparationSchema.parse(result.preparation);
      const deliveryEnvelope = envelope as Extract<
        typeof envelope,
        { operation: "deliver_result" }
      >;
      if (
        preparation.operationId !== deliveryEnvelope.operationId ||
        preparation.requestSha256 !== signed.request.bodySha256 ||
        preparation.deliveryId !== deliveryEnvelope.deliveryId ||
        preparation.jobId !== deliveryEnvelope.jobId ||
        deliveryEnvelope.safeProjection.renderedText === undefined
      ) {
        throw new Error("Prepared egress delivery binding mismatch");
      }
      const exactBytes = input.exactDeliveryBytes;
      if (
        exactBytes === undefined ||
        exactBytes.byteLength !== preparation.bytes ||
        sha256Hex(exactBytes) !== preparation.sha256
      ) {
        throw new Error("Prepared egress delivery bytes mismatch");
      }
      await this.#ingressEgress.writeOrVerifyExactEgressObject(preparation, exactBytes);
      return this.#bridge.finalizePreparedDelivery({
        deviceId: envelope.deviceId,
        operationId: preparation.operationId,
        idempotencyKey: deliveryEnvelope.idempotencyKey,
        deliveryId: preparation.deliveryId,
        requestSha256: preparation.requestSha256,
        observedObjectKey: preparation.opaqueObjectKey,
        observedContentType: preparation.contentType,
        observedBytes: preparation.bytes,
        observedSha256: preparation.sha256,
      });
    }
    const rowVersion = result.rows.find((row) => typeof row.row_version === "number")?.row_version;
    return DeviceMutationResultSchema.parse({
      resultVersion: "agng-device-mutation-result-v1",
      operationId: envelope.operationId,
      outcome: result.rows.length === 0 ? "idempotent" : "applied",
      safeCode: `${envelope.operation}_accepted`,
      ...(typeof rowVersion === "number" ? { rowVersion } : {}),
    });
  }
}
