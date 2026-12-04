import {
  BridgeOperationEnvelopeSchema,
  ClaimMailboxResponseSchema,
  canonicalizeJson,
  DeviceHeartbeatResultSchema,
  DeviceMutationResultSchema,
  JobAdvanceResultSchema,
  JobDeliveryResultSchema,
  LeaseRenewalResultSchema,
  IngressDownloadCapabilitySchema,
  ProviderAuthorizationReleaseResolutionSchema,
  ProviderExecutionAuthorizationSchema,
  ProviderExecutionAbortSchema,
  ProviderExecutionUncertaintySchema,
  ProviderExecutionStartResolutionSchema,
  ProviderExecutionSettlementSchema,
  OwnerActionResultSchema,
  OwnerMemberExportRetrievalSchema,
  ControlSnapshotProjectionSchema,
  SignedBridgeRequestSchema,
  UuidSchema,
  bridgePathForEnvelope,
  isBridgeTimestampFresh,
  sha256Hex,
  type JsonValue,
} from "@agng/cloud-contracts";
import { z } from "zod";

import type { DeviceGatewayRuntime, DeviceOperation } from "../../../lib/server/portal-adapters";
import { getDeviceGatewayRuntime } from "../../../lib/server/portal-adapters";
import { verifyOwnerActionResult } from "../../../lib/server/owner-action-result-integrity";
import { GatewayRequestError, errorResponse, jsonResponse, readBoundedJson } from "./http";

export const DEVICE_METADATA_BODY_LIMIT_BYTES = 256 * 1024;
// Netlify's synchronous Functions request limit is 6 MiB. Five MiB admits the maximum escaped
// 2 MiB result plus its bounded projection/envelope without relying on the platform hard stop.
export const DEVICE_DELIVERY_BODY_LIMIT_BYTES = 5 * 1024 * 1024;
export const DEVICE_OWNER_EXPORT_DOCUMENT_LIMIT_BYTES = 2 * 1024 * 1024;

type RuntimeLoader = () => Promise<DeviceGatewayRuntime>;

interface RoutedDeviceOperation {
  operation: DeviceOperation;
  envelopeOperation:
    | "heartbeat"
    | "claim_job"
    | "authorize_ingress_download"
    | "authorize_provider_execution"
    | "begin_provider_execution"
    | "report_provider_execution_uncertain"
    | "abort_provider_execution_before_call"
    | "release_provider_authorization"
    | "settle_provider_execution"
    | "fetch_control_snapshot"
    | "renew_lease"
    | "acknowledge_local_acceptance"
    | "append_progress"
    | "deliver_result"
    | "execute_owner_command"
    | "acknowledge_owner_command"
    | "acknowledge_deletion";
  resourceId?: string;
}

function validResourceId(value: string): string {
  const parsed = UuidSchema.safeParse(value);
  if (!parsed.success) {
    throw new GatewayRequestError(
      404,
      "bridge_route_not_found",
      "device_routing",
      false,
      "The bridge operation was not found.",
    );
  }
  return parsed.data;
}

function routeDeviceOperation(method: string, pathname: string): RoutedDeviceOperation {
  if (method !== "POST") {
    throw new GatewayRequestError(
      405,
      "method_not_allowed",
      "device_request_validation",
      false,
      "The method is not allowed for this bridge operation.",
    );
  }
  if (pathname === "/bridge/v1/heartbeat") {
    return { operation: "heartbeat", envelopeOperation: "heartbeat" };
  }
  if (pathname === "/bridge/v1/jobs/claim") {
    return { operation: "claim_job", envelopeOperation: "claim_job" };
  }
  if (pathname === "/bridge/v1/control/snapshot") {
    return { operation: "fetch_control_snapshot", envelopeOperation: "fetch_control_snapshot" };
  }

  const ingressAuthorization =
    /^\/bridge\/v1\/jobs\/([^/]+)\/uploads\/([^/]+)\/download-authorizations$/u.exec(pathname);
  if (ingressAuthorization) {
    const resourceId = validResourceId(ingressAuthorization[1] ?? "");
    validResourceId(ingressAuthorization[2] ?? "");
    return {
      operation: "authorize_ingress_download",
      envelopeOperation: "authorize_ingress_download",
      resourceId,
    };
  }

  const providerOperation =
    /^\/bridge\/v1\/jobs\/([^/]+)\/(provider-authorizations|provider-settlements)$/u.exec(pathname);
  if (providerOperation) {
    const resourceId = validResourceId(providerOperation[1] ?? "");
    return providerOperation[2] === "provider-authorizations"
      ? {
          operation: "authorize_provider_execution",
          envelopeOperation: "authorize_provider_execution",
          resourceId,
        }
      : {
          operation: "settle_provider_execution",
          envelopeOperation: "settle_provider_execution",
          resourceId,
        };
  }

  const providerStart = /^\/bridge\/v1\/jobs\/([^/]+)\/provider-starts$/u.exec(pathname);
  if (providerStart) {
    return {
      operation: "begin_provider_execution",
      envelopeOperation: "begin_provider_execution",
      resourceId: validResourceId(providerStart[1] ?? ""),
    };
  }

  const providerIncident = /^\/bridge\/v1\/jobs\/([^/]+)\/provider-incidents$/u.exec(pathname);
  if (providerIncident) {
    return {
      operation: "report_provider_execution_uncertain",
      envelopeOperation: "report_provider_execution_uncertain",
      resourceId: validResourceId(providerIncident[1] ?? ""),
    };
  }

  const providerAbort = /^\/bridge\/v1\/jobs\/([^/]+)\/provider-starts\/([^/]+)\/abort$/u.exec(
    pathname,
  );
  if (providerAbort) {
    const resourceId = validResourceId(providerAbort[1] ?? "");
    validResourceId(providerAbort[2] ?? "");
    return {
      operation: "abort_provider_execution_before_call",
      envelopeOperation: "abort_provider_execution_before_call",
      resourceId,
    };
  }

  const providerRelease =
    /^\/bridge\/v1\/jobs\/([^/]+)\/provider-authorizations\/([^/]+)\/release$/u.exec(pathname);
  if (providerRelease) {
    const resourceId = validResourceId(providerRelease[1] ?? "");
    validResourceId(providerRelease[2] ?? "");
    return {
      operation: "release_provider_authorization",
      envelopeOperation: "release_provider_authorization",
      resourceId,
    };
  }

  const job = /^\/bridge\/v1\/jobs\/([^/]+)\/(lease|accept|progress|complete)$/u.exec(pathname);
  if (job) {
    const resourceId = validResourceId(job[1] ?? "");
    switch (job[2]) {
      case "lease":
        return { operation: "renew_lease", envelopeOperation: "renew_lease", resourceId };
      case "accept":
        return {
          operation: "acknowledge_local_acceptance",
          envelopeOperation: "acknowledge_local_acceptance",
          resourceId,
        };
      case "progress":
        return {
          operation: "append_progress",
          envelopeOperation: "append_progress",
          resourceId,
        };
      case "complete":
        return {
          operation: "deliver_result",
          envelopeOperation: "deliver_result",
          resourceId,
        };
    }
  }

  const command = /^\/bridge\/v1\/commands\/([^/]+)\/ack$/u.exec(pathname);
  if (command) {
    return {
      operation: "acknowledge_owner_command",
      envelopeOperation: "acknowledge_owner_command",
      resourceId: validResourceId(command[1] ?? ""),
    };
  }
  if (pathname === "/bridge/v1/commands/execute") {
    return {
      operation: "execute_owner_command",
      envelopeOperation: "execute_owner_command",
    };
  }
  const deletion = /^\/bridge\/v1\/deletions\/([^/]+)\/ack$/u.exec(pathname);
  if (deletion) {
    return {
      operation: "acknowledge_deletion",
      envelopeOperation: "acknowledge_deletion",
      resourceId: validResourceId(deletion[1] ?? ""),
    };
  }

  throw new GatewayRequestError(
    404,
    "bridge_route_not_found",
    "device_routing",
    false,
    "The bridge operation was not found.",
  );
}

function requiredHeader(request: Request, name: string): string {
  const value = request.headers.get(name);
  if (!value) {
    throw new GatewayRequestError(
      401,
      "device_signature_invalid",
      "device_authentication",
      false,
      "The signed device request was not accepted.",
    );
  }
  return value;
}

function requireNoBridgeQuery(url: URL): void {
  if (url.search !== "") {
    throw new GatewayRequestError(
      400,
      "query_not_allowed",
      "device_request_validation",
      false,
      "Query parameters are not accepted on bridge routes.",
    );
  }
}

function verifyExactRenderedDelivery(
  envelope: Extract<
    ReturnType<typeof BridgeOperationEnvelopeSchema.parse>,
    { operation: "deliver_result" }
  >,
): Uint8Array {
  if (
    sha256Hex(canonicalizeJson(envelope.safeProjection as JsonValue)) !==
    envelope.safeProjectionSha256
  ) {
    throw new GatewayRequestError(
      400,
      "device_delivery_projection_invalid",
      "device_request_validation",
      false,
      "The bridge result projection did not match its declared integrity evidence.",
    );
  }
  const renderedText = envelope.safeProjection.renderedText;
  if (renderedText === undefined) {
    throw new GatewayRequestError(
      400,
      "device_delivery_bytes_unproven",
      "device_request_validation",
      false,
      "The bridge result bytes were not proven by this delivery.",
    );
  }
  const exactBytes = new TextEncoder().encode(renderedText);
  if (
    exactBytes.byteLength !== envelope.resultBytes ||
    sha256Hex(exactBytes) !== envelope.resultSha256
  ) {
    throw new GatewayRequestError(
      400,
      "device_delivery_bytes_invalid",
      "device_request_validation",
      false,
      "The bridge result bytes did not match the declared delivery evidence.",
    );
  }
  return exactBytes;
}

export function createDeviceGatewayHandler(
  loadRuntime: RuntimeLoader = getDeviceGatewayRuntime,
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    try {
      const url = new URL(request.url);
      requireNoBridgeQuery(url);
      const route = routeDeviceOperation(request.method, url.pathname);
      const body = await readBoundedJson(
        request,
        route.operation === "deliver_result"
          ? DEVICE_DELIVERY_BODY_LIMIT_BYTES
          : DEVICE_METADATA_BODY_LIMIT_BYTES,
      );
      const signed = SignedBridgeRequestSchema.safeParse({
        request: {
          protocolVersion: requiredHeader(request, "x-agng-protocol-version"),
          keyVersion: Number(requiredHeader(request, "x-agng-key-version")),
          method: request.method,
          canonicalPath: url.pathname,
          canonicalQuery: [],
          bodySha256: sha256Hex(body.rawBytes),
          timestamp: requiredHeader(request, "x-agng-timestamp"),
          nonce: requiredHeader(request, "x-agng-nonce"),
          deviceId: requiredHeader(request, "x-agng-device-id"),
        },
        signature: requiredHeader(request, "x-agng-signature"),
      });
      if (!signed.success || !isBridgeTimestampFresh(signed.data.request.timestamp)) {
        throw new GatewayRequestError(
          401,
          "device_signature_invalid",
          "device_authentication",
          false,
          "The signed device request was not accepted.",
        );
      }

      const envelope = BridgeOperationEnvelopeSchema.safeParse(body.value);
      if (
        !envelope.success ||
        envelope.data.deviceId !== signed.data.request.deviceId ||
        envelope.data.protocolVersion !== signed.data.request.protocolVersion ||
        envelope.data.operation !== route.envelopeOperation ||
        bridgePathForEnvelope(envelope.data) !== url.pathname
      ) {
        throw new GatewayRequestError(
          400,
          "device_envelope_invalid",
          "device_request_validation",
          false,
          "The bridge operation envelope was not accepted.",
        );
      }
      const exactDeliveryBytes =
        envelope.data.operation === "deliver_result"
          ? verifyExactRenderedDelivery(envelope.data)
          : undefined;

      const runtime = await loadRuntime();
      const result = await runtime.deviceControlPlane.dispatchSignedDeviceOperation({
        request: signed.data,
        envelope: envelope.data,
        exactBodyBytes: body.rawBytes,
        ...(exactDeliveryBytes === undefined ? {} : { exactDeliveryBytes }),
        operation: route.operation,
      });
      const safeResult =
        route.operation === "heartbeat"
          ? DeviceHeartbeatResultSchema.parse(result)
          : route.operation === "claim_job"
            ? ClaimMailboxResponseSchema.parse(result)
            : route.operation === "authorize_ingress_download"
              ? IngressDownloadCapabilitySchema.parse(result)
              : route.operation === "authorize_provider_execution"
                ? ProviderExecutionAuthorizationSchema.parse(result)
                : route.operation === "begin_provider_execution"
                  ? ProviderExecutionStartResolutionSchema.parse(result)
                  : route.operation === "report_provider_execution_uncertain"
                    ? ProviderExecutionUncertaintySchema.parse(result)
                    : route.operation === "abort_provider_execution_before_call"
                      ? ProviderExecutionAbortSchema.parse(result)
                      : route.operation === "release_provider_authorization"
                        ? ProviderAuthorizationReleaseResolutionSchema.parse(result)
                        : route.operation === "settle_provider_execution"
                          ? ProviderExecutionSettlementSchema.parse(result)
                          : route.operation === "fetch_control_snapshot"
                            ? ControlSnapshotProjectionSchema.parse(result)
                            : route.operation === "renew_lease"
                              ? LeaseRenewalResultSchema.parse(result)
                              : route.operation === "acknowledge_local_acceptance" ||
                                  route.operation === "append_progress"
                                ? JobAdvanceResultSchema.parse(result)
                                : route.operation === "deliver_result"
                                  ? JobDeliveryResultSchema.parse(result)
                                  : route.operation === "execute_owner_command"
                                    ? (() => {
                                        const parsed = z
                                          .union([
                                            OwnerActionResultSchema,
                                            OwnerMemberExportRetrievalSchema,
                                            DeviceMutationResultSchema,
                                          ])
                                          .parse(result);
                                        if (
                                          "canonicalDocument" in parsed &&
                                          (new TextEncoder().encode(parsed.canonicalDocument)
                                            .byteLength >
                                            DEVICE_OWNER_EXPORT_DOCUMENT_LIMIT_BYTES ||
                                            new TextEncoder().encode(parsed.canonicalDocument)
                                              .byteLength !== parsed.documentBytes)
                                        ) {
                                          throw new Error(
                                            "Owner export retrieval document boundary mismatch",
                                          );
                                        }
                                        if (!("commandId" in parsed)) return parsed;
                                        if (
                                          envelope.data.operation !== "execute_owner_command" ||
                                          parsed.commandId !== envelope.data.command.commandId
                                        ) {
                                          throw new Error(
                                            "Owner action result command binding mismatch",
                                          );
                                        }
                                        return "resultSha256" in parsed
                                          ? verifyOwnerActionResult(parsed)
                                          : parsed;
                                      })()
                                    : DeviceMutationResultSchema.parse(result);
      return jsonResponse(safeResult as unknown as JsonValue);
    } catch (error) {
      return errorResponse(error);
    }
  };
}
