import type {
  DeviceKeyCeremonyConfirmationQuery,
  DeviceKeyCeremonyRecoveryResult,
} from "@agng/cloud-contracts";
import { deviceKeyCeremonyRecoveryQuerySha256 } from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import {
  reconcileDeviceKeyCeremony,
  type DeviceKeyCeremonyCloudBoundary,
} from "../../cloud-bridge/src/device-key-workflow";
import type { MemberGatewayRuntime } from "../lib/server/portal-adapters";
import { createMemberGatewayHandler } from "../netlify/functions/_shared/member-gateway-core";

const portalOrigin = "https://portal.example.test";
const tenantId = "123e4567-e89b-42d3-a456-426614174000";

describe("bridge to consumed-operator device-key recovery route", () => {
  it("sends the exact durable selector through recovery-only CSRF after role removal", async () => {
    const ceremony = durableChallengeVerifiedCeremony();
    const assertions: Array<{ subject: string; selector: Record<string, string> }> = [];
    const recover = vi.fn(
      async (
        _subject: string,
        query: DeviceKeyCeremonyConfirmationQuery,
      ): Promise<DeviceKeyCeremonyRecoveryResult> => ({
        resultVersion: "agng-device-key-ceremony-recovery-v1",
        status: "pending",
        querySha256: deviceKeyCeremonyRecoveryQuerySha256(query),
      }),
    );
    const runtime = {
      identity: {
        async getVerifiedIdentity() {
          return {
            subject: "consumed-station-operator",
            roles: [],
            identityConfirmed: true,
          };
        },
        verifyRequestOrigin(request: Request) {
          if (request.headers.get("origin") !== portalOrigin) throw new Error("origin mismatch");
        },
      },
      identityAdministration: {},
      memberControlPlane: {
        async assertDeviceKeyCeremonyOperator(subject: string, selector = {}) {
          assertions.push({ subject, selector });
        },
        recoverDeviceKeyCeremonyConfirmation: recover,
      },
      storage: {},
      adapterIdentity: {
        kind: "test",
        identity: "test_identity",
        controlPlane: "test_control_plane",
        storage: "test_storage",
        buildIdentity: "agng-device-key-recovery-test",
      },
    } as unknown as MemberGatewayRuntime;
    const handler = createMemberGatewayHandler(async () => runtime);
    const cloud = recoveryBoundary(handler);

    await expect(
      reconcileDeviceKeyCeremony({
        db: fakeDatabase([ceremony]) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge recovery integration",
        cloud,
      }),
    ).resolves.toBe("pending_unconfirmed");

    expect(recover).toHaveBeenCalledOnce();
    const query = recover.mock.calls[0]![1];
    expect(query).toMatchObject({
      queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
      ceremonyId: ceremony.enrollmentId,
      commandId: ceremony.ownerCommandId,
      expectedDeviceRowVersion: ceremony.expectedDeviceRowVersion,
      proofSha256: ceremony.proofSha256,
    });
    expect(assertions).toEqual([
      { subject: "consumed-station-operator", selector: {} },
      {
        subject: "consumed-station-operator",
        selector: {
          commandId: ceremony.ownerCommandId,
          ceremonyId: ceremony.enrollmentId,
          deviceId: ceremony.deviceId,
        },
      },
    ]);
  });
});

function recoveryBoundary(
  handler: (request: Request) => Promise<Response>,
): DeviceKeyCeremonyCloudBoundary {
  return {
    issueChallenge: async () => {
      throw new Error("not used");
    },
    activate: async () => {
      throw new Error("not used");
    },
    resolvePreProof: async () => {
      throw new Error("not used");
    },
    async queryConfirmation(query): Promise<DeviceKeyCeremonyRecoveryResult> {
      const session = await handler(
        new Request(`${portalOrigin}/api/v1/device-key-ceremony/recovery-session`),
      );
      expect(session.status).toBe(200);
      const sessionBody = (await session.json()) as { csrfToken: string };
      const cookie = session.headers.get("set-cookie")?.split(";", 1)[0];
      expect(cookie).toBeTruthy();
      const response = await handler(
        new Request(`${portalOrigin}/api/v1/device-key-ceremony/recovery`, {
          method: "POST",
          headers: {
            origin: portalOrigin,
            "content-type": "application/json",
            "x-agng-csrf": sessionBody.csrfToken,
            cookie: cookie!,
          },
          body: JSON.stringify({ query, identitiesMatch: true }),
        }),
      );
      expect(response.status).toBe(200);
      return (await response.json()) as DeviceKeyCeremonyRecoveryResult;
    },
  };
}

function durableChallengeVerifiedCeremony() {
  return {
    tenantId,
    enrollmentId: "123e4567-e89b-42d3-a456-426614174001",
    ceremonyKind: "rotate",
    operationId: "123e4567-e89b-42d3-a456-426614174002",
    authorizationId: "123e4567-e89b-42d3-a456-426614174003",
    authorizationReceiptSha256: "1".repeat(64),
    expectedDeviceRowVersion: 7,
    ownerCommandId: "123e4567-e89b-42d3-a456-426614174004",
    ownerCommandSha256: "2".repeat(64),
    ownerConfirmationSha256: "3".repeat(64),
    publicKeyFingerprint: "4".repeat(64),
    priorPublicKeyFingerprint: "5".repeat(64),
    currentKeyVersion: 3,
    nextKeyVersion: 4,
    protocolVersion: "1.0.0",
    status: "challenge_verified",
    challengeId: "123e4567-e89b-42d3-a456-426614174005",
    challengeSha256: "6".repeat(64),
    proofSha256: "7".repeat(64),
    confirmationReceipt: null,
    deviceId: "123e4567-e89b-42d3-a456-426614174006",
    updatedAt: new Date("2026-07-16T21:00:00.000Z"),
  };
}

function fakeDatabase(ceremonies: Array<Record<string, unknown>>) {
  return {
    query: {
      cloudPairingCeremonies: {
        findFirst: async () => null,
        findMany: async () => ceremonies,
      },
    },
  };
}
