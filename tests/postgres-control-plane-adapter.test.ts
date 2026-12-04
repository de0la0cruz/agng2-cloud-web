import {
  CLOUD_PROTOCOL_VERSION,
  sha256Hex,
  type DeviceRepairAuthorityRequest,
  type MemberMutationEnvelope,
} from "@agng/cloud-contracts";
import type {
  CloudPortalDatabase,
  MemberDatabaseCommand,
  MemberDatabaseResult,
} from "@agng/cloud-db";
import { describe, expect, it, vi } from "vitest";

import { PostgresMemberControlPlaneAdapter } from "../lib/server/postgres-control-plane-adapter";

const memberId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const resourceId = "37958a5c-67a0-45d9-9156-465bf28a0990";

function fixture() {
  const commands: Array<MemberDatabaseCommand & { idempotencyKey?: string }> = [];
  const executeMemberCommand = vi.fn(
    async (
      _internalMemberId: string,
      command: MemberDatabaseCommand,
    ): Promise<MemberDatabaseResult> => {
      commands.push(command);
      switch (command.kind) {
        case "reserve_upload":
          return {
            kind: "reserve_upload",
            uploadId: command.uploadId,
            created: true,
            rowVersion: 1,
            retentionExpiresAt: "2099-01-01T00:00:00.000Z",
            storageObjectKey: command.storageObjectKey,
            declaredMediaType: command.declaredMediaType,
            declaredBytes: command.declaredBytes,
            expectedSha256: command.expectedSha256,
            providerCapabilityMaximumBytes: 10 * 1024 * 1024,
            providerWriteCapabilityNotAfter: "2099-01-01T01:00:00.000Z",
          };
        case "cancel_job":
          return {
            kind: "cancel_job",
            jobId: command.jobId,
            status: "cancel_requested",
            rowVersion: command.expectedRowVersion + 1,
          };
        case "accept_policies":
          return { kind: "accept_policies", rowVersion: 2 };
        case "forget_memory":
          return {
            kind: "forget_memory",
            memoryId: command.memoryId,
            state: "forgotten",
            rowVersion: command.expectedRowVersion + 1,
          };
        case "update_profile":
          return {
            kind: "update_profile",
            profile: {
              projectionVersion: "agng-member-profile-v1",
              displayName: command.displayName,
              locale: command.locale,
              timezone: command.timezone,
              rowVersion: command.expectedRowVersion + 1,
              updatedAt: "2026-07-16T16:00:00.000Z",
            },
          };
        case "pin_artifact":
        case "unpin_artifact":
          return {
            kind: command.kind,
            artifactId: command.artifactId,
            pinned: command.kind === "pin_artifact",
            state: "available",
            rowVersion: command.expectedRowVersion + 1,
          };
        case "request_artifact_deletion":
          return {
            kind: command.kind,
            artifactId: command.artifactId,
            state: "deleting",
            rowVersion: command.expectedRowVersion + 1,
          };
        default:
          throw new Error(`Unexpected command ${command.kind}`);
      }
    },
  );
  const database = { executeMemberCommand } as unknown as CloudPortalDatabase;
  return { adapter: new PostgresMemberControlPlaneAdapter(database), commands };
}

describe("Postgres member control-plane idempotency binding", () => {
  it("hashes the authenticated subject and forwards one strict identity repair authority", async () => {
    const request: DeviceRepairAuthorityRequest = {
      authorityVersion: "agng-device-repair-authority-v1",
      commandId: resourceId,
      ceremonyId: "05d42dfb-b5ec-4ad6-8ab9-e2c4385aeca7",
      deviceId: memberId,
      expectedDeviceRowVersion: 7,
      expectedKeyVersion: 1,
      ownerConfirmationSha256: "2".repeat(64),
      idempotencyKey: "device-repair-authority-0001",
      reasonCode: "owner_recovery",
      lifetimeSeconds: 300,
    };
    const result = {
      resultVersion: "agng-device-repair-authority-result-v1" as const,
      commandId: request.commandId,
      ceremonyId: request.ceremonyId,
      deviceId: request.deviceId,
      commandSha256: "1".repeat(64),
      ownerConfirmationSha256: request.ownerConfirmationSha256,
      priorKeyVersion: 1,
      priorDeviceRowVersion: 7,
      authorityExpectedDeviceRowVersion: 8,
      authorityRowVersion: 1,
      outcome: "staged" as const,
    };
    const stageDeviceRepairAuthority = vi.fn(async () => result);
    const adapter = new PostgresMemberControlPlaneAdapter({
      stageDeviceRepairAuthority,
    } as unknown as CloudPortalDatabase);

    await expect(adapter.stageDeviceRepairAuthority("pairing-subject", request)).resolves.toEqual(
      result,
    );
    expect(stageDeviceRepairAuthority).toHaveBeenCalledWith({
      subjectSha256: sha256Hex("pairing-subject"),
      request,
    });
  });

  it("forwards the exact upload-rights literal into the durable reservation command", async () => {
    const { adapter, commands } = fixture();
    const reservation = await adapter.reserveMemberUpload(memberId, {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "initiate_upload",
      idempotencyKey: "upload-rights-adapter-0001",
      uploadId: resourceId,
      displayName: "bounded-source.txt",
      declaredBytes: 14,
      declaredSha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      declaredMediaType: "text/plain",
      uploadRightsAffirmation: "I_HAVE_RIGHTS_TO_UPLOAD_THIS_CONTENT",
      policyAcceptance: {
        privacyVersion: "privacy-v1",
        termsVersion: "terms-v1",
        acceptedAt: "2026-07-16T16:00:00.000Z",
        uploadRightsAffirmed: true,
      },
    });

    expect(commands[0]).toMatchObject({
      kind: "reserve_upload",
      uploadRightsAffirmation: "I_HAVE_RIGHTS_TO_UPLOAD_THIS_CONTENT",
      idempotencyKey: "upload-rights-adapter-0001",
    });
    expect(reservation.authorization.maximumBytes).toBe(10 * 1024 * 1024);
  });

  it("forwards cancel, policy, memory, and profile idempotency keys without dropping them", async () => {
    const { adapter, commands } = fixture();
    const cancel: Extract<MemberMutationEnvelope, { operation: "cancel_job" }> = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "cancel_job",
      idempotencyKey: "cancel-adapter-forward-0001",
      jobId: resourceId,
      expectedRowVersion: 1,
      reasonCode: "member_requested",
    };
    const policies: Extract<MemberMutationEnvelope, { operation: "accept_policies" }> = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "accept_policies",
      idempotencyKey: "policies-adapter-forward-0001",
      acceptance: {
        privacyVersion: "privacy-v1",
        termsVersion: "terms-v1",
        acceptedAt: "2026-07-16T16:00:00.000Z",
        uploadRightsAffirmed: true,
      },
    };
    const forget: Extract<MemberMutationEnvelope, { operation: "forget_named_memory" }> = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "forget_named_memory",
      idempotencyKey: "forget-adapter-forward-0001",
      memoryId: resourceId,
      expectedRowVersion: 1,
    };
    await adapter.mutateMember(memberId, cancel);
    await adapter.mutateMember(memberId, policies);
    await adapter.mutateMember(memberId, forget);
    await adapter.mutateMemberProfile(memberId, {
      idempotencyKey: "profile-adapter-forward-0001",
      displayName: "Updated member",
      locale: "en-US",
      timezone: "America/Detroit",
      expectedRowVersion: 1,
    });

    expect(commands).toEqual([
      expect.objectContaining({ kind: "cancel_job", idempotencyKey: cancel.idempotencyKey }),
      expect.objectContaining({ kind: "accept_policies", idempotencyKey: policies.idempotencyKey }),
      expect.objectContaining({ kind: "forget_memory", idempotencyKey: forget.idempotencyKey }),
      expect.objectContaining({
        kind: "update_profile",
        idempotencyKey: "profile-adapter-forward-0001",
      }),
    ]);
  });

  it("reuses the exact cancellation key and request digest after a lost response", async () => {
    const { adapter, commands } = fixture();
    const cancellation: Extract<MemberMutationEnvelope, { operation: "cancel_job" }> = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "cancel_job",
      idempotencyKey: "cancel-lost-response-0001",
      jobId: resourceId,
      expectedRowVersion: 1,
      reasonCode: "member_requested",
    };
    const first = await adapter.mutateMember(memberId, cancellation);
    const recovered = await adapter.mutateMember(memberId, cancellation);
    expect(recovered).toEqual(first);
    expect(commands).toHaveLength(2);
    expect(commands[1]).toEqual(commands[0]);
    expect(commands[0]).toMatchObject({
      kind: "cancel_job",
      idempotencyKey: cancellation.idempotencyKey,
    });
  });

  it("reuses the exact artifact action key and request digest after a lost response", async () => {
    const { adapter, commands } = fixture();
    const action: Extract<MemberMutationEnvelope, { operation: "pin_artifact" }> = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "pin_artifact",
      idempotencyKey: "pin-lost-response-0001",
      artifactId: resourceId,
      expectedRowVersion: 1,
    };
    const first = await adapter.mutateMember(memberId, action);
    const recovered = await adapter.mutateMember(memberId, action);
    expect(recovered).toEqual(first);
    expect(commands).toHaveLength(2);
    expect(commands[1]).toEqual(commands[0]);
    expect(commands[0]).toMatchObject({
      kind: "pin_artifact",
      idempotencyKey: action.idempotencyKey,
      expectedRowVersion: 1,
    });
  });
});
