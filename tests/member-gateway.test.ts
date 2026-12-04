import {
  CLOUD_PROTOCOL_VERSION,
  deviceKeyCeremonyPreProofResolutionQuerySha256,
  deviceKeyCeremonyRecoveryQuerySha256,
  sha256Hex,
  withDeviceKeyCeremonyAuthorizationChecksum,
  type DeviceKeyCeremonyAuthorizationReceipt,
  type DeviceKeyCeremonyChallenge,
  type DeviceKeyCeremonyConfirmation,
  type DeviceKeyCeremonyConfirmationQuery,
  type DeviceKeyCeremonyPreProofResolutionQuery,
  type DeviceKeyCeremonyPreProofResolutionResult,
  type DeviceKeyCeremonyRecoveryResult,
  type DeviceKeyCeremonyEnrollment,
  type DeviceKeyCeremonyProof,
  type DeviceRepairAuthorityRequest,
  type DeviceRepairAuthorityResult,
  type MemberMutationEnvelope,
  type MemberMutationResult,
  type PairingChallenge,
  type PairingEnrollment,
  type PairingProof,
  type PairingConfirmationResult,
  type InitialPairingResolutionQuery,
  type InitialPairingResolutionResult,
} from "@agng/cloud-contracts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type {
  MemberControlPlaneAdapter,
  CloudPrivateStorageAdapter,
  IdentityAdapter,
  IdentityAdministrationAdapter,
  MemberProfileMutation,
  MemberGatewayRuntime,
  VerifiedIdentity,
  VerifiedMemberContext,
} from "../lib/server/portal-adapters";
import { GatewayRequestError } from "../netlify/functions/_shared/http";
import { createMemberGatewayHandler } from "../netlify/functions/_shared/member-gateway-core";

const memberId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const resourceId = "37958a5c-67a0-45d9-9156-465bf28a0990";

function pairingProofFixture(): {
  challenge: PairingChallenge;
  proof: PairingProof;
  result: PairingConfirmationResult;
} {
  const publicKeyBytes = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
  const publicKey = Buffer.from(publicKeyBytes).toString("base64url");
  const publicKeySha256 = sha256Hex(publicKeyBytes);
  const challengeBytes = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);
  const challenge: PairingChallenge = {
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    enrollmentId: resourceId,
    challengeId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
    deviceId: memberId,
    keyVersion: 1,
    challenge: Buffer.from(challengeBytes).toString("base64url"),
    challengeSha256: sha256Hex(challengeBytes),
    issuedAt: "2026-07-16T15:59:00.000Z",
    expiresAt: "2026-07-16T16:04:00.000Z",
  };
  return {
    challenge,
    proof: {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      enrollmentId: challenge.enrollmentId,
      challengeId: challenge.challengeId,
      deviceId: challenge.deviceId,
      keyVersion: challenge.keyVersion,
      publicKey,
      publicKeySha256,
      proofTimestamp: "2026-07-16T16:00:00.000Z",
      oneTimeCode: Buffer.from("pairing-one-time-code-0001").toString("base64url"),
      signature: Buffer.alloc(64, 7).toString("base64url"),
    },
    result: {
      resultVersion: "agng-pairing-confirmation-v1",
      deviceId: challenge.deviceId,
      keyVersion: challenge.keyVersion,
      publicKeySha256,
      status: "active",
      pairedAt: "2026-07-16T16:00:01.000Z",
      requiresSessionRefresh: true,
    },
  };
}

function deviceKeyCeremonyFixture(): {
  repairRequest: DeviceRepairAuthorityRequest;
  repairResult: DeviceRepairAuthorityResult;
  receipt: DeviceKeyCeremonyAuthorizationReceipt;
  enrollment: DeviceKeyCeremonyEnrollment;
  challenge: DeviceKeyCeremonyChallenge;
  proof: DeviceKeyCeremonyProof;
  confirmation: DeviceKeyCeremonyConfirmation;
} {
  const ceremonyId = "05d42dfb-b5ec-4ad6-8ab9-e2c4385aeca7";
  const operationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
  const authorizationId = "469454f8-713a-4555-b583-fbe38a18f3cf";
  const challengeId = "0b130871-674d-4e6e-af6e-9251cb0bf1f8";
  const ownerCommandSha256 = "1".repeat(64);
  const ownerConfirmationSha256 = "2".repeat(64);
  const priorPublicKeySha256 = "3".repeat(64);
  const newPublicKeyBytes = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
  const newPublicKey = Buffer.from(newPublicKeyBytes).toString("base64url");
  const newPublicKeySha256 = sha256Hex(newPublicKeyBytes);
  const repairRequest: DeviceRepairAuthorityRequest = {
    authorityVersion: "agng-device-repair-authority-v1",
    commandId: resourceId,
    ceremonyId,
    deviceId: memberId,
    expectedDeviceRowVersion: 7,
    expectedKeyVersion: 1,
    ownerConfirmationSha256,
    idempotencyKey: "device-repair-authority-0001",
    reasonCode: "owner_recovery",
    lifetimeSeconds: 300,
  };
  const repairResult: DeviceRepairAuthorityResult = {
    resultVersion: "agng-device-repair-authority-result-v1",
    commandId: resourceId,
    ceremonyId,
    deviceId: memberId,
    commandSha256: ownerCommandSha256,
    ownerConfirmationSha256,
    priorKeyVersion: 1,
    priorDeviceRowVersion: 7,
    authorityExpectedDeviceRowVersion: 8,
    authorityRowVersion: 1,
    outcome: "staged",
  };
  const receipt = withDeviceKeyCeremonyAuthorizationChecksum({
    receiptVersion: "agng-device-key-ceremony-authorization-v1",
    authorizationId,
    ceremonyId,
    commandId: resourceId,
    commandSha256: ownerCommandSha256,
    ownerConfirmationSha256,
    ceremonyKind: "re_pair",
    deviceId: memberId,
    expectedDeviceRowVersion: 8,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    priorPublicKeySha256,
    reasonCode: "owner_recovery",
    issuedAt: "2026-07-16T16:00:00.000Z",
    expiresAt: "2026-07-16T16:10:00.000Z",
    authorizationRowVersion: 1,
  });
  const enrollment: DeviceKeyCeremonyEnrollment = {
    ceremonyVersion: "agng-device-key-ceremony-v1",
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    ceremonyId,
    operationId,
    authorizationId,
    authorizationReceiptSha256: receipt.receiptSha256,
    ceremonyKind: "re_pair",
    deviceId: memberId,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    oneTimeCode: Buffer.from("device-key-one-time-code-0001").toString("base64url"),
    expiresAt: "2026-07-16T16:10:00.000Z",
    localDisplayIdentity: "owner-station",
    newPublicKeyAlgorithm: "Ed25519",
    newPublicKey,
    newPublicKeySha256,
    priorPublicKeySha256,
    buildIdentity: "agng-test-build-0001",
    ownerCommandSha256,
    ownerConfirmationSha256,
    reasonCode: "owner_recovery",
  };
  const challengeBytes = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);
  const challenge: DeviceKeyCeremonyChallenge = {
    challengeVersion: "agng-device-key-ceremony-challenge-v1",
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    ceremonyId,
    operationId,
    challengeId,
    authorizationId,
    authorizationReceiptSha256: receipt.receiptSha256,
    ceremonyKind: "re_pair",
    deviceId: memberId,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    newPublicKeySha256,
    ownerConfirmationSha256,
    challenge: Buffer.from(challengeBytes).toString("base64url"),
    challengeSha256: sha256Hex(challengeBytes),
    issuedAt: "2026-07-16T16:01:00.000Z",
    expiresAt: "2026-07-16T16:06:00.000Z",
  };
  const proof: DeviceKeyCeremonyProof = {
    ceremonyVersion: "agng-device-key-ceremony-v1",
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    ceremonyId,
    operationId,
    challengeId,
    authorizationId,
    authorizationReceiptSha256: receipt.receiptSha256,
    ceremonyKind: "re_pair",
    deviceId: memberId,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    newPublicKey,
    newPublicKeySha256,
    ownerConfirmationSha256,
    proofTimestamp: "2026-07-16T16:02:00.000Z",
    oneTimeCode: enrollment.oneTimeCode,
    signature: Buffer.alloc(64, 7).toString("base64url"),
  };
  return {
    repairRequest,
    repairResult,
    receipt,
    enrollment,
    challenge,
    proof,
    confirmation: {
      resultVersion: "agng-device-key-ceremony-confirmation-v1",
      ceremonyId,
      operationId,
      authorizationId,
      authorizationReceiptSha256: receipt.receiptSha256,
      ceremonyKind: "re_pair",
      deviceId: memberId,
      priorKeyVersion: 1,
      activeKeyVersion: 2,
      priorPublicKeySha256,
      activePublicKeySha256: newPublicKeySha256,
      ownerConfirmationSha256,
      expectedDeviceRowVersion: 8,
      deviceRowVersion: 9,
      outcome: "activated",
      activatedAt: "2026-07-16T16:02:01.000Z",
      requiresSessionRefresh: true,
    },
  };
}

class FakeIdentity implements IdentityAdapter {
  identity: VerifiedIdentity | null = {
    subject: "identity-subject-a",
    roles: ["member"],
    identityConfirmed: true,
  };
  rejectOrigin = false;

  async getVerifiedIdentity(): Promise<VerifiedIdentity | null> {
    return this.identity;
  }

  verifyRequestOrigin(): void {
    if (this.rejectOrigin) throw new Error("origin mismatch");
  }
}

class FakeControlPlane implements MemberControlPlaneAdapter {
  member: VerifiedMemberContext | null = {
    internalMemberId: memberId,
    accountStatus: "active",
    identityConfirmed: true,
    currentPolicyAccepted: true,
  };
  pairingOperator = false;
  lastMutationMemberId: string | undefined;
  mutateCalls = 0;
  registrationCalls = 0;
  pairingProofCalls = 0;
  pairingAuthorizationCalls = 0;
  deviceKeyOperatorAssertions: Array<{
    identitySubject: string;
    selector: { commandId?: string; ceremonyId?: string; deviceId?: string };
  }> = [];
  uploadReservations = 0;
  pairingResult: PairingConfirmationResult | undefined;
  initialPairingResolution: InitialPairingResolutionResult | undefined;
  initialPairingResolutionInputs: Array<{
    identitySubject: string;
    query: InitialPairingResolutionQuery;
  }> = [];
  deviceKeyCeremonyFixture: ReturnType<typeof deviceKeyCeremonyFixture> | undefined;
  deviceKeyAuthorizationInputs: Array<{ identitySubject: string; commandId: string }> = [];
  deviceRepairAuthorityInputs: Array<{
    identitySubject: string;
    request: DeviceRepairAuthorityRequest;
  }> = [];
  deviceKeyEnrollmentInputs: Array<{
    identitySubject: string;
    enrollment: DeviceKeyCeremonyEnrollment;
  }> = [];
  deviceKeyProofInputs: Array<{
    identitySubject: string;
    challenge: DeviceKeyCeremonyChallenge;
    proof: DeviceKeyCeremonyProof;
  }> = [];
  deviceKeyRecoveryInputs: Array<{
    identitySubject: string;
    query: DeviceKeyCeremonyConfirmationQuery;
  }> = [];
  deviceKeyPreProofResolutionInputs: Array<{
    identitySubject: string;
    query: DeviceKeyCeremonyPreProofResolutionQuery;
  }> = [];
  deviceKeyCeremonyFinalized = false;
  mutationEnvelopes: Array<
    Exclude<MemberMutationEnvelope, { operation: "initiate_upload" | "complete_upload" }>
  > = [];
  lastProfileMutation: MemberProfileMutation | undefined;
  lastArtifactDetailMemberId: string | undefined;
  uploadFinalization:
    | {
        uploadId: string;
        actualBytes: number;
        actualSha256: string;
        detectedMediaType: string;
        safeValidationCode: string;
      }
    | undefined;

  async getSafeHealth() {
    return { ready: true as const, controlPlane: "restricted_postgres_routines" as const };
  }

  async getPublicStationStatus() {
    return {
      projectionVersion: "agng-station-status-v1" as const,
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      availability: "offline" as const,
      publicMessage: "Owner station offline · processing will resume when available",
      buildIdentity: "build-identity-0001",
      queueSummary: { queued: 1, leased: 0, running: 0, deliveryPending: 0 },
      capacity: "paused" as const,
      updatedAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async resolveMember(): Promise<VerifiedMemberContext | null> {
    return this.member;
  }

  async registerPendingMember(): Promise<VerifiedMemberContext> {
    this.registrationCalls += 1;
    return {
      internalMemberId: memberId,
      accountStatus: "pending_owner_approval",
      identityConfirmed: true,
      currentPolicyAccepted: false,
    };
  }

  async getMemberWorkspace() {
    return {
      projectionVersion: "agng-member-workspace-v1" as const,
      accountStatus: this.member?.accountStatus ?? "pending_owner_approval",
      currentPolicyAccepted: this.member?.currentPolicyAccepted ?? false,
      profile: { displayName: "Member", locale: "en-US", timezone: "UTC" },
      settings: {
        conversationProjectionEnabled: false,
        memoryEnabled: false,
        defaultRetentionDays: 30,
      },
      updatedAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async getMemberProfile() {
    return {
      projectionVersion: "agng-member-profile-v1" as const,
      displayName: "Member",
      locale: "en-US",
      timezone: "UTC",
      rowVersion: 1,
      updatedAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async getMemberProcessingProfile() {
    return null;
  }

  async listMemberMemories() {
    return { projectionVersion: "agng-memory-list-v1" as const, memories: [] };
  }

  async listMemberUploads() {
    return { projectionVersion: "agng-upload-list-v1" as const, uploads: [] };
  }

  async getMemberJob(_internalMemberId: string, jobId: string) {
    return {
      projectionVersion: "agng-job-v1" as const,
      jobId,
      state: "queued_cloud" as const,
      eventSequence: 1,
      safeStatusMessage: "Waiting for the owner station.",
      retryable: false,
      rowVersion: 1,
      updatedAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async listMemberJobs() {
    return { projectionVersion: "agng-job-list-v1" as const, jobs: [] };
  }

  async getMemberArtifact(_internalMemberId: string, artifactId: string) {
    return {
      projectionVersion: "agng-artifact-v1" as const,
      artifactId,
      jobId: resourceId,
      type: "summary" as const,
      displayName: "Result",
      sha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      bytes: 14,
      canonicalCopy: "local_owner_station" as const,
      cloudProjectionState: "available" as const,
      pinned: false,
      rowVersion: 1,
      retainedUntil: "2026-08-16T16:00:00.000Z",
      createdAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async getMemberArtifactDetail(internalMemberId: string, artifactId: string) {
    this.lastArtifactDetailMemberId = internalMemberId;
    return {
      projectionVersion: "agng-member-artifact-detail-v1" as const,
      artifactId,
      jobId: resourceId,
      type: "summary" as const,
      displayName: "Result",
      sha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      bytes: 14,
      cloudProjectionState: "available" as const,
      pinned: false,
      retainedUntil: "2026-08-16T16:00:00.000Z",
      rowVersion: 1,
      createdAt: "2026-07-16T16:00:00.000Z",
      citations: [],
      provenance: {
        processingProfileId: resourceId,
        processingProfileVersion: 1,
        processingProfileChecksum: "a".repeat(64),
        sourceCount: 1,
      },
    };
  }

  async listMemberArtifacts() {
    return { projectionVersion: "agng-artifact-list-v1" as const, artifacts: [] };
  }

  async reserveMemberUpload(
    _internalMemberId: string,
    envelope: Extract<MemberMutationEnvelope, { operation: "initiate_upload" }>,
  ) {
    this.uploadReservations += 1;
    return {
      uploadId: envelope.uploadId,
      created: true,
      rowVersion: 1,
      authorization: {
        opaqueObjectKey: `${memberId}/${envelope.uploadId}/source.txt`,
        contentType: "text/plain" as const,
        maximumBytes: envelope.declaredBytes,
        reservationExpiresAt: "2099-01-01T00:00:00.000Z",
      },
    };
  }

  async mutateMember(
    internalMemberId: string,
    _envelope: Exclude<
      MemberMutationEnvelope,
      { operation: "initiate_upload" | "complete_upload" }
    >,
  ): Promise<Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>> {
    this.lastMutationMemberId = internalMemberId;
    this.mutationEnvelopes.push(_envelope);
    this.mutateCalls += 1;
    if (_envelope.operation === "request_account_deletion") {
      return { operation: "request_account_deletion", deletionId: resourceId, created: true };
    }
    if (_envelope.operation === "cancel_job") {
      return {
        operation: "cancel_job",
        jobId: _envelope.jobId,
        state: "cancel_requested",
        rowVersion: _envelope.expectedRowVersion + 1,
      };
    }
    if (_envelope.operation === "submit_job") {
      return { operation: "submit_job", jobId: resourceId, created: true };
    }
    if (_envelope.operation === "accept_policies") {
      return { operation: "accept_policies", currentPolicyAccepted: true, rowVersion: 1 };
    }
    switch (_envelope.operation) {
      case "save_named_memory":
        return { operation: "save_named_memory", memoryId: _envelope.memoryId, rowVersion: 1 };
      case "forget_named_memory":
        return { operation: "forget_named_memory", memoryId: _envelope.memoryId, rowVersion: 1 };
      case "pin_artifact":
        return {
          operation: "pin_artifact",
          artifactId: _envelope.artifactId,
          pinned: true,
          state: "available",
          rowVersion: _envelope.expectedRowVersion + 1,
        };
      case "unpin_artifact":
        return {
          operation: "unpin_artifact",
          artifactId: _envelope.artifactId,
          pinned: false,
          state: "available",
          rowVersion: _envelope.expectedRowVersion + 1,
        };
      case "request_artifact_deletion":
        return {
          operation: "request_artifact_deletion",
          artifactId: _envelope.artifactId,
          state: "deleting",
          rowVersion: _envelope.expectedRowVersion + 1,
        };
    }
  }

  async mutateMemberProfile(internalMemberId: string, _mutation: MemberProfileMutation) {
    this.lastMutationMemberId = internalMemberId;
    this.lastProfileMutation = _mutation;
    return {
      projectionVersion: "agng-member-profile-v1" as const,
      displayName: _mutation.displayName,
      locale: _mutation.locale,
      timezone: _mutation.timezone,
      rowVersion: _mutation.expectedRowVersion + 1,
      updatedAt: "2026-07-16T16:00:00.000Z",
    };
  }

  async authorizePendingUploadValidation() {
    return {
      authorizationVersion: "agng-upload-validation-authorization-v1" as const,
      uploadId: resourceId,
      opaqueObjectKey: `${memberId}/${resourceId}/source`,
      expectedBytes: 14,
      expectedSha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      declaredMediaType: "text/plain",
      rowVersion: 1,
      expiresAt: "2099-01-01T00:00:00.000Z",
    };
  }

  async finalizeMemberUpload(
    _internalMemberId: string,
    input: {
      envelope: Extract<MemberMutationEnvelope, { operation: "complete_upload" }>;
      actualBytes: number;
      actualSha256: string;
      detectedMediaType: string;
      safeValidationCode: string;
    },
  ) {
    this.uploadFinalization = {
      uploadId: input.envelope.uploadId,
      actualBytes: input.actualBytes,
      actualSha256: input.actualSha256,
      detectedMediaType: input.detectedMediaType,
      safeValidationCode: input.safeValidationCode,
    };
    return {
      operation: "complete_upload" as const,
      uploadId: input.envelope.uploadId,
      state:
        input.safeValidationCode === "upload_validated"
          ? ("ready" as const)
          : ("quarantined" as const),
      rowVersion: 2,
    };
  }

  async authorizeArtifactDownload() {
    return {
      opaqueObjectKey: "opaque-member/artifact/result",
      contentType: "text/plain" as const,
      displayName: "result.txt",
      sha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      bytes: 14,
    };
  }

  async authorizePairingOperator(): Promise<void> {
    this.pairingAuthorizationCalls += 1;
    if (!this.pairingOperator) {
      throw new GatewayRequestError(
        403,
        "pairing_operator_invalid",
        "pairing_authorization",
        false,
        "The pairing operator record is not active.",
      );
    }
  }

  async assertDeviceKeyCeremonyOperator(
    identitySubject: string,
    selector: { commandId?: string; ceremonyId?: string; deviceId?: string } = {},
  ): Promise<void> {
    this.deviceKeyOperatorAssertions.push({ identitySubject, selector });
    const fixture = this.deviceKeyCeremonyFixture;
    const selectorMismatch =
      (selector.commandId !== undefined && selector.commandId !== fixture?.receipt.commandId) ||
      (selector.ceremonyId !== undefined &&
        selector.ceremonyId !== fixture?.enrollment.ceremonyId) ||
      (selector.deviceId !== undefined && selector.deviceId !== fixture?.enrollment.deviceId);
    if (!this.pairingOperator || identitySubject !== "pairing-subject" || selectorMismatch) {
      throw new GatewayRequestError(
        403,
        "pairing_operator_invalid",
        "pairing_authorization",
        false,
        "The pairing operator record is not authoritative for this device.",
      );
    }
  }

  async stageDeviceRepairAuthority(
    identitySubject: string,
    request: DeviceRepairAuthorityRequest,
  ): Promise<DeviceRepairAuthorityResult> {
    this.deviceRepairAuthorityInputs.push({ identitySubject, request });
    if (!this.deviceKeyCeremonyFixture) throw new Error("unused");
    return this.deviceKeyCeremonyFixture.repairResult;
  }

  async beginPairing(
    _identitySubject: string,
    _enrollment: PairingEnrollment,
  ): Promise<PairingChallenge> {
    throw new Error("unused");
  }

  async confirmPairing(
    _identitySubject: string,
    _challenge: PairingChallenge,
    _proof: PairingProof,
  ): Promise<PairingConfirmationResult> {
    this.pairingProofCalls += 1;
    if (!this.pairingResult) throw new Error("unused");
    return this.pairingResult;
  }

  async resolveInitialPairing(
    identitySubject: string,
    query: InitialPairingResolutionQuery,
  ): Promise<InitialPairingResolutionResult> {
    this.initialPairingResolutionInputs.push({ identitySubject, query });
    if (!this.initialPairingResolution) throw new Error("unused");
    return this.initialPairingResolution;
  }

  async authorizeDeviceKeyCeremony(
    identitySubject: string,
    commandId: string,
  ): Promise<DeviceKeyCeremonyAuthorizationReceipt> {
    this.deviceKeyAuthorizationInputs.push({ identitySubject, commandId });
    if (!this.deviceKeyCeremonyFixture) throw new Error("unused");
    return this.deviceKeyCeremonyFixture.receipt;
  }

  async beginDeviceKeyCeremony(
    identitySubject: string,
    enrollment: DeviceKeyCeremonyEnrollment,
  ): Promise<DeviceKeyCeremonyChallenge> {
    this.deviceKeyEnrollmentInputs.push({ identitySubject, enrollment });
    if (!this.deviceKeyCeremonyFixture) throw new Error("unused");
    return this.deviceKeyCeremonyFixture.challenge;
  }

  async confirmDeviceKeyCeremony(
    identitySubject: string,
    challenge: DeviceKeyCeremonyChallenge,
    proof: DeviceKeyCeremonyProof,
  ): Promise<DeviceKeyCeremonyConfirmation> {
    this.deviceKeyProofInputs.push({ identitySubject, challenge, proof });
    if (!this.deviceKeyCeremonyFixture) throw new Error("unused");
    this.deviceKeyCeremonyFinalized = true;
    return this.deviceKeyCeremonyFixture.confirmation;
  }

  async recoverDeviceKeyCeremonyConfirmation(
    identitySubject: string,
    query: DeviceKeyCeremonyConfirmationQuery,
  ): Promise<DeviceKeyCeremonyRecoveryResult> {
    this.deviceKeyRecoveryInputs.push({ identitySubject, query });
    const fixture = this.deviceKeyCeremonyFixture;
    const pending: DeviceKeyCeremonyRecoveryResult = {
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "pending",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256(query),
    };
    if (
      !fixture ||
      !this.deviceKeyCeremonyFinalized ||
      identitySubject !== "pairing-subject" ||
      query.ceremonyId !== fixture.enrollment.ceremonyId ||
      query.authorizationId !== fixture.enrollment.authorizationId ||
      query.challengeId !== fixture.challenge.challengeId ||
      query.proofSha256 !== sha256Hex(Buffer.from(fixture.proof.signature, "base64url"))
    ) {
      return pending;
    }
    return {
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "confirmed",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256(query),
      confirmation: fixture.confirmation,
    };
  }

  async resolveDeviceKeyCeremonyPreProof(
    identitySubject: string,
    query: DeviceKeyCeremonyPreProofResolutionQuery,
  ): Promise<DeviceKeyCeremonyPreProofResolutionResult> {
    this.deviceKeyPreProofResolutionInputs.push({ identitySubject, query });
    return {
      resultVersion: "agng-device-key-pre-proof-resolution-v1",
      status: "terminal_unconsumed",
      querySha256: deviceKeyCeremonyPreProofResolutionQuerySha256(query),
      terminalStatus: "cancelled",
      terminalAt: "2026-07-16T16:03:00.000Z",
    };
  }
}

class FakeIdentityAdministration implements IdentityAdministrationAdapter {
  consumePairingCalls = 0;
  failNextPairingConsumption = false;

  constructor(private readonly identity: FakeIdentity) {}

  async blockMemberAccess(): Promise<void> {}

  async consumePairingOperatorAccess(identitySubject: string): Promise<void> {
    this.consumePairingCalls += 1;
    if (this.failNextPairingConsumption) {
      this.failNextPairingConsumption = false;
      throw new Error("Identity role update unavailable");
    }
    const current = this.identity.identity;
    if (!current || current.subject !== identitySubject) throw new Error("Identity mismatch");
    this.identity.identity = {
      ...current,
      roles: current.roles.filter((role) => role !== "station_pairer"),
    };
  }

  async deleteMemberIdentity(): Promise<void> {}
}

describe("member gateway", () => {
  let identity: FakeIdentity;
  let controlPlane: FakeControlPlane;
  let runtime: MemberGatewayRuntime;
  let storage: CloudPrivateStorageAdapter;
  let identityAdministration: FakeIdentityAdministration;
  let handler: (request: Request) => Promise<Response>;

  beforeEach(() => {
    identity = new FakeIdentity();
    controlPlane = new FakeControlPlane();
    identityAdministration = new FakeIdentityAdministration(identity);
    storage = {
      async getSafeHealth() {
        return { ready: true, storage: "private_supabase_storage" };
      },
      async createCreateOnlyIngressCapability() {
        return {
          url: `https://project.example.test/storage/v1/object/upload/sign/${memberId}/source?token=opaque`,
          token: "AZaz09_-AZaz09_-AZaz09_-",
          expiresAt: "2099-01-01T00:00:00.000Z",
        };
      },
      async inspectExactPrivateObject() {
        throw new Error("unused");
      },
      async readExactPendingIngressObject() {
        return {
          bytes: new TextEncoder().encode("bounded result"),
          providerContentType: "text/plain",
          detectedMediaType: "text/plain",
        };
      },
      async readExactPrivateObject() {
        return new TextEncoder().encode("bounded result");
      },
      async deleteExactPrivateObjects() {
        throw new Error("unused");
      },
    };
    runtime = {
      identity,
      identityAdministration,
      memberControlPlane: controlPlane,
      storage,
      adapterIdentity: {
        kind: "test",
        identity: "test_identity",
        controlPlane: "test_control_plane",
        storage: "test_storage",
        buildIdentity: "agng-test-build-0001",
      },
    };
    handler = createMemberGatewayHandler(async () => runtime);
  });

  async function sendMutation(body: Record<string, unknown>): Promise<Response> {
    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    return handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify(body),
      }),
    );
  }

  it("serves only a schema-validated privacy-minimized public status anonymously", async () => {
    identity.identity = null;
    const response = await handler(new Request("https://portal.example.test/api/v1/public/status"));
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      availability: "offline",
      publicMessage: expect.stringContaining("processing will resume"),
    });
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("requires a server-verified Identity session for protected reads", async () => {
    identity.identity = null;
    const response = await handler(new Request("https://portal.example.test/api/v1/workspace"));
    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: "identity_required" },
    });
  });

  it("serves strict member-owned artifact detail and rejects query-supplied ownership", async () => {
    const response = await handler(
      new Request(`https://portal.example.test/api/v1/artifacts/${resourceId}/detail`),
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      projectionVersion: "agng-member-artifact-detail-v1",
      artifactId: resourceId,
      provenance: { sourceCount: 1 },
    });
    expect(controlPlane.lastArtifactDetailMemberId).toBe(memberId);

    const forged = await handler(
      new Request(
        `https://portal.example.test/api/v1/artifacts/${resourceId}/detail?memberId=${resourceId}`,
      ),
    );
    expect(forged.status).toBe(400);
  });

  it("serves only bounded member-owned collection and processing-profile projections", async () => {
    for (const [path, key] of [
      ["/api/v1/jobs", "jobs"],
      ["/api/v1/artifacts", "artifacts"],
      ["/api/v1/uploads", "uploads"],
      ["/api/v1/memories", "memories"],
    ] as const) {
      const response = await handler(new Request(`https://portal.example.test${path}`));
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toHaveProperty(key);
    }
    const profile = await handler(
      new Request("https://portal.example.test/api/v1/processing-profile"),
    );
    expect(profile.status).toBe(200);
    await expect(profile.json()).resolves.toBeNull();
  });

  it("registers a confirmed first session as pending, but not an arbitrary protected read", async () => {
    controlPlane.member = null;
    const protectedRead = await handler(
      new Request("https://portal.example.test/api/v1/workspace"),
    );
    expect(protectedRead.status).toBe(403);
    expect(controlPlane.registrationCalls).toBe(0);

    const firstSession = await handler(new Request("https://portal.example.test/api/v1/session"));
    expect(firstSession.status).toBe(200);
    await expect(firstSession.json()).resolves.toMatchObject({
      accountStatus: "pending_owner_approval",
      currentPolicyAccepted: false,
    });
    expect(controlPlane.registrationCalls).toBe(1);
  });

  it("rejects non-GET session methods before JIT member registration", async () => {
    controlPlane.member = null;
    for (const method of ["POST", "HEAD"]) {
      const response = await handler(
        new Request("https://portal.example.test/api/v1/session", { method }),
      );
      expect(response.status).toBe(405);
    }
    expect(controlPlane.registrationCalls).toBe(0);
  });

  it("never registers an unconfirmed Identity subject", async () => {
    controlPlane.member = null;
    identity.identity = {
      subject: "identity-subject-unconfirmed",
      roles: ["member"],
      identityConfirmed: false,
    };
    const response = await handler(new Request("https://portal.example.test/api/v1/session"));
    expect(response.status).toBe(403);
    expect(controlPlane.registrationCalls).toBe(0);
  });

  it("rechecks current control-plane status despite a valid member role", async () => {
    controlPlane.member = { ...controlPlane.member!, accountStatus: "suspended" };
    const response = await handler(new Request("https://portal.example.test/api/v1/workspace"));
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ error: { code: "suspended" } });
  });

  it("issues a bounded double-submit token and rejects mutation without it", async () => {
    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const sessionBody = (await session.json()) as { csrfToken: string };
    expect(session.headers.get("set-cookie")).toContain("Secure");
    expect(session.headers.get("set-cookie")).toContain("HttpOnly");
    expect(session.headers.get("set-cookie")).toContain("SameSite=Strict");
    expect(session.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(sessionBody.csrfToken.length).toBeGreaterThan(32);

    const response = await handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://portal.example.test" },
        body: JSON.stringify({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "request_account_deletion",
          idempotencyKey: "delete-member-0001",
          confirmation: "DELETE_MY_ACCOUNT_AND_DATA",
        }),
      }),
    );
    expect(response.status).toBe(403);
    expect(controlPlane.mutateCalls).toBe(0);
  });

  it("preserves every browser idempotency key through mutation and profile routing", async () => {
    const mutationKeys = [
      "cancel-key-forward-0001",
      "policy-key-forward-0001",
      "forget-key-forward-0001",
      "pin-artifact-forward-0001",
      "unpin-artifact-forward-0001",
      "delete-artifact-forward-0001",
    ];
    const responses = await Promise.all([
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "cancel_job",
        idempotencyKey: mutationKeys[0],
        jobId: resourceId,
        expectedRowVersion: 1,
        reasonCode: "member_requested",
      }),
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "accept_policies",
        idempotencyKey: mutationKeys[1],
        acceptance: {
          privacyVersion: "privacy-v1",
          termsVersion: "terms-v1",
          acceptedAt: "2026-07-16T16:00:00.000Z",
          uploadRightsAffirmed: true,
        },
      }),
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "forget_named_memory",
        idempotencyKey: mutationKeys[2],
        memoryId: resourceId,
        expectedRowVersion: 1,
      }),
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "pin_artifact",
        idempotencyKey: mutationKeys[3],
        artifactId: resourceId,
        expectedRowVersion: 1,
      }),
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "unpin_artifact",
        idempotencyKey: mutationKeys[4],
        artifactId: resourceId,
        expectedRowVersion: 2,
      }),
      sendMutation({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "request_artifact_deletion",
        idempotencyKey: mutationKeys[5],
        artifactId: resourceId,
        expectedRowVersion: 3,
        confirmation: "DELETE_THIS_ARTIFACT",
      }),
    ]);
    expect(responses.map(({ status }) => status)).toEqual([202, 202, 202, 202, 202, 202]);
    expect(
      new Set(controlPlane.mutationEnvelopes.map(({ idempotencyKey }) => idempotencyKey)),
    ).toEqual(new Set(mutationKeys));

    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const profileIdempotencyKey = "7643992c-1451-4418-b5be-9a2277c59ab8";
    const profile = await handler(
      new Request("https://portal.example.test/api/v1/profile", {
        method: "PATCH",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          operation: "update_profile",
          idempotencyKey: profileIdempotencyKey,
          displayName: "Updated member",
          locale: "en-US",
          timezone: "America/Detroit",
          expectedRowVersion: 1,
        }),
      }),
    );
    expect(profile.status).toBe(200);
    expect(controlPlane.lastProfileMutation?.idempotencyKey).toBe(profileIdempotencyKey);
  });

  it("derives member ownership server-side and rejects a forged member identifier", async () => {
    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const forged = await handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "request_account_deletion",
          idempotencyKey: "delete-member-0002",
          confirmation: "DELETE_MY_ACCOUNT_AND_DATA",
          memberId: resourceId,
        }),
      }),
    );
    expect(forged.status).toBe(400);
    expect(controlPlane.mutateCalls).toBe(0);

    const accepted = await handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "request_account_deletion",
          idempotencyKey: "delete-member-0003",
          confirmation: "DELETE_MY_ACCOUNT_AND_DATA",
        }),
      }),
    );
    expect(accepted.status).toBe(202);
    expect(controlPlane.lastMutationMemberId).toBe(memberId);
  });

  it("hashes and finalizes one exact private ingress object before it becomes ready", async () => {
    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const response = await handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "complete_upload",
          idempotencyKey: "complete-upload-0001",
          uploadId: resourceId,
          expectedRowVersion: 1,
        }),
      }),
    );
    expect(response.status).toBe(202);
    await expect(response.json()).resolves.toMatchObject({
      operation: "complete_upload",
      state: "ready",
    });
    expect(controlPlane.uploadFinalization).toMatchObject({
      uploadId: resourceId,
      actualBytes: 14,
      actualSha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      detectedMediaType: "text/plain",
      safeValidationCode: "upload_validated",
    });
  });

  it("rejects an upload reservation without the literal rights affirmation", async () => {
    const response = await sendMutation({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "initiate_upload",
      idempotencyKey: "initiate-without-rights-0001",
      uploadId: resourceId,
      displayName: "bounded-source.txt",
      declaredBytes: 14,
      declaredSha256: "dcf69326b6e243c1ff2e85dc9cb39dd2f3edefb314f7f677a6bc4182f8d7a240",
      declaredMediaType: "text/plain",
      uploadRightsAffirmation: false,
      policyAcceptance: {
        privacyVersion: "privacy-v1",
        termsVersion: "terms-v1",
        acceptedAt: "2026-07-16T16:00:00.000Z",
        uploadRightsAffirmed: false,
      },
    });
    expect(response.status).toBe(400);
    expect(controlPlane.uploadReservations).toBe(0);
  });

  it("quarantines byte-detected active content despite matching provider metadata", async () => {
    vi.spyOn(storage, "readExactPendingIngressObject").mockResolvedValue({
      bytes: new TextEncoder().encode("bounded result"),
      providerContentType: "text/plain",
      detectedMediaType: "text/html",
    });
    const response = await sendMutation({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "complete_upload",
      idempotencyKey: "complete-upload-spoof-0001",
      uploadId: resourceId,
      expectedRowVersion: 1,
    });
    expect(response.status).toBe(202);
    await expect(response.json()).resolves.toMatchObject({ state: "quarantined" });
    expect(controlPlane.uploadFinalization).toMatchObject({
      detectedMediaType: "text/html",
      safeValidationCode: "upload_mismatch",
    });
  });

  it("rejects stale-session policy acceptance after the account becomes suspended", async () => {
    controlPlane.member = { ...controlPlane.member!, accountStatus: "suspended" };
    const response = await sendMutation({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "accept_policies",
      idempotencyKey: "accept-policy-suspended-0001",
      acceptance: {
        privacyVersion: "privacy-v1",
        termsVersion: "terms-v1",
        acceptedAt: "2026-07-16T16:00:00.000Z",
        uploadRightsAffirmed: true,
      },
    });
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ error: { code: "suspended" } });
    expect(controlPlane.mutateCalls).toBe(0);
  });

  it("allows only idempotent deletion, not other stale-session mutations, once deletion is pending", async () => {
    controlPlane.member = { ...controlPlane.member!, accountStatus: "deletion_pending" };
    const denied = await sendMutation({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "cancel_job",
      idempotencyKey: "cancel-after-deletion-0001",
      jobId: resourceId,
      expectedRowVersion: 1,
      reasonCode: "member_requested",
    });
    expect(denied.status).toBe(403);
    await expect(denied.json()).resolves.toMatchObject({ error: { code: "deletion_pending" } });
    expect(controlPlane.mutateCalls).toBe(0);

    const deletion = await sendMutation({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "request_account_deletion",
      idempotencyKey: "repeat-deletion-request-0001",
      confirmation: "DELETE_MY_ACCOUNT_AND_DATA",
    });
    expect(deletion.status).toBe(202);
    expect(controlPlane.mutateCalls).toBe(1);
  });

  it("does not let a pending member create processing work", async () => {
    controlPlane.member = {
      ...controlPlane.member!,
      accountStatus: "pending_owner_approval",
    };
    const session = await handler(new Request("https://portal.example.test/api/v1/session"));
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const response = await handler(
      new Request("https://portal.example.test/api/v1/mutations", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "cancel_job",
          idempotencyKey: "cancel-request-0001",
          jobId: resourceId,
          expectedRowVersion: 1,
          reasonCode: "member_requested",
        }),
      }),
    );
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: "owner_approval_required" },
    });
  });

  it("keeps pairing separate from member authority and rechecks the private operator record", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    const denied = await handler(new Request("https://portal.example.test/api/v1/pairing/session"));
    expect(denied.status).toBe(403);
    controlPlane.pairingOperator = true;
    const allowed = await handler(
      new Request("https://portal.example.test/api/v1/pairing/session"),
    );
    expect(allowed.status).toBe(200);
    await expect(allowed.json()).resolves.toMatchObject({ pairingOperator: true });
  });

  it("rejects the former code-only pairing shortcut before any proof consumption", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    controlPlane.pairingOperator = true;
    const session = await handler(
      new Request("https://portal.example.test/api/v1/pairing/session"),
    );
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const response = await handler(
      new Request("https://portal.example.test/api/v1/pairing/confirm", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          enrollmentId: resourceId,
          oneTimeCode: "AZaz09_-AZaz09_-AZaz09_-",
          localDisplayIdentity: "owner-station",
          identitiesMatch: true,
        }),
      }),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: "pairing_proof_invalid" },
    });
    expect(controlPlane.pairingProofCalls).toBe(0);
  });

  it("recovers the same persisted pairing receipt after DB commit precedes Identity role removal", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    controlPlane.pairingOperator = true;
    const fixture = pairingProofFixture();
    controlPlane.pairingResult = fixture.result;
    const session = await handler(
      new Request("https://portal.example.test/api/v1/pairing/session"),
    );
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const confirmation = () =>
      handler(
        new Request("https://portal.example.test/api/v1/pairing/confirm", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://portal.example.test",
            cookie,
            "x-agng-csrf": csrfToken,
          },
          body: JSON.stringify({
            challenge: fixture.challenge,
            proof: fixture.proof,
            identitiesMatch: true,
          }),
        }),
      );

    identityAdministration.failNextPairingConsumption = true;
    const committedButUnreconciled = await confirmation();
    expect(committedButUnreconciled.status).toBe(503);
    expect(identity.identity.roles).toContain("station_pairer");

    const recovered = await confirmation();
    expect(recovered.status).toBe(200);
    await expect(recovered.json()).resolves.toEqual(fixture.result);
    expect(controlPlane.pairingProofCalls).toBe(2);
    expect(controlPlane.pairingAuthorizationCalls).toBe(1);
    expect(identityAdministration.consumePairingCalls).toBe(2);
    expect(identity.identity.roles).not.toContain("station_pairer");
  });

  it("recovers an exact consumed proof after role removal succeeds but the response is lost", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    controlPlane.pairingOperator = true;
    const fixture = pairingProofFixture();
    controlPlane.pairingResult = fixture.result;
    const session = await handler(
      new Request("https://portal.example.test/api/v1/pairing/session"),
    );
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const confirmation = () =>
      handler(
        new Request("https://portal.example.test/api/v1/pairing/confirm", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://portal.example.test",
            cookie,
            "x-agng-csrf": csrfToken,
          },
          body: JSON.stringify({
            challenge: fixture.challenge,
            proof: fixture.proof,
            identitiesMatch: true,
          }),
        }),
      );

    // The first response is intentionally discarded after the role-removal side effect succeeds.
    expect((await confirmation()).status).toBe(200);
    expect(identity.identity.roles).not.toContain("station_pairer");

    const recovered = await confirmation();
    expect(recovered.status).toBe(200);
    await expect(recovered.json()).resolves.toEqual(fixture.result);
    expect(controlPlane.pairingProofCalls).toBe(2);
    expect(controlPlane.pairingAuthorizationCalls).toBe(1);
    expect(identityAdministration.consumePairingCalls).toBe(2);
  });

  it("resolves or tombstones one exact initial enrollment after pairing-role removal", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: [],
      identityConfirmed: true,
    };
    const fixture = pairingProofFixture();
    const query: InitialPairingResolutionQuery = {
      queryVersion: "agng-initial-pairing-resolution-query-v1",
      action: "cancel",
      requestId: fixture.challenge.enrollmentId,
      enrollmentId: fixture.challenge.enrollmentId,
      deviceId: fixture.proof.deviceId,
      keyVersion: 1,
      publicKeySha256: fixture.proof.publicKeySha256,
    };
    controlPlane.initialPairingResolution = {
      resultVersion: "agng-initial-pairing-resolution-v1",
      outcome: "terminal_unconsumed",
      requestId: query.requestId,
      enrollmentId: query.enrollmentId,
      deviceId: query.deviceId,
      keyVersion: query.keyVersion,
      publicKeySha256: query.publicKeySha256,
      cancellationReceipt: {
        receiptVersion: "agng-initial-pairing-cancellation-v1",
        outcome: "terminal_unconsumed",
        reason: "cancelled_before_consumption",
        requestId: query.requestId,
        enrollmentId: query.enrollmentId,
        deviceId: query.deviceId,
        keyVersion: query.keyVersion,
        publicKeySha256: query.publicKeySha256,
        cancelledAt: "2026-07-16T16:01:00.000Z",
      },
    };

    const session = await handler(
      new Request("https://portal.example.test/api/v1/pairing/recovery-session"),
    );
    expect(session.status).toBe(200);
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const missingCsrf = await handler(
      new Request("https://portal.example.test/api/v1/pairing/resolution", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://portal.example.test" },
        body: JSON.stringify(query),
      }),
    );
    expect(missingCsrf.status).toBe(403);

    const response = await handler(
      new Request("https://portal.example.test/api/v1/pairing/resolution", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
          cookie,
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify(query),
      }),
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual(controlPlane.initialPairingResolution);
    expect(controlPlane.initialPairingResolutionInputs).toEqual([
      { identitySubject: "pairing-subject", query },
    ]);
  });

  it("resolves an exact pre-proof device-key ceremony without accepting a broad selector", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    controlPlane.pairingOperator = true;
    const fixture = deviceKeyCeremonyFixture();
    controlPlane.deviceKeyCeremonyFixture = fixture;
    const query: DeviceKeyCeremonyPreProofResolutionQuery = {
      queryVersion: "agng-device-key-pre-proof-resolution-query-v1",
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      ceremonyId: fixture.enrollment.ceremonyId,
      operationId: fixture.enrollment.operationId,
      authorizationId: fixture.enrollment.authorizationId,
      authorizationReceiptSha256: fixture.enrollment.authorizationReceiptSha256,
      commandId: fixture.receipt.commandId,
      commandSha256: fixture.receipt.commandSha256,
      ceremonyKind: fixture.enrollment.ceremonyKind,
      deviceId: fixture.enrollment.deviceId,
      currentKeyVersion: fixture.enrollment.currentKeyVersion,
      nextKeyVersion: fixture.enrollment.nextKeyVersion,
      priorPublicKeySha256: fixture.enrollment.priorPublicKeySha256,
      newPublicKeySha256: fixture.enrollment.newPublicKeySha256,
      ownerConfirmationSha256: fixture.enrollment.ownerConfirmationSha256,
      expectedDeviceRowVersion: fixture.receipt.expectedDeviceRowVersion,
      enrollmentCodeSha256: sha256Hex(fixture.enrollment.oneTimeCode),
    };
    const session = await handler(
      new Request("https://portal.example.test/api/v1/device-key-ceremony/session"),
    );
    expect(session.status).toBe(200);
    const { csrfToken } = (await session.json()) as { csrfToken: string };
    const cookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const request = (body: unknown) =>
      handler(
        new Request("https://portal.example.test/api/v1/device-key-ceremony/pre-proof-resolution", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://portal.example.test",
            cookie,
            "x-agng-csrf": csrfToken,
          },
          body: JSON.stringify(body),
        }),
      );

    const broad = await request({ query: { ceremonyId: query.ceremonyId }, identitiesMatch: true });
    expect(broad.status).toBe(400);
    expect(controlPlane.deviceKeyPreProofResolutionInputs).toHaveLength(0);

    const response = await request({ query, identitiesMatch: true });
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      resultVersion: "agng-device-key-pre-proof-resolution-v1",
      status: "terminal_unconsumed",
      querySha256: deviceKeyCeremonyPreProofResolutionQuerySha256(query),
      terminalStatus: "cancelled",
      terminalAt: "2026-07-16T16:03:00.000Z",
    });
    expect(controlPlane.deviceKeyPreProofResolutionInputs).toEqual([
      { identitySubject: "pairing-subject", query },
    ]);
    expect(controlPlane.deviceKeyOperatorAssertions).toContainEqual({
      identitySubject: "pairing-subject",
      selector: {
        commandId: query.commandId,
        ceremonyId: query.ceremonyId,
        deviceId: query.deviceId,
      },
    });
  });

  it("binds the device-key ceremony to one owner command and exact proof with safe replay", async () => {
    identity.identity = {
      subject: "pairing-subject",
      roles: ["station_pairer"],
      identityConfirmed: true,
    };
    controlPlane.pairingOperator = true;
    const fixture = deviceKeyCeremonyFixture();
    controlPlane.deviceKeyCeremonyFixture = fixture;
    const session = await handler(
      new Request("https://portal.example.test/api/v1/device-key-ceremony/session"),
    );
    expect(session.status).toBe(200);
    const sessionBody = (await session.json()) as { csrfToken: string };
    let activeCsrfToken = sessionBody.csrfToken;
    let activeCookie = session.headers.get("set-cookie")?.split(";", 1)[0] ?? "";
    const ceremonyRequest = (path: string, body: unknown) =>
      handler(
        new Request(`https://portal.example.test${path}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://portal.example.test",
            cookie: activeCookie,
            "x-agng-csrf": activeCsrfToken,
          },
          body: JSON.stringify(body),
        }),
      );

    const missingCsrf = await handler(
      new Request("https://portal.example.test/api/v1/device-key-ceremony/authorize", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://portal.example.test",
        },
        body: JSON.stringify({ commandId: resourceId, identitiesMatch: true }),
      }),
    );
    expect(missingCsrf.status).toBe(403);

    const forgedAuthorization = await ceremonyRequest("/api/v1/device-key-ceremony/authorize", {
      commandId: resourceId,
      commandSha256: "9".repeat(64),
      identitiesMatch: true,
    });
    expect(forgedAuthorization.status).toBe(400);
    expect(controlPlane.deviceKeyAuthorizationInputs).toHaveLength(0);

    const forgedRepairAuthority = await ceremonyRequest(
      "/api/v1/device-key-ceremony/repair-authority",
      {
        request: { ...fixture.repairRequest, operatorBindingId: resourceId },
        identitiesMatch: true,
      },
    );
    expect(forgedRepairAuthority.status).toBe(400);
    expect(controlPlane.deviceRepairAuthorityInputs).toHaveLength(0);

    const repairAuthority = await ceremonyRequest("/api/v1/device-key-ceremony/repair-authority", {
      request: fixture.repairRequest,
      identitiesMatch: true,
    });
    expect(repairAuthority.status).toBe(201);
    await expect(repairAuthority.json()).resolves.toEqual(fixture.repairResult);
    expect(controlPlane.deviceRepairAuthorityInputs).toEqual([
      { identitySubject: "pairing-subject", request: fixture.repairRequest },
    ]);

    const authorization = await ceremonyRequest("/api/v1/device-key-ceremony/authorize", {
      commandId: resourceId,
      identitiesMatch: true,
    });
    expect(authorization.status).toBe(201);
    await expect(authorization.json()).resolves.toEqual(fixture.receipt);
    expect(controlPlane.deviceKeyAuthorizationInputs).toEqual([
      { identitySubject: "pairing-subject", commandId: resourceId },
    ]);

    const mismatchedIdentity = await ceremonyRequest("/api/v1/device-key-ceremony/challenge", {
      enrollment: fixture.enrollment,
      identitiesMatch: false,
    });
    expect(mismatchedIdentity.status).toBe(400);
    expect(controlPlane.deviceKeyEnrollmentInputs).toHaveLength(0);

    const challenge = await ceremonyRequest("/api/v1/device-key-ceremony/challenge", {
      enrollment: fixture.enrollment,
      identitiesMatch: true,
    });
    expect(challenge.status).toBe(201);
    await expect(challenge.json()).resolves.toEqual(fixture.challenge);

    const recoveryQuery: DeviceKeyCeremonyConfirmationQuery = {
      queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      ceremonyId: fixture.enrollment.ceremonyId,
      operationId: fixture.enrollment.operationId,
      authorizationId: fixture.enrollment.authorizationId,
      authorizationReceiptSha256: fixture.enrollment.authorizationReceiptSha256,
      commandId: fixture.receipt.commandId,
      commandSha256: fixture.receipt.commandSha256,
      ceremonyKind: fixture.enrollment.ceremonyKind,
      deviceId: fixture.enrollment.deviceId,
      currentKeyVersion: fixture.enrollment.currentKeyVersion,
      nextKeyVersion: fixture.enrollment.nextKeyVersion,
      priorPublicKeySha256: fixture.enrollment.priorPublicKeySha256,
      newPublicKeySha256: fixture.enrollment.newPublicKeySha256,
      ownerConfirmationSha256: fixture.enrollment.ownerConfirmationSha256,
      expectedDeviceRowVersion: fixture.receipt.expectedDeviceRowVersion,
      challengeId: fixture.challenge.challengeId,
      challengeSha256: fixture.challenge.challengeSha256,
      proofSha256: sha256Hex(Buffer.from(fixture.proof.signature, "base64url")),
    };
    const broadRecovery = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: { ceremonyId: fixture.enrollment.ceremonyId },
      identitiesMatch: true,
    });
    expect(broadRecovery.status).toBe(400);
    expect(controlPlane.deviceKeyRecoveryInputs).toHaveLength(0);
    const unfinalized = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: recoveryQuery,
      identitiesMatch: true,
    });
    expect(unfinalized.status).toBe(200);
    await expect(unfinalized.json()).resolves.toEqual({
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "pending",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256(recoveryQuery),
    });
    expect(controlPlane.deviceKeyRecoveryInputs).toEqual([
      { identitySubject: "pairing-subject", query: recoveryQuery },
    ]);

    const confirm = () =>
      ceremonyRequest("/api/v1/device-key-ceremony/confirm", {
        challenge: fixture.challenge,
        proof: fixture.proof,
        identitiesMatch: true,
      });
    const confirmed = await confirm();
    expect(confirmed.status).toBe(200);
    await expect(confirmed.json()).resolves.toEqual(fixture.confirmation);
    expect(identity.identity.roles).not.toContain("station_pairer");

    // Once Identity removes the temporary role, confirmation is closed with every other ceremony
    // mutation. A lost final response is recovered only through the exact read-only recovery path.
    const confirmationReplay = await confirm();
    expect(confirmationReplay.status).toBe(403);
    expect(controlPlane.deviceKeyProofInputs).toHaveLength(1);
    const forbiddenAuthorization = await ceremonyRequest("/api/v1/device-key-ceremony/authorize", {
      commandId: resourceId,
      identitiesMatch: true,
    });
    expect(forbiddenAuthorization.status).toBe(403);
    const forbiddenChallenge = await ceremonyRequest("/api/v1/device-key-ceremony/challenge", {
      enrollment: fixture.enrollment,
      identitiesMatch: true,
    });
    expect(forbiddenChallenge.status).toBe(403);

    const recoverySession = await handler(
      new Request("https://portal.example.test/api/v1/device-key-ceremony/recovery-session"),
    );
    expect(recoverySession.status).toBe(200);
    const recoverySessionBody = (await recoverySession.json()) as {
      recoveryOperator: true;
      csrfToken: string;
    };
    expect(recoverySessionBody.recoveryOperator).toBe(true);
    activeCsrfToken = recoverySessionBody.csrfToken;
    activeCookie = recoverySession.headers.get("set-cookie")?.split(";", 1)[0] ?? "";

    const recovered = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: recoveryQuery,
      identitiesMatch: true,
    });
    expect(recovered.status).toBe(200);
    await expect(recovered.json()).resolves.toEqual({
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "confirmed",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256(recoveryQuery),
      confirmation: fixture.confirmation,
    });

    const wrongCeremony = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: { ...recoveryQuery, ceremonyId: "15d42dfb-b5ec-4ad6-8ab9-e2c4385aeca7" },
      identitiesMatch: true,
    });
    expect(wrongCeremony.status).toBe(403);

    const wrongProof = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: { ...recoveryQuery, proofSha256: "f".repeat(64) },
      identitiesMatch: true,
    });
    expect(wrongProof.status).toBe(200);
    await expect(wrongProof.json()).resolves.toEqual({
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "pending",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256({
        ...recoveryQuery,
        proofSha256: "f".repeat(64),
      }),
    });

    identity.identity = {
      subject: "different-authenticated-subject",
      roles: [],
      identityConfirmed: true,
    };
    const wrongSubject = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: recoveryQuery,
      identitiesMatch: true,
    });
    expect(wrongSubject.status).toBe(403);
    const wrongSubjectRecoverySession = await handler(
      new Request("https://portal.example.test/api/v1/device-key-ceremony/recovery-session"),
    );
    expect(wrongSubjectRecoverySession.status).toBe(403);

    identity.identity = {
      subject: "pairing-subject",
      roles: [],
      identityConfirmed: true,
    };
    const recoveryReplay = await ceremonyRequest("/api/v1/device-key-ceremony/recovery", {
      query: recoveryQuery,
      identitiesMatch: true,
    });
    expect(recoveryReplay.status).toBe(200);
    await expect(recoveryReplay.json()).resolves.toEqual({
      resultVersion: "agng-device-key-ceremony-recovery-v1",
      status: "confirmed",
      querySha256: deviceKeyCeremonyRecoveryQuerySha256(recoveryQuery),
      confirmation: fixture.confirmation,
    });

    expect(controlPlane.deviceKeyOperatorAssertions[0]).toEqual({
      identitySubject: "pairing-subject",
      selector: {},
    });
    expect(controlPlane.deviceKeyOperatorAssertions).toContainEqual({
      identitySubject: "pairing-subject",
      selector: {
        commandId: fixture.repairRequest.commandId,
        ceremonyId: fixture.repairRequest.ceremonyId,
        deviceId: fixture.repairRequest.deviceId,
      },
    });
    expect(controlPlane.deviceKeyOperatorAssertions).toContainEqual({
      identitySubject: "different-authenticated-subject",
      selector: {
        commandId: recoveryQuery.commandId,
        ceremonyId: recoveryQuery.ceremonyId,
        deviceId: recoveryQuery.deviceId,
      },
    });
    expect(controlPlane.deviceKeyRecoveryInputs).toContainEqual({
      identitySubject: "pairing-subject",
      query: { ...recoveryQuery, proofSha256: "f".repeat(64) },
    });
    expect(controlPlane.deviceKeyRecoveryInputs.at(-1)).toEqual({
      identitySubject: "pairing-subject",
      query: recoveryQuery,
    });
  });

  it("maps an invalid origin to a safe authorization failure", async () => {
    identity.rejectOrigin = true;
    const response = await handler(
      new Request("https://portal.example.test/api/v1/profile", {
        method: "PATCH",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: "{}",
      }),
    );
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ error: { code: "origin_invalid" } });
  });
});
