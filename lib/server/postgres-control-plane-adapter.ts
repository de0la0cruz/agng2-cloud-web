import {
  AccountStatusSchema,
  ArtifactDownloadAuthorizationSchema,
  ArtifactTypeSchema,
  JobStateSchema,
  MemberMutationResultSchema,
  MemberArtifactDetailProjectionSchema,
  MemberProfileProjectionSchema,
  MemberWorkspaceProjectionSchema,
  PairingChallengeSchema,
  PairingConfirmationResultSchema,
  PairingEnrollmentSchema,
  PairingProofSchema,
  InitialPairingResolutionQuerySchema,
  InitialPairingResolutionResultSchema,
  DeviceKeyCeremonyAuthorizationReceiptSchema,
  DeviceKeyCeremonyEnrollmentSchema,
  DeviceKeyCeremonyChallengeSchema,
  DeviceKeyCeremonyProofSchema,
  DeviceKeyCeremonyConfirmationSchema,
  DeviceKeyCeremonyConfirmationQuerySchema,
  DeviceKeyCeremonyPreProofResolutionQuerySchema,
  DeviceKeyCeremonyPreProofResolutionResultSchema,
  DeviceKeyCeremonyRecoveryResultSchema,
  DeviceRepairAuthorityRequestSchema,
  DeviceRepairAuthorityResultSchema,
  PendingUploadValidationAuthorizationSchema,
  PublicArtifactProjectionSchema,
  PublicJobProjectionSchema,
  PublicMemoryProjectionSchema,
  StationStatusProjectionSchema,
  canonicalizeJson,
  sha256Hex,
  type ArtifactDownloadAuthorization as DatabaseArtifactDownloadAuthorization,
  type JsonValue,
  type MemberMutationEnvelope,
  type MemberMutationResult,
  type PairingChallenge,
  type PairingConfirmationResult,
  type PairingEnrollment,
  type PairingProof,
  type InitialPairingResolutionQuery,
  type InitialPairingResolutionResult,
} from "@agng/cloud-contracts";
import type {
  CloudPortalDatabase,
  MemberArtifactProjectionRow,
  MemberJobProjectionRow,
  MemberMemoryProjectionRow,
} from "@agng/cloud-db/runtime";
import { z } from "zod";

import type {
  ArtifactDownloadAuthorization,
  MemberControlPlaneAdapter,
  MemberArtifactListProjection,
  MemberJobListProjection,
  MemberUploadListProjection,
  MemberMemoryListProjection,
  MemberProfileMutation,
  VerifiedMemberContext,
} from "./portal-adapters";

const IngressMediaTypeSchema = z.enum([
  "application/json",
  "application/pdf",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "text/csv",
  "text/markdown",
  "text/plain",
]);

function requestSha256(value: unknown): string {
  return sha256Hex(canonicalizeJson(value as JsonValue));
}

function safeJobMessage(state: string): string {
  switch (state) {
    case "queued_cloud":
      return "Waiting for the owner station.";
    case "leased":
    case "importing_local":
      return "The owner station is accepting this request.";
    case "accepted_local":
    case "running_local":
      return "Processing on the owner station.";
    case "result_pending_delivery":
      return "The result is awaiting bounded delivery.";
    case "completed":
      return "Completed.";
    case "cancel_requested":
      return "Cancellation requested.";
    case "cancelled":
      return "Cancelled.";
    case "failed_retryable":
      return "The request can be retried safely.";
    case "failed_terminal":
      return "The request could not be completed.";
    case "expired":
      return "The request expired before completion.";
    case "quarantined":
      return "The request is quarantined for owner review.";
    case "suspended":
      return "The request is suspended.";
    case "deleting":
    case "deleted":
      return "The request is being removed.";
    default:
      return "The request is awaiting a safe status update.";
  }
}

function projectJob(row: MemberJobProjectionRow) {
  const state = JobStateSchema.parse(row.state);
  return PublicJobProjectionSchema.parse({
    projectionVersion: "agng-job-v1",
    jobId: row.jobId,
    state,
    eventSequence: Number(row.eventSequence),
    safeStatusMessage: safeJobMessage(state),
    retryable: row.retryable,
    rowVersion: Number(row.rowVersion),
    ...(row.expiresAt ? { expiresAt: new Date(row.expiresAt).toISOString() } : {}),
    updatedAt: new Date(row.updatedAt).toISOString(),
  });
}

function projectArtifact(row: MemberArtifactProjectionRow) {
  const type = ArtifactTypeSchema.parse(row.artifactType);
  const cloudProjectionState =
    row.state === "available"
      ? "available"
      : row.state === "deleted"
        ? "deleted"
        : "pending_deletion";
  return PublicArtifactProjectionSchema.parse({
    projectionVersion: "agng-artifact-v1",
    artifactId: row.artifactId,
    jobId: row.jobId,
    type,
    displayName: `${type.replaceAll("_", " ")} result`,
    sha256: row.sha256,
    bytes: Number(row.byteCount),
    canonicalCopy: "local_owner_station",
    cloudProjectionState,
    pinned: row.pinned,
    rowVersion: Number(row.rowVersion),
    ...(row.retainedUntil ? { retainedUntil: new Date(row.retainedUntil).toISOString() } : {}),
    createdAt: new Date(row.createdAt).toISOString(),
  });
}

function projectMemory(row: MemberMemoryProjectionRow) {
  return PublicMemoryProjectionSchema.parse({
    projectionVersion: "agng-memory-v1",
    memoryId: row.memoryId,
    ...(row.artifactId ? { artifactId: row.artifactId } : {}),
    displayName: row.displayName,
    state: row.state,
    savedAt: new Date(row.savedAt).toISOString(),
    ...(row.forgottenAt ? { forgottenAt: new Date(row.forgottenAt).toISOString() } : {}),
    rowVersion: Number(row.rowVersion),
  });
}

function downloadAuthorization(
  authorization: DatabaseArtifactDownloadAuthorization,
): ArtifactDownloadAuthorization {
  const parsed = ArtifactDownloadAuthorizationSchema.parse(authorization);
  if (Date.parse(parsed.expiresAt) <= Date.now()) throw new Error("Artifact authorization expired");
  return {
    opaqueObjectKey: parsed.opaqueObjectKey,
    contentType: parsed.mediaType,
    displayName: `artifact-${parsed.artifactId}.${parsed.mediaType === "application/json" ? "json" : "md"}`,
    sha256: parsed.sha256,
    bytes: parsed.bytes,
  };
}

export class PostgresMemberControlPlaneAdapter implements MemberControlPlaneAdapter {
  readonly #portal: CloudPortalDatabase;

  constructor(portal: CloudPortalDatabase) {
    this.#portal = portal;
  }

  async getSafeHealth() {
    // This fixed lookup exercises the restricted role without creating or exposing a member.
    await this.#portal.resolveIdentitySubject("agng-cloud-health-subject-not-a-member");
    return { ready: true as const, controlPlane: "restricted_postgres_routines" as const };
  }

  async getPublicStationStatus() {
    return StationStatusProjectionSchema.parse(await this.#portal.getPublicStationStatus());
  }

  async resolveMember(identitySubject: string): Promise<VerifiedMemberContext | null> {
    const identity = await this.#portal.resolveIdentitySubject(identitySubject);
    if (!identity) return null;
    const workspace = await this.getMemberWorkspace(identity.memberId);
    return {
      internalMemberId: identity.memberId,
      accountStatus: AccountStatusSchema.parse(identity.accountStatus),
      identityConfirmed: true,
      currentPolicyAccepted: workspace.currentPolicyAccepted,
    };
  }

  async registerPendingMember(identitySubject: string): Promise<VerifiedMemberContext> {
    const digest = sha256Hex(identitySubject);
    const registered = await this.#portal.registerIdentitySubject(identitySubject, digest);
    const resolved = await this.resolveMember(identitySubject);
    if (!resolved || resolved.internalMemberId !== registered.memberId) {
      throw new Error("Identity registration did not resolve to the created member");
    }
    return resolved;
  }

  async getMemberWorkspace(internalMemberId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_workspace",
    });
    if (result.kind !== "get_workspace") throw new Error("Workspace result mismatch");
    return MemberWorkspaceProjectionSchema.parse(result.workspace);
  }

  async getMemberProfile(internalMemberId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_profile",
    });
    if (result.kind !== "get_profile") throw new Error("Profile result mismatch");
    return MemberProfileProjectionSchema.parse(result.profile);
  }

  async getMemberProcessingProfile(internalMemberId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_processing_profile",
    });
    if (result.kind !== "get_processing_profile") {
      throw new Error("Processing profile result mismatch");
    }
    return result.profile;
  }

  async getMemberJob(internalMemberId: string, jobId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_job",
      jobId,
    });
    if (result.kind !== "get_job" || !result.row) throw new Error("Member job unavailable");
    return projectJob(result.row);
  }

  async listMemberJobs(internalMemberId: string): Promise<MemberJobListProjection> {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "list_jobs",
      limit: 50,
    });
    if (result.kind !== "list_jobs") throw new Error("Job list result mismatch");
    return {
      projectionVersion: "agng-job-list-v1",
      jobs: result.rows.map(projectJob),
    };
  }

  async getMemberArtifact(internalMemberId: string, artifactId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_artifact",
      artifactId,
    });
    if (result.kind !== "get_artifact" || !result.row) {
      throw new Error("Member artifact unavailable");
    }
    return projectArtifact(result.row);
  }

  async getMemberArtifactDetail(internalMemberId: string, artifactId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_artifact_detail",
      artifactId,
    });
    if (result.kind !== "get_artifact_detail" || !result.detail) {
      throw new Error("Member artifact detail unavailable");
    }
    return MemberArtifactDetailProjectionSchema.parse(result.detail);
  }

  async listMemberArtifacts(internalMemberId: string): Promise<MemberArtifactListProjection> {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "list_artifacts",
      limit: 50,
    });
    if (result.kind !== "list_artifacts") throw new Error("Artifact list result mismatch");
    return {
      projectionVersion: "agng-artifact-list-v1",
      artifacts: result.rows.map(projectArtifact),
    };
  }

  async listMemberMemories(internalMemberId: string): Promise<MemberMemoryListProjection> {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "list_memories",
      limit: 100,
    });
    if (result.kind !== "list_memories") throw new Error("Memory result mismatch");
    return {
      projectionVersion: "agng-memory-list-v1",
      memories: result.rows.map(projectMemory),
    };
  }

  async listMemberUploads(internalMemberId: string): Promise<MemberUploadListProjection> {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "list_uploads",
      limit: 50,
    });
    if (result.kind !== "list_uploads") throw new Error("Upload list result mismatch");
    return {
      projectionVersion: "agng-upload-list-v1",
      uploads: result.rows,
    };
  }

  async reserveMemberUpload(
    internalMemberId: string,
    candidate: Extract<MemberMutationEnvelope, { operation: "initiate_upload" }>,
  ) {
    const contentType = IngressMediaTypeSchema.parse(candidate.declaredMediaType);
    const opaqueObjectKey = `${internalMemberId}/${candidate.uploadId}/source`;
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "reserve_upload",
      uploadId: candidate.uploadId,
      idempotencyKey: candidate.idempotencyKey,
      requestSha256: requestSha256(candidate),
      storageObjectKey: opaqueObjectKey,
      displayName: candidate.displayName,
      declaredMediaType: contentType,
      declaredBytes: candidate.declaredBytes,
      expectedSha256: candidate.declaredSha256,
      uploadRightsAffirmation: candidate.uploadRightsAffirmation,
      // Supabase signed-upload bearers are provider-fixed at two hours. This barrier is distinct
      // from the shorter application reservation and prevents deletion from racing a live bearer.
      providerCapabilityLifetimeSeconds: 7_200,
    });
    if (result.kind !== "reserve_upload" || result.uploadId !== candidate.uploadId) {
      throw new Error("Upload reservation result mismatch");
    }
    return {
      uploadId: result.uploadId,
      created: result.created,
      rowVersion: result.rowVersion,
      authorization: {
        opaqueObjectKey: result.storageObjectKey,
        contentType: IngressMediaTypeSchema.parse(result.declaredMediaType),
        // This is the complete provider-enforceable bearer ceiling, not the member declaration.
        // Validation remains bound to the exact declared bytes and digest after provider readback.
        maximumBytes: result.providerCapabilityMaximumBytes,
        reservationExpiresAt: result.retentionExpiresAt,
      },
    };
  }

  async authorizePendingUploadValidation(internalMemberId: string, uploadId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "get_pending_upload_validation",
      uploadId,
    });
    if (result.kind !== "get_pending_upload_validation") {
      throw new Error("Upload validation authorization mismatch");
    }
    return PendingUploadValidationAuthorizationSchema.parse(result.authorization);
  }

  async finalizeMemberUpload(
    internalMemberId: string,
    input: {
      envelope: Extract<MemberMutationEnvelope, { operation: "complete_upload" }>;
      actualBytes: number;
      actualSha256: string;
      detectedMediaType: string;
      safeValidationCode: string;
    },
  ) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "finalize_upload",
      uploadId: input.envelope.uploadId,
      idempotencyKey: input.envelope.idempotencyKey,
      requestSha256: requestSha256(input.envelope),
      expectedRowVersion: input.envelope.expectedRowVersion,
      actualBytes: input.actualBytes,
      actualSha256: input.actualSha256,
      detectedMediaType: input.detectedMediaType,
      safeValidationCode: input.safeValidationCode,
    });
    if (result.kind !== "finalize_upload" || result.uploadId !== input.envelope.uploadId) {
      throw new Error("Upload finalization result mismatch");
    }
    return MemberMutationResultSchema.parse({
      operation: "complete_upload",
      uploadId: result.uploadId,
      state: result.state,
      rowVersion: result.rowVersion,
    }) as Extract<MemberMutationResult, { operation: "complete_upload" }>;
  }

  async mutateMember(
    internalMemberId: string,
    envelope: Exclude<MemberMutationEnvelope, { operation: "initiate_upload" | "complete_upload" }>,
  ): Promise<Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>> {
    const digest = requestSha256(envelope);
    switch (envelope.operation) {
      case "cancel_job": {
        const command = {
          kind: "cancel_job",
          jobId: envelope.jobId,
          expectedRowVersion: envelope.expectedRowVersion,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        } as const;
        const result = await this.#portal.executeMemberCommand(internalMemberId, command);
        if (result.kind !== "cancel_job") throw new Error("Cancellation result mismatch");
        return MemberMutationResultSchema.parse({
          operation: "cancel_job",
          jobId: result.jobId,
          state: result.status,
          rowVersion: result.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "request_account_deletion": {
        const result = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: "request_account_deletion",
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        });
        if (result.kind !== "request_account_deletion") {
          throw new Error("Deletion result mismatch");
        }
        return MemberMutationResultSchema.parse({
          operation: "request_account_deletion",
          deletionId: result.deletionRequestId,
          created: result.created,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "accept_policies": {
        const command = {
          kind: "accept_policies",
          privacyVersion: envelope.acceptance.privacyVersion,
          termsVersion: envelope.acceptance.termsVersion,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        } as const;
        const result = await this.#portal.executeMemberCommand(internalMemberId, command);
        if (result.kind !== "accept_policies") throw new Error("Policy result mismatch");
        return MemberMutationResultSchema.parse({
          operation: "accept_policies",
          currentPolicyAccepted: true,
          rowVersion: result.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "save_named_memory": {
        const result = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: "save_memory",
          memoryId: envelope.memoryId,
          artifactId: envelope.artifactId,
          displayName: envelope.displayName,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        });
        if (result.kind !== "save_memory") throw new Error("Memory save result mismatch");
        const listing = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: "list_memories",
          limit: 100,
        });
        const memory =
          listing.kind === "list_memories"
            ? listing.rows.find((row) => row.memoryId === result.memoryId)
            : undefined;
        if (!memory) throw new Error("Saved memory projection unavailable");
        return MemberMutationResultSchema.parse({
          operation: "save_named_memory",
          memoryId: result.memoryId,
          rowVersion: memory.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "forget_named_memory": {
        const command = {
          kind: "forget_memory",
          memoryId: envelope.memoryId,
          expectedRowVersion: envelope.expectedRowVersion,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        } as const;
        const result = await this.#portal.executeMemberCommand(internalMemberId, command);
        if (result.kind !== "forget_memory") throw new Error("Memory forget result mismatch");
        return MemberMutationResultSchema.parse({
          operation: "forget_named_memory",
          memoryId: result.memoryId,
          rowVersion: result.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "pin_artifact":
      case "unpin_artifact": {
        const result = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: envelope.operation,
          artifactId: envelope.artifactId,
          expectedRowVersion: envelope.expectedRowVersion,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        });
        if (result.kind !== envelope.operation) {
          throw new Error("Artifact pin result mismatch");
        }
        return MemberMutationResultSchema.parse({
          operation: envelope.operation,
          artifactId: result.artifactId,
          pinned: result.pinned,
          state: result.state,
          rowVersion: result.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "request_artifact_deletion": {
        const result = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: "request_artifact_deletion",
          artifactId: envelope.artifactId,
          expectedRowVersion: envelope.expectedRowVersion,
          idempotencyKey: envelope.idempotencyKey,
          requestSha256: digest,
        });
        if (result.kind !== "request_artifact_deletion") {
          throw new Error("Artifact deletion result mismatch");
        }
        return MemberMutationResultSchema.parse({
          operation: "request_artifact_deletion",
          artifactId: result.artifactId,
          state: result.state,
          rowVersion: result.rowVersion,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
      case "submit_job": {
        const result = await this.#portal.executeMemberCommand(internalMemberId, {
          kind: "submit_job",
          submission: envelope,
          requestSha256: digest,
        });
        if (result.kind !== "submit_job") throw new Error("Job submission result mismatch");
        return MemberMutationResultSchema.parse({
          operation: "submit_job",
          jobId: result.jobId,
          created: result.created,
        }) as Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>;
      }
    }
  }

  async mutateMemberProfile(internalMemberId: string, mutation: MemberProfileMutation) {
    const command = {
      kind: "update_profile",
      displayName: mutation.displayName,
      locale: mutation.locale,
      timezone: mutation.timezone,
      expectedRowVersion: mutation.expectedRowVersion,
      idempotencyKey: mutation.idempotencyKey,
      requestSha256: requestSha256(mutation),
    } as const;
    const result = await this.#portal.executeMemberCommand(internalMemberId, command);
    if (result.kind !== "update_profile") throw new Error("Profile result mismatch");
    return MemberProfileProjectionSchema.parse(result.profile);
  }

  async authorizeArtifactDownload(internalMemberId: string, artifactId: string) {
    const result = await this.#portal.executeMemberCommand(internalMemberId, {
      kind: "authorize_artifact_download",
      artifactId,
    });
    if (result.kind !== "authorize_artifact_download") {
      throw new Error("Artifact authorization result mismatch");
    }
    return downloadAuthorization(result.authorization);
  }

  async authorizePairingOperator(
    identitySubject: string,
    verifiedRole: "station_pairer",
  ): Promise<void> {
    const subjectSha256 = sha256Hex(identitySubject);
    await this.#portal.bindPairingOperator({
      subject: identitySubject,
      subjectSha256,
      verifiedRole,
      authorizationSha256: requestSha256({
        authorizationVersion: "agng-pairing-operator-authorization-v1",
        subjectSha256,
        verifiedRole,
      }),
    });
  }

  async assertDeviceKeyCeremonyOperator(
    identitySubject: string,
    selector: { commandId?: string; ceremonyId?: string; deviceId?: string } = {},
  ): Promise<void> {
    await this.#portal.assertDeviceKeyCeremonyOperator({
      subjectSha256: sha256Hex(identitySubject),
      ...selector,
    });
  }

  async stageDeviceRepairAuthority(identitySubject: string, candidate: unknown) {
    const request = DeviceRepairAuthorityRequestSchema.parse(candidate);
    return DeviceRepairAuthorityResultSchema.parse(
      await this.#portal.stageDeviceRepairAuthority({
        subjectSha256: sha256Hex(identitySubject),
        request,
      }),
    );
  }

  async beginPairing(identitySubject: string, candidate: PairingEnrollment) {
    const enrollment = PairingEnrollmentSchema.parse(candidate);
    const subjectSha256 = sha256Hex(identitySubject);
    const enrollmentId = await this.#portal.createPairingSession(subjectSha256, enrollment);
    if (enrollmentId !== enrollment.enrollmentId) throw new Error("Pairing enrollment mismatch");
    return PairingChallengeSchema.parse(
      await this.#portal.issuePairingChallenge({
        subjectSha256,
        enrollmentId,
        oneTimeCode: enrollment.oneTimeCode,
        requestSha256: requestSha256(enrollment),
      }),
    );
  }

  async confirmPairing(
    identitySubject: string,
    challengeCandidate: PairingChallenge,
    proofCandidate: PairingProof,
  ): Promise<PairingConfirmationResult> {
    const challenge = PairingChallengeSchema.parse(challengeCandidate);
    const proof = PairingProofSchema.parse(proofCandidate);
    const result = await this.#portal.consumePairingProof({
      subjectSha256: sha256Hex(identitySubject),
      challenge,
      proof,
      requestSha256: requestSha256(proof),
    });
    if (result.deviceId !== proof.deviceId || result.keyVersion !== proof.keyVersion) {
      throw new Error("Pairing proof result mismatch");
    }
    return PairingConfirmationResultSchema.parse({
      resultVersion: "agng-pairing-confirmation-v1",
      deviceId: result.deviceId,
      keyVersion: result.keyVersion,
      publicKeySha256: proof.publicKeySha256,
      status: "active",
      pairedAt: result.pairedAt,
      requiresSessionRefresh: true,
    });
  }

  async resolveInitialPairing(
    identitySubject: string,
    candidate: InitialPairingResolutionQuery,
  ): Promise<InitialPairingResolutionResult> {
    const query = InitialPairingResolutionQuerySchema.parse(candidate);
    return InitialPairingResolutionResultSchema.parse(
      await this.#portal.resolveInitialPairing({
        subjectSha256: sha256Hex(identitySubject),
        query,
      }),
    );
  }

  async authorizeDeviceKeyCeremony(identitySubject: string, commandId: string) {
    return DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
      await this.#portal.authorizeDeviceKeyCeremony({
        subjectSha256: sha256Hex(identitySubject),
        commandId,
      }),
    );
  }

  async beginDeviceKeyCeremony(identitySubject: string, candidate: unknown) {
    const enrollment = DeviceKeyCeremonyEnrollmentSchema.parse(candidate);
    const subjectSha256 = sha256Hex(identitySubject);
    const ceremonyId = await this.#portal.createDeviceKeyCeremonySession({
      subjectSha256,
      enrollment,
    });
    if (ceremonyId !== enrollment.ceremonyId) {
      throw new Error("Device-key ceremony session mismatch");
    }
    return DeviceKeyCeremonyChallengeSchema.parse(
      await this.#portal.issueDeviceKeyCeremonyChallenge({
        subjectSha256,
        enrollment,
        requestSha256: requestSha256(enrollment),
      }),
    );
  }

  async confirmDeviceKeyCeremony(
    identitySubject: string,
    challengeCandidate: unknown,
    proofCandidate: unknown,
  ) {
    const challenge = DeviceKeyCeremonyChallengeSchema.parse(challengeCandidate);
    const proof = DeviceKeyCeremonyProofSchema.parse(proofCandidate);
    return DeviceKeyCeremonyConfirmationSchema.parse(
      await this.#portal.confirmDeviceKeyCeremony({
        subjectSha256: sha256Hex(identitySubject),
        challenge,
        proof,
        requestSha256: requestSha256(proof),
      }),
    );
  }

  async recoverDeviceKeyCeremonyConfirmation(identitySubject: string, candidate: unknown) {
    const query = DeviceKeyCeremonyConfirmationQuerySchema.parse(candidate);
    const result = await this.#portal.recoverDeviceKeyCeremonyConfirmation({
      subjectSha256: sha256Hex(identitySubject),
      query,
    });
    return DeviceKeyCeremonyRecoveryResultSchema.parse(result);
  }

  async resolveDeviceKeyCeremonyPreProof(identitySubject: string, candidate: unknown) {
    const query = DeviceKeyCeremonyPreProofResolutionQuerySchema.parse(candidate);
    return DeviceKeyCeremonyPreProofResolutionResultSchema.parse(
      await this.#portal.resolveDeviceKeyCeremonyPreProof({
        subjectSha256: sha256Hex(identitySubject),
        query,
      }),
    );
  }
}
