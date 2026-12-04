import {
  CLOUD_PROTOCOL_VERSION,
  MemberMutationResultSchema,
  MemberArtifactDetailProjectionSchema,
  MemberProfileProjectionSchema,
  MemberWorkspaceProjectionSchema,
  MemberMutationEnvelopeSchema,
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
  PublicArtifactProjectionSchema,
  PublicJobProjectionSchema,
  PublicMemoryProjectionSchema,
  PublicProcessingProfileProjectionSchema,
  MemberUploadProjectionSchema,
  StationStatusProjectionSchema,
  UuidSchema,
  sha256Hex,
  type JsonValue,
  type MemberMutationEnvelope,
  type MemberMutationResult,
} from "@agng/cloud-contracts";
import { z } from "zod";

import type {
  MemberProfileMutation,
  MemberGatewayRuntime,
  VerifiedIdentity,
  VerifiedMemberContext,
} from "../../../lib/server/portal-adapters";
import { getMemberGatewayRuntime } from "../../../lib/server/portal-adapters";
import {
  GatewayRequestError,
  bytesResponse,
  errorResponse,
  issueCsrfToken,
  jsonResponse,
  readBoundedJson,
  requireNoQuery,
  verifyDoubleSubmitCsrf,
} from "./http";

const MEMBER_BODY_LIMIT_BYTES = 64 * 1024;

const SafeHealthProjectionSchema = z
  .object({
    status: z.literal("ready"),
    protocolVersion: z.string().min(1).max(32),
    buildIdentity: z.string().min(8).max(128),
    adapters: z
      .object({
        identity: z.literal("netlify_identity"),
        controlPlane: z.literal("restricted_postgres_routines"),
        storage: z.literal("private_supabase_storage"),
      })
      .strict(),
  })
  .strict();

const MemberProfileMutationSchema = z
  .object({
    operation: z.literal("update_profile"),
    idempotencyKey: z
      .string()
      .min(16)
      .max(128)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
    displayName: z.string().trim().min(1).max(120),
    locale: z.string().min(2).max(35),
    timezone: z.string().min(1).max(64),
    expectedRowVersion: z.number().int().nonnegative(),
  })
  .strict();

const PairingEnrollmentRequestSchema = z
  .object({
    enrollment: PairingEnrollmentSchema,
    identitiesMatch: z.literal(true),
  })
  .strict();

const PairingProofRequestSchema = z
  .object({
    challenge: PairingChallengeSchema,
    proof: PairingProofSchema,
    identitiesMatch: z.literal(true),
  })
  .strict();

const DeviceKeyCeremonyAuthorizationRequestSchema = z
  .object({ commandId: UuidSchema, identitiesMatch: z.literal(true) })
  .strict();
const DeviceRepairAuthorityStageRequestSchema = z
  .object({ request: DeviceRepairAuthorityRequestSchema, identitiesMatch: z.literal(true) })
  .strict();
const DeviceKeyCeremonyEnrollmentRequestSchema = z
  .object({ enrollment: DeviceKeyCeremonyEnrollmentSchema, identitiesMatch: z.literal(true) })
  .strict();
const DeviceKeyCeremonyProofRequestSchema = z
  .object({
    challenge: DeviceKeyCeremonyChallengeSchema,
    proof: DeviceKeyCeremonyProofSchema,
    identitiesMatch: z.literal(true),
  })
  .strict();
const DeviceKeyCeremonyRecoveryRequestSchema = z
  .object({
    query: DeviceKeyCeremonyConfirmationQuerySchema,
    identitiesMatch: z.literal(true),
  })
  .strict();
const DeviceKeyCeremonyPreProofResolutionRequestSchema = z
  .object({
    query: DeviceKeyCeremonyPreProofResolutionQuerySchema,
    identitiesMatch: z.literal(true),
  })
  .strict();

const MemoryListProjectionSchema = z
  .object({
    projectionVersion: z.literal("agng-memory-list-v1"),
    memories: z.array(PublicMemoryProjectionSchema).max(100),
  })
  .strict();

const JobListProjectionSchema = z
  .object({
    projectionVersion: z.literal("agng-job-list-v1"),
    jobs: z.array(PublicJobProjectionSchema).max(50),
  })
  .strict();

const ArtifactListProjectionSchema = z
  .object({
    projectionVersion: z.literal("agng-artifact-list-v1"),
    artifacts: z.array(PublicArtifactProjectionSchema).max(50),
  })
  .strict();

const UploadListProjectionSchema = z
  .object({
    projectionVersion: z.literal("agng-upload-list-v1"),
    uploads: z.array(MemberUploadProjectionSchema).max(50),
  })
  .strict();

type RuntimeLoader = () => Promise<MemberGatewayRuntime>;

function requireMethod(request: Request, expected: string): void {
  if (request.method !== expected) {
    throw new GatewayRequestError(
      405,
      "method_not_allowed",
      "request_validation",
      false,
      "The method is not allowed for this route.",
    );
  }
}

function verifyOrigin(runtime: MemberGatewayRuntime, request: Request): void {
  try {
    runtime.identity.verifyRequestOrigin(request);
  } catch {
    throw new GatewayRequestError(
      403,
      "origin_invalid",
      "request_authentication",
      false,
      "The request origin was not accepted.",
    );
  }
}

async function requireIdentity(
  runtime: MemberGatewayRuntime,
  request: Request,
): Promise<VerifiedIdentity> {
  const identity = await runtime.identity.getVerifiedIdentity(request);
  if (!identity) {
    throw new GatewayRequestError(
      401,
      "identity_required",
      "request_authentication",
      false,
      "A confirmed member session is required.",
    );
  }
  if (!identity.identityConfirmed) {
    throw new GatewayRequestError(
      403,
      "identity_confirmation_required",
      "request_authorization",
      false,
      "Identity confirmation is required before member registration or access.",
    );
  }
  return identity;
}

async function requireMember(
  runtime: MemberGatewayRuntime,
  identity: VerifiedIdentity,
  registerIfMissing: boolean,
): Promise<VerifiedMemberContext> {
  if (!identity.roles.includes("member")) {
    throw new GatewayRequestError(
      403,
      "member_role_required",
      "request_authorization",
      false,
      "This identity is not authorized as a member.",
    );
  }
  const member =
    (await runtime.memberControlPlane.resolveMember(identity.subject)) ??
    (registerIfMissing
      ? await runtime.memberControlPlane.registerPendingMember(identity.subject)
      : null);
  if (!member) {
    throw new GatewayRequestError(
      403,
      "member_mapping_missing",
      "request_authorization",
      false,
      "This identity has no current member mapping.",
    );
  }
  if (member.accountStatus === "deleted") {
    throw new GatewayRequestError(
      410,
      "account_deleted",
      "request_authorization",
      false,
      "This account is no longer available.",
    );
  }
  return member;
}

function requireReadableMember(member: VerifiedMemberContext): void {
  if (member.accountStatus === "suspended" || member.accountStatus === "deletion_pending") {
    throw new GatewayRequestError(
      403,
      member.accountStatus,
      "request_authorization",
      false,
      member.accountStatus === "suspended"
        ? "This account is suspended. Member content access is blocked."
        : "Account deletion is in progress. Member content access is blocked.",
    );
  }
}

function requireProcessingAdmission(member: VerifiedMemberContext): void {
  if (member.accountStatus !== "active") {
    throw new GatewayRequestError(
      403,
      "owner_approval_required",
      "admission",
      false,
      "Owner approval is required before uploads or processing requests.",
    );
  }
  if (!member.identityConfirmed || !member.currentPolicyAccepted) {
    throw new GatewayRequestError(
      403,
      "policy_or_identity_required",
      "admission",
      false,
      "Confirmed identity and current policy acceptance are required.",
    );
  }
}

function strictResourceId(value: string | undefined): string {
  const parsed = UuidSchema.safeParse(value);
  if (!parsed.success) {
    throw new GatewayRequestError(
      404,
      "resource_not_found",
      "request_validation",
      false,
      "The requested resource was not found.",
    );
  }
  return parsed.data;
}

function parseMemberRead(
  pathname: string,
):
  | { kind: "workspace" }
  | { kind: "profile" }
  | { kind: "jobs" }
  | { kind: "artifacts" }
  | { kind: "uploads" }
  | { kind: "processing_profile" }
  | { kind: "memories" }
  | { kind: "job"; resourceId: string }
  | { kind: "artifact"; resourceId: string }
  | { kind: "artifact_detail"; resourceId: string }
  | undefined {
  if (pathname === "/api/v1/workspace") return { kind: "workspace" };
  if (pathname === "/api/v1/profile") return { kind: "profile" };
  if (pathname === "/api/v1/memories") return { kind: "memories" };
  if (pathname === "/api/v1/jobs") return { kind: "jobs" };
  if (pathname === "/api/v1/artifacts") return { kind: "artifacts" };
  if (pathname === "/api/v1/uploads") return { kind: "uploads" };
  if (pathname === "/api/v1/processing-profile") return { kind: "processing_profile" };
  const jobMatch = /^\/api\/v1\/jobs\/([^/]+)$/u.exec(pathname);
  if (jobMatch) return { kind: "job", resourceId: strictResourceId(jobMatch[1]) };
  const artifactMatch = /^\/api\/v1\/artifacts\/([^/]+)$/u.exec(pathname);
  if (artifactMatch) {
    return { kind: "artifact", resourceId: strictResourceId(artifactMatch[1]) };
  }
  const artifactDetailMatch = /^\/api\/v1\/artifacts\/([^/]+)\/detail$/u.exec(pathname);
  if (artifactDetailMatch) {
    return { kind: "artifact_detail", resourceId: strictResourceId(artifactDetailMatch[1]) };
  }
  return undefined;
}

function authorizeMemberMutation(
  member: VerifiedMemberContext,
  envelope: MemberMutationEnvelope,
): void {
  if (envelope.operation === "request_account_deletion") {
    // Deletion remains reachable from restricted states and idempotently while already pending.
    if (member.accountStatus !== "deleted") return;
  }
  if (envelope.operation === "accept_policies") {
    if (member.accountStatus === "pending_owner_approval" || member.accountStatus === "active") {
      return;
    }
    throw new GatewayRequestError(
      403,
      member.accountStatus,
      "request_authorization",
      false,
      "Policy state cannot be changed while this account is restricted.",
    );
  }
  if (member.accountStatus === "deletion_pending") {
    throw new GatewayRequestError(
      403,
      "deletion_pending",
      "request_authorization",
      false,
      "Account deletion is in progress. No other mutation is allowed.",
    );
  }
  requireProcessingAdmission(member);
}

async function handlePairing(
  runtime: MemberGatewayRuntime,
  request: Request,
  identity: VerifiedIdentity,
  pathname: string,
): Promise<Response> {
  const authorizePairingEnrollment = async (): Promise<void> => {
    if (!identity.roles.includes("station_pairer")) {
      throw new GatewayRequestError(
        403,
        "pairing_role_required",
        "pairing_authorization",
        false,
        "This identity cannot perform station pairing.",
      );
    }
    await runtime.memberControlPlane.authorizePairingOperator(identity.subject, "station_pairer");
  };

  if (pathname === "/api/v1/pairing/recovery-session") {
    requireMethod(request, "GET");
    const csrf = issueCsrfToken();
    return jsonResponse(
      { pairingRecovery: true, csrfToken: csrf.token },
      { status: 200, headers: { "Set-Cookie": csrf.cookie } },
    );
  }

  if (pathname === "/api/v1/pairing/session") {
    requireMethod(request, "GET");
    await authorizePairingEnrollment();
    const csrf = issueCsrfToken();
    return jsonResponse(
      { pairingOperator: true, csrfToken: csrf.token },
      { status: 200, headers: { "Set-Cookie": csrf.cookie } },
    );
  }

  requireMethod(request, "POST");
  verifyOrigin(runtime, request);
  verifyDoubleSubmitCsrf(request);
  const body = await readBoundedJson(request, MEMBER_BODY_LIMIT_BYTES);
  if (pathname === "/api/v1/pairing/resolution") {
    const query = InitialPairingResolutionQuerySchema.safeParse(body.value);
    if (!query.success) {
      throw new GatewayRequestError(
        400,
        "pairing_resolution_invalid",
        "request_validation",
        false,
        "The initial pairing resolution identity was not accepted.",
      );
    }
    // A cancellation may legitimately arrive before session creation. While the immutable
    // station_pairer role still exists, establish the same one-time subject binding used by
    // enrollment; after role consumption the already-bound database subject is sufficient.
    if (identity.roles.includes("station_pairer")) await authorizePairingEnrollment();
    return jsonResponse(
      InitialPairingResolutionResultSchema.parse(
        await runtime.memberControlPlane.resolveInitialPairing(identity.subject, query.data),
      ),
      { status: 200 },
    );
  }
  if (pathname === "/api/v1/pairing/challenge") {
    await authorizePairingEnrollment();
    const enrollment = PairingEnrollmentRequestSchema.safeParse(body.value);
    if (!enrollment.success) {
      throw new GatewayRequestError(
        400,
        "pairing_enrollment_invalid",
        "request_validation",
        false,
        "The pairing enrollment was not accepted.",
      );
    }
    const challenge = PairingChallengeSchema.parse(
      await runtime.memberControlPlane.beginPairing(identity.subject, enrollment.data.enrollment),
    );
    return jsonResponse(challenge, { status: 201 });
  }

  const proof = PairingProofRequestSchema.safeParse(body.value);
  if (!proof.success) {
    throw new GatewayRequestError(
      400,
      "pairing_proof_invalid",
      "request_validation",
      false,
      "The pairing proof was not accepted.",
    );
  }
  // Confirmation deliberately does not rebind or require the now-consumable Identity role. The
  // database binds the authenticated subject to the one-time code, exact Ed25519 proof, and exact
  // consumed request hash, so both pre-removal failures and lost final responses remain retryable.
  const result = PairingConfirmationResultSchema.parse(
    await runtime.memberControlPlane.confirmPairing(
      identity.subject,
      proof.data.challenge,
      proof.data.proof,
    ),
  );
  await runtime.identityAdministration.consumePairingOperatorAccess(identity.subject);
  return jsonResponse(result, { status: 200 });
}

async function handleDeviceKeyCeremony(
  runtime: MemberGatewayRuntime,
  request: Request,
  identity: VerifiedIdentity,
  pathname: string,
): Promise<Response> {
  const assertCeremonyOperator = async (
    selector: {
      readonly commandId?: string;
      readonly ceremonyId?: string;
      readonly deviceId?: string;
    } = {},
  ): Promise<void> => {
    await runtime.memberControlPlane.assertDeviceKeyCeremonyOperator(identity.subject, selector);
  };
  const authorizePairingOperator = async (
    selector: {
      readonly commandId?: string;
      readonly ceremonyId?: string;
      readonly deviceId?: string;
    } = {},
  ): Promise<void> => {
    if (!identity.roles.includes("station_pairer")) {
      throw new GatewayRequestError(
        403,
        "pairing_role_required",
        "pairing_authorization",
        false,
        "This identity cannot perform a device-key ceremony.",
      );
    }
    // Device-key ceremonies reuse the immutable binding consumed by initial pairing. They must
    // never call the initial binding routine again or reactivate pairing authority.
    await assertCeremonyOperator(selector);
  };

  if (pathname === "/api/v1/device-key-ceremony/session") {
    requireMethod(request, "GET");
    await authorizePairingOperator();
    const csrf = issueCsrfToken();
    return jsonResponse(
      { pairingOperator: true, csrfToken: csrf.token },
      { status: 200, headers: { "Set-Cookie": csrf.cookie } },
    );
  }

  if (pathname === "/api/v1/device-key-ceremony/recovery-session") {
    requireMethod(request, "GET");
    await assertCeremonyOperator();
    const csrf = issueCsrfToken();
    return jsonResponse(
      { recoveryOperator: true, csrfToken: csrf.token },
      { status: 200, headers: { "Set-Cookie": csrf.cookie } },
    );
  }

  requireMethod(request, "POST");
  verifyOrigin(runtime, request);
  verifyDoubleSubmitCsrf(request);
  const body = await readBoundedJson(request, MEMBER_BODY_LIMIT_BYTES);
  if (pathname === "/api/v1/device-key-ceremony/authorize") {
    const parsed = DeviceKeyCeremonyAuthorizationRequestSchema.safeParse(body.value);
    if (!parsed.success) {
      throw new GatewayRequestError(
        400,
        "device_key_ceremony_authorization_invalid",
        "request_validation",
        false,
        "The device-key ceremony authorization was not accepted.",
      );
    }
    await authorizePairingOperator({ commandId: parsed.data.commandId });
    const receipt = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
      await runtime.memberControlPlane.authorizeDeviceKeyCeremony(
        identity.subject,
        parsed.data.commandId,
      ),
    );
    return jsonResponse(receipt, { status: 201 });
  }
  if (pathname === "/api/v1/device-key-ceremony/repair-authority") {
    const parsed = DeviceRepairAuthorityStageRequestSchema.safeParse(body.value);
    if (!parsed.success) {
      throw new GatewayRequestError(
        400,
        "device_repair_authority_invalid",
        "request_validation",
        false,
        "The identity-bound device repair authority was not accepted.",
      );
    }
    await authorizePairingOperator({
      commandId: parsed.data.request.commandId,
      ceremonyId: parsed.data.request.ceremonyId,
      deviceId: parsed.data.request.deviceId,
    });
    const result = DeviceRepairAuthorityResultSchema.parse(
      await runtime.memberControlPlane.stageDeviceRepairAuthority(
        identity.subject,
        parsed.data.request,
      ),
    );
    return jsonResponse(result, { status: 201 });
  }
  if (pathname === "/api/v1/device-key-ceremony/challenge") {
    const parsed = DeviceKeyCeremonyEnrollmentRequestSchema.safeParse(body.value);
    if (!parsed.success) {
      throw new GatewayRequestError(
        400,
        "device_key_ceremony_enrollment_invalid",
        "request_validation",
        false,
        "The device-key ceremony enrollment was not accepted.",
      );
    }
    await authorizePairingOperator({
      ceremonyId: parsed.data.enrollment.ceremonyId,
      deviceId: parsed.data.enrollment.deviceId,
    });
    const challenge = DeviceKeyCeremonyChallengeSchema.parse(
      await runtime.memberControlPlane.beginDeviceKeyCeremony(
        identity.subject,
        parsed.data.enrollment,
      ),
    );
    return jsonResponse(challenge, { status: 201 });
  }

  if (pathname === "/api/v1/device-key-ceremony/pre-proof-resolution") {
    const parsed = DeviceKeyCeremonyPreProofResolutionRequestSchema.safeParse(body.value);
    if (!parsed.success) {
      throw new GatewayRequestError(
        400,
        "device_key_ceremony_pre_proof_resolution_invalid",
        "request_validation",
        false,
        "The device-key pre-proof resolution query was not accepted.",
      );
    }
    await assertCeremonyOperator({
      commandId: parsed.data.query.commandId,
      ceremonyId: parsed.data.query.ceremonyId,
      deviceId: parsed.data.query.deviceId,
    });
    return jsonResponse(
      DeviceKeyCeremonyPreProofResolutionResultSchema.parse(
        await runtime.memberControlPlane.resolveDeviceKeyCeremonyPreProof(
          identity.subject,
          parsed.data.query,
        ),
      ),
      { status: 200 },
    );
  }

  if (pathname === "/api/v1/device-key-ceremony/recovery") {
    const parsed = DeviceKeyCeremonyRecoveryRequestSchema.safeParse(body.value);
    if (!parsed.success) {
      throw new GatewayRequestError(
        400,
        "device_key_ceremony_recovery_invalid",
        "request_validation",
        false,
        "The device-key ceremony recovery query was not accepted.",
      );
    }
    await assertCeremonyOperator({
      commandId: parsed.data.query.commandId,
      ceremonyId: parsed.data.query.ceremonyId,
      deviceId: parsed.data.query.deviceId,
    });
    const result = DeviceKeyCeremonyRecoveryResultSchema.parse(
      await runtime.memberControlPlane.recoverDeviceKeyCeremonyConfirmation(
        identity.subject,
        parsed.data.query,
      ),
    );
    return jsonResponse(result, { status: 200 });
  }

  const parsed = DeviceKeyCeremonyProofRequestSchema.safeParse(body.value);
  if (!parsed.success) {
    throw new GatewayRequestError(
      400,
      "device_key_ceremony_proof_invalid",
      "request_validation",
      false,
      "The device-key ceremony proof was not accepted.",
    );
  }
  await authorizePairingOperator({
    ceremonyId: parsed.data.proof.ceremonyId,
    deviceId: parsed.data.proof.deviceId,
  });
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(
    await runtime.memberControlPlane.confirmDeviceKeyCeremony(
      identity.subject,
      parsed.data.challenge,
      parsed.data.proof,
    ),
  );
  await runtime.identityAdministration.consumePairingOperatorAccess(identity.subject);
  return jsonResponse(confirmation, { status: 200 });
}

export function createMemberGatewayHandler(
  loadRuntime: RuntimeLoader = getMemberGatewayRuntime,
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    try {
      const url = new URL(request.url);
      requireNoQuery(url);
      const runtime = await loadRuntime();

      if (url.pathname === "/api/v1/health") {
        requireMethod(request, "GET");
        const [controlPlane, storage] = await Promise.all([
          runtime.memberControlPlane.getSafeHealth(),
          runtime.storage.getSafeHealth(),
        ]);
        return jsonResponse(
          SafeHealthProjectionSchema.parse({
            status: "ready",
            protocolVersion: CLOUD_PROTOCOL_VERSION,
            buildIdentity: runtime.adapterIdentity.buildIdentity,
            adapters: {
              identity: runtime.adapterIdentity.identity,
              controlPlane: controlPlane.controlPlane,
              storage: storage.storage,
            },
          }),
        );
      }

      if (url.pathname === "/api/v1/public/status") {
        requireMethod(request, "GET");
        const station = StationStatusProjectionSchema.parse(
          await runtime.memberControlPlane.getPublicStationStatus(),
        );
        return jsonResponse(station as unknown as JsonValue);
      }

      // JIT registration is a side effect, so the exact session method must be accepted first.
      if (url.pathname === "/api/v1/session") requireMethod(request, "GET");

      const identity = await requireIdentity(runtime, request);
      if (
        url.pathname === "/api/v1/pairing/session" ||
        url.pathname === "/api/v1/pairing/recovery-session" ||
        url.pathname === "/api/v1/pairing/challenge" ||
        url.pathname === "/api/v1/pairing/resolution" ||
        url.pathname === "/api/v1/pairing/confirm"
      ) {
        return await handlePairing(runtime, request, identity, url.pathname);
      }
      if (
        url.pathname === "/api/v1/device-key-ceremony/session" ||
        url.pathname === "/api/v1/device-key-ceremony/recovery-session" ||
        url.pathname === "/api/v1/device-key-ceremony/authorize" ||
        url.pathname === "/api/v1/device-key-ceremony/repair-authority" ||
        url.pathname === "/api/v1/device-key-ceremony/challenge" ||
        url.pathname === "/api/v1/device-key-ceremony/pre-proof-resolution" ||
        url.pathname === "/api/v1/device-key-ceremony/recovery" ||
        url.pathname === "/api/v1/device-key-ceremony/confirm"
      ) {
        return await handleDeviceKeyCeremony(runtime, request, identity, url.pathname);
      }

      const member = await requireMember(runtime, identity, url.pathname === "/api/v1/session");
      if (url.pathname === "/api/v1/session") {
        const csrf = issueCsrfToken();
        return jsonResponse(
          {
            accountStatus: member.accountStatus,
            identityConfirmed: member.identityConfirmed,
            currentPolicyAccepted: member.currentPolicyAccepted,
            csrfToken: csrf.token,
          },
          { status: 200, headers: { "Set-Cookie": csrf.cookie } },
        );
      }

      const downloadMatch = /^\/api\/v1\/artifacts\/([^/]+)\/download$/u.exec(url.pathname);
      if (downloadMatch) {
        requireMethod(request, "GET");
        requireReadableMember(member);
        const authorization = await runtime.memberControlPlane.authorizeArtifactDownload(
          member.internalMemberId,
          strictResourceId(downloadMatch[1]),
        );
        if (authorization.bytes > 2 * 1024 * 1024) {
          throw new GatewayRequestError(
            502,
            "artifact_projection_oversized",
            "egress_validation",
            false,
            "The private result copy failed output validation.",
          );
        }
        const bytes = await runtime.storage.readExactPrivateObject(authorization);
        if (bytes.byteLength !== authorization.bytes || sha256Hex(bytes) !== authorization.sha256) {
          throw new GatewayRequestError(
            502,
            "artifact_projection_checksum_invalid",
            "egress_validation",
            false,
            "The private result copy failed output validation.",
          );
        }
        return bytesResponse(
          bytes,
          authorization.contentType,
          authorization.displayName,
          authorization.sha256,
        );
      }

      if (url.pathname === "/api/v1/profile" && request.method === "PATCH") {
        requireMethod(request, "PATCH");
        requireProcessingAdmission(member);
        verifyOrigin(runtime, request);
        verifyDoubleSubmitCsrf(request);
        const body = await readBoundedJson(request, MEMBER_BODY_LIMIT_BYTES);
        const mutation = MemberProfileMutationSchema.safeParse(body.value);
        if (!mutation.success) {
          throw new GatewayRequestError(
            400,
            "profile_invalid",
            "request_validation",
            false,
            "The profile update was not accepted.",
          );
        }
        const { idempotencyKey, displayName, locale, timezone, expectedRowVersion } = mutation.data;
        const profileMutation: MemberProfileMutation = {
          idempotencyKey,
          displayName,
          locale,
          timezone,
          expectedRowVersion,
        };
        return jsonResponse(
          MemberProfileProjectionSchema.parse(
            await runtime.memberControlPlane.mutateMemberProfile(
              member.internalMemberId,
              profileMutation,
            ),
          ),
        );
      }

      const read = parseMemberRead(url.pathname);
      if (read) {
        requireMethod(request, "GET");
        requireReadableMember(member);
        const projection =
          read.kind === "workspace"
            ? MemberWorkspaceProjectionSchema.parse(
                await runtime.memberControlPlane.getMemberWorkspace(member.internalMemberId),
              )
            : read.kind === "profile"
              ? MemberProfileProjectionSchema.parse(
                  await runtime.memberControlPlane.getMemberProfile(member.internalMemberId),
                )
              : read.kind === "memories"
                ? MemoryListProjectionSchema.parse(
                    await runtime.memberControlPlane.listMemberMemories(member.internalMemberId),
                  )
                : read.kind === "jobs"
                  ? JobListProjectionSchema.parse(
                      await runtime.memberControlPlane.listMemberJobs(member.internalMemberId),
                    )
                  : read.kind === "artifacts"
                    ? ArtifactListProjectionSchema.parse(
                        await runtime.memberControlPlane.listMemberArtifacts(
                          member.internalMemberId,
                        ),
                      )
                    : read.kind === "uploads"
                      ? UploadListProjectionSchema.parse(
                          await runtime.memberControlPlane.listMemberUploads(
                            member.internalMemberId,
                          ),
                        )
                      : read.kind === "processing_profile"
                        ? PublicProcessingProfileProjectionSchema.nullable().parse(
                            await runtime.memberControlPlane.getMemberProcessingProfile(
                              member.internalMemberId,
                            ),
                          )
                        : read.kind === "job"
                          ? PublicJobProjectionSchema.parse(
                              await runtime.memberControlPlane.getMemberJob(
                                member.internalMemberId,
                                read.resourceId,
                              ),
                            )
                          : read.kind === "artifact_detail"
                            ? MemberArtifactDetailProjectionSchema.parse(
                                await runtime.memberControlPlane.getMemberArtifactDetail(
                                  member.internalMemberId,
                                  read.resourceId,
                                ),
                              )
                            : PublicArtifactProjectionSchema.parse(
                                await runtime.memberControlPlane.getMemberArtifact(
                                  member.internalMemberId,
                                  read.resourceId,
                                ),
                              );
        return jsonResponse(projection as unknown as JsonValue);
      }

      if (url.pathname === "/api/v1/mutations") {
        requireMethod(request, "POST");
        verifyOrigin(runtime, request);
        verifyDoubleSubmitCsrf(request);
        const body = await readBoundedJson(request, MEMBER_BODY_LIMIT_BYTES);
        const parsed = MemberMutationEnvelopeSchema.safeParse(body.value);
        if (!parsed.success) {
          throw new GatewayRequestError(
            400,
            "member_mutation_invalid",
            "request_validation",
            false,
            "The member request was not accepted.",
          );
        }
        authorizeMemberMutation(member, parsed.data);
        let unvalidatedResult: MemberMutationResult;
        if (parsed.data.operation === "initiate_upload") {
          const reservation = await runtime.memberControlPlane.reserveMemberUpload(
            member.internalMemberId,
            parsed.data,
          );
          const capability = await runtime.storage.createCreateOnlyIngressCapability(
            reservation.authorization,
          );
          unvalidatedResult = {
            operation: "initiate_upload",
            uploadId: reservation.uploadId,
            created: reservation.created,
            rowVersion: reservation.rowVersion,
            ingress: {
              capabilityVersion: "agng-ingress-upload-capability-v1",
              method: "PUT",
              url: capability.url,
              token: capability.token,
              expiresAt: capability.expiresAt,
              contentType: reservation.authorization.contentType,
              maximumBytes: reservation.authorization.maximumBytes,
            },
          };
        } else if (parsed.data.operation === "complete_upload") {
          const authorization = await runtime.memberControlPlane.authorizePendingUploadValidation(
            member.internalMemberId,
            parsed.data.uploadId,
          );
          if (authorization.rowVersion !== parsed.data.expectedRowVersion) {
            throw new GatewayRequestError(
              409,
              "upload_version_conflict",
              "ingress_validation",
              false,
              "The upload reservation changed before validation.",
            );
          }
          const object = await runtime.storage.readExactPendingIngressObject(authorization);
          const actualSha256 = sha256Hex(object.bytes);
          const valid =
            object.bytes.byteLength === authorization.expectedBytes &&
            actualSha256 === authorization.expectedSha256 &&
            object.providerContentType === authorization.declaredMediaType &&
            object.detectedMediaType === authorization.declaredMediaType;
          unvalidatedResult = await runtime.memberControlPlane.finalizeMemberUpload(
            member.internalMemberId,
            {
              envelope: parsed.data,
              actualBytes: object.bytes.byteLength,
              actualSha256,
              detectedMediaType: object.detectedMediaType,
              safeValidationCode: valid ? "upload_validated" : "upload_mismatch",
            },
          );
        } else {
          unvalidatedResult = await runtime.memberControlPlane.mutateMember(
            member.internalMemberId,
            parsed.data,
          );
        }
        const result = MemberMutationResultSchema.parse(unvalidatedResult);
        if (parsed.data.operation === "request_account_deletion") {
          await runtime.identityAdministration.blockMemberAccess(identity.subject);
        }
        return jsonResponse(result, { status: 202 });
      }

      throw new GatewayRequestError(
        404,
        "route_not_found",
        "routing",
        false,
        "The requested portal route was not found.",
      );
    } catch (error) {
      return errorResponse(error);
    }
  };
}
