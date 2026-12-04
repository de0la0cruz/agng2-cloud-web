import type {
  BridgeOperationEnvelope,
  ClaimMailboxResponse,
  DeviceHeartbeatResult,
  DeviceMutationResult,
  JobAdvanceResult,
  JobDeliveryResult,
  LeaseRenewalResult,
  IngressDownloadAuthorization,
  IngressDownloadCapability,
  ProviderExecutionAuthorization,
  ProviderExecutionAbort,
  ProviderExecutionStartResolution,
  ProviderExecutionUncertainty,
  ProviderAuthorizationReleaseResolution,
  ProviderExecutionSettlement,
  ControlSnapshotProjection,
  DeletionMaintenanceClaim,
  DeletionMaintenanceResult,
  OrdinaryStorageCleanupClaim,
  OrdinaryStorageCleanupResult,
  JobDeliveryPreparation,
  MemberMutationResult,
  MemberArtifactDetailProjection,
  OwnerActionResult,
  OwnerMemberExportClaim,
  OwnerMemberExportRetrieval,
  OwnerMemberExportFinalizeResult,
  MemberProfileProjection,
  MemberWorkspaceProjection,
  MemberMutationEnvelope,
  PairingChallenge,
  PairingConfirmationResult,
  InitialPairingResolutionQuery,
  InitialPairingResolutionResult,
  PairingEnrollment,
  PairingProof,
  DeviceKeyCeremonyAuthorizationReceipt,
  DeviceKeyCeremonyEnrollment,
  DeviceKeyCeremonyChallenge,
  DeviceKeyCeremonyProof,
  DeviceKeyCeremonyConfirmation,
  DeviceKeyCeremonyConfirmationQuery,
  DeviceKeyCeremonyPreProofResolutionQuery,
  DeviceKeyCeremonyPreProofResolutionResult,
  DeviceKeyCeremonyRecoveryResult,
  DeviceRepairAuthorityRequest,
  DeviceRepairAuthorityResult,
  PendingUploadValidationAuthorization,
  PublicArtifactProjection,
  PublicJobProjection,
  PublicMemoryProjection,
  PublicProcessingProfileProjection,
  MemberUploadProjection,
  SignedBridgeRequest,
  StationStatusProjection,
} from "@agng/cloud-contracts";
export type DeviceOperationResult =
  | ClaimMailboxResponse
  | DeviceHeartbeatResult
  | DeviceMutationResult
  | JobAdvanceResult
  | JobDeliveryResult
  | LeaseRenewalResult
  | IngressDownloadCapability
  | ProviderExecutionAuthorization
  | ProviderExecutionAbort
  | ProviderExecutionStartResolution
  | ProviderExecutionUncertainty
  | ProviderAuthorizationReleaseResolution
  | ProviderExecutionSettlement
  | OwnerMemberExportRetrieval
  | OwnerActionResult
  | ControlSnapshotProjection;

export const CLOUD_SERVER_ONLY_BOUNDARY = "agng-cloud-server-only" as const;

export interface VerifiedIdentity {
  subject: string;
  roles: readonly string[];
  /** Netlify Identity's server-verified confirmation state; never inferred from email text. */
  identityConfirmed: boolean;
}

export interface VerifiedMemberContext {
  internalMemberId: string;
  accountStatus: "pending_owner_approval" | "active" | "suspended" | "deletion_pending" | "deleted";
  identityConfirmed: boolean;
  currentPolicyAccepted: boolean;
}

export type MemberReadOperation =
  | { kind: "workspace" }
  | { kind: "job"; resourceId: string }
  | { kind: "artifact"; resourceId: string }
  | { kind: "profile" }
  | { kind: "memories" };

export type DeviceOperation =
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

export interface VerifiedDeviceContext {
  deviceId: string;
  operation: DeviceOperation;
}

export interface ArtifactDownloadAuthorization {
  opaqueObjectKey: string;
  contentType: "application/json" | "text/markdown" | "text/plain";
  displayName: string;
  sha256: string;
  bytes: number;
}

export interface IngressUploadAuthorization {
  opaqueObjectKey: string;
  contentType:
    | "application/json"
    | "application/pdf"
    | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    | "text/csv"
    | "text/markdown"
    | "text/plain";
  maximumBytes: number;
  reservationExpiresAt: string;
}

export interface PrivateObjectInspection {
  bytes: number;
  contentType: string;
  etag?: string;
}

export interface MemberProfileMutation {
  idempotencyKey: string;
  displayName: string;
  locale: string;
  timezone: string;
  expectedRowVersion: number;
}

export interface MemberMemoryListProjection {
  projectionVersion: "agng-memory-list-v1";
  memories: readonly PublicMemoryProjection[];
}

export interface MemberJobListProjection {
  projectionVersion: "agng-job-list-v1";
  jobs: readonly PublicJobProjection[];
}

export interface MemberArtifactListProjection {
  projectionVersion: "agng-artifact-list-v1";
  artifacts: readonly PublicArtifactProjection[];
}

export interface MemberUploadListProjection {
  projectionVersion: "agng-upload-list-v1";
  uploads: readonly MemberUploadProjection[];
}

export interface IdentityAdapter {
  getVerifiedIdentity(request: Request): Promise<VerifiedIdentity | null>;
  verifyRequestOrigin(request: Request): void;
}

/** Member/public browser control plane. It intentionally has no signed-device dispatch surface. */
export interface MemberControlPlaneAdapter {
  getSafeHealth(): Promise<{
    ready: true;
    controlPlane: "restricted_postgres_routines";
  }>;
  getPublicStationStatus(): Promise<StationStatusProjection>;
  resolveMember(identitySubject: string): Promise<VerifiedMemberContext | null>;
  registerPendingMember(identitySubject: string): Promise<VerifiedMemberContext>;
  getMemberWorkspace(internalMemberId: string): Promise<MemberWorkspaceProjection>;
  getMemberProfile(internalMemberId: string): Promise<MemberProfileProjection>;
  getMemberProcessingProfile(
    internalMemberId: string,
  ): Promise<PublicProcessingProfileProjection | null>;
  getMemberJob(internalMemberId: string, jobId: string): Promise<PublicJobProjection>;
  listMemberJobs(internalMemberId: string): Promise<MemberJobListProjection>;
  getMemberArtifact(
    internalMemberId: string,
    artifactId: string,
  ): Promise<PublicArtifactProjection>;
  getMemberArtifactDetail(
    internalMemberId: string,
    artifactId: string,
  ): Promise<MemberArtifactDetailProjection>;
  listMemberArtifacts(internalMemberId: string): Promise<MemberArtifactListProjection>;
  listMemberMemories(internalMemberId: string): Promise<MemberMemoryListProjection>;
  listMemberUploads(internalMemberId: string): Promise<MemberUploadListProjection>;
  reserveMemberUpload(
    internalMemberId: string,
    envelope: Extract<MemberMutationEnvelope, { operation: "initiate_upload" }>,
  ): Promise<{
    uploadId: string;
    created: boolean;
    rowVersion: number;
    authorization: IngressUploadAuthorization;
  }>;
  mutateMember(
    internalMemberId: string,
    envelope: Exclude<MemberMutationEnvelope, { operation: "initiate_upload" | "complete_upload" }>,
  ): Promise<Exclude<MemberMutationResult, { operation: "initiate_upload" | "complete_upload" }>>;
  mutateMemberProfile(
    internalMemberId: string,
    mutation: MemberProfileMutation,
  ): Promise<MemberProfileProjection>;
  authorizePendingUploadValidation(
    internalMemberId: string,
    uploadId: string,
  ): Promise<PendingUploadValidationAuthorization>;
  finalizeMemberUpload(
    internalMemberId: string,
    input: {
      envelope: Extract<MemberMutationEnvelope, { operation: "complete_upload" }>;
      actualBytes: number;
      actualSha256: string;
      detectedMediaType: string;
      safeValidationCode: string;
    },
  ): Promise<Extract<MemberMutationResult, { operation: "complete_upload" }>>;
  authorizeArtifactDownload(
    internalMemberId: string,
    artifactId: string,
  ): Promise<ArtifactDownloadAuthorization>;
  authorizePairingOperator(identitySubject: string, verifiedRole: "station_pairer"): Promise<void>;
  assertDeviceKeyCeremonyOperator(
    identitySubject: string,
    selector?: {
      readonly commandId?: string;
      readonly ceremonyId?: string;
      readonly deviceId?: string;
    },
  ): Promise<void>;
  stageDeviceRepairAuthority(
    identitySubject: string,
    request: DeviceRepairAuthorityRequest,
  ): Promise<DeviceRepairAuthorityResult>;
  beginPairing(identitySubject: string, enrollment: PairingEnrollment): Promise<PairingChallenge>;
  confirmPairing(
    identitySubject: string,
    challenge: PairingChallenge,
    proof: PairingProof,
  ): Promise<PairingConfirmationResult>;
  resolveInitialPairing(
    identitySubject: string,
    query: InitialPairingResolutionQuery,
  ): Promise<InitialPairingResolutionResult>;
  authorizeDeviceKeyCeremony(
    identitySubject: string,
    commandId: string,
  ): Promise<DeviceKeyCeremonyAuthorizationReceipt>;
  beginDeviceKeyCeremony(
    identitySubject: string,
    enrollment: DeviceKeyCeremonyEnrollment,
  ): Promise<DeviceKeyCeremonyChallenge>;
  confirmDeviceKeyCeremony(
    identitySubject: string,
    challenge: DeviceKeyCeremonyChallenge,
    proof: DeviceKeyCeremonyProof,
  ): Promise<DeviceKeyCeremonyConfirmation>;
  recoverDeviceKeyCeremonyConfirmation(
    identitySubject: string,
    query: DeviceKeyCeremonyConfirmationQuery,
  ): Promise<DeviceKeyCeremonyRecoveryResult>;
  resolveDeviceKeyCeremonyPreProof(
    identitySubject: string,
    query: DeviceKeyCeremonyPreProofResolutionQuery,
  ): Promise<DeviceKeyCeremonyPreProofResolutionResult>;
}

/** Device-only bridge control plane. It intentionally has no Identity, Storage, or member methods. */
export interface DeviceControlPlaneAdapter {
  /** Verification, replay consumption, authorization, and side effects are one database transaction. */
  dispatchSignedDeviceOperation(input: {
    request: SignedBridgeRequest;
    envelope: BridgeOperationEnvelope;
    exactBodyBytes: Uint8Array;
    /** Gateway-derived and integrity-checked bytes; present only for deliver_result. */
    exactDeliveryBytes?: Uint8Array;
    operation: DeviceOperation;
  }): Promise<DeviceOperationResult>;
}

/**
 * Narrow device-side object boundary. It can mint one exact ingress read capability and perform
 * one database-authorized create-only egress write; no list, overwrite, delete, signed member
 * egress, or arbitrary-key Storage method is representable on this interface.
 */
export interface DeviceIngressEgressAdapter {
  createExactIngressDownloadCapability(
    authorization: IngressDownloadAuthorization,
  ): Promise<IngressDownloadCapability>;
  writeOrVerifyExactEgressObject(
    authorization: JobDeliveryPreparation,
    exactBytes: Uint8Array,
  ): Promise<{ outcome: "created" | "already_present" }>;
}

export interface OwnerExportStorageAdapter {
  writeOrVerifyExactExportObject(
    claim: OwnerMemberExportClaim,
    exactBytes: Uint8Array,
  ): Promise<{ outcome: "created" | "already_present" }>;
}

/** Export-only queue surface backed by the dedicated owner-export runtime login. */
export interface OwnerExportQueueAdapter {
  claimExport(lifetimeSeconds?: number): Promise<OwnerMemberExportClaim | null>;
  finalizeExport(input: {
    claimId: string;
    claimToken: string;
    observedObjectKey: string;
    observedMediaType: "application/json";
    observedBytes: number;
    observedSha256: string;
  }): Promise<OwnerMemberExportFinalizeResult>;
  failExport(input: {
    claimId: string;
    claimToken: string;
    safeCode: string;
  }): Promise<OwnerMemberExportFinalizeResult>;
}

/** Scheduled maintenance surface backed by the dedicated maintenance database role. */
export interface RetentionControlPlaneAdapter {
  runBoundedRetentionCleanup(): Promise<{ affected: number }>;
}

export interface DeletionMaintenanceQueueAdapter {
  claimDeletionWork(lifetimeSeconds?: number): Promise<DeletionMaintenanceClaim | null>;
  acknowledgeDeletionWork(input: {
    claimId: string;
    claimToken: string;
    outcome: "applied" | "already_absent";
    safeCode: string;
  }): Promise<DeletionMaintenanceResult>;
  failDeletionWork(input: {
    claimId: string;
    claimToken: string;
    safeCode: string;
  }): Promise<DeletionMaintenanceResult>;
}

export interface StorageMaintenanceQueueAdapter {
  claimStorageCleanup(lifetimeSeconds?: number): Promise<OrdinaryStorageCleanupClaim | null>;
  acknowledgeStorageCleanup(input: {
    claimId: string;
    claimToken: string;
    outcome: "applied" | "already_absent";
    safeCode: string;
  }): Promise<OrdinaryStorageCleanupResult>;
  failStorageCleanup(input: {
    claimId: string;
    claimToken: string;
    safeCode: string;
  }): Promise<OrdinaryStorageCleanupResult>;
}

export interface ExactStorageDeletionAdapter {
  deleteExactObject(
    bucket: "ingress" | "egress",
    opaqueObjectKey: string,
  ): Promise<"applied" | "already_absent">;
}

export interface IdentityDeletionAdapter {
  deleteExactIdentity(
    identitySubject: string,
    commandId: string,
  ): Promise<"applied" | "already_absent">;
}

export interface CloudPrivateStorageAdapter {
  getSafeHealth(): Promise<{ ready: true; storage: "private_supabase_storage" }>;
  createCreateOnlyIngressCapability(authorization: IngressUploadAuthorization): Promise<{
    url: string;
    token: string;
    expiresAt: string;
  }>;
  inspectExactPrivateObject(
    bucket: "ingress" | "egress",
    opaqueObjectKey: string,
  ): Promise<PrivateObjectInspection>;
  readExactPendingIngressObject(authorization: PendingUploadValidationAuthorization): Promise<{
    bytes: Uint8Array;
    providerContentType: string;
    detectedMediaType: string;
  }>;
  readExactPrivateObject(authorization: ArtifactDownloadAuthorization): Promise<Uint8Array>;
  deleteExactPrivateObjects(
    bucket: "ingress" | "egress",
    opaqueObjectKeys: readonly string[],
  ): Promise<{ deleted: number }>;
}

/**
 * This is deliberately narrower than the full Netlify Identity admin API. The control plane may
 * remove the member role immediately and may delete an Identity record only after its deletion
 * state machine has reached that exact phase.
 */
export interface IdentityAdministrationAdapter {
  blockMemberAccess(identitySubject: string): Promise<void>;
  consumePairingOperatorAccess(identitySubject: string): Promise<void>;
  deleteMemberIdentity(identitySubject: string): Promise<void>;
}

export interface MemberGatewayRuntime {
  identity: IdentityAdapter;
  identityAdministration: IdentityAdministrationAdapter;
  memberControlPlane: MemberControlPlaneAdapter;
  storage: CloudPrivateStorageAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    identity: "netlify_identity" | "test_identity";
    controlPlane: "restricted_postgres_routines" | "test_control_plane";
    storage: "private_supabase_storage" | "test_storage";
    buildIdentity: string;
  };
}

export interface DeviceGatewayRuntime {
  deviceControlPlane: DeviceControlPlaneAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    controlPlane: "restricted_postgres_routines" | "test_control_plane";
    buildIdentity: string;
  };
}

export interface RetentionRuntime {
  retentionControlPlane: RetentionControlPlaneAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    controlPlane: "restricted_postgres_routines" | "test_control_plane";
    buildIdentity: string;
  };
}

export interface DeletionMaintenanceRuntime {
  queue: DeletionMaintenanceQueueAdapter;
  storageDeletion: ExactStorageDeletionAdapter;
  identityDeletion: IdentityDeletionAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    queue: "restricted_deletion_maintenance_routines" | "test_deletion_queue";
    storage: "exact_private_storage_deleter" | "test_storage_deleter";
    identity: "signed_member_identity_deleter" | "test_identity_deleter";
    buildIdentity: string;
  };
}

export interface StorageMaintenanceRuntime {
  queue: StorageMaintenanceQueueAdapter;
  storageDeletion: ExactStorageDeletionAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    queue: "restricted_storage_cleanup_routines" | "test_storage_cleanup_queue";
    storage: "exact_private_storage_deleter" | "test_storage_deleter";
    buildIdentity: string;
  };
}

export interface OwnerExportRuntime {
  queue: OwnerExportQueueAdapter;
  storage: OwnerExportStorageAdapter;
  adapterIdentity: {
    kind: "production" | "test";
    queue: "restricted_owner_export_routines" | "test_owner_export_queue";
    storage: "exact_create_only_export_writer" | "test_export_writer";
    buildIdentity: string;
  };
}

export class PortalRuntimeUnavailableError extends Error {
  readonly code = "cloud_runtime_unavailable";

  constructor() {
    super("The cloud control-plane runtime is not configured");
    this.name = "PortalRuntimeUnavailableError";
  }
}

interface InstalledRuntimeFactory<Runtime> {
  factory: () => Promise<Runtime>;
  kind: "production" | "test";
}

let installedMemberFactory: InstalledRuntimeFactory<MemberGatewayRuntime> | undefined;
let installedDeviceFactory: InstalledRuntimeFactory<DeviceGatewayRuntime> | undefined;
let installedRetentionFactory: InstalledRuntimeFactory<RetentionRuntime> | undefined;
let installedDeletionMaintenanceFactory:
  | InstalledRuntimeFactory<DeletionMaintenanceRuntime>
  | undefined;
let installedStorageMaintenanceFactory:
  | InstalledRuntimeFactory<StorageMaintenanceRuntime>
  | undefined;
let installedOwnerExportFactory: InstalledRuntimeFactory<OwnerExportRuntime> | undefined;

/**
 * Provider-specific composition is installed explicitly by each production Function entrypoint.
 * No deterministic adapter is selected from an environment flag, and production fails closed while
 * its factory is absent.
 */
export function installMemberGatewayRuntimeFactory(
  factory: () => Promise<MemberGatewayRuntime>,
): void {
  installedMemberFactory = { factory, kind: "production" };
}

/** Conspicuous test-only seam. Production refuses it even if an environment flag asks for it. */
export function installTestMemberGatewayRuntimeFactoryForTests(
  factory: () => Promise<MemberGatewayRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") {
    throw new PortalRuntimeUnavailableError();
  }
  installedMemberFactory = { factory, kind: "test" };
}

/** Test isolation only; never callable in a production process. */
export function resetMemberGatewayRuntimeFactoryForTests(
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") {
    throw new PortalRuntimeUnavailableError();
  }
  installedMemberFactory = undefined;
}

export async function getMemberGatewayRuntime(): Promise<MemberGatewayRuntime> {
  if (!installedMemberFactory) throw new PortalRuntimeUnavailableError();
  if (process.env.NODE_ENV === "production" && installedMemberFactory.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedMemberFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}

export function installDeviceGatewayRuntimeFactory(
  factory: () => Promise<DeviceGatewayRuntime>,
): void {
  installedDeviceFactory = { factory, kind: "production" };
}

export function installTestDeviceGatewayRuntimeFactoryForTests(
  factory: () => Promise<DeviceGatewayRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedDeviceFactory = { factory, kind: "test" };
}

export function resetDeviceGatewayRuntimeFactoryForTests(
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedDeviceFactory = undefined;
}

export async function getDeviceGatewayRuntime(): Promise<DeviceGatewayRuntime> {
  if (!installedDeviceFactory) throw new PortalRuntimeUnavailableError();
  if (process.env.NODE_ENV === "production" && installedDeviceFactory.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedDeviceFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}

export function installRetentionRuntimeFactory(factory: () => Promise<RetentionRuntime>): void {
  installedRetentionFactory = { factory, kind: "production" };
}

export function installTestRetentionRuntimeFactoryForTests(
  factory: () => Promise<RetentionRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedRetentionFactory = { factory, kind: "test" };
}

export function resetRetentionRuntimeFactoryForTests(nodeEnvironment = process.env.NODE_ENV): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedRetentionFactory = undefined;
}

export async function getRetentionRuntime(): Promise<RetentionRuntime> {
  if (!installedRetentionFactory) throw new PortalRuntimeUnavailableError();
  if (process.env.NODE_ENV === "production" && installedRetentionFactory.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedRetentionFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}

export function installDeletionMaintenanceRuntimeFactory(
  factory: () => Promise<DeletionMaintenanceRuntime>,
): void {
  installedDeletionMaintenanceFactory = { factory, kind: "production" };
}

export function installTestDeletionMaintenanceRuntimeFactoryForTests(
  factory: () => Promise<DeletionMaintenanceRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedDeletionMaintenanceFactory = { factory, kind: "test" };
}

export function resetDeletionMaintenanceRuntimeFactoryForTests(
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedDeletionMaintenanceFactory = undefined;
}

export async function getDeletionMaintenanceRuntime(): Promise<DeletionMaintenanceRuntime> {
  if (!installedDeletionMaintenanceFactory) throw new PortalRuntimeUnavailableError();
  if (
    process.env.NODE_ENV === "production" &&
    installedDeletionMaintenanceFactory.kind !== "production"
  ) {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedDeletionMaintenanceFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}

export function installStorageMaintenanceRuntimeFactory(
  factory: () => Promise<StorageMaintenanceRuntime>,
): void {
  installedStorageMaintenanceFactory = { factory, kind: "production" };
}

export function installTestStorageMaintenanceRuntimeFactoryForTests(
  factory: () => Promise<StorageMaintenanceRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedStorageMaintenanceFactory = { factory, kind: "test" };
}

export function resetStorageMaintenanceRuntimeFactoryForTests(
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedStorageMaintenanceFactory = undefined;
}

export async function getStorageMaintenanceRuntime(): Promise<StorageMaintenanceRuntime> {
  if (!installedStorageMaintenanceFactory) throw new PortalRuntimeUnavailableError();
  if (
    process.env.NODE_ENV === "production" &&
    installedStorageMaintenanceFactory.kind !== "production"
  ) {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedStorageMaintenanceFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}

export function installOwnerExportRuntimeFactory(factory: () => Promise<OwnerExportRuntime>): void {
  installedOwnerExportFactory = { factory, kind: "production" };
}

export function installTestOwnerExportRuntimeFactoryForTests(
  factory: () => Promise<OwnerExportRuntime>,
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedOwnerExportFactory = { factory, kind: "test" };
}

export function resetOwnerExportRuntimeFactoryForTests(
  nodeEnvironment = process.env.NODE_ENV,
): void {
  if (nodeEnvironment === "production") throw new PortalRuntimeUnavailableError();
  installedOwnerExportFactory = undefined;
}

export async function getOwnerExportRuntime(): Promise<OwnerExportRuntime> {
  if (!installedOwnerExportFactory) throw new PortalRuntimeUnavailableError();
  if (process.env.NODE_ENV === "production" && installedOwnerExportFactory.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  const runtime = await installedOwnerExportFactory.factory();
  if (process.env.NODE_ENV === "production" && runtime.adapterIdentity.kind !== "production") {
    throw new PortalRuntimeUnavailableError();
  }
  return runtime;
}
