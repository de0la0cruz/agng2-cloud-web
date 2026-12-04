export type StationAvailability =
  | "online"
  | "offline"
  | "paused"
  | "degraded"
  | "incompatible_protocol";

export interface StationProjection {
  availability: StationAvailability;
  lastHeartbeatAt: string | null;
  protocolVersion: string;
  queueDepth: number;
  acceptingNewWork: boolean;
}

export interface MemberProjection {
  displayName: string;
  accountStatus: "pending_owner_approval" | "active" | "suspended" | "deletion_pending" | "deleted";
  policyVersion: string;
  providerJobsUsedToday: number;
  providerJobsDailyLimit: number;
  pendingIngressBytes: number;
  pendingIngressLimitBytes: number;
}

export interface JobProjection {
  id: string;
  title: string;
  kind: "chat" | "artifact";
  state:
    | "queued_cloud"
    | "leased"
    | "accepted_local"
    | "running_local"
    | "result_pending_delivery"
    | "completed"
    | "failed_retryable"
    | "failed_terminal"
    | "expired";
  updatedAt: string;
  safeStatus: string;
}

export interface FileProjection {
  id: string;
  displayName: string;
  bytes: number;
  state: "awaiting_upload" | "staged" | "imported_local" | "quarantined" | "expired";
  expiresAt: string | null;
}

export interface ArtifactProjection {
  id: string;
  title: string;
  type: string;
  checksumLabel: string;
  canonicalLocation: "local_owner_station";
  cloudCopyExpiresAt: string | null;
  pinned: boolean;
}

export interface MemoryProjection {
  id: string;
  name: string;
  scope: string;
  savedAt: string;
}

export interface PortalWorkspaceProjection {
  station: StationProjection;
  member: MemberProjection;
  jobs: readonly JobProjection[];
  files: readonly FileProjection[];
  artifacts: readonly ArtifactProjection[];
  memories: readonly MemoryProjection[];
}

export const deterministicMockWorkspace: PortalWorkspaceProjection = {
  station: {
    availability: "offline",
    lastHeartbeatAt: "2030-01-01T11:58:00.000Z",
    protocolVersion: "1.0.0",
    queueDepth: 1,
    acceptingNewWork: true,
  },
  member: {
    displayName: "Deterministic test member",
    accountStatus: "active",
    policyVersion: "cloud-privacy-v1",
    providerJobsUsedToday: 0,
    providerJobsDailyLimit: 0,
    pendingIngressBytes: 524_288,
    pendingIngressLimitBytes: 26_214_400,
  },
  jobs: [
    {
      id: "job_mock_0001",
      title: "Source-bounded outline",
      kind: "artifact",
      state: "queued_cloud",
      updatedAt: "2030-01-01T11:57:00.000Z",
      safeStatus: "Waiting for the owner station. Processing has not started.",
    },
    {
      id: "job_mock_0002",
      title: "Terminology comparison",
      kind: "chat",
      state: "completed",
      updatedAt: "2030-01-01T10:30:00.000Z",
      safeStatus: "Private result copy delivered.",
    },
  ],
  files: [
    {
      id: "upload_mock_0001",
      displayName: "sample-notes.txt",
      bytes: 524_288,
      state: "staged",
      expiresAt: "2030-01-04T11:57:00.000Z",
    },
  ],
  artifacts: [
    {
      id: "artifact_mock_0001",
      title: "Terminology comparison",
      type: "summary",
      checksumLabel: "sha256: 47e9…d1a2",
      canonicalLocation: "local_owner_station",
      cloudCopyExpiresAt: "2030-01-31T10:30:00.000Z",
      pinned: false,
    },
  ],
  memories: [
    {
      id: "memory_mock_0001",
      name: "Preferred comparison format",
      scope: "Formatting preference only",
      savedAt: "2030-01-01T10:35:00.000Z",
    },
  ],
};

export const deterministicMockMemberWorkspace: MemberWorkspaceProjection = {
  projectionVersion: "agng-member-workspace-v1",
  accountStatus: "active",
  currentPolicyAccepted: true,
  profile: {
    displayName: "Deterministic test member",
    locale: "en-US",
    timezone: "America/Detroit",
  },
  settings: {
    conversationProjectionEnabled: false,
    memoryEnabled: true,
    defaultRetentionDays: 30,
  },
  quota: {
    profileVersion: 1,
    maxFileBytes: 10 * 1024 * 1024,
    maxFilesPerJob: 5,
    maxQueuedOrRunningJobs: 2,
    maxResultBytes: 2 * 1024 * 1024,
    providerJobsRemainingToday: 0,
    providerTokensRemainingToday: 0,
    providerBudgetMicrousdRemaining: 0,
  },
  updatedAt: "2030-01-01T12:00:00.000Z",
};

export const artifactTypes = [
  "monograph",
  "dictionary entry",
  "summary",
  "synthesis",
  "mental map",
  "conceptual framework",
  "schema",
  "outline",
  "flowchart",
] as const;
import type { MemberWorkspaceProjection } from "@agng/cloud-contracts";
