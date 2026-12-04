/**
 * Netlify release governor — terminal release boundary, not a rehearsal tool.
 * Production publication is one-shot, member-only by default, and key-idempotent.
 */

export const RELEASE_GOVERNOR_SCHEMA = "agng-netlify-release-governor-v1" as const;
export const PRODUCTION_DEPLOY_CREDIT_RATE = 15 as const;

export type OperationClass = "LOCAL_REHEARSAL" | "PROVIDER_FREE_PROOF" | "PRODUCTION_RELEASE";

export type SiteId = "member" | "device" | "deletion-storage" | "retention" | "unrelated";

export type ReleaseDecision =
  | "NOOP_ALREADY_PUBLISHED"
  | "ONE_MEMBER_PUBLICATION_REQUIRED"
  | "BLOCKED_EXACT_SOURCE_SITE_OR_CONFIG_MISMATCH"
  | "REJECTED_MULTI_SITE"
  | "REJECTED_REHEARSAL_AS_PRODUCTION"
  | "REJECTED_RELEASE_KEY_CONSUMED"
  | "REJECTED_SINGLE_FLIGHT"
  | "REJECTED_CREDITS_OR_AMBIGUITY"
  | "UNKNOWN_QUARANTINED";

export type LeaseState =
  | "OPEN"
  | "ISSUED"
  | "TRANSMITTED"
  | "COMMITTED"
  | "NOOP_ADMITTED"
  | "CONSUMED"
  | "REJECTED"
  | "UNKNOWN_QUARANTINED"
  | "CLOSED";

export type ReleaseIntent = {
  schemaVersion: typeof RELEASE_GOVERNOR_SCHEMA;
  operationClass: OperationClass;
  /** Exact provider site id (UUID), not a unit nickname alone. */
  providerSiteId: string;
  unitId: "member";
  sourceTreeDigestSha256: string;
  artifactDigestSha256: string;
  configEpochSha256: string;
  releaseEpochId: string;
  titleClass: string;
  /** Maximum billable production deploys this intent may create. */
  maxBillableProductionDeploys: 0 | 1;
  /** Explicit changed-site set; must be exactly {member} for first reopen. */
  changedSiteSet: readonly ["member"];
};

export type LeaseRecord = {
  releaseKey: string;
  state: LeaseState;
  intent: ReleaseIntent;
  issuedAt: string;
  providerDeployId?: string;
  decision?: ReleaseDecision;
  reason?: string;
};

export type GovernorLedger = {
  schemaVersion: typeof RELEASE_GOVERNOR_SCHEMA;
  openLeaseReleaseKey: string | null;
  leases: Record<string, LeaseRecord>;
  consumedReleaseKeys: string[];
  rejectedCount: number;
};
