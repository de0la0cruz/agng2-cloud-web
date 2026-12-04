import { MEMBER_PROVIDER_SITE_ID, releaseKey, sourceReleaseDigest } from "./governor.js";
import {
  PRODUCTION_DEPLOY_CREDIT_RATE,
  RELEASE_GOVERNOR_SCHEMA,
  type LeaseRecord,
  type ReleaseIntent,
} from "./types.js";

/**
 * Source-only policy for the later non-agent release broker.
 *
 * This module has no Netlify SDK, fetch, credential, or environment access.
 * It can validate an immutable release envelope and execute an offline replay
 * with a deliberately fake credential label, but cannot publish anything.
 */
export const OPAQUE_BROKER_SCHEMA = "agng-netlify-opaque-release-broker-v1" as const;
export const OPAQUE_BROKER_RUNTIME_ENABLED = false as const;
export const OPAQUE_BROKER_NONCLAIM =
  "Source-only broker policy; no provider credential, egress, deploy, rollback, or live secret ingress is available here." as const;

export const RECONCILIATION_READS = [
  "DEPLOY_SET",
  "FILE_MANIFEST",
  "EDGE_FUNCTION_MANIFEST",
  "PUBLISHED_POINTER",
  "METER",
  "ALL_FIVE_QUEUE",
] as const;

export type ReconciliationRead = (typeof RECONCILIATION_READS)[number];

export type FinalImmutableReleaseIntent = {
  schemaVersion: typeof OPAQUE_BROKER_SCHEMA;
  release: ReleaseIntent;
  releaseKey: string;
  expectedOldPublishedDeployId: string;
  preboundRollbackDeployId: string;
  exactCreditRate: typeof PRODUCTION_DEPLOY_CREDIT_RATE;
  gateC: true;
  gateR: true;
  quietWindow: true;
  ownerProRestored: true;
  providerSideBuildRequired: false;
  agentLevelRetryCount: 0;
};

export type PreboundRollbackPointerLease = {
  schemaVersion: typeof OPAQUE_BROKER_SCHEMA;
  targetSiteId: typeof MEMBER_PROVIDER_SITE_ID;
  currentPublishedDeployId: string;
  preboundRollbackDeployId: string;
  oneEffect: true;
  createsDeployObject: false;
  retryCount: 0;
};

export type OfflineFakeCredentialReplayInput = {
  finalIntent: FinalImmutableReleaseIntent;
  lease: LeaseRecord;
  fakeCredentialLabel: string;
  providerEgressDenied: true;
  reconciliationReads: readonly ReconciliationRead[];
  rollbackLease: PreboundRollbackPointerLease;
};

export type OfflineFakeCredentialReplayReceipt = {
  schemaVersion: typeof OPAQUE_BROKER_SCHEMA;
  status: "OFFLINE_FAKE_CREDENTIAL_EGRESS_DENIED_REPLAY_GREEN";
  providerEgressAttemptCount: 0;
  rawCredentialAccepted: false;
  runtimeEnabled: typeof OPAQUE_BROKER_RUNTIME_ENABLED;
  arbitrarySiteOrApiCapability: "NONE";
  targetSiteSet: readonly [typeof MEMBER_PROVIDER_SITE_ID];
  deployCreationLimit: 1;
  retryCapability: "NONE";
  boundedReconciliationMethod: "GREEN";
  distinctPreboundRollbackPointerMethod: "GREEN";
  nonclaim: typeof OPAQUE_BROKER_NONCLAIM;
};

export class OpaqueBrokerPolicyError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "OpaqueBrokerPolicyError";
  }
}

/** Validate the only release envelope a future non-agent executor may receive. */
export function assertFinalImmutableReleaseIntent(
  intent: FinalImmutableReleaseIntent,
): FinalImmutableReleaseIntent {
  if (intent.schemaVersion !== OPAQUE_BROKER_SCHEMA) {
    throw new OpaqueBrokerPolicyError("schema", "unexpected broker schema");
  }
  const release = intent.release;
  if (
    release.schemaVersion !== RELEASE_GOVERNOR_SCHEMA ||
    release.operationClass !== "PRODUCTION_RELEASE" ||
    release.providerSiteId !== MEMBER_PROVIDER_SITE_ID ||
    release.unitId !== "member" ||
    release.changedSiteSet.length !== 1 ||
    release.changedSiteSet[0] !== "member" ||
    release.maxBillableProductionDeploys !== 1
  ) {
    throw new OpaqueBrokerPolicyError("release_scope", "member-only one-deploy scope required");
  }
  if (
    intent.exactCreditRate !== PRODUCTION_DEPLOY_CREDIT_RATE ||
    !intent.gateC ||
    !intent.gateR ||
    !intent.quietWindow ||
    !intent.ownerProRestored ||
    intent.providerSideBuildRequired ||
    intent.agentLevelRetryCount !== 0
  ) {
    throw new OpaqueBrokerPolicyError(
      "release_predicates",
      "immutable release predicates not satisfied",
    );
  }
  if (
    !isBoundedDeployId(intent.expectedOldPublishedDeployId) ||
    !isBoundedDeployId(intent.preboundRollbackDeployId)
  ) {
    throw new OpaqueBrokerPolicyError(
      "deploy_pointer",
      "prebound deploy pointers must be opaque bounded IDs",
    );
  }
  const expectedReleaseKey = releaseKey({
    providerSiteId: release.providerSiteId,
    unitId: release.unitId,
    sourceReleaseDigest: sourceReleaseDigest(release),
    titleClass: release.titleClass,
  });
  if (intent.releaseKey !== expectedReleaseKey) {
    throw new OpaqueBrokerPolicyError(
      "release_key",
      "release key does not bind the immutable release",
    );
  }
  return intent;
}

/** Reconciliation is read-only and limited to the six predeclared observations. */
export function assertBoundedReconciliationReads(
  reads: readonly ReconciliationRead[],
): readonly ReconciliationRead[] {
  if (reads.length === 0) {
    throw new OpaqueBrokerPolicyError("reconciliation", "at least one bounded read is required");
  }
  const seen = new Set<ReconciliationRead>();
  for (const read of reads) {
    if (!RECONCILIATION_READS.includes(read)) {
      throw new OpaqueBrokerPolicyError("reconciliation", `unapproved read ${String(read)}`);
    }
    if (seen.has(read)) {
      throw new OpaqueBrokerPolicyError("reconciliation", `duplicate read ${read}`);
    }
    seen.add(read);
  }
  return Object.freeze([...reads]);
}

/** Rollback has its own lease and can only repoint the one member site. */
export function assertPreboundRollbackPointerLease(
  lease: PreboundRollbackPointerLease,
  finalIntent: FinalImmutableReleaseIntent,
): PreboundRollbackPointerLease {
  if (
    lease.schemaVersion !== OPAQUE_BROKER_SCHEMA ||
    lease.targetSiteId !== MEMBER_PROVIDER_SITE_ID ||
    !lease.oneEffect ||
    lease.createsDeployObject ||
    lease.retryCount !== 0 ||
    lease.currentPublishedDeployId !== finalIntent.expectedOldPublishedDeployId ||
    lease.preboundRollbackDeployId !== finalIntent.preboundRollbackDeployId ||
    !isBoundedDeployId(lease.currentPublishedDeployId) ||
    !isBoundedDeployId(lease.preboundRollbackDeployId)
  ) {
    throw new OpaqueBrokerPolicyError("rollback_scope", "invalid prebound rollback-pointer lease");
  }
  return lease;
}

/**
 * Offline replay intentionally accepts a fake label, never a credential value,
 * and performs zero network calls. A future production broker must be a
 * separate non-agent executor and cannot be enabled by this function.
 */
export function replayFakeCredentialWithProviderEgressDenied(
  input: OfflineFakeCredentialReplayInput,
): OfflineFakeCredentialReplayReceipt {
  const finalIntent = assertFinalImmutableReleaseIntent(input.finalIntent);
  if (
    input.lease.releaseKey !== finalIntent.releaseKey ||
    input.lease.state !== "ISSUED" ||
    input.lease.intent.providerSiteId !== MEMBER_PROVIDER_SITE_ID
  ) {
    throw new OpaqueBrokerPolicyError("lease", "only the exact issued member lease is replayable");
  }
  if (!input.providerEgressDenied) {
    throw new OpaqueBrokerPolicyError("egress", "offline replay requires provider egress denied");
  }
  if (!/^FAKE_[A-Z0-9_]{6,64}$/.test(input.fakeCredentialLabel)) {
    throw new OpaqueBrokerPolicyError(
      "fake_credential",
      "only a bounded fake credential label is admissible",
    );
  }
  assertBoundedReconciliationReads(input.reconciliationReads);
  assertPreboundRollbackPointerLease(input.rollbackLease, finalIntent);
  return Object.freeze({
    schemaVersion: OPAQUE_BROKER_SCHEMA,
    status: "OFFLINE_FAKE_CREDENTIAL_EGRESS_DENIED_REPLAY_GREEN",
    providerEgressAttemptCount: 0,
    rawCredentialAccepted: false,
    runtimeEnabled: false,
    arbitrarySiteOrApiCapability: "NONE",
    targetSiteSet: [MEMBER_PROVIDER_SITE_ID] as const,
    deployCreationLimit: 1,
    retryCapability: "NONE",
    boundedReconciliationMethod: "GREEN",
    distinctPreboundRollbackPointerMethod: "GREEN",
    nonclaim: OPAQUE_BROKER_NONCLAIM,
  });
}

function isBoundedDeployId(value: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,127}$/.test(value);
}
