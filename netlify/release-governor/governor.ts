import { createHash } from "node:crypto";

import type { GovernorLedger, LeaseRecord, ReleaseDecision, ReleaseIntent } from "./types.js";
import { PRODUCTION_DEPLOY_CREDIT_RATE, RELEASE_GOVERNOR_SCHEMA } from "./types.js";

/** Known AGNG production site UUIDs from incident ledger (public IDs). */
export const MEMBER_PROVIDER_SITE_ID = "742a0fab-3c8f-4df7-af56-bea812128f1b";
export const DEVICE_PROVIDER_SITE_ID = "299e2911-0de3-48d5-a84a-52893306e8b7";
export const DELETION_STORAGE_PROVIDER_SITE_ID = "cbb0058b-a036-48ec-b31f-7636f27c6d05";
export const RETENTION_PROVIDER_SITE_ID = "37c39a3d-eae2-44b2-8440-33ee2bb8e18a";
export const UNRELATED_PROVIDER_SITE_ID = "75b64921-afea-482a-9a7b-583af71f2b30";

export const FORBIDDEN_PRODUCTION_TITLE_CLASSES = Object.freeze([
  "safe-baseline-v1",
  "agng-netlify-corrected-deploy-containment-v1",
  "emergency-containment",
  "probe",
  "rehearsal",
  "recovery-probe",
] as const);

const SHA256_HEX = /^[0-9a-f]{64}$/;

export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

export function emptyLedger(): GovernorLedger {
  return {
    schemaVersion: RELEASE_GOVERNOR_SCHEMA,
    openLeaseReleaseKey: null,
    leases: {},
    consumedReleaseKeys: [],
    rejectedCount: 0,
  };
}

/**
 * SOURCE_RELEASE_DIGEST binds immutable source+artifact+config for an epoch.
 */
export function sourceReleaseDigest(parts: {
  sourceTreeDigestSha256: string;
  artifactDigestSha256: string;
  configEpochSha256: string;
  releaseEpochId: string;
}): string {
  return sha256Hex(
    [
      parts.sourceTreeDigestSha256,
      parts.artifactDigestSha256,
      parts.configEpochSha256,
      parts.releaseEpochId,
    ].join("\n"),
  );
}

/**
 * RELEASE_KEY is the durable idempotency identity for one site+digest+epoch.
 */
export function releaseKey(parts: {
  providerSiteId: string;
  unitId: string;
  sourceReleaseDigest: string;
  titleClass: string;
}): string {
  return sha256Hex(
    [parts.providerSiteId, parts.unitId, parts.sourceReleaseDigest, parts.titleClass].join("\n"),
  );
}

export type AdmitResult =
  | { ok: true; lease: LeaseRecord; decision: "ADMITTED_FOR_TRANSMIT" | "NOOP_ALREADY_PUBLISHED" }
  | { ok: false; decision: ReleaseDecision; reason: string; lease?: LeaseRecord };

function reject(
  ledger: GovernorLedger,
  decision: ReleaseDecision,
  reason: string,
  _intent?: ReleaseIntent,
): AdmitResult {
  ledger.rejectedCount += 1;
  return { ok: false, decision, reason };
}

/**
 * Admit a production release intent under single-flight + release-key law.
 * Does not call Netlify. Transmission is a separate broker step.
 */
export function admitReleaseIntent(
  ledger: GovernorLedger,
  intent: ReleaseIntent,
  options: {
    nowIso?: string;
    /** If true, published snapshot already matches sealed artifact. */
    alreadyPublishedMatch?: boolean;
    /** Visible free credits for production-deploy meter, if known. */
    availableProductionDeployCredits?: number | null;
    /** If true, billing residual is an active unknown meter (block). */
    activeUnknownMeter?: boolean;
  } = {},
): AdmitResult {
  if (intent.schemaVersion !== RELEASE_GOVERNOR_SCHEMA) {
    return reject(ledger, "BLOCKED_EXACT_SOURCE_SITE_OR_CONFIG_MISMATCH", "schema_version");
  }
  if (intent.operationClass !== "PRODUCTION_RELEASE") {
    return reject(
      ledger,
      "REJECTED_REHEARSAL_AS_PRODUCTION",
      `operationClass ${intent.operationClass} is not PRODUCTION_RELEASE`,
    );
  }
  if (intent.unitId !== "member") {
    return reject(ledger, "REJECTED_MULTI_SITE", "only member unit is admissible for first reopen");
  }
  if (intent.providerSiteId !== MEMBER_PROVIDER_SITE_ID) {
    return reject(ledger, "REJECTED_MULTI_SITE", "providerSiteId is not the exact member site");
  }
  if (intent.changedSiteSet.length !== 1 || intent.changedSiteSet[0] !== "member") {
    return reject(ledger, "REJECTED_MULTI_SITE", "changedSiteSet must be exactly {member}");
  }
  for (const dig of [
    intent.sourceTreeDigestSha256,
    intent.artifactDigestSha256,
    intent.configEpochSha256,
  ]) {
    if (!SHA256_HEX.test(dig)) {
      return reject(
        ledger,
        "BLOCKED_EXACT_SOURCE_SITE_OR_CONFIG_MISMATCH",
        "digest fields must be 64 lower-hex",
      );
    }
  }
  if (
    FORBIDDEN_PRODUCTION_TITLE_CLASSES.some((c) =>
      intent.titleClass.toLowerCase().includes(c.toLowerCase()),
    )
  ) {
    return reject(
      ledger,
      "REJECTED_REHEARSAL_AS_PRODUCTION",
      `titleClass ${intent.titleClass} is a rehearsal/containment class`,
    );
  }
  if (intent.maxBillableProductionDeploys > 1) {
    return reject(
      ledger,
      "REJECTED_CREDITS_OR_AMBIGUITY",
      "maxBillableProductionDeploys must be 0 or 1",
    );
  }
  if (options.activeUnknownMeter) {
    return reject(
      ledger,
      "REJECTED_CREDITS_OR_AMBIGUITY",
      "active unknown meter residual blocks credit restore path",
    );
  }
  if (
    typeof options.availableProductionDeployCredits === "number" &&
    options.availableProductionDeployCredits < PRODUCTION_DEPLOY_CREDIT_RATE &&
    intent.maxBillableProductionDeploys === 1 &&
    !options.alreadyPublishedMatch
  ) {
    return reject(
      ledger,
      "REJECTED_CREDITS_OR_AMBIGUITY",
      "insufficient production-deploy credits for one 15-credit publication",
    );
  }

  if (ledger.openLeaseReleaseKey) {
    return reject(
      ledger,
      "REJECTED_SINGLE_FLIGHT",
      `open lease ${ledger.openLeaseReleaseKey.slice(0, 16)}…`,
    );
  }

  const srd = sourceReleaseDigest(intent);
  const key = releaseKey({
    providerSiteId: intent.providerSiteId,
    unitId: intent.unitId,
    sourceReleaseDigest: srd,
    titleClass: intent.titleClass,
  });

  if (ledger.consumedReleaseKeys.includes(key) || ledger.leases[key]?.state === "CONSUMED") {
    // Fourth arg is ReleaseIntent (typed), not a LeaseRecord — reject() only
    // increments rejectedCount and returns the decision; lease is not attached.
    return reject(ledger, "REJECTED_RELEASE_KEY_CONSUMED", "release key already consumed", intent);
  }

  const now = options.nowIso ?? new Date().toISOString();

  if (options.alreadyPublishedMatch) {
    const lease: LeaseRecord = {
      releaseKey: key,
      state: "NOOP_ADMITTED",
      intent: { ...intent, maxBillableProductionDeploys: 0 },
      issuedAt: now,
      decision: "NOOP_ALREADY_PUBLISHED",
      reason: "published snapshot matches sealed artifact; zero production trigger",
    };
    ledger.leases[key] = lease;
    ledger.consumedReleaseKeys.push(key);
    return { ok: true, lease, decision: "NOOP_ALREADY_PUBLISHED" };
  }

  if (intent.maxBillableProductionDeploys !== 1) {
    return reject(
      ledger,
      "BLOCKED_EXACT_SOURCE_SITE_OR_CONFIG_MISMATCH",
      "publication required but maxBillableProductionDeploys is not 1",
    );
  }

  const lease: LeaseRecord = {
    releaseKey: key,
    state: "ISSUED",
    intent,
    issuedAt: now,
  };
  ledger.leases[key] = lease;
  ledger.openLeaseReleaseKey = key;
  return { ok: true, lease, decision: "ADMITTED_FOR_TRANSMIT" };
}

/** Record successful provider deploy id and consume key (no retry). */
export function commitLease(
  ledger: GovernorLedger,
  releaseKeyValue: string,
  providerDeployId: string,
): { ok: true } | { ok: false; reason: string } {
  const lease = ledger.leases[releaseKeyValue];
  if (!lease || (lease.state !== "ISSUED" && lease.state !== "TRANSMITTED")) {
    return { ok: false, reason: "lease not open for commit" };
  }
  if (ledger.openLeaseReleaseKey !== releaseKeyValue) {
    return { ok: false, reason: "not the open lease" };
  }
  lease.state = "COMMITTED";
  lease.providerDeployId = providerDeployId;
  lease.decision = "ONE_MEMBER_PUBLICATION_REQUIRED";
  ledger.openLeaseReleaseKey = null;
  if (!ledger.consumedReleaseKeys.includes(releaseKeyValue)) {
    ledger.consumedReleaseKeys.push(releaseKeyValue);
  }
  lease.state = "CONSUMED";
  return { ok: true };
}

/** Mark ambiguous transmission; never auto-retry. */
export function quarantineLease(
  ledger: GovernorLedger,
  releaseKeyValue: string,
  reason: string,
): void {
  const lease = ledger.leases[releaseKeyValue];
  if (!lease) return;
  lease.state = "UNKNOWN_QUARANTINED";
  lease.decision = "UNKNOWN_QUARANTINED";
  lease.reason = reason;
  if (ledger.openLeaseReleaseKey === releaseKeyValue) {
    ledger.openLeaseReleaseKey = null;
  }
  if (!ledger.consumedReleaseKeys.includes(releaseKeyValue)) {
    ledger.consumedReleaseKeys.push(releaseKeyValue);
  }
}

/** Reject multi-site expansion at the governor boundary. */
export function rejectFourSiteExpansion(siteIds: string[]): AdmitResult {
  if (siteIds.length !== 1 || siteIds[0] !== MEMBER_PROVIDER_SITE_ID) {
    return {
      ok: false,
      decision: "REJECTED_MULTI_SITE",
      reason: `refusing ${siteIds.length} sites; member-only required`,
    };
  }
  return {
    ok: false,
    decision: "BLOCKED_EXACT_SOURCE_SITE_OR_CONFIG_MISMATCH",
    reason: "use admitReleaseIntent for member-only intents",
  };
}

/** Raw CLI/API production bypass attempts are never admitted. */
export function rejectRawProductionBypass(path: string): AdmitResult {
  return {
    ok: false,
    decision: "REJECTED_REHEARSAL_AS_PRODUCTION",
    reason: `raw production path prohibited: ${path}`,
  };
}
