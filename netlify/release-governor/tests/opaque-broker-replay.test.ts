import assert from "node:assert/strict";
import { test } from "vitest";

import { MEMBER_PROVIDER_SITE_ID, admitReleaseIntent, emptyLedger } from "../governor";
import {
  OPAQUE_BROKER_RUNTIME_ENABLED,
  OpaqueBrokerPolicyError,
  assertBoundedReconciliationReads,
  replayFakeCredentialWithProviderEgressDenied,
  type FinalImmutableReleaseIntent,
  type PreboundRollbackPointerLease,
} from "../opaque-broker";
import { RELEASE_GOVERNOR_SCHEMA, type ReleaseIntent } from "../types";

const dig = (n: number) => n.toString(16).padStart(64, "0");

function release(): ReleaseIntent {
  return {
    schemaVersion: RELEASE_GOVERNOR_SCHEMA,
    operationClass: "PRODUCTION_RELEASE",
    providerSiteId: MEMBER_PROVIDER_SITE_ID,
    unitId: "member",
    sourceTreeDigestSha256: dig(1),
    artifactDigestSha256: dig(2),
    configEpochSha256: dig(3),
    releaseEpochId: "node24-offline-replay",
    titleClass: "member-ui-governed-v1",
    maxBillableProductionDeploys: 1,
    changedSiteSet: ["member"],
  };
}

function inputs() {
  const ledger = emptyLedger();
  const admitted = admitReleaseIntent(ledger, release());
  assert.equal(admitted.ok, true);
  if (!admitted.ok) throw new Error("fixture admission must succeed");
  const finalIntent: FinalImmutableReleaseIntent = {
    schemaVersion: "agng-netlify-opaque-release-broker-v1",
    release: admitted.lease.intent,
    releaseKey: admitted.lease.releaseKey,
    expectedOldPublishedDeployId: "deploy_old_12345678",
    preboundRollbackDeployId: "deploy_rollback_12345678",
    exactCreditRate: 15,
    gateC: true,
    gateR: true,
    quietWindow: true,
    ownerProRestored: true,
    providerSideBuildRequired: false,
    agentLevelRetryCount: 0,
  };
  const rollbackLease: PreboundRollbackPointerLease = {
    schemaVersion: "agng-netlify-opaque-release-broker-v1",
    targetSiteId: MEMBER_PROVIDER_SITE_ID,
    currentPublishedDeployId: finalIntent.expectedOldPublishedDeployId,
    preboundRollbackDeployId: finalIntent.preboundRollbackDeployId,
    oneEffect: true,
    createsDeployObject: false,
    retryCount: 0,
  };
  return { finalIntent, lease: admitted.lease, rollbackLease };
}

test("offline fake-credential replay performs zero provider egress", () => {
  const { finalIntent, lease, rollbackLease } = inputs();
  let forbiddenProviderEgressCalls = 0;
  const priorFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    forbiddenProviderEgressCalls += 1;
    throw new Error("provider egress is forbidden in offline replay");
  };
  try {
    const receipt = replayFakeCredentialWithProviderEgressDenied({
      finalIntent,
      lease,
      fakeCredentialLabel: "FAKE_NETLIFY_OFFLINE_REPLAY",
      providerEgressDenied: true,
      reconciliationReads: [
        "DEPLOY_SET",
        "FILE_MANIFEST",
        "EDGE_FUNCTION_MANIFEST",
        "PUBLISHED_POINTER",
        "METER",
        "ALL_FIVE_QUEUE",
      ],
      rollbackLease,
    });
    assert.equal(receipt.status, "OFFLINE_FAKE_CREDENTIAL_EGRESS_DENIED_REPLAY_GREEN");
    assert.equal(receipt.providerEgressAttemptCount, 0);
    assert.equal(forbiddenProviderEgressCalls, 0);
    assert.equal(receipt.rawCredentialAccepted, false);
    assert.equal(OPAQUE_BROKER_RUNTIME_ENABLED, false);
  } finally {
    globalThis.fetch = priorFetch;
  }
});

test("broker rejects arbitrary reads, raw-looking labels, and deploy-creating rollback", () => {
  const { finalIntent, lease, rollbackLease } = inputs();
  assert.throws(
    () => assertBoundedReconciliationReads(["DELETE_SITE" as never]),
    (error: unknown) => error instanceof OpaqueBrokerPolicyError && error.code === "reconciliation",
  );
  assert.throws(
    () =>
      replayFakeCredentialWithProviderEgressDenied({
        finalIntent,
        lease,
        fakeCredentialLabel: "nlp_real_token_looks_like_secret",
        providerEgressDenied: true,
        reconciliationReads: ["DEPLOY_SET"],
        rollbackLease,
      }),
    (error: unknown) =>
      error instanceof OpaqueBrokerPolicyError && error.code === "fake_credential",
  );
  assert.throws(
    () =>
      replayFakeCredentialWithProviderEgressDenied({
        finalIntent,
        lease,
        fakeCredentialLabel: "FAKE_NETLIFY_OFFLINE_REPLAY",
        providerEgressDenied: true,
        reconciliationReads: ["DEPLOY_SET"],
        rollbackLease: {
          ...rollbackLease,
          createsDeployObject: true,
        } as unknown as PreboundRollbackPointerLease,
      }),
    (error: unknown) => error instanceof OpaqueBrokerPolicyError && error.code === "rollback_scope",
  );
});
