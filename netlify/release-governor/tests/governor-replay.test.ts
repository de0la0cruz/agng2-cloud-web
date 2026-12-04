import assert from "node:assert/strict";
import { test } from "vitest";

import {
  MEMBER_PROVIDER_SITE_ID,
  DEVICE_PROVIDER_SITE_ID,
  admitReleaseIntent,
  commitLease,
  emptyLedger,
  quarantineLease,
  rejectFourSiteExpansion,
  rejectRawProductionBypass,
  releaseKey,
  sourceReleaseDigest,
} from "../governor";
import { RELEASE_GOVERNOR_SCHEMA, type ReleaseIntent } from "../types";

const dig = (n: number) => n.toString(16).padStart(64, "0");

function baseIntent(over: Partial<ReleaseIntent> = {}): ReleaseIntent {
  return {
    schemaVersion: RELEASE_GOVERNOR_SCHEMA,
    operationClass: "PRODUCTION_RELEASE",
    providerSiteId: MEMBER_PROVIDER_SITE_ID,
    unitId: "member",
    sourceTreeDigestSha256: dig(1),
    artifactDigestSha256: dig(2),
    configEpochSha256: dig(3),
    releaseEpochId: "epoch-1",
    titleClass: "member-ui-governed-v1",
    maxBillableProductionDeploys: 1,
    changedSiteSet: ["member"],
    ...over,
  };
}

test("1. member-only admit succeeds once", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent());
  assert.equal(r.ok, true);
  if (r.ok) assert.equal(r.decision, "ADMITTED_FOR_TRANSMIT");
  assert.ok(ledger.openLeaseReleaseKey);
});

test("2. four-site expansion rejected", () => {
  const r = rejectFourSiteExpansion([MEMBER_PROVIDER_SITE_ID, DEVICE_PROVIDER_SITE_ID]);
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_MULTI_SITE");
});

test("3. changedSiteSet multi rejected", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, {
    ...baseIntent(),
    // deliberate multi-site — force through typed boundary for runtime check
    changedSiteSet: ["member", "device"],
  } as unknown as ReleaseIntent);
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_MULTI_SITE");
});

test("4. safe-baseline production title rejected", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent({ titleClass: "safe-baseline-v1" }));
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_REHEARSAL_AS_PRODUCTION");
});

test("5. containment title rejected", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(
    ledger,
    baseIntent({ titleClass: "agng-netlify-corrected-deploy-containment-v1" }),
  );
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_REHEARSAL_AS_PRODUCTION");
});

test("6. LOCAL_REHEARSAL cannot become production", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent({ operationClass: "LOCAL_REHEARSAL" }));
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_REHEARSAL_AS_PRODUCTION");
});

test("7. same digest under different unapproved epoch still needs valid digests", () => {
  const ledger = emptyLedger();
  const a = admitReleaseIntent(ledger, baseIntent({ releaseEpochId: "e1" }));
  assert.equal(a.ok, true);
  // second concurrent blocked by single-flight
  const b = admitReleaseIntent(ledger, baseIntent({ releaseEpochId: "e2" }));
  assert.equal(b.ok, false);
  assert.equal(b.decision, "REJECTED_SINGLE_FLIGHT");
});

test("8. concurrent: exactly one winner", () => {
  const ledger = emptyLedger();
  const a = admitReleaseIntent(ledger, baseIntent());
  const b = admitReleaseIntent(ledger, baseIntent());
  assert.equal(a.ok, true);
  assert.equal(b.ok, false);
  assert.equal(b.decision, "REJECTED_SINGLE_FLIGHT");
});

test("9. crash before transmit: no provider id, can close without commit", () => {
  const ledger = emptyLedger();
  const a = admitReleaseIntent(ledger, baseIntent());
  assert.equal(a.ok, true);
  if (!a.ok) return;
  // simulate crash: clear open without provider call
  ledger.openLeaseReleaseKey = null;
  a.lease.state = "CLOSED";
  assert.equal(a.lease.providerDeployId, undefined);
});

test("10. timeout after possible transmit: quarantine no retry", () => {
  const ledger = emptyLedger();
  const a = admitReleaseIntent(ledger, baseIntent());
  assert.equal(a.ok, true);
  if (!a.ok) return;
  quarantineLease(ledger, a.lease.releaseKey, "timeout_after_possible_transmit");
  const b = admitReleaseIntent(ledger, baseIntent());
  assert.equal(b.ok, false);
  assert.equal(b.decision, "REJECTED_RELEASE_KEY_CONSUMED");
});

test("11. usage_exceeded / low credits: no admit for transmit", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent(), {
    availableProductionDeployCredits: 10,
  });
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_CREDITS_OR_AMBIGUITY");
});

test("12. member-only: device site id inaccessible", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent({ providerSiteId: DEVICE_PROVIDER_SITE_ID }));
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_MULTI_SITE");
});

test("13. consumed lease re-invocation rejected", () => {
  const ledger = emptyLedger();
  const a = admitReleaseIntent(ledger, baseIntent());
  assert.equal(a.ok, true);
  if (!a.ok) return;
  assert.equal(commitLease(ledger, a.lease.releaseKey, "deployid123").ok, true);
  const b = admitReleaseIntent(ledger, baseIntent());
  assert.equal(b.ok, false);
  assert.equal(b.decision, "REJECTED_RELEASE_KEY_CONSUMED");
});

test("14. raw CLI bypass rejected", () => {
  const r = rejectRawProductionBypass("netlify deploy --prod");
  assert.equal(r.ok, false);
});

test("15. noop already published spends zero", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent({ maxBillableProductionDeploys: 1 }), {
    alreadyPublishedMatch: true,
  });
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.decision, "NOOP_ALREADY_PUBLISHED");
    assert.equal(r.lease.intent.maxBillableProductionDeploys, 0);
  }
  assert.equal(ledger.openLeaseReleaseKey, null);
});

test("16. release key is stable for same tuple", () => {
  const intent = baseIntent();
  const srd = sourceReleaseDigest(intent);
  const k1 = releaseKey({
    providerSiteId: intent.providerSiteId,
    unitId: intent.unitId,
    sourceReleaseDigest: srd,
    titleClass: intent.titleClass,
  });
  const k2 = releaseKey({
    providerSiteId: intent.providerSiteId,
    unitId: intent.unitId,
    sourceReleaseDigest: srd,
    titleClass: intent.titleClass,
  });
  assert.equal(k1, k2);
  assert.equal(k1.length, 64);
});

test("17. active unknown meter blocks", () => {
  const ledger = emptyLedger();
  const r = admitReleaseIntent(ledger, baseIntent(), { activeUnknownMeter: true });
  assert.equal(r.ok, false);
  assert.equal(r.decision, "REJECTED_CREDITS_OR_AMBIGUITY");
});
