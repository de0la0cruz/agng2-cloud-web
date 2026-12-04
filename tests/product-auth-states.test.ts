import { describe, expect, it } from "vitest";

import {
  PRODUCT_AUTH_EXTERNAL_GAPS,
  projectProductAuthState,
  projectProductIntentState,
} from "../lib/product-auth-states";

/**
 * A1-03 · the states that matter here are the REFUSALS. The sealed contract
 * exists to stop a wallet session, a SIWE signature, or an HTTP 200 from being
 * treated as product authorization, so those are tested first and hardest.
 */

const NO_CLAIM = {
  claimedClass: "",
  hasPairingChallenge: false,
  hasBridgeSignature: false,
};

describe("A1-03 refuses the three authorization substitutions by name", () => {
  it("refuses CAIP-122 / SIWE as product auth", () => {
    const r = projectProductAuthState({ ...NO_CLAIM, claimedClass: "caip122_siwe" });
    expect(r.state).toBe("PRODUCT_AUTH_REJECTED");
    expect(r.reason).toBe("caip122_siwe_as_product_auth");
    expect(r.intentControlEligible).toBe(false);
  });

  it("refuses a wallet session standing in for product intent", () => {
    const r = projectProductAuthState({ ...NO_CLAIM, claimedClass: "wallet_session_only" });
    expect(r.state).toBe("PRODUCT_AUTH_REJECTED");
    expect(r.reason).toBe("wallet_session_alone_as_product_intent");
    expect(r.intentControlEligible).toBe(false);
  });

  it("refuses an HTTP 200 as product authorization", () => {
    const r = projectProductAuthState({ ...NO_CLAIM, claimedClass: "http_200" });
    expect(r.state).toBe("PRODUCT_AUTH_REJECTED");
    expect(r.reason).toBe("http_200_as_product_authorization");
    expect(r.intentControlEligible).toBe(false);
  });

  it("never enables an intent control on any rejection", () => {
    for (const claimedClass of [
      "caip122_siwe",
      "wallet_session_only",
      "http_200",
      "something_invented",
    ]) {
      expect(projectProductAuthState({ ...NO_CLAIM, claimedClass }).intentControlEligible).toBe(
        false,
      );
    }
  });
});

describe("A1-03 admits only the two source-confirmed auth classes", () => {
  it("admits device pairing when a challenge is present", () => {
    const r = projectProductAuthState({
      ...NO_CLAIM,
      claimedClass: "device_pairing_challenge",
      hasPairingChallenge: true,
    });
    expect(r.state).toBe("PRODUCT_AUTH_ADMITTED");
    expect(r.authClass).toBe("device_pairing_challenge");
  });

  it("requires the challenge rather than admitting on the label alone", () => {
    const r = projectProductAuthState({
      ...NO_CLAIM,
      claimedClass: "device_pairing_challenge",
    });
    expect(r.state).toBe("PAIRING_CHALLENGE_REQUIRED");
    expect(r.intentControlEligible).toBe(false);
  });

  it("requires a bridge signature rather than admitting on the label alone", () => {
    const r = projectProductAuthState({
      ...NO_CLAIM,
      claimedClass: "bridge_signed_request",
    });
    expect(r.state).toBe("BRIDGE_SIGNATURE_REQUIRED");
    expect(r.intentControlEligible).toBe(false);
  });

  it("rejects a stale bridge timestamp even with a signature present", () => {
    const r = projectProductAuthState({
      claimedClass: "bridge_signed_request",
      hasPairingChallenge: false,
      hasBridgeSignature: true,
      bridgeTimestampIso: "2020-01-01T00:00:00.000Z",
      now: new Date("2026-08-07T00:00:00.000Z"),
    });
    expect(r.state).toBe("BRIDGE_TIMESTAMP_STALE");
    expect(r.intentControlEligible).toBe(false);
  });

  it("reports an unpaired session when nothing is claimed", () => {
    expect(projectProductAuthState(NO_CLAIM).state).toBe("SESSION_UNPAIRED");
  });
});

describe("A1-03 keeps auth and product intent separate", () => {
  it("an admitted auth class does not itself authorize an operation", () => {
    const auth = projectProductAuthState({
      ...NO_CLAIM,
      claimedClass: "device_pairing_challenge",
      hasPairingChallenge: true,
    });
    expect(auth.state).toBe("PRODUCT_AUTH_ADMITTED");

    // Same session, but the intent is independently refused.
    const intent = projectProductIntentState({
      requestKind: "source_bounded_question",
      privacyVersion: null,
    });
    expect(intent.green).toBe(false);
    expect(intent.reason).toBe("privacy_version_required");
  });

  it("greens an allowlisted operation only with the exact privacy version", () => {
    expect(
      projectProductIntentState({
        requestKind: "source_bounded_question",
        privacyVersion: "cloud-privacy-v1",
      }).green,
    ).toBe(true);

    expect(
      projectProductIntentState({
        requestKind: "source_bounded_question",
        privacyVersion: "cloud-privacy-v0",
      }).reason,
    ).toBe("privacy_version_mismatch");
  });

  it("refuses an operation that is not on the authoritative allowlist", () => {
    const r = projectProductIntentState({
      requestKind: "artifact_generation",
      artifactType: "not_a_real_artifact",
      privacyVersion: "cloud-privacy-v1",
    });
    expect(r.green).toBe(false);
    expect(r.reason).toBe("artifact_type_required");
  });
});

describe("A1-03 records excluded rows as typed gaps rather than stubbing them", () => {
  it("names the wallet and on-chain rows with their contract evidence", () => {
    const rows = PRODUCT_AUTH_EXTERNAL_GAPS.map((g) => g.row);
    expect(rows).toContain("wallet_siwe_session");
    expect(rows).toContain("on_chain_ledger_destination");
    for (const gap of PRODUCT_AUTH_EXTERNAL_GAPS) {
      expect(gap.contract_evidence.length).toBeGreaterThan(0);
      expect(gap.production_rendering).toBe("DISABLED_TRUTHFUL");
    }
  });
});
