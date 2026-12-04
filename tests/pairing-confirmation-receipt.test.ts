import { describe, expect, it } from "vitest";

import {
  pairingIdentitiesMatch,
  readLocalPairingIdentity,
  redactPairingConfirmation,
  serializeRedactedPairingConfirmation,
} from "../lib/pairing-confirmation-receipt";

const confirmation = {
  resultVersion: "agng-pairing-confirmation-v1",
  deviceId: "11111111-1111-4111-8111-111111111111",
  keyVersion: 1,
  publicKeySha256: "a".repeat(64),
  status: "active",
  pairedAt: "2026-07-16T22:30:00.000Z",
  requiresSessionRefresh: true,
} as const;

describe("pairing confirmation receipt", () => {
  it("validates the complete result and emits only the local-station receipt fields", () => {
    expect(redactPairingConfirmation(confirmation)).toEqual({
      deviceId: confirmation.deviceId,
      keyVersion: confirmation.keyVersion,
      publicKeySha256: confirmation.publicKeySha256,
      status: confirmation.status,
      pairedAt: confirmation.pairedAt,
    });

    const serialized = serializeRedactedPairingConfirmation(confirmation);
    expect(serialized).not.toContain("resultVersion");
    expect(serialized).not.toContain("requiresSessionRefresh");
    expect(JSON.parse(serialized)).toEqual(redactPairingConfirmation(confirmation));
  });

  it("rejects malformed, incomplete, or over-posted provider responses", () => {
    expect(() => redactPairingConfirmation({ ...confirmation, status: "pending" })).toThrow();
    expect(() =>
      redactPairingConfirmation({ ...confirmation, privateKey: "must-not-pass" }),
    ).toThrow();
    expect(() =>
      redactPairingConfirmation({ ...confirmation, publicKeySha256: "not-a-digest" }),
    ).toThrow();
  });

  it("extracts the displayed local identity and compares normalized identities exactly", () => {
    expect(
      readLocalPairingIdentity(
        JSON.stringify({ localDisplayIdentity: " Pairer@Example.test ", oneTimeCode: "secret" }),
      ),
    ).toBe("Pairer@Example.test");
    expect(pairingIdentitiesMatch("Pairer@Example.test", "pairer@example.test")).toBe(true);
    expect(pairingIdentitiesMatch("pairer+other@example.test", "pairer@example.test")).toBe(false);
    expect(() =>
      readLocalPairingIdentity(JSON.stringify({ localDisplayIdentity: "short" })),
    ).toThrow();
  });
});
