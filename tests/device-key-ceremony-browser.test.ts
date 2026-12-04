import { describe, expect, it } from "vitest";

import {
  parseBoundedCeremonyJson,
  parseDeviceKeyConfirmationQueryJson,
  parseDeviceKeyResolutionQueryJson,
  parseDeviceKeyResolutionResult,
  parseDeviceRepairAuthorityJson,
  parseExactCommandId,
  serializeDeviceKeyConfirmation,
  serializeDeviceKeyResolutionResult,
  serializeDeviceRepairAuthorityResult,
} from "../lib/device-key-ceremony-browser";

const commandId = "37958a5c-67a0-45d9-9156-465bf28a0990";
const ceremonyId = "05d42dfb-b5ec-4ad6-8ab9-e2c4385aeca7";
const deviceId = "9f9467d1-7236-44f0-9f4c-fb3f4fc890e0";
const operationId = "0aaeaadf-a88e-4665-bb66-36da0fa545c4";
const authorizationId = "469454f8-713a-4555-b583-fbe38a18f3cf";
const challengeId = "0b130871-674d-4e6e-af6e-9251cb0bf1f8";

const repair = {
  authorityVersion: "agng-device-repair-authority-v1",
  commandId,
  ceremonyId,
  deviceId,
  expectedDeviceRowVersion: 7,
  expectedKeyVersion: 1,
  ownerConfirmationSha256: "2".repeat(64),
  idempotencyKey: "device-repair-authority-0001",
  reasonCode: "owner_recovery",
  lifetimeSeconds: 300,
} as const;

const recoveryQuery = {
  queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
  protocolVersion: "1.0.0",
  ceremonyId,
  operationId,
  authorizationId,
  authorizationReceiptSha256: "4".repeat(64),
  commandId,
  commandSha256: "1".repeat(64),
  ceremonyKind: "re_pair",
  deviceId,
  currentKeyVersion: 1,
  nextKeyVersion: 2,
  priorPublicKeySha256: "3".repeat(64),
  newPublicKeySha256: "5".repeat(64),
  ownerConfirmationSha256: "2".repeat(64),
  expectedDeviceRowVersion: 8,
  challengeId,
  challengeSha256: "6".repeat(64),
  proofSha256: "7".repeat(64),
} as const;

const preProofResolutionQuery = {
  queryVersion: "agng-device-key-pre-proof-resolution-query-v1",
  protocolVersion: "1.0.0",
  ceremonyId,
  operationId,
  authorizationId,
  authorizationReceiptSha256: "4".repeat(64),
  commandId,
  commandSha256: "1".repeat(64),
  ceremonyKind: "re_pair",
  deviceId,
  currentKeyVersion: 1,
  nextKeyVersion: 2,
  priorPublicKeySha256: "3".repeat(64),
  newPublicKeySha256: "5".repeat(64),
  ownerConfirmationSha256: "2".repeat(64),
  expectedDeviceRowVersion: 8,
  enrollmentCodeSha256: "8".repeat(64),
} as const;

const confirmation = {
  resultVersion: "agng-device-key-ceremony-confirmation-v1",
  ceremonyId,
  operationId,
  authorizationId,
  authorizationReceiptSha256: "4".repeat(64),
  ceremonyKind: "re_pair",
  deviceId,
  priorKeyVersion: 1,
  activeKeyVersion: 2,
  priorPublicKeySha256: "3".repeat(64),
  activePublicKeySha256: "5".repeat(64),
  ownerConfirmationSha256: "2".repeat(64),
  expectedDeviceRowVersion: 8,
  deviceRowVersion: 9,
  outcome: "activated",
  activatedAt: "2026-07-16T16:02:01.000Z",
  requiresSessionRefresh: true,
} as const;

describe("device-key ceremony browser boundary", () => {
  it("accepts only the complete strict repair request and exact local command UUID", () => {
    expect(parseDeviceRepairAuthorityJson(JSON.stringify(repair))).toEqual(repair);
    expect(parseExactCommandId(` ${commandId} `)).toBe(commandId);
    expect(() =>
      parseDeviceRepairAuthorityJson(JSON.stringify({ ...repair, operatorBindingId: deviceId })),
    ).toThrow();
    expect(() => parseExactCommandId("latest-device-command")).toThrow();
  });

  it("requires every recovery selector and rejects broad or key-unchanged queries", () => {
    expect(parseDeviceKeyConfirmationQueryJson(JSON.stringify(recoveryQuery))).toEqual(
      recoveryQuery,
    );
    expect(() => parseDeviceKeyConfirmationQueryJson(JSON.stringify({ ceremonyId }))).toThrow();
    expect(() =>
      parseDeviceKeyConfirmationQueryJson(
        JSON.stringify({
          ...recoveryQuery,
          newPublicKeySha256: recoveryQuery.priorPublicKeySha256,
        }),
      ),
    ).toThrow();
  });

  it("accepts only exact pre-proof selectors and typed terminal outcomes", () => {
    expect(parseDeviceKeyResolutionQueryJson(JSON.stringify(preProofResolutionQuery))).toEqual(
      preProofResolutionQuery,
    );
    expect(() =>
      parseDeviceKeyResolutionQueryJson(
        JSON.stringify({ ...preProofResolutionQuery, enrollmentCodeSha256: undefined }),
      ),
    ).toThrow();

    const result = {
      resultVersion: "agng-device-key-pre-proof-resolution-v1",
      status: "terminal_unconsumed",
      querySha256: "9".repeat(64),
      terminalStatus: "cancelled",
      terminalAt: "2026-07-16T16:03:00.000Z",
    } as const;
    expect(parseDeviceKeyResolutionResult(result)).toEqual(result);
    expect(JSON.parse(serializeDeviceKeyResolutionResult(result))).toEqual(result);
    expect(() => parseDeviceKeyResolutionResult({ ...result, status: "pending" })).toThrow();
  });

  it("serializes only row-consistent confirmation and atomic repair documents", () => {
    expect(JSON.parse(serializeDeviceKeyConfirmation(confirmation))).toEqual(confirmation);
    expect(() =>
      serializeDeviceKeyConfirmation({ ...confirmation, deviceRowVersion: 10 }),
    ).toThrow();
    expect(() =>
      serializeDeviceKeyConfirmation({ ...confirmation, oneTimeCode: "must-not-pass" }),
    ).toThrow();

    const result = {
      resultVersion: "agng-device-repair-authority-result-v1",
      commandId,
      ceremonyId,
      deviceId,
      commandSha256: "1".repeat(64),
      ownerConfirmationSha256: "2".repeat(64),
      priorKeyVersion: 1,
      priorDeviceRowVersion: 7,
      authorityExpectedDeviceRowVersion: 8,
      authorityRowVersion: 1,
      outcome: "staged",
    } as const;
    expect(JSON.parse(serializeDeviceRepairAuthorityResult(result))).toEqual(result);
    expect(() =>
      serializeDeviceRepairAuthorityResult({ ...result, authorityExpectedDeviceRowVersion: 9 }),
    ).toThrow();
  });

  it("rejects oversized local documents before a request can be made", () => {
    expect(() => parseBoundedCeremonyJson(JSON.stringify({ value: "x".repeat(70_000) }))).toThrow(
      /browser limit/u,
    );
  });
});
