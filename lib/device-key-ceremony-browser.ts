import { z } from "zod";

const MAXIMUM_CEREMONY_JSON_BYTES = 64 * 1024;
const UuidSchema = z.uuid();
const Sha256Schema = z.string().regex(/^[a-f0-9]{64}$/u);
const KeyVersionSchema = z.number().int().positive().max(2_147_483_647);
const RowVersionSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const ProtocolVersionSchema = z.literal("1.0.0");
const CeremonyKindSchema = z.enum(["rotate", "re_pair"]);
const IsoDateTimeSchema = z.iso.datetime({ offset: true });

export const BrowserDeviceRepairAuthorityRequestSchema = z
  .object({
    authorityVersion: z.literal("agng-device-repair-authority-v1"),
    commandId: UuidSchema,
    ceremonyId: UuidSchema,
    deviceId: UuidSchema,
    expectedDeviceRowVersion: RowVersionSchema.refine((value) => value > 0),
    expectedKeyVersion: KeyVersionSchema,
    ownerConfirmationSha256: Sha256Schema,
    idempotencyKey: z
      .string()
      .min(16)
      .max(128)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u),
    reasonCode: z
      .string()
      .min(1)
      .max(80)
      .regex(/^[a-z][a-z0-9_]*$/u),
    lifetimeSeconds: z.number().int().min(60).max(600),
  })
  .strict();

const BrowserDeviceRepairAuthorityResultSchema = z
  .object({
    resultVersion: z.literal("agng-device-repair-authority-result-v1"),
    commandId: UuidSchema,
    ceremonyId: UuidSchema,
    deviceId: UuidSchema,
    commandSha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    priorKeyVersion: KeyVersionSchema,
    priorDeviceRowVersion: RowVersionSchema,
    authorityExpectedDeviceRowVersion: RowVersionSchema,
    authorityRowVersion: RowVersionSchema,
    outcome: z.enum(["staged", "idempotent"]),
  })
  .strict()
  .refine(
    (result) => result.authorityExpectedDeviceRowVersion === result.priorDeviceRowVersion + 1,
    { path: ["authorityExpectedDeviceRowVersion"] },
  );

const BrowserDeviceKeyAuthorizationReceiptSchema = z
  .object({
    receiptVersion: z.literal("agng-device-key-ceremony-authorization-v1"),
    authorizationId: UuidSchema,
    ceremonyId: UuidSchema,
    commandId: UuidSchema,
    commandSha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    ceremonyKind: CeremonyKindSchema,
    deviceId: UuidSchema,
    expectedDeviceRowVersion: RowVersionSchema,
    currentKeyVersion: KeyVersionSchema,
    nextKeyVersion: KeyVersionSchema,
    priorPublicKeySha256: Sha256Schema,
    reasonCode: z.string().min(1).max(80),
    issuedAt: IsoDateTimeSchema,
    expiresAt: IsoDateTimeSchema,
    authorizationRowVersion: RowVersionSchema,
    receiptSha256: Sha256Schema,
  })
  .strict()
  .refine((receipt) => receipt.nextKeyVersion === receipt.currentKeyVersion + 1, {
    path: ["nextKeyVersion"],
  })
  .refine((receipt) => Date.parse(receipt.expiresAt) > Date.parse(receipt.issuedAt), {
    path: ["expiresAt"],
  });

const BrowserDeviceKeyChallengeSchema = z
  .object({
    challengeVersion: z.literal("agng-device-key-ceremony-challenge-v1"),
    protocolVersion: ProtocolVersionSchema,
    ceremonyId: UuidSchema,
    operationId: UuidSchema,
    challengeId: UuidSchema,
    authorizationId: UuidSchema,
    authorizationReceiptSha256: Sha256Schema,
    ceremonyKind: CeremonyKindSchema,
    deviceId: UuidSchema,
    currentKeyVersion: KeyVersionSchema,
    nextKeyVersion: KeyVersionSchema,
    newPublicKeySha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    challenge: z
      .string()
      .min(24)
      .max(128)
      .regex(/^[A-Za-z0-9_-]+$/u),
    challengeSha256: Sha256Schema,
    issuedAt: IsoDateTimeSchema,
    expiresAt: IsoDateTimeSchema,
  })
  .strict()
  .refine((challenge) => challenge.nextKeyVersion === challenge.currentKeyVersion + 1, {
    path: ["nextKeyVersion"],
  })
  .refine((challenge) => Date.parse(challenge.expiresAt) > Date.parse(challenge.issuedAt), {
    path: ["expiresAt"],
  });

export const BrowserDeviceKeyConfirmationQuerySchema = z
  .object({
    queryVersion: z.literal("agng-device-key-ceremony-confirmation-query-v1"),
    protocolVersion: ProtocolVersionSchema,
    ceremonyId: UuidSchema,
    operationId: UuidSchema,
    authorizationId: UuidSchema,
    authorizationReceiptSha256: Sha256Schema,
    commandId: UuidSchema,
    commandSha256: Sha256Schema,
    ceremonyKind: CeremonyKindSchema,
    deviceId: UuidSchema,
    currentKeyVersion: KeyVersionSchema,
    nextKeyVersion: KeyVersionSchema,
    priorPublicKeySha256: Sha256Schema,
    newPublicKeySha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    expectedDeviceRowVersion: RowVersionSchema,
    challengeId: UuidSchema,
    challengeSha256: Sha256Schema,
    proofSha256: Sha256Schema,
  })
  .strict()
  .refine((query) => query.nextKeyVersion === query.currentKeyVersion + 1, {
    path: ["nextKeyVersion"],
  })
  .refine((query) => query.priorPublicKeySha256 !== query.newPublicKeySha256, {
    path: ["newPublicKeySha256"],
  });

export const BrowserDeviceKeyPreProofResolutionQuerySchema = z
  .object({
    queryVersion: z.literal("agng-device-key-pre-proof-resolution-query-v1"),
    protocolVersion: ProtocolVersionSchema,
    ceremonyId: UuidSchema,
    operationId: UuidSchema,
    authorizationId: UuidSchema,
    authorizationReceiptSha256: Sha256Schema,
    commandId: UuidSchema,
    commandSha256: Sha256Schema,
    ceremonyKind: CeremonyKindSchema,
    deviceId: UuidSchema,
    currentKeyVersion: KeyVersionSchema,
    nextKeyVersion: KeyVersionSchema,
    priorPublicKeySha256: Sha256Schema,
    newPublicKeySha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    expectedDeviceRowVersion: RowVersionSchema,
    enrollmentCodeSha256: Sha256Schema,
  })
  .strict()
  .refine((query) => query.nextKeyVersion === query.currentKeyVersion + 1, {
    path: ["nextKeyVersion"],
  })
  .refine((query) => query.priorPublicKeySha256 !== query.newPublicKeySha256, {
    path: ["newPublicKeySha256"],
  });

const BrowserDeviceKeyConfirmationSchema = z
  .object({
    resultVersion: z.literal("agng-device-key-ceremony-confirmation-v1"),
    ceremonyId: UuidSchema,
    operationId: UuidSchema,
    authorizationId: UuidSchema,
    authorizationReceiptSha256: Sha256Schema,
    ceremonyKind: CeremonyKindSchema,
    deviceId: UuidSchema,
    priorKeyVersion: KeyVersionSchema,
    activeKeyVersion: KeyVersionSchema,
    priorPublicKeySha256: Sha256Schema,
    activePublicKeySha256: Sha256Schema,
    ownerConfirmationSha256: Sha256Schema,
    expectedDeviceRowVersion: RowVersionSchema,
    deviceRowVersion: RowVersionSchema,
    outcome: z.enum(["activated", "idempotent"]),
    activatedAt: IsoDateTimeSchema,
    requiresSessionRefresh: z.literal(true),
  })
  .strict()
  .superRefine((confirmation, context) => {
    if (confirmation.activeKeyVersion !== confirmation.priorKeyVersion + 1) {
      context.addIssue({ code: "custom", path: ["activeKeyVersion"], message: "key sequence" });
    }
    const finalIncrement = confirmation.ceremonyKind === "rotate" ? 2 : 1;
    if (confirmation.deviceRowVersion !== confirmation.expectedDeviceRowVersion + finalIncrement) {
      context.addIssue({ code: "custom", path: ["deviceRowVersion"], message: "row sequence" });
    }
  });

const BrowserDeviceKeyRecoveryResultSchema = z.discriminatedUnion("status", [
  z
    .object({
      resultVersion: z.literal("agng-device-key-ceremony-recovery-v1"),
      status: z.literal("confirmed"),
      querySha256: Sha256Schema,
      confirmation: BrowserDeviceKeyConfirmationSchema,
    })
    .strict(),
  z
    .object({
      resultVersion: z.literal("agng-device-key-ceremony-recovery-v1"),
      status: z.literal("pending"),
      querySha256: Sha256Schema,
    })
    .strict(),
  z
    .object({
      resultVersion: z.literal("agng-device-key-ceremony-recovery-v1"),
      status: z.literal("terminal_unconsumed"),
      querySha256: Sha256Schema,
      terminalStatus: z.enum(["expired", "cancelled", "failed"]),
      terminalAt: IsoDateTimeSchema,
    })
    .strict(),
]);

const BrowserDeviceKeyPreProofResolutionResultSchema = z
  .object({
    resultVersion: z.literal("agng-device-key-pre-proof-resolution-v1"),
    status: z.literal("terminal_unconsumed"),
    querySha256: Sha256Schema,
    terminalStatus: z.enum(["expired", "cancelled", "failed"]),
    terminalAt: IsoDateTimeSchema,
  })
  .strict();

function parseBoundedJson(value: string): unknown {
  if (new TextEncoder().encode(value).byteLength > MAXIMUM_CEREMONY_JSON_BYTES) {
    throw new Error("Ceremony JSON exceeds the browser limit");
  }
  return JSON.parse(value) as unknown;
}

export function parseDeviceRepairAuthorityJson(value: string) {
  return BrowserDeviceRepairAuthorityRequestSchema.parse(parseBoundedJson(value));
}

export function parseDeviceKeyConfirmationQueryJson(value: string) {
  return BrowserDeviceKeyConfirmationQuerySchema.parse(parseBoundedJson(value));
}

export function parseDeviceKeyResolutionQueryJson(value: string) {
  return z
    .union([BrowserDeviceKeyConfirmationQuerySchema, BrowserDeviceKeyPreProofResolutionQuerySchema])
    .parse(parseBoundedJson(value));
}

export function parseBoundedCeremonyJson(value: string): unknown {
  return parseBoundedJson(value);
}

function serializeExact(schema: z.ZodType, value: unknown): string {
  return JSON.stringify(schema.parse(value), null, 2);
}

export function serializeDeviceRepairAuthorityResult(value: unknown): string {
  return serializeExact(BrowserDeviceRepairAuthorityResultSchema, value);
}

export function serializeDeviceKeyAuthorizationReceipt(value: unknown): string {
  return serializeExact(BrowserDeviceKeyAuthorizationReceiptSchema, value);
}

export function serializeDeviceKeyChallenge(value: unknown): string {
  return serializeExact(BrowserDeviceKeyChallengeSchema, value);
}

export function serializeDeviceKeyConfirmation(value: unknown): string {
  return serializeExact(BrowserDeviceKeyConfirmationSchema, value);
}

export function serializeDeviceKeyRecoveryResult(value: unknown): string {
  return serializeExact(BrowserDeviceKeyRecoveryResultSchema, value);
}

export function parseDeviceKeyRecoveryResult(value: unknown) {
  return BrowserDeviceKeyRecoveryResultSchema.parse(value);
}

export function parseDeviceKeyResolutionResult(value: unknown) {
  return z
    .union([BrowserDeviceKeyRecoveryResultSchema, BrowserDeviceKeyPreProofResolutionResultSchema])
    .parse(value);
}

export function serializeDeviceKeyResolutionResult(value: unknown): string {
  return serializeExact(
    z.union([BrowserDeviceKeyRecoveryResultSchema, BrowserDeviceKeyPreProofResolutionResultSchema]),
    value,
  );
}

export function parseExactCommandId(value: string): string {
  return UuidSchema.parse(value.trim());
}
