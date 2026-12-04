import {
  createPrivateKey,
  createPublicKey,
  sign as signEd25519,
  verify as verifyEd25519,
  type KeyObject,
} from "node:crypto";

import { z } from "zod";

export const IDENTITY_DELETION_COMMAND_PATH = "/internal/v1/identity-deletions";
export const IDENTITY_DELETION_SIGNATURE_HEADER = "x-agng-identity-deletion-signature";
export const IDENTITY_DELETION_COMMAND_LIFETIME_MILLISECONDS = 30_000;

const CanonicalInstantSchema = z.iso
  .datetime()
  .refine((value) => new Date(value).toISOString() === value, "Expected a canonical UTC instant");

export const IdentityDeletionCommandSchema = z
  .object({
    commandVersion: z.literal("agng-identity-deletion-command-v1"),
    commandId: z.uuid(),
    identitySubject: z.string().min(8).max(512),
    issuedAt: CanonicalInstantSchema,
    expiresAt: CanonicalInstantSchema,
  })
  .strict();

export type IdentityDeletionCommand = z.infer<typeof IdentityDeletionCommandSchema>;

export const IdentityDeletionCommandResultSchema = z
  .object({
    resultVersion: z.literal("agng-identity-deletion-command-result-v1"),
    commandId: z.uuid(),
    outcome: z.enum(["applied", "already_absent"]),
  })
  .strict();

const SIGNING_DOMAIN = new TextEncoder().encode("AGNG-IDENTITY-DELETION-COMMAND-V1\0");

function signingPayload(exactBodyBytes: Uint8Array): Uint8Array {
  const payload = new Uint8Array(SIGNING_DOMAIN.byteLength + exactBodyBytes.byteLength);
  payload.set(SIGNING_DOMAIN, 0);
  payload.set(exactBodyBytes, SIGNING_DOMAIN.byteLength);
  return payload;
}

function decodeCanonicalBase64Url(value: string): Buffer {
  const decoded = Buffer.from(value, "base64url");
  if (decoded.byteLength === 0 || decoded.toString("base64url") !== value) {
    throw new Error("Identity deletion key material is invalid");
  }
  return decoded;
}

function requireEd25519Key(key: KeyObject): KeyObject {
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("Identity deletion key must be Ed25519");
  }
  return key;
}

export function parseIdentityDeletionPrivateKey(pkcs8Base64Url: string): KeyObject {
  try {
    return requireEd25519Key(
      createPrivateKey({
        key: decodeCanonicalBase64Url(pkcs8Base64Url),
        format: "der",
        type: "pkcs8",
      }),
    );
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Identity deletion")) throw error;
    throw new Error("Identity deletion private key is invalid");
  }
}

export function parseIdentityDeletionPublicKey(spkiBase64Url: string): KeyObject {
  try {
    return requireEd25519Key(
      createPublicKey({
        key: decodeCanonicalBase64Url(spkiBase64Url),
        format: "der",
        type: "spki",
      }),
    );
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Identity deletion")) throw error;
    throw new Error("Identity deletion public key is invalid");
  }
}

export function encodeIdentityDeletionCommand(input: {
  commandId: string;
  identitySubject: string;
  now: Date;
}): Uint8Array {
  const command = IdentityDeletionCommandSchema.parse({
    commandVersion: "agng-identity-deletion-command-v1",
    commandId: input.commandId,
    identitySubject: input.identitySubject,
    issuedAt: input.now.toISOString(),
    expiresAt: new Date(
      input.now.getTime() + IDENTITY_DELETION_COMMAND_LIFETIME_MILLISECONDS,
    ).toISOString(),
  });
  return new TextEncoder().encode(JSON.stringify(command));
}

export function signIdentityDeletionCommand(
  exactBodyBytes: Uint8Array,
  privateKey: KeyObject,
): string {
  return signEd25519(null, signingPayload(exactBodyBytes), privateKey).toString("base64url");
}

export function verifyIdentityDeletionCommand(
  exactBodyBytes: Uint8Array,
  signatureBase64Url: string | null,
  publicKey: KeyObject,
): boolean {
  if (!signatureBase64Url || !/^[A-Za-z0-9_-]+$/u.test(signatureBase64Url)) return false;
  const signature = Buffer.from(signatureBase64Url, "base64url");
  if (signature.byteLength !== 64 || signature.toString("base64url") !== signatureBase64Url) {
    return false;
  }
  return verifyEd25519(null, signingPayload(exactBodyBytes), publicKey, signature);
}

export function isIdentityDeletionCommandFresh(
  command: IdentityDeletionCommand,
  now: Date,
): boolean {
  const issuedAt = Date.parse(command.issuedAt);
  const expiresAt = Date.parse(command.expiresAt);
  const lifetime = expiresAt - issuedAt;
  return (
    Number.isFinite(now.getTime()) &&
    lifetime > 0 &&
    lifetime <= IDENTITY_DELETION_COMMAND_LIFETIME_MILLISECONDS &&
    issuedAt <= now.getTime() + 5_000 &&
    expiresAt > now.getTime()
  );
}
