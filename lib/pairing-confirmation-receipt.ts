import { z } from "zod";

const PairingConfirmationResponseSchema = z
  .object({
    resultVersion: z.literal("agng-pairing-confirmation-v1"),
    deviceId: z.uuid(),
    keyVersion: z.number().int().min(1).max(2_147_483_647),
    publicKeySha256: z.string().regex(/^[a-f0-9]{64}$/, "Expected a lowercase SHA-256 hex digest"),
    status: z.literal("active"),
    pairedAt: z.iso.datetime({ offset: true }),
    requiresSessionRefresh: z.literal(true),
  })
  .strict();

const RedactedPairingConfirmationSchema = PairingConfirmationResponseSchema.pick({
  deviceId: true,
  keyVersion: true,
  publicKeySha256: true,
  status: true,
  pairedAt: true,
}).strict();

export type RedactedPairingConfirmation = z.infer<typeof RedactedPairingConfirmationSchema>;

export function redactPairingConfirmation(value: unknown): RedactedPairingConfirmation {
  const result = PairingConfirmationResponseSchema.parse(value);
  return RedactedPairingConfirmationSchema.parse({
    deviceId: result.deviceId,
    keyVersion: result.keyVersion,
    publicKeySha256: result.publicKeySha256,
    status: result.status,
    pairedAt: result.pairedAt,
  });
}

export function serializeRedactedPairingConfirmation(value: unknown): string {
  return JSON.stringify(redactPairingConfirmation(value), null, 2);
}

export function readLocalPairingIdentity(value: string): string {
  const candidate = JSON.parse(value) as unknown;
  return z
    .object({ localDisplayIdentity: z.string().trim().min(8).max(128) })
    .passthrough()
    .parse(candidate).localDisplayIdentity;
}

export function pairingIdentitiesMatch(localIdentity: string, cloudIdentity: string): boolean {
  return normalizePairingIdentity(localIdentity) === normalizePairingIdentity(cloudIdentity);
}

function normalizePairingIdentity(value: string): string {
  return value.trim().normalize("NFKC").toLocaleLowerCase("en-US");
}
