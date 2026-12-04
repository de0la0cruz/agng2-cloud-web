import {
  OwnerActionResultSchema,
  ownerActionResultChecksum,
  type OwnerActionResult,
} from "@agng/cloud-contracts";

/** Canonical digest payload: the complete strict result object with only resultSha256 omitted. */
export function ownerActionResultDigest(candidate: Record<string, unknown>): string {
  return ownerActionResultChecksum(candidate);
}

export function verifyOwnerActionResult(candidate: unknown): OwnerActionResult {
  return OwnerActionResultSchema.parse(candidate);
}
