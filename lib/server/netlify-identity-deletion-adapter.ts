import { admin } from "@netlify/identity";

import type { IdentityDeletionAdapter } from "./portal-adapters";

function isNotFound(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const record = error as { status?: unknown; statusCode?: unknown };
  return record.status === 404 || record.statusCode === 404;
}

/** Exact Identity deletion only; this class cannot list, inspect, create, invite, or update users. */
export class NetlifyIdentityDeletionAdapter implements IdentityDeletionAdapter {
  async deleteExactIdentity(
    identitySubject: string,
    _commandId: string,
  ): Promise<"applied" | "already_absent"> {
    if (identitySubject.length < 8 || identitySubject.length > 512) {
      throw new Error("Identity subject is invalid");
    }
    try {
      await admin.deleteUser(identitySubject);
      return "applied";
    } catch (error) {
      if (isNotFound(error)) return "already_absent";
      throw error;
    }
  }
}
