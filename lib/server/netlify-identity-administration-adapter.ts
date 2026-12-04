import { admin } from "@netlify/identity";

import type { IdentityAdministrationAdapter } from "./portal-adapters";

/**
 * Narrow server-only Identity administration. Authorization remains in the local owner/control
 * plane; this adapter cannot list, create, invite, inspect, or search Identity users.
 */
export class NetlifyIdentityAdministrationAdapter implements IdentityAdministrationAdapter {
  async blockMemberAccess(identitySubject: string): Promise<void> {
    if (identitySubject.length < 8 || identitySubject.length > 255) {
      throw new Error("Identity subject is invalid");
    }
    const user = await admin.getUser(identitySubject);
    if (user.id !== identitySubject) throw new Error("Identity subject mismatch");
    await admin.updateUser(identitySubject, {
      app_metadata: { ...user.appMetadata, roles: [] },
    });
  }

  async consumePairingOperatorAccess(identitySubject: string): Promise<void> {
    if (identitySubject.length < 8 || identitySubject.length > 255) {
      throw new Error("Identity subject is invalid");
    }
    const user = await admin.getUser(identitySubject);
    if (user.id !== identitySubject) throw new Error("Identity subject mismatch");
    const roles = (user.roles ?? []).filter((role) => role !== "station_pairer");
    await admin.updateUser(identitySubject, {
      app_metadata: { ...user.appMetadata, roles },
    });
  }

  async deleteMemberIdentity(identitySubject: string): Promise<void> {
    if (identitySubject.length < 8 || identitySubject.length > 255) {
      throw new Error("Identity subject is invalid");
    }
    await admin.deleteUser(identitySubject);
  }
}
