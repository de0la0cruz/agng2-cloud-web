import type { PortalMode } from "./portal-mode";

export type IdentityPageRequirement = "authenticated" | "member" | "station_pairer";

export interface IdentityPageUser {
  id: string;
  roles?: readonly string[];
}

/**
 * Pure page-shell authorization. Resource authorization still belongs to the same-origin gateway;
 * this decision prevents protected application shells from being rendered anonymously.
 */
export function identityPageAccessAllowed(
  mode: PortalMode,
  user: IdentityPageUser | null,
  requirement: IdentityPageRequirement,
): boolean {
  if (mode === "deterministic_mock") return true;
  if (mode !== "netlify" || !user || user.id.trim() === "") return false;
  if (requirement === "authenticated") return true;
  return user.roles?.includes(requirement) === true;
}
