import { getUser } from "@netlify/identity";
import { redirect } from "next/navigation";

import { identityPageAccessAllowed, type IdentityPageRequirement } from "../identity-page-access";
import { portalMode } from "../portal-mode";

/** Fail closed before a protected page shell is rendered. API authorization remains independent. */
export async function requireIdentityPageAccess(
  requirement: IdentityPageRequirement,
): Promise<void> {
  const user = portalMode === "netlify" ? await getUser() : null;
  if (!identityPageAccessAllowed(portalMode, user, requirement)) redirect("/sign-in");
}
