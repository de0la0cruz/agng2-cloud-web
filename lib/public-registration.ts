export type PublicRegistrationMode = "invite_only" | "open";

/**
 * Public registration is fail-closed. A missing value keeps the portal invitation-only, while a
 * live Netlify build separately requires the deployment operator to select the mode explicitly.
 */
export function resolvePublicRegistrationMode(
  requested = process.env.NEXT_PUBLIC_CLOUD_REGISTRATION_MODE,
): PublicRegistrationMode {
  if (requested === undefined || requested === "invite_only") return "invite_only";
  if (requested === "open") return "open";
  throw new Error("NEXT_PUBLIC_CLOUD_REGISTRATION_MODE must be invite_only or open");
}

export const publicRegistrationMode = resolvePublicRegistrationMode();
export const publicRegistrationOpen = publicRegistrationMode === "open";
