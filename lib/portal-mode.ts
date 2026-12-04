export type PortalMode = "netlify" | "deterministic_mock" | "unconfigured";

export function resolvePortalMode(
  requested = process.env.NEXT_PUBLIC_CLOUD_PORTAL_MODE,
  nodeEnvironment = process.env.NODE_ENV,
): PortalMode {
  if (requested === "deterministic_mock") {
    return nodeEnvironment === "production" ? "unconfigured" : "deterministic_mock";
  }

  if (requested === "netlify") return "netlify";
  return "unconfigured";
}

export const portalMode = resolvePortalMode();

export const isConspicuousMock = portalMode === "deterministic_mock";
