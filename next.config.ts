import type { NextConfig } from "next";

import { resolvePublicRegistrationMode } from "./lib/public-registration";

const isProduction = process.env.NODE_ENV === "production";
const scriptSource = isProduction
  ? "script-src 'self' 'unsafe-inline'"
  : "script-src 'self' 'unsafe-inline' 'unsafe-eval'";

type BuildEnvironment = Readonly<Record<string, string | undefined>>;

/** Returns only an exact, credential-free HTTPS origin; every live deploy fails closed when absent. */
export function resolveSupabaseConnectOrigin(
  environment: BuildEnvironment = process.env,
): string | undefined {
  const runtimeMode = environment.PORTAL_RUNTIME_MODE;
  if (
    runtimeMode !== undefined &&
    runtimeMode !== "development" &&
    runtimeMode !== "preview" &&
    runtimeMode !== "production"
  ) {
    throw new Error("PORTAL_RUNTIME_MODE must be development, preview, or production");
  }
  const configured = environment.NEXT_PUBLIC_SUPABASE_URL;
  const liveDeployment = runtimeMode === "preview" || runtimeMode === "production";
  const registrationMode = environment.NEXT_PUBLIC_CLOUD_REGISTRATION_MODE;
  if (liveDeployment && registrationMode === undefined) {
    throw new Error("NEXT_PUBLIC_CLOUD_REGISTRATION_MODE is required for a live portal build");
  }
  resolvePublicRegistrationMode(registrationMode);
  if (!liveDeployment && !configured) return undefined;
  if (!configured) {
    throw new Error("NEXT_PUBLIC_SUPABASE_URL is required for a live portal build");
  }
  let parsed: URL;
  try {
    parsed = new URL(configured);
  } catch {
    throw new Error("NEXT_PUBLIC_SUPABASE_URL must be an exact HTTPS origin");
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new Error("NEXT_PUBLIC_SUPABASE_URL must be an exact HTTPS origin");
  }
  const origin = parsed.origin;
  const serverProjectUrl = environment.CLOUD_SUPABASE_PROJECT_URL;
  if (serverProjectUrl !== undefined) {
    let serverProject: URL;
    try {
      serverProject = new URL(serverProjectUrl);
    } catch {
      throw new Error("CLOUD_SUPABASE_PROJECT_URL must be an exact HTTPS origin");
    }
    if (
      serverProject.protocol !== "https:" ||
      serverProject.username !== "" ||
      serverProject.password !== "" ||
      serverProject.pathname !== "/" ||
      serverProject.search !== "" ||
      serverProject.hash !== ""
    ) {
      throw new Error("CLOUD_SUPABASE_PROJECT_URL must be an exact HTTPS origin");
    }
    if (serverProject.origin !== origin) {
      throw new Error(
        "NEXT_PUBLIC_SUPABASE_URL must equal CLOUD_SUPABASE_PROJECT_URL for the member build",
      );
    }
  }
  return origin;
}

export function buildSecurityHeaders(environment: BuildEnvironment = process.env) {
  const supabaseOrigin = resolveSupabaseConnectOrigin(environment);
  const connectSource = supabaseOrigin
    ? `connect-src 'self' ${supabaseOrigin}`
    : "connect-src 'self'";
  return [
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "no-referrer" },
    { key: "X-Frame-Options", value: "DENY" },
    {
      key: "Permissions-Policy",
      value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    },
    {
      key: "Content-Security-Policy",
      value: `default-src 'self'; ${scriptSource}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; ${connectSource}; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`,
    },
    ...(isProduction
      ? [{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" }]
      : []),
  ] as const;
}

const securityHeaders = buildSecurityHeaders();
const privateNoStoreHeaders = [
  { key: "Cache-Control", value: "private, no-store, max-age=0" },
] as const;

const nextConfig: NextConfig = {
  images: {
    unoptimized: true,
  },
  poweredByHeader: false,
  reactStrictMode: true,
  transpilePackages: [
    "@agng/cloud-contracts",
    "@agng/cloud-db",
    "@agng/product-application-contract",
  ],
  webpack(config) {
    config.resolve.extensionAlias = {
      ...config.resolve.extensionAlias,
      ".js": [".ts", ".tsx", ".js"],
      ".jsx": [".tsx", ".jsx"],
      ".mjs": [".mts", ".mjs"],
      ".cjs": [".cts", ".cjs"],
    };
    return config;
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [...securityHeaders],
      },
      { source: "/workspace/:path*", headers: [...privateNoStoreHeaders] },
      { source: "/auth/:path*", headers: [...privateNoStoreHeaders] },
      { source: "/pair-station", headers: [...privateNoStoreHeaders] },
      { source: "/device-key-ceremony", headers: [...privateNoStoreHeaders] },
    ];
  },
};

export default nextConfig;
