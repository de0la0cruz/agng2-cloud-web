import { describe, expect, it } from "vitest";

import {
  parseCloudStorageSignerConfig,
  parseDeviceGatewayConfig,
  parseDeviceIngressEgressConfig,
  parseDeletionMaintenanceConfig,
  parseIdentityDeletionVerifierConfig,
  parseMemberGatewayConfig,
  parseOwnerExportConfig,
  parseRetentionConfig,
  parseStorageMaintenanceConfig,
} from "../lib/server/config";

const projectRef = "abcdefghijklmnopqrst";
const projectUrl = `https://${projectRef}.supabase.co`;
const runtimeUrl = (login: string): string =>
  `postgresql://${login}.${projectRef}:not-a-real-secret@` +
  "aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=verify-full";

describe("cloud server configuration", () => {
  it("fails closed when a required production-only value is missing", () => {
    expect(() => parseMemberGatewayConfig({})).toThrow();
    expect(() => parseDeviceGatewayConfig({})).toThrow();
    expect(() => parseDeviceIngressEgressConfig({})).toThrow();
    expect(() => parseRetentionConfig({})).toThrow();
    expect(() => parseDeletionMaintenanceConfig({})).toThrow();
    expect(() => parseStorageMaintenanceConfig({})).toThrow();
    expect(() => parseOwnerExportConfig({})).toThrow();
    expect(() => parseIdentityDeletionVerifierConfig({})).toThrow();
  });

  it("rejects insecure origins and accepts names without revealing values", () => {
    const base = {
      CLOUD_PORTAL_ENVIRONMENT: "preview",
      CLOUD_PORTAL_RUNTIME: "postgres_supabase",
      CLOUD_PORTAL_ORIGIN: "https://portal.example.test",
      CLOUD_DATABASE_URL_PORTAL_RUNTIME: runtimeUrl("agng_preview_portal_login"),
      CLOUD_DATABASE_URL_DEVICE_RUNTIME: runtimeUrl("agng_preview_bridge_login"),
      CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME: runtimeUrl("agng_preview_retention_login"),
      CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME: runtimeUrl("agng_preview_deletion_login"),
      CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME: runtimeUrl("agng_preview_owner_export_login"),
      CLOUD_PORTAL_BUILD_ID: "agng-preview-build-0001",
      CLOUD_SUPABASE_PROJECT_URL: projectUrl,
      CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
      CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
      CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
      CLOUD_IDENTITY_DELETION_ENDPOINT:
        "https://portal.example.test/internal/v1/identity-deletions",
      CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL:
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL:
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    };
    expect(parseMemberGatewayConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseDeviceGatewayConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseDeviceIngressEgressConfig(base).CLOUD_SUPABASE_INGRESS_BUCKET).toBe(
      "agng-preview-ingress",
    );
    expect(parseDeviceIngressEgressConfig(base).CLOUD_SUPABASE_EGRESS_BUCKET).toBe(
      "agng-preview-egress",
    );
    expect(parseRetentionConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseDeletionMaintenanceConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseStorageMaintenanceConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseOwnerExportConfig(base).CLOUD_PORTAL_ENVIRONMENT).toBe("preview");
    expect(parseOwnerExportConfig(base)).not.toHaveProperty(
      "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
    );
    expect(parseOwnerExportConfig(base)).not.toHaveProperty("CLOUD_SUPABASE_INGRESS_BUCKET");
    expect(
      parseIdentityDeletionVerifierConfig(base)
        .CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL,
    ).toBe(base.CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL);
    expect(parseCloudStorageSignerConfig(base).CLOUD_SUPABASE_PROJECT_URL).toBe(projectUrl);
    expect(() =>
      parseMemberGatewayConfig({ ...base, CLOUD_PORTAL_ORIGIN: "http://portal.example.test" }),
    ).toThrow();
    expect(() =>
      parseDeviceGatewayConfig({
        ...base,
        CLOUD_DATABASE_URL_DEVICE_RUNTIME:
          `postgresql://agng_preview_bridge_login.${projectRef}@` +
          "aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
      }),
    ).toThrow();
    expect(() =>
      parseDeletionMaintenanceConfig({
        ...base,
        CLOUD_IDENTITY_DELETION_ENDPOINT:
          "https://portal.example.test/internal/v1/identity-deletions?subject=other",
      }),
    ).toThrow();
    expect(() =>
      parseCloudStorageSignerConfig({
        ...base,
        CLOUD_SUPABASE_PROJECT_URL: "https://project.example.test",
      }),
    ).toThrow();
    expect(() =>
      parseDeviceIngressEgressConfig({
        ...base,
        CLOUD_SUPABASE_PROJECT_URL: "https://project.example.test",
      }),
    ).toThrow();
  });

  it("binds every runtime parser to its exact role, project, pooler mode, and TLS contract", () => {
    const base = {
      CLOUD_PORTAL_ENVIRONMENT: "preview",
      CLOUD_PORTAL_RUNTIME: "postgres_supabase",
      CLOUD_PORTAL_ORIGIN: "https://portal.example.test",
      CLOUD_PORTAL_BUILD_ID: "agng-preview-build-0001",
      CLOUD_SUPABASE_PROJECT_URL: projectUrl,
      CLOUD_SUPABASE_SECRET_KEY: "server-secret-placeholder-value",
      CLOUD_SUPABASE_INGRESS_BUCKET: "agng-preview-ingress",
      CLOUD_SUPABASE_EGRESS_BUCKET: "agng-preview-egress",
      CLOUD_IDENTITY_DELETION_ENDPOINT:
        "https://portal.example.test/internal/v1/identity-deletions",
      CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL:
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    } as const;

    expect(() =>
      parseMemberGatewayConfig({
        ...base,
        CLOUD_DATABASE_URL_PORTAL_RUNTIME: runtimeUrl("agng_preview_portal_login").replace(
          "sslmode=verify-full",
          "sslmode=verify-full&sslmode=disable",
        ),
      }),
    ).toThrow("postgres_url_does_not_require_unambiguous_tls");
    expect(() =>
      parseDeviceGatewayConfig({
        ...base,
        CLOUD_DATABASE_URL_DEVICE_RUNTIME: runtimeUrl("agng_preview_portal_login"),
      }),
    ).toThrow("supabase_runtime_login_mismatch");
    expect(() =>
      parseRetentionConfig({
        ...base,
        CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME: runtimeUrl("agng_preview_retention_login").replace(
          ":6543/",
          ":5432/",
        ),
      }),
    ).toThrow("supabase_runtime_endpoint_invalid");
    expect(() =>
      parseOwnerExportConfig({
        ...base,
        CLOUD_SUPABASE_PROJECT_URL: "https://tsrqponmlkjihgfedcba.supabase.co",
        CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME: runtimeUrl("agng_preview_owner_export_login"),
      }),
    ).toThrow("supabase_project_mismatch");
  });
});
