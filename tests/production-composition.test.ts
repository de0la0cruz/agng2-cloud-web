import { readFileSync } from "node:fs";

import { afterEach, describe, expect, it } from "vitest";

import {
  readDeviceFunctionEnvironment,
  readIdentityDeletionVerifierFunctionEnvironment,
  readMemberFunctionEnvironment,
  readOwnerExportFunctionEnvironment,
  readRetentionFunctionEnvironment,
  readDeletionMaintenanceFunctionEnvironment,
  readStorageMaintenanceFunctionEnvironment,
} from "../lib/server/config";

function source(relativePath: string): string {
  return readFileSync(new URL(relativePath, import.meta.url), "utf8");
}

describe("production Function capability composition", () => {
  afterEach(() => {
    Reflect.deleteProperty(globalThis, "Netlify");
  });

  it("reads only each Function surface's allowlisted environment names", () => {
    const requested: string[] = [];
    Reflect.set(globalThis, "Netlify", {
      env: {
        get(name: string) {
          requested.push(name);
          return `test-${name}`;
        },
      },
    });

    readDeviceFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_SUPABASE_INGRESS_BUCKET",
      "CLOUD_SUPABASE_EGRESS_BUCKET",
    ]);

    requested.length = 0;
    readDeletionMaintenanceFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_SUPABASE_INGRESS_BUCKET",
      "CLOUD_SUPABASE_EGRESS_BUCKET",
      "CLOUD_IDENTITY_DELETION_ENDPOINT",
      "CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL",
    ]);

    requested.length = 0;
    readStorageMaintenanceFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_SUPABASE_INGRESS_BUCKET",
      "CLOUD_SUPABASE_EGRESS_BUCKET",
    ]);

    requested.length = 0;
    readOwnerExportFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_SUPABASE_EGRESS_BUCKET",
    ]);

    requested.length = 0;
    readIdentityDeletionVerifierFunctionEnvironment();
    expect(requested).toEqual(["CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL"]);

    requested.length = 0;
    readMemberFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_PORTAL_ORIGIN",
      "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_SUPABASE_INGRESS_BUCKET",
      "CLOUD_SUPABASE_EGRESS_BUCKET",
    ]);

    requested.length = 0;
    readRetentionFunctionEnvironment();
    expect(requested).toEqual([
      "CLOUD_PORTAL_ENVIRONMENT",
      "CLOUD_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME",
      "CLOUD_PORTAL_BUILD_ID",
      "CLOUD_SUPABASE_PROJECT_URL",
    ]);
  });

  it("keeps device composition free of Identity, member Storage, and portal database imports", () => {
    const sourceText = source("../lib/server/device-production-runtime.ts");
    expect(sourceText).toContain("createCloudBridgeDatabase");
    expect(sourceText).toContain("PostgresDeviceControlPlaneAdapter");
    expect(sourceText).toContain("SupabaseDeviceIngressEgressAdapter");
    expect(sourceText).not.toMatch(
      /netlify-identity|SupabasePrivateStorageAdapter|createCloudPortalDatabase|createCloudMaintenanceDatabase|OwnerExport|CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME/u,
    );
  });

  it("keeps member composition unable to dispatch signed device operations", () => {
    const sourceText = source("../lib/server/member-production-runtime.ts");
    const adapter = source("../lib/server/postgres-control-plane-adapter.ts");
    expect(sourceText).toContain("createCloudPortalDatabase");
    expect(sourceText).toContain("new NetlifyIdentityAdapter(config.CLOUD_PORTAL_ORIGIN)");
    expect(sourceText).toContain("SupabasePrivateStorageAdapter");
    expect(sourceText).not.toMatch(/createCloudBridgeDatabase|PostgresDeviceControlPlaneAdapter/u);
    expect(adapter).not.toMatch(/CloudBridgeDatabase|dispatchSignedDeviceOperation/u);
  });

  it("keeps retention composition on its dedicated maintenance database role", () => {
    const sourceText = source("../lib/server/retention-production-runtime.ts");
    expect(sourceText).toContain("createCloudMaintenanceDatabase");
    expect(sourceText).toContain("PostgresRetentionControlPlaneAdapter");
    expect(sourceText).not.toMatch(
      /netlify-identity|SupabasePrivateStorageAdapter|createCloudPortalDatabase|createCloudBridgeDatabase/u,
    );
  });

  it("keeps deletion maintenance on a dedicated DB and exact-only provider adapters", () => {
    const sourceText = source("../lib/server/deletion-maintenance-production-runtime.ts");
    expect(sourceText).toContain("createCloudDeletionMaintenanceDatabase");
    expect(sourceText).toContain("SupabaseExactStorageDeletionAdapter");
    expect(sourceText).toContain("RemoteIdentityDeletionAdapter");
    expect(sourceText).not.toMatch(
      /@netlify\/identity|NetlifyIdentityDeletionAdapter|createCloudPortalDatabase|createCloudBridgeDatabase|SupabasePrivateStorageAdapter|NetlifyIdentityAdministrationAdapter/u,
    );
  });

  it("keeps ordinary Storage cleanup free of Identity and member/device control planes", () => {
    const sourceText = source("../lib/server/storage-maintenance-production-runtime.ts");
    expect(sourceText).toContain("createCloudDeletionMaintenanceDatabase");
    expect(sourceText).toContain("SupabaseExactStorageDeletionAdapter");
    expect(sourceText).not.toMatch(
      /RemoteIdentityDeletionAdapter|@netlify\/identity|createCloudPortalDatabase|createCloudBridgeDatabase|SupabasePrivateStorageAdapter/u,
    );
  });

  it("keeps owner export on its dedicated DB role and create/readback-only Storage boundary", () => {
    const sourceText = source("../lib/server/owner-export-production-runtime.ts");
    expect(sourceText).toContain("createCloudOwnerExportDatabase");
    expect(sourceText).toContain("SupabaseExactOwnerExportAdapter");
    expect(sourceText).not.toMatch(
      /netlify-identity|createCloudPortalDatabase|createCloudBridgeDatabase|createCloudDeletionMaintenanceDatabase|createCloudMaintenanceDatabase|SupabasePrivateStorageAdapter|SupabaseDeviceIngressEgressAdapter|SupabaseExactStorageDeletionAdapter/u,
    );
  });
});
