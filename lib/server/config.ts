import {
  parseSupabaseProjectOrigin,
  parseSupabaseRuntimeDatabaseUrl,
} from "@agng/cloud-db/connection-contract";
import type { CloudRuntimeLoginKind } from "@agng/cloud-db/runtime-login-specs";
import { z } from "zod";

const HttpsOriginSchema = z.url().superRefine((value, context) => {
  const parsed = new URL(value);
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    context.addIssue({ code: "custom", message: "Expected a credential-free HTTPS origin" });
  }
});

const SupabaseProjectOriginSchema = z.url().superRefine((value, context) => {
  try {
    parseSupabaseProjectOrigin(value);
  } catch {
    context.addIssue({
      code: "custom",
      message: "Expected a credential-free canonical Supabase project origin",
    });
  }
});

const IdentityDeletionEndpointSchema = z.url().superRefine((value, context) => {
  const parsed = new URL(value);
  const canonical = `${parsed.origin}/internal/v1/identity-deletions`;
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/internal/v1/identity-deletions" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    value !== canonical
  ) {
    context.addIssue({
      code: "custom",
      message: "Expected the exact canonical HTTPS Identity deletion endpoint",
    });
  }
});

const CanonicalBase64UrlKeySchema = z
  .string()
  .min(40)
  .max(256)
  .regex(/^[A-Za-z0-9_-]+$/, "Expected canonical unpadded base64url key material")
  .superRefine((value, context) => {
    const decoded = Buffer.from(value, "base64url");
    if (decoded.toString("base64url") !== value) {
      context.addIssue({ code: "custom", message: "Expected canonical base64url key material" });
    }
  });

const PostgresRuntimeUrlSchema = z.string().min(20);

const CommonRuntimeShape = {
  CLOUD_PORTAL_ENVIRONMENT: z.enum(["preview", "production"]),
  CLOUD_PORTAL_RUNTIME: z.literal("postgres_supabase"),
  CLOUD_PORTAL_BUILD_ID: z.string().trim().min(8).max(128),
  CLOUD_SUPABASE_PROJECT_URL: SupabaseProjectOriginSchema,
} as const;

const MemberGatewayConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_PORTAL_ORIGIN: HttpsOriginSchema,
    CLOUD_DATABASE_URL_PORTAL_RUNTIME: PostgresRuntimeUrlSchema,
  })
  .strict();

const DeviceGatewayConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_DATABASE_URL_DEVICE_RUNTIME: PostgresRuntimeUrlSchema,
  })
  .strict();

const RetentionConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME: PostgresRuntimeUrlSchema,
  })
  .strict();

const DeletionMaintenanceConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME: PostgresRuntimeUrlSchema,
    CLOUD_SUPABASE_SECRET_KEY: z.string().min(20),
    CLOUD_SUPABASE_INGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
    CLOUD_SUPABASE_EGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
    CLOUD_IDENTITY_DELETION_ENDPOINT: IdentityDeletionEndpointSchema,
    CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL: CanonicalBase64UrlKeySchema,
  })
  .strict();

const StorageMaintenanceConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME: PostgresRuntimeUrlSchema,
    CLOUD_SUPABASE_SECRET_KEY: z.string().min(20),
    CLOUD_SUPABASE_INGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
    CLOUD_SUPABASE_EGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
  })
  .strict();

const OwnerExportConfigSchema = z
  .object({
    ...CommonRuntimeShape,
    CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME: PostgresRuntimeUrlSchema,
    CLOUD_SUPABASE_SECRET_KEY: z.string().min(20),
    CLOUD_SUPABASE_EGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
  })
  .strict();

const IdentityDeletionVerifierConfigSchema = z
  .object({
    CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL: CanonicalBase64UrlKeySchema,
  })
  .strict();

const CloudStorageSignerConfigSchema = z
  .object({
    CLOUD_SUPABASE_PROJECT_URL: SupabaseProjectOriginSchema,
    CLOUD_SUPABASE_SECRET_KEY: z.string().min(20),
    CLOUD_SUPABASE_INGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
    CLOUD_SUPABASE_EGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
  })
  .strict();

const DeviceIngressEgressConfigSchema = z
  .object({
    CLOUD_SUPABASE_PROJECT_URL: SupabaseProjectOriginSchema,
    CLOUD_SUPABASE_SECRET_KEY: z.string().min(20),
    CLOUD_SUPABASE_INGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
    CLOUD_SUPABASE_EGRESS_BUCKET: z
      .string()
      .min(3)
      .max(63)
      .regex(/^[a-z0-9][a-z0-9_-]*$/),
  })
  .strict();

export type MemberGatewayConfig = z.infer<typeof MemberGatewayConfigSchema>;
export type DeviceGatewayConfig = z.infer<typeof DeviceGatewayConfigSchema>;
export type RetentionConfig = z.infer<typeof RetentionConfigSchema>;
export type DeletionMaintenanceConfig = z.infer<typeof DeletionMaintenanceConfigSchema>;
export type StorageMaintenanceConfig = z.infer<typeof StorageMaintenanceConfigSchema>;
export type OwnerExportConfig = z.infer<typeof OwnerExportConfigSchema>;
export type IdentityDeletionVerifierConfig = z.infer<typeof IdentityDeletionVerifierConfigSchema>;
export type CloudStorageSignerConfig = z.infer<typeof CloudStorageSignerConfigSchema>;
export type DeviceIngressEgressConfig = z.infer<typeof DeviceIngressEgressConfigSchema>;

function assertBoundRuntimeDatabaseUrl(
  config: {
    readonly CLOUD_PORTAL_ENVIRONMENT: "preview" | "production";
    readonly CLOUD_SUPABASE_PROJECT_URL: string;
  },
  kind: CloudRuntimeLoginKind,
  url: string,
): void {
  const { projectRef } = parseSupabaseProjectOrigin(config.CLOUD_SUPABASE_PROJECT_URL);
  parseSupabaseRuntimeDatabaseUrl({
    url,
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    kind,
    expectedProjectRef: projectRef,
  });
}

export function parseMemberGatewayConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): MemberGatewayConfig {
  const config = MemberGatewayConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_PORTAL_ORIGIN: environment.CLOUD_PORTAL_ORIGIN,
    CLOUD_DATABASE_URL_PORTAL_RUNTIME: environment.CLOUD_DATABASE_URL_PORTAL_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
  });
  assertBoundRuntimeDatabaseUrl(config, "portal", config.CLOUD_DATABASE_URL_PORTAL_RUNTIME);
  return config;
}

export function parseDeviceGatewayConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): DeviceGatewayConfig {
  const config = DeviceGatewayConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_DATABASE_URL_DEVICE_RUNTIME: environment.CLOUD_DATABASE_URL_DEVICE_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
  });
  assertBoundRuntimeDatabaseUrl(config, "bridge", config.CLOUD_DATABASE_URL_DEVICE_RUNTIME);
  return config;
}

export function parseRetentionConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): RetentionConfig {
  const config = RetentionConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME: environment.CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
  });
  assertBoundRuntimeDatabaseUrl(config, "retention", config.CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME);
  return config;
}

export function parseDeletionMaintenanceConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): DeletionMaintenanceConfig {
  const config = DeletionMaintenanceConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME:
      environment.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
    CLOUD_SUPABASE_SECRET_KEY: environment.CLOUD_SUPABASE_SECRET_KEY,
    CLOUD_SUPABASE_INGRESS_BUCKET: environment.CLOUD_SUPABASE_INGRESS_BUCKET,
    CLOUD_SUPABASE_EGRESS_BUCKET: environment.CLOUD_SUPABASE_EGRESS_BUCKET,
    CLOUD_IDENTITY_DELETION_ENDPOINT: environment.CLOUD_IDENTITY_DELETION_ENDPOINT,
    CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL:
      environment.CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL,
  });
  assertBoundRuntimeDatabaseUrl(
    config,
    "deletion",
    config.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
  );
  return config;
}

export function parseStorageMaintenanceConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): StorageMaintenanceConfig {
  const config = StorageMaintenanceConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME:
      environment.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
    CLOUD_SUPABASE_SECRET_KEY: environment.CLOUD_SUPABASE_SECRET_KEY,
    CLOUD_SUPABASE_INGRESS_BUCKET: environment.CLOUD_SUPABASE_INGRESS_BUCKET,
    CLOUD_SUPABASE_EGRESS_BUCKET: environment.CLOUD_SUPABASE_EGRESS_BUCKET,
  });
  assertBoundRuntimeDatabaseUrl(
    config,
    "deletion",
    config.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
  );
  return config;
}

export function parseOwnerExportConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): OwnerExportConfig {
  const config = OwnerExportConfigSchema.parse({
    CLOUD_PORTAL_ENVIRONMENT: environment.CLOUD_PORTAL_ENVIRONMENT,
    CLOUD_PORTAL_RUNTIME: environment.CLOUD_PORTAL_RUNTIME,
    CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME: environment.CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME,
    CLOUD_PORTAL_BUILD_ID: environment.CLOUD_PORTAL_BUILD_ID,
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
    CLOUD_SUPABASE_SECRET_KEY: environment.CLOUD_SUPABASE_SECRET_KEY,
    CLOUD_SUPABASE_EGRESS_BUCKET: environment.CLOUD_SUPABASE_EGRESS_BUCKET,
  });
  assertBoundRuntimeDatabaseUrl(
    config,
    "ownerExport",
    config.CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME,
  );
  return config;
}

export function parseIdentityDeletionVerifierConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): IdentityDeletionVerifierConfig {
  return IdentityDeletionVerifierConfigSchema.parse({
    CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL:
      environment.CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL,
  });
}

/** Must remain separate so future table-repository composition cannot receive the Storage key. */
export function parseCloudStorageSignerConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): CloudStorageSignerConfig {
  return CloudStorageSignerConfigSchema.parse({
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
    CLOUD_SUPABASE_SECRET_KEY: environment.CLOUD_SUPABASE_SECRET_KEY,
    CLOUD_SUPABASE_INGRESS_BUCKET: environment.CLOUD_SUPABASE_INGRESS_BUCKET,
    CLOUD_SUPABASE_EGRESS_BUCKET: environment.CLOUD_SUPABASE_EGRESS_BUCKET,
  });
}

/** Exact device object config; it deliberately has no list, delete, or arbitrary-bucket setting. */
export function parseDeviceIngressEgressConfig(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): DeviceIngressEgressConfig {
  return DeviceIngressEgressConfigSchema.parse({
    CLOUD_SUPABASE_PROJECT_URL: environment.CLOUD_SUPABASE_PROJECT_URL,
    CLOUD_SUPABASE_SECRET_KEY: environment.CLOUD_SUPABASE_SECRET_KEY,
    CLOUD_SUPABASE_INGRESS_BUCKET: environment.CLOUD_SUPABASE_INGRESS_BUCKET,
    CLOUD_SUPABASE_EGRESS_BUCKET: environment.CLOUD_SUPABASE_EGRESS_BUCKET,
  });
}

interface NetlifyEnvironmentApi {
  env?: { get(name: string): string | undefined };
}

function readNamedEnvironment(
  names: readonly string[],
): Readonly<Record<string, string | undefined>> {
  const netlify = (globalThis as typeof globalThis & { Netlify?: NetlifyEnvironmentApi }).Netlify;
  return Object.fromEntries(
    names.map((name) => [name, netlify?.env?.get(name) ?? process.env[name]]),
  );
}

/** Member Function allowlist. It never reads the device or maintenance database URL. */
export function readMemberFunctionEnvironment(): Readonly<Record<string, string | undefined>> {
  return readNamedEnvironment([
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
}

/** Public-key-only verifier allowlist for the exact member-site Identity deletion command. */
export function readIdentityDeletionVerifierFunctionEnvironment(): Readonly<
  Record<string, string | undefined>
> {
  return readNamedEnvironment(["CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL"]);
}

/** Device Function allowlist. It reads no Identity or portal DB setting; Storage is exact-path only. */
export function readDeviceFunctionEnvironment(): Readonly<Record<string, string | undefined>> {
  return readNamedEnvironment([
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
    "CLOUD_SUPABASE_INGRESS_BUCKET",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
  ]);
}

/** Retention Function allowlist. The public project origin binds its dedicated database URL. */
export function readRetentionFunctionEnvironment(): Readonly<Record<string, string | undefined>> {
  return readNamedEnvironment([
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_SUPABASE_PROJECT_URL",
  ]);
}

/** Dedicated deletion maintenance allowlist; no member or device runtime database URL is read. */
export function readDeletionMaintenanceFunctionEnvironment(): Readonly<
  Record<string, string | undefined>
> {
  return readNamedEnvironment([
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
}

/** Ordinary exact-object cleanup; deliberately excludes every Identity signing setting. */
export function readStorageMaintenanceFunctionEnvironment(): Readonly<
  Record<string, string | undefined>
> {
  return readNamedEnvironment([
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
    "CLOUD_SUPABASE_INGRESS_BUCKET",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
  ]);
}

/** Owner export worker: export-only DB URL and exact egress Storage, with no other runtime URL. */
export function readOwnerExportFunctionEnvironment(): Readonly<Record<string, string | undefined>> {
  return readNamedEnvironment([
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
  ]);
}
