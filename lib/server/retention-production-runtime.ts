import { createCloudMaintenanceDatabase } from "@agng/cloud-db/runtime";

import { parseRetentionConfig, readRetentionFunctionEnvironment } from "./config";
import { installRetentionRuntimeFactory, type RetentionRuntime } from "./portal-adapters";
import { PostgresRetentionControlPlaneAdapter } from "./postgres-retention-control-plane-adapter";

let productionRuntimeInstalled = false;

/** Scheduled composition: the dedicated maintenance DB role only; no Identity or member Storage. */
export function ensureProductionRetentionRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const config = parseRetentionConfig(readRetentionFunctionEnvironment());
  const maintenanceDatabase = createCloudMaintenanceDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 1,
    applicationName: "agng-netlify-retention-cleanup",
  });
  const runtime: RetentionRuntime = {
    retentionControlPlane: new PostgresRetentionControlPlaneAdapter(maintenanceDatabase),
    adapterIdentity: {
      kind: "production",
      controlPlane: "restricted_postgres_routines",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installRetentionRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
