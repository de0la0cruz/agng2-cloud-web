import { createCloudOwnerExportDatabase } from "@agng/cloud-db/runtime";

import { parseOwnerExportConfig, readOwnerExportFunctionEnvironment } from "./config";
import { installOwnerExportRuntimeFactory, type OwnerExportRuntime } from "./portal-adapters";
import { SupabaseExactOwnerExportAdapter } from "./supabase-exact-owner-export-adapter";

let productionRuntimeInstalled = false;

/** Export-only composition: one restricted queue and one exact create/readback Storage boundary. */
export function ensureProductionOwnerExportRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const config = parseOwnerExportConfig(readOwnerExportFunctionEnvironment());
  const database = createCloudOwnerExportDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 1,
    applicationName: "agng-netlify-owner-export",
  });
  const runtime: OwnerExportRuntime = {
    queue: {
      claimExport: (lifetimeSeconds) => database.claimExport(lifetimeSeconds),
      finalizeExport: (input) => database.finalizeExport(input),
      failExport: (input) => database.failExport(input),
    },
    storage: new SupabaseExactOwnerExportAdapter(config),
    adapterIdentity: {
      kind: "production",
      queue: "restricted_owner_export_routines",
      storage: "exact_create_only_export_writer",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installOwnerExportRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
