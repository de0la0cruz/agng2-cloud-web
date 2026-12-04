import { createCloudDeletionMaintenanceDatabase } from "@agng/cloud-db/runtime";

import { parseStorageMaintenanceConfig, readStorageMaintenanceFunctionEnvironment } from "./config";
import {
  installStorageMaintenanceRuntimeFactory,
  type StorageMaintenanceRuntime,
} from "./portal-adapters";
import { SupabaseExactStorageDeletionAdapter } from "./supabase-exact-storage-deletion-adapter";

let productionRuntimeInstalled = false;

/** Exact-object cleanup composition; it imports no Identity or member/device database boundary. */
export function ensureProductionStorageMaintenanceRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const config = parseStorageMaintenanceConfig(readStorageMaintenanceFunctionEnvironment());
  const database = createCloudDeletionMaintenanceDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 1,
    applicationName: "agng-netlify-storage-maintenance",
  });
  const runtime: StorageMaintenanceRuntime = {
    queue: {
      claimStorageCleanup: (lifetimeSeconds) => database.claimStorageCleanup(lifetimeSeconds),
      acknowledgeStorageCleanup: (input) => database.acknowledgeStorageCleanup(input),
      failStorageCleanup: (input) => database.failStorageCleanup(input),
    },
    storageDeletion: new SupabaseExactStorageDeletionAdapter(config),
    adapterIdentity: {
      kind: "production",
      queue: "restricted_storage_cleanup_routines",
      storage: "exact_private_storage_deleter",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installStorageMaintenanceRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
