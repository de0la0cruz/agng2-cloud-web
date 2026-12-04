import { createCloudDeletionMaintenanceDatabase } from "@agng/cloud-db/runtime";

import {
  parseDeletionMaintenanceConfig,
  readDeletionMaintenanceFunctionEnvironment,
} from "./config";
import {
  installDeletionMaintenanceRuntimeFactory,
  type DeletionMaintenanceRuntime,
} from "./portal-adapters";
import { RemoteIdentityDeletionAdapter } from "./remote-identity-deletion-adapter";
import { SupabaseExactStorageDeletionAdapter } from "./supabase-exact-storage-deletion-adapter";

let productionRuntimeInstalled = false;

/** Dedicated deletion composition; it imports no member/device runtime database or general Storage adapter. */
export function ensureProductionDeletionMaintenanceRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const config = parseDeletionMaintenanceConfig(readDeletionMaintenanceFunctionEnvironment());
  const database = createCloudDeletionMaintenanceDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 1,
    applicationName: "agng-netlify-deletion-maintenance",
  });
  const runtime: DeletionMaintenanceRuntime = {
    queue: {
      claimDeletionWork: (lifetimeSeconds) => database.claimDeletionWork(lifetimeSeconds),
      acknowledgeDeletionWork: (input) => database.acknowledgeDeletionWork(input),
      failDeletionWork: (input) => database.failDeletionWork(input),
    },
    storageDeletion: new SupabaseExactStorageDeletionAdapter(config),
    identityDeletion: new RemoteIdentityDeletionAdapter(config),
    adapterIdentity: {
      kind: "production",
      queue: "restricted_deletion_maintenance_routines",
      storage: "exact_private_storage_deleter",
      identity: "signed_member_identity_deleter",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installDeletionMaintenanceRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
