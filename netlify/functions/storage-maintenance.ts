import type { Config } from "@netlify/functions";

import { ensureProductionStorageMaintenanceRuntimeInstalled } from "../../lib/server/storage-maintenance-production-runtime";
import { getStorageMaintenanceRuntime } from "../../lib/server/portal-adapters";
import { runStorageMaintenance } from "./_shared/storage-maintenance-core";

ensureProductionStorageMaintenanceRuntimeInstalled();

async function storageMaintenance(): Promise<void> {
  const counts = await runStorageMaintenance(await getStorageMaintenanceRuntime());
  // Counts only: never log member/resource identifiers or private object keys.
  console.info("cloud_storage_maintenance", counts);
}

export default storageMaintenance;

export const config: Config = { schedule: "*/5 * * * *" };
