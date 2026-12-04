import type { Config } from "@netlify/functions";

import { ensureProductionDeletionMaintenanceRuntimeInstalled } from "../../lib/server/deletion-maintenance-production-runtime";
import { getDeletionMaintenanceRuntime } from "../../lib/server/portal-adapters";
import { runDeletionMaintenance } from "./_shared/deletion-maintenance-core";

ensureProductionDeletionMaintenanceRuntimeInstalled();

async function deletionMaintenance(): Promise<void> {
  const counts = await runDeletionMaintenance(await getDeletionMaintenanceRuntime());
  // Counts only: never log identity subjects, member IDs, deletion IDs, or object keys.
  console.info("cloud_deletion_maintenance", counts);
}

export default deletionMaintenance;

export const config: Config = { schedule: "*/15 * * * *" };
