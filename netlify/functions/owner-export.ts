import type { Config } from "@netlify/functions";

import { ensureProductionOwnerExportRuntimeInstalled } from "../../lib/server/owner-export-production-runtime";
import { getOwnerExportRuntime } from "../../lib/server/portal-adapters";
import { runOwnerExport } from "./_shared/owner-export-core";

ensureProductionOwnerExportRuntimeInstalled();

async function ownerExport(): Promise<void> {
  const counts = await runOwnerExport(await getOwnerExportRuntime());
  // Counts only: never log member IDs, export IDs, filenames, documents, claims, or object keys.
  console.info("cloud_owner_export", counts);
}

export default ownerExport;

export const config: Config = { schedule: "*/5 * * * *" };
