import type { Config } from "@netlify/functions";

import { getRetentionRuntime } from "../../lib/server/portal-adapters";
import { ensureProductionRetentionRuntimeInstalled } from "../../lib/server/retention-production-runtime";

ensureProductionRetentionRuntimeInstalled();

async function retentionCleanup(): Promise<void> {
  const runtime = await getRetentionRuntime();
  const result = await runtime.retentionControlPlane.runBoundedRetentionCleanup();
  // Counts only: never log member identifiers, filenames, prompts, bodies, or object paths.
  console.info("cloud_retention_cleanup", result);
}

export default retentionCleanup;

export const config: Config = {
  schedule: "@daily",
};
