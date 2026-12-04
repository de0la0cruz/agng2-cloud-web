import type { CloudMaintenanceDatabase } from "@agng/cloud-db/runtime";

import type { RetentionControlPlaneAdapter } from "./portal-adapters";

/** Scheduled maintenance adapter using only the dedicated cloud_retention_runtime role. */
export class PostgresRetentionControlPlaneAdapter implements RetentionControlPlaneAdapter {
  readonly #maintenance: CloudMaintenanceDatabase;

  constructor(maintenance: CloudMaintenanceDatabase) {
    this.#maintenance = maintenance;
  }

  async runBoundedRetentionCleanup(): Promise<{ affected: number }> {
    const { affected } = await this.#maintenance.cleanupRetention(100);
    return { affected };
  }
}
