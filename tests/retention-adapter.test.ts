import type { CloudMaintenanceDatabase } from "@agng/cloud-db";
import { describe, expect, it, vi } from "vitest";

import { PostgresRetentionControlPlaneAdapter } from "../lib/server/postgres-retention-control-plane-adapter";

describe("bounded retention adapter", () => {
  it("invokes only the aggregate bounded maintenance routine with the fixed hard limit", async () => {
    const cleanupRetention = vi.fn(async () => ({
      affected: 7,
      retentionTransitions: 2,
      quotaReservationsExpired: 1,
      providerAuthorizationsReleased: 1,
      deviceNoncesDeleted: 1,
      pairingRecordsDeleted: 1,
      egressPreparationsQueuedForDeletion: 1,
      jobsExpiredOrCancellationRequested: 0,
      ownerExportsQueuedForDeletion: 1,
    }));
    const database: CloudMaintenanceDatabase = {
      close: vi.fn(async () => {}),
      cleanupRetention,
    };
    const adapter = new PostgresRetentionControlPlaneAdapter(database);
    await expect(adapter.runBoundedRetentionCleanup()).resolves.toEqual({ affected: 7 });
    expect(cleanupRetention).toHaveBeenCalledOnce();
    expect(cleanupRetention).toHaveBeenCalledWith(100);
    expect(Object.getOwnPropertyNames(PostgresRetentionControlPlaneAdapter.prototype)).toEqual([
      "constructor",
      "runBoundedRetentionCleanup",
    ]);
  });
});
