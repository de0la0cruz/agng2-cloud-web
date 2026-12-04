import { describe, expect, it, vi } from "vitest";

import { loadPublicStationProjection } from "../lib/public-station-client";

describe("public station client", () => {
  it("loads only the strict privacy-minimized public status", async () => {
    const request = vi.fn<typeof fetch>(async () =>
      Response.json({
        projectionVersion: "agng-station-status-v1",
        protocolVersion: "1.0.0",
        availability: "online",
        publicMessage: "Owner station online",
        buildIdentity: "build-identity-0001",
        queueSummary: { queued: 1, leased: 2, running: 1, deliveryPending: 1 },
        capacity: "available",
        updatedAt: "2026-07-16T16:00:00.000Z",
      }),
    );

    await expect(loadPublicStationProjection(request)).resolves.toMatchObject({
      availability: "online",
      queueDepth: 5,
      acceptingNewWork: true,
    });
    expect(request).toHaveBeenCalledWith("/api/v1/public/status", {
      credentials: "omit",
      cache: "no-store",
    });
  });

  it("rejects provider failures and unknown status fields", async () => {
    await expect(
      loadPublicStationProjection(
        vi.fn<typeof fetch>(async () => new Response(null, { status: 503 })),
      ),
    ).rejects.toThrow("unavailable");
    await expect(
      loadPublicStationProjection(
        vi.fn<typeof fetch>(async () =>
          Response.json({
            projectionVersion: "agng-station-status-v1",
            protocolVersion: "1.0.0",
            availability: "online",
            publicMessage: "Owner station online",
            buildIdentity: "build-identity-0001",
            queueSummary: { queued: 0, leased: 0, running: 0, deliveryPending: 0 },
            capacity: "available",
            updatedAt: "2026-07-16T16:00:00.000Z",
            leakedHostname: "must-not-pass",
          }),
        ),
      ),
    ).rejects.toThrow();
  });
});
