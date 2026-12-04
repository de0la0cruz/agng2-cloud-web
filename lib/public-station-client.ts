"use client";

import { StationStatusProjectionSchema } from "@agng/cloud-contracts/public-models";

import type { StationProjection } from "./portal-model";

export function stationProjectionFromPublicStatus(value: unknown): StationProjection {
  const station = StationStatusProjectionSchema.parse(value);
  return {
    availability: station.availability,
    lastHeartbeatAt: station.lastHeartbeatAt ?? null,
    protocolVersion: station.protocolVersion,
    queueDepth:
      station.queueSummary.queued +
      station.queueSummary.leased +
      station.queueSummary.running +
      station.queueSummary.deliveryPending,
    acceptingNewWork: station.capacity !== "full" && station.capacity !== "paused",
  };
}

export async function loadPublicStationProjection(
  request: typeof fetch = fetch,
): Promise<StationProjection> {
  const response = await request("/api/v1/public/status", {
    credentials: "omit",
    cache: "no-store",
  });
  if (!response.ok) throw new Error("The privacy-minimized station status is unavailable.");
  return stationProjectionFromPublicStatus(await response.json());
}
