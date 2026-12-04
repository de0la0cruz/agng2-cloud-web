"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { useAdaptivePolling } from "../lib/adaptive-polling";
import { loadPublicStationProjection } from "../lib/public-station-client";
import { deterministicMockWorkspace, type StationProjection } from "../lib/portal-model";
import { isConspicuousMock, portalMode } from "../lib/portal-mode";
import { StationBanner } from "./station-banner";

const degradedStatus: StationProjection = {
  availability: "degraded",
  lastHeartbeatAt: null,
  protocolVersion: process.env.NEXT_PUBLIC_CLOUD_PROTOCOL_ID ?? "1.0.0",
  queueDepth: 0,
  acceptingNewWork: false,
};

export function PublicStationStatus() {
  const active = useRef(true);
  const [station, setStation] = useState<StationProjection>(
    isConspicuousMock ? deterministicMockWorkspace.station : degradedStatus,
  );
  const [statusError, setStatusError] = useState(false);

  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);

  const refresh = useCallback(async (): Promise<boolean> => {
    try {
      const next = await loadPublicStationProjection();
      if (active.current) {
        setStation(next);
        setStatusError(false);
      }
      return true;
    } catch {
      if (active.current) {
        setStation(degradedStatus);
        setStatusError(true);
      }
      return false;
    }
  }, []);

  useAdaptivePolling({
    enabled: portalMode === "netlify",
    poll: refresh,
    immediate: true,
    baseDelayMs: 8_000,
    maximumDelayMs: 60_000,
  });

  return (
    <>
      <StationBanner station={station} />
      {statusError ? (
        <div className="notice warning" role="status">
          Live station status is temporarily unavailable. Processing is shown as degraded until a
          schema-validated status refresh succeeds.
        </div>
      ) : null}
    </>
  );
}
