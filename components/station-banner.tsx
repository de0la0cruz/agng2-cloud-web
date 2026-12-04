import type { StationProjection } from "../lib/portal-model";

const copy = {
  online: {
    label: "Owner station online",
    detail: "The station is available to claim approved, quota-bounded work.",
  },
  offline: {
    label: "Owner station offline · processing will resume when available",
    detail: "The portal can retain bounded queued requests, but processing is not running.",
  },
  paused: {
    label: "Owner station paused",
    detail: "New processing is paused by the owner. Existing results remain available.",
  },
  degraded: {
    label: "Owner station degraded",
    detail: "Status is available, but new work may be delayed until reconciliation completes.",
  },
  incompatible_protocol: {
    label: "Owner station requires an update",
    detail: "This portal will not send work across an incompatible protocol boundary.",
  },
} satisfies Record<StationProjection["availability"], { label: string; detail: string }>;

export function StationBanner({ station }: { station: StationProjection }) {
  const state = copy[station.availability];
  return (
    <aside className={`station-banner station-${station.availability}`} aria-live="polite">
      <span className="station-indicator" aria-hidden="true" />
      <span>
        <strong>{state.label}</strong>
        <small>{state.detail}</small>
      </span>
    </aside>
  );
}
