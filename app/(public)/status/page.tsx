import { PageFrame } from "../../../components/page-frame";
import { ProductTruthLegend } from "../../../components/product-truth-legend";
import { PublicStationStatus } from "../../../components/public-station-status";

export default function StatusPage() {
  return (
    <PageFrame
      eyebrow="Public status"
      title="Processing availability"
      summary="The portal may remain reachable while the owner-operated processing station is unavailable. This page never exposes a hostname, IP address, local path, process identity, or private queue detail."
    >
      <PublicStationStatus />
      <div className="notice">
        Status is privacy-minimized and refreshed from signed station heartbeats. No fresh heartbeat
        means processing is shown as offline, even if the portal itself is reachable.
      </div>
      <ProductTruthLegend />
    </PageFrame>
  );
}
