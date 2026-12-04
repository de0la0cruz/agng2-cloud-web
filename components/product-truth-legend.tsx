/**
 * System truth panel — presentation only.
 * Does not claim AEN commit, product activation, or wallet authorization.
 */
export function ProductTruthLegend() {
  return (
    <section
      className="product-truth-legend"
      aria-labelledby="product-truth-heading"
      data-testid="product-truth-legend"
    >
      <h2 id="product-truth-heading">System truth</h2>
      <p className="product-truth-lede">
        Labels below are presentation only. An HTTP response, UI badge, hash display, or queue state
        is <strong>not</strong> an AEN commit.
      </p>

      <h3>Axes (noncomposite)</h3>
      <ul className="product-truth-list">
        <li>
          <strong>Base:</strong> LIVE_5 public read (when admitted) vs not verified
        </li>
        <li>
          <strong>Product:</strong> FUNCTIONAL_PRODUCT_ACTIVE only after end-to-end canary +
          readback
        </li>
        <li>
          <strong>Budget / Value / RPCX:</strong> separate cones — never inferred from base live
        </li>
      </ul>

      <h3>Distinct owner / user actions</h3>
      <ol className="product-truth-list">
        <li>Session authentication (wallet challenge for session only)</li>
        <li>Product-intent authorization (exact canonical intent review/signature)</li>
        <li>
          S2 artifact preview approval (approve only; rejection leaves no archive/ledger path)
        </li>
        <li>Final typed-transaction + fee signature (or admitted committer branch)</li>
      </ol>

      <h3>Transaction progress truth</h3>
      <ul className="product-truth-list">
        <li>
          <strong>CheckTx / mempool:</strong> pending — not success
        </li>
        <li>
          <strong>Unknown / ambiguous:</strong> reconciliation held — no blind retry
        </li>
        <li>
          <strong>Committed nonzero execution:</strong> terminal rejection — no replay
        </li>
        <li>
          <strong>Success:</strong> only after committed code zero plus required state/event/archive
          readback
        </li>
      </ul>

      <h3>Topology disclosure</h3>
      <p className="product-truth-disclosure" role="note">
        Single-validator topology: finality class is single-validator commit and app-state
        verification when proven. Independent BFT fault tolerance is <strong>0</strong>. This is not
        multi-validator attestation or high availability.
      </p>
    </section>
  );
}
