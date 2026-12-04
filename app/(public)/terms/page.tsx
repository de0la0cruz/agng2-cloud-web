import { PageFrame } from "../../../components/page-frame";

export default function TermsPage() {
  return (
    <PageFrame
      eyebrow="Draft terms · owner review required"
      title="Closed-beta use"
      summary="Access is invite-only during burn-in. Registration, identity confirmation, and owner approval are separate gates."
    >
      <div className="stack">
        <section className="panel">
          <h2>Your material</h2>
          <p className="muted">
            Upload only material you have the right to process. Files are treated as untrusted data;
            unsupported, active, encrypted, malformed, or hazardous content may be rejected or
            quarantined.
          </p>
        </section>
        <section className="panel">
          <h2>Bounded access</h2>
          <p className="muted">
            An account starts pending owner approval with zero processing and provider allowance.
            Quotas, supported request types, published sources, retention, and availability can be
            reduced or paused to protect users, privacy, and free-tier limits.
          </p>
        </section>
        <section className="panel">
          <h2>No owner authority</h2>
          <p className="muted">
            Member access does not grant corpus synchronization, provider administration, ontology
            editing, cross-user access, owner artifact approval, or a Dropbox write capability.
          </p>
        </section>
      </div>
    </PageFrame>
  );
}
