import { PageFrame } from "../../../components/page-frame";

export default function PrivacyPage() {
  return (
    <PageFrame
      eyebrow="Draft policy · owner review required"
      title="Privacy and data copies"
      summary="This plain-language draft describes the portal data boundaries. It is not legal advice and must be approved by the owner before live registration or upload is enabled."
    >
      <div className="stack">
        <section className="panel">
          <h2>Cloud services</h2>
          <p className="muted">
            When activated, the service uses Netlify for identity/session information and portal
            delivery. It uses Supabase for profile and control metadata, temporary private uploads,
            bounded request parameters, job envelopes, and private result or conversation
            projections under the displayed retention schedule. Registration controls and public
            status indicate whether a deployment is accepting members or processing work.
          </p>
        </section>
        <section className="panel">
          <h2>Owner-operated processing</h2>
          <p className="muted">
            Processing waits for an owner-operated Mac. The Mac stores store canonical imported
            sources, processing records, provenance, and results. It may be asleep, offline, paused,
            or unavailable. The portal does not promise uninterrupted service.
          </p>
        </section>
        <section className="panel">
          <h2>Providers and owner access</h2>
          <p className="muted">
            OpenAI may receive selected content only when an owner-approved processing profile and
            provider allowance permit it. Cloud members must never write Dropbox. Owner inspection,
            quarantine, suspension, export, and deletion require a disclosed reason and audit and
            remain unavailable wherever their activation gate is closed.
          </p>
        </section>
        <section className="panel">
          <h2>Retention and deletion</h2>
          <p className="muted">
            The policy removes successful ingress after checksum-confirmed local import; abandoned
            uploads target 24 hours and never-imported ingress expires within 72 hours. Unpinned
            result and opt-in conversation projections target 30 days. Safe status metadata targets
            90 days. Deletion must show <em>pending local</em> until signed local reconciliation
            completes. Availability or provider pausing can delay asynchronous cleanup, which
            resumes idempotently before new admission.
          </p>
        </section>
        <div className="notice warning">
          The service is not end-to-end encrypted from the owner. Cloud and local copies could
          temporarily coexist. No compliance certification or guaranteed availability is claimed.
        </div>
      </div>
    </PageFrame>
  );
}
