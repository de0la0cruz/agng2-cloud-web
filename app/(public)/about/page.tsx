import { PageFrame } from "../../../components/page-frame";

export default function AboutPage() {
  return (
    <PageFrame
      eyebrow="About the portal"
      title="A member interface, not the owner application."
      summary="The local application remains the authority for corpus administration, provider integrations, processing, provenance, and audit. This portal exposes only selected member workflows; live availability is shown by the public status and registration controls."
    >
      <div className="grid-3">
        <section className="card">
          <h2>Cloud presentation</h2>
          <p className="muted">
            Netlify serves the interface and verifies member identity when this deployment is
            activated. Supabase retains bounded control-plane state and private transfer objects;
            registration and processing remain separately gated.
          </p>
        </section>
        <section className="card">
          <h2>Local authority</h2>
          <p className="muted">
            The owner-station relay claims allowed jobs over outbound TLS and runs parsing,
            retrieval, analysis, citation validation, and approved provider work when it is paired,
            enabled, and online. Public status reports availability without exposing the Mac.
          </p>
        </section>
        <section className="card">
          <h2>Deliberate limits</h2>
          <p className="muted">
            Members cannot synchronize the owner corpus, inspect other users, administer providers,
            edit ontology, or approve a Dropbox write.
          </p>
        </section>
      </div>
    </PageFrame>
  );
}
