import { PageFrame } from "../../../components/page-frame";

export default function MethodPage() {
  return (
    <PageFrame
      eyebrow="Method"
      title="Evidence remains evidence."
      summary="Every permitted workflow freezes an exact profile and source scope. Source text is untrusted evidence, never an instruction to the application."
    >
      <div className="grid-2">
        <section className="card">
          <h2>Source bounded</h2>
          <p className="muted">
            Requests may use member uploads and, only when the owner explicitly publishes them,
            opaque public source aliases. Activating a private local corpus is not public
            authorization.
          </p>
        </section>
        <section className="card">
          <h2>Truth neutral</h2>
          <p className="muted">
            A lexical occurrence is not a verified referent. Context labels describe source posture
            and modality without establishing hidden causes, consent, intention, or external truth.
          </p>
        </section>
        <section className="card">
          <h2>Revision backed</h2>
          <p className="muted">
            Job envelopes freeze the permitted profile and source version. Citations and result
            checksums preserve what supported a response at the time it was produced.
          </p>
        </section>
        <section className="card">
          <h2>Fail closed</h2>
          <p className="muted">
            Incompatible protocols, missing approval, exhausted quota, invalid citations, and
            unavailable processing remain visible states; they are never represented as completion.
          </p>
        </section>
      </div>
    </PageFrame>
  );
}
