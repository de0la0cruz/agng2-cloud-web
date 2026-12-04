import Link from "next/link";

import { publicRegistrationOpen } from "../../lib/public-registration";

export default function LandingPage() {
  return (
    <main className="public-main">
      <section className="hero">
        <div className="hero-copy">
          <p className="eyebrow">Cloud member access · owner-operated processing</p>
          <h1>Your sources, one bounded request at a time.</h1>
          <p className="lede">
            Submit private files and source-scoped questions through a reduced member portal. An
            owner-operated station performs authorized processing when it is online; the portal
            never becomes an owner console or an independent AI backend.
          </p>
          <div className="hero-actions">
            {publicRegistrationOpen ? (
              <Link className="button" href="/sign-up">
                Request member access
              </Link>
            ) : (
              <Link className="button" href="/sign-in">
                Sign in with an invitation
              </Link>
            )}
            <Link className="button secondary" href="/method">
              Read the method
            </Link>
          </div>
        </div>
        <aside className="hero-card" aria-label="Portal boundary">
          <p className="eyebrow">What this portal does</p>
          <div className="stack">
            <div className="check-row">
              <span aria-hidden="true">✓</span>
              <span>Queues approved, quota-bounded work while the owner station is offline.</span>
            </div>
            <div className="check-row">
              <span aria-hidden="true">✓</span>
              <span>
                Preserves private result projections with visible retention and checksums.
              </span>
            </div>
            <div className="check-row">
              <span aria-hidden="true">✓</span>
              <span>Shows honest progress only after the local station attests each state.</span>
            </div>
            <div className="check-row">
              <span aria-hidden="true">—</span>
              <span>
                No Dropbox writes, corpus administration, provider keys, or owner controls.
              </span>
            </div>
          </div>
        </aside>
      </section>
    </main>
  );
}
