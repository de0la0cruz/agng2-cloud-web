import Link from "next/link";

import { AuthPanel } from "../../../components/auth-panel";
import { publicRegistrationOpen } from "../../../lib/public-registration";

export default function SignUpPage() {
  if (!publicRegistrationOpen) {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <p className="eyebrow">Invite-only registration</p>
          <h1>An invitation is required</h1>
          <p className="lede">
            Public account creation is closed during this controlled release. Use the invitation
            sent by the portal owner; its link will open the existing secure callback flow.
          </p>
          <div className="auth-links">
            <Link href="/sign-in">Return to sign in</Link>
          </div>
        </section>
      </main>
    );
  }

  return (
    <main className="auth-page">
      <AuthPanel intent="signup" />
    </main>
  );
}
