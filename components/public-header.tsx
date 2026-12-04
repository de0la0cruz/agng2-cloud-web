import Link from "next/link";

import { publicRegistrationOpen } from "../lib/public-registration";

const publicLinks = [
  ["/about", "About"],
  ["/method", "Method"],
  ["/status", "Status"],
  ["/privacy", "Privacy"],
  ["/terms", "Terms"],
] as const;

export function PublicHeader() {
  return (
    <header className="public-header">
      <Link className="brand" href="/" aria-label="AG:NG Member Portal home">
        <span className="brand-mark" aria-hidden="true">
          AG:NG
        </span>
        <span>
          <strong>Member Portal</strong>
          <small>Source-bounded requests</small>
        </span>
      </Link>
      <nav aria-label="Public navigation">
        {publicLinks.map(([href, label]) => (
          <Link href={href} key={href}>
            {label}
          </Link>
        ))}
      </nav>
      <div className="header-actions">
        <Link className="button secondary compact" href="/sign-in">
          Sign in
        </Link>
        {publicRegistrationOpen ? (
          <Link className="button compact" href="/sign-up">
            Request access
          </Link>
        ) : null}
      </div>
    </header>
  );
}
