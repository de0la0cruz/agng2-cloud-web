"use client";

import { useEffect, useSyncExternalStore, type ReactNode } from "react";

import { identityCallbackRedirectTarget } from "../lib/identity-callback-hash";

const subscribeToHydration = () => () => undefined;
const clientSnapshot = () => true;
const serverSnapshot = () => false;

export function IdentityCallbackForwarder({ children }: { children: ReactNode }) {
  const hydrated = useSyncExternalStore(subscribeToHydration, clientSnapshot, serverSnapshot);
  const target = hydrated
    ? identityCallbackRedirectTarget(window.location.pathname, window.location.hash)
    : undefined;

  useEffect(() => {
    if (target) {
      // Replace rather than push: the token-bearing landing URL must not remain in browser history.
      window.location.replace(target);
    }
  }, [target]);

  if (!hydrated || target) {
    return (
      <main className="auth-page">
        <section className="auth-card" aria-live="polite">
          <p className="eyebrow">Identity callback</p>
          <h1>Checking secure access…</h1>
        </section>
      </main>
    );
  }

  return children;
}
