"use client";

import { AuthError, acceptInvite, handleAuthCallback, updateUser } from "@netlify/identity";
import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";

import { identityCallbackHashRecognized } from "../lib/identity-callback-hash";
import { portalMode } from "../lib/portal-mode";

type CallbackState =
  | { kind: "loading" }
  | { kind: "complete"; message: string }
  | { kind: "recovery" }
  | { kind: "invite"; token: string }
  | { kind: "error"; message: string };

function clearRecognizedIdentityCallbackHash(): void {
  if (!identityCallbackHashRecognized(window.location.hash)) return;
  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
}

export function AuthCallback() {
  const [state, setState] = useState<CallbackState>(() =>
    portalMode === "netlify"
      ? { kind: "loading" }
      : {
          kind: portalMode === "deterministic_mock" ? "complete" : "error",
          message:
            portalMode === "deterministic_mock"
              ? "Deterministic mock: callback parsing was intentionally skipped."
              : "The live Identity adapter is not configured.",
        },
  );
  const [password, setPassword] = useState("");

  useEffect(() => {
    let active = true;
    if (portalMode !== "netlify") {
      return () => {
        active = false;
      };
    }

    void handleAuthCallback()
      .then((result) => {
        if (!active) return;
        if (!result) {
          setState({ kind: "error", message: "No valid Identity callback was found." });
          return;
        }
        if (result.type === "recovery") {
          setState({ kind: "recovery" });
          return;
        }
        if (result.type === "invite") {
          if (!result.token) {
            setState({ kind: "error", message: "The Identity invitation token is missing." });
            return;
          }
          setState({ kind: "invite", token: result.token });
          return;
        }
        setState({
          kind: "complete",
          message:
            result.type === "confirmation"
              ? "Identity confirmed. The account remains pending owner approval."
              : "Identity callback completed.",
        });
      })
      .catch((error: unknown) => {
        if (!active) return;
        setState({
          kind: "error",
          message:
            error instanceof AuthError
              ? "The Identity callback was invalid or expired."
              : "Identity callback processing is unavailable.",
        });
      })
      .finally(clearRecognizedIdentityCallbackHash);

    return () => {
      active = false;
    };
  }, []);

  async function finishPassword(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    try {
      if (state.kind === "invite") {
        await acceptInvite(state.token, password);
      } else if (state.kind === "recovery") {
        await updateUser({ password });
      } else {
        return;
      }
      setState({
        kind: "complete",
        message:
          state.kind === "invite"
            ? "Invite accepted. The account remains subject to owner approval."
            : "Password updated. Account approval and current status are unchanged.",
      });
    } catch {
      setState({ kind: "error", message: "The password update was not accepted." });
    }
  }

  return (
    <section className="auth-card" aria-live="polite">
      <p className="eyebrow">Identity callback</p>
      <h1>Confirm member access</h1>
      {state.kind === "loading" ? <p className="lede">Validating the callback…</p> : null}
      {state.kind === "complete" ? (
        <>
          <div className="notice">{state.message}</div>
          <div className="auth-links">
            <Link href="/workspace/dashboard">Continue to workspace</Link>
            <Link href="/sign-in">Sign in</Link>
          </div>
        </>
      ) : null}
      {state.kind === "error" ? (
        <>
          <div className="notice warning" role="alert">
            {state.message}
          </div>
          <div className="auth-links">
            <Link href="/sign-in">Return to sign in</Link>
            <Link href="/recovery">Request a new recovery link</Link>
          </div>
        </>
      ) : null}
      {state.kind === "recovery" || state.kind === "invite" ? (
        <form className="field-grid" onSubmit={finishPassword}>
          <p className="lede">
            {state.kind === "invite"
              ? "Choose a password to accept the controlled invitation."
              : "Choose a new password for this confirmed recovery session."}
          </p>
          <label className="field">
            <span>New password</span>
            <input
              type="password"
              autoComplete="new-password"
              minLength={12}
              maxLength={128}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          <button className="button" type="submit">
            Save password
          </button>
        </form>
      ) : null}
    </section>
  );
}
