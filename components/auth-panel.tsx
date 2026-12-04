"use client";

import { AuthError, login, requestPasswordRecovery, signup } from "@netlify/identity";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

import { portalMode } from "../lib/portal-mode";
import { publicRegistrationOpen } from "../lib/public-registration";

type AuthIntent = "login" | "signup" | "recovery";

function safeAuthMessage(error: unknown): string {
  if (error instanceof AuthError) {
    if (error.status === 401) return "The email or password was not accepted.";
    if (error.status === 403) return "This account is not currently allowed to sign in.";
    if (error.status === 422) return "Check the submitted fields and try again.";
  }
  return "Authentication is temporarily unavailable. No processing request was created.";
}

export function AuthPanel({ intent }: { intent: AuthIntent }) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");

    try {
      if (portalMode === "unconfigured") {
        throw new Error("portal_unconfigured");
      }

      if (portalMode === "deterministic_mock") {
        if (intent === "recovery") {
          setMessage("Deterministic mock: no email was sent and no account was changed.");
          return;
        }
        router.push("/workspace/dashboard");
        return;
      }

      if (intent === "login") {
        await login(email, password);
        window.location.assign("/workspace/dashboard");
        return;
      }

      if (intent === "signup") {
        if (!publicRegistrationOpen) {
          setError("Registration is invite-only. Use the invitation sent by the portal owner.");
          return;
        }
        if (!accepted) {
          setError("Accept the current Privacy and Terms disclosures and upload-rights statement.");
          return;
        }
        const user = await signup(email, password, { full_name: displayName.trim() });
        setMessage(
          user.confirmedAt !== undefined
            ? "Identity confirmed. The account remains pending owner approval."
            : "Check your email to confirm your identity. Owner approval is still required afterward.",
        );
        return;
      }

      await requestPasswordRecovery(email);
      setMessage("If the account exists, a recovery link has been sent.");
    } catch (caught) {
      setError(safeAuthMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  const isSignup = intent === "signup";
  const isRecovery = intent === "recovery";

  return (
    <form className="auth-card" onSubmit={submit}>
      <p className="eyebrow">
        {isSignup ? "Invite-only registration" : isRecovery ? "Account recovery" : "Member access"}
      </p>
      <h1>{isSignup ? "Request access" : isRecovery ? "Recover access" : "Sign in"}</h1>
      <p className="lede">
        {isSignup
          ? "Confirmation does not grant processing. Every new identity remains pending with zero compute and provider allowance until local owner approval."
          : isRecovery
            ? "Recovery changes Identity access only. It does not change approval, suspension, quota, or deletion state."
            : "Use your confirmed member identity. Current account status is checked again for every protected request."}
      </p>
      {portalMode === "deterministic_mock" ? (
        <div className="notice warning" style={{ marginBottom: 18 }}>
          Deterministic mock only. Credentials are ignored and no Identity session is created.
        </div>
      ) : null}
      <div className="field-grid">
        {isSignup ? (
          <label className="field">
            <span>Display name</span>
            <input
              autoComplete="name"
              maxLength={120}
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
              required
            />
          </label>
        ) : null}
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            autoComplete="email"
            maxLength={254}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </label>
        {!isRecovery ? (
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              autoComplete={isSignup ? "new-password" : "current-password"}
              minLength={12}
              maxLength={128}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
        ) : null}
        {isSignup ? (
          <label className="check-row">
            <input
              type="checkbox"
              checked={accepted}
              onChange={(event) => setAccepted(event.target.checked)}
              required
            />
            <span>
              I accept the current <Link href="/privacy">Privacy</Link> and{" "}
              <Link href="/terms">Terms</Link>, understand owner access is audited, and affirm I
              have the right to upload submitted material.
            </span>
          </label>
        ) : null}
        {error ? (
          <div className="notice warning" role="alert">
            {error}
          </div>
        ) : null}
        {message ? (
          <div className="notice" role="status">
            {message}
          </div>
        ) : null}
        <button className="button" type="submit" disabled={busy}>
          {busy
            ? "Working…"
            : isSignup
              ? "Create pending identity"
              : isRecovery
                ? "Send recovery link"
                : "Sign in"}
        </button>
      </div>
      <div className="auth-links">
        {intent !== "login" ? <Link href="/sign-in">Return to sign in</Link> : null}
        {intent === "login" ? <Link href="/recovery">Forgot password?</Link> : null}
        {intent === "login" && publicRegistrationOpen ? (
          <Link href="/sign-up">Request access</Link>
        ) : null}
      </div>
    </form>
  );
}
