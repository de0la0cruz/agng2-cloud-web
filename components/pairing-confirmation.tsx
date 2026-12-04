"use client";

import { getUser, hydrateSession } from "@netlify/identity";
import { useEffect, useState, type FormEvent } from "react";

import {
  pairingIdentitiesMatch,
  readLocalPairingIdentity,
  serializeRedactedPairingConfirmation,
} from "../lib/pairing-confirmation-receipt";
import { portalMode } from "../lib/portal-mode";

type PairingState =
  | "loading"
  | "denied"
  | "ready"
  | "challenge"
  | "complete"
  | "recovery"
  | "unavailable";

export function PairingConfirmation() {
  const [state, setState] = useState<PairingState>(() =>
    portalMode === "netlify" ? "loading" : "unavailable",
  );
  const [csrfToken, setCsrfToken] = useState("");
  const [cloudIdentity, setCloudIdentity] = useState("");
  const [localIdentity, setLocalIdentity] = useState("");
  const [enrollmentJson, setEnrollmentJson] = useState("");
  const [challengeJson, setChallengeJson] = useState("");
  const [proofJson, setProofJson] = useState("");
  const [confirmationJson, setConfirmationJson] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const [resolutionJson, setResolutionJson] = useState("");
  const [resolutionResultJson, setResolutionResultJson] = useState("");
  const [identitiesMatch, setIdentitiesMatch] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    if (portalMode !== "netlify") {
      return () => {
        active = false;
      };
    }
    void hydrateSession()
      .then(async () => getUser())
      .then(async (user) => {
        if (!active) return;
        if (!user?.email) {
          setState("denied");
          return;
        }
        const pairingOperator = user.roles?.includes("station_pairer") === true;
        const response = await fetch(
          pairingOperator ? "/api/v1/pairing/session" : "/api/v1/pairing/recovery-session",
          {
            credentials: "same-origin",
            cache: "no-store",
          },
        );
        if (!response.ok) {
          setState("denied");
          return;
        }
        const result = (await response.json()) as { csrfToken?: string };
        if (!result.csrfToken) {
          setState("unavailable");
          return;
        }
        setCsrfToken(result.csrfToken);
        setCloudIdentity(user.email);
        setState(pairingOperator ? "ready" : "recovery");
      })
      .catch(() => {
        if (active) setState("unavailable");
      });
    return () => {
      active = false;
    };
  }, []);

  async function begin(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    if (!identitiesMatch) {
      setError("Confirm that the local and cloud identities match exactly.");
      return;
    }
    try {
      const enrollment = JSON.parse(enrollmentJson) as unknown;
      const displayedLocalIdentity = readLocalPairingIdentity(enrollmentJson);
      if (!pairingIdentitiesMatch(displayedLocalIdentity, cloudIdentity)) {
        setError("The displayed local station identity does not match this cloud pairing account.");
        return;
      }
      const response = await fetch("/api/v1/pairing/challenge", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({
          enrollment,
          identitiesMatch: true,
        }),
      });
      if (!response.ok) throw new Error("pairing_challenge_failed");
      const challenge = (await response.json()) as unknown;
      setChallengeJson(JSON.stringify(challenge, null, 2));
      setEnrollmentJson("");
      setState("challenge");
    } catch {
      setError("Enrollment was not accepted. No station authority was granted.");
    }
  }

  async function confirm(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    try {
      const challenge = JSON.parse(challengeJson) as unknown;
      const proof = JSON.parse(proofJson) as unknown;
      const response = await fetch("/api/v1/pairing/confirm", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({ challenge, proof, identitiesMatch: true }),
      });
      if (!response.ok) throw new Error("pairing_proof_failed");
      const confirmation = serializeRedactedPairingConfirmation((await response.json()) as unknown);
      setChallengeJson("");
      setProofJson("");
      setConfirmationJson(confirmation);
      setState("complete");
    } catch {
      setError("Pairing was not accepted. No station authority was granted.");
    }
  }

  async function copyConfirmation(): Promise<void> {
    setCopyStatus("");
    try {
      await navigator.clipboard.writeText(confirmationJson);
      setCopyStatus("Redacted confirmation copied.");
    } catch {
      setCopyStatus("Copy was unavailable. Select and copy the redacted JSON manually.");
    }
  }

  async function resolveInitialPairing(action: "inspect" | "cancel"): Promise<void> {
    setError("");
    setCopyStatus("");
    try {
      const candidate = JSON.parse(resolutionJson) as Record<string, unknown>;
      const response = await fetch("/api/v1/pairing/resolution", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          "x-agng-csrf": csrfToken,
        },
        body: JSON.stringify({ ...candidate, action }),
      });
      if (!response.ok) throw new Error("pairing_resolution_failed");
      setResolutionResultJson(JSON.stringify((await response.json()) as unknown, null, 2));
    } catch {
      setError(
        "The exact pairing recovery identity was not accepted. No local key is safe to delete.",
      );
    }
  }

  async function copyResolution(): Promise<void> {
    setCopyStatus("");
    try {
      await navigator.clipboard.writeText(resolutionResultJson);
      setCopyStatus("Authoritative pairing resolution copied.");
    } catch {
      setCopyStatus("Copy was unavailable. Select and copy the resolution JSON manually.");
    }
  }

  return (
    <section className="auth-card">
      <p className="eyebrow">Narrow station enrollment</p>
      <h1>Confirm one station</h1>
      <p className="lede">
        This page can consume one short-lived enrollment transaction. It cannot list members,
        inspect content, change quotas, or administer the owner application.
      </p>
      {state === "loading" ? <div className="notice">Checking pairing authority…</div> : null}
      {state === "denied" ? (
        <div className="notice warning" role="alert">
          A controlled, immutable pairing-operator identity is required.
        </div>
      ) : null}
      {state === "unavailable" ? (
        <div className="notice warning" role="alert">
          Live pairing is unavailable in this provider-free or unconfigured build.
        </div>
      ) : null}
      {state === "recovery" || state === "ready" || state === "challenge" ? (
        <div className="field-grid">
          <div className="notice">
            Lost-response recovery is bound to one enrollment, device, key fingerprint, and stable
            request identity. Inspection never authorizes local deletion. Cancellation creates a
            durable cloud tombstone before returning a terminal receipt.
          </div>
          <label className="field">
            <span>Exact recovery request shown by the Local Owner Station</span>
            <textarea
              autoComplete="off"
              rows={9}
              value={resolutionJson}
              onChange={(event) => setResolutionJson(event.target.value)}
            />
          </label>
          <div className="button-row">
            <button
              className="button secondary"
              type="button"
              onClick={() => void resolveInitialPairing("inspect")}
            >
              Inspect exact enrollment
            </button>
            <button
              className="button"
              type="button"
              onClick={() => void resolveInitialPairing("cancel")}
            >
              Cancel and tombstone enrollment
            </button>
          </div>
          {resolutionResultJson ? (
            <>
              <label className="field">
                <span>Authoritative cloud resolution for the Local Owner Station</span>
                <textarea rows={10} value={resolutionResultJson} readOnly />
              </label>
              <button className="button" type="button" onClick={() => void copyResolution()}>
                Copy authoritative resolution JSON
              </button>
            </>
          ) : null}
        </div>
      ) : null}
      {state === "complete" ? (
        <div className="field-grid">
          <div className="notice" role="status">
            Pairing confirmation accepted. Copy the redacted receipt into the Local Owner Station,
            then sign out and refresh Identity after the temporary pairing role is removed.
          </div>
          <label className="field">
            <span>Redacted pairing confirmation for the Local Owner Station</span>
            <textarea rows={8} value={confirmationJson} readOnly />
          </label>
          <button className="button" type="button" onClick={() => void copyConfirmation()}>
            Copy redacted confirmation JSON
          </button>
          {copyStatus ? (
            <div className="notice" role="status">
              {copyStatus}
            </div>
          ) : null}
        </div>
      ) : null}
      {state === "ready" ? (
        <form className="field-grid" onSubmit={begin}>
          <label className="field">
            <span>Enrollment package shown by the Local Owner Station</span>
            <textarea
              autoComplete="off"
              rows={10}
              value={enrollmentJson}
              onChange={(event) => {
                const value = event.target.value;
                setEnrollmentJson(value);
                try {
                  setLocalIdentity(readLocalPairingIdentity(value));
                } catch {
                  setLocalIdentity("");
                }
              }}
              required
            />
          </label>
          <div className="notice">
            <strong>Local station identity:</strong> {localIdentity || "Awaiting valid enrollment"}
            <br />
            <strong>Cloud pairing identity:</strong> {cloudIdentity}
          </div>
          <label className="check-row">
            <input
              type="checkbox"
              checked={identitiesMatch}
              onChange={(event) => setIdentitiesMatch(event.target.checked)}
              required
            />
            <span>The local and cloud identities displayed for this ceremony match exactly.</span>
          </label>
          {error ? (
            <div className="notice warning" role="alert">
              {error}
            </div>
          ) : null}
          <button className="button" type="submit">
            Create one fresh challenge
          </button>
        </form>
      ) : null}
      {state === "challenge" ? (
        <form className="field-grid" onSubmit={confirm}>
          <div className="notice">
            Copy this challenge into the Local Owner Station. The station must sign it with the
            newly generated Ed25519 private key; the key never leaves the Mac.
          </div>
          <label className="field">
            <span>Fresh cloud challenge</span>
            <textarea rows={10} value={challengeJson} readOnly />
          </label>
          <label className="field">
            <span>Signed proof returned by the Local Owner Station</span>
            <textarea
              autoComplete="off"
              rows={10}
              value={proofJson}
              onChange={(event) => setProofJson(event.target.value)}
              required
            />
          </label>
          {error ? (
            <div className="notice warning" role="alert">
              {error}
            </div>
          ) : null}
          <button className="button" type="submit">
            Verify proof and consume pairing authority
          </button>
        </form>
      ) : null}
    </section>
  );
}
