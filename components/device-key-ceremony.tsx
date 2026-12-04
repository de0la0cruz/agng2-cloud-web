"use client";

import { getUser, hydrateSession } from "@netlify/identity";
import { useEffect, useState, type FormEvent } from "react";

import {
  parseBoundedCeremonyJson,
  parseDeviceKeyResolutionQueryJson,
  parseDeviceKeyResolutionResult,
  parseDeviceRepairAuthorityJson,
  parseExactCommandId,
  serializeDeviceKeyAuthorizationReceipt,
  serializeDeviceKeyChallenge,
  serializeDeviceKeyConfirmation,
  serializeDeviceKeyResolutionResult,
  serializeDeviceRepairAuthorityResult,
} from "../lib/device-key-ceremony-browser";
import {
  pairingIdentitiesMatch,
  readLocalPairingIdentity,
} from "../lib/pairing-confirmation-receipt";
import { portalMode } from "../lib/portal-mode";

type CeremonyAccess = "loading" | "current" | "recovery" | "denied" | "unavailable";

async function readJsonResponse(response: Response): Promise<unknown> {
  const mediaType = response.headers.get("content-type")?.split(";", 1)[0]?.trim();
  if (mediaType !== "application/json") throw new Error("unexpected_response_type");
  const text = await response.text();
  if (new TextEncoder().encode(text).byteLength > 64 * 1024) {
    throw new Error("response_too_large");
  }
  const value = JSON.parse(text) as unknown;
  if (!response.ok) throw new Error("ceremony_request_rejected");
  return value;
}

export function DeviceKeyCeremony() {
  const [access, setAccess] = useState<CeremonyAccess>(() =>
    portalMode === "netlify" ? "loading" : "unavailable",
  );
  const [csrfToken, setCsrfToken] = useState("");
  const [cloudIdentity, setCloudIdentity] = useState("");
  const [identitiesMatch, setIdentitiesMatch] = useState(false);
  const [commandId, setCommandId] = useState("");
  const [repairJson, setRepairJson] = useState("");
  const [repairResultJson, setRepairResultJson] = useState("");
  const [authorizationJson, setAuthorizationJson] = useState("");
  const [enrollmentJson, setEnrollmentJson] = useState("");
  const [localIdentity, setLocalIdentity] = useState("");
  const [challengeJson, setChallengeJson] = useState("");
  const [proofJson, setProofJson] = useState("");
  const [recoveryQueryJson, setRecoveryQueryJson] = useState("");
  const [confirmationJson, setConfirmationJson] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    let active = true;
    if (portalMode !== "netlify") return () => undefined;
    void hydrateSession()
      .then(async () => getUser())
      .then(async (user) => {
        if (!active) return;
        if (!user?.email) {
          setAccess("denied");
          return;
        }
        setCloudIdentity(user.email);
        const currentRole = user.roles?.includes("station_pairer") === true;
        const sessionPaths = currentRole
          ? ["/api/v1/device-key-ceremony/session", "/api/v1/device-key-ceremony/recovery-session"]
          : ["/api/v1/device-key-ceremony/recovery-session"];
        for (const path of sessionPaths) {
          const response = await fetch(path, {
            credentials: "same-origin",
            cache: "no-store",
            redirect: "error",
          });
          if (!response.ok) continue;
          const result = (await readJsonResponse(response)) as {
            csrfToken?: string;
            pairingOperator?: boolean;
            recoveryOperator?: boolean;
          };
          if (!result.csrfToken) continue;
          setCsrfToken(result.csrfToken);
          setAccess(result.pairingOperator === true ? "current" : "recovery");
          return;
        }
        setAccess("denied");
      })
      .catch(() => {
        if (active) setAccess("unavailable");
      });
    return () => {
      active = false;
    };
  }, []);

  async function post(path: string, body: unknown): Promise<unknown> {
    const response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { "content-type": "application/json", "x-agng-csrf": csrfToken },
      body: JSON.stringify(body),
    });
    return readJsonResponse(response);
  }

  function requireIdentityMatch(): void {
    if (!identitiesMatch) throw new Error("identity_confirmation_required");
  }

  async function stageRepair(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    setStatus("");
    try {
      requireIdentityMatch();
      const request = parseDeviceRepairAuthorityJson(repairJson);
      const result = await post("/api/v1/device-key-ceremony/repair-authority", {
        request,
        identitiesMatch: true,
      });
      setRepairResultJson(serializeDeviceRepairAuthorityResult(result));
      setCommandId(request.commandId);
      setRepairJson("");
      setStatus("Re-pair authority staged. The prior key was revoked atomically.");
    } catch {
      setError("Re-pair authority was not staged. Check every exact owner-confirmation field.");
    }
  }

  async function authorize(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    setStatus("");
    try {
      requireIdentityMatch();
      const exactCommandId = parseExactCommandId(commandId);
      const result = await post("/api/v1/device-key-ceremony/authorize", {
        commandId: exactCommandId,
        identitiesMatch: true,
      });
      setAuthorizationJson(serializeDeviceKeyAuthorizationReceipt(result));
      setStatus("Exact command authorized. Transfer this receipt to the Local Owner Station.");
    } catch {
      setError("The exact local command ID was not authorized.");
    }
  }

  async function challenge(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    setStatus("");
    try {
      requireIdentityMatch();
      const displayedIdentity = readLocalPairingIdentity(enrollmentJson);
      if (!pairingIdentitiesMatch(displayedIdentity, cloudIdentity)) {
        throw new Error("display_identity_mismatch");
      }
      const enrollment = parseBoundedCeremonyJson(enrollmentJson);
      const result = await post("/api/v1/device-key-ceremony/challenge", {
        enrollment,
        identitiesMatch: true,
      });
      setChallengeJson(serializeDeviceKeyChallenge(result));
      setEnrollmentJson("");
      setLocalIdentity("");
      setStatus("Fresh challenge created. The one-time enrollment package was cleared.");
    } catch {
      setError("The enrollment was not accepted or its displayed identity did not match.");
    }
  }

  async function confirm(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    setStatus("");
    try {
      requireIdentityMatch();
      const challengeDocument = parseBoundedCeremonyJson(challengeJson);
      const proof = parseBoundedCeremonyJson(proofJson);
      const result = await post("/api/v1/device-key-ceremony/confirm", {
        challenge: challengeDocument,
        proof,
        identitiesMatch: true,
      });
      setConfirmationJson(serializeDeviceKeyConfirmation(result));
      setChallengeJson("");
      setProofJson("");
      setAccess("recovery");
      setStatus(
        "Device key activated. Proof material was cleared; refresh Identity before other work.",
      );
    } catch {
      setError(
        "Confirmation was not received. Keep the exact local recovery query and use recovery below; do not create a second ceremony.",
      );
    }
  }

  async function recover(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError("");
    setStatus("");
    try {
      const query = parseDeviceKeyResolutionQueryJson(recoveryQueryJson);
      const path =
        query.queryVersion === "agng-device-key-pre-proof-resolution-query-v1"
          ? "/api/v1/device-key-ceremony/pre-proof-resolution"
          : "/api/v1/device-key-ceremony/recovery";
      const result = parseDeviceKeyResolutionResult(
        await post(path, {
          query,
          identitiesMatch: true,
        }),
      );
      setConfirmationJson(serializeDeviceKeyResolutionResult(result));
      if (
        result.resultVersion === "agng-device-key-ceremony-recovery-v1" &&
        result.status === "pending"
      ) {
        setStatus(
          "The exact ceremony remains pending. Copy this result to the Local Owner Station and retain the recovery query.",
        );
        return;
      }
      setRecoveryQueryJson("");
      if (result.status === "terminal_unconsumed") {
        setStatus(
          `Authoritative ${result.terminalStatus} receipt recovered. Copy this exact typed result to the Local Owner Station for safe cleanup.`,
        );
        return;
      }
      setStatus(
        "Exact durable confirmation recovered for this immutable operator identity. Copy the typed result to the Local Owner Station.",
      );
    } catch {
      setError("The exact typed recovery outcome could not be resolved for this complete query.");
    }
  }

  async function copy(value: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setStatus(`${label} copied.`);
    } catch {
      setStatus(`Copy unavailable. Select the ${label.toLocaleLowerCase("en-US")} manually.`);
    }
  }

  const repairSummary = (() => {
    try {
      return parseDeviceRepairAuthorityJson(repairJson);
    } catch {
      return null;
    }
  })();

  const hasSession = access === "current" || access === "recovery";

  return (
    <section className="auth-card ceremony-card">
      <p className="eyebrow">Controlled device-key ceremony</p>
      <h1>Rotate or re-pair one station</h1>
      <p className="lede">
        This surface accepts exact Local Owner Station documents only. It cannot list devices, issue
        owner commands, inspect corpus content, or invoke provider-dashboard break-glass.
      </p>

      {access === "loading" ? <div className="notice">Checking ceremony authority…</div> : null}
      {access === "denied" ? (
        <div className="notice warning" role="alert">
          No current station-pairer role or immutable recovery binding was accepted.
        </div>
      ) : null}
      {access === "unavailable" ? (
        <div className="notice warning" role="alert">
          Live device-key ceremonies are unavailable in this provider-free or unconfigured build.
        </div>
      ) : null}

      {hasSession ? (
        <div className="field-grid">
          <div className="notice">
            <strong>Cloud ceremony identity:</strong> {cloudIdentity}
            <br />
            <strong>Authority:</strong>{" "}
            {access === "current"
              ? "current station-pairer (new ceremony + exact recovery)"
              : "consumed immutable operator (exact recovery only)"}
          </div>

          {access === "current" ? (
            <>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={identitiesMatch}
                  onChange={(event) => setIdentitiesMatch(event.target.checked)}
                />
                <span>
                  The Local Owner Station displays this exact cloud identity for the ceremony.
                </span>
              </label>

              <div className="ceremony-grid">
                <form className="panel field-grid" onSubmit={stageRepair}>
                  <div>
                    <p className="eyebrow">Lost-key re-pair only</p>
                    <h2>Stage repair authority</h2>
                    <p className="meta">
                      Paste the complete owner-confirmation request. Acceptance revokes the old key
                      in the same database transaction.
                    </p>
                  </div>
                  <label className="field">
                    <span>Exact repair-authority JSON</span>
                    <textarea
                      autoComplete="off"
                      rows={11}
                      value={repairJson}
                      onChange={(event) => setRepairJson(event.target.value)}
                      required
                    />
                  </label>
                  {repairSummary ? (
                    <div className="notice ceremony-binding" role="status">
                      <strong>Command:</strong> {repairSummary.commandId}
                      <br />
                      <strong>Ceremony:</strong> {repairSummary.ceremonyId}
                      <br />
                      <strong>Device:</strong> {repairSummary.deviceId}
                      <br />
                      <strong>Owner confirmation:</strong> {repairSummary.ownerConfirmationSha256}
                      <br />
                      <strong>Expected row / key:</strong> {repairSummary.expectedDeviceRowVersion}{" "}
                      / {repairSummary.expectedKeyVersion}
                    </div>
                  ) : null}
                  <button className="button danger" type="submit" disabled={!identitiesMatch}>
                    Stage authority and revoke old key
                  </button>
                </form>

                <form className="panel field-grid" onSubmit={authorize}>
                  <div>
                    <p className="eyebrow">Rotation or staged re-pair</p>
                    <h2>Authorize exact command</h2>
                    <p className="meta">
                      Use the command ID surfaced by the Local Owner Station. No search or device
                      picker is available here.
                    </p>
                  </div>
                  <label className="field">
                    <span>Exact local command ID</span>
                    <input
                      autoComplete="off"
                      value={commandId}
                      onChange={(event) => setCommandId(event.target.value)}
                      placeholder="00000000-0000-4000-8000-000000000000"
                      required
                    />
                  </label>
                  <button className="button" type="submit" disabled={!identitiesMatch}>
                    Authorize this exact command
                  </button>
                </form>
              </div>

              {repairResultJson ? (
                <label className="field">
                  <span>Repair staging result</span>
                  <textarea rows={9} value={repairResultJson} readOnly />
                </label>
              ) : null}
              {authorizationJson ? (
                <div className="field-grid">
                  <label className="field">
                    <span>Authorization receipt for the Local Owner Station</span>
                    <textarea rows={12} value={authorizationJson} readOnly />
                  </label>
                  <button
                    className="button secondary"
                    type="button"
                    onClick={() => void copy(authorizationJson, "Authorization receipt")}
                  >
                    Copy authorization receipt
                  </button>
                </div>
              ) : null}

              <form className="panel field-grid" onSubmit={challenge}>
                <div>
                  <p className="eyebrow">Fresh key enrollment</p>
                  <h2>Create one challenge</h2>
                </div>
                <label className="field">
                  <span>Enrollment JSON from the Local Owner Station</span>
                  <textarea
                    autoComplete="off"
                    rows={12}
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
                  <strong>Local display identity:</strong> {localIdentity || "Awaiting enrollment"}
                  <br />
                  <strong>Cloud identity:</strong> {cloudIdentity}
                </div>
                <button className="button" type="submit" disabled={!identitiesMatch}>
                  Create one fresh challenge
                </button>
              </form>
            </>
          ) : null}

          {challengeJson ? (
            <form className="panel field-grid" onSubmit={confirm}>
              <div>
                <p className="eyebrow">Exact proof</p>
                <h2>Activate the next key</h2>
              </div>
              <label className="field">
                <span>Fresh challenge for the Local Owner Station</span>
                <textarea rows={12} value={challengeJson} readOnly />
              </label>
              <button
                className="button secondary"
                type="button"
                onClick={() => void copy(challengeJson, "Challenge")}
              >
                Copy challenge
              </button>
              <label className="field">
                <span>Signed proof from the Local Owner Station</span>
                <textarea
                  autoComplete="off"
                  rows={12}
                  value={proofJson}
                  onChange={(event) => setProofJson(event.target.value)}
                  required
                />
              </label>
              <button className="button" type="submit">
                Verify proof and activate next key
              </button>
            </form>
          ) : null}

          <form className="panel field-grid" onSubmit={recover}>
            <div>
              <p className="eyebrow">Lost-response resolution</p>
              <h2>Resolve one exact ceremony</h2>
              <p className="meta">
                Paste the exact local query. Proof-bound queries must match the challenge and proof
                digest; pre-proof queries must match the enrollment digest. Both are bound to the
                command, ceremony, device, row versions, and immutable authenticated subject.
              </p>
            </div>
            <label className="field">
              <span>Complete recovery or pre-proof resolution query JSON</span>
              <textarea
                autoComplete="off"
                rows={12}
                value={recoveryQueryJson}
                onChange={(event) => setRecoveryQueryJson(event.target.value)}
                required
              />
            </label>
            <button className="button secondary" type="submit">
              Resolve exact durable outcome
            </button>
          </form>

          {confirmationJson ? (
            <div className="field-grid">
              <label className="field">
                <span>Typed resolution result for the Local Owner Station</span>
                <textarea rows={12} value={confirmationJson} readOnly />
              </label>
              <button
                className="button"
                type="button"
                onClick={() => void copy(confirmationJson, "Resolution result")}
              >
                Copy resolution result
              </button>
            </div>
          ) : null}

          {error ? (
            <div className="notice warning" role="alert">
              {error}
            </div>
          ) : null}
          {status ? (
            <div className="notice" role="status">
              {status}
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
