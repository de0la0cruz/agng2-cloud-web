"use client";

import Link from "next/link";
import { useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import {
  currentPolicyAcceptance,
  getMemberArtifacts,
  getMemberJobs,
  getMemberMemories,
  getMemberProfile,
  getMemberUploads,
  portalProtocolVersion,
  submitMemberMutation,
} from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";

export default function SettingsPage() {
  const { workspace, csrfToken, refreshWorkspace } = useMemberGatewaySession();
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [uploadRightsAffirmed, setUploadRightsAffirmed] = useState(false);

  async function acceptPolicies(): Promise<void> {
    if (!workspace.currentPolicy || !uploadRightsAffirmed) return;
    setBusy("policy");
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "accept_policies",
        idempotencyKey: crypto.randomUUID(),
        acceptance: currentPolicyAcceptance(workspace.currentPolicy, true),
      });
      if (result.operation !== "accept_policies") throw new Error("Policy result mismatch");
      await refreshWorkspace();
      setUploadRightsAffirmed(false);
      setMessage("The current privacy and terms versions are accepted.");
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "Policy acceptance was not recorded.");
    } finally {
      setBusy(null);
    }
  }

  async function exportProjection(): Promise<void> {
    setBusy("export");
    setMessage(null);
    try {
      const [profile, uploads, jobs, artifacts, memories] = await Promise.all([
        getMemberProfile(),
        getMemberUploads(),
        getMemberJobs(),
        getMemberArtifacts(),
        getMemberMemories(),
      ]);
      const blob = new Blob(
        [
          JSON.stringify(
            {
              exportVersion: "agng-member-export-v1",
              exportedAt: new Date().toISOString(),
              workspace,
              profile,
              uploads: uploads.uploads,
              jobs: jobs.jobs,
              artifacts: artifacts.artifacts,
              memories: memories.memories,
            },
            null,
            2,
          ),
        ],
        { type: "application/json" },
      );
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "agng-member-export.json";
      anchor.click();
      URL.revokeObjectURL(url);
      setMessage("Your bounded member projection export was prepared locally in this browser.");
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The export could not be prepared.");
    } finally {
      setBusy(null);
    }
  }

  async function requestDeletion(): Promise<void> {
    if (
      !window.confirm(
        "Request deletion of this account and its data? Access will be blocked immediately.",
      )
    )
      return;
    setBusy("deletion");
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "request_account_deletion",
        idempotencyKey: crypto.randomUUID(),
        confirmation: "DELETE_MY_ACCOUNT_AND_DATA",
      });
      if (result.operation !== "request_account_deletion")
        throw new Error("Deletion result mismatch");
      window.location.assign("/confirmation?deletion=pending");
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The deletion request was not accepted.");
      setBusy(null);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Member settings"
        title="Settings"
        summary="Manage your own privacy choices, safe projection export, and deletion request. No local, provider, corpus, bridge, or cross-user setting exists here."
      />
      {message ? (
        <div className="notice" role="status">
          {message}
        </div>
      ) : null}
      <div className="stack">
        <section className="panel">
          <h2>Policy acceptance</h2>
          <p className="muted">
            {workspace.currentPolicyAccepted
              ? "The current policy is accepted. A changed policy must be accepted before a new upload or job can be created."
              : "The current policy is not accepted. Upload and processing admission remain closed."}
          </p>
          <div className="auth-links">
            <Link href="/privacy">Review Privacy</Link>
            <Link href="/terms">Review Terms</Link>
          </div>
          {!workspace.currentPolicyAccepted && workspace.currentPolicy ? (
            <div className="field-grid">
              <label className="field">
                <span>Upload-rights affirmation</span>
                <span style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
                  <input
                    type="checkbox"
                    checked={uploadRightsAffirmed}
                    disabled={isConspicuousMock || busy !== null}
                    onChange={(event) => setUploadRightsAffirmed(event.currentTarget.checked)}
                  />
                  <span>
                    I affirm that I will upload only content I own or have permission to upload and
                    process.
                  </span>
                </span>
              </label>
              <button
                className="button"
                type="button"
                disabled={isConspicuousMock || busy !== null || !uploadRightsAffirmed}
                onClick={() => void acceptPolicies()}
              >
                {busy === "policy"
                  ? "Recording acceptance…"
                  : `Accept ${workspace.currentPolicy.privacyVersion} / ${workspace.currentPolicy.termsVersion}`}
              </button>
            </div>
          ) : null}
        </section>
        <section className="panel">
          <h2>Export</h2>
          <p className="muted">
            Export returns only your schema-validated member projections and never owner or provider
            administration data.
          </p>
          <button
            className="button secondary"
            type="button"
            disabled={isConspicuousMock || busy !== null}
            onClick={() => void exportProjection()}
          >
            {busy === "export" ? "Preparing…" : "Prepare my export"}
          </button>
        </section>
        <section className="panel">
          <h2>Delete account and data</h2>
          <p className="muted">
            Deletion blocks access immediately. Cloud object, Identity, and local-station phases
            reconcile separately, and pending local cleanup remains visible until signed
            acknowledgment.
          </p>
          <button
            className="button danger"
            type="button"
            disabled={isConspicuousMock || busy !== null}
            onClick={() => void requestDeletion()}
          >
            {busy === "deletion" ? "Requesting deletion…" : "Request deletion"}
          </button>
        </section>
      </div>
    </>
  );
}
