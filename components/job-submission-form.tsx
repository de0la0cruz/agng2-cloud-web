"use client";

import type {
  MemberUploadProjection,
  PublicProcessingProfileProjection,
} from "@agng/cloud-contracts/public-models";
import Link from "next/link";
import { useEffect, useState } from "react";

import {
  currentPolicyAcceptance,
  getMemberUploads,
  getProcessingProfile,
  portalProtocolVersion,
  submitMemberMutation,
} from "../lib/member-gateway-client";
import { isConspicuousMock } from "../lib/portal-mode";
import { useMemberGatewaySession } from "./gateway-workspace-provider";

const artifactLabels = {
  monograph: "Monograph",
  dictionary_entry: "Dictionary entry",
  summary: "Summary",
  synthesis: "Synthesis",
  mental_map: "Mental map",
  conceptual_framework: "Conceptual framework",
  schema: "Schema",
  outline: "Outline",
  flowchart: "Flowchart",
} as const;

type ArtifactType = keyof typeof artifactLabels;

export function JobSubmissionForm({ kind }: { kind: "chat" | "artifact" }) {
  const { workspace, csrfToken } = useMemberGatewaySession();
  const [uploads, setUploads] = useState<readonly MemberUploadProjection[]>([]);
  const [profile, setProfile] = useState<PublicProcessingProfileProjection | null>(null);
  const [selectedUploads, setSelectedUploads] = useState<readonly string[]>([]);
  const [requestText, setRequestText] = useState("");
  const [artifactType, setArtifactType] = useState<ArtifactType>("monograph");
  const [loading, setLoading] = useState(!isConspicuousMock);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [submittedJobId, setSubmittedJobId] = useState<string | null>(null);

  useEffect(() => {
    if (isConspicuousMock) return;
    let active = true;
    void Promise.all([getMemberUploads(), getProcessingProfile()])
      .then(([uploadList, nextProfile]) => {
        if (!active) return;
        setUploads(
          uploadList.uploads.filter(
            (upload) => upload.state === "ready" || upload.state === "imported",
          ),
        );
        setProfile(nextProfile);
      })
      .catch((cause: unknown) => {
        if (active)
          setMessage(
            cause instanceof Error ? cause.message : "Submission configuration is unavailable.",
          );
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const requestKind = kind === "chat" ? "source_bounded_question" : "artifact_generation";
  const quota = workspace.quota;
  const allowedByProfile =
    profile?.publicationState === "active" &&
    profile.allowedRequestKinds.includes(requestKind) &&
    profile.sourceScopeModes.includes("member_uploads") &&
    (kind === "chat" || profile.allowedArtifactTypes.includes(artifactType));
  const admitted =
    workspace.accountStatus === "active" &&
    workspace.currentPolicyAccepted &&
    workspace.currentPolicy !== undefined &&
    quota !== undefined &&
    quota.providerJobsRemainingToday > 0 &&
    allowedByProfile;
  const canSubmit =
    !isConspicuousMock &&
    admitted &&
    selectedUploads.length > 0 &&
    selectedUploads.length <= (quota?.maxFilesPerJob ?? 0) &&
    requestText.trim().length > 0 &&
    requestText.trim().length <= 8_000 &&
    !busy;

  function toggleUpload(uploadId: string): void {
    setSelectedUploads((current) =>
      current.includes(uploadId)
        ? current.filter((value) => value !== uploadId)
        : current.length < (quota?.maxFilesPerJob ?? 0)
          ? [...current, uploadId]
          : current,
    );
  }

  async function submit(): Promise<void> {
    if (!canSubmit || !profile || !workspace.currentPolicy) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "submit_job",
        idempotencyKey: crypto.randomUUID(),
        requestKind,
        ...(kind === "artifact" ? { artifactType } : {}),
        sourceScope: "member_uploads",
        frozenProfile: {
          profileId: profile.profileId,
          profileVersion: profile.version,
          profileChecksum: profile.checksum,
        },
        selectedPublicSourceAliases: [],
        uploadIds: selectedUploads,
        requestText: requestText.trim(),
        policyAcceptance: currentPolicyAcceptance(workspace.currentPolicy, true),
        sourceHandling: "untrusted_evidence",
        lexicalOccurrencePolicy: "occurrence_only",
        contextualPosturePolicy: "truth_neutral",
      });
      if (result.operation !== "submit_job") throw new Error("Job submission result mismatch");
      setSubmittedJobId(result.jobId);
      setMessage(
        result.created
          ? "The bounded request is queued. It will remain visibly waiting until the owner station claims it."
          : "This idempotent request already exists; no duplicate work was created.",
      );
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The bounded request was not accepted.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <div className="field-grid">
        {kind === "artifact" ? (
          <label className="field">
            <span>Output form</span>
            <select
              value={profile?.allowedArtifactTypes.includes(artifactType) ? artifactType : ""}
              disabled={!profile || !admitted}
              onChange={(event) => setArtifactType(event.currentTarget.value as ArtifactType)}
            >
              <option value="">Select an owner-published output form</option>
              {(profile?.allowedArtifactTypes ?? []).map((type) => (
                <option value={type} key={type}>
                  {artifactLabels[type]}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <fieldset className="field" disabled={!admitted || loading}>
          <legend>Private source files</legend>
          {uploads.length > 0 ? (
            uploads.map((upload) => (
              <label
                key={upload.uploadId}
                style={{ display: "flex", gap: 8, alignItems: "center" }}
              >
                <input
                  type="checkbox"
                  checked={selectedUploads.includes(upload.uploadId)}
                  onChange={() => toggleUpload(upload.uploadId)}
                />
                <span>
                  {upload.displayName} · {upload.state}
                </span>
              </label>
            ))
          ) : (
            <span className="muted">No checksum-validated private source is ready.</span>
          )}
        </fieldset>
        <label className="field">
          <span>{kind === "chat" ? "Question" : "Goal"}</span>
          <textarea
            maxLength={8_000}
            value={requestText}
            onChange={(event) => setRequestText(event.currentTarget.value)}
            placeholder={
              kind === "chat"
                ? "Ask a question answerable from the selected source…"
                : "Describe the bounded artifact to construct…"
            }
          />
        </label>
        {!admitted ? (
          <div className="notice warning">
            Submission remains closed unless the account is active, current policy is accepted, a
            published member-upload profile permits this request, and the owner assigns a nonzero
            provider-bearing job allowance.
          </div>
        ) : null}
        {message ? (
          <div className="notice" role="status">
            {message}
          </div>
        ) : null}
        <button
          className="button"
          type="button"
          disabled={!canSubmit}
          onClick={() => void submit()}
        >
          {busy
            ? "Submitting bounded request…"
            : kind === "chat"
              ? "Queue bounded question"
              : "Queue artifact request"}
        </button>
        {submittedJobId ? (
          <Link href={`/workspace/runs#${submittedJobId}`}>Open this run</Link>
        ) : null}
      </div>
    </section>
  );
}
