"use client";

import type { PublicArtifactProjection } from "@agng/cloud-contracts/public-models";
import Link from "next/link";
import { useRef, useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import {
  MemberGatewayError,
  getMemberArtifacts,
  submitMemberArtifactMutation,
} from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";
import { useMemberResource } from "../../../lib/use-member-resource";

const mockArtifacts: readonly PublicArtifactProjection[] = [
  {
    projectionVersion: "agng-artifact-v1",
    artifactId: "7643992c-1451-4418-b5be-9a2277c59ab8",
    jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
    type: "summary",
    displayName: "Terminology comparison",
    sha256: "e25d13adf6fc41f9356c3f233d3d84790637e595b7d5180d87534018e91848c0",
    bytes: 147,
    canonicalCopy: "local_owner_station",
    cloudProjectionState: "available",
    pinned: false,
    rowVersion: 1,
    retainedUntil: "2030-01-31T10:30:00.000Z",
    createdAt: "2030-01-01T10:30:00.000Z",
  },
];

async function loadArtifacts(): Promise<readonly PublicArtifactProjection[]> {
  return (await getMemberArtifacts()).artifacts;
}

export default function ArchivePage() {
  const { csrfToken } = useMemberGatewaySession();
  const artifacts = useMemberResource(loadArtifacts, mockArtifacts, []);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const attemptKeys = useRef(new Map<string, string>());

  async function mutateArtifact(
    artifact: PublicArtifactProjection,
    operation: "pin_artifact" | "unpin_artifact" | "request_artifact_deletion",
  ): Promise<void> {
    if (
      operation === "request_artifact_deletion" &&
      !window.confirm(
        "Delete this bounded cloud result projection? The canonical local record follows its separate retention policy.",
      )
    ) {
      return;
    }
    const attemptId = `${operation}:${artifact.artifactId}:${artifact.rowVersion}`;
    const idempotencyKey = attemptKeys.current.get(attemptId) ?? crypto.randomUUID();
    attemptKeys.current.set(attemptId, idempotencyKey);
    setBusyId(artifact.artifactId);
    setMessage(null);
    try {
      await submitMemberArtifactMutation(csrfToken, {
        operation,
        idempotencyKey,
        artifactId: artifact.artifactId,
        expectedRowVersion: artifact.rowVersion,
      });
      attemptKeys.current.delete(attemptId);
      setMessage(
        operation === "pin_artifact"
          ? "The cloud result projection is pinned within your quota."
          : operation === "unpin_artifact"
            ? "The cloud result projection is unpinned and follows its displayed retention deadline."
            : "Deletion was requested for this exact cloud result projection.",
      );
      await artifacts.refresh();
    } catch (cause) {
      if (cause instanceof MemberGatewayError && !cause.retryable) {
        attemptKeys.current.delete(attemptId);
      }
      setMessage(
        cause instanceof Error
          ? `${cause.message} Refresh the archive if its version changed.`
          : "The artifact action was not accepted.",
      );
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Private result projections"
        title="Archive"
        summary="The local tenant archive is canonical. These bounded cloud copies support offline access and show checksum, retention, pinning, deletion, citations, and provenance honestly."
      />
      {artifacts.error ? <div className="notice warning">{artifacts.error}</div> : null}
      {message ? (
        <div className="notice" role="status">
          {message}
        </div>
      ) : null}
      {artifacts.value.length > 0 ? (
        <div className="data-list">
          {artifacts.value.map((artifact) => (
            <div className="data-row" key={artifact.artifactId}>
              <span>
                <strong>{artifact.displayName}</strong>
                <small>
                  {artifact.type.replaceAll("_", " ")} · sha256 {artifact.sha256.slice(0, 12)}… ·{" "}
                  {artifact.bytes.toLocaleString()} bytes · version {artifact.rowVersion} ·
                  canonical owner-station copy · cloud retention{" "}
                  {artifact.retainedUntil
                    ? new Date(artifact.retainedUntil).toLocaleString()
                    : "not scheduled"}
                </small>
              </span>
              <span style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <span className="pill">{artifact.cloudProjectionState}</span>
                {artifact.cloudProjectionState === "available" ? (
                  <>
                    <Link
                      className="button secondary compact"
                      href={`/workspace/archive/${artifact.artifactId}`}
                    >
                      View result and evidence
                    </Link>
                    <a
                      className="button secondary compact"
                      href={`/api/v1/artifacts/${artifact.artifactId}/download`}
                    >
                      Export verified copy
                    </a>
                    {!isConspicuousMock ? (
                      <button
                        className="button secondary compact"
                        type="button"
                        disabled={busyId === artifact.artifactId}
                        onClick={() =>
                          void mutateArtifact(
                            artifact,
                            artifact.pinned ? "unpin_artifact" : "pin_artifact",
                          )
                        }
                      >
                        {artifact.pinned ? "Unpin" : "Pin"}
                      </button>
                    ) : null}
                    {!isConspicuousMock ? (
                      <button
                        className="button danger compact"
                        type="button"
                        disabled={busyId === artifact.artifactId}
                        onClick={() => void mutateArtifact(artifact, "request_artifact_deletion")}
                      >
                        Delete projection
                      </button>
                    ) : null}
                  </>
                ) : null}
              </span>
            </div>
          ))}
        </div>
      ) : artifacts.loading ? (
        <div className="empty-state">Loading private result projections…</div>
      ) : (
        <div className="empty-state">No authorized private result projection is loaded.</div>
      )}
    </>
  );
}
