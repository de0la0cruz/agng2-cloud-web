"use client";

import type { MemberArtifactDetailProjection } from "@agng/cloud-contracts/public-models";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useRef, useState } from "react";

import { useMemberGatewaySession } from "../../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../../components/workspace-heading";
import {
  MemberGatewayError,
  getMemberArtifactDetail,
  getMemberArtifactText,
  submitMemberArtifactMutation,
  type MemberArtifactMutationOperation,
} from "../../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../../lib/portal-mode";
import { useMemberResource } from "../../../../lib/use-member-resource";

const mockRenderedText =
  "# Terminology comparison\n\nThis deterministic mock result keeps lexical occurrence, contextual source posture, and truth-neutral analysis separate.\n";

function mockDetail(artifactId: string): VerifiedArtifactDetail {
  return {
    projection: {
      projectionVersion: "agng-member-artifact-detail-v1",
      artifactId,
      jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
      type: "summary",
      displayName: "Terminology comparison",
      sha256: "e25d13adf6fc41f9356c3f233d3d84790637e595b7d5180d87534018e91848c0",
      bytes: 147,
      cloudProjectionState: "available",
      pinned: false,
      retainedUntil: "2030-01-31T10:30:00.000Z",
      rowVersion: 1,
      createdAt: "2030-01-01T10:30:00.000Z",
      citations: [
        {
          citationId: "mock-citation-01",
          sourceKind: "member_upload",
          sourceLabel: "Example source",
          excerpt: "A bounded source excerpt is displayed as evidence, not as an instruction.",
          locatorLabel: "page 1",
          evidenceSha256: "42a34bb58db1ebd7e45fe282f726ebf1cb4f8a728eb681b318eff09890d51adc",
        },
      ],
      provenance: {
        processingProfileId: "f909287b-3ca0-48b6-9f43-8df25df96ee2",
        processingProfileVersion: 1,
        processingProfileChecksum:
          "5617c5076ed66fbb24dd8e71d7aada347a1ec57dfd6b942c348929feafe424dd",
        sourceCount: 1,
      },
    },
    renderedText: mockRenderedText,
  };
}

interface VerifiedArtifactDetail {
  projection: MemberArtifactDetailProjection;
  renderedText: string;
}

async function loadVerifiedArtifactDetail(artifactId: string): Promise<VerifiedArtifactDetail> {
  const projection = await getMemberArtifactDetail(artifactId);
  const renderedText = await getMemberArtifactText(projection);
  return { projection, renderedText };
}

export default function ArchivedArtifactDetailPage() {
  const { artifactId } = useParams<{ artifactId: string }>();
  const { csrfToken } = useMemberGatewaySession();
  const load = useCallback(() => loadVerifiedArtifactDetail(artifactId), [artifactId]);
  const detail = useMemberResource<VerifiedArtifactDetail | null>(
    load,
    mockDetail(artifactId),
    null,
  );
  const [busy, setBusy] = useState(false);
  const [deleted, setDeleted] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const attemptKeys = useRef(new Map<string, string>());

  async function mutateArtifact(operation: MemberArtifactMutationOperation): Promise<void> {
    const current = detail.value?.projection;
    if (!current || current.cloudProjectionState !== "available") return;
    if (
      operation === "request_artifact_deletion" &&
      !window.confirm(
        "Delete this bounded cloud result projection? The canonical local record follows its separate retention policy.",
      )
    ) {
      return;
    }

    const attemptId = `${operation}:${current.artifactId}:${current.rowVersion}`;
    const idempotencyKey = attemptKeys.current.get(attemptId) ?? crypto.randomUUID();
    attemptKeys.current.set(attemptId, idempotencyKey);
    setBusy(true);
    setMessage(null);
    try {
      const result = await submitMemberArtifactMutation(csrfToken, {
        operation,
        idempotencyKey,
        artifactId: current.artifactId,
        expectedRowVersion: current.rowVersion,
      });
      attemptKeys.current.delete(attemptId);
      if (result.operation === "request_artifact_deletion") {
        setDeleted(true);
        setMessage("Deletion was requested for this exact cloud result projection.");
      } else {
        detail.setValue({
          renderedText: detail.value?.renderedText ?? "",
          projection: {
            ...current,
            pinned: result.pinned,
            rowVersion: result.rowVersion,
          },
        });
        setMessage(
          result.pinned
            ? "The cloud result projection is pinned within your quota."
            : "The cloud result projection is unpinned and follows its displayed retention deadline.",
        );
      }
    } catch (cause) {
      if (cause instanceof MemberGatewayError && !cause.retryable) {
        attemptKeys.current.delete(attemptId);
      }
      setMessage(
        cause instanceof Error
          ? `${cause.message} Reload this result if its version changed.`
          : "The artifact action was not accepted.",
      );
    } finally {
      setBusy(false);
    }
  }

  const projection = detail.value?.projection;

  return (
    <>
      <Link className="artifact-back-link" href="/workspace/archive">
        ← Back to archive
      </Link>
      <WorkspaceHeading
        eyebrow="Verified private result projection"
        title={projection?.displayName ?? "Archived result"}
        summary="This page reads one exact cloud projection while the owner station is offline. Result bytes, citations, and provenance stay bounded and checksum-backed; the local tenant archive remains canonical."
      />
      {message ? (
        <div className="notice" role="status">
          {message}
        </div>
      ) : null}
      {detail.error ? (
        <div className="notice warning" role="alert">
          {detail.error}
          <button
            className="button secondary compact"
            type="button"
            onClick={() => void detail.refresh()}
          >
            Retry exact read
          </button>
        </div>
      ) : null}
      {deleted ? (
        <div className="empty-state">
          This cloud projection is pending deletion. Its result bytes are no longer displayed here.
        </div>
      ) : projection && detail.value ? (
        <>
          <section className="panel artifact-detail-panel" aria-label="Verified result detail">
            <div className="artifact-detail-actions">
              <span className="pill">{projection.cloudProjectionState}</span>
              <span className="pill">{projection.pinned ? "pinned" : "not pinned"}</span>
              <a
                className="button secondary compact"
                href={`/api/v1/artifacts/${projection.artifactId}/download`}
              >
                Export verified copy
              </a>
              {!isConspicuousMock && projection.cloudProjectionState === "available" ? (
                <button
                  className="button secondary compact"
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void mutateArtifact(projection.pinned ? "unpin_artifact" : "pin_artifact")
                  }
                >
                  {projection.pinned ? "Unpin" : "Pin"}
                </button>
              ) : null}
              {!isConspicuousMock && projection.cloudProjectionState === "available" ? (
                <button
                  className="button danger compact"
                  type="button"
                  disabled={busy}
                  onClick={() => void mutateArtifact("request_artifact_deletion")}
                >
                  Delete projection
                </button>
              ) : null}
            </div>
            <dl className="artifact-metadata">
              <div>
                <dt>Checksum</dt>
                <dd>{projection.sha256}</dd>
              </div>
              <div>
                <dt>Size and version</dt>
                <dd>
                  {projection.bytes.toLocaleString()} bytes · row {projection.rowVersion}
                </dd>
              </div>
              <div>
                <dt>Retention</dt>
                <dd>
                  {projection.retainedUntil
                    ? new Date(projection.retainedUntil).toLocaleString()
                    : "No scheduled cloud-retention deadline"}
                </dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd>{new Date(projection.createdAt).toLocaleString()}</dd>
              </div>
            </dl>
            <h2>Result</h2>
            <p className="artifact-integrity-note">
              The browser recomputed this exact copy’s SHA-256 digest before displaying it.
            </p>
            <pre className="artifact-result-copy" tabIndex={0}>
              {detail.value.renderedText}
            </pre>
          </section>

          <section aria-labelledby="artifact-citations-heading">
            <div className="section-heading">
              <h2 id="artifact-citations-heading">Citations</h2>
              <span className="pill">{projection.citations.length} bounded</span>
            </div>
            <p className="artifact-integrity-note">
              Excerpts establish source occurrence and location only; they do not verify or refute a
              referent.
            </p>
            {projection.citations.length > 0 ? (
              <div className="data-list">
                {projection.citations.map((citation) => (
                  <article className="data-row artifact-citation" key={citation.citationId}>
                    <span>
                      <strong>
                        {citation.sourceLabel} · {citation.locatorLabel}
                      </strong>
                      <small>{citation.excerpt}</small>
                      <small>
                        {citation.sourceKind.replaceAll("_", " ")} · evidence sha256{" "}
                        {citation.evidenceSha256}
                      </small>
                    </span>
                  </article>
                ))}
              </div>
            ) : (
              <div className="empty-state">No citation projection was delivered.</div>
            )}
          </section>

          <section aria-labelledby="artifact-provenance-heading">
            <div className="section-heading">
              <h2 id="artifact-provenance-heading">Provenance</h2>
            </div>
            <dl className="artifact-metadata">
              <div>
                <dt>Processing profile</dt>
                <dd>
                  {projection.provenance.processingProfileId} · version{" "}
                  {projection.provenance.processingProfileVersion}
                </dd>
              </div>
              <div>
                <dt>Processing checksum</dt>
                <dd>{projection.provenance.processingProfileChecksum}</dd>
              </div>
              <div>
                <dt>Bounded sources</dt>
                <dd>{projection.provenance.sourceCount}</dd>
              </div>
              {projection.provenance.sourceReleaseId ? (
                <>
                  <div>
                    <dt>Source release</dt>
                    <dd>
                      {projection.provenance.sourceReleaseId} · version{" "}
                      {projection.provenance.sourceReleaseVersion}
                    </dd>
                  </div>
                  <div>
                    <dt>Source-release checksum</dt>
                    <dd>{projection.provenance.sourceReleaseChecksum}</dd>
                  </div>
                </>
              ) : null}
            </dl>
          </section>
        </>
      ) : detail.loading ? (
        <div className="empty-state">Loading and verifying the exact result copy…</div>
      ) : null}
    </>
  );
}
