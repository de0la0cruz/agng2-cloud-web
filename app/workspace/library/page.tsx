"use client";

import type { MemberUploadProjection } from "@agng/cloud-contracts/public-models";
import { useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import { getMemberUploads, uploadMemberFile } from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";
import { useMemberResource } from "../../../lib/use-member-resource";

const mockUploads: readonly MemberUploadProjection[] = [
  {
    projectionVersion: "agng-upload-v1",
    uploadId: "37958a5c-67a0-45d9-9156-465bf28a0990",
    displayName: "sample-notes.txt",
    declaredMediaType: "text/plain",
    detectedMediaType: "text/plain",
    declaredBytes: 524_288,
    actualBytes: 524_288,
    expectedSha256: "0".repeat(64),
    actualSha256: "0".repeat(64),
    state: "ready",
    expiresAt: "2030-01-04T11:57:00.000Z",
    rowVersion: 2,
    createdAt: "2030-01-01T11:57:00.000Z",
    updatedAt: "2030-01-01T11:58:00.000Z",
  },
];

async function loadUploads(): Promise<readonly MemberUploadProjection[]> {
  return (await getMemberUploads()).uploads;
}

export default function LibraryPage() {
  const { workspace, csrfToken } = useMemberGatewaySession();
  const uploads = useMemberResource(loadUploads, mockUploads, []);
  const [file, setFile] = useState<File | null>(null);
  const [uploadRightsAffirmed, setUploadRightsAffirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const maximumBytes = Math.min(workspace.quota?.maxFileBytes ?? 0, 10 * 1024 * 1024);
  const mayUpload =
    !isConspicuousMock &&
    workspace.accountStatus === "active" &&
    workspace.currentPolicyAccepted &&
    workspace.currentPolicy !== undefined &&
    maximumBytes > 0;

  async function upload(): Promise<void> {
    if (!file || !workspace.currentPolicy || !mayUpload || !uploadRightsAffirmed) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await uploadMemberFile({
        csrfToken,
        file,
        maximumBytes,
        policy: workspace.currentPolicy,
        uploadRightsAffirmed,
      });
      setMessage(
        result.state === "ready"
          ? "The private file was checksum-validated and is ready for a bounded request."
          : "The uploaded file was quarantined because its validated bytes did not match the reservation.",
      );
      setFile(null);
      setUploadRightsAffirmed(false);
      await uploads.refresh();
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The private upload failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Your sources"
        title="Library / My Files"
        summary="Uploads stage privately under server-generated opaque paths. Original names are display text only; files do not enter the owner corpus, Dropbox, or another member namespace."
      />
      <div className="notice">
        Your assigned limit is {Math.round(maximumBytes / 1_048_576)} MiB per file. The browser
        sends the file only to its one-use private Storage capability; the gateway then verifies
        exact bytes, checksum, and media type before marking it ready.
      </div>
      <section className="panel" style={{ marginTop: 18 }}>
        <div className="field-grid">
          <label className="field">
            <span>Private source file</span>
            <input
              type="file"
              accept=".txt,.md,.csv,.json,.pdf,.docx,text/plain,text/markdown,text/csv,application/json,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
              disabled={!mayUpload || busy}
              onChange={(event) => {
                setFile(event.currentTarget.files?.[0] ?? null);
                setUploadRightsAffirmed(false);
              }}
            />
          </label>
          <label className="field" style={{ gridColumn: "1 / -1" }}>
            <span>Upload-rights affirmation</span>
            <span style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={uploadRightsAffirmed}
                disabled={!file || !mayUpload || busy}
                onChange={(event) => setUploadRightsAffirmed(event.currentTarget.checked)}
              />
              <span>
                I affirm that I own this file or have permission to upload and process it.
              </span>
            </span>
          </label>
          <button
            className="button"
            type="button"
            disabled={!file || !mayUpload || !uploadRightsAffirmed || busy}
            onClick={() => void upload()}
          >
            {busy ? "Validating private upload…" : "Add private file"}
          </button>
          {!mayUpload ? (
            <div className="notice warning">
              Upload admission remains closed until the account is active, current policy is
              accepted, and the owner assigns a nonzero file quota.
            </div>
          ) : null}
          {message ? (
            <div className="notice" role="status">
              {message}
            </div>
          ) : null}
        </div>
      </section>
      <div className="section-heading">
        <h2>Your files</h2>
      </div>
      {uploads.error ? <div className="notice warning">{uploads.error}</div> : null}
      {uploads.loading ? (
        <div className="empty-state">Loading your private file projections…</div>
      ) : null}
      {!uploads.loading && uploads.value.length > 0 ? (
        <div className="data-list">
          {uploads.value.map((item) => (
            <div className="data-row" key={item.uploadId}>
              <span>
                <strong>{item.displayName}</strong>
                <small>
                  {(item.actualBytes ?? item.declaredBytes).toLocaleString()} bytes ·{" "}
                  {item.detectedMediaType ?? item.declaredMediaType} · expires{" "}
                  {new Date(item.expiresAt).toLocaleString()}
                </small>
              </span>
              <span className="pill">{item.state}</span>
            </div>
          ))}
        </div>
      ) : !uploads.loading ? (
        <div className="empty-state">No authorized file projection is loaded.</div>
      ) : null}
    </>
  );
}
