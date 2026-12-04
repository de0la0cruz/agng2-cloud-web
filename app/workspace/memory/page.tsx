"use client";

import type {
  PublicArtifactProjection,
  PublicMemoryProjection,
} from "@agng/cloud-contracts/public-models";
import { useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import {
  getMemberArtifacts,
  getMemberMemories,
  portalProtocolVersion,
  submitMemberMutation,
} from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";
import { useMemberResource } from "../../../lib/use-member-resource";

const mockMemories: readonly PublicMemoryProjection[] = [
  {
    projectionVersion: "agng-memory-v1",
    memoryId: "0aaeaadf-a88e-4665-bb66-36da0fa545c4",
    artifactId: "7643992c-1451-4418-b5be-9a2277c59ab8",
    displayName: "Preferred comparison format",
    state: "saved",
    savedAt: "2030-01-01T10:35:00.000Z",
    rowVersion: 1,
  },
];
const mockArtifacts: readonly PublicArtifactProjection[] = [];
async function loadMemories() {
  return (await getMemberMemories()).memories;
}
async function loadArtifacts() {
  return (await getMemberArtifacts()).artifacts;
}

export default function MemoryPage() {
  const { workspace, csrfToken } = useMemberGatewaySession();
  const memories = useMemberResource(loadMemories, mockMemories, []);
  const artifacts = useMemberResource(loadArtifacts, mockArtifacts, []);
  const [artifactId, setArtifactId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function save(): Promise<void> {
    if (!artifactId || !displayName.trim() || !workspace.settings.memoryEnabled) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "save_named_memory",
        idempotencyKey: crypto.randomUUID(),
        memoryId: crypto.randomUUID(),
        artifactId,
        displayName: displayName.trim(),
      });
      if (result.operation !== "save_named_memory") throw new Error("Memory result mismatch");
      setDisplayName("");
      setArtifactId("");
      setMessage("The named memory was saved explicitly.");
      await memories.refresh();
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The named memory was not saved.");
    } finally {
      setBusy(false);
    }
  }

  async function forget(memory: PublicMemoryProjection): Promise<void> {
    setBusy(true);
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "forget_named_memory",
        idempotencyKey: crypto.randomUUID(),
        memoryId: memory.memoryId,
        expectedRowVersion: memory.rowVersion,
      });
      if (result.operation !== "forget_named_memory") throw new Error("Memory result mismatch");
      setMessage("Forget is recorded and will remain visible until reconciliation completes.");
      await memories.refresh();
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The forget request was not accepted.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Explicit memory only"
        title="Memory"
        summary="Memory is named, opt-in, inspectable, exportable, and forgettable. Conversations and owner observations never become permanent memory implicitly."
      />
      <section className="panel">
        <div className="field-grid">
          <label className="field">
            <span>Result to remember</span>
            <select
              value={artifactId}
              onChange={(event) => setArtifactId(event.currentTarget.value)}
              disabled={!workspace.settings.memoryEnabled || busy}
            >
              <option value="">Select one of your available results</option>
              {artifacts.value
                .filter((artifact) => artifact.cloudProjectionState === "available")
                .map((artifact) => (
                  <option value={artifact.artifactId} key={artifact.artifactId}>
                    {artifact.displayName}
                  </option>
                ))}
            </select>
          </label>
          <label className="field">
            <span>Memory name</span>
            <input
              value={displayName}
              onChange={(event) => setDisplayName(event.currentTarget.value)}
              maxLength={240}
              disabled={!workspace.settings.memoryEnabled || busy}
            />
          </label>
          <button
            className="button"
            type="button"
            disabled={
              isConspicuousMock ||
              busy ||
              !artifactId ||
              !displayName.trim() ||
              !workspace.settings.memoryEnabled
            }
            onClick={() => void save()}
          >
            Save named memory
          </button>
          {!workspace.settings.memoryEnabled ? (
            <div className="notice warning">Memory is disabled for this member profile.</div>
          ) : null}
          {message ? (
            <div className="notice" role="status">
              {message}
            </div>
          ) : null}
        </div>
      </section>
      <div className="section-heading">
        <h2>Saved memories</h2>
      </div>
      {memories.value.length > 0 ? (
        <div className="data-list">
          {memories.value.map((memory) => (
            <div className="data-row" key={memory.memoryId}>
              <span>
                <strong>{memory.displayName}</strong>
                <small>
                  {memory.state} · explicitly saved {new Date(memory.savedAt).toLocaleString()}
                </small>
              </span>
              {memory.state === "saved" && !isConspicuousMock ? (
                <button
                  className="button danger compact"
                  type="button"
                  disabled={busy}
                  onClick={() => void forget(memory)}
                >
                  Forget
                </button>
              ) : (
                <span className="pill">{memory.state}</span>
              )}
            </div>
          ))}
        </div>
      ) : memories.loading ? (
        <div className="empty-state">Loading named memories…</div>
      ) : (
        <div className="empty-state">No explicit memory projection is loaded.</div>
      )}
    </>
  );
}
