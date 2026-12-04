"use client";

import type { PublicJobProjection } from "@agng/cloud-contracts/public-models";
import { useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import {
  getMemberJobs,
  portalProtocolVersion,
  submitMemberMutation,
} from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";
import { useAdaptivePolling } from "../../../lib/adaptive-polling";
import { useMemberResource } from "../../../lib/use-member-resource";

const mockJobs: readonly PublicJobProjection[] = [
  {
    projectionVersion: "agng-job-v1",
    jobId: "37958a5c-67a0-45d9-9156-465bf28a0990",
    state: "queued_cloud",
    eventSequence: 1,
    safeStatusMessage: "Waiting for the owner station.",
    retryable: false,
    rowVersion: 1,
    updatedAt: "2030-01-01T11:57:00.000Z",
  },
];

async function loadJobs(): Promise<readonly PublicJobProjection[]> {
  return (await getMemberJobs()).jobs;
}

export default function RunsPage() {
  const { csrfToken } = useMemberGatewaySession();
  const jobs = useMemberResource(loadJobs, mockJobs, []);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useAdaptivePolling({
    enabled: !isConspicuousMock,
    poll: jobs.refresh,
    baseDelayMs: 8_000,
    maximumDelayMs: 60_000,
  });

  async function cancel(job: PublicJobProjection): Promise<void> {
    setBusyId(job.jobId);
    setMessage(null);
    try {
      const result = await submitMemberMutation(csrfToken, {
        protocolVersion: portalProtocolVersion,
        operation: "cancel_job",
        idempotencyKey: crypto.randomUUID(),
        jobId: job.jobId,
        expectedRowVersion: job.rowVersion,
        reasonCode: "member_requested",
      });
      if (result.operation !== "cancel_job") throw new Error("Cancellation result mismatch");
      setMessage(`Cancellation is ${result.state.replaceAll("_", " ")}.`);
      await jobs.refresh();
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "Cancellation was not accepted.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Durable status"
        title="Runs"
        summary="Progress is a bounded durable projection, not a token stream. Only signed owner-station transitions can move work into processing or completion."
      />
      <div className="section-heading">
        <h2>Current and recent requests</h2>
        <button
          className="button secondary compact"
          type="button"
          onClick={() => void jobs.refresh()}
          disabled={jobs.loading}
        >
          Refresh
        </button>
      </div>
      {message ? (
        <div className="notice" role="status">
          {message}
        </div>
      ) : null}
      {jobs.error ? <div className="notice warning">{jobs.error}</div> : null}
      {jobs.value.length > 0 ? (
        <div className="data-list">
          {jobs.value.map((job) => {
            const cancellable = [
              "queued_cloud",
              "leased",
              "importing_local",
              "accepted_local",
              "running_local",
            ].includes(job.state);
            return (
              <div className="data-row" id={job.jobId} key={job.jobId}>
                <span>
                  <strong>{job.safeStatusMessage}</strong>
                  <small>
                    {job.jobId} · event {job.eventSequence} · version {job.rowVersion} · updated{" "}
                    {new Date(job.updatedAt).toLocaleString()}
                    {job.progressPercent === undefined ? "" : ` · ${job.progressPercent}%`}
                  </small>
                </span>
                <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <span className="pill">{job.state}</span>
                  {cancellable && !isConspicuousMock ? (
                    <button
                      className="button danger compact"
                      type="button"
                      disabled={busyId === job.jobId}
                      onClick={() => void cancel(job)}
                    >
                      Cancel
                    </button>
                  ) : null}
                </span>
              </div>
            );
          })}
        </div>
      ) : !jobs.loading ? (
        <div className="empty-state">No authorized run projection is loaded.</div>
      ) : (
        <div className="empty-state">Loading runs…</div>
      )}
    </>
  );
}
