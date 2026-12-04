"use client";

import { WorkspaceHeading } from "../../../components/workspace-heading";
import { useGatewayWorkspace } from "../../../components/gateway-workspace-provider";
import type { PublicJobProjection } from "@agng/cloud-contracts/public-models";
import { getMemberJobs } from "../../../lib/member-gateway-client";
import { useMemberResource } from "../../../lib/use-member-resource";

const mockJobs: readonly PublicJobProjection[] = [];
async function loadJobs(): Promise<readonly PublicJobProjection[]> {
  return (await getMemberJobs()).jobs;
}

export default function DashboardPage() {
  const workspace = useGatewayWorkspace();
  const member = workspace.profile;
  const quota = workspace.quota;
  const jobs = useMemberResource(loadJobs, mockJobs, []);
  return (
    <>
      <WorkspaceHeading
        eyebrow="Member dashboard"
        title={member.displayName ? `Welcome, ${member.displayName}` : "Member dashboard"}
        summary="This reduced workspace shows your own files, requests, results, memory choices, and quota. Local owner administration is intentionally absent."
      />
      <div className="metric-grid">
        <div className="metric">
          <strong>{jobs.value.filter((job) => job.state === "queued_cloud").length}</strong>
          <small>queued while station is offline</small>
        </div>
        <div className="metric">
          <strong>{quota ? quota.providerJobsRemainingToday : 0}</strong>
          <small>provider-bearing jobs remaining today</small>
        </div>
        <div className="metric">
          <strong>{quota ? `${Math.round(quota.maxFileBytes / 1_048_576)} MiB` : "0 MiB"}</strong>
          <small>maximum file size</small>
        </div>
      </div>
      <div className="notice warning" style={{ marginTop: 20 }}>
        {quota && quota.providerJobsRemainingToday > 0
          ? "Provider-bearing work remains subject to the frozen processing profile and local pre-call budget check."
          : "Your current provider allowance is zero. Queued requests cannot initiate an OpenAI call unless the local owner assigns a versioned allowance and the frozen processing profile permits it."}
      </div>
      <div className="section-heading">
        <h2>Recent runs</h2>
      </div>
      {jobs.value.length > 0 ? (
        <div className="data-list">
          {jobs.value.slice(0, 5).map((job) => (
            <div className="data-row" key={job.jobId}>
              <span>
                <strong>{job.safeStatusMessage}</strong>
                <small>Updated {new Date(job.updatedAt).toLocaleString()}</small>
              </span>
              <span className="pill">{job.state}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="empty-state">
          Current-status data loads only through the verified member gateway.
        </div>
      )}
    </>
  );
}
