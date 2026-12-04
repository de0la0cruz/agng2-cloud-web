import { WorkspaceHeading } from "../../../components/workspace-heading";
import { JobSubmissionForm } from "../../../components/job-submission-form";

export default function GeneratePage() {
  return (
    <>
      <WorkspaceHeading
        eyebrow="Artifact request"
        title="Generate"
        summary="Select a permitted output form and describe a bounded goal. Creation does not grant artifact approval or any Dropbox write capability."
      />
      <JobSubmissionForm kind="artifact" />
    </>
  );
}
