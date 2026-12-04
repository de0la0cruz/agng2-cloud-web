import { WorkspaceHeading } from "../../../components/workspace-heading";
import { JobSubmissionForm } from "../../../components/job-submission-form";

export default function ChatPage() {
  return (
    <>
      <WorkspaceHeading
        eyebrow="Source-bounded question"
        title="Chat / Ask"
        summary="Questions are accepted only against your selected uploads or an explicitly published source release. The owner private corpus is unavailable by default."
      />
      <JobSubmissionForm kind="chat" />
    </>
  );
}
