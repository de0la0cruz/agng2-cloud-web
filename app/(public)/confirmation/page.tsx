import Link from "next/link";

import { PageFrame } from "../../../components/page-frame";

export default function ConfirmationPage() {
  return (
    <PageFrame
      eyebrow="Identity confirmation"
      title="Check your email"
      summary="A confirmed identity is still pending owner approval and begins with zero upload, processing, and provider allowance."
    >
      <Link className="button secondary" href="/sign-in">
        Return to sign in
      </Link>
    </PageFrame>
  );
}
