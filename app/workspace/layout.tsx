import type { ReactNode } from "react";

import { MemberShell } from "../../components/member-shell";
import { requireIdentityPageAccess } from "../../lib/server/identity-page-access";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function WorkspaceLayout({ children }: { children: ReactNode }) {
  await requireIdentityPageAccess("member");
  return <MemberShell>{children}</MemberShell>;
}
