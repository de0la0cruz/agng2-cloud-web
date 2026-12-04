import { DeviceKeyCeremony } from "../../../components/device-key-ceremony";
import { requireIdentityPageAccess } from "../../../lib/server/identity-page-access";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function DeviceKeyCeremonyPage() {
  await requireIdentityPageAccess("authenticated");
  return (
    <main className="auth-page">
      <DeviceKeyCeremony />
    </main>
  );
}
