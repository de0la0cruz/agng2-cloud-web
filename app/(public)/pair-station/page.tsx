import { PairingConfirmation } from "../../../components/pairing-confirmation";
import { requireIdentityPageAccess } from "../../../lib/server/identity-page-access";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function PairStationPage() {
  await requireIdentityPageAccess("station_pairer");
  return (
    <main className="auth-page">
      <PairingConfirmation />
    </main>
  );
}
