import { isConspicuousMock } from "../lib/portal-mode";

export function MockBanner() {
  if (!isConspicuousMock) return null;
  return (
    <div className="mock-banner" role="status">
      DETERMINISTIC MOCK · no Identity, Supabase, bridge, Dropbox, OpenAI, or local processing
    </div>
  );
}
