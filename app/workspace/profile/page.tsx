"use client";

import { useEffect, useState } from "react";

import { useMemberGatewaySession } from "../../../components/gateway-workspace-provider";
import { WorkspaceHeading } from "../../../components/workspace-heading";
import { getMemberProfile, updateMemberProfile } from "../../../lib/member-gateway-client";
import { isConspicuousMock } from "../../../lib/portal-mode";

export default function ProfilePage() {
  const { workspace, csrfToken, refreshWorkspace } = useMemberGatewaySession();
  const [displayName, setDisplayName] = useState(workspace.profile.displayName);
  const [locale, setLocale] = useState(workspace.profile.locale);
  const [timezone, setTimezone] = useState(workspace.profile.timezone);
  const [rowVersion, setRowVersion] = useState<number | null>(() => (isConspicuousMock ? 1 : null));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (isConspicuousMock) return;
    let active = true;
    void getMemberProfile()
      .then((profile) => {
        if (!active) return;
        setDisplayName(profile.displayName);
        setLocale(profile.locale);
        setTimezone(profile.timezone);
        setRowVersion(profile.rowVersion);
      })
      .catch((cause: unknown) => {
        if (active)
          setMessage(cause instanceof Error ? cause.message : "The profile could not be loaded.");
      });
    return () => {
      active = false;
    };
  }, []);

  async function save(): Promise<void> {
    if (rowVersion === null) return;
    setBusy(true);
    setMessage(null);
    try {
      const profile = await updateMemberProfile(csrfToken, {
        displayName: displayName.trim(),
        locale: locale.trim(),
        timezone: timezone.trim(),
        expectedRowVersion: rowVersion,
      });
      setRowVersion(profile.rowVersion);
      setMessage("Profile preferences saved.");
      await refreshWorkspace();
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "The profile update was not accepted.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <WorkspaceHeading
        eyebrow="Member-owned preferences"
        title="Profile"
        summary="You may change validated display preferences. Identity subject, account status, quota, ownership, and processing state are server-controlled."
      />
      <section className="panel">
        <div className="field-grid">
          <label className="field">
            <span>Display name</span>
            <input
              value={displayName}
              onChange={(event) => setDisplayName(event.currentTarget.value)}
              maxLength={120}
            />
          </label>
          <label className="field">
            <span>Locale</span>
            <input
              value={locale}
              onChange={(event) => setLocale(event.currentTarget.value)}
              maxLength={35}
              placeholder="en-US"
            />
          </label>
          <label className="field">
            <span>Time zone</span>
            <input
              value={timezone}
              onChange={(event) => setTimezone(event.currentTarget.value)}
              maxLength={64}
              placeholder="America/Detroit"
            />
          </label>
          <button
            className="button"
            type="button"
            disabled={
              isConspicuousMock ||
              busy ||
              rowVersion === null ||
              !displayName.trim() ||
              !locale.trim() ||
              !timezone.trim()
            }
            onClick={() => void save()}
          >
            {busy ? "Saving…" : "Save profile"}
          </button>
          {message ? (
            <div className="notice" role="status">
              {message}
            </div>
          ) : null}
        </div>
      </section>
    </>
  );
}
