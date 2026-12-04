"use client";

import {
  MemberWorkspaceProjectionSchema,
  type MemberWorkspaceProjection,
} from "@agng/cloud-contracts/public-models";
// Client modules use the browser-safe projection subpath; the full contract barrel also exports
// server-only Ed25519 validators backed by node:crypto.
import { getUser, hydrateSession, logout, onAuthChange } from "@netlify/identity";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { z } from "zod";

import {
  deterministicMockMemberWorkspace,
  deterministicMockWorkspace,
  type StationProjection,
} from "../lib/portal-model";
import { isConspicuousMock, portalMode } from "../lib/portal-mode";
import { stationProjectionFromPublicStatus } from "../lib/public-station-client";
import { StationBanner } from "./station-banner";
import { GatewayWorkspaceProvider } from "./gateway-workspace-provider";

const memberNavigation = [
  ["/workspace/dashboard", "Dashboard"],
  ["/workspace/library", "Library / My Files"],
  ["/workspace/chat", "Chat / Ask"],
  ["/workspace/generate", "Generate"],
  ["/workspace/runs", "Runs"],
  ["/workspace/archive", "Archive"],
  ["/workspace/profile", "Profile"],
  ["/workspace/memory", "Memory"],
  ["/workspace/settings", "Settings"],
] as const;

type AuthState = "loading" | "authenticated" | "anonymous" | "unavailable";

const SessionProjectionSchema = z
  .object({
    accountStatus: z.enum([
      "pending_owner_approval",
      "active",
      "suspended",
      "deletion_pending",
      "deleted",
    ]),
    identityConfirmed: z.boolean(),
    currentPolicyAccepted: z.boolean(),
    csrfToken: z.string().min(32).max(128),
  })
  .strict();

export function MemberShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [authState, setAuthState] = useState<AuthState>(
    portalMode === "deterministic_mock"
      ? "authenticated"
      : portalMode === "unconfigured"
        ? "unavailable"
        : "loading",
  );
  const [workspace, setWorkspace] = useState<MemberWorkspaceProjection | null>(
    isConspicuousMock ? deterministicMockMemberWorkspace : null,
  );
  const [csrfToken, setCsrfToken] = useState(
    isConspicuousMock ? "deterministic-mock-csrf-not-for-production" : "",
  );
  const [station, setStation] = useState<StationProjection>(
    isConspicuousMock
      ? deterministicMockWorkspace.station
      : {
          availability: "degraded",
          lastHeartbeatAt: null,
          protocolVersion: "1.0.0",
          queueDepth: 0,
          acceptingNewWork: false,
        },
  );

  useEffect(() => {
    if (portalMode !== "netlify") return;
    let active = true;
    async function verifyCurrentMember(): Promise<void> {
      try {
        const user = await getUser();
        if (!user?.roles?.includes("member")) {
          if (active) setAuthState("anonymous");
          return;
        }
        const response = await fetch("/api/v1/session", {
          credentials: "same-origin",
          cache: "no-store",
        });
        if (!response.ok) {
          if (active) setAuthState("unavailable");
          return;
        }
        const session = SessionProjectionSchema.parse(await response.json());
        if (
          session.accountStatus !== "active" &&
          session.accountStatus !== "pending_owner_approval"
        ) {
          if (active) setAuthState("unavailable");
          return;
        }
        const [workspaceResponse, stationResponse] = await Promise.all([
          fetch("/api/v1/workspace", {
            credentials: "same-origin",
            cache: "no-store",
          }),
          fetch("/api/v1/public/status", {
            credentials: "omit",
            cache: "no-store",
          }),
        ]);
        if (!workspaceResponse.ok || !stationResponse.ok) {
          if (active) setAuthState("unavailable");
          return;
        }
        const nextWorkspace = MemberWorkspaceProjectionSchema.parse(await workspaceResponse.json());
        const nextStation = stationProjectionFromPublicStatus(await stationResponse.json());
        if (nextWorkspace.accountStatus !== session.accountStatus) {
          if (active) setAuthState("unavailable");
          return;
        }
        if (active) {
          setWorkspace(nextWorkspace);
          setStation(nextStation);
          setCsrfToken(session.csrfToken);
        }
        if (active) setAuthState("authenticated");
      } catch {
        if (active) setAuthState("unavailable");
      }
    }

    void hydrateSession()
      .then(verifyCurrentMember)
      .catch(() => {
        if (active) setAuthState("unavailable");
      });

    const unsubscribe = onAuthChange((_event, user) => {
      if (!active) return;
      if (!user) {
        setAuthState("anonymous");
        setWorkspace(null);
        setCsrfToken("");
        return;
      }
      setAuthState("loading");
      void verifyCurrentMember();
    });
    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  async function signOut(): Promise<void> {
    if (portalMode === "netlify") await logout();
    window.location.assign("/sign-in");
  }

  async function refreshWorkspace(): Promise<void> {
    if (isConspicuousMock) {
      setWorkspace(deterministicMockMemberWorkspace);
      return;
    }
    const response = await fetch("/api/v1/workspace", {
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!response.ok) throw new Error("Member workspace refresh failed");
    setWorkspace(MemberWorkspaceProjectionSchema.parse(await response.json()));
  }

  if (authState !== "authenticated" || !workspace) {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <p className="eyebrow">Member workspace</p>
          <h1>
            {authState === "loading"
              ? "Checking access…"
              : authState === "anonymous"
                ? "Sign in required"
                : "Portal unavailable"}
          </h1>
          <p className="lede">
            {authState === "unavailable"
              ? "The production Identity adapter is not configured or could not verify this session. Access remains closed."
              : "Member pages contain no owner controls, but a verified Identity session is still required."}
          </p>
          {authState === "anonymous" ? (
            <Link className="button" href="/sign-in">
              Sign in
            </Link>
          ) : null}
        </section>
      </main>
    );
  }

  return (
    <div className="workspace-shell">
      <aside className="workspace-sidebar" aria-label="Member navigation">
        <Link className="brand" href="/workspace/dashboard">
          <span className="brand-mark" aria-hidden="true">
            AG:NG
          </span>
          <span>
            <strong>Member Portal</strong>
            <small>Reduced workspace</small>
          </span>
        </Link>
        <nav className="workspace-nav">
          {memberNavigation.map(([href, label]) => (
            <Link href={href} key={href} aria-current={pathname === href ? "page" : undefined}>
              {label}
            </Link>
          ))}
        </nav>
        <div className="workspace-sidebar-footer">
          No Corpus sync · no Dropbox writes
          <br />
          No provider or ontology controls
          <br />
          <button
            className="button secondary compact"
            type="button"
            onClick={() => void signOut()}
            style={{ marginTop: 12 }}
          >
            Sign out
          </button>
        </div>
      </aside>
      <main className="workspace-main">
        <header className="workspace-topbar">
          <span className="pill">{workspace.accountStatus}</span>
        </header>
        <div className="workspace-content">
          <StationBanner station={station} />
          <GatewayWorkspaceProvider
            value={workspace}
            csrfToken={csrfToken}
            refreshWorkspace={refreshWorkspace}
          >
            {children}
          </GatewayWorkspaceProvider>
        </div>
      </main>
    </div>
  );
}
