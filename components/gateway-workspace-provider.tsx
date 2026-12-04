"use client";

import type { MemberWorkspaceProjection } from "@agng/cloud-contracts/public-models";
import { createContext, useContext, type ReactNode } from "react";

export interface MemberGatewaySession {
  workspace: MemberWorkspaceProjection;
  csrfToken: string;
  refreshWorkspace: () => Promise<void>;
}

const GatewayWorkspaceContext = createContext<MemberGatewaySession | null>(null);

export function GatewayWorkspaceProvider({
  value,
  csrfToken,
  refreshWorkspace,
  children,
}: {
  value: MemberWorkspaceProjection;
  csrfToken: string;
  refreshWorkspace: () => Promise<void>;
  children: ReactNode;
}) {
  return (
    <GatewayWorkspaceContext.Provider value={{ workspace: value, csrfToken, refreshWorkspace }}>
      {children}
    </GatewayWorkspaceContext.Provider>
  );
}

export function useGatewayWorkspace(): MemberWorkspaceProjection {
  return useMemberGatewaySession().workspace;
}

export function useMemberGatewaySession(): MemberGatewaySession {
  const session = useContext(GatewayWorkspaceContext);
  if (!session) throw new Error("Verified member gateway session is unavailable");
  return session;
}
