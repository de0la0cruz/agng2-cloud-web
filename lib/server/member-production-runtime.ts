import { createCloudPortalDatabase } from "@agng/cloud-db/runtime";

import {
  parseCloudStorageSignerConfig,
  parseMemberGatewayConfig,
  readMemberFunctionEnvironment,
} from "./config";
import { NetlifyIdentityAdapter } from "./netlify-identity-adapter";
import { NetlifyIdentityAdministrationAdapter } from "./netlify-identity-administration-adapter";
import { installMemberGatewayRuntimeFactory, type MemberGatewayRuntime } from "./portal-adapters";
import { PostgresMemberControlPlaneAdapter } from "./postgres-control-plane-adapter";
import { SupabasePrivateStorageAdapter } from "./supabase-private-storage-adapter";

let productionRuntimeInstalled = false;

/** Member Function composition: Identity + portal DB + private Storage, and nothing device-side. */
export function ensureProductionMemberRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const environment = readMemberFunctionEnvironment();
  const config = parseMemberGatewayConfig(environment);
  const storageConfig = parseCloudStorageSignerConfig(environment);
  const portalDatabase = createCloudPortalDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_PORTAL_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 2,
    applicationName: "agng-netlify-member-gateway",
  });
  const runtime: MemberGatewayRuntime = {
    identity: new NetlifyIdentityAdapter(config.CLOUD_PORTAL_ORIGIN),
    identityAdministration: new NetlifyIdentityAdministrationAdapter(),
    memberControlPlane: new PostgresMemberControlPlaneAdapter(portalDatabase),
    storage: new SupabasePrivateStorageAdapter(storageConfig),
    adapterIdentity: {
      kind: "production",
      identity: "netlify_identity",
      controlPlane: "restricted_postgres_routines",
      storage: "private_supabase_storage",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installMemberGatewayRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
