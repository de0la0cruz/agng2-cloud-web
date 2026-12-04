import { createCloudBridgeDatabase } from "@agng/cloud-db/runtime";

import {
  parseDeviceGatewayConfig,
  parseDeviceIngressEgressConfig,
  readDeviceFunctionEnvironment,
} from "./config";
import { installDeviceGatewayRuntimeFactory, type DeviceGatewayRuntime } from "./portal-adapters";
import { PostgresDeviceControlPlaneAdapter } from "./postgres-device-control-plane-adapter";
import { SupabaseDeviceIngressEgressAdapter } from "./supabase-device-ingress-egress-adapter";

let productionRuntimeInstalled = false;

/** Device Function composition: device DB + exact-path Storage adapter; no Identity or portal DB. */
export function ensureProductionDeviceRuntimeInstalled(): void {
  if (productionRuntimeInstalled) return;
  const environment = readDeviceFunctionEnvironment();
  const config = parseDeviceGatewayConfig(environment);
  const ingressEgressConfig = parseDeviceIngressEgressConfig(environment);
  const deviceDatabase = createCloudBridgeDatabase({
    environment: config.CLOUD_PORTAL_ENVIRONMENT,
    url: config.CLOUD_DATABASE_URL_DEVICE_RUNTIME,
    supabaseProjectUrl: config.CLOUD_SUPABASE_PROJECT_URL,
    maxConnections: 2,
    applicationName: "agng-netlify-device-gateway",
  });
  const runtime: DeviceGatewayRuntime = {
    deviceControlPlane: new PostgresDeviceControlPlaneAdapter(
      deviceDatabase,
      new SupabaseDeviceIngressEgressAdapter(ingressEgressConfig),
    ),
    adapterIdentity: {
      kind: "production",
      controlPlane: "restricted_postgres_routines",
      buildIdentity: config.CLOUD_PORTAL_BUILD_ID,
    },
  };
  installDeviceGatewayRuntimeFactory(async () => runtime);
  productionRuntimeInstalled = true;
}
