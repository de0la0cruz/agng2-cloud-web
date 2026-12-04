import type { Config, Context } from "@netlify/functions";

import { ensureProductionDeviceRuntimeInstalled } from "../../lib/server/device-production-runtime";
import { createDeviceGatewayHandler } from "./_shared/device-gateway-core";

ensureProductionDeviceRuntimeInstalled();
const handler = createDeviceGatewayHandler();

async function deviceGateway(request: Request, _context: Context): Promise<Response> {
  return handler(request);
}

export default deviceGateway;

export const config: Config = {
  path: "/bridge/v1/*",
  rateLimit: {
    windowLimit: 180,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
