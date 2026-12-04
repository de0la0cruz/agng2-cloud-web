import type { Config, Context } from "@netlify/functions";

import { ensureProductionMemberRuntimeInstalled } from "../../lib/server/member-production-runtime";
import { createMemberGatewayHandler } from "./_shared/member-gateway-core";

ensureProductionMemberRuntimeInstalled();
const handler = createMemberGatewayHandler();

async function memberGateway(request: Request, _context: Context): Promise<Response> {
  return handler(request);
}

export default memberGateway;

export const config: Config = {
  path: "/api/v1/*",
  rateLimit: {
    windowLimit: 120,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
