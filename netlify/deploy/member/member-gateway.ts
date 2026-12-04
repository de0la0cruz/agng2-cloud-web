import type { Config } from "@netlify/functions";

export { default } from "../../functions/member-gateway";

export const config: Config = {
  path: "/api/v1/*",
  rateLimit: {
    windowLimit: 120,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
