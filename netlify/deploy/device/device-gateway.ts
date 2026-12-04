import type { Config } from "@netlify/functions";

export { default } from "../../functions/device-gateway";

export const config: Config = {
  path: "/bridge/v1/*",
  rateLimit: {
    windowLimit: 180,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
