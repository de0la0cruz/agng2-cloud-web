import type { Config } from "@netlify/functions";

export { default } from "../../functions/identity-deletion-command";

export const config: Config = {
  path: "/internal/v1/identity-deletions",
  rateLimit: {
    windowLimit: 30,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
