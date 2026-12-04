import type { Config } from "@netlify/functions";

export { default } from "../../functions/retention-cleanup";

export const config: Config = {
  schedule: "@daily",
};
