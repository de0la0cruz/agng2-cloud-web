import type { Config } from "@netlify/functions";

export { default } from "../../functions/owner-export";

export const config: Config = { schedule: "*/5 * * * *" };
