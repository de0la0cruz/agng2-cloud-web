import type { Config } from "@netlify/functions";

export { default } from "../../functions/storage-maintenance";

export const config: Config = { schedule: "*/5 * * * *" };
