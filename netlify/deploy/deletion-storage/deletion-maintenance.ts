import type { Config } from "@netlify/functions";

export { default } from "../../functions/deletion-maintenance";

export const config: Config = { schedule: "*/15 * * * *" };
