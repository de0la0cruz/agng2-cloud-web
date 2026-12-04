#!/usr/bin/env node
/**
 * Fail-closed fence for package.json cloud:netlify entry.
 * Production rehearsal and multi-site CLI fan-out are prohibited.
 * Only explicit governor-mediated paths (not implemented as raw CLI here) may publish.
 */
const argv = process.argv.slice(2).join(" ").toLowerCase();
const banned = [
  "deploy",
  "safe-baseline-deploy",
  "safe-baseline-successor",
  "contain",
  "--prod",
  "production",
];
const hit = banned.find(
  (b) => argv.includes(b) || process.env.npm_lifecycle_event === "cloud:netlify",
);
if (hit !== undefined || process.env.npm_lifecycle_event === "cloud:netlify") {
  console.error(
    JSON.stringify(
      {
        code: "NETLIFY_PRODUCTION_PATH_FENCED",
        message:
          "Direct cloud:netlify / production deploy paths are fenced after the credit incident. Use apps/cloud-web/netlify/release-governor (member-only, one-shot, key-idempotent). Safe-baseline must not publish to production.",
        governor: "apps/cloud-web/netlify/release-governor",
        raw_cli_api_mcp: "PROHIBITED",
        multi_site_default: "PROHIBITED",
      },
      null,
      2,
    ),
  );
  process.exit(78);
}
console.error("netlify-release-governor-fence: unexpected invocation");
process.exit(78);
