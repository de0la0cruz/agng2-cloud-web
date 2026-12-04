import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdtempSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  constants as fsConstants,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { inflateRawSync } from "node:zlib";

import {
  SAFE_BASELINE_404_BYTES,
  SAFE_BASELINE_404_PATH,
  SAFE_BASELINE_404_SHA256,
  SAFE_BASELINE_VERSION,
  expectedSafeBaselineProviderProjection,
  validateVersionedSafeBaseline,
} from "../../scripts/netlify-safe-baseline-core.mjs";

export const EVIDENCE_SCHEMA_VERSION = "agng-netlify-artifact-guard-evidence-v4";
export const EVIDENCE_BASE_ENVIRONMENT_NAME = "AGNG_ARTIFACT_GUARD_EVIDENCE_BASE_PATH";
export const FIXED_EVIDENCE_BASE_PATH = "apps/cloud-web/netlify/artifacts.local";
export const INVOCATION_ID_ENVIRONMENT_NAME = "AGNG_ARTIFACT_GUARD_INVOCATION_ID";
export const COMMIT_ENVIRONMENT_NAME = "AGNG_ARTIFACT_GUARD_COMMIT";
export const UPLOAD_NONCE_ENVIRONMENT_NAME = "AGNG_ARTIFACT_GUARD_UPLOAD_NONCE";
export const FUNCTION_MANIFEST_TTL_MILLISECONDS = 120_000;
export const MINIMUM_FUNCTION_MANIFEST_TTL_REMAINING_MILLISECONDS = 90_000;
export const AGNG_GUARDED_DEPLOY_PATCH_V1 = "agng-guarded-deploy-patch-v1";
export const NETLIFY_FUNCTION_RUNTIME_ROOT = "/var/task";
export const MEMBER_SANITIZER_POLICY_VERSION = "agng-member-sanitizer-v2";
export const DEPLOY_MODE_ENVIRONMENT_NAME = "AGNG_NETLIFY_DEPLOY_MODE";
export const SAFE_BASELINE_DEPLOY_MODE = "safe-baseline-v1";
export const LIVE_PROXY_DEPLOY_MODE = "live-proxy-v1";
export const SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA =
  "agng-netlify-safe-baseline-preupload-evidence-v1";
export const LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-preupload-evidence-v1";
export const LIVE_PROXY_ARTIFACT_EVIDENCE_ENVIRONMENT_NAME =
  "AGNG_LIVE_PROXY_ARTIFACT_EVIDENCE_SHA256";

const DEPLOY_UNIT_IDS = new Set(["member", "device", "deletion-storage", "retention"]);
const BOUNDED_SERVERLESS_RUNTIME_POLICY = {
  policyVersion: "agng-netlify-bounded-serverless-v1",
  executionModel: "bounded-serverless-only",
  allowedUnitClasses: ["function-only-serverless", "member-serverless"],
  allowedEntrypointClasses: [
    "bounded-http-gateway",
    "bounded-identity-event",
    "bounded-scheduled-task",
  ],
  forbiddenPersistentWorkloadClasses: [
    "blockchain-indexer",
    "blockchain-node",
    "blockchain-relayer",
    "bullmq-worker",
    "daemon",
    "long-lived-connection",
    "long-lived-consumer",
    "persistent-supervisor",
    "persistent-worker",
    "queue-consumer",
  ],
  forbiddenPackageNames: [
    "@agng/blockchain-indexer",
    "@agng/blockchain-node",
    "@agng/blockchain-relayer",
    "@agng/cloud-bridge",
    "@agng/worker",
    "bullmq",
    "ioredis",
  ],
  forbiddenWorkspaceRoots: [
    "apps/blockchain-indexer",
    "apps/blockchain-node",
    "apps/blockchain-relayer",
    "apps/cloud-bridge",
    "apps/worker",
  ],
};
const BOUNDED_ENTRYPOINT_CLASSES = new Set(
  BOUNDED_SERVERLESS_RUNTIME_POLICY.allowedEntrypointClasses,
);
const NETLIFY_DEPLOY_ID_PATTERN = /^[0-9a-f]{24}$/u;
const FUNCTION_MANIFEST_CAPABILITY_FIELDS = [
  "routes",
  "trafficRules",
  "schedule",
  "eventSubscriptions",
  "excludedRoutes",
];

function checkedDeployMode(environment, code = "guarded-deploy-mode-invalid") {
  if (!isPlainObject(environment)) fail(code);
  const mode = environment[DEPLOY_MODE_ENVIRONMENT_NAME];
  if (mode !== undefined && mode !== SAFE_BASELINE_DEPLOY_MODE && mode !== LIVE_PROXY_DEPLOY_MODE) {
    fail(code);
  }
  return mode;
}

function isSafeBaselineMode(environment, code = "safe-baseline-mode-invalid") {
  return checkedDeployMode(environment, code) === SAFE_BASELINE_DEPLOY_MODE;
}

function isLiveProxyMode(environment, code = "live-proxy-mode-invalid") {
  return checkedDeployMode(environment, code) === LIVE_PROXY_DEPLOY_MODE;
}

const LIVE_PROXY_MEMBER_SITE_ID = "742a0fab-3c8f-4df7-af56-bea812128f1b";
const LIVE_PROXY_COMMIT_PLACEHOLDER = "__AGNG_COMMIT_SHA__";
const LIVE_PROXY_EXPECTED_HEADERS = Object.freeze([
  Object.freeze({
    for: "/*",
    values: Object.freeze({
      "Cache-Control": "private, no-store, max-age=0",
      "Content-Security-Policy":
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
    }),
  }),
]);
const LIVE_PROXY_EXPECTED_HEADER_BYTES = Buffer.from(`/*
  Cache-Control: private, no-store, max-age=0
  Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Referrer-Policy: no-referrer
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  X-Robots-Tag: noindex, nofollow, noarchive
`);
const LIVE_PROXY_EXPECTED_CONFIG_BYTES = Buffer.from(`[[headers]]
for = "/*"

  [headers.values]
  Cache-Control = "private, no-store, max-age=0"
  Content-Security-Policy = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox"
  Permissions-Policy = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
  Referrer-Policy = "no-referrer"
  Strict-Transport-Security = "max-age=31536000; includeSubDomains"
  X-Content-Type-Options = "nosniff"
  X-Frame-Options = "DENY"
  X-Robots-Tag = "noindex, nofollow, noarchive"`);
const LIVE_PROXY_EXPECTED_404_BYTES = Buffer.from(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="robots" content="noindex, nofollow" />
    <title>Not found</title>
  </head>
  <body>
    <p>Not found.</p>
  </body>
</html>
`);
const LIVE_PROXY_EXPECTED_INDEX_TEMPLATE = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="robots" content="noindex, nofollow, noarchive" />
    <title>AG:NG Corpus Architect — live proxy</title>
  </head>
  <body>
    <main>
      <h1>AG:NG Corpus Architect</h1>
      <p>• AntiGod_:_NotGod •</p>
      <p><strong>LIVE_PROXY_UNPRIVILEGED</strong></p>
      <p>
        This static shell confirms the application identity and current release lane. It has no
        sign-in, corpus, member, provider, upload, mutation, or authenticated API authority. It is
        not the accepted member portal or a production-ready application.
      </p>
      <dl>
        <dt>Source commit</dt>
        <dd><code>${LIVE_PROXY_COMMIT_PLACEHOLDER}</code></dd>
        <dt>Mode</dt>
        <dd>Static only</dd>
      </dl>
    </main>
  </body>
</html>
`;

function liveProxyExpectedStatus(commit) {
  return `${JSON.stringify({
    applicationData: false,
    authenticatedApis: false,
    buildId: "agng-live-proxy-v1",
    credentials: false,
    edgeFunctions: false,
    forms: false,
    functions: false,
    identity: false,
    mode: "static-only",
    mutations: false,
    schedules: false,
    schemaVersion: "agng-netlify-live-proxy-status-v1",
    sourceCommit: commit,
    state: "LIVE_PROXY_UNPRIVILEGED",
    uploads: false,
  })}\n`;
}

function liveProxyExpectedArtifactBytes(commit) {
  return new Map([
    ["404.html", LIVE_PROXY_EXPECTED_404_BYTES],
    [
      "index.html",
      Buffer.from(
        LIVE_PROXY_EXPECTED_INDEX_TEMPLATE.replace(LIVE_PROXY_COMMIT_PLACEHOLDER, commit),
      ),
    ],
    ["status.json", Buffer.from(liveProxyExpectedStatus(commit))],
  ]);
}

function rateLimitTrafficRules(windowLimit) {
  return {
    action: {
      type: "rate_limit",
      config: {
        rateLimitConfig: {
          windowLimit,
          windowSize: 60,
          algorithm: "sliding_window",
        },
        aggregate: {
          keys: [{ type: "ip" }, { type: "domain" }],
        },
      },
    },
  };
}

const USER_FUNCTION_MANIFEST_CAPABILITIES = {
  member: {
    "identity-deletion-command": {
      routes: [
        {
          pattern: "/internal/v1/identity-deletions",
          literal: "/internal/v1/identity-deletions",
          methods: [],
        },
      ],
      trafficRules: rateLimitTrafficRules(30),
    },
    identity: {
      eventSubscriptions: ["identity_validate", "identity_signup"],
    },
    "member-gateway": {
      routes: [
        {
          pattern: "/api/v1/*",
          expression: "^\\/api\\/v1(?:\\/(.*))\\/?$",
          methods: [],
        },
      ],
      trafficRules: rateLimitTrafficRules(120),
    },
  },
  device: {
    "device-gateway": {
      routes: [
        {
          pattern: "/bridge/v1/*",
          expression: "^\\/bridge\\/v1(?:\\/(.*))\\/?$",
          methods: [],
        },
      ],
      trafficRules: rateLimitTrafficRules(180),
    },
  },
  "deletion-storage": {
    "deletion-maintenance": { schedule: "*/15 * * * *" },
    "owner-export": { schedule: "*/5 * * * *" },
    "storage-maintenance": { schedule: "*/5 * * * *" },
  },
  retention: {
    "retention-cleanup": { schedule: "@daily" },
  },
};
const NEXT_INTERNAL_FUNCTION = {
  displayName: "Next.js Server Handler",
  generator: "@netlify/plugin-nextjs@5.15.12",
  capabilities: {
    routes: [
      {
        pattern: "/*",
        expression: "^(?:\\/(.*))\\/?$",
        methods: [],
        prefer_static: true,
      },
    ],
  },
  name: "___netlify-server-handler",
};

function providerTrafficRules(trafficRules) {
  return {
    action: {
      type: trafficRules.action.type,
      config: {
        rate_limit_config: {
          algorithm: trafficRules.action.config.rateLimitConfig.algorithm,
          window_size: trafficRules.action.config.rateLimitConfig.windowSize,
          window_limit: trafficRules.action.config.rateLimitConfig.windowLimit,
        },
        aggregate: trafficRules.action.config.aggregate,
      },
    },
  };
}

function providerFunctionConfigEntry(capabilities, identity = {}) {
  const entry = {};
  if (identity.displayName !== undefined) entry.display_name = identity.displayName;
  if (identity.generator !== undefined) entry.generator = identity.generator;
  if (Object.hasOwn(capabilities, "routes")) entry.routes = capabilities.routes;
  if (Object.hasOwn(capabilities, "excludedRoutes")) {
    entry.excluded_routes = capabilities.excludedRoutes;
  }
  if (Object.hasOwn(capabilities, "trafficRules")) {
    entry.traffic_rules = providerTrafficRules(capabilities.trafficRules);
  }
  if (Object.hasOwn(capabilities, "eventSubscriptions")) {
    entry.event_subscriptions = capabilities.eventSubscriptions;
  }
  return entry;
}

function expectedProviderFunctionMetadata(unit) {
  const capabilities = USER_FUNCTION_MANIFEST_CAPABILITIES[unit.id];
  if (!isPlainObject(capabilities)) fail("pre-upload-function-metadata-policy-invalid");
  const functionsConfig = {};
  const schedules = [];
  for (const entrypoint of unit.entrypoints) {
    const name = entrypoint.replace(/\.ts$/u, "");
    const entry = capabilities[name];
    if (!isPlainObject(entry)) fail("pre-upload-function-metadata-policy-invalid");
    if (Object.hasOwn(entry, "schedule")) {
      schedules.push({ name, cron: entry.schedule });
    }
    const projected = providerFunctionConfigEntry(entry);
    if (Object.keys(projected).length !== 0) functionsConfig[name] = projected;
  }
  if (unit.id === "member") {
    functionsConfig[NEXT_INTERNAL_FUNCTION.name] = providerFunctionConfigEntry(
      NEXT_INTERNAL_FUNCTION.capabilities,
      NEXT_INTERNAL_FUNCTION,
    );
  }
  return { functionsConfig, schedules };
}

function canonicalProviderMetadata(value) {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    const entries = value
      .map((entry) => canonicalProviderMetadata(entry))
      .filter((entry) => entry !== undefined);
    return entries.length === 0 ? undefined : entries;
  }
  if (!isPlainObject(value)) fail("pre-upload-function-metadata-invalid");
  const result = {};
  for (const key of Object.keys(value).sort()) {
    const nested = canonicalProviderMetadata(value[key]);
    if (nested !== undefined) result[key] = nested;
  }
  return Object.keys(result).length === 0 ? undefined : result;
}

function assertExactPreUploadFunctionMetadata(unit, deployBody, fnConfig, schedules) {
  if (!isPlainObject(deployBody) || !isPlainObject(fnConfig) || !Array.isArray(schedules)) {
    fail("pre-upload-function-metadata-invalid");
  }
  const allowedDeployKeys = [
    "async",
    "branch",
    "build_version",
    "draft",
    "files",
    "framework",
    "framework_version",
    "function_schedules",
    "functions",
    "functions_config",
  ];
  if (Object.keys(deployBody).some((key) => !allowedDeployKeys.includes(key))) {
    fail("pre-upload-deploy-body-authority-forbidden");
  }
  if (!isPlainObject(deployBody.files) || !isPlainObject(deployBody.functions)) {
    fail("pre-upload-deploy-body-inventory-invalid");
  }
  const expectedFunctionNames = [
    ...unit.entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, "")),
    ...(unit.id === "member" ? [NEXT_INTERNAL_FUNCTION.name] : []),
  ].sort();
  if (
    JSON.stringify(Object.keys(deployBody.functions).sort()) !==
    JSON.stringify(expectedFunctionNames)
  ) {
    fail("pre-upload-deploy-body-function-inventory-mismatch");
  }
  const expected = expectedProviderFunctionMetadata(unit);
  if (
    !exactJsonStructure(
      canonicalProviderMetadata(fnConfig) ?? {},
      canonicalProviderMetadata(expected.functionsConfig) ?? {},
    ) ||
    !exactJsonStructure(
      canonicalProviderMetadata(schedules) ?? [],
      canonicalProviderMetadata(expected.schedules) ?? [],
    )
  ) {
    fail("pre-upload-function-metadata-mismatch");
  }
  const configPresent = Object.hasOwn(deployBody, "functions_config");
  const schedulesPresent = Object.hasOwn(deployBody, "function_schedules");
  if (
    configPresent !== (Object.keys(expected.functionsConfig).length !== 0) ||
    schedulesPresent !== (expected.schedules.length !== 0) ||
    (configPresent &&
      !exactJsonStructure(
        canonicalProviderMetadata(deployBody.functions_config) ?? {},
        canonicalProviderMetadata(expected.functionsConfig) ?? {},
      )) ||
    (schedulesPresent &&
      !exactJsonStructure(
        canonicalProviderMetadata(deployBody.function_schedules) ?? [],
        canonicalProviderMetadata(expected.schedules) ?? [],
      ))
  ) {
    fail("pre-upload-deploy-body-function-metadata-mismatch");
  }
}
const ZISI_GENERATED_WRAPPERS = [
  "___netlify-bootstrap.mjs",
  "___netlify-entry-point.mjs",
  "___netlify-metadata.json",
];
const MEMBER_INCLUDED_FILES = [
  "**",
  "!**/node_modules/@img/sharp-darwin-*",
  "!**/node_modules/@img/sharp-darwin-*/**",
  "!**/node_modules/@img/sharp-libvips-darwin-*",
  "!**/node_modules/@img/sharp-libvips-darwin-*/**",
];
const MEMBER_REGIONAL_BLOB_KEYS = [
  "/_global-error",
  "/_not-found",
  "/about",
  "/auth/callback",
  "/confirmation",
  "/index",
  "/method",
  "/privacy",
  "/recovery",
  "/sign-in",
  "/sign-up",
  "/status",
  "/terms",
  "404.html",
  "500.html",
];
const MEMBER_REGIONAL_BLOB_POLICY_VERSION = "agng-next-regional-blobs-v1";
const MEMBER_DEPLOY_CONFIG_UPLOAD_PATH = ".netlify/deploy-config/deploy-config.json";
const MEMBER_DEPLOY_CONFIG_SOURCE_PATH =
  "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json";
const CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES = Buffer.from(
  JSON.stringify({
    skew_protection: {
      patterns: [".*"],
      sources: [
        { type: "cookie", name: "__vdpl" },
        { type: "header", name: "X-Deployment-Id" },
        { type: "query", name: "dpl" },
      ],
    },
  }),
  "utf8",
);
const CANONICAL_MEMBER_DEPLOY_CONFIG_SHA256 = sha256(CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES);
const MAX_MEMBER_REGIONAL_BLOB_BYTES = 128 * 1024;
const MAX_MEMBER_REGIONAL_BLOBS_TOTAL_BYTES = 2 * 1024 * 1024;
const MAX_ARTIFACT_BYTES = 256 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_ZIP_EXPANDED_BYTES = 512 * 1024 * 1024;

const FORBIDDEN_PATH_PATTERNS = [
  /(^|\/)apps\/(web|worker)(\/|$)/u,
  /(^|\/)docs(\/|$)/u,
  /(^|\/)knowledge(\/|$)/u,
  /(^|\/)migrations(\/|$)/u,
  /(^|\/)packages\/(ai|db|document-processing|dropbox|regex-ontology|retrieval)(\/|$)/u,
  /(^|\/)tests?(\/|$)/u,
];
const SERVERLESS_NATIVE_PATH_PATTERNS = [
  /(?:^|\/)(?:@img\+|@img\/)sharp-(?:libvips-)?darwin-/iu,
  /\.(?:dylib|node|so(?:\.[0-9]+)*)$/iu,
];
const FORBIDDEN_TEXT = [
  "/private/tmp/",
  "/private/var/",
  "Library/Mobile Documents/",
  "apps/web/",
  "apps/worker/",
  "packages/db/",
  "packages/ai/",
  "packages/dropbox/",
  "packages/document-processing/",
  "packages/regex-ontology/",
  "packages/retrieval/",
  "@agng/db",
  "@agng/ai",
  "@agng/dropbox",
  "@agng/document-processing",
  "@agng/regex-ontology",
  "@agng/retrieval",
  "knowledge/regex",
  "agng-seed-corpus-terminology-v1",
  "Corpus-17",
  "Corpus-18",
  "OPENAI_API_KEY",
  "DROPBOX_APP_SECRET",
  "DROPBOX_REFRESH_TOKEN",
  "TOKEN_ENCRYPTION_KEY",
  "AUTH_SECRET",
  "REDIS_URL",
  "NORMALIZED_STORAGE_DIR",
  "owner@agng.local",
];
const SECRET_SHAPES = [
  /\bsb_secret_[A-Za-z0-9_-]{16,}\b/u,
  /\bsk-[A-Za-z0-9_-]{20,}\b/u,
  /\bsl\.[A-Za-z0-9_-]{30,}\b/u,
  /postgres(?:ql)?:\/\/[^\s/:]+:[^\s@]+@/u,
  /-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----/u,
];
const LOCAL_PATH_SHAPES = [
  /\/Users\//u,
  /\\\/Users\\\//u,
  /\/private\/(?:tmp|var)\//iu,
  /[A-Za-z]:\\+users\\/iu,
];
const VENDOR_LOCAL_PATH_EXCEPTIONS = [
  {
    bytes: 21_454,
    path: /^node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/server\/patch-error-inspect\.js$/u,
    sha256: "a7c3d3531f3aa2c9a21bb0f70da15be84bb7a0129953f0809e5f468769b58cd0",
  },
  {
    bytes: 1_540_183,
    path: /^node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/compiled\/babel-packages\/packages-bundle\.js$/u,
    sha256: "0172a9790b63ccdddf912ff16c0b50c5853112102495af1f6f4173cde7e0ad5f",
  },
  {
    bytes: 25_463,
    path: /^node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/next-devtools\/server\/launch-editor\.js$/u,
    sha256: "decb77c9fb0b872deebac6f5ccc86c4f3d98ef466cfbf97f33be15b5cee08802",
  },
];
const DARWIN_SHARP_REGULAR_FILES = [
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-darwin-arm64@0\.34\.5\/node_modules\/@img\/sharp-darwin-arm64\/LICENSE$/u,
    sha256: "73ba74dfaa520b49a401b5d21459a8523a146f3b7518a833eea5efa85130bf68",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-darwin-arm64@0\.34\.5\/node_modules\/@img\/sharp-darwin-arm64\/package\.json$/u,
    sha256: "58155bcbf12d3937751d3003794b6a54a64c973949be71ae036c9e2cfd993392",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-darwin-arm64@0\.34\.5\/node_modules\/@img\/sharp-darwin-arm64\/lib\/sharp-darwin-arm64\.node$/u,
    sha256: "05dba5ee40609b0ac94e14e591c515b3d9bd813ff5939625ff9a4bb78eb7c628",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-libvips-darwin-arm64@1\.2\.4\/node_modules\/@img\/sharp-libvips-darwin-arm64\/package\.json$/u,
    sha256: "36961cede2dd16bfac3ba20dbd340162e5f06ff0a4c766fb640a3aad2241940b",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-libvips-darwin-arm64@1\.2\.4\/node_modules\/@img\/sharp-libvips-darwin-arm64\/versions\.json$/u,
    sha256: "e823074bfa33ed7b1861b797dd3c60d7ef8c34cd2faa9a7d22ec32dd6d6ad8ad",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-libvips-darwin-arm64@1\.2\.4\/node_modules\/@img\/sharp-libvips-darwin-arm64\/lib\/index\.js$/u,
    sha256: "516a08c06660cddb50d5f30ccac29a0514b05724956a11e8a7e6b799f2e1ab72",
  },
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-libvips-darwin-arm64@1\.2\.4\/node_modules\/@img\/sharp-libvips-darwin-arm64\/lib\/libvips-cpp\.8\.17\.3\.dylib$/u,
    sha256: "ad39fe2d407fca7532326eb819af010725a1df9187ef26a6d4aba629b71f173d",
  },
];
const DARWIN_SHARP_SYMLINKS = [
  {
    path: /^node_modules\/\.pnpm\/@img\+sharp-darwin-arm64@0\.34\.5\/node_modules\/@img\/sharp-libvips-darwin-arm64$/u,
    target:
      "../../../@img+sharp-libvips-darwin-arm64@1.2.4/node_modules/@img/sharp-libvips-darwin-arm64",
  },
  {
    path: /^node_modules\/\.pnpm\/sharp@0\.34\.5\/node_modules\/@img\/sharp-darwin-arm64$/u,
    target: "../../../@img+sharp-darwin-arm64@0.34.5/node_modules/@img/sharp-darwin-arm64",
  },
  {
    path: /^node_modules\/\.pnpm\/sharp@0\.34\.5\/node_modules\/@img\/sharp-libvips-darwin-arm64$/u,
    target:
      "../../../@img+sharp-libvips-darwin-arm64@1.2.4/node_modules/@img/sharp-libvips-darwin-arm64",
  },
];
const DARWIN_SHARP_EXCLUSION_COUNT =
  DARWIN_SHARP_REGULAR_FILES.length + DARWIN_SHARP_SYMLINKS.length;
const SENSITIVE_ENVIRONMENT_NAME =
  /(?:^|_)(?:AUTH_SECRET|DATABASE_URL|DROPBOX_APP_SECRET|DROPBOX_REFRESH_TOKEN|ENCRYPTION_KEY|NETLIFY_API_TOKEN|NETLIFY_AUTH_TOKEN|OPENAI_API_KEY|PASSWORD|PRIVATE_KEY|REDIS_URL|SECRET_KEY|TOKEN_ENCRYPTION_KEY)(?:_|$)/u;
const EXACT_SENSITIVE_ENVIRONMENT_NAMES = new Set([
  "AGNG_ARTIFACT_GUARD_UPLOAD_NONCE",
  "AGNG_NETLIFY_GUARD_NONCE",
  "NETLIFY_BLOBS_CONTEXT",
  "NETLIFY_SKEW_PROTECTION_TOKEN",
  "NEXT_DEPLOYMENT_ID",
]);
const TYPED_LOCAL_CONFIG_PATHS = new Set([
  "build.base",
  "build.edge_functions",
  "build.functions",
  "build.publish",
  "database.directory",
  "database.migrations",
  "edgeFunctionsDirectory",
  "functionsDirectory",
  "packagePath",
]);
const TYPED_ROUTE_CONFIG_PATHS = [
  /^(?:uploadConfig\.)?headers\.[0-9]+\.for$/u,
  /^(?:uploadConfig\.)?redirects\.[0-9]+\.(?:from|to)$/u,
  /^(?:deployBody\.functions_config|fnConfig)\.[^.]+\.(?:routes|excluded_routes)\.[0-9]+\.(?:literal|pattern)$/u,
];

export class ArtifactGuardError extends Error {
  constructor(code) {
    super(code);
    this.name = "ArtifactGuardError";
    this.code = code;
  }
}

function fail(code) {
  throw new ArtifactGuardError(code);
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function hasServerlessIncompatibleBinaryMagic(bytes) {
  if (bytes.byteLength < 4) return false;
  const magic = bytes.subarray(0, 4).toString("hex");
  return new Set([
    "7f454c46", // ELF: local manual deploys must remain native-free and platform-neutral.
    "cafebabe",
    "cefaedfe",
    "cffaedfe",
    "feedface",
    "feedfacf",
  ]).has(magic);
}

function isApprovedPinnedVendorLocalPath(bytes, artifactPath) {
  if (typeof artifactPath !== "string") return false;
  const digest = sha256(bytes);
  return VENDOR_LOCAL_PATH_EXCEPTIONS.some(
    (exception) =>
      exception.path.test(artifactPath) &&
      exception.bytes === bytes.byteLength &&
      exception.sha256 === digest,
  );
}

function parseJson(bytes, code) {
  try {
    return JSON.parse(Buffer.isBuffer(bytes) ? bytes.toString("utf8") : bytes);
  } catch {
    fail(code);
  }
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isWithin(parent, candidate) {
  const path = relative(parent, candidate);
  return path === "" || (path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path));
}

function repositoryRelative(repositoryRoot, path) {
  const absolute = resolve(path);
  if (!isWithin(repositoryRoot, absolute)) fail("artifact-root-escaped-repository");
  return relative(repositoryRoot, absolute).split(sep).join("/") || ".";
}

function canonicalRelativePath(value) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.includes("\\") ||
    value.startsWith("/") ||
    value.startsWith("//") ||
    /^[A-Za-z]:/u.test(value) ||
    hasControlCharacters(value)
  ) {
    fail("unsafe-artifact-path");
  }
  const segments = value.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    fail("unsafe-artifact-path");
  }
  const normalized = posix.normalize(value);
  if (normalized !== value || normalized.normalize("NFC") !== normalized) {
    fail("noncanonical-artifact-path");
  }
  return normalized;
}

function archiveCollisionKey(value) {
  return value.normalize("NFKC").toLowerCase();
}

function hasControlCharacters(value) {
  return [...value].some((character) => {
    const codePoint = character.codePointAt(0);
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}

function forbiddenRuntimeArtifactPath(value) {
  const framed = `/${value}/`;
  for (const workspaceRoot of BOUNDED_SERVERLESS_RUNTIME_POLICY.forbiddenWorkspaceRoots) {
    if (framed.includes(`/${workspaceRoot}/`)) return workspaceRoot;
  }
  for (const packageName of BOUNDED_SERVERLESS_RUNTIME_POLICY.forbiddenPackageNames) {
    if (framed.includes(`/node_modules/${packageName}/`)) return packageName;
    const pnpmName = packageName.replace("/", "+");
    if (framed.includes(`/node_modules/.pnpm/${pnpmName}@`)) return packageName;
  }
  return undefined;
}

export function assertSafeArtifactPath(value) {
  const normalized = canonicalRelativePath(value);
  if (normalized.toLowerCase().endsWith(".map")) fail("source-map-forbidden");
  if (SERVERLESS_NATIVE_PATH_PATTERNS.some((pattern) => pattern.test(normalized))) {
    fail("serverless-native-path-forbidden");
  }
  if (FORBIDDEN_PATH_PATTERNS.some((pattern) => pattern.test(normalized))) {
    fail("owner-authority-path-forbidden");
  }
  if (forbiddenRuntimeArtifactPath(normalized) !== undefined) {
    fail("persistent-workload-artifact-path-forbidden");
  }
  return normalized;
}

function sensitiveValues(environment) {
  const values = [];
  for (const [name, value] of Object.entries(environment)) {
    if (
      name.startsWith("NEXT_PUBLIC_") ||
      (!SENSITIVE_ENVIRONMENT_NAME.test(name) && !EXACT_SENSITIVE_ENVIRONMENT_NAMES.has(name)) ||
      value === undefined ||
      value === ""
    ) {
      continue;
    }
    const bytes = Buffer.from(value, "utf8");
    if (bytes.byteLength < 8) fail("sensitive-environment-value-too-short");
    if (!values.some((candidate) => candidate.equals(bytes))) values.push(bytes);
  }
  return values;
}

export function assertSafeArtifactBytes(bytes, exactSensitiveValues = [], artifactPath) {
  if (!Buffer.isBuffer(bytes)) fail("artifact-bytes-invalid");
  if (bytes.byteLength > MAX_ARTIFACT_BYTES) fail("artifact-file-too-large");
  if (hasServerlessIncompatibleBinaryMagic(bytes)) {
    fail("serverless-native-binary-forbidden");
  }
  if (exactSensitiveValues.some((value) => bytes.includes(value))) {
    fail("sensitive-environment-value-in-artifact");
  }
  const text = bytes.toString("utf8");
  if (FORBIDDEN_TEXT.some((value) => text.includes(value))) {
    fail("forbidden-owner-or-local-content");
  }
  if (SECRET_SHAPES.some((pattern) => pattern.test(text))) fail("secret-shaped-content");
  if (
    LOCAL_PATH_SHAPES.some((pattern) => pattern.test(text)) &&
    !isApprovedPinnedVendorLocalPath(bytes, artifactPath)
  ) {
    fail("local-path-content");
  }
}

function listFiles(root, { allowMissing = false } = {}) {
  if (!existsSync(root)) {
    if (allowMissing) return [];
    fail("required-artifact-root-missing");
  }
  const rootStat = lstatSync(root);
  if (rootStat.isSymbolicLink()) fail("filesystem-symlink-forbidden");
  if (rootStat.isFile()) return [root];
  if (!rootStat.isDirectory()) fail("unsupported-filesystem-node");

  const files = [];
  const visit = (directory) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isSymbolicLink()) fail("filesystem-symlink-forbidden");
      if (entry.isDirectory()) visit(path);
      else if (entry.isFile()) files.push(path);
      else fail("unsupported-filesystem-node");
    }
  };
  visit(root);
  return files.sort();
}

function assertEmptyAuthority(path) {
  if (listFiles(path, { allowMissing: true }).length !== 0) {
    fail("unexpected-post-build-authority");
  }
}

function decodeZipName(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("zip-entry-name-invalid-utf8");
  }
}

let crcTable;
function crc32(bytes) {
  if (crcTable === undefined) {
    crcTable = Array.from({ length: 256 }, (_, index) => {
      let value = index;
      for (let bit = 0; bit < 8; bit += 1) {
        value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
      }
      return value >>> 0;
    });
  }
  let result = 0xffffffff;
  for (const byte of bytes) result = crcTable[(result ^ byte) & 0xff] ^ (result >>> 8);
  return (result ^ 0xffffffff) >>> 0;
}

function findEndOfCentralDirectory(bytes) {
  const minimum = Math.max(0, bytes.byteLength - 65_557);
  for (let offset = bytes.byteLength - 22; offset >= minimum; offset -= 1) {
    if (bytes.readUInt32LE(offset) === 0x06054b50) return offset;
  }
  fail("zip-central-directory-missing");
}

function extractZipEntry(archive, entry) {
  const offset = entry.localHeaderOffset;
  if (offset + 30 > archive.byteLength || archive.readUInt32LE(offset) !== 0x04034b50) {
    fail("zip-local-header-invalid");
  }
  const flags = archive.readUInt16LE(offset + 6);
  const method = archive.readUInt16LE(offset + 8);
  const localCrc = archive.readUInt32LE(offset + 14);
  const localCompressedSize = archive.readUInt32LE(offset + 18);
  const localUncompressedSize = archive.readUInt32LE(offset + 22);
  const nameLength = archive.readUInt16LE(offset + 26);
  const extraLength = archive.readUInt16LE(offset + 28);
  const localName = archive.subarray(offset + 30, offset + 30 + nameLength);
  const start = offset + 30 + nameLength + extraLength;
  const end = start + entry.compressedSize;
  if (
    flags !== entry.flags ||
    method !== entry.method ||
    !localName.equals(entry.rawName) ||
    end > entry.centralOffset ||
    ((flags & 0x08) === 0 &&
      (localCrc !== entry.crc ||
        localCompressedSize !== entry.compressedSize ||
        localUncompressedSize !== entry.uncompressedSize))
  ) {
    fail("zip-local-header-mismatch");
  }
  const compressed = archive.subarray(start, end);
  let result;
  try {
    if (method === 0) result = Buffer.from(compressed);
    else if (method === 8)
      result = inflateRawSync(compressed, { maxOutputLength: MAX_ZIP_ENTRY_BYTES });
    else fail("zip-compression-method-forbidden");
  } catch (error) {
    if (error instanceof ArtifactGuardError) throw error;
    fail("zip-entry-decompression-failed");
  }
  if (
    result.byteLength !== entry.uncompressedSize ||
    result.byteLength > MAX_ZIP_ENTRY_BYTES ||
    crc32(result) !== entry.crc
  ) {
    fail("zip-entry-integrity-invalid");
  }
  return result;
}

function inspectFunctionZipEntries(bytes, exactSensitiveValues = []) {
  if (!Buffer.isBuffer(bytes) || bytes.byteLength < 22) fail("function-zip-invalid");
  const eocd = findEndOfCentralDirectory(bytes);
  const disk = bytes.readUInt16LE(eocd + 4);
  const centralDisk = bytes.readUInt16LE(eocd + 6);
  const diskEntries = bytes.readUInt16LE(eocd + 8);
  const totalEntries = bytes.readUInt16LE(eocd + 10);
  const centralSize = bytes.readUInt32LE(eocd + 12);
  const centralOffset = bytes.readUInt32LE(eocd + 16);
  const commentLength = bytes.readUInt16LE(eocd + 20);
  if (
    disk !== 0 ||
    centralDisk !== 0 ||
    diskEntries !== totalEntries ||
    totalEntries === 0 ||
    centralOffset === 0xffffffff ||
    centralSize === 0xffffffff ||
    eocd + 22 + commentLength !== bytes.byteLength ||
    centralOffset + centralSize !== eocd
  ) {
    fail("zip-layout-forbidden");
  }

  const entries = [];
  const canonicalNames = new Set();
  let offset = centralOffset;
  let expandedBytes = 0;
  for (let index = 0; index < totalEntries; index += 1) {
    if (offset + 46 > eocd || bytes.readUInt32LE(offset) !== 0x02014b50) {
      fail("zip-central-entry-invalid");
    }
    const flags = bytes.readUInt16LE(offset + 8);
    const method = bytes.readUInt16LE(offset + 10);
    const crc = bytes.readUInt32LE(offset + 16);
    const compressedSize = bytes.readUInt32LE(offset + 20);
    const uncompressedSize = bytes.readUInt32LE(offset + 24);
    const nameLength = bytes.readUInt16LE(offset + 28);
    const extraLength = bytes.readUInt16LE(offset + 30);
    const entryCommentLength = bytes.readUInt16LE(offset + 32);
    const externalAttributes = bytes.readUInt32LE(offset + 38);
    const localHeaderOffset = bytes.readUInt32LE(offset + 42);
    const nextOffset = offset + 46 + nameLength + extraLength + entryCommentLength;
    if (
      nextOffset > eocd ||
      (flags & 1) !== 0 ||
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      fail("zip-entry-layout-forbidden");
    }
    const rawName = Buffer.from(bytes.subarray(offset + 46, offset + 46 + nameLength));
    if ((flags & 0x800) === 0 && rawName.some((byte) => byte > 0x7f)) {
      fail("zip-entry-name-encoding-forbidden");
    }
    const decodedName = decodeZipName(rawName);
    const directory = decodedName.endsWith("/");
    const name = assertSafeArtifactPath(directory ? decodedName.slice(0, -1) : decodedName);
    if (name === "___netlify-telemetry.mjs") fail("zip-instrumentation-loader-forbidden");
    const collisionKey = archiveCollisionKey(name);
    if (canonicalNames.has(collisionKey)) fail("zip-entry-name-collision");
    canonicalNames.add(collisionKey);
    const unixMode = externalAttributes >>> 16;
    const fileType = unixMode & 0o170000;
    const symlink = fileType === 0o120000;
    if (directory && fileType !== 0 && fileType !== 0o040000) fail("zip-directory-mode-invalid");
    if (!directory && fileType !== 0 && fileType !== 0o100000 && !symlink) {
      fail("zip-entry-mode-forbidden");
    }
    expandedBytes += uncompressedSize;
    if (expandedBytes > MAX_ZIP_EXPANDED_BYTES) fail("zip-expanded-size-forbidden");
    entries.push({
      compressedSize,
      centralOffset,
      crc,
      directory,
      flags,
      localHeaderOffset,
      method,
      mode: unixMode & 0o777,
      name,
      rawName,
      symlink,
      uncompressedSize,
    });
    offset = nextOffset;
  }
  if (offset !== eocd) fail("zip-central-directory-size-mismatch");

  const entryByName = new Map(entries.map((entry) => [entry.name, entry]));
  const entryByCollisionName = new Map(
    entries.map((entry) => [archiveCollisionKey(entry.name), entry]),
  );
  const nonDirectoryAncestor = (name) => {
    const segments = archiveCollisionKey(name).split("/");
    for (let length = 1; length < segments.length; length += 1) {
      const ancestor = entryByCollisionName.get(segments.slice(0, length).join("/"));
      if (ancestor !== undefined && !ancestor.directory) return ancestor;
    }
    return undefined;
  };
  for (const entry of entries) {
    const ancestor = nonDirectoryAncestor(entry.name);
    if (ancestor?.symlink) fail("zip-entry-through-symlink-forbidden");
    if (ancestor !== undefined) fail("zip-entry-through-file-forbidden");
  }

  const directorySymlinkTargets = new Map();
  const localRegions = [];
  for (const entry of entries) {
    const content = extractZipEntry(bytes, entry);
    entry.contentBytes = content.byteLength;
    entry.contentSha256 = sha256(content);
    const localNameLength = bytes.readUInt16LE(entry.localHeaderOffset + 26);
    const localExtraLength = bytes.readUInt16LE(entry.localHeaderOffset + 28);
    const region = {
      end: entry.localHeaderOffset + 30 + localNameLength + localExtraLength + entry.compressedSize,
      start: entry.localHeaderOffset,
    };
    if (
      localRegions.some((candidate) => region.start < candidate.end && candidate.start < region.end)
    ) {
      fail("zip-local-entry-overlap");
    }
    localRegions.push(region);
    if (entry.directory) {
      if (content.byteLength !== 0) fail("zip-directory-content-forbidden");
      continue;
    }
    assertSafeArtifactBytes(content, exactSensitiveValues, entry.name);
    if (!entry.symlink) continue;
    const target = decodeZipName(content);
    if (
      target.length === 0 ||
      target.includes("\\") ||
      target.startsWith("/") ||
      /^[A-Za-z]:/u.test(target) ||
      hasControlCharacters(target)
    ) {
      fail("zip-symlink-target-forbidden");
    }
    const resolvedTarget = posix.normalize(posix.join(posix.dirname(entry.name), target));
    if (resolvedTarget === ".." || resolvedTarget.startsWith("../")) {
      fail("zip-symlink-target-escaped");
    }
    const targetEntry = entryByName.get(resolvedTarget);
    const collisionTarget = entryByCollisionName.get(archiveCollisionKey(resolvedTarget));
    const targetAncestor = nonDirectoryAncestor(resolvedTarget);
    // ZIPs produced from pnpm workspaces represent directory symlinks without
    // an explicit directory entry. Require another archived descendant to
    // prove that the internal directory will exist after extraction.
    const implicitDirectoryTarget = entries.some(
      (candidate) =>
        candidate.name !== entry.name && candidate.name.startsWith(`${resolvedTarget}/`),
    );
    const entryKey = archiveCollisionKey(entry.name);
    const targetKey = archiveCollisionKey(resolvedTarget);
    if (
      targetEntry?.symlink ||
      (collisionTarget !== undefined && collisionTarget.name !== resolvedTarget) ||
      targetAncestor !== undefined ||
      (targetEntry === undefined && !implicitDirectoryTarget) ||
      entryKey === targetKey ||
      entryKey.startsWith(`${targetKey}/`)
    ) {
      fail("zip-symlink-target-untrusted");
    }
    if (targetEntry?.directory || (targetEntry === undefined && implicitDirectoryTarget)) {
      directorySymlinkTargets.set(entry.name, resolvedTarget);
    }
  }

  const visiting = new Set();
  const visited = new Set();
  const visitDirectorySymlink = (name) => {
    if (visiting.has(name)) fail("zip-symlink-cycle-forbidden");
    if (visited.has(name)) return;
    visiting.add(name);
    const targetKey = archiveCollisionKey(directorySymlinkTargets.get(name));
    for (const candidate of directorySymlinkTargets.keys()) {
      if (archiveCollisionKey(candidate).startsWith(`${targetKey}/`)) {
        visitDirectorySymlink(candidate);
      }
    }
    visiting.delete(name);
    visited.add(name);
  };
  for (const name of directorySymlinkTargets.keys()) {
    visitDirectorySymlink(name);
  }
  return entries;
}

export function inspectFunctionZip(bytes, exactSensitiveValues = []) {
  return inspectFunctionZipEntries(bytes, exactSensitiveValues).map(({ name }) => name);
}

function validateDeployManifest(repositoryRoot, unitId) {
  if (!DEPLOY_UNIT_IDS.has(unitId)) fail("deploy-unit-invalid");
  const manifestPath = resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json");
  const manifest = parseJson(readFileSync(manifestPath), "deploy-unit-manifest-invalid-json");
  if (
    !isPlainObject(manifest) ||
    manifest.schemaVersion !== "agng-netlify-deploy-units-v2" ||
    !exactObjectKeys(manifest, ["schemaVersion", "runtimePolicy", "deployUnits"]) ||
    !exactJsonStructure(manifest.runtimePolicy, BOUNDED_SERVERLESS_RUNTIME_POLICY) ||
    !Array.isArray(manifest.deployUnits)
  ) {
    fail("deploy-unit-manifest-invalid");
  }
  const unit = manifest.deployUnits.find((candidate) => candidate?.id === unitId);
  if (
    !isPlainObject(unit) ||
    !exactObjectKeys(unit, [
      "id",
      "configFile",
      "functionsDirectory",
      "identity",
      "runtimeClass",
      "entrypoints",
      "entrypointClasses",
      "requiredEnvironment",
    ]) ||
    typeof unit.functionsDirectory !== "string" ||
    unit.runtimeClass !==
      (unitId === "member" ? "member-serverless" : "function-only-serverless") ||
    !isPlainObject(unit.entrypointClasses) ||
    !Array.isArray(unit.entrypoints) ||
    unit.entrypoints.length === 0 ||
    unit.entrypoints.some(
      (entrypoint) =>
        typeof entrypoint !== "string" ||
        !/^[a-z0-9-]+\.ts$/u.test(entrypoint) ||
        basename(entrypoint) !== entrypoint,
    )
  ) {
    fail("deploy-unit-definition-invalid");
  }
  if (
    JSON.stringify(Object.keys(unit.entrypointClasses)) !== JSON.stringify(unit.entrypoints) ||
    Object.values(unit.entrypointClasses).some(
      (entrypointClass) => !BOUNDED_ENTRYPOINT_CLASSES.has(entrypointClass),
    )
  ) {
    fail("deploy-unit-runtime-policy-invalid");
  }
  const functionsDirectory = resolve(repositoryRoot, unit.functionsDirectory);
  if (!isWithin(repositoryRoot, functionsDirectory)) fail("function-source-authority-escaped");
  return { ...unit, functionsDirectory };
}

function exactJsonStructure(actual, expected) {
  if (Array.isArray(expected)) {
    return (
      Array.isArray(actual) &&
      actual.length === expected.length &&
      expected.every((value, index) => exactJsonStructure(actual[index], value))
    );
  }
  if (isPlainObject(expected)) {
    if (!isPlainObject(actual)) return false;
    const expectedKeys = Object.keys(expected).sort();
    const actualKeys = Object.keys(actual).sort();
    return (
      JSON.stringify(actualKeys) === JSON.stringify(expectedKeys) &&
      expectedKeys.every((key) => exactJsonStructure(actual[key], expected[key]))
    );
  }
  return actual === expected;
}

function validateFunctionManifestCapabilities(entry, expected) {
  if (!isPlainObject(expected)) fail("function-manifest-metadata-mismatch");
  for (const field of FUNCTION_MANIFEST_CAPABILITY_FIELDS) {
    const expectedPresent = Object.hasOwn(expected, field);
    if (
      Object.hasOwn(entry, field) !== expectedPresent ||
      (expectedPresent && !exactJsonStructure(entry[field], expected[field]))
    ) {
      fail("function-manifest-metadata-mismatch");
    }
  }
}

function compareCanonicalPaths(left, right) {
  return Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
}

function forbiddenBundleInput(repositoryRoot, path) {
  for (const workspaceRoot of BOUNDED_SERVERLESS_RUNTIME_POLICY.forbiddenWorkspaceRoots) {
    if (isWithin(resolve(repositoryRoot, workspaceRoot), path)) return workspaceRoot;
  }
  const normalized = `/${repositoryRelative(repositoryRoot, path)}/`;
  for (const packageName of BOUNDED_SERVERLESS_RUNTIME_POLICY.forbiddenPackageNames) {
    if (normalized.includes(`/node_modules/${packageName}/`)) return packageName;
    const pnpmName = packageName.replace("/", "+");
    if (normalized.includes(`/node_modules/.pnpm/${pnpmName}@`)) return packageName;
  }
  return undefined;
}

function validateFunctionBundleInputs(entry, context) {
  if (
    Object.hasOwn(entry, "agngBundleInputsSha256") ||
    Object.keys(entry).some(
      (key) => key.startsWith("agngBundleInputs") && key !== "agngBundleInputs",
    ) ||
    !Object.hasOwn(entry, "agngBundleInputs") ||
    !Array.isArray(entry.agngBundleInputs) ||
    entry.agngBundleInputs.length === 0 ||
    entry.agngBundleInputs.length > 100_000
  ) {
    fail("function-bundle-inputs-missing-or-invalid");
  }
  const canonicalInputs = [];
  for (const input of entry.agngBundleInputs) {
    if (
      typeof input !== "string" ||
      input.length === 0 ||
      input.length > 8_192 ||
      input.includes("\\") ||
      hasControlCharacters(input)
    ) {
      fail("function-bundle-input-invalid");
    }
    const lexicalPath = isAbsolute(input) ? resolve(input) : resolve(context.repositoryRoot, input);
    if (!isWithin(context.repositoryRoot, lexicalPath)) {
      fail("function-bundle-input-outside-repository");
    }
    if (!existsSync(lexicalPath)) fail("function-bundle-input-missing");
    let canonicalPath;
    try {
      canonicalPath = realpathSync(lexicalPath);
    } catch {
      fail("function-bundle-input-realpath-invalid");
    }
    if (!isWithin(context.repositoryRoot, canonicalPath)) {
      fail("function-bundle-input-symlink-escape");
    }
    let canonicalStat;
    try {
      canonicalStat = statSync(canonicalPath);
    } catch {
      fail("function-bundle-input-stat-invalid");
    }
    if (!canonicalStat.isFile()) fail("function-bundle-input-not-regular-file");
    for (const candidate of [lexicalPath, canonicalPath]) {
      if (forbiddenBundleInput(context.repositoryRoot, candidate) !== undefined) {
        fail("function-bundle-input-persistent-workload-forbidden");
      }
    }
    const repositoryPath = repositoryRelative(context.repositoryRoot, canonicalPath);
    if (repositoryPath.normalize("NFC") !== repositoryPath) {
      fail("function-bundle-input-path-noncanonical");
    }
    canonicalInputs.push(repositoryPath);
  }
  canonicalInputs.sort(compareCanonicalPaths);
  if (new Set(canonicalInputs).size !== canonicalInputs.length) {
    fail("function-bundle-input-duplicate");
  }
  if (context.userNames.has(entry.name)) {
    const expectedEntrypoint = repositoryRelative(
      context.repositoryRoot,
      realpathSync(resolve(context.unit.functionsDirectory, `${entry.name}.ts`)),
    );
    if (!canonicalInputs.includes(expectedEntrypoint)) {
      fail("function-bundle-input-entrypoint-missing");
    }
  }
  return sha256(Buffer.from(JSON.stringify(canonicalInputs), "utf8"));
}

function validateFunctionEntry(entry, context) {
  if (
    !isPlainObject(entry) ||
    typeof entry.name !== "string" ||
    typeof entry.mainFile !== "string" ||
    typeof entry.path !== "string"
  ) {
    fail("function-manifest-entry-invalid");
  }
  const expectedArchive = resolve(context.functionsDist, `${entry.name}.zip`);
  if (!existsSync(entry.path) || realpathSync(entry.path) !== realpathSync(expectedArchive)) {
    fail("function-archive-authority-invalid");
  }
  if (context.userNames.has(entry.name)) {
    const expectedSource = resolve(context.unit.functionsDirectory, `${entry.name}.ts`);
    if (
      !existsSync(entry.mainFile) ||
      realpathSync(entry.mainFile) !== realpathSync(expectedSource)
    ) {
      fail("user-function-source-authority-invalid");
    }
    const unitCapabilities = USER_FUNCTION_MANIFEST_CAPABILITIES[context.unit.id];
    const expectedCapabilities = Object.hasOwn(unitCapabilities ?? {}, entry.name)
      ? unitCapabilities[entry.name]
      : undefined;
    validateFunctionManifestCapabilities(entry, expectedCapabilities);
    return;
  }
  if (
    context.unit.id !== "member" ||
    entry.name !== NEXT_INTERNAL_FUNCTION.name ||
    entry.generator !== NEXT_INTERNAL_FUNCTION.generator ||
    entry.displayName !== NEXT_INTERNAL_FUNCTION.displayName
  ) {
    fail("unexpected-internal-function");
  }
  const internalRoot = resolve(
    context.outputRoot,
    "functions-internal",
    NEXT_INTERNAL_FUNCTION.name,
  );
  if (
    !existsSync(entry.mainFile) ||
    !isWithin(realpathSync(internalRoot), realpathSync(entry.mainFile))
  ) {
    fail("next-internal-function-source-authority-invalid");
  }
  validateFunctionManifestCapabilities(entry, NEXT_INTERNAL_FUNCTION.capabilities);
}

function writeJsonAtomically(path, value, mode) {
  if (existsSync(path) && lstatSync(path).isSymbolicLink()) {
    fail("atomic-json-target-symlink-forbidden");
  }
  const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, `${JSON.stringify(value)}\n`, { flag: "wx", mode });
    chmodSync(temporary, mode);
    renameSync(temporary, path);
    chmodSync(path, mode);
  } finally {
    if (existsSync(temporary)) unlinkSync(temporary);
  }
}

function validateAndRefreshFunctionManifest(context, now) {
  const manifestPath = resolve(context.functionsDist, "manifest.json");
  const manifest = parseJson(readFileSync(manifestPath), "function-manifest-invalid-json");
  if (!isPlainObject(manifest) || !Array.isArray(manifest.functions)) {
    fail("function-manifest-invalid");
  }
  const userNames = new Set(
    context.unit.entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, "")),
  );
  const expectedNames = [
    ...userNames,
    ...(context.unit.id === "member" ? [NEXT_INTERNAL_FUNCTION.name] : []),
  ].sort();
  const actualNames = manifest.functions.map((entry) => entry?.name).sort();
  if (
    new Set(actualNames).size !== actualNames.length ||
    JSON.stringify(actualNames) !== JSON.stringify(expectedNames)
  ) {
    fail("function-manifest-capability-mismatch");
  }
  const checkedContext = { ...context, userNames };
  const checkedFunctions = manifest.functions.map((entry) => {
    validateFunctionEntry(entry, checkedContext);
    const agngBundleInputsSha256 = validateFunctionBundleInputs(entry, checkedContext);
    const sanitizedEntry = { ...entry };
    delete sanitizedEntry.agngBundleInputs;
    return { ...sanitizedEntry, agngBundleInputsSha256 };
  });
  const expectedFiles = new Set(["manifest.json", ...expectedNames.map((name) => `${name}.zip`)]);
  const actualFiles = listFiles(context.functionsDist).map((path) => basename(path));
  if (
    actualFiles.length !== expectedFiles.size ||
    actualFiles.some((name) => !expectedFiles.has(name))
  ) {
    fail("function-dist-file-set-mismatch");
  }
  const bundleInputAttestation = checkedFunctions
    .map(({ agngBundleInputsSha256, name }) => ({ agngBundleInputsSha256, name }))
    .sort((left, right) => compareCanonicalPaths(left.name, right.name));
  const functionBundleInputsSha256 = sha256(
    Buffer.from(JSON.stringify(bundleInputAttestation), "utf8"),
  );
  const refreshed = { ...manifest, functions: checkedFunctions, timestamp: now };
  writeJsonAtomically(manifestPath, refreshed, 0o600);
  return { functionBundleInputsSha256, manifest: refreshed, manifestPath };
}

function sanitizedManifestBytes(manifest) {
  return Buffer.from(
    `${JSON.stringify({
      ...manifest,
      functions: manifest.functions.map((entry) => ({
        ...entry,
        mainFile: `<validated-source:${entry.name}>`,
        path: `<validated-archive:${entry.name}>`,
      })),
    })}\n`,
    "utf8",
  );
}

function validateRouteConfigValue(value) {
  if (
    value.length === 0 ||
    value.length > 2048 ||
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("\\") ||
    hasControlCharacters(value) ||
    value.split(/[?#]/u, 1)[0].split("/").includes("..")
  ) {
    fail("netlify-route-config-invalid");
  }
  if (LOCAL_PATH_SHAPES.some((pattern) => pattern.test(value))) {
    fail("local-path-in-netlify-route-config");
  }
  assertSafeArtifactBytes(Buffer.from(value, "utf8"));
  return value;
}

function stableValue(value, keyPath = [], seen = new WeakSet(), repositoryRoot) {
  const joinedKey = keyPath.join(".");
  if (TYPED_ROUTE_CONFIG_PATHS.some((pattern) => pattern.test(joinedKey))) {
    if (typeof value !== "string") fail("netlify-route-config-invalid");
    return validateRouteConfigValue(value);
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value === "string") {
    if (isAbsolute(value)) {
      if (!TYPED_LOCAL_CONFIG_PATHS.has(joinedKey)) fail("untyped-local-config-path");
      const absolute = existsSync(value) ? realpathSync(value) : resolve(value);
      if (!isWithin(repositoryRoot, absolute)) fail("config-path-escaped-repository");
      return `<repository>/${repositoryRelative(repositoryRoot, absolute)}`;
    }
    if (LOCAL_PATH_SHAPES.some((pattern) => pattern.test(value))) {
      fail("local-path-in-netlify-config");
    }
    const key = keyPath.at(-1) ?? "";
    if (SENSITIVE_ENVIRONMENT_NAME.test(key)) return `<redacted:${key}>`;
    return value;
  }
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    if (seen.has(value)) fail("cyclic-netlify-config");
    seen.add(value);
    const result = value.map((entry, index) =>
      stableValue(entry, [...keyPath, String(index)], seen, repositoryRoot),
    );
    seen.delete(value);
    return result;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) fail("cyclic-netlify-config");
    seen.add(value);
    const result = {};
    for (const key of Object.keys(value).sort()) {
      const normalized = stableValue(value[key], [...keyPath, key], seen, repositoryRoot);
      if (normalized !== undefined) result[key] = normalized;
    }
    seen.delete(value);
    return result;
  }
  fail("unsupported-netlify-config-value");
}

function uploadConfigValue(value, keyPath, seen, repositoryRoot) {
  const joinedKey = keyPath.join(".");
  if (joinedKey === "build.environment" || joinedKey === "plugins") return undefined;
  if (TYPED_ROUTE_CONFIG_PATHS.some((pattern) => pattern.test(joinedKey))) {
    if (typeof value !== "string") fail("netlify-route-config-invalid");
    return validateRouteConfigValue(value);
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value === "string") {
    const key = keyPath.at(-1) ?? "";
    if (SENSITIVE_ENVIRONMENT_NAME.test(key)) fail("sensitive-netlify-upload-config");
    if (isAbsolute(value)) {
      if (!TYPED_LOCAL_CONFIG_PATHS.has(joinedKey)) fail("untyped-local-upload-config-path");
      const absolute = existsSync(value) ? realpathSync(value) : resolve(value);
      if (!isWithin(repositoryRoot, absolute)) fail("upload-config-path-escaped-repository");
      return repositoryRelative(repositoryRoot, absolute);
    }
    if (LOCAL_PATH_SHAPES.some((pattern) => pattern.test(value))) {
      fail("local-path-in-upload-config");
    }
    return value;
  }
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    if (seen.has(value)) fail("cyclic-netlify-upload-config");
    seen.add(value);
    const result = value.map((entry, index) =>
      uploadConfigValue(entry, [...keyPath, String(index)], seen, repositoryRoot),
    );
    seen.delete(value);
    return result;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) fail("cyclic-netlify-upload-config");
    seen.add(value);
    const result = {};
    for (const key of Object.keys(value).sort()) {
      const normalized = uploadConfigValue(value[key], [...keyPath, key], seen, repositoryRoot);
      if (normalized !== undefined) result[key] = normalized;
    }
    seen.delete(value);
    return result;
  }
  fail("unsupported-netlify-upload-config-value");
}

function liveProxyRepositoryRoot(environment) {
  if (!isLiveProxyMode(environment)) fail("live-proxy-mode-required");
  const modulePath = environment.AGNG_NETLIFY_GUARD_MODULE;
  if (typeof modulePath !== "string" || !isAbsolute(modulePath)) {
    fail("live-proxy-guard-module-path-invalid");
  }
  let checkedModule;
  try {
    checkedModule = realpathSync(modulePath);
  } catch {
    fail("live-proxy-guard-module-path-invalid");
  }
  if (
    checkedModule !== resolve(modulePath) ||
    !checkedModule.endsWith(
      `${sep}apps${sep}cloud-web${sep}netlify${sep}artifact-guard${sep}index.js`,
    )
  ) {
    fail("live-proxy-guard-module-path-invalid");
  }
  const repositoryRoot = resolve(dirname(checkedModule), "../../../..");
  if (realpathSync(repositoryRoot) !== repositoryRoot) {
    fail("live-proxy-repository-root-invalid");
  }
  return repositoryRoot;
}

function assertLiveProxyUnitAndSite(unitId, siteId) {
  if (unitId !== "member" || (siteId !== undefined && siteId !== LIVE_PROXY_MEMBER_SITE_ID)) {
    fail("live-proxy-member-site-binding-invalid");
  }
  return Object.freeze({ id: "member" });
}

function assertLiveProxyConfigInput(netlifyConfig, repositoryRoot) {
  if (!isPlainObject(netlifyConfig)) fail("live-proxy-upload-config-invalid");
  const headers = netlifyConfig.headers;
  const redirects = netlifyConfig.redirects;
  if (
    JSON.stringify(headers) !== JSON.stringify(LIVE_PROXY_EXPECTED_HEADERS) ||
    (!Array.isArray(redirects) && redirects !== undefined) ||
    (Array.isArray(redirects) && redirects.length !== 0)
  ) {
    fail("live-proxy-control-config-invalid");
  }
  for (const key of ["edge_functions", "plugins", "forms"]) {
    const value = netlifyConfig[key];
    if (value !== undefined && (!Array.isArray(value) || value.length !== 0)) {
      fail("live-proxy-config-authority-forbidden");
    }
  }
  if (
    netlifyConfig.database !== undefined &&
    (!isPlainObject(netlifyConfig.database) || Object.keys(netlifyConfig.database).length !== 0)
  ) {
    fail("live-proxy-config-authority-forbidden");
  }
  const build = netlifyConfig.build;
  if (!isPlainObject(build)) fail("live-proxy-build-config-invalid");
  const publish = build.publish;
  const expectedPublishDirectory = resolve(repositoryRoot, "publish");
  // Netlify keeps the trusted runner's `--dir` and `--functions` values in CLI options, so the
  // parsed raw config may omit all three directory fields. Any directory the raw config does
  // carry must agree with that source-bound command rather than introducing a second source.
  const functionsDirectory = netlifyConfig.functionsDirectory;
  const legacyFunctionsDirectory = build.functions;
  const absentFunctionsDirectory = resolve(repositoryRoot, ".absent-functions-by-contract");
  if (
    !existsSync(expectedPublishDirectory) ||
    realpathSync(expectedPublishDirectory) !== expectedPublishDirectory ||
    (publish !== undefined &&
      (typeof publish !== "string" ||
        !existsSync(publish) ||
        realpathSync(publish) !== expectedPublishDirectory)) ||
    existsSync(absentFunctionsDirectory) ||
    (functionsDirectory !== undefined &&
      (typeof functionsDirectory !== "string" ||
        resolve(functionsDirectory) !== absentFunctionsDirectory)) ||
    (legacyFunctionsDirectory !== undefined &&
      (typeof legacyFunctionsDirectory !== "string" ||
        resolve(legacyFunctionsDirectory) !== absentFunctionsDirectory))
  ) {
    fail("live-proxy-build-config-invalid");
  }
  const functionsConfig = netlifyConfig.functions;
  const inertDefaultFunctionsConfig =
    isPlainObject(functionsConfig) &&
    exactObjectKeys(functionsConfig, ["*"]) &&
    isPlainObject(functionsConfig["*"]) &&
    Object.keys(functionsConfig["*"]).length === 0;
  if (
    functionsConfig !== undefined &&
    !(
      (Array.isArray(functionsConfig) && functionsConfig.length === 0) ||
      (isPlainObject(functionsConfig) && Object.keys(functionsConfig).length === 0) ||
      inertDefaultFunctionsConfig
    )
  ) {
    fail("live-proxy-config-authority-forbidden");
  }
  const edgeFunctionsConfig = build.edge_functions;
  if (
    edgeFunctionsConfig !== undefined &&
    !(
      (Array.isArray(edgeFunctionsConfig) && edgeFunctionsConfig.length === 0) ||
      (isPlainObject(edgeFunctionsConfig) && Object.keys(edgeFunctionsConfig).length === 0)
    )
  ) {
    fail("live-proxy-config-authority-forbidden");
  }
  return Object.freeze({ headers: structuredClone(LIVE_PROXY_EXPECTED_HEADERS) });
}

export function sanitizeNetlifyConfigForUpload(
  netlifyConfig,
  { environment = process.env, repositoryRoot },
) {
  const checkedRepositoryRoot = realpathSync(repositoryRoot);
  if (!isPlainObject(netlifyConfig)) fail("netlify-upload-config-invalid");
  // A safe-baseline deploy intentionally discards every ambient/config-file authority. The
  // pre-upload boundary separately proves that the resulting serialized object is empty and that
  // the CLI omitted its otherwise automatic `.netlify/config.json` transport artifact.
  if (isSafeBaselineMode(environment)) return Object.freeze({});
  if (isLiveProxyMode(environment)) {
    return assertLiveProxyConfigInput(netlifyConfig, checkedRepositoryRoot);
  }
  return uploadConfigValue(netlifyConfig, [], new WeakSet(), checkedRepositoryRoot);
}

export const sanitizeNetlifyDeployConfig = sanitizeNetlifyConfigForUpload;

function uploadConfigAuthorityValue(netlifyConfig, options) {
  const sanitized = sanitizeNetlifyConfigForUpload(netlifyConfig, options);
  if (!isPlainObject(sanitized)) fail("netlify-upload-config-invalid");
  return sanitized;
}

function uploadConfigAuthoritySha256(netlifyConfig, options) {
  return sha256(
    Buffer.from(JSON.stringify(uploadConfigAuthorityValue(netlifyConfig, options)), "utf8"),
  );
}

function assertNormalizedConfigAuthority(netlifyConfig, context) {
  if (!isPlainObject(netlifyConfig) || !isPlainObject(netlifyConfig.build)) {
    fail("netlify-config-invalid");
  }
  const publish = netlifyConfig.build.publish;
  if (
    typeof publish !== "string" ||
    !existsSync(publish) ||
    realpathSync(publish) !== realpathSync(context.publishDir)
  ) {
    fail("publish-config-authority-mismatch");
  }
  const functionsDirectory = netlifyConfig.functionsDirectory;
  if (
    typeof functionsDirectory !== "string" ||
    !existsSync(functionsDirectory) ||
    realpathSync(functionsDirectory) !== realpathSync(context.unit.functionsDirectory)
  ) {
    fail("function-config-authority-mismatch");
  }
  const legacyFunctionsDirectory = netlifyConfig.build.functions;
  if (
    legacyFunctionsDirectory !== undefined &&
    (typeof legacyFunctionsDirectory !== "string" ||
      !existsSync(legacyFunctionsDirectory) ||
      realpathSync(legacyFunctionsDirectory) !== realpathSync(context.unit.functionsDirectory))
  ) {
    fail("build-function-config-authority-mismatch");
  }
  if (
    (Array.isArray(netlifyConfig.edge_functions) && netlifyConfig.edge_functions.length > 0) ||
    netlifyConfig.build.edge_functions !== undefined ||
    (isPlainObject(netlifyConfig.database) && Object.keys(netlifyConfig.database).length > 0)
  ) {
    fail("unexpected-netlify-config-authority");
  }
  return stableValue(netlifyConfig, [], new WeakSet(), context.repositoryRoot);
}

function assertLastConfiguredUserPlugin(configPath) {
  if (typeof configPath !== "string" || !existsSync(configPath)) {
    fail("netlify-config-path-missing");
  }
  const source = readFileSync(configPath, "utf8");
  const pluginHeaders = [...source.matchAll(/^\s*\[\[plugins\]\]\s*$/gmu)];
  const lastHeader = pluginHeaders.at(-1);
  const last =
    lastHeader?.index === undefined
      ? undefined
      : source.slice(lastHeader.index + lastHeader[0].length);
  const packageMatch = last?.match(/^\s*package\s*=\s*["']([^"']+)["']\s*$/mu);
  if (
    packageMatch === undefined ||
    !packageMatch[1].replaceAll("\\", "/").endsWith("apps/cloud-web/netlify/artifact-guard")
  ) {
    fail("artifact-guard-not-last-user-plugin");
  }
}

function exactObjectKeys(value, expected) {
  return (
    isPlainObject(value) &&
    JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort())
  );
}

function listSanitizableHandlerFiles(root) {
  const rootStat = lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || realpathSync(root) !== root) {
    fail("next-handler-root-invalid");
  }
  const files = [];
  const visit = (directory) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        visit(path);
        continue;
      }
      if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o022) !== 0) {
        fail("next-handler-node-invalid");
      }
      files.push({ mode: stat.mode & 0o777, path });
    }
  };
  visit(root);
  return files.sort((left, right) => left.path.localeCompare(right.path));
}

function readStableRegularFile(
  path,
  {
    afterRead,
    changedCode = "next-handler-file-changed-during-read",
    invalidCode = "next-handler-node-invalid",
  } = {},
) {
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch {
    fail(invalidCode);
  }
  let before;
  let beforeIdentity;
  let bytes;
  let after;
  let afterIdentity;
  let pathStat;
  let pathIdentity;
  try {
    before = fstatSync(descriptor);
    beforeIdentity = fstatSync(descriptor, { bigint: true });
    pathStat = lstatSync(path);
    pathIdentity = lstatSync(path, { bigint: true });
    if (
      !before.isFile() ||
      !pathStat.isFile() ||
      pathStat.isSymbolicLink() ||
      before.nlink !== 1 ||
      pathStat.nlink !== 1 ||
      (before.mode & 0o022) !== 0 ||
      before.dev !== pathStat.dev ||
      before.ino !== pathStat.ino ||
      beforeIdentity.dev !== pathIdentity.dev ||
      beforeIdentity.ino !== pathIdentity.ino ||
      beforeIdentity.mode !== pathIdentity.mode ||
      beforeIdentity.nlink !== pathIdentity.nlink ||
      beforeIdentity.size !== pathIdentity.size ||
      beforeIdentity.mtimeNs !== pathIdentity.mtimeNs ||
      beforeIdentity.ctimeNs !== pathIdentity.ctimeNs
    ) {
      fail(invalidCode);
    }
    bytes = readFileSync(descriptor);
    if (afterRead !== undefined) afterRead();
    after = fstatSync(descriptor);
    afterIdentity = fstatSync(descriptor, { bigint: true });
    pathStat = lstatSync(path);
    pathIdentity = lstatSync(path, { bigint: true });
  } finally {
    closeSync(descriptor);
  }
  if (
    before.dev !== after.dev ||
    before.ino !== after.ino ||
    before.mode !== after.mode ||
    before.nlink !== after.nlink ||
    before.size !== after.size ||
    beforeIdentity.dev !== afterIdentity.dev ||
    beforeIdentity.ino !== afterIdentity.ino ||
    beforeIdentity.mode !== afterIdentity.mode ||
    beforeIdentity.nlink !== afterIdentity.nlink ||
    beforeIdentity.size !== afterIdentity.size ||
    beforeIdentity.mtimeNs !== afterIdentity.mtimeNs ||
    beforeIdentity.ctimeNs !== afterIdentity.ctimeNs ||
    after.dev !== pathStat.dev ||
    after.ino !== pathStat.ino ||
    after.mode !== pathStat.mode ||
    after.nlink !== pathStat.nlink ||
    afterIdentity.dev !== pathIdentity.dev ||
    afterIdentity.ino !== pathIdentity.ino ||
    afterIdentity.mode !== pathIdentity.mode ||
    afterIdentity.nlink !== pathIdentity.nlink ||
    afterIdentity.size !== pathIdentity.size ||
    afterIdentity.mtimeNs !== pathIdentity.mtimeNs ||
    afterIdentity.ctimeNs !== pathIdentity.ctimeNs ||
    bytes.byteLength !== before.size
  ) {
    fail(changedCode);
  }
  return {
    bytes,
    snapshot: {
      dev: after.dev,
      ino: after.ino,
      ctimeMs: after.ctimeMs,
      mode: after.mode,
      mtimeMs: after.mtimeMs,
      nlink: after.nlink,
      sha256: sha256(bytes),
      size: after.size,
    },
  };
}

export function readStableRegularFileForTest(path, afterRead) {
  if (process.env.NODE_ENV !== "test" || typeof afterRead !== "function") {
    fail("stable-file-test-hook-forbidden");
  }
  return readStableRegularFile(path, {
    afterRead,
    changedCode: "stable-file-test-changed",
    invalidCode: "stable-file-test-invalid",
  }).bytes;
}

export function freezeNetlifyControlFiles({ controlPaths, repositoryRoot }) {
  const checkedRepositoryRoot = realpathSync(repositoryRoot);
  if (!isPlainObject(controlPaths) || !exactObjectKeys(controlPaths, ["_headers", "_redirects"])) {
    fail("control-file-path-inventory-invalid");
  }
  if (
    typeof controlPaths._headers !== "string" ||
    typeof controlPaths._redirects !== "string" ||
    basename(controlPaths._headers) !== "_headers" ||
    basename(controlPaths._redirects) !== "_redirects"
  ) {
    fail("control-file-path-inventory-invalid");
  }
  const sourceDirectory = dirname(controlPaths._headers);
  if (
    dirname(controlPaths._redirects) !== sourceDirectory ||
    !isWithin(checkedRepositoryRoot, sourceDirectory)
  ) {
    fail("control-file-path-inventory-invalid");
  }

  const rawControlFiles = {};
  for (const name of ["_headers", "_redirects"]) {
    const path = resolve(controlPaths[name]);
    if (!isWithin(checkedRepositoryRoot, path)) fail("control-file-path-inventory-invalid");
    assertNoSymlinkComponents(checkedRepositoryRoot, dirname(path));
    if (!existsSync(path)) {
      rawControlFiles[name] = null;
      continue;
    }
    rawControlFiles[name] = readStableRegularFile(path, {
      changedCode: "control-file-changed-during-freeze",
      invalidCode: "control-file-source-invalid",
    }).bytes;
  }

  const snapshotDirectory = mkdtempSync(join(tmpdir(), "agng-netlify-controls-"));
  chmodSync(snapshotDirectory, 0o700);
  const snapshotStat = lstatSync(snapshotDirectory);
  if (
    !snapshotStat.isDirectory() ||
    snapshotStat.isSymbolicLink() ||
    (snapshotStat.mode & 0o777) !== 0o700
  ) {
    rmSync(snapshotDirectory, { force: true, recursive: true });
    fail("control-file-snapshot-directory-invalid");
  }
  const snapshotPaths = {};
  const snapshotFiles = {};
  try {
    for (const name of ["_headers", "_redirects"]) {
      const bytes = rawControlFiles[name];
      if (bytes === null) {
        snapshotPaths[name] = null;
        continue;
      }
      const path = resolve(snapshotDirectory, name);
      writeFileSync(path, bytes, { flag: "wx", mode: 0o600 });
      chmodSync(path, 0o600);
      const stat = lstatSync(path);
      if (
        !stat.isFile() ||
        stat.isSymbolicLink() ||
        stat.nlink !== 1 ||
        (stat.mode & 0o777) !== 0o600
      ) {
        fail("control-file-snapshot-invalid");
      }
      const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
      const identity = fstatSync(descriptor, { bigint: true });
      const pathIdentity = lstatSync(path, { bigint: true });
      if (
        identity.dev !== pathIdentity.dev ||
        identity.ino !== pathIdentity.ino ||
        identity.mode !== pathIdentity.mode ||
        identity.nlink !== 1n ||
        identity.size !== BigInt(bytes.byteLength) ||
        identity.mtimeNs !== pathIdentity.mtimeNs ||
        identity.ctimeNs !== pathIdentity.ctimeNs
      ) {
        closeSync(descriptor);
        fail("control-file-snapshot-invalid");
      }
      snapshotFiles[name] = {
        bytesSha256: sha256(bytes),
        descriptor,
        identity,
        path,
      };
      snapshotPaths[name] = path;
    }
  } catch (error) {
    for (const file of Object.values(snapshotFiles)) closeSync(file.descriptor);
    rmSync(snapshotDirectory, { force: true, recursive: true });
    throw error;
  }

  const sealedDirectoryIdentity = lstatSync(snapshotDirectory, { bigint: true });
  const sameIdentity = (left, right) =>
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.mode === right.mode &&
    left.nlink === right.nlink &&
    left.size === right.size &&
    left.mtimeNs === right.mtimeNs &&
    left.ctimeNs === right.ctimeNs;
  let finalizedRawControlFiles;
  const finalize = () => {
    if (!active) fail("control-file-snapshot-finalized-after-cleanup");
    if (finalizedRawControlFiles !== undefined) return finalizedRawControlFiles;
    const currentDirectoryIdentity = lstatSync(snapshotDirectory, { bigint: true });
    if (
      !sameIdentity(sealedDirectoryIdentity, currentDirectoryIdentity) ||
      JSON.stringify(readdirSync(snapshotDirectory).sort()) !==
        JSON.stringify(Object.keys(snapshotFiles).sort())
    ) {
      fail("control-file-snapshot-changed-during-parse");
    }
    const finalized = {};
    for (const name of ["_headers", "_redirects"]) {
      const file = snapshotFiles[name];
      if (file === undefined) {
        if (existsSync(resolve(snapshotDirectory, name))) {
          fail("control-file-snapshot-changed-during-parse");
        }
        finalized[name] = null;
        continue;
      }
      const descriptorIdentity = fstatSync(file.descriptor, { bigint: true });
      const pathIdentity = lstatSync(file.path, { bigint: true });
      const bytes = readFileSync(file.descriptor);
      const afterReadIdentity = fstatSync(file.descriptor, { bigint: true });
      const afterReadPathIdentity = lstatSync(file.path, { bigint: true });
      if (
        !sameIdentity(file.identity, descriptorIdentity) ||
        !sameIdentity(file.identity, pathIdentity) ||
        !sameIdentity(file.identity, afterReadIdentity) ||
        !sameIdentity(file.identity, afterReadPathIdentity) ||
        sha256(bytes) !== file.bytesSha256
      ) {
        fail("control-file-snapshot-changed-during-parse");
      }
      finalized[name] = bytes;
    }
    if (!sameIdentity(sealedDirectoryIdentity, lstatSync(snapshotDirectory, { bigint: true }))) {
      fail("control-file-snapshot-changed-during-parse");
    }
    finalizedRawControlFiles = Object.freeze(finalized);
    return finalizedRawControlFiles;
  };

  let active = true;
  const cleanup = () => {
    if (!active) return;
    active = false;
    for (const file of Object.values(snapshotFiles)) closeSync(file.descriptor);
    const current = lstatSync(snapshotDirectory);
    const authorityValid =
      current.isDirectory() &&
      !current.isSymbolicLink() &&
      current.dev === snapshotStat.dev &&
      current.ino === snapshotStat.ino;
    if (authorityValid) rmSync(snapshotDirectory, { force: true, recursive: true });
    if (!authorityValid) fail("control-file-snapshot-cleanup-authority-invalid");
    if (existsSync(snapshotDirectory)) fail("control-file-snapshot-cleanup-failed");
  };
  return Object.freeze({
    cleanup,
    finalize,
    snapshotDirectory,
    snapshotPaths: Object.freeze(snapshotPaths),
  });
}

function strictUtf8(bytes, code) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    fail(code);
  }
  if (!Buffer.from(text, "utf8").equals(bytes)) fail(code);
  return text;
}

function replaceQuotedPathRoot(bytes, needle, replacement, code) {
  strictUtf8(bytes, code);
  const chunks = [];
  let count = 0;
  let cursor = 0;
  while (true) {
    const index = bytes.indexOf(needle, cursor);
    if (index === -1) break;
    const following = index + needle.byteLength;
    if (
      index === 0 ||
      bytes[index - 1] !== 0x22 ||
      (bytes[following] !== 0x22 && bytes[following] !== 0x2f)
    ) {
      fail(code);
    }
    chunks.push(bytes.subarray(cursor, index), replacement);
    cursor = following;
    count += 1;
  }
  if (count === 0) return { bytes, count };
  chunks.push(bytes.subarray(cursor));
  return { bytes: Buffer.concat(chunks), count };
}

function minimalRuntimePackage(source) {
  if (
    !isPlainObject(source) ||
    typeof source.name !== "string" ||
    typeof source.version !== "string" ||
    source.private !== true ||
    !isPlainObject(source.engines) ||
    typeof source.engines.node !== "string" ||
    Object.hasOwn(source, "type")
  ) {
    fail("next-handler-root-package-invalid");
  }
  return {
    name: source.name,
    version: source.version,
    private: true,
    engines: { node: source.engines.node },
  };
}

function countExactBytes(bytes, needle) {
  let count = 0;
  let cursor = 0;
  while (true) {
    const index = bytes.indexOf(needle, cursor);
    if (index === -1) return count;
    count += 1;
    cursor = index + needle.byteLength;
  }
}

function nestedValue(value, path, code) {
  let candidate = value;
  for (const segment of path) {
    if (!isPlainObject(candidate) || !Object.hasOwn(candidate, segment)) fail(code);
    candidate = candidate[segment];
  }
  return candidate;
}

function setNestedValue(value, path, replacement, code) {
  let candidate = value;
  for (const segment of path.slice(0, -1)) {
    if (!isPlainObject(candidate) || !Object.hasOwn(candidate, segment)) fail(code);
    candidate = candidate[segment];
  }
  if (!isPlainObject(candidate)) fail(code);
  candidate[path.at(-1)] = replacement;
}

function structuredJsonRootPlan(path, fields, repositoryRoot, runtimeRoot, code) {
  const { bytes, snapshot } = readStableRegularFile(path);
  const value = parseJson(bytes, `${code}-invalid-json`);
  const states = fields.map((field) => {
    const actual = nestedValue(value, field.path, code);
    if (actual === field.raw) return "raw";
    if (actual === field.sanitized) return "sanitized";
    fail(code);
  });
  const state = states.every((candidate) => candidate === "raw")
    ? "raw"
    : states.every((candidate) => candidate === "sanitized")
      ? "sanitized"
      : fail("next-handler-sanitizer-mixed-state");
  const rootCount = countExactBytes(bytes, Buffer.from(repositoryRoot, "utf8"));
  const runtimeCount = countExactBytes(bytes, Buffer.from(runtimeRoot, "utf8"));
  if (
    (state === "raw" && (rootCount !== fields.length || runtimeCount !== 0)) ||
    (state === "sanitized" && (rootCount !== 0 || runtimeCount !== fields.length))
  ) {
    fail(code);
  }
  if (state === "raw") {
    for (const field of fields) setNestedValue(value, field.path, field.sanitized, code);
  }
  return {
    bytes,
    count: state === "raw" ? rootCount : runtimeCount,
    output:
      state === "raw" ? Buffer.from(`${JSON.stringify(value)}\n`, "utf8") : Buffer.from(bytes),
    snapshot,
    state,
  };
}

const MEMBER_GENERATED_SERVER_JS =
  /^apps\/cloud-web\/\.next\/server\/(?:chunks\/[0-9]+\.js|app\/.+\/(?:page|page_client-reference-manifest)\.js)$/u;

function serverConfigRootPlan(path, repositoryRoot, runtimeRoot) {
  const { bytes, snapshot } = readStableRegularFile(path);
  const repositoryRootBytes = Buffer.from(repositoryRoot, "utf8");
  const runtimeRootBytes = Buffer.from(runtimeRoot, "utf8");
  const raw = replaceQuotedPathRoot(
    bytes,
    repositoryRootBytes,
    runtimeRootBytes,
    "next-handler-server-root-context-invalid",
  );
  const sanitized = replaceQuotedPathRoot(
    bytes,
    runtimeRootBytes,
    runtimeRootBytes,
    "next-handler-server-root-context-invalid",
  );
  const state =
    raw.count === 2 && sanitized.count === 0
      ? "raw"
      : raw.count === 0 && sanitized.count === 2
        ? "sanitized"
        : fail("next-handler-server-root-contract-invalid");
  return {
    bytes,
    count: state === "raw" ? raw.count : sanitized.count,
    output: state === "raw" ? raw.bytes : Buffer.from(bytes),
    snapshot,
    state,
  };
}

function writeBytesAtomically(path, bytes, snapshot) {
  const stat = lstatSync(path);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.dev !== snapshot.dev ||
    stat.ino !== snapshot.ino ||
    stat.mode !== snapshot.mode ||
    stat.nlink !== snapshot.nlink ||
    stat.size !== snapshot.size ||
    stat.mtimeMs !== snapshot.mtimeMs ||
    stat.ctimeMs !== snapshot.ctimeMs ||
    sha256(readFileSync(path)) !== snapshot.sha256
  ) {
    fail("sanitizer-target-changed");
  }
  const mode = snapshot.mode & 0o777;
  const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, bytes, { flag: "wx", mode });
    chmodSync(temporary, mode);
    renameSync(temporary, path);
    chmodSync(path, mode);
    if (sha256(readFileSync(path)) !== sha256(bytes)) fail("sanitizer-write-verification-failed");
  } finally {
    if (existsSync(temporary)) unlinkSync(temporary);
  }
}

export function runArtifactSanitizer({
  constants,
  inputs,
  repositoryRoot: explicitRepositoryRoot,
}) {
  const unitId = inputs?.unit;
  const repositoryRoot = explicitRepositoryRoot
    ? realpathSync(explicitRepositoryRoot)
    : findRepositoryRoot(constants.CONFIG_PATH ?? process.cwd());
  const unit = validateDeployManifest(repositoryRoot, unitId);
  assertLastConfiguredUserPlugin(constants.CONFIG_PATH);
  if (unit.id !== "member") return { changedFiles: 0, replacementCount: 0 };
  if (!explicitRepositoryRoot && realpathSync(process.cwd()) !== repositoryRoot) {
    fail("next-handler-working-directory-invalid");
  }

  const functionsDist = resolve(constants.FUNCTIONS_DIST);
  if (!isWithin(repositoryRoot, functionsDist) || basename(functionsDist) !== "functions") {
    fail("next-handler-functions-dist-invalid");
  }
  const handlerRoot = resolve(
    dirname(functionsDist),
    "functions-internal",
    NEXT_INTERNAL_FUNCTION.name,
  );
  if (!isWithin(repositoryRoot, handlerRoot)) fail("next-handler-root-outside-repository");
  assertNoSymlinkComponents(repositoryRoot, handlerRoot);
  const files = listSanitizableHandlerFiles(handlerRoot);
  const fileByPath = new Map(files.map((file) => [file.path, file]));

  const handlerManifestPath = resolve(handlerRoot, `${NEXT_INTERNAL_FUNCTION.name}.json`);
  const handlerManifestFile = fileByPath.get(handlerManifestPath);
  if (handlerManifestFile === undefined) fail("next-handler-manifest-missing");
  const handlerManifestRead = readStableRegularFile(handlerManifestPath);
  const handlerManifest = parseJson(
    handlerManifestRead.bytes,
    "next-handler-manifest-invalid-json",
  );
  if (
    !exactObjectKeys(handlerManifest, ["config", "version"]) ||
    handlerManifest.version !== 1 ||
    !exactObjectKeys(handlerManifest.config, [
      "generator",
      "includedFiles",
      "includedFilesBasePath",
      "name",
      "nodeBundler",
    ]) ||
    handlerManifest.config.name !== NEXT_INTERNAL_FUNCTION.displayName ||
    handlerManifest.config.generator !== NEXT_INTERNAL_FUNCTION.generator ||
    handlerManifest.config.nodeBundler !== "none"
  ) {
    fail("next-handler-manifest-invalid");
  }
  const relativeHandlerRoot = repositoryRelative(repositoryRoot, handlerRoot);
  const manifestRaw =
    handlerManifest.config.includedFilesBasePath === handlerRoot &&
    JSON.stringify(handlerManifest.config.includedFiles) === JSON.stringify(["**"]);
  const manifestSanitized =
    handlerManifest.config.includedFilesBasePath === relativeHandlerRoot &&
    JSON.stringify(handlerManifest.config.includedFiles) === JSON.stringify(MEMBER_INCLUDED_FILES);
  if (!manifestRaw && !manifestSanitized) fail("next-handler-manifest-base-invalid");

  const repositoryPackagePath = resolve(repositoryRoot, "package.json");
  const handlerPackagePath = resolve(handlerRoot, "package.json");
  const handlerPackageFile = fileByPath.get(handlerPackagePath);
  if (handlerPackageFile === undefined) fail("next-handler-root-package-missing");
  const repositoryPackageBytes = readFileSync(repositoryPackagePath);
  const repositoryPackageSha256 = sha256(repositoryPackageBytes);
  const minimalPackageBytes = Buffer.from(
    `${JSON.stringify(minimalRuntimePackage(parseJson(repositoryPackageBytes, "root-package-invalid-json")))}\n`,
    "utf8",
  );
  const handlerPackageRead = readStableRegularFile(handlerPackagePath);
  const copiedPackageBytes = handlerPackageRead.bytes;
  if (
    !copiedPackageBytes.equals(repositoryPackageBytes) &&
    !copiedPackageBytes.equals(minimalPackageBytes)
  ) {
    fail("next-handler-root-package-untrusted");
  }

  const packageRaw = copiedPackageBytes.equals(repositoryPackageBytes);
  const packageSanitized = copiedPackageBytes.equals(minimalPackageBytes);
  const runConfigPath = resolve(handlerRoot, "apps/cloud-web/run-config.json");
  const requiredServerFilesPath = resolve(
    handlerRoot,
    "apps/cloud-web/.next/required-server-files.json",
  );
  const serverPath = resolve(handlerRoot, "apps/cloud-web/server.js");
  for (const path of [runConfigPath, requiredServerFilesPath, serverPath]) {
    if (!fileByPath.has(path)) fail("next-handler-required-generated-file-missing");
  }
  const runConfigPlan = structuredJsonRootPlan(
    runConfigPath,
    [
      {
        path: ["nextConfig", "outputFileTracingRoot"],
        raw: repositoryRoot,
        sanitized: NETLIFY_FUNCTION_RUNTIME_ROOT,
      },
      {
        path: ["nextConfig", "turbopack", "root"],
        raw: repositoryRoot,
        sanitized: NETLIFY_FUNCTION_RUNTIME_ROOT,
      },
    ],
    repositoryRoot,
    NETLIFY_FUNCTION_RUNTIME_ROOT,
    "next-handler-run-config-contract-invalid",
  );
  const requiredServerFilesPlan = structuredJsonRootPlan(
    requiredServerFilesPath,
    [
      {
        path: ["config", "outputFileTracingRoot"],
        raw: repositoryRoot,
        sanitized: NETLIFY_FUNCTION_RUNTIME_ROOT,
      },
      {
        path: ["config", "turbopack", "root"],
        raw: repositoryRoot,
        sanitized: NETLIFY_FUNCTION_RUNTIME_ROOT,
      },
      {
        path: ["appDir"],
        // Next 16.2.10 records the application project root here, not the
        // nested App Router source directory.
        raw: resolve(repositoryRoot, "apps/cloud-web"),
        sanitized: `${NETLIFY_FUNCTION_RUNTIME_ROOT}/apps/cloud-web`,
      },
    ],
    repositoryRoot,
    NETLIFY_FUNCTION_RUNTIME_ROOT,
    "next-handler-required-server-files-contract-invalid",
  );
  const serverPlan = serverConfigRootPlan(
    serverPath,
    repositoryRoot,
    NETLIFY_FUNCTION_RUNTIME_ROOT,
  );

  const repositoryRootBytes = Buffer.from(repositoryRoot, "utf8");
  const runtimeRootBytes = Buffer.from(NETLIFY_FUNCTION_RUNTIME_ROOT, "utf8");
  const writes = new Map();
  const excludedPaths = new Set([
    handlerManifestPath,
    handlerPackagePath,
    runConfigPath,
    requiredServerFilesPath,
    serverPath,
  ]);
  let generatedRawCount = 0;
  let generatedSanitizedCount = 0;
  for (const file of files) {
    if (excludedPaths.has(file.path)) continue;
    const { bytes, snapshot } = readStableRegularFile(file.path);
    const rootCount = countExactBytes(bytes, repositoryRootBytes);
    const runtimeCount = countExactBytes(bytes, runtimeRootBytes);
    if (rootCount === 0 && runtimeCount === 0) continue;
    const relativePath = repositoryRelative(handlerRoot, file.path);
    if (!MEMBER_GENERATED_SERVER_JS.test(relativePath)) {
      if (rootCount > 0) fail("next-handler-unapproved-root-marker");
      continue;
    }
    const raw = replaceQuotedPathRoot(
      bytes,
      repositoryRootBytes,
      runtimeRootBytes,
      "next-handler-generated-root-context-invalid",
    );
    const sanitized = replaceQuotedPathRoot(
      bytes,
      runtimeRootBytes,
      runtimeRootBytes,
      "next-handler-generated-root-context-invalid",
    );
    if (raw.count > 0 && sanitized.count > 0) fail("next-handler-sanitizer-mixed-state");
    generatedRawCount += raw.count;
    generatedSanitizedCount += sanitized.count;
    if (raw.count > 0) {
      writes.set(file.path, {
        bytes: raw.bytes,
        operation: "generated-path-rebase",
        replacementCount: raw.count,
        snapshot,
      });
    }
  }

  const stateSignals = [
    manifestRaw ? "raw" : "sanitized",
    packageRaw ? "raw" : packageSanitized ? "sanitized" : "invalid",
    runConfigPlan.state,
    requiredServerFilesPlan.state,
    serverPlan.state,
    generatedRawCount > 0 && generatedSanitizedCount === 0
      ? "raw"
      : generatedRawCount === 0 && generatedSanitizedCount > 0
        ? "sanitized"
        : "invalid",
  ];
  const rawState = stateSignals.every((state) => state === "raw");
  const sanitizedState = stateSignals.every((state) => state === "sanitized");
  if (!rawState && !sanitizedState) fail("next-handler-sanitizer-mixed-state");
  const replacementCount = rawState
    ? 1 + runConfigPlan.count + requiredServerFilesPlan.count + serverPlan.count + generatedRawCount
    : 1 +
      runConfigPlan.count +
      requiredServerFilesPlan.count +
      serverPlan.count +
      generatedSanitizedCount;

  if (sanitizedState) {
    if (sha256(readFileSync(repositoryPackagePath)) !== repositoryPackageSha256) {
      fail("repository-package-mutated");
    }
    return {
      changedFiles: 0,
      idempotent: true,
      policyVersion: MEMBER_SANITIZER_POLICY_VERSION,
      replacementCount,
    };
  }

  const sanitizedManifestBytes = Buffer.from(
    `${JSON.stringify({
      ...handlerManifest,
      config: {
        ...handlerManifest.config,
        includedFiles: MEMBER_INCLUDED_FILES,
        includedFilesBasePath: relativeHandlerRoot,
      },
    })}\n`,
    "utf8",
  );
  writes.set(handlerManifestPath, {
    bytes: sanitizedManifestBytes,
    operation: "handler-manifest-projection",
    replacementCount: 1,
    snapshot: handlerManifestRead.snapshot,
  });
  writes.set(handlerPackagePath, {
    bytes: minimalPackageBytes,
    operation: "runtime-package-projection",
    replacementCount: 0,
    snapshot: handlerPackageRead.snapshot,
  });
  for (const [path, plan, operation] of [
    [runConfigPath, runConfigPlan, "structured-config-rebase"],
    [requiredServerFilesPath, requiredServerFilesPlan, "structured-config-rebase"],
    [serverPath, serverPlan, "generated-server-rebase"],
  ]) {
    writes.set(path, {
      bytes: plan.output,
      operation,
      replacementCount: plan.count,
      snapshot: plan.snapshot,
    });
  }

  for (const [path, update] of [...writes.entries()].sort(([left], [right]) =>
    left.localeCompare(right),
  )) {
    writeBytesAtomically(path, update.bytes, update.snapshot);
  }
  for (const file of files) {
    if (readFileSync(file.path).includes(repositoryRootBytes)) {
      fail("next-handler-build-root-marker-remains");
    }
  }
  if (sha256(readFileSync(repositoryPackagePath)) !== repositoryPackageSha256) {
    fail("repository-package-mutated");
  }
  const transformedFiles = [...writes.entries()]
    .map(([path, update]) => ({
      afterSha256: sha256(update.bytes),
      beforeSha256: update.snapshot.sha256,
      operation: update.operation,
      path: repositoryRelative(handlerRoot, path),
      replacementCount: update.replacementCount,
    }))
    .sort((left, right) => left.path.localeCompare(right.path));
  return {
    changedFiles: writes.size,
    idempotent: false,
    policyVersion: MEMBER_SANITIZER_POLICY_VERSION,
    replacementCount,
    transformedFiles,
    transformedInventorySha256: sha256(Buffer.from(JSON.stringify(transformedFiles), "utf8")),
  };
}

function isDarwinSharpHandlerPath(path) {
  return /(?:^|\/)(?:@img\+sharp-(?:libvips-)?darwin-|@img\/sharp-(?:libvips-)?darwin-)/u.test(
    path,
  );
}

function validateDarwinSharpExclusions(entries) {
  const excluded = entries.filter((entry) => isDarwinSharpHandlerPath(entry.path));
  if (excluded.length === 0) return [];
  if (excluded.length !== DARWIN_SHARP_EXCLUSION_COUNT) {
    fail("next-handler-native-exclusion-inventory-invalid");
  }
  const consumed = new Set();
  for (const entry of excluded) {
    const policies = entry.type === "file" ? DARWIN_SHARP_REGULAR_FILES : DARWIN_SHARP_SYMLINKS;
    const policyIndex = policies.findIndex((policy) => policy.path.test(entry.path));
    const identity = `${entry.type}:${String(policyIndex)}`;
    if (policyIndex < 0 || consumed.has(identity)) {
      fail("next-handler-native-exclusion-inventory-invalid");
    }
    const policy = policies[policyIndex];
    if (
      (entry.type === "file" && entry.sha256 !== policy.sha256) ||
      (entry.type === "symlink" && entry.target !== policy.target)
    ) {
      fail("next-handler-native-exclusion-inventory-invalid");
    }
    consumed.add(identity);
  }
  if (consumed.size !== excluded.length) {
    fail("next-handler-native-exclusion-inventory-invalid");
  }
  return excluded;
}

function memberHandlerTreeInventory(handlerRoot) {
  const rootStat = lstatSync(handlerRoot);
  if (
    !rootStat.isDirectory() ||
    rootStat.isSymbolicLink() ||
    realpathSync(handlerRoot) !== handlerRoot
  ) {
    fail("next-handler-root-invalid");
  }
  const entries = [];
  const visit = (directory) => {
    for (const directoryEntry of readdirSync(directory, { withFileTypes: true })) {
      const path = resolve(directory, directoryEntry.name);
      const stat = lstatSync(path);
      const relativePath = canonicalRelativePath(relative(handlerRoot, path).split(sep).join("/"));
      if (stat.isDirectory() && !stat.isSymbolicLink()) {
        visit(path);
        continue;
      }
      if (stat.isSymbolicLink()) {
        const target = readlinkSync(path, "utf8");
        if (
          target.length === 0 ||
          target.includes("\\") ||
          isAbsolute(target) ||
          hasControlCharacters(target)
        ) {
          fail("next-handler-tree-symlink-target-invalid");
        }
        const targetPath = resolve(dirname(path), target);
        if (
          !isWithin(handlerRoot, targetPath) ||
          !existsSync(targetPath) ||
          !isWithin(handlerRoot, realpathSync(targetPath))
        ) {
          fail("next-handler-tree-symlink-target-invalid");
        }
        const targetBytes = Buffer.from(target, "utf8");
        entries.push({
          bytes: targetBytes.byteLength,
          mode: stat.mode & 0o777,
          path: relativePath,
          sha256: sha256(targetBytes),
          target,
          type: "symlink",
        });
        continue;
      }
      if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o022) !== 0) {
        fail("next-handler-tree-node-invalid");
      }
      const bytes = readFileSync(path);
      entries.push({
        bytes: bytes.byteLength,
        mode: stat.mode & 0o777,
        path: relativePath,
        sha256: sha256(bytes),
        type: "file",
      });
    }
  };
  visit(handlerRoot);
  entries.sort((left, right) => left.path.localeCompare(right.path));
  if (new Set(entries.map(({ path }) => archiveCollisionKey(path))).size !== entries.length) {
    fail("next-handler-tree-path-collision");
  }
  const excluded = validateDarwinSharpExclusions(entries);
  const excludedPaths = new Set(excluded.map(({ path }) => path));
  const included = entries.filter(({ path }) => !excludedPaths.has(path));
  for (const entry of included) assertSafeArtifactPath(entry.path);
  if (
    included.some(({ path }) =>
      ZISI_GENERATED_WRAPPERS.some(
        (wrapper) => archiveCollisionKey(wrapper) === archiveCollisionKey(path),
      ),
    )
  ) {
    fail("next-handler-wrapper-collision");
  }
  return {
    excluded,
    included,
    inventorySha256: sha256(Buffer.from(JSON.stringify(included), "utf8")),
  };
}

function inspectMemberHandlerClosure(handlerRoot, zipBytes, exactSensitiveValues) {
  const tree = memberHandlerTreeInventory(handlerRoot);
  const archiveEntries = inspectFunctionZipEntries(zipBytes, exactSensitiveValues);
  if (archiveEntries.some(({ directory }) => directory)) {
    fail("next-handler-archive-directory-entry-forbidden");
  }
  const expectedNames = [
    ...tree.included.map(({ path }) => path),
    ...ZISI_GENERATED_WRAPPERS,
  ].sort();
  const actualNames = archiveEntries.map(({ name }) => name).sort();
  if (JSON.stringify(actualNames) !== JSON.stringify(expectedNames)) {
    fail("next-handler-archive-closure-mismatch");
  }
  const archiveByName = new Map(archiveEntries.map((entry) => [entry.name, entry]));
  for (const treeEntry of tree.included) {
    const archiveEntry = archiveByName.get(treeEntry.path);
    if (archiveEntry === undefined) fail("next-handler-archive-node-missing");
    if (archiveEntry.symlink !== (treeEntry.type === "symlink")) {
      fail("next-handler-archive-node-type-mismatch");
    }
    if (archiveEntry.mode !== treeEntry.mode) fail("next-handler-archive-node-mode-mismatch");
    if (
      archiveEntry.contentBytes !== treeEntry.bytes ||
      archiveEntry.contentSha256 !== treeEntry.sha256
    ) {
      fail("next-handler-archive-node-content-mismatch");
    }
  }
  for (const wrapper of ZISI_GENERATED_WRAPPERS) {
    const entry = archiveByName.get(wrapper);
    if (entry === undefined || entry.directory || entry.symlink) {
      fail("next-handler-wrapper-invalid");
    }
  }
  const summary = {
    archiveEntryCount: archiveEntries.length,
    archiveSha256: sha256(zipBytes),
    excludedNativeCount: tree.excluded.length,
    excludedNativeInventorySha256: sha256(Buffer.from(JSON.stringify(tree.excluded), "utf8")),
    generatedEntries: ZISI_GENERATED_WRAPPERS,
    handlerTreeInventorySha256: tree.inventorySha256,
    handlerTreeNodeCount: tree.included.length,
    policyVersion: MEMBER_SANITIZER_POLICY_VERSION,
    runtimeRoot: NETLIFY_FUNCTION_RUNTIME_ROOT,
  };
  return {
    ...summary,
    bindingSha256: sha256(Buffer.from(JSON.stringify(summary), "utf8")),
  };
}

function assertMemberPublishStaged(context) {
  if (context.unit.id !== "member") return;
  if (
    existsSync(resolve(context.publishDir, "server")) ||
    existsSync(resolve(context.publishDir, "standalone")) ||
    existsSync(resolve(context.publishDir, "required-server-files.json")) ||
    !existsSync(resolve(context.publishDir, "_next/static"))
  ) {
    fail("member-next-publish-not-staged");
  }
}

function scanRoot(rootName, root, context, manifestContext) {
  const files = listFiles(root);
  if (files.length === 0) fail("required-artifact-root-empty");
  const evidence = [];
  for (const path of files) {
    const repositoryPath = assertSafeArtifactPath(repositoryRelative(context.repositoryRoot, path));
    const bytes = readFileSync(path);
    if (path === manifestContext?.manifestPath) {
      assertSafeArtifactBytes(
        sanitizedManifestBytes(manifestContext.manifest),
        context.exactSensitiveValues,
        repositoryPath,
      );
    } else {
      assertSafeArtifactBytes(bytes, context.exactSensitiveValues, repositoryPath);
    }
    if (path.toLowerCase().endsWith(".zip")) {
      inspectFunctionZip(bytes, context.exactSensitiveValues);
    }
    evidence.push({ bytes: bytes.byteLength, path: repositoryPath, sha256: sha256(bytes) });
  }
  return { files: evidence, name: rootName };
}

function rawControlFileEvidence(publishDir) {
  const result = {};
  for (const name of ["_headers", "_redirects"]) {
    const path = resolve(publishDir, name);
    result[name] = existsSync(path)
      ? sha256(
          readStableRegularFile(path, {
            changedCode: "raw-control-file-changed-during-read",
            invalidCode: "raw-control-file-invalid",
          }).bytes,
        )
      : null;
  }
  return result;
}

function checkedConfigFileEvidence(context) {
  const paths = {
    root: resolve(context.repositoryRoot, context.unit.configFile),
    site: resolve(
      context.repositoryRoot,
      `apps/cloud-web/netlify/sites/${context.unit.id}/netlify.toml`,
    ),
  };
  const result = {};
  let rootBytes;
  for (const [name, path] of Object.entries(paths)) {
    if (!isWithin(context.repositoryRoot, path) || !existsSync(path)) {
      fail("netlify-config-file-authority-invalid");
    }
    const { bytes } = readStableRegularFile(path, {
      changedCode: "netlify-config-file-authority-changed",
      invalidCode: "netlify-config-file-authority-invalid",
    });
    if (name === "root") rootBytes = bytes;
    else if (!bytes.equals(rootBytes)) fail("netlify-config-file-authority-mismatch");
    result[name] = {
      bytes: bytes.byteLength,
      path: repositoryRelative(context.repositoryRoot, path),
      sha256: sha256(bytes),
    };
  }
  return result;
}

function findRepositoryRoot(start) {
  let candidate = resolve(start);
  if (existsSync(candidate) && lstatSync(candidate).isFile()) candidate = dirname(candidate);
  while (true) {
    if (existsSync(resolve(candidate, "apps/cloud-web/netlify/deploy-units.json"))) {
      return realpathSync(candidate);
    }
    const parent = dirname(candidate);
    if (parent === candidate) fail("repository-root-not-found");
    candidate = parent;
  }
}

function assertNoSymlinkComponents(repositoryRoot, path) {
  if (!isWithin(repositoryRoot, path)) fail("evidence-base-outside-repository");
  let candidate = repositoryRoot;
  for (const segment of relative(repositoryRoot, path).split(sep).filter(Boolean)) {
    candidate = join(candidate, segment);
    if (existsSync(candidate) && lstatSync(candidate).isSymbolicLink()) {
      fail("evidence-path-symlink-forbidden");
    }
  }
}

function assertIgnoredEvidenceBase(repositoryRoot, basePath) {
  if (basePath !== FIXED_EVIDENCE_BASE_PATH) fail("evidence-base-path-not-fixed");
  const absolute = resolve(repositoryRoot, FIXED_EVIDENCE_BASE_PATH);
  assertNoSymlinkComponents(repositoryRoot, absolute);
  const relativePath = repositoryRelative(repositoryRoot, absolute);
  const ignored = [relativePath, `${relativePath}/.guard-evidence-probe`].some((candidate) => {
    const check = spawnSync(
      "/usr/bin/git",
      ["check-ignore", "--quiet", "--no-index", "--", candidate],
      {
        cwd: repositoryRoot,
        shell: false,
        stdio: "ignore",
      },
    );
    return check.status === 0;
  });
  if (!ignored) fail("evidence-base-not-ignored");
  mkdirSync(absolute, { mode: 0o700, recursive: true });
  chmodSync(absolute, 0o700);
  return absolute;
}

function validateIdentity(value, pattern, code) {
  if (typeof value !== "string" || !pattern.test(value)) fail(code);
  return value;
}

function evidencePathFor(base, identity) {
  const directory = resolve(base, identity.unitId, identity.siteId, identity.deployKey);
  if (!isWithin(base, directory)) fail("evidence-path-escaped-base");
  assertNoSymlinkComponents(base, directory);
  mkdirSync(directory, { mode: 0o700, recursive: true });
  chmodSync(resolve(base, identity.unitId), 0o700);
  chmodSync(resolve(base, identity.unitId, identity.siteId), 0o700);
  chmodSync(directory, 0o700);
  return resolve(directory, `${identity.commit}.json`);
}

function preUploadEvidencePathFor(base, identity) {
  const directory = resolve(base, identity.unitId, identity.siteId, identity.providerDeployId);
  if (!isWithin(base, directory)) fail("pre-upload-evidence-path-escaped-base");
  assertNoSymlinkComponents(base, directory);
  mkdirSync(directory, { mode: 0o700, recursive: true });
  let candidate = base;
  for (const segment of relative(base, directory).split(sep).filter(Boolean)) {
    candidate = join(candidate, segment);
    chmodSync(candidate, 0o700);
  }
  return resolve(directory, `${identity.commit}.preupload.json`);
}

function memberBindingSummary(value) {
  if (
    !isPlainObject(value) ||
    !exactObjectKeys(value, [
      "archiveEntryCount",
      "archiveSha256",
      "bindingSha256",
      "excludedNativeCount",
      "excludedNativeInventorySha256",
      "generatedEntries",
      "handlerTreeInventorySha256",
      "handlerTreeNodeCount",
      "policyVersion",
      "replacementCount",
      "runtimeRoot",
    ]) ||
    value.policyVersion !== MEMBER_SANITIZER_POLICY_VERSION ||
    value.runtimeRoot !== NETLIFY_FUNCTION_RUNTIME_ROOT ||
    JSON.stringify(value.generatedEntries) !== JSON.stringify(ZISI_GENERATED_WRAPPERS) ||
    !Number.isInteger(value.archiveEntryCount) ||
    value.archiveEntryCount <= ZISI_GENERATED_WRAPPERS.length ||
    !Number.isInteger(value.handlerTreeNodeCount) ||
    value.handlerTreeNodeCount + ZISI_GENERATED_WRAPPERS.length !== value.archiveEntryCount ||
    !Number.isInteger(value.excludedNativeCount) ||
    (value.excludedNativeCount !== 0 &&
      value.excludedNativeCount !== DARWIN_SHARP_EXCLUSION_COUNT) ||
    !Number.isInteger(value.replacementCount) ||
    value.replacementCount <= 0
  ) {
    fail("post-build-member-binding-invalid");
  }
  for (const key of [
    "archiveSha256",
    "bindingSha256",
    "excludedNativeInventorySha256",
    "handlerTreeInventorySha256",
  ]) {
    if (typeof value[key] !== "string" || !/^[0-9a-f]{64}$/u.test(value[key])) {
      fail("post-build-member-binding-invalid");
    }
  }
  const summary = {
    archiveEntryCount: value.archiveEntryCount,
    archiveSha256: value.archiveSha256,
    excludedNativeCount: value.excludedNativeCount,
    excludedNativeInventorySha256: value.excludedNativeInventorySha256,
    generatedEntries: value.generatedEntries,
    handlerTreeInventorySha256: value.handlerTreeInventorySha256,
    handlerTreeNodeCount: value.handlerTreeNodeCount,
    policyVersion: value.policyVersion,
    runtimeRoot: value.runtimeRoot,
  };
  if (sha256(Buffer.from(JSON.stringify(summary), "utf8")) !== value.bindingSha256) {
    fail("post-build-member-binding-invalid");
  }
  return {
    bindingSha256: value.bindingSha256,
    memberZipSha256: value.archiveSha256,
    policyVersion: value.policyVersion,
    runtimeRoot: value.runtimeRoot,
  };
}

function validatedEvidenceRoot(value, name, code, extraKeys = []) {
  if (
    !isPlainObject(value) ||
    !exactObjectKeys(value, ["files", "name", ...extraKeys]) ||
    value.name !== name ||
    !Array.isArray(value.files) ||
    value.files.length === 0
  ) {
    fail(code);
  }
  const paths = new Set();
  for (const file of value.files) {
    if (
      !isPlainObject(file) ||
      !exactObjectKeys(file, ["bytes", "path", "sha256"]) ||
      !Number.isSafeInteger(file.bytes) ||
      file.bytes < 0 ||
      typeof file.path !== "string" ||
      paths.has(file.path) ||
      typeof file.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/u.test(file.sha256)
    ) {
      fail(code);
    }
    assertSafeArtifactPath(file.path);
    paths.add(file.path);
  }
  return value;
}

function validatedMemberRegionalBlobRoot(value, code) {
  const root = validatedEvidenceRoot(value, "regionalBlobs", code, ["policyVersion"]);
  const names = root.files.map(({ path }) => basename(path)).sort();
  if (
    root.policyVersion !== MEMBER_REGIONAL_BLOB_POLICY_VERSION ||
    root.files.some(({ bytes }) => bytes > MAX_MEMBER_REGIONAL_BLOB_BYTES) ||
    root.files.reduce((total, { bytes }) => total + bytes, 0) >
      MAX_MEMBER_REGIONAL_BLOBS_TOTAL_BYTES ||
    root.files.some(({ path }) => !path.includes("/.netlify/deploy/v1/blobs/deploy/")) ||
    JSON.stringify(names) !== JSON.stringify(expectedMemberRegionalBlobNames())
  ) {
    fail(code);
  }
  return root;
}

function validateMemberEdgeManifestRoot(value, code) {
  const root = validatedEvidenceRoot(value, "edgeManifest", code);
  if (
    root.files.length !== 1 ||
    !root.files[0].path.endsWith("/.netlify/edge-functions/manifest.json")
  ) {
    fail(code);
  }
  return root;
}

function assertCurrentEvidenceFile(repositoryRoot, file, code) {
  const path = resolve(repositoryRoot, file.path);
  if (!isWithin(repositoryRoot, path)) fail(code);
  assertNoSymlinkComponents(repositoryRoot, path);
  if (!existsSync(path)) fail(code);
  const { bytes } = readStableRegularFile(path, { changedCode: code, invalidCode: code });
  if (bytes.byteLength !== file.bytes || sha256(bytes) !== file.sha256) fail(code);
  return bytes;
}

function assertCurrentConfigFileBinding(evidence, repositoryRoot, unitId) {
  if (
    !isPlainObject(evidence.configFiles) ||
    !exactObjectKeys(evidence.configFiles, ["root", "site"])
  ) {
    fail("post-build-config-file-binding-invalid");
  }
  const unit = validateDeployManifest(repositoryRoot, unitId);
  const expectedPaths = {
    root: repositoryRelative(repositoryRoot, resolve(repositoryRoot, unit.configFile)),
    site: `apps/cloud-web/netlify/sites/${unitId}/netlify.toml`,
  };
  const checked = {};
  for (const name of ["root", "site"]) {
    const file = evidence.configFiles[name];
    if (
      !isPlainObject(file) ||
      !exactObjectKeys(file, ["bytes", "path", "sha256"]) ||
      file.path !== expectedPaths[name] ||
      !Number.isSafeInteger(file.bytes) ||
      file.bytes < 0 ||
      typeof file.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/u.test(file.sha256)
    ) {
      fail("post-build-config-file-binding-invalid");
    }
    checked[name] = assertCurrentEvidenceFile(
      repositoryRoot,
      file,
      "post-build-config-file-binding-mismatch",
    );
  }
  if (!checked.root.equals(checked.site)) fail("post-build-config-file-binding-mismatch");
}

function assertCurrentEvidenceRootInventory(
  repositoryRoot,
  root,
  expectedName,
  expectedRootPath,
  code,
) {
  const checkedRoot = validatedEvidenceRoot(root, expectedName, code);
  const absoluteRoot = resolve(repositoryRoot, expectedRootPath);
  if (!isWithin(repositoryRoot, absoluteRoot) || !existsSync(absoluteRoot)) fail(code);
  assertNoSymlinkComponents(repositoryRoot, absoluteRoot);
  const stat = lstatSync(absoluteRoot);
  if (!stat.isDirectory() || stat.isSymbolicLink()) fail(code);
  const expectedPaths = checkedRoot.files.map(({ path }) => path).sort(compareCanonicalPaths);
  const actualPaths = listFiles(absoluteRoot)
    .map((path) => repositoryRelative(repositoryRoot, path))
    .sort(compareCanonicalPaths);
  if (JSON.stringify(actualPaths) !== JSON.stringify(expectedPaths)) fail(code);
  for (const file of checkedRoot.files) assertCurrentEvidenceFile(repositoryRoot, file, code);
}

function assertPostBuildUploadArtifactBinding(evidence, preUpload, repositoryRoot) {
  if (
    !isPlainObject(preUpload) ||
    !Buffer.isBuffer(preUpload.configBytes) ||
    !(preUpload.fileBytes instanceof Map) ||
    !(preUpload.functionBytes instanceof Map) ||
    !isPlainObject(preUpload.controlAuthority) ||
    !isPlainObject(preUpload.uploadConfig) ||
    typeof preUpload.repositoryRoot !== "string" ||
    !Array.isArray(preUpload.files) ||
    !Array.isArray(preUpload.functions)
  ) {
    fail("pre-upload-post-build-binding-input-invalid");
  }
  const functionsRoot = validatedEvidenceRoot(
    evidence.roots.functions,
    "functions",
    "post-build-functions-root-invalid",
  );
  const publishRoot = validatedEvidenceRoot(
    evidence.roots.publish,
    "publish",
    "post-build-publish-root-invalid",
  );
  if (
    !isPlainObject(evidence.artifactRootPaths) ||
    !exactObjectKeys(evidence.artifactRootPaths, ["functions", "publish"])
  ) {
    fail("post-build-artifact-root-binding-invalid");
  }
  const artifactRootPaths = {};
  for (const name of ["functions", "publish"]) {
    const rootPath = evidence.artifactRootPaths[name];
    if (typeof rootPath !== "string" || assertSafeArtifactPath(rootPath) !== rootPath) {
      fail("post-build-artifact-root-binding-invalid");
    }
    const absolute = resolve(repositoryRoot, rootPath);
    if (!isWithin(repositoryRoot, absolute) || !existsSync(absolute)) {
      fail("post-build-artifact-root-binding-invalid");
    }
    assertNoSymlinkComponents(repositoryRoot, absolute);
    const stat = lstatSync(absolute);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      fail("post-build-artifact-root-binding-invalid");
    }
    artifactRootPaths[name] = rootPath;
  }
  if (
    artifactRootPaths.functions !==
      `apps/cloud-web/netlify/sites/${evidence.unitId}/.netlify/functions` ||
    artifactRootPaths.publish !==
      (evidence.unitId === "member"
        ? "apps/cloud-web/.next"
        : "apps/cloud-web/netlify/function-only-public")
  ) {
    fail("post-build-artifact-root-binding-invalid");
  }
  const functionEvidence = functionsRoot.files.filter(({ path }) => path.endsWith(".zip"));
  const manifestEvidence = functionsRoot.files.filter(
    ({ path }) => path === `${artifactRootPaths.functions}/manifest.json`,
  );
  const nonFunctionEvidence = functionsRoot.files.filter(
    ({ path }) => !path.endsWith(".zip") && path !== `${artifactRootPaths.functions}/manifest.json`,
  );
  if (
    manifestEvidence.length !== 1 ||
    nonFunctionEvidence.length !== 0 ||
    functionEvidence.length !== preUpload.functions.length ||
    preUpload.functions.some((upload) => {
      const expectedPath = `${artifactRootPaths.functions}/${upload.path}`;
      const matches = functionEvidence.filter(({ path }) => path === expectedPath);
      const uploadedBytes = preUpload.functionBytes.get(upload.path);
      return (
        matches.length !== 1 ||
        matches[0].bytes !== upload.bytes ||
        matches[0].sha256 !== upload.sha256 ||
        !Buffer.isBuffer(uploadedBytes) ||
        !assertCurrentEvidenceFile(
          repositoryRoot,
          matches[0],
          "pre-upload-post-build-function-mismatch",
        ).equals(uploadedBytes)
      );
    })
  ) {
    fail("pre-upload-post-build-function-mismatch");
  }
  assertCurrentEvidenceFile(
    repositoryRoot,
    manifestEvidence[0],
    "pre-upload-post-build-function-manifest-mismatch",
  );

  const configUploads = preUpload.files.filter(({ path }) => path === "netlify.toml");
  const configSha256 = sha256(preUpload.configBytes);
  if (
    configUploads.length !== 1 ||
    configUploads[0].bytes !== preUpload.configBytes.byteLength ||
    configUploads[0].sha256 !== configSha256 ||
    !preUpload.fileBytes.get("netlify.toml")?.equals(preUpload.configBytes)
  ) {
    fail("pre-upload-serialized-config-mismatch");
  }
  const ordinaryUploads = preUpload.files.filter(
    ({ path }) =>
      path !== "netlify.toml" &&
      path !== MEMBER_DEPLOY_CONFIG_UPLOAD_PATH &&
      path !== "_headers" &&
      path !== "_redirects",
  );
  if (preUpload.files.some(({ path }) => ["_headers", "_redirects"].includes(basename(path)))) {
    fail("pre-upload-raw-control-static-upload-forbidden");
  }
  const publishEvidence = publishRoot.files.filter(
    ({ path }) =>
      path !== `${artifactRootPaths.publish}/_headers` &&
      path !== `${artifactRootPaths.publish}/_redirects`,
  );
  if (
    ordinaryUploads.length === 0 ||
    publishEvidence.length !== ordinaryUploads.length ||
    ordinaryUploads.some((upload) => {
      const expectedPath = `${artifactRootPaths.publish}/${upload.path}`;
      const matches = publishEvidence.filter(({ path }) => path === expectedPath);
      const uploadedBytes = preUpload.fileBytes.get(upload.path);
      return (
        matches.length !== 1 ||
        matches[0].bytes !== upload.bytes ||
        matches[0].sha256 !== upload.sha256 ||
        !Buffer.isBuffer(uploadedBytes) ||
        !assertCurrentEvidenceFile(
          repositoryRoot,
          matches[0],
          "pre-upload-post-build-static-mismatch",
        ).equals(uploadedBytes)
      );
    })
  ) {
    fail("pre-upload-post-build-static-mismatch");
  }
  const publishPrefix = `${artifactRootPaths.publish}/`;
  const controlAuthority = preUpload.controlAuthority;
  if (
    !exactObjectKeys(controlAuthority, [
      "parseErrorCounts",
      "parsedConfig",
      "postBuildConfig",
      "rawControlFiles",
    ]) ||
    !isPlainObject(controlAuthority.rawControlFiles) ||
    !exactObjectKeys(controlAuthority.rawControlFiles, ["_headers", "_redirects"]) ||
    !isPlainObject(controlAuthority.postBuildConfig) ||
    !exactObjectKeys(controlAuthority.postBuildConfig, ["headers", "redirects"]) ||
    !isPlainObject(controlAuthority.parsedConfig) ||
    !exactObjectKeys(controlAuthority.parsedConfig, ["headers", "redirects"]) ||
    !isPlainObject(controlAuthority.parseErrorCounts) ||
    !exactObjectKeys(controlAuthority.parseErrorCounts, ["headers", "redirects"]) ||
    controlAuthority.parseErrorCounts.headers !== 0 ||
    controlAuthority.parseErrorCounts.redirects !== 0
  ) {
    fail("pre-upload-control-authority-invalid");
  }
  for (const name of ["headers", "redirects"]) {
    if (
      (controlAuthority.postBuildConfig[name] !== null &&
        !Array.isArray(controlAuthority.postBuildConfig[name])) ||
      !Array.isArray(controlAuthority.parsedConfig[name]) ||
      !Array.isArray(preUpload.uploadConfig[name])
    ) {
      fail("pre-upload-control-authority-invalid");
    }
  }
  const reconstructedPostBuildConfig = { ...preUpload.uploadConfig };
  if (
    !isPlainObject(reconstructedPostBuildConfig.build) ||
    reconstructedPostBuildConfig.build.publish !== artifactRootPaths.publish
  ) {
    fail("post-build-artifact-root-binding-invalid");
  }
  for (const name of ["headers", "redirects"]) {
    if (controlAuthority.postBuildConfig[name] === null) {
      delete reconstructedPostBuildConfig[name];
    } else {
      reconstructedPostBuildConfig[name] = controlAuthority.postBuildConfig[name];
    }
    if (
      JSON.stringify(
        uploadConfigValue(
          controlAuthority.parsedConfig[name],
          [name],
          new WeakSet(),
          repositoryRoot,
        ),
      ) !==
      JSON.stringify(
        uploadConfigValue(preUpload.uploadConfig[name], [name], new WeakSet(), repositoryRoot),
      )
    ) {
      fail("pre-upload-parsed-control-authority-mismatch");
    }
  }
  if (
    evidence.uploadConfigSha256 !==
    uploadConfigAuthoritySha256(reconstructedPostBuildConfig, { repositoryRoot })
  ) {
    fail("pre-upload-post-build-upload-config-mismatch");
  }
  if (
    !isPlainObject(evidence.rawControlFiles) ||
    !exactObjectKeys(evidence.rawControlFiles, ["_headers", "_redirects"])
  ) {
    fail("pre-upload-post-build-raw-control-mismatch");
  }
  for (const name of ["_headers", "_redirects"]) {
    const expectedSha256 = evidence.rawControlFiles[name];
    const frozenBytes = controlAuthority.rawControlFiles[name];
    if (expectedSha256 !== null && !/^[0-9a-f]{64}$/u.test(expectedSha256)) {
      fail("pre-upload-post-build-raw-control-mismatch");
    }
    if (
      (expectedSha256 === null && frozenBytes !== null) ||
      (expectedSha256 !== null &&
        (!Buffer.isBuffer(frozenBytes) || sha256(frozenBytes) !== expectedSha256))
    ) {
      fail("pre-upload-post-build-raw-control-mismatch");
    }
    const matches = publishRoot.files.filter(({ path }) => path === `${publishPrefix}${name}`);
    const path = resolve(repositoryRoot, `${publishPrefix}${name}`);
    if (!isWithin(repositoryRoot, path)) fail("pre-upload-post-build-raw-control-mismatch");
    if (expectedSha256 === null) {
      if (matches.length !== 0 || existsSync(path)) {
        fail("pre-upload-post-build-raw-control-mismatch");
      }
      continue;
    }
    if (matches.length !== 1 || matches[0].sha256 !== expectedSha256) {
      fail("pre-upload-post-build-raw-control-mismatch");
    }
    assertCurrentEvidenceFile(
      repositoryRoot,
      matches[0],
      "pre-upload-post-build-raw-control-mismatch",
    );
  }
  const postBuildConfigSha256 = sha256(
    Buffer.from(
      JSON.stringify(
        uploadConfigValue(controlAuthority.postBuildConfig, [], new WeakSet(), repositoryRoot),
      ),
      "utf8",
    ),
  );
  const parsedConfigSha256 = sha256(
    Buffer.from(
      JSON.stringify(
        uploadConfigValue(controlAuthority.parsedConfig, [], new WeakSet(), repositoryRoot),
      ),
      "utf8",
    ),
  );
  const finalUploadConfigSha256 = uploadConfigAuthoritySha256(preUpload.uploadConfig, {
    repositoryRoot,
  });
  return {
    finalUploadConfigSha256,
    parseErrorCounts: { headers: 0, redirects: 0 },
    parsedConfigSha256,
    postBuildConfigSha256,
    rawControlFiles: { ...evidence.rawControlFiles },
  };
}

function loadPostBuildEvidenceBinding(
  base,
  { commit, guardInvocationId, requireCurrentArtifacts = false, siteId, unitId, preUpload = null },
) {
  const path = resolve(base, unitId, siteId, guardInvocationId, `${commit}.json`);
  if (!isWithin(base, path)) fail("post-build-evidence-path-invalid");
  assertNoSymlinkComponents(base, path);
  if (!existsSync(path)) fail("post-build-evidence-missing");
  const stat = lstatSync(path);
  if ((stat.mode & 0o777) !== 0o600) {
    fail("post-build-evidence-file-invalid");
  }
  const { bytes } = readStableRegularFile(path, {
    changedCode: "post-build-evidence-file-changed",
    invalidCode: "post-build-evidence-file-invalid",
  });
  const evidence = parseJson(bytes, "post-build-evidence-invalid-json");
  if (
    !isPlainObject(evidence) ||
    evidence.schemaVersion !== EVIDENCE_SCHEMA_VERSION ||
    evidence.commit !== commit ||
    evidence.guardInvocationId !== guardInvocationId ||
    evidence.deployKey !== guardInvocationId ||
    evidence.siteId !== siteId ||
    evidence.unitId !== unitId ||
    // A guarded explicit build is provider-write-free and therefore cannot know the later deploy
    // identity. The same invocation, site, unit, commit, and exact artifact roots bind that build
    // to the no-build upload; the provider deploy ID is introduced only at the pre-upload boundary.
    evidence.providerDeployId !== null ||
    !isPlainObject(evidence.artifactRootPaths) ||
    typeof evidence.functionBundleInputsSha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(evidence.functionBundleInputsSha256) ||
    typeof evidence.uploadConfigSha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(evidence.uploadConfigSha256) ||
    !isPlainObject(evidence.roots) ||
    evidence.artifactSetSha256 !== sha256(Buffer.from(JSON.stringify(evidence.roots), "utf8"))
  ) {
    fail("post-build-evidence-identity-mismatch");
  }
  const repositoryRoot = realpathSync(resolve(base, "../../../../"));
  if (!isWithin(repositoryRoot, base)) fail("post-build-evidence-path-invalid");
  assertCurrentConfigFileBinding(evidence, repositoryRoot, unitId);
  validatedEvidenceRoot(evidence.roots.functions, "functions", "post-build-functions-root-invalid");
  validatedEvidenceRoot(evidence.roots.publish, "publish", "post-build-publish-root-invalid");
  let memberNextHandler = null;
  let memberRegionalBlobs = null;
  let memberDeployConfig = null;
  if (unitId === "member") {
    const expectedRoots = ["edgeManifest", "functions", "publish", "regionalBlobs"];
    if (!exactObjectKeys(evidence.roots, expectedRoots)) {
      fail("post-build-member-root-inventory-invalid");
    }
    validateMemberEdgeManifestRoot(
      evidence.roots.edgeManifest,
      "post-build-member-edge-manifest-invalid",
    );
    memberRegionalBlobs = validatedMemberRegionalBlobRoot(
      evidence.roots.regionalBlobs,
      "post-build-member-regional-blobs-invalid",
    );
    memberNextHandler = memberBindingSummary(evidence.memberNextHandler);
    const archivedFunction = evidence.roots?.functions?.files?.find(
      (entry) => basename(entry?.path ?? "") === `${NEXT_INTERNAL_FUNCTION.name}.zip`,
    );
    if (archivedFunction?.sha256 !== memberNextHandler.memberZipSha256) {
      fail("post-build-member-zip-mismatch");
    }
  } else {
    if (!exactObjectKeys(evidence.roots, ["functions", "publish"])) {
      fail("post-build-root-inventory-invalid");
    }
    if (evidence.memberNextHandler !== null) fail("post-build-member-binding-unexpected");
  }
  if (requireCurrentArtifacts) {
    const expectedArtifactRootPaths = {
      functions: `apps/cloud-web/netlify/sites/${unitId}/.netlify/functions`,
      publish:
        unitId === "member"
          ? "apps/cloud-web/.next"
          : "apps/cloud-web/netlify/function-only-public",
    };
    if (!exactJsonStructure(evidence.artifactRootPaths, expectedArtifactRootPaths)) {
      fail("phase-one-artifact-root-binding-invalid");
    }
    assertCurrentEvidenceRootInventory(
      repositoryRoot,
      evidence.roots.functions,
      "functions",
      expectedArtifactRootPaths.functions,
      "phase-one-functions-root-changed",
    );
    assertCurrentEvidenceRootInventory(
      repositoryRoot,
      evidence.roots.publish,
      "publish",
      expectedArtifactRootPaths.publish,
      "phase-one-publish-root-changed",
    );
    if (unitId === "member") {
      assertCurrentEvidenceRootInventory(
        repositoryRoot,
        evidence.roots.edgeManifest,
        "edgeManifest",
        "apps/cloud-web/netlify/sites/member/.netlify/edge-functions",
        "phase-one-edge-manifest-changed",
      );
      assertCurrentEvidenceRootInventory(
        repositoryRoot,
        evidence.roots.regionalBlobs,
        "regionalBlobs",
        "apps/cloud-web/netlify/sites/member/.netlify/deploy/v1/blobs/deploy",
        "phase-one-regional-blobs-changed",
      );
    }
  }
  const controlAuthority =
    preUpload === null
      ? null
      : assertPostBuildUploadArtifactBinding(
          evidence,
          preUpload,
          realpathSync(preUpload.repositoryRoot),
        );
  return {
    artifactSetSha256: evidence.artifactSetSha256,
    evidenceSha256: sha256(bytes),
    functionBundleInputsSha256: evidence.functionBundleInputsSha256,
    controlAuthority,
    uploadConfigSha256: evidence.uploadConfigSha256,
    memberDeployConfig,
    memberNextHandler,
    memberRegionalBlobs,
    ...(requireCurrentArtifacts
      ? {
          phaseOneAuthority: {
            rawControlFiles: { ...evidence.rawControlFiles },
            uploadConfigSha256: evidence.uploadConfigSha256,
          },
        }
      : {}),
  };
}

function resolveIdentity(constants, environment, unitId) {
  const siteId = validateIdentity(
    constants.SITE_ID ?? environment.NETLIFY_SITE_ID,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu,
    "site-id-invalid",
  );
  const providerDeployId =
    typeof environment.DEPLOY_ID === "string" && environment.DEPLOY_ID !== "0"
      ? validateIdentity(
          environment.DEPLOY_ID,
          NETLIFY_DEPLOY_ID_PATTERN,
          "provider-deploy-id-invalid",
        )
      : null;
  const guardInvocationId = validateIdentity(
    environment[INVOCATION_ID_ENVIRONMENT_NAME],
    /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/u,
    "guard-invocation-id-invalid",
  );
  const commit = validateIdentity(
    environment.COMMIT_REF ?? environment[COMMIT_ENVIRONMENT_NAME],
    /^[0-9a-f]{40}$/u,
    "commit-identity-invalid",
  );
  return {
    commit,
    deployKey: guardInvocationId,
    guardInvocationId,
    providerDeployId,
    siteId,
    unitId,
  };
}

function memberDeployConfigExpectation(identity, environment, code) {
  if (identity.unitId !== "member") return null;
  const skewProtectionToken = environment.NETLIFY_SKEW_PROTECTION_TOKEN;
  const nextDeploymentId = environment.NEXT_DEPLOYMENT_ID;
  if (identity.providerDeployId === null) {
    if (skewProtectionToken !== undefined || nextDeploymentId !== undefined) fail(code);
    return null;
  }
  if (
    typeof skewProtectionToken !== "string" ||
    typeof nextDeploymentId !== "string" ||
    skewProtectionToken !== nextDeploymentId ||
    skewProtectionToken === "0" ||
    Buffer.byteLength(skewProtectionToken, "utf8") < 8 ||
    Buffer.byteLength(skewProtectionToken, "utf8") > 512 ||
    !/^[\x21-\x7e]+$/u.test(skewProtectionToken)
  ) {
    fail(code);
  }
  return {
    providerDeployId: identity.providerDeployId,
    skewProtectionTokenSha256: sha256(Buffer.from(skewProtectionToken, "utf8")),
  };
}

function assertPhaseOneControlAuthority(
  phaseOneAuthority,
  controlAuthority,
  uploadConfig,
  repositoryRoot,
) {
  if (
    !isPlainObject(phaseOneAuthority) ||
    !exactObjectKeys(phaseOneAuthority, ["rawControlFiles", "uploadConfigSha256"]) ||
    !isPlainObject(phaseOneAuthority.rawControlFiles) ||
    !exactObjectKeys(phaseOneAuthority.rawControlFiles, ["_headers", "_redirects"]) ||
    typeof phaseOneAuthority.uploadConfigSha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(phaseOneAuthority.uploadConfigSha256) ||
    !isPlainObject(controlAuthority) ||
    !exactObjectKeys(controlAuthority, [
      "parseErrorCounts",
      "parsedConfig",
      "postBuildConfig",
      "rawControlFiles",
    ]) ||
    !isPlainObject(controlAuthority.rawControlFiles) ||
    !exactObjectKeys(controlAuthority.rawControlFiles, ["_headers", "_redirects"]) ||
    !isPlainObject(controlAuthority.postBuildConfig) ||
    !exactObjectKeys(controlAuthority.postBuildConfig, ["headers", "redirects"]) ||
    !isPlainObject(controlAuthority.parsedConfig) ||
    !exactObjectKeys(controlAuthority.parsedConfig, ["headers", "redirects"]) ||
    !isPlainObject(controlAuthority.parseErrorCounts) ||
    !exactObjectKeys(controlAuthority.parseErrorCounts, ["headers", "redirects"]) ||
    controlAuthority.parseErrorCounts.headers !== 0 ||
    controlAuthority.parseErrorCounts.redirects !== 0 ||
    !isPlainObject(uploadConfig)
  ) {
    fail("phase-one-control-authority-invalid");
  }

  const reconstructedPostBuildConfig = { ...uploadConfig };
  for (const name of ["headers", "redirects"]) {
    const controlFileName = `_${name}`;
    const expectedRawSha256 = phaseOneAuthority.rawControlFiles[controlFileName];
    const frozenRawBytes = controlAuthority.rawControlFiles[controlFileName];
    if (
      (expectedRawSha256 !== null &&
        (typeof expectedRawSha256 !== "string" || !/^[0-9a-f]{64}$/u.test(expectedRawSha256))) ||
      (expectedRawSha256 === null && frozenRawBytes !== null) ||
      (expectedRawSha256 !== null &&
        (!Buffer.isBuffer(frozenRawBytes) || sha256(frozenRawBytes) !== expectedRawSha256)) ||
      (controlAuthority.postBuildConfig[name] !== null &&
        !Array.isArray(controlAuthority.postBuildConfig[name])) ||
      !Array.isArray(controlAuthority.parsedConfig[name]) ||
      !Array.isArray(uploadConfig[name])
    ) {
      fail("phase-one-control-authority-invalid");
    }
    if (controlAuthority.postBuildConfig[name] === null) {
      delete reconstructedPostBuildConfig[name];
    } else {
      reconstructedPostBuildConfig[name] = controlAuthority.postBuildConfig[name];
    }
    if (
      !exactJsonStructure(
        uploadConfigValue(
          controlAuthority.parsedConfig[name],
          [name],
          new WeakSet(),
          repositoryRoot,
        ),
        uploadConfigValue(uploadConfig[name], [name], new WeakSet(), repositoryRoot),
      )
    ) {
      fail("phase-one-parsed-control-authority-mismatch");
    }
  }
  if (
    phaseOneAuthority.uploadConfigSha256 !==
    uploadConfigAuthoritySha256(reconstructedPostBuildConfig, { repositoryRoot })
  ) {
    fail("phase-one-post-build-upload-config-mismatch");
  }
}

function assertLiveProxyControlAuthority(controlAuthority, uploadConfig) {
  if (
    !isPlainObject(controlAuthority) ||
    !exactObjectKeys(controlAuthority, [
      "parseErrorCounts",
      "parsedConfig",
      "postBuildConfig",
      "rawControlFiles",
    ])
  ) {
    fail("live-proxy-control-authority-shape-invalid");
  }
  if (
    controlAuthority.parseErrorCounts?.headers !== 0 ||
    controlAuthority.parseErrorCounts?.redirects !== 0
  ) {
    fail("live-proxy-control-authority-parse-errors-invalid");
  }
  if (!isPlainObject(controlAuthority.parsedConfig)) {
    fail("live-proxy-control-authority-parsed-shape-invalid");
  }
  if (
    JSON.stringify(controlAuthority.parsedConfig.headers) !==
    JSON.stringify(LIVE_PROXY_EXPECTED_HEADERS)
  ) {
    fail("live-proxy-control-authority-parsed-headers-invalid");
  }
  if (
    !Array.isArray(controlAuthority.parsedConfig.redirects) ||
    controlAuthority.parsedConfig.redirects.length !== 0
  ) {
    fail("live-proxy-control-authority-parsed-redirects-invalid");
  }
  if (!isPlainObject(controlAuthority.rawControlFiles)) {
    fail("live-proxy-control-authority-raw-shape-invalid");
  }
  if (
    !Buffer.isBuffer(controlAuthority.rawControlFiles._headers) ||
    !controlAuthority.rawControlFiles._headers.equals(LIVE_PROXY_EXPECTED_HEADER_BYTES)
  ) {
    fail("live-proxy-control-authority-raw-headers-invalid");
  }
  if (controlAuthority.rawControlFiles._redirects !== null) {
    fail("live-proxy-control-authority-raw-redirects-invalid");
  }
  if (
    !isPlainObject(uploadConfig) ||
    JSON.stringify(uploadConfig) !== JSON.stringify({ headers: LIVE_PROXY_EXPECTED_HEADERS })
  ) {
    fail("live-proxy-control-authority-upload-config-invalid");
  }
  const postBuild = controlAuthority.postBuildConfig;
  if (!isPlainObject(postBuild)) fail("live-proxy-post-build-config-invalid");
  for (const key of ["edge_functions", "plugins", "forms", "redirects"]) {
    const value = postBuild[key];
    if (value !== undefined && (!Array.isArray(value) || value.length !== 0)) {
      fail("live-proxy-post-build-authority-forbidden");
    }
  }
  if (
    postBuild.database !== undefined &&
    (!isPlainObject(postBuild.database) || Object.keys(postBuild.database).length !== 0)
  ) {
    fail("live-proxy-post-build-authority-forbidden");
  }
}

function createLiveProxyBlobAttestation(unitId) {
  assertLiveProxyUnitAndSite(unitId);
  const unsigned = {
    deployMode: LIVE_PROXY_DEPLOY_MODE,
    emptyRoots: ["legacy", "regional", "v1"],
    regionalBlobs: null,
    sentinel: AGNG_GUARDED_DEPLOY_PATCH_V1,
    unitId,
  };
  return Object.freeze({
    ...unsigned,
    sha256: sha256(Buffer.from(JSON.stringify(unsigned), "utf8")),
  });
}

function validatedLiveProxyBlobAttestation(value, unitId) {
  const expected = createLiveProxyBlobAttestation(unitId);
  if (!isPlainObject(value) || JSON.stringify(value) !== JSON.stringify(expected)) {
    fail("live-proxy-blob-attestation-invalid");
  }
  return value;
}

/**
 * Close every provider-independent authority before a deploy ID can be allocated. The guarded
 * CLI runs this only after parsing private snapshots of `_headers` and `_redirects`; therefore a
 * local artifact, config, parser, Blob, or source-ZIP failure cannot leave an atomic deploy record.
 */
export function guardNetlifyBeforeProviderDeployCreation(payload) {
  if (
    !isPlainObject(payload) ||
    !exactObjectKeys(payload, [
      "beforeBlobs",
      "controlAuthority",
      "environment",
      "repositoryRoot",
      "siteId",
      "sourceZipRequested",
      "unitId",
      "uploadConfig",
    ]) ||
    !isPlainObject(payload.environment) ||
    typeof payload.repositoryRoot !== "string" ||
    payload.sourceZipRequested !== false
  ) {
    fail("phase-one-provider-authority-invalid");
  }
  for (const name of ["DEPLOY_ID", "NETLIFY_SKEW_PROTECTION_TOKEN", "NEXT_DEPLOYMENT_ID"]) {
    if (payload.environment[name] !== undefined) fail("phase-one-provider-identity-premature");
  }
  const liveProxy = isLiveProxyMode(payload.environment);
  const configRepositoryRoot = realpathSync(payload.repositoryRoot);
  const repositoryRoot = liveProxy
    ? liveProxyRepositoryRoot(payload.environment)
    : configRepositoryRoot;
  const unit = liveProxy
    ? assertLiveProxyUnitAndSite(payload.unitId, payload.siteId)
    : validateDeployManifest(repositoryRoot, payload.unitId);
  const identity = resolveIdentity({}, payload.environment, unit.id);
  const siteId = validateIdentity(
    payload.siteId,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu,
    "phase-one-site-id-invalid",
  );
  if (identity.providerDeployId !== null || identity.siteId !== siteId) {
    fail("phase-one-provider-identity-premature");
  }
  const uploadConfig = liveProxy
    ? assertLiveProxyConfigInput(payload.uploadConfig, configRepositoryRoot)
    : uploadConfigAuthorityValue(payload.uploadConfig, {
        environment: payload.environment,
        repositoryRoot: configRepositoryRoot,
      });
  if (isSafeBaselineMode(payload.environment)) {
    validatedSafeBaselineBlobAttestation(payload.beforeBlobs, unit.id);
    validateVersionedSafeBaseline({
      providerProjection: structuredClone(expectedSafeBaselineProviderProjection()),
      repositoryRoot,
    });
    if (
      Object.keys(uploadConfig).length !== 0 ||
      !isPlainObject(payload.controlAuthority) ||
      payload.controlAuthority.parseErrorCounts?.headers !== 0 ||
      payload.controlAuthority.parseErrorCounts?.redirects !== 0 ||
      payload.controlAuthority.rawControlFiles?._headers !== null ||
      payload.controlAuthority.rawControlFiles?._redirects !== null
    ) {
      fail("phase-one-safe-baseline-authority-invalid");
    }
  } else if (liveProxy) {
    validatedLiveProxyBlobAttestation(payload.beforeBlobs, unit.id);
    assertLiveProxyControlAuthority(payload.controlAuthority, uploadConfig);
  } else {
    const evidenceBaseValue = payload.environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
    if (typeof evidenceBaseValue !== "string") fail("evidence-base-environment-missing");
    const evidenceBase = assertIgnoredEvidenceBase(repositoryRoot, evidenceBaseValue);
    const postBuild = loadPostBuildEvidenceBinding(evidenceBase, {
      commit: identity.commit,
      guardInvocationId: identity.guardInvocationId,
      requireCurrentArtifacts: true,
      siteId,
      unitId: unit.id,
    });
    assertPhaseOneControlAuthority(
      postBuild.phaseOneAuthority,
      payload.controlAuthority,
      uploadConfig,
      repositoryRoot,
    );
    validatedBlobAttestation(payload.beforeBlobs, unit.id, postBuild);
  }
  const attestation = {
    commit: identity.commit,
    guardInvocationId: identity.guardInvocationId,
    siteId,
    unitId: unit.id,
    uploadConfigSha256: sha256(Buffer.from(JSON.stringify(uploadConfig), "utf8")),
  };
  return Object.freeze({
    ...attestation,
    sha256: sha256(Buffer.from(JSON.stringify(attestation), "utf8")),
  });
}

export async function executeGuardedProviderAllocation(callbacks) {
  if (
    !exactObjectKeys(callbacks, ["allocate", "guard"]) ||
    typeof callbacks.allocate !== "function" ||
    typeof callbacks.guard !== "function"
  ) {
    fail("provider-allocation-pipeline-invalid");
  }
  await callbacks.guard();
  return callbacks.allocate();
}

/**
 * Add the sole provider-derived byte after an explicit member build and before a no-build deploy.
 * The checked file is deterministic public schema; the equal deploy/skew token authorizes and
 * hashes the binding but is never written into the file or returned.
 */
export function materializeNetlifyProviderDeployConfig(payload) {
  if (
    !isPlainObject(payload) ||
    !exactObjectKeys(payload, ["environment", "repositoryRoot", "unitId", "workingDir"]) ||
    !isPlainObject(payload.environment) ||
    typeof payload.repositoryRoot !== "string" ||
    typeof payload.workingDir !== "string"
  ) {
    fail("provider-member-deploy-config-input-invalid");
  }
  const repositoryRoot = realpathSync(payload.repositoryRoot);
  if (isLiveProxyMode(payload.environment)) {
    assertLiveProxyUnitAndSite(payload.unitId, payload.environment.NETLIFY_SITE_ID);
    if (
      resolve(payload.workingDir) !== repositoryRoot ||
      realpathSync(payload.workingDir) !== repositoryRoot ||
      existsSync(resolve(repositoryRoot, ".netlify/deploy-config"))
    ) {
      fail("live-proxy-provider-config-boundary-invalid");
    }
    return null;
  }
  const unit = validateDeployManifest(repositoryRoot, payload.unitId);
  if (isSafeBaselineMode(payload.environment)) return null;
  const expectedWorkingDirectory = resolve(
    repositoryRoot,
    `apps/cloud-web/netlify/sites/${unit.id}`,
  );
  if (
    resolve(payload.workingDir) !== expectedWorkingDirectory ||
    realpathSync(payload.workingDir) !== expectedWorkingDirectory
  ) {
    fail("provider-member-deploy-config-working-directory-invalid");
  }
  const root = resolve(expectedWorkingDirectory, ".netlify/deploy-config");
  if (!isWithin(repositoryRoot, root) || existsSync(root)) {
    fail("provider-member-deploy-config-preexisting");
  }
  if (unit.id !== "member") return null;
  const providerDeployId = validateIdentity(
    payload.environment.DEPLOY_ID,
    NETLIFY_DEPLOY_ID_PATTERN,
    "provider-member-deploy-id-invalid",
  );
  const expectation = memberDeployConfigExpectation(
    { providerDeployId, unitId: unit.id },
    payload.environment,
    "provider-member-skew-protection-identity-invalid",
  );
  mkdirSync(root, { mode: 0o700 });
  const path = resolve(root, "deploy-config.json");
  writeFileSync(path, CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES, { flag: "wx", mode: 0o600 });
  chmodSync(path, 0o600);
  const binding = assertCanonicalMemberDeployConfig(
    root,
    {
      exactSensitiveValues: sensitiveValues(payload.environment),
      repositoryRoot,
    },
    expectation,
  );
  if (binding?.files?.[0]?.path !== MEMBER_DEPLOY_CONFIG_SOURCE_PATH) {
    fail("provider-member-deploy-config-path-invalid");
  }
  return binding;
}

function assertCanonicalMemberEdgeManifest(root, context) {
  const files = listFiles(root);
  const manifestPath = resolve(root, "manifest.json");
  if (files.length !== 1 || files[0] !== manifestPath) {
    fail("member-edge-manifest-inventory-invalid");
  }
  const stat = lstatSync(manifestPath);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (stat.mode & 0o022) !== 0) {
    fail("member-edge-manifest-file-invalid");
  }
  const manifest = parseJson(readFileSync(manifestPath), "member-edge-manifest-json-invalid");
  if (
    !exactObjectKeys(manifest, ["functions", "version"]) ||
    manifest.version !== 1 ||
    !Array.isArray(manifest.functions) ||
    manifest.functions.length !== 0
  ) {
    fail("member-edge-manifest-content-invalid");
  }
  return scanRoot("edgeManifest", root, context);
}

function assertCanonicalMemberDeployConfig(root, context, expectation) {
  if (expectation === null) {
    if (existsSync(root)) fail("member-deploy-config-unexpected");
    return null;
  }
  if (!existsSync(root)) fail("member-deploy-config-missing");
  const rootStat = lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || realpathSync(root) !== root) {
    fail("member-deploy-config-root-invalid");
  }
  const entries = readdirSync(root, { withFileTypes: true });
  if (
    entries.length !== 1 ||
    entries[0]?.name !== "deploy-config.json" ||
    !entries[0].isFile() ||
    entries[0].isSymbolicLink()
  ) {
    fail("member-deploy-config-inventory-invalid");
  }
  const path = resolve(root, "deploy-config.json");
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (stat.mode & 0o022) !== 0) {
    fail("member-deploy-config-file-invalid");
  }
  const bytes = readFileSync(path);
  const after = lstatSync(path);
  const afterEntries = readdirSync(root, { withFileTypes: true });
  if (
    bytes.byteLength !== stat.size ||
    stat.dev !== after.dev ||
    stat.ino !== after.ino ||
    stat.size !== after.size ||
    stat.mtimeMs !== after.mtimeMs ||
    stat.ctimeMs !== after.ctimeMs ||
    afterEntries.length !== 1 ||
    afterEntries[0]?.name !== "deploy-config.json" ||
    !afterEntries[0].isFile() ||
    afterEntries[0].isSymbolicLink()
  ) {
    fail("member-deploy-config-changed-during-read");
  }
  if (!bytes.equals(CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES)) {
    fail("member-deploy-config-content-invalid");
  }
  const repositoryPath = assertSafeArtifactPath(repositoryRelative(context.repositoryRoot, path));
  assertSafeArtifactBytes(bytes, context.exactSensitiveValues, repositoryPath);
  return {
    files: [{ bytes: bytes.byteLength, path: repositoryPath, sha256: sha256(bytes) }],
    name: "deployConfig",
    providerDeployId: expectation.providerDeployId,
    skewProtectionTokenSha256: expectation.skewProtectionTokenSha256,
  };
}

function expectedMemberRegionalBlobNames() {
  return MEMBER_REGIONAL_BLOB_KEYS.map((key) =>
    Buffer.from(key, "utf8").toString("base64url"),
  ).sort();
}

function strictBase64Bytes(value, code) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(value)
  ) {
    fail(code);
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) fail(code);
  return bytes;
}

function assertSafeDecodedBlobBytes(bytes, context, artifactPath) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("member-regional-decoded-utf8-invalid");
  }
  if (
    !Buffer.from(text, "utf8").equals(bytes) ||
    [...text].some((character) => {
      const codePoint = character.codePointAt(0);
      return (
        (codePoint < 0x20 && character !== "\t" && character !== "\n" && character !== "\r") ||
        codePoint === 0x7f
      );
    })
  ) {
    fail("member-regional-decoded-text-invalid");
  }
  assertSafeArtifactBytes(bytes, context.exactSensitiveValues, artifactPath);
}

function expectedMemberSegmentPaths(key) {
  if (key === "/_not-found" || key === "/_global-error") {
    return ["/_tree", "/_full", `${key}/__PAGE__`, key, "/_index", "/_head"];
  }
  const publicGroup = "/!KHB1YmxpYyk";
  const route = key === "/index" ? publicGroup : `${publicGroup}${key}`;
  const ancestors = [
    ...(key === "/auth/callback" ? [`${publicGroup}/auth`] : []),
    ...(key === "/index" ? [] : [publicGroup]),
  ];
  return ["/_tree", "/_full", `${route}/__PAGE__`, route, ...ancestors, "/_index", "/_head"];
}

function validateAppPageBlob(key, bytes, context, artifactPath) {
  const root = parseMemberRegionalJson(bytes, "member-regional-blob-json-invalid");
  if (
    !exactObjectKeys(root, ["lastModified", "value"]) ||
    !Number.isSafeInteger(root.lastModified) ||
    root.lastModified <= 0 ||
    !isPlainObject(root.value)
  ) {
    fail("member-regional-app-page-root-invalid");
  }
  const expectedStatus = key === "/_not-found" ? 404 : key === "/_global-error" ? 500 : null;
  const valueKeys = [
    "headers",
    "html",
    "kind",
    "revalidate",
    "rscData",
    "segmentData",
    "segmentPaths",
    ...(expectedStatus === null ? [] : ["status"]),
  ];
  const value = root.value;
  if (
    !exactObjectKeys(value, valueKeys) ||
    value.kind !== "APP_PAGE" ||
    value.revalidate !== false ||
    (expectedStatus === null ? Object.hasOwn(value, "status") : value.status !== expectedStatus) ||
    typeof value.html !== "string" ||
    value.html.length === 0 ||
    !isPlainObject(value.headers) ||
    !exactObjectKeys(value.headers, [
      "x-next-cache-tags",
      "x-nextjs-prerender",
      "x-nextjs-stale-time",
    ]) ||
    value.headers["x-nextjs-prerender"] !== "1" ||
    value.headers["x-nextjs-stale-time"] !== "300" ||
    typeof value.headers["x-next-cache-tags"] !== "string" ||
    !/^_N_T_\/[A-Za-z0-9_!()/.,-]+(?:,_N_T_\/[A-Za-z0-9_!()/.,-]+)*$/u.test(
      value.headers["x-next-cache-tags"],
    ) ||
    !isPlainObject(value.segmentData) ||
    !Array.isArray(value.segmentPaths) ||
    value.segmentPaths.length === 0 ||
    new Set(value.segmentPaths).size !== value.segmentPaths.length ||
    value.segmentPaths.some(
      (path) => typeof path !== "string" || !/^\/[A-Za-z0-9_!()/.-]+$/u.test(path),
    ) ||
    JSON.stringify(value.segmentPaths) !== JSON.stringify(Object.keys(value.segmentData)) ||
    JSON.stringify(value.segmentPaths) !== JSON.stringify(expectedMemberSegmentPaths(key))
  ) {
    fail("member-regional-app-page-value-invalid");
  }
  assertSafeDecodedBlobBytes(Buffer.from(value.html, "utf8"), context, `${artifactPath}#html`);
  const rscData = strictBase64Bytes(value.rscData, "member-regional-rsc-base64-invalid");
  assertSafeDecodedBlobBytes(rscData, context, `${artifactPath}#rscData`);
  for (const [segmentPath, encoded] of Object.entries(value.segmentData)) {
    const segment = strictBase64Bytes(encoded, "member-regional-segment-base64-invalid");
    assertSafeDecodedBlobBytes(segment, context, `${artifactPath}#segment:${segmentPath}`);
  }
  if (value.segmentData["/_full"] !== value.rscData) {
    fail("member-regional-full-segment-mismatch");
  }
  return value.html;
}

function validateStaticErrorBlob(bytes, context, artifactPath) {
  const root = parseMemberRegionalJson(bytes, "member-regional-static-error-json-invalid");
  if (
    !exactObjectKeys(root, ["html", "isFullyStaticPage"]) ||
    root.isFullyStaticPage !== true ||
    typeof root.html !== "string" ||
    root.html.length === 0
  ) {
    fail("member-regional-static-error-invalid");
  }
  assertSafeDecodedBlobBytes(Buffer.from(root.html, "utf8"), context, `${artifactPath}#html`);
  return root.html;
}

function parseMemberRegionalJson(bytes, code) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("member-regional-blob-utf8-invalid");
  }
  if (!Buffer.from(text, "utf8").equals(bytes)) fail("member-regional-blob-utf8-invalid");
  return parseJson(text, code);
}

function validateMemberRegionalBlobPayloads(entries, context) {
  const appPageHtml = new Map();
  const staticHtml = new Map();
  let totalBytes = 0;
  for (const { bytes, key, path } of entries) {
    totalBytes += bytes.byteLength;
    if (
      bytes.byteLength > MAX_MEMBER_REGIONAL_BLOB_BYTES ||
      totalBytes > MAX_MEMBER_REGIONAL_BLOBS_TOTAL_BYTES
    ) {
      fail("member-regional-blob-size-forbidden");
    }
    const artifactPath = repositoryRelative(context.repositoryRoot, path);
    assertSafeArtifactBytes(bytes, context.exactSensitiveValues, artifactPath);
    if (key === "404.html" || key === "500.html") {
      staticHtml.set(key, validateStaticErrorBlob(bytes, context, artifactPath));
    } else {
      appPageHtml.set(key, validateAppPageBlob(key, bytes, context, artifactPath));
    }
  }
  if (
    staticHtml.get("404.html") !== appPageHtml.get("/_not-found") ||
    staticHtml.get("500.html") !== appPageHtml.get("/_global-error")
  ) {
    fail("member-regional-static-error-html-mismatch");
  }
}

function decodeMemberRegionalBlobName(name) {
  if (typeof name !== "string" || !/^[A-Za-z0-9_-]+$/u.test(name)) {
    fail("member-regional-blob-name-base64-invalid");
  }
  let bytes;
  let key;
  try {
    bytes = Buffer.from(name, "base64url");
    key = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("member-regional-blob-name-base64-invalid");
  }
  if (
    key.length === 0 ||
    !Buffer.from(key, "utf8").equals(bytes) ||
    Buffer.from(key, "utf8").toString("base64url") !== name
  ) {
    fail("member-regional-blob-name-base64-invalid");
  }
  return key;
}

function readCanonicalMemberRegionalBlobEntries(root, context) {
  if (!existsSync(root)) fail("required-artifact-root-missing");
  const rootStat = lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    fail("member-regional-blob-root-invalid");
  }
  const directoryEntries = readdirSync(root, { withFileTypes: true }).sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  );
  if (directoryEntries.length !== MEMBER_REGIONAL_BLOB_KEYS.length) {
    fail("member-regional-blob-inventory-invalid");
  }
  const expectedNames = expectedMemberRegionalBlobNames();
  const names = directoryEntries.map(({ name }) => name);
  if (
    JSON.stringify(names) !== JSON.stringify(expectedNames) ||
    new Set(names).size !== names.length
  ) {
    fail("member-regional-blob-inventory-invalid");
  }

  const semanticKeys = new Set();
  let totalBytes = 0;
  const entries = directoryEntries.map((directoryEntry) => {
    const path = resolve(root, directoryEntry.name);
    const stat = lstatSync(path);
    if (
      directoryEntry.isSymbolicLink() ||
      !directoryEntry.isFile() ||
      dirname(path) !== root ||
      !stat.isFile() ||
      stat.isSymbolicLink() ||
      stat.nlink !== 1 ||
      (stat.mode & 0o022) !== 0
    ) {
      fail("member-regional-blob-file-invalid");
    }
    totalBytes += stat.size;
    if (
      stat.size > MAX_MEMBER_REGIONAL_BLOB_BYTES ||
      totalBytes > MAX_MEMBER_REGIONAL_BLOBS_TOTAL_BYTES
    ) {
      fail("member-regional-blob-size-forbidden");
    }
    const key = decodeMemberRegionalBlobName(directoryEntry.name);
    if (!MEMBER_REGIONAL_BLOB_KEYS.includes(key) || semanticKeys.has(key)) {
      fail("member-regional-blob-inventory-invalid");
    }
    semanticKeys.add(key);
    const bytes = readFileSync(path);
    if (bytes.byteLength !== stat.size) fail("member-regional-blob-file-changed");
    return { bytes, key, name: directoryEntry.name, path };
  });
  if (semanticKeys.size !== MEMBER_REGIONAL_BLOB_KEYS.length) {
    fail("member-regional-blob-inventory-invalid");
  }
  validateMemberRegionalBlobPayloads(entries, context);
  return entries;
}

function freezeCanonicalMemberRegionalBlobs(root, context) {
  const sourceEntries = readCanonicalMemberRegionalBlobEntries(root, context);
  const files = sourceEntries.map(({ bytes, path }) => ({
    bytes: bytes.byteLength,
    path: assertSafeArtifactPath(repositoryRelative(context.repositoryRoot, path)),
    sha256: sha256(bytes),
  }));
  const regionalBlobs = {
    files,
    name: "regionalBlobs",
    policyVersion: MEMBER_REGIONAL_BLOB_POLICY_VERSION,
  };
  const entries = Object.freeze(
    sourceEntries.map(({ bytes, key, name }) =>
      Object.freeze({
        data: bytes,
        key: name,
        metadata: Object.freeze({}),
        semanticKey: key,
        sha256: sha256(bytes),
      }),
    ),
  );
  return { entries, regionalBlobs };
}

function assertCanonicalMemberRegionalBlobs(root, context) {
  return freezeCanonicalMemberRegionalBlobs(root, context).regionalBlobs;
}

function inspectPostBuildAuthorities(constants, outputRoot, context, deployConfigExpectation) {
  const edgeRoot = resolve(outputRoot, "edge-functions");
  const deployConfigRoot = resolve(outputRoot, "deploy-config");
  const legacyBlobs = resolve(outputRoot, "blobs/deploy");
  const regionalBlobs = resolve(outputRoot, "deploy/v1/blobs/deploy");
  const v1Blobs = resolve(outputRoot, "v1/blobs/deploy");
  for (const path of [
    constants.DB_MIGRATIONS_SRC,
    constants.DB_MIGRATIONS_DIST,
    resolve(outputRoot, "internal/db/migrations"),
    legacyBlobs,
    v1Blobs,
  ]) {
    if (typeof path === "string") assertEmptyAuthority(path);
  }
  if (
    typeof constants.EDGE_FUNCTIONS_DIST === "string" &&
    resolve(constants.EDGE_FUNCTIONS_DIST) !== edgeRoot
  ) {
    assertEmptyAuthority(constants.EDGE_FUNCTIONS_DIST);
  }
  if (context.unit.id === "member") {
    const deployConfig = assertCanonicalMemberDeployConfig(
      deployConfigRoot,
      context,
      deployConfigExpectation,
    );
    return {
      edgeManifest: assertCanonicalMemberEdgeManifest(edgeRoot, context),
      regionalBlobs: assertCanonicalMemberRegionalBlobs(regionalBlobs, context),
      ...(deployConfig === null ? {} : { deployConfig }),
    };
  }
  if (existsSync(deployConfigRoot)) fail("unexpected-post-build-authority");
  assertEmptyAuthority(edgeRoot);
  assertEmptyAuthority(regionalBlobs);
  return null;
}

function scanExactUploadEntries(entries, kind, exactSensitiveValues, { allowEmpty = false } = {}) {
  if (!Array.isArray(entries) || (!allowEmpty && entries.length === 0)) {
    fail(`pre-upload-${kind}-missing`);
  }
  const names = new Set();
  return entries
    .map((entry) => {
      if (!isPlainObject(entry) || typeof entry.path !== "string") {
        fail(`pre-upload-${kind}-entry-invalid`);
      }
      const path = assertSafeArtifactPath(entry.path);
      if (names.has(path)) fail("pre-upload-path-duplicate");
      names.add(path);
      let bytes;
      if (Buffer.isBuffer(entry.bytes)) bytes = entry.bytes;
      else if (entry.bytes instanceof Uint8Array) bytes = Buffer.from(entry.bytes);
      else fail(`pre-upload-${kind}-bytes-invalid`);
      assertSafeArtifactBytes(bytes, exactSensitiveValues, path);
      if (kind === "functions") {
        if (!path.endsWith(".zip")) fail("pre-upload-function-not-zip");
        inspectFunctionZip(bytes, exactSensitiveValues);
      }
      return { bytes: bytes.byteLength, path, sha256: sha256(bytes) };
    })
    .sort((left, right) => left.path.localeCompare(right.path));
}

function assertClosedNetlifyUploadNamespace(files, unitId) {
  for (const { path } of files) {
    const normalized = path.normalize("NFKC");
    const firstSegment = normalized.split("/")[0]?.toLowerCase();
    if (firstSegment?.startsWith(".netlify") !== true) continue;
    if (unitId === "member" && path === MEMBER_DEPLOY_CONFIG_UPLOAD_PATH) continue;
    fail("pre-upload-reserved-netlify-namespace-forbidden");
  }
}

function validatedBlobAttestation(value, unitId, postBuild) {
  if (
    !isPlainObject(value) ||
    !exactObjectKeys(value, ["emptyRoots", "regionalBlobs", "sentinel", "sha256", "unitId"]) ||
    value.sentinel !== AGNG_GUARDED_DEPLOY_PATCH_V1 ||
    value.unitId !== unitId ||
    typeof value.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(value.sha256)
  ) {
    fail("pre-upload-blob-attestation-invalid");
  }
  const unsigned = {
    sentinel: value.sentinel,
    emptyRoots: value.emptyRoots,
    regionalBlobs: value.regionalBlobs,
    unitId: value.unitId,
  };
  if (sha256(Buffer.from(JSON.stringify(unsigned), "utf8")) !== value.sha256) {
    fail("pre-upload-blob-attestation-invalid");
  }
  if (unitId === "member") {
    if (JSON.stringify(value.emptyRoots) !== JSON.stringify(["legacy", "v1"])) {
      fail("pre-upload-blob-attestation-invalid");
    }
    const regionalBlobs = validatedMemberRegionalBlobRoot(
      value.regionalBlobs,
      "pre-upload-regional-blobs-invalid",
    );
    if (JSON.stringify(regionalBlobs) !== JSON.stringify(postBuild.memberRegionalBlobs)) {
      fail("pre-upload-regional-blobs-post-build-mismatch");
    }
    return regionalBlobs;
  }
  if (
    JSON.stringify(value.emptyRoots) !== JSON.stringify(["legacy", "regional", "v1"]) ||
    value.regionalBlobs !== null ||
    postBuild.memberRegionalBlobs !== null
  ) {
    fail("pre-upload-blob-attestation-invalid");
  }
  return null;
}

function assertNoFunctionRegionOverrides(value) {
  const seen = new WeakSet();

  const visit = (candidate) => {
    if (candidate === null || typeof candidate !== "object") return;
    if (seen.has(candidate)) return;
    seen.add(candidate);

    if (
      (Object.hasOwn(candidate, "region") && candidate.region !== undefined) ||
      (Object.hasOwn(candidate, "regions") && candidate.regions !== undefined)
    ) {
      fail("pre-upload-function-region-override-forbidden");
    }
    if (Array.isArray(candidate)) {
      for (const entry of candidate) visit(entry);
      return;
    }
    if (isPlainObject(candidate)) {
      for (const entry of Object.values(candidate)) visit(entry);
    }
  };

  visit(value);
}

function assertDeployConfigUploadAuthority(
  checkedFiles,
  providerAuthorities,
  unitId,
  postBuild,
  deployConfigExpectation,
) {
  if (
    !isPlainObject(providerAuthorities) ||
    !exactObjectKeys(providerAuthorities, ["blobs", "dbMigrations", "edgeFunctions"]) ||
    !Array.isArray(providerAuthorities.dbMigrations) ||
    providerAuthorities.dbMigrations.length !== 0 ||
    !Array.isArray(providerAuthorities.edgeFunctions)
  ) {
    fail("pre-upload-provider-authority-invalid");
  }
  const deployConfigUploads = checkedFiles.filter(
    ({ path }) =>
      path === MEMBER_DEPLOY_CONFIG_UPLOAD_PATH || path.startsWith(".netlify/deploy-config/"),
  );
  if (unitId !== "member") {
    if (deployConfigUploads.length !== 0 || providerAuthorities.edgeFunctions.length !== 0) {
      fail("pre-upload-unexpected-provider-authority");
    }
    if (postBuild.memberDeployConfig !== null) {
      fail("pre-upload-member-deploy-config-unexpected");
    }
    if (deployConfigExpectation !== null) fail("pre-upload-unexpected-provider-authority");
    return null;
  }
  const upload = deployConfigUploads[0];
  if (
    postBuild.memberDeployConfig !== null ||
    deployConfigExpectation === null ||
    deployConfigUploads.length !== 1 ||
    upload?.path !== MEMBER_DEPLOY_CONFIG_UPLOAD_PATH ||
    upload.bytes !== CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES.byteLength ||
    upload.sha256 !== CANONICAL_MEMBER_DEPLOY_CONFIG_SHA256 ||
    JSON.stringify(providerAuthorities.edgeFunctions) !==
      JSON.stringify([MEMBER_DEPLOY_CONFIG_UPLOAD_PATH])
  ) {
    fail("pre-upload-member-deploy-config-mismatch");
  }
  return {
    files: [
      {
        bytes: CANONICAL_MEMBER_DEPLOY_CONFIG_BYTES.byteLength,
        path: MEMBER_DEPLOY_CONFIG_SOURCE_PATH,
        sha256: CANONICAL_MEMBER_DEPLOY_CONFIG_SHA256,
      },
    ],
    name: "deployConfig",
    providerDeployId: deployConfigExpectation.providerDeployId,
    skewProtectionTokenSha256: deployConfigExpectation.skewProtectionTokenSha256,
  };
}

function validatedSafeBaselineBlobAttestation(value, unitId) {
  if (
    !isPlainObject(value) ||
    !exactObjectKeys(value, [
      "deployMode",
      "emptyRoots",
      "regionalBlobs",
      "sentinel",
      "sha256",
      "unitId",
    ]) ||
    value.deployMode !== SAFE_BASELINE_DEPLOY_MODE ||
    value.sentinel !== AGNG_GUARDED_DEPLOY_PATCH_V1 ||
    value.unitId !== unitId ||
    JSON.stringify(value.emptyRoots) !== JSON.stringify(["legacy", "regional", "v1"]) ||
    value.regionalBlobs !== null ||
    typeof value.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(value.sha256)
  ) {
    fail("safe-baseline-blob-attestation-invalid");
  }
  const unsigned = {
    deployMode: value.deployMode,
    emptyRoots: value.emptyRoots,
    regionalBlobs: value.regionalBlobs,
    sentinel: value.sentinel,
    unitId: value.unitId,
  };
  if (sha256(Buffer.from(JSON.stringify(unsigned), "utf8")) !== value.sha256) {
    fail("safe-baseline-blob-attestation-invalid");
  }
  return value;
}

function assertSafeBaselineDeployBody(deployBody, fnConfig, schedules, staticFile) {
  if (!isPlainObject(deployBody) || !isPlainObject(fnConfig) || !Array.isArray(schedules)) {
    fail("safe-baseline-provider-payload-invalid");
  }
  const allowedDeployKeys = [
    "async",
    "branch",
    "build_version",
    "draft",
    "files",
    "framework",
    "framework_version",
    "functions",
  ];
  if (
    Object.keys(deployBody).some((key) => !allowedDeployKeys.includes(key)) ||
    Object.hasOwn(deployBody, "functions_config") ||
    Object.hasOwn(deployBody, "function_schedules") ||
    !isPlainObject(deployBody.files) ||
    !isPlainObject(deployBody.functions) ||
    JSON.stringify(Object.keys(deployBody.files)) !== JSON.stringify([staticFile.path]) ||
    Object.keys(deployBody.functions).length !== 0 ||
    Object.keys(fnConfig).length !== 0 ||
    schedules.length !== 0
  ) {
    fail("safe-baseline-provider-payload-authority-forbidden");
  }
  const providerDigest = deployBody.files[staticFile.path];
  if (
    typeof providerDigest !== "string" ||
    !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(providerDigest)
  ) {
    fail("safe-baseline-provider-static-file-invalid");
  }
}

function freezeSafeBaselinePreUploadPayload({
  checkedCommit,
  checkedConfigBytes,
  checkedFiles,
  checkedFunctions,
  checkedGuardInvocationId,
  checkedNonce,
  checkedRepositoryRoot,
  checkedSiteId,
  environment,
  metadata,
  providerAuthorities,
  providerDeployId,
  unitId,
}) {
  if (
    checkedConfigBytes.byteLength !== 0 ||
    checkedFunctions.length !== 0 ||
    checkedFiles.length !== 1 ||
    checkedFiles[0]?.path !== SAFE_BASELINE_404_PATH ||
    checkedFiles[0]?.bytes !== SAFE_BASELINE_404_BYTES ||
    checkedFiles[0]?.sha256 !== SAFE_BASELINE_404_SHA256
  ) {
    fail("safe-baseline-upload-inventory-mismatch");
  }
  if (
    !isPlainObject(providerAuthorities) ||
    !exactObjectKeys(providerAuthorities, ["blobs", "dbMigrations", "edgeFunctions"]) ||
    Object.values(providerAuthorities).some(
      (authority) => !Array.isArray(authority) || authority.length !== 0,
    )
  ) {
    fail("safe-baseline-provider-authority-forbidden");
  }
  if (!isPlainObject(metadata) || !Object.hasOwn(metadata, "beforeBlobs")) {
    fail("safe-baseline-provider-metadata-invalid");
  }
  validatedSafeBaselineBlobAttestation(metadata.beforeBlobs, unitId);
  assertSafeBaselineDeployBody(
    metadata.deployBody,
    metadata.fnConfig,
    metadata.schedules,
    checkedFiles[0],
  );

  const providerProjection = {
    blobs: [],
    buildPlugins: [],
    configFiles: [],
    databaseMigrations: [],
    edgeFunctions: [],
    environmentVariables: [],
    forms: [],
    functions: [],
    headers: [],
    identity: [],
    redirects: [],
    schedules: [],
    secrets: [],
    staticFiles: checkedFiles,
  };
  const baseline = validateVersionedSafeBaseline({
    providerProjection,
    repositoryRoot: checkedRepositoryRoot,
  });
  const payload = {
    config: null,
    files: checkedFiles,
    functions: [],
    providerProjectionSha256: baseline.evidence.providerProjectionSha256,
    safeBaselineEvidenceSha256: baseline.evidence.evidenceSha256,
  };
  const evidence = {
    schemaVersion: SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA,
    baselineVersion: SAFE_BASELINE_VERSION,
    commit: checkedCommit,
    createdAt: new Date().toISOString(),
    guardInvocationId: checkedGuardInvocationId,
    guardNonceSha256: sha256(Buffer.from(checkedNonce, "utf8")),
    payload,
    payloadSha256: sha256(Buffer.from(JSON.stringify(payload), "utf8")),
    providerDeployId,
    siteId: checkedSiteId,
    unitId,
  };
  const evidenceBaseValue = environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
  if (typeof evidenceBaseValue !== "string") fail("evidence-base-environment-missing");
  const evidenceBase = assertIgnoredEvidenceBase(checkedRepositoryRoot, evidenceBaseValue);
  const evidencePath = preUploadEvidencePathFor(evidenceBase, evidence);
  writeJsonAtomically(evidencePath, evidence, 0o600);
  if ((statSync(evidencePath).mode & 0o777) !== 0o600) {
    fail("safe-baseline-pre-upload-evidence-mode-invalid");
  }
  return { evidence, evidencePath };
}

function assertLiveProxyDeployBody(deployBody, fnConfig, schedules, expectedFiles) {
  if (
    !isPlainObject(deployBody) ||
    !isPlainObject(fnConfig) ||
    !Array.isArray(schedules) ||
    !isPlainObject(deployBody.files) ||
    (deployBody.functions !== undefined && !isPlainObject(deployBody.functions))
  ) {
    fail("live-proxy-provider-payload-invalid");
  }
  const allowedDeployKeys = [
    "async",
    "branch",
    "build_version",
    "draft",
    "files",
    "framework",
    "framework_version",
    "functions",
  ];
  if (
    Object.keys(deployBody).some((key) => !allowedDeployKeys.includes(key)) ||
    Object.hasOwn(deployBody, "functions_config") ||
    Object.hasOwn(deployBody, "function_schedules") ||
    Object.keys(deployBody.functions ?? {}).length !== 0 ||
    Object.keys(fnConfig).length !== 0 ||
    schedules.length !== 0 ||
    JSON.stringify(Object.keys(deployBody.files).sort()) !==
      JSON.stringify([...expectedFiles.keys()].sort())
  ) {
    fail("live-proxy-provider-authority-forbidden");
  }
  for (const [path, bytes] of expectedFiles) {
    const providerDigest = deployBody.files[path];
    if (
      providerDigest !== createHash("sha1").update(bytes).digest("hex") &&
      providerDigest !== sha256(bytes)
    ) {
      fail("live-proxy-provider-file-digest-invalid");
    }
  }
}

function freezeLiveProxyPreUploadPayload({
  checkedCommit,
  checkedConfigBytes,
  checkedFiles,
  checkedFunctions,
  checkedGuardInvocationId,
  checkedNonce,
  checkedRepositoryRoot,
  checkedSiteId,
  controlAuthority,
  environment,
  metadata,
  providerAuthorities,
  providerDeployId,
  unitId,
}) {
  assertLiveProxyUnitAndSite(unitId, checkedSiteId);
  const artifactEvidenceSha256 = environment[LIVE_PROXY_ARTIFACT_EVIDENCE_ENVIRONMENT_NAME];
  if (
    typeof artifactEvidenceSha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test(artifactEvidenceSha256)
  ) {
    fail("live-proxy-artifact-evidence-binding-invalid");
  }
  const expectedStatic = liveProxyExpectedArtifactBytes(checkedCommit);
  const expectedUpload = new Map([
    ...expectedStatic,
    ["netlify.toml", LIVE_PROXY_EXPECTED_CONFIG_BYTES],
  ]);
  if (
    !checkedConfigBytes.equals(LIVE_PROXY_EXPECTED_CONFIG_BYTES) ||
    checkedFunctions.length !== 0 ||
    checkedFiles.length !== expectedUpload.size ||
    JSON.stringify(checkedFiles.map(({ path }) => path).sort()) !==
      JSON.stringify([...expectedUpload.keys()].sort())
  ) {
    fail("live-proxy-upload-inventory-mismatch");
  }
  for (const entry of checkedFiles) {
    const expectedBytes = expectedUpload.get(entry.path);
    if (
      expectedBytes === undefined ||
      entry.bytes !== expectedBytes.byteLength ||
      entry.sha256 !== sha256(expectedBytes)
    ) {
      fail("live-proxy-upload-file-identity-mismatch");
    }
  }
  if (
    !isPlainObject(providerAuthorities) ||
    !exactObjectKeys(providerAuthorities, ["blobs", "dbMigrations", "edgeFunctions"]) ||
    Object.values(providerAuthorities).some(
      (authority) => !Array.isArray(authority) || authority.length !== 0,
    )
  ) {
    fail("live-proxy-provider-authority-forbidden");
  }
  if (!isPlainObject(metadata) || !Object.hasOwn(metadata, "beforeBlobs")) {
    fail("live-proxy-provider-metadata-invalid");
  }
  validatedLiveProxyBlobAttestation(metadata.beforeBlobs, unitId);
  assertLiveProxyControlAuthority(controlAuthority, metadata.uploadConfig);
  assertLiveProxyDeployBody(
    metadata.deployBody,
    metadata.fnConfig,
    metadata.schedules,
    expectedUpload,
  );

  const payload = {
    artifactEvidenceSha256,
    artifactFiles: checkedFiles.filter(({ path }) => path !== "netlify.toml"),
    config: {
      bytes: checkedConfigBytes.byteLength,
      path: "netlify.toml",
      sha256: sha256(checkedConfigBytes),
    },
    functions: [],
    providerAuthority: {
      blobs: [],
      databaseMigrations: [],
      edgeFunctions: [],
      forms: [],
      functions: [],
      identity: [],
      redirects: [],
      schedules: [],
      secrets: [],
    },
    sourceHeadersSha256: sha256(LIVE_PROXY_EXPECTED_HEADER_BYTES),
  };
  const evidence = {
    schemaVersion: LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA,
    deployMode: LIVE_PROXY_DEPLOY_MODE,
    commit: checkedCommit,
    createdAt: new Date().toISOString(),
    guardInvocationId: checkedGuardInvocationId,
    guardNonceSha256: sha256(Buffer.from(checkedNonce, "utf8")),
    payload,
    payloadSha256: sha256(Buffer.from(JSON.stringify(payload), "utf8")),
    providerDeployId,
    siteId: checkedSiteId,
    unitId,
  };
  const evidenceBaseValue = environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
  if (typeof evidenceBaseValue !== "string") fail("evidence-base-environment-missing");
  const evidenceBase = assertIgnoredEvidenceBase(checkedRepositoryRoot, evidenceBaseValue);
  const evidencePath = preUploadEvidencePathFor(evidenceBase, evidence);
  writeJsonAtomically(evidencePath, evidence, 0o600);
  if ((statSync(evidencePath).mode & 0o777) !== 0o600) {
    fail("live-proxy-pre-upload-evidence-mode-invalid");
  }
  return { evidence, evidencePath };
}

export function freezePreUploadPayload({
  commit,
  configBytes,
  controlAuthority,
  deployId,
  environment = process.env,
  files,
  functions,
  guardInvocationId,
  metadata,
  nonce,
  providerAuthorities = {},
  repositoryRoot,
  siteId,
  unitId,
}) {
  const liveProxy = isLiveProxyMode(environment);
  const transportRoot = realpathSync(repositoryRoot);
  const checkedRepositoryRoot = liveProxy ? liveProxyRepositoryRoot(environment) : transportRoot;
  const unit = liveProxy
    ? assertLiveProxyUnitAndSite(unitId, siteId)
    : validateDeployManifest(checkedRepositoryRoot, unitId);
  const checkedSiteId = validateIdentity(
    siteId,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu,
    "pre-upload-site-id-invalid",
  );
  const providerDeployId = validateIdentity(
    deployId ?? environment.DEPLOY_ID,
    NETLIFY_DEPLOY_ID_PATTERN,
    "pre-upload-provider-deploy-id-invalid",
  );
  if (environment.DEPLOY_ID !== providerDeployId) {
    fail("pre-upload-provider-deploy-identity-mismatch");
  }
  const checkedCommit = validateIdentity(
    commit ?? environment.COMMIT_REF,
    /^[0-9a-f]{40}$/u,
    "pre-upload-commit-invalid",
  );
  const checkedNonce = validateIdentity(
    nonce ?? environment[UPLOAD_NONCE_ENVIRONMENT_NAME],
    /^[A-Za-z0-9_-]{16,128}$/u,
    "pre-upload-nonce-invalid",
  );
  const checkedGuardInvocationId = validateIdentity(
    guardInvocationId ?? environment[INVOCATION_ID_ENVIRONMENT_NAME],
    /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/u,
    "pre-upload-guard-invocation-id-invalid",
  );
  const safeBaseline = isSafeBaselineMode(environment);
  const exactSensitiveValues = sensitiveValues(environment);
  const checkedConfigBytes =
    typeof configBytes === "string"
      ? Buffer.from(configBytes, "utf8")
      : Buffer.isBuffer(configBytes)
        ? configBytes
        : configBytes instanceof Uint8Array
          ? Buffer.from(configBytes)
          : fail("pre-upload-config-bytes-invalid");
  assertSafeArtifactBytes(checkedConfigBytes, exactSensitiveValues);
  const checkedFiles = scanExactUploadEntries(files, "files", exactSensitiveValues);
  const checkedFunctions = scanExactUploadEntries(functions, "functions", exactSensitiveValues, {
    allowEmpty: safeBaseline || liveProxy,
  });
  if (safeBaseline) {
    return freezeSafeBaselinePreUploadPayload({
      checkedCommit,
      checkedConfigBytes,
      checkedFiles,
      checkedFunctions,
      checkedGuardInvocationId,
      checkedNonce,
      checkedRepositoryRoot,
      checkedSiteId,
      environment,
      metadata,
      providerAuthorities,
      providerDeployId,
      unitId,
    });
  }
  if (liveProxy) {
    return freezeLiveProxyPreUploadPayload({
      checkedCommit,
      checkedConfigBytes,
      checkedFiles,
      checkedFunctions,
      checkedGuardInvocationId,
      checkedNonce,
      checkedRepositoryRoot,
      checkedSiteId,
      controlAuthority,
      environment,
      metadata,
      providerAuthorities,
      providerDeployId,
      unitId,
    });
  }
  const deployConfigExpectation = memberDeployConfigExpectation(
    { providerDeployId, unitId },
    environment,
    "pre-upload-member-skew-protection-identity-invalid",
  );
  const expectedFunctionNames = [
    ...unit.entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, "")),
    ...(unit.id === "member" ? [NEXT_INTERNAL_FUNCTION.name] : []),
  ].sort();
  const actualFunctionNames = checkedFunctions.map(({ path }) => basename(path, ".zip")).sort();
  if (JSON.stringify(actualFunctionNames) !== JSON.stringify(expectedFunctionNames)) {
    fail("pre-upload-function-capability-mismatch");
  }
  assertClosedNetlifyUploadNamespace(checkedFiles, unit.id);
  const allPaths = [...checkedFiles, ...checkedFunctions].map(({ path }) => path);
  if (new Set(allPaths).size !== allPaths.length) fail("pre-upload-cross-kind-path-duplicate");

  const evidenceBaseValue = environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
  if (typeof evidenceBaseValue !== "string") fail("evidence-base-environment-missing");
  const evidenceBase = assertIgnoredEvidenceBase(checkedRepositoryRoot, evidenceBaseValue);
  const postBuild = loadPostBuildEvidenceBinding(evidenceBase, {
    commit: checkedCommit,
    guardInvocationId: checkedGuardInvocationId,
    memberDeployConfig: deployConfigExpectation,
    providerDeployId,
    siteId: checkedSiteId,
    unitId,
    preUpload: {
      configBytes: checkedConfigBytes,
      fileBytes: new Map(
        files.map(({ bytes, path }) => [path, Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)]),
      ),
      files: checkedFiles,
      functionBytes: new Map(
        functions.map(({ bytes, path }) => [
          path,
          Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes),
        ]),
      ),
      functions: checkedFunctions,
      controlAuthority,
      repositoryRoot: checkedRepositoryRoot,
      uploadConfig: metadata?.uploadConfig,
    },
  });
  const memberDeployConfig = assertDeployConfigUploadAuthority(
    checkedFiles,
    providerAuthorities,
    unitId,
    postBuild,
    deployConfigExpectation,
  );
  const providerBoundPostBuild = { ...postBuild, memberDeployConfig };
  if (!isPlainObject(metadata) || !Object.hasOwn(metadata, "beforeBlobs")) {
    fail("pre-upload-blob-attestation-missing");
  }
  assertExactPreUploadFunctionMetadata(
    unit,
    metadata.deployBody,
    metadata.fnConfig,
    metadata.schedules,
  );
  const regionalBlobs = validatedBlobAttestation(
    metadata.beforeBlobs,
    unitId,
    providerBoundPostBuild,
  );
  const providerBlobs = providerAuthorities.blobs;
  if (
    !Array.isArray(providerBlobs) ||
    JSON.stringify(providerBlobs) !== JSON.stringify(regionalBlobs?.files ?? [])
  ) {
    fail("pre-upload-provider-blob-authority-mismatch");
  }
  if (unitId === "member") {
    const memberUpload = checkedFunctions.find(
      ({ path }) => basename(path) === `${NEXT_INTERNAL_FUNCTION.name}.zip`,
    );
    if (memberUpload?.sha256 !== providerBoundPostBuild.memberNextHandler?.memberZipSha256) {
      fail("pre-upload-member-handler-zip-mismatch");
    }
  }
  let metadataSha256 = null;
  if (metadata !== undefined) {
    const checkedMetadata = uploadConfigValue(metadata, [], new WeakSet(), checkedRepositoryRoot);
    const metadataBytes = Buffer.from(JSON.stringify(checkedMetadata), "utf8");
    assertSafeArtifactBytes(metadataBytes, exactSensitiveValues);
    metadataSha256 = sha256(metadataBytes);
  }
  const payload = {
    config: { bytes: checkedConfigBytes.byteLength, sha256: sha256(checkedConfigBytes) },
    files: checkedFiles,
    functions: checkedFunctions,
    metadataSha256,
    postBuild: providerBoundPostBuild,
    regionalBlobs,
  };
  const evidence = {
    schemaVersion: "agng-netlify-preupload-evidence-v4",
    commit: checkedCommit,
    createdAt: new Date().toISOString(),
    guardInvocationId: checkedGuardInvocationId,
    guardNonceSha256: sha256(Buffer.from(checkedNonce, "utf8")),
    payload,
    payloadSha256: sha256(Buffer.from(JSON.stringify(payload), "utf8")),
    providerDeployId,
    siteId: checkedSiteId,
    unitId,
  };
  const evidencePath = preUploadEvidencePathFor(evidenceBase, evidence);
  writeJsonAtomically(evidencePath, evidence, 0o600);
  if ((statSync(evidencePath).mode & 0o777) !== 0o600) fail("pre-upload-evidence-mode-invalid");
  return { evidence, evidencePath };
}

function entriesFromByteMap(value, code) {
  const entries =
    value instanceof Map
      ? [...value.entries()]
      : isPlainObject(value)
        ? Object.entries(value)
        : null;
  if (entries === null) fail(`${code}-map-invalid`);
  return entries.map(([path, candidate]) => {
    if (Buffer.isBuffer(candidate) || candidate instanceof Uint8Array)
      return { bytes: candidate, path };
    if (
      isPlainObject(candidate) &&
      (Buffer.isBuffer(candidate.bytes) || candidate.bytes instanceof Uint8Array)
    ) {
      return { bytes: candidate.bytes, path };
    }
    fail(`${code}-map-entry-invalid`);
  });
}

function hashMapEntries(value, code) {
  const entries =
    value instanceof Map
      ? [...value.entries()]
      : isPlainObject(value)
        ? Object.entries(value)
        : null;
  if (entries === null) fail(`${code}-invalid`);
  return new Map(
    entries.map(([path, hash]) => {
      if (typeof path !== "string" || typeof hash !== "string" || !/^[0-9a-f]{64}$/u.test(hash)) {
        fail(`${code}-entry-invalid`);
      }
      return [path, hash];
    }),
  );
}

function assertFrozenHashes(entries, frozen, code) {
  const hashes = hashMapEntries(frozen, code);
  if (hashes.size !== entries.length) fail(`${code}-size-mismatch`);
  for (const entry of entries) {
    const bytes = Buffer.isBuffer(entry.bytes) ? entry.bytes : Buffer.from(entry.bytes);
    if (hashes.get(entry.path) !== sha256(bytes)) fail(`${code}-mismatch`);
  }
}

export async function executeGuardedProviderWritePipeline(callbacks) {
  if (
    !exactObjectKeys(callbacks, ["guard", "registerDeploy", "uploadBlobs", "uploadRequested"]) ||
    Object.values(callbacks).some((callback) => typeof callback !== "function")
  ) {
    fail("provider-write-pipeline-invalid");
  }
  await callbacks.guard();
  await callbacks.uploadBlobs();
  const registered = await callbacks.registerDeploy();
  const requested = await callbacks.uploadRequested(registered);
  return { registered, requested };
}

// This is intentionally not a Netlify Build lifecycle event. A pinned, locally patched CLI calls
// it immediately before upload with the exact bytes it is about to send.
export function guardNetlifyPreUpload(payload) {
  if (!isPlainObject(payload)) fail("pre-upload-payload-invalid");
  assertNoFunctionRegionOverrides(payload.fnConfig);
  const files = entriesFromByteMap(payload.files, "pre-upload-files");
  const functions = entriesFromByteMap(payload.functions, "pre-upload-functions");
  assertFrozenHashes(files, payload.frozenFileShaMap, "pre-upload-frozen-file-hashes");
  assertFrozenHashes(functions, payload.frozenFunctionShaMap, "pre-upload-frozen-function-hashes");
  return freezePreUploadPayload({
    commit: payload.commit,
    configBytes: payload.serializedConfigBody,
    controlAuthority: payload.controlAuthority,
    deployId: payload.providerDeployId,
    environment: payload.environment,
    files,
    functions,
    guardInvocationId: payload.guardInvocationId,
    metadata: {
      beforeBlobs: payload.beforeBlobs,
      deployBody: payload.deployBody,
      fnConfig: payload.fnConfig,
      schedules: payload.schedules,
      uploadConfig: payload.uploadConfig,
    },
    nonce: payload.nonce,
    providerAuthorities: payload.providerAuthorities,
    repositoryRoot: payload.repositoryRoot ?? payload.workingDir,
    siteId: payload.siteId,
    unitId: payload.unitId,
  });
}

export function freezeNetlifyRegionalBlobPayload(payload) {
  if (
    !isPlainObject(payload) ||
    !isPlainObject(payload.blobRoots) ||
    !isPlainObject(payload.environment) ||
    typeof payload.repositoryRoot !== "string"
  ) {
    fail("before-blobs-payload-invalid");
  }
  const keys = Object.keys(payload.blobRoots).sort();
  if (JSON.stringify(keys) !== JSON.stringify(["legacy", "regional", "v1"])) {
    fail("before-blobs-root-inventory-invalid");
  }
  const repositoryRoot = realpathSync(payload.repositoryRoot);
  const liveProxy = isLiveProxyMode(payload.environment);
  const unit = liveProxy
    ? assertLiveProxyUnitAndSite(payload.unitId, payload.environment.NETLIFY_SITE_ID)
    : validateDeployManifest(repositoryRoot, payload.unitId);
  const checkedRoots = {};
  const suffixes = {
    legacy: "/.netlify/blobs/deploy",
    regional: "/.netlify/deploy/v1/blobs/deploy",
    v1: "/.netlify/v1/blobs/deploy",
  };
  for (const key of keys) {
    const candidate = payload.blobRoots[key];
    if (typeof candidate !== "string") fail("before-blobs-root-path-invalid");
    const path = resolve(candidate);
    if (!isWithin(repositoryRoot, path) || !path.endsWith(suffixes[key])) {
      fail("before-blobs-root-path-invalid");
    }
    assertNoSymlinkComponents(repositoryRoot, path);
    checkedRoots[key] = path;
  }
  assertEmptyAuthority(checkedRoots.legacy);
  assertEmptyAuthority(checkedRoots.v1);

  const environment = payload.environment;
  const commit = validateIdentity(
    environment.COMMIT_REF ?? environment[COMMIT_ENVIRONMENT_NAME],
    /^[0-9a-f]{40}$/u,
    "before-blobs-commit-invalid",
  );
  const guardInvocationId = validateIdentity(
    environment[INVOCATION_ID_ENVIRONMENT_NAME],
    /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/u,
    "before-blobs-invocation-invalid",
  );
  const siteId = validateIdentity(
    environment.NETLIFY_SITE_ID,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu,
    "before-blobs-site-id-invalid",
  );
  const providerDeployId =
    typeof environment.DEPLOY_ID === "string" && environment.DEPLOY_ID !== "0"
      ? validateIdentity(
          environment.DEPLOY_ID,
          NETLIFY_DEPLOY_ID_PATTERN,
          "before-blobs-provider-deploy-id-invalid",
        )
      : null;
  if (liveProxy) {
    assertEmptyAuthority(checkedRoots.regional);
    return Object.freeze({
      attestation: createLiveProxyBlobAttestation(unit.id),
      entries: Object.freeze([]),
    });
  }
  if (isSafeBaselineMode(environment)) {
    assertEmptyAuthority(checkedRoots.regional);
    validateVersionedSafeBaseline({
      providerProjection: structuredClone(expectedSafeBaselineProviderProjection()),
      repositoryRoot,
    });
    const attestation = {
      deployMode: SAFE_BASELINE_DEPLOY_MODE,
      emptyRoots: ["legacy", "regional", "v1"],
      regionalBlobs: null,
      sentinel: AGNG_GUARDED_DEPLOY_PATCH_V1,
      unitId: unit.id,
    };
    const checkedAttestation = {
      ...attestation,
      sha256: sha256(Buffer.from(JSON.stringify(attestation), "utf8")),
    };
    return Object.freeze({
      attestation: Object.freeze(checkedAttestation),
      entries: Object.freeze([]),
    });
  }
  const deployConfigExpectation = memberDeployConfigExpectation(
    { providerDeployId, unitId: unit.id },
    environment,
    "before-blobs-member-skew-protection-identity-invalid",
  );
  const evidenceBaseValue = environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
  if (typeof evidenceBaseValue !== "string") fail("evidence-base-environment-missing");
  const evidenceBase = assertIgnoredEvidenceBase(repositoryRoot, evidenceBaseValue);
  const postBuild = loadPostBuildEvidenceBinding(evidenceBase, {
    commit,
    guardInvocationId,
    memberDeployConfig: deployConfigExpectation,
    providerDeployId,
    siteId,
    unitId: unit.id,
  });
  let regionalBlobs = null;
  let entries = Object.freeze([]);
  let emptyRoots = keys;
  if (unit.id === "member") {
    const frozen = freezeCanonicalMemberRegionalBlobs(checkedRoots.regional, {
      exactSensitiveValues: sensitiveValues(environment),
      repositoryRoot,
    });
    regionalBlobs = frozen.regionalBlobs;
    entries = frozen.entries;
    if (JSON.stringify(regionalBlobs) !== JSON.stringify(postBuild.memberRegionalBlobs)) {
      fail("before-blobs-post-build-mismatch");
    }
    emptyRoots = ["legacy", "v1"];
  } else {
    assertEmptyAuthority(checkedRoots.regional);
    if (postBuild.memberRegionalBlobs !== null) fail("before-blobs-nonmember-binding-invalid");
  }
  const attestation = {
    sentinel: AGNG_GUARDED_DEPLOY_PATCH_V1,
    emptyRoots,
    regionalBlobs,
    unitId: unit.id,
  };
  const checkedAttestation = {
    ...attestation,
    sha256: sha256(Buffer.from(JSON.stringify(attestation), "utf8")),
  };
  return Object.freeze({ attestation: checkedAttestation, entries });
}

export function guardNetlifyBeforeBlobs(payload) {
  return freezeNetlifyRegionalBlobPayload(payload).attestation;
}

export function guardNetlifyAfterBlobs(payload) {
  if (!isPlainObject(payload) || !isPlainObject(payload.beforeBlobs)) {
    fail("after-blobs-payload-invalid");
  }
  const current = guardNetlifyBeforeBlobs(payload);
  if (
    typeof payload.beforeBlobs.sha256 !== "string" ||
    payload.beforeBlobs.sha256 !== current.sha256 ||
    JSON.stringify(payload.beforeBlobs) !== JSON.stringify(current)
  ) {
    fail("after-blobs-content-changed");
  }
  return current;
}

export const onPreUpload = guardNetlifyPreUpload;

export function runArtifactGuard({
  constants,
  environment = process.env,
  inputs,
  netlifyConfig,
  now = () => Date.now(),
  repositoryRoot: explicitRepositoryRoot,
}) {
  const unitId = inputs?.unit;
  const repositoryRoot = explicitRepositoryRoot
    ? realpathSync(explicitRepositoryRoot)
    : findRepositoryRoot(constants.CONFIG_PATH ?? process.cwd());
  const unit = validateDeployManifest(repositoryRoot, unitId);
  const publishDir = realpathSync(resolve(constants.PUBLISH_DIR));
  const functionsDist = realpathSync(resolve(constants.FUNCTIONS_DIST));
  if (!isWithin(repositoryRoot, publishDir) || !isWithin(repositoryRoot, functionsDist)) {
    fail("artifact-root-outside-repository");
  }
  if (basename(functionsDist) !== "functions") fail("functions-dist-layout-invalid");
  const outputRoot = dirname(functionsDist);
  const exactSensitiveValues = sensitiveValues(environment);
  const context = {
    exactSensitiveValues,
    functionsDist,
    outputRoot,
    publishDir,
    repositoryRoot,
    unit,
  };
  const identity = resolveIdentity(constants, environment, unitId);
  const deployConfigExpectation = memberDeployConfigExpectation(
    identity,
    environment,
    "member-skew-protection-identity-invalid",
  );

  assertLastConfiguredUserPlugin(constants.CONFIG_PATH);
  assertMemberPublishStaged(context);
  const memberAuthorities = inspectPostBuildAuthorities(
    constants,
    outputRoot,
    context,
    deployConfigExpectation,
  );
  const normalizedConfig = assertNormalizedConfigAuthority(netlifyConfig, context);
  let memberNextHandler = null;
  if (unit.id === "member") {
    const sanitizerResult = runArtifactSanitizer({
      constants,
      inputs,
      repositoryRoot,
    });
    if (!sanitizerResult.idempotent) fail("next-handler-sanitizer-post-build-state-invalid");
    const handlerRoot = resolve(outputRoot, "functions-internal", NEXT_INTERNAL_FUNCTION.name);
    const handlerZipPath = resolve(functionsDist, `${NEXT_INTERNAL_FUNCTION.name}.zip`);
    memberNextHandler = inspectMemberHandlerClosure(
      handlerRoot,
      readFileSync(handlerZipPath),
      exactSensitiveValues,
    );
    memberNextHandler.replacementCount = sanitizerResult.replacementCount;
  }
  const scanStartedAt = now();
  const manifestContext = validateAndRefreshFunctionManifest(context, scanStartedAt);
  const roots = {
    functions: scanRoot("functions", functionsDist, context, manifestContext),
    publish: scanRoot("publish", publishDir, context),
    ...(memberAuthorities ?? {}),
  };
  const scanCompletedAt = now();
  const manifestTtlRemainingMilliseconds =
    FUNCTION_MANIFEST_TTL_MILLISECONDS - (scanCompletedAt - scanStartedAt);
  if (manifestTtlRemainingMilliseconds <= MINIMUM_FUNCTION_MANIFEST_TTL_REMAINING_MILLISECONDS) {
    fail("function-manifest-cache-ttl-insufficient");
  }

  const evidenceBase = environment[EVIDENCE_BASE_ENVIRONMENT_NAME];
  if (typeof evidenceBase !== "string" || evidenceBase.length === 0) {
    fail("evidence-base-environment-missing");
  }
  const checkedEvidenceBase = assertIgnoredEvidenceBase(repositoryRoot, evidenceBase);
  const evidence = {
    schemaVersion: EVIDENCE_SCHEMA_VERSION,
    ...identity,
    createdAt: new Date(scanCompletedAt).toISOString(),
    artifactRootPaths: {
      functions: repositoryRelative(repositoryRoot, functionsDist),
      publish: repositoryRelative(repositoryRoot, publishDir),
    },
    configFiles: checkedConfigFileEvidence(context),
    netlifyBuildVersion: constants.NETLIFY_BUILD_VERSION,
    isLocal: constants.IS_LOCAL,
    netlifyConfigSha256: sha256(Buffer.from(JSON.stringify(normalizedConfig), "utf8")),
    rawControlFiles: rawControlFileEvidence(publishDir),
    functionManifestCache: {
      minimumRemainingMilliseconds: MINIMUM_FUNCTION_MANIFEST_TTL_REMAINING_MILLISECONDS,
      remainingMilliseconds: manifestTtlRemainingMilliseconds,
      ttlMilliseconds: FUNCTION_MANIFEST_TTL_MILLISECONDS,
    },
    functionBundleInputsSha256: manifestContext.functionBundleInputsSha256,
    uploadConfigSha256: uploadConfigAuthoritySha256(netlifyConfig, {
      environment,
      repositoryRoot,
    }),
    memberNextHandler,
    roots,
  };
  evidence.artifactSetSha256 = sha256(Buffer.from(JSON.stringify(roots), "utf8"));
  const evidencePath = evidencePathFor(checkedEvidenceBase, identity);
  writeJsonAtomically(evidencePath, evidence, 0o600);
  if (
    FUNCTION_MANIFEST_TTL_MILLISECONDS - (now() - scanStartedAt) <=
    MINIMUM_FUNCTION_MANIFEST_TTL_REMAINING_MILLISECONDS
  ) {
    unlinkSync(evidencePath);
    fail("function-manifest-cache-ttl-insufficient-after-evidence");
  }
  if ((statSync(evidencePath).mode & 0o777) !== 0o600) fail("evidence-mode-invalid");
  return { evidence, evidencePath };
}

export const onPostBuild = async ({ constants, inputs, netlifyConfig, utils }) => {
  try {
    runArtifactGuard({ constants, inputs, netlifyConfig });
    utils.status?.show?.({
      summary: "Final publish and Function artifacts passed the checked AG:NG guard.",
      title: "AG:NG artifact guard",
    });
  } catch (error) {
    const code =
      error instanceof ArtifactGuardError ? error.code : "unexpected-artifact-guard-error";
    utils.build.failBuild("AG:NG artifact guard rejected deployable output.", {
      error: new ArtifactGuardError(code),
    });
  }
};

export const onBuild = async ({ constants, inputs, utils }) => {
  try {
    const result = runArtifactSanitizer({ constants, inputs });
    if (inputs?.unit === "member") {
      utils.status?.show?.({
        summary: `Rebased ${String(result.replacementCount)} exact build-root references before Function packaging.`,
        title: "AG:NG member artifact sanitizer",
      });
    }
  } catch (error) {
    const code =
      error instanceof ArtifactGuardError ? error.code : "unexpected-artifact-sanitizer-error";
    utils.build.failBuild("AG:NG artifact sanitizer rejected staged member output.", {
      error: new ArtifactGuardError(code),
    });
  }
};
