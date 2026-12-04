import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, it, onTestFinished } from "vitest";

import {
  COMMIT_ENVIRONMENT_NAME,
  DEPLOY_MODE_ENVIRONMENT_NAME,
  EVIDENCE_BASE_ENVIRONMENT_NAME,
  INVOCATION_ID_ENVIRONMENT_NAME,
  NETLIFY_FUNCTION_RUNTIME_ROOT,
  SAFE_BASELINE_DEPLOY_MODE,
  SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA,
  assertSafeArtifactBytes,
  executeGuardedProviderAllocation,
  executeGuardedProviderWritePipeline,
  freezeNetlifyControlFiles,
  freezeNetlifyRegionalBlobPayload,
  guardNetlifyAfterBlobs,
  guardNetlifyBeforeBlobs,
  guardNetlifyBeforeProviderDeployCreation,
  guardNetlifyPreUpload,
  inspectFunctionZip,
  materializeNetlifyProviderDeployConfig,
  readStableRegularFileForTest,
  runArtifactSanitizer,
  runArtifactGuard,
  sanitizeNetlifyDeployConfig,
} from "../netlify/artifact-guard/index.js";

const repositoryRoot = resolve(import.meta.dirname, "../../..");

function write(path, value, options) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, value, options);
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

function zip(entries) {
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const content = Buffer.from(entry.content ?? "", "utf8");
    const checksum = crc32(content);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(content.byteLength, 18);
    local.writeUInt32LE(content.byteLength, 22);
    local.writeUInt16LE(name.byteLength, 26);
    localParts.push(local, name, content);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(content.byteLength, 20);
    central.writeUInt32LE(content.byteLength, 24);
    central.writeUInt16LE(name.byteLength, 28);
    central.writeUInt32LE(((entry.mode ?? 0o100644) * 0x10000) >>> 0, 38);
    central.writeUInt32LE(localOffset, 42);
    centralParts.push(central, name);
    localOffset += local.byteLength + name.byteLength + content.byteLength;
  }
  const centralDirectory = Buffer.concat(centralParts);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralDirectory.byteLength, 12);
  end.writeUInt32LE(localOffset, 16);
  return Buffer.concat([...localParts, centralDirectory, end]);
}

const SITE_ID = "11111111-1111-4111-8111-111111111111";
const COMMIT = "a".repeat(40);
const PROVIDER_DEPLOY_ID = "1234abcd12acde000111cdef";
const MEMBER_PROVIDER_DEPLOY_ID = "abcdefabcdefabcdefabcdef";
const MEMBER_SKEW_PROTECTION_TOKEN = "opaque-member-skew-protection-token-0001";
const memberDeployConfigUploadPath = ".netlify/deploy-config/deploy-config.json";
const memberDeployConfigBytes = Buffer.from(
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
const DATABASE_SECRET =
  "postgresql://agng_runtime:a-long-test-password@database.invalid:6543/postgres";
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

function manifestRateLimitTrafficRules(windowLimit) {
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

const fixtureFunctionManifestCapabilities = {
  member: {
    "identity-deletion-command": {
      routes: [
        {
          pattern: "/internal/v1/identity-deletions",
          literal: "/internal/v1/identity-deletions",
          methods: [],
        },
      ],
      trafficRules: manifestRateLimitTrafficRules(30),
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
      trafficRules: manifestRateLimitTrafficRules(120),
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
      trafficRules: manifestRateLimitTrafficRules(180),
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
const fixtureNextFunctionManifestCapabilities = {
  routes: [
    {
      pattern: "/*",
      expression: "^(?:\\/(.*))\\/?$",
      methods: [],
      prefer_static: true,
    },
  ],
};
const fixtureRuntimePolicy = {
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

function providerMetadata(unitId, userFunctionNames) {
  const fnConfig = {};
  const schedules = [];
  for (const name of userFunctionNames) {
    const capabilities = fixtureFunctionManifestCapabilities[unitId][name];
    const entry = {};
    if (capabilities.routes !== undefined) entry.routes = capabilities.routes;
    if (capabilities.trafficRules !== undefined) {
      entry.traffic_rules = providerTrafficRules(capabilities.trafficRules);
    }
    if (capabilities.eventSubscriptions !== undefined) {
      entry.event_subscriptions = capabilities.eventSubscriptions;
    }
    if (capabilities.schedule !== undefined) {
      schedules.push({ name, cron: capabilities.schedule });
    }
    if (Object.keys(entry).length !== 0) fnConfig[name] = entry;
  }
  const functionNames = [...userFunctionNames];
  if (unitId === "member") {
    functionNames.push("___netlify-server-handler");
    fnConfig["___netlify-server-handler"] = {
      display_name: "Next.js Server Handler",
      generator: "@netlify/plugin-nextjs@5.15.12",
      routes: fixtureNextFunctionManifestCapabilities.routes,
    };
  }
  const deployBody = {
    files: { "404.html": "a".repeat(40) },
    functions: Object.fromEntries(functionNames.map((name) => [name, "b".repeat(40)])),
    ...(Object.keys(fnConfig).length === 0 ? {} : { functions_config: fnConfig }),
    ...(schedules.length === 0 ? {} : { function_schedules: schedules }),
  };
  return { deployBody, fnConfig, schedules };
}
const memberIncludedFiles = [
  "**",
  "!**/node_modules/@img/sharp-darwin-*",
  "!**/node_modules/@img/sharp-darwin-*/**",
  "!**/node_modules/@img/sharp-libvips-darwin-*",
  "!**/node_modules/@img/sharp-libvips-darwin-*/**",
];
const memberRegionalBlobKeys = [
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
const memberRegionalBlobPolicyVersion = "agng-next-regional-blobs-v1";

function memberSegmentPaths(key) {
  if (key === "/_not-found" || key === "/_global-error") {
    return ["/_tree", "/_full", `${key}/__PAGE__`, key, "/_index", "/_head"];
  }
  const publicGroup = "/!KHB1YmxpYyk";
  const route = key === "/index" ? publicGroup : `${publicGroup}${key}`;
  return [
    "/_tree",
    "/_full",
    `${route}/__PAGE__`,
    route,
    ...(key === "/auth/callback" ? [`${publicGroup}/auth`] : []),
    ...(key === "/index" ? [] : [publicGroup]),
    "/_index",
    "/_head",
  ];
}

function memberAppPageBlob(key) {
  const html = `<html><body>static ${key}</body></html>`;
  const segmentPaths = memberSegmentPaths(key);
  const segmentData = Object.fromEntries(
    segmentPaths.map((path) => [
      path,
      Buffer.from(`rsc:${key}:${path}\n`, "utf8").toString("base64"),
    ]),
  );
  const full = Buffer.from(`rsc:${key}:/_full\n`, "utf8").toString("base64");
  segmentData["/_full"] = full;
  return {
    lastModified: 1_735_689_600_000,
    value: {
      kind: "APP_PAGE",
      html,
      rscData: full,
      segmentData,
      headers: {
        "x-next-cache-tags": `_N_T_/${key.replace(/^\//u, "") || "index"}`,
        "x-nextjs-prerender": "1",
        "x-nextjs-stale-time": "300",
      },
      segmentPaths,
      revalidate: false,
      ...(key === "/_not-found" ? { status: 404 } : {}),
      ...(key === "/_global-error" ? { status: 500 } : {}),
    },
  };
}

function memberRegionalBlobPayloads() {
  const appPages = new Map(
    memberRegionalBlobKeys
      .filter((key) => key !== "404.html" && key !== "500.html")
      .map((key) => [key, memberAppPageBlob(key)]),
  );
  return new Map([
    ...appPages,
    ["404.html", { html: appPages.get("/_not-found").value.html, isFullyStaticPage: true }],
    ["500.html", { html: appPages.get("/_global-error").value.html, isFullyStaticPage: true }],
  ]);
}

function createSanitizedMemberHandler(repositoryRoot, outputRoot) {
  const handlerRoot = resolve(outputRoot, "functions-internal/___netlify-server-handler");
  const sourcePackage = {
    name: "member-handler-fixture",
    version: "1.0.0",
    private: true,
    engines: { node: ">=24.18.0 <25", pnpm: ">=11.13.0 <12" },
    packageManager: "pnpm@11.13.0",
  };
  write(resolve(repositoryRoot, "package.json"), `${JSON.stringify(sourcePackage)}\n`);
  const files = new Map([
    ["___netlify-server-handler.mjs", "export default {};"],
    [
      "___netlify-server-handler.json",
      `${JSON.stringify({
        config: {
          name: "Next.js Server Handler",
          generator: "@netlify/plugin-nextjs@5.15.12",
          nodeBundler: "none",
          includedFiles: memberIncludedFiles,
          includedFilesBasePath: relative(repositoryRoot, handlerRoot).split("/").join("/"),
        },
        version: 1,
      })}\n`,
    ],
    [
      "package.json",
      `${JSON.stringify({
        name: sourcePackage.name,
        version: sourcePackage.version,
        private: true,
        engines: { node: sourcePackage.engines.node },
      })}\n`,
    ],
    [
      "apps/cloud-web/run-config.json",
      `${JSON.stringify({
        nextConfig: {
          outputFileTracingRoot: NETLIFY_FUNCTION_RUNTIME_ROOT,
          turbopack: { root: NETLIFY_FUNCTION_RUNTIME_ROOT },
        },
      })}\n`,
    ],
    [
      "apps/cloud-web/.next/required-server-files.json",
      `${JSON.stringify({
        config: {
          outputFileTracingRoot: NETLIFY_FUNCTION_RUNTIME_ROOT,
          turbopack: { root: NETLIFY_FUNCTION_RUNTIME_ROOT },
        },
        appDir: `${NETLIFY_FUNCTION_RUNTIME_ROOT}/apps/cloud-web`,
      })}\n`,
    ],
    [
      "apps/cloud-web/server.js",
      `const config={"outputFileTracingRoot":"${NETLIFY_FUNCTION_RUNTIME_ROOT}","turbopack":{"root":"${NETLIFY_FUNCTION_RUNTIME_ROOT}"}};`,
    ],
    [
      "apps/cloud-web/.next/server/chunks/111.js",
      `export const root="${NETLIFY_FUNCTION_RUNTIME_ROOT}/apps/cloud-web";`,
    ],
  ]);
  // The matching ZIP fixture below declares regular files as 0644. Pin the
  // extracted tree to that same deploy-artifact mode instead of inheriting the
  // test runner's umask (for example, a hardened 0077 host would create 0600
  // files and turn an otherwise identical archive into a false mismatch).
  for (const [path, content] of files) {
    const absolutePath = resolve(handlerRoot, path);
    write(absolutePath, content, { mode: 0o644 });
    chmodSync(absolutePath, 0o644);
  }
  return { files, handlerRoot };
}

function makeFixture({
  functionName: requestedFunctionName,
  member = false,
  unitId: requestedUnitId,
} = {}) {
  const repositoryRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-artifact-guard-")));
  const unitId = requestedUnitId ?? (member ? "member" : "device");
  const memberUnit = unitId === "member";
  const functionName = requestedFunctionName ?? (memberUnit ? "member-gateway" : "device-gateway");
  const functionCapabilities = fixtureFunctionManifestCapabilities[unitId]?.[functionName];
  if (functionCapabilities === undefined) throw new Error("Invalid Function fixture capability.");
  const functionsDirectory = resolve(repositoryRoot, `apps/cloud-web/netlify/deploy/${unitId}`);
  const outputRoot = resolve(repositoryRoot, `apps/cloud-web/netlify/sites/${unitId}/.netlify`);
  const functionsDist = resolve(outputRoot, "functions");
  const publishDir = resolve(
    repositoryRoot,
    memberUnit ? "apps/cloud-web/.next" : "apps/cloud-web/netlify/function-only-public",
  );
  const configPath = resolve(repositoryRoot, "netlify.toml");
  const evidenceBase = "apps/cloud-web/netlify/artifacts.local";

  mkdirSync(repositoryRoot, { recursive: true });
  const initialized = spawnSync("git", ["init", "-q"], {
    cwd: repositoryRoot,
    encoding: "utf8",
    shell: false,
  });
  if (initialized.status !== 0) throw new Error("Unable to initialize test repository.");
  write(resolve(repositoryRoot, ".gitignore"), "/apps/cloud-web/netlify/artifacts.local/\n");
  write(
    resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"),
    `${JSON.stringify({
      schemaVersion: "agng-netlify-deploy-units-v2",
      runtimePolicy: fixtureRuntimePolicy,
      deployUnits: [
        {
          id: unitId,
          configFile: "netlify.toml",
          functionsDirectory: `apps/cloud-web/netlify/deploy/${unitId}`,
          identity: memberUnit ? "required" : "forbidden",
          runtimeClass: memberUnit ? "member-serverless" : "function-only-serverless",
          entrypoints: [`${functionName}.ts`],
          entrypointClasses: {
            [`${functionName}.ts`]:
              functionName === "identity"
                ? "bounded-identity-event"
                : functionCapabilities.schedule === undefined
                  ? "bounded-http-gateway"
                  : "bounded-scheduled-task",
          },
          requiredEnvironment: ["CLOUD_PORTAL_BUILD_ID"],
        },
      ],
    })}\n`,
  );
  write(resolve(functionsDirectory, `${functionName}.ts`), "export default {};");
  const configSource = `[build]\n  publish = "publish"\n\n[[plugins]]\npackage = "./apps/cloud-web/netlify/artifact-guard"\n  [plugins.inputs]\n  unit = "${unitId}"\n`;
  write(configPath, configSource);
  write(
    resolve(repositoryRoot, `apps/cloud-web/netlify/sites/${unitId}/netlify.toml`),
    configSource,
  );

  if (memberUnit) {
    write(resolve(publishDir, "_next/static/chunk.js"), "export default 1;");
    write(
      resolve(outputRoot, "edge-functions/manifest.json"),
      `${JSON.stringify({ functions: [], version: 1 })}\n`,
    );
    for (const [key, payload] of memberRegionalBlobPayloads()) {
      write(
        resolve(outputRoot, "deploy/v1/blobs/deploy", Buffer.from(key).toString("base64url")),
        `${JSON.stringify(payload)}\n`,
      );
    }
  } else write(resolve(publishDir, "404.html"), "Not found");

  const functions = [
    {
      ...functionCapabilities,
      agngBundleInputs: [resolve(functionsDirectory, `${functionName}.ts`)],
      mainFile: resolve(functionsDirectory, `${functionName}.ts`),
      name: functionName,
      path: resolve(functionsDist, `${functionName}.zip`),
    },
  ];
  write(resolve(functionsDist, `${functionName}.zip`), zip([{ name: "index.mjs", content: "1" }]));

  if (memberUnit) {
    const { files, handlerRoot: internalRoot } = createSanitizedMemberHandler(
      repositoryRoot,
      outputRoot,
    );
    const mainFile = resolve(internalRoot, "___netlify-server-handler.mjs");
    const archive = resolve(functionsDist, "___netlify-server-handler.zip");
    write(
      archive,
      zip([
        ...[...files].map(([name, content]) => ({ content, name })),
        { name: "___netlify-bootstrap.mjs", content: "bootstrap" },
        { name: "___netlify-entry-point.mjs", content: "entry" },
        { name: "___netlify-metadata.json", content: "{}" },
      ]),
    );
    functions.push({
      ...fixtureNextFunctionManifestCapabilities,
      agngBundleInputs: [mainFile],
      displayName: "Next.js Server Handler",
      generator: "@netlify/plugin-nextjs@5.15.12",
      mainFile,
      name: "___netlify-server-handler",
      path: archive,
    });
  }

  write(
    resolve(functionsDist, "manifest.json"),
    `${JSON.stringify({ functions, timestamp: 1, version: 1 })}\n`,
  );

  const constants = {
    CONFIG_PATH: configPath,
    EDGE_FUNCTIONS_DIST: resolve(outputRoot, "edge-functions-dist"),
    FUNCTIONS_DIST: functionsDist,
    IS_LOCAL: true,
    NETLIFY_BUILD_VERSION: "35.15.0",
    PUBLISH_DIR: publishDir,
    SITE_ID,
  };
  const environment = {
    [COMMIT_ENVIRONMENT_NAME]: COMMIT,
    [EVIDENCE_BASE_ENVIRONMENT_NAME]: evidenceBase,
    [INVOCATION_ID_ENVIRONMENT_NAME]: "checked-local-build-0001",
    CLOUD_DATABASE_URL_DEVICE_RUNTIME: DATABASE_SECRET,
    NETLIFY_SITE_ID: SITE_ID,
  };
  const netlifyConfig = {
    build: { functions: functionsDirectory, publish: publishDir },
    edge_functions: [],
    functionsDirectory,
    headers: [{ for: "/*", values: { "Cache-Control": "private, no-store" } }],
  };
  const postBuildUploadConfig = sanitizeNetlifyDeployConfig(netlifyConfig, {
    environment,
    repositoryRoot,
  });
  return {
    constants,
    environment,
    evidenceBase,
    functionsDist,
    netlifyConfig,
    outputRoot,
    postBuildUploadConfig,
    repositoryRoot,
    uploadConfig: { ...postBuildUploadConfig, redirects: [] },
    run(overrides = {}) {
      return runArtifactGuard({
        constants,
        environment,
        inputs: { unit: unitId },
        netlifyConfig,
        repositoryRoot,
        ...overrides,
      });
    },
  };
}

function mutateFunctionManifest(fixture, functionName, mutate) {
  const manifestPath = resolve(fixture.functionsDist, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const entry = manifest.functions.find((candidate) => candidate.name === functionName);
  if (entry === undefined) throw new Error("Function fixture manifest entry is missing.");
  mutate(entry);
  write(manifestPath, `${JSON.stringify(manifest)}\n`);
}

function blobPayloadFor(fixture, unitId) {
  return {
    blobRoots: {
      legacy: resolve(fixture.outputRoot, "blobs/deploy"),
      regional: resolve(fixture.outputRoot, "deploy/v1/blobs/deploy"),
      v1: resolve(fixture.outputRoot, "v1/blobs/deploy"),
    },
    environment: fixture.environment,
    repositoryRoot: fixture.repositoryRoot,
    unitId,
  };
}

function controlAuthorityFor(fixture, overrides = {}) {
  const postBuildConfig = {
    headers: fixture.postBuildUploadConfig.headers ?? null,
    redirects: fixture.postBuildUploadConfig.redirects ?? null,
  };
  return {
    parseErrorCounts: { headers: 0, redirects: 0 },
    parsedConfig: {
      headers: fixture.uploadConfig.headers ?? [],
      redirects: fixture.uploadConfig.redirects ?? [],
    },
    postBuildConfig,
    rawControlFiles: { _headers: null, _redirects: null },
    ...overrides,
  };
}

function enableProviderMemberSkewProtection(fixture, providerDeployId = MEMBER_PROVIDER_DEPLOY_ID) {
  fixture.environment.DEPLOY_ID = providerDeployId;
  fixture.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
  fixture.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
  const sourcePath = resolve(fixture.outputRoot, "deploy-config/deploy-config.json");
  write(sourcePath, memberDeployConfigBytes);
  return { providerDeployId, sourcePath };
}

describe("checked Netlify onPostBuild artifact guard", () => {
  it("exposes exactly the two checked Netlify lifecycle hooks from the package main", async () => {
    const packageRoot = resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard");
    const packageManifest = JSON.parse(readFileSync(resolve(packageRoot, "package.json"), "utf8"));
    const plugin = await import(resolve(packageRoot, packageManifest.main));

    expect(Object.keys(plugin).sort()).toEqual(["onBuild", "onPostBuild"]);
    expect(plugin.onBuild).toBeTypeOf("function");
    expect(plugin.onPostBuild).toBeTypeOf("function");
  });

  it("rebases only the verified member standalone tree before ZISI packaging", async () => {
    const fixture = makeFixture({ member: true });
    const handlerRoot = resolve(fixture.outputRoot, "functions-internal/___netlify-server-handler");
    const sourcePackage = {
      name: "sanitizer-fixture",
      version: "1.0.0",
      private: true,
      engines: { node: ">=24.18.0 <25", pnpm: ">=11.13.0 <12" },
      packageManager: "pnpm@11.13.0",
      scripts: { test: "vitest run", owner: "apps/web packages/db" },
      devDependencies: { vitest: "4.1.9" },
    };
    const sourcePackageBytes = `${JSON.stringify(sourcePackage, null, 2)}\n`;
    write(resolve(fixture.repositoryRoot, "package.json"), sourcePackageBytes);
    write(resolve(handlerRoot, "package.json"), sourcePackageBytes);
    write(
      resolve(handlerRoot, "___netlify-server-handler.json"),
      JSON.stringify({
        config: {
          name: "Next.js Server Handler",
          generator: "@netlify/plugin-nextjs@5.15.12",
          nodeBundler: "none",
          includedFiles: ["**"],
          includedFilesBasePath: handlerRoot,
        },
        version: 1,
      }),
    );
    write(
      resolve(handlerRoot, "apps/cloud-web/.next/server/chunk.js"),
      `export const one = ${JSON.stringify(fixture.repositoryRoot)};\nexport const two = ${JSON.stringify(`${fixture.repositoryRoot}/apps/cloud-web`)};\n`,
    );
    write(
      resolve(handlerRoot, "apps/cloud-web/run-config.json"),
      `${JSON.stringify({
        nextConfig: {
          outputFileTracingRoot: fixture.repositoryRoot,
          turbopack: { root: fixture.repositoryRoot },
        },
      })}\n`,
    );
    write(
      resolve(handlerRoot, "apps/cloud-web/.next/required-server-files.json"),
      `${JSON.stringify({
        config: {
          outputFileTracingRoot: fixture.repositoryRoot,
          turbopack: { root: fixture.repositoryRoot },
        },
        appDir: resolve(fixture.repositoryRoot, "apps/cloud-web"),
      })}\n`,
    );
    write(
      resolve(handlerRoot, "apps/cloud-web/server.js"),
      `const config={"outputFileTracingRoot":"${fixture.repositoryRoot}","turbopack":{"root":"${fixture.repositoryRoot}"}};`,
    );
    const generatedChunkPath = resolve(handlerRoot, "apps/cloud-web/.next/server/chunks/111.js");
    write(
      generatedChunkPath,
      `export const one=${JSON.stringify(fixture.repositoryRoot)};export const two=${JSON.stringify(`${fixture.repositoryRoot}/apps/cloud-web`)};`,
    );
    rmSync(resolve(handlerRoot, "apps/cloud-web/.next/server/chunk.js"));

    const result = runArtifactSanitizer({
      constants: fixture.constants,
      inputs: { unit: "member" },
      repositoryRoot: fixture.repositoryRoot,
    });
    expect(result.replacementCount).toBe(10);
    expect(result.changedFiles).toBe(6);
    expect(result.idempotent).toBe(false);
    expect(readFileSync(resolve(fixture.repositoryRoot, "package.json"), "utf8")).toBe(
      sourcePackageBytes,
    );
    expect(JSON.parse(readFileSync(resolve(handlerRoot, "package.json"), "utf8"))).toEqual({
      name: "sanitizer-fixture",
      version: "1.0.0",
      private: true,
      engines: { node: ">=24.18.0 <25" },
    });
    expect(
      JSON.parse(readFileSync(resolve(handlerRoot, "___netlify-server-handler.json"), "utf8"))
        .config.includedFilesBasePath,
    ).toBe(relative(fixture.repositoryRoot, handlerRoot).split("/").join("/"));
    const sanitizedChunk = readFileSync(generatedChunkPath, "utf8");
    expect(sanitizedChunk).not.toContain(fixture.repositoryRoot);
    expect(sanitizedChunk.match(new RegExp(NETLIFY_FUNCTION_RUNTIME_ROOT, "gu"))).toHaveLength(2);
    expect(
      runArtifactSanitizer({
        constants: fixture.constants,
        inputs: { unit: "member" },
        repositoryRoot: fixture.repositoryRoot,
      }),
    ).toMatchObject({ changedFiles: 0, idempotent: true, replacementCount: 10 });

    const netlifyRequire = createRequire(
      realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
    );
    const packagerManifest = netlifyRequire.resolve("@netlify/zip-it-and-ship-it/package.json");
    const { zipFunctions } = await import(
      pathToFileURL(resolve(dirname(packagerManifest), "dist/main.js")).href
    );
    const destination = resolve(fixture.outputRoot, "sanitized-functions");
    const originalWorkingDirectory = process.cwd();
    process.chdir(fixture.repositoryRoot);
    let packaged;
    try {
      packaged = await zipFunctions(
        resolve(fixture.outputRoot, "functions-internal"),
        destination,
        {
          basePath: fixture.repositoryRoot,
          configFileDirectories: [resolve(fixture.outputRoot, "functions-internal")],
          featureFlags: { zisi_add_instrumentation_loader: false },
          repositoryRoot: fixture.repositoryRoot,
        },
      );
    } finally {
      process.chdir(originalWorkingDirectory);
    }
    expect(packaged).toHaveLength(1);
    const packagedEntries = inspectFunctionZip(readFileSync(packaged[0].path));
    expect(packagedEntries.sort()).toEqual(
      [
        "___netlify-bootstrap.mjs",
        "___netlify-entry-point.mjs",
        "___netlify-metadata.json",
        "___netlify-server-handler.json",
        "___netlify-server-handler.mjs",
        "apps/cloud-web/.next/required-server-files.json",
        "apps/cloud-web/.next/server/chunks/111.js",
        "apps/cloud-web/run-config.json",
        "apps/cloud-web/server.js",
        "package.json",
      ].sort(),
    );
    expect(readFileSync(packaged[0].path).includes(Buffer.from(fixture.repositoryRoot))).toBe(
      false,
    );
  });

  it("allows only byte-pinned Next local-path examples at their pinned package paths", () => {
    const cloudRequire = createRequire(resolve(repositoryRoot, "apps/cloud-web/package.json"));
    const nextRoot = dirname(realpathSync(cloudRequire.resolve("next/package.json")));
    const pinnedPaths = [
      resolve(nextRoot, "dist/server/patch-error-inspect.js"),
      resolve(nextRoot, "dist/compiled/babel-packages/packages-bundle.js"),
      resolve(nextRoot, "dist/next-devtools/server/launch-editor.js"),
    ];
    for (const path of pinnedPaths) {
      const bytes = readFileSync(path);
      const artifactPath = relative(repositoryRoot, path).split("/").join("/");
      expect(() => assertSafeArtifactBytes(bytes, [], artifactPath)).not.toThrow();
      expect(() => assertSafeArtifactBytes(bytes, [], `wrong/${artifactPath}`)).toThrow(
        "local-path-content",
      );
      const tampered = Buffer.from(bytes);
      tampered[0] ^= 1;
      expect(() => assertSafeArtifactBytes(tampered, [], artifactPath)).toThrow(
        "local-path-content",
      );
    }

    const launchEditorPath = pinnedPaths[2];
    const launchEditorBytes = readFileSync(launchEditorPath);
    const launchEditorArtifactPath = relative(repositoryRoot, launchEditorPath)
      .split("/")
      .join("/");
    expect(launchEditorBytes.byteLength).toBe(25_463);
    expect(digest(launchEditorBytes)).toBe(
      "decb77c9fb0b872deebac6f5ccc86c4f3d98ef466cfbf97f33be15b5cee08802",
    );
    expect(() =>
      inspectFunctionZip(zip([{ content: launchEditorBytes, name: launchEditorArtifactPath }])),
    ).not.toThrow();

    expect(() =>
      assertSafeArtifactBytes(
        Buffer.concat([launchEditorBytes, Buffer.from("\n")]),
        [],
        launchEditorArtifactPath,
      ),
    ).toThrow("local-path-content");

    expect(() =>
      assertSafeArtifactBytes(Buffer.from('const example = "/Users/vendor/build";')),
    ).toThrow("local-path-content");
    expect(() =>
      assertSafeArtifactBytes(Buffer.from('const owner = "/Users/example-operator/private";')),
    ).toThrow("local-path-content");
    expect(() =>
      assertSafeArtifactBytes(Buffer.from('const endpoint = "/admin/users/member-id";')),
    ).not.toThrow();
  });

  it("rejects root markers in unapproved text or binary files before mutating the tree", () => {
    for (const content of [
      Buffer.from('export const leaked = "/placeholder";'),
      Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.from("/placeholder")]),
    ]) {
      const fixture = makeFixture({ member: true });
      const handlerRoot = resolve(
        fixture.outputRoot,
        "functions-internal/___netlify-server-handler",
      );
      const injectedPath = resolve(handlerRoot, "node_modules/unapproved/value.bin");
      const injected = Buffer.from(
        content.toString("binary").replace("/placeholder", fixture.repositoryRoot),
        "binary",
      );
      write(injectedPath, injected);
      const manifestPath = resolve(handlerRoot, "___netlify-server-handler.json");
      const packagePath = resolve(handlerRoot, "package.json");
      const before = [manifestPath, packagePath, injectedPath].map((path) => readFileSync(path));

      expect(() =>
        runArtifactSanitizer({
          constants: fixture.constants,
          inputs: { unit: "member" },
          repositoryRoot: fixture.repositoryRoot,
        }),
      ).toThrow("next-handler-unapproved-root-marker");
      expect([manifestPath, packagePath, injectedPath].map((path) => readFileSync(path))).toEqual(
        before,
      );
    }
  });

  it("rejects quoted root-prefix ambiguity and mixed structured state without writes", () => {
    const prefixFixture = makeFixture({ member: true });
    const prefixHandler = resolve(
      prefixFixture.outputRoot,
      "functions-internal/___netlify-server-handler",
    );
    const prefixChunk = resolve(prefixHandler, "apps/cloud-web/.next/server/chunks/111.js");
    write(prefixChunk, `export const root="${prefixFixture.repositoryRoot}-evil";`);
    const prefixManifest = resolve(prefixHandler, "___netlify-server-handler.json");
    const prefixManifestBytes = readFileSync(prefixManifest);
    expect(() =>
      runArtifactSanitizer({
        constants: prefixFixture.constants,
        inputs: { unit: "member" },
        repositoryRoot: prefixFixture.repositoryRoot,
      }),
    ).toThrow("next-handler-generated-root-context-invalid");
    expect(readFileSync(prefixManifest)).toEqual(prefixManifestBytes);

    const mixedFixture = makeFixture({ member: true });
    const mixedHandler = resolve(
      mixedFixture.outputRoot,
      "functions-internal/___netlify-server-handler",
    );
    const runConfigPath = resolve(mixedHandler, "apps/cloud-web/run-config.json");
    const runConfig = JSON.parse(readFileSync(runConfigPath, "utf8"));
    runConfig.nextConfig.outputFileTracingRoot = mixedFixture.repositoryRoot;
    write(runConfigPath, `${JSON.stringify(runConfig)}\n`);
    const mixedManifestPath = resolve(mixedHandler, "___netlify-server-handler.json");
    const mixedManifestBytes = readFileSync(mixedManifestPath);
    expect(() =>
      runArtifactSanitizer({
        constants: mixedFixture.constants,
        inputs: { unit: "member" },
        repositoryRoot: mixedFixture.repositoryRoot,
      }),
    ).toThrow("next-handler-sanitizer-mixed-state");
    expect(readFileSync(mixedManifestPath)).toEqual(mixedManifestBytes);
  });

  it("requires the repository root working directory when no explicit root is supplied", () => {
    const fixture = makeFixture({ member: true });
    expect(() =>
      runArtifactSanitizer({ constants: fixture.constants, inputs: { unit: "member" } }),
    ).toThrow("next-handler-working-directory-invalid");
  });

  it("rejects native serverless paths and binary formats independent of their text", () => {
    for (const name of ["native.node", "libvalue.dylib", "libvalue.so", "libvalue.so.2"]) {
      expect(() => inspectFunctionZip(zip([{ name, content: "safe" }]))).toThrow(
        "serverless-native-path-forbidden",
      );
    }
    expect(() =>
      inspectFunctionZip(
        zip([{ name: "opaque.bin", content: Buffer.from([0xcf, 0xfa, 0xed, 0xfe]) }]),
      ),
    ).toThrow("serverless-native-binary-forbidden");
  });

  it.each([
    "apps/cloud-bridge/innocuous.js",
    "apps/blockchain-node/innocuous.js",
    "node_modules/bullmq/dist/innocuous.js",
    "node_modules/.pnpm/ioredis@5.6.0/node_modules/ioredis/innocuous.js",
  ])("rejects forbidden persistent-workload archive path %s", (name) => {
    expect(() => inspectFunctionZip(zip([{ name, content: "export default true;" }]))).toThrow(
      "persistent-workload-artifact-path-forbidden",
    );
  });

  it("rejects a member archive that is not the exact sanitized handler-tree closure", () => {
    const fixture = makeFixture({ member: true });
    write(
      resolve(fixture.functionsDist, "___netlify-server-handler.zip"),
      zip([
        { name: "___netlify-bootstrap.mjs", content: "bootstrap" },
        { name: "___netlify-entry-point.mjs", content: "entry" },
        { name: "___netlify-metadata.json", content: "{}" },
      ]),
    );
    expect(() => fixture.run()).toThrow("next-handler-archive-closure-mismatch");
  });

  it("packages V2 TypeScript dependencies under distinct checked ZIP paths", async () => {
    const fixtureBase = resolve(repositoryRoot, "tmp/netlify-zisi-artifact-guard");
    rmSync(fixtureBase, { force: true, recursive: true });
    mkdirSync(fixtureBase, { recursive: true });
    const fixture = realpathSync(mkdtempSync(resolve(fixtureBase, "zisi-v2-")));
    onTestFinished(() => {
      rmSync(fixtureBase, { force: true, recursive: true });
      expect(existsSync(fixtureBase)).toBe(false);
    });
    const functionsDirectory = resolve(fixture, "functions");
    const destination = resolve(fixture, "dist");
    write(resolve(fixture, "package.json"), '{"private":true,"type":"module"}\n');
    write(
      resolve(functionsDirectory, "gateway.ts"),
      'import { one } from "@fixture/one";\nexport default async () => new Response(one());\nexport const config = { path: "/fixture" };\n',
    );
    write(
      resolve(fixture, "node_modules/@fixture/one/package.json"),
      '{"name":"@fixture/one","type":"module","exports":"./index.ts"}\n',
    );
    write(
      resolve(fixture, "node_modules/@fixture/one/index.ts"),
      'import { two } from "@fixture/two";\nexport const one = () => two();\n',
    );
    write(
      resolve(fixture, "node_modules/@fixture/two/package.json"),
      '{"name":"@fixture/two","type":"module","exports":"./index.ts"}\n',
    );
    write(
      resolve(fixture, "node_modules/@fixture/two/index.ts"),
      'export const two = () => "ok";\n',
    );

    const netlifyRequire = createRequire(
      realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
    );
    const packagerManifest = netlifyRequire.resolve("@netlify/zip-it-and-ship-it/package.json");
    const { zipFunctions } = await import(
      pathToFileURL(resolve(dirname(packagerManifest), "dist/main.js")).href
    );
    const results = await zipFunctions(functionsDirectory, destination, {
      basePath: fixture,
      config: { "*": { nodeBundler: "esbuild", nodeVersion: "24.18.0" } },
      featureFlags: { zisi_add_instrumentation_loader: false },
      repositoryRoot: fixture,
    });

    expect(results).toHaveLength(1);
    const entries = inspectFunctionZip(readFileSync(results[0].path));
    expect(entries.filter((name) => name === "functions/gateway.mjs")).toHaveLength(1);
    expect(entries).toContain("node_modules/@fixture/one/index.js");
    expect(entries).toContain("node_modules/@fixture/two/index.js");
    expect(entries).not.toContain("___netlify-telemetry.mjs");
    expect(entries.some((name) => name.endsWith(".ts"))).toBe(false);
    expect(new Set(entries).size).toBe(entries.length);

    const manifest = JSON.parse(readFileSync(resolve(destination, "manifest.json"), "utf8"));
    expect(manifest.functions[0].agngBundleInputs).toContain(
      resolve(functionsDirectory, "gateway.ts"),
    );
  }, 30_000);

  it("attests and rejects a forbidden workspace file copied through ZISI includedFiles", async () => {
    const fixtureBase = resolve(repositoryRoot, "tmp/netlify-zisi-hostile-included-file");
    rmSync(fixtureBase, { force: true, recursive: true });
    mkdirSync(fixtureBase, { recursive: true });
    const fixture = realpathSync(mkdtempSync(resolve(fixtureBase, "zisi-included-")));
    onTestFinished(() => {
      rmSync(fixtureBase, { force: true, recursive: true });
      expect(existsSync(fixtureBase)).toBe(false);
    });
    const functionsDirectory = resolve(fixture, "functions");
    const destination = resolve(fixture, "dist");
    const forbiddenIncludedFile = resolve(fixture, "apps/cloud-bridge/innocuous.js");
    write(resolve(fixture, "package.json"), '{"private":true,"type":"module"}\n');
    write(
      resolve(functionsDirectory, "gateway.ts"),
      'export default async () => new Response("ok");\nexport const config = { path: "/fixture", includedFiles: ["../apps/cloud-bridge/innocuous.js"] };\n',
    );
    write(forbiddenIncludedFile, "export const value = true;\n");

    const netlifyRequire = createRequire(
      realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
    );
    const packagerManifest = netlifyRequire.resolve("@netlify/zip-it-and-ship-it/package.json");
    const { zipFunctions } = await import(
      pathToFileURL(resolve(dirname(packagerManifest), "dist/main.js")).href
    );
    const results = await zipFunctions(functionsDirectory, destination, {
      basePath: fixture,
      config: { "*": { nodeBundler: "esbuild", nodeVersion: "24.18.0" } },
      featureFlags: { zisi_add_instrumentation_loader: false },
      repositoryRoot: fixture,
    });

    expect(results).toHaveLength(1);
    const manifest = JSON.parse(readFileSync(resolve(destination, "manifest.json"), "utf8"));
    expect(manifest.functions[0].agngBundleInputs).toContain(forbiddenIncludedFile);
    expect(() => inspectFunctionZip(readFileSync(results[0].path))).toThrow(
      "persistent-workload-artifact-path-forbidden",
    );
  }, 30_000);

  it("writes mode-0600 evidence for exact user entrypoints without exposing a secret", () => {
    const fixture = makeFixture();
    const result = fixture.run();
    const evidenceText = readFileSync(result.evidencePath, "utf8");
    const evidence = JSON.parse(evidenceText);

    expect(statSync(result.evidencePath).mode & 0o777).toBe(0o600);
    expect(evidence.schemaVersion).toBe("agng-netlify-artifact-guard-evidence-v4");
    expect(evidence.unitId).toBe("device");
    expect(evidence.siteId).toBe(SITE_ID);
    expect(evidence.providerDeployId).toBeNull();
    expect(evidence.guardInvocationId).toBe("checked-local-build-0001");
    expect(evidence.commit).toBe(COMMIT);
    expect(evidence.roots.functions.files.map(({ path }) => path).sort()).toEqual([
      "apps/cloud-web/netlify/sites/device/.netlify/functions/device-gateway.zip",
      "apps/cloud-web/netlify/sites/device/.netlify/functions/manifest.json",
    ]);
    expect(evidenceText).not.toContain(DATABASE_SECRET);

    const refreshedManifest = JSON.parse(
      readFileSync(resolve(fixture.functionsDist, "manifest.json"), "utf8"),
    );
    expect(refreshedManifest.timestamp).toBeGreaterThan(1);
    expect(refreshedManifest.functions[0]).not.toHaveProperty("agngBundleInputs");
    expect(refreshedManifest.functions[0].agngBundleInputsSha256).toBe(
      digest(JSON.stringify(["apps/cloud-web/netlify/deploy/device/device-gateway.ts"])),
    );
    expect(evidence.functionBundleInputsSha256).toBe(
      digest(
        JSON.stringify([
          {
            agngBundleInputsSha256: refreshedManifest.functions[0].agngBundleInputsSha256,
            name: "device-gateway",
          },
        ]),
      ),
    );
    expect(evidenceText).not.toContain('agngBundleInputs"');
  });

  it.each([
    ["worker", "apps/worker/consumer.ts"],
    ["cloud bridge", "apps/cloud-bridge/bridge.ts"],
    ["blockchain", "apps/blockchain-node/node.ts"],
    ["BullMQ", "node_modules/bullmq/dist/index.js"],
    ["ioredis", "node_modules/.pnpm/ioredis@5.6.0/node_modules/ioredis/index.js"],
  ])("rejects authoritative %s bundle input evidence", (_label, forbiddenRelativePath) => {
    const fixture = makeFixture();
    const forbiddenPath = resolve(fixture.repositoryRoot, forbiddenRelativePath);
    write(forbiddenPath, "export default undefined;");
    mutateFunctionManifest(fixture, "device-gateway", (entry) => {
      entry.agngBundleInputs.push(forbiddenPath);
    });
    expect(() => fixture.run()).toThrow("function-bundle-input-persistent-workload-forbidden");
  });

  it("rejects missing entrypoint evidence, outside-repository inputs, and symlink escapes", () => {
    const missingEntrypoint = makeFixture();
    const safeDependency = resolve(missingEntrypoint.repositoryRoot, "packages/safe/index.ts");
    write(safeDependency, "export default undefined;");
    mutateFunctionManifest(missingEntrypoint, "device-gateway", (entry) => {
      entry.agngBundleInputs = [safeDependency];
    });
    expect(() => missingEntrypoint.run()).toThrow("function-bundle-input-entrypoint-missing");

    const outside = makeFixture();
    mutateFunctionManifest(outside, "device-gateway", (entry) => {
      entry.agngBundleInputs.push(`${outside.repositoryRoot}-outside.ts`);
    });
    expect(() => outside.run()).toThrow("function-bundle-input-outside-repository");

    const escaped = makeFixture();
    const outsidePath = `${escaped.repositoryRoot}-symlink-target.ts`;
    write(outsidePath, "export default undefined;");
    const linkPath = resolve(escaped.repositoryRoot, "packages/safe/escaped.ts");
    mkdirSync(dirname(linkPath), { recursive: true });
    symlinkSync(outsidePath, linkPath);
    mutateFunctionManifest(escaped, "device-gateway", (entry) => {
      entry.agngBundleInputs.push(linkPath);
    });
    expect(() => escaped.run()).toThrow("function-bundle-input-symlink-escape");
  });

  it("requires raw packager evidence and refuses a precomputed bundle-input digest", () => {
    const missing = makeFixture();
    mutateFunctionManifest(missing, "device-gateway", (entry) => {
      Reflect.deleteProperty(entry, "agngBundleInputs");
    });
    expect(() => missing.run()).toThrow("function-bundle-inputs-missing-or-invalid");

    const precomputed = makeFixture();
    mutateFunctionManifest(precomputed, "device-gateway", (entry) => {
      entry.agngBundleInputsSha256 = "0".repeat(64);
    });
    expect(() => precomputed.run()).toThrow("function-bundle-inputs-missing-or-invalid");
  });

  it("accepts only the pinned Next internal server handler on the staged member surface", () => {
    const fixture = makeFixture({ member: true });
    const result = fixture.run();
    expect(result.evidence.roots.functions.files.map(({ path }) => path).sort()).toEqual([
      "apps/cloud-web/netlify/sites/member/.netlify/functions/___netlify-server-handler.zip",
      "apps/cloud-web/netlify/sites/member/.netlify/functions/manifest.json",
      "apps/cloud-web/netlify/sites/member/.netlify/functions/member-gateway.zip",
    ]);
  });

  it("accepts the exact Function capability metadata for every deploy unit", () => {
    for (const [unitId, functionName] of [
      ["member", "identity-deletion-command"],
      ["member", "identity"],
      ["member", "member-gateway"],
      ["device", "device-gateway"],
      ["deletion-storage", "deletion-maintenance"],
      ["deletion-storage", "owner-export"],
      ["deletion-storage", "storage-maintenance"],
      ["retention", "retention-cleanup"],
    ]) {
      expect(() => makeFixture({ functionName, unitId }).run()).not.toThrow();
    }
  });

  it("rejects missing, changed, or additional Function capability metadata", () => {
    const cases = [
      {
        functionName: "device-gateway",
        mutate: (entry) => Reflect.deleteProperty(entry, "routes"),
        name: "missing route",
        unitId: "device",
      },
      {
        functionName: "device-gateway",
        mutate: (entry) => Reflect.deleteProperty(entry, "trafficRules"),
        name: "missing traffic rule",
        unitId: "device",
      },
      {
        functionName: "device-gateway",
        mutate: (entry) => {
          entry.routes[0].priority = 1;
        },
        name: "additional nested route field",
        unitId: "device",
      },
      {
        functionName: "device-gateway",
        mutate: (entry) => {
          entry.trafficRules.action.config.additional = true;
        },
        name: "additional nested traffic-rule field",
        unitId: "device",
      },
      {
        functionName: "deletion-maintenance",
        mutate: (entry) => Reflect.deleteProperty(entry, "schedule"),
        name: "missing schedule",
        unitId: "deletion-storage",
      },
      {
        functionName: "owner-export",
        mutate: (entry) => {
          entry.schedule = "@hourly";
        },
        name: "changed schedule",
        unitId: "deletion-storage",
      },
      {
        functionName: "retention-cleanup",
        mutate: (entry) => {
          entry.routes = [];
        },
        name: "unexpected empty routes",
        unitId: "retention",
      },
      {
        functionName: "retention-cleanup",
        mutate: (entry) => {
          entry.trafficRules = manifestRateLimitTrafficRules(1);
        },
        name: "unexpected traffic rule",
        unitId: "retention",
      },
      {
        functionName: "identity",
        mutate: (entry) => Reflect.deleteProperty(entry, "eventSubscriptions"),
        name: "missing Identity subscriptions",
        unitId: "member",
      },
      {
        functionName: "identity",
        mutate: (entry) => {
          entry.eventSubscriptions.push("identity_delete");
        },
        name: "additional Identity subscription",
        unitId: "member",
      },
      {
        functionName: "member-gateway",
        mutate: (entry) => {
          entry.schedule = null;
        },
        name: "unexpected null schedule",
        unitId: "member",
      },
      {
        functionName: "member-gateway",
        mutate: (entry) => {
          entry.excludedRoutes = [];
        },
        name: "unexpected excluded routes",
        unitId: "member",
      },
      {
        functionName: "member-gateway",
        mutate: (entry) => Reflect.deleteProperty(entry, "routes"),
        name: "missing Next route",
        targetName: "___netlify-server-handler",
        unitId: "member",
      },
      {
        functionName: "member-gateway",
        mutate: (entry) => {
          entry.schedule = "@daily";
        },
        name: "unexpected Next schedule",
        targetName: "___netlify-server-handler",
        unitId: "member",
      },
    ];

    for (const { functionName, mutate, name, targetName = functionName, unitId } of cases) {
      const fixture = makeFixture({ functionName, unitId });
      mutateFunctionManifest(fixture, targetName, mutate);
      expect(() => fixture.run(), name).toThrow("function-manifest-metadata-mismatch");
    }
  });

  it("rejects an exact sensitive environment value without placing it in the error", () => {
    const fixture = makeFixture();
    write(
      resolve(fixture.functionsDist, "device-gateway.zip"),
      zip([{ name: "index.mjs", content: DATABASE_SECRET }]),
    );
    expect(() => fixture.run()).toThrow("sensitive-environment-value-in-artifact");
    try {
      fixture.run();
    } catch (error) {
      expect(error.message).not.toContain(DATABASE_SECRET);
    }
  });

  it.each([
    [
      "NETLIFY_BLOBS_CONTEXT",
      Buffer.from(
        JSON.stringify({
          apiURL: "https://api.netlify.com",
          deployID: PROVIDER_DEPLOY_ID,
          siteID: SITE_ID,
          token: "opaque-provider-token-only-inside-context",
        }),
        "utf8",
      ).toString("base64"),
    ],
    ["AGNG_NETLIFY_GUARD_NONCE", "a".repeat(64)],
    ["AGNG_ARTIFACT_GUARD_UPLOAD_NONCE", "b".repeat(64)],
  ])("rejects the exact %s value when only that encoded/raw value appears", (name, value) => {
    const fixture = makeFixture();
    fixture.environment[name] = value;
    write(
      resolve(fixture.functionsDist, "device-gateway.zip"),
      zip([{ name: "index.mjs", content: value }]),
    );

    expect(() => fixture.run()).toThrow("sensitive-environment-value-in-artifact");
  });

  it("rejects traversal, unsafe symlink targets, and local/central ZIP name disagreement", () => {
    expect(() => inspectFunctionZip(zip([{ name: "../escape", content: "x" }]))).toThrow(
      "unsafe-artifact-path",
    );
    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "target", content: "x" },
          { name: "link", content: "../../escape", mode: 0o120777 },
        ]),
      ),
    ).toThrow("zip-symlink-target-escaped");

    const mismatched = zip([{ name: "safe.mjs", content: "x" }]);
    mismatched[30] = "x".charCodeAt(0);
    expect(() => inspectFunctionZip(mismatched)).toThrow("zip-local-header-mismatch");
  });

  it("accepts evidenced internal directory symlinks without allowing archive writes through them", () => {
    expect(
      inspectFunctionZip(
        zip([
          { name: "packages/example/index.js", content: "export default true;" },
          {
            name: "node_modules/example",
            content: "../packages/example",
            mode: 0o120777,
          },
        ]),
      ),
    ).toEqual(["packages/example/index.js", "node_modules/example"]);

    expect(() =>
      inspectFunctionZip(
        zip([{ name: "node_modules/missing", content: "missing", mode: 0o120777 }]),
      ),
    ).toThrow("zip-symlink-target-untrusted");

    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "target/index.js", content: "export default true;" },
          { name: "link", content: "target", mode: 0o120777 },
          { name: "link/injected.js", content: "export default false;" },
        ]),
      ),
    ).toThrow("zip-entry-through-symlink-forbidden");

    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "target", content: "value" },
          { name: "first-link", content: "target", mode: 0o120777 },
          { name: "second-link", content: "first-link", mode: 0o120777 },
        ]),
      ),
    ).toThrow("zip-symlink-target-untrusted");

    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "directory/value", content: "value" },
          { name: "directory/link", content: ".", mode: 0o120777 },
        ]),
      ),
    ).toThrow("zip-symlink-target-untrusted");

    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "a/link", content: "../b", mode: 0o120777 },
          { name: "b/link", content: "../a", mode: 0o120777 },
        ]),
      ),
    ).toThrow("zip-symlink-cycle-forbidden");

    for (const entries of [
      [
        { name: "parent", content: "value" },
        { name: "parent/child", content: "value" },
      ],
      [
        { name: "parent/child", content: "value" },
        { name: "parent", content: "value" },
      ],
    ]) {
      expect(() => inspectFunctionZip(zip(entries))).toThrow("zip-entry-through-file-forbidden");
    }

    expect(
      inspectFunctionZip(
        zip([
          { name: "parent/", mode: 0o040755 },
          { name: "parent/child", content: "value" },
        ]),
      ),
    ).toEqual(["parent", "parent/child"]);

    for (const linkName of ["Link", "\uff2cink"]) {
      expect(() =>
        inspectFunctionZip(
          zip([
            { name: "target/value", content: "value" },
            { name: linkName, content: "target", mode: 0o120777 },
            { name: "link/injected.js", content: "export default false;" },
          ]),
        ),
      ).toThrow("zip-entry-through-symlink-forbidden");
    }
  });

  it("continues to reject two different ZIP entries with one canonical name", () => {
    expect(() =>
      inspectFunctionZip(
        zip([
          { name: "index.mjs", content: "one" },
          { name: "index.mjs", content: "two" },
        ]),
      ),
    ).toThrow("zip-entry-name-collision");
  });

  it("rejects Netlify's optional instrumentation loader even when its bytes look safe", () => {
    expect(() =>
      inspectFunctionZip(
        zip([{ name: "___netlify-telemetry.mjs", content: "export default undefined;" }]),
      ),
    ).toThrow("zip-instrumentation-loader-forbidden");
  });

  it("rejects Blob, migration, deploy-config, or Edge authority remaining after the hook", () => {
    for (const relativeAuthority of [
      "blobs/deploy/value",
      "deploy-config/value",
      "internal/db/migrations/0001.sql",
      "edge-functions-dist/edge.js",
    ]) {
      const fixture = makeFixture();
      write(resolve(fixture.outputRoot, relativeAuthority), "unexpected");
      expect(() => fixture.run()).toThrow("unexpected-post-build-authority");
    }
  });

  it("admits only the canonical provider-bound member skew-protection deploy config", () => {
    const fixture = makeFixture({ member: true });
    enableProviderMemberSkewProtection(fixture);
    const result = fixture.run();
    const root = result.evidence.roots.deployConfig;

    expect(result.evidence.providerDeployId).toBe(MEMBER_PROVIDER_DEPLOY_ID);
    expect(Object.keys(root).sort()).toEqual([
      "files",
      "name",
      "providerDeployId",
      "skewProtectionTokenSha256",
    ]);
    expect(root).toEqual({
      files: [
        {
          bytes: 158,
          path: "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json",
          sha256: "9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d",
        },
      ],
      name: "deployConfig",
      providerDeployId: MEMBER_PROVIDER_DEPLOY_ID,
      skewProtectionTokenSha256: digest(Buffer.from(MEMBER_SKEW_PROTECTION_TOKEN)),
    });
    expect(readFileSync(result.evidencePath, "utf8")).not.toContain(MEMBER_SKEW_PROTECTION_TOKEN);
  });

  it("requires deploy config absence outside the exact provider-bearing member state", () => {
    const preliminary = makeFixture({ member: true });
    write(
      resolve(preliminary.outputRoot, "deploy-config/deploy-config.json"),
      memberDeployConfigBytes,
    );
    expect(() => preliminary.run()).toThrow("member-deploy-config-unexpected");

    const missing = makeFixture({ member: true });
    missing.environment.DEPLOY_ID = MEMBER_PROVIDER_DEPLOY_ID;
    missing.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    missing.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
    expect(() => missing.run()).toThrow("member-deploy-config-missing");

    const tokenMismatch = makeFixture({ member: true });
    enableProviderMemberSkewProtection(tokenMismatch);
    tokenMismatch.environment.NEXT_DEPLOYMENT_ID = "different-skew-token-0001";
    expect(() => tokenMismatch.run()).toThrow("member-skew-protection-identity-invalid");

    const nonmember = makeFixture();
    nonmember.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    nonmember.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    nonmember.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
    write(
      resolve(nonmember.outputRoot, "deploy-config/deploy-config.json"),
      memberDeployConfigBytes,
    );
    expect(() => nonmember.run()).toThrow("unexpected-post-build-authority");
  });

  it("adds only the canonical member deploy config after a provider-free checked build", () => {
    const fixture = makeFixture({ member: true });
    const postBuild = fixture.run();
    expect(postBuild.evidence.providerDeployId).toBeNull();
    expect(postBuild.evidence.roots).not.toHaveProperty("deployConfig");
    fixture.environment.DEPLOY_ID = MEMBER_PROVIDER_DEPLOY_ID;
    fixture.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    fixture.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
    const binding = materializeNetlifyProviderDeployConfig({
      environment: fixture.environment,
      repositoryRoot: fixture.repositoryRoot,
      unitId: "member",
      workingDir: dirname(fixture.outputRoot),
    });
    const path = resolve(fixture.outputRoot, "deploy-config/deploy-config.json");
    expect(readFileSync(path)).toEqual(memberDeployConfigBytes);
    expect(binding).toEqual({
      files: [
        {
          bytes: 158,
          path: "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json",
          sha256: "9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d",
        },
      ],
      name: "deployConfig",
      providerDeployId: MEMBER_PROVIDER_DEPLOY_ID,
      skewProtectionTokenSha256: digest(Buffer.from(MEMBER_SKEW_PROTECTION_TOKEN)),
    });
    expect(readFileSync(path, "utf8")).not.toContain(MEMBER_SKEW_PROTECTION_TOKEN);

    const tokenMismatch = makeFixture({ member: true });
    tokenMismatch.run();
    tokenMismatch.environment.DEPLOY_ID = MEMBER_PROVIDER_DEPLOY_ID;
    tokenMismatch.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    tokenMismatch.environment.NEXT_DEPLOYMENT_ID = "different-skew-token-0001";
    expect(() =>
      materializeNetlifyProviderDeployConfig({
        environment: tokenMismatch.environment,
        repositoryRoot: tokenMismatch.repositoryRoot,
        unitId: "member",
        workingDir: dirname(tokenMismatch.outputRoot),
      }),
    ).toThrow("provider-member-skew-protection-identity-invalid");
    expect(existsSync(resolve(tokenMismatch.outputRoot, "deploy-config"))).toBe(false);

    const extra = makeFixture({ member: true });
    extra.run();
    extra.environment.DEPLOY_ID = MEMBER_PROVIDER_DEPLOY_ID;
    extra.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    extra.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
    write(resolve(extra.outputRoot, "deploy-config/extra.json"), "{}");
    expect(() =>
      materializeNetlifyProviderDeployConfig({
        environment: extra.environment,
        repositoryRoot: extra.repositoryRoot,
        unitId: "member",
        workingDir: dirname(extra.outputRoot),
      }),
    ).toThrow("provider-member-deploy-config-preexisting");
  });

  it("rejects every deploy-config byte mutation and inventory extension", () => {
    const changed = makeFixture({ member: true });
    const changedIdentity = enableProviderMemberSkewProtection(changed);
    write(changedIdentity.sourcePath, Buffer.concat([memberDeployConfigBytes, Buffer.from("\n")]));
    expect(() => changed.run()).toThrow("member-deploy-config-content-invalid");

    const extra = makeFixture({ member: true });
    enableProviderMemberSkewProtection(extra);
    write(resolve(extra.outputRoot, "deploy-config/extra.json"), "{}");
    expect(() => extra.run()).toThrow("member-deploy-config-inventory-invalid");
  });

  it("requires the guard to be the final configured user plugin", () => {
    const fixture = makeFixture();
    write(
      fixture.constants.CONFIG_PATH,
      `${readFileSync(fixture.constants.CONFIG_PATH, "utf8")}\n[[plugins]]\npackage = "./later-plugin"\n`,
    );
    expect(() => fixture.run()).toThrow("artifact-guard-not-last-user-plugin");
  });

  it("fails when scanning leaves 90 seconds or less on the Function cache", () => {
    const fixture = makeFixture();
    const moments = [1_000, 31_000];
    expect(() => fixture.run({ now: () => moments.shift() ?? 31_000 })).toThrow(
      "function-manifest-cache-ttl-insufficient",
    );
  });

  it("records a provider deploy id without replacing the stable guard invocation id", () => {
    const fixture = makeFixture();
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    const result = fixture.run();
    expect(result.evidence.providerDeployId).toBe(PROVIDER_DEPLOY_ID);
    expect(result.evidence.guardInvocationId).toBe("checked-local-build-0001");
    expect(result.evidence.deployKey).toBe("checked-local-build-0001");
  });

  it("sanitizes typed deploy paths and removes build-only environment and plugin data", () => {
    const fixture = makeFixture();
    const sanitized = sanitizeNetlifyDeployConfig(
      {
        ...fixture.netlifyConfig,
        build: {
          environment: { CLOUD_SUPABASE_SECRET_KEY: "must-not-survive" },
          functions: fixture.netlifyConfig.functionsDirectory,
          publish: fixture.constants.PUBLISH_DIR,
        },
        plugins: [{ package: "./apps/cloud-web/netlify/artifact-guard" }],
      },
      { repositoryRoot: fixture.repositoryRoot },
    );
    const serialized = JSON.stringify(sanitized);
    expect(sanitized.build.functions).toBe("apps/cloud-web/netlify/deploy/device");
    expect(sanitized.build.publish).toBe("apps/cloud-web/netlify/function-only-public");
    expect(sanitized.headers[0].for).toBe("/*");
    expect(sanitized.functionsDirectory).toBe("apps/cloud-web/netlify/deploy/device");
    expect(sanitized.build).not.toHaveProperty("environment");
    expect(sanitized).not.toHaveProperty("plugins");
    expect(serialized).not.toContain("must-not-survive");
    expect(serialized).not.toContain(fixture.repositoryRoot);
  });

  it("rejects Netlify's legacy build.functions path when it changes deploy authority", () => {
    const fixture = makeFixture();
    fixture.netlifyConfig.build.functions = fixture.constants.PUBLISH_DIR;
    expect(() => fixture.run()).toThrow("build-function-config-authority-mismatch");
  });

  it("accepts only safe root-relative strings in every typed route field", () => {
    const fixture = makeFixture();
    expect(fixture.run().evidence).toBeDefined();
    for (const invalidRoute of ["/Users/operator/private", "//host/path", "/a/../b", "relative"]) {
      const invalid = makeFixture();
      invalid.netlifyConfig.headers[0].for = invalidRoute;
      expect(() => invalid.run()).toThrow();
      expect(() =>
        sanitizeNetlifyDeployConfig(invalid.netlifyConfig, {
          repositoryRoot: invalid.repositoryRoot,
        }),
      ).toThrow();
    }

    for (const invalidValue of [null, 7, ["/*"], { route: "/*" }]) {
      const invalidHeader = makeFixture();
      invalidHeader.netlifyConfig.headers[0].for = invalidValue;
      expect(() => invalidHeader.run()).toThrow("netlify-route-config-invalid");

      for (const field of ["from", "to"]) {
        const invalidRedirect = makeFixture();
        invalidRedirect.netlifyConfig.redirects = [{ from: "/from", status: 302, to: "/to" }];
        invalidRedirect.netlifyConfig.redirects[0][field] = invalidValue;
        expect(() => invalidRedirect.run()).toThrow("netlify-route-config-invalid");
      }
    }
  });

  it("binds only the canonical member regional blobs and keeps every other Blob root empty", () => {
    const member = makeFixture({ member: true });
    member.run();
    const memberPayload = blobPayloadFor(member, "member");
    const attestation = guardNetlifyBeforeBlobs(memberPayload);
    expect(attestation.sentinel).toBe("agng-guarded-deploy-patch-v1");
    expect(attestation.emptyRoots).toEqual(["legacy", "v1"]);
    expect(attestation.regionalBlobs.files).toHaveLength(memberRegionalBlobKeys.length);
    expect(attestation.regionalBlobs.policyVersion).toBe(memberRegionalBlobPolicyVersion);

    write(resolve(memberPayload.blobRoots.legacy, "unexpected"), "payload");
    expect(() => guardNetlifyBeforeBlobs(memberPayload)).toThrow("unexpected-post-build-authority");

    const v1Member = makeFixture({ member: true });
    v1Member.run();
    const v1Payload = blobPayloadFor(v1Member, "member");
    write(resolve(v1Payload.blobRoots.v1, "unexpected"), "payload");
    expect(() => guardNetlifyBeforeBlobs(v1Payload)).toThrow("unexpected-post-build-authority");

    const nonmember = makeFixture();
    nonmember.run();
    const nonmemberPayload = blobPayloadFor(nonmember, "device");
    write(resolve(nonmemberPayload.blobRoots.regional, "unexpected"), "payload");
    expect(() => guardNetlifyBeforeBlobs(nonmemberPayload)).toThrow(
      "unexpected-post-build-authority",
    );

    const extraMember = makeFixture({ member: true });
    extraMember.run();
    const extraPayload = blobPayloadFor(extraMember, "member");
    write(resolve(extraPayload.blobRoots.regional, "unexpected"), "payload");
    expect(() => guardNetlifyBeforeBlobs(extraPayload)).toThrow(
      "member-regional-blob-inventory-invalid",
    );

    const changedMember = makeFixture({ member: true });
    changedMember.run();
    const changedPayload = blobPayloadFor(changedMember, "member");
    const before = guardNetlifyBeforeBlobs(changedPayload);
    const firstBlob = before.regionalBlobs.files[0];
    write(resolve(changedMember.repositoryRoot, firstBlob.path), "changed-after-scan");
    expect(() => guardNetlifyAfterBlobs({ ...changedPayload, beforeBlobs: before })).toThrow(
      "member-regional-blob-json-invalid",
    );
  });

  it("freezes the exact member regional Blob bytes and preserves the JSON attestation", () => {
    const fixture = makeFixture({ member: true });
    fixture.run();
    const payload = blobPayloadFor(fixture, "member");
    const compatibilityAttestation = guardNetlifyBeforeBlobs(payload);
    const frozen = freezeNetlifyRegionalBlobPayload(payload);

    expect(Object.keys(frozen).sort()).toEqual(["attestation", "entries"]);
    expect(frozen.attestation).toEqual(compatibilityAttestation);
    expect(JSON.parse(JSON.stringify(frozen.attestation))).toEqual(frozen.attestation);
    expect(frozen.entries).toHaveLength(memberRegionalBlobKeys.length);
    expect(Object.isFrozen(frozen.entries)).toBe(true);
    expect(new Set(frozen.entries.map(({ key }) => key)).size).toBe(memberRegionalBlobKeys.length);
    expect(frozen.entries.map(({ semanticKey }) => semanticKey).sort()).toEqual(
      [...memberRegionalBlobKeys].sort(),
    );

    const about = frozen.entries.find(({ semanticKey }) => semanticKey === "/about");
    expect(about).toBeDefined();
    expect(Object.keys(about).sort()).toEqual(["data", "key", "metadata", "semanticKey", "sha256"]);
    expect(Buffer.isBuffer(about.data)).toBe(true);
    expect(about.key).toBe(Buffer.from("/about", "utf8").toString("base64url"));
    expect(about.metadata).toEqual({});
    expect(Object.isFrozen(about)).toBe(true);
    expect(Object.isFrozen(about.metadata)).toBe(true);
    expect(() => frozen.entries.push(about)).toThrow(TypeError);
    expect(() => {
      about.metadata.contentType = "application/json";
    }).toThrow(TypeError);

    const frozenBuffer = about.data;
    const frozenBytes = Buffer.from(frozenBuffer);
    write(resolve(payload.blobRoots.regional, about.key), "changed-after-freeze");
    expect(about.data).toBe(frozenBuffer);
    expect(about.data.equals(frozenBytes)).toBe(true);
    expect(digest(about.data)).toBe(about.sha256);

    about.data[0] ^= 0xff;
    expect(digest(about.data)).not.toBe(about.sha256);
  });

  it("returns a frozen data-free regional Blob handoff for every nonmember unit", () => {
    const fixture = makeFixture();
    fixture.run();
    const frozen = freezeNetlifyRegionalBlobPayload(blobPayloadFor(fixture, "device"));

    expect(frozen.entries).toEqual([]);
    expect(Object.isFrozen(frozen.entries)).toBe(true);
    expect(frozen.attestation.regionalBlobs).toBeNull();
    expect(JSON.stringify(frozen)).not.toContain('"data"');
  });

  it("rejects non-flat, linked, metadata, duplicate-semantic, and wrong regional Blob keys", () => {
    const replacePath = (fixture, semanticKey = "/terms") =>
      resolve(
        fixture.outputRoot,
        "deploy/v1/blobs/deploy",
        Buffer.from(semanticKey, "utf8").toString("base64url"),
      );

    const linked = makeFixture({ member: true });
    linked.run();
    const linkedPath = replacePath(linked);
    rmSync(linkedPath);
    symlinkSync(replacePath(linked, "/about"), linkedPath);
    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(linked, "member"))).toThrow(
      "member-regional-blob-file-invalid",
    );

    const nested = makeFixture({ member: true });
    nested.run();
    const nestedPath = replacePath(nested);
    rmSync(nestedPath);
    mkdirSync(nestedPath);
    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(nested, "member"))).toThrow(
      "member-regional-blob-file-invalid",
    );

    const metadata = makeFixture({ member: true });
    metadata.run();
    write(resolve(metadata.outputRoot, "deploy/v1/blobs/deploy/.DS_Store"), "metadata");
    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(metadata, "member"))).toThrow(
      "member-regional-blob-inventory-invalid",
    );

    const duplicate = makeFixture({ member: true });
    duplicate.run();
    rmSync(replacePath(duplicate));
    write(
      resolve(
        duplicate.outputRoot,
        "deploy/v1/blobs/deploy",
        `${Buffer.from("/about", "utf8").toString("base64url")}=`,
      ),
      readFileSync(replacePath(duplicate, "/about")),
    );
    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(duplicate, "member"))).toThrow(
      "member-regional-blob-inventory-invalid",
    );

    const wrong = makeFixture({ member: true });
    wrong.run();
    const wrongPayload = readFileSync(replacePath(wrong));
    rmSync(replacePath(wrong));
    write(
      resolve(
        wrong.outputRoot,
        "deploy/v1/blobs/deploy",
        Buffer.from("/wrong", "utf8").toString("base64url"),
      ),
      wrongPayload,
    );
    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(wrong, "member"))).toThrow(
      "member-regional-blob-inventory-invalid",
    );
  });

  it("rejects malformed or noncanonical member regional cache-seed payloads", () => {
    const invalidJson = makeFixture({ member: true });
    write(
      resolve(
        invalidJson.outputRoot,
        "deploy/v1/blobs/deploy",
        Buffer.from("/about").toString("base64url"),
      ),
      "<html>not the canonical JSON envelope</html>",
    );
    expect(() => invalidJson.run()).toThrow("member-regional-blob-json-invalid");

    const invalidBase64 = makeFixture({ member: true });
    const invalidBase64Path = resolve(
      invalidBase64.outputRoot,
      "deploy/v1/blobs/deploy",
      Buffer.from("/about").toString("base64url"),
    );
    const invalidBase64Payload = JSON.parse(readFileSync(invalidBase64Path, "utf8"));
    invalidBase64Payload.value.rscData = "not-base64";
    write(invalidBase64Path, `${JSON.stringify(invalidBase64Payload)}\n`);
    expect(() => invalidBase64.run()).toThrow("member-regional-rsc-base64-invalid");

    const mismatchedStatic = makeFixture({ member: true });
    const staticPath = resolve(
      mismatchedStatic.outputRoot,
      "deploy/v1/blobs/deploy",
      Buffer.from("404.html").toString("base64url"),
    );
    const staticPayload = JSON.parse(readFileSync(staticPath, "utf8"));
    staticPayload.html = "<html>different</html>";
    write(staticPath, `${JSON.stringify(staticPayload)}\n`);
    expect(() => mismatchedStatic.run()).toThrow("member-regional-static-error-html-mismatch");

    const nonUtf8 = makeFixture({ member: true });
    const nonUtf8Path = resolve(
      nonUtf8.outputRoot,
      "deploy/v1/blobs/deploy",
      Buffer.from("/about").toString("base64url"),
    );
    const nonUtf8Payload = JSON.parse(readFileSync(nonUtf8Path, "utf8"));
    const invalidUtf8 = Buffer.from([0xc3, 0x28]).toString("base64");
    nonUtf8Payload.value.rscData = invalidUtf8;
    nonUtf8Payload.value.segmentData["/_full"] = invalidUtf8;
    write(nonUtf8Path, `${JSON.stringify(nonUtf8Payload)}\n`);
    expect(() => nonUtf8.run()).toThrow("member-regional-decoded-utf8-invalid");
  });

  it("rejects a raw provider skew token from final regional Blob bytes", () => {
    const fixture = makeFixture({ member: true });
    fixture.run();
    fixture.environment.DEPLOY_ID = MEMBER_PROVIDER_DEPLOY_ID;
    fixture.environment.NETLIFY_SKEW_PROTECTION_TOKEN = MEMBER_SKEW_PROTECTION_TOKEN;
    fixture.environment.NEXT_DEPLOYMENT_ID = MEMBER_SKEW_PROTECTION_TOKEN;
    write(
      resolve(
        fixture.outputRoot,
        "deploy/v1/blobs/deploy",
        Buffer.from("/about").toString("base64url"),
      ),
      `${JSON.stringify({ hostile: MEMBER_SKEW_PROTECTION_TOKEN })}\n`,
    );

    expect(() => freezeNetlifyRegionalBlobPayload(blobPayloadFor(fixture, "member"))).toThrow(
      "sensitive-environment-value-in-artifact",
    );
  });

  it("freezes exact pre-upload bytes against the provider deploy, commit, and nonce hash", () => {
    const fixture = makeFixture();
    const postBuild = fixture.run();
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    const functionBytes = readFileSync(resolve(fixture.functionsDist, "device-gateway.zip"));
    const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "404.html"));
    const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
    const files = new Map([
      ["404.html", fileBytes],
      ["netlify.toml", configBytes],
    ]);
    const functions = new Map([["device-gateway.zip", functionBytes]]);
    const nonce = "nonce-value-1234567890";
    const basePayload = {
      ...providerMetadata("device", ["device-gateway"]),
      beforeBlobs: guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device")),
      commit: COMMIT,
      environment: fixture.environment,
      files,
      frozenFileShaMap: new Map([
        ["404.html", digest(fileBytes)],
        ["netlify.toml", digest(configBytes)],
      ]),
      frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
      functions,
      guardInvocationId: "checked-local-build-0001",
      nonce,
      providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
      providerDeployId: PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "device",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };
    const result = guardNetlifyPreUpload(basePayload);
    const text = readFileSync(result.evidencePath, "utf8");
    expect(result.evidencePath).toBe(
      resolve(
        fixture.repositoryRoot,
        "apps/cloud-web/netlify/artifacts.local/device",
        SITE_ID,
        PROVIDER_DEPLOY_ID,
        `${COMMIT}.preupload.json`,
      ),
    );
    expect(statSync(result.evidencePath).mode & 0o777).toBe(0o600);
    expect(result.evidence.guardNonceSha256).toBe(digest(Buffer.from(nonce)));
    expect(text).not.toContain(nonce);
    expect(result.evidence.schemaVersion).toBe("agng-netlify-preupload-evidence-v4");
    expect(result.evidence.payload.files[0].sha256).toBe(digest(fileBytes));
    expect(result.evidence.payload.functions[0].sha256).toBe(digest(functionBytes));
    expect(result.evidence.payload.postBuild).toEqual({
      artifactSetSha256: postBuild.evidence.artifactSetSha256,
      controlAuthority: {
        finalUploadConfigSha256: digest(Buffer.from(JSON.stringify(fixture.uploadConfig), "utf8")),
        parseErrorCounts: { headers: 0, redirects: 0 },
        parsedConfigSha256: digest(
          Buffer.from(JSON.stringify(controlAuthorityFor(fixture).parsedConfig), "utf8"),
        ),
        postBuildConfigSha256: digest(
          Buffer.from(JSON.stringify(controlAuthorityFor(fixture).postBuildConfig), "utf8"),
        ),
        rawControlFiles: { _headers: null, _redirects: null },
      },
      evidenceSha256: digest(readFileSync(postBuild.evidencePath)),
      functionBundleInputsSha256: postBuild.evidence.functionBundleInputsSha256,
      memberDeployConfig: null,
      memberNextHandler: null,
      memberRegionalBlobs: null,
      uploadConfigSha256: postBuild.evidence.uploadConfigSha256,
    });
    expect(result.evidence.payload.regionalBlobs).toBeNull();

    const tokenEnvironment = {
      ...fixture.environment,
      NETLIFY_SKEW_PROTECTION_TOKEN: MEMBER_SKEW_PROTECTION_TOKEN,
      NEXT_DEPLOYMENT_ID: MEMBER_SKEW_PROTECTION_TOKEN,
    };
    const hostileTokenCases = [
      {
        name: "serialized config",
        payload: {
          ...basePayload,
          environment: tokenEnvironment,
          serializedConfigBody: MEMBER_SKEW_PROTECTION_TOKEN,
        },
      },
      {
        name: "static upload",
        payload: {
          ...basePayload,
          environment: tokenEnvironment,
          files: new Map([
            ["404.html", Buffer.from(MEMBER_SKEW_PROTECTION_TOKEN)],
            ["netlify.toml", configBytes],
          ]),
          frozenFileShaMap: new Map([
            ["404.html", digest(Buffer.from(MEMBER_SKEW_PROTECTION_TOKEN))],
            ["netlify.toml", digest(configBytes)],
          ]),
        },
      },
      {
        name: "Function ZIP",
        payload: {
          ...basePayload,
          environment: tokenEnvironment,
          functions: new Map([
            [
              "device-gateway.zip",
              zip([{ name: "index.mjs", content: MEMBER_SKEW_PROTECTION_TOKEN }]),
            ],
          ]),
          frozenFunctionShaMap: new Map([
            [
              "device-gateway.zip",
              digest(zip([{ name: "index.mjs", content: MEMBER_SKEW_PROTECTION_TOKEN }])),
            ],
          ]),
        },
      },
    ];
    for (const { name, payload } of hostileTokenCases) {
      expect(() => guardNetlifyPreUpload(payload), name).toThrow(
        "sensitive-environment-value-in-artifact",
      );
    }

    const substitutedFunction = zip([{ name: "index.mjs", content: "safe substitution" }]);
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        frozenFunctionShaMap: new Map([["device-gateway.zip", digest(substitutedFunction)]]),
        functions: new Map([["device-gateway.zip", substitutedFunction]]),
      }),
    ).toThrow("pre-upload-post-build-function-mismatch");

    const substitutedStatic = Buffer.from("safe static substitution", "utf8");
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        files: new Map([
          ["404.html", substitutedStatic],
          ["netlify.toml", configBytes],
        ]),
        frozenFileShaMap: new Map([
          ["404.html", digest(substitutedStatic)],
          ["netlify.toml", digest(configBytes)],
        ]),
      }),
    ).toThrow("pre-upload-post-build-static-mismatch");

    const manifestPath = resolve(fixture.functionsDist, "manifest.json");
    const manifestBytes = readFileSync(manifestPath);
    write(manifestPath, `${JSON.stringify({ functions: [], timestamp: 2, version: 1 })}\n`);
    expect(() => guardNetlifyPreUpload(basePayload)).toThrow(
      "pre-upload-post-build-function-manifest-mismatch",
    );
    write(manifestPath, manifestBytes);

    for (const name of ["_headers", "_redirects"]) {
      const controlPath = resolve(fixture.constants.PUBLISH_DIR, name);
      write(controlPath, "safe post-build substitution\n");
      expect(() => guardNetlifyPreUpload(basePayload)).toThrow(
        "pre-upload-post-build-raw-control-mismatch",
      );
      rmSync(controlPath, { force: true });
    }

    const controlMutations = [
      {
        expected: "pre-upload-parsed-control-authority-mismatch",
        mutate(controlAuthority) {
          controlAuthority.parsedConfig.headers = [];
        },
      },
      {
        expected: "pre-upload-post-build-upload-config-mismatch",
        mutate(controlAuthority) {
          controlAuthority.postBuildConfig.headers = [];
        },
      },
      {
        expected: "pre-upload-control-authority-invalid",
        mutate(controlAuthority) {
          controlAuthority.parseErrorCounts.headers = 1;
        },
      },
      {
        expected: "pre-upload-post-build-raw-control-mismatch",
        mutate(controlAuthority) {
          controlAuthority.rawControlFiles._headers = Buffer.from("hostile swap then restore\n");
        },
      },
    ];
    for (const { expected, mutate } of controlMutations) {
      const controlAuthority = structuredClone(controlAuthorityFor(fixture));
      mutate(controlAuthority);
      expect(() => guardNetlifyPreUpload({ ...basePayload, controlAuthority })).toThrow(expected);
    }
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        uploadConfig: { ...fixture.uploadConfig, headers: [] },
      }),
    ).toThrow("pre-upload-parsed-control-authority-mismatch");

    for (const configPath of [
      resolve(fixture.repositoryRoot, "netlify.toml"),
      resolve(fixture.repositoryRoot, "apps/cloud-web/netlify/sites/device/netlify.toml"),
    ]) {
      const original = readFileSync(configPath);
      write(
        configPath,
        Buffer.concat([
          original,
          Buffer.from('\n[[headers]]\nfor = "/changed"\n[headers.values]\nX-Changed = "1"\n'),
        ]),
      );
      expect(() => guardNetlifyPreUpload(basePayload)).toThrow(
        "post-build-config-file-binding-mismatch",
      );
      write(configPath, original);
    }

    const mismatched = new Map([
      ["404.html", "0".repeat(64)],
      ["netlify.toml", digest(configBytes)],
    ]);
    expect(() =>
      guardNetlifyPreUpload({
        ...providerMetadata("device", ["device-gateway"]),
        commit: COMMIT,
        environment: fixture.environment,
        files,
        frozenFileShaMap: mismatched,
        frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
        functions,
        guardInvocationId: "checked-local-build-0001",
        nonce,
        providerDeployId: PROVIDER_DEPLOY_ID,
        repositoryRoot: fixture.repositoryRoot,
        serializedConfigBody: "{}",
        siteId: SITE_ID,
        unitId: "device",
      }),
    ).toThrow("pre-upload-frozen-file-hashes-mismatch");
  });

  it.each(["_headers", "_redirects"])(
    "rejects literal %s substitution after post-build evidence",
    (controlName) => {
      const fixture = makeFixture();
      const controlPath = resolve(fixture.constants.PUBLISH_DIR, controlName);
      write(controlPath, "original control authority\n");
      fixture.run();
      fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
      const functionBytes = readFileSync(resolve(fixture.functionsDist, "device-gateway.zip"));
      const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "404.html"));
      const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
      const files = new Map([
        ["404.html", fileBytes],
        ["netlify.toml", configBytes],
      ]);
      const functions = new Map([["device-gateway.zip", functionBytes]]);
      const payload = {
        ...providerMetadata("device", ["device-gateway"]),
        beforeBlobs: guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device")),
        commit: COMMIT,
        environment: fixture.environment,
        files,
        frozenFileShaMap: new Map([
          ["404.html", digest(fileBytes)],
          ["netlify.toml", digest(configBytes)],
        ]),
        frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
        functions,
        guardInvocationId: "checked-local-build-0001",
        nonce: "raw-control-substitution-1234567890",
        providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
        providerDeployId: PROVIDER_DEPLOY_ID,
        repositoryRoot: fixture.repositoryRoot,
        serializedConfigBody: configBytes,
        siteId: SITE_ID,
        unitId: "device",
        controlAuthority: controlAuthorityFor(fixture, {
          rawControlFiles: {
            _headers:
              controlName === "_headers" ? Buffer.from("original control authority\n") : null,
            _redirects:
              controlName === "_redirects" ? Buffer.from("original control authority\n") : null,
          },
        }),
        uploadConfig: fixture.uploadConfig,
      };
      write(controlPath, "substituted control authority\n");
      expect(() => guardNetlifyPreUpload(payload)).toThrow(
        "pre-upload-post-build-raw-control-mismatch",
      );
    },
  );

  it("freezes parser controls in private snapshots and detects swap/restore, absence, links, and same-size rewrites", () => {
    const fixture = makeFixture();
    const controlPaths = {
      _headers: resolve(fixture.constants.PUBLISH_DIR, "_headers"),
      _redirects: resolve(fixture.constants.PUBLISH_DIR, "_redirects"),
    };

    const missing = freezeNetlifyControlFiles({
      controlPaths,
      repositoryRoot: fixture.repositoryRoot,
    });
    expect(statSync(missing.snapshotDirectory).mode & 0o777).toBe(0o700);
    expect(missing.snapshotPaths).toEqual({ _headers: null, _redirects: null });
    expect(missing.finalize()).toEqual({ _headers: null, _redirects: null });
    missing.cleanup();
    expect(existsSync(missing.snapshotDirectory)).toBe(false);

    write(controlPaths._headers, "/safe\n  X-Safe: one\n", { mode: 0o600 });
    write(controlPaths._redirects, "/from /to 302\n", { mode: 0o600 });
    const frozen = freezeNetlifyControlFiles({
      controlPaths,
      repositoryRoot: fixture.repositoryRoot,
    });
    try {
      expect(statSync(frozen.snapshotPaths._headers).mode & 0o777).toBe(0o600);
      const original = readFileSync(frozen.snapshotPaths._headers);
      writeFileSync(frozen.snapshotPaths._headers, Buffer.alloc(original.byteLength, 0x78), {
        mode: 0o600,
      });
      writeFileSync(frozen.snapshotPaths._headers, original, { mode: 0o600 });
      expect(() => frozen.finalize()).toThrow("control-file-snapshot-changed-during-parse");
    } finally {
      frozen.cleanup();
    }
    expect(existsSync(frozen.snapshotDirectory)).toBe(false);

    rmSync(controlPaths._headers);
    rmSync(controlPaths._redirects);
    const absentSwap = freezeNetlifyControlFiles({
      controlPaths,
      repositoryRoot: fixture.repositoryRoot,
    });
    try {
      const injected = resolve(absentSwap.snapshotDirectory, "_headers");
      writeFileSync(injected, "temporary", { mode: 0o600 });
      rmSync(injected);
      expect(() => absentSwap.finalize()).toThrow("control-file-snapshot-changed-during-parse");
    } finally {
      absentSwap.cleanup();
    }

    const target = resolve(fixture.constants.PUBLISH_DIR, "target-control");
    write(target, "target", { mode: 0o600 });
    symlinkSync("target-control", controlPaths._headers);
    expect(() =>
      freezeNetlifyControlFiles({ controlPaths, repositoryRoot: fixture.repositoryRoot }),
    ).toThrow("control-file-source-invalid");
    rmSync(controlPaths._headers);
    linkSync(target, controlPaths._headers);
    expect(() =>
      freezeNetlifyControlFiles({ controlPaths, repositoryRoot: fixture.repositoryRoot }),
    ).toThrow("control-file-source-invalid");

    const stablePath = resolve(fixture.constants.PUBLISH_DIR, "stable-control");
    write(stablePath, "first", { mode: 0o600 });
    expect(() =>
      readStableRegularFileForTest(stablePath, () => {
        writeFileSync(stablePath, "other", { mode: 0o600 });
      }),
    ).toThrow("stable-file-test-changed");
  });

  it("rejects relocation of a nested attested static artifact to a public upload path", () => {
    const fixture = makeFixture();
    const nestedBytes = Buffer.from("nested private artifact", "utf8");
    write(resolve(fixture.constants.PUBLISH_DIR, "private/secret.html"), nestedBytes, {
      mode: 0o600,
    });
    fixture.run();
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    const functionBytes = readFileSync(resolve(fixture.functionsDist, "device-gateway.zip"));
    const notFoundBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "404.html"));
    const configBytes = Buffer.from("{}", "utf8");
    const files = new Map([
      ["404.html", notFoundBytes],
      ["netlify.toml", configBytes],
      ["secret.html", nestedBytes],
    ]);
    const payload = {
      ...providerMetadata("device", ["device-gateway"]),
      beforeBlobs: guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device")),
      commit: COMMIT,
      controlAuthority: controlAuthorityFor(fixture),
      environment: fixture.environment,
      files,
      frozenFileShaMap: new Map([...files].map(([path, bytes]) => [path, digest(bytes)])),
      frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
      functions: new Map([["device-gateway.zip", functionBytes]]),
      guardInvocationId: "checked-local-build-0001",
      nonce: "nested-relocation-check-1234567890",
      providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
      providerDeployId: PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "device",
      uploadConfig: fixture.uploadConfig,
    };
    expect(() => guardNetlifyPreUpload(payload)).toThrow("pre-upload-post-build-static-mismatch");

    const rawControlExposure = new Map([
      ["404.html", notFoundBytes],
      ["netlify.toml", configBytes],
      ["nested/_headers", nestedBytes],
    ]);
    expect(() =>
      guardNetlifyPreUpload({
        ...payload,
        files: rawControlExposure,
        frozenFileShaMap: new Map(
          [...rawControlExposure].map(([path, bytes]) => [path, digest(bytes)]),
        ),
        nonce: "nested-control-exposure-1234567890",
      }),
    ).toThrow("pre-upload-raw-control-static-upload-forbidden");
  });

  it("admits only the pinned static 404 in safe-baseline-v1 mode", () => {
    const fixture = makeFixture();
    const baselineBytes = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
    );
    write(
      resolve(fixture.repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
      baselineBytes,
    );
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    fixture.environment[DEPLOY_MODE_ENVIRONMENT_NAME] = SAFE_BASELINE_DEPLOY_MODE;
    const beforeBlobs = freezeNetlifyRegionalBlobPayload(blobPayloadFor(fixture, "device"));
    expect(beforeBlobs.entries).toEqual([]);
    expect(beforeBlobs.attestation).toMatchObject({
      deployMode: SAFE_BASELINE_DEPLOY_MODE,
      emptyRoots: ["legacy", "regional", "v1"],
      regionalBlobs: null,
    });
    expect(
      sanitizeNetlifyDeployConfig(fixture.netlifyConfig, {
        environment: fixture.environment,
        repositoryRoot: fixture.repositoryRoot,
      }),
    ).toEqual({});

    const basePayload = {
      beforeBlobs: beforeBlobs.attestation,
      commit: COMMIT,
      deployBody: {
        async: false,
        draft: false,
        files: { "404.html": "a".repeat(40) },
        framework: "unknown",
        framework_version: "unknown",
        functions: {},
      },
      environment: fixture.environment,
      files: new Map([["404.html", baselineBytes]]),
      fnConfig: {},
      frozenFileShaMap: new Map([["404.html", digest(baselineBytes)]]),
      frozenFunctionShaMap: new Map(),
      functions: new Map(),
      guardInvocationId: "checked-local-build-0001",
      nonce: "safe-baseline-nonce-1234567890",
      providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
      providerDeployId: PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      schedules: [],
      serializedConfigBody: "",
      siteId: SITE_ID,
      unitId: "device",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };
    const result = guardNetlifyPreUpload(basePayload);
    expect(result.evidence.schemaVersion).toBe(SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA);
    expect(result.evidence.payload).toMatchObject({ config: null, functions: [] });
    expect(statSync(result.evidencePath).mode & 0o777).toBe(0o600);

    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        deployBody: {
          ...basePayload.deployBody,
          files: { ...basePayload.deployBody.files, "netlify.toml": "b".repeat(40) },
        },
        files: new Map([
          ["404.html", baselineBytes],
          ["netlify.toml", Buffer.from("")],
        ]),
        frozenFileShaMap: new Map([
          ["404.html", digest(baselineBytes)],
          ["netlify.toml", digest(Buffer.from(""))],
        ]),
      }),
    ).toThrow("safe-baseline-upload-inventory-mismatch");
  });

  it("rejects direct and nested per-function region overrides before writing evidence", () => {
    const fixture = makeFixture();
    fixture.run();
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    const functionBytes = readFileSync(resolve(fixture.functionsDist, "device-gateway.zip"));
    const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "404.html"));
    const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
    const files = new Map([
      ["404.html", fileBytes],
      ["netlify.toml", configBytes],
    ]);
    const functions = new Map([["device-gateway.zip", functionBytes]]);
    const beforeBlobs = guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device"));
    const evidencePath = resolve(
      fixture.repositoryRoot,
      "apps/cloud-web/netlify/artifacts.local/device",
      SITE_ID,
      PROVIDER_DEPLOY_ID,
      `${COMMIT}.preupload.json`,
    );
    const basePayload = {
      ...providerMetadata("device", ["device-gateway"]),
      beforeBlobs,
      commit: COMMIT,
      environment: fixture.environment,
      files,
      frozenFileShaMap: new Map([
        ["404.html", digest(fileBytes)],
        ["netlify.toml", digest(configBytes)],
      ]),
      frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
      functions,
      guardInvocationId: "checked-local-build-0001",
      nonce: "region-override-nonce-1234567890",
      providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
      providerDeployId: PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "device",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };

    for (const fnConfig of [
      { "device-gateway": { region: "us-east-1" } },
      { "device-gateway": { provider: { regions: ["us-east-1"] } } },
      { functions: [{ execution: { region: "eu-west-1" } }] },
    ]) {
      expect(() => guardNetlifyPreUpload({ ...basePayload, fnConfig })).toThrow(
        "pre-upload-function-region-override-forbidden",
      );
      expect(existsSync(evidencePath)).toBe(false);
    }

    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        fnConfig: {
          "device-gateway": { display_name: "Device gateway", region: undefined },
        },
      }),
    ).toThrow("pre-upload-function-metadata-mismatch");
    const exact = guardNetlifyPreUpload(basePayload);
    expect(exact.evidence.payload.metadataSha256).toMatch(/^[0-9a-f]{64}$/u);
    expect(existsSync(evidencePath)).toBe(true);
  });

  it("rejects missing, added, and mutated final provider Function metadata", () => {
    const fixture = makeFixture();
    fixture.run();
    fixture.environment.DEPLOY_ID = PROVIDER_DEPLOY_ID;
    const functionBytes = readFileSync(resolve(fixture.functionsDist, "device-gateway.zip"));
    const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "404.html"));
    const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
    const metadata = providerMetadata("device", ["device-gateway"]);
    const payload = {
      ...metadata,
      beforeBlobs: guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device")),
      commit: COMMIT,
      environment: fixture.environment,
      files: new Map([
        ["404.html", fileBytes],
        ["netlify.toml", configBytes],
      ]),
      frozenFileShaMap: new Map([
        ["404.html", digest(fileBytes)],
        ["netlify.toml", digest(configBytes)],
      ]),
      frozenFunctionShaMap: new Map([["device-gateway.zip", digest(functionBytes)]]),
      functions: new Map([["device-gateway.zip", functionBytes]]),
      guardInvocationId: "checked-local-build-0001",
      nonce: "provider-metadata-nonce-1234567890",
      providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
      providerDeployId: PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "device",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };

    expect(() => guardNetlifyPreUpload({ ...payload, fnConfig: {} })).toThrow(
      "pre-upload-function-metadata-mismatch",
    );
    expect(() =>
      guardNetlifyPreUpload({
        ...payload,
        schedules: [{ name: "device-gateway", cron: "@hourly" }],
      }),
    ).toThrow("pre-upload-function-metadata-mismatch");
    expect(() =>
      guardNetlifyPreUpload({
        ...payload,
        deployBody: { ...metadata.deployBody, environment: [{ key: "UNEXPECTED" }] },
      }),
    ).toThrow("pre-upload-deploy-body-authority-forbidden");
    const mutatedBody = structuredClone(metadata.deployBody);
    mutatedBody.functions_config["device-gateway"].routes[0].pattern = "/changed/*";
    expect(() => guardNetlifyPreUpload({ ...payload, deployBody: mutatedBody })).toThrow(
      "pre-upload-deploy-body-function-metadata-mismatch",
    );
    for (const path of [
      ".netlify/internal/unknown-authority.json",
      ".NETLIFY/deploy-config/alias.json",
      ".netlify-confusable/authority.json",
    ]) {
      const bytes = Buffer.from("forbidden authority", "utf8");
      expect(() =>
        guardNetlifyPreUpload({
          ...payload,
          files: new Map([
            ["404.html", fileBytes],
            [path, bytes],
          ]),
          frozenFileShaMap: new Map([
            ["404.html", digest(fileBytes)],
            [path, digest(bytes)],
          ]),
        }),
      ).toThrow("pre-upload-reserved-netlify-namespace-forbidden");
    }
  });

  it("binds Identity event subscriptions into the final provider Function config", () => {
    const fixture = makeFixture({ functionName: "identity", member: true });
    fixture.run();
    enableProviderMemberSkewProtection(fixture);
    const identityBytes = readFileSync(resolve(fixture.functionsDist, "identity.zip"));
    const memberHandler = readFileSync(
      resolve(fixture.functionsDist, "___netlify-server-handler.zip"),
    );
    const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "_next/static/chunk.js"));
    const deployConfigBytes = readFileSync(
      resolve(fixture.outputRoot, "deploy-config/deploy-config.json"),
    );
    const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
    const beforeBlobs = guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "member"));
    const metadata = providerMetadata("member", ["identity"]);
    const payload = {
      ...metadata,
      beforeBlobs,
      commit: COMMIT,
      environment: fixture.environment,
      files: new Map([
        ["_next/static/chunk.js", fileBytes],
        ["netlify.toml", configBytes],
        [memberDeployConfigUploadPath, deployConfigBytes],
      ]),
      frozenFileShaMap: new Map([
        ["_next/static/chunk.js", digest(fileBytes)],
        ["netlify.toml", digest(configBytes)],
        [memberDeployConfigUploadPath, digest(deployConfigBytes)],
      ]),
      frozenFunctionShaMap: new Map([
        ["identity.zip", digest(identityBytes)],
        ["___netlify-server-handler.zip", digest(memberHandler)],
      ]),
      functions: new Map([
        ["identity.zip", identityBytes],
        ["___netlify-server-handler.zip", memberHandler],
      ]),
      guardInvocationId: "checked-local-build-0001",
      nonce: "identity-subscriptions-nonce-1234567890",
      providerAuthorities: {
        blobs: beforeBlobs.regionalBlobs.files,
        dbMigrations: [],
        edgeFunctions: [memberDeployConfigUploadPath],
      },
      providerDeployId: MEMBER_PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "member",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };
    const result = guardNetlifyPreUpload(payload);
    expect(result.evidence.payload.metadataSha256).toMatch(/^[0-9a-f]{64}$/u);
    expect(() =>
      guardNetlifyPreUpload({
        ...payload,
        fnConfig: {
          ...metadata.fnConfig,
          identity: { event_subscriptions: ["identity_validate"] },
        },
      }),
    ).toThrow("pre-upload-function-metadata-mismatch");
  });

  it("binds the frozen member handler ZIP to the exact post-build closure evidence", () => {
    const fixture = makeFixture({ member: true });
    const postBuild = fixture.run();
    enableProviderMemberSkewProtection(fixture);
    const fileBytes = readFileSync(resolve(fixture.constants.PUBLISH_DIR, "_next/static/chunk.js"));
    const deployConfigBytes = readFileSync(
      resolve(fixture.outputRoot, "deploy-config/deploy-config.json"),
    );
    const memberGateway = readFileSync(resolve(fixture.functionsDist, "member-gateway.zip"));
    const memberHandler = readFileSync(
      resolve(fixture.functionsDist, "___netlify-server-handler.zip"),
    );
    const configBytes = Buffer.from('{"publish":"publish"}', "utf8");
    const files = new Map([
      ["_next/static/chunk.js", fileBytes],
      ["netlify.toml", configBytes],
      [memberDeployConfigUploadPath, deployConfigBytes],
    ]);
    const functions = new Map([
      ["member-gateway.zip", memberGateway],
      ["___netlify-server-handler.zip", memberHandler],
    ]);
    const beforeBlobs = guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "member"));
    const basePayload = {
      ...providerMetadata("member", ["member-gateway"]),
      beforeBlobs,
      commit: COMMIT,
      environment: fixture.environment,
      files,
      frozenFileShaMap: new Map([
        ["_next/static/chunk.js", digest(fileBytes)],
        ["netlify.toml", digest(configBytes)],
        [memberDeployConfigUploadPath, digest(deployConfigBytes)],
      ]),
      functions,
      guardInvocationId: "checked-local-build-0001",
      nonce: "member-nonce-value-1234567890",
      providerAuthorities: {
        blobs: beforeBlobs.regionalBlobs.files,
        dbMigrations: [],
        edgeFunctions: [memberDeployConfigUploadPath],
      },
      providerDeployId: MEMBER_PROVIDER_DEPLOY_ID,
      repositoryRoot: fixture.repositoryRoot,
      serializedConfigBody: configBytes,
      siteId: SITE_ID,
      unitId: "member",
      controlAuthority: controlAuthorityFor(fixture),
      uploadConfig: fixture.uploadConfig,
    };
    const result = guardNetlifyPreUpload({
      ...basePayload,
      frozenFunctionShaMap: new Map([
        ["member-gateway.zip", digest(memberGateway)],
        ["___netlify-server-handler.zip", digest(memberHandler)],
      ]),
    });
    expect(result.evidence.payload.postBuild.memberNextHandler).toEqual({
      bindingSha256: postBuild.evidence.memberNextHandler.bindingSha256,
      memberZipSha256: digest(memberHandler),
      policyVersion: "agng-member-sanitizer-v2",
      runtimeRoot: NETLIFY_FUNCTION_RUNTIME_ROOT,
    });
    expect(result.evidence.payload.postBuild.memberDeployConfig).toEqual({
      files: [
        {
          bytes: 158,
          path: "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json",
          sha256: "9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d",
        },
      ],
      name: "deployConfig",
      providerDeployId: MEMBER_PROVIDER_DEPLOY_ID,
      skewProtectionTokenSha256: digest(Buffer.from(MEMBER_SKEW_PROTECTION_TOKEN)),
    });
    expect(result.evidence.payload.regionalBlobs).toEqual(beforeBlobs.regionalBlobs);

    const mismatchedBlobAuthority = structuredClone(beforeBlobs.regionalBlobs.files);
    mismatchedBlobAuthority[0].sha256 = "0".repeat(64);
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(memberHandler)],
        ]),
        providerAuthorities: {
          ...basePayload.providerAuthorities,
          blobs: mismatchedBlobAuthority,
        },
      }),
    ).toThrow("pre-upload-provider-blob-authority-mismatch");

    const mutatedDeployConfig = Buffer.concat([deployConfigBytes, Buffer.from("\n")]);
    const mutatedFiles = new Map(files);
    mutatedFiles.set(memberDeployConfigUploadPath, mutatedDeployConfig);
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        files: mutatedFiles,
        frozenFileShaMap: new Map([
          ["_next/static/chunk.js", digest(fileBytes)],
          ["netlify.toml", digest(configBytes)],
          [memberDeployConfigUploadPath, digest(mutatedDeployConfig)],
        ]),
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(memberHandler)],
        ]),
      }),
    ).toThrow("pre-upload-member-deploy-config-mismatch");

    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(memberHandler)],
        ]),
        providerAuthorities: {
          ...basePayload.providerAuthorities,
          edgeFunctions: [memberDeployConfigUploadPath, ".netlify/deploy-config/extra.json"],
        },
      }),
    ).toThrow("pre-upload-member-deploy-config-mismatch");

    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(memberHandler)],
        ]),
        providerAuthorities: {
          ...basePayload.providerAuthorities,
          unexpected: [],
        },
      }),
    ).toThrow("pre-upload-provider-authority-invalid");

    const validPostBuildBytes = readFileSync(postBuild.evidencePath);
    const tamperedDeployConfigEvidence = structuredClone(postBuild.evidence);
    tamperedDeployConfigEvidence.roots.deployConfig = structuredClone(
      result.evidence.payload.postBuild.memberDeployConfig,
    );
    tamperedDeployConfigEvidence.artifactSetSha256 = digest(
      Buffer.from(JSON.stringify(tamperedDeployConfigEvidence.roots), "utf8"),
    );
    writeFileSync(postBuild.evidencePath, `${JSON.stringify(tamperedDeployConfigEvidence)}\n`);
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(memberHandler)],
        ]),
      }),
    ).toThrow("post-build-member-root-inventory-invalid");
    writeFileSync(postBuild.evidencePath, validPostBuildBytes);

    for (const excludedNativeCount of [-1, 5]) {
      const tampered = structuredClone(postBuild.evidence);
      const member = tampered.memberNextHandler;
      member.excludedNativeCount = excludedNativeCount;
      const summary = {
        archiveEntryCount: member.archiveEntryCount,
        archiveSha256: member.archiveSha256,
        excludedNativeCount: member.excludedNativeCount,
        excludedNativeInventorySha256: member.excludedNativeInventorySha256,
        generatedEntries: member.generatedEntries,
        handlerTreeInventorySha256: member.handlerTreeInventorySha256,
        handlerTreeNodeCount: member.handlerTreeNodeCount,
        policyVersion: member.policyVersion,
        runtimeRoot: member.runtimeRoot,
      };
      member.bindingSha256 = digest(Buffer.from(JSON.stringify(summary), "utf8"));
      writeFileSync(postBuild.evidencePath, `${JSON.stringify(tampered)}\n`);
      expect(() =>
        guardNetlifyPreUpload({
          ...basePayload,
          frozenFunctionShaMap: new Map([
            ["member-gateway.zip", digest(memberGateway)],
            ["___netlify-server-handler.zip", digest(memberHandler)],
          ]),
        }),
      ).toThrow("post-build-member-binding-invalid");
    }
    writeFileSync(postBuild.evidencePath, validPostBuildBytes);

    const substitutedHandler = zip([{ name: "index.mjs", content: "substituted" }]);
    const substitutedFunctions = new Map(functions);
    substitutedFunctions.set("___netlify-server-handler.zip", substitutedHandler);
    expect(() =>
      guardNetlifyPreUpload({
        ...basePayload,
        functions: substitutedFunctions,
        frozenFunctionShaMap: new Map([
          ["member-gateway.zip", digest(memberGateway)],
          ["___netlify-server-handler.zip", digest(substitutedHandler)],
        ]),
      }),
    ).toThrow("pre-upload-post-build-function-mismatch");
  });
});

describe("provider-independent allocation gate", () => {
  function phaseOnePayload(fixture, overrides = {}) {
    return {
      beforeBlobs: guardNetlifyBeforeBlobs(blobPayloadFor(fixture, "device")),
      controlAuthority: controlAuthorityFor(fixture),
      environment: fixture.environment,
      repositoryRoot: fixture.repositoryRoot,
      siteId: SITE_ID,
      sourceZipRequested: false,
      unitId: "device",
      uploadConfig: fixture.uploadConfig,
      ...overrides,
    };
  }

  it("allocates only after the complete provider-independent authority passes", async () => {
    const fixture = makeFixture();
    fixture.run();
    const events = [];
    const result = await executeGuardedProviderAllocation({
      guard: async () => {
        events.push("guard");
        guardNetlifyBeforeProviderDeployCreation(phaseOnePayload(fixture));
      },
      allocate: async () => {
        events.push("create-site-deploy");
        return { id: PROVIDER_DEPLOY_ID };
      },
    });

    expect(result).toEqual({ id: PROVIDER_DEPLOY_ID });
    expect(events).toEqual(["guard", "create-site-deploy"]);
  });

  it("keeps createSiteDeploy at zero for every provider-independent failure class", async () => {
    const cases = [
      {
        name: "source ZIP authority",
        prepare(fixture) {
          return phaseOnePayload(fixture, { sourceZipRequested: true });
        },
      },
      {
        name: "premature provider identity",
        prepare(fixture) {
          return phaseOnePayload(fixture, {
            environment: {
              ...fixture.environment,
              NETLIFY_SKEW_PROTECTION_TOKEN: MEMBER_SKEW_PROTECTION_TOKEN,
            },
          });
        },
      },
      {
        name: "control parser error",
        prepare(fixture) {
          const controlAuthority = controlAuthorityFor(fixture);
          controlAuthority.parseErrorCounts.headers = 1;
          return phaseOnePayload(fixture, { controlAuthority });
        },
      },
      {
        name: "parsed configuration drift",
        prepare(fixture) {
          return phaseOnePayload(fixture, {
            uploadConfig: { ...fixture.uploadConfig, headers: [] },
          });
        },
      },
      {
        name: "post-build artifact extension",
        prepare(fixture) {
          write(resolve(fixture.constants.PUBLISH_DIR, "late.html"), "late authority");
          return phaseOnePayload(fixture);
        },
      },
      {
        name: "Blob attestation drift",
        prepare(fixture) {
          const payload = phaseOnePayload(fixture);
          return { ...payload, beforeBlobs: { ...payload.beforeBlobs, unitId: "member" } };
        },
      },
    ];

    for (const testCase of cases) {
      const fixture = makeFixture();
      fixture.run();
      const payload = testCase.prepare(fixture);
      let createSiteDeployCount = 0;
      await expect(
        executeGuardedProviderAllocation({
          guard: async () => guardNetlifyBeforeProviderDeployCreation(payload),
          allocate: async () => {
            createSiteDeployCount += 1;
            return { id: PROVIDER_DEPLOY_ID };
          },
        }),
        testCase.name,
      ).rejects.toThrow();
      expect(createSiteDeployCount, testCase.name).toBe(0);
    }
  });

  it("rejects added allocation callbacks before either callback executes", async () => {
    const events = [];
    await expect(
      executeGuardedProviderAllocation({
        guard: async () => events.push("guard"),
        allocate: async () => events.push("allocate"),
        afterAllocate: async () => events.push("after"),
      }),
    ).rejects.toThrow("provider-allocation-pipeline-invalid");
    expect(events).toEqual([]);
  });
});

describe("guarded provider write orchestration", () => {
  function callbacks(events, failures = {}) {
    return {
      guard: async () => {
        events.push("guard");
        if (failures.guard !== undefined) throw failures.guard;
      },
      registerDeploy: async () => {
        events.push("register-deploy");
        if (failures.registerDeploy !== undefined) throw failures.registerDeploy;
        return { id: "registered" };
      },
      uploadBlobs: async () => {
        events.push("upload-blobs");
        if (failures.uploadBlobs !== undefined) throw failures.uploadBlobs;
      },
      uploadRequested: async (registered) => {
        events.push(`upload-requested:${registered.id}`);
        if (failures.uploadRequested !== undefined) throw failures.uploadRequested;
        return ["requested-file"];
      },
    };
  }

  it("makes no provider write when the final byte guard fails", async () => {
    const events = [];
    const failure = new Error("guard-failed");
    await expect(
      executeGuardedProviderWritePipeline(callbacks(events, { guard: failure })),
    ).rejects.toBe(failure);
    expect(events).toEqual(["guard"]);
  });

  it("never registers or uploads requested bytes after a Blob failure", async () => {
    const events = [];
    const failure = new Error("partial-blob-write");
    await expect(
      executeGuardedProviderWritePipeline(callbacks(events, { uploadBlobs: failure })),
    ).rejects.toBe(failure);
    expect(events).toEqual(["guard", "upload-blobs"]);
  });

  it("never uploads requested bytes when deploy registration fails", async () => {
    const events = [];
    const failure = new Error("registration-failed");
    await expect(
      executeGuardedProviderWritePipeline(callbacks(events, { registerDeploy: failure })),
    ).rejects.toBe(failure);
    expect(events).toEqual(["guard", "upload-blobs", "register-deploy"]);
  });

  it("surfaces a requested-byte upload failure after every preceding gate", async () => {
    const events = [];
    const failure = new Error("requested-upload-failed");
    await expect(
      executeGuardedProviderWritePipeline(callbacks(events, { uploadRequested: failure })),
    ).rejects.toBe(failure);
    expect(events).toEqual([
      "guard",
      "upload-blobs",
      "register-deploy",
      "upload-requested:registered",
    ]);
  });

  it("enforces the sole successful provider-write order", async () => {
    const events = [];
    await expect(executeGuardedProviderWritePipeline(callbacks(events))).resolves.toEqual({
      registered: { id: "registered" },
      requested: ["requested-file"],
    });
    expect(events).toEqual([
      "guard",
      "upload-blobs",
      "register-deploy",
      "upload-requested:registered",
    ]);
  });

  it("rejects orchestration callbacks with any added authority", async () => {
    const events = [];
    await expect(
      executeGuardedProviderWritePipeline({ ...callbacks(events), cleanup: async () => {} }),
    ).rejects.toThrow("provider-write-pipeline-invalid");
    expect(events).toEqual([]);
  });
});
