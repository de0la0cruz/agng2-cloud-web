import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  COMMIT_ENVIRONMENT_NAME,
  DEPLOY_MODE_ENVIRONMENT_NAME,
  EVIDENCE_BASE_ENVIRONMENT_NAME,
  INVOCATION_ID_ENVIRONMENT_NAME,
  LIVE_PROXY_ARTIFACT_EVIDENCE_ENVIRONMENT_NAME,
  LIVE_PROXY_DEPLOY_MODE,
  LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA,
  executeGuardedProviderAllocation,
  freezeNetlifyRegionalBlobPayload,
  guardNetlifyBeforeProviderDeployCreation,
  guardNetlifyPreUpload,
  sanitizeNetlifyDeployConfig,
} from "../netlify/artifact-guard/index.js";
import { materializeVersionedLiveProxy } from "../scripts/netlify-live-proxy-core.mjs";

const sourceRepositoryRoot = resolve(import.meta.dirname, "../../..");
const commit = "b".repeat(40);
const deployId = "a".repeat(24);
const invocationId = "11111111-1111-4111-8111-111111111111";
const siteId = "742a0fab-3c8f-4df7-af56-bea812128f1b";
const evidenceBase = "apps/cloud-web/netlify/artifacts.local";

const headers = [
  {
    for: "/*",
    values: {
      "Cache-Control": "private, no-store, max-age=0",
      "Content-Security-Policy":
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
    },
  },
];

const configBytes = Buffer.from(`[[headers]]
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

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function sha1(value) {
  return createHash("sha1").update(value).digest("hex");
}

function write(path, value) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, value);
}

function fixture() {
  const fakeRepositoryRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-live-guard-repo-")));
  const transportRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-live-guard-transport-")));
  const guardModulePath = resolve(
    fakeRepositoryRoot,
    "apps/cloud-web/netlify/artifact-guard/index.js",
  );
  write(guardModulePath, "export {};\n");
  write(resolve(fakeRepositoryRoot, ".gitignore"), "/apps/cloud-web/netlify/artifacts.local/\n");
  const initialized = spawnSync("git", ["init", "-q"], {
    cwd: fakeRepositoryRoot,
    encoding: "utf8",
    shell: false,
  });
  if (initialized.status !== 0) throw new Error("Unable to initialize live-proxy guard fixture.");

  const publishDirectory = resolve(transportRoot, "publish");
  const materialized = materializeVersionedLiveProxy({
    headSha: commit,
    outputDirectory: publishDirectory,
    repositoryRoot: sourceRepositoryRoot,
  });
  const absentFunctions = resolve(transportRoot, ".absent-functions-by-contract");
  const environment = {
    [COMMIT_ENVIRONMENT_NAME]: commit,
    [DEPLOY_MODE_ENVIRONMENT_NAME]: LIVE_PROXY_DEPLOY_MODE,
    [EVIDENCE_BASE_ENVIRONMENT_NAME]: evidenceBase,
    [INVOCATION_ID_ENVIRONMENT_NAME]: invocationId,
    [LIVE_PROXY_ARTIFACT_EVIDENCE_ENVIRONMENT_NAME]: materialized.evidence.evidenceSha256,
    AGNG_NETLIFY_GUARD_MODULE: guardModulePath,
    DEPLOY_ID: deployId,
    NETLIFY_SITE_ID: siteId,
  };
  const netlifyConfig = {
    build: { functions: absentFunctions, publish: publishDirectory },
    database: {},
    edge_functions: [],
    forms: [],
    functionsDirectory: absentFunctions,
    headers,
    plugins: [],
    redirects: [],
  };
  const uploadConfig = sanitizeNetlifyDeployConfig(netlifyConfig, {
    environment,
    repositoryRoot: transportRoot,
  });
  const controlAuthority = {
    parseErrorCounts: { headers: 0, redirects: 0 },
    parsedConfig: { headers, redirects: [] },
    postBuildConfig: { headers: null, redirects: [] },
    rawControlFiles: {
      _headers: readFileSync(resolve(publishDirectory, "_headers")),
      _redirects: null,
    },
  };
  const blobRoots = {
    legacy: resolve(transportRoot, ".netlify/blobs/deploy"),
    regional: resolve(transportRoot, ".netlify/deploy/v1/blobs/deploy"),
    v1: resolve(transportRoot, ".netlify/v1/blobs/deploy"),
  };
  const beforeBlobs = freezeNetlifyRegionalBlobPayload({
    blobRoots,
    environment,
    repositoryRoot: transportRoot,
    unitId: "member",
  });
  const files = new Map(
    ["404.html", "index.html", "status.json"].map((path) => [
      path,
      readFileSync(resolve(publishDirectory, path)),
    ]),
  );
  files.set("netlify.toml", configBytes);
  const providerDigests = Object.fromEntries(
    [...files].map(([path, bytes]) => [path, sha1(bytes)]),
  );
  const payload = {
    beforeBlobs: beforeBlobs.attestation,
    commit,
    controlAuthority,
    deployBody: {
      async: false,
      draft: true,
      files: providerDigests,
      framework: "unknown",
      framework_version: "unknown",
    },
    environment,
    files,
    fnConfig: {},
    frozenFileShaMap: new Map([...files].map(([path, bytes]) => [path, sha256(bytes)])),
    frozenFunctionShaMap: new Map(),
    functions: new Map(),
    guardInvocationId: invocationId,
    nonce: "live-proxy-test-nonce-1234567890",
    providerAuthorities: { blobs: [], dbMigrations: [], edgeFunctions: [] },
    providerDeployId: deployId,
    repositoryRoot: transportRoot,
    schedules: [],
    serializedConfigBody: configBytes,
    siteId,
    unitId: "member",
    uploadConfig,
  };
  return {
    cleanup() {
      rmSync(fakeRepositoryRoot, { force: true, recursive: true });
      rmSync(transportRoot, { force: true, recursive: true });
    },
    payload,
    providerGate: {
      beforeBlobs: beforeBlobs.attestation,
      controlAuthority,
      environment: { ...environment, DEPLOY_ID: undefined },
      repositoryRoot: transportRoot,
      siteId,
      sourceZipRequested: false,
      unitId: "member",
      uploadConfig: netlifyConfig,
    },
  };
}

describe("live-proxy literal artifact guard", () => {
  it("accepts only the bound zero-authority tree and rejects a rehashed last-moment mutation", () => {
    const checked = fixture();
    try {
      expect(guardNetlifyBeforeProviderDeployCreation(checked.providerGate)).toMatchObject({
        commit,
        siteId,
        unitId: "member",
      });
      expect(
        guardNetlifyBeforeProviderDeployCreation({
          ...checked.providerGate,
          uploadConfig: {
            ...checked.providerGate.uploadConfig,
            build: {},
            functionsDirectory: undefined,
            functions: { "*": {} },
          },
        }),
      ).toMatchObject({ commit, siteId, unitId: "member" });
      const accepted = guardNetlifyPreUpload(checked.payload);
      expect(accepted.evidence).toMatchObject({
        schemaVersion: LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA,
        payload: {
          artifactEvidenceSha256:
            checked.payload.environment[LIVE_PROXY_ARTIFACT_EVIDENCE_ENVIRONMENT_NAME],
          functions: [],
          providerAuthority: {
            edgeFunctions: [],
            functions: [],
            secrets: [],
          },
        },
      });
      expect(() =>
        guardNetlifyPreUpload({
          ...checked.payload,
          deployBody: {
            ...checked.payload.deployBody,
            functions: { unexpected: "a".repeat(40) },
          },
        }),
      ).toThrow("live-proxy-provider-authority-forbidden");

      const mutatedFiles = new Map(checked.payload.files);
      const changedStatus = Buffer.from('{"state":"MUTATED"}\n');
      mutatedFiles.set("status.json", changedStatus);
      const mutatedDigests = {
        ...checked.payload.deployBody.files,
        "status.json": sha1(changedStatus),
      };
      expect(() =>
        guardNetlifyPreUpload({
          ...checked.payload,
          deployBody: { ...checked.payload.deployBody, files: mutatedDigests },
          files: mutatedFiles,
          frozenFileShaMap: new Map(
            [...mutatedFiles].map(([path, bytes]) => [path, sha256(bytes)]),
          ),
        }),
      ).toThrow("live-proxy-upload-file-identity-mismatch");
    } finally {
      checked.cleanup();
    }
  });

  it("reports the exact live-proxy control-authority boundary that drifted", () => {
    const checked = fixture();
    try {
      const control = checked.providerGate.controlAuthority;
      const cases = [
        {
          code: "live-proxy-control-authority-parse-errors-invalid",
          value: {
            ...checked.providerGate,
            controlAuthority: {
              ...control,
              parseErrorCounts: { headers: 1, redirects: 0 },
            },
          },
        },
        {
          code: "live-proxy-control-authority-parsed-headers-invalid",
          value: {
            ...checked.providerGate,
            controlAuthority: {
              ...control,
              parsedConfig: { ...control.parsedConfig, headers: [] },
            },
          },
        },
        {
          code: "live-proxy-control-authority-parsed-redirects-invalid",
          value: {
            ...checked.providerGate,
            controlAuthority: {
              ...control,
              parsedConfig: { ...control.parsedConfig, redirects: [{}] },
            },
          },
        },
        {
          code: "live-proxy-control-authority-raw-headers-invalid",
          value: {
            ...checked.providerGate,
            controlAuthority: {
              ...control,
              rawControlFiles: {
                ...control.rawControlFiles,
                _headers: Buffer.from("changed"),
              },
            },
          },
        },
        {
          code: "live-proxy-control-authority-raw-redirects-invalid",
          value: {
            ...checked.providerGate,
            controlAuthority: {
              ...control,
              rawControlFiles: {
                ...control.rawControlFiles,
                _redirects: Buffer.alloc(0),
              },
            },
          },
        },
      ];
      for (const { code, value } of cases) {
        expect(() => guardNetlifyBeforeProviderDeployCreation(value)).toThrow(code);
      }
      expect(() =>
        guardNetlifyPreUpload({
          ...checked.payload,
          uploadConfig: { headers, redirects: [] },
        }),
      ).toThrow("live-proxy-control-authority-upload-config-invalid");
    } finally {
      checked.cleanup();
    }
  });

  it("keeps provider allocation at zero for raw Functions and Edge Functions authority", async () => {
    const checked = fixture();
    try {
      const rawConfig = checked.providerGate.uploadConfig;
      const cases = [
        {
          ...rawConfig,
          build: {
            ...rawConfig.build,
            publish: resolve(checked.providerGate.repositoryRoot, "other-publish"),
          },
        },
        {
          ...rawConfig,
          functionsDirectory: resolve(checked.providerGate.repositoryRoot, "other"),
        },
        {
          ...rawConfig,
          build: {
            ...rawConfig.build,
            functions: resolve(checked.providerGate.repositoryRoot, "other"),
          },
        },
        { ...rawConfig, functions: { node_bundler: "esbuild" } },
        {
          ...rawConfig,
          build: {
            ...rawConfig.build,
            edge_functions: resolve(checked.providerGate.repositoryRoot, "edge-functions"),
          },
        },
      ];
      for (const uploadConfig of cases) {
        let allocationCount = 0;
        await expect(
          executeGuardedProviderAllocation({
            guard: async () =>
              guardNetlifyBeforeProviderDeployCreation({
                ...checked.providerGate,
                uploadConfig,
              }),
            allocate: async () => {
              allocationCount += 1;
              return { id: deployId };
            },
          }),
        ).rejects.toThrow(/live-proxy-(?:build-config-invalid|config-authority-forbidden)/u);
        expect(allocationCount).toBe(0);
      }

      write(
        resolve(checked.providerGate.repositoryRoot, ".absent-functions-by-contract/fn.js"),
        "",
      );
      let sentinelAllocationCount = 0;
      await expect(
        executeGuardedProviderAllocation({
          guard: async () =>
            guardNetlifyBeforeProviderDeployCreation({
              ...checked.providerGate,
              uploadConfig: {
                ...rawConfig,
                build: {},
                functionsDirectory: undefined,
              },
            }),
          allocate: async () => {
            sentinelAllocationCount += 1;
            return { id: deployId };
          },
        }),
      ).rejects.toThrow("live-proxy-build-config-invalid");
      expect(sentinelAllocationCount).toBe(0);
    } finally {
      checked.cleanup();
    }
  });
});
