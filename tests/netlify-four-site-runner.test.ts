import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, it } from "vitest";

import {
  DEPLOY_ORDER,
  CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
  FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
  NETLIFY_BUILD_BLOB_UPLOADER_SOURCE_SHA256,
  NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL,
  NETLIFY_BUILD_PATCH_SENTINEL,
  NETLIFY_BUILD_PATCH_SHA256,
  NETLIFY_BUILD_ROOT_SOURCE_SHA256,
  NETLIFY_BUILD_VERSION,
  NETLIFY_CLI_DEPLOY_COMMAND_SOURCE_SHA256,
  NETLIFY_CLI_DEPLOY_SITE_SOURCE_SHA256,
  NETLIFY_CLI_PACKAGE,
  NETLIFY_CLI_FEATURE_FLAGS_SOURCE_SHA256,
  NETLIFY_CLI_INSTRUMENTATION_SENTINEL,
  NETLIFY_CLI_PATCH_SENTINEL,
  NETLIFY_CLI_PATCH_SHA256,
  NETLIFY_CLI_GUARD_SOURCE_SHA256,
  NETLIFY_CLI_HASH_FNS_SOURCE_SHA256,
  NETLIFY_FUNCTION_PACKAGER_PATCH_SENTINEL,
  NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL,
  NETLIFY_FUNCTION_PACKAGER_ESBUILD_SOURCE_SHA256,
  NETLIFY_FUNCTION_PACKAGER_MANIFEST_SOURCE_SHA256,
  NETLIFY_FUNCTION_PACKAGER_PATCH_SHA256,
  NETLIFY_FUNCTION_PACKAGER_SOURCE_SHA256,
  NETLIFY_FUNCTION_PACKAGER_VERSION,
  PINNED_NODE_EXECUTABLE,
  PREUPLOAD_EVIDENCE_SCHEMA_VERSION,
  REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
  REJECTED_DEPLOY_RECEIPT_DIRECTORY,
  ROLLBACK_ORDER,
  RUNNER_OWNED_BUILD_OUTPUT_PATHS,
  assertNoAmbientNetlifyState,
  assertNoOpenCorrectedDeployAttempts,
  assertSafeArtifactBytes,
  assertSafeArtifactPath,
  assertSafeBaselineIdentityProjection,
  bindSafeBaselineAttemptTitle,
  bindCorrectedDeployAttemptTitle,
  buildNetlifyBuildCommands,
  buildNetlifyDeployCommands,
  buildSafeBaselineDeployCommands,
  classifyNetlifyDeployFailure,
  createNetlifyGuardInvocation,
  createNetlifyChildEnvironment,
  containRejectedCorrectedDeployAttempt,
  executeSafeBaselineRestore,
  formatPreflightSummary,
  formatRollbackPlan,
  fingerprintNetlifyDeployFailure,
  loadAndValidateDeployment,
  literalInfoZipMemberSelector,
  netlifyOutputFiles,
  parseCliArguments,
  parseSafeDeployResult,
  prepareBuildDirectories,
  readStableBoundFileForTest,
  readSafeBaselineProviderEvidence,
  recordCorrectedDeployAttemptStarted,
  rehearseSafeBaseline,
  resolvePinnedNetlifyApiEntry,
  revalidateSealedSafeBaselineProviderEvidence,
  revalidateSealedSafeBaselineProviderUnit,
  revalidateSealedSafeBaselineRollbackArtifact,
  revalidateCorrectedRolloutRollbackState,
  scanZip,
  verifyAuthoritativePreuploadEvidence,
  verifyPinnedPatchedNetlifyCli,
  type ManualTargets,
  type SafeBaselineProviderApi,
  type ValidatedDeployment,
  writeCompletedSafeReleaseSeal,
} from "../scripts/netlify-four-site";
import {
  beginSafeBaselineStep,
  completeSafeBaselineStep,
  createSafeBaselineContainmentEvidence,
  createSafeBaselineReleaseIdentity,
  ensureSafeBaselineRoleCheckpoint,
  identifySafeBaselineDeploy,
  readSafeBaselineRoleCheckpoint,
} from "../scripts/netlify-safe-baseline-checkpoint.mjs";
import {
  SAFE_RELEASE_SEAL_DIRECTORY,
  SITE_CONTRACT,
  TARGET_INVENTORY_SHA256,
} from "../scripts/netlify-guarded-launcher.mjs";

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const examplePath = resolve(repositoryRoot, "apps/cloud-web/netlify/manual-targets.example.json");
const manifest = JSON.parse(
  readFileSync(resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"), "utf8"),
) as {
  deployUnits: {
    configFile: string;
    id: keyof ManualTargets["targets"];
    requiredEnvironment: string[];
  }[];
};
const example = JSON.parse(readFileSync(examplePath, "utf8")) as ManualTargets;

const SITE_IDS = {
  member: "11111111-1111-4111-8111-111111111111",
  device: "22222222-2222-4222-8222-222222222222",
  "deletion-storage": "33333333-3333-4333-8333-333333333333",
  retention: "44444444-4444-4444-8444-444444444444",
} as const;

const PRODUCTION_URLS = {
  member: "https://agng-preview-member.netlify.app",
  device: "https://agng-preview-device.netlify.app",
  "deletion-storage": "https://agng-preview-deletion-storage.netlify.app",
  retention: "https://agng-preview-retention.netlify.app",
} as const;

const MEMBER_DEPLOY_CONFIG_UPLOAD_PATH = ".netlify/deploy-config/deploy-config.json";
const MEMBER_DEPLOY_CONFIG_SOURCE_PATH =
  "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json";
const MEMBER_DEPLOY_CONFIG_SHA256 =
  "9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d";

function validTargets(): ManualTargets {
  const targets = structuredClone(example);
  for (const unitId of DEPLOY_ORDER) {
    targets.targets[unitId].siteId = SITE_IDS[unitId];
    targets.targets[unitId].productionUrl = PRODUCTION_URLS[unitId];
  }
  return targets;
}

function writeTargets(
  targets: ManualTargets,
  directory = mkdtempSync(resolve(tmpdir(), "agng-netlify-")),
): string {
  const path = resolve(directory, "targets.json");
  writeFileSync(path, `${JSON.stringify(targets, null, 2)}\n`, { mode: 0o600 });
  return path;
}

function fileSha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function loadDeployment(path: string) {
  return loadAndValidateDeployment(repositoryRoot, path, fileSha256(path));
}

function runCorrectedAttemptClaimContender(input: Record<string, unknown>): Promise<{
  readonly code: number | null;
  readonly stderr: string;
}> {
  const runnerUrl = pathToFileURL(
    resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-four-site.ts"),
  ).href;
  const source = `
    import { recordCorrectedDeployAttemptStarted } from ${JSON.stringify(runnerUrl)};
    const input = JSON.parse(process.env.AGNG_CORRECTED_ATTEMPT_INPUT);
    while (Date.now() < input.startAt) {}
    try {
      recordCorrectedDeployAttemptStarted(
        input.evidenceRoot,
        input.deployment,
        input.proof,
        input.invocation,
      );
      process.exitCode = 0;
    } catch (error) {
      if (error instanceof Error && error.message.includes("AGNG_NETLIFY_CONTAINMENT_REQUIRED")) {
        process.exitCode = 23;
      } else {
        throw error;
      }
    }
  `;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "-e", source],
      {
        cwd: repositoryRoot,
        env: {
          NODE_ENV: process.env.NODE_ENV,
          PATH: process.env.PATH,
          AGNG_CORRECTED_ATTEMPT_INPUT: JSON.stringify(input),
        },
        shell: false,
        stdio: ["ignore", "ignore", "pipe"],
      },
    );
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.once("error", rejectPromise);
    child.once("close", (code) => resolvePromise({ code, stderr }));
  });
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

interface StoredZipEntry {
  readonly content?: Buffer | string;
  readonly mode?: number;
  readonly name: string;
}

let crcTable: number[] | undefined;

function crc32(bytes: Buffer): number {
  crcTable ??= Array.from({ length: 256 }, (_, index) => {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) {
      value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
    }
    return value >>> 0;
  });
  let result = 0xffffffff;
  for (const byte of bytes) result = crcTable[(result ^ byte) & 0xff]! ^ (result >>> 8);
  return (result ^ 0xffffffff) >>> 0;
}

function storedZip(entries: readonly StoredZipEntry[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let localOffset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const content = Buffer.isBuffer(entry.content)
      ? entry.content
      : Buffer.from(entry.content ?? "", "utf8");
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

function scanZipFixture(entries: readonly StoredZipEntry[]): void {
  const directory = mkdtempSync(resolve(tmpdir(), "agng-runner-zip-"));
  const path = resolve(directory, "function.zip");
  try {
    writeFileSync(path, storedZip(entries));
    scanZip(path, "fixture/function.zip");
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
}

function makeAuthoritativeEvidenceFixture(unitId: "member" | "device") {
  const fixtureRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-runner-evidence-")));
  const initialized = spawnSync("/usr/bin/git", ["init", "-q"], {
    cwd: fixtureRoot,
    shell: false,
    stdio: "ignore",
  });
  if (initialized.status !== 0) throw new Error("Unable to initialize evidence fixture.");
  writeFileSync(resolve(fixtureRoot, ".gitignore"), "/apps/cloud-web/netlify/artifacts.local/\n");

  const commit = "a".repeat(40);
  const deployId = "aaaaaaaaaaaaaaaaaaaaaaaa";
  const invocationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const nonce = "fresh-nonce-value-that-is-never-stored";
  const siteId = SITE_IDS[unitId];
  let memberZipSha256 = "c".repeat(64);
  const deployManifest = JSON.parse(
    readFileSync(resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"), "utf8"),
  ) as {
    deployUnits: Array<{
      configFile: string;
      id: string;
      entrypoints: string[];
      functionsDirectory: string;
    }>;
  };
  mkdirSync(resolve(fixtureRoot, "apps/cloud-web/netlify"), { recursive: true });
  writeFileSync(
    resolve(fixtureRoot, "apps/cloud-web/netlify/deploy-units.json"),
    `${JSON.stringify(deployManifest)}\n`,
    { mode: 0o600 },
  );
  const unit = deployManifest.deployUnits.find(({ id }) => id === unitId);
  if (unit === undefined) throw new Error("Missing authoritative deploy-unit fixture.");
  const configBytes = Buffer.from("[build]\n", "utf8");
  const rootConfigPath = resolve(fixtureRoot, unit.configFile);
  const siteConfigPath = resolve(
    fixtureRoot,
    `apps/cloud-web/netlify/sites/${unitId}/netlify.toml`,
  );
  mkdirSync(dirname(rootConfigPath), { recursive: true });
  mkdirSync(dirname(siteConfigPath), { recursive: true });
  writeFileSync(rootConfigPath, configBytes, { mode: 0o600 });
  writeFileSync(siteConfigPath, configBytes, { mode: 0o600 });
  const packageOutput = resolve(fixtureRoot, `apps/cloud-web/netlify/sites/${unitId}/.netlify`);
  const functionsDist = resolve(packageOutput, "functions");
  const userNames = unit.entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, ""));
  const manifestFunctions: Array<{
    agngBundleInputsSha256: string;
    displayName?: string;
    generator?: string;
    mainFile: string;
    name: string;
    path: string;
  }> = userNames.map((name) => {
    const mainFile = resolve(fixtureRoot, unit.functionsDirectory, `${name}.ts`);
    const path = resolve(functionsDist, `${name}.zip`);
    mkdirSync(dirname(mainFile), { recursive: true });
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(mainFile, "export default undefined;\n", { mode: 0o600 });
    writeFileSync(path, `${name}-archive`, { mode: 0o600 });
    return {
      agngBundleInputsSha256: sha256(`bundle-inputs:${name}`),
      mainFile,
      name,
      path,
    };
  });
  if (unitId === "member") {
    const internalMain = resolve(
      packageOutput,
      "functions-internal/___netlify-server-handler/___netlify-server-handler.mjs",
    );
    const internalArchive = resolve(functionsDist, "___netlify-server-handler.zip");
    mkdirSync(dirname(internalMain), { recursive: true });
    mkdirSync(dirname(internalArchive), { recursive: true });
    writeFileSync(internalMain, "export default undefined;\n", { mode: 0o600 });
    writeFileSync(internalArchive, "member-internal-archive", { mode: 0o600 });
    manifestFunctions.push({
      agngBundleInputsSha256: sha256("bundle-inputs:___netlify-server-handler"),
      displayName: "Next.js Server Handler",
      generator: "@netlify/plugin-nextjs@5.15.12",
      mainFile: internalMain,
      name: "___netlify-server-handler",
      path: internalArchive,
    });
    memberZipSha256 = sha256(readFileSync(internalArchive));
  }
  const functionManifest = {
    functions: manifestFunctions,
    timestamp: 1,
    version: 1,
  };
  const functionManifestPath = resolve(functionsDist, "manifest.json");
  const functionManifestBytes = Buffer.from(`${JSON.stringify(functionManifest)}\n`, "utf8");
  writeFileSync(functionManifestPath, functionManifestBytes, { mode: 0o600 });
  chmodSync(functionManifestPath, 0o600);
  const functionBundleInputsSha256 = sha256(
    JSON.stringify(
      manifestFunctions
        .map(({ agngBundleInputsSha256, name }) => ({ agngBundleInputsSha256, name }))
        .sort((left, right) => Buffer.compare(Buffer.from(left.name), Buffer.from(right.name))),
    ),
  );
  const memberDeployConfig =
    unitId === "member"
      ? {
          files: [
            {
              bytes: 158,
              path: MEMBER_DEPLOY_CONFIG_SOURCE_PATH,
              sha256: MEMBER_DEPLOY_CONFIG_SHA256,
            },
          ],
          name: "deployConfig" as const,
          providerDeployId: deployId,
          skewProtectionTokenSha256: sha256("fixture-skew-protection-token"),
        }
      : null;
  const memberRegionalBlobs =
    unitId === "member"
      ? {
          files: Array.from({ length: 15 }, (_, index) => ({
            bytes: 10 + index,
            path: `apps/cloud-web/netlify/sites/member/.netlify/deploy/v1/blobs/deploy/blob-${String(index).padStart(2, "0")}`,
            sha256: sha256(`member-regional-blob-${String(index)}`),
          })),
          name: "regionalBlobs" as const,
          policyVersion: "agng-next-regional-blobs-v1" as const,
        }
      : null;
  const evidenceBase = resolve(fixtureRoot, FIXED_ARTIFACT_EVIDENCE_BASE_PATH);
  mkdirSync(evidenceBase, { mode: 0o700, recursive: true });
  chmodSync(evidenceBase, 0o700);

  const artifactRootPaths = {
    functions: `apps/cloud-web/netlify/sites/${unitId}/.netlify/functions`,
    publish:
      unitId === "member" ? "apps/cloud-web/.next" : "apps/cloud-web/netlify/function-only-public",
  };
  const staticBytes = Buffer.from("Not found", "utf8");
  const staticPath = resolve(fixtureRoot, artifactRootPaths.publish, "404.html");
  mkdirSync(dirname(staticPath), { recursive: true });
  writeFileSync(staticPath, staticBytes, { mode: 0o600 });
  const roots = {
    functions: {
      files: [
        ...manifestFunctions.map(({ name, path }) => {
          const bytes = readFileSync(path);
          return {
            bytes: bytes.byteLength,
            path: `${artifactRootPaths.functions}/${name}.zip`,
            sha256: sha256(bytes),
          };
        }),
        {
          bytes: functionManifestBytes.byteLength,
          path: `apps/cloud-web/netlify/sites/${unitId}/.netlify/functions/manifest.json`,
          sha256: sha256(functionManifestBytes),
        },
      ],
      name: "functions",
    },
    publish: {
      files: [
        {
          bytes: staticBytes.byteLength,
          path: `${artifactRootPaths.publish}/404.html`,
          sha256: sha256(staticBytes),
        },
      ],
      name: "publish",
    },
    ...(unitId === "member"
      ? {
          edgeManifest: {
            files: [
              {
                bytes: 37,
                path: "apps/cloud-web/netlify/sites/member/.netlify/edge-functions/manifest.json",
                sha256: sha256("member-edge-manifest"),
              },
            ],
            name: "edgeManifest",
          },
          regionalBlobs: memberRegionalBlobs!,
        }
      : {}),
  };
  const artifactSetSha256 = sha256(JSON.stringify(roots));
  const uploadConfigSha256 = sha256(`upload-config:${unitId}`);
  const configFiles = {
    root: {
      bytes: configBytes.byteLength,
      path: unit.configFile,
      sha256: sha256(configBytes),
    },
    site: {
      bytes: configBytes.byteLength,
      path: `apps/cloud-web/netlify/sites/${unitId}/netlify.toml`,
      sha256: sha256(configBytes),
    },
  };
  const memberNextHandler =
    unitId === "member"
      ? {
          archiveSha256: memberZipSha256,
          bindingSha256: "f".repeat(64),
          policyVersion: "agng-member-sanitizer-v2" as const,
          runtimeRoot: "/var/task" as const,
        }
      : null;
  const postBuildEvidence = {
    schemaVersion: "agng-netlify-artifact-guard-evidence-v4",
    artifactSetSha256,
    artifactRootPaths,
    commit,
    configFiles,
    deployKey: invocationId,
    functionBundleInputsSha256,
    guardInvocationId: invocationId,
    memberNextHandler,
    providerDeployId: null,
    rawControlFiles: { _headers: null, _redirects: null },
    roots,
    siteId,
    unitId,
    uploadConfigSha256,
  };
  const postBuildBytes = Buffer.from(`${JSON.stringify(postBuildEvidence)}\n`, "utf8");
  const postBuildPath = resolve(evidenceBase, unitId, siteId, invocationId, `${commit}.json`);
  mkdirSync(resolve(postBuildPath, ".."), { mode: 0o700, recursive: true });
  writeFileSync(postBuildPath, postBuildBytes, { mode: 0o600 });
  chmodSync(postBuildPath, 0o600);

  const payload = {
    config: { bytes: 2, sha256: sha256("{}") },
    files: [
      { bytes: staticBytes.byteLength, path: "404.html", sha256: sha256(staticBytes) },
      { bytes: 2, path: "netlify.toml", sha256: sha256("{}") },
      ...(unitId === "member"
        ? [
            {
              bytes: 158,
              path: MEMBER_DEPLOY_CONFIG_UPLOAD_PATH,
              sha256: MEMBER_DEPLOY_CONFIG_SHA256,
            },
          ]
        : []),
    ],
    functions: manifestFunctions.map(({ name, path }) => {
      const bytes = readFileSync(path);
      return { bytes: bytes.byteLength, path: `${name}.zip`, sha256: sha256(bytes) };
    }),
    metadataSha256: null,
    postBuild: {
      artifactSetSha256,
      controlAuthority: {
        finalUploadConfigSha256: sha256(`final-upload-config:${unitId}`),
        parseErrorCounts: { headers: 0, redirects: 0 },
        parsedConfigSha256: sha256(`parsed-controls:${unitId}`),
        postBuildConfigSha256: sha256(`post-build-controls:${unitId}`),
        rawControlFiles: { _headers: null, _redirects: null },
      },
      evidenceSha256: sha256(postBuildBytes),
      functionBundleInputsSha256,
      memberDeployConfig,
      memberNextHandler:
        memberNextHandler === null
          ? null
          : {
              bindingSha256: memberNextHandler.bindingSha256,
              memberZipSha256,
              policyVersion: memberNextHandler.policyVersion,
              runtimeRoot: memberNextHandler.runtimeRoot,
            },
      memberRegionalBlobs,
      uploadConfigSha256,
    },
    regionalBlobs: memberRegionalBlobs,
  };
  const preuploadEvidence = {
    schemaVersion: PREUPLOAD_EVIDENCE_SCHEMA_VERSION,
    commit,
    createdAt: new Date(0).toISOString(),
    guardInvocationId: invocationId,
    guardNonceSha256: sha256(nonce),
    payload,
    payloadSha256: sha256(JSON.stringify(payload)),
    providerDeployId: deployId,
    siteId,
    unitId,
  };
  const preuploadPath = resolve(evidenceBase, unitId, siteId, deployId, `${commit}.preupload.json`);
  const writePreuploadEvidence = (recomputePayloadSha256 = true) => {
    if (recomputePayloadSha256) {
      preuploadEvidence.payloadSha256 = sha256(JSON.stringify(preuploadEvidence.payload));
    }
    mkdirSync(resolve(preuploadPath, ".."), { mode: 0o700, recursive: true });
    writeFileSync(preuploadPath, `${JSON.stringify(preuploadEvidence)}\n`, { mode: 0o600 });
    chmodSync(preuploadPath, 0o600);
  };
  writePreuploadEvidence();
  const writePostBuildEvidence = () => {
    const bytes = Buffer.from(`${JSON.stringify(postBuildEvidence)}\n`, "utf8");
    writeFileSync(postBuildPath, bytes, { mode: 0o600 });
    chmodSync(postBuildPath, 0o600);
    preuploadEvidence.payload.postBuild.evidenceSha256 = sha256(bytes);
  };

  return {
    cleanup: () => rmSync(fixtureRoot, { force: true, recursive: true }),
    fixtureRoot,
    invocation: {
      commit,
      evidenceBasePath:
        FIXED_ARTIFACT_EVIDENCE_BASE_PATH as typeof FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
      guardCoreModulePath: resolve(
        fixtureRoot,
        "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
      ),
      guardCoreModuleSha256: "9".repeat(64),
      guardModulePath: resolve(fixtureRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
      guardModuleSha256: "0".repeat(64),
      invocationId,
      nonce,
      unitId,
    },
    postBuildEvidence,
    postBuildPath,
    functionManifestPath,
    preuploadEvidence,
    result: {
      unitId,
      siteId,
      deployId,
      productionOrigin: PRODUCTION_URLS[unitId],
      deployUrl: `https://${deployId}--fixture.netlify.app`,
    },
    writePostBuildEvidence,
    writePreuploadEvidence,
  };
}

describe("checked four-site Netlify runner", () => {
  it("allows exactly one of eight processes to acquire the shared provider-attempt claim", async () => {
    const evidenceRoot = realpathSync(
      mkdtempSync(resolve(tmpdir(), "agng-provider-attempt-race-")),
    );
    chmodSync(evidenceRoot, 0o700);
    const commit = "a".repeat(40);
    const releaseId = "b".repeat(64);
    const siteId = SITE_IDS.device;
    const startAt = Date.now() + 2_000;
    const common = {
      evidenceRoot,
      deployment: { targets: { targets: { device: { siteId } } } },
      proof: { releaseId, sealSha256: "c".repeat(64) },
      startAt,
    };
    try {
      const results = await Promise.all(
        Array.from({ length: 8 }, (_, index) => {
          const digit = String(index + 1);
          return runCorrectedAttemptClaimContender({
            ...common,
            invocation: {
              commit,
              invocationId: `0000000${digit}-0000-4000-8000-00000000000${digit}`,
              unitId: "device",
            },
          });
        }),
      );
      expect(results.filter(({ code }) => code === 0)).toHaveLength(1);
      expect(results.filter(({ code }) => code === 23)).toHaveLength(7);
      expect(results.every(({ stderr }) => stderr === "")).toBe(true);

      const siteDirectory = resolve(
        evidenceRoot,
        REJECTED_DEPLOY_RECEIPT_DIRECTORY,
        releaseId,
        commit,
        "device",
        siteId,
      );
      const entries = readdirSync(siteDirectory);
      expect(entries).toContain(CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME);
      const invocationIds = entries.filter(
        (entry) => entry !== CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
      );
      expect(invocationIds).toHaveLength(1);
      const claim = lstatSync(resolve(siteDirectory, CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME));
      const started = lstatSync(
        resolve(siteDirectory, invocationIds[0]!, "provider-attempt-started.json"),
      );
      expect({ dev: claim.dev, ino: claim.ino, nlink: claim.nlink }).toEqual({
        dev: started.dev,
        ino: started.ino,
        nlink: 2,
      });
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  }, 30_000);

  it("fsyncs every newly-created attempt ancestor before publishing the provider fence", () => {
    const evidenceRoot = realpathSync(
      mkdtempSync(resolve(tmpdir(), "agng-provider-attempt-durability-")),
    );
    chmodSync(evidenceRoot, 0o700);
    const deployment = loadDeployment(writeTargets(validTargets()));
    const commit = "d".repeat(40);
    const proof = {
      releaseId: "e".repeat(64),
      sealSha256: "f".repeat(64),
    } as Parameters<typeof recordCorrectedDeployAttemptStarted>[2];
    const invocation = createNetlifyGuardInvocation(commit, "device", {
      guardCoreModulePath: resolve(
        repositoryRoot,
        "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
      ),
      guardCoreModuleSha256: "1".repeat(64),
      guardModulePath: resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
      guardModuleSha256: "2".repeat(64),
    });
    const events: { operation: string; path: string }[] = [];
    try {
      recordCorrectedDeployAttemptStarted(evidenceRoot, deployment, proof, invocation, (event) =>
        events.push(event),
      );
      const mkdirEvents = events
        .map((event, index) => ({ event, index }))
        .filter(({ event }) => event.operation === "mkdir");
      expect(mkdirEvents).toHaveLength(6);
      for (const { event, index } of mkdirEvents) {
        expect(events[index + 1]).toEqual({
          operation: "directory_fsync",
          path: dirname(event.path),
        });
      }
      const claimPath = resolve(
        evidenceRoot,
        REJECTED_DEPLOY_RECEIPT_DIRECTORY,
        proof.releaseId,
        commit,
        "device",
        SITE_IDS.device,
        CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
      );
      const claimFsync = events.findIndex(
        (event) => event.operation === "file_fsync" && event.path === claimPath,
      );
      expect(claimFsync).toBeGreaterThan(-1);
      expect(events[claimFsync + 1]).toEqual({
        operation: "directory_fsync",
        path: dirname(claimPath),
      });
      expect(events.at(-2)).toMatchObject({ operation: "link" });
      expect(events.at(-1)).toEqual({
        operation: "directory_fsync",
        path: resolve(dirname(claimPath), invocation.invocationId),
      });
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  });

  it("accepts only the unit-specific public Identity containment contract", () => {
    const unavailable = { availability: "unavailable", status: 404, settings: null };
    const memberInviteOnly = {
      availability: "available",
      status: 200,
      settings: {
        autoconfirm: false,
        disableSignup: true,
        providers: {
          bitbucket: false,
          email: false,
          facebook: false,
          github: false,
          gitlab: false,
          google: false,
        },
      },
    };

    expect(() => assertSafeBaselineIdentityProjection(memberInviteOnly, "member")).not.toThrow();
    expect(() => assertSafeBaselineIdentityProjection(unavailable, "member")).toThrow(
      "public Identity containment is not accepted",
    );
    for (const unitId of ["device", "deletion-storage", "retention"] as const) {
      expect(() => assertSafeBaselineIdentityProjection(unavailable, unitId)).not.toThrow();
      expect(() => assertSafeBaselineIdentityProjection(memberInviteOnly, unitId)).toThrow(
        `${unitId} public Identity must be unavailable`,
      );
    }
    expect(() =>
      assertSafeBaselineIdentityProjection(
        {
          ...memberInviteOnly,
          settings: { ...memberInviteOnly.settings, autoconfirm: true },
        },
        "member",
      ),
    ).toThrow("public Identity containment is not accepted");
  });

  it("binds all closed remote containment readbacks and fails closed on each authority class", async () => {
    const unitId = "member" as const;
    const siteId = SITE_IDS[unitId];
    const deployId = "a".repeat(24);
    const title = `AGNG safe-baseline-v1 ${"b".repeat(64)} baseline member ${"c".repeat(64)}`;
    const productionOrigin = PRODUCTION_URLS[unitId];
    const atomicOrigin = `https://${deployId}--${new URL(productionOrigin).hostname}`;
    const body = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
    );
    const baseProvider = () => ({
      async getSiteDeploy() {
        return {
          id: deployId,
          site_id: siteId,
          state: "ready",
          context: "production",
          title,
          ssl_url: productionOrigin,
          deploy_ssl_url: atomicOrigin,
          function_schedules: [],
          available_functions: [],
        };
      },
      async getSite() {
        return {
          id: siteId,
          name: "agng-preview-member",
          account_id: "000000000000000000000000",
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          ssl_url: productionOrigin,
          published_deploy: { id: deployId, state: "ready" },
        };
      },
      async searchSiteFunctions() {
        return { functions: [] };
      },
      async listSiteFiles() {
        return [
          {
            deploy_id: deployId,
            id: "/404.html",
            mime_type: "text/html",
            path: "/404.html",
            sha: createHash("sha1").update(body).digest("hex"),
            site_id: siteId,
            size: body.byteLength,
          },
        ];
      },
      async readPublicArtifact({ url }: { url: string }) {
        return {
          url,
          status: 200,
          redirected: false,
          contentType: "text/html; charset=UTF-8",
          bytes: body.byteLength,
          sha256: createHash("sha256").update(body).digest("hex"),
        };
      },
      async readIdentitySettings() {
        return {
          status: 200,
          body: {
            autoconfirm: false,
            disable_signup: true,
            external: {},
          },
        };
      },
      async listSiteDeploys() {
        return [];
      },
      async restoreSiteDeploy() {
        return { id: deployId, site_id: siteId, state: "ready" };
      },
    });
    const collect = (provider: SafeBaselineProviderApi = baseProvider()) =>
      readSafeBaselineProviderEvidence(
        provider,
        repositoryRoot,
        siteId,
        deployId,
        title,
        productionOrigin,
        unitId,
      );

    const evidence = await collect();
    expect(evidence.containment).toMatchObject({
      schemaVersion: "agng-netlify-safe-baseline-containment-v1",
    });
    for (const digest of Object.entries(evidence.containment)
      .filter(([key]) => key.endsWith("Sha256"))
      .map(([, value]) => value)) {
      expect(digest).toMatch(/^[0-9a-f]{64}$/u);
    }

    const deployFunctions = {
      ...baseProvider(),
      async getSiteDeploy() {
        return {
          ...(await baseProvider().getSiteDeploy()),
          available_functions: [{ n: "unexpected-function" }],
        };
      },
    };
    await expect(collect(deployFunctions)).rejects.toThrow("projected deploy evidence mismatch");

    for (const missingValue of ["omitted", "null"] as const) {
      const absentInventories = {
        ...baseProvider(),
        async getSiteDeploy() {
          const raw = await baseProvider().getSiteDeploy();
          const { available_functions, function_schedules, ...withoutInventories } = raw;
          void available_functions;
          void function_schedules;
          return missingValue === "omitted"
            ? withoutInventories
            : {
                ...withoutInventories,
                available_functions: null,
                function_schedules: null,
              };
        },
      };
      await expect(collect(absentInventories)).rejects.toThrow(
        "projected deploy evidence mismatch",
      );
    }

    const currentFunctions = {
      ...baseProvider(),
      async searchSiteFunctions() {
        return { functions: [{ n: "unexpected-function" }] };
      },
    };
    await expect(collect(currentFunctions)).rejects.toThrow(
      "current Function inventory is not empty",
    );

    const extraFile = {
      ...baseProvider(),
      async listSiteFiles() {
        return [
          ...(await baseProvider().listSiteFiles()),
          {
            deploy_id: deployId,
            id: "/index.html",
            mime_type: "text/html",
            path: "/index.html",
            sha: "d".repeat(40),
            site_id: siteId,
            size: 1,
          },
        ];
      },
    };
    await expect(collect(extraFile)).rejects.toThrow("site file inventory is not exact");

    const alteredHttp = {
      ...baseProvider(),
      async readPublicArtifact({ url }: { url: string }) {
        return {
          ...(await baseProvider().readPublicArtifact({ url })),
          sha256: "e".repeat(64),
        };
      },
    };
    await expect(collect(alteredHttp)).rejects.toThrow("HTTP artifact evidence mismatch");

    const publicSignup = {
      ...baseProvider(),
      async readIdentitySettings() {
        return {
          status: 200,
          body: { autoconfirm: false, disable_signup: false, external: {} },
        };
      },
    };
    await expect(collect(publicSignup)).rejects.toThrow(
      "public Identity containment is not accepted",
    );
  });

  it("freshly revalidates every sealed rollback base before any provider mutation", async () => {
    const evidenceRoot = realpathSync(
      mkdtempSync(resolve(tmpdir(), "agng-safe-release-remote-revalidation-")),
    );
    chmodSync(evidenceRoot, 0o700);
    const commit = "a".repeat(40);
    const body = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
    );
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, String(index + 1).repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const deployment = {
      repositoryRoot,
      targetInventorySha256: TARGET_INVENTORY_SHA256,
      productionOrigins: PRODUCTION_URLS,
      targets: {
        schemaVersion: "agng-netlify-manual-targets-v1",
        applicationEnvironment: "preview",
        deployChannel: "production",
        targets: Object.fromEntries(
          DEPLOY_ORDER.map((unitId) => [
            unitId,
            {
              siteId: SITE_IDS[unitId],
              productionUrl: PRODUCTION_URLS[unitId],
              environmentNames: ["FIXTURE"],
            },
          ]),
        ),
      },
      manifest: { deployUnits: [] },
    } as unknown as ValidatedDeployment;
    const rehearsed = rehearseSafeBaseline(repositoryRoot);
    const release = createSafeBaselineReleaseIdentity({
      commit,
      targetInventorySha256: TARGET_INVENTORY_SHA256,
      safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
      safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
      sites: DEPLOY_ORDER.map((unitId) => ({
        unitId,
        siteId: SITE_IDS[unitId],
        productionOrigin: PRODUCTION_URLS[unitId],
      })),
    });
    const titleByUnit = {} as Record<(typeof DEPLOY_ORDER)[number], string>;
    const published = new Map<string, string>(
      DEPLOY_ORDER.map((unitId) => [SITE_IDS[unitId], baselineDeployIds[unitId]]),
    );
    const acceptedDeployId = "e".repeat(24);
    const acceptedInvocationId = "11111111-1111-4111-8111-111111111111";
    const acceptedAttemptTitle = `AGNG agng-netlify-corrected-deploy-containment-v1 ${commit.match(/.{8}/gu)!.join("-")} device ${acceptedInvocationId}`;
    const deleted = new Set<string>();
    let httpContentType = "text/html; charset=UTF-8";
    let identityDrift: (typeof DEPLOY_ORDER)[number] | null = null;
    let restoreCalls = 0;
    const unitForSite = (siteId: string) => {
      const unitId = DEPLOY_ORDER.find((candidate) => SITE_IDS[candidate] === siteId);
      if (unitId === undefined) throw new Error("unknown test site");
      return unitId;
    };
    const provider = {
      async getSiteDeploy({ siteId, deployId }: { siteId: string; deployId: string }) {
        if (deleted.has(deployId)) {
          throw Object.assign(new Error("deleted"), { status: 404 });
        }
        const unitId = unitForSite(siteId);
        const productionOrigin = PRODUCTION_URLS[unitId];
        return {
          id: deployId,
          site_id: siteId,
          state: "ready",
          context: "production",
          title: deployId === acceptedDeployId ? acceptedAttemptTitle : titleByUnit[unitId],
          ssl_url: productionOrigin,
          deploy_ssl_url: `https://${deployId}--${new URL(productionOrigin).hostname}`,
          function_schedules: [],
          available_functions: [],
        };
      },
      async getSite({ siteId }: { siteId: string }) {
        const unitId = unitForSite(siteId);
        return {
          id: siteId,
          name: `agng-preview-${unitId}`,
          account_id: "000000000000000000000000",
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          ssl_url: PRODUCTION_URLS[unitId],
          published_deploy: { id: published.get(siteId), state: "ready" },
        };
      },
      async searchSiteFunctions() {
        return { functions: [] };
      },
      async listSiteFiles({ siteId }: { siteId: string }) {
        return [
          {
            deploy_id: published.get(siteId),
            id: "/404.html",
            mime_type: "text/html",
            path: "/404.html",
            sha: createHash("sha1").update(body).digest("hex"),
            site_id: siteId,
            size: body.byteLength,
          },
        ];
      },
      async readPublicArtifact({ url }: { url: string }) {
        return {
          url,
          status: 200,
          redirected: false,
          contentType: httpContentType,
          bytes: body.byteLength,
          sha256: createHash("sha256").update(body).digest("hex"),
        };
      },
      async readIdentitySettings({ origin }: { origin: string }) {
        const unitId = DEPLOY_ORDER.find((candidate) => PRODUCTION_URLS[candidate] === origin)!;
        if (identityDrift === unitId) {
          return unitId === "member"
            ? {
                status: 200,
                body: { autoconfirm: false, disable_signup: false, external: {} },
              }
            : {
                status: 200,
                body: { autoconfirm: false, disable_signup: true, external: {} },
              };
        }
        return unitId === "member"
          ? {
              status: 200,
              body: { autoconfirm: false, disable_signup: true, external: {} },
            }
          : { status: 404 };
      },
      async restoreSiteDeploy() {
        restoreCalls += 1;
        throw new Error("remote revalidation must remain read-only");
      },
    };

    try {
      ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
      const baselineContainmentSha256 = {} as Record<(typeof DEPLOY_ORDER)[number], string>;
      for (const unitId of DEPLOY_ORDER) {
        const begun = beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId });
        titleByUnit[unitId] = begun.step.attemptTitle;
        identifySafeBaselineDeploy({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          deployId: baselineDeployIds[unitId],
        });
        const providerEvidence = await readSafeBaselineProviderEvidence(
          provider,
          repositoryRoot,
          SITE_IDS[unitId],
          baselineDeployIds[unitId],
          titleByUnit[unitId],
          PRODUCTION_URLS[unitId],
          unitId,
        );
        baselineContainmentSha256[unitId] = providerEvidence.containment.containmentSha256;
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          providerEvidence,
        });
      }
      const proof = {
        releaseId: release.releaseId,
        baselineDeployIds,
        baselineContainmentSha256,
        sealSha256: "0".repeat(64),
      };
      await expect(
        revalidateSealedSafeBaselineProviderEvidence(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
        ),
      ).resolves.toMatchObject(
        Object.fromEntries(
          DEPLOY_ORDER.map((unitId) => [unitId, { deployId: baselineDeployIds[unitId] }]),
        ),
      );

      published.set(SITE_IDS.device, "f".repeat(24));
      await expect(
        revalidateSealedSafeBaselineProviderEvidence(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
        ),
      ).rejects.toThrow("published deploy identity mismatch");
      published.set(SITE_IDS.device, baselineDeployIds.device);

      deleted.add(baselineDeployIds.device);
      await expect(
        revalidateSealedSafeBaselineProviderEvidence(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
        ),
      ).rejects.toThrow("provider-read-netlify-deploy-failed-404");
      deleted.clear();

      httpContentType = "text/html;charset=UTF-8";
      await expect(
        revalidateSealedSafeBaselineProviderEvidence(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
        ),
      ).rejects.toThrow("sealed rollback-base containment changed remotely");

      httpContentType = "text/html; charset=UTF-8";
      const correctedMutations: (typeof DEPLOY_ORDER)[number][] = [];
      await revalidateSealedSafeBaselineProviderUnit(
        provider,
        deployment,
        commit,
        evidenceRoot,
        proof,
        "device",
      );
      correctedMutations.push("device");
      published.set(SITE_IDS.device, acceptedDeployId);

      published.set(SITE_IDS["deletion-storage"], "f".repeat(24));
      await expect(
        revalidateSealedSafeBaselineProviderUnit(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          "deletion-storage",
        ),
      ).rejects.toThrow("published deploy identity mismatch");
      expect(correctedMutations).toEqual(["device"]);

      published.set(SITE_IDS["deletion-storage"], baselineDeployIds["deletion-storage"]);
      deleted.add(baselineDeployIds["deletion-storage"]);
      await expect(
        revalidateSealedSafeBaselineProviderUnit(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          "deletion-storage",
        ),
      ).rejects.toThrow("provider-read-netlify-deploy-failed-404");
      expect(correctedMutations).toEqual(["device"]);
      deleted.clear();

      // The first corrected unit is no longer current, but its exact sealed atomic rollback
      // artifact must remain retrievable and function-free before rollout may advance.
      await expect(
        revalidateSealedSafeBaselineRollbackArtifact(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          "device",
        ),
      ).resolves.toBeUndefined();
      deleted.add(baselineDeployIds.device);
      await expect(
        revalidateSealedSafeBaselineRollbackArtifact(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          "device",
        ),
      ).rejects.toThrow("provider-read-netlify-deploy-failed-404");
      deleted.clear();
      httpContentType = "text/html;charset=UTF-8";
      await expect(
        revalidateSealedSafeBaselineRollbackArtifact(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          "device",
        ),
      ).rejects.toThrow("rollback artifact HTTP evidence changed remotely");
      httpContentType = "text/html; charset=UTF-8";

      for (const unitId of ["device", "member"] as const) {
        identityDrift = unitId;
        await expect(
          revalidateSealedSafeBaselineRollbackArtifact(
            provider,
            deployment,
            commit,
            evidenceRoot,
            proof,
            unitId,
          ),
        ).rejects.toThrow(
          unitId === "member"
            ? "public Identity containment is not accepted"
            : "public Identity must be unavailable",
        );
        identityDrift = null;
      }

      // A vanished rollback artifact from completed unit 1 prevents the whole-boundary check
      // immediately before unit 2, so no second corrected mutation can start.
      published.set(SITE_IDS.device, acceptedDeployId);
      const acceptedBinding = {
        unitId: "device" as const,
        deployId: acceptedDeployId,
        attemptTitle: acceptedAttemptTitle,
      };
      await expect(
        revalidateCorrectedRolloutRollbackState(provider, deployment, commit, evidenceRoot, proof, [
          acceptedBinding,
        ]),
      ).resolves.toBeUndefined();
      published.set(SITE_IDS.device, "7".repeat(24));
      await expect(
        revalidateCorrectedRolloutRollbackState(provider, deployment, commit, evidenceRoot, proof, [
          acceptedBinding,
        ]),
      ).rejects.toThrow("complete corrected-rollout rollback surface is no longer viable");
      published.set(SITE_IDS.device, acceptedDeployId);
      identityDrift = "device";
      await expect(
        revalidateCorrectedRolloutRollbackState(provider, deployment, commit, evidenceRoot, proof, [
          acceptedBinding,
        ]),
      ).rejects.toThrow("complete corrected-rollout rollback surface is no longer viable");
      identityDrift = null;
      deleted.add(baselineDeployIds.device);
      await expect(
        revalidateCorrectedRolloutRollbackState(provider, deployment, commit, evidenceRoot, proof, [
          acceptedBinding,
        ]),
      ).rejects.toThrow("complete corrected-rollout rollback surface is no longer viable");
      expect(correctedMutations).toEqual(["device"]);
      expect(restoreCalls).toBe(0);
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  });

  it("contains only the exact rejected corrected invocation and fails closed on ambiguity", async () => {
    const evidenceRoot = realpathSync(
      mkdtempSync(resolve(tmpdir(), "agng-corrected-deploy-containment-")),
    );
    chmodSync(evidenceRoot, 0o700);
    const commit = "a".repeat(40);
    const deployment = loadDeployment(writeTargets(validTargets()));
    const body = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
    );
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, String(index + 1).repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const successorDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, "abcd"[index]!.repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const rehearsed = rehearseSafeBaseline(repositoryRoot);
    const release = createSafeBaselineReleaseIdentity({
      commit,
      targetInventorySha256: deployment.targetInventorySha256,
      safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
      safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
      sites: DEPLOY_ORDER.map((unitId) => ({
        unitId,
        siteId: SITE_IDS[unitId],
        productionOrigin: PRODUCTION_URLS[unitId],
      })),
    });
    const titleByUnit = {} as Record<(typeof DEPLOY_ORDER)[number], string>;
    const published = new Map<string, string>(
      DEPLOY_ORDER.map((unitId) => [SITE_IDS[unitId], baselineDeployIds[unitId]]),
    );
    const records = new Map<string, Record<string, unknown>>();
    const deleted = new Set<string>();
    const restoreCalls: string[] = [];
    const deleteCalls: string[] = [];
    let loseNextDeleteResponse = false;
    let delayedVisibilityReads = 0;
    let delayedVisibilityTitle: string | null = null;
    const unitForSite = (siteId: string) =>
      DEPLOY_ORDER.find((unitId) => SITE_IDS[unitId] === siteId)!;
    const baselineRecord = (unitId: (typeof DEPLOY_ORDER)[number]) => {
      const deployId = baselineDeployIds[unitId];
      const productionOrigin = PRODUCTION_URLS[unitId];
      return {
        id: deployId,
        site_id: SITE_IDS[unitId],
        state: "ready",
        context: "production",
        title: titleByUnit[unitId],
        ssl_url: productionOrigin,
        deploy_ssl_url: `https://${deployId}--${new URL(productionOrigin).hostname}`,
        function_schedules: [],
        available_functions: [],
      };
    };
    const provider = {
      async getSiteDeploy({ siteId, deployId }: { siteId: string; deployId: string }) {
        if (deleted.has(deployId)) throw Object.assign(new Error("absent"), { status: 404 });
        const record = records.get(deployId) ?? baselineRecord(unitForSite(siteId));
        if (record.id !== deployId || record.site_id !== siteId) {
          throw Object.assign(new Error("absent"), { status: 404 });
        }
        return record;
      },
      async getSite({ siteId }: { siteId: string }) {
        const unitId = unitForSite(siteId);
        return {
          id: siteId,
          name: `agng-preview-${unitId}`,
          account_id: "000000000000000000000000",
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          ssl_url: PRODUCTION_URLS[unitId],
          published_deploy: { id: published.get(siteId), state: "ready" },
        };
      },
      async searchSiteFunctions() {
        return { functions: [] };
      },
      async listSiteFiles({ siteId }: { siteId: string }) {
        return [
          {
            deploy_id: published.get(siteId),
            id: "/404.html",
            mime_type: "text/html",
            path: "/404.html",
            sha: createHash("sha1").update(body).digest("hex"),
            site_id: siteId,
            size: body.byteLength,
          },
        ];
      },
      async readPublicArtifact({ url }: { url: string }) {
        const deployId = new URL(url).hostname.split("--", 1)[0]!;
        if (deleted.has(deployId)) {
          return {
            url,
            status: 404,
            redirected: false,
            contentType: "text/html; charset=UTF-8",
            bytes: 0,
            sha256: createHash("sha256").update("").digest("hex"),
          };
        }
        return {
          url,
          status: 200,
          redirected: false,
          contentType: "text/html; charset=UTF-8",
          bytes: body.byteLength,
          sha256: createHash("sha256").update(body).digest("hex"),
        };
      },
      async readIdentitySettings({ origin }: { origin: string }) {
        return origin === PRODUCTION_URLS.member
          ? {
              status: 200,
              body: { autoconfirm: false, disable_signup: true, external: {} },
            }
          : { status: 404 };
      },
      async listSiteDeploys({ siteId }: { siteId: string }) {
        const visible = [...records.values()].filter(
          (record) => record.site_id === siteId && !deleted.has(String(record.id)),
        );
        if (delayedVisibilityReads > 0) {
          delayedVisibilityReads -= 1;
          return visible.filter((record) => record.title !== delayedVisibilityTitle);
        }
        return visible;
      },
      async restoreSiteDeploy({ siteId, deployId }: { siteId: string; deployId: string }) {
        restoreCalls.push(deployId);
        published.set(siteId, deployId);
        return baselineRecord(unitForSite(siteId));
      },
      async deleteSiteDeploy({ deployId }: { deployId: string }) {
        deleteCalls.push(deployId);
        deleted.add(deployId);
        records.delete(deployId);
        if (loseNextDeleteResponse) {
          loseNextDeleteResponse = false;
          throw new Error("simulated lost delete response");
        }
      },
    };

    try {
      ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
      const baselineContainmentSha256 = {} as Record<(typeof DEPLOY_ORDER)[number], string>;
      for (const unitId of DEPLOY_ORDER) {
        const begun = beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId });
        titleByUnit[unitId] = begun.step.attemptTitle;
        identifySafeBaselineDeploy({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          deployId: baselineDeployIds[unitId],
        });
        const providerEvidence = await readSafeBaselineProviderEvidence(
          provider,
          repositoryRoot,
          SITE_IDS[unitId],
          baselineDeployIds[unitId],
          titleByUnit[unitId],
          PRODUCTION_URLS[unitId],
          unitId,
        );
        baselineContainmentSha256[unitId] = providerEvidence.containment.containmentSha256;
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          providerEvidence,
        });
      }
      const proof = {
        releaseId: release.releaseId,
        baselineDeployIds,
        baselineContainmentSha256,
        successorDeployIds,
        sealSha256: "0".repeat(64),
      };
      const baseCommand = buildNetlifyDeployCommands(deployment).find(
        ({ unitId }) => unitId === "device",
      )!;
      const createAttempt = (deployId: string) => {
        const invocation = createNetlifyGuardInvocation(commit, "device", {
          guardCoreModulePath: resolve(
            repositoryRoot,
            "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
          ),
          guardCoreModuleSha256: "b".repeat(64),
          guardModulePath: resolve(
            repositoryRoot,
            "apps/cloud-web/netlify/artifact-guard/index.js",
          ),
          guardModuleSha256: "c".repeat(64),
        });
        const command = bindCorrectedDeployAttemptTitle(baseCommand, invocation);
        recordCorrectedDeployAttemptStarted(evidenceRoot, deployment, proof, invocation);
        const title = command.args[command.args.indexOf("--message") + 1]!;
        records.set(deployId, {
          id: deployId,
          site_id: SITE_IDS.device,
          state: "ready",
          context: "production",
          title,
          ssl_url: PRODUCTION_URLS.device,
          deploy_ssl_url: `https://${deployId}--${new URL(PRODUCTION_URLS.device).hostname}`,
          function_schedules: [],
          available_functions: [{ n: "device-gateway" }],
        });
        return { command, invocation };
      };

      // A post-publish verification failure is restored behind the exact sealed baseline, but its
      // atomic artifact and credential reach remain live. A durable receipt records that state and
      // later units stop until exact action-time deletion completes.
      const rejectedId = "e".repeat(24);
      const rejected = createAttempt(rejectedId);
      published.set(SITE_IDS.device, rejectedId);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).rejects.toThrow(`candidate=${rejectedId} invocation=`);
      const receiptDirectory = resolve(
        evidenceRoot,
        REJECTED_DEPLOY_RECEIPT_DIRECTORY,
        release.releaseId,
        commit,
        "device",
        SITE_IDS.device,
        rejected.invocation.invocationId,
        rejectedId,
      );
      const observedReceiptPath = resolve(
        receiptDirectory,
        "baseline-restored-candidate-live.json",
      );
      expect(existsSync(observedReceiptPath)).toBe(true);
      expect(readFileSync(observedReceiptPath, "utf8")).not.toContain(rejected.invocation.nonce);
      expect((lstatSync(observedReceiptPath).mode & 0o777).toString(8)).toBe("600");
      expect(() =>
        assertNoOpenCorrectedDeployAttempts(evidenceRoot, deployment, proof, commit),
      ).toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");

      const observedReceiptBytes = readFileSync(observedReceiptPath);
      const tamperedReceipt = JSON.parse(observedReceiptBytes.toString("utf8")) as Record<
        string,
        unknown
      >;
      tamperedReceipt.artifactFunctionNames = ["not-the-bound-function"];
      writeFileSync(observedReceiptPath, `${JSON.stringify(tamperedReceipt)}\n`);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      writeFileSync(observedReceiptPath, observedReceiptBytes, { mode: 0o600 });
      chmodSync(observedReceiptPath, 0o600);

      // A crash after the mode-0600 pending file but before publication is recovered by the same
      // deterministic, no-replace receipt identity. Normal build cleanup cannot erase it.
      renameSync(observedReceiptPath, `${observedReceiptPath}.pending`);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).rejects.toThrow("state=baseline_restored_candidate_live");
      expect(existsSync(observedReceiptPath)).toBe(true);
      expect(existsSync(`${observedReceiptPath}.pending`)).toBe(false);
      prepareBuildDirectories(deployment);
      expect(existsSync(observedReceiptPath)).toBe(true);
      expect(published.get(SITE_IDS.device)).toBe(baselineDeployIds.device);
      expect(restoreCalls).toEqual([baselineDeployIds.device]);
      expect(deleteCalls).toEqual([]);

      // The exact action-time policy deletes only that invocation's candidate, then proves both
      // provider-record absence and every bounded atomic URL as 404.
      loseNextDeleteResponse = true;
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: true,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      expect(deleteCalls).toEqual([rejectedId]);
      expect(restoreCalls).toEqual([baselineDeployIds.device]);

      // Retry after a lost delete response reconciles absence and every receipt-bound atomic URL,
      // appends terminal proof, and does not issue a second provider deletion.
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: true,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).resolves.toEqual({ status: "deleted", deployId: rejectedId });
      expect(deleteCalls).toEqual([rejectedId]);
      expect(existsSync(resolve(receiptDirectory, "delete-started.json"))).toBe(true);
      expect(existsSync(resolve(receiptDirectory, "deleted-verified.json"))).toBe(true);
      expect(() =>
        assertNoOpenCorrectedDeployAttempts(evidenceRoot, deployment, proof, commit),
      ).not.toThrow();

      // A terminal receipt is itself idempotent and remains proof-bound on every later retry.
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: true,
          ...rejected,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: rejectedId,
          proof,
          provider,
        }),
      ).resolves.toEqual({ status: "deleted", deployId: rejectedId });
      expect(deleteCalls).toEqual([rejectedId]);

      const delayedId = "7".repeat(24);
      const delayed = createAttempt(delayedId);
      delayedVisibilityTitle = delayed.command.args[delayed.command.args.indexOf("--message") + 1]!;
      delayedVisibilityReads = 2;
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...delayed,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: delayedId,
          proof,
          provider,
        }),
      ).rejects.toThrow("state=baseline_restored_candidate_live");
      records.delete(delayedId);
      delayedVisibilityTitle = null;

      const memberId = "6".repeat(24);
      const memberBaseCommand = buildNetlifyDeployCommands(deployment).find(
        ({ unitId }) => unitId === "member",
      )!;
      const memberInvocation = createNetlifyGuardInvocation(commit, "member", {
        guardCoreModulePath: resolve(
          repositoryRoot,
          "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
        ),
        guardCoreModuleSha256: "b".repeat(64),
        guardModulePath: resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
        guardModuleSha256: "c".repeat(64),
      });
      const memberCommand = bindCorrectedDeployAttemptTitle(memberBaseCommand, memberInvocation);
      recordCorrectedDeployAttemptStarted(evidenceRoot, deployment, proof, memberInvocation);
      records.set(memberId, {
        id: memberId,
        site_id: SITE_IDS.member,
        state: "ready",
        context: "production",
        title: memberCommand.args[memberCommand.args.indexOf("--message") + 1],
        ssl_url: PRODUCTION_URLS.member,
        deploy_ssl_url: `https://${memberId}--${new URL(PRODUCTION_URLS.member).hostname}`,
        function_schedules: [],
        available_functions: [
          { n: "___netlify-server-handler" },
          { n: "identity-deletion-command" },
          { n: "identity" },
          { n: "member-gateway" },
        ],
      });
      published.set(SITE_IDS.member, memberId);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          command: memberCommand,
          commit,
          deployment,
          evidenceRoot,
          expectedDeployId: memberId,
          invocation: memberInvocation,
          proof,
          provider,
        }),
      ).rejects.toThrow("state=baseline_restored_candidate_live");
      const memberReceipt = JSON.parse(
        readFileSync(
          resolve(
            evidenceRoot,
            REJECTED_DEPLOY_RECEIPT_DIRECTORY,
            release.releaseId,
            commit,
            "member",
            SITE_IDS.member,
            memberInvocation.invocationId,
            memberId,
            "baseline-restored-candidate-live.json",
          ),
          "utf8",
        ),
      ) as { atomicProbePaths: string[] };
      expect(memberReceipt.atomicProbePaths).toContain("/");
      expect(memberReceipt.atomicProbePaths).toContain(
        "/.netlify/functions/___netlify-server-handler",
      );
      records.delete(memberId);

      const resetIndependentDeviceAttemptFixture = () =>
        rmSync(
          resolve(
            evidenceRoot,
            REJECTED_DEPLOY_RECEIPT_DIRECTORY,
            release.releaseId,
            commit,
            "device",
            SITE_IDS.device,
          ),
          { force: true, recursive: true },
        );
      // The following hostile provider outcomes are independent cases. Reset only their local
      // test fixture between cases because a real unresolved shared claim intentionally fences the
      // next invocation before it can reach the provider.
      resetIndependentDeviceAttemptFixture();

      // Even repeated empty list reads after a provider-bearing CLI failure are indeterminate;
      // delayed deploy visibility means they never prove that no candidate was allocated.
      const absentInvocation = createNetlifyGuardInvocation(commit, "device", {
        guardCoreModulePath: resolve(
          repositoryRoot,
          "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
        ),
        guardCoreModuleSha256: "b".repeat(64),
        guardModulePath: resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
        guardModuleSha256: "c".repeat(64),
      });
      const absentCommand = bindCorrectedDeployAttemptTitle(baseCommand, absentInvocation);
      recordCorrectedDeployAttemptStarted(evidenceRoot, deployment, proof, absentInvocation);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          command: absentCommand,
          commit,
          deployment,
          evidenceRoot,
          invocation: absentInvocation,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      expect(deleteCalls).toEqual([rejectedId]);

      // Two same-title candidates are ambiguous, and a protected successor ID is never deleted.
      resetIndependentDeviceAttemptFixture();
      const ambiguous = createAttempt("f".repeat(24));
      const ambiguousTitle =
        ambiguous.command.args[ambiguous.command.args.indexOf("--message") + 1];
      records.set("9".repeat(24), {
        ...records.get("f".repeat(24))!,
        id: "9".repeat(24),
        deploy_ssl_url: `https://${"9".repeat(24)}--${new URL(PRODUCTION_URLS.device).hostname}`,
        title: ambiguousTitle,
      });
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...ambiguous,
          commit,
          deployment,
          evidenceRoot,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      expect(deleteCalls).toEqual([rejectedId]);
      records.delete("f".repeat(24));
      records.delete("9".repeat(24));

      resetIndependentDeviceAttemptFixture();
      const protectedAttempt = createAttempt(successorDeployIds.device);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [],
          authorizedExactRejectedInvocationDeletion: false,
          ...protectedAttempt,
          commit,
          deployment,
          evidenceRoot,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      expect(deleteCalls).toEqual([rejectedId]);

      records.delete(successorDeployIds.device);
      resetIndependentDeviceAttemptFixture();
      const acceptedId = "8".repeat(24);
      const acceptedAttempt = createAttempt(acceptedId);
      await expect(
        containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: [acceptedId],
          authorizedExactRejectedInvocationDeletion: false,
          ...acceptedAttempt,
          commit,
          deployment,
          evidenceRoot,
          proof,
          provider,
        }),
      ).rejects.toThrow("AGNG_NETLIFY_CONTAINMENT_REQUIRED");
      expect(deleteCalls).toEqual([rejectedId]);
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  });

  it("seals exact rollback IDs with no-replace publication and recovers interrupted links", () => {
    const evidenceRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-safe-release-seal-")));
    chmodSync(evidenceRoot, 0o700);
    const commit = "a".repeat(40);
    const rehearsed = rehearseSafeBaseline(repositoryRoot);
    const releaseSites = DEPLOY_ORDER.map((unitId) => ({
      unitId,
      siteId: SITE_CONTRACT[unitId].id,
      productionOrigin: SITE_CONTRACT[unitId].origin,
    }));
    const release = createSafeBaselineReleaseIdentity({
      commit,
      targetInventorySha256: TARGET_INVENTORY_SHA256,
      safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
      safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
      sites: releaseSites,
    });
    const containment = createSafeBaselineContainmentEvidence({
      deployFunctionsSha256: "1".repeat(64),
      currentFunctionsSha256: "2".repeat(64),
      siteFilesSha256: "3".repeat(64),
      stableHttpSha256: "4".repeat(64),
      atomicHttpSha256: "5".repeat(64),
      identitySettingsSha256: "6".repeat(64),
    });
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, String(index + 1).repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const successorDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, "abcdef"[index]!.repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const providerEvidence = (
      unitId: (typeof DEPLOY_ORDER)[number],
      deployId: string,
      title: string,
    ) => ({
      deployId,
      siteId: SITE_CONTRACT[unitId].id,
      state: "ready" as const,
      title,
      containment,
    });

    try {
      ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
      for (const unitId of DEPLOY_ORDER) {
        const begun = beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId });
        identifySafeBaselineDeploy({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          deployId: baselineDeployIds[unitId],
        });
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId,
          providerEvidence: providerEvidence(
            unitId,
            baselineDeployIds[unitId],
            begun.step.attemptTitle,
          ),
        });
      }
      ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "successor" });
      for (const unitId of DEPLOY_ORDER) {
        const begun = beginSafeBaselineStep({ evidenceRoot, release, role: "successor", unitId });
        identifySafeBaselineDeploy({
          evidenceRoot,
          release,
          role: "successor",
          unitId,
          deployId: successorDeployIds[unitId],
        });
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "successor",
          unitId,
          providerEvidence: providerEvidence(
            unitId,
            successorDeployIds[unitId],
            begun.step.attemptTitle,
          ),
        });
      }
      ensureSafeBaselineRoleCheckpoint({
        evidenceRoot,
        release,
        role: "restore",
        baselineDeployIds,
        successorDeployIds,
      });
      const baseline = readSafeBaselineRoleCheckpoint({
        evidenceRoot,
        release,
        role: "baseline",
      });
      for (const unitId of ROLLBACK_ORDER) {
        beginSafeBaselineStep({ evidenceRoot, release, role: "restore", unitId });
        const baselineTitle = baseline.steps.find((step) => step.unitId === unitId)!.attemptTitle;
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "restore",
          unitId,
          providerEvidence: providerEvidence(unitId, baselineDeployIds[unitId], baselineTitle),
        });
      }

      const deployment = {
        repositoryRoot,
        targetInventorySha256: TARGET_INVENTORY_SHA256,
        productionOrigins: Object.fromEntries(
          DEPLOY_ORDER.map((unitId) => [unitId, SITE_CONTRACT[unitId].origin]),
        ),
        targets: {
          schemaVersion: "agng-netlify-manual-targets-v1",
          applicationEnvironment: "preview",
          deployChannel: "production",
          targets: Object.fromEntries(
            DEPLOY_ORDER.map((unitId) => [
              unitId,
              {
                siteId: SITE_CONTRACT[unitId].id,
                productionUrl: SITE_CONTRACT[unitId].origin,
                environmentNames: ["FIXTURE"],
              },
            ]),
          ),
        },
        manifest: { deployUnits: [] },
      } as unknown as ValidatedDeployment;
      const first = writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot);
      expect(first.baselineDeployIds).toEqual(baselineDeployIds);
      const sealPath = resolve(
        evidenceRoot,
        SAFE_RELEASE_SEAL_DIRECTORY,
        `${release.releaseId}.json`,
      );
      const pendingPath = `${sealPath}.pending`;
      renameSync(sealPath, pendingPath);
      const recovered = writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot);
      expect(recovered).toEqual(first);
      expect(existsSync(sealPath)).toBe(true);
      expect(existsSync(pendingPath)).toBe(false);

      // Crash after no-replace hard-link publication but before pending-link cleanup.
      linkSync(sealPath, pendingPath);
      const linkedRecovery = writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot);
      expect(linkedRecovery).toEqual(first);
      expect(existsSync(pendingPath)).toBe(false);

      // A competing same-name file or symlink is never allowed to replace the sealed inode.
      writeFileSync(pendingPath, readFileSync(sealPath), { mode: 0o600 });
      expect(() => writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot)).toThrow(
        "Safe-release seal and pending seal conflict",
      );
      rmSync(pendingPath, { force: true });
      symlinkSync(sealPath, pendingPath);
      expect(() => writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot)).toThrow(
        "Safe-release seal and pending seal conflict",
      );
      rmSync(pendingPath, { force: true });

      renameSync(sealPath, pendingPath);
      const corrupted = JSON.parse(readFileSync(pendingPath, "utf8")) as {
        containmentSha256: Record<string, Record<string, string>>;
      };
      corrupted.containmentSha256.baseline!.member = "f".repeat(64);
      writeFileSync(pendingPath, `${JSON.stringify(corrupted)}\n`, { mode: 0o600 });
      expect(() => writeCompletedSafeReleaseSeal(deployment, commit, evidenceRoot)).toThrow(
        "Safe-release seal does not match",
      );
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  });

  it("resolves the exact automatic Next runtime from the frozen root dependency forest", () => {
    const rootPackage = JSON.parse(readFileSync(resolve(repositoryRoot, "package.json"), "utf8"));
    const memberRequire = createRequire(
      resolve(repositoryRoot, "apps/cloud-web/netlify/sites/member/netlify-resolver.cjs"),
    );
    const resolvedManifest = realpathSync(
      memberRequire.resolve("@netlify/plugin-nextjs/package.json"),
    );
    const installedPackage = JSON.parse(readFileSync(resolvedManifest, "utf8"));

    expect(rootPackage.devDependencies["@netlify/plugin-nextjs"]).toBe("5.15.12");
    expect(installedPackage.version).toBe("5.15.12");
    expect(resolvedManifest).toBe(
      realpathSync(resolve(repositoryRoot, "node_modules/@netlify/plugin-nextjs/package.json")),
    );
  });

  it("keeps the name-only example inventory equal to the deploy capability manifest", () => {
    expect(example.schemaVersion).toBe("agng-netlify-manual-targets-v1");
    expect(example.applicationEnvironment).toBe("preview");
    expect(example.deployChannel).toBe("production");
    for (const unit of manifest.deployUnits) {
      expect(example.targets[unit.id].environmentNames).toEqual(unit.requiredEnvironment);
    }
  });

  it("binds parsed targets and all later evidence to one exact inventory byte digest", () => {
    const targetPath = writeTargets(validTargets());
    const expectedDigest = fileSha256(targetPath);
    const deployment = loadAndValidateDeployment(repositoryRoot, targetPath, expectedDigest);
    expect(deployment.targetInventorySha256).toBe(expectedDigest);
    expect(Object.isFrozen(deployment.targets)).toBe(true);
    expect(Object.isFrozen(deployment.targets.targets.member)).toBe(true);
    expect(Object.isFrozen(deployment.targets.targets.member.environmentNames)).toBe(true);
    expect(() => {
      deployment.targets.targets.member.siteId = SITE_IDS.device;
    }).toThrow(TypeError);

    writeFileSync(targetPath, `${readFileSync(targetPath, "utf8")} `, { mode: 0o600 });
    expect(() => loadAndValidateDeployment(repositoryRoot, targetPath, expectedDigest)).toThrow(
      "does not match the expected SHA-256 identity",
    );

    const runnerSource = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-four-site.ts"),
      "utf8",
    );
    expect(runnerSource.match(/readFileSync\(absoluteTargetsFile\)/gu)).toHaveLength(1);
    expect(runnerSource).not.toContain(
      "readFileSync(resolve(deployment.repositoryRoot, targetsFile))",
    );
    expect(runnerSource).not.toContain('stdio: "inherit"');
    expect(runnerSource).toContain('stdio: ["ignore", "ignore", "ignore"]');
  });

  it("requires real explicit site IDs and stable production-channel origins", () => {
    expect(() => loadDeployment(examplePath)).toThrow("placeholder site ID");

    const aliasTargets = validTargets();
    aliasTargets.targets.member.productionUrl =
      "https://deploy-preview-12--agng-preview-member.netlify.app";
    expect(() => loadDeployment(writeTargets(aliasTargets))).toThrow(
      "stable HTTPS production-channel",
    );

    const duplicateTargets = validTargets();
    duplicateTargets.targets.device.siteId = duplicateTargets.targets.member.siteId;
    expect(() => loadDeployment(writeTargets(duplicateTargets))).toThrow(
      "distinct explicit Netlify site ID",
    );
  });

  it("rejects any missing, extra, or cross-site environment name without reading values", () => {
    const missing = validTargets();
    missing.targets.member.environmentNames = missing.targets.member.environmentNames.slice(1);
    expect(() => loadDeployment(writeTargets(missing))).toThrow("environment-name inventory");

    const extra = validTargets();
    extra.targets.retention.environmentNames = [
      ...extra.targets.retention.environmentNames,
      "CLOUD_SUPABASE_SECRET_KEY",
    ];
    expect(() => loadDeployment(writeTargets(extra))).toThrow("environment-name inventory");
  });

  it("never accepts a target inventory beneath ambient .netlify state", () => {
    const directory = mkdtempSync(resolve(tmpdir(), "agng-netlify-state-"));
    const stateDirectory = resolve(directory, ".netlify");
    mkdirSync(stateDirectory);
    expect(() => loadDeployment(writeTargets(validTargets(), stateDirectory))).toThrow(
      "must not be stored beneath ambient .netlify state",
    );
  });

  it("refuses an ambient linked-site state without reading it", () => {
    const directory = mkdtempSync(resolve(tmpdir(), "agng-netlify-linked-state-"));
    const stateDirectory = resolve(directory, ".netlify");
    mkdirSync(stateDirectory);
    writeFileSync(resolve(stateDirectory, "state.json"), "must-not-be-read", { mode: 0o600 });
    expect(() => assertNoAmbientNetlifyState(directory)).toThrow(
      "Ambient .netlify/state.json is forbidden",
    );
  });

  it("pins CLI 26.2.0 and separates checked builds from exact no-build deploys", () => {
    const deployment = loadDeployment(writeTargets(validTargets()));
    const buildCommands = buildNetlifyBuildCommands(deployment);
    const deployCommands = buildNetlifyDeployCommands(deployment);
    expect(NETLIFY_CLI_PACKAGE).toBe("netlify-cli@26.2.0");
    expect(NETLIFY_CLI_PATCH_SENTINEL).toBe("AGNG_GUARDED_DEPLOY_PATCH_V1");
    expect(NETLIFY_CLI_PATCH_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(buildCommands.map(({ unitId }) => unitId)).toEqual(DEPLOY_ORDER);
    expect(deployCommands.map(({ unitId }) => unitId)).toEqual(DEPLOY_ORDER);
    expect(DEPLOY_ORDER.at(-1)).toBe("member");

    for (const command of buildCommands) {
      expect(command.executable).toBe(PINNED_NODE_EXECUTABLE);
      expect(command.args[0]).toBe(resolve(repositoryRoot, "node_modules/netlify-cli/bin/run.js"));
      expect(command.args[1]).toBe("build");
      expect(command.args).not.toContain("dlx");
      expect(command.args.some((argument) => argument.startsWith("--package="))).toBe(false);
      expect(command.args).not.toContain("--no-build");
      expect(command.args).not.toContain("--site");
      expect(command.args).not.toContain("--prod");
    }

    for (const command of deployCommands) {
      const unit = deployment.manifest.deployUnits.find(({ id }) => id === command.unitId)!;
      expect(command.executable).toBe(PINNED_NODE_EXECUTABLE);
      expect(command.args[0]).toBe(resolve(repositoryRoot, "node_modules/netlify-cli/bin/run.js"));
      expect(command.args[1]).toBe("deploy");
      expect(command.args).not.toContain("dlx");
      expect(command.args.some((argument) => argument.startsWith("--package="))).toBe(false);
      expect(command.args).toContain("--prod");
      expect(command.args).toContain("--no-build");
      expect(command.args).not.toContain("--build");
      expect(command.args).toContain("--json");
      expect(command.args).not.toContain("--skip-functions-cache");
      expect(command.args).not.toContain("link");
      expect(command.args).not.toContain("init");
      expect(command.args).not.toContain("env:list");
      expect(command.args).not.toContain("env:get");
      expect(command.args).not.toContain(".netlify");
      expect(command.args).not.toContain("--config");
      for (const forbiddenOption of [
        "--upload-source-zip",
        "--draft",
        "--create-site",
        "--site-name",
        "--team",
        "--allow-anonymous",
        "--trigger",
        "--alias",
        "--branch",
        "--prod-if-unlocked",
        "--open",
      ]) {
        expect(command.args).not.toContain(forbiddenOption);
      }
      expect(
        command.args.slice(command.args.indexOf("--site"), command.args.indexOf("--site") + 2),
      ).toEqual(["--site", SITE_IDS[unit.id]]);
      expect(
        command.args.slice(command.args.indexOf("--filter"), command.args.indexOf("--filter") + 2),
      ).toEqual(["--filter", command.packageFilter]);
      expect(
        readFileSync(resolve(repositoryRoot, command.packageDirectory, "netlify.toml"), "utf8"),
      ).toBe(readFileSync(resolve(repositoryRoot, unit.configFile), "utf8"));
      expect(
        command.args.slice(
          command.args.indexOf("--context"),
          command.args.indexOf("--context") + 2,
        ),
      ).toEqual(["--context", "production"]);
      const invocation = createNetlifyGuardInvocation("a".repeat(40), command.unitId, {
        guardCoreModulePath: resolve(
          repositoryRoot,
          "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs",
        ),
        guardCoreModuleSha256: "b".repeat(64),
        guardModulePath: resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
        guardModuleSha256: "c".repeat(64),
      });
      const bound = bindCorrectedDeployAttemptTitle(command, invocation);
      const title = bound.args[bound.args.indexOf("--message") + 1];
      expect(title).toContain(
        ` ${"a".repeat(40).match(/.{8}/gu)!.join("-")} ${command.unitId} ${invocation.invocationId}`,
      );
      expect(command.args[command.args.indexOf("--message") + 1]).not.toBe(title);
    }
  });

  it("builds an exact no-build safe-baseline command for each site", () => {
    const deployment = loadDeployment(writeTargets(validTargets()));
    const rehearsal = rehearseSafeBaseline(repositoryRoot);
    expect(rehearsal.evidence.baselineVersion).toBe("v1");
    expect(rehearsal.evidence.providerProjection).toMatchObject({
      blobs: [],
      configFiles: [],
      edgeFunctions: [],
      environmentVariables: [],
      functions: [],
      identity: [],
      schedules: [],
      secrets: [],
    });
    for (const release of ["baseline", "successor"] as const) {
      const commands = buildSafeBaselineDeployCommands(deployment, release);
      expect(commands.map(({ unitId }) => unitId)).toEqual(DEPLOY_ORDER);
      for (const command of commands) {
        expect(command.args).toContain("--prod");
        expect(command.args).toContain("--no-build");
        expect(command.args).not.toContain("--build");
        expect(command.args).not.toContain("--filter");
        expect(command.args.slice(command.args.indexOf("--dir") + 1)[0]).toBe(
          rehearsal.publishDirectory,
        );
        expect(command.args.slice(command.args.indexOf("--functions") + 1)[0]).toContain(
          ".absent-functions-by-contract",
        );
        const attemptTitle = `AGNG safe-baseline-v1 ${"a".repeat(64)} ${release} ${command.unitId} ${"b".repeat(64)}`;
        const bound = bindSafeBaselineAttemptTitle(command, attemptTitle);
        expect(bound.args[bound.args.indexOf("--message") + 1]).toBe(attemptTitle);
        expect(command.args[command.args.indexOf("--message") + 1]).not.toBe(attemptTitle);
      }
    }
  });

  it("forces the optional function instrumentation loader off after provider flags", async () => {
    const installedPackage = realpathSync(
      resolve(repositoryRoot, "node_modules/netlify-cli/package.json"),
    );
    const featureFlagsPath = resolve(dirname(installedPackage), "dist/utils/feature-flags.js");
    const featureFlagsSource = readFileSync(featureFlagsPath);
    const featureFlags = (await import(pathToFileURL(featureFlagsPath).href)) as {
      AGNG_ZISI_INSTRUMENTATION_DISABLED: string;
      getFeatureFlagsFromSiteInfo: (site: {
        feature_flags?: Record<string, boolean>;
      }) => Record<string, unknown>;
    };

    expect(featureFlags.AGNG_ZISI_INSTRUMENTATION_DISABLED).toBe(
      NETLIFY_CLI_INSTRUMENTATION_SENTINEL,
    );
    expect(createHash("sha256").update(featureFlagsSource).digest("hex")).toBe(
      NETLIFY_CLI_FEATURE_FLAGS_SOURCE_SHA256,
    );
    expect(
      featureFlags.getFeatureFlagsFromSiteInfo({
        feature_flags: { zisi_add_instrumentation_loader: true },
      }).zisi_add_instrumentation_loader,
    ).toBe(false);
    expect(featureFlags.getFeatureFlagsFromSiteInfo({}).zisi_add_instrumentation_loader).toBe(
      false,
    );
  });

  it("uses only absolute checked system tools in the runner source", () => {
    const source = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-four-site.ts"),
      "utf8",
    );
    const guardSource = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
      "utf8",
    );
    expect(source).toContain('spawnSync("/usr/bin/git"');
    expect(source).toContain('spawnSync("/usr/bin/unzip"');
    expect(source).toContain('spawnSync("/usr/bin/zipinfo"');
    expect(source).not.toContain('spawnSync("git"');
    expect(source).not.toContain('spawnSync("unzip"');
    expect(source).not.toContain('spawnSync("zipinfo"');
    expect(guardSource).toMatch(/spawnSync\(\s*"\/usr\/bin\/git"/u);
    expect(guardSource).not.toMatch(/spawnSync\(\s*"git"/u);
  });

  it("limits runner-owned cleanup to the exact generated output roots", () => {
    expect(RUNNER_OWNED_BUILD_OUTPUT_PATHS).toEqual([
      "apps/cloud-web/.next",
      "apps/cloud-web/netlify/sites/member/.netlify",
      "apps/cloud-web/netlify/sites/device/.netlify",
      "apps/cloud-web/netlify/sites/deletion-storage/.netlify",
      "apps/cloud-web/netlify/sites/retention/.netlify",
    ]);
  });

  it("binds the local CLI installation to the checked patch and guard module", () => {
    const integrity = verifyPinnedPatchedNetlifyCli(repositoryRoot);
    expect(resolvePinnedNetlifyApiEntry(repositoryRoot)).toBe(
      realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/dist/index.js")),
    );
    expect(
      readFileSync(resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-four-site.ts"), "utf8"),
    ).not.toContain('resolve("@netlify/api")');
    expect(integrity.guardCoreModulePath).toBe(
      resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs"),
    );
    expect(integrity.guardCoreModuleSha256).toMatch(/^[0-9a-f]{64}$/u);
    expect(integrity.guardModulePath).toBe(
      resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
    );
    expect(integrity.guardModuleSha256).toMatch(/^[0-9a-f]{64}$/u);
    const patchedDeploySource = readFileSync(
      resolve(repositoryRoot, "node_modules/netlify-cli/dist/commands/deploy/deploy.js"),
      "utf8",
    );
    const guardedDeployEntrySource = patchedDeploySource.slice(
      patchedDeploySource.indexOf("export const deploy = async"),
    );
    const patchedDeploySiteSource = readFileSync(
      resolve(repositoryRoot, "node_modules/netlify-cli/dist/utils/deploy/deploy-site.js"),
      "utf8",
    );
    const patchedHashFunctionsSource = readFileSync(
      resolve(repositoryRoot, "node_modules/netlify-cli/dist/utils/deploy/hash-fns.js"),
      "utf8",
    );
    expect(patchedDeploySource).toContain(
      "const blobRoot = resolve(site.root, packagePath ?? '');",
    );
    expect(patchedDeploySource).toContain("frozenControls.finalize()");
    expect(patchedDeploySource).toContain("redirectErrors.length !== 0");
    expect(patchedDeploySource).toContain("headerErrors.length !== 0");
    expect(patchedDeploySource).toContain(
      "providerSkewProtectionToken = createDeployResponse.skew_protection_token",
    );
    expect(patchedDeploySource).toContain("const guardEnvironment = Object.freeze({");
    expect(patchedDeploySource).toContain("NEXT_DEPLOYMENT_ID: providerSkewProtectionToken");
    expect(patchedDeploySource).toContain("guardEnvironment,");
    expect(patchedDeploySource).not.toContain("process.env.DEPLOY_ID =");
    expect(patchedDeploySource).not.toContain("process.env.NETLIFY_SKEW_PROTECTION_TOKEN =");
    expect(patchedDeploySiteSource).toContain("controlAuthority: getControlAuthority()");
    expect(patchedDeploySiteSource).toContain("environment: guardEnvironment");
    expect(patchedDeploySiteSource).toContain("materializeNetlifyProviderDeployConfig");
    expect(patchedDeploySource).toContain("freezeNetlifyRegionalBlobPayload");
    expect(patchedDeploySource).toContain(
      "rememberBeforeBlobsAttestation(frozenBlobs.attestation, frozenBlobs.entries)",
    );
    expect(patchedDeploySource).toContain("guardNetlifyBeforeProviderDeployCreation");
    expect(patchedDeploySource).toContain("executeGuardedProviderAllocation");
    expect(patchedDeploySource).toContain("include_upload_url: false");
    expect(patchedDeploySource).toContain(
      "process.env.AGNG_NETLIFY_DEPLOY_MODE === 'live-proxy-v1'",
    );
    expect(patchedDeploySource).toContain(
      "const exactSiteData = await api.getSite({ siteId: exactSiteId })",
    );
    expect(patchedDeploySource).toContain("exactSiteId !== '742a0fab-3c8f-4df7-af56-bea812128f1b'");
    expect(patchedDeploySource).toContain("siteData.name !== 'agng-preview-member'");
    expect(patchedDeploySource).toContain(
      "exactSiteData.ssl_url !== 'https://agng-preview-member.netlify.app'",
    );
    expect(patchedDeploySource).toContain(
      "agng-netlify-deploy-guard:live-proxy-site-input-invalid",
    );
    expect(patchedDeploySource).toContain(
      "agng-netlify-deploy-guard:live-proxy-provider-site-invalid",
    );
    expect(patchedDeploySource).not.toContain("site.id = exactSiteId");
    expect(
      guardedDeployEntrySource.indexOf(
        "const exactSiteData = await api.getSite({ siteId: exactSiteId })",
      ),
    ).toBeLessThan(guardedDeployEntrySource.indexOf("return triggerDeploy"));
    expect(
      guardedDeployEntrySource.indexOf(
        "const exactSiteData = await api.getSite({ siteId: exactSiteId })",
      ),
    ).toBeLessThan(guardedDeployEntrySource.indexOf("api.createSiteDeploy"));
    expect(patchedDeploySource.indexOf("guardNetlifyBeforeProviderDeployCreation")).toBeLessThan(
      patchedDeploySource.indexOf("api.createSiteDeploy"),
    );
    expect(patchedDeploySource).toContain("guarded-build-or-source-zip-forbidden");
    expect(patchedDeploySource).not.toContain("uploadFrozenBlobs");
    expect(patchedDeploySiteSource).toContain("guardNetlifyPreUpload");
    expect(patchedDeploySiteSource).toContain("uploadFrozenBlobs");
    expect(patchedDeploySiteSource).toContain("executeGuardedProviderWritePipeline");
    expect(patchedHashFunctionsSource).toContain("event_subscriptions: curr.eventSubscriptions");
    expect(createHash("sha256").update(patchedHashFunctionsSource).digest("hex")).toBe(
      NETLIFY_CLI_HASH_FNS_SOURCE_SHA256,
    );
    expect(patchedDeploySource).toContain("api.cancelSiteDeploy({ deploy_id: deployId })");
    expect(patchedDeploySource.match(/containDeployFailure\(\{/gu)).toHaveLength(2);
    expect(patchedDeploySource).not.toContain("cancelDeploy({ api, deployId })");
    expect(patchedDeploySource).not.toContain("await uploadDeployBlobs({");
    expect(NETLIFY_CLI_DEPLOY_COMMAND_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_CLI_DEPLOY_SITE_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_CLI_GUARD_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_BUILD_VERSION).toBe("35.15.0");
    expect(NETLIFY_BUILD_PATCH_SENTINEL).toBe("AGNG_FROZEN_BLOB_UPLOAD_V1");
    expect(NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL).toBe(
      "AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1",
    );
    expect(NETLIFY_BUILD_PATCH_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_BUILD_ROOT_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_BUILD_BLOB_UPLOADER_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_FUNCTION_PACKAGER_VERSION).toBe("14.7.1");
    expect(NETLIFY_FUNCTION_PACKAGER_PATCH_SENTINEL).toBe("AGNG_NFT_V2_TYPESCRIPT_ALIAS_PATCH_V1");
    expect(NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL).toBe(
      "AGNG_BUNDLE_INPUT_MANIFEST_PATCH_V1",
    );
    expect(NETLIFY_FUNCTION_PACKAGER_PATCH_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_FUNCTION_PACKAGER_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_FUNCTION_PACKAGER_ESBUILD_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(NETLIFY_FUNCTION_PACKAGER_MANIFEST_SOURCE_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    const packagerManifestSource = readFileSync(
      resolve(
        dirname(
          createRequire(
            realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
          ).resolve("@netlify/zip-it-and-ship-it/package.json"),
        ),
        "dist/manifest.js",
      ),
      "utf8",
    );
    expect(packagerManifestSource).toContain(NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL);
    expect(packagerManifestSource).toContain("manifestFunction.agngBundleInputs = inputs");
    expect(createHash("sha256").update(packagerManifestSource).digest("hex")).toBe(
      NETLIFY_FUNCTION_PACKAGER_MANIFEST_SOURCE_SHA256,
    );
    const packagerEsbuildSource = readFileSync(
      resolve(
        dirname(
          createRequire(
            realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
          ).resolve("@netlify/zip-it-and-ship-it/package.json"),
        ),
        "dist/runtimes/node/bundlers/esbuild/index.js",
      ),
      "utf8",
    );
    expect(packagerEsbuildSource).toContain(
      "inputs: [...new Set([...inputs, ...supportingSrcFiles, ...includedFiles, mainFile])].sort()",
    );
    expect(createHash("sha256").update(packagerEsbuildSource).digest("hex")).toBe(
      NETLIFY_FUNCTION_PACKAGER_ESBUILD_SOURCE_SHA256,
    );
  });

  it("rejects live-proxy site identity mismatches before provider allocation", async () => {
    const deployPath = resolve(
      repositoryRoot,
      "node_modules/netlify-cli/dist/commands/deploy/deploy.js",
    );
    const { deploy } = (await import(pathToFileURL(deployPath).href)) as {
      deploy: (options: Record<string, unknown>, command: Record<string, unknown>) => Promise<void>;
    };
    const environmentNames = [
      "AGNG_NETLIFY_DEPLOY_MODE",
      "AGNG_NETLIFY_GUARD_UNIT",
      "NETLIFY_AUTH_TOKEN",
      "NETLIFY_SITE_ID",
    ] as const;
    const previous = Object.fromEntries(environmentNames.map((name) => [name, process.env[name]]));
    let exactLookups = 0;
    let allocations = 0;
    const options = {
      allowAnonymous: false,
      build: false,
      json: true,
      site: "agng-preview-member",
      trigger: true,
      uploadSourceZip: false,
    };
    const createCommand = (name: string, providerId: string) => ({
      authenticate: async () => undefined,
      setAnalyticsPayload: () => undefined,
      netlify: {
        api: {
          createSiteBuild: async () => {
            allocations += 1;
            return { deploy_id: "provider-allocation-must-not-run" };
          },
          getSite: async ({ siteId }: { siteId: string }) => {
            exactLookups += 1;
            expect(siteId).toBe("742a0fab-3c8f-4df7-af56-bea812128f1b");
            return {
              id: providerId,
              name: "agng-preview-member",
              ssl_url: "https://agng-preview-member.netlify.app",
            };
          },
        },
        site: { root: repositoryRoot },
        siteInfo: {
          id: "agng-preview-member",
          name,
          ssl_url: "https://agng-preview-member.netlify.app",
          url: "https://agng-preview-member.netlify.app",
        },
      },
      workingDir: repositoryRoot,
    });

    try {
      Object.assign(process.env, {
        AGNG_NETLIFY_DEPLOY_MODE: "live-proxy-v1",
        AGNG_NETLIFY_GUARD_UNIT: "member",
        NETLIFY_AUTH_TOKEN: "test-token-never-sent",
        NETLIFY_SITE_ID: "742a0fab-3c8f-4df7-af56-bea812128f1b",
      });

      await expect(
        deploy(options, createCommand("wrong-site-name", "742a0fab-3c8f-4df7-af56-bea812128f1b")),
      ).rejects.toThrow("agng-netlify-deploy-guard:live-proxy-site-input-invalid");
      expect(exactLookups).toBe(0);
      expect(allocations).toBe(0);

      await expect(
        deploy(options, createCommand("agng-preview-member", "wrong-provider-site-id")),
      ).rejects.toThrow("agng-netlify-deploy-guard:live-proxy-provider-site-invalid");
      expect(exactLookups).toBe(1);
      expect(allocations).toBe(0);
    } finally {
      for (const name of environmentNames) {
        const value = previous[name];
        if (value === undefined) delete process.env[name];
        else Reflect.set(process.env, name, value);
      }
    }
  }, 30_000);

  it("imports captured verified guard/core bytes despite post-read swaps and rejects core drift", async () => {
    const fixtureRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-guard-loader-")));
    const guardPath = resolve(fixtureRoot, "apps/cloud-web/netlify/artifact-guard/index.js");
    const corePath = resolve(fixtureRoot, "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs");
    const guardBytes = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/artifact-guard/index.js"),
    );
    const coreBytes = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs"),
    );
    mkdirSync(dirname(guardPath), { recursive: true });
    mkdirSync(dirname(corePath), { recursive: true });
    writeFileSync(guardPath, guardBytes, { mode: 0o600 });
    writeFileSync(corePath, coreBytes, { mode: 0o600 });
    const environmentNames = [
      "AGNG_NETLIFY_GUARD_MODULE",
      "AGNG_NETLIFY_GUARD_MODULE_SHA256",
      "AGNG_NETLIFY_GUARD_CORE_MODULE",
      "AGNG_NETLIFY_GUARD_CORE_MODULE_SHA256",
      "AGNG_NETLIFY_GUARD_NONCE",
      "AGNG_NETLIFY_GUARD_UNIT",
      "NODE_ENV",
    ] as const;
    const previous = Object.fromEntries(environmentNames.map((name) => [name, process.env[name]]));
    try {
      Object.assign(process.env, {
        AGNG_NETLIFY_GUARD_MODULE: guardPath,
        AGNG_NETLIFY_GUARD_MODULE_SHA256: sha256(guardBytes),
        AGNG_NETLIFY_GUARD_CORE_MODULE: corePath,
        AGNG_NETLIFY_GUARD_CORE_MODULE_SHA256: sha256(coreBytes),
        AGNG_NETLIFY_GUARD_NONCE: "1".repeat(64),
        AGNG_NETLIFY_GUARD_UNIT: "device",
        NODE_ENV: "test",
      });
      const loaderPath = resolve(
        repositoryRoot,
        "node_modules/netlify-cli/dist/utils/deploy/agng-guard.js",
      );
      const loader = (await import(
        `${pathToFileURL(loaderPath).href}?swap=${String(Date.now())}`
      )) as {
        loadAgngGuardWithReadHookForTest(afterRead: () => void): Promise<Record<string, unknown>>;
      };
      const imported = await loader.loadAgngGuardWithReadHookForTest(() => {
        writeFileSync(guardPath, "throw new Error('swapped guard');\n", { mode: 0o600 });
        writeFileSync(corePath, "throw new Error('swapped core');\n", { mode: 0o600 });
      });
      expect(imported.sanitizeNetlifyDeployConfig).toBeTypeOf("function");

      writeFileSync(guardPath, guardBytes, { mode: 0o600 });
      writeFileSync(corePath, coreBytes, { mode: 0o600 });
      process.env.AGNG_NETLIFY_GUARD_CORE_MODULE_SHA256 = "0".repeat(64);
      const driftLoader = (await import(
        `${pathToFileURL(loaderPath).href}?drift=${String(Date.now())}`
      )) as typeof loader;
      await expect(driftLoader.loadAgngGuardWithReadHookForTest(() => undefined)).rejects.toThrow(
        "guard-core-module-content-invalid",
      );
    } finally {
      for (const name of environmentNames) {
        const value = previous[name];
        if (value === undefined) delete process.env[name];
        else Reflect.set(process.env, name, value);
      }
      rmSync(fixtureRoot, { force: true, recursive: true });
    }
  });

  it("detects a same-size in-place rewrite in the runner stable-read mirror", () => {
    const directory = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-stable-read-")));
    const path = resolve(directory, "evidence.json");
    try {
      writeFileSync(path, "first", { mode: 0o600 });
      expect(() =>
        readStableBoundFileForTest(path, () => {
          writeFileSync(path, "other", { mode: 0o600 });
        }),
      ).toThrow("changed while it was read");
    } finally {
      rmSync(directory, { force: true, recursive: true });
    }
  });

  it("contains a failed deploy once and retries a failed cancellation without hiding either error", async () => {
    const guardPath = resolve(
      repositoryRoot,
      "node_modules/netlify-cli/dist/utils/deploy/agng-guard.js",
    );
    const { containDeployFailure } = (await import(pathToFileURL(guardPath).href)) as {
      containDeployFailure: (input: {
        cancel: () => Promise<unknown>;
        deployId?: string;
        error: Error;
      }) => Promise<Error>;
    };
    const original = new Error("provider-write-failed");
    let successfulCancellationCount = 0;
    const containedId = "a".repeat(24);
    await expect(
      containDeployFailure({
        cancel: async () => {
          successfulCancellationCount += 1;
        },
        deployId: containedId,
        error: original,
      }),
    ).resolves.toBe(original);
    await expect(
      containDeployFailure({
        cancel: async () => {
          successfulCancellationCount += 1;
        },
        deployId: containedId,
        error: original,
      }),
    ).resolves.toBe(original);
    expect(successfulCancellationCount).toBe(1);

    const retryId = "b".repeat(24);
    const cancellationFailure = new Error("cancel-request-failed");
    let retryCount = 0;
    const firstAttempt = containDeployFailure({
      cancel: async () => {
        retryCount += 1;
        throw cancellationFailure;
      },
      deployId: retryId,
      error: original,
    });
    await expect(firstAttempt).rejects.toMatchObject({
      errors: [original, cancellationFailure],
      message: "agng-netlify-deploy-guard:deploy-failure-cancellation-failed",
    });
    await expect(
      containDeployFailure({
        cancel: async () => {
          retryCount += 1;
        },
        deployId: retryId,
        error: original,
      }),
    ).resolves.toBe(original);
    expect(retryCount).toBe(2);

    let undefinedIdCancellationCount = 0;
    await expect(
      containDeployFailure({
        cancel: async () => {
          undefinedIdCancellationCount += 1;
        },
        error: original,
      }),
    ).resolves.toBe(original);
    expect(undefinedIdCancellationCount).toBe(0);
    await expect(
      containDeployFailure({ cancel: async () => {}, deployId: "invalid", error: original }),
    ).rejects.toThrow("deploy-failure-id-invalid");
  });

  it("rejects deployable source maps, local paths, owner capabilities, and secret shapes", () => {
    expect(() => assertSafeArtifactPath("apps/cloud-web/.next/static/chunk.js.map")).toThrow(
      "Source maps are forbidden",
    );
    expect(() => assertSafeArtifactPath("packages/cloud-db/migrations/0001.sql")).toThrow(
      "Forbidden deployment artifact path",
    );
    for (const packageName of [
      "ai",
      "db",
      "document-processing",
      "dropbox",
      "regex-ontology",
      "retrieval",
    ]) {
      expect(() => assertSafeArtifactPath(`packages/${packageName}/src/index.ts`)).toThrow(
        "Forbidden deployment artifact path",
      );
    }
    expect(() => assertSafeArtifactPath("../migrations/0001.sql")).toThrow(
      "Forbidden deployment artifact path",
    );
    expect(() => assertSafeArtifactPath("/absolute/runtime.mjs")).toThrow(
      "Forbidden deployment artifact path",
    );
    expect(() =>
      assertSafeArtifactBytes("chunk.js", Buffer.from('const p = "/Users/example/private";')),
    ).toThrow("Forbidden deployment content");
    for (const marker of [
      "apps/web/",
      "apps/worker/",
      "packages/ai/",
      "packages/db/",
      "packages/document-processing/",
      "packages/dropbox/",
      "packages/regex-ontology/",
      "packages/retrieval/",
      "@agng/ai",
      "@agng/db",
      "@agng/document-processing",
      "@agng/dropbox",
      "@agng/regex-ontology",
      "@agng/retrieval",
      "agng-seed-corpus-terminology-v1",
      "Corpus-17",
    ]) {
      expect(() => assertSafeArtifactBytes("chunk.js", Buffer.from(marker))).toThrow(
        "Forbidden deployment content",
      );
    }
    expect(() =>
      assertSafeArtifactBytes(
        "server.mjs",
        Buffer.from("const key = 'sb_secret_1234567890abcdef';"),
      ),
    ).toThrow("secret-shaped value");
    expect(() => assertSafeArtifactBytes("safe.mjs", Buffer.from("member gateway"))).not.toThrow();
  });

  it("literalizes every active Info-ZIP selector character in one pass", () => {
    expect(literalInfoZipMemberSelector("routes/[id]/literal*?-x.js")).toBe(
      "routes/[[]id]/literal[*][?][-]x.js",
    );
    expect(literalInfoZipMemberSelector("-x")).toBe("[-]x");
  });

  it("scans literal bracket, wildcard, question-mark, and leading-hyphen ZIP members exactly", () => {
    expect(() =>
      scanZipFixture([
        { content: "../target", mode: 0o120777, name: "routes/[id]/link" },
        { content: "../../../escape", name: "routes/i/link" },
        { content: "safe", name: "routes/target/file.js" },
        { content: "owner@agng.", name: "literal*.mjs" },
        { content: "local", name: "literal-decoy.mjs" },
        { content: "Corpus-", name: "literal?.cjs" },
        { content: "17", name: "literalx.cjs" },
        { content: "safe", name: "-x" },
      ]),
    ).not.toThrow();
  });

  it.each([
    {
      entries: [
        { content: "first", name: "index.mjs" },
        { content: "second", name: "index.mjs" },
      ],
      kind: "exact",
    },
    {
      entries: [
        { content: "first", name: "Index.mjs" },
        { content: "second", name: "index.mjs" },
      ],
      kind: "case",
    },
    {
      entries: [
        { content: "first", name: "\uff2cink.mjs" },
        { content: "second", name: "\u2112ink.mjs" },
      ],
      kind: "NFKC",
    },
    {
      entries: [
        { content: "file", name: "foo" },
        { mode: 0o040755, name: "foo/" },
      ],
      kind: "file-directory",
    },
  ])("rejects $kind ZIP member-name collisions", ({ entries }) => {
    expect(() => scanZipFixture(entries)).toThrow("contains colliding member names");
  });

  it.each([
    "../escape.mjs",
    "/absolute.mjs",
    "safe\\alias.mjs",
    "safe/./alias.mjs",
    "safe//alias.mjs",
  ])("rejects unsafe ZIP member path %s before extraction", (name) => {
    expect(() => scanZipFixture([{ content: "safe", name }])).toThrow(
      "Forbidden deployment artifact path",
    );
  });

  it("pairs ZIP modes by archive order when one member name suffixes another", () => {
    expect(() =>
      scanZipFixture([
        { content: "safe", name: "a x" },
        { content: "../../escape", mode: 0o120777, name: "x" },
      ]),
    ).toThrow("Escaping Function archive link");
  });

  it("allows only byte-pinned Next local-path files at their pinned package paths", () => {
    const cloudRequire = createRequire(resolve(repositoryRoot, "apps/cloud-web/package.json"));
    const nextRoot = dirname(realpathSync(cloudRequire.resolve("next/package.json")));
    const pinnedFiles = [
      resolve(nextRoot, "dist/server/patch-error-inspect.js"),
      resolve(nextRoot, "dist/compiled/babel-packages/packages-bundle.js"),
      resolve(nextRoot, "dist/next-devtools/server/launch-editor.js"),
    ];

    for (const path of pinnedFiles) {
      const bytes = readFileSync(path);
      const repositoryPath = path.slice(repositoryRoot.length + 1).replaceAll("\\", "/");
      expect(() =>
        assertSafeArtifactBytes(`member-handler.zip:${repositoryPath}`, bytes),
      ).not.toThrow();
      expect(() =>
        assertSafeArtifactBytes(`member-handler.zip:wrong/${repositoryPath}`, bytes),
      ).toThrow("Forbidden deployment content");
      const modified = Buffer.from(bytes);
      modified.set([modified.at(0)! ^ 1], 0);
      expect(() =>
        assertSafeArtifactBytes(`member-handler.zip:${repositoryPath}`, modified),
      ).toThrow("Forbidden deployment content");
    }

    const launchEditorPath = pinnedFiles[2]!;
    const launchEditorBytes = readFileSync(launchEditorPath);
    const pinnedPath = launchEditorPath.slice(repositoryRoot.length + 1).replaceAll("\\", "/");
    expect(launchEditorBytes.byteLength).toBe(25_463);
    expect(sha256(launchEditorBytes)).toBe(
      "decb77c9fb0b872deebac6f5ccc86c4f3d98ef466cfbf97f33be15b5cee08802",
    );
    expect(() =>
      assertSafeArtifactBytes(
        `member-handler.zip:${pinnedPath}`,
        Buffer.concat([launchEditorBytes, Buffer.from("\n")]),
      ),
    ).toThrow("Forbidden deployment content");
  });

  it("rejects Darwin native paths and native executable magic independently of the guard", () => {
    for (const path of [
      "node_modules/@img/sharp-darwin-arm64/lib/sharp.node",
      "node_modules/@img+sharp-libvips-darwin-arm64/lib/libvips.dylib",
      "node_modules/library.so.1",
    ]) {
      expect(() => assertSafeArtifactPath(path)).toThrow(
        "Serverless native deployment path is forbidden",
      );
    }
    for (const magic of ["7f454c46", "cafebabe", "feedfacf"]) {
      expect(() =>
        assertSafeArtifactBytes("opaque.bin", Buffer.from(`${magic}0000`, "hex")),
      ).toThrow("Serverless native deployment content is forbidden");
    }
  });

  it("excludes only checked member Function staging while rejecting upload-root symlinks", () => {
    const fixtureRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-netlify-output-")));
    try {
      const packageOutput = resolve(fixtureRoot, ".netlify");
      const functionsRoot = resolve(packageOutput, "functions");
      const stagingRoot = resolve(packageOutput, "functions-internal");
      const handlerRoot = resolve(stagingRoot, "___netlify-server-handler");
      mkdirSync(functionsRoot, { recursive: true });
      mkdirSync(handlerRoot, { recursive: true });
      writeFileSync(resolve(functionsRoot, "member-gateway.zip"), "checked archive");
      writeFileSync(resolve(handlerRoot, "dependency.js"), "export default true;");
      symlinkSync("dependency.js", resolve(handlerRoot, "dependency-link.js"));

      expect(
        netlifyOutputFiles(packageOutput, "member").map((path) =>
          relative(packageOutput, path).split("/").join("/"),
        ),
      ).toEqual(["functions/member-gateway.zip"]);

      for (const rootName of ["functions", "static", "deploy", "plugins"]) {
        const scannedRoot = resolve(packageOutput, rootName);
        mkdirSync(scannedRoot, { recursive: true });
        writeFileSync(resolve(scannedRoot, "checked-artifact"), "checked bytes");
        const uploadLink = resolve(scannedRoot, "linked-artifact");
        symlinkSync("checked-artifact", uploadLink);
        expect(() => netlifyOutputFiles(packageOutput, "member")).toThrow(
          "Deployment artifacts must not contain symlinks.",
        );
        rmSync(uploadLink);
      }

      mkdirSync(resolve(stagingRoot, "unexpected-handler"));
      expect(() => netlifyOutputFiles(packageOutput, "member")).toThrow(
        "The member internal Function staging layout is invalid.",
      );
      rmSync(resolve(stagingRoot, "unexpected-handler"), { recursive: true });

      expect(() => netlifyOutputFiles(packageOutput, "device")).toThrow(
        "Only the member unit may contain internal Function staging output.",
      );

      rmSync(stagingRoot, { recursive: true });
      const linkedStagingTarget = resolve(fixtureRoot, "linked-staging-target");
      mkdirSync(resolve(linkedStagingTarget, "___netlify-server-handler"), { recursive: true });
      symlinkSync(relative(packageOutput, linkedStagingTarget), stagingRoot);
      expect(() => netlifyOutputFiles(packageOutput, "member")).toThrow(
        "The member internal Function staging root is invalid.",
      );
    } finally {
      rmSync(fixtureRoot, { force: true, recursive: true });
    }
  });

  it("keeps cloud database administration and migration assets outside runtime package archives", () => {
    const cloudDatabasePackage = JSON.parse(
      readFileSync(resolve(repositoryRoot, "packages/cloud-db/package.json"), "utf8"),
    ) as { exports: Record<string, string>; files: string[] };
    expect(cloudDatabasePackage.exports["./runtime"]).toBe("./src/runtime.ts");
    expect(cloudDatabasePackage.exports["./connection-contract"]).toBe(
      "./src/connection-contract.ts",
    );
    expect(cloudDatabasePackage.files).not.toContain("migrations");
    expect(cloudDatabasePackage.files).not.toContain("tests");

    for (const file of [
      "member-production-runtime.ts",
      "device-production-runtime.ts",
      "retention-production-runtime.ts",
      "deletion-maintenance-production-runtime.ts",
      "storage-maintenance-production-runtime.ts",
      "owner-export-production-runtime.ts",
    ]) {
      expect(
        readFileSync(resolve(repositoryRoot, "apps/cloud-web/lib/server", file), "utf8"),
      ).not.toContain('from "@agng/cloud-db"');
    }
  });

  it("sanitizes local owner secrets before invoking a site-explicit CLI process", () => {
    const guard = {
      commit: "a".repeat(40),
      evidenceBasePath: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
      guardCoreModulePath: `${repositoryRoot}/apps/cloud-web/scripts/netlify-safe-baseline-core.mjs`,
      guardCoreModuleSha256: "c".repeat(64),
      guardModulePath: `${repositoryRoot}/apps/cloud-web/netlify/artifact-guard/index.js`,
      guardModuleSha256: "b".repeat(64),
      invocationId: "11111111-1111-4111-8111-111111111111",
      nonce: "fresh-nonce-value-that-is-never-printed",
      unitId: "member",
    } as const;
    const environment = createNetlifyChildEnvironment(
      {
        PATH: "/safe/bin",
        HOME: "/safe/home",
        NETLIFY_AUTH_TOKEN: "test-token-not-printed",
        NETLIFY_SITE_ID: "ambient-site-must-not-win",
        SITE_ID: "ambient-site-must-not-win",
        OPENAI_API_KEY: "owner-secret",
        DROPBOX_APP_SECRET: "owner-secret",
        DATABASE_URL: "owner-secret",
        NETLIFY_API_URL: "https://alternate-provider.invalid",
        NETLIFY_DEPLOY_SOURCE: "ambient-source",
      },
      SITE_IDS.member,
      guard,
    );

    expect(environment).toEqual({
      HOME: "/safe/home",
      NETLIFY_AUTH_TOKEN: "test-token-not-printed",
      NODE_ENV: "production",
      PATH: "/safe/bin",
      CONTEXT: "production",
      NETLIFY_SITE_ID: SITE_IDS.member,
      NETLIFY_TELEMETRY_DISABLED: "1",
      AGNG_ARTIFACT_GUARD_COMMIT: guard.commit,
      AGNG_ARTIFACT_GUARD_EVIDENCE_BASE_PATH: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
      AGNG_ARTIFACT_GUARD_INVOCATION_ID: guard.invocationId,
      AGNG_NETLIFY_GUARD_CORE_MODULE: guard.guardCoreModulePath,
      AGNG_NETLIFY_GUARD_CORE_MODULE_SHA256: guard.guardCoreModuleSha256,
      AGNG_NETLIFY_GUARD_MODULE: guard.guardModulePath,
      AGNG_NETLIFY_GUARD_MODULE_SHA256: guard.guardModuleSha256,
      AGNG_NETLIFY_GUARD_NONCE: guard.nonce,
      AGNG_NETLIFY_GUARD_UNIT: guard.unitId,
    });
    expect(environment).not.toHaveProperty("SITE_ID");
    expect(environment).not.toHaveProperty("OPENAI_API_KEY");
    expect(environment).not.toHaveProperty("DROPBOX_APP_SECRET");
    expect(environment).not.toHaveProperty("DATABASE_URL");
    expect(environment).not.toHaveProperty("NETLIFY_API_URL");
    expect(environment).not.toHaveProperty("NETLIFY_DEPLOY_SOURCE");
  });

  it("disables automatic Next detection only for guarded function-only units", () => {
    for (const unitId of DEPLOY_ORDER) {
      const guard = {
        commit: "a".repeat(40),
        evidenceBasePath: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
        guardCoreModulePath: `${repositoryRoot}/apps/cloud-web/scripts/netlify-safe-baseline-core.mjs`,
        guardCoreModuleSha256: "c".repeat(64),
        guardModulePath: `${repositoryRoot}/apps/cloud-web/netlify/artifact-guard/index.js`,
        guardModuleSha256: "b".repeat(64),
        invocationId: "11111111-1111-4111-8111-111111111111",
        nonce: "fresh-nonce-value-that-is-never-printed",
        unitId,
      } as const;
      const environment = createNetlifyChildEnvironment(
        { NETLIFY_NEXT_PLUGIN_SKIP: "false" },
        SITE_IDS[unitId],
        guard,
      );

      if (unitId === "member") {
        expect(environment).not.toHaveProperty("NETLIFY_NEXT_PLUGIN_SKIP");
      } else {
        expect(environment.NETLIFY_NEXT_PLUGIN_SKIP).toBe("true");
      }
    }

    expect(
      createNetlifyChildEnvironment({ NETLIFY_NEXT_PLUGIN_SKIP: "false" }, SITE_IDS.device),
    ).not.toHaveProperty("NETLIFY_NEXT_PLUGIN_SKIP");
  });

  it("creates fresh hex-bound guard identities for each local CLI process", () => {
    const integrity = {
      guardCoreModulePath: `${repositoryRoot}/apps/cloud-web/scripts/netlify-safe-baseline-core.mjs`,
      guardCoreModuleSha256: "c".repeat(64),
      guardModulePath: `${repositoryRoot}/apps/cloud-web/netlify/artifact-guard/index.js`,
      guardModuleSha256: "b".repeat(64),
    };
    const first = createNetlifyGuardInvocation("a".repeat(40), "device", integrity);
    const second = createNetlifyGuardInvocation("a".repeat(40), "device", integrity);

    expect(first.nonce).toMatch(/^[0-9a-f]{64}$/u);
    expect(first.invocationId).toMatch(/^[0-9a-f-]{36}$/u);
    expect(second.nonce).not.toBe(first.nonce);
    expect(second.invocationId).not.toBe(first.invocationId);
    expect(first.evidenceBasePath).toBe(FIXED_ARTIFACT_EVIDENCE_BASE_PATH);
  });

  it("binds deploy JSON to the exact site, production origin, and 24-hex deploy ID", () => {
    const deployment = loadDeployment(writeTargets(validTargets()));
    const command = buildNetlifyDeployCommands(deployment)[0]!;
    const deployId = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const productionUrl = PRODUCTION_URLS[command.unitId];
    const productionHost = new URL(productionUrl).hostname;
    const candidate = {
      site_id: command.siteId,
      deploy_id: deployId,
      url: productionUrl,
      deploy_url: `https://${deployId}--${productionHost}`,
    };

    expect(parseSafeDeployResult(command, candidate)).toMatchObject({
      siteId: command.siteId,
      deployId,
      productionOrigin: productionUrl,
    });
    const draftCandidate = {
      deploy_id: candidate.deploy_id,
      deploy_url: candidate.deploy_url,
      site_id: candidate.site_id,
    };
    const draftCommand = {
      ...command,
      args: command.args.filter((argument) => argument !== "--prod"),
    };
    expect(parseSafeDeployResult(draftCommand, draftCandidate)).toMatchObject({
      siteId: command.siteId,
      deployId,
      productionOrigin: productionUrl,
    });
    expect(() => parseSafeDeployResult(command, draftCandidate)).toThrow("Missing production URL");
    expect(() =>
      parseSafeDeployResult(draftCommand, {
        ...draftCandidate,
        url: PRODUCTION_URLS.member,
      }),
    ).toThrow("Production origin mismatch");
    expect(() =>
      parseSafeDeployResult(command, { ...candidate, url: PRODUCTION_URLS.member }),
    ).toThrow("Production origin mismatch");
    expect(() =>
      parseSafeDeployResult(command, {
        ...candidate,
        deploy_url: `https://${deployId}--unrelated.netlify.app`,
      }),
    ).toThrow("Deploy origin mismatch");
    expect(() =>
      parseSafeDeployResult(command, { ...candidate, site_id: SITE_IDS.member }),
    ).toThrow("Site/deploy identity mismatch");
    expect(() =>
      parseSafeDeployResult(command, {
        ...candidate,
        deploy_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      }),
    ).toThrow("Site/deploy identity mismatch");
  });

  it("classifies deploy failures without returning raw provider output", () => {
    const secret = "provider-secret-must-never-escape";
    expect(
      classifyNetlifyDeployFailure([
        Buffer.from(`prefix ${secret} Project not `),
        Buffer.from("found; suffix"),
      ]),
    ).toBe("project-not-found");
    expect(classifyNetlifyDeployFailure([Buffer.from(`opaque ${secret}`)])).toBe("unclassified");
    expect(classifyNetlifyDeployFailure([Buffer.from("agng-netlify-deploy-guard:drift")])).toBe(
      "guard-rejected",
    );
    expect(
      classifyNetlifyDeployFailure([
        Buffer.from("ArtifactGuardError: live-proxy-control-authority-raw-headers-invalid"),
      ]),
    ).toBe("live-proxy-control-authority-raw-headers-invalid");
    const opaque = "opaque-value-never-escape";
    const fingerprintBytes = [
      Buffer.from(`opaque ${opaque} unknown deploy `),
      Buffer.from("config error"),
    ];
    const fingerprint = fingerprintNetlifyDeployFailure(fingerprintBytes);
    expect(fingerprint).toMatchObject({
      bytes: fingerprintBytes.reduce((sum, value) => sum + value.byteLength, 0),
      category: "unclassified",
      signals: ["config", "deploy", "error"],
    });
    expect(fingerprint.sha256).toMatch(/^[0-9a-f]{64}$/u);
    expect(JSON.stringify(fingerprint)).not.toContain(opaque);
  });

  it("projects every safe-baseline restore readback and restores in reverse order", async () => {
    const deployment = loadDeployment(writeTargets(validTargets()));
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, `${"a".repeat(23)}${index + 1}`]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const successorDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, `${"b".repeat(23)}${index + 1}`]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const published = new Map(DEPLOY_ORDER.map((unitId) => [unitId, successorDeployIds[unitId]]));
    const restoreOrder: string[] = [];
    const unitForSite = (siteId: string) => {
      const entry = DEPLOY_ORDER.find(
        (unitId) => deployment.targets.targets[unitId].siteId === siteId,
      );
      if (!entry) throw new Error("unknown fixture site");
      return entry;
    };
    const provider = {
      async getSiteDeploy({ deployId, siteId }: { deployId: string; siteId: string }) {
        return { id: deployId, site_id: siteId, state: "ready" };
      },
      async getSite({ siteId }: { siteId: string }) {
        const unitId = unitForSite(siteId);
        return {
          id: siteId,
          name: `agng-preview-${unitId}`,
          account_id: "000000000000000000000000",
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          ssl_url: PRODUCTION_URLS[unitId],
          published_deploy: { id: published.get(unitId), state: "ready" },
        };
      },
      async restoreSiteDeploy({ deployId, siteId }: { deployId: string; siteId: string }) {
        const unitId = unitForSite(siteId);
        restoreOrder.push(unitId);
        published.set(unitId, deployId);
        return { id: deployId, site_id: siteId, state: "ready" };
      },
    };

    const restored = await executeSafeBaselineRestore(
      deployment,
      baselineDeployIds,
      successorDeployIds,
      provider,
    );

    expect(restoreOrder).toEqual(ROLLBACK_ORDER);
    expect(restored).toEqual(
      ROLLBACK_ORDER.map((unitId) => ({
        restoredDeployId: baselineDeployIds[unitId],
        unitId,
      })),
    );
  });

  it("keeps a concurrent restore reconciler strictly read-only", async () => {
    const evidenceRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-restore-race-")));
    chmodSync(evidenceRoot, 0o700);
    const commit = "a".repeat(40);
    const deployment = {
      repositoryRoot,
      targetInventorySha256: TARGET_INVENTORY_SHA256,
      productionOrigins: Object.fromEntries(
        DEPLOY_ORDER.map((unitId) => [unitId, SITE_CONTRACT[unitId].origin]),
      ),
      targets: {
        targets: Object.fromEntries(
          DEPLOY_ORDER.map((unitId) => [
            unitId,
            {
              siteId: SITE_CONTRACT[unitId].id,
              productionUrl: SITE_CONTRACT[unitId].origin,
              environmentNames: ["FIXTURE"],
            },
          ]),
        ),
      },
    } as unknown as ValidatedDeployment;
    const rehearsed = rehearseSafeBaseline(repositoryRoot);
    const release = createSafeBaselineReleaseIdentity({
      commit,
      targetInventorySha256: TARGET_INVENTORY_SHA256,
      safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
      safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
      sites: DEPLOY_ORDER.map((unitId) => ({
        unitId,
        siteId: SITE_CONTRACT[unitId].id,
        productionOrigin: SITE_CONTRACT[unitId].origin,
      })),
    });
    const containment = createSafeBaselineContainmentEvidence({
      deployFunctionsSha256: "1".repeat(64),
      currentFunctionsSha256: "2".repeat(64),
      siteFilesSha256: "3".repeat(64),
      stableHttpSha256: "4".repeat(64),
      atomicHttpSha256: "5".repeat(64),
      identitySettingsSha256: "6".repeat(64),
    });
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, String(index + 1).repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const successorDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, "abcdef"[index]!.repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const completeDeployRole = (role: "baseline" | "successor"): void => {
      ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role });
      for (const unitId of DEPLOY_ORDER) {
        const begun = beginSafeBaselineStep({ evidenceRoot, release, role, unitId });
        const deployId =
          role === "baseline" ? baselineDeployIds[unitId] : successorDeployIds[unitId];
        identifySafeBaselineDeploy({ evidenceRoot, release, role, unitId, deployId });
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role,
          unitId,
          providerEvidence: {
            deployId,
            siteId: SITE_CONTRACT[unitId].id,
            state: "ready",
            title: begun.step.attemptTitle,
            containment,
          },
        });
      }
    };

    try {
      completeDeployRole("baseline");
      completeDeployRole("successor");
      ensureSafeBaselineRoleCheckpoint({
        evidenceRoot,
        release,
        role: "restore",
        baselineDeployIds,
        successorDeployIds,
      });
      // This models the first contender having durably claimed the provider mutation before a
      // second contender enters executeSafeBaselineRestore.
      beginSafeBaselineStep({ evidenceRoot, release, role: "restore", unitId: "member" });
      const published = new Map(DEPLOY_ORDER.map((unitId) => [unitId, successorDeployIds[unitId]]));
      let restoreCalls = 0;
      const provider = {
        async getSiteDeploy({ deployId, siteId }: { deployId: string; siteId: string }) {
          return { id: deployId, site_id: siteId, state: "ready" };
        },
        async getSite({ siteId }: { siteId: string }) {
          const unitId = DEPLOY_ORDER.find((candidate) => SITE_CONTRACT[candidate].id === siteId)!;
          return {
            id: siteId,
            name: SITE_CONTRACT[unitId].name,
            account_id: "000000000000000000000000",
            account_slug: "de0la0cruz",
            functions_region: "us-east-2",
            ssl_url: SITE_CONTRACT[unitId].origin,
            published_deploy: { id: published.get(unitId), state: "ready" },
          };
        },
        async restoreSiteDeploy({ deployId, siteId }: { deployId: string; siteId: string }) {
          restoreCalls += 1;
          return { id: deployId, site_id: siteId, state: "ready" };
        },
      };

      await expect(
        executeSafeBaselineRestore(deployment, baselineDeployIds, successorDeployIds, provider, {
          evidenceRoot,
          release,
        }),
      ).rejects.toThrow("restore reconciliation did not observe the baseline deploy");
      expect(restoreCalls).toBe(0);
    } finally {
      rmSync(evidenceRoot, { force: true, recursive: true });
    }
  });

  it("replaces safe-baseline provider failures with a status-only error", async () => {
    const deployment = loadDeployment(writeTargets(validTargets()));
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, `${"a".repeat(23)}${index + 1}`]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const successorDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, `${"b".repeat(23)}${index + 1}`]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const secretMessage = "postgresql://credential-shaped-provider-body";
    const provider = {
      async getSiteDeploy() {
        throw Object.assign(new Error(secretMessage), { status: 503 });
      },
      async getSite() {
        throw new Error("unreachable");
      },
      async restoreSiteDeploy() {
        throw new Error("unreachable");
      },
    };

    let error: unknown;
    try {
      await executeSafeBaselineRestore(deployment, baselineDeployIds, successorDeployIds, provider);
    } catch (candidate) {
      error = candidate;
    }
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe("provider-read-netlify-deploy-failed-503");
    expect((error as Error).message).not.toContain(secretMessage);
    expect((error as Error).cause).toBeUndefined();
  });

  it("binds v4 member pre-upload evidence to skew configuration, post-build evidence, and ZIP", () => {
    const fixture = makeAuthoritativeEvidenceFixture("member");
    try {
      expect(PREUPLOAD_EVIDENCE_SCHEMA_VERSION).toBe("agng-netlify-preupload-evidence-v4");
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).not.toThrow();

      fixture.preuploadEvidence.payload.postBuild.evidenceSha256 = "1".repeat(64);
      fixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).toThrow("member post-build evidence hash mismatch");
    } finally {
      fixture.cleanup();
    }
  });

  it("requires the sanitized Function bundle-input attestation in authoritative evidence", () => {
    const alteredDigest = makeAuthoritativeEvidenceFixture("device");
    try {
      const manifest = JSON.parse(readFileSync(alteredDigest.functionManifestPath, "utf8")) as {
        functions: Array<{ agngBundleInputsSha256: string }>;
      };
      manifest.functions[0]!.agngBundleInputsSha256 = "1".repeat(64);
      writeFileSync(alteredDigest.functionManifestPath, `${JSON.stringify(manifest)}\n`, {
        mode: 0o600,
      });
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          alteredDigest.fixtureRoot,
          alteredDigest.result,
          alteredDigest.invocation,
        ),
      ).toThrow("post-build bundle-input attestation mismatch");
    } finally {
      alteredDigest.cleanup();
    }

    const rawPaths = makeAuthoritativeEvidenceFixture("device");
    try {
      const manifest = JSON.parse(readFileSync(rawPaths.functionManifestPath, "utf8")) as {
        functions: Array<Record<string, unknown>>;
      };
      manifest.functions[0]!.agngBundleInputs = ["apps/worker/consumer.ts"];
      writeFileSync(rawPaths.functionManifestPath, `${JSON.stringify(manifest)}\n`, {
        mode: 0o600,
      });
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          rawPaths.fixtureRoot,
          rawPaths.result,
          rawPaths.invocation,
        ),
      ).toThrow("retained raw or unknown bundle-input authority");
    } finally {
      rawPaths.cleanup();
    }
  });

  it("binds the literal Function manifest and raw control files to post-build evidence", () => {
    const manifestFixture = makeAuthoritativeEvidenceFixture("device");
    try {
      const manifest = JSON.parse(readFileSync(manifestFixture.functionManifestPath, "utf8")) as {
        timestamp: number;
      };
      manifest.timestamp += 1;
      writeFileSync(manifestFixture.functionManifestPath, `${JSON.stringify(manifest)}\n`, {
        mode: 0o600,
      });
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          manifestFixture.fixtureRoot,
          manifestFixture.result,
          manifestFixture.invocation,
        ),
      ).toThrow("post-build Function manifest evidence mismatch");
    } finally {
      manifestFixture.cleanup();
    }

    for (const name of ["_headers", "_redirects"]) {
      const controlFixture = makeAuthoritativeEvidenceFixture("device");
      try {
        const path = resolve(
          controlFixture.fixtureRoot,
          controlFixture.postBuildEvidence.artifactRootPaths.publish,
          name,
        );
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, "safe post-build substitution\n");
        expect(() =>
          verifyAuthoritativePreuploadEvidence(
            controlFixture.fixtureRoot,
            controlFixture.result,
            controlFixture.invocation,
          ),
        ).toThrow("post-build raw control-file binding mismatch");
      } finally {
        controlFixture.cleanup();
      }
    }

    for (const configPath of [
      "netlify.device.toml",
      "apps/cloud-web/netlify/sites/device/netlify.toml",
    ]) {
      const configFixture = makeAuthoritativeEvidenceFixture("device");
      try {
        writeFileSync(
          resolve(configFixture.fixtureRoot, configPath),
          '[build]\n\n[[headers]]\nfor = "/changed"\n[headers.values]\nX-Changed = "1"\n',
          { mode: 0o600 },
        );
        expect(() =>
          verifyAuthoritativePreuploadEvidence(
            configFixture.fixtureRoot,
            configFixture.result,
            configFixture.invocation,
          ),
        ).toThrow("post-build config-file binding mismatch");
      } finally {
        configFixture.cleanup();
      }
    }
  });

  it("rejects missing or altered member deploy-config upload authority", () => {
    const alteredBinding = makeAuthoritativeEvidenceFixture("member");
    try {
      const deployConfig = alteredBinding.preuploadEvidence.payload.postBuild.memberDeployConfig;
      if (deployConfig === null) throw new Error("Missing member deploy-config fixture.");
      deployConfig.files[0]!.sha256 = "1".repeat(64);
      alteredBinding.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          alteredBinding.fixtureRoot,
          alteredBinding.result,
          alteredBinding.invocation,
        ),
      ).toThrow("member post-build member binding mismatch");
    } finally {
      alteredBinding.cleanup();
    }

    const missingUpload = makeAuthoritativeEvidenceFixture("member");
    try {
      missingUpload.preuploadEvidence.payload.files =
        missingUpload.preuploadEvidence.payload.files.filter(
          ({ path }) => path !== MEMBER_DEPLOY_CONFIG_UPLOAD_PATH,
        );
      missingUpload.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          missingUpload.fixtureRoot,
          missingUpload.result,
          missingUpload.invocation,
        ),
      ).toThrow("member post-build member binding mismatch");
    } finally {
      missingUpload.cleanup();
    }
  });

  it("hashes the raw pre-upload payload ordering instead of Zod-normalized field order", () => {
    const fixture = makeAuthoritativeEvidenceFixture("member");
    try {
      const payload = fixture.preuploadEvidence.payload;
      fixture.preuploadEvidence.payload = {
        regionalBlobs: payload.regionalBlobs,
        postBuild: payload.postBuild,
        metadataSha256: payload.metadataSha256,
        functions: payload.functions,
        files: payload.files,
        config: payload.config,
      };
      fixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).not.toThrow();
    } finally {
      fixture.cleanup();
    }
  });

  it("rejects payload-hash and deployment-identity tampering", () => {
    const payloadFixture = makeAuthoritativeEvidenceFixture("member");
    try {
      payloadFixture.preuploadEvidence.payloadSha256 = "0".repeat(64);
      payloadFixture.writePreuploadEvidence(false);
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          payloadFixture.fixtureRoot,
          payloadFixture.result,
          payloadFixture.invocation,
        ),
      ).toThrow("pre-upload evidence identity mismatch");
    } finally {
      payloadFixture.cleanup();
    }

    const mutations = [
      (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
        fixture.preuploadEvidence.guardInvocationId = "different-invocation";
      },
      (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
        fixture.preuploadEvidence.providerDeployId = "dddddddddddddddddddddddd";
      },
      (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
        fixture.preuploadEvidence.siteId = SITE_IDS.device;
      },
      (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
        fixture.preuploadEvidence.commit = "b".repeat(40);
      },
      (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
        fixture.preuploadEvidence.guardNonceSha256 = "a".repeat(64);
      },
    ];
    for (const mutate of mutations) {
      const fixture = makeAuthoritativeEvidenceFixture("member");
      try {
        mutate(fixture);
        fixture.writePreuploadEvidence();
        expect(() =>
          verifyAuthoritativePreuploadEvidence(
            fixture.fixtureRoot,
            fixture.result,
            fixture.invocation,
          ),
        ).toThrow("pre-upload evidence identity mismatch");
      } finally {
        fixture.cleanup();
      }
    }
  });

  it("rejects artifact-set and member-binding rebinding", () => {
    const artifactFixture = makeAuthoritativeEvidenceFixture("member");
    try {
      artifactFixture.preuploadEvidence.payload.postBuild.artifactSetSha256 = "1".repeat(64);
      artifactFixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          artifactFixture.fixtureRoot,
          artifactFixture.result,
          artifactFixture.invocation,
        ),
      ).toThrow("post-build artifact set mismatch");
    } finally {
      artifactFixture.cleanup();
    }

    const memberFixture = makeAuthoritativeEvidenceFixture("member");
    try {
      const binding = memberFixture.preuploadEvidence.payload.postBuild.memberNextHandler;
      if (binding === null) throw new Error("Missing member binding fixture.");
      binding.bindingSha256 = "1".repeat(64);
      memberFixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          memberFixture.fixtureRoot,
          memberFixture.result,
          memberFixture.invocation,
        ),
      ).toThrow("post-build member binding mismatch");
    } finally {
      memberFixture.cleanup();
    }
  });

  it("rejects a member upload digest that differs from the post-build binding", () => {
    const fixture = makeAuthoritativeEvidenceFixture("member");
    try {
      fixture.preuploadEvidence.payload.functions[0]!.sha256 = "1".repeat(64);
      fixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).toThrow("member post-build Function upload binding mismatch");
    } finally {
      fixture.cleanup();
    }
  });

  it("rejects ordinary Function, static, and serialized-config upload substitution", () => {
    const mutations = [
      {
        expected: "post-build Function upload binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          fixture.preuploadEvidence.payload.functions[0]!.sha256 = "1".repeat(64);
        },
      },
      {
        expected: "post-build static upload binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          const upload = fixture.preuploadEvidence.payload.files.find(
            ({ path }) => path === "404.html",
          );
          if (upload === undefined) throw new Error("Missing static fixture upload.");
          upload.sha256 = "2".repeat(64);
        },
      },
      {
        expected: "serialized Netlify config upload binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          const upload = fixture.preuploadEvidence.payload.files.find(
            ({ path }) => path === "netlify.toml",
          );
          if (upload === undefined) throw new Error("Missing config fixture upload.");
          upload.sha256 = "3".repeat(64);
        },
      },
      {
        expected: "post-build upload-config binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          fixture.preuploadEvidence.payload.postBuild.uploadConfigSha256 = "4".repeat(64);
        },
      },
    ];
    for (const { expected, mutate } of mutations) {
      const fixture = makeAuthoritativeEvidenceFixture("device");
      try {
        mutate(fixture);
        fixture.writePreuploadEvidence();
        expect(() =>
          verifyAuthoritativePreuploadEvidence(
            fixture.fixtureRoot,
            fixture.result,
            fixture.invocation,
          ),
        ).toThrow(expected);
      } finally {
        fixture.cleanup();
      }
    }
  });

  it("rejects root rebinding, static relocation, raw-control exposure, and control-summary drift", () => {
    const mutations = [
      {
        expected: "post-build artifact-root binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          fixture.postBuildEvidence.artifactRootPaths.publish =
            "apps/cloud-web/netlify/sites/device/public";
          fixture.writePostBuildEvidence();
        },
      },
      {
        expected: "post-build static upload binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          const upload = fixture.preuploadEvidence.payload.files.find(
            ({ path }) => path === "404.html",
          );
          if (upload === undefined) throw new Error("Missing static fixture upload.");
          upload.path = "moved/404.html";
        },
      },
      {
        expected: "raw control file was exposed as a static upload",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          const upload = fixture.preuploadEvidence.payload.files.find(
            ({ path }) => path === "404.html",
          );
          if (upload === undefined) throw new Error("Missing static fixture upload.");
          upload.path = "nested/_headers";
        },
      },
      {
        expected: "pre-upload control-authority binding mismatch",
        mutate: (fixture: ReturnType<typeof makeAuthoritativeEvidenceFixture>) => {
          const rawControlFiles = fixture.preuploadEvidence.payload.postBuild.controlAuthority
            .rawControlFiles as { _headers: string | null };
          rawControlFiles._headers = "5".repeat(64);
        },
      },
    ];
    for (const { expected, mutate } of mutations) {
      const fixture = makeAuthoritativeEvidenceFixture("device");
      try {
        mutate(fixture);
        fixture.writePreuploadEvidence();
        expect(() =>
          verifyAuthoritativePreuploadEvidence(
            fixture.fixtureRoot,
            fixture.result,
            fixture.invocation,
          ),
        ).toThrow(expected);
      } finally {
        fixture.cleanup();
      }
    }
  });

  it("requires strict post-build payload fields and a mode-0600 source evidence file", () => {
    const extraFieldFixture = makeAuthoritativeEvidenceFixture("member");
    try {
      Object.assign(extraFieldFixture.preuploadEvidence.payload.postBuild, { unexpected: true });
      extraFieldFixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          extraFieldFixture.fixtureRoot,
          extraFieldFixture.result,
          extraFieldFixture.invocation,
        ),
      ).toThrow("pre-upload evidence is invalid");
    } finally {
      extraFieldFixture.cleanup();
    }

    const modeFixture = makeAuthoritativeEvidenceFixture("member");
    try {
      chmodSync(modeFixture.postBuildPath, 0o644);
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          modeFixture.fixtureRoot,
          modeFixture.result,
          modeFixture.invocation,
        ),
      ).toThrow("post-build evidence must be a mode-0600 regular file");
    } finally {
      modeFixture.cleanup();
    }
  });

  it("requires a null member binding for non-member deploy units", () => {
    const fixture = makeAuthoritativeEvidenceFixture("device");
    try {
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).not.toThrow();

      fixture.preuploadEvidence.payload.postBuild.memberNextHandler = {
        bindingSha256: "1".repeat(64),
        memberZipSha256: "2".repeat(64),
        policyVersion: "agng-member-sanitizer-v2",
        runtimeRoot: "/var/task",
      };
      fixture.writePreuploadEvidence();
      expect(() =>
        verifyAuthoritativePreuploadEvidence(
          fixture.fixtureRoot,
          fixture.result,
          fixture.invocation,
        ),
      ).toThrow("unexpected member Function binding");
    } finally {
      fixture.cleanup();
    }
  });

  it("requires all deploy attestations and supplies reverse rollback guidance", () => {
    const targetPath = writeTargets(validTargets());
    const targetDigest = fileSha256(targetPath);
    const evidencePath = FIXED_ARTIFACT_EVIDENCE_BASE_PATH;
    const targetArguments = [
      "--targets",
      targetPath,
      "--target-inventory-sha256",
      targetDigest,
    ] as const;
    const deploymentConfirmations = [
      "--confirm-environment-name-inventory",
      "--confirm-member-only-identity",
      "--confirm-stable-preview-production-channel",
    ] as const;
    expect(parseCliArguments(["--", "--help"])).toEqual({ action: "help" });
    for (const invocation of [
      ["preflight", "--targets", targetPath],
      ["rollback-plan", "--targets", targetPath],
      ["build-scan", "--targets", targetPath, "--evidence", evidencePath],
      ["deploy", "--targets", targetPath, "--evidence", evidencePath, ...deploymentConfirmations],
    ]) {
      expect(() => parseCliArguments(invocation)).toThrow("--target-inventory-sha256 is required");
    }
    expect(() => parseCliArguments(["deploy", ...targetArguments])).toThrow("requires --evidence");
    expect(
      parseCliArguments([
        "deploy",
        ...targetArguments,
        "--evidence",
        evidencePath,
        ...deploymentConfirmations,
      ]),
    ).toMatchObject({ authorizedExactRejectedInvocationDeletion: false });
    expect(() =>
      parseCliArguments([
        "preflight",
        ...targetArguments,
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        `device=${"e".repeat(24)}@11111111-1111-4111-8111-111111111111`,
      ]),
    ).toThrow("accepted only by contain-rejected-deploy");
    expect(
      parseCliArguments([
        "contain-rejected-deploy",
        ...targetArguments,
        "--evidence",
        evidencePath,
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        `device=${"e".repeat(24)}@11111111-1111-4111-8111-111111111111`,
      ]),
    ).toMatchObject({
      action: "contain-rejected-deploy",
      authorizedExactRejectedInvocationDeletion: true,
      rejectedContainment: {
        unitId: "device",
        deployId: "e".repeat(24),
        invocationId: "11111111-1111-4111-8111-111111111111",
      },
    });
    expect(() =>
      parseCliArguments([
        "contain-rejected-deploy",
        ...targetArguments,
        "--evidence",
        evidencePath,
      ]),
    ).toThrow(`requires ${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG}`);
    expect(() =>
      parseCliArguments([
        "contain-rejected-deploy",
        ...targetArguments,
        "--evidence",
        evidencePath,
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        `device=${"e".repeat(24)}@not-an-invocation`,
      ]),
    ).toThrow("Rejected-deploy containment binding is invalid");
    expect(() =>
      parseCliArguments(["build-scan", ...targetArguments, "--evidence", ".env"]),
    ).toThrow(`--evidence must be exactly ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}`);
    for (const invocation of [
      ["preflight", ...targetArguments],
      ["rollback-plan", ...targetArguments],
      ["build-scan", ...targetArguments, "--evidence", evidencePath],
      ["deploy", ...targetArguments, "--evidence", evidencePath, ...deploymentConfirmations],
    ]) {
      expect(parseCliArguments(invocation)).toMatchObject({
        action: invocation[0],
        targetsFile: targetPath,
        targetInventorySha256: targetDigest,
      });
    }
    for (const invalid of [
      "a".repeat(63),
      "a".repeat(65),
      "A".repeat(64),
      "g".repeat(64),
      ` ${"a".repeat(64)}`,
    ]) {
      expect(() =>
        parseCliArguments([
          "preflight",
          "--targets",
          targetPath,
          "--target-inventory-sha256",
          invalid,
        ]),
      ).toThrow("must be 64 lowercase hexadecimal characters");
    }
    expect(() =>
      parseCliArguments([
        "preflight",
        ...targetArguments,
        "--target-inventory-sha256",
        targetDigest,
      ]),
    ).toThrow("may be provided only once");
    expect(() =>
      parseCliArguments([
        "preflight",
        "--targets",
        targetPath,
        "--target-inventory-sha256",
        "--evidence",
      ]),
    ).toThrow("requires a digest");

    const deployment = loadDeployment(targetPath);
    const summary = formatPreflightSummary(deployment).join("\n");
    expect(summary).toContain("target inventory is name-only");
    expect(summary).toContain("no secret provider environment value is requested or read");
    expect(summary).toContain(`${PRODUCTION_URLS.member}/auth/callback`);
    expect(summary).not.toContain("test-token-not-printed");

    const rollback = formatRollbackPlan(deployment);
    expect(rollback.filter((line) => line.includes("netlify.app"))).toEqual(
      ROLLBACK_ORDER.map((unitId) => `${unitId}: ${PRODUCTION_URLS[unitId]}`),
    );
    const baselineDeployIds = Object.fromEntries(
      DEPLOY_ORDER.map((unitId, index) => [unitId, String(index + 1).repeat(24)]),
    ) as Record<(typeof DEPLOY_ORDER)[number], string>;
    const partialRollback = formatRollbackPlan(
      deployment,
      ["device", "deletion-storage"],
      baselineDeployIds,
    );
    expect(partialRollback.filter((line) => line.includes("netlify.app"))).toEqual([
      `deletion-storage: ${PRODUCTION_URLS["deletion-storage"]}; deploy ${baselineDeployIds["deletion-storage"]}`,
      `device: ${PRODUCTION_URLS.device}; deploy ${baselineDeployIds.device}`,
    ]);
    expect(() =>
      formatRollbackPlan(deployment, DEPLOY_ORDER, {
        ...baselineDeployIds,
        member: "not-a-deploy-id",
      }),
    ).toThrow("Rollback baseline deploy identity binding is invalid");
  });
});
