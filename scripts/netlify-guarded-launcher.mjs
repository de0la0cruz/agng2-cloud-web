#!/usr/bin/env node

/**
 * Fail-closed launcher for the one authorized four-site Netlify preview rollout.
 *
 * This module deliberately imports Node core modules only. It authenticates the
 * source, complete physical dependency tree, target inventory, CLI patch,
 * isolated authorization record, provider identities, and provider environment
 * metadata before placing the Netlify token in the deployment runner's child
 * environment. Errors contain stable codes and never provider bodies or secrets.
 */

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  readSync,
  realpathSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { platform, userInfo } from "node:os";
import { createRequire } from "node:module";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { StringDecoder } from "node:string_decoder";

import {
  SAFE_BASELINE_404_BYTES,
  SAFE_BASELINE_404_PATH,
  SAFE_BASELINE_404_SHA256,
  SAFE_BASELINE_VERSION,
  expectedSafeBaselineProviderProjection,
  validateVersionedSafeBaseline,
} from "./netlify-safe-baseline-core.mjs";
import {
  SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
  SAFE_BASELINE_RELEASE_DEPLOY_ORDER,
  createSafeBaselineReleaseIdentity,
  ensureSafeBaselineRoleCheckpoint,
  readSafeBaselineRoleCheckpoint,
} from "./netlify-safe-baseline-checkpoint.mjs";
import {
  ProviderReadbackError,
  readProjectedProviderResponse,
} from "./provider-response-projector.mjs";

export const GUARDED_LAUNCHER_SCHEMA = "agng-netlify-guarded-launcher-v1";
export const TARGET_INVENTORY_SHA256 =
  "c5417e22a046279eb7a9368e3ce29066e9361e23f368bf1b7041efc946af6dcd";
export const EXPECTED_DEPENDENCY_FOREST_SHA256 =
  "f8f33ac767fc8641643784a6886ec334a03fb1fce0fdb9b74c622b9d8ef91ab2";
export const DEPENDENCY_ROOT_PATHS = Object.freeze([
  "apps/cloud-bridge/node_modules",
  "apps/cloud-web/node_modules",
  "apps/web/node_modules",
  "apps/worker/node_modules",
  "node_modules",
  "packages/ai/node_modules",
  "packages/cloud-contracts/node_modules",
  "packages/cloud-db/node_modules",
  "packages/db/node_modules",
  "packages/document-processing/node_modules",
  "packages/dropbox/node_modules",
  "packages/regex-ontology/node_modules",
  "packages/retrieval/node_modules",
  "packages/shared/node_modules",
]);
export const EXPECTED_RELEASE_ROOT = "/private/tmp/agng-netlify-release";

const LAUNCHER_PATH = fileURLToPath(import.meta.url);
const REPOSITORY_ROOT = resolve(dirname(LAUNCHER_PATH), "../../..");
const EXPECTED_BRANCH = "codex/phase6b-hybrid-portal";
const EXPECTED_REMOTE_REF = `refs/remotes/origin/${EXPECTED_BRANCH}`;
const EXPECTED_LIVE_REF = `refs/heads/${EXPECTED_BRANCH}`;
const EXPECTED_ORIGIN = "https://github.com/de0la0cruz/agng-corpus-architect.git";
const EXPECTED_UID = 501;
const EXPECTED_USERNAME = "example-operator";
const EXPECTED_CONFIG_GID = 0;

const NODE_EXECUTABLE = "/private/tmp/agng-runtime/bin/node";
const COREPACK_HOME = "/private/tmp/agng-corepack";
const AUTH_HOME = "/private/tmp/agng-netlify-cli-home";
const RUNTIME_HOME = "/private/tmp/agng-netlify-runtime-home";
const KEYCHAIN_HOME = "/Users/example-operator";
const NETLIFY_CONFIG = "/private/tmp/agng-netlify-cli-home/Library/Preferences/netlify/config.json";
const TARGETS_FILE = "/private/tmp/agng-netlify-manual-targets.json";
const EVIDENCE_PATH = "apps/cloud-web/netlify/artifacts.local";
export const SAFE_RELEASE_EVIDENCE_PATH = "apps/cloud-web/netlify/safe-release.local";
export const SAFE_RELEASE_SEAL_SCHEMA = "agng-netlify-safe-release-seal-v1";
export const SAFE_RELEASE_SEAL_DIRECTORY = "sealed-releases-v1";
export const REJECTED_DEPLOY_RECEIPT_DIRECTORY = "rejected-deploy-receipts-v1";
export const REJECTED_DEPLOY_RECEIPT_SCHEMA = "agng-netlify-rejected-deploy-receipt-v1";
export const CORRECTED_DEPLOY_ATTEMPT_SCHEMA = "agng-netlify-corrected-deploy-attempt-v1";
export const CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME = "provider-attempt-claim.json";
const RUNNER_PATH = resolve(REPOSITORY_ROOT, "apps/cloud-web/scripts/netlify-four-site.ts");
const LIVE_PROXY_RUNNER_PATH = resolve(
  REPOSITORY_ROOT,
  "apps/cloud-web/scripts/netlify-live-proxy.ts",
);
const NODE_MODULES_ROOT = resolve(REPOSITORY_ROOT, "node_modules");
const COREPACK_RUNTIME_ROOT = "/private/tmp/agng-runtime/lib/node_modules/corepack";
const COREPACK_ENTRYPOINT = "/private/tmp/agng-runtime/lib/node_modules/corepack/dist/corepack.js";
const COREPACK_EXECUTABLE_LINK = "/private/tmp/agng-runtime/bin/corepack";
const COREPACK_EXECUTABLE_TARGET = "../lib/node_modules/corepack/dist/corepack.js";
const PNPM_RUNTIME_ROOT = "/private/tmp/agng-corepack/v1/pnpm/11.13.0";
export const EXPECTED_NODE_EXECUTABLE_SHA256 =
  "1b243d68f3a0df8d7d20304b8c5c4353bed0f6386062f9ca23fc0a38f7c9ee9c";
export const EXPECTED_COREPACK_TREE_SHA256 =
  "61214ca4b55bb0fb167e57082ab1644e613538a1c00544aadf2eec69c8288893";
export const EXPECTED_PNPM_TREE_SHA256 =
  "50daa69353e3d68f7106104a0f445e6d20f4fa0e552eb971ef12f000581b31b7";

const EXPECTED_CONFIG_USER_ID = "000000000000000000000000";
const EXPECTED_USER_EMAIL = "operator@example.com";
const EXPECTED_ACCOUNT_SLUG = "de0la0cruz";
const EXPECTED_ACCOUNT_NAME = "Antigod_:_notgod";
export const EXPECTED_NETLIFY_FUNCTIONS_REGION = "us-east-2";
export const EXPECTED_PATCH_SHA256 =
  "ee597bbf8a545134764472577e2c122a58d349051b10507b24e59e088834c772";
const EXPECTED_NETLIFY_CLI_VERSION = "26.2.0";
export const EXPECTED_NETLIFY_CLI_DEPLOY_COMMAND_SHA256 =
  "9c0d46759d93d0bc6e316e0be10f081404e972a7b929ea337de50226b4a739d3";
const EXPECTED_NETLIFY_CLI_DEPLOY_SITE_SHA256 =
  "99e60da7522facc04fd3b47be8a9aab905217cc60f7611e5eb963e51bac96f46";
const EXPECTED_NETLIFY_CLI_HASH_FNS_SHA256 =
  "a4d14384ea9c45459b1b86d5ef586a8d3de613edc782465763e6bef90ef07003";
const EXPECTED_NETLIFY_BUILD_VERSION = "35.15.0";
const EXPECTED_NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL =
  "AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1";
const EXPECTED_NETLIFY_BUILD_PATCH_SHA256 =
  "81072eb6e58e61be730752a075db6d7ac4005252f54eccba2674e973938d907f";
const EXPECTED_NETLIFY_BUILD_ROOT_SHA256 =
  "cb00c46a1409c112c5f9d2101aca95ce091aff3cdb4f1742255e6254c02aa1b2";
const EXPECTED_NETLIFY_BUILD_UPLOADER_SHA256 =
  "2cbb212290f602117c3f231a7800ff8a1e6b55a97230278f2ffde5376af7c71d";
const EXPECTED_SUPABASE_PROJECT_URL = "https://dnrqrvnatbqerzlmeeiq.supabase.co";
const INGRESS_BUCKET = "agng-preview-ingress";
const EGRESS_BUCKET = "agng-preview-egress";
const EXPECTED_POSTBUILD_EVIDENCE_SCHEMA = "agng-netlify-artifact-guard-evidence-v4";
const EXPECTED_MEMBER_SANITIZER_POLICY = "agng-member-sanitizer-v2";
const EXPECTED_MEMBER_RUNTIME_ROOT = "/var/task";
const EXPECTED_MEMBER_GENERATED_ENTRIES = Object.freeze([
  "___netlify-bootstrap.mjs",
  "___netlify-entry-point.mjs",
  "___netlify-metadata.json",
]);
const EXPECTED_MEMBER_NATIVE_EXCLUSION_COUNT = 10;
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;

export const SITE_CONTRACT = Object.freeze({
  member: Object.freeze({
    id: "742a0fab-3c8f-4df7-af56-bea812128f1b",
    name: "agng-preview-member",
    origin: "https://agng-preview-member.netlify.app",
  }),
  device: Object.freeze({
    id: "299e2911-0de3-48d5-a84a-52893306e8b7",
    name: "agng-preview-device",
    origin: "https://agng-preview-device.netlify.app",
  }),
  "deletion-storage": Object.freeze({
    id: "cbb0058b-a036-48ec-b31f-7636f27c6d05",
    name: "agng-preview-deletion-storage",
    origin: "https://agng-preview-deletion-storage.netlify.app",
  }),
  retention: Object.freeze({
    id: "37c39a3d-eae2-44b2-8440-33ee2bb8e18a",
    name: "agng-preview-retention",
    origin: "https://agng-preview-retention.netlify.app",
  }),
});

const DEPLOY_CONFIRMATIONS = Object.freeze([
  "--confirm-environment-name-inventory",
  "--confirm-member-only-identity",
  "--confirm-stable-preview-production-channel",
]);
export const REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG =
  "--authorize-delete-exact-rejected-invocation-candidate";
export const SAFE_BASELINE_CONFIRMATIONS = Object.freeze([
  "--confirm-safe-baseline-production",
  "--confirm-provider-environment-empty",
  "--confirm-dashboard-member-identity-site-url-and-auth-callback",
]);
export const EXPECTED_SAFE_BASELINE_MANUAL_DASHBOARD_GATE = Object.freeze({
  schemaVersion: "agng-netlify-safe-baseline-manual-dashboard-gate-v1",
  evidenceSource: "operator-reviewed-netlify-dashboard",
  memberIdentitySiteUrl: SITE_CONTRACT.member.origin,
  memberIdentityCallbackPath: "/auth/callback",
});
const SAFE_BASELINE_ACTIONS = new Set([
  "safe-baseline-deploy",
  "safe-baseline-successor",
  "safe-baseline-restore",
]);
const LIVE_PROXY_ACTIONS = new Set(["live-proxy-deploy", "live-proxy-rehearsal"]);
const NETLIFY_DEPLOY_ID_PATTERN = /^[0-9a-f]{24}$/u;
const NETLIFY_INVOCATION_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const ENVIRONMENT_NAME_PATTERN = /^[A-Z][A-Z0-9_]*$/u;
const NETLIFY_OPAQUE_ID_PATTERN =
  /^(?:[0-9a-f]{24}|[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/u;
const CORRECTED_DEPLOY_CONTAINMENT_POLICY = "agng-netlify-corrected-deploy-containment-v1";
const REJECTED_DEPLOY_RECEIPT_STATES = Object.freeze([
  "baseline_restored_candidate_live",
  "delete_started",
  "delete_retried",
  "deleted_verified",
]);
const REJECTED_DEPLOY_RECEIPT_KEYS = Object.freeze([
  "artifactFunctionNames",
  "artifactFunctions",
  "artifactFunctionsSha256",
  "atomicProbePaths",
  "attemptTitle",
  "commit",
  "credentialContainment",
  "credentialEnvironmentNames",
  "deleteAttempt",
  "deployId",
  "invocationId",
  "priorReceiptSha256",
  "providerAttemptJournalSha256",
  "receiptSha256",
  "releaseId",
  "safeReleaseSealSha256",
  "schemaVersion",
  "siteId",
  "state",
  "unitId",
]);
const EXPECTED_REJECTED_DEPLOY_FUNCTION_NAMES = Object.freeze({
  member: Object.freeze([
    "___netlify-server-handler",
    "identity",
    "identity-deletion-command",
    "member-gateway",
  ]),
  device: Object.freeze(["device-gateway"]),
  "deletion-storage": Object.freeze([
    "deletion-maintenance",
    "owner-export",
    "storage-maintenance",
  ]),
  retention: Object.freeze(["retention-cleanup"]),
});
const EXPECTED_REJECTED_DEPLOY_CREDENTIAL_NAMES = Object.freeze({
  member: Object.freeze([
    "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
    "CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_ORIGIN",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
    "CLOUD_SUPABASE_INGRESS_BUCKET",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
    "NEXT_PUBLIC_CLOUD_PORTAL_MODE",
    "NEXT_PUBLIC_CLOUD_PROTOCOL_ID",
    "NEXT_PUBLIC_CLOUD_REGISTRATION_MODE",
    "NEXT_PUBLIC_SUPABASE_URL",
    "PORTAL_RUNTIME_MODE",
  ]),
  device: Object.freeze([
    "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
    "CLOUD_SUPABASE_INGRESS_BUCKET",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
  ]),
  "deletion-storage": Object.freeze([
    "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
    "CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME",
    "CLOUD_IDENTITY_DELETION_ENDPOINT",
    "CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_SUPABASE_EGRESS_BUCKET",
    "CLOUD_SUPABASE_INGRESS_BUCKET",
    "CLOUD_SUPABASE_PROJECT_URL",
    "CLOUD_SUPABASE_SECRET_KEY",
  ]),
  retention: Object.freeze([
    "CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME",
    "CLOUD_PORTAL_BUILD_ID",
    "CLOUD_PORTAL_ENVIRONMENT",
    "CLOUD_PORTAL_RUNTIME",
    "CLOUD_SUPABASE_PROJECT_URL",
  ]),
});
const CORRECTED_DEPLOY_ATTEMPT_KEYS = Object.freeze([
  "attemptTitle",
  "commit",
  "deployId",
  "invocationId",
  "journalSha256",
  "outcome",
  "priorJournalSha256",
  "releaseId",
  "safeReleaseSealSha256",
  "schemaVersion",
  "siteId",
  "state",
  "unitId",
]);
const PUBLIC_SCOPES = Object.freeze(["builds", "functions", "post_processing", "runtime"]);
const SECRET_SCOPES = Object.freeze(["builds", "functions", "runtime"]);
const SECRET_NAMES = new Set([
  "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
  "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
  "CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME",
  "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
  "CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME",
  "CLOUD_SUPABASE_SECRET_KEY",
  "CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL",
  "CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL",
]);

export const REQUIRED_LAUNCH_ENVIRONMENT = Object.freeze({
  CI: "true",
  COREPACK_HOME,
  HOME: RUNTIME_HOME,
  LANG: "C",
  LC_ALL: "C",
  LOGNAME: EXPECTED_USERNAME,
  NETLIFY_TELEMETRY_DISABLED: "1",
  NO_COLOR: "1",
  PATH: "/usr/bin:/bin",
  SHELL: "/bin/zsh",
  TERM: "dumb",
  TMPDIR: "/private/tmp",
  USER: EXPECTED_USERNAME,
});
const EXPECTED_DARWIN_INJECTED_ENVIRONMENT = Object.freeze({
  __CF_USER_TEXT_ENCODING: "0x1F5:0x0:0x0",
});

class GuardedLauncherError extends Error {
  constructor(code) {
    super(code);
    this.name = "GuardedLauncherError";
    this.code = code;
  }
}

function fail(code) {
  throw new GuardedLauncherError(code);
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function modeOf(stat) {
  return stat.mode & 0o7777;
}

function sameSorted(left, right) {
  return JSON.stringify([...left].sort()) === JSON.stringify([...right].sort());
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value, expected) {
  return isPlainObject(value) && sameSorted(Object.keys(value), expected);
}

export function hasExpectedNetlifyFunctionsRegion(site) {
  return isPlainObject(site) && site.functionsRegion === EXPECTED_NETLIFY_FUNCTIONS_REGION;
}

function assertExactDirectory(path, mode, uid = EXPECTED_UID, gid = undefined) {
  const stat = lstatSync(path);
  if (
    !stat.isDirectory() ||
    stat.isSymbolicLink() ||
    stat.uid !== uid ||
    (gid !== undefined && stat.gid !== gid) ||
    modeOf(stat) !== mode ||
    realpathSync(path) !== path
  ) {
    fail("isolated-directory-contract-invalid");
  }
}

function assertExactRegularFile(path, mode, uid = EXPECTED_UID, gid = undefined) {
  const stat = lstatSync(path);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.nlink !== 1 ||
    stat.uid !== uid ||
    (gid !== undefined && stat.gid !== gid) ||
    modeOf(stat) !== mode ||
    realpathSync(path) !== path
  ) {
    fail("isolated-file-contract-invalid");
  }
  return stat;
}

function assertExactLaunchEnvironment() {
  const actualNames = Object.keys(process.env).sort();
  const expectedNames = [
    ...Object.keys(REQUIRED_LAUNCH_ENVIRONMENT),
    ...Object.keys(EXPECTED_DARWIN_INJECTED_ENVIRONMENT),
  ].sort();
  if (!sameSorted(actualNames, expectedNames)) {
    fail("launcher-environment-name-allowlist-invalid");
  }
  for (const [name, expected] of Object.entries(REQUIRED_LAUNCH_ENVIRONMENT)) {
    if (process.env[name] !== expected) {
      fail("launcher-environment-value-binding-invalid");
    }
  }
  for (const [name, expected] of Object.entries(EXPECTED_DARWIN_INJECTED_ENVIRONMENT)) {
    if (process.env[name] !== expected) {
      fail("launcher-injected-environment-binding-invalid");
    }
  }
  if (
    process.env.NODE_OPTIONS !== undefined ||
    process.env.NODE_PATH !== undefined ||
    process.env.NETLIFY_AUTH_TOKEN !== undefined
  ) {
    fail("launcher-forbidden-environment-present");
  }
}

function assertEmptyRuntimeHome() {
  assertExactDirectory(RUNTIME_HOME, 0o700, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (readdirSync(RUNTIME_HOME).length !== 0) fail("runtime-home-not-empty");
}

function assertRuntimeIdentity() {
  const currentUser = userInfo();
  if (
    platform() !== "darwin" ||
    process.arch !== "arm64" ||
    process.version !== "v24.18.0" ||
    realpathSync(process.execPath) !== NODE_EXECUTABLE ||
    process.getuid?.() !== EXPECTED_UID ||
    currentUser.uid !== EXPECTED_UID ||
    currentUser.username !== EXPECTED_USERNAME ||
    REPOSITORY_ROOT !== EXPECTED_RELEASE_ROOT ||
    realpathSync(LAUNCHER_PATH) !== LAUNCHER_PATH ||
    realpathSync(REPOSITORY_ROOT) !== REPOSITORY_ROOT
  ) {
    fail("launcher-runtime-identity-invalid");
  }
  assertExactLaunchEnvironment();
  assertEmptyRuntimeHome();
}

export function buildGitSubprocessEnvironment(network = false) {
  return Object.freeze({
    HOME: network ? KEYCHAIN_HOME : RUNTIME_HOME,
    LANG: "C",
    LC_ALL: "C",
    PATH: "/usr/bin:/bin",
    ...(network
      ? {
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_TERMINAL_PROMPT: "0",
          GIT_ASKPASS: "/usr/bin/false",
          SSH_ASKPASS: "/usr/bin/false",
        }
      : {}),
  });
}

function gitResult(args, { network = false } = {}) {
  const result = spawnSync("/usr/bin/git", ["-C", REPOSITORY_ROOT, ...args], {
    encoding: "utf8",
    env: buildGitSubprocessEnvironment(network),
    maxBuffer: 8 * 1024 * 1024,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    timeout: network ? 30_000 : undefined,
  });
  if (result.status !== 0) {
    fail(network ? "git-live-remote-command-failed" : "git-identity-command-failed");
  }
  return result.stdout.trim();
}

function gitBuffer(args) {
  const result = spawnSync("/usr/bin/git", ["-C", REPOSITORY_ROOT, ...args], {
    env: { HOME: RUNTIME_HOME, LANG: "C", LC_ALL: "C", PATH: "/usr/bin:/bin" },
    maxBuffer: 8 * 1024 * 1024,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.status !== 0 || !Buffer.isBuffer(result.stdout)) {
    fail("git-binary-command-failed");
  }
  return result.stdout;
}

export function buildLiveRemoteGitArguments() {
  return Object.freeze([
    "-c",
    "credential.helper=",
    "-c",
    "credential.helper=osxkeychain",
    "-c",
    "credential.username=x-access-token",
    "ls-remote",
    "--exit-code",
    "origin",
    EXPECTED_LIVE_REF,
  ]);
}

export const EXPECTED_LOCAL_GIT_CONFIG = Object.freeze({
  [`branch.${EXPECTED_BRANCH}.merge`]: EXPECTED_LIVE_REF,
  [`branch.${EXPECTED_BRANCH}.remote`]: "origin",
  "core.bare": "false",
  "core.filemode": "true",
  "core.ignorecase": "true",
  "core.logallrefupdates": "true",
  "core.precomposeunicode": "true",
  "core.repositoryformatversion": "0",
  "remote.origin.fetch": `+${EXPECTED_LIVE_REF}:${EXPECTED_REMOTE_REF}`,
  "remote.origin.url": EXPECTED_ORIGIN,
});

export function matchesExpectedLocalGitConfiguration(configuration) {
  if (configuration === null || typeof configuration !== "object") return false;
  const actual = Object.entries(configuration);
  const expected = Object.entries(EXPECTED_LOCAL_GIT_CONFIG);
  return (
    actual.length === expected.length &&
    expected.every(([key, value]) => configuration[key] === value)
  );
}

function assertSafeRepositoryGitConfiguration() {
  const entries = gitBuffer(["config", "--local", "--null", "--list"])
    .toString("utf8")
    .split("\0")
    .filter(Boolean);
  const configuration = Object.create(null);
  for (const entry of entries) {
    const separator = entry.indexOf("\n");
    if (separator <= 0) fail("repository-local-git-config-invalid");
    const key = entry.slice(0, separator);
    if (Object.hasOwn(configuration, key)) fail("repository-local-git-config-duplicate");
    configuration[key] = entry.slice(separator + 1);
  }
  if (!matchesExpectedLocalGitConfiguration(configuration)) {
    fail("repository-local-git-config-inventory-mismatch");
  }
}

const BUILD_SCAN_IGNORED_PATHS = new Set([
  ...DEPENDENCY_ROOT_PATHS.map((path) => `!! ${path}/`),
  `!! ${EVIDENCE_PATH}/`,
  `!! ${SAFE_RELEASE_EVIDENCE_PATH}/`,
]);
export function allowedIgnoredStatusEntries(action) {
  if (
    action === "build-scan" ||
    action === "deploy" ||
    action === "contain-rejected-deploy" ||
    action === "safe-baseline-rehearsal" ||
    SAFE_BASELINE_ACTIONS.has(action) ||
    LIVE_PROXY_ACTIONS.has(action)
  ) {
    return Object.freeze([...BUILD_SCAN_IGNORED_PATHS].sort());
  }
  fail("ignored-status-action-invalid");
}

function assertActionSpecificIgnoredState(action) {
  const raw = gitBuffer([
    "status",
    "--porcelain=v1",
    "-z",
    "--ignored=matching",
    "--untracked-files=all",
  ]);
  const entries = raw.toString("utf8").split("\0").filter(Boolean);
  if (!Buffer.from(entries.join("\0") + (entries.length > 0 ? "\0" : "")).equals(raw)) {
    fail("repository-status-not-canonical-utf8");
  }
  const allowed = new Set(allowedIgnoredStatusEntries(action));
  if (
    entries.some((entry) => !allowed.has(entry)) ||
    [...BUILD_SCAN_IGNORED_PATHS].some((entry) => !entries.includes(entry)) ||
    new Set(entries).size !== entries.length
  ) {
    fail("repository-ignored-state-contaminated");
  }
}

function assertRepositoryIdentity(action) {
  assertSafeRepositoryGitConfiguration();
  if (
    process.cwd() !== REPOSITORY_ROOT ||
    gitResult(["rev-parse", "--show-toplevel"]) !== REPOSITORY_ROOT ||
    gitResult(["remote", "get-url", "origin"]) !== EXPECTED_ORIGIN ||
    gitResult(["branch", "--show-current"]) !== EXPECTED_BRANCH ||
    gitResult(["status", "--porcelain=v1", "--untracked-files=all"]) !== "" ||
    gitResult(["diff", "--check"]) !== ""
  ) {
    fail("repository-identity-or-cleanliness-invalid");
  }
  assertActionSpecificIgnoredState(action);
  const head = gitResult(["rev-parse", "HEAD"]);
  if (!/^[0-9a-f]{40}$/u.test(head)) fail("repository-head-invalid");
  if (gitResult(["rev-parse", EXPECTED_REMOTE_REF]) !== head) {
    fail("repository-cached-remote-head-mismatch");
  }
  const live = gitResult(buildLiveRemoteGitArguments(), { network: true });
  const fields = live.split(/\s+/u);
  if (fields.length !== 2 || fields[0] !== head || fields[1] !== EXPECTED_LIVE_REF) {
    fail("repository-live-remote-head-mismatch");
  }
  return head;
}

export function assertGuardedPushedRepositoryIdentity(action = "live-proxy-deploy") {
  if (!LIVE_PROXY_ACTIONS.has(action)) fail("live-proxy-repository-action-invalid");
  return assertRepositoryIdentity(action);
}

function updateTreeField(hash, value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value), "utf8");
  const size = Buffer.allocUnsafe(8);
  size.writeBigUInt64BE(BigInt(bytes.length));
  hash.update(size);
  hash.update(bytes);
}

function updateTreeRecord(hash, fields) {
  updateTreeField(hash, fields.length);
  for (const field of fields) updateTreeField(hash, field);
}

function compareUtf8Names(left, right) {
  return Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
}

const WORKSPACE_STATE_RELATIVE_PATH = "node_modules/.pnpm-workspace-state-v1.json";
const MODULES_STATE_RELATIVE_PATH = "node_modules/.modules.yaml";
const NORMALIZED_PRUNED_AT = "Thu, 01 Jan 1970 00:00:00 GMT";
const EXPECTED_WORKSPACE_PROJECTS = Object.freeze({
  ".": Object.freeze({ name: "ag-ng-corpus-architect", version: "0.1.0" }),
  "apps/cloud-bridge": Object.freeze({ name: "@agng/cloud-bridge", version: "0.1.0" }),
  "apps/cloud-web": Object.freeze({ name: "@agng/cloud-web", version: "0.1.0" }),
  "apps/cloud-web/netlify/sites/deletion-storage": Object.freeze({
    name: "@agng/netlify-deletion-storage-site",
    version: "0.0.0",
  }),
  "apps/cloud-web/netlify/sites/device": Object.freeze({
    name: "@agng/netlify-device-site",
    version: "0.0.0",
  }),
  "apps/cloud-web/netlify/sites/member": Object.freeze({
    name: "@agng/netlify-member-site",
    version: "0.0.0",
  }),
  "apps/cloud-web/netlify/sites/retention": Object.freeze({
    name: "@agng/netlify-retention-site",
    version: "0.0.0",
  }),
  "apps/web": Object.freeze({ name: "@agng/web", version: "0.1.0" }),
  "apps/worker": Object.freeze({ name: "@agng/worker", version: "0.1.0" }),
  "packages/ai": Object.freeze({ name: "@agng/ai", version: "0.1.0" }),
  "packages/cloud-contracts": Object.freeze({
    name: "@agng/cloud-contracts",
    version: "0.1.0",
  }),
  "packages/cloud-db": Object.freeze({ name: "@agng/cloud-db", version: "0.1.0" }),
  "packages/db": Object.freeze({ name: "@agng/db", version: "0.1.0" }),
  "packages/document-processing": Object.freeze({
    name: "@agng/document-processing",
    version: "0.1.0",
  }),
  "packages/dropbox": Object.freeze({ name: "@agng/dropbox", version: "0.1.0" }),
  "packages/regex-ontology": Object.freeze({
    name: "@agng/regex-ontology",
    version: "0.1.0",
  }),
  "packages/retrieval": Object.freeze({ name: "@agng/retrieval", version: "0.1.0" }),
  "packages/shared": Object.freeze({ name: "@agng/shared", version: "0.1.0" }),
});
const EXPECTED_WORKSPACE_SETTINGS = Object.freeze({
  enableGlobalVirtualStore: false,
  allowBuilds: Object.freeze({
    "@parcel/watcher": false,
    esbuild: true,
    "msgpackr-extract": false,
    "netlify-cli": false,
    sharp: true,
    "unix-dgram": false,
    "unrs-resolver": true,
  }),
  autoInstallPeers: true,
  catalogs: Object.freeze({}),
  dedupeDirectDeps: false,
  dedupeInjectedDeps: true,
  dedupePeerDependents: true,
  dedupePeers: false,
  dev: true,
  excludeLinksFromLockfile: false,
  hoistPattern: Object.freeze(["*"]),
  hoistWorkspacePackages: true,
  injectWorkspacePackages: false,
  linkWorkspacePackages: false,
  minimumReleaseAge: 1440,
  minimumReleaseAgeExclude: Object.freeze(["tsx@4.23.1"]),
  minimumReleaseAgeIgnoreMissingTime: true,
  nodeLinker: "isolated",
  optional: true,
  patchedDependencies: Object.freeze({
    "@netlify/build@35.15.0": "patches/@netlify+build@35.15.0.patch",
    "@netlify/zip-it-and-ship-it@14.7.1": "patches/@netlify__zip-it-and-ship-it@14.7.1.patch",
    "netlify-cli@26.2.0": "patches/netlify-cli@26.2.0.patch",
  }),
  peersSuffixMaxLength: 1000,
  preferWorkspacePackages: false,
  production: true,
  publicHoistPattern: Object.freeze([]),
  workspacePackagePatterns: Object.freeze([
    "apps/*",
    "apps/cloud-web/netlify/sites/*",
    "packages/*",
  ]),
});

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value)
      .sort(compareUtf8Names)
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function sameRejectedDeployReceiptStat(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.mode === right.mode &&
    left.uid === right.uid &&
    left.gid === right.gid &&
    left.nlink === right.nlink &&
    left.size === right.size &&
    left.mtimeMs === right.mtimeMs &&
    left.ctimeMs === right.ctimeMs
  );
}

function assertRejectedDeployReceiptDirectory(path, ownerUid) {
  const stat = lstatSync(path);
  if (
    !stat.isDirectory() ||
    stat.isSymbolicLink() ||
    stat.uid !== ownerUid ||
    modeOf(stat) !== 0o700 ||
    realpathSync(path) !== path
  ) {
    fail("rejected-deploy-receipt-directory-invalid");
  }
  return stat;
}

function assertRejectedDeployReceiptFileStat(path, allowedLinkCounts, ownerUid) {
  const stat = lstatSync(path);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    !allowedLinkCounts.includes(stat.nlink) ||
    stat.uid !== ownerUid ||
    modeOf(stat) !== 0o600 ||
    stat.size <= 0 ||
    stat.size > 256 * 1024 ||
    realpathSync(path) !== path
  ) {
    fail("rejected-deploy-receipt-file-invalid");
  }
  return stat;
}

function assertProjectedRejectedDeployFunction(value) {
  if (
    !hasExactKeys(value, ["accountId", "branch", "id", "name", "routes", "runtime"]) ||
    (value.accountId !== null &&
      (typeof value.accountId !== "string" || !NETLIFY_OPAQUE_ID_PATTERN.test(value.accountId))) ||
    (value.id !== null &&
      (typeof value.id !== "string" || !NETLIFY_OPAQUE_ID_PATTERN.test(value.id))) ||
    typeof value.name !== "string" ||
    !/^[_A-Za-z0-9][-_A-Za-z0-9]{0,127}$/u.test(value.name) ||
    (value.branch !== null &&
      (typeof value.branch !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$/u.test(value.branch))) ||
    (value.runtime !== null &&
      (typeof value.runtime !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u.test(value.runtime))) ||
    !Array.isArray(value.routes) ||
    value.routes.length > 64 ||
    value.routes.some(
      (route) =>
        typeof route !== "string" ||
        route.length < 1 ||
        route.length > 1024 ||
        !route.startsWith("/") ||
        route.includes("\\") ||
        route.includes("?") ||
        route.includes("#") ||
        route.split("/").some((segment) => segment === "." || segment === ".."),
    ) ||
    new Set(value.routes).size !== value.routes.length ||
    canonicalJson(value.routes) !== canonicalJson([...value.routes].sort())
  ) {
    fail("rejected-deploy-receipt-function-projection-invalid");
  }
}

function correctedDeployAttemptTitle(commit, unitId, invocationId) {
  return `AGNG ${CORRECTED_DEPLOY_CONTAINMENT_POLICY} ${commit.match(/.{8}/gu).join("-")} ${unitId} ${invocationId}`;
}

function assertRejectedDeployReceiptContract(
  receipt,
  identity,
  sealBinding,
  providerAttemptJournalSha256,
) {
  const expectedFunctionNames = EXPECTED_REJECTED_DEPLOY_FUNCTION_NAMES[identity.unitId];
  const expectedCredentialNames = EXPECTED_REJECTED_DEPLOY_CREDENTIAL_NAMES[identity.unitId];
  const expectedAtomicPaths = [
    ...(identity.unitId === "member" ? ["/"] : []),
    `/${SAFE_BASELINE_404_PATH}`,
    ...expectedFunctionNames.map((name) => `/.netlify/functions/${name}`),
  ];
  if (
    !hasExactKeys(receipt, REJECTED_DEPLOY_RECEIPT_KEYS) ||
    receipt.schemaVersion !== REJECTED_DEPLOY_RECEIPT_SCHEMA ||
    !REJECTED_DEPLOY_RECEIPT_STATES.includes(receipt.state) ||
    receipt.credentialContainment !== "required_unverified" ||
    receipt.releaseId !== identity.releaseId ||
    receipt.releaseId !== sealBinding.releaseId ||
    receipt.commit !== identity.commit ||
    receipt.commit !== sealBinding.commit ||
    receipt.unitId !== identity.unitId ||
    receipt.siteId !== identity.siteId ||
    receipt.deployId !== identity.deployId ||
    receipt.invocationId !== identity.invocationId ||
    receipt.safeReleaseSealSha256 !== sealBinding.sealSha256 ||
    receipt.providerAttemptJournalSha256 !== providerAttemptJournalSha256 ||
    receipt.attemptTitle !==
      correctedDeployAttemptTitle(identity.commit, identity.unitId, identity.invocationId) ||
    !Array.isArray(receipt.artifactFunctions) ||
    receipt.artifactFunctions.length !== expectedFunctionNames.length ||
    receipt.artifactFunctions.some((entry) => {
      assertProjectedRejectedDeployFunction(entry);
      return false;
    }) ||
    canonicalJson(receipt.artifactFunctions.map(({ name }) => name)) !==
      canonicalJson(expectedFunctionNames) ||
    !Array.isArray(receipt.artifactFunctionNames) ||
    canonicalJson(receipt.artifactFunctionNames) !== canonicalJson(expectedFunctionNames) ||
    receipt.artifactFunctionsSha256 !==
      sha256(Buffer.from(canonicalJson(receipt.artifactFunctions), "utf8")) ||
    !Array.isArray(receipt.atomicProbePaths) ||
    canonicalJson(receipt.atomicProbePaths) !== canonicalJson(expectedAtomicPaths) ||
    !Array.isArray(receipt.credentialEnvironmentNames) ||
    receipt.credentialEnvironmentNames.some(
      (name) => typeof name !== "string" || !ENVIRONMENT_NAME_PATTERN.test(name),
    ) ||
    canonicalJson(receipt.credentialEnvironmentNames) !== canonicalJson(expectedCredentialNames) ||
    !Number.isInteger(receipt.deleteAttempt) ||
    receipt.deleteAttempt < 0 ||
    receipt.deleteAttempt > 2 ||
    (receipt.priorReceiptSha256 !== null &&
      (typeof receipt.priorReceiptSha256 !== "string" ||
        !SHA256_PATTERN.test(receipt.priorReceiptSha256))) ||
    typeof receipt.receiptSha256 !== "string" ||
    !SHA256_PATTERN.test(receipt.receiptSha256)
  ) {
    fail("rejected-deploy-receipt-contract-invalid");
  }
  const validStateFields =
    (receipt.state === "baseline_restored_candidate_live" &&
      receipt.deleteAttempt === 0 &&
      receipt.priorReceiptSha256 === null) ||
    (receipt.state === "delete_started" &&
      receipt.deleteAttempt === 1 &&
      receipt.priorReceiptSha256 !== null) ||
    (receipt.state === "delete_retried" &&
      receipt.deleteAttempt === 2 &&
      receipt.priorReceiptSha256 !== null) ||
    (receipt.state === "deleted_verified" &&
      (receipt.deleteAttempt === 1 || receipt.deleteAttempt === 2) &&
      receipt.priorReceiptSha256 !== null);
  const { receiptSha256, ...unsigned } = receipt;
  if (!validStateFields || receiptSha256 !== sha256(Buffer.from(canonicalJson(unsigned), "utf8"))) {
    fail("rejected-deploy-receipt-state-or-hash-invalid");
  }
}

function readRejectedDeployReceiptFile(
  path,
  allowedLinkCounts,
  ownerUid,
  identity,
  sealBinding,
  providerAttemptJournalSha256,
) {
  let descriptor;
  try {
    const pathBefore = assertRejectedDeployReceiptFileStat(path, allowedLinkCounts, ownerUid);
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const before = fstatSync(descriptor);
    if (!sameRejectedDeployReceiptStat(pathBefore, before)) {
      fail("rejected-deploy-receipt-file-raced");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) fail("rejected-deploy-receipt-file-read-short");
      offset += count;
    }
    const after = fstatSync(descriptor);
    const pathAfter = assertRejectedDeployReceiptFileStat(path, allowedLinkCounts, ownerUid);
    if (
      !sameRejectedDeployReceiptStat(before, after) ||
      !sameRejectedDeployReceiptStat(after, pathAfter)
    ) {
      fail("rejected-deploy-receipt-file-raced");
    }
    let receipt;
    try {
      receipt = JSON.parse(bytes.toString("utf8"));
    } catch {
      fail("rejected-deploy-receipt-json-invalid");
    }
    assertRejectedDeployReceiptContract(
      receipt,
      identity,
      sealBinding,
      providerAttemptJournalSha256,
    );
    if (!bytes.equals(Buffer.from(`${canonicalJson(receipt)}\n`, "utf8"))) {
      fail("rejected-deploy-receipt-bytes-noncanonical");
    }
    return Object.freeze({ receipt: Object.freeze(receipt), stat: pathAfter });
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function assertCorrectedDeployAttemptJournalContract(journal, identity, sealBinding) {
  if (
    !hasExactKeys(journal, CORRECTED_DEPLOY_ATTEMPT_KEYS) ||
    journal.schemaVersion !== CORRECTED_DEPLOY_ATTEMPT_SCHEMA ||
    (journal.state !== "provider_attempt_started" && journal.state !== "provider_attempt_closed") ||
    journal.releaseId !== identity.releaseId ||
    journal.releaseId !== sealBinding.releaseId ||
    journal.safeReleaseSealSha256 !== sealBinding.sealSha256 ||
    journal.commit !== identity.commit ||
    journal.commit !== sealBinding.commit ||
    journal.unitId !== identity.unitId ||
    journal.siteId !== identity.siteId ||
    journal.invocationId !== identity.invocationId ||
    journal.attemptTitle !==
      correctedDeployAttemptTitle(identity.commit, identity.unitId, identity.invocationId) ||
    typeof journal.journalSha256 !== "string" ||
    !SHA256_PATTERN.test(journal.journalSha256)
  ) {
    fail("corrected-deploy-attempt-journal-contract-invalid");
  }
  const validState =
    (journal.state === "provider_attempt_started" &&
      journal.outcome === null &&
      journal.deployId === null &&
      journal.priorJournalSha256 === null) ||
    (journal.state === "provider_attempt_closed" &&
      (journal.outcome === "accepted" || journal.outcome === "contained") &&
      typeof journal.deployId === "string" &&
      NETLIFY_DEPLOY_ID_PATTERN.test(journal.deployId) &&
      typeof journal.priorJournalSha256 === "string" &&
      SHA256_PATTERN.test(journal.priorJournalSha256));
  const { journalSha256, ...unsigned } = journal;
  if (!validState || journalSha256 !== sha256(Buffer.from(canonicalJson(unsigned), "utf8"))) {
    fail("corrected-deploy-attempt-journal-state-or-hash-invalid");
  }
}

function readCorrectedDeployAttemptJournalFile(
  path,
  ownerUid,
  identity,
  sealBinding,
  allowedLinkCounts = [1],
) {
  let descriptor;
  try {
    const pathBefore = assertRejectedDeployReceiptFileStat(path, allowedLinkCounts, ownerUid);
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const before = fstatSync(descriptor);
    if (!sameRejectedDeployReceiptStat(pathBefore, before)) {
      fail("corrected-deploy-attempt-journal-file-raced");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) fail("corrected-deploy-attempt-journal-file-read-short");
      offset += count;
    }
    const after = fstatSync(descriptor);
    const pathAfter = assertRejectedDeployReceiptFileStat(path, allowedLinkCounts, ownerUid);
    if (
      !sameRejectedDeployReceiptStat(before, after) ||
      !sameRejectedDeployReceiptStat(after, pathAfter)
    ) {
      fail("corrected-deploy-attempt-journal-file-raced");
    }
    let journal;
    try {
      journal = JSON.parse(bytes.toString("utf8"));
    } catch {
      fail("corrected-deploy-attempt-journal-json-invalid");
    }
    assertCorrectedDeployAttemptJournalContract(journal, identity, sealBinding);
    if (!bytes.equals(Buffer.from(`${canonicalJson(journal)}\n`, "utf8"))) {
      fail("corrected-deploy-attempt-journal-bytes-noncanonical");
    }
    return Object.freeze({ journal: Object.freeze(journal), stat: pathAfter });
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function correctedDeployAttemptJournalInvariant(journal) {
  const invariant = { ...journal };
  for (const key of ["deployId", "journalSha256", "outcome", "priorJournalSha256", "state"]) {
    delete invariant[key];
  }
  return invariant;
}

function assertCorrectedDeployAttemptJournal(
  invocationDirectory,
  ownerUid,
  identity,
  sealBinding,
  entries,
  claimPath,
) {
  if (!entries.includes("provider-attempt-started.json")) {
    fail("corrected-deploy-attempt-journal-started-missing");
  }
  const startedPath = resolve(invocationDirectory, "provider-attempt-started.json");
  const startedPathStat = assertRejectedDeployReceiptFileStat(startedPath, [1, 2], ownerUid);
  let claimed = false;
  if (claimPath !== undefined) {
    const claimPathStat = assertRejectedDeployReceiptFileStat(claimPath, [1, 2], ownerUid);
    claimed = sameRejectedDeployReceiptStat(startedPathStat, claimPathStat);
  }
  const startedRead = readCorrectedDeployAttemptJournalFile(
    startedPath,
    ownerUid,
    identity,
    sealBinding,
    claimed ? [2] : [1],
  );
  const started = startedRead.journal;
  if (claimed) {
    const claimRead = readCorrectedDeployAttemptJournalFile(
      claimPath,
      ownerUid,
      identity,
      sealBinding,
      [2],
    );
    if (
      !sameRejectedDeployReceiptStat(startedRead.stat, claimRead.stat) ||
      canonicalJson(started) !== canonicalJson(claimRead.journal)
    ) {
      fail("corrected-deploy-attempt-claim-link-invalid");
    }
  }
  if (started.state !== "provider_attempt_started") {
    fail("corrected-deploy-attempt-journal-state-file-mismatch");
  }
  let closed;
  if (entries.includes("provider-attempt-closed.json")) {
    closed = readCorrectedDeployAttemptJournalFile(
      resolve(invocationDirectory, "provider-attempt-closed.json"),
      ownerUid,
      identity,
      sealBinding,
    ).journal;
    if (
      closed.state !== "provider_attempt_closed" ||
      closed.priorJournalSha256 !== started.journalSha256 ||
      canonicalJson(correctedDeployAttemptJournalInvariant(closed)) !==
        canonicalJson(correctedDeployAttemptJournalInvariant(started))
    ) {
      fail("corrected-deploy-attempt-journal-chain-invalid");
    }
  }
  return Object.freeze({ claimed, closed, started });
}

function rejectedDeployReceiptFilename(state) {
  return `${state.replaceAll("_", "-")}.json`;
}

function rejectedDeployReceiptInvariant(receipt) {
  const invariant = { ...receipt };
  delete invariant.deleteAttempt;
  delete invariant.priorReceiptSha256;
  delete invariant.receiptSha256;
  delete invariant.state;
  return invariant;
}

function assertRejectedDeployReceiptLeaf(
  directory,
  ownerUid,
  identity,
  sealBinding,
  providerAttemptJournalSha256,
) {
  assertRejectedDeployReceiptDirectory(directory, ownerUid);
  const entries = readdirSync(directory).sort(compareUtf8Names);
  if (entries.length === 0) fail("rejected-deploy-receipt-leaf-empty");
  const allowedNames = new Set(
    REJECTED_DEPLOY_RECEIPT_STATES.flatMap((state) => {
      const final = rejectedDeployReceiptFilename(state);
      return [final, `${final}.pending`];
    }),
  );
  if (entries.some((entry) => !allowedNames.has(entry))) {
    fail("rejected-deploy-receipt-leaf-topology-invalid");
  }
  const pendingNames = entries.filter((entry) => entry.endsWith(".pending"));
  if (pendingNames.length > 1) fail("rejected-deploy-receipt-pending-topology-invalid");
  const finalStates = REJECTED_DEPLOY_RECEIPT_STATES.filter((state) =>
    entries.includes(rejectedDeployReceiptFilename(state)),
  );
  const finalStateKey = canonicalJson(finalStates);
  const allowedFinalStateKeys = new Set(
    [
      ["baseline_restored_candidate_live"],
      ["baseline_restored_candidate_live", "delete_started"],
      ["baseline_restored_candidate_live", "delete_started", "delete_retried"],
      ["baseline_restored_candidate_live", "delete_started", "deleted_verified"],
      ["baseline_restored_candidate_live", "delete_started", "delete_retried", "deleted_verified"],
    ].map((states) => canonicalJson(states)),
  );
  const pendingName = pendingNames[0];
  const pendingState = pendingName?.slice(0, -".json.pending".length).replaceAll("-", "_");
  const pendingHasFinal = pendingState !== undefined && finalStates.includes(pendingState);
  if (
    (finalStates.length === 0 && pendingState !== "baseline_restored_candidate_live") ||
    (finalStates.length > 0 && !allowedFinalStateKeys.has(finalStateKey)) ||
    (pendingState !== undefined && !REJECTED_DEPLOY_RECEIPT_STATES.includes(pendingState))
  ) {
    fail("rejected-deploy-receipt-state-topology-invalid");
  }
  if (pendingState !== undefined && !pendingHasFinal) {
    const allowedNext =
      finalStates.length === 0
        ? ["baseline_restored_candidate_live"]
        : finalStates.at(-1) === "baseline_restored_candidate_live"
          ? ["delete_started"]
          : finalStates.at(-1) === "delete_started"
            ? ["delete_retried", "deleted_verified"]
            : finalStates.at(-1) === "delete_retried"
              ? ["deleted_verified"]
              : [];
    if (!allowedNext.includes(pendingState)) {
      fail("rejected-deploy-receipt-pending-state-invalid");
    }
  }
  if (
    pendingHasFinal &&
    (pendingState !== finalStates.at(-1) ||
      pendingName !== `${rejectedDeployReceiptFilename(pendingState)}.pending`)
  ) {
    fail("rejected-deploy-receipt-pending-state-invalid");
  }

  const logicalReceipts = [];
  let pairedFinal;
  for (const state of finalStates) {
    const paired = pendingHasFinal && pendingState === state;
    const path = resolve(directory, rejectedDeployReceiptFilename(state));
    const read = readRejectedDeployReceiptFile(
      path,
      paired ? [2] : [1],
      ownerUid,
      identity,
      sealBinding,
      providerAttemptJournalSha256,
    );
    if (read.receipt.state !== state) fail("rejected-deploy-receipt-state-file-mismatch");
    logicalReceipts.push(read.receipt);
    if (paired) pairedFinal = read;
  }
  if (pendingState !== undefined) {
    const pendingPath = resolve(directory, pendingName);
    const pending = readRejectedDeployReceiptFile(
      pendingPath,
      pendingHasFinal ? [2] : [1],
      ownerUid,
      identity,
      sealBinding,
      providerAttemptJournalSha256,
    );
    if (pending.receipt.state !== pendingState) {
      fail("rejected-deploy-receipt-pending-state-mismatch");
    }
    if (pendingHasFinal) {
      if (
        pairedFinal === undefined ||
        !sameRejectedDeployReceiptStat(pending.stat, pairedFinal.stat) ||
        canonicalJson(pending.receipt) !== canonicalJson(pairedFinal.receipt)
      ) {
        fail("rejected-deploy-receipt-pending-link-invalid");
      }
    } else {
      logicalReceipts.push(pending.receipt);
    }
  }
  if (
    logicalReceipts.length === 0 ||
    logicalReceipts[0].state !== "baseline_restored_candidate_live"
  ) {
    fail("rejected-deploy-receipt-observed-missing");
  }
  const invariant = canonicalJson(rejectedDeployReceiptInvariant(logicalReceipts[0]));
  for (let index = 1; index < logicalReceipts.length; index += 1) {
    const previous = logicalReceipts[index - 1];
    const receipt = logicalReceipts[index];
    if (
      receipt.priorReceiptSha256 !== previous.receiptSha256 ||
      canonicalJson(rejectedDeployReceiptInvariant(receipt)) !== invariant ||
      (receipt.state === "deleted_verified" && receipt.deleteAttempt !== previous.deleteAttempt)
    ) {
      fail("rejected-deploy-receipt-chain-invalid");
    }
  }
  assertRejectedDeployReceiptDirectory(directory, ownerUid);
  const latest = logicalReceipts.at(-1);
  return Object.freeze({
    commit: identity.commit,
    deployId: identity.deployId,
    invocationId: identity.invocationId,
    latestReceiptSha256: latest.receiptSha256,
    latestState: latest.state,
    releaseId: identity.releaseId,
    siteId: identity.siteId,
    unit: identity.unitId,
  });
}

/**
 * Validate the complete crash-safe rejected-deploy receipt forest without repairing it. The
 * runner alone may publish a valid pending hard link; the launcher only observes and gates.
 */
export function assertRejectedDeployReceiptTopology(receiptRoot, releaseSealBindings) {
  const ownerUid = process.getuid?.();
  if (
    !Number.isSafeInteger(ownerUid) ||
    ownerUid < 0 ||
    !isPlainObject(releaseSealBindings) ||
    Object.keys(releaseSealBindings).length === 0
  ) {
    fail("rejected-deploy-receipt-validator-input-invalid");
  }
  for (const [releaseId, binding] of Object.entries(releaseSealBindings)) {
    if (
      !SHA256_PATTERN.test(releaseId) ||
      !hasExactKeys(binding, ["commit", "releaseId", "sealSha256"]) ||
      binding.releaseId !== releaseId ||
      typeof binding.commit !== "string" ||
      !/^[0-9a-f]{40}$/u.test(binding.commit) ||
      typeof binding.sealSha256 !== "string" ||
      !SHA256_PATTERN.test(binding.sealSha256)
    ) {
      fail("rejected-deploy-receipt-seal-binding-invalid");
    }
  }
  assertRejectedDeployReceiptDirectory(receiptRoot, ownerUid);
  const releaseIds = readdirSync(receiptRoot).sort(compareUtf8Names);
  if (
    releaseIds.length === 0 ||
    releaseIds.some(
      (releaseId) =>
        !SHA256_PATTERN.test(releaseId) || !Object.hasOwn(releaseSealBindings, releaseId),
    )
  ) {
    fail("rejected-deploy-receipt-release-topology-invalid");
  }
  const receiptSummaries = [];
  const openAttemptSummaries = [];
  for (const releaseId of releaseIds) {
    const sealBinding = releaseSealBindings[releaseId];
    const releaseDirectory = resolve(receiptRoot, releaseId);
    assertRejectedDeployReceiptDirectory(releaseDirectory, ownerUid);
    const commits = readdirSync(releaseDirectory).sort(compareUtf8Names);
    if (commits.length !== 1 || commits[0] !== sealBinding.commit) {
      fail("rejected-deploy-receipt-commit-topology-invalid");
    }
    const commit = commits[0];
    const commitDirectory = resolve(releaseDirectory, commit);
    assertRejectedDeployReceiptDirectory(commitDirectory, ownerUid);
    const units = readdirSync(commitDirectory).sort(compareUtf8Names);
    if (units.length === 0 || units.some((unit) => !Object.hasOwn(SITE_CONTRACT, unit))) {
      fail("rejected-deploy-receipt-unit-topology-invalid");
    }
    for (const unitId of units) {
      const unitDirectory = resolve(commitDirectory, unitId);
      assertRejectedDeployReceiptDirectory(unitDirectory, ownerUid);
      const sites = readdirSync(unitDirectory).sort(compareUtf8Names);
      if (sites.length !== 1 || sites[0] !== SITE_CONTRACT[unitId].id) {
        fail("rejected-deploy-receipt-site-topology-invalid");
      }
      const siteId = sites[0];
      const siteDirectory = resolve(unitDirectory, siteId);
      assertRejectedDeployReceiptDirectory(siteDirectory, ownerUid);
      const siteEntries = readdirSync(siteDirectory).sort(compareUtf8Names);
      const hasClaim = siteEntries.includes(CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME);
      const invocationIds = siteEntries.filter(
        (entry) => entry !== CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
      );
      if (
        invocationIds.length === 0 ||
        invocationIds.some((invocationId) => !NETLIFY_INVOCATION_ID_PATTERN.test(invocationId))
      ) {
        fail("rejected-deploy-receipt-invocation-topology-invalid");
      }
      const claimPath = hasClaim
        ? resolve(siteDirectory, CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME)
        : undefined;
      let claimedInvocationCount = 0;
      for (const invocationId of invocationIds) {
        const invocationDirectory = resolve(siteDirectory, invocationId);
        assertRejectedDeployReceiptDirectory(invocationDirectory, ownerUid);
        const invocationEntries = readdirSync(invocationDirectory).sort(compareUtf8Names);
        if (
          invocationEntries.some(
            (entry) =>
              entry !== "provider-attempt-started.json" &&
              entry !== "provider-attempt-closed.json" &&
              !NETLIFY_DEPLOY_ID_PATTERN.test(entry),
          )
        ) {
          fail("corrected-deploy-attempt-journal-topology-invalid");
        }
        const attemptIdentity = { commit, invocationId, releaseId, siteId, unitId };
        const attempt = assertCorrectedDeployAttemptJournal(
          invocationDirectory,
          ownerUid,
          attemptIdentity,
          sealBinding,
          invocationEntries,
          claimPath,
        );
        if (attempt.claimed) claimedInvocationCount += 1;
        if (attempt.closed === undefined) {
          openAttemptSummaries.push(
            Object.freeze({
              commit,
              invocationId,
              journalSha256: attempt.started.journalSha256,
              latestState: attempt.started.state,
              releaseId,
              siteId,
              unit: unitId,
            }),
          );
        }
        const deployIds = invocationEntries.filter((entry) =>
          NETLIFY_DEPLOY_ID_PATTERN.test(entry),
        );
        for (const deployId of deployIds) {
          receiptSummaries.push(
            assertRejectedDeployReceiptLeaf(
              resolve(invocationDirectory, deployId),
              ownerUid,
              { ...attemptIdentity, deployId },
              sealBinding,
              attempt.started.journalSha256,
            ),
          );
        }
      }
      if (
        (hasClaim && claimedInvocationCount !== 1) ||
        (!hasClaim && claimedInvocationCount !== 0)
      ) {
        fail("corrected-deploy-attempt-claim-topology-invalid");
      }
    }
  }
  assertRejectedDeployReceiptDirectory(receiptRoot, ownerUid);
  const openRejectedDeployReceipts = Object.freeze(
    receiptSummaries
      .filter(({ latestState }) => latestState !== "deleted_verified")
      .sort((left, right) =>
        compareUtf8Names(
          `${left.releaseId}/${left.commit}/${left.unit}/${left.siteId}/${left.invocationId}/${left.deployId}`,
          `${right.releaseId}/${right.commit}/${right.unit}/${right.siteId}/${right.invocationId}/${right.deployId}`,
        ),
      ),
  );
  const openCorrectedDeployAttempts = Object.freeze(
    openAttemptSummaries.sort((left, right) =>
      compareUtf8Names(
        `${left.releaseId}/${left.commit}/${left.unit}/${left.siteId}/${left.invocationId}`,
        `${right.releaseId}/${right.commit}/${right.unit}/${right.siteId}/${right.invocationId}`,
      ),
    ),
  );
  return Object.freeze({ openCorrectedDeployAttempts, openRejectedDeployReceipts });
}

/**
 * @param {{ readonly deployId: string, readonly invocationId: string, readonly unit: string } | undefined} [rejectedContainment]
 */
export function assertRejectedDeployReceiptActionAllowed(
  action,
  openRejectedDeployReceipts,
  openCorrectedDeployAttempts,
  rejectedContainment = undefined,
) {
  if (!Array.isArray(openRejectedDeployReceipts) || !Array.isArray(openCorrectedDeployAttempts)) {
    fail("rejected-deploy-receipt-summary-invalid");
  }
  if (
    (action === "deploy" || SAFE_BASELINE_ACTIONS.has(action)) &&
    (openRejectedDeployReceipts.length !== 0 || openCorrectedDeployAttempts.length !== 0)
  ) {
    fail("corrected-deploy-attempt-open");
  }
  if (action === "contain-rejected-deploy") {
    const receiptMatches = openRejectedDeployReceipts.filter(
      ({ deployId, invocationId, unit }) =>
        deployId === rejectedContainment?.deployId &&
        invocationId === rejectedContainment?.invocationId &&
        unit === rejectedContainment?.unit,
    );
    const attemptMatches = openCorrectedDeployAttempts.filter(
      ({ invocationId, unit }) =>
        invocationId === rejectedContainment?.invocationId && unit === rejectedContainment?.unit,
    );
    if (receiptMatches.length > 1 || attemptMatches.length !== 1) {
      fail("rejected-deploy-containment-receipt-mismatch");
    }
  }
}

function normalizeWorkspaceStateBytes(bytes, repositoryRoot) {
  if (bytes.length <= 0 || bytes.length > 64 * 1024) {
    fail("dependency-workspace-state-size-invalid");
  }
  let state;
  try {
    state = JSON.parse(bytes.toString("utf8"));
  } catch {
    fail("dependency-workspace-state-json-invalid");
  }
  if (
    state === null ||
    typeof state !== "object" ||
    Array.isArray(state) ||
    !Number.isSafeInteger(state.lastValidatedTimestamp) ||
    state.lastValidatedTimestamp < 0 ||
    state.projects === null ||
    typeof state.projects !== "object" ||
    Array.isArray(state.projects) ||
    state.settings === null ||
    typeof state.settings !== "object" ||
    Array.isArray(state.settings)
  ) {
    fail("dependency-workspace-state-contract-invalid");
  }
  const normalizedProjects = {};
  for (const [relativeProject, expected] of Object.entries(EXPECTED_WORKSPACE_PROJECTS)) {
    const absoluteProject =
      relativeProject === "." ? repositoryRoot : resolve(repositoryRoot, relativeProject);
    const project = state.projects[absoluteProject];
    if (
      project === null ||
      typeof project !== "object" ||
      Array.isArray(project) ||
      canonicalJson(project) !== canonicalJson(expected)
    ) {
      fail("dependency-workspace-state-project-inventory-invalid");
    }
    normalizedProjects[relativeProject] = expected;
  }
  if (Object.keys(state.projects).length !== Object.keys(EXPECTED_WORKSPACE_PROJECTS).length) {
    fail("dependency-workspace-state-project-inventory-invalid");
  }
  const normalizedSettings = {
    ...state.settings,
    patchedDependencies: {
      ...(state.settings.patchedDependencies ?? {}),
      "@netlify/build@35.15.0": "patches/@netlify+build@35.15.0.patch",
      "@netlify/zip-it-and-ship-it@14.7.1": "patches/@netlify__zip-it-and-ship-it@14.7.1.patch",
      "netlify-cli@26.2.0": "patches/netlify-cli@26.2.0.patch",
    },
  };
  if (
    state.settings.patchedDependencies?.["@netlify/build@35.15.0"] !==
      resolve(repositoryRoot, "patches/@netlify+build@35.15.0.patch") ||
    state.settings.patchedDependencies?.["@netlify/zip-it-and-ship-it@14.7.1"] !==
      resolve(repositoryRoot, "patches/@netlify__zip-it-and-ship-it@14.7.1.patch") ||
    state.settings.patchedDependencies?.["netlify-cli@26.2.0"] !==
      resolve(repositoryRoot, "patches/netlify-cli@26.2.0.patch") ||
    canonicalJson(normalizedSettings) !== canonicalJson(EXPECTED_WORKSPACE_SETTINGS)
  ) {
    fail("dependency-workspace-state-settings-invalid");
  }
  const normalized = {
    ...state,
    lastValidatedTimestamp: 0,
    projects: normalizedProjects,
    settings: normalizedSettings,
  };
  const expectedNormalized = {
    filteredInstall: false,
    lastValidatedTimestamp: 0,
    pnpmfiles: [],
    projects: EXPECTED_WORKSPACE_PROJECTS,
    settings: EXPECTED_WORKSPACE_SETTINGS,
  };
  if (canonicalJson(normalized) !== canonicalJson(expectedNormalized)) {
    fail("dependency-workspace-state-contract-invalid");
  }
  return Buffer.from(canonicalJson(expectedNormalized), "utf8");
}

function normalizeModulesStateBytes(bytes) {
  if (bytes.length <= 0 || bytes.length > 512 * 1024) {
    fail("dependency-modules-state-size-invalid");
  }
  const source = bytes.toString("utf8");
  if (!Buffer.from(source, "utf8").equals(bytes)) {
    fail("dependency-modules-state-utf8-invalid");
  }
  let state;
  try {
    state = JSON.parse(source);
  } catch {
    fail("dependency-modules-state-json-invalid");
  }
  if (
    state === null ||
    typeof state !== "object" ||
    Array.isArray(state) ||
    !Object.hasOwn(state, "prunedAt") ||
    typeof state.prunedAt !== "string"
  ) {
    fail("dependency-modules-state-contract-invalid");
  }
  const prunedAtPattern =
    /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (?:0[1-9]|[12]\d|3[01]) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d GMT$/u;
  if (
    !prunedAtPattern.test(state.prunedAt) ||
    new Date(state.prunedAt).toUTCString() !== state.prunedAt
  ) {
    fail("dependency-modules-state-pruned-at-invalid");
  }
  if ([...source.matchAll(/"prunedAt"\s*:/gu)].length !== 1) {
    fail("dependency-modules-state-pruned-at-line-invalid");
  }
  const matches = [...source.matchAll(/^ {2}"prunedAt": "([^"\r\n]+)",$/gmu)];
  if (matches.length !== 1 || matches[0][1] !== state.prunedAt || matches[0].index === undefined) {
    fail("dependency-modules-state-pruned-at-line-invalid");
  }
  const originalLine = matches[0][0];
  const normalizedLine = `  "prunedAt": "${NORMALIZED_PRUNED_AT}",`;
  if (originalLine.length !== normalizedLine.length) {
    fail("dependency-modules-state-pruned-at-width-invalid");
  }
  const normalizedSource =
    source.slice(0, matches[0].index) +
    normalizedLine +
    source.slice(matches[0].index + originalLine.length);
  return Buffer.from(normalizedSource, "utf8");
}

function hashPhysicalTreeNode(
  hash,
  root,
  confinementRoot,
  path,
  relativePath,
  semanticRepositoryRoot,
) {
  const before = lstatSync(path, { bigint: true });
  const mode = Number(before.mode & 0o7777n)
    .toString(8)
    .padStart(4, "0");
  if (before.isDirectory()) {
    updateTreeRecord(hash, ["directory", relativePath, mode]);
    const entries = readdirSync(path).sort(compareUtf8Names);
    for (const name of entries) {
      if (name.includes("\0") || name === "." || name === "..") {
        fail("dependency-tree-path-invalid");
      }
      const child = resolve(path, name);
      const childRelative = relative(root, child).split(sep).join("/");
      hashPhysicalTreeNode(
        hash,
        root,
        confinementRoot,
        child,
        childRelative,
        semanticRepositoryRoot,
      );
    }
    const after = lstatSync(path, { bigint: true });
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.mtimeNs !== after.mtimeNs ||
      before.ctimeNs !== after.ctimeNs
    ) {
      fail("dependency-tree-changed-during-hash");
    }
    return;
  }
  if (before.isSymbolicLink()) {
    const target = readlinkSync(path);
    let resolvedTarget;
    try {
      resolvedTarget = realpathSync(path);
    } catch {
      fail("dependency-tree-symlink-target-invalid");
    }
    if (!isWithin(confinementRoot, resolvedTarget)) {
      fail("dependency-tree-symlink-target-outside-repository");
    }
    updateTreeRecord(hash, ["symlink", relativePath, mode, target]);
    const after = lstatSync(path, { bigint: true });
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.mtimeNs !== after.mtimeNs ||
      before.ctimeNs !== after.ctimeNs ||
      readlinkSync(path) !== target
    ) {
      fail("dependency-tree-changed-during-hash");
    }
    return;
  }
  if (!before.isFile() || before.nlink !== 1n) {
    fail("dependency-tree-node-type-invalid");
  }
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = fstatSync(descriptor, { bigint: true });
    if (
      opened.dev !== before.dev ||
      opened.ino !== before.ino ||
      opened.mode !== before.mode ||
      opened.size !== before.size
    ) {
      fail("dependency-tree-file-descriptor-invalid");
    }
    if (semanticRepositoryRoot !== undefined && relativePath === WORKSPACE_STATE_RELATIVE_PATH) {
      if (opened.size <= 0n || opened.size > 64n * 1024n) {
        fail("dependency-workspace-state-size-invalid");
      }
      const raw = Buffer.allocUnsafe(Number(opened.size));
      let position = 0;
      while (position < raw.length) {
        const count = readSync(descriptor, raw, position, raw.length - position, position);
        if (count <= 0) fail("dependency-tree-file-short-read");
        position += count;
      }
      const normalized = normalizeWorkspaceStateBytes(raw, semanticRepositoryRoot);
      updateTreeRecord(hash, ["file", relativePath, mode, normalized.length.toString()]);
      hash.update(normalized);
    } else if (
      semanticRepositoryRoot !== undefined &&
      relativePath === MODULES_STATE_RELATIVE_PATH
    ) {
      if (opened.size <= 0n || opened.size > 512n * 1024n) {
        fail("dependency-modules-state-size-invalid");
      }
      const raw = Buffer.allocUnsafe(Number(opened.size));
      let position = 0;
      while (position < raw.length) {
        const count = readSync(descriptor, raw, position, raw.length - position, position);
        if (count <= 0) fail("dependency-tree-file-short-read");
        position += count;
      }
      const normalized = normalizeModulesStateBytes(raw);
      updateTreeRecord(hash, ["file", relativePath, mode, normalized.length.toString()]);
      hash.update(normalized);
    } else {
      updateTreeRecord(hash, ["file", relativePath, mode, before.size.toString()]);
      const buffer = Buffer.allocUnsafe(1024 * 1024);
      let position = 0;
      while (position < Number(opened.size)) {
        const count = readSync(
          descriptor,
          buffer,
          0,
          Math.min(buffer.length, Number(opened.size) - position),
          position,
        );
        if (count <= 0) fail("dependency-tree-file-short-read");
        hash.update(buffer.subarray(0, count));
        position += count;
      }
    }
    const after = fstatSync(descriptor, { bigint: true });
    if (
      opened.dev !== after.dev ||
      opened.ino !== after.ino ||
      opened.mode !== after.mode ||
      opened.size !== after.size ||
      opened.mtimeNs !== after.mtimeNs ||
      opened.ctimeNs !== after.ctimeNs
    ) {
      fail("dependency-tree-changed-during-hash");
    }
  } finally {
    closeSync(descriptor);
  }
}

export function calculatePhysicalDependencyTreeSha256(root) {
  const absoluteRoot = resolve(root);
  const confinementRoot = realpathSync(dirname(absoluteRoot));
  const stat = lstatSync(absoluteRoot);
  if (!stat.isDirectory() || stat.isSymbolicLink() || realpathSync(absoluteRoot) !== absoluteRoot) {
    fail("dependency-tree-root-invalid");
  }
  const hash = createHash("sha256");
  updateTreeRecord(hash, [GUARDED_LAUNCHER_SCHEMA, "physical-tree-v1"]);
  hashPhysicalTreeNode(hash, absoluteRoot, confinementRoot, absoluteRoot, ".");
  return hash.digest("hex");
}

export function calculateStrictPhysicalDependencyTreeSha256(root) {
  const absoluteRoot = realpathSync(resolve(root));
  const symlinks = trustedFind(
    [absoluteRoot, "-type", "l", "-print"],
    "toolchain-symlink-scan-failed",
  );
  if (symlinks.length !== 0) fail("toolchain-symlink-found");
  const hash = createHash("sha256");
  updateTreeRecord(hash, [GUARDED_LAUNCHER_SCHEMA, "physical-tree-v1"]);
  hashPhysicalTreeNode(hash, absoluteRoot, absoluteRoot, absoluteRoot, ".");
  return hash.digest("hex");
}

export function calculatePhysicalDependencyForestSha256(repositoryRoot, relativeRoots) {
  const root = realpathSync(resolve(repositoryRoot));
  const normalized = [...relativeRoots].sort(compareUtf8Names);
  if (new Set(normalized).size !== normalized.length) {
    fail("dependency-forest-root-list-invalid");
  }
  const hash = createHash("sha256");
  updateTreeRecord(hash, [GUARDED_LAUNCHER_SCHEMA, "physical-forest-v1"]);
  for (const relativeRoot of normalized) {
    if (
      relativeRoot.startsWith("/") ||
      relativeRoot.split("/").some((part) => part === "" || part === "." || part === "..")
    ) {
      fail("dependency-forest-root-path-invalid");
    }
    const absolute = resolve(root, relativeRoot);
    if (!isWithin(root, absolute)) fail("dependency-forest-root-path-invalid");
    const stat = lstatSync(absolute);
    if (!stat.isDirectory() || stat.isSymbolicLink() || realpathSync(absolute) !== absolute) {
      fail("dependency-forest-root-invalid");
    }
    updateTreeRecord(hash, ["forest-root", relativeRoot]);
    hashPhysicalTreeNode(hash, root, root, absolute, relativeRoot, root);
  }
  return hash.digest("hex");
}

function trustedFind(args, failureCode) {
  const result = spawnSync("/usr/bin/find", args, {
    encoding: "utf8",
    env: { LANG: "C", LC_ALL: "C", PATH: "/usr/bin:/bin" },
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.status !== 0) fail(failureCode);
  return result.stdout;
}

function assertDependencyForestLayout() {
  const found = trustedFind(
    [REPOSITORY_ROOT, "-type", "d", "-name", "node_modules", "-prune", "-print"],
    "dependency-root-discovery-failed",
  )
    .split("\n")
    .filter(Boolean)
    .map((path) => relative(REPOSITORY_ROOT, path).split(sep).join("/"))
    .sort(compareUtf8Names);
  if (!sameSorted(found, DEPENDENCY_ROOT_PATHS) || new Set(found).size !== found.length) {
    fail("dependency-root-inventory-mismatch");
  }
}

function assertNoDatalessPaths(paths, label) {
  for (const path of paths) {
    const output = trustedFind(
      [path, "-flags", "+dataless", "-print"],
      `${label}-dataless-scan-failed`,
    );
    if (output.length !== 0) fail(`${label}-dataless-node-found`);
  }
}

function assertDependencyTreeIntegrity() {
  assertDependencyForestLayout();
  const roots = DEPENDENCY_ROOT_PATHS.map((path) => resolve(REPOSITORY_ROOT, path));
  assertNoDatalessPaths(roots, "dependency");
  const actual = calculatePhysicalDependencyForestSha256(REPOSITORY_ROOT, DEPENDENCY_ROOT_PATHS);
  if (actual !== EXPECTED_DEPENDENCY_FOREST_SHA256) {
    fail("dependency-forest-integrity-mismatch");
  }
  assertNoDatalessPaths(roots, "dependency");
}

function isWithin(parent, candidate) {
  const path = relative(parent, candidate);
  return path === "" || (path !== ".." && !path.startsWith(`..${sep}`));
}

export function calculatePhysicalRegularFileSha256(path) {
  const absolute = resolve(path);
  const parent = realpathSync(dirname(absolute));
  if (realpathSync(absolute) !== absolute) fail("toolchain-file-path-invalid");
  const hash = createHash("sha256");
  updateTreeRecord(hash, [GUARDED_LAUNCHER_SCHEMA, "physical-file-v1"]);
  hashPhysicalTreeNode(hash, parent, parent, absolute, relative(parent, absolute));
  return hash.digest("hex");
}

export function assertCorepackHomeTopology(corepackHome = COREPACK_HOME) {
  const root = resolve(corepackHome);
  const lkg = resolve(root, "lastKnownGood.json");
  const v1 = resolve(root, "v1");
  const pnpm = resolve(v1, "pnpm");
  const version = resolve(pnpm, "11.13.0");
  assertExactDirectory(root, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (!sameSorted(readdirSync(root), ["lastKnownGood.json", "v1"])) {
    fail("corepack-home-entry-inventory-invalid");
  }
  assertExactDirectory(v1, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (!sameSorted(readdirSync(v1), ["pnpm"])) fail("corepack-v1-entry-inventory-invalid");
  assertExactDirectory(pnpm, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (!sameSorted(readdirSync(pnpm), ["11.13.0"])) {
    fail("corepack-pnpm-entry-inventory-invalid");
  }
  assertExactDirectory(version, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);

  let descriptor;
  try {
    const pathBefore = assertExactRegularFile(lkg, 0o644, EXPECTED_UID, EXPECTED_CONFIG_GID);
    descriptor = openSync(lkg, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const before = fstatSync(descriptor);
    if (
      !before.isFile() ||
      before.nlink !== 1 ||
      before.uid !== EXPECTED_UID ||
      before.gid !== EXPECTED_CONFIG_GID ||
      modeOf(before) !== 0o644 ||
      before.dev !== pathBefore.dev ||
      before.ino !== pathBefore.ino ||
      before.size !== 24
    ) {
      fail("corepack-lkg-file-contract-invalid");
    }
    const source = readFileSync(descriptor, "utf8");
    const after = fstatSync(descriptor);
    const pathAfter = lstatSync(lkg);
    if (
      source !== '{\n  "pnpm": "11.13.0"\n}\n' ||
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs ||
      before.dev !== pathAfter.dev ||
      before.ino !== pathAfter.ino ||
      before.size !== pathAfter.size ||
      before.mtimeMs !== pathAfter.mtimeMs ||
      before.ctimeMs !== pathAfter.ctimeMs
    ) {
      fail("corepack-lkg-content-or-stability-invalid");
    }
  } catch (error) {
    if (error instanceof GuardedLauncherError) throw error;
    fail("corepack-lkg-read-invalid");
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function assertToolchainIntegrity() {
  assertCorepackHomeTopology();
  assertExactDirectory(dirname(NODE_EXECUTABLE), 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  assertExactRegularFile(NODE_EXECUTABLE, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  assertExactDirectory(COREPACK_RUNTIME_ROOT, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  assertExactDirectory(PNPM_RUNTIME_ROOT, 0o755, EXPECTED_UID, EXPECTED_CONFIG_GID);
  const corepackLink = lstatSync(COREPACK_EXECUTABLE_LINK);
  if (
    !corepackLink.isSymbolicLink() ||
    corepackLink.nlink !== 1 ||
    corepackLink.uid !== EXPECTED_UID ||
    corepackLink.gid !== EXPECTED_CONFIG_GID ||
    modeOf(corepackLink) !== 0o755 ||
    readlinkSync(COREPACK_EXECUTABLE_LINK) !== COREPACK_EXECUTABLE_TARGET ||
    realpathSync(COREPACK_EXECUTABLE_LINK) !==
      resolve(dirname(COREPACK_EXECUTABLE_LINK), COREPACK_EXECUTABLE_TARGET)
  ) {
    fail("corepack-executable-link-invalid");
  }
  assertNoDatalessPaths([NODE_EXECUTABLE, COREPACK_RUNTIME_ROOT, PNPM_RUNTIME_ROOT], "toolchain");
  if (
    calculatePhysicalRegularFileSha256(NODE_EXECUTABLE) !== EXPECTED_NODE_EXECUTABLE_SHA256 ||
    calculateStrictPhysicalDependencyTreeSha256(COREPACK_RUNTIME_ROOT) !==
      EXPECTED_COREPACK_TREE_SHA256 ||
    calculateStrictPhysicalDependencyTreeSha256(PNPM_RUNTIME_ROOT) !== EXPECTED_PNPM_TREE_SHA256
  ) {
    fail("toolchain-integrity-mismatch");
  }
  const pnpmManifest = JSON.parse(readFileSync(resolve(PNPM_RUNTIME_ROOT, "package.json"), "utf8"));
  if (pnpmManifest.version !== "11.13.0") fail("pnpm-runtime-version-mismatch");
  const nodeVersion = spawnSync(NODE_EXECUTABLE, ["--version"], {
    encoding: "utf8",
    env: { LANG: "C", LC_ALL: "C", PATH: "/usr/bin:/bin" },
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (nodeVersion.status !== 0 || nodeVersion.stdout.trim() !== "v24.18.0") {
    fail("node-runtime-version-mismatch");
  }
}

function assertPinnedNetlifyApi() {
  const packagePath = resolve(NODE_MODULES_ROOT, "netlify-cli/package.json");
  const packageRealPath = realpathSync(packagePath);
  const packageRoot = dirname(packageRealPath);
  const packageManifest = JSON.parse(readFileSync(packageRealPath, "utf8"));
  const rootManifest = JSON.parse(readFileSync(resolve(REPOSITORY_ROOT, "package.json"), "utf8"));
  const patchPath = resolve(REPOSITORY_ROOT, "patches/netlify-cli@26.2.0.patch");
  const patchBytes = readFileSync(patchPath);
  const guardPath = resolve(packageRoot, "dist/utils/deploy/agng-guard.js");
  const deployCommandPath = resolve(packageRoot, "dist/commands/deploy/deploy.js");
  const deployPath = resolve(packageRoot, "dist/utils/deploy/deploy-site.js");
  const hashFunctionsPath = resolve(packageRoot, "dist/utils/deploy/hash-fns.js");
  const featureFlagsPath = resolve(packageRoot, "dist/utils/feature-flags.js");
  const apiPath = resolve(packageRoot, "dist/index.js");
  const cliEntrypoint = resolve(packageRoot, "bin/run.js");
  if (
    !isWithin(resolve(NODE_MODULES_ROOT, ".pnpm"), packageRealPath) ||
    packageManifest.version !== EXPECTED_NETLIFY_CLI_VERSION ||
    rootManifest.devDependencies?.["netlify-cli"] !== EXPECTED_NETLIFY_CLI_VERSION ||
    sha256(patchBytes) !== EXPECTED_PATCH_SHA256 ||
    !readFileSync(guardPath, "utf8").includes("AGNG_GUARDED_DEPLOY_PATCH_V1") ||
    sha256(readFileSync(deployCommandPath)) !== EXPECTED_NETLIFY_CLI_DEPLOY_COMMAND_SHA256 ||
    !readFileSync(deployCommandPath, "utf8").includes("freezeNetlifyRegionalBlobPayload") ||
    !readFileSync(deployCommandPath, "utf8").includes(
      "rememberBeforeBlobsAttestation(frozenBlobs.attestation, frozenBlobs.entries)",
    ) ||
    sha256(readFileSync(deployPath)) !== EXPECTED_NETLIFY_CLI_DEPLOY_SITE_SHA256 ||
    !readFileSync(deployPath, "utf8").includes("guardNetlifyPreUpload") ||
    !readFileSync(deployPath, "utf8").includes("uploadFrozenBlobs") ||
    sha256(readFileSync(hashFunctionsPath)) !== EXPECTED_NETLIFY_CLI_HASH_FNS_SHA256 ||
    !readFileSync(hashFunctionsPath, "utf8").includes(
      "event_subscriptions: curr.eventSubscriptions",
    ) ||
    !readFileSync(featureFlagsPath, "utf8").includes("AGNG_ZISI_INSTRUMENTATION_DISABLED_V1") ||
    !readFileSync(featureFlagsPath, "utf8").includes("zisi_add_instrumentation_loader: false") ||
    lstatSync(cliEntrypoint).isSymbolicLink() ||
    realpathSync(cliEntrypoint) !== cliEntrypoint ||
    !isWithin(packageRoot, cliEntrypoint) ||
    realpathSync(apiPath) !== apiPath ||
    !isWithin(packageRoot, apiPath)
  ) {
    fail("pinned-netlify-api-integrity-invalid");
  }

  const netlifyBuildEntryPath = realpathSync(
    createRequire(packageRealPath).resolve("@netlify/build"),
  );
  const netlifyBuildRoot = dirname(dirname(netlifyBuildEntryPath));
  const netlifyBuildManifest = JSON.parse(
    readFileSync(resolve(netlifyBuildRoot, "package.json"), "utf8"),
  );
  const netlifyBuildPatchPath = resolve(
    REPOSITORY_ROOT,
    `patches/@netlify+build@${EXPECTED_NETLIFY_BUILD_VERSION}.patch`,
  );
  const netlifyBuildUploaderPath = resolve(
    netlifyBuildRoot,
    "lib/plugins_core/blobs_upload/index.js",
  );
  if (
    !isWithin(resolve(NODE_MODULES_ROOT, ".pnpm"), netlifyBuildEntryPath) ||
    netlifyBuildManifest.version !== EXPECTED_NETLIFY_BUILD_VERSION ||
    lstatSync(netlifyBuildPatchPath).isSymbolicLink() ||
    sha256(readFileSync(netlifyBuildPatchPath)) !== EXPECTED_NETLIFY_BUILD_PATCH_SHA256 ||
    !readFileSync(netlifyBuildPatchPath, "utf8").includes("AGNG_FROZEN_BLOB_UPLOAD_V1") ||
    !readFileSync(netlifyBuildPatchPath, "utf8").includes(
      EXPECTED_NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL,
    ) ||
    lstatSync(netlifyBuildEntryPath).isSymbolicLink() ||
    lstatSync(netlifyBuildUploaderPath).isSymbolicLink() ||
    realpathSync(netlifyBuildEntryPath) !== netlifyBuildEntryPath ||
    realpathSync(netlifyBuildUploaderPath) !== netlifyBuildUploaderPath ||
    sha256(readFileSync(netlifyBuildEntryPath)) !== EXPECTED_NETLIFY_BUILD_ROOT_SHA256 ||
    sha256(readFileSync(netlifyBuildUploaderPath)) !== EXPECTED_NETLIFY_BUILD_UPLOADER_SHA256 ||
    !readFileSync(netlifyBuildEntryPath, "utf8").includes("uploadFrozenBlobs") ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes("AGNG_FROZEN_BLOB_UPLOAD_V1") ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes(
      EXPECTED_NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL,
    ) ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes("export const uploadFrozenBlobs")
  ) {
    fail("pinned-netlify-build-integrity-invalid");
  }
  return apiPath;
}

function assertPostBuildArtifactRoots(roots, artifactSetSha256, unitId) {
  const rootNames =
    unitId === "member"
      ? ["edgeManifest", "functions", "publish", "regionalBlobs"]
      : ["functions", "publish"];
  if (
    !hasExactKeys(roots, rootNames) ||
    typeof artifactSetSha256 !== "string" ||
    !SHA256_PATTERN.test(artifactSetSha256) ||
    sha256(Buffer.from(JSON.stringify(roots), "utf8")) !== artifactSetSha256
  ) {
    fail("deploy-guard-artifact-set-invalid");
  }
  for (const rootName of rootNames) {
    const root = roots[rootName];
    const rootKeys =
      rootName === "regionalBlobs" ? ["files", "name", "policyVersion"] : ["files", "name"];
    if (
      !hasExactKeys(root, rootKeys) ||
      root.name !== rootName ||
      !Array.isArray(root.files) ||
      root.files.length === 0
    ) {
      fail("deploy-guard-artifact-root-invalid");
    }
    const paths = new Set();
    for (const file of root.files) {
      if (
        !hasExactKeys(file, ["bytes", "path", "sha256"]) ||
        !Number.isSafeInteger(file.bytes) ||
        file.bytes < 0 ||
        typeof file.path !== "string" ||
        file.path.length === 0 ||
        file.path.startsWith("/") ||
        file.path.includes("\\") ||
        file.path.normalize("NFC") !== file.path ||
        file.path
          .split("/")
          .some((segment) => segment === "" || segment === "." || segment === "..") ||
        paths.has(file.path) ||
        typeof file.sha256 !== "string" ||
        !SHA256_PATTERN.test(file.sha256)
      ) {
        fail("deploy-guard-artifact-file-invalid");
      }
      paths.add(file.path);
    }
  }
  if (unitId === "member") {
    if (
      roots.regionalBlobs.policyVersion !== "agng-next-regional-blobs-v1" ||
      roots.edgeManifest.files.length !== 1 ||
      !roots.edgeManifest.files[0].path.endsWith("/.netlify/edge-functions/manifest.json") ||
      roots.regionalBlobs.files.length !== 15 ||
      roots.regionalBlobs.files.some(
        ({ path }) => !path.includes("/.netlify/deploy/v1/blobs/deploy/"),
      )
    ) {
      fail("deploy-guard-member-authority-invalid");
    }
  }
  return roots.functions.files;
}

function assertMemberPostBuildBinding(memberNextHandler, functionFiles) {
  if (
    !hasExactKeys(memberNextHandler, [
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
    memberNextHandler.policyVersion !== EXPECTED_MEMBER_SANITIZER_POLICY ||
    memberNextHandler.runtimeRoot !== EXPECTED_MEMBER_RUNTIME_ROOT ||
    JSON.stringify(memberNextHandler.generatedEntries) !==
      JSON.stringify(EXPECTED_MEMBER_GENERATED_ENTRIES) ||
    !Number.isSafeInteger(memberNextHandler.archiveEntryCount) ||
    !Number.isSafeInteger(memberNextHandler.handlerTreeNodeCount) ||
    memberNextHandler.handlerTreeNodeCount <= 0 ||
    memberNextHandler.handlerTreeNodeCount + EXPECTED_MEMBER_GENERATED_ENTRIES.length !==
      memberNextHandler.archiveEntryCount ||
    !Number.isSafeInteger(memberNextHandler.excludedNativeCount) ||
    (memberNextHandler.excludedNativeCount !== 0 &&
      memberNextHandler.excludedNativeCount !== EXPECTED_MEMBER_NATIVE_EXCLUSION_COUNT) ||
    !Number.isSafeInteger(memberNextHandler.replacementCount) ||
    memberNextHandler.replacementCount <= 0
  ) {
    fail("deploy-guard-member-binding-invalid");
  }
  for (const name of [
    "archiveSha256",
    "bindingSha256",
    "excludedNativeInventorySha256",
    "handlerTreeInventorySha256",
  ]) {
    if (
      typeof memberNextHandler[name] !== "string" ||
      !SHA256_PATTERN.test(memberNextHandler[name])
    ) {
      fail("deploy-guard-member-binding-invalid");
    }
  }
  const summary = {
    archiveEntryCount: memberNextHandler.archiveEntryCount,
    archiveSha256: memberNextHandler.archiveSha256,
    excludedNativeCount: memberNextHandler.excludedNativeCount,
    excludedNativeInventorySha256: memberNextHandler.excludedNativeInventorySha256,
    generatedEntries: memberNextHandler.generatedEntries,
    handlerTreeInventorySha256: memberNextHandler.handlerTreeInventorySha256,
    handlerTreeNodeCount: memberNextHandler.handlerTreeNodeCount,
    policyVersion: memberNextHandler.policyVersion,
    runtimeRoot: memberNextHandler.runtimeRoot,
  };
  if (sha256(Buffer.from(JSON.stringify(summary), "utf8")) !== memberNextHandler.bindingSha256) {
    fail("deploy-guard-member-binding-invalid");
  }
  const handlerArchiveName = "___netlify-server-handler.zip";
  const handlerArchives = functionFiles.filter(
    (file) => file.path === handlerArchiveName || file.path.endsWith(`/${handlerArchiveName}`),
  );
  if (
    handlerArchives.length !== 1 ||
    handlerArchives[0].sha256 !== memberNextHandler.archiveSha256
  ) {
    fail("deploy-guard-member-archive-mismatch");
  }
}

export function assertExactDeployEvidenceTopology(evidenceDirectory, head) {
  if (!/^[0-9a-f]{40}$/u.test(head)) fail("deploy-evidence-head-invalid");
  const preliminaryDirectory = resolve(evidenceDirectory, "preliminary");
  const commitDirectory = resolve(preliminaryDirectory, head);
  const evidenceFile = resolve(commitDirectory, `${TARGET_INVENTORY_SHA256}.json`);
  const invocationIdPattern =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
  const exactEntries = (path, expected, code) => {
    let entries;
    try {
      entries = readdirSync(path).sort(compareUtf8Names);
    } catch {
      fail(code);
    }
    if (!sameSorted(entries, expected) || new Set(entries).size !== entries.length) fail(code);
  };
  const readExactEvidenceFile = (path, codePrefix) => {
    let source;
    let descriptor;
    try {
      const pathBefore = assertExactRegularFile(path, 0o600, EXPECTED_UID);
      descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
      const before = fstatSync(descriptor);
      if (
        !before.isFile() ||
        before.nlink !== 1 ||
        before.uid !== EXPECTED_UID ||
        modeOf(before) !== 0o600 ||
        before.size <= 0 ||
        before.size > 8 * 1024 * 1024 ||
        before.dev !== pathBefore.dev ||
        before.ino !== pathBefore.ino
      ) {
        fail(`${codePrefix}-file-contract-invalid`);
      }
      source = readFileSync(descriptor, "utf8");
      const after = fstatSync(descriptor);
      const pathAfter = lstatSync(path);
      if (
        before.dev !== after.dev ||
        before.ino !== after.ino ||
        before.size !== after.size ||
        before.mtimeMs !== after.mtimeMs ||
        before.ctimeMs !== after.ctimeMs ||
        before.dev !== pathAfter.dev ||
        before.ino !== pathAfter.ino ||
        before.size !== pathAfter.size ||
        before.mtimeMs !== pathAfter.mtimeMs ||
        before.ctimeMs !== pathAfter.ctimeMs ||
        !pathAfter.isFile() ||
        pathAfter.isSymbolicLink() ||
        pathAfter.nlink !== 1 ||
        pathAfter.uid !== EXPECTED_UID ||
        modeOf(pathAfter) !== 0o600
      ) {
        fail(`${codePrefix}-changed-during-read`);
      }
    } catch (error) {
      if (error instanceof GuardedLauncherError) throw error;
      fail(`${codePrefix}-file-read-invalid`);
    } finally {
      if (descriptor !== undefined) closeSync(descriptor);
    }
    try {
      return JSON.parse(source);
    } catch {
      fail(`${codePrefix}-json-invalid`);
    }
  };
  assertExactDirectory(evidenceDirectory, 0o700, EXPECTED_UID);
  exactEntries(
    evidenceDirectory,
    [...Object.keys(SITE_CONTRACT), "preliminary"],
    "deploy-evidence-base-topology-invalid",
  );
  assertExactDirectory(preliminaryDirectory, 0o700, EXPECTED_UID);
  exactEntries(preliminaryDirectory, [head], "deploy-evidence-preliminary-topology-invalid");
  assertExactDirectory(commitDirectory, 0o700, EXPECTED_UID);
  exactEntries(
    commitDirectory,
    [`${TARGET_INVENTORY_SHA256}.json`],
    "deploy-evidence-commit-topology-invalid",
  );
  const evidence = readExactEvidenceFile(evidenceFile, "deploy-evidence");
  if (
    evidence === null ||
    typeof evidence !== "object" ||
    Array.isArray(evidence) ||
    evidence.schemaVersion !== "agng-netlify-artifact-evidence-v1" ||
    evidence.commit !== head ||
    evidence.targetInventorySha256 !== TARGET_INVENTORY_SHA256 ||
    evidence.units === null ||
    typeof evidence.units !== "object" ||
    Array.isArray(evidence.units) ||
    !sameSorted(Object.keys(evidence.units), Object.keys(SITE_CONTRACT))
  ) {
    fail("deploy-evidence-identity-invalid");
  }
  for (const [unit, expected] of Object.entries(SITE_CONTRACT)) {
    const identity = evidence.units[unit];
    if (
      identity === null ||
      typeof identity !== "object" ||
      Array.isArray(identity) ||
      identity.siteId !== expected.id ||
      typeof identity.functionBundleInputsSha256 !== "string" ||
      !SHA256_PATTERN.test(identity.functionBundleInputsSha256)
    ) {
      fail("deploy-evidence-site-identity-invalid");
    }
  }

  for (const [unit, expected] of Object.entries(SITE_CONTRACT)) {
    const unitDirectory = resolve(evidenceDirectory, unit);
    const siteDirectory = resolve(unitDirectory, expected.id);
    assertExactDirectory(unitDirectory, 0o700, EXPECTED_UID);
    exactEntries(unitDirectory, [expected.id], "deploy-guard-unit-topology-invalid");
    assertExactDirectory(siteDirectory, 0o700, EXPECTED_UID);
    let invocationEntries;
    try {
      invocationEntries = readdirSync(siteDirectory).sort(compareUtf8Names);
    } catch {
      fail("deploy-guard-site-topology-invalid");
    }
    if (invocationEntries.length !== 1 || !invocationIdPattern.test(invocationEntries[0] ?? "")) {
      fail("deploy-guard-site-topology-invalid");
    }
    const invocationId = invocationEntries[0];
    const invocationDirectory = resolve(siteDirectory, invocationId);
    const guardEvidenceFile = resolve(invocationDirectory, `${head}.json`);
    assertExactDirectory(invocationDirectory, 0o700, EXPECTED_UID);
    exactEntries(invocationDirectory, [`${head}.json`], "deploy-guard-invocation-topology-invalid");
    const guardEvidence = readExactEvidenceFile(guardEvidenceFile, "deploy-guard-evidence");
    if (
      guardEvidence === null ||
      typeof guardEvidence !== "object" ||
      Array.isArray(guardEvidence) ||
      guardEvidence.schemaVersion !== EXPECTED_POSTBUILD_EVIDENCE_SCHEMA ||
      guardEvidence.unitId !== unit ||
      guardEvidence.siteId !== expected.id ||
      guardEvidence.commit !== head ||
      guardEvidence.providerDeployId !== null ||
      guardEvidence.guardInvocationId !== invocationId ||
      guardEvidence.deployKey !== invocationId ||
      typeof guardEvidence.functionBundleInputsSha256 !== "string" ||
      !SHA256_PATTERN.test(guardEvidence.functionBundleInputsSha256) ||
      guardEvidence.functionBundleInputsSha256 !== evidence.units[unit].functionBundleInputsSha256
    ) {
      fail("deploy-guard-evidence-identity-invalid");
    }
    const functionFiles = assertPostBuildArtifactRoots(
      guardEvidence.roots,
      guardEvidence.artifactSetSha256,
      unit,
    );
    if (unit === "member") {
      assertMemberPostBuildBinding(guardEvidence.memberNextHandler, functionFiles);
    } else if (guardEvidence.memberNextHandler !== null) {
      fail("deploy-guard-member-binding-unexpected");
    }
  }
}

function scanSafeBaselineEvidenceTopology(evidenceDirectory, head) {
  if (!/^[0-9a-f]{40}$/u.test(head)) {
    fail("safe-baseline-evidence-contract-invalid");
  }
  validateVersionedSafeBaseline({
    providerProjection: structuredClone(expectedSafeBaselineProviderProjection()),
    repositoryRoot: REPOSITORY_ROOT,
  });
  assertExactDirectory(evidenceDirectory, 0o700, EXPECTED_UID);
  const rootEntries = readdirSync(evidenceDirectory);
  if (rootEntries.some((entry) => !Object.hasOwn(SITE_CONTRACT, entry))) {
    fail("safe-baseline-evidence-root-topology-invalid");
  }
  const observed = Object.fromEntries(Object.keys(SITE_CONTRACT).map((unit) => [unit, []]));
  for (const [unit, site] of Object.entries(SITE_CONTRACT)) {
    const unitDirectory = resolve(evidenceDirectory, unit);
    if (!rootEntries.includes(unit)) continue;
    const siteDirectory = resolve(unitDirectory, site.id);
    assertExactDirectory(unitDirectory, 0o700, EXPECTED_UID);
    if (!sameSorted(readdirSync(unitDirectory), [site.id])) {
      fail("safe-baseline-evidence-unit-topology-invalid");
    }
    assertExactDirectory(siteDirectory, 0o700, EXPECTED_UID);
    const deployIds = readdirSync(siteDirectory).sort();
    if (
      deployIds.length > 2 ||
      new Set(deployIds).size !== deployIds.length ||
      deployIds.some((deployId) => !NETLIFY_DEPLOY_ID_PATTERN.test(deployId))
    ) {
      fail("safe-baseline-evidence-site-topology-invalid");
    }
    observed[unit] = deployIds;
    for (const deployId of deployIds) {
      const deployDirectory = resolve(siteDirectory, deployId);
      const evidencePath = resolve(deployDirectory, `${head}.preupload.json`);
      assertExactDirectory(deployDirectory, 0o700, EXPECTED_UID);
      if (!sameSorted(readdirSync(deployDirectory), [`${head}.preupload.json`])) {
        fail("safe-baseline-evidence-deploy-topology-invalid");
      }
      const stat = assertExactRegularFile(evidencePath, 0o600, EXPECTED_UID);
      if (stat.size <= 0 || stat.size > 32 * 1024) {
        fail("safe-baseline-evidence-file-contract-invalid");
      }
      let evidence;
      try {
        evidence = JSON.parse(readFileSync(evidencePath, "utf8"));
      } catch {
        fail("safe-baseline-evidence-json-invalid");
      }
      if (
        !hasExactKeys(evidence, [
          "baselineVersion",
          "commit",
          "createdAt",
          "guardInvocationId",
          "guardNonceSha256",
          "payload",
          "payloadSha256",
          "providerDeployId",
          "schemaVersion",
          "siteId",
          "unitId",
        ]) ||
        evidence.schemaVersion !== "agng-netlify-safe-baseline-preupload-evidence-v1" ||
        evidence.baselineVersion !== SAFE_BASELINE_VERSION ||
        evidence.commit !== head ||
        evidence.providerDeployId !== deployId ||
        evidence.siteId !== site.id ||
        evidence.unitId !== unit ||
        typeof evidence.guardInvocationId !== "string" ||
        typeof evidence.guardNonceSha256 !== "string" ||
        !SHA256_PATTERN.test(evidence.guardNonceSha256) ||
        !hasExactKeys(evidence.payload, [
          "config",
          "files",
          "functions",
          "providerProjectionSha256",
          "safeBaselineEvidenceSha256",
        ]) ||
        evidence.payload.config !== null ||
        !Array.isArray(evidence.payload.functions) ||
        evidence.payload.functions.length !== 0 ||
        !Array.isArray(evidence.payload.files) ||
        evidence.payload.files.length !== 1 ||
        !hasExactKeys(evidence.payload.files[0], ["bytes", "path", "sha256"]) ||
        evidence.payload.files[0].bytes !== SAFE_BASELINE_404_BYTES ||
        evidence.payload.files[0].path !== SAFE_BASELINE_404_PATH ||
        evidence.payload.files[0].sha256 !== SAFE_BASELINE_404_SHA256 ||
        !SHA256_PATTERN.test(evidence.payload.providerProjectionSha256) ||
        !SHA256_PATTERN.test(evidence.payload.safeBaselineEvidenceSha256) ||
        !SHA256_PATTERN.test(evidence.payloadSha256) ||
        evidence.payloadSha256 !== sha256(Buffer.from(JSON.stringify(evidence.payload), "utf8"))
      ) {
        fail("safe-baseline-evidence-identity-invalid");
      }
    }
  }
  return Object.freeze(
    Object.fromEntries(
      Object.entries(observed).map(([unit, deployIds]) => [unit, Object.freeze([...deployIds])]),
    ),
  );
}

export function assertSafeBaselineEvidenceTopology(
  evidenceDirectory,
  head,
  expectedDeploysPerSite,
  expectedDeployIds = undefined,
) {
  if (
    !Number.isInteger(expectedDeploysPerSite) ||
    expectedDeploysPerSite < 1 ||
    expectedDeploysPerSite > 2
  ) {
    fail("safe-baseline-evidence-contract-invalid");
  }
  const observed = scanSafeBaselineEvidenceTopology(evidenceDirectory, head);
  for (const unit of Object.keys(SITE_CONTRACT)) {
    const deployIds = observed[unit];
    if (deployIds.length !== expectedDeploysPerSite) {
      fail("safe-baseline-evidence-site-topology-invalid");
    }
    const expectedForUnit = expectedDeployIds?.[unit];
    if (
      expectedForUnit !== undefined &&
      (!Array.isArray(expectedForUnit) || !sameSorted(deployIds, expectedForUnit))
    ) {
      fail("safe-baseline-evidence-deploy-identity-mismatch");
    }
  }
  return observed;
}

function safeBaselineReleaseIdentity(head) {
  const rehearsed = validateVersionedSafeBaseline({
    providerProjection: structuredClone(expectedSafeBaselineProviderProjection()),
    repositoryRoot: REPOSITORY_ROOT,
  });
  return createSafeBaselineReleaseIdentity({
    commit: head,
    targetInventorySha256: TARGET_INVENTORY_SHA256,
    safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
    safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
    sites: SAFE_BASELINE_RELEASE_DEPLOY_ORDER.map((unitId) => ({
      unitId,
      siteId: SITE_CONTRACT[unitId].id,
      productionOrigin: SITE_CONTRACT[unitId].origin,
    })),
  });
}

function readSafeReleaseSeal(path, ownerUid) {
  let descriptor;
  try {
    const pathBefore = assertExactRegularFile(path, 0o600, ownerUid);
    if (pathBefore.size <= 0 || pathBefore.size > 256 * 1024) {
      fail("safe-release-seal-file-contract-invalid");
    }
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const before = fstatSync(descriptor);
    if (
      pathBefore.dev !== before.dev ||
      pathBefore.ino !== before.ino ||
      pathBefore.mode !== before.mode ||
      pathBefore.uid !== before.uid ||
      pathBefore.nlink !== before.nlink ||
      pathBefore.size !== before.size ||
      pathBefore.mtimeMs !== before.mtimeMs ||
      pathBefore.ctimeMs !== before.ctimeMs
    ) {
      fail("safe-release-seal-file-raced");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) fail("safe-release-seal-file-read-short");
      offset += count;
    }
    const after = fstatSync(descriptor);
    const pathAfter = assertExactRegularFile(path, 0o600, ownerUid);
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.uid !== after.uid ||
      before.nlink !== after.nlink ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs ||
      before.dev !== pathAfter.dev ||
      before.ino !== pathAfter.ino ||
      before.mode !== pathAfter.mode ||
      before.uid !== pathAfter.uid ||
      before.nlink !== pathAfter.nlink ||
      before.size !== pathAfter.size ||
      before.mtimeMs !== pathAfter.mtimeMs ||
      before.ctimeMs !== pathAfter.ctimeMs
    ) {
      fail("safe-release-seal-file-raced");
    }
    return JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    if (error instanceof GuardedLauncherError) throw error;
    fail("safe-release-seal-json-invalid");
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function checkpointDeployMap(checkpoint, key) {
  return Object.fromEntries(
    Object.keys(SITE_CONTRACT).map((unitId) => {
      const step = checkpoint.steps.find((candidate) => candidate.unitId === unitId);
      const deployId = step?.[key];
      if (!NETLIFY_DEPLOY_ID_PATTERN.test(deployId ?? "")) {
        fail("safe-release-checkpoint-deploy-binding-invalid");
      }
      return [unitId, deployId];
    }),
  );
}

function checkpointContainmentMap(checkpoint) {
  return Object.fromEntries(
    Object.keys(SITE_CONTRACT).map((unitId) => {
      const step = checkpoint.steps.find((candidate) => candidate.unitId === unitId);
      const digest = step?.providerEvidence?.containment?.containmentSha256;
      if (
        step?.state !== "completed" ||
        typeof digest !== "string" ||
        !SHA256_PATTERN.test(digest)
      ) {
        fail("safe-release-checkpoint-containment-invalid");
      }
      return [unitId, digest];
    }),
  );
}

function rejectedDeploySealBinding(seal, expectedReleaseId) {
  const roles = ["baseline", "successor", "restore"];
  if (
    !hasExactKeys(seal, [
      "baselineDeployIds",
      "checkpointSha256",
      "commit",
      "containmentSha256",
      "manualDashboardGate",
      "releaseId",
      "safeBaselineEvidenceSha256",
      "safeBaselineProviderProjectionSha256",
      "schemaVersion",
      "sealSha256",
      "sealedAt",
      "sites",
      "successorDeployIds",
      "targetInventorySha256",
    ]) ||
    seal.schemaVersion !== SAFE_RELEASE_SEAL_SCHEMA ||
    seal.releaseId !== expectedReleaseId ||
    typeof seal.commit !== "string" ||
    !/^[0-9a-f]{40}$/u.test(seal.commit) ||
    typeof seal.sealedAt !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(seal.sealedAt) ||
    !hasExactKeys(seal.baselineDeployIds, Object.keys(SITE_CONTRACT)) ||
    !hasExactKeys(seal.successorDeployIds, Object.keys(SITE_CONTRACT)) ||
    Object.keys(SITE_CONTRACT).some(
      (unitId) =>
        !NETLIFY_DEPLOY_ID_PATTERN.test(seal.baselineDeployIds[unitId]) ||
        !NETLIFY_DEPLOY_ID_PATTERN.test(seal.successorDeployIds[unitId]) ||
        seal.baselineDeployIds[unitId] === seal.successorDeployIds[unitId],
    ) ||
    !hasExactKeys(seal.checkpointSha256, roles) ||
    roles.some((role) => !SHA256_PATTERN.test(seal.checkpointSha256[role])) ||
    !hasExactKeys(seal.containmentSha256, roles) ||
    roles.some(
      (role) =>
        !hasExactKeys(seal.containmentSha256[role], Object.keys(SITE_CONTRACT)) ||
        Object.keys(SITE_CONTRACT).some(
          (unitId) => !SHA256_PATTERN.test(seal.containmentSha256[role][unitId]),
        ),
    ) ||
    canonicalJson(seal.manualDashboardGate) !==
      canonicalJson(EXPECTED_SAFE_BASELINE_MANUAL_DASHBOARD_GATE) ||
    typeof seal.sealSha256 !== "string" ||
    !SHA256_PATTERN.test(seal.sealSha256)
  ) {
    fail("rejected-deploy-receipt-seal-contract-invalid");
  }
  const release = safeBaselineReleaseIdentity(seal.commit);
  const { sealSha256, ...unsigned } = seal;
  if (
    release.releaseId !== expectedReleaseId ||
    seal.targetInventorySha256 !== TARGET_INVENTORY_SHA256 ||
    seal.safeBaselineEvidenceSha256 !== release.safeBaselineEvidenceSha256 ||
    seal.safeBaselineProviderProjectionSha256 !== release.safeBaselineProviderProjectionSha256 ||
    !Array.isArray(seal.sites) ||
    canonicalJson(seal.sites) !== canonicalJson(release.sites) ||
    sealSha256 !== sha256(Buffer.from(canonicalJson(unsigned), "utf8"))
  ) {
    fail("rejected-deploy-receipt-seal-binding-invalid");
  }
  return Object.freeze({
    commit: seal.commit,
    releaseId: expectedReleaseId,
    sealSha256,
  });
}

/**
 * Validate the separately persisted baseline -> successor -> restore proof for the exact source
 * and target inventory. The returned deploy IDs are the only rollback identities the runner may
 * print after a partial corrected rollout.
 */
export function assertCompletedSafeReleaseProof(safeReleaseDirectory, head) {
  if (!/^[0-9a-f]{40}$/u.test(head)) fail("safe-release-head-invalid");
  const ownerUid = process.getuid?.();
  if (!Number.isSafeInteger(ownerUid) || ownerUid < 0) fail("safe-release-owner-invalid");
  const release = safeBaselineReleaseIdentity(head);
  const checkpointRoot = resolve(safeReleaseDirectory, SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY);
  const sealRoot = resolve(safeReleaseDirectory, SAFE_RELEASE_SEAL_DIRECTORY);
  const releaseDirectory = resolve(checkpointRoot, release.releaseId);
  assertExactDirectory(safeReleaseDirectory, 0o700, ownerUid);
  const safeReleaseEntries = readdirSync(safeReleaseDirectory);
  const receiptRootPresent = safeReleaseEntries.includes(REJECTED_DEPLOY_RECEIPT_DIRECTORY);
  const expectedSafeReleaseEntries = [
    SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
    SAFE_RELEASE_SEAL_DIRECTORY,
    ...(receiptRootPresent ? [REJECTED_DEPLOY_RECEIPT_DIRECTORY] : []),
  ];
  if (!sameSorted(safeReleaseEntries, expectedSafeReleaseEntries)) {
    fail("safe-release-root-topology-invalid");
  }
  assertExactDirectory(checkpointRoot, 0o700, ownerUid);
  assertExactDirectory(sealRoot, 0o700, ownerUid);
  const checkpointReleaseIds = readdirSync(checkpointRoot).sort(compareUtf8Names);
  const sealReleaseIds = readdirSync(sealRoot)
    .map((entry) => (/^[0-9a-f]{64}\.json$/u.test(entry) ? entry.slice(0, -5) : ""))
    .sort(compareUtf8Names);
  if (
    checkpointReleaseIds.length === 0 ||
    checkpointReleaseIds.some((entry) => !SHA256_PATTERN.test(entry)) ||
    !sameSorted(checkpointReleaseIds, sealReleaseIds) ||
    !checkpointReleaseIds.includes(release.releaseId)
  ) {
    fail("safe-release-history-topology-invalid");
  }
  const seals = {};
  const receiptSealBindings = {};
  for (const releaseId of checkpointReleaseIds) {
    assertExactDirectory(resolve(checkpointRoot, releaseId), 0o700, ownerUid);
    const historicalSeal = resolve(sealRoot, `${releaseId}.json`);
    const stat = assertExactRegularFile(historicalSeal, 0o600, ownerUid);
    if (stat.size <= 0 || stat.size > 256 * 1024) {
      fail("safe-release-history-file-contract-invalid");
    }
    const seal = readSafeReleaseSeal(historicalSeal, ownerUid);
    seals[releaseId] = seal;
    receiptSealBindings[releaseId] = rejectedDeploySealBinding(seal, releaseId);
  }
  assertExactDirectory(releaseDirectory, 0o700, ownerUid);

  const checkpoints = Object.fromEntries(
    ["baseline", "successor", "restore"].map((role) => [
      role,
      readSafeBaselineRoleCheckpoint({ evidenceRoot: safeReleaseDirectory, release, role }),
    ]),
  );
  for (const role of ["baseline", "successor", "restore"]) {
    if (checkpoints[role].steps.some((step) => step.state !== "completed")) {
      fail("safe-release-checkpoint-incomplete");
    }
  }
  const baselineDeployIds = checkpointDeployMap(checkpoints.baseline, "baselineDeployId");
  const baselineContainmentSha256 = checkpointContainmentMap(checkpoints.baseline);
  const successorBaselineDeployIds = checkpointDeployMap(checkpoints.successor, "baselineDeployId");
  const successorDeployIds = checkpointDeployMap(checkpoints.successor, "successorDeployId");
  const restoredBaselineDeployIds = checkpointDeployMap(checkpoints.restore, "baselineDeployId");
  const restoredSuccessorDeployIds = checkpointDeployMap(checkpoints.restore, "successorDeployId");
  if (
    canonicalJson(baselineDeployIds) !== canonicalJson(successorBaselineDeployIds) ||
    canonicalJson(baselineDeployIds) !== canonicalJson(restoredBaselineDeployIds) ||
    canonicalJson(successorDeployIds) !== canonicalJson(restoredSuccessorDeployIds) ||
    Object.keys(SITE_CONTRACT).some(
      (unitId) => baselineDeployIds[unitId] === successorDeployIds[unitId],
    )
  ) {
    fail("safe-release-restore-binding-invalid");
  }

  const unsigned = seals[release.releaseId];
  if (
    !hasExactKeys(unsigned, [
      "baselineDeployIds",
      "checkpointSha256",
      "commit",
      "containmentSha256",
      "manualDashboardGate",
      "releaseId",
      "safeBaselineEvidenceSha256",
      "safeBaselineProviderProjectionSha256",
      "schemaVersion",
      "sealSha256",
      "sealedAt",
      "sites",
      "successorDeployIds",
      "targetInventorySha256",
    ]) ||
    unsigned.schemaVersion !== SAFE_RELEASE_SEAL_SCHEMA ||
    unsigned.releaseId !== release.releaseId ||
    unsigned.commit !== head ||
    unsigned.targetInventorySha256 !== TARGET_INVENTORY_SHA256 ||
    unsigned.safeBaselineEvidenceSha256 !== release.safeBaselineEvidenceSha256 ||
    unsigned.safeBaselineProviderProjectionSha256 !==
      release.safeBaselineProviderProjectionSha256 ||
    canonicalJson(unsigned.manualDashboardGate) !==
      canonicalJson(EXPECTED_SAFE_BASELINE_MANUAL_DASHBOARD_GATE) ||
    typeof unsigned.sealedAt !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(unsigned.sealedAt) ||
    !Array.isArray(unsigned.sites) ||
    canonicalJson(unsigned.sites) !== canonicalJson(release.sites) ||
    canonicalJson(unsigned.baselineDeployIds) !== canonicalJson(baselineDeployIds) ||
    canonicalJson(unsigned.successorDeployIds) !== canonicalJson(successorDeployIds) ||
    canonicalJson(unsigned.checkpointSha256) !==
      canonicalJson(
        Object.fromEntries(
          ["baseline", "successor", "restore"].map((role) => [
            role,
            checkpoints[role].checkpointSha256,
          ]),
        ),
      ) ||
    canonicalJson(unsigned.containmentSha256) !==
      canonicalJson(
        Object.fromEntries(
          ["baseline", "successor", "restore"].map((role) => [
            role,
            checkpointContainmentMap(checkpoints[role]),
          ]),
        ),
      )
  ) {
    fail("safe-release-seal-binding-invalid");
  }
  const { sealSha256, ...withoutSeal } = unsigned;
  if (
    typeof sealSha256 !== "string" ||
    !SHA256_PATTERN.test(sealSha256) ||
    sealSha256 !== sha256(Buffer.from(canonicalJson(withoutSeal), "utf8"))
  ) {
    fail("safe-release-seal-hash-invalid");
  }
  const rejectedDeploySummary = receiptRootPresent
    ? assertRejectedDeployReceiptTopology(
        resolve(safeReleaseDirectory, REJECTED_DEPLOY_RECEIPT_DIRECTORY),
        receiptSealBindings,
      )
    : Object.freeze({
        openCorrectedDeployAttempts: Object.freeze([]),
        openRejectedDeployReceipts: Object.freeze([]),
      });
  return Object.freeze({
    releaseId: release.releaseId,
    baselineDeployIds: Object.freeze({ ...baselineDeployIds }),
    baselineContainmentSha256: Object.freeze({ ...baselineContainmentSha256 }),
    successorDeployIds: Object.freeze({ ...successorDeployIds }),
    sealSha256,
    openCorrectedDeployAttempts: rejectedDeploySummary.openCorrectedDeployAttempts,
    openRejectedDeployReceipts: rejectedDeploySummary.openRejectedDeployReceipts,
  });
}

function assertCheckpointedSafeBaselineEvidence(
  action,
  evidenceDirectory,
  safeReleaseDirectory,
  head,
  restoreDeployIds = undefined,
) {
  const role =
    action === "safe-baseline-deploy"
      ? "baseline"
      : action === "safe-baseline-successor"
        ? "successor"
        : "restore";
  const release = safeBaselineReleaseIdentity(head);
  let baselineDeployIds;
  let successorDeployIds;
  if (role === "restore") {
    baselineDeployIds = Object.fromEntries(
      Object.entries(restoreDeployIds ?? {}).map(([unitId, deployIds]) => [unitId, deployIds?.[0]]),
    );
    successorDeployIds = Object.fromEntries(
      Object.entries(restoreDeployIds ?? {}).map(([unitId, deployIds]) => [unitId, deployIds?.[1]]),
    );
  }
  const checkpoint = ensureSafeBaselineRoleCheckpoint({
    evidenceRoot: safeReleaseDirectory,
    release,
    role,
    ...(role === "restore" ? { baselineDeployIds, successorDeployIds } : {}),
  });
  const observed = scanSafeBaselineEvidenceTopology(evidenceDirectory, head);
  for (const unitId of Object.keys(SITE_CONTRACT)) {
    const step = checkpoint.steps.find((candidate) => candidate.unitId === unitId);
    if (step === undefined) fail("safe-baseline-checkpoint-unit-missing");
    const expected = [step.baselineDeployId, step.successorDeployId].filter(
      (deployId, index, values) => deployId !== null && values.indexOf(deployId) === index,
    );
    const missing = expected.filter((deployId) => !observed[unitId].includes(deployId));
    const unbound = observed[unitId].filter((deployId) => !expected.includes(deployId));
    const permitsOneUnbound =
      (role === "baseline" || role === "successor") &&
      step.state === "attempting" &&
      step.targetDeployId === null;
    if (
      missing.length !== 0 ||
      unbound.length > (permitsOneUnbound ? 1 : 0) ||
      (!permitsOneUnbound && unbound.length !== 0)
    ) {
      fail("safe-baseline-checkpoint-evidence-binding-invalid");
    }
  }
  return checkpoint;
}

function assertTargetsAndEvidence(
  action,
  head,
  restoreDeployIds = undefined,
  rejectedContainment = undefined,
) {
  const runnerPath = LIVE_PROXY_ACTIONS.has(action) ? LIVE_PROXY_RUNNER_PATH : RUNNER_PATH;
  const runnerStat = lstatSync(runnerPath);
  if (
    !runnerStat.isFile() ||
    runnerStat.isSymbolicLink() ||
    runnerStat.nlink !== 1 ||
    realpathSync(runnerPath) !== runnerPath
  ) {
    fail("trusted-runner-file-invalid");
  }
  const targetsStat = assertExactRegularFile(
    TARGETS_FILE,
    0o600,
    EXPECTED_UID,
    EXPECTED_CONFIG_GID,
  );
  if (targetsStat.size <= 0 || targetsStat.size > 64 * 1024) {
    fail("target-inventory-size-invalid");
  }
  const bytes = readFileSync(TARGETS_FILE);
  if (sha256(bytes) !== TARGET_INVENTORY_SHA256) {
    fail("target-inventory-hash-invalid");
  }
  let inventory;
  try {
    inventory = JSON.parse(bytes.toString("utf8"));
  } catch {
    fail("target-inventory-json-invalid");
  }
  if (
    inventory.schemaVersion !== "agng-netlify-manual-targets-v1" ||
    inventory.applicationEnvironment !== "preview" ||
    inventory.deployChannel !== "production" ||
    inventory.targets === null ||
    typeof inventory.targets !== "object" ||
    Array.isArray(inventory.targets) ||
    !sameSorted(Object.keys(inventory.targets), Object.keys(SITE_CONTRACT))
  ) {
    fail("target-inventory-contract-invalid");
  }
  for (const [unit, expected] of Object.entries(SITE_CONTRACT)) {
    const target = inventory.targets[unit];
    if (
      target?.siteId !== expected.id ||
      target?.productionUrl !== expected.origin ||
      !Array.isArray(target?.environmentNames) ||
      target.environmentNames.some(
        (name) => typeof name !== "string" || !/^[A-Z][A-Z0-9_]*$/u.test(name),
      ) ||
      new Set(target.environmentNames).size !== target.environmentNames.length
    ) {
      fail("target-inventory-site-contract-invalid");
    }
  }
  const evidenceDirectory = resolve(REPOSITORY_ROOT, EVIDENCE_PATH);
  const safeReleaseDirectory = resolve(REPOSITORY_ROOT, SAFE_RELEASE_EVIDENCE_PATH);
  assertExactDirectory(evidenceDirectory, 0o700, EXPECTED_UID);
  assertExactDirectory(safeReleaseDirectory, 0o700, EXPECTED_UID);
  if (
    (action === "build-scan" ||
      action === "safe-baseline-rehearsal" ||
      action === "live-proxy-rehearsal") &&
    readdirSync(evidenceDirectory).length !== 0
  ) {
    fail("action-evidence-directory-not-empty");
  }
  if (action === "deploy") assertExactDeployEvidenceTopology(evidenceDirectory, head);
  const rejectedDeployJournalPresent = readdirSync(safeReleaseDirectory).includes(
    REJECTED_DEPLOY_RECEIPT_DIRECTORY,
  );
  if (
    action === "build-scan" ||
    action === "deploy" ||
    action === "contain-rejected-deploy" ||
    (SAFE_BASELINE_ACTIONS.has(action) && rejectedDeployJournalPresent)
  ) {
    const proof = assertCompletedSafeReleaseProof(safeReleaseDirectory, head);
    assertRejectedDeployReceiptActionAllowed(
      action,
      proof.openRejectedDeployReceipts,
      proof.openCorrectedDeployAttempts,
      rejectedContainment,
    );
  }
  if (SAFE_BASELINE_ACTIONS.has(action) && action !== "safe-baseline-rehearsal") {
    assertCheckpointedSafeBaselineEvidence(
      action,
      evidenceDirectory,
      safeReleaseDirectory,
      head,
      restoreDeployIds,
    );
  }
  return inventory;
}

function assertCriticalConfigPath() {
  const expected = [
    [AUTH_HOME, 0o755],
    [`${AUTH_HOME}/Library`, 0o755],
    [`${AUTH_HOME}/Library/Preferences`, 0o755],
    [`${AUTH_HOME}/Library/Preferences/netlify`, 0o755],
  ];
  for (const [path, mode] of expected) {
    assertExactDirectory(path, mode, EXPECTED_UID, EXPECTED_CONFIG_GID);
  }
  assertExactRegularFile(NETLIFY_CONFIG, 0o600, EXPECTED_UID, EXPECTED_CONFIG_GID);
}

function readConfigToken() {
  assertCriticalConfigPath();
  const pathBefore = assertExactRegularFile(
    NETLIFY_CONFIG,
    0o600,
    EXPECTED_UID,
    EXPECTED_CONFIG_GID,
  );
  const descriptor = openSync(NETLIFY_CONFIG, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  let source;
  try {
    const before = fstatSync(descriptor);
    if (
      !before.isFile() ||
      before.nlink !== 1 ||
      before.uid !== EXPECTED_UID ||
      before.gid !== EXPECTED_CONFIG_GID ||
      modeOf(before) !== 0o600 ||
      before.size <= 0 ||
      before.size > 16 * 1024
    ) {
      fail("netlify-config-descriptor-invalid");
    }
    if (
      pathBefore.dev !== before.dev ||
      pathBefore.ino !== before.ino ||
      pathBefore.mode !== before.mode ||
      pathBefore.uid !== before.uid ||
      pathBefore.gid !== before.gid ||
      pathBefore.nlink !== before.nlink ||
      pathBefore.size !== before.size ||
      pathBefore.mtimeMs !== before.mtimeMs ||
      pathBefore.ctimeMs !== before.ctimeMs
    ) {
      fail("netlify-config-changed-before-read");
    }
    source = readFileSync(descriptor, "utf8");
    const after = fstatSync(descriptor);
    const pathAfter = assertExactRegularFile(
      NETLIFY_CONFIG,
      0o600,
      EXPECTED_UID,
      EXPECTED_CONFIG_GID,
    );
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.uid !== after.uid ||
      before.gid !== after.gid ||
      before.nlink !== after.nlink ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs ||
      after.dev !== pathAfter.dev ||
      after.ino !== pathAfter.ino ||
      after.mode !== pathAfter.mode ||
      after.uid !== pathAfter.uid ||
      after.gid !== pathAfter.gid ||
      after.nlink !== pathAfter.nlink ||
      after.size !== pathAfter.size ||
      after.mtimeMs !== pathAfter.mtimeMs ||
      after.ctimeMs !== pathAfter.ctimeMs
    ) {
      fail("netlify-config-changed-during-read");
    }
  } finally {
    closeSync(descriptor);
  }
  let config;
  try {
    config = JSON.parse(source);
  } catch {
    fail("netlify-config-json-invalid");
  }
  source = undefined;
  if (
    config === null ||
    typeof config !== "object" ||
    Array.isArray(config) ||
    !sameSorted(Object.keys(config), ["cliId", "telemetryDisabled", "userId", "users"]) ||
    config.userId !== EXPECTED_CONFIG_USER_ID ||
    config.users === null ||
    typeof config.users !== "object" ||
    Array.isArray(config.users) ||
    Object.keys(config.users).length !== 1
  ) {
    fail("netlify-config-user-map-invalid");
  }
  const user = config.users[EXPECTED_CONFIG_USER_ID];
  if (
    user === null ||
    typeof user !== "object" ||
    Array.isArray(user) ||
    !sameSorted(Object.keys(user), ["auth", "email", "id", "name"]) ||
    user.id !== EXPECTED_CONFIG_USER_ID ||
    user.email !== EXPECTED_USER_EMAIL ||
    user.auth === null ||
    typeof user.auth !== "object" ||
    Array.isArray(user.auth) ||
    !sameSorted(Object.keys(user.auth), ["github", "token"])
  ) {
    fail("netlify-config-user-identity-invalid");
  }
  const token = user.auth.token;
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{40}$/u.test(token)) {
    fail("netlify-config-token-shape-invalid");
  }
  delete user.auth.token;
  config = undefined;
  return token;
}

export function parseGuardedInvocation(argv) {
  if (
    argv.length === 1 &&
    (argv[0] === "live-proxy-rehearsal" || argv[0] === "live-proxy-deploy")
  ) {
    return Object.freeze({ action: argv[0], forwardedArguments: Object.freeze([]) });
  }
  if (argv.length === 1 && argv[0] === "build-scan") {
    return Object.freeze({ action: "build-scan", forwardedArguments: Object.freeze([]) });
  }
  if (
    argv.length === 1 + DEPLOY_CONFIRMATIONS.length &&
    argv[0] === "deploy" &&
    DEPLOY_CONFIRMATIONS.every((value, index) => argv[index + 1] === value)
  ) {
    return Object.freeze({
      action: "deploy",
      forwardedArguments: Object.freeze([...DEPLOY_CONFIRMATIONS]),
    });
  }
  if (
    argv.length === 3 &&
    argv[0] === "contain-rejected-deploy" &&
    argv[1] === REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG
  ) {
    const binding = argv[2];
    const equals = typeof binding === "string" ? binding.indexOf("=") : -1;
    const at = typeof binding === "string" ? binding.indexOf("@", equals + 1) : -1;
    const unit = typeof binding === "string" ? binding.slice(0, equals) : "";
    const deployId = typeof binding === "string" ? binding.slice(equals + 1, at) : "";
    const invocationId = typeof binding === "string" ? binding.slice(at + 1) : "";
    if (
      equals <= 0 ||
      at <= equals + 1 ||
      binding.indexOf("=", equals + 1) >= 0 ||
      binding.indexOf("@", at + 1) >= 0 ||
      !Object.hasOwn(SITE_CONTRACT, unit) ||
      !NETLIFY_DEPLOY_ID_PATTERN.test(deployId) ||
      !NETLIFY_INVOCATION_ID_PATTERN.test(invocationId)
    ) {
      fail("rejected-deploy-containment-binding-invalid");
    }
    return Object.freeze({
      action: "contain-rejected-deploy",
      forwardedArguments: Object.freeze([REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG, binding]),
      rejectedContainment: Object.freeze({ deployId, invocationId, unit }),
    });
  }
  if (argv.length === 1 && argv[0] === "safe-baseline-rehearsal") {
    return Object.freeze({
      action: "safe-baseline-rehearsal",
      forwardedArguments: Object.freeze([]),
    });
  }
  if (
    argv.length === 1 + SAFE_BASELINE_CONFIRMATIONS.length &&
    (argv[0] === "safe-baseline-deploy" || argv[0] === "safe-baseline-successor") &&
    SAFE_BASELINE_CONFIRMATIONS.every((value, index) => argv[index + 1] === value)
  ) {
    return Object.freeze({
      action: argv[0],
      forwardedArguments: Object.freeze([...SAFE_BASELINE_CONFIRMATIONS]),
    });
  }
  if (
    argv[0] === "safe-baseline-restore" &&
    SAFE_BASELINE_CONFIRMATIONS.every((value, index) => argv[index + 1] === value)
  ) {
    const entries = argv.slice(1 + SAFE_BASELINE_CONFIRMATIONS.length);
    const baseline = {};
    const successor = {};
    for (let index = 0; index < entries.length; index += 2) {
      const flag = entries[index];
      const binding = entries[index + 1];
      const separator = typeof binding === "string" ? binding.indexOf("=") : -1;
      const unit = typeof binding === "string" ? binding.slice(0, separator) : "";
      const deployId = typeof binding === "string" ? binding.slice(separator + 1) : "";
      const target = flag === "--baseline-deploy-id" ? baseline : successor;
      if (
        (flag !== "--baseline-deploy-id" && flag !== "--successor-deploy-id") ||
        !Object.hasOwn(SITE_CONTRACT, unit) ||
        !NETLIFY_DEPLOY_ID_PATTERN.test(deployId) ||
        Object.hasOwn(target, unit)
      ) {
        fail("safe-baseline-restore-arguments-invalid");
      }
      target[unit] = deployId;
    }
    if (
      entries.length !== Object.keys(SITE_CONTRACT).length * 4 ||
      !sameSorted(Object.keys(baseline), Object.keys(SITE_CONTRACT)) ||
      !sameSorted(Object.keys(successor), Object.keys(SITE_CONTRACT)) ||
      Object.keys(SITE_CONTRACT).some((unit) => baseline[unit] === successor[unit])
    ) {
      fail("safe-baseline-restore-arguments-invalid");
    }
    return Object.freeze({
      action: "safe-baseline-restore",
      forwardedArguments: Object.freeze([...SAFE_BASELINE_CONFIRMATIONS, ...entries]),
      restoreDeployIds: Object.freeze(
        Object.fromEntries(
          Object.keys(SITE_CONTRACT).map((unit) => [
            unit,
            Object.freeze([baseline[unit], successor[unit]]),
          ]),
        ),
      ),
    });
  }
  fail("invocation-arguments-not-allowlisted");
}

async function providerRead(kind, operation) {
  try {
    return await readProjectedProviderResponse(kind, operation);
  } catch (error) {
    if (error instanceof ProviderReadbackError) fail(error.code);
    fail("provider-readback-unclassified");
  }
}

function expectedPublicValues(unit, head) {
  const build = `agng-preview-g4-${head}`;
  const common = {
    CLOUD_PORTAL_BUILD_ID: build,
    CLOUD_PORTAL_ENVIRONMENT: "preview",
    CLOUD_PORTAL_RUNTIME: "postgres_supabase",
    CLOUD_SUPABASE_PROJECT_URL: EXPECTED_SUPABASE_PROJECT_URL,
  };
  if (unit === "member") {
    return {
      ...common,
      CLOUD_PORTAL_ORIGIN: SITE_CONTRACT.member.origin,
      CLOUD_SUPABASE_EGRESS_BUCKET: EGRESS_BUCKET,
      CLOUD_SUPABASE_INGRESS_BUCKET: INGRESS_BUCKET,
      NEXT_PUBLIC_CLOUD_PORTAL_MODE: "netlify",
      NEXT_PUBLIC_CLOUD_PROTOCOL_ID: "1.0.0",
      NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "invite_only",
      NEXT_PUBLIC_SUPABASE_URL: EXPECTED_SUPABASE_PROJECT_URL,
      PORTAL_RUNTIME_MODE: "preview",
    };
  }
  if (unit === "device") {
    return {
      ...common,
      CLOUD_SUPABASE_EGRESS_BUCKET: EGRESS_BUCKET,
      CLOUD_SUPABASE_INGRESS_BUCKET: INGRESS_BUCKET,
    };
  }
  if (unit === "deletion-storage") {
    return {
      CLOUD_IDENTITY_DELETION_ENDPOINT: `${SITE_CONTRACT.member.origin}/internal/v1/identity-deletions`,
      ...common,
      CLOUD_SUPABASE_EGRESS_BUCKET: EGRESS_BUCKET,
      CLOUD_SUPABASE_INGRESS_BUCKET: INGRESS_BUCKET,
    };
  }
  if (unit === "retention") return common;
  fail("unknown-deploy-unit");
}

function assertExactEnvironmentMetadata(unit, inventory, metadata, head, requireEmpty = false) {
  if (requireEmpty) {
    if (metadata.length !== 0) fail(`netlify-env-${unit}-safe-baseline-not-empty`);
    return;
  }
  const expectedNames = inventory.targets[unit].environmentNames;
  const publicValues = expectedPublicValues(unit, head);
  const derivedNames = [
    ...Object.keys(publicValues),
    ...expectedNames.filter((name) => SECRET_NAMES.has(name)),
  ];
  if (
    !sameSorted(derivedNames, expectedNames) ||
    !sameSorted(
      metadata.map(({ key }) => key),
      expectedNames,
    ) ||
    new Set(metadata.map(({ key }) => key)).size !== metadata.length
  ) {
    fail(`netlify-env-${unit}-name-inventory-mismatch`);
  }
  for (const item of metadata) {
    const secret = SECRET_NAMES.has(item.key);
    if (
      item.isSecret !== secret ||
      !sameSorted(item.scopes, secret ? SECRET_SCOPES : PUBLIC_SCOPES) ||
      item.values.length !== 1 ||
      item.values[0].context !== "production" ||
      (!secret && item.values[0].value !== publicValues[item.key])
    ) {
      fail(`netlify-env-${unit}-metadata-mismatch`);
    }
  }
}

export async function validateProviderContract(NetlifyAPI, token, inventory, head, action) {
  const api = new NetlifyAPI(token);
  const user = await providerRead("netlify-current-user", () => api.getCurrentUser());
  if (user?.id !== EXPECTED_CONFIG_USER_ID || user?.email !== EXPECTED_USER_EMAIL) {
    fail("netlify-current-user-identity-mismatch");
  }
  const accounts = await providerRead("netlify-accounts", () => api.listAccountsForUser());
  if (!Array.isArray(accounts)) fail("netlify-account-list-invalid");
  const matches = accounts.filter(
    (account) => account?.slug === EXPECTED_ACCOUNT_SLUG && account?.name === EXPECTED_ACCOUNT_NAME,
  );
  if (matches.length !== 1 || typeof matches[0]?.id !== "string") {
    fail("netlify-team-identity-mismatch");
  }
  const accountId = matches[0].id;
  const sites = LIVE_PROXY_ACTIONS.has(action)
    ? [["member", SITE_CONTRACT.member]]
    : Object.entries(SITE_CONTRACT);
  for (const [unit, expected] of sites) {
    const site = await providerRead("netlify-site", () => api.getSite({ siteId: expected.id }));
    if (
      site?.id !== expected.id ||
      site?.name !== expected.name ||
      site?.accountSlug !== EXPECTED_ACCOUNT_SLUG ||
      (typeof site?.accountId === "string" && site.accountId !== accountId) ||
      !hasExpectedNetlifyFunctionsRegion(site) ||
      site?.origin !== expected.origin
    ) {
      fail(`netlify-site-${unit}-identity-mismatch`);
    }
    // Exact rejected-deploy deletion remains possible after credentials have been removed or
    // rotated. Site/account identity is still mandatory, but environment metadata is deliberately
    // not a prerequisite for reducing the authority of an already-created atomic deploy.
    if (action === "contain-rejected-deploy") continue;
    const safeBaseline = SAFE_BASELINE_ACTIONS.has(action) || LIVE_PROXY_ACTIONS.has(action);
    const providerVariables = await providerRead("netlify-environment-contract", async () => ({
      expectedPublicValues: safeBaseline ? {} : expectedPublicValues(unit, head),
      providerVariables: await api.getEnvVars({
        accountId: EXPECTED_ACCOUNT_SLUG,
        siteId: expected.id,
      }),
    }));
    assertExactEnvironmentMetadata(unit, inventory, providerVariables, head, safeBaseline);
  }
}

export function createStreamingSecretRedactor(write, secret) {
  if (typeof write !== "function" || typeof secret !== "string" || secret.length === 0) {
    fail("secret-redactor-contract-invalid");
  }
  let carry = "";
  const emitSafePrefix = (value, final = false) => {
    let pending = value;
    let output = "";
    for (;;) {
      const match = pending.indexOf(secret);
      if (match === -1) break;
      output += `${pending.slice(0, match)}[REDACTED]`;
      pending = pending.slice(match + secret.length);
    }
    if (final) {
      write(output + pending);
      return "";
    }
    let retained = 0;
    const maximum = Math.min(secret.length - 1, pending.length);
    for (let length = maximum; length > 0; length -= 1) {
      if (pending.endsWith(secret.slice(0, length))) {
        retained = length;
        break;
      }
    }
    const boundary = pending.length - retained;
    write(output + pending.slice(0, boundary));
    return pending.slice(boundary);
  };
  return Object.freeze({
    write(value) {
      carry = emitSafePrefix(carry + value);
    },
    end(value = "") {
      carry = emitSafePrefix(carry + value, true);
    },
  });
}

function redactedForwarder(stream, destination, secret) {
  const decoder = new StringDecoder("utf8");
  const redactor = createStreamingSecretRedactor((value) => destination.write(value), secret);
  stream.on("data", (chunk) => {
    redactor.write(decoder.write(chunk));
  });
  stream.on("end", () => {
    redactor.end(decoder.end());
  });
}

export function assertMinimalChildBin(childHome) {
  assertExactDirectory(childHome, 0o700, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (!sameSorted(readdirSync(childHome), ["bin"])) {
    fail("child-home-entry-inventory-invalid");
  }
  const bin = resolve(childHome, "bin");
  assertExactDirectory(bin, 0o700, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (!sameSorted(readdirSync(bin), ["corepack", "node"])) {
    fail("child-bin-entry-inventory-invalid");
  }
  for (const [name, target] of [
    ["node", NODE_EXECUTABLE],
    ["corepack", COREPACK_ENTRYPOINT],
  ]) {
    const path = resolve(bin, name);
    const stat = lstatSync(path);
    if (
      !stat.isSymbolicLink() ||
      stat.nlink !== 1 ||
      stat.uid !== EXPECTED_UID ||
      stat.gid !== EXPECTED_CONFIG_GID ||
      modeOf(stat) !== 0o755 ||
      readlinkSync(path) !== target ||
      realpathSync(path) !== target
    ) {
      fail("child-bin-link-contract-invalid");
    }
  }
  return bin;
}

export function createFreshChildHome() {
  const path = realpathSync(mkdtempSync("/private/tmp/agng-netlify-child-home-"));
  assertExactDirectory(path, 0o700, EXPECTED_UID, EXPECTED_CONFIG_GID);
  if (readdirSync(path).length !== 0) fail("child-home-not-empty-at-creation");
  const bin = resolve(path, "bin");
  mkdirSync(bin, { mode: 0o700 });
  symlinkSync(NODE_EXECUTABLE, resolve(bin, "node"));
  symlinkSync(COREPACK_ENTRYPOINT, resolve(bin, "corepack"));
  assertMinimalChildBin(path);
  return path;
}

export function removeFreshChildHome(path) {
  if (
    dirname(path) !== "/private/tmp" ||
    !path.startsWith("/private/tmp/agng-netlify-child-home-")
  ) {
    fail("child-home-removal-path-invalid");
  }
  assertExactDirectory(path, 0o700, EXPECTED_UID, EXPECTED_CONFIG_GID);
  rmSync(path, { force: true, recursive: true });
}

export function createRunnerChildEnvironment(childHome, token) {
  const childBin = assertMinimalChildBin(childHome);
  /** @type {Record<string, string>} */
  const environment = {
    ...REQUIRED_LAUNCH_ENVIRONMENT,
    HOME: childHome,
    PATH: `${childBin}:/usr/bin:/bin`,
  };
  if (token !== undefined) environment.NETLIFY_AUTH_TOKEN = token;
  return environment;
}

async function spawnRunner(invocation, token) {
  const { action, forwardedArguments } = invocation;
  const evidenceArguments =
    action === "safe-baseline-rehearsal" || action === "live-proxy-rehearsal"
      ? []
      : ["--evidence", EVIDENCE_PATH];
  const runnerPath = LIVE_PROXY_ACTIONS.has(action) ? LIVE_PROXY_RUNNER_PATH : RUNNER_PATH;
  const runnerArgs = [
    "--import",
    "tsx",
    runnerPath,
    action,
    "--targets",
    TARGETS_FILE,
    "--target-inventory-sha256",
    TARGET_INVENTORY_SHA256,
    ...evidenceArguments,
    ...forwardedArguments,
  ];
  const childHome = createFreshChildHome();
  const childEnvironment = createRunnerChildEnvironment(childHome, token);
  try {
    const child = spawn(NODE_EXECUTABLE, runnerArgs, {
      cwd: REPOSITORY_ROOT,
      env: childEnvironment,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    delete childEnvironment.NETLIFY_AUTH_TOKEN;
    if (token === undefined) {
      child.stdout.pipe(process.stdout);
      child.stderr.pipe(process.stderr);
    } else {
      redactedForwarder(child.stdout, process.stdout, token);
      redactedForwarder(child.stderr, process.stderr, token);
    }
    const forwardSigint = () => {
      if (!child.killed) child.kill("SIGINT");
    };
    const forwardSigterm = () => {
      if (!child.killed) child.kill("SIGTERM");
    };
    const removeSignalHandlers = () => {
      process.removeListener("SIGINT", forwardSigint);
      process.removeListener("SIGTERM", forwardSigterm);
    };
    process.once("SIGINT", forwardSigint);
    process.once("SIGTERM", forwardSigterm);
    await new Promise((resolvePromise, rejectPromise) => {
      child.once("error", () => {
        removeSignalHandlers();
        rejectPromise(new GuardedLauncherError("runner-spawn-failed"));
      });
      child.once("close", (code, signal) => {
        removeSignalHandlers();
        if (code === 0) resolvePromise();
        else {
          rejectPromise(
            new GuardedLauncherError(
              signal === null ? `runner-exit-${String(code)}` : `runner-signal-${signal}`,
            ),
          );
        }
      });
    });
  } finally {
    delete childEnvironment.NETLIFY_AUTH_TOKEN;
    removeFreshChildHome(childHome);
  }
}

async function main() {
  const invocation = parseGuardedInvocation(process.argv.slice(2));
  const { action } = invocation;
  assertRuntimeIdentity();
  const head = assertRepositoryIdentity(action);
  const inventory = assertTargetsAndEvidence(
    action,
    head,
    invocation.restoreDeployIds,
    invocation.rejectedContainment,
  );
  assertDependencyTreeIntegrity();
  assertToolchainIntegrity();
  assertEmptyRuntimeHome();
  if (action === "safe-baseline-rehearsal" || action === "live-proxy-rehearsal") {
    process.stdout.write(
      `Validated exact source, dependency tree, and pinned ${action === "live-proxy-rehearsal" ? "live-proxy" : "safe-baseline"} artifact; launching provider-free rehearsal.\n`,
    );
    await spawnRunner(invocation, undefined);
    return;
  }
  const apiPath = assertPinnedNetlifyApi();
  const token = readConfigToken();
  const imported = await import(pathToFileURL(apiPath).href);
  if (typeof imported.NetlifyAPI !== "function") {
    fail("pinned-netlify-api-export-missing");
  }
  await validateProviderContract(imported.NetlifyAPI, token, inventory, head, action);
  if (assertRepositoryIdentity(action) !== head) fail("repository-changed-before-spawn");
  assertTargetsAndEvidence(
    action,
    head,
    invocation.restoreDeployIds,
    invocation.rejectedContainment,
  );
  assertDependencyTreeIntegrity();
  assertToolchainIntegrity();
  assertEmptyRuntimeHome();
  process.stdout.write(
    `Validated exact source, dependency tree, Netlify user, team, ${LIVE_PROXY_ACTIONS.has(action) ? "member site" : "four sites"}, and environment metadata; launching ${action}.\n`,
  );
  await spawnRunner(invocation, token);
}

const isEntrypoint =
  process.argv[1] !== undefined && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main().catch((error) => {
    const code =
      error instanceof GuardedLauncherError ? error.code : "unexpected-guarded-launcher-failure";
    process.stderr.write(`AGNG guarded Netlify launcher failed: ${code}.\n`);
    process.exitCode = 1;
  });
}
