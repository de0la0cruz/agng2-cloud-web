import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  LIVE_PROXY_ARTIFACT_FILES,
  LIVE_PROXY_BUILD_ID,
  LIVE_PROXY_STATE,
  materializeVersionedLiveProxy as materializeVersionedLiveProxyUntyped,
  serializeLiveProxyEvidence,
  validateLiveProxyArtifactDirectory as validateLiveProxyArtifactDirectoryUntyped,
} from "./netlify-live-proxy-core.mjs";
import {
  FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
  NETLIFY_LIVE_PROXY_DEPLOY_MODE,
  NETLIFY_DEPLOY_ID_PATTERN,
  PINNED_NODE_EXECUTABLE,
  assertCleanDeploymentSource,
  assertFixedArtifactEvidenceBase,
  createNetlifyGuardInvocation,
  executeDeploy,
  loadAndValidateDeployment,
  loadSafeBaselineProviderApi,
  verifyPinnedPatchedNetlifyCli,
  type NetlifyCommand,
  type NetlifyGuardInvocation,
  type SafeBaselineProviderApi,
  type SafeDeployResult,
} from "./netlify-four-site";
import {
  ProviderReadbackError,
  readProjectedProviderResponse,
} from "./provider-response-projector.mjs";
import { assertGuardedPushedRepositoryIdentity } from "./netlify-guarded-launcher.mjs";

export const LIVE_PROXY_MEMBER_SITE_ID = "742a0fab-3c8f-4df7-af56-bea812128f1b";
export const LIVE_PROXY_MEMBER_SITE_NAME = "agng-preview-member";
export const LIVE_PROXY_MEMBER_ORIGIN = "https://agng-preview-member.netlify.app";
export const LIVE_PROXY_HISTORICAL_FAILED_DEPLOY_ID = "6a5ce33a13e70ab78fbf253b";
export const LIVE_PROXY_ATTEMPT_SCHEMA = "agng-netlify-live-proxy-attempt-v1";
export const LIVE_PROXY_PROVIDER_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-provider-evidence-v1";
export const LIVE_PROXY_RECOVERY_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-recovery-evidence-v2";
export const LIVE_PROXY_ATTEMPT_DIRECTORY = "live-proxy-attempts-v1";
export const LIVE_PROXY_ATTEMPT_CLAIM_FILENAME = "provider-attempt-claim.json";
export const LIVE_PROXY_ALLOCATION_STARTED_FILENAME = "provider-allocation-started.json";
export const LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-preupload-evidence-v1";

const NETLIFY_ACCOUNT_SLUG = "de0la0cruz";
const SAFE_RELEASE_EVIDENCE_PATH = "apps/cloud-web/netlify/safe-release.local";
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;
const COMMIT_PATTERN = /^[0-9a-f]{40}$/u;
const INVOCATION_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const TERMINAL_REJECTED_DEPLOY_STATES = new Set([
  "canceled",
  "cancelled",
  "error",
  "failed",
  "rejected",
]);
const KNOWN_FUNCTION_PATHS = Object.freeze([
  "/.netlify/functions/___netlify-server-handler",
  "/.netlify/functions/identity",
  "/.netlify/functions/identity-deletion-command",
  "/.netlify/functions/member-gateway",
]);
const UNKNOWN_PATH = "/__agng_live_proxy_unknown__";
const EXPECTED_SECURITY_HEADERS = Object.freeze({
  "cache-control": "private, no-store, max-age=0",
  "content-security-policy":
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "x-robots-tag": "noindex, nofollow, noarchive",
});
const EXPECTED_CONFIG_BYTES = Buffer.from(`[[headers]]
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

type LiveProxyCliOptions = Readonly<{
  action: "live-proxy-deploy" | "live-proxy-rehearsal";
  evidenceFile?: string;
  targetInventorySha256: string;
  targetsFile: string;
}>;

type LiveProxyArtifactValidation = Readonly<{
  artifactDirectory: string;
  evidence: Readonly<{
    buildId: typeof LIVE_PROXY_BUILD_ID;
    evidenceSha256: string;
    state: typeof LIVE_PROXY_STATE;
  }>;
}>;

type LiveProxyArtifactValidationInput = Readonly<{
  artifactDirectory: string;
  headSha: string;
}>;

type LiveProxyMaterializationInput = Readonly<{
  headSha: string;
  outputDirectory: string;
  repositoryRoot: string;
}>;

type ProjectedDeploy = Readonly<{
  availableFunctions: readonly unknown[];
  availableFunctionsObserved: boolean;
  context: string | null;
  id: string;
  deployOrigin: string | null;
  functionSchedules: readonly unknown[];
  functionSchedulesObserved: boolean;
  productionOrigin: string | null;
  siteId: string;
  state: string;
  title: string | null;
}>;

type LiveProxyDeployContext = "deploy-preview" | "production";

type LiveProxyAttemptStarted = Readonly<{
  artifactEvidenceSha256: string;
  attemptTitle: string;
  commit: string;
  invocationId: string;
  journalSha256: string;
  ownerPid: number;
  priorDeployId: string | null;
  schemaVersion: typeof LIVE_PROXY_ATTEMPT_SCHEMA;
  siteId: typeof LIVE_PROXY_MEMBER_SITE_ID;
  state: "provider_attempt_started";
}>;

type LiveProxyAttemptClosed = Readonly<{
  artifactEvidenceSha256: string;
  attemptTitle: string;
  commit: string;
  deployId: string | null;
  invocationId: string;
  journalSha256: string;
  outcome: "accepted" | "contained";
  priorDeployId: string | null;
  priorJournalSha256: string;
  providerEvidenceSha256: string | null;
  schemaVersion: typeof LIVE_PROXY_ATTEMPT_SCHEMA;
  siteId: typeof LIVE_PROXY_MEMBER_SITE_ID;
  state: "provider_attempt_closed";
}>;

type LiveProxyProviderEvidence = Readonly<{
  artifactEvidenceSha256: string;
  commit: string;
  deployId: string;
  edgeInventorySha256: string;
  environmentInventorySha256: string;
  functionInventorySha256: string;
  httpEvidenceSha256: string;
  identityEvidenceSha256: string;
  providerEvidenceSha256: string;
  schemaVersion: typeof LIVE_PROXY_PROVIDER_EVIDENCE_SCHEMA;
  siteFileInventorySha256: string;
  siteId: typeof LIVE_PROXY_MEMBER_SITE_ID;
  state: typeof LIVE_PROXY_STATE;
  title: string;
}>;

type LiveProxyRecoveryEvidence = Readonly<{
  artifactEvidenceSha256: string;
  commit: string;
  deployContext: LiveProxyDeployContext;
  deployId: string;
  edgeInventorySha256: string;
  environmentInventorySha256: string;
  httpEvidenceSha256: string;
  identityEvidenceSha256: string;
  recoveryEvidenceSha256: string;
  schemaVersion: typeof LIVE_PROXY_RECOVERY_EVIDENCE_SCHEMA;
  siteId: typeof LIVE_PROXY_MEMBER_SITE_ID;
  state: "LIVE_PROXY_RECOVERY_READY";
  title: string;
}>;

function sha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function canonicalJson(value: unknown): string {
  return serializeLiveProxyEvidence(value).trimEnd();
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function projectLiveProxyArtifactValidation(
  value: unknown,
  expectedArtifactDirectory: string,
): LiveProxyArtifactValidation {
  if (
    !isPlainObject(value) ||
    value.artifactDirectory !== expectedArtifactDirectory ||
    !isPlainObject(value.evidence)
  ) {
    throw new Error("Live-proxy artifact validator returned an invalid boundary value.");
  }
  const evidence = value.evidence;
  if (
    evidence.buildId !== LIVE_PROXY_BUILD_ID ||
    evidence.state !== LIVE_PROXY_STATE ||
    typeof evidence.evidenceSha256 !== "string" ||
    !SHA256_PATTERN.test(evidence.evidenceSha256)
  ) {
    throw new Error("Live-proxy artifact validator returned invalid evidence.");
  }
  return Object.freeze({
    artifactDirectory: value.artifactDirectory,
    evidence: Object.freeze({
      buildId: LIVE_PROXY_BUILD_ID,
      evidenceSha256: evidence.evidenceSha256,
      state: LIVE_PROXY_STATE,
    }),
  });
}

function validateLiveProxyArtifact(
  input: LiveProxyArtifactValidationInput,
): LiveProxyArtifactValidation {
  const validator = validateLiveProxyArtifactDirectoryUntyped as unknown as (
    value: LiveProxyArtifactValidationInput,
  ) => unknown;
  return projectLiveProxyArtifactValidation(validator(input), input.artifactDirectory);
}

function materializeLiveProxyArtifact(
  input: LiveProxyMaterializationInput,
): LiveProxyArtifactValidation {
  const materializer = materializeVersionedLiveProxyUntyped as unknown as (
    value: LiveProxyMaterializationInput,
  ) => unknown;
  return projectLiveProxyArtifactValidation(materializer(input), input.outputDirectory);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  return JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort());
}

function mode(stat: { mode: number }): number {
  return stat.mode & 0o777;
}

function assertPrivateDirectory(path: string): void {
  const stat = lstatSync(path);
  if (
    !stat.isDirectory() ||
    stat.isSymbolicLink() ||
    mode(stat) !== 0o700 ||
    stat.uid !== process.getuid?.() ||
    realpathSync(path) !== path
  ) {
    throw new Error("Live-proxy evidence directory is not private.");
  }
}

function ensurePrivateDirectory(path: string): void {
  if (!existsSync(path)) {
    mkdirSync(path, { mode: 0o700 });
    fsyncDirectory(dirname(path));
  }
  assertPrivateDirectory(path);
}

function fsyncDirectory(path: string): void {
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
}

function sameFile(
  left: { dev: number; ino: number },
  right: { dev: number; ino: number },
): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid < 1) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

function writeDurableExclusive(path: string, value: unknown): void {
  const bytes = Buffer.from(`${canonicalJson(value)}\n`, "utf8");
  const descriptor = openSync(
    path,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
    0o600,
  );
  try {
    let offset = 0;
    while (offset < bytes.byteLength) offset += writeSync(descriptor, bytes, offset);
    fchmodSync(descriptor, 0o600);
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || mode(stat) !== 0o600) {
    throw new Error("Live-proxy journal publication is invalid.");
  }
  fsyncDirectory(dirname(path));
}

function journalWithHash<T extends Record<string, unknown>>(
  value: T,
): T & { journalSha256: string } {
  return Object.freeze({ ...value, journalSha256: sha256(canonicalJson(value)) });
}

function providerSafeCommit(commit: string): string {
  if (!COMMIT_PATTERN.test(commit)) throw new Error("Live-proxy commit identity is invalid.");
  return commit.match(/.{8}/gu)!.join("-");
}

export function liveProxyAttemptTitle(commit: string, invocationId: string): string {
  if (!COMMIT_PATTERN.test(commit) || !INVOCATION_PATTERN.test(invocationId)) {
    throw new Error("Live-proxy attempt identity is invalid.");
  }
  return `AGNG ${NETLIFY_LIVE_PROXY_DEPLOY_MODE} ${providerSafeCommit(commit)} member ${invocationId}`;
}

function attemptRoot(
  repositoryRoot: string,
  commit: string,
): Readonly<{ commitRoot: string; siteRoot: string }> {
  const safeReleaseRoot = resolve(repositoryRoot, SAFE_RELEASE_EVIDENCE_PATH);
  assertPrivateDirectory(safeReleaseRoot);
  const root = resolve(safeReleaseRoot, LIVE_PROXY_ATTEMPT_DIRECTORY);
  ensurePrivateDirectory(root);
  const siteRoot = resolve(root, LIVE_PROXY_MEMBER_SITE_ID);
  ensurePrivateDirectory(siteRoot);
  const commitRoot = resolve(siteRoot, commit);
  ensurePrivateDirectory(commitRoot);
  return Object.freeze({ commitRoot, siteRoot });
}

function parseStartedJournal(value: unknown): LiveProxyAttemptStarted {
  if (!isPlainObject(value)) throw new Error("Live-proxy started journal is invalid.");
  const { journalSha256, ...unsigned } = value;
  if (
    !exactKeys(value, [
      "artifactEvidenceSha256",
      "attemptTitle",
      "commit",
      "invocationId",
      "journalSha256",
      "ownerPid",
      "priorDeployId",
      "schemaVersion",
      "siteId",
      "state",
    ]) ||
    value.schemaVersion !== LIVE_PROXY_ATTEMPT_SCHEMA ||
    value.state !== "provider_attempt_started" ||
    value.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    typeof value.commit !== "string" ||
    !COMMIT_PATTERN.test(value.commit) ||
    typeof value.invocationId !== "string" ||
    !INVOCATION_PATTERN.test(value.invocationId) ||
    value.attemptTitle !== liveProxyAttemptTitle(value.commit, value.invocationId) ||
    typeof value.artifactEvidenceSha256 !== "string" ||
    !SHA256_PATTERN.test(value.artifactEvidenceSha256) ||
    !Number.isSafeInteger(value.ownerPid) ||
    (value.ownerPid as number) < 1 ||
    (value.priorDeployId !== null &&
      (typeof value.priorDeployId !== "string" ||
        !NETLIFY_DEPLOY_ID_PATTERN.test(value.priorDeployId))) ||
    typeof journalSha256 !== "string" ||
    journalSha256 !== sha256(canonicalJson(unsigned))
  ) {
    throw new Error("Live-proxy started journal is invalid.");
  }
  return Object.freeze(value as unknown as LiveProxyAttemptStarted);
}

function parseClosedJournal(
  value: unknown,
  started: LiveProxyAttemptStarted,
): LiveProxyAttemptClosed {
  if (!isPlainObject(value)) throw new Error("Live-proxy closed journal is invalid.");
  const { journalSha256, ...unsigned } = value;
  if (
    !exactKeys(value, [
      "artifactEvidenceSha256",
      "attemptTitle",
      "commit",
      "deployId",
      "invocationId",
      "journalSha256",
      "outcome",
      "priorDeployId",
      "priorJournalSha256",
      "providerEvidenceSha256",
      "schemaVersion",
      "siteId",
      "state",
    ]) ||
    value.schemaVersion !== LIVE_PROXY_ATTEMPT_SCHEMA ||
    value.state !== "provider_attempt_closed" ||
    (value.outcome !== "accepted" && value.outcome !== "contained") ||
    value.commit !== started.commit ||
    value.invocationId !== started.invocationId ||
    value.attemptTitle !== started.attemptTitle ||
    value.siteId !== started.siteId ||
    value.artifactEvidenceSha256 !== started.artifactEvidenceSha256 ||
    value.priorDeployId !== started.priorDeployId ||
    value.priorJournalSha256 !== started.journalSha256 ||
    (value.deployId !== null &&
      (typeof value.deployId !== "string" || !NETLIFY_DEPLOY_ID_PATTERN.test(value.deployId))) ||
    (value.providerEvidenceSha256 !== null &&
      (typeof value.providerEvidenceSha256 !== "string" ||
        !SHA256_PATTERN.test(value.providerEvidenceSha256))) ||
    (value.outcome === "accepted" &&
      (value.deployId === null || value.providerEvidenceSha256 === null)) ||
    (value.outcome === "contained" && value.providerEvidenceSha256 !== null) ||
    typeof journalSha256 !== "string" ||
    journalSha256 !== sha256(canonicalJson(unsigned))
  ) {
    throw new Error("Live-proxy closed journal is invalid.");
  }
  return Object.freeze(value as unknown as LiveProxyAttemptClosed);
}

function parseProviderEvidence(
  value: unknown,
  started: LiveProxyAttemptStarted,
): LiveProxyProviderEvidence {
  if (!isPlainObject(value)) throw new Error("Live-proxy provider evidence is invalid.");
  const { providerEvidenceSha256, ...unsigned } = value;
  const digestKeys = [
    "artifactEvidenceSha256",
    "edgeInventorySha256",
    "environmentInventorySha256",
    "functionInventorySha256",
    "httpEvidenceSha256",
    "identityEvidenceSha256",
    "siteFileInventorySha256",
  ];
  if (
    !exactKeys(value, [
      ...digestKeys,
      "commit",
      "deployId",
      "providerEvidenceSha256",
      "schemaVersion",
      "siteId",
      "state",
      "title",
    ]) ||
    value.schemaVersion !== LIVE_PROXY_PROVIDER_EVIDENCE_SCHEMA ||
    value.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    value.state !== LIVE_PROXY_STATE ||
    value.commit !== started.commit ||
    value.title !== started.attemptTitle ||
    value.artifactEvidenceSha256 !== started.artifactEvidenceSha256 ||
    typeof value.deployId !== "string" ||
    !NETLIFY_DEPLOY_ID_PATTERN.test(value.deployId) ||
    digestKeys.some((key) => typeof value[key] !== "string" || !SHA256_PATTERN.test(value[key])) ||
    typeof providerEvidenceSha256 !== "string" ||
    providerEvidenceSha256 !== sha256(canonicalJson(unsigned))
  ) {
    throw new Error("Live-proxy provider evidence is invalid.");
  }
  return Object.freeze(value as unknown as LiveProxyProviderEvidence);
}

function readCanonicalJournal(path: string): unknown {
  const statBefore = lstatSync(path);
  if (
    !statBefore.isFile() ||
    statBefore.isSymbolicLink() ||
    (statBefore.nlink !== 1 && statBefore.nlink !== 2) ||
    mode(statBefore) !== 0o600 ||
    statBefore.uid !== process.getuid?.() ||
    statBefore.size <= 0 ||
    statBefore.size > 16 * 1_024
  ) {
    throw new Error("Live-proxy journal file is invalid.");
  }
  const bytes = readFileSync(path);
  const statAfter = lstatSync(path);
  if (
    !sameFile(statBefore, statAfter) ||
    statBefore.mode !== statAfter.mode ||
    statBefore.nlink !== statAfter.nlink ||
    statBefore.uid !== statAfter.uid ||
    statBefore.size !== statAfter.size ||
    statBefore.mtimeMs !== statAfter.mtimeMs ||
    statBefore.ctimeMs !== statAfter.ctimeMs
  ) {
    throw new Error("Live-proxy journal file raced.");
  }
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Live-proxy journal JSON is invalid.");
  }
  if (`${canonicalJson(value)}\n` !== bytes.toString("utf8")) {
    throw new Error("Live-proxy journal bytes are noncanonical.");
  }
  return value;
}

function invocationDirectory(commitRoot: string, invocationId: string): string {
  return resolve(commitRoot, invocationId);
}

export function beginLiveProxyProviderAttempt(input: {
  artifactEvidenceSha256: string;
  commit: string;
  invocationId: string;
  priorDeployId: string | null;
  repositoryRoot: string;
}): Readonly<{
  decision: "execute" | "reconcile";
  invocationDirectory: string;
  started: LiveProxyAttemptStarted;
}> {
  const { artifactEvidenceSha256, commit, invocationId, priorDeployId, repositoryRoot } = input;
  if (
    !SHA256_PATTERN.test(artifactEvidenceSha256) ||
    !COMMIT_PATTERN.test(commit) ||
    !INVOCATION_PATTERN.test(invocationId) ||
    (priorDeployId !== null && !NETLIFY_DEPLOY_ID_PATTERN.test(priorDeployId))
  ) {
    throw new Error("Live-proxy attempt input is invalid.");
  }
  const { commitRoot, siteRoot } = attemptRoot(repositoryRoot, commit);
  const claimPath = resolve(siteRoot, LIVE_PROXY_ATTEMPT_CLAIM_FILENAME);
  if (existsSync(claimPath)) {
    const started = parseStartedJournal(readCanonicalJournal(claimPath));
    const winnerDirectory = invocationDirectory(
      resolve(siteRoot, started.commit),
      started.invocationId,
    );
    assertPrivateDirectory(winnerDirectory);
    const startedPath = resolve(winnerDirectory, "provider-attempt-started.json");
    const claimStat = lstatSync(claimPath);
    const startedStat = lstatSync(startedPath);
    if (!sameFile(claimStat, startedStat) || claimStat.nlink !== 2 || startedStat.nlink !== 2) {
      throw new Error("Live-proxy attempt claim topology is invalid.");
    }
    if (started.commit === commit) {
      return Object.freeze({
        decision: "reconcile",
        invocationDirectory: winnerDirectory,
        started,
      });
    }
    if (readAttemptClosure(winnerDirectory, started) === null) {
      throw new Error("A different live-proxy commit owns the open site-scoped provider claim.");
    }
    unlinkSync(claimPath);
    fsyncDirectory(siteRoot);
    if (lstatSync(startedPath).nlink !== 1) {
      throw new Error("Live-proxy terminal claim rotation is invalid.");
    }
  }

  const directory = invocationDirectory(commitRoot, invocationId);
  mkdirSync(directory, { mode: 0o700 });
  fsyncDirectory(commitRoot);
  assertPrivateDirectory(directory);
  const unsigned = {
    artifactEvidenceSha256,
    attemptTitle: liveProxyAttemptTitle(commit, invocationId),
    commit,
    invocationId,
    ownerPid: process.pid,
    priorDeployId,
    schemaVersion: LIVE_PROXY_ATTEMPT_SCHEMA,
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    state: "provider_attempt_started",
  } as const;
  const started = journalWithHash(unsigned) as LiveProxyAttemptStarted;
  const startedPath = resolve(directory, "provider-attempt-started.json");
  writeDurableExclusive(startedPath, started);
  try {
    linkSync(startedPath, claimPath);
    fsyncDirectory(siteRoot);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    rmSync(directory, { force: true, recursive: true });
    fsyncDirectory(commitRoot);
    const winner = parseStartedJournal(readCanonicalJournal(claimPath));
    const winnerDirectory = invocationDirectory(
      resolve(siteRoot, winner.commit),
      winner.invocationId,
    );
    assertPrivateDirectory(winnerDirectory);
    const winnerStartedPath = resolve(winnerDirectory, "provider-attempt-started.json");
    const claimStat = lstatSync(claimPath);
    const winnerStat = lstatSync(winnerStartedPath);
    if (!sameFile(claimStat, winnerStat) || claimStat.nlink !== 2 || winnerStat.nlink !== 2) {
      throw new Error("Live-proxy attempt claim topology is invalid.");
    }
    if (winner.commit !== commit) {
      throw new Error("A different live-proxy commit won the site-scoped provider claim.");
    }
    return Object.freeze({
      decision: "reconcile",
      invocationDirectory: winnerDirectory,
      started: winner,
    });
  }
  const claimStat = lstatSync(claimPath);
  const startedStat = lstatSync(startedPath);
  if (!sameFile(claimStat, startedStat) || claimStat.nlink !== 2 || startedStat.nlink !== 2) {
    throw new Error("Live-proxy attempt claim publication is invalid.");
  }
  return Object.freeze({ decision: "execute", invocationDirectory: directory, started });
}

function readAttemptClosure(
  directory: string,
  started: LiveProxyAttemptStarted,
): LiveProxyAttemptClosed | null {
  const path = resolve(directory, "provider-attempt-closed.json");
  return existsSync(path) ? parseClosedJournal(readCanonicalJournal(path), started) : null;
}

function persistProviderEvidence(directory: string, evidence: LiveProxyProviderEvidence): void {
  const path = resolve(directory, "provider-evidence.json");
  const assertExactExistingEvidence = (): void => {
    const current = readCanonicalJournal(path);
    if (canonicalJson(current) !== canonicalJson(evidence)) {
      throw new Error("Live-proxy provider evidence conflicts with durable evidence.");
    }
  };
  if (existsSync(path)) {
    assertExactExistingEvidence();
    return;
  }
  try {
    writeDurableExclusive(path, evidence);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    assertExactExistingEvidence();
  }
}

export function markProviderAllocationStarted(
  directory: string,
  started: LiveProxyAttemptStarted,
): void {
  const unsigned = {
    attemptTitle: started.attemptTitle,
    commit: started.commit,
    invocationId: started.invocationId,
    priorJournalSha256: started.journalSha256,
    schemaVersion: LIVE_PROXY_ATTEMPT_SCHEMA,
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    state: "provider_allocation_started",
  } as const;
  const marker = journalWithHash(unsigned);
  const path = resolve(directory, LIVE_PROXY_ALLOCATION_STARTED_FILENAME);
  if (existsSync(path)) {
    if (canonicalJson(readCanonicalJournal(path)) !== canonicalJson(marker)) {
      throw new Error("Live-proxy provider-allocation marker conflicts with durable state.");
    }
    return;
  }
  writeDurableExclusive(path, marker);
}

function providerAllocationWasStarted(
  directory: string,
  started: LiveProxyAttemptStarted,
): boolean {
  const path = resolve(directory, LIVE_PROXY_ALLOCATION_STARTED_FILENAME);
  if (!existsSync(path)) return false;
  const value = readCanonicalJournal(path);
  if (!isPlainObject(value)) {
    throw new Error("Live-proxy provider-allocation marker is invalid.");
  }
  const { journalSha256, ...unsigned } = value;
  if (
    !exactKeys(value, [
      "attemptTitle",
      "commit",
      "invocationId",
      "journalSha256",
      "priorJournalSha256",
      "schemaVersion",
      "siteId",
      "state",
    ]) ||
    value.attemptTitle !== started.attemptTitle ||
    value.commit !== started.commit ||
    value.invocationId !== started.invocationId ||
    value.priorJournalSha256 !== started.journalSha256 ||
    value.schemaVersion !== LIVE_PROXY_ATTEMPT_SCHEMA ||
    value.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    value.state !== "provider_allocation_started" ||
    typeof journalSha256 !== "string" ||
    journalSha256 !== sha256(canonicalJson(unsigned))
  ) {
    throw new Error("Live-proxy provider-allocation marker is invalid.");
  }
  return true;
}

function assertAcceptedRollbackBinding(repositoryRoot: string, deployId: string): void {
  const siteRoot = resolve(
    repositoryRoot,
    SAFE_RELEASE_EVIDENCE_PATH,
    LIVE_PROXY_ATTEMPT_DIRECTORY,
    LIVE_PROXY_MEMBER_SITE_ID,
  );
  if (!existsSync(siteRoot)) {
    throw new Error("Current member deploy has no durable accepted live-proxy binding.");
  }
  assertPrivateDirectory(siteRoot);
  const matches: string[] = [];
  const siteEntries = readdirSync(siteRoot);
  if (
    siteEntries.some(
      (name) => name !== LIVE_PROXY_ATTEMPT_CLAIM_FILENAME && !COMMIT_PATTERN.test(name),
    )
  ) {
    throw new Error("Live-proxy accepted rollback topology is invalid.");
  }
  for (const commit of siteEntries.filter((name) => COMMIT_PATTERN.test(name))) {
    const commitRoot = resolve(siteRoot, commit);
    assertPrivateDirectory(commitRoot);
    for (const invocationId of readdirSync(commitRoot)) {
      if (!INVOCATION_PATTERN.test(invocationId)) {
        throw new Error("Live-proxy accepted rollback topology is invalid.");
      }
      const directory = resolve(commitRoot, invocationId);
      assertPrivateDirectory(directory);
      const startedPath = resolve(directory, "provider-attempt-started.json");
      if (!existsSync(startedPath)) {
        throw new Error("Live-proxy accepted rollback journal is incomplete.");
      }
      const started = parseStartedJournal(readCanonicalJournal(startedPath));
      const closure = readAttemptClosure(directory, started);
      if (closure?.outcome !== "accepted" || closure.deployId !== deployId) continue;
      const evidencePath = resolve(directory, "provider-evidence.json");
      if (!existsSync(evidencePath)) {
        throw new Error("Live-proxy accepted rollback evidence is missing.");
      }
      const evidence = parseProviderEvidence(readCanonicalJournal(evidencePath), started);
      if (
        evidence.deployId !== deployId ||
        evidence.providerEvidenceSha256 !== closure.providerEvidenceSha256
      ) {
        throw new Error("Live-proxy accepted rollback evidence is not bound to its closure.");
      }
      matches.push(`${commit}/${invocationId}`);
    }
  }
  if (matches.length !== 1) {
    throw new Error(
      "Current member deploy is not uniquely bound to accepted zero-authority proof.",
    );
  }
}

export function closeLiveProxyProviderAttempt(input: {
  deployId: string | null;
  invocationDirectory: string;
  outcome: "accepted" | "contained";
  providerEvidence?: LiveProxyProviderEvidence;
  started: LiveProxyAttemptStarted;
}): LiveProxyAttemptClosed {
  const { deployId, invocationDirectory: directory, outcome, providerEvidence, started } = input;
  assertPrivateDirectory(directory);
  if (
    (deployId !== null && !NETLIFY_DEPLOY_ID_PATTERN.test(deployId)) ||
    (outcome === "accepted" && (deployId === null || providerEvidence === undefined)) ||
    (outcome === "contained" && providerEvidence !== undefined)
  ) {
    throw new Error("Live-proxy attempt closure input is invalid.");
  }
  const unsigned = {
    artifactEvidenceSha256: started.artifactEvidenceSha256,
    attemptTitle: started.attemptTitle,
    commit: started.commit,
    deployId,
    invocationId: started.invocationId,
    outcome,
    priorDeployId: started.priorDeployId,
    priorJournalSha256: started.journalSha256,
    providerEvidenceSha256: providerEvidence?.providerEvidenceSha256 ?? null,
    schemaVersion: LIVE_PROXY_ATTEMPT_SCHEMA,
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    state: "provider_attempt_closed",
  } as const;
  const closed = journalWithHash(unsigned) as LiveProxyAttemptClosed;
  const assertExactExistingClosure = (): LiveProxyAttemptClosed => {
    const existing = readAttemptClosure(directory, started);
    if (existing === null || canonicalJson(existing) !== canonicalJson(closed)) {
      throw new Error("Live-proxy attempt closure conflicts with durable closure.");
    }
    if (providerEvidence !== undefined) persistProviderEvidence(directory, providerEvidence);
    return existing;
  };
  if (readAttemptClosure(directory, started) !== null) return assertExactExistingClosure();
  if (providerEvidence !== undefined) persistProviderEvidence(directory, providerEvidence);
  try {
    writeDurableExclusive(resolve(directory, "provider-attempt-closed.json"), closed);
    return closed;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    return assertExactExistingClosure();
  }
}

export function parseLiveProxyCliArguments(argv: readonly string[]): LiveProxyCliOptions {
  const values = argv[0] === "--" ? argv.slice(1) : [...argv];
  const action = values.shift();
  if (action !== "live-proxy-rehearsal" && action !== "live-proxy-deploy") {
    throw new Error("Expected live-proxy-rehearsal or live-proxy-deploy.");
  }
  let targetsFile: string | undefined;
  let targetInventorySha256: string | undefined;
  let evidenceFile: string | undefined;
  while (values.length > 0) {
    const flag = values.shift();
    const value = values.shift();
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Live-proxy argument ${flag ?? "<missing>"} requires a value.`);
    }
    if (flag === "--targets" && targetsFile === undefined) targetsFile = value;
    else if (flag === "--target-inventory-sha256" && targetInventorySha256 === undefined) {
      targetInventorySha256 = value;
    } else if (flag === "--evidence" && evidenceFile === undefined) evidenceFile = value;
    else throw new Error(`Unknown or duplicate live-proxy argument: ${flag ?? "<missing>"}.`);
  }
  if (targetsFile === undefined || targetInventorySha256 === undefined) {
    throw new Error("Live-proxy target inventory and digest are required.");
  }
  if (!SHA256_PATTERN.test(targetInventorySha256)) {
    throw new Error("Live-proxy target digest is invalid.");
  }
  if (action === "live-proxy-deploy" && evidenceFile !== FIXED_ARTIFACT_EVIDENCE_BASE_PATH) {
    throw new Error(`Live-proxy deploy requires --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}.`);
  }
  if (action === "live-proxy-rehearsal" && evidenceFile !== undefined) {
    throw new Error("Live-proxy rehearsal does not accept provider evidence output.");
  }
  return Object.freeze({
    action,
    ...(evidenceFile === undefined ? {} : { evidenceFile }),
    targetInventorySha256,
    targetsFile,
  });
}

function assertNoAncestorNetlifyConfiguration(root: string): void {
  let cursor = realpathSync(root);
  for (;;) {
    for (const name of ["netlify.toml", ".netlify"]) {
      if (existsSync(resolve(cursor, name))) {
        throw new Error("Live-proxy materialization has ambient Netlify configuration.");
      }
    }
    const parent = dirname(cursor);
    if (parent === cursor) return;
    cursor = parent;
  }
}

export function buildLiveProxyDeployCommand(input: {
  attemptTitle: string;
  materializationRoot: string;
  publishDirectory: string;
  repositoryRoot: string;
  production?: boolean;
}): NetlifyCommand {
  const {
    attemptTitle,
    materializationRoot,
    production = true,
    publishDirectory,
    repositoryRoot,
  } = input;
  if (
    !attemptTitle.startsWith(`AGNG ${NETLIFY_LIVE_PROXY_DEPLOY_MODE} `) ||
    realpathSync(materializationRoot) !== materializationRoot ||
    realpathSync(publishDirectory) !== publishDirectory ||
    dirname(publishDirectory) !== materializationRoot
  ) {
    throw new Error("Live-proxy deploy command identity is invalid.");
  }
  assertNoAncestorNetlifyConfiguration(materializationRoot);
  const absentFunctions = resolve(materializationRoot, ".absent-functions-by-contract");
  if (existsSync(absentFunctions)) {
    throw new Error("Live-proxy absent Functions sentinel unexpectedly exists.");
  }
  return Object.freeze({
    action: "deploy",
    args: Object.freeze([
      resolve(repositoryRoot, "node_modules/netlify-cli/bin/run.js"),
      "deploy",
      "--site",
      LIVE_PROXY_MEMBER_SITE_NAME,
      ...(production ? ["--prod"] : []),
      "--no-build",
      "--dir",
      publishDirectory,
      "--functions",
      absentFunctions,
      "--json",
      "--message",
      attemptTitle,
    ]),
    executable: PINNED_NODE_EXECUTABLE,
    packageDirectory: materializationRoot,
    packageFilter: "@agng/netlify-live-proxy",
    productionOrigin: LIVE_PROXY_MEMBER_ORIGIN,
    repositoryRoot: materializationRoot,
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    unitId: "member",
  });
}

function projectedDeploy(value: unknown): ProjectedDeploy {
  if (!isPlainObject(value) || typeof value.id !== "string") {
    throw new Error("Live-proxy projected deploy is invalid.");
  }
  return value as ProjectedDeploy;
}

function currentPublishedDeployId(site: unknown): string | null {
  const projected = site as {
    id: string;
    name: string;
    origin: string;
    publishedDeploy: null | { id: string; state: string | null };
  };
  if (
    !isPlainObject(projected) ||
    projected.id !== LIVE_PROXY_MEMBER_SITE_ID ||
    projected.name !== LIVE_PROXY_MEMBER_SITE_NAME ||
    projected.origin !== LIVE_PROXY_MEMBER_ORIGIN ||
    (projected.publishedDeploy !== null &&
      (!isPlainObject(projected.publishedDeploy) ||
        typeof projected.publishedDeploy.id !== "string" ||
        !NETLIFY_DEPLOY_ID_PATTERN.test(projected.publishedDeploy.id)))
  ) {
    throw new Error("Live-proxy member site identity is invalid.");
  }
  return projected.publishedDeploy?.id ?? null;
}

async function readEmptyEnvironment(
  provider: SafeBaselineProviderApi,
): Promise<readonly unknown[]> {
  if (provider.getEnvVars === undefined) {
    throw new Error("Live-proxy provider cannot read environment metadata.");
  }
  const projected = await readProjectedProviderResponse(
    "netlify-environment-contract",
    async () => ({
      expectedPublicValues: {},
      providerVariables: await provider.getEnvVars!({
        accountId: NETLIFY_ACCOUNT_SLUG,
        siteId: LIVE_PROXY_MEMBER_SITE_ID,
      }),
    }),
  );
  if (!Array.isArray(projected) || projected.length !== 0) {
    throw new Error("Live-proxy member environment is not exactly empty.");
  }
  return Object.freeze([]);
}

async function readIdentityUnavailable(provider: SafeBaselineProviderApi): Promise<unknown> {
  if (provider.readIdentitySettings === undefined) {
    throw new Error("Live-proxy provider cannot read public Identity settings.");
  }
  const projected = await readProjectedProviderResponse("netlify-identity-settings", () =>
    provider.readIdentitySettings!({ origin: LIVE_PROXY_MEMBER_ORIGIN, maximumBytes: 16 * 1_024 }),
  );
  if (
    !isPlainObject(projected) ||
    projected.availability !== "unavailable" ||
    projected.status !== 404 ||
    projected.settings !== null
  ) {
    throw new Error("Live-proxy member Identity is not bodyless-404 unavailable.");
  }
  return projected;
}

async function listProjectedDeploys(
  provider: SafeBaselineProviderApi,
): Promise<readonly ProjectedDeploy[]> {
  if (provider.listSiteDeploys === undefined) {
    throw new Error("Live-proxy provider cannot reconcile deploy history.");
  }
  const projected = await readProjectedProviderResponse("netlify-deploys", () =>
    provider.listSiteDeploys!({ siteId: LIVE_PROXY_MEMBER_SITE_ID, per_page: 1_000 }),
  );
  if (!Array.isArray(projected)) throw new Error("Live-proxy deploy history is invalid.");
  return projected as readonly ProjectedDeploy[];
}

export async function reconcileHistoricalMemberDeploy(
  provider: SafeBaselineProviderApi,
  currentDeployId: string | null,
): Promise<Readonly<{ disposition: "absent" | "terminal_rejected"; state: string | null }>> {
  const deploys = await listProjectedDeploys(provider);
  const matches = deploys.filter(({ id }) => id === LIVE_PROXY_HISTORICAL_FAILED_DEPLOY_ID);
  if (matches.length > 1 || currentDeployId === LIVE_PROXY_HISTORICAL_FAILED_DEPLOY_ID) {
    throw new Error("Historical failed member deploy reconciliation is invalid.");
  }
  if (matches.length === 0) return Object.freeze({ disposition: "absent", state: null });
  const candidate = matches[0]!;
  if (
    candidate.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    !TERMINAL_REJECTED_DEPLOY_STATES.has(candidate.state)
  ) {
    throw new Error("Historical failed member deploy is not terminal and noncurrent.");
  }
  return Object.freeze({ disposition: "terminal_rejected", state: candidate.state });
}

async function readCurrentDeployId(provider: SafeBaselineProviderApi): Promise<string | null> {
  return currentPublishedDeployId(
    await readProjectedProviderResponse("netlify-site", () =>
      provider.getSite({ siteId: LIVE_PROXY_MEMBER_SITE_ID }),
    ),
  );
}

export async function readLiveProxyPreallocation(provider: SafeBaselineProviderApi): Promise<
  Readonly<{
    currentDeployId: string | null;
    environmentSha256: string;
    historicalDisposition: "absent" | "terminal_rejected";
    identitySha256: string;
  }>
> {
  const environment = await readEmptyEnvironment(provider);
  const identity = await readIdentityUnavailable(provider);
  const currentDeployId = await readCurrentDeployId(provider);
  const historical = await reconcileHistoricalMemberDeploy(provider, currentDeployId);
  return Object.freeze({
    currentDeployId,
    environmentSha256: sha256(canonicalJson(environment)),
    historicalDisposition: historical.disposition,
    identitySha256: sha256(canonicalJson(identity)),
  });
}

function expectedProviderFileInventory(
  artifactDirectory: string,
): ReadonlyMap<string, Readonly<{ bytes: Buffer; size: number }>> {
  return new Map([
    ...LIVE_PROXY_ARTIFACT_FILES.filter((path) => path !== "_headers").map((path) => {
      const bytes = readFileSync(resolve(artifactDirectory, path));
      return [`/${path}`, { bytes, size: bytes.byteLength }] as const;
    }),
    ["/netlify.toml", { bytes: EXPECTED_CONFIG_BYTES, size: EXPECTED_CONFIG_BYTES.byteLength }],
  ]);
}

function assertProjectedSiteFiles(
  projected: unknown,
  expected: ReadonlyMap<string, Readonly<{ bytes: Buffer; size: number }>>,
  expectedDeployId: string,
  expectedSiteId: string,
): readonly unknown[] {
  if (!Array.isArray(projected) || projected.length !== expected.size) {
    throw new Error("Live-proxy provider site file inventory is not exact.");
  }
  for (const item of projected) {
    if (!isPlainObject(item) || typeof item.path !== "string" || typeof item.sha !== "string") {
      throw new Error("Live-proxy provider site file inventory is invalid.");
    }
    const wanted = expected.get(item.path);
    if (
      wanted === undefined ||
      item.deployId !== expectedDeployId ||
      item.siteId !== expectedSiteId ||
      item.size !== wanted.size ||
      (item.sha !== createHash("sha1").update(wanted.bytes).digest("hex") &&
        item.sha !== sha256(wanted.bytes))
    ) {
      throw new Error("Live-proxy provider site file inventory is not exact.");
    }
  }
  return projected;
}

function headerDirectives(value: unknown, separator: "," | ";"): readonly string[] | null {
  if (typeof value !== "string") return null;
  const directives = value.split(separator).map((directive) => directive.trim().toLowerCase());
  return directives.length > 0 && directives.every((directive) => directive.length > 0)
    ? directives
    : null;
}

function hasExactDirectiveSet(
  directives: readonly string[] | null,
  expected: readonly string[],
  allowDuplicates = false,
): boolean {
  if (directives === null || (!allowDuplicates && new Set(directives).size !== directives.length)) {
    return false;
  }
  const observed = new Set(directives);
  return (
    observed.size === expected.length &&
    expected.every((directive) => observed.has(directive)) &&
    directives.every((directive) => expected.includes(directive))
  );
}

function hasExactLiveProxySecurityHeaders(value: unknown): boolean {
  if (!isPlainObject(value) || !exactKeys(value, Object.keys(EXPECTED_SECURITY_HEADERS))) {
    return false;
  }
  const cacheControl = headerDirectives(value["cache-control"], ",");
  if (!hasExactDirectiveSet(cacheControl, ["private", "no-store", "max-age=0"])) {
    return false;
  }
  const hsts = headerDirectives(value["strict-transport-security"], ";");
  if (
    hsts === null ||
    (hsts.length !== 2 && hsts.length !== 3) ||
    !hasExactDirectiveSet(
      hsts,
      hsts.length === 3
        ? ["max-age=31536000", "includesubdomains", "preload"]
        : ["max-age=31536000", "includesubdomains"],
    )
  ) {
    return false;
  }
  const robots = headerDirectives(value["x-robots-tag"], ",");
  if (
    robots === null ||
    (robots.length !== 3 && robots.length !== 4) ||
    !hasExactDirectiveSet(robots, ["noindex", "nofollow", "noarchive"], true) ||
    robots.filter((directive) => directive === "noindex").length !==
      (robots.length === 4 ? 2 : 1) ||
    robots.filter((directive) => directive === "nofollow").length !== 1 ||
    robots.filter((directive) => directive === "noarchive").length !== 1
  ) {
    return false;
  }
  return Object.entries(EXPECTED_SECURITY_HEADERS).every(
    ([name, expected]) =>
      name === "cache-control" ||
      name === "strict-transport-security" ||
      name === "x-robots-tag" ||
      value[name] === expected,
  );
}

function assertHttpEvidence(
  projected: unknown,
  expected: Readonly<{ bytes: Buffer; status: 200 | 404; url: string }>,
): unknown {
  if (!isPlainObject(projected)) throw new Error("Live-proxy HTTP evidence is invalid.");
  if (
    projected.url !== expected.url ||
    projected.status !== expected.status ||
    projected.redirected !== false ||
    projected.bytes !== expected.bytes.byteLength ||
    projected.sha256 !== sha256(expected.bytes) ||
    !hasExactLiveProxySecurityHeaders(projected.headers)
  ) {
    throw new Error("Live-proxy HTTP evidence does not match the exact static contract.");
  }
  return projected;
}

async function readHttpEvidenceAtOrigins(
  provider: SafeBaselineProviderApi,
  artifactDirectory: string,
  origins: readonly string[],
): Promise<readonly unknown[]> {
  if (provider.readLiveProxyHttp === undefined) {
    throw new Error("Live-proxy provider cannot read bounded public HTTP evidence.");
  }
  const index = readFileSync(resolve(artifactDirectory, "index.html"));
  const status = readFileSync(resolve(artifactDirectory, "status.json"));
  const notFound = readFileSync(resolve(artifactDirectory, "404.html"));
  const routes = [
    { path: "/", bytes: index, status: 200 as const },
    { path: "/status.json", bytes: status, status: 200 as const },
    { path: "/404.html", bytes: notFound, status: 200 as const },
    { path: UNKNOWN_PATH, bytes: notFound, status: 404 as const },
    ...KNOWN_FUNCTION_PATHS.map((path) => ({ path, bytes: notFound, status: 404 as const })),
  ];
  const evidence: unknown[] = [];
  for (const origin of origins) {
    for (const route of routes) {
      const url = `${origin}${route.path}`;
      const projected = await readProjectedProviderResponse("netlify-live-proxy-http", () =>
        provider.readLiveProxyHttp!({ url, maximumBytes: 16 * 1_024 }),
      );
      evidence.push(assertHttpEvidence(projected, { ...route, url }));
    }
  }
  return Object.freeze(evidence);
}

async function readAllHttpEvidence(
  provider: SafeBaselineProviderApi,
  deployId: string,
  artifactDirectory: string,
): Promise<readonly unknown[]> {
  return readHttpEvidenceAtOrigins(provider, artifactDirectory, [
    LIVE_PROXY_MEMBER_ORIGIN,
    `https://${deployId}--${new URL(LIVE_PROXY_MEMBER_ORIGIN).hostname}`,
  ]);
}

export async function readLiveProxyProviderEvidence(input: {
  artifactDirectory: string;
  artifactEvidenceSha256: string;
  commit: string;
  deployId: string;
  expectedDeployContext: LiveProxyDeployContext;
  provider: SafeBaselineProviderApi;
  title: string;
}): Promise<LiveProxyProviderEvidence> {
  const {
    artifactDirectory,
    artifactEvidenceSha256,
    commit,
    deployId,
    expectedDeployContext,
    provider,
    title,
  } = input;
  if (
    !COMMIT_PATTERN.test(commit) ||
    !NETLIFY_DEPLOY_ID_PATTERN.test(deployId) ||
    !SHA256_PATTERN.test(artifactEvidenceSha256) ||
    title.length > 256
  ) {
    throw new Error("Live-proxy provider evidence input is invalid.");
  }
  const deploy = projectedDeploy(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId: LIVE_PROXY_MEMBER_SITE_ID, deployId }),
    ),
  );
  const atomicOrigin = `https://${deployId}--${new URL(LIVE_PROXY_MEMBER_ORIGIN).hostname}`;
  if (
    deploy.id !== deployId ||
    deploy.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    deploy.state !== "ready" ||
    deploy.context !== expectedDeployContext ||
    deploy.title !== title ||
    deploy.productionOrigin !== LIVE_PROXY_MEMBER_ORIGIN ||
    deploy.deployOrigin !== atomicOrigin ||
    !deploy.availableFunctionsObserved ||
    !deploy.functionSchedulesObserved ||
    deploy.availableFunctions.length !== 0 ||
    deploy.functionSchedules.length !== 0
  ) {
    throw new Error("Live-proxy deploy identity or deploy authority is invalid.");
  }
  const current = await readCurrentDeployId(provider);
  if (current !== deployId) throw new Error("Live-proxy deploy is not current production.");

  if (
    provider.searchSiteFunctions === undefined ||
    provider.listSiteFiles === undefined ||
    provider.readEdgeFunctions === undefined
  ) {
    throw new Error("Live-proxy provider cannot prove zero executable authority.");
  }
  const functions = await readProjectedProviderResponse("netlify-site-function-search", () =>
    provider.searchSiteFunctions!({ siteId: LIVE_PROXY_MEMBER_SITE_ID }),
  );
  if (
    !isPlainObject(functions) ||
    !Array.isArray(functions.functions) ||
    functions.functions.length
  ) {
    throw new Error("Live-proxy current Function inventory is not empty.");
  }
  const edge = await readProjectedProviderResponse("netlify-edge-functions", () =>
    provider.readEdgeFunctions!({ deployId, maximumBytes: 16 * 1_024 }),
  );
  if (
    !isPlainObject(edge) ||
    edge.status !== 200 ||
    !Array.isArray(edge.edgeFunctions) ||
    edge.edgeFunctions.length
  ) {
    throw new Error("Live-proxy Edge inventory is not an explicit HTTP-200 empty list.");
  }
  const files = assertProjectedSiteFiles(
    await readProjectedProviderResponse("netlify-site-files", () =>
      provider.listSiteFiles!({ siteId: LIVE_PROXY_MEMBER_SITE_ID }),
    ),
    expectedProviderFileInventory(artifactDirectory),
    deployId,
    LIVE_PROXY_MEMBER_SITE_ID,
  );
  const environment = await readEmptyEnvironment(provider);
  const identity = await readIdentityUnavailable(provider);
  const http = await readAllHttpEvidence(provider, deployId, artifactDirectory);

  const withoutHash = {
    artifactEvidenceSha256,
    commit,
    deployId,
    edgeInventorySha256: sha256(canonicalJson(edge)),
    environmentInventorySha256: sha256(canonicalJson(environment)),
    functionInventorySha256: sha256(canonicalJson({ deploy, current: functions })),
    httpEvidenceSha256: sha256(canonicalJson(http)),
    identityEvidenceSha256: sha256(canonicalJson(identity)),
    schemaVersion: LIVE_PROXY_PROVIDER_EVIDENCE_SCHEMA,
    siteFileInventorySha256: sha256(canonicalJson(files)),
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    state: LIVE_PROXY_STATE,
    title,
  } as const;
  return Object.freeze({
    ...withoutHash,
    providerEvidenceSha256: sha256(canonicalJson(withoutHash)),
  });
}

async function readLiveProxyRecoveryEvidence(input: {
  artifactDirectory: string;
  artifactEvidenceSha256: string;
  commit: string;
  deployId: string;
  expectedDeployContext: LiveProxyDeployContext;
  expectedCurrentDeployId: string | null;
  provider: SafeBaselineProviderApi;
  title: string;
}): Promise<LiveProxyRecoveryEvidence> {
  const {
    artifactDirectory,
    artifactEvidenceSha256,
    commit,
    deployId,
    expectedDeployContext,
    expectedCurrentDeployId,
    provider,
    title,
  } = input;
  const revalidated = validateLiveProxyArtifact({ artifactDirectory, headSha: commit });
  if (revalidated.evidence.evidenceSha256 !== artifactEvidenceSha256) {
    throw new Error("Live-proxy recovery artifact evidence changed.");
  }
  const deploy = projectedDeploy(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId: LIVE_PROXY_MEMBER_SITE_ID, deployId }),
    ),
  );
  const atomicOrigin = `https://${deployId}--${new URL(LIVE_PROXY_MEMBER_ORIGIN).hostname}`;
  if (
    deploy.id !== deployId ||
    deploy.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    deploy.state !== "ready" ||
    deploy.context !== expectedDeployContext ||
    deploy.title !== title ||
    deploy.productionOrigin !== LIVE_PROXY_MEMBER_ORIGIN ||
    deploy.deployOrigin !== atomicOrigin ||
    !deploy.availableFunctionsObserved ||
    !deploy.functionSchedulesObserved ||
    deploy.availableFunctions.length !== 0 ||
    deploy.functionSchedules.length !== 0 ||
    (await readCurrentDeployId(provider)) !== expectedCurrentDeployId
  ) {
    throw new Error("Live-proxy recovery deploy is not an exact noncurrent ready candidate.");
  }
  if (provider.readEdgeFunctions === undefined) {
    throw new Error("Live-proxy provider cannot prove recovery Edge authority.");
  }
  const edge = await readProjectedProviderResponse("netlify-edge-functions", () =>
    provider.readEdgeFunctions!({ deployId, maximumBytes: 16 * 1_024 }),
  );
  if (
    !isPlainObject(edge) ||
    edge.status !== 200 ||
    !Array.isArray(edge.edgeFunctions) ||
    edge.edgeFunctions.length !== 0
  ) {
    throw new Error("Live-proxy recovery Edge inventory is not explicitly empty.");
  }
  const environment = await readEmptyEnvironment(provider);
  const identity = await readIdentityUnavailable(provider);
  const http = await readHttpEvidenceAtOrigins(provider, artifactDirectory, [atomicOrigin]);
  const candidates = exactAttemptCandidates(await listProjectedDeploys(provider), title);
  if (candidates.length !== 1 || candidates[0]!.id !== deployId) {
    throw new Error("Live-proxy recovery deploy history is not exact.");
  }
  const withoutHash = {
    artifactEvidenceSha256,
    commit,
    deployContext: expectedDeployContext,
    deployId,
    edgeInventorySha256: sha256(canonicalJson(edge)),
    environmentInventorySha256: sha256(canonicalJson(environment)),
    httpEvidenceSha256: sha256(canonicalJson(http)),
    identityEvidenceSha256: sha256(canonicalJson(identity)),
    schemaVersion: LIVE_PROXY_RECOVERY_EVIDENCE_SCHEMA,
    siteId: LIVE_PROXY_MEMBER_SITE_ID,
    state: "LIVE_PROXY_RECOVERY_READY" as const,
    title,
  } as const;
  return Object.freeze({
    ...withoutHash,
    recoveryEvidenceSha256: sha256(canonicalJson(withoutHash)),
  });
}

function persistRecoveryEvidence(
  directory: string,
  evidence: LiveProxyRecoveryEvidence,
): LiveProxyRecoveryEvidence {
  const path = resolve(directory, "provider-recovery-evidence.json");
  if (existsSync(path)) {
    const current = readCanonicalJournal(path);
    if (canonicalJson(current) !== canonicalJson(evidence)) {
      throw new Error("Live-proxy recovery evidence conflicts with durable evidence.");
    }
    return evidence;
  }
  writeDurableExclusive(path, evidence);
  return evidence;
}

function exactAttemptCandidates(
  deploys: readonly ProjectedDeploy[],
  title: string,
): readonly ProjectedDeploy[] {
  return deploys.filter((candidate) => candidate.title === title);
}

function expectedDeployContext(started: LiveProxyAttemptStarted): LiveProxyDeployContext {
  return started.priorDeployId === null ? "deploy-preview" : "production";
}

async function reconcileAttemptCandidates(
  provider: SafeBaselineProviderApi,
  title: string,
): Promise<readonly ProjectedDeploy[]> {
  let prior: string | null = null;
  for (const delay of [0, 100, 250, 500, 1_000, 1_000] as const) {
    if (delay !== 0) await provider.waitForDeployVisibility?.(delay);
    const matches = exactAttemptCandidates(await listProjectedDeploys(provider), title);
    const identity = canonicalJson(matches.map(({ id, siteId, state }) => ({ id, siteId, state })));
    if (identity === prior) return matches;
    prior = identity;
  }
  throw new Error("Live-proxy provider attempt did not reach a stable reconciliation state.");
}

function verifyLiveProxyPreuploadEvidence(
  repositoryRoot: string,
  result: SafeDeployResult,
  invocation: NetlifyGuardInvocation,
  artifactEvidenceSha256: string,
): void {
  const root = assertFixedArtifactEvidenceBase(repositoryRoot, FIXED_ARTIFACT_EVIDENCE_BASE_PATH);
  const path = resolve(
    root,
    "member",
    LIVE_PROXY_MEMBER_SITE_ID,
    result.deployId,
    `${invocation.commit}.preupload.json`,
  );
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || mode(stat) !== 0o600) {
    throw new Error("Live-proxy preupload evidence is missing or unsafe.");
  }
  const bytes = readFileSync(path, "utf8");
  if (bytes.includes(invocation.nonce)) throw new Error("Live-proxy evidence stored a raw nonce.");
  const value = JSON.parse(bytes) as Record<string, unknown>;
  if (
    value.schemaVersion !== LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA ||
    value.deployMode !== NETLIFY_LIVE_PROXY_DEPLOY_MODE ||
    value.commit !== invocation.commit ||
    value.guardInvocationId !== invocation.invocationId ||
    value.providerDeployId !== result.deployId ||
    value.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    value.unitId !== "member" ||
    !isPlainObject(value.payload) ||
    value.payload.artifactEvidenceSha256 !== artifactEvidenceSha256 ||
    !isPlainObject(value.payload.providerAuthority) ||
    Object.values(value.payload.providerAuthority).some(
      (authority) => !Array.isArray(authority) || authority.length !== 0,
    )
  ) {
    throw new Error("Live-proxy preupload evidence does not match the zero-authority contract.");
  }
}

async function containLiveProxyAttempt(
  provider: SafeBaselineProviderApi,
  started: LiveProxyAttemptStarted,
  deployId: string | null,
  allocationStarted: boolean,
): Promise<Readonly<{ containedDeployId: string | null }> | null> {
  const candidates = await reconcileAttemptCandidates(provider, started.attemptTitle);
  if (candidates.length > 1) return null;
  if (allocationStarted && deployId === null && candidates.length === 0) return null;
  const observedDeployId = candidates[0]?.id ?? null;
  if (deployId !== null && observedDeployId !== deployId) return null;
  let current = await readCurrentDeployId(provider);
  if (
    deployId === null &&
    candidates[0] !== undefined &&
    (!TERMINAL_REJECTED_DEPLOY_STATES.has(candidates[0].state) || current === observedDeployId)
  ) {
    return null;
  }
  if (started.priorDeployId !== null && current !== started.priorDeployId) {
    if (current !== observedDeployId) return null;
    await provider.restoreSiteDeploy({
      deployId: started.priorDeployId,
      siteId: LIVE_PROXY_MEMBER_SITE_ID,
    });
    current = await readCurrentDeployId(provider);
    if (current !== started.priorDeployId) return null;
  } else if (started.priorDeployId === null && current !== null) {
    // Atomic proof alone is insufficient to call a promoted first deploy contained. Until the
    // current Function-search and exact current site-file readbacks pass, leave the attempt open
    // for read-only reconciliation rather than treating the candidate as a rollback baseline.
    return null;
  }
  return current === started.priorDeployId
    ? Object.freeze({ containedDeployId: deployId ?? observedDeployId })
    : null;
}

export async function reconcilePriorLiveProxyProviderAttempt(input: {
  artifactDirectory: string;
  currentCommit: string;
  provider: SafeBaselineProviderApi;
  repositoryRoot: string;
}): Promise<LiveProxyAttemptClosed | null> {
  const { artifactDirectory, currentCommit, provider, repositoryRoot } = input;
  if (!COMMIT_PATTERN.test(currentCommit)) {
    throw new Error("Live-proxy prior-attempt reconciliation commit is invalid.");
  }
  const siteRoot = resolve(
    repositoryRoot,
    SAFE_RELEASE_EVIDENCE_PATH,
    LIVE_PROXY_ATTEMPT_DIRECTORY,
    LIVE_PROXY_MEMBER_SITE_ID,
  );
  if (!existsSync(siteRoot)) return null;
  assertPrivateDirectory(siteRoot);
  const claimPath = resolve(siteRoot, LIVE_PROXY_ATTEMPT_CLAIM_FILENAME);
  if (!existsSync(claimPath)) return null;
  const started = parseStartedJournal(readCanonicalJournal(claimPath));
  if (started.commit === currentCommit) return null;
  const directory = invocationDirectory(resolve(siteRoot, started.commit), started.invocationId);
  assertPrivateDirectory(directory);
  const startedPath = resolve(directory, "provider-attempt-started.json");
  const claimStat = lstatSync(claimPath);
  const startedStat = lstatSync(startedPath);
  if (!sameFile(claimStat, startedStat) || claimStat.nlink !== 2 || startedStat.nlink !== 2) {
    throw new Error("Live-proxy prior-attempt claim topology is invalid.");
  }
  const existingClosure = readAttemptClosure(directory, started);
  if (existingClosure?.outcome === "contained") return existingClosure;
  if (existingClosure === null && isProcessAlive(started.ownerPid)) {
    throw new Error("A prior live-proxy commit still owns an active provider attempt.");
  }
  if (!providerAllocationWasStarted(directory, started)) {
    throw new Error("Prior live-proxy provider allocation was not durably recorded.");
  }

  const reconciliationRoot = realpathSync(
    mkdtempSync(resolve(dirname(artifactDirectory), ".prior-live-proxy-")),
  );
  const priorArtifactDirectory = resolve(reconciliationRoot, "artifact");
  try {
    const materialized = materializeLiveProxyArtifact({
      headSha: started.commit,
      outputDirectory: priorArtifactDirectory,
      repositoryRoot,
    });
    if (materialized.evidence.evidenceSha256 !== started.artifactEvidenceSha256) {
      throw new Error("Prior live-proxy artifact evidence cannot be reconstructed exactly.");
    }
    const candidates = await reconcileAttemptCandidates(provider, started.attemptTitle);
    if (candidates.length !== 1) {
      throw new Error("Prior live-proxy provider attempt has no unique recovery candidate.");
    }
    const deployId = candidates[0]!.id;
    const currentDeployId = await readCurrentDeployId(provider);
    if (currentDeployId === deployId) {
      // A crash after first-publish promotion can leave the exact candidate current but
      // unjournaled. It may become an accepted baseline only after two complete, identical
      // provider proofs; no failed proof is reclassified as containment.
      const evidence = await readLiveProxyProviderEvidence({
        artifactDirectory: priorArtifactDirectory,
        artifactEvidenceSha256: started.artifactEvidenceSha256,
        commit: started.commit,
        deployId,
        expectedDeployContext: expectedDeployContext(started),
        provider,
        title: started.attemptTitle,
      });
      const finalEvidence = await readLiveProxyProviderEvidence({
        artifactDirectory: priorArtifactDirectory,
        artifactEvidenceSha256: started.artifactEvidenceSha256,
        commit: started.commit,
        deployId,
        expectedDeployContext: expectedDeployContext(started),
        provider,
        title: started.attemptTitle,
      });
      if (finalEvidence.providerEvidenceSha256 !== evidence.providerEvidenceSha256) {
        throw new Error("Prior live-proxy provider evidence changed before accepted closure.");
      }
      return closeLiveProxyProviderAttempt({
        deployId,
        invocationDirectory: directory,
        outcome: "accepted",
        providerEvidence: finalEvidence,
        started,
      });
    }
    if (existingClosure?.outcome === "accepted") {
      throw new Error("Prior accepted live-proxy deploy is no longer current.");
    }
    const recovery = await readLiveProxyRecoveryEvidence({
      artifactDirectory: priorArtifactDirectory,
      artifactEvidenceSha256: started.artifactEvidenceSha256,
      commit: started.commit,
      deployId,
      expectedCurrentDeployId: started.priorDeployId,
      expectedDeployContext: expectedDeployContext(started),
      provider,
      title: started.attemptTitle,
    });
    const finalRecovery = await readLiveProxyRecoveryEvidence({
      artifactDirectory: priorArtifactDirectory,
      artifactEvidenceSha256: started.artifactEvidenceSha256,
      commit: started.commit,
      deployId,
      expectedCurrentDeployId: started.priorDeployId,
      expectedDeployContext: expectedDeployContext(started),
      provider,
      title: started.attemptTitle,
    });
    if (finalRecovery.recoveryEvidenceSha256 !== recovery.recoveryEvidenceSha256) {
      throw new Error("Prior live-proxy recovery evidence changed before closure.");
    }
    persistRecoveryEvidence(directory, finalRecovery);
    return closeLiveProxyProviderAttempt({
      deployId,
      invocationDirectory: directory,
      outcome: "contained",
      started,
    });
  } finally {
    rmSync(reconciliationRoot, { force: true, recursive: true });
  }
}

async function prepareFirstPublishCandidate(input: {
  artifactDirectory: string;
  artifactEvidenceSha256: string;
  command: NetlifyCommand;
  invocation: NetlifyGuardInvocation;
  invocationDirectory: string;
  provider: SafeBaselineProviderApi;
  repositoryRoot: string;
  started: LiveProxyAttemptStarted;
}): Promise<Readonly<{ evidence: LiveProxyRecoveryEvidence; result: SafeDeployResult }>> {
  const {
    artifactDirectory,
    artifactEvidenceSha256,
    command,
    invocation,
    invocationDirectory: directory,
    provider,
    repositoryRoot,
    started,
  } = input;
  if (started.priorDeployId !== null) {
    throw new Error("Live-proxy first-publish recovery was requested for an existing publish.");
  }
  const revalidated = validateLiveProxyArtifact({
    artifactDirectory,
    headSha: started.commit,
  });
  if (revalidated.evidence.evidenceSha256 !== artifactEvidenceSha256) {
    throw new Error("Live-proxy artifact changed before recovery allocation.");
  }
  const recoveryCommand = buildLiveProxyDeployCommand({
    attemptTitle: started.attemptTitle,
    materializationRoot: command.repositoryRoot,
    production: false,
    publishDirectory: artifactDirectory,
    repositoryRoot,
  });
  markProviderAllocationStarted(directory, started);
  const recoveryResult = await executeDeploy(recoveryCommand, invocation);
  verifyLiveProxyPreuploadEvidence(
    repositoryRoot,
    recoveryResult,
    invocation,
    artifactEvidenceSha256,
  );
  const evidence = await readLiveProxyRecoveryEvidence({
    artifactDirectory,
    artifactEvidenceSha256,
    commit: started.commit,
    deployId: recoveryResult.deployId,
    expectedDeployContext: "deploy-preview",
    expectedCurrentDeployId: null,
    provider,
    title: started.attemptTitle,
  });
  return Object.freeze({
    evidence: persistRecoveryEvidence(directory, evidence),
    result: recoveryResult,
  });
}

export async function executeLiveProxyDeploy(input: {
  artifactDirectory: string;
  artifactEvidenceSha256: string;
  command: NetlifyCommand;
  invocation: NetlifyGuardInvocation;
  provider: SafeBaselineProviderApi;
  repositoryRoot: string;
}): Promise<Readonly<{ closure: LiveProxyAttemptClosed; result: SafeDeployResult | null }>> {
  const {
    artifactDirectory,
    artifactEvidenceSha256,
    command,
    invocation,
    provider,
    repositoryRoot,
  } = input;
  const initialArtifact = validateLiveProxyArtifact({
    artifactDirectory,
    headSha: invocation.commit,
  });
  if (initialArtifact.evidence.evidenceSha256 !== artifactEvidenceSha256) {
    throw new Error("Live-proxy artifact evidence is not bound to the guarded invocation.");
  }
  const preallocation = await readLiveProxyPreallocation(provider);
  const priorClosure = await reconcilePriorLiveProxyProviderAttempt({
    artifactDirectory,
    currentCommit: invocation.commit,
    provider,
    repositoryRoot,
  });
  if (priorClosure?.outcome === "accepted") {
    if (priorClosure.deployId === null) {
      throw new Error("Prior accepted live-proxy closure has no deploy identity.");
    }
    assertAcceptedRollbackBinding(repositoryRoot, priorClosure.deployId);
    return Object.freeze({ closure: priorClosure, result: null });
  }
  if (preallocation.currentDeployId !== null) {
    assertAcceptedRollbackBinding(repositoryRoot, preallocation.currentDeployId);
  }
  const begun = beginLiveProxyProviderAttempt({
    artifactEvidenceSha256,
    commit: invocation.commit,
    invocationId: invocation.invocationId,
    priorDeployId: preallocation.currentDeployId,
    repositoryRoot,
  });
  if (begun.started.artifactEvidenceSha256 !== artifactEvidenceSha256) {
    throw new Error("Live-proxy open attempt is bound to different artifact evidence.");
  }
  const existingClosure = readAttemptClosure(begun.invocationDirectory, begun.started);
  if (existingClosure?.outcome === "accepted") {
    const evidence = await readLiveProxyProviderEvidence({
      artifactDirectory,
      artifactEvidenceSha256,
      commit: begun.started.commit,
      deployId: existingClosure.deployId!,
      expectedDeployContext: expectedDeployContext(begun.started),
      provider,
      title: begun.started.attemptTitle,
    });
    if (evidence.providerEvidenceSha256 !== existingClosure.providerEvidenceSha256) {
      throw new Error("Live-proxy accepted provider evidence drifted.");
    }
    return Object.freeze({ closure: existingClosure, result: null });
  }
  if (existingClosure !== null) {
    throw new Error("Contained live-proxy attempt requires a new clean commit before retry.");
  }
  if (begun.decision === "reconcile") {
    const candidates = await reconcileAttemptCandidates(provider, begun.started.attemptTitle);
    if (candidates.length === 1) {
      const deployId = candidates[0]!.id;
      try {
        const evidence = await readLiveProxyProviderEvidence({
          artifactDirectory,
          artifactEvidenceSha256,
          commit: begun.started.commit,
          deployId,
          expectedDeployContext: expectedDeployContext(begun.started),
          provider,
          title: begun.started.attemptTitle,
        });
        const finalEvidence = await readLiveProxyProviderEvidence({
          artifactDirectory,
          artifactEvidenceSha256,
          commit: begun.started.commit,
          deployId,
          expectedDeployContext: expectedDeployContext(begun.started),
          provider,
          title: begun.started.attemptTitle,
        });
        if (finalEvidence.providerEvidenceSha256 !== evidence.providerEvidenceSha256) {
          throw new Error("Live-proxy provider evidence changed before accepted closure.");
        }
        const closure = closeLiveProxyProviderAttempt({
          deployId,
          invocationDirectory: begun.invocationDirectory,
          outcome: "accepted",
          providerEvidence: finalEvidence,
          started: begun.started,
        });
        return Object.freeze({ closure, result: null });
      } catch {
        if (isProcessAlive(begun.started.ownerPid)) {
          throw new Error("Live-proxy provider-attempt owner is still active.");
        }
      }
      const currentDeployId = await readCurrentDeployId(provider);
      if (
        TERMINAL_REJECTED_DEPLOY_STATES.has(candidates[0]!.state) &&
        currentDeployId !== deployId
      ) {
        const closure = closeLiveProxyProviderAttempt({
          deployId,
          invocationDirectory: begun.invocationDirectory,
          outcome: "contained",
          started: begun.started,
        });
        return Object.freeze({ closure, result: null });
      }
      if (currentDeployId !== begun.started.priorDeployId) {
        throw new Error("Live-proxy crashed attempt has an unproved current candidate.");
      }
      const recovery = await readLiveProxyRecoveryEvidence({
        artifactDirectory,
        artifactEvidenceSha256,
        commit: begun.started.commit,
        deployId,
        expectedDeployContext: expectedDeployContext(begun.started),
        expectedCurrentDeployId: begun.started.priorDeployId,
        provider,
        title: begun.started.attemptTitle,
      });
      persistRecoveryEvidence(begun.invocationDirectory, recovery);
      const closure = closeLiveProxyProviderAttempt({
        deployId,
        invocationDirectory: begun.invocationDirectory,
        outcome: "contained",
        started: begun.started,
      });
      return Object.freeze({ closure, result: null });
    }
    if (
      candidates.length === 0 &&
      !isProcessAlive(begun.started.ownerPid) &&
      !providerAllocationWasStarted(begun.invocationDirectory, begun.started)
    ) {
      const contained = await containLiveProxyAttempt(provider, begun.started, null, false);
      if (contained !== null) {
        const closure = closeLiveProxyProviderAttempt({
          deployId: contained.containedDeployId,
          invocationDirectory: begun.invocationDirectory,
          outcome: "contained",
          started: begun.started,
        });
        return Object.freeze({ closure, result: null });
      }
    }
    throw new Error(
      "Live-proxy provider-attempt owner is still open; reconciliation is read-only and requires retry.",
    );
  }

  let result: SafeDeployResult | null = null;
  try {
    const immediateArtifact = validateLiveProxyArtifact({
      artifactDirectory,
      headSha: invocation.commit,
    });
    if (immediateArtifact.evidence.evidenceSha256 !== artifactEvidenceSha256) {
      throw new Error("Live-proxy artifact changed at the literal upload boundary.");
    }
    if (begun.started.priorDeployId === null) {
      const prepared = await prepareFirstPublishCandidate({
        artifactDirectory,
        artifactEvidenceSha256,
        command,
        invocation,
        invocationDirectory: begun.invocationDirectory,
        provider,
        repositoryRoot,
        started: begun.started,
      });
      result = prepared.result;
      const finalRecovery = await readLiveProxyRecoveryEvidence({
        artifactDirectory,
        artifactEvidenceSha256,
        commit: begun.started.commit,
        deployId: result.deployId,
        expectedDeployContext: "deploy-preview",
        expectedCurrentDeployId: null,
        provider,
        title: begun.started.attemptTitle,
      });
      if (finalRecovery.recoveryEvidenceSha256 !== prepared.evidence.recoveryEvidenceSha256) {
        throw new Error("Live-proxy recovery evidence changed before promotion.");
      }
      persistRecoveryEvidence(begun.invocationDirectory, finalRecovery);
      const promoted = projectedDeploy(
        await readProjectedProviderResponse("netlify-deploy", () =>
          provider.restoreSiteDeploy({
            deployId: result!.deployId,
            siteId: LIVE_PROXY_MEMBER_SITE_ID,
          }),
        ),
      );
      if (
        promoted.id !== result.deployId ||
        promoted.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
        promoted.state !== "ready" ||
        promoted.context !== "deploy-preview" ||
        promoted.title !== begun.started.attemptTitle
      ) {
        throw new Error("Live-proxy first-publish promotion identity is invalid.");
      }
    } else {
      markProviderAllocationStarted(begun.invocationDirectory, begun.started);
      result = await executeDeploy(command, invocation);
      verifyLiveProxyPreuploadEvidence(repositoryRoot, result, invocation, artifactEvidenceSha256);
    }
    const evidence = await readLiveProxyProviderEvidence({
      artifactDirectory,
      artifactEvidenceSha256,
      commit: invocation.commit,
      deployId: result.deployId,
      expectedDeployContext: expectedDeployContext(begun.started),
      provider,
      title: begun.started.attemptTitle,
    });
    const finalEvidence = await readLiveProxyProviderEvidence({
      artifactDirectory,
      artifactEvidenceSha256,
      commit: invocation.commit,
      deployId: result.deployId,
      expectedDeployContext: expectedDeployContext(begun.started),
      provider,
      title: begun.started.attemptTitle,
    });
    if (finalEvidence.providerEvidenceSha256 !== evidence.providerEvidenceSha256) {
      throw new Error("Live-proxy provider evidence changed before accepted closure.");
    }
    const closure = closeLiveProxyProviderAttempt({
      deployId: result.deployId,
      invocationDirectory: begun.invocationDirectory,
      outcome: "accepted",
      providerEvidence: finalEvidence,
      started: begun.started,
    });
    return Object.freeze({ closure, result });
  } catch (error) {
    const contained = await containLiveProxyAttempt(
      provider,
      begun.started,
      result?.deployId ?? null,
      providerAllocationWasStarted(begun.invocationDirectory, begun.started),
    );
    if (contained !== null) {
      closeLiveProxyProviderAttempt({
        deployId: contained.containedDeployId,
        invocationDirectory: begun.invocationDirectory,
        outcome: "contained",
        started: begun.started,
      });
    }
    throw error;
  }
}

export async function runLiveProxyCli(argv: readonly string[]): Promise<void> {
  const options = parseLiveProxyCliArguments(argv);
  const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
  const pushedCommit = assertGuardedPushedRepositoryIdentity(options.action);
  const deployment = loadAndValidateDeployment(
    repositoryRoot,
    options.targetsFile,
    options.targetInventorySha256,
  );
  const memberTarget = deployment.targets.targets.member;
  if (
    memberTarget.siteId !== LIVE_PROXY_MEMBER_SITE_ID ||
    deployment.productionOrigins.member !== LIVE_PROXY_MEMBER_ORIGIN
  ) {
    throw new Error("Live-proxy target is not the exact member site.");
  }
  const cliIntegrity = verifyPinnedPatchedNetlifyCli(repositoryRoot);
  const commit = assertCleanDeploymentSource(repositoryRoot);
  if (commit !== pushedCommit) {
    throw new Error("Live-proxy clean source is not the exact pushed branch HEAD.");
  }
  if (options.action === "live-proxy-deploy") {
    assertFixedArtifactEvidenceBase(repositoryRoot, options.evidenceFile!);
  }

  const materializationRoot = realpathSync(mkdtempSync("/private/tmp/agng-live-proxy-"));
  const publishDirectory = resolve(materializationRoot, "publish");
  try {
    assertNoAncestorNetlifyConfiguration(materializationRoot);
    const materialized = materializeLiveProxyArtifact({
      headSha: commit,
      outputDirectory: publishDirectory,
      repositoryRoot,
    });
    const revalidated = validateLiveProxyArtifact({
      artifactDirectory: materialized.artifactDirectory,
      headSha: commit,
    });
    if (
      materialized.evidence.evidenceSha256 !== revalidated.evidence.evidenceSha256 ||
      materialized.evidence.state !== LIVE_PROXY_STATE ||
      materialized.evidence.buildId !== LIVE_PROXY_BUILD_ID
    ) {
      throw new Error("Live-proxy artifact changed after materialization.");
    }
    if (options.action === "live-proxy-rehearsal") {
      console.info(
        `Provider-free ${LIVE_PROXY_STATE} rehearsal passed for commit ${commit}; artifact ${materialized.evidence.evidenceSha256}.`,
      );
      return;
    }

    const invocation = Object.freeze({
      ...createNetlifyGuardInvocation(
        commit,
        "member",
        cliIntegrity,
        NETLIFY_LIVE_PROXY_DEPLOY_MODE,
      ),
      liveProxyArtifactEvidenceSha256: materialized.evidence.evidenceSha256,
    });
    const title = liveProxyAttemptTitle(commit, invocation.invocationId);
    const command = buildLiveProxyDeployCommand({
      attemptTitle: title,
      materializationRoot,
      publishDirectory,
      repositoryRoot,
    });
    const provider = await loadSafeBaselineProviderApi(repositoryRoot);
    if (
      assertGuardedPushedRepositoryIdentity(options.action) !== commit ||
      assertCleanDeploymentSource(repositoryRoot) !== commit
    ) {
      throw new Error("Live-proxy source changed before provider mutation.");
    }
    const completed = await executeLiveProxyDeploy({
      artifactDirectory: publishDirectory,
      artifactEvidenceSha256: materialized.evidence.evidenceSha256,
      command,
      invocation,
      provider,
      repositoryRoot,
    });
    if (assertCleanDeploymentSource(repositoryRoot) !== commit) {
      throw new Error("Live-proxy source identity changed during deployment.");
    }
    console.info(
      completed.closure.outcome === "accepted"
        ? `${LIVE_PROXY_STATE}: deploy ${completed.closure.deployId}; accepted source ${completed.closure.commit}; stable ${LIVE_PROXY_MEMBER_ORIGIN}; prior rollback deploy ${completed.closure.priorDeployId ?? "none (first publish)"}.`
        : `Live-proxy attempt was contained; prior production deploy ${completed.closure.priorDeployId ?? "none"} remains authoritative.`,
    );
  } finally {
    rmSync(materializationRoot, { force: true, recursive: true });
  }
}

const isEntrypoint =
  process.argv[1] !== undefined && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  runLiveProxyCli(process.argv.slice(2)).catch((error) => {
    const code =
      error instanceof ProviderReadbackError
        ? error.code
        : error instanceof Error
          ? error.message
          : "unexpected-live-proxy-failure";
    process.stderr.write(`AGNG live-proxy runner failed: ${code}.\n`);
    process.exitCode = 1;
  });
}
