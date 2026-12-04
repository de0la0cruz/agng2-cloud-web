import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, dirname, isAbsolute, resolve } from "node:path";

export const SAFE_BASELINE_RELEASE_CHECKPOINT_SCHEMA =
  "agng-netlify-safe-baseline-release-checkpoint-v2";
export const SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY = "safe-baseline-v1";
export const SAFE_BASELINE_CONTAINMENT_SCHEMA = "agng-netlify-safe-baseline-containment-v1";
export const SAFE_BASELINE_RELEASE_ROLES = Object.freeze(["baseline", "successor", "restore"]);
export const SAFE_BASELINE_RELEASE_DEPLOY_ORDER = Object.freeze([
  "device",
  "deletion-storage",
  "retention",
  "member",
]);
export const SAFE_BASELINE_RELEASE_RESTORE_ORDER = Object.freeze(
  [...SAFE_BASELINE_RELEASE_DEPLOY_ORDER].reverse(),
);

const UNIT_IDS = Object.freeze(["member", "device", "deletion-storage", "retention"]);
const STEP_STATES = Object.freeze(["prepared", "attempting", "identified", "completed"]);
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;
const COMMIT_PATTERN = /^[0-9a-f]{40}$/u;
const SITE_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const DEPLOY_ID_PATTERN = /^[0-9a-f]{24}$/u;
const REVISION_NAME_PATTERN = /^(baseline|successor|restore)\.revision-([0-9]{16})\.json$/u;
const CANDIDATE_NAME_PATTERN = /^(baseline|successor|restore)\.candidate-([0-9a-f]{64})\.json$/u;
const WRITING_NAME_PATTERN = /^(baseline|successor|restore)\.writing-([0-9a-f]{64})\.json$/u;
const SAFE_TEXT_PATTERN = /^[\x20-\x7e]+$/u;
const SECRET_SHAPE_PATTERN =
  /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:api[_-]?key|authorization|bearer|password|secret|token)\s*[:=]|(?:postgres(?:ql)?|redis):\/\/[^\s/@:]+:[^\s/@]+@|sk-[A-Za-z0-9_-]{16,})/iu;

let readJsonAfterOpenHookForTest;

export function setSafeBaselineCheckpointReadHookForTest(hook) {
  if (
    process.env.NODE_ENV !== "test" ||
    (hook !== undefined && typeof hook !== "function") ||
    readJsonAfterOpenHookForTest !== undefined
  ) {
    fail("safe-baseline-checkpoint-test-hook-forbidden");
  }
  readJsonAfterOpenHookForTest = hook;
}

/** @typedef {"baseline" | "successor" | "restore"} SafeBaselineReleaseRole */
/** @typedef {"member" | "device" | "deletion-storage" | "retention"} SafeBaselineReleaseUnitId */
/** @typedef {"prepared" | "attempting" | "identified" | "completed"} SafeBaselineCheckpointState */
/**
 * @typedef {{
 *   unitId: SafeBaselineReleaseUnitId,
 *   siteId: string,
 *   productionOrigin: string
 * }} SafeBaselineReleaseSite
 */
/**
 * @typedef {{
 *   commit: string,
 *   targetInventorySha256: string,
 *   safeBaselineEvidenceSha256: string,
 *   safeBaselineProviderProjectionSha256: string,
 *   sites: readonly SafeBaselineReleaseSite[],
 *   releaseId: string
 * }} SafeBaselineReleaseIdentity
 */
/**
 * @typedef {{
 *   schemaVersion: "agng-netlify-safe-baseline-containment-v1",
 *   deployFunctionsSha256: string,
 *   currentFunctionsSha256: string,
 *   siteFilesSha256: string,
 *   stableHttpSha256: string,
 *   atomicHttpSha256: string,
 *   identitySettingsSha256: string,
 *   containmentSha256: string
 * }} SafeBaselineContainmentEvidence
 */
/**
 * @typedef {{deployId: string, siteId: string, state: "ready", title: string,
 *   containment: SafeBaselineContainmentEvidence}}
 * SafeBaselineProviderEvidence
 */
/**
 * @typedef {{
 *   unitId: SafeBaselineReleaseUnitId,
 *   siteId: string,
 *   role: SafeBaselineReleaseRole,
 *   ordinal: number,
 *   attemptKey: string,
 *   attemptTitle: string,
 *   state: SafeBaselineCheckpointState,
 *   baselineDeployId: string | null,
 *   successorDeployId: string | null,
 *   targetDeployId: string | null,
 *   providerEvidence: SafeBaselineProviderEvidence | null,
 *   providerEvidenceSha256: string | null
 * }} SafeBaselineCheckpointStep
 */
/**
 * @typedef {{
 *   schemaVersion: string,
 *   baselineVersion: "safe-baseline-v1",
 *   releaseId: string,
 *   role: SafeBaselineReleaseRole,
 *   commit: string,
 *   targetInventorySha256: string,
 *   safeBaselineEvidenceSha256: string,
 *   safeBaselineProviderProjectionSha256: string,
 *   previousCheckpointSha256: string | null,
 *   revision: number,
 *   order: readonly SafeBaselineReleaseUnitId[],
 *   steps: readonly SafeBaselineCheckpointStep[],
 *   checkpointSha256: string
 * }} SafeBaselineRoleCheckpoint
 */
/**
 * @typedef {{
 *   decision: "execute" | "reconcile" | "verify" | "skip",
 *   checkpoint: SafeBaselineRoleCheckpoint,
 *   step: SafeBaselineCheckpointStep
 * }} SafeBaselineStepDecision
 */
/**
 * @typedef {{deployId: string, siteId: string, state: string, title: string | null}}
 * MinimalProjectedDeploy
 */

export class SafeBaselineCheckpointError extends Error {
  constructor(code) {
    super(code);
    this.name = "SafeBaselineCheckpointError";
    this.code = code;
  }
}

function fail(code) {
  throw new SafeBaselineCheckpointError(code);
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function canonicalJson(value) {
  return JSON.stringify(value);
}

function canonicalSortedJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalSortedJson(entry)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value)
      .sort(([left], [right]) =>
        Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8")),
      )
      .map(([key, entry]) => `${JSON.stringify(key)}:${canonicalSortedJson(entry)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function same(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function isPlainRecord(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  if (Object.getOwnPropertySymbols(value).length !== 0) return false;
  return Object.values(Object.getOwnPropertyDescriptors(value)).every(
    (descriptor) => Object.hasOwn(descriptor, "value") && descriptor.enumerable === true,
  );
}

function exactRecord(value, keys, code) {
  if (!isPlainRecord(value) || !same(Object.keys(value).sort(), [...keys].sort())) fail(code);
  return value;
}

function exactString(value, pattern, code) {
  if (typeof value !== "string" || !pattern.test(value)) fail(code);
  return value;
}

function exactSafeText(value, code) {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > 512 ||
    !SAFE_TEXT_PATTERN.test(value) ||
    SECRET_SHAPE_PATTERN.test(value)
  ) {
    fail(code);
  }
  return value;
}

function exactHttpsOrigin(value, code) {
  const text = exactSafeText(value, code);
  let url;
  try {
    url = new URL(text);
  } catch {
    fail(code);
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.origin !== text
  ) {
    fail(code);
  }
  return text;
}

function cloneAndFreeze(value) {
  if (Array.isArray(value)) {
    return Object.freeze(value.map((entry) => cloneAndFreeze(entry)));
  }
  if (isPlainRecord(value)) {
    return Object.freeze(
      Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, cloneAndFreeze(entry)])),
    );
  }
  return value;
}

function roleOrder(role) {
  if (role === "baseline" || role === "successor") return SAFE_BASELINE_RELEASE_DEPLOY_ORDER;
  if (role === "restore") return SAFE_BASELINE_RELEASE_RESTORE_ORDER;
  fail("safe-baseline-checkpoint-role-invalid");
}

function expectedAttemptKey(releaseId, role, unitId, ordinal) {
  return sha256(
    canonicalJson({
      releaseId,
      role,
      unitId,
      ordinal,
    }),
  );
}

export function safeBaselineAttemptTitle(releaseId, role, unitId, attemptKey) {
  exactString(releaseId, SHA256_PATTERN, "safe-baseline-release-id-invalid");
  if (!SAFE_BASELINE_RELEASE_ROLES.includes(role)) fail("safe-baseline-checkpoint-role-invalid");
  if (!UNIT_IDS.includes(unitId)) fail("safe-baseline-checkpoint-unit-invalid");
  exactString(attemptKey, SHA256_PATTERN, "safe-baseline-attempt-key-invalid");
  const title = `AGNG safe-baseline-v1 ${releaseId} ${role} ${unitId} ${attemptKey}`;
  return exactSafeText(title, "safe-baseline-attempt-title-invalid");
}

function normalizeSites(sites) {
  if (!Array.isArray(sites) || sites.length !== SAFE_BASELINE_RELEASE_DEPLOY_ORDER.length) {
    fail("safe-baseline-release-sites-invalid");
  }
  return SAFE_BASELINE_RELEASE_DEPLOY_ORDER.map((unitId, index) => {
    const source = exactRecord(
      sites[index],
      ["unitId", "siteId", "productionOrigin"],
      "safe-baseline-release-sites-invalid",
    );
    if (source.unitId !== unitId) fail("safe-baseline-release-sites-invalid");
    return {
      unitId,
      siteId: exactString(
        source.siteId,
        SITE_ID_PATTERN,
        "safe-baseline-release-sites-invalid",
      ).toLowerCase(),
      productionOrigin: exactHttpsOrigin(
        source.productionOrigin,
        "safe-baseline-release-sites-invalid",
      ),
    };
  });
}

/**
 * @param {{
 *   commit: string,
 *   targetInventorySha256: string,
 *   safeBaselineEvidenceSha256: string,
 *   safeBaselineProviderProjectionSha256: string,
 *   sites: readonly SafeBaselineReleaseSite[]
 * }} input
 * @returns {SafeBaselineReleaseIdentity}
 */
export function createSafeBaselineReleaseIdentity(input) {
  const source = exactRecord(
    input,
    [
      "commit",
      "targetInventorySha256",
      "safeBaselineEvidenceSha256",
      "safeBaselineProviderProjectionSha256",
      "sites",
    ],
    "safe-baseline-release-input-invalid",
  );
  const unsigned = {
    commit: exactString(source.commit, COMMIT_PATTERN, "safe-baseline-release-input-invalid"),
    targetInventorySha256: exactString(
      source.targetInventorySha256,
      SHA256_PATTERN,
      "safe-baseline-release-input-invalid",
    ),
    safeBaselineEvidenceSha256: exactString(
      source.safeBaselineEvidenceSha256,
      SHA256_PATTERN,
      "safe-baseline-release-input-invalid",
    ),
    safeBaselineProviderProjectionSha256: exactString(
      source.safeBaselineProviderProjectionSha256,
      SHA256_PATTERN,
      "safe-baseline-release-input-invalid",
    ),
    sites: normalizeSites(source.sites),
  };
  return cloneAndFreeze({
    ...unsigned,
    releaseId: sha256(canonicalJson(unsigned)),
  });
}

function siteFor(release, unitId) {
  const site = release.sites.find((candidate) => candidate.unitId === unitId);
  if (site === undefined) fail("safe-baseline-checkpoint-site-missing");
  return site;
}

function exactDeployMap(value, code) {
  const source = exactRecord(value, UNIT_IDS, code);
  return Object.fromEntries(
    UNIT_IDS.map((unitId) => [unitId, exactString(source[unitId], DEPLOY_ID_PATTERN, code)]),
  );
}

const CONTAINMENT_DIGEST_KEYS = Object.freeze([
  "deployFunctionsSha256",
  "currentFunctionsSha256",
  "siteFilesSha256",
  "stableHttpSha256",
  "atomicHttpSha256",
  "identitySettingsSha256",
]);

/**
 * Create the truth-neutral, digest-only containment record bound into provider evidence. The
 * caller owns the meaning of each digest; this module validates only the closed shape and hash.
 * @param {{
 *   deployFunctionsSha256: string,
 *   currentFunctionsSha256: string,
 *   siteFilesSha256: string,
 *   stableHttpSha256: string,
 *   atomicHttpSha256: string,
 *   identitySettingsSha256: string
 * }} input
 * @returns {SafeBaselineContainmentEvidence}
 */
export function createSafeBaselineContainmentEvidence(input) {
  const source = exactRecord(
    input,
    CONTAINMENT_DIGEST_KEYS,
    "safe-baseline-containment-evidence-invalid",
  );
  const unsigned = {
    schemaVersion: SAFE_BASELINE_CONTAINMENT_SCHEMA,
    ...Object.fromEntries(
      CONTAINMENT_DIGEST_KEYS.map((key) => [
        key,
        exactString(source[key], SHA256_PATTERN, "safe-baseline-containment-evidence-invalid"),
      ]),
    ),
  };
  return cloneAndFreeze({
    ...unsigned,
    containmentSha256: sha256(canonicalSortedJson(unsigned)),
  });
}

function normalizeContainmentEvidence(value) {
  const source = exactRecord(
    value,
    ["schemaVersion", ...CONTAINMENT_DIGEST_KEYS, "containmentSha256"],
    "safe-baseline-containment-evidence-invalid",
  );
  if (source.schemaVersion !== SAFE_BASELINE_CONTAINMENT_SCHEMA) {
    fail("safe-baseline-containment-evidence-invalid");
  }
  const normalized = createSafeBaselineContainmentEvidence(
    Object.fromEntries(CONTAINMENT_DIGEST_KEYS.map((key) => [key, source[key]])),
  );
  if (source.containmentSha256 !== normalized.containmentSha256) {
    fail("safe-baseline-containment-evidence-hash-invalid");
  }
  return normalized;
}

function initialBindings(role, unitId, baselineDeployIds, successorDeployIds) {
  if (role === "baseline") {
    return { baselineDeployId: null, successorDeployId: null, targetDeployId: null };
  }
  const baselineDeployId = baselineDeployIds[unitId];
  if (role === "successor") {
    return { baselineDeployId, successorDeployId: null, targetDeployId: null };
  }
  const successorDeployId = successorDeployIds[unitId];
  if (baselineDeployId === successorDeployId) fail("safe-baseline-checkpoint-binding-invalid");
  return { baselineDeployId, successorDeployId, targetDeployId: baselineDeployId };
}

function unsignedCheckpoint(checkpoint) {
  return {
    schemaVersion: checkpoint.schemaVersion,
    baselineVersion: checkpoint.baselineVersion,
    releaseId: checkpoint.releaseId,
    role: checkpoint.role,
    commit: checkpoint.commit,
    targetInventorySha256: checkpoint.targetInventorySha256,
    safeBaselineEvidenceSha256: checkpoint.safeBaselineEvidenceSha256,
    safeBaselineProviderProjectionSha256: checkpoint.safeBaselineProviderProjectionSha256,
    previousCheckpointSha256: checkpoint.previousCheckpointSha256,
    revision: checkpoint.revision,
    order: checkpoint.order,
    steps: checkpoint.steps,
  };
}

function withCheckpointHash(checkpoint) {
  const unsigned = unsignedCheckpoint(checkpoint);
  return {
    ...unsigned,
    checkpointSha256: sha256(canonicalJson(unsigned)),
  };
}

function initialCheckpoint(release, role, baselineDeployIds, successorDeployIds) {
  const order = roleOrder(role);
  const checkpoint = {
    schemaVersion: SAFE_BASELINE_RELEASE_CHECKPOINT_SCHEMA,
    baselineVersion: "safe-baseline-v1",
    releaseId: release.releaseId,
    role,
    commit: release.commit,
    targetInventorySha256: release.targetInventorySha256,
    safeBaselineEvidenceSha256: release.safeBaselineEvidenceSha256,
    safeBaselineProviderProjectionSha256: release.safeBaselineProviderProjectionSha256,
    previousCheckpointSha256: null,
    revision: 1,
    order: [...order],
    steps: order.map((unitId, ordinal) => ({
      unitId,
      siteId: siteFor(release, unitId).siteId,
      role,
      ordinal,
      attemptKey: expectedAttemptKey(release.releaseId, role, unitId, ordinal),
      attemptTitle: safeBaselineAttemptTitle(
        release.releaseId,
        role,
        unitId,
        expectedAttemptKey(release.releaseId, role, unitId, ordinal),
      ),
      state: "prepared",
      ...initialBindings(role, unitId, baselineDeployIds, successorDeployIds),
      providerEvidence: null,
      providerEvidenceSha256: null,
    })),
  };
  return withCheckpointHash(checkpoint);
}

function assertSecureDirectory(path) {
  const stat = lstatSync(path);
  if (
    !stat.isDirectory() ||
    stat.isSymbolicLink() ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o700 ||
    realpathSync(path) !== path
  ) {
    fail("safe-baseline-checkpoint-directory-invalid");
  }
}

function ensureSecureDirectory(path) {
  try {
    mkdirSync(path, { mode: 0o700 });
  } catch (error) {
    // A peer may create the same directory between observation and mkdir. Treat only that
    // collision as recoverable; the secure postcondition below still rejects links, wrong
    // ownership, and unsafe modes.
    if (error === null || typeof error !== "object" || error.code !== "EEXIST") throw error;
  }
  assertSecureDirectory(path);
}

function assertSecureFile(path) {
  const stat = lstatSync(path);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.nlink !== 1 ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o600 ||
    stat.size < 1 ||
    stat.size > 256 * 1024 ||
    realpathSync(path) !== path
  ) {
    fail("safe-baseline-checkpoint-file-invalid");
  }
  return stat;
}

function sameSecureFileSnapshot(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.mode === right.mode &&
    left.uid === right.uid &&
    left.nlink === right.nlink &&
    left.size === right.size &&
    left.mtimeNs === right.mtimeNs &&
    left.ctimeNs === right.ctimeNs
  );
}

function assertSecureDescriptor(stat) {
  const ownerUid = process.getuid?.();
  if (
    !Number.isSafeInteger(ownerUid) ||
    ownerUid < 0 ||
    !stat.isFile() ||
    stat.nlink !== 1n ||
    stat.uid !== BigInt(ownerUid) ||
    (stat.mode & 0o777n) !== 0o600n ||
    stat.size < 1n ||
    stat.size > 256n * 1024n
  ) {
    fail("safe-baseline-checkpoint-file-invalid");
  }
}

function assertSecureFileBigInt(path) {
  const stat = lstatSync(path, { bigint: true });
  assertSecureDescriptor(stat);
  if (stat.isSymbolicLink() || realpathSync(path) !== path) {
    fail("safe-baseline-checkpoint-file-invalid");
  }
  return stat;
}

function rolePaths(evidenceRoot, releaseId, role) {
  if (!isAbsolute(evidenceRoot)) fail("safe-baseline-checkpoint-root-invalid");
  const realEvidenceRoot = realpathSync(evidenceRoot);
  if (realEvidenceRoot !== evidenceRoot) fail("safe-baseline-checkpoint-root-invalid");
  assertSecureDirectory(evidenceRoot);
  const checkpointRoot = resolve(evidenceRoot, SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY);
  ensureSecureDirectory(checkpointRoot);
  const releaseDirectory = resolve(checkpointRoot, releaseId);
  ensureSecureDirectory(releaseDirectory);
  return {
    checkpointRoot,
    releaseId,
    releaseDirectory,
    path: resolve(releaseDirectory, `${role}.json`),
    role,
  };
}

function readJsonFile(path) {
  // Publication is a crash-safe hard-link exchange. A reader can observe the authoritative
  // name in the narrow interval before the winning writer removes its candidate alias. Help
  // normalize that valid state before requiring the ordinary single-link file contract.
  normalizeAuthoritativeFile(dirname(path), basename(path));
  const pathBefore = assertSecureFileBigInt(path);
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const before = fstatSync(descriptor, { bigint: true });
    assertSecureDescriptor(before);
    if (!sameSecureFileSnapshot(pathBefore, before)) {
      fail("safe-baseline-checkpoint-file-raced");
    }
    const afterOpenHook = readJsonAfterOpenHookForTest;
    readJsonAfterOpenHookForTest = undefined;
    afterOpenHook?.(path);
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readFileDescriptor(descriptor, bytes, offset);
      if (count === 0) fail("safe-baseline-checkpoint-read-short");
      offset += count;
    }
    const after = fstatSync(descriptor, { bigint: true });
    assertSecureDescriptor(after);
    const pathAfter = assertSecureFileBigInt(path);
    if (!sameSecureFileSnapshot(before, after) || !sameSecureFileSnapshot(after, pathAfter)) {
      fail("safe-baseline-checkpoint-file-raced");
    }
    return JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    if (error instanceof SafeBaselineCheckpointError) throw error;
    fail("safe-baseline-checkpoint-json-invalid");
  } finally {
    closeSync(descriptor);
  }
}

function readFileDescriptor(descriptor, bytes, offset) {
  return readSync(descriptor, bytes, offset, bytes.length - offset, offset);
}

function normalizeProviderEvidence(value, step, role) {
  const source = exactRecord(
    value,
    ["deployId", "siteId", "state", "title", "containment"],
    "safe-baseline-provider-evidence-invalid",
  );
  const deployId = exactString(
    source.deployId,
    DEPLOY_ID_PATTERN,
    "safe-baseline-provider-evidence-invalid",
  );
  const siteId = exactString(
    source.siteId,
    SITE_ID_PATTERN,
    "safe-baseline-provider-evidence-invalid",
  ).toLowerCase();
  const title = exactSafeText(source.title, "safe-baseline-provider-evidence-invalid");
  const titleRole = role === "restore" ? "baseline" : role;
  const titleOrdinal = SAFE_BASELINE_RELEASE_DEPLOY_ORDER.indexOf(step.unitId);
  const titleAttemptKey = expectedAttemptKey(step.releaseId, titleRole, step.unitId, titleOrdinal);
  if (
    source.state !== "ready" ||
    siteId !== step.siteId ||
    deployId !== step.targetDeployId ||
    title !== safeBaselineAttemptTitle(step.releaseId, titleRole, step.unitId, titleAttemptKey)
  ) {
    fail("safe-baseline-provider-evidence-mismatch");
  }
  return {
    deployId,
    siteId,
    state: "ready",
    title,
    containment: normalizeContainmentEvidence(source.containment),
  };
}

function normalizeStep(value, release, role, ordinal) {
  const source = exactRecord(
    value,
    [
      "unitId",
      "siteId",
      "role",
      "ordinal",
      "attemptKey",
      "attemptTitle",
      "state",
      "baselineDeployId",
      "successorDeployId",
      "targetDeployId",
      "providerEvidence",
      "providerEvidenceSha256",
    ],
    "safe-baseline-checkpoint-step-invalid",
  );
  const unitId = roleOrder(role)[ordinal];
  const expectedKey = expectedAttemptKey(release.releaseId, role, unitId, ordinal);
  if (
    source.unitId !== unitId ||
    source.siteId !== siteFor(release, unitId).siteId ||
    source.role !== role ||
    source.ordinal !== ordinal ||
    source.attemptKey !== expectedKey ||
    source.attemptTitle !==
      safeBaselineAttemptTitle(release.releaseId, role, unitId, expectedKey) ||
    !STEP_STATES.includes(source.state)
  ) {
    fail("safe-baseline-checkpoint-step-invalid");
  }
  for (const key of ["baselineDeployId", "successorDeployId", "targetDeployId"]) {
    if (source[key] !== null && !DEPLOY_ID_PATTERN.test(source[key])) {
      fail("safe-baseline-checkpoint-binding-invalid");
    }
  }
  if (
    source.baselineDeployId !== null &&
    source.successorDeployId !== null &&
    source.baselineDeployId === source.successorDeployId
  ) {
    fail("safe-baseline-checkpoint-binding-invalid");
  }
  const normalized = {
    unitId,
    siteId: source.siteId,
    role,
    ordinal,
    attemptKey: expectedKey,
    attemptTitle: source.attemptTitle,
    state: source.state,
    baselineDeployId: source.baselineDeployId,
    successorDeployId: source.successorDeployId,
    targetDeployId: source.targetDeployId,
    providerEvidence: source.providerEvidence,
    providerEvidenceSha256: source.providerEvidenceSha256,
  };
  if (role === "baseline") {
    const absent = source.state === "prepared" || source.state === "attempting";
    if (
      source.successorDeployId !== null ||
      (absent && (source.baselineDeployId !== null || source.targetDeployId !== null)) ||
      (!absent &&
        (source.baselineDeployId === null || source.targetDeployId !== source.baselineDeployId))
    ) {
      fail("safe-baseline-checkpoint-binding-invalid");
    }
  } else if (role === "successor") {
    const absent = source.state === "prepared" || source.state === "attempting";
    if (
      source.baselineDeployId === null ||
      (absent && (source.successorDeployId !== null || source.targetDeployId !== null)) ||
      (!absent &&
        (source.successorDeployId === null || source.targetDeployId !== source.successorDeployId))
    ) {
      fail("safe-baseline-checkpoint-binding-invalid");
    }
  } else if (
    source.state === "identified" ||
    source.baselineDeployId === null ||
    source.successorDeployId === null ||
    source.targetDeployId !== source.baselineDeployId
  ) {
    fail("safe-baseline-checkpoint-binding-invalid");
  }
  if (source.state === "completed") {
    const evidence = normalizeProviderEvidence(
      source.providerEvidence,
      { ...normalized, releaseId: release.releaseId },
      role,
    );
    if (
      source.providerEvidenceSha256 !== sha256(canonicalJson(evidence)) ||
      !SHA256_PATTERN.test(source.providerEvidenceSha256)
    ) {
      fail("safe-baseline-provider-evidence-hash-invalid");
    }
    normalized.providerEvidence = evidence;
  } else if (source.providerEvidence !== null || source.providerEvidenceSha256 !== null) {
    fail("safe-baseline-provider-evidence-state-invalid");
  }
  return normalized;
}

function validateCheckpoint(value, release, role, previousCheckpoint = null) {
  const source = exactRecord(
    value,
    [
      "schemaVersion",
      "baselineVersion",
      "releaseId",
      "role",
      "commit",
      "targetInventorySha256",
      "safeBaselineEvidenceSha256",
      "safeBaselineProviderProjectionSha256",
      "previousCheckpointSha256",
      "revision",
      "order",
      "steps",
      "checkpointSha256",
    ],
    "safe-baseline-checkpoint-invalid",
  );
  const order = [...roleOrder(role)];
  if (
    source.schemaVersion !== SAFE_BASELINE_RELEASE_CHECKPOINT_SCHEMA ||
    source.baselineVersion !== "safe-baseline-v1" ||
    source.releaseId !== release.releaseId ||
    source.role !== role ||
    source.commit !== release.commit ||
    source.targetInventorySha256 !== release.targetInventorySha256 ||
    source.safeBaselineEvidenceSha256 !== release.safeBaselineEvidenceSha256 ||
    source.safeBaselineProviderProjectionSha256 !== release.safeBaselineProviderProjectionSha256 ||
    (previousCheckpoint === null
      ? source.previousCheckpointSha256 !== null || source.revision !== 1
      : source.previousCheckpointSha256 !== previousCheckpoint.checkpointSha256 ||
        source.revision !== previousCheckpoint.revision + 1) ||
    !Number.isSafeInteger(source.revision) ||
    source.revision < 1 ||
    !same(source.order, order) ||
    !Array.isArray(source.steps) ||
    source.steps.length !== order.length
  ) {
    fail("safe-baseline-checkpoint-identity-invalid");
  }
  const steps = source.steps.map((step, ordinal) => normalizeStep(step, release, role, ordinal));
  let observedIncomplete = false;
  for (const step of steps) {
    if (step.state === "completed") {
      if (observedIncomplete) fail("safe-baseline-checkpoint-order-invalid");
    } else {
      if (observedIncomplete && step.state !== "prepared") {
        fail("safe-baseline-checkpoint-order-invalid");
      }
      observedIncomplete = true;
    }
  }
  const normalized = {
    schemaVersion: source.schemaVersion,
    baselineVersion: source.baselineVersion,
    releaseId: source.releaseId,
    role,
    commit: source.commit,
    targetInventorySha256: source.targetInventorySha256,
    safeBaselineEvidenceSha256: source.safeBaselineEvidenceSha256,
    safeBaselineProviderProjectionSha256: source.safeBaselineProviderProjectionSha256,
    previousCheckpointSha256: source.previousCheckpointSha256,
    revision: source.revision,
    order,
    steps,
  };
  if (
    source.checkpointSha256 !== sha256(canonicalJson(normalized)) ||
    !SHA256_PATTERN.test(source.checkpointSha256)
  ) {
    fail("safe-baseline-checkpoint-hash-invalid");
  }
  return cloneAndFreeze({ ...normalized, checkpointSha256: source.checkpointSha256 });
}

function fsyncDirectory(path) {
  const directoryDescriptor = openSync(
    path,
    fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
  );
  try {
    fsyncSync(directoryDescriptor);
  } finally {
    closeSync(directoryDescriptor);
  }
}

function authoritativeRevisionName(role, revision) {
  if (
    !SAFE_BASELINE_RELEASE_ROLES.includes(role) ||
    !Number.isSafeInteger(revision) ||
    revision < 2
  ) {
    fail("safe-baseline-checkpoint-revision-invalid");
  }
  return `${role}.revision-${String(revision).padStart(16, "0")}.json`;
}

function assertCrashCandidate(path) {
  const stat = lstatSync(path);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.nlink !== 1 ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o600 ||
    stat.size < 1 ||
    stat.size > 256 * 1024 ||
    realpathSync(path) !== path
  ) {
    fail("safe-baseline-checkpoint-candidate-invalid");
  }
}

function assertObservedCrashCandidate(path) {
  try {
    assertCrashCandidate(path);
    return;
  } catch (error) {
    // The winning publisher may remove its candidate alias after this reader enumerates it.
    if (error?.code === "ENOENT") return;
  }
  // A reader may observe the candidate with one link immediately before the publisher creates
  // the authoritative hard link. Re-read it and accept only the fully secure, exact alias of
  // one authoritative record; arbitrary two-link files remain invalid.
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.nlink !== 2 ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o600 ||
    stat.size < 1 ||
    stat.size > 256 * 1024 ||
    realpathSync(path) !== path
  ) {
    fail("safe-baseline-checkpoint-candidate-invalid");
  }
  const releaseDirectory = dirname(path);
  const matches = readdirSync(releaseDirectory).flatMap((entry) => {
    if (
      !/^(?:baseline|successor|restore)\.json$/u.test(entry) &&
      !REVISION_NAME_PATTERN.test(entry)
    ) {
      return [];
    }
    try {
      const authoritativeStat = lstatSync(resolve(releaseDirectory, entry));
      return authoritativeStat.dev === stat.dev && authoritativeStat.ino === stat.ino
        ? [entry]
        : [];
    } catch (error) {
      if (error?.code === "ENOENT") return [];
      throw error;
    }
  });
  if (matches.length !== 1) fail("safe-baseline-checkpoint-candidate-invalid");
  normalizeAuthoritativeFile(releaseDirectory, matches[0]);
}

function assertInertWritingCandidate(path) {
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    stat.nlink !== 1 ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o600 ||
    stat.size > 256 * 1024
  ) {
    fail("safe-baseline-checkpoint-writing-candidate-invalid");
  }
  try {
    if (realpathSync(path) !== path) fail("safe-baseline-checkpoint-writing-candidate-invalid");
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
}

function matchingCandidateAliases(releaseDirectory, entries, authoritativeStat) {
  return entries.flatMap((entry) => {
    if (!CANDIDATE_NAME_PATTERN.test(entry)) return [];
    const candidatePath = resolve(releaseDirectory, entry);
    try {
      const candidateStat = lstatSync(candidatePath);
      return candidateStat.dev === authoritativeStat.dev &&
        candidateStat.ino === authoritativeStat.ino
        ? [entry]
        : [];
    } catch (error) {
      if (error?.code === "ENOENT") return [];
      throw error;
    }
  });
}

function normalizeAuthoritativeFile(releaseDirectory, entry) {
  const path = resolve(releaseDirectory, entry);
  const stat = lstatSync(path);
  if (stat.nlink === 2) {
    const entries = readdirSync(releaseDirectory);
    const aliases = matchingCandidateAliases(releaseDirectory, entries, stat);
    if (aliases.length !== 1) {
      if (lstatSync(path).nlink === 1) {
        assertSecureFile(path);
        return;
      }
      fail("safe-baseline-checkpoint-file-invalid");
    }
    try {
      unlinkSync(resolve(releaseDirectory, aliases[0]));
    } catch (error) {
      if (error?.code !== "ENOENT") fail("safe-baseline-checkpoint-candidate-reap-failed");
    }
    fsyncDirectory(releaseDirectory);
  }
  assertSecureFile(path);
}

function normalizeReleaseDirectory(releaseDirectory, topologyCode) {
  assertSecureDirectory(releaseDirectory);
  let entries = readdirSync(releaseDirectory);
  if (
    entries.some(
      (entry) =>
        !/^(?:baseline|successor|restore)\.json$/u.test(entry) &&
        !REVISION_NAME_PATTERN.test(entry) &&
        !CANDIDATE_NAME_PATTERN.test(entry) &&
        !WRITING_NAME_PATTERN.test(entry),
    )
  ) {
    fail(topologyCode);
  }
  for (const entry of entries.filter(
    (candidate) =>
      /^(?:baseline|successor|restore)\.json$/u.test(candidate) ||
      REVISION_NAME_PATTERN.test(candidate),
  )) {
    normalizeAuthoritativeFile(releaseDirectory, entry);
  }
  entries = readdirSync(releaseDirectory);
  for (const entry of entries.filter((candidate) => CANDIDATE_NAME_PATTERN.test(candidate))) {
    const candidatePath = resolve(releaseDirectory, entry);
    let stat;
    try {
      stat = lstatSync(candidatePath);
    } catch (error) {
      if (error?.code === "ENOENT") continue;
      throw error;
    }
    if (stat.nlink === 2) {
      const authoritativeEntries = readdirSync(releaseDirectory).filter(
        (candidate) =>
          /^(?:baseline|successor|restore)\.json$/u.test(candidate) ||
          REVISION_NAME_PATTERN.test(candidate),
      );
      const matches = authoritativeEntries.flatMap((candidate) => {
        try {
          const authoritativeStat = lstatSync(resolve(releaseDirectory, candidate));
          return authoritativeStat.dev === stat.dev && authoritativeStat.ino === stat.ino
            ? [candidate]
            : [];
        } catch (error) {
          if (error?.code === "ENOENT") return [];
          throw error;
        }
      });
      if (matches.length !== 1) fail("safe-baseline-checkpoint-candidate-invalid");
      try {
        unlinkSync(candidatePath);
      } catch (error) {
        if (error?.code !== "ENOENT") fail("safe-baseline-checkpoint-candidate-reap-failed");
      }
      fsyncDirectory(releaseDirectory);
      normalizeAuthoritativeFile(releaseDirectory, matches[0]);
    } else {
      if (stat.nlink === 1 && stat.size === 0) {
        try {
          unlinkSync(candidatePath);
        } catch (error) {
          if (error?.code !== "ENOENT") fail("safe-baseline-checkpoint-candidate-reap-failed");
        }
        fsyncDirectory(releaseDirectory);
      } else {
        assertObservedCrashCandidate(candidatePath);
      }
    }
  }
  const writingEntries = readdirSync(releaseDirectory).filter((candidate) =>
    WRITING_NAME_PATTERN.test(candidate),
  );
  if (writingEntries.length > 64) fail("safe-baseline-checkpoint-writing-candidate-limit");
  for (const entry of writingEntries) {
    assertInertWritingCandidate(resolve(releaseDirectory, entry));
  }
}

function assertRoleFileTopology(paths, role) {
  if (!SAFE_BASELINE_RELEASE_ROLES.includes(role)) {
    fail("safe-baseline-checkpoint-role-invalid");
  }
  for (const releaseEntry of readdirSync(paths.checkpointRoot)) {
    if (!SHA256_PATTERN.test(releaseEntry)) {
      fail("safe-baseline-checkpoint-release-topology-invalid");
    }
    normalizeReleaseDirectory(
      resolve(paths.checkpointRoot, releaseEntry),
      releaseEntry === paths.releaseId
        ? "safe-baseline-checkpoint-topology-invalid"
        : "safe-baseline-checkpoint-release-topology-invalid",
    );
  }
}

function roleRevisionEntries(paths, role) {
  return readdirSync(paths.releaseDirectory)
    .flatMap((entry) => {
      const match = REVISION_NAME_PATTERN.exec(entry);
      if (match === null || match[1] !== role) return [];
      const revision = Number(match[2]);
      if (!Number.isSafeInteger(revision) || revision < 2) {
        fail("safe-baseline-checkpoint-revision-invalid");
      }
      return [{ entry, revision }];
    })
    .sort((left, right) => left.revision - right.revision);
}

function readRole(release, evidenceRoot, role) {
  const paths = rolePaths(evidenceRoot, release.releaseId, role);
  assertRoleFileTopology(paths, role);
  const revisions = roleRevisionEntries(paths, role);
  if (!existsSync(paths.path)) {
    if (revisions.length !== 0) fail("safe-baseline-checkpoint-genesis-missing");
    return { checkpoint: null, paths };
  }
  let checkpoint = validateCheckpoint(readJsonFile(paths.path), release, role);
  for (const { entry, revision } of revisions) {
    if (revision !== checkpoint.revision + 1) {
      fail("safe-baseline-checkpoint-revision-gap");
    }
    checkpoint = validateCheckpoint(
      readJsonFile(resolve(paths.releaseDirectory, entry)),
      release,
      role,
      checkpoint,
    );
  }
  return { checkpoint, paths };
}

function writeFsyncedCandidate(paths, checkpoint) {
  const suffix = randomBytes(32).toString("hex");
  const writingPath = resolve(paths.releaseDirectory, `${paths.role}.writing-${suffix}.json`);
  const candidatePath = resolve(paths.releaseDirectory, `${paths.role}.candidate-${suffix}.json`);
  const bytes = Buffer.from(`${canonicalJson(checkpoint)}\n`, "utf8");
  const descriptor = openSync(
    writingPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
    0o600,
  );
  try {
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(descriptor, bytes, offset);
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  renameSync(writingPath, candidatePath);
  fsyncDirectory(paths.releaseDirectory);
  assertCrashCandidate(candidatePath);
  return candidatePath;
}

function publishImmutableCheckpoint(paths, checkpoint, targetPath) {
  const candidatePath = writeFsyncedCandidate(paths, checkpoint);
  let published = false;
  let publishError;
  try {
    try {
      linkSync(candidatePath, targetPath);
      published = true;
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
    }
    if (published) fsyncDirectory(paths.releaseDirectory);
  } catch (error) {
    publishError = error;
  }
  try {
    unlinkSync(candidatePath);
    fsyncDirectory(paths.releaseDirectory);
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  if (publishError !== undefined) throw publishError;
  return published;
}

function deployMapFromCheckpoint(checkpoint, key) {
  return Object.fromEntries(
    UNIT_IDS.map((unitId) => {
      const step = checkpoint.steps.find((candidate) => candidate.unitId === unitId);
      const value = step?.[key];
      if (typeof value !== "string") fail("safe-baseline-checkpoint-prerequisite-invalid");
      return [unitId, value];
    }),
  );
}

function assertComplete(checkpoint, role) {
  if (
    checkpoint === null ||
    checkpoint.role !== role ||
    checkpoint.steps.some((step) => step.state !== "completed")
  ) {
    fail("safe-baseline-checkpoint-prerequisite-invalid");
  }
}

/**
 * @param {{
 *   evidenceRoot: string,
 *   release: ReturnType<typeof createSafeBaselineReleaseIdentity>,
 *   role: "baseline" | "successor" | "restore",
 *   baselineDeployIds?: Record<string, string>,
 *   successorDeployIds?: Record<string, string>
 * }} input
 */
export function ensureSafeBaselineRoleCheckpoint({
  evidenceRoot,
  release,
  role,
  baselineDeployIds = undefined,
  successorDeployIds = undefined,
}) {
  if (!SAFE_BASELINE_RELEASE_ROLES.includes(role)) fail("safe-baseline-checkpoint-role-invalid");
  const currentRead = readRole(release, evidenceRoot, role);
  let normalizedBaseline = baselineDeployIds;
  let normalizedSuccessor = successorDeployIds;
  if (role === "successor" || role === "restore") {
    const baseline = readRole(release, evidenceRoot, "baseline").checkpoint;
    assertComplete(baseline, "baseline");
    const checkpointIds = deployMapFromCheckpoint(baseline, "baselineDeployId");
    if (normalizedBaseline === undefined) normalizedBaseline = checkpointIds;
    if (
      !same(
        exactDeployMap(normalizedBaseline, "safe-baseline-checkpoint-binding-invalid"),
        checkpointIds,
      )
    ) {
      fail("safe-baseline-checkpoint-binding-invalid");
    }
  }
  if (role === "restore") {
    const successor = readRole(release, evidenceRoot, "successor").checkpoint;
    assertComplete(successor, "successor");
    const checkpointIds = deployMapFromCheckpoint(successor, "successorDeployId");
    if (normalizedSuccessor === undefined) normalizedSuccessor = checkpointIds;
    if (
      !same(
        exactDeployMap(normalizedSuccessor, "safe-baseline-checkpoint-binding-invalid"),
        checkpointIds,
      )
    ) {
      fail("safe-baseline-checkpoint-binding-invalid");
    }
  }
  if (role === "baseline") {
    normalizedBaseline = {};
    normalizedSuccessor = {};
  } else {
    normalizedBaseline = exactDeployMap(
      normalizedBaseline,
      "safe-baseline-checkpoint-binding-invalid",
    );
    normalizedSuccessor =
      role === "restore"
        ? exactDeployMap(normalizedSuccessor, "safe-baseline-checkpoint-binding-invalid")
        : {};
  }
  if (currentRead.checkpoint !== null) {
    const expected = initialCheckpoint(release, role, normalizedBaseline, normalizedSuccessor);
    for (const unitId of roleOrder(role)) {
      const current = currentRead.checkpoint.steps.find((step) => step.unitId === unitId);
      const initial = expected.steps.find((step) => step.unitId === unitId);
      if (
        current.baselineDeployId !== initial.baselineDeployId &&
        (role !== "baseline" || initial.baselineDeployId !== null)
      ) {
        fail("safe-baseline-checkpoint-binding-invalid");
      }
      if (role === "restore" && current.successorDeployId !== initial.successorDeployId) {
        fail("safe-baseline-checkpoint-binding-invalid");
      }
    }
    return currentRead.checkpoint;
  }
  const checkpoint = initialCheckpoint(release, role, normalizedBaseline, normalizedSuccessor);
  publishImmutableCheckpoint(currentRead.paths, checkpoint, currentRead.paths.path);
  const observed = readRole(release, evidenceRoot, role).checkpoint;
  if (observed === null) fail("safe-baseline-checkpoint-genesis-conflict");
  const genesis = validateCheckpoint(readJsonFile(currentRead.paths.path), release, role);
  if (genesis.checkpointSha256 !== checkpoint.checkpointSha256) {
    fail("safe-baseline-checkpoint-genesis-conflict");
  }
  return observed;
}

function updateRoleFromCheckpoint({ evidenceRoot, release, role }, checkpoint, mutate) {
  if (checkpoint === null) fail("safe-baseline-checkpoint-missing");
  const paths = rolePaths(evidenceRoot, release.releaseId, role);
  const mutable = structuredClone(checkpoint);
  delete mutable.checkpointSha256;
  mutate(mutable);
  mutable.previousCheckpointSha256 = checkpoint.checkpointSha256;
  mutable.revision += 1;
  const next = withCheckpointHash(mutable);
  const validated = validateCheckpoint(next, release, role, checkpoint);
  const targetPath = resolve(
    paths.releaseDirectory,
    authoritativeRevisionName(role, validated.revision),
  );
  const published = publishImmutableCheckpoint(paths, validated, targetPath);
  const observed = readRole(release, evidenceRoot, role).checkpoint;
  if (observed === null || observed.revision < validated.revision) {
    fail("safe-baseline-checkpoint-transition-publication-invalid");
  }
  return {
    checkpoint: observed,
    won: published && observed.checkpointSha256 === validated.checkpointSha256,
  };
}

function currentStep(checkpoint, unitId) {
  const firstIncomplete = checkpoint.steps.find((step) => step.state !== "completed");
  if (firstIncomplete === undefined || firstIncomplete.unitId !== unitId) {
    const completed = checkpoint.steps.find((step) => step.unitId === unitId);
    if (completed?.state === "completed") return completed;
    fail("safe-baseline-checkpoint-order-invalid");
  }
  return firstIncomplete;
}

/**
 * @param {{evidenceRoot: string, release: SafeBaselineReleaseIdentity,
 *   role: SafeBaselineReleaseRole, unitId: SafeBaselineReleaseUnitId}} input
 * @returns {SafeBaselineStepDecision}
 */
export function beginSafeBaselineStep({ evidenceRoot, release, role, unitId }) {
  const { checkpoint } = readRole(release, evidenceRoot, role);
  if (checkpoint === null) fail("safe-baseline-checkpoint-missing");
  const step = currentStep(checkpoint, unitId);
  if (step.state === "completed") {
    return cloneAndFreeze({ decision: "skip", checkpoint, step });
  }
  if (step.state === "attempting") {
    return cloneAndFreeze({ decision: "reconcile", checkpoint, step });
  }
  if (step.state === "identified") {
    return cloneAndFreeze({ decision: "verify", checkpoint, step });
  }
  if (step.state !== "prepared") fail("safe-baseline-checkpoint-transition-invalid");
  const transition = updateRoleFromCheckpoint(
    { evidenceRoot, release, role },
    checkpoint,
    (mutable) => {
      const target = mutable.steps.find((candidate) => candidate.unitId === unitId);
      if (target?.state !== "prepared") fail("safe-baseline-checkpoint-transition-invalid");
      target.state = "attempting";
    },
  );
  const transitionedStep = currentStep(transition.checkpoint, unitId);
  if (transition.won && transitionedStep.state === "attempting") {
    return cloneAndFreeze({
      decision: "execute",
      checkpoint: transition.checkpoint,
      step: transitionedStep,
    });
  }
  if (transitionedStep.state === "attempting") {
    return cloneAndFreeze({
      decision: "reconcile",
      checkpoint: transition.checkpoint,
      step: transitionedStep,
    });
  }
  if (transitionedStep.state === "identified") {
    return cloneAndFreeze({
      decision: "verify",
      checkpoint: transition.checkpoint,
      step: transitionedStep,
    });
  }
  if (transitionedStep.state === "completed") {
    return cloneAndFreeze({
      decision: "skip",
      checkpoint: transition.checkpoint,
      step: transitionedStep,
    });
  }
  fail("safe-baseline-checkpoint-transition-invalid");
}

/**
 * @param {{evidenceRoot: string, release: SafeBaselineReleaseIdentity,
 *   role: "baseline" | "successor", unitId: SafeBaselineReleaseUnitId, deployId: string}} input
 * @returns {SafeBaselineRoleCheckpoint}
 */
export function identifySafeBaselineDeploy({ evidenceRoot, release, role, unitId, deployId }) {
  if (role !== "baseline" && role !== "successor") {
    fail("safe-baseline-checkpoint-identify-role-invalid");
  }
  exactString(deployId, DEPLOY_ID_PATTERN, "safe-baseline-checkpoint-deploy-id-invalid");
  const { checkpoint } = readRole(release, evidenceRoot, role);
  if (checkpoint === null) fail("safe-baseline-checkpoint-missing");
  const step = currentStep(checkpoint, unitId);
  if (step.state === "identified" || step.state === "completed") {
    if (step.targetDeployId !== deployId) fail("safe-baseline-checkpoint-transition-conflict");
    return checkpoint;
  }
  if (step.state !== "attempting") fail("safe-baseline-checkpoint-transition-invalid");
  const transition = updateRoleFromCheckpoint(
    { evidenceRoot, release, role },
    checkpoint,
    (mutable) => {
      const target = mutable.steps.find((candidate) => candidate.unitId === unitId);
      if (target?.state !== "attempting") fail("safe-baseline-checkpoint-transition-invalid");
      target.targetDeployId = deployId;
      if (role === "baseline") target.baselineDeployId = deployId;
      else target.successorDeployId = deployId;
      target.state = "identified";
    },
  );
  const observed = currentStep(transition.checkpoint, unitId);
  if (
    (observed.state !== "identified" && observed.state !== "completed") ||
    observed.targetDeployId !== deployId
  ) {
    fail("safe-baseline-checkpoint-transition-conflict");
  }
  return transition.checkpoint;
}

function minimalProjectedDeploy(value) {
  const source = exactRecord(
    value,
    ["deployId", "siteId", "state", "title"],
    "safe-baseline-provider-candidate-invalid",
  );
  return {
    deployId: exactString(
      source.deployId,
      DEPLOY_ID_PATTERN,
      "safe-baseline-provider-candidate-invalid",
    ),
    siteId: exactString(
      source.siteId,
      SITE_ID_PATTERN,
      "safe-baseline-provider-candidate-invalid",
    ).toLowerCase(),
    state: exactSafeText(source.state, "safe-baseline-provider-candidate-invalid"),
    title:
      source.title === null
        ? null
        : exactSafeText(source.title, "safe-baseline-provider-candidate-invalid"),
  };
}

/**
 * @param {{checkpoint: SafeBaselineRoleCheckpoint, unitId: SafeBaselineReleaseUnitId,
 *   projectedDeploys: readonly MinimalProjectedDeploy[]}} input
 * @returns {MinimalProjectedDeploy}
 */
export function reconcileSafeBaselineDeployCandidate({ checkpoint, unitId, projectedDeploys }) {
  const release = exactString(
    checkpoint?.releaseId,
    SHA256_PATTERN,
    "safe-baseline-checkpoint-invalid",
  );
  const role = checkpoint?.role;
  if (role !== "baseline" && role !== "successor") {
    fail("safe-baseline-checkpoint-reconcile-role-invalid");
  }
  const step = checkpoint.steps?.find((candidate) => candidate.unitId === unitId);
  if (step?.state !== "attempting") fail("safe-baseline-checkpoint-transition-invalid");
  if (!Array.isArray(projectedDeploys) || projectedDeploys.length > 1_000) {
    fail("safe-baseline-provider-candidates-invalid");
  }
  const candidates = projectedDeploys.map((candidate) => minimalProjectedDeploy(candidate));
  if (new Set(candidates.map(({ deployId }) => deployId)).size !== candidates.length) {
    fail("safe-baseline-provider-candidates-invalid");
  }
  const matches = candidates.filter(
    (candidate) => candidate.siteId === step.siteId && candidate.title === step.attemptTitle,
  );
  if (matches.length === 0) fail("safe-baseline-provider-candidate-absent");
  if (matches.length !== 1) fail("safe-baseline-provider-candidate-ambiguous");
  if (step.attemptTitle !== safeBaselineAttemptTitle(release, role, unitId, step.attemptKey)) {
    fail("safe-baseline-checkpoint-step-invalid");
  }
  return cloneAndFreeze(matches[0]);
}

/**
 * @param {{evidenceRoot: string, release: SafeBaselineReleaseIdentity,
 *   role: SafeBaselineReleaseRole, unitId: SafeBaselineReleaseUnitId,
 *   providerEvidence: SafeBaselineProviderEvidence}} input
 * @returns {SafeBaselineRoleCheckpoint}
 */
export function completeSafeBaselineStep({
  evidenceRoot,
  release,
  role,
  unitId,
  providerEvidence,
}) {
  const { checkpoint } = readRole(release, evidenceRoot, role);
  if (checkpoint === null) fail("safe-baseline-checkpoint-missing");
  const step = currentStep(checkpoint, unitId);
  const normalized = normalizeProviderEvidence(
    providerEvidence,
    { ...step, releaseId: release.releaseId },
    role,
  );
  if (step.state === "completed") {
    if (!same(step.providerEvidence, normalized)) {
      fail("safe-baseline-checkpoint-transition-conflict");
    }
    return checkpoint;
  }
  const expectedState = role === "restore" ? "attempting" : "identified";
  if (step.state !== expectedState) fail("safe-baseline-checkpoint-transition-invalid");
  const transition = updateRoleFromCheckpoint(
    { evidenceRoot, release, role },
    checkpoint,
    (mutable) => {
      const target = mutable.steps.find((candidate) => candidate.unitId === unitId);
      if (target?.state !== expectedState) fail("safe-baseline-checkpoint-transition-invalid");
      target.providerEvidence = normalized;
      target.providerEvidenceSha256 = sha256(canonicalJson(normalized));
      target.state = "completed";
    },
  );
  const observed = currentStep(transition.checkpoint, unitId);
  if (observed.state !== "completed" || !same(observed.providerEvidence, normalized)) {
    fail("safe-baseline-checkpoint-transition-conflict");
  }
  return transition.checkpoint;
}

/**
 * @param {{evidenceRoot: string, release: SafeBaselineReleaseIdentity,
 *   role: SafeBaselineReleaseRole}} input
 * @returns {SafeBaselineRoleCheckpoint}
 */
export function readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role }) {
  const { checkpoint } = readRole(release, evidenceRoot, role);
  if (checkpoint === null) fail("safe-baseline-checkpoint-missing");
  return checkpoint;
}
