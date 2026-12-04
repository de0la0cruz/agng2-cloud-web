import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fileConstants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { TextDecoder } from "node:util";

export const SAFE_BASELINE_VERSION = "v1";
export const SAFE_BASELINE_EVIDENCE_SCHEMA = "agng-netlify-safe-baseline-evidence-v1";
export const SAFE_BASELINE_RELATIVE_DIRECTORY = "apps/cloud-web/netlify/safe-baseline/v1";
export const SAFE_BASELINE_PUBLISH_DIRECTORY = "publish";
export const SAFE_BASELINE_404_PATH = "404.html";
export const SAFE_BASELINE_404_BYTES = 214;
export const SAFE_BASELINE_404_SHA256 =
  "f93473b9a9631159d5f1523b53430e1ee957345f863bc9ddbe1d3f33e510571c";

const MAX_BASELINE_FILE_BYTES = 4 * 1024;
const PROVIDER_PROJECTION_KEYS = Object.freeze([
  "blobs",
  "buildPlugins",
  "configFiles",
  "databaseMigrations",
  "edgeFunctions",
  "environmentVariables",
  "forms",
  "functions",
  "headers",
  "identity",
  "redirects",
  "schedules",
  "secrets",
  "staticFiles",
]);
const FORBIDDEN_PROJECTION_CODES = Object.freeze({
  blobs: "safe-baseline-blobs-forbidden",
  buildPlugins: "safe-baseline-build-plugins-forbidden",
  configFiles: "safe-baseline-config-authority-forbidden",
  databaseMigrations: "safe-baseline-database-migrations-forbidden",
  edgeFunctions: "safe-baseline-edge-functions-forbidden",
  environmentVariables: "safe-baseline-runtime-environment-forbidden",
  forms: "safe-baseline-forms-forbidden",
  functions: "safe-baseline-functions-forbidden",
  headers: "safe-baseline-headers-forbidden",
  identity: "safe-baseline-identity-forbidden",
  redirects: "safe-baseline-redirects-forbidden",
  schedules: "safe-baseline-schedules-forbidden",
  secrets: "safe-baseline-secrets-forbidden",
});
const SECRET_SHAPES = Object.freeze([
  /-----BEGIN (?:EC |OPENSSH |PGP |RSA )?PRIVATE KEY-----/u,
  /\b(?:OPENAI_API_KEY|AUTH_SECRET|TOKEN_ENCRYPTION_KEY|DROPBOX_APP_SECRET|NETLIFY_AUTH_TOKEN|DATABASE_URL|CLOUD_SUPABASE_SECRET_KEY)\s*[:=]/u,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/u,
  /\bsb_(?:secret|service_role)_[A-Za-z0-9_-]{16,}\b/u,
  /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b/u,
  /\bpostgres(?:ql)?:\/\/[^\s/:@]+:[^\s/@]+@/u,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/u,
]);
const LOCAL_PATH_SHAPES = Object.freeze([
  /\/(?:Users|home)\/[^\s<>'"]+/u,
  /(?:^|[\s"'])file:\/\//u,
  /(?:^|[\\/])\.\.(?:[\\/]|$)/u,
]);
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export class SafeBaselineValidationError extends Error {
  constructor(code) {
    super(code);
    this.name = "SafeBaselineValidationError";
    this.code = code;
  }
}

function fail(code) {
  throw new SafeBaselineValidationError(code);
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function exactKeys(value, expected) {
  return JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort());
}

function assertClosedDataObject(value, expectedKeys, code) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
    Object.getOwnPropertySymbols(value).length !== 0 ||
    !exactKeys(value, expectedKeys)
  ) {
    fail(code);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (const key of expectedKeys) {
    const descriptor = descriptors[key];
    if (descriptor === undefined || !("value" in descriptor) || descriptor.enumerable !== true) {
      fail(code);
    }
  }
}

function assertClosedArray(value, expectedLength, code) {
  if (
    !Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Array.prototype ||
    Object.getOwnPropertySymbols(value).length !== 0 ||
    value.length !== expectedLength ||
    Object.keys(value).length !== expectedLength
  ) {
    fail(code);
  }
  for (let index = 0; index < expectedLength; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !("value" in descriptor) || descriptor.enumerable !== true) {
      fail(code);
    }
  }
}

function canonicalize(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  if (Array.isArray(value)) return value.map((entry) => canonicalize(entry));
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonicalize(value[key])]),
    );
  }
  fail("safe-baseline-evidence-value-invalid");
}

export function serializeSafeBaselineEvidence(value) {
  return `${JSON.stringify(canonicalize(value))}\n`;
}

function deepFreeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

function assertDirectory(path, code) {
  let stat;
  try {
    stat = lstatSync(path);
  } catch {
    fail(code);
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) fail(code);
}

function assertExactDirectoryEntries(path, expected, code) {
  let entries;
  try {
    entries = readdirSync(path).sort();
  } catch {
    fail(code);
  }
  if (JSON.stringify(entries) !== JSON.stringify([...expected].sort())) fail(code);
}

function assertContainedPath(root, path, code) {
  const candidate = relative(root, path);
  if (
    candidate === "" ||
    candidate === ".." ||
    candidate.startsWith(`..${sep}`) ||
    isAbsolute(candidate)
  ) {
    fail(code);
  }
}

function readExactRegularFile(path) {
  let pathBefore;
  let descriptor;
  try {
    pathBefore = lstatSync(path);
    if (
      !pathBefore.isFile() ||
      pathBefore.isSymbolicLink() ||
      pathBefore.nlink !== 1 ||
      pathBefore.size <= 0 ||
      pathBefore.size > MAX_BASELINE_FILE_BYTES
    ) {
      fail("safe-baseline-file-contract-invalid");
    }
    descriptor = openSync(
      path,
      fileConstants.O_RDONLY |
        (fileConstants.O_NOFOLLOW === undefined ? 0 : fileConstants.O_NOFOLLOW),
    );
    const before = fstatSync(descriptor);
    if (
      !before.isFile() ||
      before.nlink !== 1 ||
      before.dev !== pathBefore.dev ||
      before.ino !== pathBefore.ino ||
      before.size !== pathBefore.size
    ) {
      fail("safe-baseline-file-contract-invalid");
    }
    const bytes = readFileSync(descriptor);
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
      pathAfter.nlink !== 1
    ) {
      fail("safe-baseline-file-changed-during-read");
    }
    return bytes;
  } catch (error) {
    if (error instanceof SafeBaselineValidationError) throw error;
    fail("safe-baseline-file-read-invalid");
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function assertSafeBaselineContent(bytes) {
  let text;
  try {
    text = UTF8_DECODER.decode(bytes);
  } catch {
    fail("safe-baseline-content-utf8-invalid");
  }
  for (const character of text) {
    const codePoint = character.codePointAt(0);
    if (
      codePoint === 0x7f ||
      (codePoint !== undefined &&
        codePoint < 0x20 &&
        codePoint !== 0x09 &&
        codePoint !== 0x0a &&
        codePoint !== 0x0d)
    ) {
      fail("safe-baseline-content-control-character-invalid");
    }
  }
  if (SECRET_SHAPES.some((pattern) => pattern.test(text))) {
    fail("safe-baseline-secret-shaped-content");
  }
  if (LOCAL_PATH_SHAPES.some((pattern) => pattern.test(text))) {
    fail("safe-baseline-local-path-content");
  }
}

function expectedStaticFile(file) {
  return {
    bytes: file.bytes,
    path: file.path,
    sha256: file.sha256,
  };
}

export function expectedSafeBaselineProviderProjection(file = undefined) {
  const staticFile = file ?? {
    bytes: SAFE_BASELINE_404_BYTES,
    path: SAFE_BASELINE_404_PATH,
    sha256: SAFE_BASELINE_404_SHA256,
  };
  return deepFreeze({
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
    staticFiles: [expectedStaticFile(staticFile)],
  });
}

// This boundary is intended for the exact, frozen provider payload projection. The expected-value
// helper above is suitable for provider-free rehearsal, but must not replace that release payload.
export function assertSafeBaselineProviderProjection(projection, file) {
  assertClosedDataObject(
    projection,
    PROVIDER_PROJECTION_KEYS,
    "safe-baseline-provider-projection-invalid",
  );
  for (const [key, code] of Object.entries(FORBIDDEN_PROJECTION_CODES)) {
    if (!Array.isArray(projection[key])) {
      fail("safe-baseline-provider-projection-invalid");
    }
    assertClosedArray(
      projection[key],
      projection[key].length,
      "safe-baseline-provider-projection-invalid",
    );
    if (projection[key].length !== 0) fail(code);
  }
  assertClosedArray(projection.staticFiles, 1, "safe-baseline-static-files-invalid");
  const candidate = projection.staticFiles[0];
  assertClosedDataObject(
    candidate,
    ["bytes", "path", "sha256"],
    "safe-baseline-static-files-invalid",
  );
  const expected = expectedStaticFile(
    file ?? {
      bytes: SAFE_BASELINE_404_BYTES,
      path: SAFE_BASELINE_404_PATH,
      sha256: SAFE_BASELINE_404_SHA256,
    },
  );
  if (
    candidate.path !== expected.path ||
    candidate.bytes !== expected.bytes ||
    candidate.sha256 !== expected.sha256
  ) {
    fail("safe-baseline-static-files-mismatch");
  }
  return expectedSafeBaselineProviderProjection(expected);
}

function inspectSafeBaselineDirectory(baselineDirectory) {
  if (typeof baselineDirectory !== "string" || !isAbsolute(baselineDirectory)) {
    fail("safe-baseline-directory-invalid");
  }
  let rootStat;
  try {
    rootStat = lstatSync(baselineDirectory);
  } catch {
    fail("safe-baseline-directory-invalid");
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    fail("safe-baseline-directory-invalid");
  }
  const root = realpathSync(baselineDirectory);
  const publishDirectory = resolve(root, SAFE_BASELINE_PUBLISH_DIRECTORY);
  const notFoundPath = resolve(publishDirectory, SAFE_BASELINE_404_PATH);
  assertContainedPath(root, publishDirectory, "safe-baseline-publish-path-invalid");
  assertContainedPath(publishDirectory, notFoundPath, "safe-baseline-file-path-invalid");
  assertDirectory(root, "safe-baseline-directory-invalid");
  assertExactDirectoryEntries(
    root,
    [SAFE_BASELINE_PUBLISH_DIRECTORY],
    "safe-baseline-root-topology-invalid",
  );
  assertDirectory(publishDirectory, "safe-baseline-publish-directory-invalid");
  assertExactDirectoryEntries(
    publishDirectory,
    [SAFE_BASELINE_404_PATH],
    "safe-baseline-publish-topology-invalid",
  );
  const bytes = readExactRegularFile(notFoundPath);
  assertSafeBaselineContent(bytes);
  const file = {
    bytes: bytes.byteLength,
    path: SAFE_BASELINE_404_PATH,
    sha256: sha256(bytes),
  };
  if (file.bytes !== SAFE_BASELINE_404_BYTES || file.sha256 !== SAFE_BASELINE_404_SHA256) {
    fail("safe-baseline-404-identity-mismatch");
  }
  return { file, publishDirectory, root };
}

export function validateSafeBaselineDirectory({ baselineDirectory, providerProjection }) {
  const inspected = inspectSafeBaselineDirectory(baselineDirectory);
  const checkedProjection = assertSafeBaselineProviderProjection(
    providerProjection,
    inspected.file,
  );
  const artifact = {
    files: [inspected.file],
    publishDirectory: SAFE_BASELINE_PUBLISH_DIRECTORY,
  };
  const artifactSetSha256 = sha256(Buffer.from(serializeSafeBaselineEvidence(artifact), "utf8"));
  const providerProjectionSha256 = sha256(
    Buffer.from(serializeSafeBaselineEvidence(checkedProjection), "utf8"),
  );
  const unsignedEvidence = {
    artifact: { ...artifact, artifactSetSha256 },
    baselineDirectory: SAFE_BASELINE_RELATIVE_DIRECTORY,
    baselineVersion: SAFE_BASELINE_VERSION,
    deployContract: {
      build: false,
      configurationFile: null,
      production: true,
      publishDirectory: SAFE_BASELINE_PUBLISH_DIRECTORY,
    },
    providerProjection: checkedProjection,
    providerProjectionSha256,
    schemaVersion: SAFE_BASELINE_EVIDENCE_SCHEMA,
  };
  const evidenceSha256 = sha256(
    Buffer.from(serializeSafeBaselineEvidence(unsignedEvidence), "utf8"),
  );
  const evidence = deepFreeze({ ...unsignedEvidence, evidenceSha256 });
  return deepFreeze({
    baselineDirectory: inspected.root,
    evidence,
    evidenceJson: serializeSafeBaselineEvidence(evidence),
    publishDirectory: inspected.publishDirectory,
  });
}

// The runner-facing entry point fixes the versioned repository location while returning absolute
// working/publish paths separately from the deterministic, machine-neutral evidence record.
export function validateVersionedSafeBaseline({ repositoryRoot, providerProjection }) {
  if (typeof repositoryRoot !== "string" || !isAbsolute(repositoryRoot)) {
    fail("safe-baseline-repository-root-invalid");
  }
  let root;
  try {
    root = realpathSync(repositoryRoot);
  } catch {
    fail("safe-baseline-repository-root-invalid");
  }
  const baselineDirectory = resolve(root, SAFE_BASELINE_RELATIVE_DIRECTORY);
  assertContainedPath(root, baselineDirectory, "safe-baseline-repository-path-invalid");
  const validated = validateSafeBaselineDirectory({ baselineDirectory, providerProjection });
  if (validated.baselineDirectory !== baselineDirectory) {
    fail("safe-baseline-repository-path-invalid");
  }
  assertContainedPath(root, validated.baselineDirectory, "safe-baseline-repository-path-invalid");
  return validated;
}
