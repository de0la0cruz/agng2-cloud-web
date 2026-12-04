import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fileConstants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { TextDecoder } from "node:util";

export const LIVE_PROXY_VERSION = "v1";
export const LIVE_PROXY_STATE = "LIVE_PROXY_UNPRIVILEGED";
export const LIVE_PROXY_BUILD_ID = "agng-live-proxy-v1";
export const LIVE_PROXY_STATUS_SCHEMA = "agng-netlify-live-proxy-status-v1";
export const LIVE_PROXY_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-evidence-v1";
export const LIVE_PROXY_COMMIT_PLACEHOLDER = "__AGNG_COMMIT_SHA__";
export const LIVE_PROXY_RELATIVE_DIRECTORY = "apps/cloud-web/netlify/live-proxy/v1";
export const LIVE_PROXY_SOURCE_DIRECTORY = "source";
export const LIVE_PROXY_SOURCE_FILES = Object.freeze([
  "404.html",
  "_headers",
  "index.html.in",
  "status.json.in",
]);
export const LIVE_PROXY_ARTIFACT_FILES = Object.freeze([
  "404.html",
  "_headers",
  "index.html",
  "status.json",
]);

const MAX_FILE_BYTES = 16 * 1024;
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;
const CLEAN_HEAD_PATTERN = /^[0-9a-f]{40}$/u;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const EXPECTED_INDEX_TEMPLATE = `<!doctype html>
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

const EXPECTED_404 = `<!doctype html>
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
`;

const EXPECTED_HEADERS = `/*
  Cache-Control: private, no-store, max-age=0
  Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Referrer-Policy: no-referrer
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  X-Robots-Tag: noindex, nofollow, noarchive
`;

const STATUS_KEYS = Object.freeze([
  "applicationData",
  "authenticatedApis",
  "buildId",
  "credentials",
  "edgeFunctions",
  "forms",
  "functions",
  "identity",
  "mode",
  "mutations",
  "schedules",
  "schemaVersion",
  "sourceCommit",
  "state",
  "uploads",
]);
const AUTHORITY_KEYS = Object.freeze([
  "applicationData",
  "authenticatedApis",
  "credentials",
  "edgeFunctions",
  "forms",
  "functions",
  "identity",
  "mutations",
  "schedules",
  "uploads",
]);

const EXPECTED_STATUS_TEMPLATE = `${JSON.stringify({
  applicationData: false,
  authenticatedApis: false,
  buildId: LIVE_PROXY_BUILD_ID,
  credentials: false,
  edgeFunctions: false,
  forms: false,
  functions: false,
  identity: false,
  mode: "static-only",
  mutations: false,
  schedules: false,
  schemaVersion: LIVE_PROXY_STATUS_SCHEMA,
  sourceCommit: LIVE_PROXY_COMMIT_PLACEHOLDER,
  state: LIVE_PROXY_STATE,
  uploads: false,
})}\n`;

const EXPECTED_SOURCE_BYTES = Object.freeze({
  "404.html": Buffer.from(EXPECTED_404, "utf8"),
  _headers: Buffer.from(EXPECTED_HEADERS, "utf8"),
  "index.html.in": Buffer.from(EXPECTED_INDEX_TEMPLATE, "utf8"),
  "status.json.in": Buffer.from(EXPECTED_STATUS_TEMPLATE, "utf8"),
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
const URL_SHAPES = Object.freeze([
  /\b(?:data|file|https?|javascript|mailto|tel):/iu,
  /(?:^|[^:])\/\/[A-Za-z0-9]/u,
  /\burl\s*\(/iu,
]);
const ACTIVE_HTML = Object.freeze([
  /<\s*(?:a|applet|audio|base|button|canvas|details|dialog|embed|form|frame|frameset|iframe|img|input|link|math|object|picture|script|select|source|style|svg|textarea|video)\b/iu,
  /\s(?:action|background|cite|data|formaction|href|ping|poster|src|srcset)\s*=/iu,
  /\son[a-z]+\s*=/iu,
  /<\s*meta\b[^>]*\bhttp-equiv\s*=/iu,
]);

export class LiveProxyValidationError extends Error {
  constructor(code) {
    super(code);
    this.name = "LiveProxyValidationError";
    this.code = code;
  }
}

function fail(code) {
  throw new LiveProxyValidationError(code);
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function countOccurrences(text, token) {
  let count = 0;
  let offset = 0;
  while (true) {
    const found = text.indexOf(token, offset);
    if (found === -1) return count;
    count += 1;
    offset = found + token.length;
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
  fail("live-proxy-evidence-value-invalid");
}

export function serializeLiveProxyEvidence(value) {
  return `${JSON.stringify(canonicalize(value))}\n`;
}

function deepFreeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

function exactKeys(value, expected) {
  return JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort());
}

function assertPlainClosedObject(value, expectedKeys, code) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.getPrototypeOf(value) !== Object.prototype ||
    Object.getOwnPropertySymbols(value).length !== 0 ||
    !exactKeys(value, expectedKeys)
  ) {
    fail(code);
  }
}

function assertContained(root, candidate, code, allowRoot = false) {
  const path = relative(root, candidate);
  if (
    (!allowRoot && path === "") ||
    path === ".." ||
    path.startsWith(`..${sep}`) ||
    isAbsolute(path)
  ) {
    fail(code);
  }
}

function assertExactEntries(directory, expected, code) {
  let entries;
  try {
    entries = readdirSync(directory).sort();
  } catch {
    fail(code);
  }
  if (JSON.stringify(entries) !== JSON.stringify([...expected].sort())) fail(code);
}

function assertExactDirectory(path, expectedEntries, code) {
  let stat;
  let canonical;
  try {
    stat = lstatSync(path);
    canonical = realpathSync(path);
  } catch {
    fail(code);
  }
  if (!stat.isDirectory() || stat.isSymbolicLink() || canonical !== path) fail(code);
  assertExactEntries(path, expectedEntries, code);
}

function decodeUtf8(bytes, code) {
  try {
    return UTF8_DECODER.decode(bytes);
  } catch {
    fail(code);
  }
}

function assertTextSafety(text, prefix) {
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
      fail(`${prefix}-control-character-invalid`);
    }
  }
  if (SECRET_SHAPES.some((pattern) => pattern.test(text))) {
    fail(`${prefix}-secret-shaped-content`);
  }
  if (LOCAL_PATH_SHAPES.some((pattern) => pattern.test(text))) {
    fail(`${prefix}-local-path-content`);
  }
  if (URL_SHAPES.some((pattern) => pattern.test(text))) fail(`${prefix}-url-content`);
}

export function assertPassiveLiveProxyHtml(bytes, label = "live-proxy-html") {
  if (!Buffer.isBuffer(bytes)) fail(`${label}-bytes-invalid`);
  const text = decodeUtf8(bytes, `${label}-utf8-invalid`);
  assertTextSafety(text, label);
  if (ACTIVE_HTML.some((pattern) => pattern.test(text))) fail(`${label}-active-content`);
  return text;
}

function readStableRegularFile(path, { expectedMode, label }) {
  let descriptor;
  try {
    const pathBefore = lstatSync(path, { bigint: true });
    if (
      !pathBefore.isFile() ||
      pathBefore.isSymbolicLink() ||
      pathBefore.nlink !== 1n ||
      pathBefore.size <= 0n ||
      pathBefore.size > BigInt(MAX_FILE_BYTES) ||
      (expectedMode !== undefined && Number(pathBefore.mode & 0o777n) !== expectedMode)
    ) {
      fail(`${label}-file-contract-invalid`);
    }
    descriptor = openSync(
      path,
      fileConstants.O_RDONLY |
        (fileConstants.O_NOFOLLOW === undefined ? 0 : fileConstants.O_NOFOLLOW),
    );
    const before = fstatSync(descriptor, { bigint: true });
    if (
      !before.isFile() ||
      before.nlink !== 1n ||
      before.dev !== pathBefore.dev ||
      before.ino !== pathBefore.ino ||
      before.size !== pathBefore.size
    ) {
      fail(`${label}-file-contract-invalid`);
    }
    const bytes = readFileSync(descriptor);
    const after = fstatSync(descriptor, { bigint: true });
    const pathAfter = lstatSync(path, { bigint: true });
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.size !== after.size ||
      before.mtimeNs !== after.mtimeNs ||
      before.ctimeNs !== after.ctimeNs ||
      before.dev !== pathAfter.dev ||
      before.ino !== pathAfter.ino ||
      before.size !== pathAfter.size ||
      before.mtimeNs !== pathAfter.mtimeNs ||
      before.ctimeNs !== pathAfter.ctimeNs ||
      !pathAfter.isFile() ||
      pathAfter.isSymbolicLink() ||
      pathAfter.nlink !== 1n
    ) {
      fail(`${label}-file-changed-during-read`);
    }
    return bytes;
  } catch (error) {
    if (error instanceof LiveProxyValidationError) throw error;
    fail(`${label}-file-read-invalid`);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function assertCleanLiveProxyHeadSha(headSha) {
  if (typeof headSha !== "string" || !CLEAN_HEAD_PATTERN.test(headSha)) {
    fail("live-proxy-head-sha-invalid");
  }
  return headSha;
}

export function expectedLiveProxyAuthority() {
  return deepFreeze(Object.fromEntries(AUTHORITY_KEYS.map((key) => [key, false])));
}

function parseAndAssertStatus(bytes, expectedCommit) {
  const text = decodeUtf8(bytes, "live-proxy-status-utf8-invalid");
  assertTextSafety(text, "live-proxy-status");
  let status;
  try {
    status = JSON.parse(text);
  } catch {
    fail("live-proxy-status-json-invalid");
  }
  assertPlainClosedObject(status, STATUS_KEYS, "live-proxy-status-schema-invalid");
  if (
    status.buildId !== LIVE_PROXY_BUILD_ID ||
    status.mode !== "static-only" ||
    status.schemaVersion !== LIVE_PROXY_STATUS_SCHEMA ||
    status.sourceCommit !== expectedCommit ||
    status.state !== LIVE_PROXY_STATE
  ) {
    fail("live-proxy-status-identity-invalid");
  }
  for (const key of AUTHORITY_KEYS) {
    if (status[key] !== false) fail("live-proxy-status-authority-invalid");
  }
  return status;
}

function assertTemplateIdentity(name, bytes) {
  const text = decodeUtf8(bytes, `live-proxy-${name}-utf8-invalid`);
  assertTextSafety(text, `live-proxy-${name}`);
  if (countOccurrences(text, LIVE_PROXY_COMMIT_PLACEHOLDER) !== (name.endsWith(".in") ? 1 : 0)) {
    fail("live-proxy-commit-placeholder-invalid");
  }
  if (name === "index.html.in") assertPassiveLiveProxyHtml(bytes, "live-proxy-index-template");
  if (name === "404.html") assertPassiveLiveProxyHtml(bytes, "live-proxy-404");
  if (name === "status.json.in") parseAndAssertStatus(bytes, LIVE_PROXY_COMMIT_PLACEHOLDER);
  if (!bytes.equals(EXPECTED_SOURCE_BYTES[name])) fail("live-proxy-source-identity-mismatch");
}

function inspectSourceDirectory(sourceDirectory) {
  let rootStat;
  try {
    rootStat = lstatSync(sourceDirectory);
  } catch {
    fail("live-proxy-source-directory-invalid");
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    fail("live-proxy-source-directory-invalid");
  }
  const root = realpathSync(sourceDirectory);
  if (root !== sourceDirectory) fail("live-proxy-source-directory-invalid");
  assertExactEntries(root, LIVE_PROXY_SOURCE_FILES, "live-proxy-source-topology-invalid");
  const files = new Map();
  for (const name of LIVE_PROXY_SOURCE_FILES) {
    const path = resolve(root, name);
    assertContained(root, path, "live-proxy-source-path-invalid");
    const bytes = readStableRegularFile(path, { label: "live-proxy-source" });
    assertTemplateIdentity(name, bytes);
    files.set(name, bytes);
  }
  return { files, sourceDirectory: root };
}

export function validateVersionedLiveProxySource({ repositoryRoot }) {
  if (typeof repositoryRoot !== "string" || !isAbsolute(repositoryRoot)) {
    fail("live-proxy-repository-root-invalid");
  }
  let root;
  try {
    root = realpathSync(repositoryRoot);
  } catch {
    fail("live-proxy-repository-root-invalid");
  }
  const versionDirectory = resolve(root, LIVE_PROXY_RELATIVE_DIRECTORY);
  const sourceDirectory = resolve(versionDirectory, LIVE_PROXY_SOURCE_DIRECTORY);
  assertContained(root, versionDirectory, "live-proxy-source-path-invalid");
  assertContained(versionDirectory, sourceDirectory, "live-proxy-source-path-invalid");
  assertExactDirectory(
    versionDirectory,
    [LIVE_PROXY_SOURCE_DIRECTORY],
    "live-proxy-version-topology-invalid",
  );
  const inspected = inspectSourceDirectory(sourceDirectory);
  if (inspected.sourceDirectory !== sourceDirectory) fail("live-proxy-source-path-invalid");
  return deepFreeze({
    sourceDirectory: inspected.sourceDirectory,
    sourceFiles: LIVE_PROXY_SOURCE_FILES.map((path) => {
      const bytes = inspected.files.get(path);
      return { bytes: bytes.byteLength, path, sha256: sha256(bytes) };
    }),
  });
}

function expectedArtifactBytes(headSha) {
  assertCleanLiveProxyHeadSha(headSha);
  return new Map([
    ["404.html", EXPECTED_SOURCE_BYTES["404.html"]],
    ["_headers", EXPECTED_SOURCE_BYTES._headers],
    [
      "index.html",
      Buffer.from(EXPECTED_INDEX_TEMPLATE.replace(LIVE_PROXY_COMMIT_PLACEHOLDER, headSha), "utf8"),
    ],
    [
      "status.json",
      Buffer.from(EXPECTED_STATUS_TEMPLATE.replace(LIVE_PROXY_COMMIT_PLACEHOLDER, headSha), "utf8"),
    ],
  ]);
}

function assertArtifactBytes(files, headSha) {
  const expected = expectedArtifactBytes(headSha);
  for (const [name, expectedBytes] of expected) {
    const bytes = files.get(name);
    if (!Buffer.isBuffer(bytes)) fail("live-proxy-artifact-topology-invalid");
    const text = decodeUtf8(bytes, `live-proxy-${name}-utf8-invalid`);
    assertTextSafety(text, `live-proxy-${name}`);
    if (text.includes(LIVE_PROXY_COMMIT_PLACEHOLDER)) {
      fail("live-proxy-unresolved-commit-placeholder");
    }
    if (name.endsWith(".html")) assertPassiveLiveProxyHtml(bytes, `live-proxy-${name}`);
    if (name === "status.json") parseAndAssertStatus(bytes, headSha);
    if (!bytes.equals(expectedBytes)) fail("live-proxy-artifact-identity-mismatch");
  }
}

function buildEvidence(files, headSha) {
  const inventory = LIVE_PROXY_ARTIFACT_FILES.map((path) => {
    const bytes = files.get(path);
    return { bytes: bytes.byteLength, path, sha256: sha256(bytes) };
  });
  const artifactSetSha256 = sha256(
    Buffer.from(serializeLiveProxyEvidence({ files: inventory }), "utf8"),
  );
  const unsignedEvidence = {
    artifact: { artifactSetSha256, files: inventory },
    artifactVersion: LIVE_PROXY_VERSION,
    authority: expectedLiveProxyAuthority(),
    buildId: LIVE_PROXY_BUILD_ID,
    deployContract: {
      build: false,
      configurationFile: null,
      production: true,
      publishDirectory: ".",
    },
    schemaVersion: LIVE_PROXY_EVIDENCE_SCHEMA,
    sourceCommit: headSha,
    state: LIVE_PROXY_STATE,
  };
  const evidenceSha256 = sha256(Buffer.from(serializeLiveProxyEvidence(unsignedEvidence), "utf8"));
  return deepFreeze({ ...unsignedEvidence, evidenceSha256 });
}

export function validateLiveProxyArtifactDirectory({ artifactDirectory, headSha }) {
  assertCleanLiveProxyHeadSha(headSha);
  if (typeof artifactDirectory !== "string" || !isAbsolute(artifactDirectory)) {
    fail("live-proxy-artifact-directory-invalid");
  }
  let rootStat;
  try {
    rootStat = lstatSync(artifactDirectory);
  } catch {
    fail("live-proxy-artifact-directory-invalid");
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || (rootStat.mode & 0o777) !== 0o700) {
    fail("live-proxy-artifact-directory-invalid");
  }
  const root = realpathSync(artifactDirectory);
  if (root !== artifactDirectory) fail("live-proxy-artifact-directory-invalid");
  assertExactEntries(root, LIVE_PROXY_ARTIFACT_FILES, "live-proxy-artifact-topology-invalid");
  const files = new Map();
  for (const name of LIVE_PROXY_ARTIFACT_FILES) {
    const path = resolve(root, name);
    assertContained(root, path, "live-proxy-artifact-path-invalid");
    files.set(
      name,
      readStableRegularFile(path, { expectedMode: 0o600, label: "live-proxy-artifact" }),
    );
  }
  assertArtifactBytes(files, headSha);
  const evidence = buildEvidence(files, headSha);
  return deepFreeze({
    artifactDirectory: root,
    evidence,
    evidenceJson: serializeLiveProxyEvidence(evidence),
  });
}

function resolveIsolatedOutput({ outputDirectory, repositoryRoot }) {
  if (
    typeof outputDirectory !== "string" ||
    !isAbsolute(outputDirectory) ||
    resolve(outputDirectory) !== outputDirectory ||
    basename(outputDirectory) === "." ||
    basename(outputDirectory) === ".."
  ) {
    fail("live-proxy-output-directory-invalid");
  }
  let parent;
  try {
    parent = realpathSync(dirname(outputDirectory));
  } catch {
    fail("live-proxy-output-parent-invalid");
  }
  const canonicalOutput = resolve(parent, basename(outputDirectory));
  assertContained(parent, canonicalOutput, "live-proxy-output-directory-invalid");
  const relativeToRepository = relative(repositoryRoot, canonicalOutput);
  if (
    relativeToRepository === "" ||
    (!relativeToRepository.startsWith(`..${sep}`) && relativeToRepository !== "..")
  ) {
    fail("live-proxy-output-inside-repository");
  }
  try {
    lstatSync(canonicalOutput);
    fail("live-proxy-output-already-exists");
  } catch (error) {
    if (error instanceof LiveProxyValidationError) throw error;
    if (error?.code !== "ENOENT") fail("live-proxy-output-directory-invalid");
  }
  return canonicalOutput;
}

function writeExclusiveFile(path, bytes) {
  let descriptor;
  try {
    descriptor = openSync(
      path,
      fileConstants.O_WRONLY |
        fileConstants.O_CREAT |
        fileConstants.O_EXCL |
        (fileConstants.O_NOFOLLOW === undefined ? 0 : fileConstants.O_NOFOLLOW),
      0o600,
    );
    writeFileSync(descriptor, bytes);
    fsyncSync(descriptor);
  } catch (error) {
    if (error instanceof LiveProxyValidationError) throw error;
    fail("live-proxy-artifact-write-failed");
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function materializeVersionedLiveProxy({ headSha, outputDirectory, repositoryRoot }) {
  assertCleanLiveProxyHeadSha(headSha);
  const source = validateVersionedLiveProxySource({ repositoryRoot });
  const repository = realpathSync(repositoryRoot);
  const output = resolveIsolatedOutput({ outputDirectory, repositoryRoot: repository });
  const files = expectedArtifactBytes(headSha);
  assertArtifactBytes(files, headSha);
  let created = false;
  try {
    mkdirSync(output, { mode: 0o700 });
    created = true;
    for (const name of LIVE_PROXY_ARTIFACT_FILES) {
      writeExclusiveFile(resolve(output, name), files.get(name));
    }
    const validated = validateLiveProxyArtifactDirectory({
      artifactDirectory: output,
      headSha,
    });
    return deepFreeze({ ...validated, source });
  } catch (error) {
    if (created) rmSync(output, { force: true, recursive: true });
    if (error instanceof LiveProxyValidationError) throw error;
    fail("live-proxy-materialization-failed");
  }
}

export const LIVE_PROXY_SOURCE_SHA256 = deepFreeze(
  Object.fromEntries(
    LIVE_PROXY_SOURCE_FILES.map((path) => [path, sha256(EXPECTED_SOURCE_BYTES[path])]),
  ),
);

if (!Object.values(LIVE_PROXY_SOURCE_SHA256).every((digest) => SHA256_PATTERN.test(digest))) {
  fail("live-proxy-source-digest-invalid");
}
