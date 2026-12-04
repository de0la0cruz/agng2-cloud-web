import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";

import { describe, expect, it, onTestFinished } from "vitest";

import {
  LIVE_PROXY_ARTIFACT_FILES,
  LIVE_PROXY_BUILD_ID,
  LIVE_PROXY_COMMIT_PLACEHOLDER,
  LIVE_PROXY_EVIDENCE_SCHEMA,
  LIVE_PROXY_RELATIVE_DIRECTORY,
  LIVE_PROXY_SOURCE_DIRECTORY,
  LIVE_PROXY_SOURCE_FILES,
  LIVE_PROXY_SOURCE_SHA256,
  LIVE_PROXY_STATE,
  LIVE_PROXY_STATUS_SCHEMA,
  LIVE_PROXY_VERSION,
  LiveProxyValidationError,
  assertCleanLiveProxyHeadSha,
  assertPassiveLiveProxyHtml,
  expectedLiveProxyAuthority,
  materializeVersionedLiveProxy,
  serializeLiveProxyEvidence,
  validateLiveProxyArtifactDirectory,
  validateVersionedLiveProxySource,
} from "../scripts/netlify-live-proxy-core.mjs";

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const checkedInSource = resolve(
  repositoryRoot,
  LIVE_PROXY_RELATIVE_DIRECTORY,
  LIVE_PROXY_SOURCE_DIRECTORY,
);
const HEAD_SHA = "0123456789abcdef0123456789abcdef01234567";

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function temporaryDirectory(prefix) {
  const directory = mkdtempSync(resolve(tmpdir(), prefix));
  onTestFinished(() => rmSync(directory, { force: true, recursive: true }));
  return directory;
}

function sourceFixture() {
  const repository = temporaryDirectory("agng-live-proxy-repository-");
  const source = resolve(repository, LIVE_PROXY_RELATIVE_DIRECTORY, LIVE_PROXY_SOURCE_DIRECTORY);
  mkdirSync(source, { recursive: true });
  for (const name of LIVE_PROXY_SOURCE_FILES) {
    copyFileSync(resolve(checkedInSource, name), resolve(source, name));
  }
  return { repository, source };
}

function outputPath() {
  return resolve(temporaryDirectory("agng-live-proxy-output-parent-"), "publish");
}

function expectCode(callback, code) {
  try {
    callback();
  } catch (error) {
    expect(error).toBeInstanceOf(LiveProxyValidationError);
    expect(error.code).toBe(code);
    expect(error.message).toBe(code);
    return;
  }
  throw new Error(`Expected ${code}.`);
}

function materialize(repository = repositoryRoot) {
  return materializeVersionedLiveProxy({
    headSha: HEAD_SHA,
    outputDirectory: outputPath(),
    repositoryRoot: repository,
  });
}

describe("Netlify unprivileged live-proxy core", () => {
  it("pins the exact four-file v1 source, safe-baseline 404, and restrictive headers", () => {
    const first = validateVersionedLiveProxySource({ repositoryRoot });
    const second = validateVersionedLiveProxySource({ repositoryRoot });

    expect(first.sourceFiles).toEqual(second.sourceFiles);
    expect(first.sourceFiles.map(({ path }) => path)).toEqual(LIVE_PROXY_SOURCE_FILES);
    expect(Object.fromEntries(first.sourceFiles.map(({ path, sha256 }) => [path, sha256]))).toEqual(
      LIVE_PROXY_SOURCE_SHA256,
    );
    expect(LIVE_PROXY_SOURCE_SHA256).toEqual({
      "404.html": "f93473b9a9631159d5f1523b53430e1ee957345f863bc9ddbe1d3f33e510571c",
      _headers: "9630a6493173766dd3ec6321bf096ed3979ab306e5508b7f082d43cf12fb47cf",
      "index.html.in": "f75dec6312f238a7c085df08bc422a58d371dd6fbc5b9af5df5d86b4072a336f",
      "status.json.in": "944789e3584c724189c07be77e45281a0368d4c95cf52621656ef408628f574f",
    });
    expect(readFileSync(resolve(checkedInSource, "404.html"))).toEqual(
      readFileSync(
        resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
      ),
    );
    expect(readFileSync(resolve(checkedInSource, "_headers"), "utf8")).toBe(`/*
  Cache-Control: private, no-store, max-age=0
  Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Referrer-Policy: no-referrer
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  X-Robots-Tag: noindex, nofollow, noarchive
`);
  });

  it("materializes deterministic path-neutral inventory and digest evidence", () => {
    const first = materialize();
    const second = materialize();

    expect(first.evidence).toEqual(second.evidence);
    expect(first.evidenceJson).toBe(second.evidenceJson);
    expect(first.evidenceJson).not.toContain(first.artifactDirectory);
    expect(first.evidenceJson).not.toContain(repositoryRoot);
    expect(first.evidence).toMatchObject({
      artifactVersion: LIVE_PROXY_VERSION,
      authority: expectedLiveProxyAuthority(),
      buildId: LIVE_PROXY_BUILD_ID,
      schemaVersion: LIVE_PROXY_EVIDENCE_SCHEMA,
      sourceCommit: HEAD_SHA,
      state: LIVE_PROXY_STATE,
    });
    expect(first.evidence.artifact.files.map(({ path }) => path)).toEqual(
      LIVE_PROXY_ARTIFACT_FILES,
    );
    expect(first.evidence.deployContract).toEqual({
      build: false,
      configurationFile: null,
      production: true,
      publishDirectory: ".",
    });
    const unsigned = structuredClone(first.evidence);
    delete unsigned.evidenceSha256;
    expect(first.evidence.evidenceSha256).toBe(
      sha256(Buffer.from(serializeLiveProxyEvidence(unsigned), "utf8")),
    );
    expect(first.evidence.artifact.artifactSetSha256).toBe(
      sha256(
        Buffer.from(serializeLiveProxyEvidence({ files: first.evidence.artifact.files }), "utf8"),
      ),
    );
    expect(Object.isFrozen(first.evidence)).toBe(true);
    expect(Object.isFrozen(first.evidence.authority)).toBe(true);
  });

  it("produces a passive shell, closed false-authority status, and private regular files", () => {
    const result = materialize();
    const index = readFileSync(resolve(result.artifactDirectory, "index.html"), "utf8");
    const statusText = readFileSync(resolve(result.artifactDirectory, "status.json"), "utf8");
    const status = JSON.parse(statusText);

    expect(index).toContain(HEAD_SHA);
    expect(index).not.toContain(LIVE_PROXY_COMMIT_PLACEHOLDER);
    expect(status).toEqual({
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
      sourceCommit: HEAD_SHA,
      state: LIVE_PROXY_STATE,
      uploads: false,
    });
    expect(index).not.toMatch(/<(?:a|form|iframe|img|input|link|script|style)\b/iu);
    expect(index).not.toMatch(/\b(?:href|src|action)\s*=/iu);
    expect(index).not.toMatch(/\b(?:data|file|https?|javascript):/iu);
    expect(lstatSync(result.artifactDirectory).mode & 0o777).toBe(0o700);
    for (const name of LIVE_PROXY_ARTIFACT_FILES) {
      const stat = lstatSync(resolve(result.artifactDirectory, name));
      expect(stat.isFile()).toBe(true);
      expect(stat.isSymbolicLink()).toBe(false);
      expect(stat.nlink).toBe(1);
      expect(stat.mode & 0o777).toBe(0o600);
    }
  });

  it.each([
    "",
    "0123456",
    `${HEAD_SHA}-dirty`,
    HEAD_SHA.toUpperCase(),
    "g".repeat(40),
    "0".repeat(39),
    "0".repeat(41),
  ])("rejects non-clean exact HEAD identity %j before creating output", (headSha) => {
    const outputDirectory = outputPath();
    expectCode(
      () => materializeVersionedLiveProxy({ headSha, outputDirectory, repositoryRoot }),
      "live-proxy-head-sha-invalid",
    );
    expect(() => lstatSync(outputDirectory)).toThrow();
  });

  it("rejects relative, existing, and repository-contained output directories", () => {
    expectCode(
      () =>
        materializeVersionedLiveProxy({
          headSha: HEAD_SHA,
          outputDirectory: "relative-output",
          repositoryRoot,
        }),
      "live-proxy-output-directory-invalid",
    );

    const existing = temporaryDirectory("agng-live-proxy-existing-");
    expectCode(
      () =>
        materializeVersionedLiveProxy({
          headSha: HEAD_SHA,
          outputDirectory: existing,
          repositoryRoot,
        }),
      "live-proxy-output-already-exists",
    );

    const contained = resolve(repositoryRoot, ".live-proxy-hostile-output");
    rmSync(contained, { force: true, recursive: true });
    onTestFinished(() => rmSync(contained, { force: true, recursive: true }));
    expectCode(
      () =>
        materializeVersionedLiveProxy({
          headSha: HEAD_SHA,
          outputDirectory: contained,
          repositoryRoot,
        }),
      "live-proxy-output-inside-repository",
    );
  });

  it("rejects extra source authority trees and case-confusable entries", () => {
    for (const relativePath of [
      "functions/admin.js",
      ".netlify/edge-functions/admin.js",
      "index.HTML.in",
      "netlify.toml",
      "_redirects",
    ]) {
      const { repository, source } = sourceFixture();
      const hostile = resolve(source, relativePath);
      mkdirSync(dirname(hostile), { recursive: true });
      writeFileSync(hostile, "hostile authority");
      try {
        validateVersionedLiveProxySource({ repositoryRoot: repository });
      } catch (error) {
        expect(error).toBeInstanceOf(LiveProxyValidationError);
        expect([
          "live-proxy-source-topology-invalid",
          "live-proxy-commit-placeholder-invalid",
        ]).toContain(error.code);
        continue;
      }
      throw new Error(`Expected hostile source entry ${relativePath} to be rejected.`);
    }
  });

  it("rejects extra authority beside the exact source directory", () => {
    const { repository, source } = sourceFixture();
    writeFileSync(resolve(dirname(source), "netlify.toml"), "[functions]");
    expectCode(
      () => validateVersionedLiveProxySource({ repositoryRoot: repository }),
      "live-proxy-version-topology-invalid",
    );
  });

  it("rejects symlinked and multiply linked source files", () => {
    const linked = sourceFixture();
    const linkedIndex = resolve(linked.source, "index.html.in");
    const original = resolve(temporaryDirectory("agng-live-proxy-symlink-"), "index.html.in");
    copyFileSync(linkedIndex, original);
    unlinkSync(linkedIndex);
    symlinkSync(original, linkedIndex);
    expectCode(
      () => validateVersionedLiveProxySource({ repositoryRoot: linked.repository }),
      "live-proxy-source-file-contract-invalid",
    );

    const hardLinked = sourceFixture();
    const holder = temporaryDirectory("agng-live-proxy-hardlink-");
    linkSync(resolve(hardLinked.source, "404.html"), resolve(holder, "404.html"));
    expectCode(
      () => validateVersionedLiveProxySource({ repositoryRoot: hardLinked.repository }),
      "live-proxy-source-file-contract-invalid",
    );
  });

  it.each([
    ["<script>hostile()</script>", "live-proxy-index-template-active-content"],
    ["<img src=x>", "live-proxy-index-template-active-content"],
    ["<form></form>", "live-proxy-index-template-active-content"],
    ["https://example.invalid", "live-proxy-index.html.in-url-content"],
    ["/Users/example/private", "live-proxy-index.html.in-local-path-content"],
    [`OPENAI_API_KEY=sk-proj-${"A".repeat(24)}`, "live-proxy-index.html.in-secret-shaped-content"],
  ])("rejects hostile template content %j", (hostile, code) => {
    const { repository, source } = sourceFixture();
    const path = resolve(source, "index.html.in");
    writeFileSync(path, `${readFileSync(path, "utf8")}${hostile}`);
    expectCode(() => validateVersionedLiveProxySource({ repositoryRoot: repository }), code);
  });

  it("requires exactly one commit placeholder in each template", () => {
    for (const [name, replace] of [
      ["index.html.in", ""],
      ["status.json.in", `${LIVE_PROXY_COMMIT_PLACEHOLDER}${LIVE_PROXY_COMMIT_PLACEHOLDER}`],
    ]) {
      const { repository, source } = sourceFixture();
      const path = resolve(source, name);
      writeFileSync(
        path,
        readFileSync(path, "utf8").replace(LIVE_PROXY_COMMIT_PLACEHOLDER, replace),
      );
      expectCode(
        () => validateVersionedLiveProxySource({ repositoryRoot: repository }),
        "live-proxy-commit-placeholder-invalid",
      );
    }
  });

  it("rejects expanded or truthy status authority and altered status identity", () => {
    const cases = [
      [
        '"applicationData":false',
        '"applicationData":false,"unknownAuthority":false',
        "live-proxy-status-schema-invalid",
      ],
      ['"credentials":false', '"credentials":true', "live-proxy-status-authority-invalid"],
      [
        `"state":"${LIVE_PROXY_STATE}"`,
        '"state":"PRODUCTION_READY"',
        "live-proxy-status-identity-invalid",
      ],
    ];
    for (const [from, to, code] of cases) {
      const { repository, source } = sourceFixture();
      const path = resolve(source, "status.json.in");
      writeFileSync(path, readFileSync(path, "utf8").replace(from, to));
      expectCode(() => validateVersionedLiveProxySource({ repositoryRoot: repository }), code);
    }
  });

  it("rejects artifact extras, byte changes, mode changes, symlinks, and hard links", () => {
    const extra = materialize();
    writeFileSync(resolve(extra.artifactDirectory, "function.js"), "hostile");
    expectCode(
      () =>
        validateLiveProxyArtifactDirectory({
          artifactDirectory: extra.artifactDirectory,
          headSha: HEAD_SHA,
        }),
      "live-proxy-artifact-topology-invalid",
    );

    const changed = materialize();
    writeFileSync(resolve(changed.artifactDirectory, "index.html"), "altered", { mode: 0o600 });
    expectCode(
      () =>
        validateLiveProxyArtifactDirectory({
          artifactDirectory: changed.artifactDirectory,
          headSha: HEAD_SHA,
        }),
      "live-proxy-artifact-identity-mismatch",
    );

    const mode = materialize();
    chmodSync(resolve(mode.artifactDirectory, "status.json"), 0o644);
    expectCode(
      () =>
        validateLiveProxyArtifactDirectory({
          artifactDirectory: mode.artifactDirectory,
          headSha: HEAD_SHA,
        }),
      "live-proxy-artifact-file-contract-invalid",
    );

    const linked = materialize();
    const linkedStatus = resolve(linked.artifactDirectory, "status.json");
    const holder = temporaryDirectory("agng-live-proxy-artifact-link-");
    copyFileSync(linkedStatus, resolve(holder, "status.json"));
    chmodSync(resolve(holder, "status.json"), 0o600);
    unlinkSync(linkedStatus);
    symlinkSync(resolve(holder, "status.json"), linkedStatus);
    expectCode(
      () =>
        validateLiveProxyArtifactDirectory({
          artifactDirectory: linked.artifactDirectory,
          headSha: HEAD_SHA,
        }),
      "live-proxy-artifact-file-contract-invalid",
    );

    const hardLinked = materialize();
    linkSync(
      resolve(hardLinked.artifactDirectory, "404.html"),
      resolve(temporaryDirectory("agng-live-proxy-artifact-hardlink-"), "404.html"),
    );
    expectCode(
      () =>
        validateLiveProxyArtifactDirectory({
          artifactDirectory: hardLinked.artifactDirectory,
          headSha: HEAD_SHA,
        }),
      "live-proxy-artifact-file-contract-invalid",
    );
  });

  it("rejects active HTML and invalid commit arguments at their public boundaries", () => {
    expectCode(
      () => assertPassiveLiveProxyHtml(Buffer.from("<a href='https://example.invalid'>x</a>")),
      "live-proxy-html-url-content",
    );
    expect(assertCleanLiveProxyHeadSha(HEAD_SHA)).toBe(HEAD_SHA);
    expectCode(
      () => assertCleanLiveProxyHeadSha(`${HEAD_SHA}-dirty`),
      "live-proxy-head-sha-invalid",
    );
  });
});
