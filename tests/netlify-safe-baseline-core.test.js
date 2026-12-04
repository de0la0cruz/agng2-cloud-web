import { createHash } from "node:crypto";
import {
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, resolve } from "node:path";

import { describe, expect, it, onTestFinished } from "vitest";

import {
  SAFE_BASELINE_404_BYTES,
  SAFE_BASELINE_404_PATH,
  SAFE_BASELINE_404_SHA256,
  SAFE_BASELINE_EVIDENCE_SCHEMA,
  SAFE_BASELINE_PUBLISH_DIRECTORY,
  SAFE_BASELINE_RELATIVE_DIRECTORY,
  SAFE_BASELINE_VERSION,
  SafeBaselineValidationError,
  assertSafeBaselineProviderProjection,
  expectedSafeBaselineProviderProjection,
  serializeSafeBaselineEvidence,
  validateSafeBaselineDirectory,
  validateVersionedSafeBaseline,
} from "../scripts/netlify-safe-baseline-core.mjs";

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const checkedIn404 = resolve(
  repositoryRoot,
  SAFE_BASELINE_RELATIVE_DIRECTORY,
  SAFE_BASELINE_PUBLISH_DIRECTORY,
  SAFE_BASELINE_404_PATH,
);

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function mutableProjection() {
  return structuredClone(expectedSafeBaselineProviderProjection());
}

function fixture() {
  const root = mkdtempSync(resolve(tmpdir(), "agng-safe-baseline-"));
  const publish = resolve(root, SAFE_BASELINE_PUBLISH_DIRECTORY);
  mkdirSync(publish);
  copyFileSync(checkedIn404, resolve(publish, SAFE_BASELINE_404_PATH));
  onTestFinished(() => rmSync(root, { force: true, recursive: true }));
  return { publish, root };
}

function expectCode(callback, code) {
  try {
    callback();
  } catch (error) {
    expect(error).toBeInstanceOf(SafeBaselineValidationError);
    expect(error.code).toBe(code);
    expect(error.message).toBe(code);
    return;
  }
  throw new Error(`Expected ${code}.`);
}

describe("Netlify safe baseline core", () => {
  it("validates the checked-in v1 baseline into deterministic, path-neutral evidence", () => {
    const providerProjection = mutableProjection();
    const first = validateVersionedSafeBaseline({ repositoryRoot, providerProjection });
    const second = validateVersionedSafeBaseline({ repositoryRoot, providerProjection });
    const fromFixture = validateSafeBaselineDirectory({
      baselineDirectory: fixture().root,
      providerProjection,
    });

    expect(first.evidence).toEqual(second.evidence);
    expect(first.evidence).toEqual(fromFixture.evidence);
    expect(first.evidenceJson).toBe(second.evidenceJson);
    expect(first.evidenceJson).toBe(fromFixture.evidenceJson);
    expect(first.evidenceJson).not.toContain(repositoryRoot);
    expect(first.evidenceJson).not.toContain(tmpdir());
    expect(first.evidence.schemaVersion).toBe(SAFE_BASELINE_EVIDENCE_SCHEMA);
    expect(first.evidence.baselineVersion).toBe(SAFE_BASELINE_VERSION);
    expect(first.evidence.artifact).toEqual({
      artifactSetSha256: first.evidence.artifact.artifactSetSha256,
      files: [
        {
          bytes: SAFE_BASELINE_404_BYTES,
          path: SAFE_BASELINE_404_PATH,
          sha256: SAFE_BASELINE_404_SHA256,
        },
      ],
      publishDirectory: SAFE_BASELINE_PUBLISH_DIRECTORY,
    });
    expect(first.evidence.deployContract).toEqual({
      build: false,
      configurationFile: null,
      production: true,
      publishDirectory: SAFE_BASELINE_PUBLISH_DIRECTORY,
    });

    const unsigned = structuredClone(first.evidence);
    delete unsigned.evidenceSha256;
    expect(first.evidence.evidenceSha256).toBe(
      sha256(Buffer.from(serializeSafeBaselineEvidence(unsigned), "utf8")),
    );
    expect(first.evidence.providerProjectionSha256).toBe(
      sha256(Buffer.from(serializeSafeBaselineEvidence(first.evidence.providerProjection), "utf8")),
    );
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.evidence)).toBe(true);
    expect(Object.isFrozen(first.evidence.providerProjection.staticFiles)).toBe(true);
  });

  it("requires an explicit, closed provider projection", () => {
    const { root } = fixture();
    expectCode(
      () => validateSafeBaselineDirectory({ baselineDirectory: root }),
      "safe-baseline-provider-projection-invalid",
    );

    const extra = { ...mutableProjection(), unknownProviderAuthority: [] };
    expectCode(
      () => validateSafeBaselineDirectory({ baselineDirectory: root, providerProjection: extra }),
      "safe-baseline-provider-projection-invalid",
    );

    const symbol = mutableProjection();
    symbol[Symbol("hidden-authority")] = [];
    expectCode(
      () => validateSafeBaselineDirectory({ baselineDirectory: root, providerProjection: symbol }),
      "safe-baseline-provider-projection-invalid",
    );

    const getter = mutableProjection();
    Object.defineProperty(getter, "functions", {
      enumerable: true,
      get() {
        throw new Error("must not execute");
      },
    });
    expectCode(
      () => validateSafeBaselineDirectory({ baselineDirectory: root, providerProjection: getter }),
      "safe-baseline-provider-projection-invalid",
    );
  });

  it.each([
    ["blobs", "safe-baseline-blobs-forbidden"],
    ["buildPlugins", "safe-baseline-build-plugins-forbidden"],
    ["configFiles", "safe-baseline-config-authority-forbidden"],
    ["databaseMigrations", "safe-baseline-database-migrations-forbidden"],
    ["edgeFunctions", "safe-baseline-edge-functions-forbidden"],
    ["environmentVariables", "safe-baseline-runtime-environment-forbidden"],
    ["forms", "safe-baseline-forms-forbidden"],
    ["functions", "safe-baseline-functions-forbidden"],
    ["headers", "safe-baseline-headers-forbidden"],
    ["identity", "safe-baseline-identity-forbidden"],
    ["redirects", "safe-baseline-redirects-forbidden"],
    ["schedules", "safe-baseline-schedules-forbidden"],
    ["secrets", "safe-baseline-secrets-forbidden"],
  ])("rejects nonempty %s authority", (key, code) => {
    const projection = mutableProjection();
    projection[key] = ["withheld-hostile-value"];
    expectCode(() => assertSafeBaselineProviderProjection(projection), code);
  });

  it("binds the one static upload by exact path, size, and digest", () => {
    for (const mutate of [
      (projection) => {
        projection.staticFiles = [];
      },
      (projection) => {
        projection.staticFiles.push({
          bytes: 1,
          path: "index.html",
          sha256: "0".repeat(64),
        });
      },
    ]) {
      const projection = mutableProjection();
      mutate(projection);
      expectCode(
        () => assertSafeBaselineProviderProjection(projection),
        "safe-baseline-static-files-invalid",
      );
    }

    for (const [key, value] of [
      ["path", "_redirects"],
      ["bytes", SAFE_BASELINE_404_BYTES + 1],
      ["sha256", "0".repeat(64)],
    ]) {
      const projection = mutableProjection();
      projection.staticFiles[0][key] = value;
      expectCode(
        () => assertSafeBaselineProviderProjection(projection),
        "safe-baseline-static-files-mismatch",
      );
    }
  });

  it.each([
    ["index.html", "static page"],
    ["_headers", "/*\n  X-Test: value\n"],
    ["_redirects", "/* /.netlify/functions/admin 200\n"],
    ["netlify.toml", "[functions]\ndirectory='functions'\n"],
    ["identity.json", '{"event":"signup"}'],
  ])("rejects extra root-level static authority %s", (name, content) => {
    const { root } = fixture();
    writeFileSync(resolve(root, name), content);
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-root-topology-invalid",
    );
  });

  it.each([
    ".netlify/functions/admin.zip",
    ".netlify/edge-functions/admin.js",
    ".netlify/internal/db/migrations/0001.sql",
    ".netlify/blobs/deploy/private",
    "functions/admin.js",
    "scheduled-functions/cleanup.js",
  ])("rejects extra provider authority tree %s", (relativePath) => {
    const { root } = fixture();
    const path = resolve(root, relativePath);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, "hostile authority");
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-root-topology-invalid",
    );
  });

  it.each(["index.html", "_headers", "_redirects"])("rejects extra publish entry %s", (name) => {
    const { publish, root } = fixture();
    writeFileSync(resolve(publish, name), "extra");
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-publish-topology-invalid",
    );
  });

  it("rejects a case-confusable 404 path on case-sensitive and case-insensitive filesystems", () => {
    const { publish, root } = fixture();
    writeFileSync(resolve(publish, "404.HTML"), "extra");
    expect(() =>
      validateSafeBaselineDirectory({
        baselineDirectory: root,
        providerProjection: mutableProjection(),
      }),
    ).toThrow(SafeBaselineValidationError);
  });

  it("rejects secret-shaped, local-path, non-UTF-8, control, oversized, and altered 404 bytes", () => {
    const cases = [
      [
        Buffer.from(`OPENAI_API_KEY=sk-proj-${"A".repeat(24)}`),
        "safe-baseline-secret-shaped-content",
      ],
      [Buffer.from("/Users/example/private-token"), "safe-baseline-local-path-content"],
      [Buffer.from([0xc3, 0x28]), "safe-baseline-content-utf8-invalid"],
      [Buffer.from([0x61, 0x00, 0x62]), "safe-baseline-content-control-character-invalid"],
      [Buffer.alloc(4097, 0x61), "safe-baseline-file-contract-invalid"],
      [Buffer.from("safe but altered"), "safe-baseline-404-identity-mismatch"],
    ];
    for (const [bytes, code] of cases) {
      const { publish, root } = fixture();
      writeFileSync(resolve(publish, SAFE_BASELINE_404_PATH), bytes);
      expectCode(
        () =>
          validateSafeBaselineDirectory({
            baselineDirectory: root,
            providerProjection: mutableProjection(),
          }),
        code,
      );
    }
  });

  it("rejects symlinked roots, publish directories, files, and multiply linked files", () => {
    const rootFixture = fixture();
    const rootAlias = `${rootFixture.root}-alias`;
    symlinkSync(rootFixture.root, rootAlias);
    onTestFinished(() => rmSync(rootAlias, { force: true }));
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: rootAlias,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-directory-invalid",
    );

    const publishFixture = fixture();
    const publishHolder = mkdtempSync(resolve(tmpdir(), "agng-safe-baseline-publish-"));
    onTestFinished(() => rmSync(publishHolder, { force: true, recursive: true }));
    const realPublish = resolve(publishHolder, "publish");
    renameSync(publishFixture.publish, realPublish);
    symlinkSync(realPublish, publishFixture.publish);
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: publishFixture.root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-publish-directory-invalid",
    );

    const fileFixture = fixture();
    const file = resolve(fileFixture.publish, SAFE_BASELINE_404_PATH);
    unlinkSync(file);
    symlinkSync(checkedIn404, file);
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: fileFixture.root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-file-contract-invalid",
    );

    const hardLinkFixture = fixture();
    const hardLinkTarget = resolve(hardLinkFixture.publish, SAFE_BASELINE_404_PATH);
    const holder = mkdtempSync(resolve(tmpdir(), "agng-safe-baseline-link-"));
    onTestFinished(() => rmSync(holder, { force: true, recursive: true }));
    linkSync(hardLinkTarget, resolve(holder, basename(hardLinkFixture.root)));
    expectCode(
      () =>
        validateSafeBaselineDirectory({
          baselineDirectory: hardLinkFixture.root,
          providerProjection: mutableProjection(),
        }),
      "safe-baseline-file-contract-invalid",
    );
  });

  it("rejects a checked-in baseline that escapes the repository through an intermediate symlink", () => {
    const fakeRepository = mkdtempSync(resolve(tmpdir(), "agng-safe-baseline-repository-"));
    const externalParent = mkdtempSync(resolve(tmpdir(), "agng-safe-baseline-external-"));
    const externalVersion = resolve(externalParent, SAFE_BASELINE_VERSION);
    const externalPublish = resolve(externalVersion, SAFE_BASELINE_PUBLISH_DIRECTORY);
    mkdirSync(externalPublish, { recursive: true });
    copyFileSync(checkedIn404, resolve(externalPublish, SAFE_BASELINE_404_PATH));
    const netlifyDirectory = resolve(fakeRepository, "apps/cloud-web/netlify");
    mkdirSync(netlifyDirectory, { recursive: true });
    symlinkSync(externalParent, resolve(netlifyDirectory, "safe-baseline"));
    onTestFinished(() => rmSync(fakeRepository, { force: true, recursive: true }));
    onTestFinished(() => rmSync(externalParent, { force: true, recursive: true }));

    expectCode(
      () =>
        validateVersionedSafeBaseline({
          providerProjection: mutableProjection(),
          repositoryRoot: fakeRepository,
        }),
      "safe-baseline-repository-path-invalid",
    );
  });
});
