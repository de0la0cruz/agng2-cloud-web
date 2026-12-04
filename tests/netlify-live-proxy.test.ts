import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";

type FourSiteModule = Record<string, unknown> & {
  readonly FIXED_ARTIFACT_EVIDENCE_BASE_PATH: string;
};

vi.mock("../scripts/netlify-four-site", async (importOriginal) => {
  const actual = await importOriginal<FourSiteModule>();
  const fileSystem = await import("node:fs");
  const pathModule = await import("node:path");
  return {
    ...actual,
    assertFixedArtifactEvidenceBase: vi.fn(
      (repositoryRoot: string, evidenceBasePath: string): string => {
        if (evidenceBasePath !== actual.FIXED_ARTIFACT_EVIDENCE_BASE_PATH) {
          throw new Error("Unexpected test evidence base.");
        }
        const path = pathModule.resolve(repositoryRoot, evidenceBasePath);
        fileSystem.mkdirSync(path, { mode: 0o700, recursive: true });
        fileSystem.chmodSync(path, 0o700);
        return fileSystem.realpathSync(path);
      },
    ),
    executeDeploy: vi.fn(),
  };
});

import {
  FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
  NETLIFY_LIVE_PROXY_DEPLOY_MODE,
  PINNED_NODE_EXECUTABLE,
  createNetlifyChildEnvironment,
  executeDeploy,
  type NetlifyCommand,
  type NetlifyGuardInvocation,
  type SafeBaselineProviderApi,
  type SafeDeployResult,
} from "../scripts/netlify-four-site";
import {
  LIVE_PROXY_ARTIFACT_FILES,
  materializeVersionedLiveProxy,
} from "../scripts/netlify-live-proxy-core.mjs";
import {
  LIVE_PROXY_ATTEMPT_CLAIM_FILENAME,
  LIVE_PROXY_ATTEMPT_DIRECTORY,
  LIVE_PROXY_HISTORICAL_FAILED_DEPLOY_ID,
  LIVE_PROXY_MEMBER_ORIGIN,
  LIVE_PROXY_MEMBER_SITE_ID,
  LIVE_PROXY_MEMBER_SITE_NAME,
  beginLiveProxyProviderAttempt,
  buildLiveProxyDeployCommand,
  closeLiveProxyProviderAttempt,
  executeLiveProxyDeploy,
  liveProxyAttemptTitle,
  markProviderAllocationStarted,
  parseLiveProxyCliArguments,
  readLiveProxyPreallocation,
  readLiveProxyProviderEvidence,
  reconcilePriorLiveProxyProviderAttempt,
} from "../scripts/netlify-live-proxy";

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const COMMIT_A = "a".repeat(40);
const COMMIT_B = "b".repeat(40);
const ARTIFACT_DIGEST = "c".repeat(64);
const DEPLOY_ID = "d".repeat(24);
const PRIOR_DEPLOY_ID = "e".repeat(24);
const INVOCATION_A = "11111111-1111-4111-8111-111111111111";
const INVOCATION_B = "22222222-2222-4222-8222-222222222222";
const LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA = "agng-netlify-live-proxy-preupload-evidence-v1";

const EXPECTED_HEADERS = Object.freeze({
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

const NETLIFY_NORMALIZED_HEADERS = Object.freeze({
  ...EXPECTED_HEADERS,
  "cache-control": "private,no-store,max-age=0",
  "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
  "x-robots-tag": "noindex, nofollow, noarchive, noindex",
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

const mockedExecuteDeploy = vi.mocked(executeDeploy);

function temporaryDirectory(prefix: string): string {
  const directory = realpathSync(mkdtempSync(resolve(tmpdir(), prefix)));
  onTestFinished(() => rmSync(directory, { force: true, recursive: true }));
  return directory;
}

function privateDirectory(path: string): string {
  mkdirSync(path, { mode: 0o700, recursive: true });
  chmodSync(path, 0o700);
  return realpathSync(path);
}

function releaseRepository(): string {
  const root = temporaryDirectory("agng-live-proxy-release-");
  privateDirectory(resolve(root, "apps/cloud-web/netlify/safe-release.local"));
  const liveProxyRoot = resolve(root, "apps/cloud-web/netlify/live-proxy");
  mkdirSync(liveProxyRoot, { recursive: true });
  cpSync(
    resolve(repositoryRoot, "apps/cloud-web/netlify/live-proxy/v1"),
    resolve(liveProxyRoot, "v1"),
    { recursive: true },
  );
  return root;
}

function materializedArtifact(commit = COMMIT_A) {
  const materializationRoot = temporaryDirectory("agng-live-proxy-materialized-");
  const publishDirectory = resolve(materializationRoot, "publish");
  const materialized = materializeVersionedLiveProxy({
    headSha: commit,
    outputDirectory: publishDirectory,
    repositoryRoot,
  }) as {
    readonly artifactDirectory: string;
    readonly evidence: Readonly<{ evidenceSha256: string }>;
  };
  return { materializationRoot, publishDirectory, materialized };
}

function invocation(
  commit: string,
  invocationId: string,
  artifactEvidenceSha256: string,
): NetlifyGuardInvocation {
  return Object.freeze({
    commit,
    deployMode: NETLIFY_LIVE_PROXY_DEPLOY_MODE,
    evidenceBasePath: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
    guardCoreModulePath: "guard-core.mjs",
    guardCoreModuleSha256: "1".repeat(64),
    guardModulePath: "guard.mjs",
    guardModuleSha256: "2".repeat(64),
    invocationId,
    liveProxyArtifactEvidenceSha256: artifactEvidenceSha256,
    nonce: "test-only-live-proxy-guard-nonce",
    unitId: "member",
  });
}

function deployCommand(
  releaseRoot: string,
  materializationRoot: string,
  publishDirectory: string,
  commit = COMMIT_A,
  invocationId = INVOCATION_A,
): NetlifyCommand {
  return buildLiveProxyDeployCommand({
    attemptTitle: liveProxyAttemptTitle(commit, invocationId),
    materializationRoot,
    publishDirectory,
    repositoryRoot: releaseRoot,
  });
}

function sha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function providerFileInventory(artifactDirectory: string, deployId: string) {
  return [
    ...LIVE_PROXY_ARTIFACT_FILES.filter((path) => path !== "_headers").map((path) => {
      const bytes = readFileSync(resolve(artifactDirectory, path));
      return {
        deploy_id: deployId,
        id: `/${path}`,
        mime_type: "text/html",
        path: `/${path}`,
        sha: createHash("sha1").update(bytes).digest("hex"),
        site_id: LIVE_PROXY_MEMBER_SITE_ID,
        size: bytes.byteLength,
      };
    }),
    {
      deploy_id: deployId,
      id: "/netlify.toml",
      mime_type: "application/toml",
      path: "/netlify.toml",
      sha: createHash("sha1").update(EXPECTED_CONFIG_BYTES).digest("hex"),
      site_id: LIVE_PROXY_MEMBER_SITE_ID,
      size: EXPECTED_CONFIG_BYTES.byteLength,
    },
  ];
}

type ProviderFixtureOptions = Readonly<{
  artifactDirectory: string;
  candidateVisible?: boolean;
  currentDeployId?: string | null;
  deployContext?: "deploy-preview" | "production";
  deployId?: string;
  environment?: readonly unknown[];
  functions?: readonly unknown[];
  headers?: Readonly<Record<string, string>>;
  identity?: unknown;
  title: string;
}>;

function providerFixture(options: ProviderFixtureOptions) {
  const deployId = options.deployId ?? DEPLOY_ID;
  const initialCurrentDeployId = options.currentDeployId ?? null;
  const state = {
    candidateVisible: options.candidateVisible ?? true,
    currentDeployId: initialCurrentDeployId,
    deployContext:
      options.deployContext ??
      (initialCurrentDeployId === null ? ("deploy-preview" as const) : ("production" as const)),
    environment: options.environment ?? [],
    functions: options.functions ?? [],
    headers: options.headers ?? EXPECTED_HEADERS,
    identity: options.identity ?? { status: 404 },
  };
  const atomicOrigin = `https://${deployId}--${new URL(LIVE_PROXY_MEMBER_ORIGIN).hostname}`;
  const rawDeploy = () => ({
    available_functions: [],
    context: state.deployContext,
    deploy_ssl_url: atomicOrigin,
    function_schedules: [],
    id: deployId,
    site_id: LIVE_PROXY_MEMBER_SITE_ID,
    ssl_url: LIVE_PROXY_MEMBER_ORIGIN,
    state: "ready",
    title: options.title,
  });
  const bodies = {
    index: readFileSync(resolve(options.artifactDirectory, "index.html")),
    notFound: readFileSync(resolve(options.artifactDirectory, "404.html")),
    status: readFileSync(resolve(options.artifactDirectory, "status.json")),
  };
  const calls = {
    getEnvVars: vi.fn(async (_input: { accountId: string; siteId: string }) => state.environment),
    getSite: vi.fn(async (_input: { siteId: string }) => ({
      account_slug: "de0la0cruz",
      functions_region: "us-east-2",
      id: LIVE_PROXY_MEMBER_SITE_ID,
      name: "agng-preview-member",
      published_deploy:
        state.currentDeployId === null ? null : { id: state.currentDeployId, state: "ready" },
      ssl_url: LIVE_PROXY_MEMBER_ORIGIN,
    })),
    getSiteDeploy: vi.fn(async (_input: { deployId: string; siteId: string }) => rawDeploy()),
    listSiteDeploys: vi.fn(async (_input: { per_page: number; siteId: string }) =>
      state.candidateVisible ? [rawDeploy()] : [],
    ),
    listSiteFiles: vi.fn(async (_input: { siteId: string }) =>
      providerFileInventory(options.artifactDirectory, deployId),
    ),
    readEdgeFunctions: vi.fn(async (_input: { deployId: string; maximumBytes: number }) => ({
      body: [],
      status: 200,
    })),
    readIdentitySettings: vi.fn(
      async (_input: { maximumBytes: number; origin: string }) => state.identity,
    ),
    readLiveProxyHttp: vi.fn(async ({ url }: { maximumBytes: number; url: string }) => {
      const path = new URL(url).pathname;
      const response =
        path === "/"
          ? { body: bodies.index, status: 200 }
          : path === "/status.json"
            ? { body: bodies.status, status: 200 }
            : path === "/404.html"
              ? { body: bodies.notFound, status: 200 }
              : { body: bodies.notFound, status: 404 };
      return {
        bytes: response.body.byteLength,
        contentType: null,
        headers: state.headers,
        redirected: false,
        sha256: sha256(response.body),
        status: response.status,
        url,
      };
    }),
    restoreSiteDeploy: vi.fn(
      async ({ deployId: restoredDeployId }: { deployId: string; siteId: string }) => {
        state.currentDeployId = restoredDeployId;
        return rawDeploy();
      },
    ),
    searchSiteFunctions: vi.fn(async (_input: { siteId: string }) =>
      state.functions.length === 0 ? {} : { functions: state.functions },
    ),
    waitForDeployVisibility: vi.fn(async (_milliseconds: number) => undefined),
  };
  const provider: SafeBaselineProviderApi = calls;
  return { atomicOrigin, calls, deployId, provider, rawDeploy, state };
}

function writePreuploadEvidence(input: {
  artifactEvidenceSha256: string;
  deployId: string;
  invocation: NetlifyGuardInvocation;
  repositoryRoot: string;
}): void {
  const { artifactEvidenceSha256, deployId, invocation, repositoryRoot } = input;
  const directory = resolve(
    repositoryRoot,
    FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
    "member",
    LIVE_PROXY_MEMBER_SITE_ID,
    deployId,
  );
  privateDirectory(directory);
  const path = resolve(directory, `${invocation.commit}.preupload.json`);
  writeFileSync(
    path,
    `${JSON.stringify({
      commit: invocation.commit,
      deployMode: NETLIFY_LIVE_PROXY_DEPLOY_MODE,
      guardInvocationId: invocation.invocationId,
      payload: {
        artifactEvidenceSha256,
        providerAuthority: {
          blobs: [],
          databaseMigrations: [],
          edgeFunctions: [],
          forms: [],
          functions: [],
          identity: [],
          redirects: [],
          schedules: [],
          secrets: [],
        },
      },
      providerDeployId: deployId,
      schemaVersion: LIVE_PROXY_PREUPLOAD_EVIDENCE_SCHEMA,
      siteId: LIVE_PROXY_MEMBER_SITE_ID,
      unitId: "member",
    })}\n`,
    { mode: 0o600 },
  );
  chmodSync(path, 0o600);
}

function closurePath(repository: string, commit: string, invocationId: string): string {
  return resolve(
    repository,
    "apps/cloud-web/netlify/safe-release.local",
    LIVE_PROXY_ATTEMPT_DIRECTORY,
    LIVE_PROXY_MEMBER_SITE_ID,
    commit,
    invocationId,
    "provider-attempt-closed.json",
  );
}

function runClaimContender(input: Record<string, unknown>): Promise<{
  code: number | null;
  stderr: string;
  stdout: string;
}> {
  const moduleUrl = pathToFileURL(
    resolve(repositoryRoot, "apps/cloud-web/scripts/netlify-live-proxy.ts"),
  ).href;
  const source = `
    import { beginLiveProxyProviderAttempt } from ${JSON.stringify(moduleUrl)};
    const input = JSON.parse(process.env.AGNG_LIVE_PROXY_CLAIM_INPUT);
    while (Date.now() < input.startAt) {}
    try {
      const result = beginLiveProxyProviderAttempt(input.attempt);
      process.stdout.write(JSON.stringify({
        ok: true,
        requestedCommit: input.attempt.commit,
        decision: result.decision,
        ownerCommit: result.started.commit,
      }));
    } catch (error) {
      process.stdout.write(JSON.stringify({
        ok: false,
        requestedCommit: input.attempt.commit,
        message: error instanceof Error ? error.message : "unknown",
      }));
    }
  `;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "-e", source],
      {
        cwd: repositoryRoot,
        env: {
          AGNG_LIVE_PROXY_CLAIM_INPUT: JSON.stringify(input),
          NODE_ENV: process.env.NODE_ENV,
          PATH: process.env.PATH,
        },
        shell: false,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.once("error", rejectPromise);
    child.once("close", (code) => resolvePromise({ code, stderr, stdout }));
  });
}

async function beginDeadPriorProviderAttempt(input: {
  artifactEvidenceSha256: string;
  repositoryRoot: string;
}) {
  const child = await runClaimContender({
    attempt: {
      artifactEvidenceSha256: input.artifactEvidenceSha256,
      commit: COMMIT_A,
      invocationId: INVOCATION_A,
      priorDeployId: null,
      repositoryRoot: input.repositoryRoot,
    },
    startAt: Date.now(),
  });
  expect(child).toMatchObject({ code: 0, stderr: "" });
  expect(JSON.parse(child.stdout)).toMatchObject({ decision: "execute", ok: true });
  const begun = beginLiveProxyProviderAttempt({
    artifactEvidenceSha256: input.artifactEvidenceSha256,
    commit: COMMIT_A,
    invocationId: INVOCATION_B,
    priorDeployId: null,
    repositoryRoot: input.repositoryRoot,
  });
  expect(begun.decision).toBe("reconcile");
  markProviderAllocationStarted(begun.invocationDirectory, begun.started);
  return begun;
}

beforeEach(() => {
  mockedExecuteDeploy.mockReset();
});

describe("Netlify unprivileged live-proxy release runner", () => {
  it("builds exact member-only draft and production deploy commands", () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory } = materializedArtifact();
    const attemptTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const production = buildLiveProxyDeployCommand({
      attemptTitle,
      materializationRoot,
      publishDirectory,
      repositoryRoot: releaseRoot,
    });
    const draft = buildLiveProxyDeployCommand({
      attemptTitle,
      materializationRoot,
      production: false,
      publishDirectory,
      repositoryRoot: releaseRoot,
    });

    expect(production).toEqual({
      action: "deploy",
      args: [
        resolve(releaseRoot, "node_modules/netlify-cli/bin/run.js"),
        "deploy",
        "--site",
        LIVE_PROXY_MEMBER_SITE_NAME,
        "--prod",
        "--no-build",
        "--dir",
        publishDirectory,
        "--functions",
        resolve(materializationRoot, ".absent-functions-by-contract"),
        "--json",
        "--message",
        attemptTitle,
      ],
      executable: PINNED_NODE_EXECUTABLE,
      packageDirectory: materializationRoot,
      packageFilter: "@agng/netlify-live-proxy",
      productionOrigin: LIVE_PROXY_MEMBER_ORIGIN,
      repositoryRoot: materializationRoot,
      siteId: LIVE_PROXY_MEMBER_SITE_ID,
      unitId: "member",
    });
    expect(draft.args).toEqual(production.args.filter((argument) => argument !== "--prod"));
    expect(draft.args).toContain("--no-build");
    expect(draft.args).not.toContain("--context");
    expect(draft.args).not.toContain("--prod");
    expect(production.args).not.toContain(LIVE_PROXY_MEMBER_SITE_ID);
    expect(production.siteId).toBe(LIVE_PROXY_MEMBER_SITE_ID);
    expect(createNetlifyChildEnvironment({}, production.siteId).NETLIFY_SITE_ID).toBe(
      LIVE_PROXY_MEMBER_SITE_ID,
    );
  });

  it("pins the site-name CLI workaround to an exact provider UUID rebind before allocation", () => {
    const source = readFileSync(
      resolve(repositoryRoot, "node_modules/netlify-cli/dist/commands/deploy/deploy.js"),
      "utf8",
    );
    const providerRebind = "const exactSiteData = await api.getSite({ siteId: exactSiteId })";
    expect(source).toContain("process.env.AGNG_NETLIFY_DEPLOY_MODE === 'live-proxy-v1'");
    expect(source).toContain("exactSiteId !== '742a0fab-3c8f-4df7-af56-bea812128f1b'");
    expect(source).toContain("siteData.name !== 'agng-preview-member'");
    expect(source).toContain("exactSiteData.name !== 'agng-preview-member'");
    expect(source).toContain("exactSiteData.ssl_url !== 'https://agng-preview-member.netlify.app'");
    expect(source).toContain("siteId = exactSiteId");
    expect(source).not.toContain("site.id = exactSiteId");
    expect(source.indexOf(providerRebind)).toBeGreaterThan(source.indexOf("ensureSiteExists"));
    expect(source.indexOf(providerRebind)).toBeLessThan(
      source.lastIndexOf("results = await prepAndRunDeploy"),
    );
  });

  it("parses only the closed rehearsal/deploy CLI contract", () => {
    const digest = "f".repeat(64);
    expect(
      parseLiveProxyCliArguments([
        "live-proxy-rehearsal",
        "--targets",
        "targets.json",
        "--target-inventory-sha256",
        digest,
      ]),
    ).toEqual({
      action: "live-proxy-rehearsal",
      targetInventorySha256: digest,
      targetsFile: "targets.json",
    });
    expect(
      parseLiveProxyCliArguments([
        "live-proxy-deploy",
        "--targets",
        "targets.json",
        "--target-inventory-sha256",
        digest,
        "--evidence",
        FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
      ]),
    ).toMatchObject({ action: "live-proxy-deploy" });
    expect(() =>
      parseLiveProxyCliArguments([
        "live-proxy-deploy",
        "--targets",
        "targets.json",
        "--target-inventory-sha256",
        digest,
      ]),
    ).toThrow(`requires --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}`);
  });

  it("serializes one site-scoped claim and rejects conflicting durable closure", () => {
    const releaseRoot = releaseRepository();
    const first = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: ARTIFACT_DIGEST,
      commit: COMMIT_A,
      invocationId: INVOCATION_A,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });
    const sameCommit = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: ARTIFACT_DIGEST,
      commit: COMMIT_A,
      invocationId: INVOCATION_B,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });

    expect(first.decision).toBe("execute");
    expect(sameCommit).toMatchObject({
      decision: "reconcile",
      invocationDirectory: first.invocationDirectory,
      started: { invocationId: INVOCATION_A },
    });
    expect(() =>
      beginLiveProxyProviderAttempt({
        artifactEvidenceSha256: ARTIFACT_DIGEST,
        commit: COMMIT_B,
        invocationId: INVOCATION_B,
        priorDeployId: null,
        repositoryRoot: releaseRoot,
      }),
    ).toThrow("different live-proxy commit owns the open site-scoped provider claim");

    const closed = closeLiveProxyProviderAttempt({
      deployId: null,
      invocationDirectory: first.invocationDirectory,
      outcome: "contained",
      started: first.started,
    });
    expect(
      closeLiveProxyProviderAttempt({
        deployId: null,
        invocationDirectory: first.invocationDirectory,
        outcome: "contained",
        started: first.started,
      }),
    ).toEqual(closed);
    expect(() =>
      closeLiveProxyProviderAttempt({
        deployId: DEPLOY_ID,
        invocationDirectory: first.invocationDirectory,
        outcome: "contained",
        started: first.started,
      }),
    ).toThrow("closure conflicts with durable closure");

    const successor = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: ARTIFACT_DIGEST,
      commit: COMMIT_B,
      invocationId: INVOCATION_B,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });
    expect(successor.decision).toBe("execute");
    expect(successor.started.commit).toBe(COMMIT_B);
  });

  it("allows exactly one multiprocess site claim and never reconciles across commits", async () => {
    const releaseRoot = releaseRepository();
    const siteRoot = resolve(
      releaseRoot,
      "apps/cloud-web/netlify/safe-release.local",
      LIVE_PROXY_ATTEMPT_DIRECTORY,
      LIVE_PROXY_MEMBER_SITE_ID,
    );
    privateDirectory(resolve(siteRoot, COMMIT_A));
    privateDirectory(resolve(siteRoot, COMMIT_B));
    const startAt = Date.now() + 1_000;
    const attempts = Array.from({ length: 8 }, (_, index) => {
      const commit = index % 2 === 0 ? COMMIT_A : COMMIT_B;
      const invocationId = `00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`;
      return runClaimContender({
        attempt: {
          artifactEvidenceSha256: ARTIFACT_DIGEST,
          commit,
          invocationId,
          priorDeployId: null,
          repositoryRoot: releaseRoot,
        },
        startAt,
      });
    });
    const processes = await Promise.all(attempts);
    expect(processes.every(({ code, stderr }) => code === 0 && stderr === "")).toBe(true);
    const results = processes.map(({ stdout }) => JSON.parse(stdout) as Record<string, unknown>);
    const executions = results.filter(({ ok, decision }) => ok === true && decision === "execute");
    expect(executions).toHaveLength(1);
    const winningCommit = executions[0]!.ownerCommit;
    for (const result of results) {
      if (result.requestedCommit === winningCommit) {
        expect(result.ok).toBe(true);
        expect(["execute", "reconcile"]).toContain(result.decision);
        expect(result.ownerCommit).toBe(winningCommit);
      } else {
        expect(result.ok).toBe(false);
        expect([
          "A different live-proxy commit owns the open site-scoped provider claim.",
          "A different live-proxy commit won the site-scoped provider claim.",
        ]).toContain(result.message);
      }
    }
    expect(existsSync(resolve(siteRoot, LIVE_PROXY_ATTEMPT_CLAIM_FILENAME))).toBe(true);
  }, 20_000);

  it("proves and contains a dead prior-commit draft before rotating its site claim", async () => {
    const releaseRoot = releaseRepository();
    const oldArtifact = materializedArtifact(COMMIT_A);
    const currentArtifact = materializedArtifact(COMMIT_B);
    const oldArtifactEvidenceSha256 = oldArtifact.materialized.evidence.evidenceSha256;
    const oldTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: oldArtifact.publishDirectory,
      deployContext: "deploy-preview",
      headers: NETLIFY_NORMALIZED_HEADERS,
      title: oldTitle,
    });
    const child = await runClaimContender({
      attempt: {
        artifactEvidenceSha256: oldArtifactEvidenceSha256,
        commit: COMMIT_A,
        invocationId: INVOCATION_A,
        priorDeployId: null,
        repositoryRoot: releaseRoot,
      },
      startAt: Date.now(),
    });
    expect(child).toMatchObject({ code: 0, stderr: "" });
    expect(JSON.parse(child.stdout)).toMatchObject({ decision: "execute", ok: true });
    const begun = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: oldArtifactEvidenceSha256,
      commit: COMMIT_A,
      invocationId: INVOCATION_B,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });
    expect(begun.decision).toBe("reconcile");
    markProviderAllocationStarted(begun.invocationDirectory, begun.started);

    await expect(
      reconcilePriorLiveProxyProviderAttempt({
        artifactDirectory: currentArtifact.publishDirectory,
        currentCommit: COMMIT_B,
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).resolves.toMatchObject({
      commit: COMMIT_A,
      deployId: DEPLOY_ID,
      outcome: "contained",
    });
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(true);

    const successor = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: currentArtifact.materialized.evidence.evidenceSha256,
      commit: COMMIT_B,
      invocationId: INVOCATION_B,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });
    expect(successor.decision).toBe("execute");
  });

  it("accepts an exact dead prior-commit candidate that is already current without redeploying", async () => {
    const releaseRoot = releaseRepository();
    const oldArtifact = materializedArtifact(COMMIT_A);
    const currentArtifact = materializedArtifact(COMMIT_B);
    const oldArtifactEvidenceSha256 = oldArtifact.materialized.evidence.evidenceSha256;
    const oldTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: oldArtifact.publishDirectory,
      currentDeployId: DEPLOY_ID,
      deployContext: "deploy-preview",
      headers: NETLIFY_NORMALIZED_HEADERS,
      title: oldTitle,
    });
    await beginDeadPriorProviderAttempt({
      artifactEvidenceSha256: oldArtifactEvidenceSha256,
      repositoryRoot: releaseRoot,
    });

    const completed = await executeLiveProxyDeploy({
      artifactDirectory: currentArtifact.publishDirectory,
      artifactEvidenceSha256: currentArtifact.materialized.evidence.evidenceSha256,
      command: deployCommand(
        releaseRoot,
        currentArtifact.materializationRoot,
        currentArtifact.publishDirectory,
        COMMIT_B,
        INVOCATION_B,
      ),
      invocation: invocation(
        COMMIT_B,
        INVOCATION_B,
        currentArtifact.materialized.evidence.evidenceSha256,
      ),
      provider: fixture.provider,
      repositoryRoot: releaseRoot,
    });

    expect(completed).toMatchObject({
      closure: {
        commit: COMMIT_A,
        deployId: DEPLOY_ID,
        outcome: "accepted",
      },
      result: null,
    });
    expect(fixture.calls.listSiteFiles).toHaveBeenCalledTimes(2);
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(true);
    expect(existsSync(closurePath(releaseRoot, COMMIT_B, INVOCATION_B))).toBe(false);
  });

  it("leaves a current prior-commit candidate open when its two full proofs drift", async () => {
    const releaseRoot = releaseRepository();
    const oldArtifact = materializedArtifact(COMMIT_A);
    const currentArtifact = materializedArtifact(COMMIT_B);
    const oldArtifactEvidenceSha256 = oldArtifact.materialized.evidence.evidenceSha256;
    const oldTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: oldArtifact.publishDirectory,
      currentDeployId: DEPLOY_ID,
      deployContext: "deploy-preview",
      title: oldTitle,
    });
    let inventoryRead = 0;
    fixture.provider.listSiteFiles = vi.fn(async () => {
      const files = providerFileInventory(oldArtifact.publishDirectory, DEPLOY_ID);
      inventoryRead += 1;
      return inventoryRead === 1
        ? files
        : files.map((file, index) =>
            index === 0 ? { ...file, mime_type: "application/octet-stream" } : file,
          );
    });
    await beginDeadPriorProviderAttempt({
      artifactEvidenceSha256: oldArtifactEvidenceSha256,
      repositoryRoot: releaseRoot,
    });

    await expect(
      reconcilePriorLiveProxyProviderAttempt({
        artifactDirectory: currentArtifact.publishDirectory,
        currentCommit: COMMIT_B,
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("Prior live-proxy provider evidence changed before accepted closure");
    expect(fixture.calls.listSiteFiles).toHaveBeenCalledTimes(2);
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(false);
  });

  it("converges concurrent read-only reconcilers on one exact accepted closure", async () => {
    const releaseRoot = releaseRepository();
    const oldArtifact = materializedArtifact(COMMIT_A);
    const currentArtifact = materializedArtifact(COMMIT_B);
    const oldArtifactEvidenceSha256 = oldArtifact.materialized.evidence.evidenceSha256;
    const oldTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: oldArtifact.publishDirectory,
      currentDeployId: DEPLOY_ID,
      deployContext: "deploy-preview",
      title: oldTitle,
    });
    await beginDeadPriorProviderAttempt({
      artifactEvidenceSha256: oldArtifactEvidenceSha256,
      repositoryRoot: releaseRoot,
    });

    const reconciliations = await Promise.all(
      Array.from({ length: 4 }, () =>
        reconcilePriorLiveProxyProviderAttempt({
          artifactDirectory: currentArtifact.publishDirectory,
          currentCommit: COMMIT_B,
          provider: fixture.provider,
          repositoryRoot: releaseRoot,
        }),
      ),
    );
    expect(reconciliations).toHaveLength(4);
    expect(new Set(reconciliations.map((closure) => closure?.journalSha256)).size).toBe(1);
    expect(reconciliations.every((closure) => closure?.outcome === "accepted")).toBe(true);
    expect(fixture.calls.listSiteFiles).toHaveBeenCalledTimes(8);
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(true);
  });

  it("refuses to contain a prior-null claim when the provider reports production context", async () => {
    const releaseRoot = releaseRepository();
    const oldArtifact = materializedArtifact(COMMIT_A);
    const currentArtifact = materializedArtifact(COMMIT_B);
    const oldArtifactEvidenceSha256 = oldArtifact.materialized.evidence.evidenceSha256;
    const oldTitle = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: oldArtifact.publishDirectory,
      deployContext: "production",
      title: oldTitle,
    });
    const child = await runClaimContender({
      attempt: {
        artifactEvidenceSha256: oldArtifactEvidenceSha256,
        commit: COMMIT_A,
        invocationId: INVOCATION_A,
        priorDeployId: null,
        repositoryRoot: releaseRoot,
      },
      startAt: Date.now(),
    });
    expect(child).toMatchObject({ code: 0, stderr: "" });
    const begun = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: oldArtifactEvidenceSha256,
      commit: COMMIT_A,
      invocationId: INVOCATION_B,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });
    markProviderAllocationStarted(begun.invocationDirectory, begun.started);

    await expect(
      reconcilePriorLiveProxyProviderAttempt({
        artifactDirectory: currentArtifact.publishDirectory,
        currentCommit: COMMIT_B,
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("recovery deploy is not an exact noncurrent ready candidate");
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(false);
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
  });

  it("accepts exact empty preallocation and rejects environment, Identity, or history authority", async () => {
    const { publishDirectory } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const clean = providerFixture({ artifactDirectory: publishDirectory, title });
    await expect(readLiveProxyPreallocation(clean.provider)).resolves.toMatchObject({
      currentDeployId: null,
      historicalDisposition: "absent",
    });

    const wrongName = providerFixture({ artifactDirectory: publishDirectory, title });
    wrongName.provider.getSite = vi.fn(async () => ({
      account_slug: "de0la0cruz",
      functions_region: "us-east-2",
      id: LIVE_PROXY_MEMBER_SITE_ID,
      name: "agng-preview-member-lookalike",
      published_deploy: null,
      ssl_url: LIVE_PROXY_MEMBER_ORIGIN,
    }));
    await expect(readLiveProxyPreallocation(wrongName.provider)).rejects.toThrow(
      "member site identity is invalid",
    );

    const environment = providerFixture({
      artifactDirectory: publishDirectory,
      environment: [
        {
          is_secret: true,
          key: "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
          scopes: ["runtime"],
          values: [{ context: "production", value: "must-not-be-read" }],
        },
      ],
      title,
    });
    await expect(readLiveProxyPreallocation(environment.provider)).rejects.toThrow(
      "environment is not exactly empty",
    );

    const identity = providerFixture({
      artifactDirectory: publishDirectory,
      identity: {
        body: { autoconfirm: false, disable_signup: true, external: {} },
        status: 200,
      },
      title,
    });
    await expect(readLiveProxyPreallocation(identity.provider)).rejects.toThrow(
      "Identity is not bodyless-404 unavailable",
    );

    const history = providerFixture({ artifactDirectory: publishDirectory, title });
    history.provider.listSiteDeploys = vi.fn(async () => [
      {
        ...history.rawDeploy(),
        id: LIVE_PROXY_HISTORICAL_FAILED_DEPLOY_ID,
        state: "ready",
      },
    ]);
    await expect(readLiveProxyPreallocation(history.provider)).rejects.toThrow(
      "Historical failed member deploy is not terminal and noncurrent",
    );
  });

  it("binds exact mocked Edge, files, HTTP status, environment, and Identity evidence", async () => {
    const { publishDirectory, materialized } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      currentDeployId: DEPLOY_ID,
      title,
    });
    const evidence = await readLiveProxyProviderEvidence({
      artifactDirectory: publishDirectory,
      artifactEvidenceSha256: materialized.evidence.evidenceSha256,
      commit: COMMIT_A,
      deployId: DEPLOY_ID,
      expectedDeployContext: "production",
      provider: fixture.provider,
      title,
    });

    expect(evidence).toMatchObject({
      artifactEvidenceSha256: materialized.evidence.evidenceSha256,
      commit: COMMIT_A,
      deployId: DEPLOY_ID,
      siteId: LIVE_PROXY_MEMBER_SITE_ID,
      state: "LIVE_PROXY_UNPRIVILEGED",
      title,
    });
    for (const [key, value] of Object.entries(evidence).filter(([key]) => key.endsWith("Sha256"))) {
      expect(value, key).toMatch(/^[0-9a-f]{64}$/u);
    }
    expect(fixture.calls.readLiveProxyHttp).toHaveBeenCalledTimes(16);

    const normalizedHeaders = providerFixture({
      artifactDirectory: publishDirectory,
      currentDeployId: DEPLOY_ID,
      headers: NETLIFY_NORMALIZED_HEADERS,
      title,
    });
    await expect(
      readLiveProxyProviderEvidence({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        commit: COMMIT_A,
        deployId: DEPLOY_ID,
        expectedDeployContext: "production",
        provider: normalizedHeaders.provider,
        title,
      }),
    ).resolves.toMatchObject({ deployId: DEPLOY_ID });

    for (const headers of [
      { ...NETLIFY_NORMALIZED_HEADERS, "cache-control": "no-store,max-age=0" },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "cache-control": "private,no-store,no-store,max-age=0",
      },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "strict-transport-security": "max-age=31536000; includeSubDomains; unsafe",
      },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload; preload",
      },
      { ...NETLIFY_NORMALIZED_HEADERS, "x-robots-tag": "noindex, nofollow, index" },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "x-robots-tag": "noindex, nofollow, noarchive, nofollow",
      },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "x-robots-tag": "noindex, nofollow, noarchive, noindex, noindex",
      },
      {
        ...NETLIFY_NORMALIZED_HEADERS,
        "content-security-policy": `${EXPECTED_HEADERS["content-security-policy"]};`,
      },
    ]) {
      const weakened = providerFixture({
        artifactDirectory: publishDirectory,
        currentDeployId: DEPLOY_ID,
        headers,
        title,
      });
      await expect(
        readLiveProxyProviderEvidence({
          artifactDirectory: publishDirectory,
          artifactEvidenceSha256: materialized.evidence.evidenceSha256,
          commit: COMMIT_A,
          deployId: DEPLOY_ID,
          expectedDeployContext: "production",
          provider: weakened.provider,
          title,
        }),
      ).rejects.toThrow("HTTP evidence does not match the exact static contract");
    }

    const badEdge = providerFixture({
      artifactDirectory: publishDirectory,
      currentDeployId: DEPLOY_ID,
      title,
    });
    badEdge.provider.readEdgeFunctions = vi.fn(async () => ({ body: [], status: 404 }));
    await expect(
      readLiveProxyProviderEvidence({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        commit: COMMIT_A,
        deployId: DEPLOY_ID,
        expectedDeployContext: "production",
        provider: badEdge.provider,
        title,
      }),
    ).rejects.toThrow("provider-response-netlify-edge-functions-invalid");

    const badStatus = providerFixture({
      artifactDirectory: publishDirectory,
      currentDeployId: DEPLOY_ID,
      title,
    });
    badStatus.provider.readLiveProxyHttp = vi.fn(async ({ url }) => ({
      bytes: 0,
      contentType: null,
      headers: EXPECTED_HEADERS,
      redirected: false,
      sha256: sha256(""),
      status: 200,
      url,
    }));
    await expect(
      readLiveProxyProviderEvidence({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        commit: COMMIT_A,
        deployId: DEPLOY_ID,
        expectedDeployContext: "production",
        provider: badStatus.provider,
        title,
      }),
    ).rejects.toThrow("HTTP evidence does not match the exact static contract");

    const extraFile = providerFixture({
      artifactDirectory: publishDirectory,
      currentDeployId: DEPLOY_ID,
      title,
    });
    extraFile.provider.listSiteFiles = vi.fn(async () => [
      ...providerFileInventory(publishDirectory, DEPLOY_ID),
      {
        deploy_id: DEPLOY_ID,
        id: "/authority.js",
        mime_type: "application/javascript",
        path: "/authority.js",
        sha: "f".repeat(40),
        site_id: LIVE_PROXY_MEMBER_SITE_ID,
        size: 1,
      },
    ]);
    await expect(
      readLiveProxyProviderEvidence({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        commit: COMMIT_A,
        deployId: DEPLOY_ID,
        expectedDeployContext: "production",
        provider: extraFile.provider,
        title,
      }),
    ).rejects.toThrow("site file inventory is not exact");

    for (const relationship of [
      { deploy_id: PRIOR_DEPLOY_ID },
      { site_id: "299e2911-0de3-48d5-a84a-52893306e8b7" },
    ]) {
      const mismatchedFileRelationship = providerFixture({
        artifactDirectory: publishDirectory,
        currentDeployId: DEPLOY_ID,
        title,
      });
      mismatchedFileRelationship.provider.listSiteFiles = vi.fn(async () =>
        providerFileInventory(publishDirectory, DEPLOY_ID).map((file) => ({
          ...file,
          ...relationship,
        })),
      );
      await expect(
        readLiveProxyProviderEvidence({
          artifactDirectory: publishDirectory,
          artifactEvidenceSha256: materialized.evidence.evidenceSha256,
          commit: COMMIT_A,
          deployId: DEPLOY_ID,
          expectedDeployContext: "production",
          provider: mismatchedFileRelationship.provider,
          title,
        }),
      ).rejects.toThrow("site file inventory is not exact");
    }
  });

  it("requires a unique accepted durable rollback binding for an existing current deploy", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      currentDeployId: PRIOR_DEPLOY_ID,
      title,
    });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
        invocation: invocation(COMMIT_A, INVOCATION_A, materialized.evidence.evidenceSha256),
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("Current member deploy has no durable accepted live-proxy binding");
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
  });

  it("keeps an active-owner no-candidate reconciliation open and read-only", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      title,
    });
    const begun = beginLiveProxyProviderAttempt({
      artifactEvidenceSha256: materialized.evidence.evidenceSha256,
      commit: COMMIT_A,
      invocationId: INVOCATION_A,
      priorDeployId: null,
      repositoryRoot: releaseRoot,
    });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
        invocation: invocation(COMMIT_A, INVOCATION_A, materialized.evidence.evidenceSha256),
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("provider-attempt owner is still open");
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(existsSync(resolve(begun.invocationDirectory, "provider-attempt-closed.json"))).toBe(
      false,
    );
  });

  it("keeps a no-deploy-id ready candidate open after a lost draft response", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      title,
    });
    mockedExecuteDeploy.mockImplementationOnce(async () => {
      fixture.state.candidateVisible = true;
      throw new Error("simulated lost draft response");
    });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
        invocation: invocation(COMMIT_A, INVOCATION_A, materialized.evidence.evidenceSha256),
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("simulated lost draft response");
    expect(fixture.calls.restoreSiteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(false);
  });

  it("proves a first draft atomically, promotes it, and closes only after full current proof", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const artifactEvidenceSha256 = materialized.evidence.evidenceSha256;
    const guardInvocation = invocation(COMMIT_A, INVOCATION_A, artifactEvidenceSha256);
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      title,
    });
    const result: SafeDeployResult = {
      deployId: DEPLOY_ID,
      deployUrl: fixture.atomicOrigin,
      productionOrigin: LIVE_PROXY_MEMBER_ORIGIN,
      siteId: LIVE_PROXY_MEMBER_SITE_ID,
      unitId: "member",
    };
    mockedExecuteDeploy.mockImplementationOnce(async (command, candidateInvocation) => {
      expect(command.args).not.toContain("--prod");
      expect(command.args).toContain("--no-build");
      expect(command.siteId).toBe(LIVE_PROXY_MEMBER_SITE_ID);
      fixture.state.candidateVisible = true;
      writePreuploadEvidence({
        artifactEvidenceSha256,
        deployId: DEPLOY_ID,
        invocation: candidateInvocation,
        repositoryRoot: releaseRoot,
      });
      return result;
    });

    const completed = await executeLiveProxyDeploy({
      artifactDirectory: publishDirectory,
      artifactEvidenceSha256,
      command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
      invocation: guardInvocation,
      provider: fixture.provider,
      repositoryRoot: releaseRoot,
    });

    expect(completed.result).toEqual(result);
    expect(completed.closure).toMatchObject({
      deployId: DEPLOY_ID,
      outcome: "accepted",
      priorDeployId: null,
      state: "provider_attempt_closed",
    });
    expect(fixture.state.currentDeployId).toBe(DEPLOY_ID);
    expect(fixture.calls.restoreSiteDeploy).toHaveBeenCalledTimes(1);
    expect(mockedExecuteDeploy).toHaveBeenCalledTimes(1);
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(true);
  });

  it("does not falsely close contained after promotion when full current proof fails", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const artifactEvidenceSha256 = materialized.evidence.evidenceSha256;
    const guardInvocation = invocation(COMMIT_A, INVOCATION_A, artifactEvidenceSha256);
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      functions: [{ n: "unexpected-function" }],
      title,
    });
    mockedExecuteDeploy.mockImplementationOnce(async (_command, candidateInvocation) => {
      fixture.state.candidateVisible = true;
      writePreuploadEvidence({
        artifactEvidenceSha256,
        deployId: DEPLOY_ID,
        invocation: candidateInvocation,
        repositoryRoot: releaseRoot,
      });
      return {
        deployId: DEPLOY_ID,
        deployUrl: fixture.atomicOrigin,
        productionOrigin: LIVE_PROXY_MEMBER_ORIGIN,
        siteId: LIVE_PROXY_MEMBER_SITE_ID,
        unitId: "member",
      };
    });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256,
        command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
        invocation: guardInvocation,
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow("current Function inventory is not empty");
    expect(fixture.state.currentDeployId).toBe(DEPLOY_ID);
    expect(fixture.calls.restoreSiteDeploy).toHaveBeenCalledTimes(1);
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(false);
  });

  it("rejects valid-but-wrong commit identity before any provider read", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact(COMMIT_A);
    const title = liveProxyAttemptTitle(COMMIT_B, INVOCATION_A);
    const fixture = providerFixture({ artifactDirectory: publishDirectory, title });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        command: deployCommand(
          releaseRoot,
          materializationRoot,
          publishDirectory,
          COMMIT_B,
          INVOCATION_A,
        ),
        invocation: invocation(COMMIT_B, INVOCATION_A, materialized.evidence.evidenceSha256),
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(fixture.calls.getEnvVars).not.toHaveBeenCalled();
    expect(fixture.calls.getSite).not.toHaveBeenCalled();
  });

  it("detects artifact mutation between preallocation and the literal upload boundary", async () => {
    const releaseRoot = releaseRepository();
    const { materializationRoot, publishDirectory, materialized } = materializedArtifact();
    const title = liveProxyAttemptTitle(COMMIT_A, INVOCATION_A);
    const fixture = providerFixture({
      artifactDirectory: publishDirectory,
      candidateVisible: false,
      title,
    });
    fixture.provider.getEnvVars = vi.fn(async () => {
      const indexPath = resolve(publishDirectory, "index.html");
      writeFileSync(indexPath, Buffer.concat([readFileSync(indexPath), Buffer.from(" ")]));
      chmodSync(indexPath, 0o600);
      return [];
    });

    await expect(
      executeLiveProxyDeploy({
        artifactDirectory: publishDirectory,
        artifactEvidenceSha256: materialized.evidence.evidenceSha256,
        command: deployCommand(releaseRoot, materializationRoot, publishDirectory),
        invocation: invocation(COMMIT_A, INVOCATION_A, materialized.evidence.evidenceSha256),
        provider: fixture.provider,
        repositoryRoot: releaseRoot,
      }),
    ).rejects.toThrow();
    expect(mockedExecuteDeploy).not.toHaveBeenCalled();
    expect(existsSync(closurePath(releaseRoot, COMMIT_A, INVOCATION_A))).toBe(true);
  });
});
