import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

// The guarded launcher is a dependency-free ESM security boundary. Its public
// test seams contain no provider or credential access and importing it does not
// execute the launcher entry point.
import {
  calculatePhysicalDependencyTreeSha256,
  calculatePhysicalDependencyForestSha256,
  calculateStrictPhysicalDependencyTreeSha256,
  assertCorepackHomeTopology,
  assertMinimalChildBin,
  assertToolchainIntegrity,
  createFreshChildHome,
  createRunnerChildEnvironment,
  createStreamingSecretRedactor,
  assertExactDeployEvidenceTopology,
  assertRejectedDeployReceiptActionAllowed,
  assertRejectedDeployReceiptTopology,
  allowedIgnoredStatusEntries,
  buildLiveRemoteGitArguments,
  buildGitSubprocessEnvironment,
  calculatePhysicalRegularFileSha256,
  EXPECTED_COREPACK_TREE_SHA256,
  EXPECTED_DEPENDENCY_FOREST_SHA256,
  EXPECTED_NETLIFY_CLI_DEPLOY_COMMAND_SHA256,
  EXPECTED_NODE_EXECUTABLE_SHA256,
  EXPECTED_PATCH_SHA256,
  EXPECTED_PNPM_TREE_SHA256,
  EXPECTED_LOCAL_GIT_CONFIG,
  EXPECTED_NETLIFY_FUNCTIONS_REGION,
  EXPECTED_RELEASE_ROOT,
  CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
  CORRECTED_DEPLOY_ATTEMPT_SCHEMA,
  REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
  REJECTED_DEPLOY_RECEIPT_SCHEMA,
  hasExpectedNetlifyFunctionsRegion,
  matchesExpectedLocalGitConfiguration,
  parseGuardedInvocation,
  removeFreshChildHome,
  REQUIRED_LAUNCH_ENVIRONMENT,
  SITE_CONTRACT,
  TARGET_INVENTORY_SHA256,
  SAFE_BASELINE_CONFIRMATIONS,
  validateProviderContract,
} from "../scripts/netlify-guarded-launcher.mjs";

const REPOSITORY_ROOT = resolve(import.meta.dirname, "../../..");
const runPhysicalContract =
  process.platform === "darwin" &&
  process.getuid?.() === 501 &&
  [
    "/private/tmp/agng-runtime/bin/node",
    "/private/tmp/agng-runtime/lib/node_modules/corepack",
    "/private/tmp/agng-corepack/v1/pnpm/11.13.0",
  ].every((path) => existsSync(path));

const WORKSPACE_PROJECTS = {
  ".": { name: "ag-ng-corpus-architect", version: "0.1.0" },
  "apps/cloud-bridge": { name: "@agng/cloud-bridge", version: "0.1.0" },
  "apps/cloud-web": { name: "@agng/cloud-web", version: "0.1.0" },
  "apps/cloud-web/netlify/sites/deletion-storage": {
    name: "@agng/netlify-deletion-storage-site",
    version: "0.0.0",
  },
  "apps/cloud-web/netlify/sites/device": {
    name: "@agng/netlify-device-site",
    version: "0.0.0",
  },
  "apps/cloud-web/netlify/sites/member": {
    name: "@agng/netlify-member-site",
    version: "0.0.0",
  },
  "apps/cloud-web/netlify/sites/retention": {
    name: "@agng/netlify-retention-site",
    version: "0.0.0",
  },
  "apps/web": { name: "@agng/web", version: "0.1.0" },
  "apps/worker": { name: "@agng/worker", version: "0.1.0" },
  "packages/ai": { name: "@agng/ai", version: "0.1.0" },
  "packages/cloud-contracts": { name: "@agng/cloud-contracts", version: "0.1.0" },
  "packages/cloud-db": { name: "@agng/cloud-db", version: "0.1.0" },
  "packages/db": { name: "@agng/db", version: "0.1.0" },
  "packages/document-processing": {
    name: "@agng/document-processing",
    version: "0.1.0",
  },
  "packages/dropbox": { name: "@agng/dropbox", version: "0.1.0" },
  "packages/regex-ontology": { name: "@agng/regex-ontology", version: "0.1.0" },
  "packages/retrieval": { name: "@agng/retrieval", version: "0.1.0" },
  "packages/shared": { name: "@agng/shared", version: "0.1.0" },
} as const;

function workspaceState(repositoryRoot: string, timestamp: number) {
  return {
    lastValidatedTimestamp: timestamp,
    projects: Object.fromEntries(
      Object.entries(WORKSPACE_PROJECTS).map(([relativeProject, identity]) => [
        relativeProject === "." ? repositoryRoot : resolve(repositoryRoot, relativeProject),
        identity,
      ]),
    ),
    pnpmfiles: [],
    settings: {
      enableGlobalVirtualStore: false,
      allowBuilds: {
        "@parcel/watcher": false,
        esbuild: true,
        "msgpackr-extract": false,
        "netlify-cli": false,
        sharp: true,
        "unix-dgram": false,
        "unrs-resolver": true,
      },
      autoInstallPeers: true,
      catalogs: {},
      dedupeDirectDeps: false,
      dedupeInjectedDeps: true,
      dedupePeerDependents: true,
      dedupePeers: false,
      dev: true,
      excludeLinksFromLockfile: false,
      hoistPattern: ["*"],
      hoistWorkspacePackages: true,
      injectWorkspacePackages: false,
      linkWorkspacePackages: false,
      minimumReleaseAge: 1440,
      minimumReleaseAgeExclude: ["tsx@4.23.1"],
      minimumReleaseAgeIgnoreMissingTime: true,
      nodeLinker: "isolated",
      optional: true,
      patchedDependencies: {
        "@netlify/build@35.15.0": resolve(repositoryRoot, "patches/@netlify+build@35.15.0.patch"),
        "@netlify/zip-it-and-ship-it@14.7.1": resolve(
          repositoryRoot,
          "patches/@netlify__zip-it-and-ship-it@14.7.1.patch",
        ),
        "netlify-cli@26.2.0": resolve(repositoryRoot, "patches/netlify-cli@26.2.0.patch"),
      },
      peersSuffixMaxLength: 1000,
      preferWorkspacePackages: false,
      production: true,
      publicHoistPattern: [],
      workspacePackagePatterns: ["apps/*", "apps/cloud-web/netlify/sites/*", "packages/*"],
    },
    filteredInstall: false,
  };
}

function modulesState(prunedAt: string): Record<string, unknown> {
  return {
    layoutVersion: 5,
    packageManager: "pnpm@11.13.0",
    prunedAt,
    storeDir: "/Users/example-operator/Library/pnpm/store/v11",
    virtualStoreDir: ".pnpm",
  };
}

function canonicalReceiptJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalReceiptJson(entry)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value)
      .sort(([left], [right]) => Buffer.compare(Buffer.from(left), Buffer.from(right)))
      .map(([key, entry]) => `${JSON.stringify(key)}:${canonicalReceiptJson(entry)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function rejectedReceiptFixture(unit: "device" | "member" = "device") {
  const root = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-rejected-receipts-")));
  const releaseId = "a".repeat(64);
  const commit = "b".repeat(40);
  const siteId = SITE_CONTRACT[unit].id;
  const invocationId = "11111111-1111-4111-8111-111111111111";
  const deployId = "e".repeat(24);
  const sealSha256 = "f".repeat(64);
  const invocationDirectory = resolve(root, releaseId, commit, unit, siteId, invocationId);
  const directory = resolve(invocationDirectory, deployId);
  mkdirSync(directory, { mode: 0o700, recursive: true });
  let current = root;
  for (const component of [releaseId, commit, unit, siteId, invocationId, deployId]) {
    current = resolve(current, component);
    chmodSync(current, 0o700);
  }
  const functionNames =
    unit === "member"
      ? ["___netlify-server-handler", "identity", "identity-deletion-command", "member-gateway"]
      : ["device-gateway"];
  const artifactFunctions = functionNames.map((name, index) => ({
    accountId: null,
    branch: null,
    id: String(index + 1).repeat(24),
    name,
    routes: [],
    runtime: "js",
  }));
  const attemptTitle = `AGNG agng-netlify-corrected-deploy-containment-v1 ${commit.match(/.{8}/gu)!.join("-")} ${unit} ${invocationId}`;
  const startedUnsigned = {
    schemaVersion: CORRECTED_DEPLOY_ATTEMPT_SCHEMA,
    state: "provider_attempt_started",
    outcome: null,
    releaseId,
    safeReleaseSealSha256: sealSha256,
    commit,
    unitId: unit,
    siteId,
    invocationId,
    attemptTitle,
    deployId: null,
    priorJournalSha256: null,
  } as const;
  const startedJournal = {
    ...startedUnsigned,
    journalSha256: createHash("sha256").update(canonicalReceiptJson(startedUnsigned)).digest("hex"),
  };
  writeFileSync(
    resolve(invocationDirectory, "provider-attempt-started.json"),
    `${canonicalReceiptJson(startedJournal)}\n`,
    { mode: 0o600 },
  );
  const credentialEnvironmentNames =
    unit === "member"
      ? [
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
        ]
      : [
          "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
          "CLOUD_PORTAL_BUILD_ID",
          "CLOUD_PORTAL_ENVIRONMENT",
          "CLOUD_PORTAL_RUNTIME",
          "CLOUD_SUPABASE_EGRESS_BUCKET",
          "CLOUD_SUPABASE_INGRESS_BUCKET",
          "CLOUD_SUPABASE_PROJECT_URL",
          "CLOUD_SUPABASE_SECRET_KEY",
        ];
  const base = {
    schemaVersion: REJECTED_DEPLOY_RECEIPT_SCHEMA,
    credentialContainment: "required_unverified",
    releaseId,
    commit,
    unitId: unit,
    siteId,
    deployId,
    invocationId,
    attemptTitle,
    safeReleaseSealSha256: sealSha256,
    providerAttemptJournalSha256: startedJournal.journalSha256,
    artifactFunctions,
    artifactFunctionNames: functionNames,
    artifactFunctionsSha256: createHash("sha256")
      .update(canonicalReceiptJson(artifactFunctions))
      .digest("hex"),
    atomicProbePaths: [
      ...(unit === "member" ? ["/"] : []),
      "/404.html",
      ...functionNames.map((name) => `/.netlify/functions/${name}`),
    ],
    credentialEnvironmentNames,
  };
  const createReceipt = (
    state:
      | "baseline_restored_candidate_live"
      | "delete_started"
      | "delete_retried"
      | "deleted_verified",
    deleteAttempt: number,
    priorReceiptSha256: string | null,
  ) => {
    const unsigned = { ...base, state, deleteAttempt, priorReceiptSha256 };
    return {
      ...unsigned,
      receiptSha256: createHash("sha256").update(canonicalReceiptJson(unsigned)).digest("hex"),
    };
  };
  const writeReceipt = (filename: string, receipt: ReturnType<typeof createReceipt>) => {
    writeFileSync(resolve(directory, filename), `${canonicalReceiptJson(receipt)}\n`, {
      mode: 0o600,
    });
    chmodSync(resolve(directory, filename), 0o600);
  };
  const closeAttempt = (outcome: "accepted" | "contained", closedDeployId = deployId) => {
    const { journalSha256: priorJournalSha256, ...startedContract } = startedJournal;
    const unsigned = {
      ...startedContract,
      state: "provider_attempt_closed",
      outcome,
      deployId: closedDeployId,
      priorJournalSha256,
    };
    const closed = {
      ...unsigned,
      journalSha256: createHash("sha256").update(canonicalReceiptJson(unsigned)).digest("hex"),
    };
    writeFileSync(
      resolve(invocationDirectory, "provider-attempt-closed.json"),
      `${canonicalReceiptJson(closed)}\n`,
      { mode: 0o600 },
    );
    return closed;
  };
  return {
    root,
    directory,
    identity: { deployId, invocationId, unit },
    invocationDirectory,
    sealBindings: {
      [releaseId]: { commit, releaseId, sealSha256 },
    },
    createReceipt,
    closeAttempt,
    startedJournal,
    writeReceipt,
  };
}

describe("guarded Netlify launcher", () => {
  it("allowlists provider-free and confirmed safe-baseline actions", () => {
    for (const action of ["live-proxy-rehearsal", "live-proxy-deploy"] as const) {
      expect(parseGuardedInvocation([action])).toEqual({
        action,
        forwardedArguments: [],
      });
      expect(() => parseGuardedInvocation([action, "--extra"])).toThrow(
        "invocation-arguments-not-allowlisted",
      );
    }
    expect(parseGuardedInvocation(["safe-baseline-rehearsal"])).toMatchObject({
      action: "safe-baseline-rehearsal",
      forwardedArguments: [],
    });
    for (const action of ["safe-baseline-deploy", "safe-baseline-successor"]) {
      expect(parseGuardedInvocation([action, ...SAFE_BASELINE_CONFIRMATIONS])).toMatchObject({
        action,
        forwardedArguments: SAFE_BASELINE_CONFIRMATIONS,
      });
      expect(() => parseGuardedInvocation([action])).toThrow(
        "invocation-arguments-not-allowlisted",
      );
    }
    const rejectedBinding = "device=eeeeeeeeeeeeeeeeeeeeeeee@11111111-1111-4111-8111-111111111111";
    expect(
      parseGuardedInvocation([
        "contain-rejected-deploy",
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        rejectedBinding,
      ]),
    ).toEqual({
      action: "contain-rejected-deploy",
      forwardedArguments: [REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG, rejectedBinding],
      rejectedContainment: {
        deployId: "e".repeat(24),
        invocationId: "11111111-1111-4111-8111-111111111111",
        unit: "device",
      },
    });
    for (const invalid of [
      [],
      [REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG],
      [REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG, "device=short@bad"],
      [
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        "unknown=eeeeeeeeeeeeeeeeeeeeeeee@11111111-1111-4111-8111-111111111111",
      ],
      [rejectedBinding, REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG],
    ]) {
      expect(() => parseGuardedInvocation(["contain-rejected-deploy", ...invalid])).toThrow();
    }
    expect(() =>
      parseGuardedInvocation([
        "deploy",
        REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG,
        rejectedBinding,
      ]),
    ).toThrow("invocation-arguments-not-allowlisted");
  });

  it("redacts a token split at every possible chunk boundary", () => {
    const secret = "ABCD";
    for (let boundary = 1; boundary < secret.length; boundary += 1) {
      const output: string[] = [];
      const redactor = createStreamingSecretRedactor((value: string) => output.push(value), secret);
      const source = `prefix-${secret}-suffix`;
      const tokenStart = "prefix-".length;
      redactor.write(source.slice(0, tokenStart + boundary));
      redactor.end(source.slice(tokenStart + boundary));
      expect(output.join("")).toBe("prefix-[REDACTED]-suffix");
      expect(output.join("")).not.toContain(secret);
    }
  });

  it("pins the external target inventory and physical dependency identity", () => {
    expect(TARGET_INVENTORY_SHA256).toMatch(/^[0-9a-f]{64}$/u);
    expect(EXPECTED_DEPENDENCY_FOREST_SHA256).toBe(
      "f8f33ac767fc8641643784a6886ec334a03fb1fce0fdb9b74c622b9d8ef91ab2",
    );
    expect(EXPECTED_PATCH_SHA256).toBe(
      "ee597bbf8a545134764472577e2c122a58d349051b10507b24e59e088834c772",
    );
    expect(EXPECTED_NETLIFY_CLI_DEPLOY_COMMAND_SHA256).toBe(
      "9c0d46759d93d0bc6e316e0be10f081404e972a7b929ea337de50226b4a739d3",
    );
    const workspaceConfiguration = readFileSync(
      resolve(REPOSITORY_ROOT, "pnpm-workspace.yaml"),
      "utf8",
    );
    const lockfile = readFileSync(resolve(REPOSITORY_ROOT, "pnpm-lock.yaml"), "utf8");
    expect(
      lockfile.match(/ee597bbf8a545134764472577e2c122a58d349051b10507b24e59e088834c772/gmu),
    ).toHaveLength(3);
    expect(lockfile).not.toContain(
      "b7a6ba386286a0cb48b65ab42a0293fd1f103f44a1a0a2993224c007caef2ea5",
    );
    expect(workspaceConfiguration.match(/^enableGlobalVirtualStore: false$/gmu)).toHaveLength(1);
    expect(workspaceConfiguration.match(/^enableGlobalVirtualStore:/gmu)).toHaveLength(1);
    expect(EXPECTED_RELEASE_ROOT).toBe("/private/tmp/agng-netlify-release");
    expect(EXPECTED_NETLIFY_FUNCTIONS_REGION).toBe("us-east-2");
    expect(hasExpectedNetlifyFunctionsRegion({ functionsRegion: "us-east-2" })).toBe(true);
    expect(hasExpectedNetlifyFunctionsRegion({ functionsRegion: "eu-central-1" })).toBe(false);
    expect(hasExpectedNetlifyFunctionsRegion({})).toBe(false);
  });

  it("accepts only the documented sanitized outer environment", () => {
    expect(Object.keys(REQUIRED_LAUNCH_ENVIRONMENT).sort()).toEqual([
      "CI",
      "COREPACK_HOME",
      "HOME",
      "LANG",
      "LC_ALL",
      "LOGNAME",
      "NETLIFY_TELEMETRY_DISABLED",
      "NO_COLOR",
      "PATH",
      "SHELL",
      "TERM",
      "TMPDIR",
      "USER",
    ]);
    expect(REQUIRED_LAUNCH_ENVIRONMENT).not.toHaveProperty("NODE_OPTIONS");
    expect(REQUIRED_LAUNCH_ENVIRONMENT).not.toHaveProperty("NODE_PATH");
    expect(REQUIRED_LAUNCH_ENVIRONMENT).not.toHaveProperty("NETLIFY_AUTH_TOKEN");
    expect(REQUIRED_LAUNCH_ENVIRONMENT.HOME).toBe("/private/tmp/agng-netlify-runtime-home");
    expect(REQUIRED_LAUNCH_ENVIRONMENT.PATH).toBe("/usr/bin:/bin");
  });

  it("allows an internal workspace symlink and rejects an external target", () => {
    const fixture = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-launcher-tree-")));
    const project = resolve(fixture, "project");
    const modules = resolve(project, "node_modules");
    const workspace = resolve(project, "packages/example");
    const external = resolve(fixture, "external");
    try {
      mkdirSync(modules, { mode: 0o755, recursive: true });
      mkdirSync(workspace, { mode: 0o755, recursive: true });
      mkdirSync(external, { mode: 0o755, recursive: true });
      writeFileSync(resolve(workspace, "index.js"), "export {};\n", { mode: 0o644 });
      writeFileSync(resolve(external, "index.js"), "export {};\n", { mode: 0o644 });
      chmodSync(project, 0o755);
      chmodSync(modules, 0o755);
      symlinkSync("../packages/example", resolve(modules, "internal"));
      expect(calculatePhysicalDependencyTreeSha256(modules)).toMatch(/^[0-9a-f]{64}$/u);

      symlinkSync("../../external", resolve(modules, "external"));
      expect(() => calculatePhysicalDependencyTreeSha256(modules)).toThrow(
        "dependency-tree-symlink-target-outside-repository",
      );
    } finally {
      rmSync(fixture, { force: true, recursive: true });
    }
  });

  it("keeps exact rejected-deploy containment available after credentials are removed", async () => {
    let environmentReads = 0;
    class ContainmentProvider {
      getCurrentUser() {
        return { id: "000000000000000000000000", email: "operator@example.com" };
      }

      listAccountsForUser() {
        return [
          {
            id: "6a45abe82c5f7d196e5ab349",
            name: "Antigod_:_notgod",
            slug: "de0la0cruz",
          },
        ];
      }

      getSite({ siteId }: { siteId: string }) {
        const site = Object.values(SITE_CONTRACT).find(({ id }) => id === siteId);
        if (site === undefined) throw new Error("unexpected site");
        return {
          account_id: null,
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          id: site.id,
          name: site.name,
          published_deploy: null,
          ssl_url: site.origin,
          state: "current",
        };
      }

      getEnvVars() {
        environmentReads += 1;
        throw new Error("removed credentials must not block containment");
      }
    }

    await expect(
      validateProviderContract(
        ContainmentProvider,
        "opaque-test-token",
        { targets: {} },
        "a".repeat(40),
        "contain-rejected-deploy",
      ),
    ).resolves.toBeUndefined();
    expect(environmentReads).toBe(0);
  });

  it("binds the live proxy to only the member site and its exactly empty environment", async () => {
    const siteReads: string[] = [];
    const environmentReads: string[] = [];
    class LiveProxyProvider {
      getCurrentUser() {
        return { id: "000000000000000000000000", email: "operator@example.com" };
      }

      listAccountsForUser() {
        return [
          {
            id: "6a45abe82c5f7d196e5ab349",
            name: "Antigod_:_notgod",
            slug: "de0la0cruz",
          },
        ];
      }

      getSite({ siteId }: { siteId: string }) {
        siteReads.push(siteId);
        if (siteId !== SITE_CONTRACT.member.id) throw new Error("support site was read");
        return {
          account_id: "6a45abe82c5f7d196e5ab349",
          account_slug: "de0la0cruz",
          functions_region: "us-east-2",
          id: SITE_CONTRACT.member.id,
          name: SITE_CONTRACT.member.name,
          published_deploy: null,
          ssl_url: SITE_CONTRACT.member.origin,
          state: "current",
        };
      }

      getEnvVars({ siteId }: { siteId: string }) {
        environmentReads.push(siteId);
        return [];
      }
    }

    await expect(
      validateProviderContract(
        LiveProxyProvider,
        "opaque-test-token",
        { targets: { member: { environmentNames: [] } } },
        "a".repeat(40),
        "live-proxy-deploy",
      ),
    ).resolves.toBeUndefined();
    expect(siteReads).toEqual([SITE_CONTRACT.member.id]);
    expect(environmentReads).toEqual([SITE_CONTRACT.member.id]);
  });

  it("validates the canonical rejected-deploy chain and blocks only normal deploy", () => {
    const fixture = rejectedReceiptFixture();
    try {
      const observed = fixture.createReceipt("baseline_restored_candidate_live", 0, null);
      fixture.writeReceipt("baseline-restored-candidate-live.json", observed);
      let summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      let open = summary.openRejectedDeployReceipts;
      expect(open).toHaveLength(1);
      expect(summary.openCorrectedDeployAttempts).toHaveLength(1);
      expect(open[0]).toMatchObject({
        ...fixture.identity,
        latestReceiptSha256: observed.receiptSha256,
        latestState: "baseline_restored_candidate_live",
      });
      expect(() =>
        assertRejectedDeployReceiptActionAllowed(
          "deploy",
          open,
          summary.openCorrectedDeployAttempts,
        ),
      ).toThrow("corrected-deploy-attempt-open");
      expect(() =>
        assertRejectedDeployReceiptActionAllowed(
          "contain-rejected-deploy",
          open,
          summary.openCorrectedDeployAttempts,
          fixture.identity,
        ),
      ).not.toThrow();
      expect(() =>
        assertRejectedDeployReceiptActionAllowed(
          "contain-rejected-deploy",
          open,
          summary.openCorrectedDeployAttempts,
          { ...fixture.identity, invocationId: "22222222-2222-4222-8222-222222222222" },
        ),
      ).toThrow("rejected-deploy-containment-receipt-mismatch");

      const started = fixture.createReceipt("delete_started", 1, observed.receiptSha256);
      fixture.writeReceipt("delete-started.json", started);
      const verified = fixture.createReceipt("deleted_verified", 1, started.receiptSha256);
      fixture.writeReceipt("deleted-verified.json", verified);
      fixture.closeAttempt("contained");
      summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      open = summary.openRejectedDeployReceipts;
      expect(open).toEqual([]);
      expect(summary.openCorrectedDeployAttempts).toEqual([]);
      expect(() => assertRejectedDeployReceiptActionAllowed("deploy", open, [])).not.toThrow();
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("accepts only the exact next pending state and its atomic two-link publication", () => {
    const fixture = rejectedReceiptFixture();
    try {
      const observed = fixture.createReceipt("baseline_restored_candidate_live", 0, null);
      fixture.writeReceipt("baseline-restored-candidate-live.json", observed);
      const started = fixture.createReceipt("delete_started", 1, observed.receiptSha256);
      fixture.writeReceipt("delete-started.json.pending", started);
      expect(
        assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)
          .openRejectedDeployReceipts[0],
      ).toMatchObject({
        latestState: "delete_started",
        latestReceiptSha256: started.receiptSha256,
      });

      linkSync(
        resolve(fixture.directory, "delete-started.json.pending"),
        resolve(fixture.directory, "delete-started.json"),
      );
      expect(
        assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)
          .openRejectedDeployReceipts[0],
      ).toMatchObject({
        latestState: "delete_started",
        latestReceiptSha256: started.receiptSha256,
      });

      writeFileSync(resolve(fixture.directory, "unknown.json"), "{}\n", { mode: 0o600 });
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "rejected-deploy-receipt-leaf-topology-invalid",
      );
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("rejects noncanonical receipt bytes and state gaps", () => {
    const fixture = rejectedReceiptFixture();
    try {
      const observed = fixture.createReceipt("baseline_restored_candidate_live", 0, null);
      writeFileSync(
        resolve(fixture.directory, "baseline-restored-candidate-live.json"),
        `${JSON.stringify(observed, null, 2)}\n`,
        { mode: 0o600 },
      );
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "rejected-deploy-receipt-bytes-noncanonical",
      );

      fixture.writeReceipt("baseline-restored-candidate-live.json", observed);
      const retried = fixture.createReceipt("delete_retried", 2, observed.receiptSha256);
      fixture.writeReceipt("delete-retried.json", retried);
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "rejected-deploy-receipt-state-topology-invalid",
      );
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("treats an unclosed provider-attempt journal as an action-blocking fence", () => {
    const fixture = rejectedReceiptFixture();
    try {
      rmSync(fixture.directory, { recursive: true });
      let summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      expect(summary.openRejectedDeployReceipts).toEqual([]);
      expect(summary.openCorrectedDeployAttempts).toHaveLength(1);
      for (const action of ["deploy", "safe-baseline-deploy", "safe-baseline-successor"]) {
        expect(() =>
          assertRejectedDeployReceiptActionAllowed(
            action,
            summary.openRejectedDeployReceipts,
            summary.openCorrectedDeployAttempts,
          ),
        ).toThrow("corrected-deploy-attempt-open");
      }
      expect(() =>
        assertRejectedDeployReceiptActionAllowed(
          "contain-rejected-deploy",
          [],
          summary.openCorrectedDeployAttempts,
          fixture.identity,
        ),
      ).not.toThrow();

      fixture.closeAttempt("accepted");
      summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      expect(summary).toEqual({
        openCorrectedDeployAttempts: [],
        openRejectedDeployReceipts: [],
      });
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("validates the shared provider-attempt claim as the winner's immutable hard link", () => {
    const fixture = rejectedReceiptFixture();
    const startedPath = resolve(fixture.invocationDirectory, "provider-attempt-started.json");
    const claimPath = resolve(
      fixture.invocationDirectory,
      "..",
      CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
    );
    try {
      rmSync(fixture.directory, { recursive: true });
      linkSync(startedPath, claimPath);
      let summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      expect(summary.openCorrectedDeployAttempts).toHaveLength(1);
      expect(summary.openCorrectedDeployAttempts[0]).toMatchObject({
        invocationId: fixture.identity.invocationId,
        latestState: "provider_attempt_started",
      });

      // A terminal per-invocation journal makes a crash-residual claim locally recoverable; the
      // runner removes and fsyncs it before trying to acquire any later provider fence.
      fixture.closeAttempt("accepted");
      summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      expect(summary.openCorrectedDeployAttempts).toEqual([]);

      rmSync(claimPath);
      writeFileSync(claimPath, readFileSync(startedPath), { mode: 0o600 });
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "corrected-deploy-attempt-claim-topology-invalid",
      );
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("rejects tampered provider-attempt journal bytes and hash links", () => {
    const fixture = rejectedReceiptFixture();
    try {
      rmSync(fixture.directory, { recursive: true });
      const startedPath = resolve(fixture.invocationDirectory, "provider-attempt-started.json");
      writeFileSync(startedPath, `${JSON.stringify(fixture.startedJournal, null, 2)}\n`, {
        mode: 0o600,
      });
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "corrected-deploy-attempt-journal-bytes-noncanonical",
      );

      writeFileSync(startedPath, `${canonicalReceiptJson(fixture.startedJournal)}\n`, {
        mode: 0o600,
      });
      const closed = fixture.closeAttempt("accepted");
      const closedPath = resolve(fixture.invocationDirectory, "provider-attempt-closed.json");
      writeFileSync(
        closedPath,
        `${canonicalReceiptJson({ ...closed, priorJournalSha256: "0".repeat(64) })}\n`,
        { mode: 0o600 },
      );
      expect(() => assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings)).toThrow(
        "corrected-deploy-attempt-journal-state-or-hash-invalid",
      );
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("accepts the runner-shaped member journal and canonical Function order", () => {
    const fixture = rejectedReceiptFixture("member");
    try {
      const observed = fixture.createReceipt("baseline_restored_candidate_live", 0, null);
      expect(observed.artifactFunctionNames).toEqual([
        "___netlify-server-handler",
        "identity",
        "identity-deletion-command",
        "member-gateway",
      ]);
      fixture.writeReceipt("baseline-restored-candidate-live.json", observed);
      const summary = assertRejectedDeployReceiptTopology(fixture.root, fixture.sealBindings);
      expect(summary.openCorrectedDeployAttempts).toHaveLength(1);
      expect(summary.openRejectedDeployReceipts[0]).toMatchObject({
        deployId: fixture.identity.deployId,
        latestState: "baseline_restored_candidate_live",
        unit: "member",
      });
    } finally {
      rmSync(fixture.root, { force: true, recursive: true });
    }
  });

  it("normalizes only the exact path/time-dependent pnpm metadata fields", () => {
    const fixture = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-workspace-state-")));
    const first = resolve(fixture, "first");
    const second = resolve(fixture, "second");
    const writeState = (root: string, timestamp: number) => {
      const modules = resolve(root, "node_modules");
      mkdirSync(modules, { mode: 0o755, recursive: true });
      chmodSync(modules, 0o755);
      writeFileSync(
        resolve(modules, ".pnpm-workspace-state-v1.json"),
        `${JSON.stringify(workspaceState(root, timestamp), null, 2)}\n`,
        { mode: 0o644 },
      );
      chmodSync(resolve(modules, ".pnpm-workspace-state-v1.json"), 0o644);
      writeFileSync(
        resolve(modules, ".modules.yaml"),
        `${JSON.stringify(modulesState(new Date(timestamp).toUTCString()), null, 2)}\n`,
        { mode: 0o644 },
      );
      chmodSync(resolve(modules, ".modules.yaml"), 0o644);
    };
    try {
      writeState(first, 1_000);
      writeState(second, 9_999_999);
      const firstDigest = calculatePhysicalDependencyForestSha256(first, ["node_modules"]);
      const secondDigest = calculatePhysicalDependencyForestSha256(second, ["node_modules"]);
      expect(firstDigest).toBe(secondDigest);

      const secondStatePath = resolve(second, "node_modules/.pnpm-workspace-state-v1.json");
      const changed = workspaceState(second, 9_999_999);
      changed.settings.dev = false;
      writeFileSync(secondStatePath, `${JSON.stringify(changed, null, 2)}\n`, { mode: 0o644 });
      chmodSync(secondStatePath, 0o644);
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-workspace-state-settings-invalid",
      );

      writeState(second, 9_999_999);
      const missingGlobalVirtualStore = structuredClone(
        workspaceState(second, 9_999_999),
      ) as unknown as { settings: Record<string, unknown> };
      delete missingGlobalVirtualStore.settings.enableGlobalVirtualStore;
      writeFileSync(secondStatePath, `${JSON.stringify(missingGlobalVirtualStore, null, 2)}\n`, {
        mode: 0o644,
      });
      chmodSync(secondStatePath, 0o644);
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-workspace-state-settings-invalid",
      );

      writeState(second, 9_999_999);
      const enabledGlobalVirtualStore = structuredClone(workspaceState(second, 9_999_999));
      enabledGlobalVirtualStore.settings.enableGlobalVirtualStore = true;
      writeFileSync(secondStatePath, `${JSON.stringify(enabledGlobalVirtualStore, null, 2)}\n`, {
        mode: 0o644,
      });
      chmodSync(secondStatePath, 0o644);
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-workspace-state-settings-invalid",
      );

      writeState(second, 9_999_999);
      const substitutedPatch = structuredClone(workspaceState(second, 9_999_999)) as unknown as {
        settings: { patchedDependencies: Record<string, string> };
      };
      substitutedPatch.settings.patchedDependencies["@netlify/zip-it-and-ship-it@14.7.1"] = resolve(
        second,
        "patches/substituted-zisi.patch",
      );
      writeFileSync(secondStatePath, `${JSON.stringify(substitutedPatch, null, 2)}\n`, {
        mode: 0o644,
      });
      chmodSync(secondStatePath, 0o644);
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-workspace-state-settings-invalid",
      );

      writeState(second, 9_999_999);
      const missingPatch = structuredClone(workspaceState(second, 9_999_999)) as unknown as {
        settings: { patchedDependencies: Record<string, string> };
      };
      delete missingPatch.settings.patchedDependencies["@netlify/zip-it-and-ship-it@14.7.1"];
      writeFileSync(secondStatePath, `${JSON.stringify(missingPatch, null, 2)}\n`, { mode: 0o644 });
      chmodSync(secondStatePath, 0o644);
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-workspace-state-settings-invalid",
      );

      writeState(second, 9_999_999);
      const secondModulesPath = resolve(second, "node_modules/.modules.yaml");
      const changedModules = modulesState(new Date(9_999_999).toUTCString());
      changedModules.storeDir = "/unexpected/store";
      writeFileSync(secondModulesPath, `${JSON.stringify(changedModules, null, 2)}\n`, {
        mode: 0o644,
      });
      expect(calculatePhysicalDependencyForestSha256(second, ["node_modules"])).not.toBe(
        firstDigest,
      );

      writeState(second, 9_999_999);
      const malformedModules = modulesState("not-a-canonical-date");
      writeFileSync(secondModulesPath, `${JSON.stringify(malformedModules, null, 2)}\n`, {
        mode: 0o644,
      });
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-modules-state-pruned-at-invalid",
      );

      writeState(second, 9_999_999);
      const missingModules = modulesState(new Date(9_999_999).toUTCString());
      delete missingModules.prunedAt;
      writeFileSync(secondModulesPath, `${JSON.stringify(missingModules, null, 2)}\n`, {
        mode: 0o644,
      });
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-modules-state-contract-invalid",
      );

      writeState(second, 9_999_999);
      const duplicateSource = readFileSync(secondModulesPath, "utf8").replace(
        /^( {2}"prunedAt": "[^"]+",)$/mu,
        '"prunedAt":"Thu, 01 Jan 1970 00:00:01 GMT",\n$1',
      );
      writeFileSync(secondModulesPath, duplicateSource, { mode: 0o644 });
      expect(() => calculatePhysicalDependencyForestSha256(second, ["node_modules"])).toThrow(
        "dependency-modules-state-pruned-at-line-invalid",
      );

      writeState(second, 9_999_999);
      mkdirSync(resolve(second, "node_modules/.vite"), { mode: 0o755 });
      writeFileSync(resolve(second, "node_modules/.vite/cache.json"), "{}\n", { mode: 0o644 });
      expect(calculatePhysicalDependencyForestSha256(second, ["node_modules"])).not.toBe(
        firstDigest,
      );
    } finally {
      rmSync(fixture, { force: true, recursive: true });
    }
  });

  it("pins private live-remote authentication without ambient helpers", () => {
    expect(buildLiveRemoteGitArguments()).toEqual([
      "-c",
      "credential.helper=",
      "-c",
      "credential.helper=osxkeychain",
      "-c",
      "credential.username=x-access-token",
      "ls-remote",
      "--exit-code",
      "origin",
      "refs/heads/codex/phase6b-hybrid-portal",
    ]);
  });

  it("exposes only the exact network Git environment needed for Keychain authentication", () => {
    const localEnvironment = buildGitSubprocessEnvironment();
    const networkEnvironment = buildGitSubprocessEnvironment(true);

    expect(localEnvironment).toEqual({
      HOME: "/private/tmp/agng-netlify-runtime-home",
      LANG: "C",
      LC_ALL: "C",
      PATH: "/usr/bin:/bin",
    });
    expect(networkEnvironment).toEqual({
      HOME: "/Users/example-operator",
      LANG: "C",
      LC_ALL: "C",
      PATH: "/usr/bin:/bin",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
      GIT_ASKPASS: "/usr/bin/false",
      SSH_ASKPASS: "/usr/bin/false",
    });
    expect(Object.isFrozen(localEnvironment)).toBe(true);
    expect(Object.isFrozen(networkEnvironment)).toBe(true);
    expect(networkEnvironment).not.toHaveProperty("NETLIFY_AUTH_TOKEN");
    expect(networkEnvironment).not.toHaveProperty("NODE_OPTIONS");
    expect(networkEnvironment).not.toHaveProperty("USER");
  });

  it("accepts only the exact fresh-clone local Git configuration", () => {
    expect(Object.keys(EXPECTED_LOCAL_GIT_CONFIG)).toHaveLength(10);
    expect(matchesExpectedLocalGitConfiguration({ ...EXPECTED_LOCAL_GIT_CONFIG })).toBe(true);
    expect(
      matchesExpectedLocalGitConfiguration({
        ...EXPECTED_LOCAL_GIT_CONFIG,
        "include.path": "/tmp/injected-config",
      }),
    ).toBe(false);
    expect(
      matchesExpectedLocalGitConfiguration({
        ...EXPECTED_LOCAL_GIT_CONFIG,
        "remote.origin.url": "https://example.invalid/repository.git",
      }),
    ).toBe(false);
  });

  it("pins the action-specific ignored-output allowlist", () => {
    const build = allowedIgnoredStatusEntries("build-scan");
    const deploy = allowedIgnoredStatusEntries("deploy");
    const containment = allowedIgnoredStatusEntries("contain-rejected-deploy");
    const liveProxy = allowedIgnoredStatusEntries("live-proxy-deploy");
    if (
      build === undefined ||
      deploy === undefined ||
      containment === undefined ||
      liveProxy === undefined
    ) {
      throw new Error("The guarded launcher returned no ignored-path allowlist.");
    }
    expect(build).toHaveLength(16);
    expect(build.filter((entry: string) => entry.endsWith("node_modules/"))).toHaveLength(14);
    expect(build).toContain("!! apps/cloud-web/netlify/artifacts.local/");
    expect(build).toContain("!! apps/cloud-web/netlify/safe-release.local/");
    expect(deploy).toEqual(build);
    expect(containment).toEqual(build);
    expect(liveProxy).toEqual(build);
    expect(deploy).toContain("!! apps/cloud-web/netlify/artifacts.local/");
    expect(deploy).not.toContain("!! apps/cloud-web/.next/");
    expect(deploy.some((entry: string) => entry.endsWith("/.netlify/"))).toBe(false);
    expect(build).not.toContain("!! .env");
    expect(deploy).not.toContain("!! .env");
  });

  it.runIf(runPhysicalContract)(
    "hashes the pinned Node executable deterministically and detects a mismatch",
    () => {
      expect(calculatePhysicalRegularFileSha256("/private/tmp/agng-runtime/bin/node")).toBe(
        EXPECTED_NODE_EXECUTABLE_SHA256,
      );
      const fixture = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-launcher-file-")));
      const candidate = resolve(fixture, "node");
      try {
        writeFileSync(candidate, "not the pinned runtime\n", { mode: 0o755 });
        expect(calculatePhysicalRegularFileSha256(candidate)).not.toBe(
          EXPECTED_NODE_EXECUTABLE_SHA256,
        );
      } finally {
        rmSync(fixture, { force: true, recursive: true });
      }
    },
  );

  it.runIf(runPhysicalContract)(
    "deterministically binds the complete Corepack and pnpm runtimes",
    () => {
      expect(
        calculateStrictPhysicalDependencyTreeSha256(
          "/private/tmp/agng-runtime/lib/node_modules/corepack",
        ),
      ).toBe(EXPECTED_COREPACK_TREE_SHA256);
      expect(
        calculateStrictPhysicalDependencyTreeSha256("/private/tmp/agng-corepack/v1/pnpm/11.13.0"),
      ).toBe(EXPECTED_PNPM_TREE_SHA256);
    },
  );

  it.runIf(runPhysicalContract)("rejects unexpected Corepack home entries", () => {
    const fixture = realpathSync(mkdtempSync("/private/tmp/agng-corepack-test-"));
    try {
      chmodSync(fixture, 0o755);
      mkdirSync(resolve(fixture, "v1/pnpm/11.13.0"), { mode: 0o755, recursive: true });
      for (const directory of [
        resolve(fixture, "v1"),
        resolve(fixture, "v1/pnpm"),
        resolve(fixture, "v1/pnpm/11.13.0"),
      ]) {
        chmodSync(directory, 0o755);
      }
      writeFileSync(resolve(fixture, "lastKnownGood.json"), '{\n  "pnpm": "11.13.0"\n}\n', {
        mode: 0o644,
      });
      chmodSync(resolve(fixture, "lastKnownGood.json"), 0o644);
      expect(() => assertCorepackHomeTopology(fixture)).not.toThrow();

      writeFileSync(resolve(fixture, "corepack-temp"), "unexpected\n", { mode: 0o600 });
      expect(() => assertCorepackHomeTopology(fixture)).toThrow(
        "corepack-home-entry-inventory-invalid",
      );
    } finally {
      rmSync(fixture, { force: true, recursive: true });
    }
  });

  it("rejects every symlink in a strict toolchain tree", () => {
    const fixture = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-toolchain-tree-")));
    try {
      writeFileSync(resolve(fixture, "runtime.js"), "export {};\n", { mode: 0o644 });
      symlinkSync("runtime.js", resolve(fixture, "runtime-link.js"));
      expect(() => calculateStrictPhysicalDependencyTreeSha256(fixture)).toThrow(
        "toolchain-symlink-found",
      );
    } finally {
      rmSync(fixture, { force: true, recursive: true });
    }
  });

  it.runIf(runPhysicalContract)(
    "provides only pinned node and corepack shims to a runner child",
    () => {
      const childHome = createFreshChildHome();
      try {
        const bin = assertMinimalChildBin(childHome);
        const environment = createRunnerChildEnvironment(childHome, "test-token-not-printed");
        expect(readdirSync(bin).sort()).toEqual(["corepack", "node"]);
        expect(environment.PATH).toBe(`${bin}:/usr/bin:/bin`);
        expect(environment.HOME).toBe(childHome);
        expect(environment.NETLIFY_AUTH_TOKEN).toBe("test-token-not-printed");
        expect(environment.PATH).not.toContain("/private/tmp/agng-runtime/bin");
      } finally {
        removeFreshChildHome(childHome);
      }
    },
  );

  it.runIf(runPhysicalContract)(
    "accepts the exact full pinned toolchain including the Corepack link",
    () => {
      expect(() => assertToolchainIntegrity()).not.toThrow();
    },
  );

  it.runIf(runPhysicalContract)(
    "binds deploy evidence to one exact topology and four-site identity",
    () => {
      const fixture = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-evidence-")));
      const evidenceBase = resolve(fixture, "artifacts.local");
      const head = "a".repeat(40);
      const commitDirectory = resolve(evidenceBase, "preliminary", head);
      const evidenceFile = resolve(commitDirectory, `${TARGET_INVENTORY_SHA256}.json`);
      const invocationIds = Object.fromEntries(
        Object.keys(SITE_CONTRACT).map((unit, index) => [
          unit,
          `${String(index + 1).padStart(8, "0")}-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
        ]),
      );
      const validEvidence = () => ({
        schemaVersion: "agng-netlify-artifact-evidence-v1",
        commit: head,
        targetInventorySha256: TARGET_INVENTORY_SHA256,
        units: Object.fromEntries(
          Object.entries(SITE_CONTRACT).map(([unit, site]) => [
            unit,
            {
              siteId: site.id,
              functionBundleInputsSha256: createHash("sha256")
                .update(`${unit}-bundle-inputs`)
                .digest("hex"),
              files: [],
            },
          ]),
        ),
      });
      const writeEvidence = (value: unknown) => {
        writeFileSync(evidenceFile, `${JSON.stringify(value)}\n`, { mode: 0o600 });
        chmodSync(evidenceFile, 0o600);
      };
      const guardEvidencePath = (unit: string) => {
        const expected = SITE_CONTRACT[unit as keyof typeof SITE_CONTRACT];
        const invocationId = invocationIds[unit];
        if (expected === undefined || invocationId === undefined) {
          throw new Error("Missing guard-evidence fixture identity.");
        }
        return resolve(evidenceBase, unit, expected.id, invocationId, `${head}.json`);
      };
      const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
      const guardEvidenceFor = (unit: string) => {
        const expected = SITE_CONTRACT[unit as keyof typeof SITE_CONTRACT];
        const invocationId = invocationIds[unit];
        if (expected === undefined || invocationId === undefined) {
          throw new Error("Missing guard-evidence fixture identity.");
        }
        const archiveSha256 = sha256("member-next-handler-archive");
        const functionFiles = [
          {
            bytes: 128,
            path: `.netlify/functions/${unit}-gateway.zip`,
            sha256: sha256(`${unit}-gateway`),
          },
          ...(unit === "member"
            ? [
                {
                  bytes: 16_777_216,
                  path: ".netlify/functions/___netlify-server-handler.zip",
                  sha256: archiveSha256,
                },
              ]
            : []),
          {
            bytes: 512,
            path: ".netlify/functions/manifest.json",
            sha256: sha256(`${unit}-manifest`),
          },
        ];
        const roots = {
          functions: { files: functionFiles, name: "functions" },
          publish: {
            files: [
              {
                bytes: 64,
                path: `apps/cloud-web/.next/static/${unit}.js`,
                sha256: sha256(`${unit}-publish`),
              },
            ],
            name: "publish",
          },
          ...(unit === "member"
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
                regionalBlobs: {
                  files: Array.from({ length: 15 }, (_, index) => ({
                    bytes: 10 + index,
                    path: `apps/cloud-web/netlify/sites/member/.netlify/deploy/v1/blobs/deploy/blob-${String(index).padStart(2, "0")}`,
                    sha256: sha256(`member-regional-blob-${String(index)}`),
                  })),
                  name: "regionalBlobs",
                  policyVersion: "agng-next-regional-blobs-v1",
                },
              }
            : {}),
        };
        const memberSummary = {
          archiveEntryCount: 2_113,
          archiveSha256,
          excludedNativeCount: 10,
          excludedNativeInventorySha256: sha256("member-native-exclusions"),
          generatedEntries: [
            "___netlify-bootstrap.mjs",
            "___netlify-entry-point.mjs",
            "___netlify-metadata.json",
          ],
          handlerTreeInventorySha256: sha256("member-handler-tree"),
          handlerTreeNodeCount: 2_110,
          policyVersion: "agng-member-sanitizer-v2",
          runtimeRoot: "/var/task",
        };
        return {
          schemaVersion: "agng-netlify-artifact-guard-evidence-v4",
          unitId: unit,
          siteId: expected.id,
          commit: head,
          providerDeployId: null,
          guardInvocationId: invocationId,
          deployKey: invocationId,
          functionBundleInputsSha256: sha256(`${unit}-bundle-inputs`),
          roots,
          artifactSetSha256: sha256(JSON.stringify(roots)),
          memberNextHandler:
            unit === "member"
              ? {
                  ...memberSummary,
                  bindingSha256: sha256(JSON.stringify(memberSummary)),
                  replacementCount: 1_196,
                }
              : null,
        };
      };
      const writeGuardEvidence = (unit: string, overrides: Record<string, unknown> = {}) => {
        const expected = SITE_CONTRACT[unit as keyof typeof SITE_CONTRACT];
        const invocationId = invocationIds[unit];
        if (expected === undefined || invocationId === undefined) {
          throw new Error("Missing guard-evidence fixture identity.");
        }
        const path = guardEvidencePath(unit);
        mkdirSync(resolve(path, ".."), { mode: 0o700, recursive: true });
        for (const directory of [
          resolve(evidenceBase, unit),
          resolve(evidenceBase, unit, expected.id),
          resolve(evidenceBase, unit, expected.id, invocationId),
        ]) {
          chmodSync(directory, 0o700);
        }
        writeFileSync(path, `${JSON.stringify({ ...guardEvidenceFor(unit), ...overrides })}\n`, {
          mode: 0o600,
        });
        chmodSync(path, 0o600);
      };
      type MemberBinding = Exclude<ReturnType<typeof guardEvidenceFor>["memberNextHandler"], null>;
      const rebindMember = (value: MemberBinding): MemberBinding => {
        const summary = {
          archiveEntryCount: value.archiveEntryCount,
          archiveSha256: value.archiveSha256,
          excludedNativeCount: value.excludedNativeCount,
          excludedNativeInventorySha256: value.excludedNativeInventorySha256,
          generatedEntries: value.generatedEntries,
          handlerTreeInventorySha256: value.handlerTreeInventorySha256,
          handlerTreeNodeCount: value.handlerTreeNodeCount,
          policyVersion: value.policyVersion,
          runtimeRoot: value.runtimeRoot,
        };
        return { ...value, bindingSha256: sha256(JSON.stringify(summary)) };
      };
      const expectGuardEvidenceRejected = (
        unit: string,
        overrides: Record<string, unknown>,
        code: string,
      ) => {
        writeGuardEvidence(unit, overrides);
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(code);
        writeGuardEvidence(unit);
      };
      try {
        mkdirSync(commitDirectory, { mode: 0o700, recursive: true });
        chmodSync(evidenceBase, 0o700);
        chmodSync(resolve(evidenceBase, "preliminary"), 0o700);
        chmodSync(commitDirectory, 0o700);
        writeEvidence(validEvidence());
        for (const unit of Object.keys(SITE_CONTRACT)) writeGuardEvidence(unit);
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).not.toThrow();

        const validMemberEvidence = guardEvidenceFor("member");
        const validMemberBinding = validMemberEvidence.memberNextHandler;
        if (validMemberBinding === null) {
          throw new Error("Missing member binding fixture.");
        }
        expectGuardEvidenceRejected(
          "member",
          { schemaVersion: "agng-netlify-artifact-guard-evidence-v1" },
          "deploy-guard-evidence-identity-invalid",
        );
        expectGuardEvidenceRejected(
          "device",
          { artifactSetSha256: "0".repeat(64) },
          "deploy-guard-artifact-set-invalid",
        );
        expectGuardEvidenceRejected(
          "device",
          { functionBundleInputsSha256: "0".repeat(64) },
          "deploy-guard-evidence-identity-invalid",
        );
        expectGuardEvidenceRejected(
          "device",
          { memberNextHandler: validMemberBinding },
          "deploy-guard-member-binding-unexpected",
        );
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: rebindMember({
              ...validMemberBinding,
              policyVersion: "agng-member-sanitizer-v1",
            }),
          },
          "deploy-guard-member-binding-invalid",
        );
        for (const excludedNativeCount of [-1, 5]) {
          expectGuardEvidenceRejected(
            "member",
            {
              memberNextHandler: rebindMember({
                ...validMemberBinding,
                excludedNativeCount,
              }),
            },
            "deploy-guard-member-binding-invalid",
          );
        }
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: rebindMember({
              ...validMemberBinding,
              runtimeRoot: "/tmp/task",
            }),
          },
          "deploy-guard-member-binding-invalid",
        );
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: rebindMember({
              ...validMemberBinding,
              generatedEntries: [...validMemberBinding.generatedEntries].reverse(),
            }),
          },
          "deploy-guard-member-binding-invalid",
        );
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: rebindMember({
              ...validMemberBinding,
              archiveEntryCount: validMemberBinding.archiveEntryCount + 1,
            }),
          },
          "deploy-guard-member-binding-invalid",
        );
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: {
              ...validMemberBinding,
              bindingSha256: "f".repeat(64),
            },
          },
          "deploy-guard-member-binding-invalid",
        );
        expectGuardEvidenceRejected(
          "member",
          {
            memberNextHandler: {
              ...validMemberBinding,
              replacementCount: 0,
            },
          },
          "deploy-guard-member-binding-invalid",
        );

        const substitutedRoots = structuredClone(validMemberEvidence.roots);
        const handlerArchive = substitutedRoots.functions.files.find((file) =>
          file.path.endsWith("/___netlify-server-handler.zip"),
        );
        if (handlerArchive === undefined) {
          throw new Error("Missing member handler archive fixture.");
        }
        handlerArchive.sha256 = sha256("substituted-member-handler");
        expectGuardEvidenceRejected(
          "member",
          {
            roots: substitutedRoots,
            artifactSetSha256: sha256(JSON.stringify(substitutedRoots)),
          },
          "deploy-guard-member-archive-mismatch",
        );

        const malformedRoots = structuredClone(validMemberEvidence.roots);
        malformedRoots.publish.files[0]!.sha256 = "not-a-sha256";
        expectGuardEvidenceRejected(
          "member",
          {
            roots: malformedRoots,
            artifactSetSha256: sha256(JSON.stringify(malformedRoots)),
          },
          "deploy-guard-artifact-file-invalid",
        );

        writeFileSync(resolve(evidenceBase, "extra.json"), "{}\n", { mode: 0o600 });
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(
          "deploy-evidence-base-topology-invalid",
        );
        rmSync(resolve(evidenceBase, "extra.json"));

        const memberPath = guardEvidencePath("member");
        const preuploadPath = resolve(memberPath, `../${head}.preupload.json`);
        writeFileSync(preuploadPath, "{}\n", { mode: 0o600 });
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(
          "deploy-guard-invocation-topology-invalid",
        );
        rmSync(preuploadPath);

        writeGuardEvidence("member", { unitId: "device" });
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(
          "deploy-guard-evidence-identity-invalid",
        );
        writeGuardEvidence("member");

        rmSync(evidenceFile);
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(
          "deploy-evidence-commit-topology-invalid",
        );
        symlinkSync("missing.json", evidenceFile);
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow();
        rmSync(evidenceFile);

        const wrong = validEvidence() as {
          units: Record<string, { siteId: string; files: unknown[] }>;
        };
        const member = wrong.units["member"];
        if (member === undefined) throw new Error("Missing member fixture identity.");
        member.siteId = "00000000-0000-4000-8000-000000000000";
        writeEvidence(wrong);
        expect(() => assertExactDeployEvidenceTopology(evidenceBase, head)).toThrow(
          "deploy-evidence-site-identity-invalid",
        );
      } finally {
        rmSync(fixture, { force: true, recursive: true });
      }
    },
  );
});
