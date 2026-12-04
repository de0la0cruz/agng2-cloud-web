import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, it } from "vitest";

import {
  NetlifyDeployPolicyError,
  assertCloudWebPackagePolicy,
  assertNetlifyBundleInputPolicy,
  assertNetlifyConfigPolicy,
  assertNetlifyDeployRepositoryPolicy,
  assertNetlifySitePackagePolicy,
  parseNetlifyDeployManifest,
  type NetlifyDeployPolicyErrorCode,
  type NetlifyDeployUnit,
} from "../netlify/deploy-policy";

interface ParsedFunctionMetadata {
  eventSubscriptions?: string[];
  inputs?: string[];
  name: string;
  routes?: Array<{
    expression?: string;
    literal?: string;
    methods: string[];
    pattern: string;
  }>;
  runtimeAPIVersion?: number;
  schedule?: string;
  trafficRules?: unknown;
}

interface ZipFunctionsModule {
  zipFunctions(
    functionsDirectory: string,
    destination: string,
    options: Record<string, unknown>,
  ): Promise<ParsedFunctionMetadata[]>;
}

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const manifest = parseNetlifyDeployManifest(
  JSON.parse(
    readFileSync(resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"), "utf8"),
  ) as unknown,
);
const exampleEnvironment = readFileSync(
  resolve(repositoryRoot, "apps/cloud-web/.env.example"),
  "utf8",
);

function config(unit: NetlifyDeployUnit): string {
  return readFileSync(resolve(repositoryRoot, unit.configFile), "utf8");
}

async function parseDeployFunctions(unit: NetlifyDeployUnit): Promise<ParsedFunctionMetadata[]> {
  const netlifyRequire = createRequire(
    realpathSync(resolve(repositoryRoot, "node_modules/netlify-cli/package.json")),
  );
  const packagerManifest = netlifyRequire.resolve("@netlify/zip-it-and-ship-it/package.json");
  const zipFunctionsModule = (await import(
    pathToFileURL(resolve(dirname(packagerManifest), "dist/main.js")).href
  )) as ZipFunctionsModule;
  const destination = mkdtempSync(resolve(tmpdir(), `agng-netlify-${unit.id}-`));

  try {
    return await zipFunctionsModule.zipFunctions(
      resolve(repositoryRoot, unit.functionsDirectory),
      destination,
      {
        basePath: repositoryRoot,
        config: { "*": { nodeBundler: "esbuild", nodeVersion: "24.18.0" } },
        configFileDirectories: [resolve(repositoryRoot, unit.functionsDirectory)],
        featureFlags: { zisi_add_instrumentation_loader: false },
        repositoryRoot,
      },
    );
  } finally {
    rmSync(destination, { force: true, recursive: true });
  }
}

function policyErrorCode(run: () => void): NetlifyDeployPolicyErrorCode {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(NetlifyDeployPolicyError);
    return (error as NetlifyDeployPolicyError).code;
  }
  throw new Error("Expected the closed Netlify deploy policy to reject the candidate");
}

function parserMetadata(functions: ParsedFunctionMetadata[]) {
  return functions.map(
    ({
      eventSubscriptions = [],
      name,
      routes = [],
      runtimeAPIVersion,
      schedule,
      trafficRules,
    }) => ({
      eventSubscriptions,
      name,
      routes,
      runtimeAPIVersion,
      schedule: schedule ?? null,
      trafficRules: trafficRules ?? null,
    }),
  );
}

function rateLimitTrafficRules(windowLimit: number) {
  return {
    action: {
      type: "rate_limit",
      config: {
        rateLimitConfig: {
          windowLimit,
          windowSize: 60,
          algorithm: "sliding_window",
        },
        aggregate: {
          keys: [{ type: "ip" }, { type: "domain" }],
        },
      },
    },
  };
}

describe("strict Netlify deploy units", () => {
  it("declares four unique sites and never points a deploy at the mixed source directory", () => {
    expect(manifest.schemaVersion).toBe("agng-netlify-deploy-units-v2");
    expect(manifest.deployUnits.map(({ id }) => id)).toEqual([
      "member",
      "device",
      "deletion-storage",
      "retention",
    ]);
    expect(new Set(manifest.deployUnits.map(({ configFile }) => configFile)).size).toBe(4);
    expect(
      new Set(manifest.deployUnits.map(({ functionsDirectory }) => functionsDirectory)).size,
    ).toBe(4);
    for (const unit of manifest.deployUnits) {
      const source = config(unit);
      expect(source).toContain(`directory = "${unit.functionsDirectory}"`);
      expect(source).not.toContain('directory = "apps/cloud-web/netlify/functions"');
      expect(source).not.toMatch(/CLOUD_|DATABASE_URL|SUPABASE_SECRET|PRIVATE_KEY/u);
      expect(readdirSync(resolve(repositoryRoot, unit.functionsDirectory)).sort()).toEqual(
        [...unit.entrypoints].sort(),
      );
      expect(unit.requiredEnvironment).toEqual([...new Set(unit.requiredEnvironment)].sort());
    }
  });

  it("validates the checked bounded-serverless manifest and repository topology", () => {
    expect(parseNetlifyDeployManifest(structuredClone(manifest))).toEqual(manifest);
    expect(() => assertNetlifyDeployRepositoryPolicy(manifest, repositoryRoot)).not.toThrow();
  });

  it("pins every canonical Netlify config to the repository pnpm version", () => {
    const packageManager = (
      JSON.parse(readFileSync(resolve(repositoryRoot, "package.json"), "utf8")) as {
        packageManager?: string;
      }
    ).packageManager;
    const pnpmVersion = /^pnpm@(.+)$/u.exec(packageManager ?? "")?.[1];

    expect(pnpmVersion).toBe("11.20.0");
    for (const configFile of [
      "netlify.toml",
      "apps/cloud-web/netlify/sites/member/netlify.toml",
      "apps/cloud-web/netlify/sites/device/netlify.toml",
      "apps/cloud-web/netlify/sites/deletion-storage/netlify.toml",
      "apps/cloud-web/netlify/sites/retention/netlify.toml",
    ]) {
      expect(readFileSync(resolve(repositoryRoot, configFile), "utf8")).toContain(
        `PNPM_VERSION = "${pnpmVersion}"`,
      );
    }
  });

  it("fails closed when the manifest attempts a persistent runtime or workspace", () => {
    const persistentExecution = structuredClone(manifest) as unknown as {
      runtimePolicy: { executionModel: string };
    };
    persistentExecution.runtimePolicy.executionModel = "persistent-process";
    expect(policyErrorCode(() => parseNetlifyDeployManifest(persistentExecution))).toBe(
      "manifest_policy",
    );

    for (const runtimeClass of ["bullmq-worker", "blockchain-node", "long-lived-connection"]) {
      const candidate = structuredClone(manifest) as unknown as {
        deployUnits: Array<{ runtimeClass: string }>;
      };
      candidate.deployUnits[0]!.runtimeClass = runtimeClass;
      expect(policyErrorCode(() => parseNetlifyDeployManifest(candidate))).toBe("manifest_policy");
    }

    for (const functionsDirectory of ["apps/worker", "apps/cloud-bridge"]) {
      const candidate = structuredClone(manifest) as unknown as {
        deployUnits: Array<{ functionsDirectory: string }>;
      };
      candidate.deployUnits[1]!.functionsDirectory = functionsDirectory;
      expect(policyErrorCode(() => parseNetlifyDeployManifest(candidate))).toBe("manifest_policy");
    }

    const missingClass = structuredClone(manifest) as unknown as {
      deployUnits: Array<{ entrypointClasses: Record<string, string> }>;
    };
    delete missingClass.deployUnits[0]!.entrypointClasses["identity.ts"];
    expect(policyErrorCode(() => parseNetlifyDeployManifest(missingClass))).toBe("manifest_policy");
  });

  it("rejects persistent-workload attempts in Netlify configs and packages", () => {
    const device = manifest.deployUnits.find(({ id }) => id === "device")!;
    const deviceConfig = config(device);
    expect(() => assertNetlifyConfigPolicy(deviceConfig, "device")).not.toThrow();
    expect(
      policyErrorCode(() =>
        assertNetlifyConfigPolicy(
          `${deviceConfig}\n[context.production]\ncommand = "corepack pnpm --filter @agng/worker start"\n`,
          "device",
        ),
      ),
    ).toBe("config_policy");
    expect(
      policyErrorCode(() =>
        assertNetlifyConfigPolicy(
          `${deviceConfig}\n[context.production.environment]\nPROCESS_CLASS = "persistent-supervisor"\n`,
          "device",
        ),
      ),
    ).toBe("config_policy");

    expect(() =>
      assertNetlifySitePackagePolicy(
        { name: "@agng/netlify-device-site", version: "0.0.0", private: true },
        "@agng/netlify-device-site",
      ),
    ).not.toThrow();
    expect(
      policyErrorCode(() =>
        assertNetlifySitePackagePolicy(
          {
            name: "@agng/netlify-device-site",
            version: "0.0.0",
            private: true,
            dependencies: { bullmq: "5.79.3" },
          },
          "@agng/netlify-device-site",
        ),
      ),
    ).toBe("package_policy");

    const cloudWebPackage = JSON.parse(
      readFileSync(resolve(repositoryRoot, "apps/cloud-web/package.json"), "utf8"),
    ) as unknown;
    expect(() => assertCloudWebPackagePolicy(cloudWebPackage)).not.toThrow();
    for (const dependency of ["@agng/worker", "bullmq", "ioredis"]) {
      const candidate = structuredClone(cloudWebPackage) as {
        dependencies: Record<string, string>;
      };
      candidate.dependencies[dependency] = "workspace:*";
      expect(policyErrorCode(() => assertCloudWebPackagePolicy(candidate))).toBe("package_policy");
    }
    const scripted = structuredClone(cloudWebPackage) as { scripts: Record<string, string> };
    scripted.scripts.deploy = "node apps/cloud-bridge/src/launch-agent-cli.ts";
    expect(policyErrorCode(() => assertCloudWebPackagePolicy(scripted))).toBe("package_policy");
  });

  it("rejects forbidden persistent workspace and dependency paths in bundle evidence", () => {
    const unit = manifest.deployUnits.find(({ id }) => id === "device")!;
    const entrypoint = "device-gateway.ts";
    const declaredEntrypoint = resolve(repositoryRoot, unit.functionsDirectory, entrypoint);
    for (const forbiddenInput of [
      resolve(repositoryRoot, "apps/worker/src/index.ts"),
      resolve(repositoryRoot, "apps/cloud-bridge/src/supervisor.ts"),
      resolve(repositoryRoot, "apps/blockchain-node/src/index.ts"),
      resolve(repositoryRoot, "node_modules/.pnpm/bullmq@5.79.3/node_modules/bullmq/index.js"),
      resolve(repositoryRoot, "node_modules/.pnpm/ioredis@5.10.1/node_modules/ioredis/index.js"),
    ]) {
      expect(
        policyErrorCode(() =>
          assertNetlifyBundleInputPolicy(
            manifest,
            "device",
            entrypoint,
            [declaredEntrypoint, forbiddenInput],
            repositoryRoot,
          ),
        ),
      ).toBe("bundle_policy");
    }
    expect(
      policyErrorCode(() =>
        assertNetlifyBundleInputPolicy(manifest, "device", entrypoint, undefined, repositoryRoot),
      ),
    ).toBe("bundle_policy");
    expect(
      policyErrorCode(() =>
        assertNetlifyBundleInputPolicy(
          manifest,
          "device",
          entrypoint,
          [declaredEntrypoint, resolve(repositoryRoot, "../outside-repository.ts")],
          repositoryRoot,
        ),
      ),
    ).toBe("bundle_policy");
  });

  it("builds Next only for the member site and leaves function-only sites closed by default", () => {
    const [member, ...functionOnly] = manifest.deployUnits;
    expect(config(member!)).toContain("@agng/cloud-web build");
    expect(config(member!)).toContain('publish = "apps/cloud-web/.next"');
    for (const unit of functionOnly) {
      expect(config(unit)).toContain("@agng/cloud-web typecheck");
      expect(config(unit)).toContain('publish = "apps/cloud-web/netlify/function-only-public"');
      expect(config(unit)).not.toContain("@agng/cloud-web build");
      expect(config(unit)).toContain('for = "/*"');
      expect(config(unit)).toContain('Cache-Control = "private, no-store, max-age=0"');
      expect(config(unit)).toContain(
        "Content-Security-Policy = \"default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox\"",
      );
      expect(config(unit)).toContain(
        'Strict-Transport-Security = "max-age=31536000; includeSubDomains"',
      );
      expect(config(unit)).toContain('X-Content-Type-Options = "nosniff"');
      expect(config(unit)).toContain('X-Frame-Options = "DENY"');
      expect(config(unit)).toContain('X-Robots-Tag = "noindex, nofollow, noarchive"');
    }
  });

  it("makes Identity a member-site-only provider capability", () => {
    const identityUnits = manifest.deployUnits.filter(({ identity }) => identity === "required");
    expect(identityUnits.map(({ id }) => id)).toEqual(["member"]);
    expect(identityUnits[0]?.entrypoints).toContain("identity.ts");
    for (const unit of manifest.deployUnits.filter(({ identity }) => identity === "forbidden")) {
      expect(unit.entrypoints).not.toContain("identity.ts");
      for (const entrypoint of unit.entrypoints) {
        const source = readFileSync(
          resolve(repositoryRoot, unit.functionsDirectory, entrypoint),
          "utf8",
        );
        expect(source).not.toContain("@netlify/identity");
      }
    }
  });

  it("assigns every privileged database and deletion signing capability to one site", () => {
    const owners = (name: string) =>
      manifest.deployUnits
        .filter(({ requiredEnvironment }) => requiredEnvironment.includes(name))
        .map(({ id }) => id);
    expect(owners("CLOUD_DATABASE_URL_PORTAL_RUNTIME")).toEqual(["member"]);
    expect(owners("CLOUD_DATABASE_URL_DEVICE_RUNTIME")).toEqual(["device"]);
    expect(owners("CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME")).toEqual(["deletion-storage"]);
    expect(owners("CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME")).toEqual(["deletion-storage"]);
    expect(owners("CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME")).toEqual(["retention"]);
    expect(owners("CLOUD_SUPABASE_PROJECT_URL")).toEqual([
      "member",
      "device",
      "deletion-storage",
      "retention",
    ]);
    expect(owners("CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL")).toEqual([
      "deletion-storage",
    ]);
    expect(owners("CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL")).toEqual(["member"]);
    expect(owners("NEXT_PUBLIC_CLOUD_REGISTRATION_MODE")).toEqual(["member"]);
  });

  it("keeps the example environment equal to the exact deploy-unit name union", () => {
    const exampleNames = exampleEnvironment
      .split(/\r?\n/u)
      .map((line) => /^([A-Z0-9_]+)=/u.exec(line)?.[1])
      .filter((name): name is string => name !== undefined)
      .sort();
    const requiredNames = [
      ...new Set(manifest.deployUnits.flatMap(({ requiredEnvironment }) => requiredEnvironment)),
    ].sort();
    expect(exampleNames).toEqual(requiredNames);
    expect(exampleNames).not.toContain("NEXT_PUBLIC_CLOUD_SITE_ORIGIN");
    expect(exampleNames).not.toContain("NEXT_PUBLIC_CLOUD_BUILD_ID");
    expect(exampleEnvironment).toMatch(/^NEXT_PUBLIC_CLOUD_REGISTRATION_MODE=invite_only$/mu);

    for (const name of [
      "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
      "CLOUD_DATABASE_URL_DEVICE_RUNTIME",
      "CLOUD_DATABASE_URL_MAINTENANCE_RUNTIME",
      "CLOUD_DATABASE_URL_DELETION_MAINTENANCE_RUNTIME",
      "CLOUD_DATABASE_URL_OWNER_EXPORT_RUNTIME",
      "CLOUD_SUPABASE_SECRET_KEY",
      "CLOUD_IDENTITY_DELETION_ENDPOINT",
      "CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL",
      "CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL",
    ]) {
      expect(exampleEnvironment).toMatch(new RegExp(`^${name}=$`, "mu"));
    }
  });

  it("declares only source-consumed browser/build names on the member site", () => {
    const member = manifest.deployUnits.find(({ id }) => id === "member");
    expect(
      member?.requiredEnvironment.filter(
        (name) => name.startsWith("NEXT_PUBLIC_") || name === "PORTAL_RUNTIME_MODE",
      ),
    ).toEqual([
      "NEXT_PUBLIC_CLOUD_PORTAL_MODE",
      "NEXT_PUBLIC_CLOUD_PROTOCOL_ID",
      "NEXT_PUBLIC_CLOUD_REGISTRATION_MODE",
      "NEXT_PUBLIC_SUPABASE_URL",
      "PORTAL_RUNTIME_MODE",
    ]);
  });

  it("co-locates the schedule-only export worker without adding a fifth site or HTTP path", () => {
    const unit = manifest.deployUnits.find(({ id }) => id === "deletion-storage");
    expect(unit?.entrypoints).toContain("owner-export.ts");
    const deployEntrypoint = readFileSync(
      resolve(repositoryRoot, unit!.functionsDirectory, "owner-export.ts"),
      "utf8",
    );
    const sourceEntrypoint = readFileSync(
      resolve(repositoryRoot, "apps/cloud-web/netlify/functions/owner-export.ts"),
      "utf8",
    );
    expect(deployEntrypoint).toContain('from "../../functions/owner-export"');
    expect(sourceEntrypoint).toContain('schedule: "*/5 * * * *"');
    expect(sourceEntrypoint).not.toMatch(/path\s*:/u);
  });

  it("preserves exact deploy metadata through the pinned Netlify source parser", async () => {
    const parsedByUnit = new Map(
      await Promise.all(
        manifest.deployUnits.map(
          async (unit) => [unit.id, await parseDeployFunctions(unit)] as const,
        ),
      ),
    );
    for (const unit of manifest.deployUnits) {
      for (const parsedFunction of parsedByUnit.get(unit.id)!) {
        const entrypoint = `${parsedFunction.name}.ts`;
        assertNetlifyBundleInputPolicy(
          manifest,
          unit.id,
          entrypoint,
          parsedFunction.inputs,
          repositoryRoot,
        );
      }
    }
    const device = parserMetadata(parsedByUnit.get("device")!);
    const deletionStorage = parserMetadata(parsedByUnit.get("deletion-storage")!);
    const retention = parserMetadata(parsedByUnit.get("retention")!);
    const member = parserMetadata(parsedByUnit.get("member")!);

    expect(device).toEqual([
      {
        eventSubscriptions: [],
        name: "device-gateway",
        routes: [
          {
            pattern: "/bridge/v1/*",
            expression: "^\\/bridge\\/v1(?:\\/(.*))\\/?$",
            methods: [],
          },
        ],
        runtimeAPIVersion: 2,
        schedule: null,
        trafficRules: rateLimitTrafficRules(180),
      },
    ]);
    expect(deletionStorage).toEqual([
      {
        eventSubscriptions: [],
        name: "deletion-maintenance",
        routes: [],
        runtimeAPIVersion: 2,
        schedule: "*/15 * * * *",
        trafficRules: null,
      },
      {
        eventSubscriptions: [],
        name: "owner-export",
        routes: [],
        runtimeAPIVersion: 2,
        schedule: "*/5 * * * *",
        trafficRules: null,
      },
      {
        eventSubscriptions: [],
        name: "storage-maintenance",
        routes: [],
        runtimeAPIVersion: 2,
        schedule: "*/5 * * * *",
        trafficRules: null,
      },
    ]);
    expect(retention).toEqual([
      {
        eventSubscriptions: [],
        name: "retention-cleanup",
        routes: [],
        runtimeAPIVersion: 2,
        schedule: "@daily",
        trafficRules: null,
      },
    ]);
    expect(member).toEqual([
      {
        eventSubscriptions: [],
        name: "identity-deletion-command",
        routes: [
          {
            pattern: "/internal/v1/identity-deletions",
            literal: "/internal/v1/identity-deletions",
            methods: [],
          },
        ],
        runtimeAPIVersion: 2,
        schedule: null,
        trafficRules: rateLimitTrafficRules(30),
      },
      {
        eventSubscriptions: ["identity_validate", "identity_signup"],
        name: "identity",
        routes: [],
        runtimeAPIVersion: 2,
        schedule: null,
        trafficRules: null,
      },
      {
        eventSubscriptions: [],
        name: "member-gateway",
        routes: [
          {
            pattern: "/api/v1/*",
            expression: "^\\/api\\/v1(?:\\/(.*))\\/?$",
            methods: [],
          },
        ],
        runtimeAPIVersion: 2,
        schedule: null,
        trafficRules: rateLimitTrafficRules(120),
      },
    ]);
    // This case runs a real esbuild bundle via zip-it-and-ship-it for every
    // deploy unit concurrently. Measured on an idle machine: 4.4s to import the
    // packager plus ~22s of parallel bundling, ~26.5s wall; under vitest it lands
    // at ~30.4s. The previous 30s bound sat inside that margin, so the case failed
    // on any loaded machine while passing on a fast idle one. 120s is headroom, not
    // permission to be slow: a genuine regression in the bundler would still trip it.
  }, 120_000);
});
