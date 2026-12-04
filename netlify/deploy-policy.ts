import { existsSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";

export const NETLIFY_DEPLOY_MANIFEST_SCHEMA_VERSION = "agng-netlify-deploy-units-v2";
export const NETLIFY_RUNTIME_POLICY_VERSION = "agng-netlify-bounded-serverless-v1";

export const NETLIFY_ALLOWED_UNIT_CLASSES = [
  "function-only-serverless",
  "member-serverless",
] as const;
export const NETLIFY_ALLOWED_ENTRYPOINT_CLASSES = [
  "bounded-http-gateway",
  "bounded-identity-event",
  "bounded-scheduled-task",
] as const;
export const NETLIFY_FORBIDDEN_PERSISTENT_WORKLOAD_CLASSES = [
  "blockchain-indexer",
  "blockchain-node",
  "blockchain-relayer",
  "bullmq-worker",
  "daemon",
  "long-lived-connection",
  "long-lived-consumer",
  "persistent-supervisor",
  "persistent-worker",
  "queue-consumer",
] as const;
export const NETLIFY_FORBIDDEN_PACKAGE_NAMES = [
  "@agng/blockchain-indexer",
  "@agng/blockchain-node",
  "@agng/blockchain-relayer",
  "@agng/cloud-bridge",
  "@agng/worker",
  "bullmq",
  "ioredis",
] as const;
export const NETLIFY_FORBIDDEN_WORKSPACE_ROOTS = [
  "apps/blockchain-indexer",
  "apps/blockchain-node",
  "apps/blockchain-relayer",
  "apps/cloud-bridge",
  "apps/worker",
] as const;

export type NetlifyDeployUnitId = "member" | "device" | "deletion-storage" | "retention";
export type NetlifyDeployUnitClass = (typeof NETLIFY_ALLOWED_UNIT_CLASSES)[number];
export type NetlifyDeployEntrypointClass = (typeof NETLIFY_ALLOWED_ENTRYPOINT_CLASSES)[number];

export interface NetlifyRuntimePolicy {
  policyVersion: typeof NETLIFY_RUNTIME_POLICY_VERSION;
  executionModel: "bounded-serverless-only";
  allowedUnitClasses: NetlifyDeployUnitClass[];
  allowedEntrypointClasses: NetlifyDeployEntrypointClass[];
  forbiddenPersistentWorkloadClasses: string[];
  forbiddenPackageNames: string[];
  forbiddenWorkspaceRoots: string[];
}

export interface NetlifyDeployUnit {
  id: NetlifyDeployUnitId;
  configFile: string;
  functionsDirectory: string;
  identity: "required" | "forbidden";
  runtimeClass: NetlifyDeployUnitClass;
  entrypoints: string[];
  entrypointClasses: Record<string, NetlifyDeployEntrypointClass>;
  requiredEnvironment: string[];
}

export interface NetlifyDeployManifest {
  schemaVersion: typeof NETLIFY_DEPLOY_MANIFEST_SCHEMA_VERSION;
  runtimePolicy: NetlifyRuntimePolicy;
  deployUnits: NetlifyDeployUnit[];
}

export type NetlifyDeployPolicyErrorCode =
  | "bundle_policy"
  | "config_policy"
  | "manifest_policy"
  | "manifest_shape"
  | "package_policy"
  | "repository_policy";

export class NetlifyDeployPolicyError extends Error {
  readonly code: NetlifyDeployPolicyErrorCode;

  constructor(code: NetlifyDeployPolicyErrorCode, message: string) {
    super(message);
    this.name = "NetlifyDeployPolicyError";
    this.code = code;
  }
}

interface ExpectedDeployUnit {
  id: NetlifyDeployUnitId;
  configFile: string;
  functionsDirectory: string;
  identity: "required" | "forbidden";
  runtimeClass: NetlifyDeployUnitClass;
  entrypointClasses: Readonly<Record<string, NetlifyDeployEntrypointClass>>;
  packageDirectory: string;
  packageName: string;
  buildCommand: string;
  publishDirectory: string;
}

export const NETLIFY_EXPECTED_DEPLOY_UNITS: readonly ExpectedDeployUnit[] = [
  {
    id: "member",
    configFile: "netlify.toml",
    functionsDirectory: "apps/cloud-web/netlify/deploy/member",
    identity: "required",
    runtimeClass: "member-serverless",
    entrypointClasses: {
      "identity-deletion-command.ts": "bounded-http-gateway",
      "identity.ts": "bounded-identity-event",
      "member-gateway.ts": "bounded-http-gateway",
    },
    packageDirectory: "apps/cloud-web/netlify/sites/member",
    packageName: "@agng/netlify-member-site",
    buildCommand: "corepack pnpm --filter @agng/cloud-web build",
    publishDirectory: "apps/cloud-web/.next",
  },
  {
    id: "device",
    configFile: "netlify.device.toml",
    functionsDirectory: "apps/cloud-web/netlify/deploy/device",
    identity: "forbidden",
    runtimeClass: "function-only-serverless",
    entrypointClasses: {
      "device-gateway.ts": "bounded-http-gateway",
    },
    packageDirectory: "apps/cloud-web/netlify/sites/device",
    packageName: "@agng/netlify-device-site",
    buildCommand: "corepack pnpm --filter @agng/cloud-web typecheck",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
  },
  {
    id: "deletion-storage",
    configFile: "netlify.deletion-storage.toml",
    functionsDirectory: "apps/cloud-web/netlify/deploy/deletion-storage",
    identity: "forbidden",
    runtimeClass: "function-only-serverless",
    entrypointClasses: {
      "deletion-maintenance.ts": "bounded-scheduled-task",
      "owner-export.ts": "bounded-scheduled-task",
      "storage-maintenance.ts": "bounded-scheduled-task",
    },
    packageDirectory: "apps/cloud-web/netlify/sites/deletion-storage",
    packageName: "@agng/netlify-deletion-storage-site",
    buildCommand: "corepack pnpm --filter @agng/cloud-web typecheck",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
  },
  {
    id: "retention",
    configFile: "netlify.retention.toml",
    functionsDirectory: "apps/cloud-web/netlify/deploy/retention",
    identity: "forbidden",
    runtimeClass: "function-only-serverless",
    entrypointClasses: {
      "retention-cleanup.ts": "bounded-scheduled-task",
    },
    packageDirectory: "apps/cloud-web/netlify/sites/retention",
    packageName: "@agng/netlify-retention-site",
    buildCommand: "corepack pnpm --filter @agng/cloud-web typecheck",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
  },
] as const;

function fail(code: NetlifyDeployPolicyErrorCode, message: string): never {
  throw new NetlifyDeployPolicyError(code, message);
}

function assertCondition(
  condition: unknown,
  code: NetlifyDeployPolicyErrorCode,
  message: string,
): asserts condition {
  if (!condition) fail(code, message);
}

function plainRecord(
  value: unknown,
  code: NetlifyDeployPolicyErrorCode,
  context: string,
): Record<string, unknown> {
  assertCondition(
    typeof value === "object" && value !== null && !Array.isArray(value),
    code,
    `${context} must be an object`,
  );
  const prototype = Reflect.getPrototypeOf(value);
  assertCondition(
    prototype === Object.prototype || prototype === null,
    code,
    `${context} must be a plain data object`,
  );
  for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
    assertCondition("value" in descriptor, code, `${context}.${key} must be a data property`);
  }
  return value as Record<string, unknown>;
}

function assertExactKeys(
  record: Record<string, unknown>,
  expectedKeys: readonly string[],
  code: NetlifyDeployPolicyErrorCode,
  context: string,
): void {
  const actual = Object.keys(record).sort();
  const expected = [...expectedKeys].sort();
  assertCondition(
    isDeepStrictEqual(actual, expected),
    code,
    `${context} keys do not match the closed policy schema`,
  );
}

function stringArray(
  value: unknown,
  code: NetlifyDeployPolicyErrorCode,
  context: string,
): string[] {
  assertCondition(Array.isArray(value), code, `${context} must be an array`);
  assertCondition(value.length <= 1_000, code, `${context} is unexpectedly large`);
  const result = value.map((item, index) => {
    assertCondition(
      typeof item === "string" && item.length > 0 && item.length <= 512,
      code,
      `${context}[${index}] must be a bounded non-empty string`,
    );
    return item;
  });
  return result;
}

function assertExactValue(
  actual: unknown,
  expected: unknown,
  code: NetlifyDeployPolicyErrorCode,
  context: string,
): void {
  assertCondition(
    isDeepStrictEqual(actual, expected),
    code,
    `${context} does not match the permanent bounded-serverless policy`,
  );
}

function expectedUnit(id: string): ExpectedDeployUnit {
  const expected = NETLIFY_EXPECTED_DEPLOY_UNITS.find((unit) => unit.id === id);
  if (expected === undefined) fail("manifest_policy", `Unknown Netlify deploy unit: ${id}`);
  return expected;
}

export function parseNetlifyDeployManifest(candidate: unknown): NetlifyDeployManifest {
  const manifest = plainRecord(candidate, "manifest_shape", "deploy manifest");
  assertExactKeys(
    manifest,
    ["schemaVersion", "runtimePolicy", "deployUnits"],
    "manifest_shape",
    "deploy manifest",
  );
  assertExactValue(
    manifest.schemaVersion,
    NETLIFY_DEPLOY_MANIFEST_SCHEMA_VERSION,
    "manifest_shape",
    "deploy manifest schemaVersion",
  );

  const policy = plainRecord(manifest.runtimePolicy, "manifest_shape", "runtimePolicy");
  assertExactKeys(
    policy,
    [
      "policyVersion",
      "executionModel",
      "allowedUnitClasses",
      "allowedEntrypointClasses",
      "forbiddenPersistentWorkloadClasses",
      "forbiddenPackageNames",
      "forbiddenWorkspaceRoots",
    ],
    "manifest_shape",
    "runtimePolicy",
  );
  assertExactValue(
    policy.policyVersion,
    NETLIFY_RUNTIME_POLICY_VERSION,
    "manifest_policy",
    "runtimePolicy.policyVersion",
  );
  assertExactValue(
    policy.executionModel,
    "bounded-serverless-only",
    "manifest_policy",
    "runtimePolicy.executionModel",
  );
  assertExactValue(
    stringArray(policy.allowedUnitClasses, "manifest_shape", "runtimePolicy.allowedUnitClasses"),
    NETLIFY_ALLOWED_UNIT_CLASSES,
    "manifest_policy",
    "runtimePolicy.allowedUnitClasses",
  );
  assertExactValue(
    stringArray(
      policy.allowedEntrypointClasses,
      "manifest_shape",
      "runtimePolicy.allowedEntrypointClasses",
    ),
    NETLIFY_ALLOWED_ENTRYPOINT_CLASSES,
    "manifest_policy",
    "runtimePolicy.allowedEntrypointClasses",
  );
  assertExactValue(
    stringArray(
      policy.forbiddenPersistentWorkloadClasses,
      "manifest_shape",
      "runtimePolicy.forbiddenPersistentWorkloadClasses",
    ),
    NETLIFY_FORBIDDEN_PERSISTENT_WORKLOAD_CLASSES,
    "manifest_policy",
    "runtimePolicy.forbiddenPersistentWorkloadClasses",
  );
  assertExactValue(
    stringArray(
      policy.forbiddenPackageNames,
      "manifest_shape",
      "runtimePolicy.forbiddenPackageNames",
    ),
    NETLIFY_FORBIDDEN_PACKAGE_NAMES,
    "manifest_policy",
    "runtimePolicy.forbiddenPackageNames",
  );
  assertExactValue(
    stringArray(
      policy.forbiddenWorkspaceRoots,
      "manifest_shape",
      "runtimePolicy.forbiddenWorkspaceRoots",
    ),
    NETLIFY_FORBIDDEN_WORKSPACE_ROOTS,
    "manifest_policy",
    "runtimePolicy.forbiddenWorkspaceRoots",
  );

  assertCondition(
    Array.isArray(manifest.deployUnits),
    "manifest_shape",
    "deployUnits must be an array",
  );
  assertCondition(
    manifest.deployUnits.length === NETLIFY_EXPECTED_DEPLOY_UNITS.length,
    "manifest_policy",
    "deployUnits must contain exactly the four bounded Netlify sites",
  );

  for (const [index, candidateUnit] of manifest.deployUnits.entries()) {
    const unit = plainRecord(candidateUnit, "manifest_shape", `deployUnits[${index}]`);
    assertExactKeys(
      unit,
      [
        "id",
        "configFile",
        "functionsDirectory",
        "identity",
        "runtimeClass",
        "entrypoints",
        "entrypointClasses",
        "requiredEnvironment",
      ],
      "manifest_shape",
      `deployUnits[${index}]`,
    );
    const expected = NETLIFY_EXPECTED_DEPLOY_UNITS[index]!;
    for (const key of [
      "id",
      "configFile",
      "functionsDirectory",
      "identity",
      "runtimeClass",
    ] as const) {
      assertExactValue(unit[key], expected[key], "manifest_policy", `deployUnits[${index}].${key}`);
    }

    const entrypoints = stringArray(
      unit.entrypoints,
      "manifest_shape",
      `deployUnits[${index}].entrypoints`,
    );
    assertExactValue(
      entrypoints,
      Object.keys(expected.entrypointClasses),
      "manifest_policy",
      `deployUnits[${index}].entrypoints`,
    );
    const entrypointClasses = plainRecord(
      unit.entrypointClasses,
      "manifest_shape",
      `deployUnits[${index}].entrypointClasses`,
    );
    assertExactValue(
      entrypointClasses,
      expected.entrypointClasses,
      "manifest_policy",
      `deployUnits[${index}].entrypointClasses`,
    );

    const requiredEnvironment = stringArray(
      unit.requiredEnvironment,
      "manifest_shape",
      `deployUnits[${index}].requiredEnvironment`,
    );
    assertCondition(
      requiredEnvironment.every((name) => /^[A-Z][A-Z0-9_]*$/u.test(name)),
      "manifest_shape",
      `deployUnits[${index}].requiredEnvironment contains an invalid name`,
    );
    assertExactValue(
      requiredEnvironment,
      [...new Set(requiredEnvironment)].sort(),
      "manifest_policy",
      `deployUnits[${index}].requiredEnvironment`,
    );
  }

  return candidate as NetlifyDeployManifest;
}

function stripTomlComment(line: string): string {
  let quote: '"' | "'" | undefined;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index]!;
    if (quote === '"' && character === "\\" && !escaped) {
      escaped = true;
      continue;
    }
    if ((character === '"' || character === "'") && !escaped) {
      quote = quote === undefined ? character : quote === character ? undefined : quote;
    }
    if (character === "#" && quote === undefined) return line.slice(0, index);
    escaped = false;
  }
  return line;
}

function quotedAssignments(source: string, key: string, unitId: string): string[] {
  const values: string[] = [];
  for (const rawLine of source.split(/\r?\n/u)) {
    const line = stripTomlComment(rawLine).trim();
    if (!new RegExp(`^${key}\\s*=`, "u").test(line)) continue;
    const match = new RegExp(`^${key}\\s*=\\s*"([^"\\r\\n]*)"\\s*$`, "u").exec(line);
    assertCondition(match !== null, "config_policy", `${unitId} has a malformed ${key} assignment`);
    values.push(match[1]!);
  }
  return values;
}

function forbiddenToken(source: string): string | undefined {
  const normalized = source.replaceAll("\\", "/").toLowerCase();
  const tokens = [
    ...NETLIFY_FORBIDDEN_PERSISTENT_WORKLOAD_CLASSES,
    ...NETLIFY_FORBIDDEN_PACKAGE_NAMES,
    ...NETLIFY_FORBIDDEN_WORKSPACE_ROOTS,
  ];
  return tokens.find((token) => normalized.includes(token.toLowerCase()));
}

export function assertNetlifyConfigPolicy(source: string, unitId: NetlifyDeployUnitId): void {
  assertCondition(
    typeof source === "string" && source.length > 0 && source.length <= 100_000,
    "config_policy",
    `${unitId} config must be bounded text`,
  );
  const expected = expectedUnit(unitId);
  const uncommented = source.split(/\r?\n/u).map(stripTomlComment).join("\n");
  const token = forbiddenToken(uncommented);
  assertCondition(
    token === undefined,
    "config_policy",
    `${unitId} config references forbidden persistent workload token ${token ?? "unknown"}`,
  );
  assertCondition(
    !/^\s*\[\[?\s*edge_functions(?:\.|\]|\s)/imu.test(uncommented),
    "config_policy",
    `${unitId} config declares an unmanifested edge function`,
  );
  assertExactValue(
    quotedAssignments(uncommented, "command", unitId),
    [expected.buildCommand],
    "config_policy",
    `${unitId} config build command`,
  );
  assertExactValue(
    quotedAssignments(uncommented, "publish", unitId),
    [expected.publishDirectory],
    "config_policy",
    `${unitId} config publish directory`,
  );
  assertExactValue(
    quotedAssignments(uncommented, "directory", unitId),
    [expected.functionsDirectory],
    "config_policy",
    `${unitId} config functions directory`,
  );
  assertExactValue(
    quotedAssignments(uncommented, "node_bundler", unitId),
    ["esbuild"],
    "config_policy",
    `${unitId} config function bundler`,
  );
}

export function assertNetlifySitePackagePolicy(candidate: unknown, expectedName: string): void {
  const packageJson = plainRecord(candidate, "package_policy", `${expectedName} package.json`);
  assertExactKeys(
    packageJson,
    ["name", "version", "private"],
    "package_policy",
    `${expectedName} package.json`,
  );
  assertExactValue(
    packageJson.name,
    expectedName,
    "package_policy",
    `${expectedName} package name`,
  );
  assertExactValue(packageJson.version, "0.0.0", "package_policy", `${expectedName} version`);
  assertExactValue(packageJson.private, true, "package_policy", `${expectedName} private flag`);
}

export function assertCloudWebPackagePolicy(candidate: unknown): void {
  const packageJson = plainRecord(candidate, "package_policy", "@agng/cloud-web package.json");
  for (const dependencyField of [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ]) {
    const dependencies = packageJson[dependencyField];
    if (dependencies === undefined) continue;
    const dependencyMap = plainRecord(
      dependencies,
      "package_policy",
      `@agng/cloud-web ${dependencyField}`,
    );
    for (const packageName of Object.keys(dependencyMap)) {
      assertCondition(
        !NETLIFY_FORBIDDEN_PACKAGE_NAMES.includes(
          packageName as (typeof NETLIFY_FORBIDDEN_PACKAGE_NAMES)[number],
        ),
        "package_policy",
        `@agng/cloud-web depends on forbidden persistent package ${packageName}`,
      );
    }
  }
  const scripts = packageJson.scripts;
  if (scripts !== undefined) {
    const scriptMap = plainRecord(scripts, "package_policy", "@agng/cloud-web scripts");
    for (const [name, value] of Object.entries(scriptMap)) {
      assertCondition(typeof value === "string", "package_policy", `script ${name} must be text`);
      const token = forbiddenToken(value);
      assertCondition(
        token === undefined,
        "package_policy",
        `@agng/cloud-web script ${name} references forbidden persistent workload token ${token ?? "unknown"}`,
      );
    }
  }
}

function isWithin(root: string, candidate: string): boolean {
  const child = relative(root, candidate);
  return child === "" || (!child.startsWith("..") && !isAbsolute(child));
}

function assertRepositoryPath(repositoryRoot: string, candidate: string, context: string): string {
  const absolute = resolve(repositoryRoot, candidate);
  assertCondition(existsSync(absolute), "repository_policy", `${context} is missing`);
  const resolved = realpathSync(absolute);
  assertCondition(
    isWithin(repositoryRoot, resolved),
    "repository_policy",
    `${context} resolves outside the repository`,
  );
  return resolved;
}

export function assertNetlifyDeployRepositoryPolicy(
  manifest: NetlifyDeployManifest,
  repositoryRootInput: string,
): void {
  const repositoryRoot = realpathSync(repositoryRootInput);
  parseNetlifyDeployManifest(manifest);
  const cloudWebPackagePath = assertRepositoryPath(
    repositoryRoot,
    "apps/cloud-web/package.json",
    "@agng/cloud-web package.json",
  );
  assertCloudWebPackagePolicy(JSON.parse(readFileSync(cloudWebPackagePath, "utf8")) as unknown);

  for (const unit of manifest.deployUnits) {
    const expected = expectedUnit(unit.id);
    const configPath = assertRepositoryPath(repositoryRoot, unit.configFile, `${unit.id} config`);
    const configSource = readFileSync(configPath, "utf8");
    assertNetlifyConfigPolicy(configSource, unit.id);

    const siteConfigPath = assertRepositoryPath(
      repositoryRoot,
      `${expected.packageDirectory}/netlify.toml`,
      `${unit.id} site config`,
    );
    assertExactValue(
      readFileSync(siteConfigPath, "utf8"),
      configSource,
      "repository_policy",
      `${unit.id} root and site configs`,
    );
    const sitePackagePath = assertRepositoryPath(
      repositoryRoot,
      `${expected.packageDirectory}/package.json`,
      `${unit.id} site package.json`,
    );
    assertNetlifySitePackagePolicy(
      JSON.parse(readFileSync(sitePackagePath, "utf8")) as unknown,
      expected.packageName,
    );

    const functionsDirectory = assertRepositoryPath(
      repositoryRoot,
      unit.functionsDirectory,
      `${unit.id} functions directory`,
    );
    assertExactValue(
      readdirSync(functionsDirectory).sort(),
      [...unit.entrypoints].sort(),
      "repository_policy",
      `${unit.id} deploy entrypoints`,
    );
    for (const entrypoint of unit.entrypoints) {
      const entrypointPath = assertRepositoryPath(
        repositoryRoot,
        `${unit.functionsDirectory}/${entrypoint}`,
        `${unit.id}/${entrypoint}`,
      );
      assertCondition(
        isWithin(functionsDirectory, entrypointPath),
        "repository_policy",
        `${unit.id}/${entrypoint} resolves outside its declared deploy directory`,
      );
    }
  }
}

function normalizedPath(path: string): string {
  return path.replaceAll("\\", "/");
}

function forbiddenBundlePackage(path: string): string | undefined {
  const normalized = `/${normalizedPath(path)}/`;
  for (const packageName of NETLIFY_FORBIDDEN_PACKAGE_NAMES) {
    if (normalized.includes(`/node_modules/${packageName}/`)) return packageName;
    const pnpmName = packageName.replace("/", "+");
    if (normalized.includes(`/node_modules/.pnpm/${pnpmName}@`)) return packageName;
  }
  return undefined;
}

function forbiddenBundleRoot(repositoryRoot: string, path: string): string | undefined {
  return NETLIFY_FORBIDDEN_WORKSPACE_ROOTS.find((root) =>
    isWithin(resolve(repositoryRoot, root), path),
  );
}

export function assertNetlifyBundleInputPolicy(
  manifest: NetlifyDeployManifest,
  unitId: NetlifyDeployUnitId,
  entrypoint: string,
  inputs: readonly string[] | undefined,
  repositoryRootInput: string,
): void {
  parseNetlifyDeployManifest(manifest);
  const repositoryRoot = realpathSync(repositoryRootInput);
  const unit = manifest.deployUnits.find((candidate) => candidate.id === unitId);
  assertCondition(unit !== undefined, "bundle_policy", `Unknown deploy unit ${unitId}`);
  assertCondition(
    unit.entrypoints.includes(entrypoint),
    "bundle_policy",
    `${unitId}/${entrypoint} is not a declared bounded entrypoint`,
  );
  assertCondition(
    Array.isArray(inputs) && inputs.length > 0 && inputs.length <= 100_000,
    "bundle_policy",
    `${unitId}/${entrypoint} is missing bounded bundle-input evidence`,
  );

  const declaredEntrypoint = realpathSync(
    resolve(repositoryRoot, unit.functionsDirectory, entrypoint),
  );
  let includesDeclaredEntrypoint = false;
  for (const [index, input] of inputs.entries()) {
    assertCondition(
      typeof input === "string" && input.length > 0 && input.length <= 8_192,
      "bundle_policy",
      `${unitId}/${entrypoint} input ${index} is invalid`,
    );
    const lexicalPath = isAbsolute(input) ? resolve(input) : resolve(repositoryRoot, input);
    assertCondition(
      isWithin(repositoryRoot, lexicalPath),
      "bundle_policy",
      `${unitId}/${entrypoint} input ${index} escapes the repository`,
    );
    const resolvedPath = existsSync(lexicalPath) ? realpathSync(lexicalPath) : lexicalPath;
    assertCondition(
      isWithin(repositoryRoot, resolvedPath),
      "bundle_policy",
      `${unitId}/${entrypoint} input ${index} escapes through a symlink`,
    );
    for (const candidatePath of [lexicalPath, resolvedPath]) {
      const forbiddenRoot = forbiddenBundleRoot(repositoryRoot, candidatePath);
      assertCondition(
        forbiddenRoot === undefined,
        "bundle_policy",
        `${unitId}/${entrypoint} includes forbidden persistent workspace ${forbiddenRoot ?? "unknown"}`,
      );
      const forbiddenPackage = forbiddenBundlePackage(candidatePath);
      assertCondition(
        forbiddenPackage === undefined,
        "bundle_policy",
        `${unitId}/${entrypoint} includes forbidden persistent package ${forbiddenPackage ?? "unknown"}`,
      );
    }
    if (resolvedPath === declaredEntrypoint) includesDeclaredEntrypoint = true;
  }
  assertCondition(
    includesDeclaredEntrypoint,
    "bundle_policy",
    `${unitId}/${entrypoint} bundle inputs omit the declared entrypoint`,
  );
}
