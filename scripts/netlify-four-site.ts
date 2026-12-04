import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { z } from "zod";

import {
  assertNetlifyDeployRepositoryPolicy,
  parseNetlifyDeployManifest,
} from "../netlify/deploy-policy";
import {
  SAFE_BASELINE_404_BYTES,
  SAFE_BASELINE_404_PATH,
  SAFE_BASELINE_404_SHA256,
  SAFE_BASELINE_VERSION,
  expectedSafeBaselineProviderProjection,
  validateVersionedSafeBaseline,
} from "./netlify-safe-baseline-core.mjs";
import {
  beginSafeBaselineStep,
  completeSafeBaselineStep,
  createSafeBaselineReleaseIdentity as createCheckpointReleaseIdentity,
  ensureSafeBaselineRoleCheckpoint,
  identifySafeBaselineDeploy,
  readSafeBaselineRoleCheckpoint,
  reconcileSafeBaselineDeployCandidate,
} from "./netlify-safe-baseline-checkpoint.mjs";
import {
  projectProviderReadback,
  readProjectedProviderResponse,
} from "./provider-response-projector.mjs";
import {
  assertCompletedSafeReleaseProof,
  EXPECTED_SAFE_BASELINE_MANUAL_DASHBOARD_GATE,
  SAFE_RELEASE_EVIDENCE_PATH,
  SAFE_RELEASE_SEAL_DIRECTORY,
  SAFE_RELEASE_SEAL_SCHEMA,
} from "./netlify-guarded-launcher.mjs";

export const NETLIFY_CLI_VERSION = "26.2.0";
export const NETLIFY_CLI_PACKAGE = `netlify-cli@${NETLIFY_CLI_VERSION}`;
export const PINNED_NODE_EXECUTABLE = "/private/tmp/agng-runtime/bin/node";
export const NETLIFY_CLI_PATCH_SENTINEL = "AGNG_GUARDED_DEPLOY_PATCH_V1";
export const NETLIFY_CLI_PATCH_SHA256 =
  "ee597bbf8a545134764472577e2c122a58d349051b10507b24e59e088834c772";
export const NETLIFY_CLI_DEPLOY_COMMAND_SOURCE_SHA256 =
  "9c0d46759d93d0bc6e316e0be10f081404e972a7b929ea337de50226b4a739d3";
export const NETLIFY_CLI_DEPLOY_SITE_SOURCE_SHA256 =
  "99e60da7522facc04fd3b47be8a9aab905217cc60f7611e5eb963e51bac96f46";
export const NETLIFY_CLI_GUARD_SOURCE_SHA256 =
  "db4f668aadfa2863230199d128c24592d0f7ab10d85fc09952c44cbc3d2b578f";
export const NETLIFY_CLI_HASH_FNS_SOURCE_SHA256 =
  "a4d14384ea9c45459b1b86d5ef586a8d3de613edc782465763e6bef90ef07003";
export const NETLIFY_CLI_INSTRUMENTATION_SENTINEL = "AGNG_ZISI_INSTRUMENTATION_DISABLED_V1";
export const NETLIFY_CLI_FEATURE_FLAGS_SOURCE_SHA256 =
  "f7108dec83fa91f04010ef2e00c393337c2660d3cd06489b8b1489d6904671d5";
export const NETLIFY_FUNCTION_PACKAGER_VERSION = "14.7.1";
export const NETLIFY_FUNCTION_PACKAGER_PATCH_SENTINEL = "AGNG_NFT_V2_TYPESCRIPT_ALIAS_PATCH_V1";
export const NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL =
  "AGNG_BUNDLE_INPUT_MANIFEST_PATCH_V1";
export const NETLIFY_FUNCTION_PACKAGER_PATCH_SHA256 =
  "663a6d0d27aa1b564e88e5ebf6c1a844225ac036b5db0508062c898610e48e38";
export const NETLIFY_FUNCTION_PACKAGER_SOURCE_SHA256 =
  "4f39d5f9343d3c99779bc47286ee8979d8b66a043f3aa57043254723d3a9f940";
export const NETLIFY_FUNCTION_PACKAGER_MANIFEST_SOURCE_SHA256 =
  "a8cf8c29663683d06e1c2582d7a92844a8c326cf01103d8fb76960fdf500612b";
export const NETLIFY_FUNCTION_PACKAGER_ESBUILD_SOURCE_SHA256 =
  "5cd21d5700bd79f5fedf758dd3563e0f377f12f8b665805d21fc818c49494290";
export const NETLIFY_BUILD_VERSION = "35.15.0";
export const NETLIFY_BUILD_PATCH_SENTINEL = "AGNG_FROZEN_BLOB_UPLOAD_V1";
export const NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL =
  "AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1";
export const NETLIFY_BUILD_PATCH_SHA256 =
  "81072eb6e58e61be730752a075db6d7ac4005252f54eccba2674e973938d907f";
export const NETLIFY_BUILD_ROOT_SOURCE_SHA256 =
  "cb00c46a1409c112c5f9d2101aca95ce091aff3cdb4f1742255e6254c02aa1b2";
export const NETLIFY_BUILD_BLOB_UPLOADER_SOURCE_SHA256 =
  "2cbb212290f602117c3f231a7800ff8a1e6b55a97230278f2ffde5376af7c71d";
export const TARGET_SCHEMA_VERSION = "agng-netlify-manual-targets-v1";
export const ARTIFACT_EVIDENCE_SCHEMA_VERSION = "agng-netlify-artifact-evidence-v1";
export const PREUPLOAD_EVIDENCE_SCHEMA_VERSION = "agng-netlify-preupload-evidence-v4";
export const FIXED_ARTIFACT_EVIDENCE_BASE_PATH = "apps/cloud-web/netlify/artifacts.local";
export const FIXED_SAFE_RELEASE_EVIDENCE_BASE_PATH = SAFE_RELEASE_EVIDENCE_PATH;
export const NETLIFY_GUARD_MODULE_PATH = "apps/cloud-web/netlify/artifact-guard/index.js";
export const NETLIFY_GUARD_CORE_MODULE_PATH =
  "apps/cloud-web/scripts/netlify-safe-baseline-core.mjs";
export const NETLIFY_DEPLOY_ID_PATTERN = /^[0-9a-f]{24}$/u;
export const NETLIFY_SAFE_BASELINE_DEPLOY_MODE = "safe-baseline-v1";
export const NETLIFY_LIVE_PROXY_DEPLOY_MODE = "live-proxy-v1";
export const NETLIFY_SAFE_BASELINE_MODE_ENVIRONMENT_NAME = "AGNG_NETLIFY_DEPLOY_MODE";
export const SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA_VERSION =
  "agng-netlify-safe-baseline-preupload-evidence-v1";
export const SAFE_BASELINE_CONTAINMENT_REQUIRED_CODE = "AGNG_NETLIFY_CONTAINMENT_REQUIRED";
export const REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG =
  "--authorize-delete-exact-rejected-invocation-candidate";
export const CORRECTED_DEPLOY_CONTAINMENT_POLICY = "agng-netlify-corrected-deploy-containment-v1";
export const REJECTED_DEPLOY_RECEIPT_SCHEMA_VERSION = "agng-netlify-rejected-deploy-receipt-v1";
export const REJECTED_DEPLOY_RECEIPT_DIRECTORY = "rejected-deploy-receipts-v1";
export const CORRECTED_DEPLOY_ATTEMPT_SCHEMA_VERSION = "agng-netlify-corrected-deploy-attempt-v1";
export const CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME = "provider-attempt-claim.json";

const MEMBER_DEPLOY_CONFIG_UPLOAD_PATH = ".netlify/deploy-config/deploy-config.json";
const MEMBER_DEPLOY_CONFIG_SOURCE_PATH =
  "apps/cloud-web/netlify/sites/member/.netlify/deploy-config/deploy-config.json";
const MEMBER_DEPLOY_CONFIG_BYTES = 158;
const MEMBER_DEPLOY_CONFIG_SHA256 =
  "9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d";

const SITE_UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

const NETLIFY_GUARD_ENVIRONMENT_NAMES = {
  commit: "AGNG_ARTIFACT_GUARD_COMMIT",
  evidenceBase: "AGNG_ARTIFACT_GUARD_EVIDENCE_BASE_PATH",
  invocationId: "AGNG_ARTIFACT_GUARD_INVOCATION_ID",
  module: "AGNG_NETLIFY_GUARD_MODULE",
  moduleSha256: "AGNG_NETLIFY_GUARD_MODULE_SHA256",
  coreModule: "AGNG_NETLIFY_GUARD_CORE_MODULE",
  coreModuleSha256: "AGNG_NETLIFY_GUARD_CORE_MODULE_SHA256",
  nonce: "AGNG_NETLIFY_GUARD_NONCE",
  unit: "AGNG_NETLIFY_GUARD_UNIT",
  liveProxyArtifactEvidenceSha256: "AGNG_LIVE_PROXY_ARTIFACT_EVIDENCE_SHA256",
} as const;

const DEPLOY_UNIT_IDS = ["member", "device", "deletion-storage", "retention"] as const;
export type DeployUnitId = (typeof DEPLOY_UNIT_IDS)[number];

// The public member surface is last so a partial first rollout never exposes a portal whose
// supporting signed/scheduled surfaces failed to deploy.
export const DEPLOY_ORDER: readonly DeployUnitId[] = [
  "device",
  "deletion-storage",
  "retention",
  "member",
];
export const ROLLBACK_ORDER: readonly DeployUnitId[] = [...DEPLOY_ORDER].reverse();

const EXPECTED_LAYOUT = [
  {
    id: "member",
    configFile: "netlify.toml",
    packageDirectory: "apps/cloud-web/netlify/sites/member",
    packageName: "@agng/netlify-member-site",
    publishDirectory: "apps/cloud-web/.next",
    functionsDirectory: "apps/cloud-web/netlify/deploy/member",
    identity: "required",
  },
  {
    id: "device",
    configFile: "netlify.device.toml",
    packageDirectory: "apps/cloud-web/netlify/sites/device",
    packageName: "@agng/netlify-device-site",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
    functionsDirectory: "apps/cloud-web/netlify/deploy/device",
    identity: "forbidden",
  },
  {
    id: "deletion-storage",
    configFile: "netlify.deletion-storage.toml",
    packageDirectory: "apps/cloud-web/netlify/sites/deletion-storage",
    packageName: "@agng/netlify-deletion-storage-site",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
    functionsDirectory: "apps/cloud-web/netlify/deploy/deletion-storage",
    identity: "forbidden",
  },
  {
    id: "retention",
    configFile: "netlify.retention.toml",
    packageDirectory: "apps/cloud-web/netlify/sites/retention",
    packageName: "@agng/netlify-retention-site",
    publishDirectory: "apps/cloud-web/netlify/function-only-public",
    functionsDirectory: "apps/cloud-web/netlify/deploy/retention",
    identity: "forbidden",
  },
] as const;
export const RUNNER_OWNED_BUILD_OUTPUT_PATHS = Object.freeze([
  "apps/cloud-web/.next",
  ...EXPECTED_LAYOUT.map(({ packageDirectory }) => `${packageDirectory}/.netlify`),
]);

const EnvironmentNameSchema = z.string().regex(/^[A-Z][A-Z0-9_]*$/u);
const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/u);
const DeployUnitIdSchema = z.enum(DEPLOY_UNIT_IDS);
const DeployUnitSchema = z
  .object({
    id: DeployUnitIdSchema,
    configFile: z.string().min(1),
    functionsDirectory: z.string().min(1),
    identity: z.enum(["required", "forbidden"]),
    runtimeClass: z.enum(["function-only-serverless", "member-serverless"]),
    entrypoints: z.array(z.string().min(1)).min(1),
    entrypointClasses: z.record(
      z.string().min(1),
      z.enum(["bounded-http-gateway", "bounded-identity-event", "bounded-scheduled-task"]),
    ),
    requiredEnvironment: z.array(EnvironmentNameSchema).min(1),
  })
  .strict();
const DeployManifestSchema = z
  .object({
    schemaVersion: z.literal("agng-netlify-deploy-units-v2"),
    runtimePolicy: z
      .object({
        policyVersion: z.literal("agng-netlify-bounded-serverless-v1"),
        executionModel: z.literal("bounded-serverless-only"),
        allowedUnitClasses: z.tuple([
          z.literal("function-only-serverless"),
          z.literal("member-serverless"),
        ]),
        allowedEntrypointClasses: z.tuple([
          z.literal("bounded-http-gateway"),
          z.literal("bounded-identity-event"),
          z.literal("bounded-scheduled-task"),
        ]),
        forbiddenPersistentWorkloadClasses: z.array(z.string().min(1)).min(1),
        forbiddenPackageNames: z.array(z.string().min(1)).min(1),
        forbiddenWorkspaceRoots: z.array(z.string().min(1)).min(1),
      })
      .strict(),
    deployUnits: z.array(DeployUnitSchema).length(DEPLOY_UNIT_IDS.length),
  })
  .strict();
const SitePackageSchema = z
  .object({
    name: z.string().min(1),
    version: z.literal("0.0.0"),
    private: z.literal(true),
  })
  .strict();

const RejectedDeployReceiptSchema = z
  .object({
    schemaVersion: z.literal(REJECTED_DEPLOY_RECEIPT_SCHEMA_VERSION),
    state: z.enum([
      "baseline_restored_candidate_live",
      "delete_started",
      "delete_retried",
      "deleted_verified",
    ]),
    credentialContainment: z.literal("required_unverified"),
    releaseId: Sha256Schema,
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    unitId: DeployUnitIdSchema,
    siteId: z.string().regex(SITE_UUID_PATTERN),
    deployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN),
    invocationId: z
      .string()
      .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu),
    attemptTitle: z.string().min(1).max(256),
    safeReleaseSealSha256: Sha256Schema,
    providerAttemptJournalSha256: Sha256Schema,
    artifactFunctions: z.array(z.unknown()),
    artifactFunctionNames: z.array(z.string().regex(/^[_A-Za-z0-9][-_A-Za-z0-9]{0,127}$/u)),
    artifactFunctionsSha256: Sha256Schema,
    atomicProbePaths: z.array(z.string().min(1).max(1_024)).min(1),
    credentialEnvironmentNames: z.array(EnvironmentNameSchema).min(1),
    deleteAttempt: z.number().int().min(0).max(2),
    priorReceiptSha256: Sha256Schema.nullable(),
    receiptSha256: Sha256Schema,
  })
  .strict();

export type RejectedDeployReceipt = z.infer<typeof RejectedDeployReceiptSchema>;

const CorrectedDeployAttemptJournalSchema = z
  .object({
    schemaVersion: z.literal(CORRECTED_DEPLOY_ATTEMPT_SCHEMA_VERSION),
    state: z.enum(["provider_attempt_started", "provider_attempt_closed"]),
    outcome: z.enum(["accepted", "contained"]).nullable(),
    releaseId: Sha256Schema,
    safeReleaseSealSha256: Sha256Schema,
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    unitId: DeployUnitIdSchema,
    siteId: z.string().regex(SITE_UUID_PATTERN),
    invocationId: z
      .string()
      .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu),
    attemptTitle: z.string().min(1).max(256),
    deployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN).nullable(),
    priorJournalSha256: Sha256Schema.nullable(),
    journalSha256: Sha256Schema,
  })
  .strict();

type CorrectedDeployAttemptJournal = z.infer<typeof CorrectedDeployAttemptJournalSchema>;

export type CorrectedDeployAttemptDurabilityEvent = Readonly<{
  operation: "directory_fsync" | "file_fsync" | "link" | "mkdir" | "unlink";
  path: string;
}>;

export type CorrectedDeployAttemptDurabilityObserver = (
  event: CorrectedDeployAttemptDurabilityEvent,
) => void;

const SiteTargetSchema = z
  .object({
    siteId: z.string().regex(SITE_UUID_PATTERN),
    productionUrl: z.url(),
    environmentNames: z.array(EnvironmentNameSchema),
  })
  .strict();
const ManualTargetsSchema = z
  .object({
    schemaVersion: z.literal(TARGET_SCHEMA_VERSION),
    applicationEnvironment: z.literal("preview"),
    deployChannel: z.literal("production"),
    targets: z
      .object({
        member: SiteTargetSchema,
        device: SiteTargetSchema,
        "deletion-storage": SiteTargetSchema,
        retention: SiteTargetSchema,
      })
      .strict(),
  })
  .strict();

export type DeployManifest = z.infer<typeof DeployManifestSchema>;
export type ManualTargets = z.infer<typeof ManualTargetsSchema>;

export interface ValidatedDeployment {
  readonly repositoryRoot: string;
  readonly manifest: DeployManifest;
  readonly targets: ManualTargets;
  readonly targetInventorySha256: string;
  readonly productionOrigins: Readonly<Record<DeployUnitId, string>>;
}

export interface NetlifyCommand {
  unitId: DeployUnitId;
  action: "build" | "deploy";
  executable: typeof PINNED_NODE_EXECUTABLE;
  args: readonly string[];
  repositoryRoot: string;
  packageDirectory: string;
  packageFilter: string;
  siteId: string;
  productionOrigin: string;
}

export interface NetlifyGuardInvocation {
  readonly commit: string;
  readonly evidenceBasePath: typeof FIXED_ARTIFACT_EVIDENCE_BASE_PATH;
  readonly guardModulePath: string;
  readonly guardModuleSha256: string;
  readonly guardCoreModulePath: string;
  readonly guardCoreModuleSha256: string;
  readonly invocationId: string;
  readonly nonce: string;
  readonly unitId: DeployUnitId;
  readonly liveProxyArtifactEvidenceSha256?: string;
  readonly deployMode?:
    | typeof NETLIFY_SAFE_BASELINE_DEPLOY_MODE
    | typeof NETLIFY_LIVE_PROXY_DEPLOY_MODE;
}

export interface NetlifyCliIntegrity {
  readonly guardModulePath: string;
  readonly guardModuleSha256: string;
  readonly guardCoreModulePath: string;
  readonly guardCoreModuleSha256: string;
}

export interface CliOptions {
  action:
    | "preflight"
    | "build-scan"
    | "deploy"
    | "contain-rejected-deploy"
    | "rollback-plan"
    | "safe-baseline-rehearsal"
    | "safe-baseline-deploy"
    | "safe-baseline-successor"
    | "safe-baseline-restore";
  targetsFile: string;
  targetInventorySha256: string;
  evidenceFile?: string;
  confirmedEnvironmentNameInventory: boolean;
  confirmedMemberOnlyIdentity: boolean;
  confirmedStablePreviewProductionChannel: boolean;
  confirmedSafeBaselineProduction: boolean;
  confirmedProviderEnvironmentEmpty: boolean;
  confirmedDashboardMemberIdentitySiteUrlAndAuthCallback: boolean;
  authorizedExactRejectedInvocationDeletion: boolean;
  rejectedContainment?: {
    readonly unitId: DeployUnitId;
    readonly deployId: string;
    readonly invocationId: string;
  };
  baselineDeployIds?: Readonly<Record<DeployUnitId, string>>;
  successorDeployIds?: Readonly<Record<DeployUnitId, string>>;
}

const ArtifactFileSchema = z
  .object({
    path: z.string().min(1),
    sha256: z.string().regex(/^[0-9a-f]{64}$/u),
    bytes: z.number().int().nonnegative(),
  })
  .strict();
const PostBuildArtifactRootSchema = z
  .object({
    files: z.array(ArtifactFileSchema).min(1),
    name: z.enum(["functions", "publish"]),
  })
  .strict();
const PostBuildConfigFilesSchema = z
  .object({
    root: ArtifactFileSchema,
    site: ArtifactFileSchema,
  })
  .strict();
const PostBuildArtifactRootPathsSchema = z
  .object({
    functions: z.string().min(1),
    publish: z.string().min(1),
  })
  .strict();
const RegionalBlobRootSchema = z
  .object({
    files: z.array(ArtifactFileSchema).length(15),
    name: z.literal("regionalBlobs"),
    policyVersion: z.literal("agng-next-regional-blobs-v1"),
  })
  .strict();
const MemberDeployConfigRootSchema = z
  .object({
    files: z.array(ArtifactFileSchema).length(1),
    name: z.literal("deployConfig"),
    providerDeployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN),
    skewProtectionTokenSha256: Sha256Schema,
  })
  .strict();
const ArtifactEvidenceSchema = z
  .object({
    schemaVersion: z.literal(ARTIFACT_EVIDENCE_SCHEMA_VERSION),
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    targetInventorySha256: z.string().regex(/^[0-9a-f]{64}$/u),
    createdAt: z.iso.datetime(),
    units: z.record(
      DeployUnitIdSchema,
      z
        .object({
          siteId: z.string().uuid(),
          functionBundleInputsSha256: Sha256Schema,
          files: z.array(ArtifactFileSchema).min(1),
        })
        .strict(),
    ),
  })
  .strict();

export type ArtifactEvidence = z.infer<typeof ArtifactEvidenceSchema>;

const MemberNextHandlerEvidenceSchema = z
  .object({
    bindingSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    archiveSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    policyVersion: z.literal("agng-member-sanitizer-v2"),
    runtimeRoot: z.literal("/var/task"),
  })
  .passthrough();
const PostBuildEvidenceSchema = z
  .object({
    schemaVersion: z.literal("agng-netlify-artifact-guard-evidence-v4"),
    artifactSetSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    artifactRootPaths: PostBuildArtifactRootPathsSchema,
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    configFiles: PostBuildConfigFilesSchema,
    functionBundleInputsSha256: Sha256Schema,
    guardInvocationId: z.string().min(8).max(128),
    memberNextHandler: MemberNextHandlerEvidenceSchema.nullable(),
    providerDeployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN).nullable(),
    rawControlFiles: z
      .object({
        _headers: Sha256Schema.nullable(),
        _redirects: Sha256Schema.nullable(),
      })
      .strict(),
    roots: z.record(z.string(), z.unknown()),
    siteId: z.string().uuid(),
    unitId: DeployUnitIdSchema,
    uploadConfigSha256: Sha256Schema,
  })
  .passthrough();
type PostBuildEvidence = z.infer<typeof PostBuildEvidenceSchema>;
const PreuploadMemberNextHandlerSchema = z
  .object({
    bindingSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    memberZipSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    policyVersion: z.literal("agng-member-sanitizer-v2"),
    runtimeRoot: z.literal("/var/task"),
  })
  .strict();
const PreuploadPostBuildSchema = z
  .object({
    artifactSetSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    controlAuthority: z
      .object({
        finalUploadConfigSha256: Sha256Schema,
        parseErrorCounts: z.object({ headers: z.literal(0), redirects: z.literal(0) }).strict(),
        parsedConfigSha256: Sha256Schema,
        postBuildConfigSha256: Sha256Schema,
        rawControlFiles: z
          .object({ _headers: Sha256Schema.nullable(), _redirects: Sha256Schema.nullable() })
          .strict(),
      })
      .strict(),
    evidenceSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    functionBundleInputsSha256: Sha256Schema,
    memberDeployConfig: MemberDeployConfigRootSchema.nullable(),
    memberNextHandler: PreuploadMemberNextHandlerSchema.nullable(),
    memberRegionalBlobs: RegionalBlobRootSchema.nullable(),
    uploadConfigSha256: Sha256Schema,
  })
  .strict();
const PreuploadEvidenceSchema = z
  .object({
    schemaVersion: z.literal(PREUPLOAD_EVIDENCE_SCHEMA_VERSION),
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    createdAt: z.iso.datetime(),
    guardInvocationId: z.string().min(8).max(128),
    guardNonceSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    payload: z
      .object({
        config: z
          .object({
            bytes: z.number().int().nonnegative(),
            sha256: z.string().regex(/^[0-9a-f]{64}$/u),
          })
          .strict(),
        files: z.array(ArtifactFileSchema).min(1),
        functions: z.array(ArtifactFileSchema).min(1),
        metadataSha256: z
          .string()
          .regex(/^[0-9a-f]{64}$/u)
          .nullable(),
        postBuild: PreuploadPostBuildSchema,
        regionalBlobs: RegionalBlobRootSchema.nullable(),
      })
      .strict(),
    payloadSha256: z.string().regex(/^[0-9a-f]{64}$/u),
    providerDeployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN),
    siteId: z.string().uuid(),
    unitId: DeployUnitIdSchema,
  })
  .strict();
const SafeBaselinePreuploadEvidenceSchema = z
  .object({
    schemaVersion: z.literal(SAFE_BASELINE_PREUPLOAD_EVIDENCE_SCHEMA_VERSION),
    baselineVersion: z.literal(SAFE_BASELINE_VERSION),
    commit: z.string().regex(/^[0-9a-f]{40}$/u),
    createdAt: z.iso.datetime(),
    guardInvocationId: z.string().min(8).max(128),
    guardNonceSha256: Sha256Schema,
    payload: z
      .object({
        config: z.null(),
        files: z
          .array(
            z
              .object({
                bytes: z.literal(SAFE_BASELINE_404_BYTES),
                path: z.literal(SAFE_BASELINE_404_PATH),
                sha256: z.literal(SAFE_BASELINE_404_SHA256),
              })
              .strict(),
          )
          .length(1),
        functions: z.array(z.never()).length(0),
        providerProjectionSha256: Sha256Schema,
        safeBaselineEvidenceSha256: Sha256Schema,
      })
      .strict(),
    payloadSha256: Sha256Schema,
    providerDeployId: z.string().regex(NETLIFY_DEPLOY_ID_PATTERN),
    siteId: z.string().uuid(),
    unitId: DeployUnitIdSchema,
  })
  .strict();

const SAFE_CHILD_ENVIRONMENT_NAMES = [
  "CI",
  "COLORTERM",
  "COREPACK_HOME",
  "FORCE_COLOR",
  "HOME",
  "LANG",
  "LC_ALL",
  "LOGNAME",
  "NETLIFY_AUTH_TOKEN",
  "NETLIFY_TELEMETRY_DISABLED",
  "NO_COLOR",
  "PATH",
  "SHELL",
  "TERM",
  "TMPDIR",
  "USER",
] as const;

function parseJson(text: string, label: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${label} is not valid JSON.`);
  }
}

function issuePaths(error: z.ZodError): string {
  return error.issues
    .map((issue) => (issue.path.length === 0 ? "<root>" : issue.path.join(".")))
    .join(", ");
}

function parseManifest(text: string): DeployManifest {
  const candidate = parseJson(text, "Deploy-unit manifest");
  parseNetlifyDeployManifest(candidate);
  const result = DeployManifestSchema.safeParse(candidate);
  if (!result.success) {
    throw new Error(`Deploy-unit manifest shape is invalid at: ${issuePaths(result.error)}.`);
  }
  return result.data;
}

function parseTargets(text: string): ManualTargets {
  const result = ManualTargetsSchema.safeParse(parseJson(text, "Manual target inventory"));
  if (!result.success) {
    throw new Error(`Manual target inventory shape is invalid at: ${issuePaths(result.error)}.`);
  }
  return result.data;
}

function assertTargetsFileOutsideAmbientNetlifyState(targetsFile: string): void {
  const pathSegments = realpathSync(targetsFile).split(sep);
  if (pathSegments.includes(".netlify")) {
    throw new Error("The target inventory must not be stored beneath ambient .netlify state.");
  }
}

export function assertNoAmbientNetlifyState(repositoryRoot: string): void {
  const candidates = [
    resolve(repositoryRoot, ".netlify/state.json"),
    ...EXPECTED_LAYOUT.map(({ packageDirectory }) =>
      resolve(repositoryRoot, packageDirectory, ".netlify/state.json"),
    ),
  ];
  if (candidates.some((candidate) => existsSync(candidate))) {
    throw new Error(
      "Ambient .netlify/state.json is forbidden; remove every local site link first.",
    );
  }
}

function assertManifestLayout(manifest: DeployManifest, repositoryRoot: string): void {
  for (const [index, expected] of EXPECTED_LAYOUT.entries()) {
    const unit = manifest.deployUnits[index];
    if (
      unit?.id !== expected.id ||
      unit.configFile !== expected.configFile ||
      unit.functionsDirectory !== expected.functionsDirectory ||
      unit.identity !== expected.identity
    ) {
      throw new Error(`Deploy-unit ${index + 1} does not match the checked four-site layout.`);
    }

    const configSource = readFileSync(resolve(repositoryRoot, unit.configFile), "utf8");
    const canonicalConfigSource = readFileSync(
      resolve(repositoryRoot, expected.packageDirectory, "netlify.toml"),
      "utf8",
    );
    if (canonicalConfigSource !== configSource) {
      throw new Error(
        `${expected.packageDirectory}/netlify.toml has drifted from ${unit.configFile}.`,
      );
    }
    const sitePackage = SitePackageSchema.safeParse(
      parseJson(
        readFileSync(resolve(repositoryRoot, expected.packageDirectory, "package.json"), "utf8"),
        `${expected.packageDirectory}/package.json`,
      ),
    );
    if (!sitePackage.success || sitePackage.data.name !== expected.packageName) {
      throw new Error(`${expected.packageDirectory} is not the checked Netlify site package.`);
    }
    if (!configSource.includes(`directory = "${unit.functionsDirectory}"`)) {
      throw new Error(`${unit.configFile} does not select the manifest function directory.`);
    }
    if (!configSource.includes(`publish = "${expected.publishDirectory}"`)) {
      throw new Error(`${unit.configFile} does not select the checked publish directory.`);
    }
    if (configSource.includes('directory = "apps/cloud-web/netlify/functions"')) {
      throw new Error(`${unit.configFile} selects the forbidden mixed function directory.`);
    }
    if (/CLOUD_|DATABASE_URL|SUPABASE_SECRET|PRIVATE_KEY/u.test(configSource)) {
      throw new Error(`${unit.configFile} contains a forbidden capability or secret name.`);
    }

    const packageManifest = JSON.parse(
      readFileSync(resolve(repositoryRoot, expected.packageDirectory, "package.json"), "utf8"),
    ) as { name?: unknown; private?: unknown };
    if (packageManifest.name !== expected.packageName || packageManifest.private !== true) {
      throw new Error(
        `${expected.packageDirectory} does not have the checked private package identity.`,
      );
    }

    const expectedNames = [...new Set(unit.requiredEnvironment)].sort();
    if (expectedNames.length !== unit.requiredEnvironment.length) {
      throw new Error(`${unit.id} has duplicate required environment names.`);
    }
    if (JSON.stringify(expectedNames) !== JSON.stringify(unit.requiredEnvironment)) {
      throw new Error(`${unit.id} required environment names must remain sorted.`);
    }
  }
}

function stableProductionOrigin(value: string, unitId: DeployUnitId): string {
  const url = new URL(value);
  const siteLabel = url.hostname.slice(0, -".netlify.app".length);
  if (
    url.protocol !== "https:" ||
    !url.hostname.endsWith(".netlify.app") ||
    url.port !== "" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    siteLabel.length === 0 ||
    siteLabel.includes("--") ||
    siteLabel.startsWith("replace-")
  ) {
    throw new Error(`${unitId} must use its stable HTTPS production-channel *.netlify.app origin.`);
  }
  return url.origin;
}

function assertTargetsMatchManifest(
  manifest: DeployManifest,
  targets: ManualTargets,
): Readonly<Record<DeployUnitId, string>> {
  const siteIds = new Set<string>();
  const origins = new Set<string>();
  const productionOrigins = {} as Record<DeployUnitId, string>;

  for (const unit of manifest.deployUnits) {
    const target = targets.targets[unit.id];
    if (/^0{8}-0{4}-0{4}-0{4}-0{12}$/u.test(target.siteId)) {
      throw new Error(`${unit.id} still has the placeholder site ID.`);
    }
    if (siteIds.has(target.siteId)) {
      throw new Error("Each deploy unit must have a distinct explicit Netlify site ID.");
    }
    siteIds.add(target.siteId);

    const origin = stableProductionOrigin(target.productionUrl, unit.id);
    if (origins.has(origin)) {
      throw new Error("Each deploy unit must have a distinct stable production origin.");
    }
    origins.add(origin);
    productionOrigins[unit.id] = origin;

    if (JSON.stringify(target.environmentNames) !== JSON.stringify(unit.requiredEnvironment)) {
      throw new Error(
        `${unit.id} environment-name inventory does not exactly match its capability manifest.`,
      );
    }
  }

  return productionOrigins;
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const nested of Object.values(value as Record<string, unknown>)) {
      deepFreeze(nested);
    }
    Object.freeze(value);
  }
  return value;
}

export function loadAndValidateDeployment(
  repositoryRoot: string,
  targetsFile: string,
  expectedTargetInventorySha256: string,
): ValidatedDeployment {
  if (!Sha256Schema.safeParse(expectedTargetInventorySha256).success) {
    throw new Error(
      "The expected target-inventory SHA-256 must be 64 lowercase hexadecimal characters.",
    );
  }
  const absoluteRepositoryRoot = realpathSync(repositoryRoot);
  const absoluteTargetsFile = realpathSync(resolve(repositoryRoot, targetsFile));
  assertNoAmbientNetlifyState(absoluteRepositoryRoot);
  assertTargetsFileOutsideAmbientNetlifyState(absoluteTargetsFile);
  const targetInventoryBytes = readFileSync(absoluteTargetsFile);
  const targetInventorySha256 = sha256(targetInventoryBytes);
  if (targetInventorySha256 !== expectedTargetInventorySha256) {
    throw new Error("The target inventory does not match the expected SHA-256 identity.");
  }

  const manifest = parseManifest(
    readFileSync(
      resolve(absoluteRepositoryRoot, "apps/cloud-web/netlify/deploy-units.json"),
      "utf8",
    ),
  );
  assertNetlifyDeployRepositoryPolicy(manifest, absoluteRepositoryRoot);
  const targets = parseTargets(targetInventoryBytes.toString("utf8"));
  assertManifestLayout(manifest, absoluteRepositoryRoot);
  const productionOrigins = assertTargetsMatchManifest(manifest, targets);

  return {
    repositoryRoot: absoluteRepositoryRoot,
    manifest: deepFreeze(manifest),
    targets: deepFreeze(targets),
    targetInventorySha256,
    productionOrigins: deepFreeze(productionOrigins),
  };
}

function layoutFor(unitId: DeployUnitId) {
  return EXPECTED_LAYOUT.find(({ id }) => id === unitId)!;
}

function orderedUnits(deployment: ValidatedDeployment) {
  return DEPLOY_ORDER.map(
    (unitId) => deployment.manifest.deployUnits.find(({ id }) => id === unitId)!,
  );
}

export function buildNetlifyBuildCommands(
  deployment: ValidatedDeployment,
): readonly NetlifyCommand[] {
  return orderedUnits(deployment).map((unit) => {
    const target = deployment.targets.targets[unit.id];
    const layout = layoutFor(unit.id);
    return {
      unitId: unit.id,
      action: "build",
      executable: PINNED_NODE_EXECUTABLE,
      args: [
        resolve(deployment.repositoryRoot, "node_modules/netlify-cli/bin/run.js"),
        "build",
        "--filter",
        layout.packageName,
        "--context",
        "production",
      ],
      repositoryRoot: deployment.repositoryRoot,
      packageDirectory: layout.packageDirectory,
      packageFilter: layout.packageName,
      siteId: target.siteId,
      productionOrigin: deployment.productionOrigins[unit.id],
    };
  });
}

export function buildNetlifyDeployCommands(
  deployment: ValidatedDeployment,
): readonly NetlifyCommand[] {
  return orderedUnits(deployment).map((unit) => {
    const target = deployment.targets.targets[unit.id];
    const layout = layoutFor(unit.id);
    return {
      unitId: unit.id,
      action: "deploy",
      executable: PINNED_NODE_EXECUTABLE,
      args: [
        resolve(deployment.repositoryRoot, "node_modules/netlify-cli/bin/run.js"),
        "deploy",
        "--filter",
        layout.packageName,
        "--site",
        target.siteId,
        "--context",
        "production",
        "--prod",
        "--no-build",
        "--json",
        "--message",
        `AGNG scanned isolated preview: ${unit.id}`,
      ],
      repositoryRoot: deployment.repositoryRoot,
      packageDirectory: layout.packageDirectory,
      packageFilter: layout.packageName,
      siteId: target.siteId,
      productionOrigin: deployment.productionOrigins[unit.id],
    };
  });
}

interface SafeBaselineValidationResult {
  readonly baselineDirectory: string;
  readonly evidence: {
    readonly baselineVersion: string;
    readonly evidenceSha256: string;
    readonly providerProjection: Readonly<Record<string, readonly unknown[]>>;
    readonly providerProjectionSha256: string;
  };
  readonly publishDirectory: string;
}

function checkedSafeBaselineValidationResult(candidate: unknown): SafeBaselineValidationResult {
  if (
    candidate === null ||
    typeof candidate !== "object" ||
    Array.isArray(candidate) ||
    typeof (candidate as { baselineDirectory?: unknown }).baselineDirectory !== "string" ||
    typeof (candidate as { publishDirectory?: unknown }).publishDirectory !== "string"
  ) {
    throw new Error("Safe-baseline validation result is invalid.");
  }
  const evidence = (candidate as { evidence?: unknown }).evidence;
  if (
    evidence === null ||
    typeof evidence !== "object" ||
    Array.isArray(evidence) ||
    (evidence as { baselineVersion?: unknown }).baselineVersion !== SAFE_BASELINE_VERSION ||
    typeof (evidence as { evidenceSha256?: unknown }).evidenceSha256 !== "string" ||
    !/^[0-9a-f]{64}$/u.test((evidence as { evidenceSha256: string }).evidenceSha256) ||
    typeof (evidence as { providerProjectionSha256?: unknown }).providerProjectionSha256 !==
      "string" ||
    !/^[0-9a-f]{64}$/u.test(
      (evidence as { providerProjectionSha256: string }).providerProjectionSha256,
    ) ||
    (evidence as { providerProjection?: unknown }).providerProjection === null ||
    typeof (evidence as { providerProjection?: unknown }).providerProjection !== "object" ||
    Array.isArray((evidence as { providerProjection?: unknown }).providerProjection)
  ) {
    throw new Error("Safe-baseline validation evidence is invalid.");
  }
  return candidate as SafeBaselineValidationResult;
}

export function rehearseSafeBaseline(repositoryRoot: string): SafeBaselineValidationResult {
  const providerProjection: unknown = structuredClone(expectedSafeBaselineProviderProjection());
  const candidate: unknown = validateVersionedSafeBaseline({
    providerProjection,
    repositoryRoot: realpathSync(repositoryRoot),
  });
  return checkedSafeBaselineValidationResult(candidate);
}

export function buildSafeBaselineDeployCommands(
  deployment: ValidatedDeployment,
  release: "baseline" | "successor",
): readonly NetlifyCommand[] {
  const rehearsed = rehearseSafeBaseline(deployment.repositoryRoot);
  const absentFunctionsDirectory = resolve(
    rehearsed.baselineDirectory,
    ".absent-functions-by-contract",
  );
  if (existsSync(absentFunctionsDirectory)) {
    throw new Error("Safe-baseline absent Functions sentinel unexpectedly exists.");
  }
  return orderedUnits(deployment).map((unit) => {
    const target = deployment.targets.targets[unit.id];
    const layout = layoutFor(unit.id);
    return {
      unitId: unit.id,
      action: "deploy",
      executable: PINNED_NODE_EXECUTABLE,
      args: [
        resolve(deployment.repositoryRoot, "node_modules/netlify-cli/bin/run.js"),
        "deploy",
        "--site",
        target.siteId,
        "--context",
        "production",
        "--prod",
        "--no-build",
        "--dir",
        rehearsed.publishDirectory,
        "--functions",
        absentFunctionsDirectory,
        "--json",
        "--message",
        `AGNG ${NETLIFY_SAFE_BASELINE_DEPLOY_MODE} ${release}: ${unit.id}`,
      ],
      repositoryRoot: deployment.repositoryRoot,
      packageDirectory: layout.packageDirectory,
      packageFilter: layout.packageName,
      siteId: target.siteId,
      productionOrigin: deployment.productionOrigins[unit.id],
    };
  });
}

export function bindSafeBaselineAttemptTitle(
  command: NetlifyCommand,
  attemptTitle: string,
): NetlifyCommand {
  const messageIndexes = command.args.flatMap((value, index) =>
    value === "--message" ? [index] : [],
  );
  if (
    command.action !== "deploy" ||
    messageIndexes.length !== 1 ||
    typeof attemptTitle !== "string" ||
    attemptTitle.length < 1 ||
    attemptTitle.length > 256 ||
    !/^[\x20-\x7e]+$/u.test(attemptTitle) ||
    !attemptTitle.startsWith(`AGNG ${NETLIFY_SAFE_BASELINE_DEPLOY_MODE} `)
  ) {
    throw new Error("Safe-baseline attempt title binding is invalid.");
  }
  const messageIndex = messageIndexes[0]!;
  if (messageIndex + 1 >= command.args.length) {
    throw new Error("Safe-baseline attempt title binding is invalid.");
  }
  const args = [...command.args];
  args[messageIndex + 1] = attemptTitle;
  return { ...command, args: Object.freeze(args) };
}

function providerSafeCorrectedCommit(commit: string): string {
  if (!/^[0-9a-f]{40}$/u.test(commit)) {
    throw new Error("Corrected deploy commit identity is invalid.");
  }
  return commit.match(/.{8}/gu)!.join("-");
}

export function correctedDeployAttemptTitle(invocation: NetlifyGuardInvocation): string {
  if (
    !/^[0-9a-f]{40}$/u.test(invocation.commit) ||
    !DEPLOY_UNIT_IDS.includes(invocation.unitId) ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
      invocation.invocationId,
    ) ||
    invocation.deployMode !== undefined
  ) {
    throw new Error("Corrected deploy invocation identity is invalid.");
  }
  const providerSafeCommit = providerSafeCorrectedCommit(invocation.commit);
  return `AGNG ${CORRECTED_DEPLOY_CONTAINMENT_POLICY} ${providerSafeCommit} ${invocation.unitId} ${invocation.invocationId}`;
}

export function bindCorrectedDeployAttemptTitle(
  command: NetlifyCommand,
  invocation: NetlifyGuardInvocation,
): NetlifyCommand {
  const messageIndexes = command.args.flatMap((value, index) =>
    value === "--message" ? [index] : [],
  );
  const attemptTitle = correctedDeployAttemptTitle(invocation);
  if (
    command.action !== "deploy" ||
    command.unitId !== invocation.unitId ||
    messageIndexes.length !== 1 ||
    attemptTitle.length > 256 ||
    !/^[\x20-\x7e]+$/u.test(attemptTitle)
  ) {
    throw new Error("Corrected deploy attempt title binding is invalid.");
  }
  const messageIndex = messageIndexes[0]!;
  if (messageIndex + 1 >= command.args.length) {
    throw new Error("Corrected deploy attempt title binding is invalid.");
  }
  const args = [...command.args];
  args[messageIndex + 1] = attemptTitle;
  return { ...command, args: Object.freeze(args) };
}

export function createNetlifyChildEnvironment(
  source: Readonly<Record<string, string | undefined>>,
  siteId: string,
  guard?: NetlifyGuardInvocation,
): NodeJS.ProcessEnv {
  const environment: NodeJS.ProcessEnv = { NODE_ENV: "production" };
  for (const name of SAFE_CHILD_ENVIRONMENT_NAMES) {
    const value = source[name];
    if (value !== undefined) environment[name] = value;
  }
  environment.CONTEXT = "production";
  environment.NETLIFY_SITE_ID = siteId;
  environment.NETLIFY_TELEMETRY_DISABLED = "1";
  if (guard !== undefined) {
    if (guard.unitId !== "member") environment.NETLIFY_NEXT_PLUGIN_SKIP = "true";
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.commit] = guard.commit;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.evidenceBase] = guard.evidenceBasePath;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.invocationId] = guard.invocationId;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.module] = guard.guardModulePath;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.moduleSha256] = guard.guardModuleSha256;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.coreModule] = guard.guardCoreModulePath;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.coreModuleSha256] = guard.guardCoreModuleSha256;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.nonce] = guard.nonce;
    environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.unit] = guard.unitId;
    if (guard.deployMode !== undefined) {
      environment[NETLIFY_SAFE_BASELINE_MODE_ENVIRONMENT_NAME] = guard.deployMode;
    }
    if (guard.liveProxyArtifactEvidenceSha256 !== undefined) {
      if (
        guard.deployMode !== NETLIFY_LIVE_PROXY_DEPLOY_MODE ||
        !Sha256Schema.safeParse(guard.liveProxyArtifactEvidenceSha256).success
      ) {
        throw new Error("Invalid live-proxy artifact evidence binding.");
      }
      environment[NETLIFY_GUARD_ENVIRONMENT_NAMES.liveProxyArtifactEvidenceSha256] =
        guard.liveProxyArtifactEvidenceSha256;
    }
  }
  return environment;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isWithinPath(parent: string, candidate: string): boolean {
  const path = relative(parent, candidate);
  return path === "" || (path !== ".." && !path.startsWith(`..${sep}`));
}

function assertNoSymlinkPathComponents(parent: string, candidate: string): void {
  if (!isWithinPath(parent, candidate)) throw new Error("Local evidence escaped the repository.");
  let current = parent;
  for (const component of relative(parent, candidate).split(sep).filter(Boolean)) {
    current = resolve(current, component);
    if (existsSync(current) && lstatSync(current).isSymbolicLink()) {
      throw new Error("Local evidence paths must not contain symbolic links.");
    }
  }
}

export function verifyPinnedPatchedNetlifyCli(repositoryRoot: string): NetlifyCliIntegrity {
  const absoluteRepositoryRoot = realpathSync(repositoryRoot);
  const rootPackage = parseJson(
    readFileSync(resolve(absoluteRepositoryRoot, "package.json"), "utf8"),
    "Repository package manifest",
  ) as { devDependencies?: Record<string, unknown> };
  if (rootPackage.devDependencies?.["netlify-cli"] !== NETLIFY_CLI_VERSION) {
    throw new Error(`netlify-cli must remain pinned exactly to ${NETLIFY_CLI_VERSION}.`);
  }

  const installedPackagePath = resolve(
    absoluteRepositoryRoot,
    "node_modules/netlify-cli/package.json",
  );
  if (!existsSync(installedPackagePath)) {
    throw new Error("The pinned local netlify-cli installation is missing.");
  }
  const installedPackageRealPath = realpathSync(installedPackagePath);
  if (!isWithinPath(resolve(absoluteRepositoryRoot, "node_modules"), installedPackageRealPath)) {
    throw new Error("The pinned local netlify-cli resolved outside repository dependencies.");
  }
  const installedPackage = parseJson(
    readFileSync(installedPackageRealPath, "utf8"),
    "Installed netlify-cli package manifest",
  ) as { version?: unknown };
  if (installedPackage.version !== NETLIFY_CLI_VERSION) {
    throw new Error("The installed local netlify-cli version does not match the pin.");
  }
  const checkedPatchPath = resolve(
    absoluteRepositoryRoot,
    `patches/netlify-cli@${NETLIFY_CLI_VERSION}.patch`,
  );
  if (
    !existsSync(checkedPatchPath) ||
    lstatSync(checkedPatchPath).isSymbolicLink() ||
    sha256(readFileSync(checkedPatchPath)) !== NETLIFY_CLI_PATCH_SHA256 ||
    !readFileSync(checkedPatchPath, "utf8").includes(NETLIFY_CLI_PATCH_SENTINEL)
  ) {
    throw new Error("The checked netlify-cli patch artifact is missing or invalid.");
  }
  const cliDeployCommandSource = resolve(
    dirname(installedPackageRealPath),
    "dist/commands/deploy/deploy.js",
  );
  const cliDeploySiteSource = resolve(
    dirname(installedPackageRealPath),
    "dist/utils/deploy/deploy-site.js",
  );
  const cliGuardSource = resolve(
    dirname(installedPackageRealPath),
    "dist/utils/deploy/agng-guard.js",
  );
  const cliHashFunctionsSource = resolve(
    dirname(installedPackageRealPath),
    "dist/utils/deploy/hash-fns.js",
  );
  const cliFeatureFlagsSource = resolve(
    dirname(installedPackageRealPath),
    "dist/utils/feature-flags.js",
  );
  const cliEntrypoint = resolve(dirname(installedPackageRealPath), "bin/run.js");
  if (
    !existsSync(cliDeployCommandSource) ||
    !existsSync(cliDeploySiteSource) ||
    !existsSync(cliGuardSource) ||
    !existsSync(cliHashFunctionsSource) ||
    !existsSync(cliFeatureFlagsSource) ||
    !existsSync(cliEntrypoint) ||
    lstatSync(cliEntrypoint).isSymbolicLink() ||
    realpathSync(cliEntrypoint) !== cliEntrypoint ||
    !isWithinPath(dirname(installedPackageRealPath), cliEntrypoint) ||
    sha256(readFileSync(cliDeployCommandSource)) !== NETLIFY_CLI_DEPLOY_COMMAND_SOURCE_SHA256 ||
    sha256(readFileSync(cliDeploySiteSource)) !== NETLIFY_CLI_DEPLOY_SITE_SOURCE_SHA256 ||
    sha256(readFileSync(cliGuardSource)) !== NETLIFY_CLI_GUARD_SOURCE_SHA256 ||
    sha256(readFileSync(cliHashFunctionsSource)) !== NETLIFY_CLI_HASH_FNS_SOURCE_SHA256 ||
    !readFileSync(cliGuardSource, "utf8").includes(NETLIFY_CLI_PATCH_SENTINEL) ||
    !readFileSync(cliFeatureFlagsSource, "utf8").includes(NETLIFY_CLI_INSTRUMENTATION_SENTINEL) ||
    sha256(readFileSync(cliFeatureFlagsSource)) !== NETLIFY_CLI_FEATURE_FLAGS_SOURCE_SHA256 ||
    !readFileSync(cliFeatureFlagsSource, "utf8").includes(
      "zisi_add_instrumentation_loader: false",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("freezeNetlifyRegionalBlobPayload") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("freezeNetlifyControlFiles") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("frozenControls.finalize()") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("redirectErrors.length !== 0") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("headerErrors.length !== 0") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "providerSkewProtectionToken = createDeployResponse.skew_protection_token",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "const guardEnvironment = Object.freeze({",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "NEXT_DEPLOYMENT_ID: providerSkewProtectionToken",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "rememberBeforeBlobsAttestation(frozenBlobs.attestation, frozenBlobs.entries)",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "guardNetlifyBeforeProviderDeployCreation",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("executeGuardedProviderAllocation") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes("include_upload_url: false") ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "process.env.AGNG_NETLIFY_DEPLOY_MODE === 'live-proxy-v1'",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "const exactSiteData = await api.getSite({ siteId: exactSiteId })",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "exactSiteId !== '742a0fab-3c8f-4df7-af56-bea812128f1b'",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "exactSiteData.name !== 'agng-preview-member'",
    ) ||
    !readFileSync(cliDeployCommandSource, "utf8").includes(
      "exactSiteData.ssl_url !== 'https://agng-preview-member.netlify.app'",
    ) ||
    readFileSync(cliDeployCommandSource, "utf8").includes("site.id = exactSiteId") ||
    readFileSync(cliDeployCommandSource, "utf8").indexOf(
      "const exactSiteData = await api.getSite({ siteId: exactSiteId })",
    ) >
      readFileSync(cliDeployCommandSource, "utf8").lastIndexOf(
        "results = await prepAndRunDeploy",
      ) ||
    readFileSync(cliDeployCommandSource, "utf8").indexOf(
      "guardNetlifyBeforeProviderDeployCreation",
    ) > readFileSync(cliDeployCommandSource, "utf8").indexOf("api.createSiteDeploy") ||
    !readFileSync(cliDeploySiteSource, "utf8").includes("guardNetlifyPreUpload") ||
    !readFileSync(cliDeploySiteSource, "utf8").includes("environment: guardEnvironment") ||
    !readFileSync(cliDeploySiteSource, "utf8").includes("materializeNetlifyProviderDeployConfig") ||
    !readFileSync(cliDeploySiteSource, "utf8").includes(
      "controlAuthority: getControlAuthority()",
    ) ||
    !readFileSync(cliGuardSource, "utf8").includes("data:text/javascript;base64") ||
    !readFileSync(cliGuardSource, "utf8").includes("stableSourceBytes") ||
    !readFileSync(cliHashFunctionsSource, "utf8").includes(
      "event_subscriptions: curr.eventSubscriptions",
    ) ||
    !readFileSync(cliDeploySiteSource, "utf8").includes("uploadFrozenBlobs")
  ) {
    throw new Error("The installed netlify-cli is missing the checked pre-upload patch.");
  }

  const netlifyBuildEntryPath = realpathSync(
    createRequire(installedPackageRealPath).resolve("@netlify/build"),
  );
  const netlifyBuildRoot = dirname(dirname(netlifyBuildEntryPath));
  const netlifyBuildManifestPath = resolve(netlifyBuildRoot, "package.json");
  const netlifyBuildManifest = parseJson(
    readFileSync(netlifyBuildManifestPath, "utf8"),
    "Installed @netlify/build package manifest",
  ) as { version?: unknown };
  const netlifyBuildPatchPath = resolve(
    absoluteRepositoryRoot,
    `patches/@netlify+build@${NETLIFY_BUILD_VERSION}.patch`,
  );
  const netlifyBuildUploaderPath = resolve(
    netlifyBuildRoot,
    "lib/plugins_core/blobs_upload/index.js",
  );
  if (
    !isWithinPath(resolve(absoluteRepositoryRoot, "node_modules"), netlifyBuildEntryPath) ||
    netlifyBuildManifest.version !== NETLIFY_BUILD_VERSION ||
    !existsSync(netlifyBuildPatchPath) ||
    lstatSync(netlifyBuildPatchPath).isSymbolicLink() ||
    sha256(readFileSync(netlifyBuildPatchPath)) !== NETLIFY_BUILD_PATCH_SHA256 ||
    !readFileSync(netlifyBuildPatchPath, "utf8").includes(NETLIFY_BUILD_PATCH_SENTINEL) ||
    !readFileSync(netlifyBuildPatchPath, "utf8").includes(
      NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL,
    ) ||
    !existsSync(netlifyBuildUploaderPath) ||
    lstatSync(netlifyBuildEntryPath).isSymbolicLink() ||
    lstatSync(netlifyBuildUploaderPath).isSymbolicLink() ||
    realpathSync(netlifyBuildEntryPath) !== netlifyBuildEntryPath ||
    realpathSync(netlifyBuildUploaderPath) !== netlifyBuildUploaderPath ||
    sha256(readFileSync(netlifyBuildEntryPath)) !== NETLIFY_BUILD_ROOT_SOURCE_SHA256 ||
    sha256(readFileSync(netlifyBuildUploaderPath)) !== NETLIFY_BUILD_BLOB_UPLOADER_SOURCE_SHA256 ||
    !readFileSync(netlifyBuildEntryPath, "utf8").includes("uploadFrozenBlobs") ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes(NETLIFY_BUILD_PATCH_SENTINEL) ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes(
      NETLIFY_BUILD_DEFAULT_UPLOAD_DISABLED_SENTINEL,
    ) ||
    !readFileSync(netlifyBuildUploaderPath, "utf8").includes("export const uploadFrozenBlobs")
  ) {
    throw new Error("The installed @netlify/build is missing the checked frozen-Blob patch.");
  }

  const functionPackagerManifestPath = createRequire(installedPackageRealPath).resolve(
    "@netlify/zip-it-and-ship-it/package.json",
  );
  const functionPackagerManifestRealPath = realpathSync(functionPackagerManifestPath);
  if (
    !isWithinPath(resolve(absoluteRepositoryRoot, "node_modules"), functionPackagerManifestRealPath)
  ) {
    throw new Error("The pinned Netlify function packager resolved outside dependencies.");
  }
  const functionPackager = parseJson(
    readFileSync(functionPackagerManifestRealPath, "utf8"),
    "Installed Netlify function packager manifest",
  ) as { version?: unknown };
  const functionPackagerPatchPath = resolve(
    absoluteRepositoryRoot,
    `patches/@netlify__zip-it-and-ship-it@${NETLIFY_FUNCTION_PACKAGER_VERSION}.patch`,
  );
  const functionPackagerSourcePath = resolve(
    dirname(functionPackagerManifestRealPath),
    "dist/runtimes/node/bundlers/nft/index.js",
  );
  const functionPackagerManifestSourcePath = resolve(
    dirname(functionPackagerManifestRealPath),
    "dist/manifest.js",
  );
  const functionPackagerEsbuildSourcePath = resolve(
    dirname(functionPackagerManifestRealPath),
    "dist/runtimes/node/bundlers/esbuild/index.js",
  );
  if (
    functionPackager.version !== NETLIFY_FUNCTION_PACKAGER_VERSION ||
    !existsSync(functionPackagerPatchPath) ||
    lstatSync(functionPackagerPatchPath).isSymbolicLink() ||
    sha256(readFileSync(functionPackagerPatchPath)) !== NETLIFY_FUNCTION_PACKAGER_PATCH_SHA256 ||
    !readFileSync(functionPackagerPatchPath, "utf8").includes(
      NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL,
    ) ||
    !existsSync(functionPackagerSourcePath) ||
    !existsSync(functionPackagerManifestSourcePath) ||
    !existsSync(functionPackagerEsbuildSourcePath) ||
    lstatSync(functionPackagerSourcePath).isSymbolicLink() ||
    lstatSync(functionPackagerManifestSourcePath).isSymbolicLink() ||
    lstatSync(functionPackagerEsbuildSourcePath).isSymbolicLink() ||
    realpathSync(functionPackagerSourcePath) !== functionPackagerSourcePath ||
    realpathSync(functionPackagerManifestSourcePath) !== functionPackagerManifestSourcePath ||
    realpathSync(functionPackagerEsbuildSourcePath) !== functionPackagerEsbuildSourcePath ||
    sha256(readFileSync(functionPackagerSourcePath)) !== NETLIFY_FUNCTION_PACKAGER_SOURCE_SHA256 ||
    sha256(readFileSync(functionPackagerManifestSourcePath)) !==
      NETLIFY_FUNCTION_PACKAGER_MANIFEST_SOURCE_SHA256 ||
    sha256(readFileSync(functionPackagerEsbuildSourcePath)) !==
      NETLIFY_FUNCTION_PACKAGER_ESBUILD_SOURCE_SHA256 ||
    !readFileSync(functionPackagerSourcePath, "utf8").includes(
      NETLIFY_FUNCTION_PACKAGER_PATCH_SENTINEL,
    ) ||
    !readFileSync(functionPackagerManifestSourcePath, "utf8").includes(
      NETLIFY_FUNCTION_PACKAGER_BUNDLE_INPUT_PATCH_SENTINEL,
    ) ||
    !readFileSync(functionPackagerManifestSourcePath, "utf8").includes(
      "manifestFunction.agngBundleInputs = inputs",
    ) ||
    !readFileSync(functionPackagerEsbuildSourcePath, "utf8").includes(
      "inputs: [...new Set([...inputs, ...supportingSrcFiles, ...includedFiles, mainFile])].sort()",
    )
  ) {
    throw new Error(
      "The installed Netlify function packager is missing the checked alias/input-attestation patch.",
    );
  }

  const guardModulePath = resolve(absoluteRepositoryRoot, NETLIFY_GUARD_MODULE_PATH);
  if (
    !existsSync(guardModulePath) ||
    lstatSync(guardModulePath).isSymbolicLink() ||
    realpathSync(guardModulePath) !== guardModulePath
  ) {
    throw new Error("The checked Netlify guard module path is invalid.");
  }
  const guardModuleBytes = readFileSync(guardModulePath);
  if (!guardModuleBytes.includes(Buffer.from(NETLIFY_CLI_PATCH_SENTINEL, "utf8"))) {
    throw new Error("The checked Netlify guard module is missing its patch sentinel.");
  }
  const guardCoreModulePath = resolve(absoluteRepositoryRoot, NETLIFY_GUARD_CORE_MODULE_PATH);
  if (
    !existsSync(guardCoreModulePath) ||
    lstatSync(guardCoreModulePath).isSymbolicLink() ||
    realpathSync(guardCoreModulePath) !== guardCoreModulePath
  ) {
    throw new Error("The checked Netlify guard core module path is invalid.");
  }
  const guardCoreModuleBytes = readFileSync(guardCoreModulePath);
  return {
    guardCoreModulePath,
    guardCoreModuleSha256: sha256(guardCoreModuleBytes),
    guardModulePath,
    guardModuleSha256: sha256(guardModuleBytes),
  };
}

function checkedGitOutput(repositoryRoot: string, args: readonly string[]): string {
  const result = spawnSync("/usr/bin/git", [...args], {
    cwd: repositoryRoot,
    encoding: "utf8",
    shell: false,
  });
  if (result.status !== 0) throw new Error("Unable to verify the Git deployment identity.");
  return result.stdout.trim();
}

export function assertCleanDeploymentSource(repositoryRoot: string): string {
  const status = checkedGitOutput(repositoryRoot, [
    "status",
    "--porcelain=v1",
    "--untracked-files=all",
  ]);
  if (status !== "") {
    throw new Error(
      "Build/scan/deploy requires a clean source worktree at one committed identity.",
    );
  }
  const commit = checkedGitOutput(repositoryRoot, ["rev-parse", "HEAD"]);
  if (!/^[0-9a-f]{40}$/u.test(commit)) throw new Error("The Git deployment identity is invalid.");
  return commit;
}

function listFiles(root: string): string[] {
  if (!existsSync(root)) return [];
  const stat = lstatSync(root);
  if (stat.isSymbolicLink()) throw new Error("Deployment artifacts must not contain symlinks.");
  if (stat.isFile()) return [root];
  if (!stat.isDirectory()) throw new Error("Deployment artifacts contain an unsupported node.");
  return readdirSync(root, { withFileTypes: true })
    .flatMap((entry) => {
      const path = resolve(root, entry.name);
      if (entry.isSymbolicLink())
        throw new Error("Deployment artifacts must not contain symlinks.");
      if (entry.isDirectory()) return listFiles(path);
      if (entry.isFile()) return [path];
      throw new Error("Deployment artifacts contain an unsupported node.");
    })
    .sort();
}

const FORBIDDEN_ARTIFACT_PATHS = [
  /(^|\/)apps\/(web|worker)(\/|$)/u,
  /(^|\/)docs(\/|$)/u,
  /(^|\/)knowledge(\/|$)/u,
  /(^|\/)migrations(\/|$)/u,
  /(^|\/)packages\/(ai|db|document-processing|dropbox|regex-ontology|retrieval)(\/|$)/u,
  /(^|\/)tests?(\/|$)/u,
] as const;

const SERVERLESS_NATIVE_ARTIFACT_PATHS = [
  /(?:^|\/)(?:@img\+|@img\/)sharp-(?:libvips-)?darwin-/iu,
  /\.(?:dylib|node|so(?:\.[0-9]+)*)$/iu,
] as const;

const FORBIDDEN_ARTIFACT_TEXT = [
  "/private/tmp/",
  "/private/var/",
  "Library/Mobile Documents/",
  "apps/web/",
  "apps/worker/",
  "packages/db/",
  "packages/ai/",
  "packages/dropbox/",
  "packages/document-processing/",
  "packages/regex-ontology/",
  "packages/retrieval/",
  "@agng/db",
  "@agng/ai",
  "@agng/dropbox",
  "@agng/document-processing",
  "@agng/regex-ontology",
  "@agng/retrieval",
  "OPENAI_API_KEY",
  "DROPBOX_APP_SECRET",
  "DROPBOX_REFRESH_TOKEN",
  "TOKEN_ENCRYPTION_KEY",
  "AUTH_SECRET",
  "REDIS_URL",
  "NORMALIZED_STORAGE_DIR",
  "knowledge/regex",
  "agng-seed-corpus-terminology-v1",
  "Corpus-17",
  "Corpus-18",
  "owner@agng.local",
] as const;

const LOCAL_ARTIFACT_PATHS = [
  /\/Users\//u,
  /\\\/Users\\\//u,
  /\/private\/(?:tmp|var)\//iu,
  /[A-Za-z]:\\+users\\/iu,
] as const;

const VENDOR_LOCAL_PATH_EXCEPTIONS = [
  {
    bytes: 21_454,
    path: /(?:^|:)node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/server\/patch-error-inspect\.js$/u,
    sha256: "a7c3d3531f3aa2c9a21bb0f70da15be84bb7a0129953f0809e5f468769b58cd0",
  },
  {
    bytes: 1_540_183,
    path: /(?:^|:)node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/compiled\/babel-packages\/packages-bundle\.js$/u,
    sha256: "0172a9790b63ccdddf912ff16c0b50c5853112102495af1f6f4173cde7e0ad5f",
  },
  {
    bytes: 25_463,
    path: /(?:^|:)node_modules\/\.pnpm\/next@16\.2\.10_@babel\+core@7\.29\.7_supports-color@10\.2\.2__@opentelemetry\+api@1\.9\.1_@playwr_bbe2f124285b06eb510633fcfe1883f3\/node_modules\/next\/dist\/next-devtools\/server\/launch-editor\.js$/u,
    sha256: "decb77c9fb0b872deebac6f5ccc86c4f3d98ef466cfbf97f33be15b5cee08802",
  },
] as const;

function hasServerlessIncompatibleBinaryMagic(bytes: Buffer): boolean {
  if (bytes.byteLength < 4) return false;
  const magic = bytes.subarray(0, 4).toString("hex");
  return new Set(["7f454c46", "cafebabe", "cefaedfe", "cffaedfe", "feedface", "feedfacf"]).has(
    magic,
  );
}

function isApprovedPinnedVendorLocalPath(label: string, bytes: Buffer): boolean {
  const normalized = label.replaceAll("\\", "/");
  const digest = sha256(bytes);
  return VENDOR_LOCAL_PATH_EXCEPTIONS.some(
    (exception) =>
      exception.path.test(normalized) &&
      exception.bytes === bytes.byteLength &&
      exception.sha256 === digest,
  );
}

export function assertSafeArtifactPath(label: string): void {
  const normalized = label.replaceAll("\\", "/");
  if (
    normalized.startsWith("/") ||
    /^[A-Za-z]:\//u.test(normalized) ||
    /[\u0000-\u001f\u007f]/u.test(normalized) ||
    normalized.split("/").includes("..") ||
    FORBIDDEN_ARTIFACT_PATHS.some((pattern) => pattern.test(normalized))
  ) {
    throw new Error(`Forbidden deployment artifact path: ${label}.`);
  }
  if (normalized.endsWith(".map")) {
    throw new Error(`Source maps are forbidden in deployable output: ${label}.`);
  }
  if (SERVERLESS_NATIVE_ARTIFACT_PATHS.some((pattern) => pattern.test(normalized))) {
    throw new Error(`Serverless native deployment path is forbidden: ${label}.`);
  }
}

export function assertSafeArtifactBytes(label: string, bytes: Buffer): void {
  if (hasServerlessIncompatibleBinaryMagic(bytes)) {
    throw new Error(`Serverless native deployment content is forbidden in ${label}.`);
  }
  const text = bytes.toString("utf8");
  for (const forbidden of FORBIDDEN_ARTIFACT_TEXT) {
    if (text.includes(forbidden)) {
      throw new Error(`Forbidden deployment content found in ${label}.`);
    }
  }
  if (
    LOCAL_ARTIFACT_PATHS.some((pattern) => pattern.test(text)) &&
    !isApprovedPinnedVendorLocalPath(label, bytes)
  ) {
    throw new Error(`Forbidden deployment content found in ${label}.`);
  }
  const secretShapes = [
    /\bsb_secret_[A-Za-z0-9_-]{16,}\b/u,
    /\bsk-[A-Za-z0-9_-]{20,}\b/u,
    /\bsl\.[A-Za-z0-9_-]{30,}\b/u,
    /postgres(?:ql)?:\/\/[^\s/:]+:[^\s@]+@/u,
    /-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----/u,
  ];
  if (secretShapes.some((pattern) => pattern.test(text))) {
    throw new Error(`A secret-shaped value was found in ${label}.`);
  }
}

function assertSafeGeneratedMetadataBytes(
  label: string,
  bytes: Buffer,
  repositoryRoot: string,
): void {
  const source = bytes.toString("utf8");
  if (!Buffer.from(source, "utf8").equals(bytes)) {
    throw new Error(`Generated deployment metadata is not UTF-8: ${label}.`);
  }
  const normalizedRoot = repositoryRoot.split(sep).join("/");
  const redacted = source.replaceAll(normalizedRoot, "<checked-repository-root>");
  assertSafeArtifactBytes(label, Buffer.from(redacted, "utf8"));
}

function isGeneratedMetadataPath(label: string): boolean {
  return (
    label.endsWith("/.netlify/netlify.toml") ||
    label.endsWith("/.netlify/functions/manifest.json") ||
    label.endsWith("/.netlify/v1/config.json")
  );
}

export function scanZip(path: string, label: string): void {
  const archiveToolEnvironment: NodeJS.ProcessEnv = {
    LANG: "C",
    LC_ALL: "C",
    NODE_ENV: "production",
    PATH: "/usr/bin:/bin",
  };
  const listing = spawnSync("/usr/bin/unzip", ["-Z1", "--", path], {
    encoding: "utf8",
    env: archiveToolEnvironment,
    shell: false,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (listing.status !== 0) throw new Error(`Unable to inspect Function archive ${label}.`);
  const entries = listing.stdout.split("\n").filter((entry) => entry.length > 0);
  if (entries.length === 0) throw new Error(`Function archive ${label} is empty.`);
  const canonicalEntries = entries.map((entry) => {
    const directory = entry.endsWith("/");
    const name = directory ? entry.slice(0, -1) : entry;
    const segments = name.split("/");
    if (
      name.length === 0 ||
      name.includes("\\") ||
      segments.some((segment) => segment === "" || segment === "." || segment === "..") ||
      posix.normalize(name) !== name ||
      name.normalize("NFC") !== name
    ) {
      throw new Error(`Forbidden deployment artifact path: ${entry}.`);
    }
    assertSafeArtifactPath(name);
    return { collisionKey: name.normalize("NFKC").toLowerCase(), directory };
  });
  if (new Set(canonicalEntries.map(({ collisionKey }) => collisionKey)).size !== entries.length) {
    throw new Error(`Function archive ${label} contains colliding member names.`);
  }
  const modes = spawnSync("/usr/bin/zipinfo", ["-l", "--", path], {
    encoding: "utf8",
    env: archiveToolEnvironment,
    shell: false,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (modes.status !== 0) throw new Error(`Unable to inspect Function modes ${label}.`);
  const modeLines = modes.stdout.split("\n").filter((line) => /^[dl-][rwx-]{9}\s/u.test(line));
  if (modeLines.length !== entries.length) {
    throw new Error(`Unable to verify Function archive mode inventory ${label}.`);
  }
  for (const [index, entry] of entries.entries()) {
    const canonical = canonicalEntries[index]!;
    const modeLine = modeLines[index]!;
    if (!modeLine.endsWith(` ${entry}`) || modeLine.startsWith("d") !== canonical.directory) {
      throw new Error(`Unable to verify Function archive mode ${label}:${entry}.`);
    }
    if (canonical.directory) continue;
    const selector = literalInfoZipMemberSelector(entry);
    const selected = spawnSync("/usr/bin/unzip", ["-Z1", "--", path, selector], {
      encoding: "utf8",
      env: archiveToolEnvironment,
      shell: false,
      maxBuffer: 16 * 1024 * 1024,
    });
    if (selected.status !== 0 || selected.stdout !== `${entry}\n`) {
      throw new Error(`Unable to select exact Function archive member ${label}:${entry}.`);
    }
    const extracted = spawnSync("/usr/bin/unzip", ["-p", "--", path, selector], {
      encoding: null,
      env: archiveToolEnvironment,
      shell: false,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (extracted.status !== 0) throw new Error(`Unable to inspect ${label}:${entry}.`);
    assertSafeArtifactBytes(`${label}:${entry}`, extracted.stdout);
    if (modeLine.startsWith("l")) {
      const target = extracted.stdout.toString("utf8");
      if (!Buffer.from(target, "utf8").equals(extracted.stdout) || target.length === 0) {
        throw new Error(`Invalid Function archive link ${label}:${entry}.`);
      }
      const normalizedTarget = target.replaceAll("\\", "/");
      if (
        normalizedTarget.startsWith("/") ||
        /^[A-Za-z]:\//u.test(normalizedTarget) ||
        /[\u0000-\u001f\u007f]/u.test(normalizedTarget)
      ) {
        throw new Error(`Forbidden Function archive link ${label}:${entry}.`);
      }
      const archiveTarget = posix.normalize(posix.join(posix.dirname(entry), normalizedTarget));
      if (archiveTarget === ".." || archiveTarget.startsWith("../")) {
        throw new Error(`Escaping Function archive link ${label}:${entry}.`);
      }
      assertSafeArtifactPath(archiveTarget);
    }
  }
}

export function literalInfoZipMemberSelector(entry: string): string {
  return Array.from(entry, (character) => {
    if (character === "[") return "[[]";
    if (character === "*") return "[*]";
    if (character === "?") return "[?]";
    if (character === "-") return "[-]";
    return character;
  }).join("");
}

const ALLOWED_NETLIFY_OUTPUT_ENTRIES = new Set([
  "blobs",
  "deploy",
  "deploy-config",
  "edge-functions",
  "functions",
  "functions-internal",
  "internal",
  "netlify.toml",
  "static",
  "v1",
]);

function assertMemberInternalFunctionStaging(packageOutput: string): void {
  const stagingRoot = resolve(packageOutput, "functions-internal");
  const rootStat = lstatSync(stagingRoot);
  if (
    !rootStat.isDirectory() ||
    rootStat.isSymbolicLink() ||
    realpathSync(stagingRoot) !== stagingRoot
  ) {
    throw new Error("The member internal Function staging root is invalid.");
  }
  const entries = readdirSync(stagingRoot, { withFileTypes: true });
  if (
    entries.length !== 1 ||
    entries[0]?.name !== "___netlify-server-handler" ||
    !entries[0].isDirectory() ||
    entries[0].isSymbolicLink()
  ) {
    throw new Error("The member internal Function staging layout is invalid.");
  }
  const handlerRoot = resolve(stagingRoot, "___netlify-server-handler");
  if (realpathSync(handlerRoot) !== handlerRoot) {
    throw new Error("The member internal Function staging handler is invalid.");
  }
}

export function netlifyOutputFiles(packageOutput: string, unitId: DeployUnitId): readonly string[] {
  if (!existsSync(packageOutput)) return [];
  const outputStat = lstatSync(packageOutput);
  if (
    !outputStat.isDirectory() ||
    outputStat.isSymbolicLink() ||
    realpathSync(packageOutput) !== packageOutput
  ) {
    throw new Error("The Netlify build output root is invalid.");
  }
  const files: string[] = [];
  for (const entry of readdirSync(packageOutput, { withFileTypes: true })) {
    if (entry.name === "plugins") {
      listFiles(resolve(packageOutput, entry.name));
      continue;
    }
    if (!ALLOWED_NETLIFY_OUTPUT_ENTRIES.has(entry.name)) {
      throw new Error(`Unexpected Netlify build output authority: ${entry.name}.`);
    }
    if (entry.name === "functions-internal") {
      if (unitId !== "member") {
        throw new Error("Only the member unit may contain internal Function staging output.");
      }
      assertMemberInternalFunctionStaging(packageOutput);
      continue;
    }
    files.push(...listFiles(resolve(packageOutput, entry.name)));
  }
  return files.sort();
}

interface FunctionManifestEntry {
  readonly agngBundleInputsSha256: string;
  readonly mainFile: string;
  readonly name: string;
  readonly path: string;
  readonly displayName?: string | undefined;
  readonly generator?: string | undefined;
}

const FunctionManifestSchema = z
  .object({
    functions: z
      .array(
        z
          .object({
            agngBundleInputsSha256: Sha256Schema,
            mainFile: z.string().min(1),
            name: z.string().regex(/^(?:[a-z0-9-]+|___netlify-server-handler)$/u),
            path: z.string().min(1),
            displayName: z.string().optional(),
            generator: z.string().optional(),
          })
          .passthrough(),
      )
      .min(1),
  })
  .passthrough();

function expectedFunctionNames(entrypoints: readonly string[]): readonly string[] {
  return entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, "")).sort();
}

export function assertFunctionManifestAuthority(
  repositoryRoot: string,
  packageOutput: string,
  functionsDirectory: string,
  entrypoints: readonly string[],
  unitId: DeployUnitId,
): readonly FunctionManifestEntry[] {
  const manifestPath = resolve(packageOutput, "functions/manifest.json");
  const parsed = FunctionManifestSchema.safeParse(
    parseJson(readFileSync(manifestPath, "utf8"), "Netlify Function manifest"),
  );
  if (!parsed.success) {
    throw new Error(`Netlify Function manifest is invalid at: ${issuePaths(parsed.error)}.`);
  }
  const userNames = expectedFunctionNames(entrypoints);
  const expectedNames = [
    ...userNames,
    ...(unitId === "member" ? ["___netlify-server-handler"] : []),
  ].sort();
  const actualNames = parsed.data.functions.map(({ name }) => name).sort();
  if (JSON.stringify(actualNames) !== JSON.stringify(expectedNames)) {
    throw new Error("Netlify Function manifest does not exactly match checked entrypoints.");
  }
  for (const entry of parsed.data.functions) {
    if (
      Object.hasOwn(entry, "agngBundleInputs") ||
      Object.keys(entry).some(
        (key) => key.startsWith("agngBundleInputs") && key !== "agngBundleInputsSha256",
      )
    ) {
      throw new Error("Netlify Function manifest retained raw or unknown bundle-input authority.");
    }
    const expectedArchive = realpathSync(resolve(packageOutput, `functions/${entry.name}.zip`));
    if (realpathSync(entry.path) !== expectedArchive) {
      throw new Error(`Netlify Function manifest authority escaped for ${entry.name}.`);
    }
    if (userNames.includes(entry.name)) {
      const expectedSource = realpathSync(
        resolve(repositoryRoot, functionsDirectory, `${entry.name}.ts`),
      );
      if (realpathSync(entry.mainFile) !== expectedSource) {
        throw new Error(`Netlify Function manifest authority escaped for ${entry.name}.`);
      }
      continue;
    }
    const internalRoot = realpathSync(
      resolve(packageOutput, "functions-internal/___netlify-server-handler"),
    );
    if (
      entry.name !== "___netlify-server-handler" ||
      entry.generator !== "@netlify/plugin-nextjs@5.15.12" ||
      entry.displayName !== "Next.js Server Handler" ||
      !isWithinPath(internalRoot, realpathSync(entry.mainFile))
    ) {
      throw new Error("Unexpected preliminary Next.js Function authority.");
    }
  }
  return parsed.data.functions;
}

function functionBundleInputsAttestation(functions: readonly FunctionManifestEntry[]): string {
  const summary = functions
    .map(({ agngBundleInputsSha256, name }) => ({ agngBundleInputsSha256, name }))
    .sort((left, right) =>
      Buffer.compare(Buffer.from(left.name, "utf8"), Buffer.from(right.name, "utf8")),
    );
  return sha256(Buffer.from(JSON.stringify(summary), "utf8"));
}

function artifactFilesFor(
  deployment: ValidatedDeployment,
  unitId: DeployUnitId,
): { files: readonly string[]; functionBundleInputsSha256: string } {
  const layout = layoutFor(unitId);
  const packageOutput = resolve(deployment.repositoryRoot, layout.packageDirectory, ".netlify");
  const unit = deployment.manifest.deployUnits.find(({ id }) => id === unitId)!;
  const functionManifest = assertFunctionManifestAuthority(
    deployment.repositoryRoot,
    packageOutput,
    unit.functionsDirectory,
    unit.entrypoints,
    unit.id,
  );
  const roots = [
    ...netlifyOutputFiles(packageOutput, unitId),
    unitId === "member"
      ? resolve(deployment.repositoryRoot, layout.publishDirectory, "static")
      : resolve(deployment.repositoryRoot, layout.publishDirectory),
  ];
  return {
    files: [...new Set(roots.flatMap((root) => listFiles(root)))].sort(),
    functionBundleInputsSha256: functionBundleInputsAttestation(functionManifest),
  };
}

export function scanDeploymentArtifacts(
  deployment: ValidatedDeployment,
): ArtifactEvidence["units"] {
  const units = {} as ArtifactEvidence["units"];
  for (const unit of deployment.manifest.deployUnits) {
    const { files, functionBundleInputsSha256 } = artifactFilesFor(deployment, unit.id);
    if (files.length === 0)
      throw new Error(`${unit.id} has no locally built deployment artifacts.`);

    const userFunctionArchiveRoot = resolve(
      deployment.repositoryRoot,
      layoutFor(unit.id).packageDirectory,
      ".netlify/functions",
    );
    const archiveNames = files
      .filter((path) => dirname(path) === userFunctionArchiveRoot && path.endsWith(".zip"))
      .map((path) => path.slice(path.lastIndexOf(sep) + 1));
    const expectedArchives = [
      ...unit.entrypoints.map((entrypoint) => entrypoint.replace(/\.ts$/u, ".zip")),
      ...(unit.id === "member" ? ["___netlify-server-handler.zip"] : []),
    ];
    for (const expected of expectedArchives) {
      if (!archiveNames.includes(expected)) {
        throw new Error(`${unit.id} is missing the expected Function archive ${expected}.`);
      }
    }
    if (archiveNames.length !== expectedArchives.length) {
      throw new Error(`${unit.id} contains an unexpected Function archive.`);
    }

    const evidenceFiles = files.map((path) => {
      const repositoryPath = relative(deployment.repositoryRoot, path).split(sep).join("/");
      assertSafeArtifactPath(repositoryPath);
      const bytes = readFileSync(path);
      if (path.endsWith(".zip")) scanZip(path, repositoryPath);
      else if (isGeneratedMetadataPath(repositoryPath)) {
        assertSafeGeneratedMetadataBytes(repositoryPath, bytes, deployment.repositoryRoot);
      } else assertSafeArtifactBytes(repositoryPath, bytes);
      return { path: repositoryPath, sha256: sha256(bytes), bytes: bytes.byteLength };
    });
    units[unit.id] = {
      siteId: deployment.targets.targets[unit.id].siteId,
      functionBundleInputsSha256,
      files: evidenceFiles,
    };
  }
  return units;
}

export function prepareBuildDirectories(deployment: ValidatedDeployment): void {
  assertNoAmbientNetlifyState(deployment.repositoryRoot);
  for (const relativeOutput of RUNNER_OWNED_BUILD_OUTPUT_PATHS) {
    const output = resolve(deployment.repositoryRoot, relativeOutput);
    if (!isWithinPath(deployment.repositoryRoot, output)) {
      throw new Error("Runner-owned output cleanup escaped the repository.");
    }
    if (existsSync(output)) rmSync(output, { force: true, recursive: true });
  }
}

export function assertFixedArtifactEvidenceBase(
  repositoryRoot: string,
  evidenceBasePath: string,
): string {
  if (evidenceBasePath !== FIXED_ARTIFACT_EVIDENCE_BASE_PATH) {
    throw new Error(`Artifact evidence must use only ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}.`);
  }
  const absoluteRepositoryRoot = realpathSync(repositoryRoot);
  const absolute = resolve(absoluteRepositoryRoot, FIXED_ARTIFACT_EVIDENCE_BASE_PATH);
  assertNoSymlinkPathComponents(absoluteRepositoryRoot, absolute);
  const ignored = spawnSync(
    "/usr/bin/git",
    [
      "check-ignore",
      "--quiet",
      "--no-index",
      "--",
      `${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}/.runner-probe`,
    ],
    { cwd: absoluteRepositoryRoot, shell: false },
  );
  if (ignored.status !== 0) throw new Error("The fixed artifact evidence base is not ignored.");
  mkdirSync(absolute, { mode: 0o700, recursive: true });
  chmodSync(absolute, 0o700);
  return absolute;
}

export function assertFixedSafeReleaseEvidenceBase(repositoryRoot: string): string {
  const absoluteRepositoryRoot = realpathSync(repositoryRoot);
  const absolute = resolve(absoluteRepositoryRoot, FIXED_SAFE_RELEASE_EVIDENCE_BASE_PATH);
  assertNoSymlinkPathComponents(absoluteRepositoryRoot, absolute);
  const ignored = spawnSync(
    "/usr/bin/git",
    [
      "check-ignore",
      "--quiet",
      "--no-index",
      "--",
      `${FIXED_SAFE_RELEASE_EVIDENCE_BASE_PATH}/.runner-probe`,
    ],
    { cwd: absoluteRepositoryRoot, shell: false },
  );
  if (ignored.status !== 0) throw new Error("The fixed safe-release evidence base is not ignored.");
  mkdirSync(absolute, { mode: 0o700, recursive: true });
  chmodSync(absolute, 0o700);
  return absolute;
}

function preliminaryEvidencePath(
  deployment: ValidatedDeployment,
  evidenceBasePath: string,
  commit: string,
): string {
  const base = assertFixedArtifactEvidenceBase(deployment.repositoryRoot, evidenceBasePath);
  const directory = resolve(base, "preliminary", commit);
  assertNoSymlinkPathComponents(base, directory);
  mkdirSync(directory, { mode: 0o700, recursive: true });
  chmodSync(resolve(base, "preliminary"), 0o700);
  chmodSync(directory, 0o700);
  return resolve(directory, `${deployment.targetInventorySha256}.json`);
}

function writeArtifactEvidence(
  deployment: ValidatedDeployment,
  evidenceBasePath: string,
  commit: string,
): ArtifactEvidence {
  const evidence = ArtifactEvidenceSchema.parse({
    schemaVersion: ARTIFACT_EVIDENCE_SCHEMA_VERSION,
    commit,
    targetInventorySha256: deployment.targetInventorySha256,
    createdAt: new Date().toISOString(),
    units: scanDeploymentArtifacts(deployment),
  });
  const path = preliminaryEvidencePath(deployment, evidenceBasePath, commit);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
  return evidence;
}

function loadAndVerifyArtifactEvidence(
  deployment: ValidatedDeployment,
  evidenceBasePath: string,
  commit: string,
): ArtifactEvidence {
  const path = preliminaryEvidencePath(deployment, evidenceBasePath, commit);
  const parsed = ArtifactEvidenceSchema.safeParse(
    parseJson(readFileSync(path, "utf8"), "Artifact evidence"),
  );
  if (!parsed.success)
    throw new Error(`Artifact evidence is invalid at: ${issuePaths(parsed.error)}.`);
  if (parsed.data.commit !== commit)
    throw new Error("Artifact evidence belongs to a different commit.");
  if (parsed.data.targetInventorySha256 !== deployment.targetInventorySha256) {
    throw new Error("Artifact evidence belongs to a different target inventory.");
  }
  if ((lstatSync(path).mode & 0o777) !== 0o600) {
    throw new Error("Preliminary artifact evidence must have mode 0600.");
  }
  for (const unit of deployment.manifest.deployUnits) {
    if (parsed.data.units[unit.id].siteId !== deployment.targets.targets[unit.id].siteId) {
      throw new Error("Preliminary artifact evidence belongs to different target sites.");
    }
  }
  return parsed.data;
}

export function formatPreflightSummary(deployment: ValidatedDeployment): readonly string[] {
  const lines = [
    `Validated ${deployment.manifest.deployUnits.length} explicit Netlify targets for the isolated preview application environment.`,
    `Pinned CLI: ${NETLIFY_CLI_PACKAGE}.`,
    `Local build/deploy order: ${DEPLOY_ORDER.join(" -> ")}.`,
    "Deploy channel: production (stable URLs); application/data environment: preview.",
    "Environment validation: target inventory is name-only; no secret provider environment value is requested or read.",
  ];
  for (const unitId of DEPLOY_ORDER) {
    lines.push(`${unitId}: ${deployment.productionOrigins[unitId]}`);
  }
  lines.push(
    `Identity callback: ${deployment.productionOrigins.member}/auth/callback`,
    `Signed Identity deletion endpoint: ${deployment.productionOrigins.member}/internal/v1/identity-deletions`,
  );
  return lines;
}

export function formatRollbackPlan(
  deployment: ValidatedDeployment,
  deployedUnits: readonly DeployUnitId[] = DEPLOY_ORDER,
  baselineDeployIds?: Readonly<Record<DeployUnitId, string>>,
): readonly string[] {
  const deployed = new Set(deployedUnits);
  if (
    baselineDeployIds !== undefined &&
    DEPLOY_UNIT_IDS.some((unitId) => !NETLIFY_DEPLOY_ID_PATTERN.test(baselineDeployIds[unitId]))
  ) {
    throw new Error("Rollback baseline deploy identity binding is invalid.");
  }
  const lines = [
    baselineDeployIds === undefined
      ? "Rollback guidance (publish a previously verified, schema-compatible deploy in this order):"
      : "Rollback plan (publish these sealed baseline deploy identities in this exact order):",
  ];
  for (const unitId of ROLLBACK_ORDER) {
    if (deployed.has(unitId)) {
      lines.push(
        baselineDeployIds === undefined
          ? `${unitId}: ${deployment.productionOrigins[unitId]}`
          : `${unitId}: ${deployment.productionOrigins[unitId]}; deploy ${baselineDeployIds[unitId]}`,
      );
    }
  }
  if (baselineDeployIds === undefined) {
    lines.push(
      "Use each Netlify site's Deploys view to publish the recorded last-known-good deploy.",
      "If this was the first deploy and no prior deploy exists, keep the member site undeployed and use the provider's reversible unpublish control for the affected inert surface.",
    );
  } else {
    lines.push("Do not substitute a newer deploy ID for a sealed baseline identity.");
  }
  lines.push(
    "Do not down-migrate Supabase; stop intake and use additive forward repair for schema incompatibility.",
  );
  return lines;
}

export function parseCliArguments(argv: readonly string[]): CliOptions | { action: "help" } {
  const argumentsList = argv[0] === "--" ? argv.slice(1) : argv;
  if (argumentsList.length === 0 || argumentsList[0] === "--help" || argumentsList[0] === "-h") {
    return { action: "help" };
  }
  const action = argumentsList[0];
  if (
    action !== "preflight" &&
    action !== "build-scan" &&
    action !== "deploy" &&
    action !== "contain-rejected-deploy" &&
    action !== "rollback-plan" &&
    action !== "safe-baseline-rehearsal" &&
    action !== "safe-baseline-deploy" &&
    action !== "safe-baseline-successor" &&
    action !== "safe-baseline-restore"
  ) {
    throw new Error(
      "Expected action: preflight, build-scan, deploy, contain-rejected-deploy, rollback-plan, safe-baseline-rehearsal, safe-baseline-deploy, safe-baseline-successor, or safe-baseline-restore.",
    );
  }

  let targetsFile: string | undefined;
  let targetInventorySha256: string | undefined;
  let evidenceFile: string | undefined;
  let confirmedEnvironmentNameInventory = false;
  let confirmedMemberOnlyIdentity = false;
  let confirmedStablePreviewProductionChannel = false;
  let confirmedSafeBaselineProduction = false;
  let confirmedProviderEnvironmentEmpty = false;
  let confirmedDashboardMemberIdentitySiteUrlAndAuthCallback = false;
  let rejectedContainmentBinding: string | undefined;
  const baselineDeployIdEntries: string[] = [];
  const successorDeployIdEntries: string[] = [];

  for (let index = 1; index < argumentsList.length; index += 1) {
    const argument = argumentsList[index];
    if (argument === "--targets") {
      if (targetsFile !== undefined) throw new Error("--targets may be provided only once.");
      targetsFile = argumentsList[index + 1];
      if (targetsFile === undefined || targetsFile.startsWith("--")) {
        throw new Error("--targets requires a file path.");
      }
      index += 1;
    } else if (argument === "--target-inventory-sha256") {
      if (targetInventorySha256 !== undefined) {
        throw new Error("--target-inventory-sha256 may be provided only once.");
      }
      targetInventorySha256 = argumentsList[index + 1];
      if (targetInventorySha256 === undefined || targetInventorySha256.startsWith("--")) {
        throw new Error("--target-inventory-sha256 requires a digest.");
      }
      if (!Sha256Schema.safeParse(targetInventorySha256).success) {
        throw new Error("--target-inventory-sha256 must be 64 lowercase hexadecimal characters.");
      }
      index += 1;
    } else if (argument === "--evidence") {
      if (evidenceFile !== undefined) throw new Error("--evidence may be provided only once.");
      evidenceFile = argumentsList[index + 1];
      if (evidenceFile === undefined || evidenceFile.startsWith("--")) {
        throw new Error("--evidence requires a file path.");
      }
      index += 1;
    } else if (argument === "--confirm-environment-name-inventory") {
      confirmedEnvironmentNameInventory = true;
    } else if (argument === "--confirm-member-only-identity") {
      confirmedMemberOnlyIdentity = true;
    } else if (argument === "--confirm-stable-preview-production-channel") {
      confirmedStablePreviewProductionChannel = true;
    } else if (argument === "--confirm-safe-baseline-production") {
      confirmedSafeBaselineProduction = true;
    } else if (argument === "--confirm-provider-environment-empty") {
      confirmedProviderEnvironmentEmpty = true;
    } else if (argument === "--confirm-dashboard-member-identity-site-url-and-auth-callback") {
      confirmedDashboardMemberIdentitySiteUrlAndAuthCallback = true;
    } else if (argument === REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG) {
      if (rejectedContainmentBinding !== undefined) {
        throw new Error(
          `${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG} may be provided only once.`,
        );
      }
      rejectedContainmentBinding = argumentsList[index + 1];
      if (rejectedContainmentBinding === undefined || rejectedContainmentBinding.startsWith("--")) {
        throw new Error(
          `${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG} requires unit=deploy-id@invocation-id.`,
        );
      }
      index += 1;
    } else if (argument === "--baseline-deploy-id" || argument === "--successor-deploy-id") {
      const value = argumentsList[index + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`${argument} requires unit=deploy-id.`);
      }
      (argument === "--baseline-deploy-id"
        ? baselineDeployIdEntries
        : successorDeployIdEntries
      ).push(value);
      index += 1;
    } else {
      throw new Error(`Unknown argument: ${argument ?? "<missing>"}.`);
    }
  }

  if (targetsFile === undefined) throw new Error("--targets is required.");
  if (targetInventorySha256 === undefined) {
    throw new Error("--target-inventory-sha256 is required.");
  }
  const safeBaselineProviderAction =
    action === "safe-baseline-deploy" ||
    action === "safe-baseline-successor" ||
    action === "safe-baseline-restore";
  if (
    (action === "build-scan" ||
      action === "deploy" ||
      action === "contain-rejected-deploy" ||
      safeBaselineProviderAction) &&
    evidenceFile === undefined
  ) {
    throw new Error(`${action} requires --evidence.`);
  }
  if (evidenceFile !== undefined && evidenceFile !== FIXED_ARTIFACT_EVIDENCE_BASE_PATH) {
    throw new Error(`--evidence must be exactly ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}.`);
  }
  if (
    (action === "preflight" ||
      action === "rollback-plan" ||
      action === "safe-baseline-rehearsal") &&
    evidenceFile !== undefined
  ) {
    throw new Error("--evidence is accepted only by provider-bearing build/deploy actions.");
  }
  if (
    action !== "deploy" &&
    (confirmedEnvironmentNameInventory ||
      confirmedMemberOnlyIdentity ||
      confirmedStablePreviewProductionChannel)
  ) {
    throw new Error("Deployment confirmations are accepted only by the deploy action.");
  }

  if (action !== "contain-rejected-deploy" && rejectedContainmentBinding !== undefined) {
    throw new Error(
      `${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG} is accepted only by contain-rejected-deploy.`,
    );
  }
  if (action === "contain-rejected-deploy" && rejectedContainmentBinding === undefined) {
    throw new Error(
      `contain-rejected-deploy requires ${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG}.`,
    );
  }
  if (
    action === "deploy" &&
    (!confirmedEnvironmentNameInventory ||
      !confirmedMemberOnlyIdentity ||
      !confirmedStablePreviewProductionChannel)
  ) {
    throw new Error(
      "Deploy requires all three explicit confirmation flags; run preflight and review the runbook first.",
    );
  }

  if (
    !safeBaselineProviderAction &&
    (confirmedSafeBaselineProduction ||
      confirmedProviderEnvironmentEmpty ||
      confirmedDashboardMemberIdentitySiteUrlAndAuthCallback)
  ) {
    throw new Error(
      "Safe-baseline confirmations are accepted only by safe-baseline provider actions.",
    );
  }
  if (
    safeBaselineProviderAction &&
    (!confirmedSafeBaselineProduction ||
      !confirmedProviderEnvironmentEmpty ||
      !confirmedDashboardMemberIdentitySiteUrlAndAuthCallback)
  ) {
    throw new Error(
      "Safe-baseline provider actions require production, empty-environment, and exact member Identity site URL/auth-callback dashboard confirmations.",
    );
  }

  const parseDeployIdEntries = (
    entries: readonly string[],
    label: string,
  ): Readonly<Record<DeployUnitId, string>> | undefined => {
    if (entries.length === 0) return undefined;
    const result = {} as Record<DeployUnitId, string>;
    for (const entry of entries) {
      const separator = entry.indexOf("=");
      const unitId = entry.slice(0, separator) as DeployUnitId;
      const deployId = entry.slice(separator + 1);
      if (
        separator <= 0 ||
        !DEPLOY_UNIT_IDS.includes(unitId) ||
        !NETLIFY_DEPLOY_ID_PATTERN.test(deployId) ||
        Object.hasOwn(result, unitId)
      ) {
        throw new Error(`${label} deploy identity binding is invalid.`);
      }
      result[unitId] = deployId;
    }
    if (Object.keys(result).length !== DEPLOY_UNIT_IDS.length) {
      throw new Error(`${label} requires one deploy identity for every unit.`);
    }
    return deepFreeze(result);
  };
  const baselineDeployIds = parseDeployIdEntries(baselineDeployIdEntries, "Baseline");
  const successorDeployIds = parseDeployIdEntries(successorDeployIdEntries, "Successor");
  let rejectedContainment: CliOptions["rejectedContainment"];
  if (rejectedContainmentBinding !== undefined) {
    const equals = rejectedContainmentBinding.indexOf("=");
    const at = rejectedContainmentBinding.indexOf("@", equals + 1);
    const unitId = rejectedContainmentBinding.slice(0, equals) as DeployUnitId;
    const deployId = rejectedContainmentBinding.slice(equals + 1, at);
    const invocationId = rejectedContainmentBinding.slice(at + 1);
    if (
      equals <= 0 ||
      at <= equals + 1 ||
      rejectedContainmentBinding.indexOf("=", equals + 1) >= 0 ||
      rejectedContainmentBinding.indexOf("@", at + 1) >= 0 ||
      !DEPLOY_UNIT_IDS.includes(unitId) ||
      !NETLIFY_DEPLOY_ID_PATTERN.test(deployId) ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
        invocationId,
      )
    ) {
      throw new Error("Rejected-deploy containment binding is invalid.");
    }
    rejectedContainment = deepFreeze({ unitId, deployId, invocationId });
  }
  if (
    action === "safe-baseline-restore" &&
    (baselineDeployIds === undefined || successorDeployIds === undefined)
  ) {
    throw new Error("Safe-baseline restore requires complete baseline and successor identities.");
  }
  if (
    action !== "safe-baseline-restore" &&
    (baselineDeployIds !== undefined || successorDeployIds !== undefined)
  ) {
    throw new Error("Deploy identity bindings are accepted only by safe-baseline restore.");
  }

  return {
    action,
    targetsFile,
    targetInventorySha256,
    ...(evidenceFile === undefined ? {} : { evidenceFile }),
    confirmedEnvironmentNameInventory,
    confirmedMemberOnlyIdentity,
    confirmedStablePreviewProductionChannel,
    confirmedSafeBaselineProduction,
    confirmedProviderEnvironmentEmpty,
    confirmedDashboardMemberIdentitySiteUrlAndAuthCallback,
    authorizedExactRejectedInvocationDeletion: action === "contain-rejected-deploy",
    ...(rejectedContainment === undefined ? {} : { rejectedContainment }),
    ...(baselineDeployIds === undefined ? {} : { baselineDeployIds }),
    ...(successorDeployIds === undefined ? {} : { successorDeployIds }),
  };
}

function printLines(lines: readonly string[]): void {
  for (const line of lines) console.info(line);
}

function printHelp(): void {
  console.info(`Usage:
  pnpm cloud:netlify -- preflight --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex>
  pnpm cloud:netlify -- build-scan --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH}
  pnpm cloud:netlify -- rollback-plan --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex>
  pnpm cloud:netlify -- deploy --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH} \\
    --confirm-environment-name-inventory \\
    --confirm-member-only-identity \\
    --confirm-stable-preview-production-channel
  pnpm cloud:netlify -- contain-rejected-deploy --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH} \\
    ${REJECTED_DEPLOY_DELETION_AUTHORIZATION_FLAG} <unit=deploy-id@invocation-id>
  pnpm cloud:netlify -- safe-baseline-rehearsal --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex>
  pnpm cloud:netlify -- safe-baseline-deploy --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH} \\
    --confirm-safe-baseline-production --confirm-provider-environment-empty \\
    --confirm-dashboard-member-identity-site-url-and-auth-callback
  pnpm cloud:netlify -- safe-baseline-successor --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH} \\
    --confirm-safe-baseline-production --confirm-provider-environment-empty \\
    --confirm-dashboard-member-identity-site-url-and-auth-callback
  pnpm cloud:netlify -- safe-baseline-restore --targets <name-only-targets.json> \\
    --target-inventory-sha256 <64-lowercase-hex> \\
    --evidence ${FIXED_ARTIFACT_EVIDENCE_BASE_PATH} \\
    --confirm-safe-baseline-production --confirm-provider-environment-empty \\
    --confirm-dashboard-member-identity-site-url-and-auth-callback \\
    --baseline-deploy-id <unit=24-lowercase-hex> (four times) \\
    --successor-deploy-id <unit=24-lowercase-hex> (four times)

The runner performs a preliminary local build/scan. For each production unit it then uses one guard
invocation for an explicit checked Netlify build, a fresh sealed-rollback remote revalidation, and a
no-build deploy of that exact post-build-bound output. The onPostBuild scan is a staging guard;
fresh nonce-bound pre-upload evidence from the patched CLI is authoritative for the captured,
hash-bound local payload observed by the guard. It never calls env:list/env:get, reads ambient link
state, or prints secret values.`);
}

async function executeBuild(
  command: NetlifyCommand,
  invocation: NetlifyGuardInvocation,
): Promise<void> {
  if (command.action !== "build") throw new Error("Expected a checked build command.");
  assertNoAmbientNetlifyState(command.repositoryRoot);
  await new Promise<void>((resolvePromise, rejectPromise) => {
    const child = spawn(command.executable, command.args, {
      cwd: command.repositoryRoot,
      env: createNetlifyChildEnvironment(process.env, command.siteId, invocation),
      shell: false,
      // Netlify injects the site's build-time environment into its descendants.
      // A successful build needs only its exit status, so never forward nested
      // tool output into the operator log where a provider value could appear.
      stdio: ["ignore", "ignore", "ignore"],
    });
    child.once("error", (error) => {
      rejectPromise(error instanceof Error ? error : new Error("Unable to start Netlify CLI."));
    });
    child.once("exit", (code, signal) => {
      try {
        assertNoAmbientNetlifyState(command.repositoryRoot);
      } catch (error) {
        rejectPromise(error instanceof Error ? error : new Error("Ambient state check failed."));
        return;
      }
      if (code === 0) {
        resolvePromise();
        return;
      }
      rejectPromise(
        new Error(
          `${command.unitId} Netlify build failed (${signal === null ? `exit ${String(code)}` : `signal ${signal}`}).`,
        ),
      );
    });
  });
}

export interface SafeDeployResult {
  readonly unitId: DeployUnitId;
  readonly siteId: string;
  readonly deployId: string;
  readonly productionOrigin: string;
  readonly deployUrl: string;
}

function exactHttpsOrigin(value: unknown, label: string): URL {
  if (typeof value !== "string") throw new Error(`Missing ${label}.`);
  const url = new URL(value);
  if (
    url.protocol !== "https:" ||
    url.port !== "" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    throw new Error(`Invalid ${label}.`);
  }
  return url;
}

export function parseSafeDeployResult(
  command: NetlifyCommand,
  candidate: Readonly<Record<string, unknown>>,
): SafeDeployResult {
  let projected: {
    deployId: string;
    deployOrigin: string;
    productionOrigin: string | null;
    siteId: string;
  };
  try {
    projected = projectProviderReadback("netlify-cli-deploy-result", candidate) as typeof projected;
  } catch {
    throw new Error("Site/deploy identity mismatch.");
  }
  const siteId = projected.siteId;
  const deployId = projected.deployId;
  if (siteId !== command.siteId || !NETLIFY_DEPLOY_ID_PATTERN.test(deployId)) {
    throw new Error("Site/deploy identity mismatch.");
  }
  const expectsProduction = command.args.includes("--prod");
  if (expectsProduction && projected.productionOrigin === null) {
    throw new Error("Missing production URL.");
  }
  const production = exactHttpsOrigin(
    projected.productionOrigin ?? command.productionOrigin,
    "production URL",
  );
  if (production.origin !== command.productionOrigin) {
    throw new Error("Production origin mismatch.");
  }
  const deploy = exactHttpsOrigin(projected.deployOrigin, "deploy URL");
  const expectedDeployHost = `${deployId.toLowerCase()}--${production.hostname}`;
  if (deploy.hostname !== production.hostname && deploy.hostname !== expectedDeployHost) {
    throw new Error("Deploy origin mismatch.");
  }
  return {
    unitId: command.unitId,
    siteId,
    deployId,
    productionOrigin: production.origin,
    deployUrl: deploy.origin,
  };
}

export interface SafeBaselineProviderApi {
  deleteSiteDeploy?(input: { deployId: string; siteId: string }): Promise<unknown>;
  getSite(input: { siteId: string }): Promise<unknown>;
  getSiteDeploy(input: { deployId: string; siteId: string }): Promise<unknown>;
  searchSiteFunctions?(input: { siteId: string }): Promise<unknown>;
  listSiteFiles?(input: { siteId: string }): Promise<unknown>;
  readPublicArtifact?(input: { url: string; maximumBytes: number }): Promise<unknown>;
  readIdentitySettings?(input: { origin: string; maximumBytes: number }): Promise<unknown>;
  listSiteDeploys?(input: { siteId: string; per_page: number }): Promise<unknown>;
  restoreSiteDeploy(input: { deployId: string; siteId: string }): Promise<unknown>;
  waitForDeployVisibility?(milliseconds: number): Promise<void>;
  getEnvVars?(input: { accountId: string; siteId: string }): Promise<unknown>;
  readEdgeFunctions?(input: { deployId: string; maximumBytes: number }): Promise<unknown>;
  readLiveProxyHttp?(input: { url: string; maximumBytes: number }): Promise<unknown>;
}

export interface AcceptedCorrectedDeployBinding {
  readonly attemptTitle: string;
  readonly deployId: string;
  readonly unitId: DeployUnitId;
}

interface SafeBaselineContainmentEvidence {
  readonly schemaVersion: "agng-netlify-safe-baseline-containment-v1";
  readonly deployFunctionsSha256: string;
  readonly currentFunctionsSha256: string;
  readonly siteFilesSha256: string;
  readonly stableHttpSha256: string;
  readonly atomicHttpSha256: string;
  readonly identitySettingsSha256: string;
  readonly containmentSha256: string;
}

interface SafeBaselineProviderEvidence {
  readonly deployId: string;
  readonly siteId: string;
  readonly state: "ready";
  readonly title: string;
  readonly containment: SafeBaselineContainmentEvidence;
}

interface SafeBaselineCheckpointContext {
  readonly evidenceRoot: string;
  readonly release: ReturnType<typeof createCheckpointReleaseIdentity>;
}

interface SealedSafeReleaseProof {
  readonly releaseId: string;
  readonly baselineDeployIds: Readonly<Record<DeployUnitId, string>>;
  readonly baselineContainmentSha256: Readonly<Record<DeployUnitId, string>>;
  readonly successorDeployIds?: Readonly<Record<DeployUnitId, string>>;
  readonly sealSha256: string;
}

function checkedSealedSafeReleaseProof(candidate: unknown): SealedSafeReleaseProof {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    throw new Error("Safe-release proof result is invalid.");
  }
  const proof = candidate as {
    releaseId?: unknown;
    baselineDeployIds?: unknown;
    baselineContainmentSha256?: unknown;
    successorDeployIds?: unknown;
    sealSha256?: unknown;
  };
  const exactMap = (value: unknown, pattern: RegExp): Readonly<Record<DeployUnitId, string>> => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("Safe-release proof result is invalid.");
    }
    const record = value as Record<string, unknown>;
    if (
      Object.keys(record).sort().join("\0") !== [...DEPLOY_UNIT_IDS].sort().join("\0") ||
      DEPLOY_UNIT_IDS.some((unitId) => {
        const value = record[unitId];
        return typeof value !== "string" || !pattern.test(value);
      })
    ) {
      throw new Error("Safe-release proof result is invalid.");
    }
    return deepFreeze({ ...record }) as Readonly<Record<DeployUnitId, string>>;
  };
  if (
    typeof proof.releaseId !== "string" ||
    !Sha256Schema.safeParse(proof.releaseId).success ||
    typeof proof.sealSha256 !== "string" ||
    !Sha256Schema.safeParse(proof.sealSha256).success
  ) {
    throw new Error("Safe-release proof result is invalid.");
  }
  return deepFreeze({
    releaseId: proof.releaseId,
    baselineDeployIds: exactMap(proof.baselineDeployIds, NETLIFY_DEPLOY_ID_PATTERN),
    baselineContainmentSha256: exactMap(proof.baselineContainmentSha256, /^[0-9a-f]{64}$/u),
    successorDeployIds: exactMap(proof.successorDeployIds, NETLIFY_DEPLOY_ID_PATTERN),
    sealSha256: proof.sealSha256,
  });
}

interface SealedSafeBaselineBinding {
  readonly attemptTitle: string;
  readonly containment: SafeBaselineContainmentEvidence;
  readonly deployId: string;
}

type SafeBaselineRoleCheckpoint = ReturnType<typeof readSafeBaselineRoleCheckpoint>;

function createSafeBaselineReleaseIdentity(
  deployment: ValidatedDeployment,
  commit: string,
): ReturnType<typeof createCheckpointReleaseIdentity> {
  const rehearsed = rehearseSafeBaseline(deployment.repositoryRoot);
  return createCheckpointReleaseIdentity({
    commit,
    targetInventorySha256: deployment.targetInventorySha256,
    safeBaselineEvidenceSha256: rehearsed.evidence.evidenceSha256,
    safeBaselineProviderProjectionSha256: rehearsed.evidence.providerProjectionSha256,
    sites: DEPLOY_ORDER.map((unitId) => ({
      unitId,
      siteId: deployment.targets.targets[unitId].siteId,
      productionOrigin: deployment.productionOrigins[unitId],
    })),
  });
}

function projectedDeployCandidate(candidate: unknown): {
  deployId: string;
  siteId: string;
  state: string;
  title: string | null;
  context: string | null;
  productionOrigin: string | null;
  deployOrigin: string | null;
  functionSchedules: readonly unknown[];
  functionSchedulesObserved: boolean;
  availableFunctions: readonly unknown[];
  availableFunctionsObserved: boolean;
} {
  const projected = candidate as {
    availableFunctions?: unknown;
    availableFunctionsObserved?: unknown;
    context?: unknown;
    deployOrigin?: unknown;
    functionSchedules?: unknown;
    functionSchedulesObserved?: unknown;
    id?: unknown;
    productionOrigin?: unknown;
    siteId?: unknown;
    state?: unknown;
    title?: unknown;
  };
  if (
    typeof projected.id !== "string" ||
    typeof projected.siteId !== "string" ||
    typeof projected.state !== "string" ||
    (projected.title !== null && typeof projected.title !== "string") ||
    (projected.context !== null && typeof projected.context !== "string") ||
    (projected.productionOrigin !== null && typeof projected.productionOrigin !== "string") ||
    (projected.deployOrigin !== null && typeof projected.deployOrigin !== "string") ||
    !Array.isArray(projected.functionSchedules) ||
    !Array.isArray(projected.availableFunctions) ||
    typeof projected.functionSchedulesObserved !== "boolean" ||
    typeof projected.availableFunctionsObserved !== "boolean"
  ) {
    throw new Error("Safe-baseline projected deploy identity is invalid.");
  }
  return {
    deployId: projected.id,
    siteId: projected.siteId,
    state: projected.state,
    title: projected.title,
    context: projected.context,
    productionOrigin: projected.productionOrigin,
    deployOrigin: projected.deployOrigin,
    functionSchedules: projected.functionSchedules,
    functionSchedulesObserved: projected.functionSchedulesObserved,
    availableFunctions: projected.availableFunctions,
    availableFunctionsObserved: projected.availableFunctionsObserved,
  };
}

function compareCanonicalKeys(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
}

function canonicalEvidenceJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalEvidenceJson(entry)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value)
      .sort(([left], [right]) => compareCanonicalKeys(left, right))
      .map(([key, entry]) => `${JSON.stringify(key)}:${canonicalEvidenceJson(entry)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function projectionSha256(value: unknown): string {
  return sha256(Buffer.from(canonicalEvidenceJson(value), "utf8"));
}

export function assertSafeBaselineIdentityProjection(
  candidate: unknown,
  unitId: DeployUnitId,
): void {
  const projected = candidate as {
    availability?: unknown;
    status?: unknown;
    settings?: {
      autoconfirm?: unknown;
      disableSignup?: unknown;
      providers?: Record<string, unknown>;
    } | null;
  };
  if (unitId !== "member") {
    if (
      projected.availability === "unavailable" &&
      projected.status === 404 &&
      projected.settings === null
    ) {
      return;
    }
    throw new Error(`${unitId} public Identity must be unavailable.`);
  }
  if (
    projected.availability !== "available" ||
    projected.status !== 200 ||
    projected.settings?.autoconfirm !== false ||
    projected.settings?.disableSignup !== true ||
    projected.settings.providers === undefined ||
    Object.values(projected.settings.providers).some((enabled) => enabled !== false)
  ) {
    throw new Error("Safe-baseline public Identity containment is not accepted.");
  }
}

function assertSafeBaselineHttpProjection(
  candidate: unknown,
  expectedUrl: string,
): asserts candidate is {
  bytes: number;
  contentType: string | null;
  redirected: boolean;
  sha256: string;
  status: number;
  url: string;
} {
  const projected = candidate as {
    bytes?: unknown;
    contentType?: unknown;
    redirected?: unknown;
    sha256?: unknown;
    status?: unknown;
    url?: unknown;
  };
  if (
    projected.url !== expectedUrl ||
    projected.status !== 200 ||
    projected.redirected !== false ||
    projected.bytes !== SAFE_BASELINE_404_BYTES ||
    projected.sha256 !== SAFE_BASELINE_404_SHA256 ||
    typeof projected.contentType !== "string" ||
    projected.contentType.split(";", 1)[0]?.trim().toLowerCase() !== "text/html"
  ) {
    throw new Error("Safe-baseline public HTTP artifact evidence mismatch.");
  }
}

export async function readSafeBaselineProviderEvidence(
  provider: SafeBaselineProviderApi,
  repositoryRoot: string,
  siteId: string,
  deployId: string,
  attemptTitle: string,
  productionOrigin: string,
  unitId: DeployUnitId,
): Promise<SafeBaselineProviderEvidence> {
  const searchSiteFunctions = provider.searchSiteFunctions?.bind(provider);
  const listSiteFiles = provider.listSiteFiles?.bind(provider);
  const readPublicArtifact = provider.readPublicArtifact?.bind(provider);
  const readIdentitySettings = provider.readIdentitySettings?.bind(provider);
  if (
    searchSiteFunctions === undefined ||
    listSiteFiles === undefined ||
    readPublicArtifact === undefined ||
    readIdentitySettings === undefined
  ) {
    throw new Error("The provider boundary cannot prove safe-baseline containment.");
  }
  const projected = projectedDeployCandidate(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId, deployId }),
    ),
  );
  const expectedAtomicOrigin = `https://${deployId}--${new URL(productionOrigin).hostname}`;
  if (
    projected.deployId !== deployId ||
    projected.siteId !== siteId ||
    projected.state !== "ready" ||
    projected.title !== attemptTitle ||
    projected.context !== "production" ||
    projected.productionOrigin !== productionOrigin ||
    projected.deployOrigin !== expectedAtomicOrigin ||
    !projected.functionSchedulesObserved ||
    !projected.availableFunctionsObserved ||
    projected.functionSchedules.length !== 0 ||
    projected.availableFunctions.length !== 0
  ) {
    throw new Error("Safe-baseline projected deploy evidence mismatch.");
  }
  assertSafeBaselinePublishedDeploy(
    await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
    siteId,
    deployId,
    "Safe-baseline containment",
  );
  const currentFunctions = await readProjectedProviderResponse("netlify-site-function-search", () =>
    searchSiteFunctions({ siteId }),
  );
  if (
    currentFunctions === null ||
    typeof currentFunctions !== "object" ||
    !Array.isArray((currentFunctions as { functions?: unknown }).functions) ||
    (currentFunctions as { functions: readonly unknown[] }).functions.length !== 0
  ) {
    throw new Error("Safe-baseline current Function inventory is not empty.");
  }
  const siteFiles = await readProjectedProviderResponse("netlify-site-files", () =>
    listSiteFiles({ siteId }),
  );
  if (!Array.isArray(siteFiles) || siteFiles.length !== 1) {
    throw new Error("Safe-baseline current site file inventory is not exact.");
  }
  const siteFile = siteFiles[0] as {
    deployId?: unknown;
    path?: unknown;
    sha?: unknown;
    siteId?: unknown;
    size?: unknown;
  };
  const trusted404 = readFileSync(
    resolve(repositoryRoot, "apps/cloud-web/netlify/safe-baseline/v1/publish/404.html"),
  );
  const expectedProviderDigest =
    typeof siteFile.sha === "string" && siteFile.sha.length === 40
      ? createHash("sha1").update(trusted404).digest("hex")
      : SAFE_BASELINE_404_SHA256;
  if (
    siteFile.deployId !== deployId ||
    siteFile.path !== `/${SAFE_BASELINE_404_PATH}` ||
    siteFile.size !== SAFE_BASELINE_404_BYTES ||
    siteFile.sha !== expectedProviderDigest ||
    siteFile.siteId !== siteId
  ) {
    throw new Error("Safe-baseline current site file inventory is not exact.");
  }
  const stableUrl = `${productionOrigin}/${SAFE_BASELINE_404_PATH}`;
  const atomicUrl = `${expectedAtomicOrigin}/${SAFE_BASELINE_404_PATH}`;
  const stableHttp = await readProjectedProviderResponse("netlify-public-http-artifact", () =>
    readPublicArtifact({ url: stableUrl, maximumBytes: 4_096 }),
  );
  const atomicHttp = await readProjectedProviderResponse("netlify-public-http-artifact", () =>
    readPublicArtifact({ url: atomicUrl, maximumBytes: 4_096 }),
  );
  assertSafeBaselineHttpProjection(stableHttp, stableUrl);
  assertSafeBaselineHttpProjection(atomicHttp, atomicUrl);
  const identitySettings = await readProjectedProviderResponse("netlify-identity-settings", () =>
    readIdentitySettings({ origin: productionOrigin, maximumBytes: 16 * 1_024 }),
  );
  assertSafeBaselineIdentityProjection(identitySettings, unitId);

  const containmentWithoutHash = {
    schemaVersion: "agng-netlify-safe-baseline-containment-v1" as const,
    deployFunctionsSha256: projectionSha256({
      availableFunctions: projected.availableFunctions,
      functionSchedules: projected.functionSchedules,
    }),
    currentFunctionsSha256: projectionSha256(currentFunctions),
    siteFilesSha256: projectionSha256(siteFiles),
    stableHttpSha256: projectionSha256(stableHttp),
    atomicHttpSha256: projectionSha256(atomicHttp),
    identitySettingsSha256: projectionSha256(identitySettings),
  };
  const containment = {
    ...containmentWithoutHash,
    containmentSha256: projectionSha256(containmentWithoutHash),
  };
  return {
    deployId,
    siteId,
    state: "ready",
    title: attemptTitle,
    containment,
  };
}

function readSealedSafeBaselineBinding(
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
  unitId: DeployUnitId,
): SealedSafeBaselineBinding {
  const release = createSafeBaselineReleaseIdentity(deployment, commit);
  if (proof.releaseId !== release.releaseId) {
    throw new Error("Safe-release remote revalidation release identity mismatch.");
  }
  const checkpoint = readSafeBaselineRoleCheckpoint({
    evidenceRoot,
    release,
    role: "baseline",
  });
  const step = checkpoint.steps.find(
    (candidate: { unitId?: unknown }) => candidate.unitId === unitId,
  );
  const sealedDeployId = proof.baselineDeployIds[unitId];
  const sealedContainmentSha256 = proof.baselineContainmentSha256[unitId];
  const checkpointContainment = step?.providerEvidence?.containment;
  if (
    step?.state !== "completed" ||
    step.baselineDeployId !== sealedDeployId ||
    step.providerEvidence?.deployId !== sealedDeployId ||
    typeof step.attemptTitle !== "string" ||
    !NETLIFY_DEPLOY_ID_PATTERN.test(sealedDeployId) ||
    !Sha256Schema.safeParse(sealedContainmentSha256).success ||
    checkpointContainment?.containmentSha256 !== sealedContainmentSha256
  ) {
    throw new Error(`${unitId} sealed rollback-base binding is invalid.`);
  }
  return {
    attemptTitle: step.attemptTitle,
    containment: checkpointContainment,
    deployId: sealedDeployId,
  };
}

export async function revalidateSealedSafeBaselineProviderUnit(
  provider: SafeBaselineProviderApi,
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
  unitId: DeployUnitId,
): Promise<SafeBaselineProviderEvidence> {
  const binding = readSealedSafeBaselineBinding(deployment, commit, evidenceRoot, proof, unitId);
  const current = await readSafeBaselineProviderEvidence(
    provider,
    deployment.repositoryRoot,
    deployment.targets.targets[unitId].siteId,
    binding.deployId,
    binding.attemptTitle,
    deployment.productionOrigins[unitId],
    unitId,
  );
  if (
    current.containment.containmentSha256 !== binding.containment.containmentSha256 ||
    canonicalEvidenceJson(current.containment) !== canonicalEvidenceJson(binding.containment)
  ) {
    throw new Error(`${unitId} sealed rollback-base containment changed remotely.`);
  }
  return deepFreeze(current);
}

/**
 * Re-read every sealed rollback base immediately before a corrected provider mutation. The local
 * aggregate seal proves history; this remote pass proves those exact deploys still exist, remain
 * the current published deploys, and still expose the containment projection bound by the seal.
 */
export async function revalidateSealedSafeBaselineProviderEvidence(
  provider: SafeBaselineProviderApi,
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
): Promise<Readonly<Record<DeployUnitId, SafeBaselineProviderEvidence>>> {
  const entries: [DeployUnitId, SafeBaselineProviderEvidence][] = [];
  for (const unitId of DEPLOY_ORDER) {
    const current = await revalidateSealedSafeBaselineProviderUnit(
      provider,
      deployment,
      commit,
      evidenceRoot,
      proof,
      unitId,
    );
    entries.push([unitId, current]);
  }
  if (entries.length !== DEPLOY_ORDER.length) {
    throw new Error("Safe-release remote rollback-base revalidation is incomplete.");
  }
  return deepFreeze(
    Object.fromEntries(entries) as Record<DeployUnitId, SafeBaselineProviderEvidence>,
  );
}

export async function revalidateSealedSafeBaselineRollbackArtifact(
  provider: SafeBaselineProviderApi,
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
  unitId: DeployUnitId,
): Promise<void> {
  const binding = readSealedSafeBaselineBinding(deployment, commit, evidenceRoot, proof, unitId);
  const siteId = deployment.targets.targets[unitId].siteId;
  const productionOrigin = deployment.productionOrigins[unitId];
  const projected = projectedDeployCandidate(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId, deployId: binding.deployId }),
    ),
  );
  const expectedAtomicOrigin = `https://${binding.deployId}--${new URL(productionOrigin).hostname}`;
  if (
    projected.deployId !== binding.deployId ||
    projected.siteId !== siteId ||
    projected.state !== "ready" ||
    projected.title !== binding.attemptTitle ||
    projected.context !== "production" ||
    projected.productionOrigin !== productionOrigin ||
    projected.deployOrigin !== expectedAtomicOrigin ||
    !projected.functionSchedulesObserved ||
    !projected.availableFunctionsObserved ||
    projected.functionSchedules.length !== 0 ||
    projected.availableFunctions.length !== 0 ||
    projectionSha256({
      availableFunctions: projected.availableFunctions,
      functionSchedules: projected.functionSchedules,
    }) !== binding.containment.deployFunctionsSha256
  ) {
    throw new Error(`${unitId} sealed rollback artifact deploy contract changed remotely.`);
  }
  const readPublicArtifact = provider.readPublicArtifact?.bind(provider);
  if (readPublicArtifact === undefined) {
    throw new Error("The provider boundary cannot prove the sealed rollback artifact.");
  }
  const atomicUrl = `${expectedAtomicOrigin}/${SAFE_BASELINE_404_PATH}`;
  const atomicHttp = await readProjectedProviderResponse("netlify-public-http-artifact", () =>
    readPublicArtifact({ url: atomicUrl, maximumBytes: 4_096 }),
  );
  assertSafeBaselineHttpProjection(atomicHttp, atomicUrl);
  if (projectionSha256(atomicHttp) !== binding.containment.atomicHttpSha256) {
    throw new Error(`${unitId} sealed rollback artifact HTTP evidence changed remotely.`);
  }
  const readIdentitySettings = provider.readIdentitySettings?.bind(provider);
  if (readIdentitySettings === undefined) {
    throw new Error("The provider boundary cannot prove sealed rollback Identity containment.");
  }
  const identitySettings = await readProjectedProviderResponse("netlify-identity-settings", () =>
    readIdentitySettings({ origin: productionOrigin, maximumBytes: 16 * 1_024 }),
  );
  assertSafeBaselineIdentityProjection(identitySettings, unitId);
  if (projectionSha256(identitySettings) !== binding.containment.identitySettingsSha256) {
    throw new Error(`${unitId} sealed rollback artifact Identity evidence changed remotely.`);
  }
}

async function revalidateAcceptedCorrectedDeploy(
  provider: SafeBaselineProviderApi,
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
  binding: AcceptedCorrectedDeployBinding,
): Promise<void> {
  const siteId = deployment.targets.targets[binding.unitId].siteId;
  const productionOrigin = deployment.productionOrigins[binding.unitId];
  const attemptTitlePrefix = `AGNG ${CORRECTED_DEPLOY_CONTAINMENT_POLICY} ${providerSafeCorrectedCommit(commit)} ${binding.unitId} `;
  const invocationId = binding.attemptTitle.slice(attemptTitlePrefix.length);
  if (
    !NETLIFY_DEPLOY_ID_PATTERN.test(binding.deployId) ||
    !binding.attemptTitle.startsWith(attemptTitlePrefix) ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
      invocationId,
    )
  ) {
    throw new Error(`${binding.unitId} accepted corrected deploy binding is invalid.`);
  }
  const currentDeployId = safeBaselinePublishedDeployId(
    await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
    siteId,
    `${binding.unitId} accepted corrected deploy`,
  );
  const projected = projectedDeployCandidate(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId, deployId: binding.deployId }),
    ),
  );
  const expectedAtomicOrigin = `https://${binding.deployId}--${new URL(productionOrigin).hostname}`;
  if (
    currentDeployId !== binding.deployId ||
    projected.deployId !== binding.deployId ||
    projected.siteId !== siteId ||
    projected.state !== "ready" ||
    projected.title !== binding.attemptTitle ||
    projected.context !== "production" ||
    projected.productionOrigin !== productionOrigin ||
    projected.deployOrigin !== expectedAtomicOrigin
  ) {
    throw new Error(`${binding.unitId} accepted corrected deploy changed remotely.`);
  }
  const readIdentitySettings = provider.readIdentitySettings?.bind(provider);
  if (readIdentitySettings === undefined) {
    throw new Error("The provider boundary cannot prove accepted corrected Identity containment.");
  }
  const identitySettings = await readProjectedProviderResponse("netlify-identity-settings", () =>
    readIdentitySettings({ origin: productionOrigin, maximumBytes: 16 * 1_024 }),
  );
  assertSafeBaselineIdentityProjection(identitySettings, binding.unitId);
  const baselineBinding = readSealedSafeBaselineBinding(
    deployment,
    commit,
    evidenceRoot,
    proof,
    binding.unitId,
  );
  if (projectionSha256(identitySettings) !== baselineBinding.containment.identitySettingsSha256) {
    throw new Error(`${binding.unitId} accepted corrected Identity settings changed remotely.`);
  }
  await revalidateSealedSafeBaselineRollbackArtifact(
    provider,
    deployment,
    commit,
    evidenceRoot,
    proof,
    binding.unitId,
  );
}

/**
 * Prove the whole four-site rollback surface at a corrected-rollout boundary. Units already
 * published by this invocation are checked through their immutable atomic rollback artifact;
 * every remaining unit must still have the sealed baseline as its current stable publish. This
 * is called both immediately before and immediately after every provider mutation.
 */
export async function revalidateCorrectedRolloutRollbackState(
  provider: SafeBaselineProviderApi,
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
  proof: SealedSafeReleaseProof,
  completedBindings: readonly AcceptedCorrectedDeployBinding[],
): Promise<void> {
  const completed = new Map<DeployUnitId, AcceptedCorrectedDeployBinding>();
  for (const binding of completedBindings) {
    if (!DEPLOY_UNIT_IDS.includes(binding.unitId) || completed.has(binding.unitId)) {
      throw new Error("Corrected rollout completed-unit ledger is invalid.");
    }
    completed.set(binding.unitId, binding);
  }
  if (
    completedBindings.some(({ unitId }, index) => DEPLOY_ORDER[index] !== unitId) ||
    completedBindings.length > DEPLOY_ORDER.length
  ) {
    throw new Error("Corrected rollout completed-unit ledger is not an ordered prefix.");
  }
  try {
    for (const unitId of DEPLOY_ORDER) {
      const accepted = completed.get(unitId);
      if (accepted !== undefined) {
        await revalidateAcceptedCorrectedDeploy(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          accepted,
        );
      } else {
        await revalidateSealedSafeBaselineProviderUnit(
          provider,
          deployment,
          commit,
          evidenceRoot,
          proof,
          unitId,
        );
      }
    }
  } catch (error) {
    throw new Error(
      `${SAFE_BASELINE_CONTAINMENT_REQUIRED_CODE}: the complete corrected-rollout rollback surface is no longer viable; stop all later units and remove or rotate every affected provider credential before resuming.`,
      { cause: error },
    );
  }
}

async function reconcileSafeBaselineDeploy(
  provider: SafeBaselineProviderApi,
  checkpoint: SafeBaselineRoleCheckpoint,
  unitId: DeployUnitId,
  siteId: string,
): Promise<string> {
  if (typeof provider.listSiteDeploys !== "function") {
    throw new Error("Safe-baseline provider deploy listing is unavailable.");
  }
  const projected = await readProjectedProviderResponse("netlify-deploys", () =>
    provider.listSiteDeploys!({ siteId, per_page: 1_000 }),
  );
  if (!Array.isArray(projected)) {
    throw new Error("Safe-baseline projected deploy list is invalid.");
  }
  return reconcileSafeBaselineDeployCandidate({
    checkpoint,
    unitId,
    projectedDeploys: projected.map((candidate) => projectedDeployCandidate(candidate)),
  }).deployId;
}

function assertSafeBaselineProviderDeploy(
  candidate: unknown,
  siteId: string,
  deployId: string,
  label: string,
): void {
  const projected = candidate as {
    id?: unknown;
    siteId?: unknown;
    state?: unknown;
  };
  if (projected.id !== deployId || projected.siteId !== siteId || projected.state !== "ready") {
    throw new Error(`${label} provider deploy identity mismatch.`);
  }
}

function assertSafeBaselinePublishedDeploy(
  candidate: unknown,
  siteId: string,
  deployId: string,
  label: string,
): void {
  const publishedDeployId = safeBaselinePublishedDeployId(candidate, siteId, label);
  if (publishedDeployId !== deployId) {
    throw new Error(`${label} published deploy identity mismatch.`);
  }
}

function safeBaselinePublishedDeployId(candidate: unknown, siteId: string, label: string): string {
  const projected = candidate as {
    id?: unknown;
    publishedDeploy?: { id?: unknown; state?: unknown } | null;
  };
  if (
    projected.id !== siteId ||
    typeof projected.publishedDeploy?.id !== "string" ||
    projected.publishedDeploy?.state !== "ready"
  ) {
    throw new Error(`${label} published deploy identity mismatch.`);
  }
  return projected.publishedDeploy.id;
}

function containmentRequired(): Error {
  return new Error(
    `${SAFE_BASELINE_CONTAINMENT_REQUIRED_CODE}: exact rejected-invocation containment could not be proved; stop all later units, remove the affected site's privileged server-side environment, and rotate every credential that the rejected deployment could have received before resuming.`,
  );
}

function rejectedCandidateRemainsLive(
  receipt: RejectedDeployReceipt,
  reason: "deletion-not-authorized" | "deletion-boundary-unavailable",
): Error {
  return new Error(
    `${SAFE_BASELINE_CONTAINMENT_REQUIRED_CODE}: unit=${receipt.unitId} candidate=${receipt.deployId} invocation=${receipt.invocationId} state=baseline_restored_candidate_live credential_state=required_unverified policy=${CORRECTED_DEPLOY_CONTAINMENT_POLICY} reason=${reason} receipt=${receipt.receiptSha256}; stop all later units, remove and verify the exact site server-side bindings (${receipt.credentialEnvironmentNames.join(",")}), and do not restore credentials or resume rollout until the receipt-bound atomic candidate is permanently absent.`,
  );
}

function exactCorrectedAttemptCandidates(
  candidates: readonly unknown[],
  attemptTitle: string,
): readonly ReturnType<typeof projectedDeployCandidate>[] {
  return candidates
    .map((candidate) => projectedDeployCandidate(candidate))
    .filter((candidate) => candidate.title === attemptTitle);
}

async function readExactCorrectedAttemptCandidates(
  provider: SafeBaselineProviderApi,
  siteId: string,
  attemptTitle: string,
  mode: "provider-attempt" | "post-delete",
): Promise<readonly ReturnType<typeof projectedDeployCandidate>[]> {
  if (typeof provider.listSiteDeploys !== "function") throw containmentRequired();
  const read = async (): Promise<readonly ReturnType<typeof projectedDeployCandidate>[]> => {
    const projected = await readProjectedProviderResponse("netlify-deploys", () =>
      provider.listSiteDeploys!({ siteId, per_page: 1_000 }),
    );
    if (!Array.isArray(projected)) throw containmentRequired();
    return exactCorrectedAttemptCandidates(projected, attemptTitle);
  };
  try {
    const identities = (entries: readonly ReturnType<typeof projectedDeployCandidate>[]) =>
      entries
        .map(({ deployId, siteId: candidateSiteId, title }) => ({
          deployId,
          siteId: candidateSiteId,
          title,
        }))
        .sort((left, right) => left.deployId.localeCompare(right.deployId));
    let prior: string | null = null;
    for (const delay of [0, 100, 250, 500, 1_000, 1_000] as const) {
      if (delay !== 0) {
        if (provider.waitForDeployVisibility === undefined) await Promise.resolve();
        else await provider.waitForDeployVisibility(delay);
      }
      const current = await read();
      const identity = canonicalEvidenceJson(identities(current));
      const stable = prior === identity;
      if (stable && (current.length > 0 || mode === "post-delete")) return current;
      prior = identity;
    }
    // A provider-bearing attempt can allocate a deploy before its list endpoint becomes
    // consistent. Repeated zero reads are therefore indeterminate, never proof of no creation.
    throw containmentRequired();
  } catch {
    throw containmentRequired();
  }
}

function expectedCorrectedFunctionNames(
  deployment: ValidatedDeployment,
  unitId: DeployUnitId,
): readonly string[] {
  const unit = deployment.manifest.deployUnits.find(({ id }) => id === unitId);
  if (unit === undefined) throw containmentRequired();
  return [
    ...expectedFunctionNames(unit.entrypoints),
    ...(unitId === "member" ? ["___netlify-server-handler"] : []),
  ].sort();
}

function checkedCorrectedFunctionInventory(
  deployment: ValidatedDeployment,
  unitId: DeployUnitId,
  candidate: ReturnType<typeof projectedDeployCandidate>,
): {
  readonly functions: readonly unknown[];
  readonly names: readonly string[];
  readonly sha256: string;
  readonly probePaths: readonly string[];
} {
  if (!candidate.availableFunctionsObserved) throw containmentRequired();
  const names = candidate.availableFunctions.map((entry) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw containmentRequired();
    }
    const record = entry as Record<string, unknown>;
    if (
      Object.keys(record).sort().join("\0") !==
        ["accountId", "branch", "id", "name", "routes", "runtime"].sort().join("\0") ||
      typeof record.name !== "string" ||
      !/^[_A-Za-z0-9][-_A-Za-z0-9]{0,127}$/u.test(record.name) ||
      !Array.isArray(record.routes) ||
      record.routes.some(
        (route) =>
          typeof route !== "string" ||
          !route.startsWith("/") ||
          route.includes("\\") ||
          route.includes("?") ||
          route.includes("#"),
      ) ||
      new Set(record.routes).size !== record.routes.length ||
      [record.accountId, record.id].some(
        (value) =>
          value !== null &&
          (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,255}$/u.test(value)),
      ) ||
      (record.branch !== null &&
        (typeof record.branch !== "string" ||
          !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$/u.test(record.branch))) ||
      (record.runtime !== null &&
        (typeof record.runtime !== "string" ||
          !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u.test(record.runtime)))
    ) {
      throw containmentRequired();
    }
    return record.name;
  });
  const sortedNames = [...names].sort();
  if (
    new Set(sortedNames).size !== sortedNames.length ||
    canonicalEvidenceJson(sortedNames) !==
      canonicalEvidenceJson(expectedCorrectedFunctionNames(deployment, unitId))
  ) {
    throw containmentRequired();
  }
  return deepFreeze({
    functions: structuredClone(candidate.availableFunctions),
    names: sortedNames,
    sha256: projectionSha256(candidate.availableFunctions),
    probePaths: [
      ...(unitId === "member" ? ["/"] : []),
      `/${SAFE_BASELINE_404_PATH}`,
      ...sortedNames.map((name) => `/.netlify/functions/${name}`),
    ],
  });
}

function assertPrivateReceiptDirectory(path: string): void {
  const stat = lstatSync(path);
  if (
    !stat.isDirectory() ||
    stat.isSymbolicLink() ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o700 ||
    realpathSync(path) !== path
  ) {
    throw containmentRequired();
  }
}

function fsyncCorrectedAttemptDirectory(
  path: string,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): void {
  const descriptor = openSync(
    path,
    fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
  );
  try {
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  observe?.({ operation: "directory_fsync", path });
}

function ensurePrivateReceiptChildDirectory(
  base: string,
  parent: string,
  path: string,
  createDirectories: boolean,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): void {
  assertNoSymlinkPathComponents(base, path);
  if (!existsSync(path)) {
    if (!createDirectories) throw containmentRequired();
    try {
      mkdirSync(path, { mode: 0o700 });
      observe?.({ operation: "mkdir", path });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  }
  assertPrivateReceiptDirectory(path);
  if (createDirectories) {
    // A directory inode is not a durable namespace entry until its parent is fsynced. Do this
    // immediately after every successful mkdir. Also fsync an already-observed entry: a peer may
    // have won mkdir and crashed before its own parent fsync, and that race must not let this
    // process reach a provider with a non-durable ancestor.
    fsyncCorrectedAttemptDirectory(parent, observe);
  }
}

function fsyncCorrectedAttemptFile(
  path: string,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): void {
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  observe?.({ operation: "file_fsync", path });
}

type CorrectedAttemptIdentity = Pick<
  RejectedDeployReceipt,
  "commit" | "invocationId" | "releaseId" | "siteId" | "unitId"
>;

type CorrectedAttemptSiteIdentity = Omit<CorrectedAttemptIdentity, "invocationId">;

function correctedDeployAttemptSiteDirectory(
  evidenceRoot: string,
  identity: CorrectedAttemptSiteIdentity,
  createDirectories: boolean,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): { readonly directory: string } {
  if (
    !Sha256Schema.safeParse(identity.releaseId).success ||
    !/^[0-9a-f]{40}$/u.test(identity.commit) ||
    !DEPLOY_UNIT_IDS.includes(identity.unitId) ||
    !SITE_UUID_PATTERN.test(identity.siteId)
  ) {
    throw containmentRequired();
  }
  const base = realpathSync(evidenceRoot);
  assertPrivateReceiptDirectory(base);
  let directory = base;
  for (const component of [
    REJECTED_DEPLOY_RECEIPT_DIRECTORY,
    identity.releaseId,
    identity.commit,
    identity.unitId,
    identity.siteId,
  ]) {
    const parent = directory;
    directory = resolve(parent, component);
    ensurePrivateReceiptChildDirectory(base, parent, directory, createDirectories, observe);
  }
  return { directory };
}

function correctedDeployAttemptDirectory(
  evidenceRoot: string,
  identity: CorrectedAttemptIdentity,
  createDirectories: boolean,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): { readonly directory: string } {
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
      identity.invocationId,
    )
  ) {
    throw containmentRequired();
  }
  const base = realpathSync(evidenceRoot);
  const site = correctedDeployAttemptSiteDirectory(
    evidenceRoot,
    identity,
    createDirectories,
    observe,
  );
  const directory = resolve(site.directory, identity.invocationId);
  ensurePrivateReceiptChildDirectory(base, site.directory, directory, createDirectories, observe);
  return { directory };
}

function rejectedDeployReceiptFile(
  evidenceRoot: string,
  identity: Pick<
    RejectedDeployReceipt,
    "commit" | "deployId" | "invocationId" | "releaseId" | "siteId" | "unitId"
  >,
  createDirectories: boolean,
): { readonly directory: string } {
  if (!NETLIFY_DEPLOY_ID_PATTERN.test(identity.deployId)) throw containmentRequired();
  const attempt = correctedDeployAttemptDirectory(evidenceRoot, identity, createDirectories);
  const directory = resolve(attempt.directory, identity.deployId);
  assertNoSymlinkPathComponents(realpathSync(evidenceRoot), directory);
  if (!existsSync(directory)) {
    if (!createDirectories) throw containmentRequired();
    mkdirSync(directory, { mode: 0o700 });
  }
  assertPrivateReceiptDirectory(directory);
  return { directory };
}

function rejectedDeployReceiptFilename(state: RejectedDeployReceipt["state"]): string {
  return `${state.replaceAll("_", "-")}.json`;
}

function sameReceiptFile(left: Stats, right: Stats): boolean {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.size === right.size &&
    left.mode === right.mode &&
    left.uid === right.uid &&
    left.nlink === right.nlink &&
    left.mtimeMs === right.mtimeMs &&
    left.ctimeMs === right.ctimeMs
  );
}

function validateReceiptStat(
  stat: Stats,
  path: string,
  allowedLinkCounts: readonly number[],
): void {
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    !allowedLinkCounts.includes(stat.nlink) ||
    stat.uid !== process.getuid?.() ||
    (stat.mode & 0o777) !== 0o600 ||
    stat.size <= 0 ||
    stat.size > 256 * 1_024 ||
    realpathSync(path) !== path
  ) {
    throw containmentRequired();
  }
}

function assertCorrectedAttemptJournalContract(
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  journal: CorrectedDeployAttemptJournal,
): void {
  const { journalSha256, ...unsigned } = journal;
  const expectedTitle = `AGNG ${CORRECTED_DEPLOY_CONTAINMENT_POLICY} ${providerSafeCorrectedCommit(journal.commit)} ${journal.unitId} ${journal.invocationId}`;
  const validState =
    (journal.state === "provider_attempt_started" &&
      journal.outcome === null &&
      journal.deployId === null &&
      journal.priorJournalSha256 === null) ||
    (journal.state === "provider_attempt_closed" &&
      journal.outcome !== null &&
      journal.deployId !== null &&
      journal.priorJournalSha256 !== null);
  if (
    !validState ||
    journal.releaseId !== proof.releaseId ||
    journal.safeReleaseSealSha256 !== proof.sealSha256 ||
    journal.siteId !== deployment.targets.targets[journal.unitId].siteId ||
    journal.attemptTitle !== expectedTitle ||
    journalSha256 !== projectionSha256(unsigned)
  ) {
    throw containmentRequired();
  }
}

function readCorrectedAttemptJournalFile(
  path: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  allowedLinkCounts: readonly number[] = [1],
): CorrectedDeployAttemptJournal {
  const before = lstatSync(path);
  validateReceiptStat(before, path, allowedLinkCounts);
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  let bytes: Buffer;
  let afterDescriptor: Stats;
  try {
    const beforeDescriptor = fstatSync(descriptor);
    validateReceiptStat(beforeDescriptor, path, allowedLinkCounts);
    if (!sameReceiptFile(before, beforeDescriptor)) throw containmentRequired();
    bytes = readFileSync(descriptor);
    afterDescriptor = fstatSync(descriptor);
    if (
      !sameReceiptFile(beforeDescriptor, afterDescriptor) ||
      bytes.byteLength !== beforeDescriptor.size
    ) {
      throw containmentRequired();
    }
  } finally {
    closeSync(descriptor);
  }
  const after = lstatSync(path);
  validateReceiptStat(after, path, allowedLinkCounts);
  if (!sameReceiptFile(afterDescriptor!, after)) throw containmentRequired();
  const parsed = CorrectedDeployAttemptJournalSchema.safeParse(
    parseJson(bytes!.toString("utf8"), "Corrected deploy attempt journal"),
  );
  if (!parsed.success) throw containmentRequired();
  assertCorrectedAttemptJournalContract(deployment, proof, parsed.data);
  return deepFreeze(parsed.data);
}

function persistCorrectedAttemptJournal(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  journal: CorrectedDeployAttemptJournal,
): CorrectedDeployAttemptJournal {
  assertCorrectedAttemptJournalContract(deployment, proof, journal);
  const { directory } = correctedDeployAttemptDirectory(evidenceRoot, journal, true);
  const path = resolve(
    directory,
    journal.state === "provider_attempt_started"
      ? "provider-attempt-started.json"
      : "provider-attempt-closed.json",
  );
  if (existsSync(path)) {
    const existing = readCorrectedAttemptJournalFile(path, deployment, proof);
    if (canonicalEvidenceJson(existing) !== canonicalEvidenceJson(journal)) {
      throw containmentRequired();
    }
    return existing;
  }
  const bytes = Buffer.from(`${canonicalEvidenceJson(journal)}\n`, "utf8");
  let descriptor: number;
  try {
    descriptor = openSync(
      path,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
      0o600,
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = readCorrectedAttemptJournalFile(path, deployment, proof);
    if (canonicalEvidenceJson(existing) !== canonicalEvidenceJson(journal)) {
      throw containmentRequired();
    }
    return existing;
  }
  try {
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(descriptor, bytes, offset);
    fchmodSync(descriptor, 0o600);
    fsyncSync(descriptor);
    validateReceiptStat(fstatSync(descriptor), path, [1]);
  } finally {
    closeSync(descriptor!);
  }
  fsyncCorrectedAttemptDirectory(directory);
  return readCorrectedAttemptJournalFile(path, deployment, proof);
}

function createAttemptJournalWithHash(
  value: Omit<CorrectedDeployAttemptJournal, "journalSha256">,
): CorrectedDeployAttemptJournal {
  return CorrectedDeployAttemptJournalSchema.parse({
    ...value,
    journalSha256: projectionSha256(value),
  });
}

export function recordCorrectedDeployAttemptStarted(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  invocation: NetlifyGuardInvocation,
  observe?: CorrectedDeployAttemptDurabilityObserver,
): CorrectedDeployAttemptJournal {
  const journal = createAttemptJournalWithHash({
    schemaVersion: CORRECTED_DEPLOY_ATTEMPT_SCHEMA_VERSION,
    state: "provider_attempt_started",
    outcome: null,
    releaseId: proof.releaseId,
    safeReleaseSealSha256: proof.sealSha256,
    commit: invocation.commit,
    unitId: invocation.unitId,
    siteId: deployment.targets.targets[invocation.unitId].siteId,
    invocationId: invocation.invocationId,
    attemptTitle: correctedDeployAttemptTitle(invocation),
    deployId: null,
    priorJournalSha256: null,
  });
  const identity: CorrectedAttemptIdentity = journal;
  const site = correctedDeployAttemptSiteDirectory(evidenceRoot, identity, true, observe);
  const claimPath = resolve(site.directory, CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME);
  const bytes = Buffer.from(`${canonicalEvidenceJson(journal)}\n`, "utf8");
  let claimDescriptor: number | undefined;
  try {
    claimDescriptor = openSync(
      claimPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
      0o600,
    );
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(claimDescriptor, bytes, offset);
    fchmodSync(claimDescriptor, 0o600);
    fsyncSync(claimDescriptor);
    observe?.({ operation: "file_fsync", path: claimPath });
    validateReceiptStat(fstatSync(claimDescriptor), claimPath, [1]);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = readCorrectedAttemptJournalFile(claimPath, deployment, proof, [1, 2]);
    if (canonicalEvidenceJson(existing) !== canonicalEvidenceJson(journal)) {
      throw containmentRequired();
    }
  } finally {
    if (claimDescriptor !== undefined) closeSync(claimDescriptor);
  }
  if (claimDescriptor === undefined) fsyncCorrectedAttemptFile(claimPath, observe);
  fsyncCorrectedAttemptDirectory(site.directory, observe);

  const { directory } = correctedDeployAttemptDirectory(evidenceRoot, identity, true, observe);
  const startedPath = resolve(directory, "provider-attempt-started.json");
  if (!existsSync(startedPath)) {
    try {
      linkSync(claimPath, startedPath);
      observe?.({ operation: "link", path: startedPath });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  }
  fsyncCorrectedAttemptDirectory(directory, observe);
  const claimStat = lstatSync(claimPath);
  const startedStat = lstatSync(startedPath);
  validateReceiptStat(claimStat, claimPath, [2]);
  validateReceiptStat(startedStat, startedPath, [2]);
  if (!sameReceiptFile(claimStat, startedStat)) throw containmentRequired();
  const started = readCorrectedAttemptJournalFile(startedPath, deployment, proof, [2]);
  if (canonicalEvidenceJson(started) !== canonicalEvidenceJson(journal)) {
    throw containmentRequired();
  }
  return started;
}

function closeCorrectedDeployAttempt(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  invocation: NetlifyGuardInvocation,
  deployId: string,
  outcome: "accepted" | "contained",
): CorrectedDeployAttemptJournal {
  const { directory } = correctedDeployAttemptDirectory(
    evidenceRoot,
    {
      releaseId: proof.releaseId,
      commit: invocation.commit,
      unitId: invocation.unitId,
      siteId: deployment.targets.targets[invocation.unitId].siteId,
      invocationId: invocation.invocationId,
    },
    false,
  );
  const started = readCorrectedAttemptJournalFile(
    resolve(directory, "provider-attempt-started.json"),
    deployment,
    proof,
    [1, 2],
  );
  const siteDirectory = dirname(directory);
  const claimPath = resolve(siteDirectory, CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME);
  const closedPath = resolve(directory, "provider-attempt-closed.json");
  if (existsSync(claimPath)) {
    const claim = readCorrectedAttemptJournalFile(claimPath, deployment, proof, [2]);
    const claimStat = lstatSync(claimPath);
    const startedStat = lstatSync(resolve(directory, "provider-attempt-started.json"));
    if (
      canonicalEvidenceJson(claim) !== canonicalEvidenceJson(started) ||
      !sameReceiptFile(claimStat, startedStat)
    ) {
      throw containmentRequired();
    }
  } else if (!existsSync(closedPath)) {
    throw containmentRequired();
  }
  const { journalSha256: priorJournalSha256, ...startedContract } = started;
  const closed = createAttemptJournalWithHash({
    ...startedContract,
    state: "provider_attempt_closed",
    outcome,
    deployId,
    priorJournalSha256,
  });
  const persisted = persistCorrectedAttemptJournal(evidenceRoot, deployment, proof, closed);
  if (existsSync(claimPath)) {
    const claim = readCorrectedAttemptJournalFile(claimPath, deployment, proof, [2]);
    const claimStat = lstatSync(claimPath);
    const startedStat = lstatSync(resolve(directory, "provider-attempt-started.json"));
    if (
      canonicalEvidenceJson(claim) !== canonicalEvidenceJson(started) ||
      !sameReceiptFile(claimStat, startedStat)
    ) {
      throw containmentRequired();
    }
    unlinkSync(claimPath);
    fsyncCorrectedAttemptDirectory(siteDirectory);
  }
  readCorrectedAttemptJournalFile(
    resolve(directory, "provider-attempt-started.json"),
    deployment,
    proof,
  );
  return persisted;
}

export function assertNoOpenCorrectedDeployAttempts(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  commit: string,
): void {
  const releaseDirectory = resolve(
    realpathSync(evidenceRoot),
    REJECTED_DEPLOY_RECEIPT_DIRECTORY,
    proof.releaseId,
    commit,
  );
  if (!existsSync(releaseDirectory)) return;
  for (const unitId of DEPLOY_ORDER) {
    const siteDirectory = resolve(
      releaseDirectory,
      unitId,
      deployment.targets.targets[unitId].siteId,
    );
    if (!existsSync(siteDirectory)) continue;
    assertPrivateReceiptDirectory(siteDirectory);
    const siteEntries = readdirSync(siteDirectory);
    if (
      siteEntries.some(
        (entry) =>
          entry !== CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME &&
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
            entry,
          ),
      )
    ) {
      throw containmentRequired();
    }
    const claimPath = resolve(siteDirectory, CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME);
    const claimStat = existsSync(claimPath) ? lstatSync(claimPath) : undefined;
    let claimMatched = false;
    let removeClosedClaim = false;
    for (const invocationId of siteEntries.filter(
      (entry) => entry !== CORRECTED_DEPLOY_ATTEMPT_CLAIM_FILENAME,
    )) {
      const identity = {
        releaseId: proof.releaseId,
        commit,
        unitId,
        siteId: deployment.targets.targets[unitId].siteId,
        invocationId,
      };
      const { directory } = correctedDeployAttemptDirectory(evidenceRoot, identity, false);
      const startedPath = resolve(directory, "provider-attempt-started.json");
      const startedStat = lstatSync(startedPath);
      const isClaimed = claimStat !== undefined && sameReceiptFile(claimStat, startedStat);
      const started = readCorrectedAttemptJournalFile(
        startedPath,
        deployment,
        proof,
        isClaimed ? [2] : [1],
      );
      if (isClaimed) {
        if (claimMatched) throw containmentRequired();
        claimMatched = true;
        const claim = readCorrectedAttemptJournalFile(claimPath, deployment, proof, [2]);
        if (canonicalEvidenceJson(claim) !== canonicalEvidenceJson(started)) {
          throw containmentRequired();
        }
      }
      const closedPath = resolve(directory, "provider-attempt-closed.json");
      if (!existsSync(closedPath)) throw containmentRequired();
      const closed = readCorrectedAttemptJournalFile(closedPath, deployment, proof);
      if (
        closed.state !== "provider_attempt_closed" ||
        closed.priorJournalSha256 !== started.journalSha256
      ) {
        throw containmentRequired();
      }
      if (isClaimed) removeClosedClaim = true;
    }
    if (claimStat !== undefined && !claimMatched) throw containmentRequired();
    if (removeClosedClaim) {
      unlinkSync(claimPath);
      fsyncCorrectedAttemptDirectory(siteDirectory);
    }
  }
}

function readReceiptFile(
  path: string,
  allowedLinkCounts: readonly number[],
): RejectedDeployReceipt {
  const pathBefore = lstatSync(path);
  validateReceiptStat(pathBefore, path, allowedLinkCounts);
  const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  let bytes: Buffer;
  let descriptorAfter: Stats;
  try {
    const descriptorBefore = fstatSync(descriptor);
    validateReceiptStat(descriptorBefore, path, allowedLinkCounts);
    if (!sameReceiptFile(pathBefore, descriptorBefore)) throw containmentRequired();
    bytes = readFileSync(descriptor);
    descriptorAfter = fstatSync(descriptor);
    if (
      !sameReceiptFile(descriptorBefore, descriptorAfter) ||
      bytes.byteLength !== descriptorBefore.size
    ) {
      throw containmentRequired();
    }
  } finally {
    closeSync(descriptor);
  }
  const pathAfter = lstatSync(path);
  validateReceiptStat(pathAfter, path, allowedLinkCounts);
  if (!sameReceiptFile(descriptorAfter!, pathAfter)) throw containmentRequired();
  const parsed = RejectedDeployReceiptSchema.safeParse(
    parseJson(bytes!.toString("utf8"), "Rejected-deploy receipt"),
  );
  if (!parsed.success) throw containmentRequired();
  const { receiptSha256, ...unsigned } = parsed.data;
  if (receiptSha256 !== projectionSha256(unsigned)) throw containmentRequired();
  return deepFreeze(parsed.data);
}

function assertReceiptContract(
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  receipt: RejectedDeployReceipt,
): void {
  const expectedNames = expectedCorrectedFunctionNames(deployment, receipt.unitId);
  const expectedPaths = [
    ...(receipt.unitId === "member" ? ["/"] : []),
    `/${SAFE_BASELINE_404_PATH}`,
    ...expectedNames.map((name) => `/.netlify/functions/${name}`),
  ];
  const expectedTitle = `AGNG ${CORRECTED_DEPLOY_CONTAINMENT_POLICY} ${providerSafeCorrectedCommit(receipt.commit)} ${receipt.unitId} ${receipt.invocationId}`;
  const target = deployment.targets.targets[receipt.unitId];
  if (
    receipt.releaseId !== proof.releaseId ||
    receipt.siteId !== target.siteId ||
    receipt.attemptTitle !== expectedTitle ||
    receipt.safeReleaseSealSha256 !== proof.sealSha256 ||
    canonicalEvidenceJson(receipt.artifactFunctionNames) !== canonicalEvidenceJson(expectedNames) ||
    receipt.artifactFunctionsSha256 !== projectionSha256(receipt.artifactFunctions) ||
    canonicalEvidenceJson(receipt.atomicProbePaths) !== canonicalEvidenceJson(expectedPaths) ||
    canonicalEvidenceJson(receipt.credentialEnvironmentNames) !==
      canonicalEvidenceJson([...target.environmentNames].sort())
  ) {
    throw containmentRequired();
  }
  const validStateTransitionFields =
    (receipt.state === "baseline_restored_candidate_live" &&
      receipt.deleteAttempt === 0 &&
      receipt.priorReceiptSha256 === null) ||
    (receipt.state === "delete_started" &&
      receipt.deleteAttempt === 1 &&
      receipt.priorReceiptSha256 !== null) ||
    (receipt.state === "delete_retried" &&
      receipt.deleteAttempt === 2 &&
      receipt.priorReceiptSha256 !== null) ||
    (receipt.state === "deleted_verified" &&
      (receipt.deleteAttempt === 1 || receipt.deleteAttempt === 2) &&
      receipt.priorReceiptSha256 !== null);
  if (!validStateTransitionFields) throw containmentRequired();
  const receiptProjection = projectedDeployCandidate({
    id: receipt.deployId,
    siteId: receipt.siteId,
    state: "ready",
    title: receipt.attemptTitle,
    context: "production",
    productionOrigin: deployment.productionOrigins[receipt.unitId],
    deployOrigin: `https://${receipt.deployId}--${new URL(deployment.productionOrigins[receipt.unitId]).hostname}`,
    functionSchedules: [],
    functionSchedulesObserved: true,
    availableFunctions: receipt.artifactFunctions,
    availableFunctionsObserved: true,
  });
  checkedCorrectedFunctionInventory(deployment, receipt.unitId, receiptProjection);
}

export function readRejectedDeployReceipt(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  identity: Pick<
    RejectedDeployReceipt,
    "commit" | "deployId" | "invocationId" | "releaseId" | "siteId" | "unitId"
  >,
): RejectedDeployReceipt {
  const { directory } = rejectedDeployReceiptFile(evidenceRoot, identity, false);
  const path = resolve(
    directory,
    rejectedDeployReceiptFilename("baseline_restored_candidate_live"),
  );
  const pendingPath = `${path}.pending`;
  if (existsSync(pendingPath)) {
    const pending = readReceiptFile(pendingPath, [1, 2]);
    assertReceiptContract(deployment, proof, pending);
    persistRejectedDeployReceipt(evidenceRoot, deployment, proof, pending);
  }
  const receipt = readReceiptFile(path, [1]);
  if (
    receipt.commit !== identity.commit ||
    receipt.unitId !== identity.unitId ||
    receipt.deployId !== identity.deployId ||
    receipt.invocationId !== identity.invocationId ||
    receipt.releaseId !== identity.releaseId ||
    receipt.siteId !== identity.siteId ||
    receipt.state !== "baseline_restored_candidate_live"
  ) {
    throw containmentRequired();
  }
  assertReceiptContract(deployment, proof, receipt);
  const attemptJournal = readCorrectedAttemptJournalFile(
    resolve(dirname(directory), "provider-attempt-started.json"),
    deployment,
    proof,
    [1, 2],
  );
  if (receipt.providerAttemptJournalSha256 !== attemptJournal.journalSha256) {
    throw containmentRequired();
  }
  return receipt;
}

function persistRejectedDeployReceipt(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  receipt: RejectedDeployReceipt,
): RejectedDeployReceipt {
  assertReceiptContract(deployment, proof, receipt);
  const { directory } = rejectedDeployReceiptFile(evidenceRoot, receipt, true);
  const path = resolve(directory, rejectedDeployReceiptFilename(receipt.state));
  const pendingPath = `${path}.pending`;
  const fsyncDirectory = (): void => {
    const descriptor = openSync(
      directory,
      fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
    );
    try {
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
  };
  const assertExisting = (
    candidatePath: string,
    links: readonly number[],
  ): RejectedDeployReceipt => {
    const existing = readReceiptFile(candidatePath, links);
    if (canonicalEvidenceJson(existing) !== canonicalEvidenceJson(receipt)) {
      throw containmentRequired();
    }
    return existing;
  };
  const publishPending = (): RejectedDeployReceipt => {
    const pendingBefore = lstatSync(pendingPath);
    assertExisting(pendingPath, [1]);
    try {
      linkSync(pendingPath, path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      const existing = assertExisting(path, [1]);
      const pendingAfter = lstatSync(pendingPath);
      if (!sameReceiptFile(pendingBefore, pendingAfter)) throw containmentRequired();
      unlinkSync(pendingPath);
      fsyncDirectory();
      return existing;
    }
    fsyncDirectory();
    const pendingLinked = lstatSync(pendingPath);
    const finalLinked = lstatSync(path);
    validateReceiptStat(pendingLinked, pendingPath, [2]);
    validateReceiptStat(finalLinked, path, [2]);
    if (!sameReceiptFile(pendingLinked, finalLinked)) throw containmentRequired();
    assertExisting(path, [2]);
    unlinkSync(pendingPath);
    fsyncDirectory();
    return assertExisting(path, [1]);
  };
  if (existsSync(path)) {
    if (existsSync(pendingPath)) {
      const finalStat = lstatSync(path);
      const pendingStat = lstatSync(pendingPath);
      if (!sameReceiptFile(finalStat, pendingStat) || finalStat.nlink !== 2) {
        throw containmentRequired();
      }
      assertExisting(path, [2]);
      assertExisting(pendingPath, [2]);
      unlinkSync(pendingPath);
      fsyncDirectory();
    }
    return assertExisting(path, [1]);
  }
  if (existsSync(pendingPath)) return publishPending();
  const bytes = Buffer.from(`${canonicalEvidenceJson(receipt)}\n`, "utf8");
  const descriptor = openSync(
    pendingPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
    0o600,
  );
  let descriptorStat: Stats;
  try {
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(descriptor, bytes, offset);
    fchmodSync(descriptor, 0o600);
    fsyncSync(descriptor);
    descriptorStat = fstatSync(descriptor);
    validateReceiptStat(descriptorStat, pendingPath, [1]);
  } finally {
    closeSync(descriptor);
  }
  const pendingStat = lstatSync(pendingPath);
  validateReceiptStat(pendingStat, pendingPath, [1]);
  if (!sameReceiptFile(descriptorStat!, pendingStat)) throw containmentRequired();
  return publishPending();
}

function createReceiptWithHash(
  value: Omit<RejectedDeployReceipt, "receiptSha256">,
): RejectedDeployReceipt {
  return RejectedDeployReceiptSchema.parse({
    ...value,
    receiptSha256: projectionSha256(value),
  });
}

function writeObservedRejectedDeployReceipt(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  invocation: NetlifyGuardInvocation,
  candidate: ReturnType<typeof projectedDeployCandidate>,
): RejectedDeployReceipt {
  const inventory = checkedCorrectedFunctionInventory(deployment, invocation.unitId, candidate);
  const { directory: attemptDirectory } = correctedDeployAttemptDirectory(
    evidenceRoot,
    {
      releaseId: proof.releaseId,
      commit: invocation.commit,
      unitId: invocation.unitId,
      siteId: deployment.targets.targets[invocation.unitId].siteId,
      invocationId: invocation.invocationId,
    },
    false,
  );
  const attemptJournal = readCorrectedAttemptJournalFile(
    resolve(attemptDirectory, "provider-attempt-started.json"),
    deployment,
    proof,
    [1, 2],
  );
  const receipt = createReceiptWithHash({
    schemaVersion: REJECTED_DEPLOY_RECEIPT_SCHEMA_VERSION,
    state: "baseline_restored_candidate_live",
    credentialContainment: "required_unverified",
    releaseId: proof.releaseId,
    commit: invocation.commit,
    unitId: invocation.unitId,
    siteId: deployment.targets.targets[invocation.unitId].siteId,
    deployId: candidate.deployId,
    invocationId: invocation.invocationId,
    attemptTitle: correctedDeployAttemptTitle(invocation),
    safeReleaseSealSha256: proof.sealSha256,
    providerAttemptJournalSha256: attemptJournal.journalSha256,
    artifactFunctions: [...inventory.functions],
    artifactFunctionNames: [...inventory.names],
    artifactFunctionsSha256: inventory.sha256,
    atomicProbePaths: [...inventory.probePaths],
    credentialEnvironmentNames: [
      ...deployment.targets.targets[invocation.unitId].environmentNames,
    ].sort(),
    deleteAttempt: 0,
    priorReceiptSha256: null,
  });
  return persistRejectedDeployReceipt(evidenceRoot, deployment, proof, receipt);
}

function transitionRejectedDeployReceipt(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  prior: RejectedDeployReceipt,
  state: "delete_started" | "delete_retried" | "deleted_verified",
  deleteAttempt: 1 | 2,
): RejectedDeployReceipt {
  const { receiptSha256: priorReceiptSha256, ...contract } = prior;
  const receipt = createReceiptWithHash({
    ...contract,
    state,
    deleteAttempt,
    priorReceiptSha256,
  });
  return persistRejectedDeployReceipt(evidenceRoot, deployment, proof, receipt);
}

interface RejectedDeployReceiptLedger {
  readonly observed: RejectedDeployReceipt;
  readonly deleteStarted?: RejectedDeployReceipt;
  readonly deleteRetried?: RejectedDeployReceipt;
  readonly deletedVerified?: RejectedDeployReceipt;
  readonly latest: RejectedDeployReceipt;
}

function readRejectedDeployReceiptLedger(
  evidenceRoot: string,
  deployment: ValidatedDeployment,
  proof: SealedSafeReleaseProof,
  identity: Pick<
    RejectedDeployReceipt,
    "commit" | "deployId" | "invocationId" | "releaseId" | "siteId" | "unitId"
  >,
): RejectedDeployReceiptLedger {
  const observed = readRejectedDeployReceipt(evidenceRoot, deployment, proof, identity);
  const { directory } = rejectedDeployReceiptFile(evidenceRoot, identity, false);
  const readOptional = (
    state: RejectedDeployReceipt["state"],
  ): RejectedDeployReceipt | undefined => {
    const path = resolve(directory, rejectedDeployReceiptFilename(state));
    const pendingPath = `${path}.pending`;
    if (existsSync(pendingPath)) {
      const pending = readReceiptFile(pendingPath, [1, 2]);
      assertReceiptContract(deployment, proof, pending);
      persistRejectedDeployReceipt(evidenceRoot, deployment, proof, pending);
    }
    if (!existsSync(path)) return undefined;
    const receipt = readReceiptFile(path, [1]);
    assertReceiptContract(deployment, proof, receipt);
    if (
      receipt.state !== state ||
      receipt.commit !== identity.commit ||
      receipt.unitId !== identity.unitId ||
      receipt.siteId !== identity.siteId ||
      receipt.deployId !== identity.deployId ||
      receipt.invocationId !== identity.invocationId ||
      receipt.releaseId !== identity.releaseId
    ) {
      throw containmentRequired();
    }
    return receipt;
  };
  const deleteStarted = readOptional("delete_started");
  const deleteRetried = readOptional("delete_retried");
  const deletedVerified = readOptional("deleted_verified");
  const allowedFiles = new Set(
    [observed, deleteStarted, deleteRetried, deletedVerified]
      .filter((receipt): receipt is RejectedDeployReceipt => receipt !== undefined)
      .map(({ state }) => rejectedDeployReceiptFilename(state)),
  );
  if (
    readdirSync(directory).some(
      (entry) => !allowedFiles.has(entry) || !/^[a-z-]+\.json$/u.test(entry),
    )
  ) {
    throw containmentRequired();
  }
  if (
    (deleteStarted !== undefined && deleteStarted.priorReceiptSha256 !== observed.receiptSha256) ||
    (deleteRetried !== undefined &&
      (deleteStarted === undefined ||
        deleteRetried.priorReceiptSha256 !== deleteStarted.receiptSha256)) ||
    (deletedVerified !== undefined &&
      deletedVerified.priorReceiptSha256 !== (deleteRetried ?? deleteStarted)?.receiptSha256) ||
    (deleteRetried !== undefined && deleteStarted === undefined) ||
    (deletedVerified !== undefined && deleteStarted === undefined)
  ) {
    throw containmentRequired();
  }
  const latest = deletedVerified ?? deleteRetried ?? deleteStarted ?? observed;
  return deepFreeze({
    observed,
    ...(deleteStarted === undefined ? {} : { deleteStarted }),
    ...(deleteRetried === undefined ? {} : { deleteRetried }),
    ...(deletedVerified === undefined ? {} : { deletedVerified }),
    latest,
  });
}

function assertRejectedAtomicUrlIsAbsent(candidate: unknown, expectedUrl: string): void {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    throw containmentRequired();
  }
  const descriptors = Object.getOwnPropertyDescriptors(candidate);
  const expectedKeys = ["bytes", "contentType", "redirected", "sha256", "status", "url"];
  if (
    Object.keys(descriptors).sort().join("\0") !== expectedKeys.sort().join("\0") ||
    Object.values(descriptors).some((descriptor) => !("value" in descriptor))
  ) {
    throw containmentRequired();
  }
  const projected = Object.fromEntries(
    Object.entries(descriptors).map(([key, descriptor]) => [key, descriptor.value]),
  ) as Record<string, unknown>;
  if (
    projected.url !== expectedUrl ||
    projected.status !== 404 ||
    projected.redirected !== false ||
    !Number.isSafeInteger(projected.bytes) ||
    (projected.bytes as number) < 0 ||
    (projected.bytes as number) > 4_096 ||
    typeof projected.sha256 !== "string" ||
    !Sha256Schema.safeParse(projected.sha256).success ||
    (projected.contentType !== null && typeof projected.contentType !== "string")
  ) {
    throw containmentRequired();
  }
}

async function assertRejectedProviderRecordAbsent(
  provider: SafeBaselineProviderApi,
  siteId: string,
  deployId: string,
): Promise<void> {
  try {
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId, deployId }),
    );
  } catch (error) {
    if (
      error instanceof Error &&
      error.message === "provider-read-netlify-deploy-failed-404" &&
      error.cause === undefined
    ) {
      return;
    }
    throw containmentRequired();
  }
  throw containmentRequired();
}

export interface RejectedCorrectedDeployContainmentInput {
  readonly acceptedDeployIds: readonly string[];
  readonly authorizedExactRejectedInvocationDeletion: boolean;
  readonly command: NetlifyCommand;
  readonly commit: string;
  readonly deployment: ValidatedDeployment;
  readonly evidenceRoot: string;
  readonly expectedDeployId?: string;
  readonly invocation: NetlifyGuardInvocation;
  readonly proof: SealedSafeReleaseProof;
  readonly provider: SafeBaselineProviderApi;
}

export async function containRejectedCorrectedDeployAttempt(
  input: RejectedCorrectedDeployContainmentInput,
): Promise<{ readonly status: "absent" | "deleted"; readonly deployId: string | null }> {
  const {
    acceptedDeployIds,
    authorizedExactRejectedInvocationDeletion,
    command,
    commit,
    deployment,
    evidenceRoot,
    expectedDeployId,
    invocation,
    proof,
    provider,
  } = input;
  const attemptTitle = correctedDeployAttemptTitle(invocation);
  if (
    command.unitId !== invocation.unitId ||
    command.siteId !== deployment.targets.targets[command.unitId].siteId ||
    commit !== invocation.commit ||
    (expectedDeployId !== undefined && !NETLIFY_DEPLOY_ID_PATTERN.test(expectedDeployId)) ||
    acceptedDeployIds.some((deployId) => !NETLIFY_DEPLOY_ID_PATTERN.test(deployId))
  ) {
    throw containmentRequired();
  }
  let receiptLedger = authorizedExactRejectedInvocationDeletion
    ? expectedDeployId === undefined
      ? (() => {
          throw containmentRequired();
        })()
      : readRejectedDeployReceiptLedger(evidenceRoot, deployment, proof, {
          commit,
          deployId: expectedDeployId,
          invocationId: invocation.invocationId,
          releaseId: proof.releaseId,
          siteId: command.siteId,
          unitId: command.unitId,
        })
    : undefined;
  const receipt = receiptLedger?.observed;
  const candidates = await readExactCorrectedAttemptCandidates(
    provider,
    command.siteId,
    attemptTitle,
    authorizedExactRejectedInvocationDeletion ? "post-delete" : "provider-attempt",
  );
  if (candidates.length === 0) {
    if (receipt === undefined || receiptLedger === undefined || expectedDeployId === undefined) {
      throw containmentRequired();
    }
    const readPublicArtifact = provider.readPublicArtifact?.bind(provider);
    if (readPublicArtifact === undefined) throw containmentRequired();
    try {
      if (
        receiptLedger.deletedVerified === undefined &&
        receiptLedger.deleteStarted === undefined
      ) {
        const deleteStarted = transitionRejectedDeployReceipt(
          evidenceRoot,
          deployment,
          proof,
          receiptLedger.observed,
          "delete_started",
          1,
        );
        receiptLedger = { ...receiptLedger, deleteStarted, latest: deleteStarted };
      }
      await assertRejectedProviderRecordAbsent(provider, command.siteId, expectedDeployId);
      const atomicOrigin = `https://${expectedDeployId}--${new URL(command.productionOrigin).hostname}`;
      for (const path of receipt.atomicProbePaths) {
        const url = `${atomicOrigin}${path}`;
        assertRejectedAtomicUrlIsAbsent(
          await readPublicArtifact({ url, maximumBytes: 4_096 }),
          url,
        );
      }
      await revalidateSealedSafeBaselineProviderUnit(
        provider,
        deployment,
        commit,
        evidenceRoot,
        proof,
        command.unitId,
      );
      if (receiptLedger.deletedVerified === undefined) {
        transitionRejectedDeployReceipt(
          evidenceRoot,
          deployment,
          proof,
          receiptLedger.latest,
          "deleted_verified",
          receiptLedger.latest.deleteAttempt as 1 | 2,
        );
      }
      closeCorrectedDeployAttempt(
        evidenceRoot,
        deployment,
        proof,
        invocation,
        expectedDeployId,
        "contained",
      );
    } catch {
      throw containmentRequired();
    }
    return Object.freeze({ status: "deleted", deployId: expectedDeployId });
  }
  if (candidates.length !== 1) throw containmentRequired();
  const listedCandidate = candidates[0]!;
  const candidate = projectedDeployCandidate(
    await readProjectedProviderResponse("netlify-deploy", () =>
      provider.getSiteDeploy({ siteId: command.siteId, deployId: listedCandidate.deployId }),
    ),
  );
  const expectedAtomicOrigin = `https://${candidate.deployId}--${new URL(command.productionOrigin).hostname}`;
  if (
    candidate.deployId !== listedCandidate.deployId ||
    candidate.siteId !== listedCandidate.siteId ||
    candidate.title !== listedCandidate.title ||
    candidate.siteId !== command.siteId ||
    candidate.context !== "production" ||
    candidate.productionOrigin !== command.productionOrigin ||
    candidate.deployOrigin !== expectedAtomicOrigin ||
    (expectedDeployId !== undefined && candidate.deployId !== expectedDeployId)
  ) {
    throw containmentRequired();
  }
  const inventory = checkedCorrectedFunctionInventory(deployment, command.unitId, candidate);
  if (
    receipt !== undefined &&
    (inventory.sha256 !== receipt.artifactFunctionsSha256 ||
      canonicalEvidenceJson(inventory.functions) !==
        canonicalEvidenceJson(receipt.artifactFunctions) ||
      canonicalEvidenceJson(inventory.probePaths) !==
        canonicalEvidenceJson(receipt.atomicProbePaths))
  ) {
    throw containmentRequired();
  }
  const successorDeployId = proof.successorDeployIds?.[command.unitId];
  const protectedDeployIds = new Set([
    ...Object.values(proof.baselineDeployIds),
    ...Object.values(proof.successorDeployIds ?? {}),
    ...acceptedDeployIds,
  ]);
  if (
    !NETLIFY_DEPLOY_ID_PATTERN.test(successorDeployId ?? "") ||
    protectedDeployIds.has(candidate.deployId)
  ) {
    throw containmentRequired();
  }
  const baselineDeployId = proof.baselineDeployIds[command.unitId];
  try {
    const currentDeployId = safeBaselinePublishedDeployId(
      await readProjectedProviderResponse("netlify-site", () =>
        provider.getSite({ siteId: command.siteId }),
      ),
      command.siteId,
      `${command.unitId} rejected-invocation containment`,
    );
    if (currentDeployId === candidate.deployId) {
      assertSafeBaselineProviderDeploy(
        await readProjectedProviderResponse("netlify-deploy", () =>
          provider.restoreSiteDeploy({ siteId: command.siteId, deployId: baselineDeployId }),
        ),
        command.siteId,
        baselineDeployId,
        `${command.unitId} rejected-invocation baseline restore`,
      );
    } else if (currentDeployId !== baselineDeployId) {
      throw containmentRequired();
    }
    await revalidateSealedSafeBaselineProviderUnit(
      provider,
      deployment,
      commit,
      evidenceRoot,
      proof,
      command.unitId,
    );

    if (!authorizedExactRejectedInvocationDeletion) {
      const writtenReceipt = writeObservedRejectedDeployReceipt(
        evidenceRoot,
        deployment,
        proof,
        invocation,
        candidate,
      );
      throw rejectedCandidateRemainsLive(writtenReceipt, "deletion-not-authorized");
    }
    const deleteSiteDeploy = provider.deleteSiteDeploy?.bind(provider);
    const readPublicArtifact = provider.readPublicArtifact?.bind(provider);
    if (deleteSiteDeploy === undefined || readPublicArtifact === undefined) {
      throw rejectedCandidateRemainsLive(receipt!, "deletion-boundary-unavailable");
    }

    if (receiptLedger?.deletedVerified !== undefined || receiptLedger === undefined) {
      throw containmentRequired();
    }
    let deleteAttemptReceipt: RejectedDeployReceipt;
    if (receiptLedger.deleteRetried !== undefined) {
      // Two exact, receipt-bound calls are the hard upper bound. A still-present provider record
      // after both attempts remains contained and requires separate investigation.
      throw containmentRequired();
    }
    if (receiptLedger.deleteStarted === undefined) {
      deleteAttemptReceipt = transitionRejectedDeployReceipt(
        evidenceRoot,
        deployment,
        proof,
        receiptLedger.observed,
        "delete_started",
        1,
      );
    } else {
      deleteAttemptReceipt = transitionRejectedDeployReceipt(
        evidenceRoot,
        deployment,
        proof,
        receiptLedger.deleteStarted,
        "delete_retried",
        2,
      );
    }

    // This provider mutation is deliberately narrower than a generic deploy deletion: the exact
    // candidate was selected twice by the unique commit+unit+invocation title, is not any sealed
    // baseline/successor or accepted corrected deploy, and this invocation carries the dedicated
    // rejected-artifact deletion authorization flag.
    await deleteSiteDeploy({ siteId: command.siteId, deployId: candidate.deployId });
    await assertRejectedProviderRecordAbsent(provider, command.siteId, candidate.deployId);

    for (const path of receipt!.atomicProbePaths) {
      const url = `${expectedAtomicOrigin}${path}`;
      const response = await readPublicArtifact({ url, maximumBytes: 4_096 });
      assertRejectedAtomicUrlIsAbsent(response, url);
    }
    const afterDelete = await readExactCorrectedAttemptCandidates(
      provider,
      command.siteId,
      attemptTitle,
      "post-delete",
    );
    if (afterDelete.length !== 0) throw containmentRequired();
    await revalidateSealedSafeBaselineProviderUnit(
      provider,
      deployment,
      commit,
      evidenceRoot,
      proof,
      command.unitId,
    );
    transitionRejectedDeployReceipt(
      evidenceRoot,
      deployment,
      proof,
      deleteAttemptReceipt,
      "deleted_verified",
      deleteAttemptReceipt.deleteAttempt as 1 | 2,
    );
    closeCorrectedDeployAttempt(
      evidenceRoot,
      deployment,
      proof,
      invocation,
      candidate.deployId,
      "contained",
    );
  } catch (error) {
    if (
      error instanceof Error &&
      error.message.startsWith(SAFE_BASELINE_CONTAINMENT_REQUIRED_CODE)
    ) {
      throw error;
    }
    throw containmentRequired();
  }
  return Object.freeze({ status: "deleted", deployId: candidate.deployId });
}

export async function executeSafeBaselineRestore(
  deployment: ValidatedDeployment,
  baselineDeployIds: Readonly<Record<DeployUnitId, string>>,
  successorDeployIds: Readonly<Record<DeployUnitId, string>>,
  provider: SafeBaselineProviderApi,
  checkpointContext?: SafeBaselineCheckpointContext,
): Promise<readonly { unitId: DeployUnitId; restoredDeployId: string }[]> {
  for (const unitId of DEPLOY_ORDER) {
    const baselineDeployId = baselineDeployIds[unitId];
    const successorDeployId = successorDeployIds[unitId];
    if (
      !NETLIFY_DEPLOY_ID_PATTERN.test(baselineDeployId) ||
      !NETLIFY_DEPLOY_ID_PATTERN.test(successorDeployId) ||
      baselineDeployId === successorDeployId
    ) {
      throw new Error(`${unitId} baseline/successor deploy identity is invalid.`);
    }
  }

  const restoreCheckpoint =
    checkpointContext === undefined
      ? undefined
      : readSafeBaselineRoleCheckpoint({ ...checkpointContext, role: "restore" });
  const baselineCheckpoint =
    checkpointContext === undefined
      ? undefined
      : readSafeBaselineRoleCheckpoint({ ...checkpointContext, role: "baseline" });

  // Readback point for the allowlisted provider-response projector: getSiteDeploy/getSite.
  for (const unitId of DEPLOY_ORDER) {
    const siteId = deployment.targets.targets[unitId].siteId;
    const baselineDeployId = baselineDeployIds[unitId];
    const successorDeployId = successorDeployIds[unitId];
    assertSafeBaselineProviderDeploy(
      await readProjectedProviderResponse("netlify-deploy", () =>
        provider.getSiteDeploy({ siteId, deployId: baselineDeployId }),
      ),
      siteId,
      baselineDeployId,
      `${unitId} baseline`,
    );
    assertSafeBaselineProviderDeploy(
      await readProjectedProviderResponse("netlify-deploy", () =>
        provider.getSiteDeploy({ siteId, deployId: successorDeployId }),
      ),
      siteId,
      successorDeployId,
      `${unitId} successor`,
    );
    const publishedDeployId = safeBaselinePublishedDeployId(
      await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
      siteId,
      `${unitId} restore preflight`,
    );
    const restoreStep = restoreCheckpoint?.steps.find(
      (candidate: { unitId?: unknown }) => candidate.unitId === unitId,
    );
    const expectedPublishedDeployIds =
      restoreStep?.state === "completed"
        ? [baselineDeployId]
        : restoreStep?.state === "attempting"
          ? [baselineDeployId, successorDeployId]
          : [successorDeployId];
    if (!expectedPublishedDeployIds.includes(publishedDeployId)) {
      throw new Error(`${unitId} restore preflight published deploy identity mismatch.`);
    }
  }

  const restored: { unitId: DeployUnitId; restoredDeployId: string }[] = [];
  for (const unitId of ROLLBACK_ORDER) {
    const siteId = deployment.targets.targets[unitId].siteId;
    const deployId = baselineDeployIds[unitId];
    const successorDeployId = successorDeployIds[unitId];
    const begun =
      checkpointContext === undefined
        ? undefined
        : beginSafeBaselineStep({
            ...checkpointContext,
            role: "restore",
            unitId,
          });
    const publishedBeforeRestore = safeBaselinePublishedDeployId(
      await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
      siteId,
      `${unitId} restore checkpoint`,
    );
    if (begun?.decision === "verify") {
      throw new Error(`${unitId} restore checkpoint state is invalid.`);
    }
    let alreadyRestored = publishedBeforeRestore === deployId;
    if (
      alreadyRestored &&
      begun !== undefined &&
      begun.decision !== "reconcile" &&
      begun.decision !== "skip"
    ) {
      throw new Error(`${unitId} was restored outside its checkpoint transition.`);
    }
    if (!alreadyRestored && begun?.decision === "reconcile") {
      // Reconciliation is deliberately read-only: another contender owns the provider mutation.
      // Re-read a bounded number of times for its result, but never issue a duplicate restore.
      for (let attempt = 0; attempt < 4 && !alreadyRestored; attempt += 1) {
        const observed = safeBaselinePublishedDeployId(
          await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
          siteId,
          `${unitId} restore reconciliation`,
        );
        if (observed !== successorDeployId && observed !== deployId) {
          throw new Error(`${unitId} restore reconciliation observed an unrelated deploy.`);
        }
        alreadyRestored = observed === deployId;
      }
      if (!alreadyRestored) {
        throw new Error(`${unitId} restore reconciliation did not observe the baseline deploy.`);
      }
    }
    if (!alreadyRestored) {
      if (
        publishedBeforeRestore !== successorDeployId ||
        (begun !== undefined && begun.decision !== "execute")
      ) {
        throw new Error(`${unitId} restore checkpoint published deploy identity mismatch.`);
      }
      // Readback point for the allowlisted provider-response projector: restoreSiteDeploy.
      assertSafeBaselineProviderDeploy(
        await readProjectedProviderResponse("netlify-deploy", () =>
          provider.restoreSiteDeploy({ siteId, deployId }),
        ),
        siteId,
        deployId,
        `${unitId} restored baseline`,
      );
    }
    assertSafeBaselinePublishedDeploy(
      await readProjectedProviderResponse("netlify-site", () => provider.getSite({ siteId })),
      siteId,
      deployId,
      `${unitId} restored baseline`,
    );
    if (
      checkpointContext !== undefined &&
      begun !== undefined &&
      baselineCheckpoint !== undefined
    ) {
      const baselineStep = baselineCheckpoint.steps.find(
        (candidate: { unitId?: unknown }) => candidate.unitId === unitId,
      );
      if (typeof baselineStep?.attemptTitle !== "string") {
        throw new Error(`${unitId} baseline checkpoint title is invalid.`);
      }
      const providerEvidence = await readSafeBaselineProviderEvidence(
        provider,
        deployment.repositoryRoot,
        siteId,
        deployId,
        baselineStep.attemptTitle,
        deployment.productionOrigins[unitId],
        unitId,
      );
      if (begun.decision === "skip") {
        if (JSON.stringify(begun.step.providerEvidence) !== JSON.stringify(providerEvidence)) {
          throw new Error(`${unitId} completed restore checkpoint evidence mismatch.`);
        }
      } else {
        completeSafeBaselineStep({
          evidenceRoot: checkpointContext.evidenceRoot,
          release: checkpointContext.release,
          role: "restore",
          unitId,
          providerEvidence,
        });
      }
    }
    restored.push({ unitId, restoredDeployId: deployId });
  }
  return Object.freeze(restored.map((entry) => Object.freeze(entry)));
}

export function createNetlifyGuardInvocation(
  commit: string,
  unitId: DeployUnitId,
  integrity: NetlifyCliIntegrity,
  deployMode?: typeof NETLIFY_SAFE_BASELINE_DEPLOY_MODE | typeof NETLIFY_LIVE_PROXY_DEPLOY_MODE,
): NetlifyGuardInvocation {
  if (!/^[0-9a-f]{40}$/u.test(commit)) throw new Error("Invalid deployment commit identity.");
  if (
    deployMode !== undefined &&
    deployMode !== NETLIFY_SAFE_BASELINE_DEPLOY_MODE &&
    deployMode !== NETLIFY_LIVE_PROXY_DEPLOY_MODE
  ) {
    throw new Error("Invalid guarded deploy mode.");
  }
  return {
    commit,
    evidenceBasePath: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
    guardModulePath: integrity.guardModulePath,
    guardModuleSha256: integrity.guardModuleSha256,
    guardCoreModulePath: integrity.guardCoreModulePath,
    guardCoreModuleSha256: integrity.guardCoreModuleSha256,
    invocationId: randomUUID(),
    nonce: randomBytes(32).toString("hex"),
    unitId,
    ...(deployMode === undefined ? {} : { deployMode }),
  };
}

function readStableBoundFile(path: string, label: string, afterRead?: () => void): Buffer {
  let descriptor: number;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch {
    throw new Error(`${label} is not a stable regular file.`);
  }
  try {
    const before = fstatSync(descriptor, { bigint: true });
    const pathBefore = lstatSync(path, { bigint: true });
    if (
      !before.isFile() ||
      before.nlink !== 1n ||
      before.dev !== pathBefore.dev ||
      before.ino !== pathBefore.ino ||
      before.mode !== pathBefore.mode ||
      before.nlink !== pathBefore.nlink ||
      before.size !== pathBefore.size ||
      before.mtimeNs !== pathBefore.mtimeNs ||
      before.ctimeNs !== pathBefore.ctimeNs
    ) {
      throw new Error(`${label} is not a stable regular file.`);
    }
    const bytes = readFileSync(descriptor);
    afterRead?.();
    const after = fstatSync(descriptor, { bigint: true });
    const pathAfter = lstatSync(path, { bigint: true });
    if (
      BigInt(bytes.byteLength) !== before.size ||
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.nlink !== after.nlink ||
      before.size !== after.size ||
      before.mtimeNs !== after.mtimeNs ||
      before.ctimeNs !== after.ctimeNs ||
      after.dev !== pathAfter.dev ||
      after.ino !== pathAfter.ino ||
      after.mode !== pathAfter.mode ||
      after.nlink !== pathAfter.nlink ||
      after.size !== pathAfter.size ||
      after.mtimeNs !== pathAfter.mtimeNs ||
      after.ctimeNs !== pathAfter.ctimeNs
    ) {
      throw new Error(`${label} changed while it was read.`);
    }
    return bytes;
  } finally {
    closeSync(descriptor);
  }
}

export function readStableBoundFileForTest(path: string, afterRead: () => void): Buffer {
  if (process.env.NODE_ENV !== "test" || typeof afterRead !== "function") {
    throw new Error("Stable-file test hook is forbidden.");
  }
  return readStableBoundFile(path, "Stable-file test fixture", afterRead);
}

function verifyPostBuildFunctionBundleInputBinding(
  repositoryRoot: string,
  result: SafeDeployResult,
  postBuild: PostBuildEvidence,
): void {
  const deployManifest = parseNetlifyDeployManifest(
    parseJson(
      readFileSync(resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"), "utf8"),
      "Netlify deploy-unit manifest",
    ),
  );
  const unit = deployManifest.deployUnits.find(({ id }) => id === result.unitId);
  if (unit === undefined) throw new Error(`${result.unitId} deploy-unit binding is missing.`);
  const packageOutput = resolve(
    repositoryRoot,
    layoutFor(result.unitId).packageDirectory,
    ".netlify",
  );
  const functions = assertFunctionManifestAuthority(
    repositoryRoot,
    packageOutput,
    unit.functionsDirectory,
    unit.entrypoints,
    unit.id,
  );
  const functionBundleInputsSha256 = functionBundleInputsAttestation(functions);
  if (postBuild.functionBundleInputsSha256 !== functionBundleInputsSha256) {
    throw new Error(`${result.unitId} post-build bundle-input attestation mismatch.`);
  }

  const manifestPath = resolve(packageOutput, "functions/manifest.json");
  assertNoSymlinkPathComponents(repositoryRoot, manifestPath);
  const manifestStat = lstatSync(manifestPath);
  if (!manifestStat.isFile() || manifestStat.nlink !== 1 || (manifestStat.mode & 0o777) !== 0o600) {
    throw new Error(`${result.unitId} Function manifest must be a mode-0600 regular file.`);
  }
  const manifestBytes = readStableBoundFile(manifestPath, `${result.unitId} Function manifest`);
  const manifest = parseJson(manifestBytes.toString("utf8"), `${result.unitId} Function manifest`);
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error(`${result.unitId} Function manifest is invalid.`);
  }
  const expectedEvidencePath = relative(repositoryRoot, manifestPath).split(sep).join("/");
  const functionsRoot = postBuild.roots.functions;
  if (
    functionsRoot === null ||
    typeof functionsRoot !== "object" ||
    Array.isArray(functionsRoot) ||
    !Array.isArray((functionsRoot as { files?: unknown }).files)
  ) {
    throw new Error(`${result.unitId} post-build Function root is invalid.`);
  }
  const manifestEvidence = (functionsRoot as { files: unknown[] }).files.filter(
    (candidate) =>
      candidate !== null &&
      typeof candidate === "object" &&
      !Array.isArray(candidate) &&
      (candidate as { path?: unknown }).path === expectedEvidencePath,
  );
  if (
    manifestEvidence.length !== 1 ||
    (manifestEvidence[0] as { bytes?: unknown }).bytes !== manifestBytes.byteLength ||
    (manifestEvidence[0] as { sha256?: unknown }).sha256 !== sha256(manifestBytes)
  ) {
    throw new Error(`${result.unitId} post-build Function manifest evidence mismatch.`);
  }
}

function verifyPostBuildConfigFileBinding(
  repositoryRoot: string,
  result: SafeDeployResult,
  postBuild: PostBuildEvidence,
): void {
  const deployManifest = parseNetlifyDeployManifest(
    parseJson(
      readFileSync(resolve(repositoryRoot, "apps/cloud-web/netlify/deploy-units.json"), "utf8"),
      "Netlify deploy-unit manifest",
    ),
  );
  const unit = deployManifest.deployUnits.find(({ id }) => id === result.unitId);
  if (unit === undefined) throw new Error(`${result.unitId} deploy-unit binding is missing.`);
  const expectedPaths = {
    root: unit.configFile,
    site: `${layoutFor(result.unitId).packageDirectory}/netlify.toml`,
  } as const;
  const bytes: Partial<Record<keyof typeof expectedPaths, Buffer>> = {};
  for (const name of ["root", "site"] as const) {
    const evidence = postBuild.configFiles[name];
    if (evidence.path !== expectedPaths[name]) {
      throw new Error(`${result.unitId} post-build config-file binding mismatch.`);
    }
    const path = resolve(repositoryRoot, evidence.path);
    assertNoSymlinkPathComponents(repositoryRoot, path);
    if (!existsSync(path)) {
      throw new Error(`${result.unitId} post-build config-file binding mismatch.`);
    }
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
      throw new Error(`${result.unitId} post-build config-file binding mismatch.`);
    }
    const current = readStableBoundFile(path, `${result.unitId} post-build config file`);
    if (current.byteLength !== evidence.bytes || sha256(current) !== evidence.sha256) {
      throw new Error(`${result.unitId} post-build config-file binding mismatch.`);
    }
    bytes[name] = current;
  }
  if (!bytes.root!.equals(bytes.site!)) {
    throw new Error(`${result.unitId} post-build config-file binding mismatch.`);
  }
}

function verifyPostBuildUploadArtifactBinding(
  repositoryRoot: string,
  result: SafeDeployResult,
  preupload: z.infer<typeof PreuploadEvidenceSchema>["payload"],
  postBuild: PostBuildEvidence,
): void {
  const parsedFunctions = PostBuildArtifactRootSchema.safeParse(postBuild.roots.functions);
  const parsedPublish = PostBuildArtifactRootSchema.safeParse(postBuild.roots.publish);
  if (
    !parsedFunctions.success ||
    parsedFunctions.data.name !== "functions" ||
    !parsedPublish.success ||
    parsedPublish.data.name !== "publish"
  ) {
    throw new Error(`${result.unitId} post-build upload roots are invalid.`);
  }
  const layout = layoutFor(result.unitId);
  const expectedRootPaths = {
    functions: `${layout.packageDirectory}/.netlify/functions`,
    publish: layout.publishDirectory,
  };
  if (
    postBuild.artifactRootPaths.functions !== expectedRootPaths.functions ||
    postBuild.artifactRootPaths.publish !== expectedRootPaths.publish
  ) {
    throw new Error(`${result.unitId} post-build artifact-root binding mismatch.`);
  }

  const functionEvidence = parsedFunctions.data.files.filter(({ path }) => path.endsWith(".zip"));
  const nonFunctionEvidence = parsedFunctions.data.files.filter(
    ({ path }) => !path.endsWith(".zip") && path !== `${expectedRootPaths.functions}/manifest.json`,
  );
  if (
    nonFunctionEvidence.length !== 0 ||
    functionEvidence.length !== preupload.functions.length ||
    preupload.functions.some((upload) => {
      const matches = functionEvidence.filter(
        ({ path }) => path === `${expectedRootPaths.functions}/${upload.path}`,
      );
      if (
        matches.length !== 1 ||
        matches[0]!.bytes !== upload.bytes ||
        matches[0]!.sha256 !== upload.sha256
      ) {
        return true;
      }
      const bytes = readStableBoundFile(
        resolve(repositoryRoot, matches[0]!.path),
        `${result.unitId} post-build Function upload`,
      );
      return bytes.byteLength !== upload.bytes || sha256(bytes) !== upload.sha256;
    })
  ) {
    throw new Error(`${result.unitId} post-build Function upload binding mismatch.`);
  }

  const configUploads = preupload.files.filter(({ path }) => path === "netlify.toml");
  if (
    configUploads.length !== 1 ||
    configUploads[0]!.bytes !== preupload.config.bytes ||
    configUploads[0]!.sha256 !== preupload.config.sha256
  ) {
    throw new Error(`${result.unitId} serialized Netlify config upload binding mismatch.`);
  }
  const ordinaryUploads = preupload.files.filter(
    ({ path }) =>
      path !== "netlify.toml" &&
      path !== MEMBER_DEPLOY_CONFIG_UPLOAD_PATH &&
      path !== "_headers" &&
      path !== "_redirects",
  );
  if (preupload.files.some(({ path }) => ["_headers", "_redirects"].includes(basename(path)))) {
    throw new Error(`${result.unitId} raw control file was exposed as a static upload.`);
  }
  const publishEvidence = parsedPublish.data.files.filter(
    ({ path }) =>
      path !== `${expectedRootPaths.publish}/_headers` &&
      path !== `${expectedRootPaths.publish}/_redirects`,
  );
  if (
    publishEvidence.length !== ordinaryUploads.length ||
    ordinaryUploads.some((upload) => {
      const matches = publishEvidence.filter(
        ({ path }) => path === `${expectedRootPaths.publish}/${upload.path}`,
      );
      if (
        matches.length !== 1 ||
        matches[0]!.bytes !== upload.bytes ||
        matches[0]!.sha256 !== upload.sha256
      ) {
        return true;
      }
      const bytes = readStableBoundFile(
        resolve(repositoryRoot, matches[0]!.path),
        `${result.unitId} post-build static upload`,
      );
      return bytes.byteLength !== upload.bytes || sha256(bytes) !== upload.sha256;
    })
  ) {
    throw new Error(`${result.unitId} post-build static upload binding mismatch.`);
  }
  const publishPrefix = `${expectedRootPaths.publish}/`;
  for (const name of ["_headers", "_redirects"] as const) {
    const expectedSha256 = postBuild.rawControlFiles[name];
    const evidenceMatches = parsedPublish.data.files.filter(
      ({ path }) => path === `${publishPrefix}${name}`,
    );
    const controlPath = resolve(repositoryRoot, `${publishPrefix}${name}`);
    assertNoSymlinkPathComponents(repositoryRoot, controlPath);
    if (expectedSha256 === null) {
      if (evidenceMatches.length !== 0 || existsSync(controlPath)) {
        throw new Error(`${result.unitId} post-build raw control-file binding mismatch.`);
      }
      continue;
    }
    if (
      evidenceMatches.length !== 1 ||
      evidenceMatches[0]!.sha256 !== expectedSha256 ||
      !existsSync(controlPath) ||
      lstatSync(controlPath).isSymbolicLink()
    ) {
      throw new Error(`${result.unitId} post-build raw control-file binding mismatch.`);
    }
    const bytes = readStableBoundFile(controlPath, `${result.unitId} post-build raw control file`);
    if (
      evidenceMatches[0]!.bytes !== bytes.byteLength ||
      evidenceMatches[0]!.sha256 !== sha256(bytes)
    ) {
      throw new Error(`${result.unitId} post-build raw control-file binding mismatch.`);
    }
  }
  if (postBuild.uploadConfigSha256 !== preupload.postBuild.uploadConfigSha256) {
    throw new Error(`${result.unitId} post-build upload-config binding mismatch.`);
  }
  if (
    JSON.stringify(preupload.postBuild.controlAuthority.rawControlFiles) !==
    JSON.stringify(postBuild.rawControlFiles)
  ) {
    throw new Error(`${result.unitId} pre-upload control-authority binding mismatch.`);
  }
}

export function verifyAuthoritativePreuploadEvidence(
  repositoryRoot: string,
  result: SafeDeployResult,
  invocation: NetlifyGuardInvocation,
): void {
  const base = assertFixedArtifactEvidenceBase(repositoryRoot, invocation.evidenceBasePath);
  const path = resolve(
    base,
    result.unitId,
    result.siteId,
    result.deployId,
    `${invocation.commit}.preupload.json`,
  );
  assertNoSymlinkPathComponents(base, path);
  if (!existsSync(path) || lstatSync(path).isSymbolicLink()) {
    throw new Error(`${result.unitId} is missing authoritative pre-upload evidence.`);
  }
  if ((lstatSync(path).mode & 0o777) !== 0o600) {
    throw new Error(`${result.unitId} pre-upload evidence must have mode 0600.`);
  }
  const source = readStableBoundFile(
    path,
    `${result.unitId} authoritative pre-upload evidence`,
  ).toString("utf8");
  if (source.includes(invocation.nonce)) {
    throw new Error(`${result.unitId} pre-upload evidence stored its raw nonce.`);
  }
  const preuploadCandidate = parseJson(source, `${result.unitId} pre-upload evidence`);
  const parsed = PreuploadEvidenceSchema.safeParse(preuploadCandidate);
  if (!parsed.success) {
    throw new Error(
      `${result.unitId} pre-upload evidence is invalid at: ${issuePaths(parsed.error)}.`,
    );
  }
  const evidence = parsed.data;
  if (
    evidence.unitId !== result.unitId ||
    invocation.unitId !== result.unitId ||
    evidence.siteId !== result.siteId ||
    evidence.providerDeployId !== result.deployId ||
    evidence.guardInvocationId !== invocation.invocationId ||
    evidence.commit !== invocation.commit ||
    evidence.guardNonceSha256 !== sha256(Buffer.from(invocation.nonce, "utf8")) ||
    evidence.payloadSha256 !==
      sha256(
        Buffer.from(JSON.stringify((preuploadCandidate as { payload: unknown }).payload), "utf8"),
      )
  ) {
    throw new Error(`${result.unitId} pre-upload evidence identity mismatch.`);
  }
  const payloadPaths = [...evidence.payload.files, ...evidence.payload.functions].map(
    ({ path: artifactPath }) => artifactPath,
  );
  if (new Set(payloadPaths).size !== payloadPaths.length) {
    throw new Error(`${result.unitId} pre-upload evidence repeats an upload path.`);
  }

  const postBuildPath = resolve(
    base,
    result.unitId,
    result.siteId,
    invocation.invocationId,
    `${invocation.commit}.json`,
  );
  assertNoSymlinkPathComponents(base, postBuildPath);
  if (!existsSync(postBuildPath) || lstatSync(postBuildPath).isSymbolicLink()) {
    throw new Error(`${result.unitId} is missing authoritative post-build evidence.`);
  }
  const postBuildStat = lstatSync(postBuildPath);
  if (
    !postBuildStat.isFile() ||
    postBuildStat.nlink !== 1 ||
    (postBuildStat.mode & 0o777) !== 0o600
  ) {
    throw new Error(`${result.unitId} post-build evidence must be a mode-0600 regular file.`);
  }
  const postBuildBytes = readStableBoundFile(
    postBuildPath,
    `${result.unitId} authoritative post-build evidence`,
  );
  const parsedPostBuild = PostBuildEvidenceSchema.safeParse(
    parseJson(postBuildBytes.toString("utf8"), `${result.unitId} post-build evidence`),
  );
  if (!parsedPostBuild.success) {
    throw new Error(
      `${result.unitId} post-build evidence is invalid at: ${issuePaths(parsedPostBuild.error)}.`,
    );
  }
  const postBuild = parsedPostBuild.data;
  const postBuildBinding = evidence.payload.postBuild;
  if (
    postBuild.unitId !== result.unitId ||
    postBuild.siteId !== result.siteId ||
    postBuild.guardInvocationId !== invocation.invocationId ||
    postBuild.commit !== invocation.commit ||
    postBuild.providerDeployId !== null
  ) {
    throw new Error(`${result.unitId} post-build evidence identity mismatch.`);
  }
  if (sha256(postBuildBytes) !== postBuildBinding.evidenceSha256) {
    throw new Error(`${result.unitId} post-build evidence hash mismatch.`);
  }
  if (
    postBuild.artifactSetSha256 !== postBuildBinding.artifactSetSha256 ||
    postBuild.functionBundleInputsSha256 !== postBuildBinding.functionBundleInputsSha256 ||
    postBuild.artifactSetSha256 !== sha256(Buffer.from(JSON.stringify(postBuild.roots), "utf8"))
  ) {
    throw new Error(`${result.unitId} post-build artifact set mismatch.`);
  }
  verifyPostBuildFunctionBundleInputBinding(repositoryRoot, result, postBuild);
  verifyPostBuildConfigFileBinding(repositoryRoot, result, postBuild);
  verifyPostBuildUploadArtifactBinding(repositoryRoot, result, evidence.payload, postBuild);

  const memberUploads = evidence.payload.functions.filter(
    ({ path: artifactPath }) => basename(artifactPath) === "___netlify-server-handler.zip",
  );
  const deployConfigUploads = evidence.payload.files.filter(
    ({ path: artifactPath }) =>
      artifactPath === MEMBER_DEPLOY_CONFIG_UPLOAD_PATH ||
      artifactPath.startsWith(".netlify/deploy-config/"),
  );
  if (result.unitId === "member") {
    const memberBinding = postBuildBinding.memberNextHandler;
    const deployConfigBinding = postBuildBinding.memberDeployConfig;
    const postBuildMember = postBuild.memberNextHandler;
    const parsedRegionalBlobs = RegionalBlobRootSchema.safeParse(postBuild.roots.regionalBlobs);
    const parsedDeployConfig = MemberDeployConfigRootSchema.safeParse(deployConfigBinding);
    const deployConfigSource = parsedDeployConfig.success
      ? parsedDeployConfig.data.files[0]
      : undefined;
    const deployConfigUpload = deployConfigUploads[0];
    if (
      memberBinding === null ||
      deployConfigBinding === null ||
      postBuildMember === null ||
      postBuildMember.bindingSha256 !== memberBinding.bindingSha256 ||
      postBuildMember.archiveSha256 !== memberBinding.memberZipSha256 ||
      postBuildMember.policyVersion !== memberBinding.policyVersion ||
      postBuildMember.runtimeRoot !== memberBinding.runtimeRoot ||
      !parsedRegionalBlobs.success ||
      !parsedDeployConfig.success ||
      Object.hasOwn(postBuild.roots, "deployConfig") ||
      JSON.stringify(parsedRegionalBlobs.data) !==
        JSON.stringify(postBuildBinding.memberRegionalBlobs) ||
      JSON.stringify(parsedRegionalBlobs.data) !== JSON.stringify(evidence.payload.regionalBlobs) ||
      parsedDeployConfig.data.providerDeployId !== result.deployId ||
      deployConfigSource?.bytes !== MEMBER_DEPLOY_CONFIG_BYTES ||
      deployConfigSource.sha256 !== MEMBER_DEPLOY_CONFIG_SHA256 ||
      deployConfigSource.path !== MEMBER_DEPLOY_CONFIG_SOURCE_PATH ||
      deployConfigUploads.length !== 1 ||
      deployConfigUpload?.path !== MEMBER_DEPLOY_CONFIG_UPLOAD_PATH ||
      deployConfigUpload.bytes !== MEMBER_DEPLOY_CONFIG_BYTES ||
      deployConfigUpload.sha256 !== MEMBER_DEPLOY_CONFIG_SHA256
    ) {
      throw new Error(`${result.unitId} post-build member binding mismatch.`);
    }
    if (memberUploads.length !== 1 || memberUploads[0]?.sha256 !== memberBinding.memberZipSha256) {
      throw new Error(`${result.unitId} member Function upload hash mismatch.`);
    }
  } else if (
    postBuildBinding.memberDeployConfig !== null ||
    postBuildBinding.memberNextHandler !== null ||
    postBuildBinding.memberRegionalBlobs !== null ||
    postBuild.memberNextHandler !== null ||
    Object.hasOwn(postBuild.roots, "deployConfig") ||
    evidence.payload.regionalBlobs !== null ||
    memberUploads.length !== 0 ||
    deployConfigUploads.length !== 0
  ) {
    throw new Error(`${result.unitId} contains an unexpected member Function binding.`);
  }
}

export function verifySafeBaselinePreuploadEvidence(
  repositoryRoot: string,
  result: Pick<SafeDeployResult, "deployId" | "siteId" | "unitId">,
  commit: string,
  invocation?: NetlifyGuardInvocation,
): void {
  if (!/^[0-9a-f]{40}$/u.test(commit)) throw new Error("Invalid deployment commit identity.");
  const base = assertFixedArtifactEvidenceBase(repositoryRoot, FIXED_ARTIFACT_EVIDENCE_BASE_PATH);
  const path = resolve(
    base,
    result.unitId,
    result.siteId,
    result.deployId,
    `${commit}.preupload.json`,
  );
  assertNoSymlinkPathComponents(base, path);
  if (!existsSync(path) || lstatSync(path).isSymbolicLink()) {
    throw new Error(`${result.unitId} is missing safe-baseline pre-upload evidence.`);
  }
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600) {
    throw new Error(`${result.unitId} safe-baseline evidence must be a mode-0600 regular file.`);
  }
  const source = readFileSync(path, "utf8");
  if (invocation !== undefined && source.includes(invocation.nonce)) {
    throw new Error(`${result.unitId} safe-baseline evidence stored its raw nonce.`);
  }
  const candidate = parseJson(source, `${result.unitId} safe-baseline pre-upload evidence`);
  const parsed = SafeBaselinePreuploadEvidenceSchema.safeParse(candidate);
  if (!parsed.success) {
    throw new Error(
      `${result.unitId} safe-baseline evidence is invalid at: ${issuePaths(parsed.error)}.`,
    );
  }
  const evidence = parsed.data;
  const rehearsed = rehearseSafeBaseline(repositoryRoot);
  if (
    evidence.unitId !== result.unitId ||
    evidence.siteId !== result.siteId ||
    evidence.providerDeployId !== result.deployId ||
    evidence.commit !== commit ||
    evidence.payload.safeBaselineEvidenceSha256 !== rehearsed.evidence.evidenceSha256 ||
    evidence.payload.providerProjectionSha256 !== rehearsed.evidence.providerProjectionSha256 ||
    evidence.payloadSha256 !==
      sha256(Buffer.from(JSON.stringify((candidate as { payload: unknown }).payload), "utf8")) ||
    (invocation !== undefined &&
      (invocation.deployMode !== NETLIFY_SAFE_BASELINE_DEPLOY_MODE ||
        invocation.unitId !== result.unitId ||
        evidence.guardInvocationId !== invocation.invocationId ||
        evidence.guardNonceSha256 !== sha256(Buffer.from(invocation.nonce, "utf8"))))
  ) {
    throw new Error(`${result.unitId} safe-baseline evidence identity mismatch.`);
  }
}

export async function executeDeploy(
  command: NetlifyCommand,
  invocation: NetlifyGuardInvocation,
): Promise<SafeDeployResult> {
  if (command.action !== "deploy") throw new Error("Expected a checked deploy command.");
  assertNoAmbientNetlifyState(command.repositoryRoot);
  return new Promise<SafeDeployResult>((resolvePromise, rejectPromise) => {
    const child = spawn(command.executable, command.args, {
      cwd: command.repositoryRoot,
      env: createNetlifyChildEnvironment(process.env, command.siteId, invocation),
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let receivedBytes = 0;
    const receive = (target: Buffer[]) => (chunk: Buffer) => {
      receivedBytes += chunk.byteLength;
      if (receivedBytes > 2 * 1024 * 1024) {
        child.kill("SIGTERM");
        return;
      }
      target.push(chunk);
    };
    child.stdout.on("data", receive(stdout));
    child.stderr.on("data", receive(stderr));
    child.once("error", () => rejectPromise(new Error("Unable to start the Netlify deploy CLI.")));
    child.once("exit", (code, signal) => {
      try {
        assertNoAmbientNetlifyState(command.repositoryRoot);
      } catch (error) {
        rejectPromise(error instanceof Error ? error : new Error("Ambient state check failed."));
        return;
      }
      if (code !== 0 || receivedBytes > 2 * 1024 * 1024) {
        const fingerprint =
          receivedBytes > 2 * 1024 * 1024
            ? Object.freeze({
                bytes: receivedBytes,
                category: "output-limit-exceeded",
                sha256: "withheld-over-limit",
                signals: Object.freeze([] as string[]),
              })
            : fingerprintNetlifyDeployFailure([...stdout, ...stderr]);
        for (const chunk of [...stdout, ...stderr]) chunk.fill(0);
        rejectPromise(
          new Error(
            `${command.unitId} Netlify deploy failed (${signal === null ? `exit ${String(code)}` : `signal ${signal}`}; category ${fingerprint.category}; bytes ${String(fingerprint.bytes)}; sha256 ${fingerprint.sha256}; signals ${fingerprint.signals.join(",") || "none"}); provider output was withheld.`,
          ),
        );
        return;
      }
      try {
        const output = Buffer.concat(stdout).toString("utf8").trim();
        const start = output.indexOf("{");
        const end = output.lastIndexOf("}");
        if (start < 0 || end <= start) {
          throw new Error("missing JSON identity");
        }
        const candidate = parseJson(
          output.slice(start, end + 1),
          "Netlify deploy result",
        ) as Record<string, unknown>;
        resolvePromise(parseSafeDeployResult(command, candidate));
      } catch {
        rejectPromise(new Error(`${command.unitId} deploy returned an invalid redacted identity.`));
      }
    });
  });
}

const NETLIFY_DEPLOY_FAILURE_PATTERNS = Object.freeze([
  ["live-proxy-site-input-invalid", ["agng-netlify-deploy-guard:live-proxy-site-input-invalid"]],
  [
    "live-proxy-provider-site-invalid",
    ["agng-netlify-deploy-guard:live-proxy-provider-site-invalid"],
  ],
  ["live-proxy-control-authority-shape-invalid", ["live-proxy-control-authority-shape-invalid"]],
  [
    "live-proxy-control-authority-parse-errors-invalid",
    ["live-proxy-control-authority-parse-errors-invalid"],
  ],
  [
    "live-proxy-control-authority-parsed-shape-invalid",
    ["live-proxy-control-authority-parsed-shape-invalid"],
  ],
  [
    "live-proxy-control-authority-parsed-headers-invalid",
    ["live-proxy-control-authority-parsed-headers-invalid"],
  ],
  [
    "live-proxy-control-authority-parsed-redirects-invalid",
    ["live-proxy-control-authority-parsed-redirects-invalid"],
  ],
  [
    "live-proxy-control-authority-raw-shape-invalid",
    ["live-proxy-control-authority-raw-shape-invalid"],
  ],
  [
    "live-proxy-control-authority-raw-headers-invalid",
    ["live-proxy-control-authority-raw-headers-invalid"],
  ],
  [
    "live-proxy-control-authority-raw-redirects-invalid",
    ["live-proxy-control-authority-raw-redirects-invalid"],
  ],
  [
    "live-proxy-control-authority-upload-config-invalid",
    ["live-proxy-control-authority-upload-config-invalid"],
  ],
  ["guard-rejected", ["agng-netlify-deploy-guard:"]],
  ["project-not-found", ["Project not found", "project not found", "Site not found"]],
  ["project-not-linked", ["No project linked"]],
  ["empty-deploy", ["No files or functions to deploy"]],
  ["production-locked", ['Deployments are "locked"']],
  ["authorization-rejected", ["Authentication required", "Unauthorized", "401 Unauthorized"]],
  ["authorization-forbidden", ["Forbidden", "403 Forbidden"]],
  ["network-failure", ["ENOTFOUND", "ECONNRESET", "ETIMEDOUT", "fetch failed"]],
  ["local-file-missing", ["ENOENT"]],
  ["local-access-denied", ["EACCES"]],
  ["provider-not-found", ["404 Not Found"]],
  ["provider-unprocessable", ["422 Unprocessable"]],
] as const);

const NETLIFY_DEPLOY_FAILURE_SIGNAL_PATTERNS = Object.freeze([
  ["api", ["api"]],
  ["artifact", ["artifact"]],
  ["build", ["build"]],
  ["config", ["config"]],
  ["deploy", ["deploy"]],
  ["directory", ["directory"]],
  ["error", ["error"]],
  ["evidence", ["evidence"]],
  ["expected", ["expected"]],
  ["file", ["file"]],
  ["function", ["function"]],
  ["guard", ["guard"]],
  ["invalid", ["invalid"]],
  ["json", ["json"]],
  ["link", ["link"]],
  ["locked", ["locked"]],
  ["manifest", ["manifest"]],
  ["missing", ["missing"]],
  ["must", ["must"]],
  ["netlify", ["netlify"]],
  ["not-found", ["not found", "notfound"]],
  ["path", ["path"]],
  ["permission", ["permission"]],
  ["project", ["project"]],
  ["request", ["request"]],
  ["site", ["site"]],
  ["team", ["team"]],
  ["timeout", ["timeout"]],
  ["toml", ["toml"]],
  ["undefined", ["undefined"]],
  ["unsupported", ["unsupported"]],
  ["upload", ["upload"]],
  ["url", ["url"]],
  ["uuid", ["uuid"]],
] as const);

function lowercaseAscii(bytes: Buffer): Buffer {
  const lowered = Buffer.from(bytes);
  for (let index = 0; index < lowered.length; index += 1) {
    const byte = lowered[index]!;
    if (byte >= 65 && byte <= 90) lowered[index] = byte + 32;
  }
  return lowered;
}

export function fingerprintNetlifyDeployFailure(chunks: readonly Buffer[]): Readonly<{
  bytes: number;
  category: string;
  sha256: string;
  signals: readonly string[];
}> {
  const output = Buffer.concat(chunks);
  const lowered = lowercaseAscii(output);
  try {
    let category = "unclassified";
    for (const [candidateCategory, patterns] of NETLIFY_DEPLOY_FAILURE_PATTERNS) {
      if (patterns.some((pattern) => output.includes(Buffer.from(pattern, "utf8")))) {
        category = candidateCategory;
        break;
      }
    }
    const signals = NETLIFY_DEPLOY_FAILURE_SIGNAL_PATTERNS.flatMap(([signal, patterns]) =>
      patterns.some((pattern) => lowered.includes(Buffer.from(pattern, "utf8"))) ? [signal] : [],
    );
    return Object.freeze({
      bytes: output.byteLength,
      category,
      sha256: sha256(output),
      signals: Object.freeze(signals),
    });
  } finally {
    lowered.fill(0);
    output.fill(0);
  }
}

export function classifyNetlifyDeployFailure(chunks: readonly Buffer[]): string {
  return fingerprintNetlifyDeployFailure(chunks).category;
}

function checkpointDeployIds(
  checkpoint: SafeBaselineRoleCheckpoint,
  key: "baselineDeployId" | "successorDeployId",
): Readonly<Record<DeployUnitId, string>> {
  return deepFreeze(
    Object.fromEntries(
      DEPLOY_ORDER.map((unitId) => {
        const step = checkpoint.steps.find(
          (candidate: { unitId?: unknown }) => candidate.unitId === unitId,
        );
        const deployId = step?.[key];
        if (typeof deployId !== "string" || !NETLIFY_DEPLOY_ID_PATTERN.test(deployId)) {
          throw new Error("Safe-release checkpoint deploy identity is incomplete.");
        }
        return [unitId, deployId];
      }),
    ) as Record<DeployUnitId, string>,
  );
}

function checkpointContainmentIds(
  checkpoint: SafeBaselineRoleCheckpoint,
): Readonly<Record<DeployUnitId, string>> {
  return deepFreeze(
    Object.fromEntries(
      DEPLOY_ORDER.map((unitId) => {
        const step = checkpoint.steps.find(
          (candidate: { unitId?: unknown }) => candidate.unitId === unitId,
        ) as
          | {
              state?: unknown;
              providerEvidence?: { containment?: { containmentSha256?: unknown } } | null;
            }
          | undefined;
        const digest = step?.providerEvidence?.containment?.containmentSha256;
        if (
          step?.state !== "completed" ||
          typeof digest !== "string" ||
          !Sha256Schema.safeParse(digest).success
        ) {
          throw new Error("Safe-release checkpoint containment evidence is incomplete.");
        }
        return [unitId, digest];
      }),
    ) as Record<DeployUnitId, string>,
  );
}

export function writeCompletedSafeReleaseSeal(
  deployment: ValidatedDeployment,
  commit: string,
  evidenceRoot: string,
): ReturnType<typeof assertCompletedSafeReleaseProof> {
  const release = createSafeBaselineReleaseIdentity(deployment, commit);
  const checkpoints = Object.fromEntries(
    (["baseline", "successor", "restore"] as const).map((role) => [
      role,
      readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role }),
    ]),
  ) as Record<"baseline" | "successor" | "restore", SafeBaselineRoleCheckpoint>;
  const baselineDeployIds = checkpointDeployIds(checkpoints.baseline, "baselineDeployId");
  const successorDeployIds = checkpointDeployIds(checkpoints.successor, "successorDeployId");
  if (
    canonicalEvidenceJson(checkpointDeployIds(checkpoints.successor, "baselineDeployId")) !==
      canonicalEvidenceJson(baselineDeployIds) ||
    canonicalEvidenceJson(checkpointDeployIds(checkpoints.restore, "baselineDeployId")) !==
      canonicalEvidenceJson(baselineDeployIds) ||
    canonicalEvidenceJson(checkpointDeployIds(checkpoints.restore, "successorDeployId")) !==
      canonicalEvidenceJson(successorDeployIds)
  ) {
    throw new Error("Safe-release restore identities do not match their completed checkpoints.");
  }
  const sealRoot = resolve(evidenceRoot, SAFE_RELEASE_SEAL_DIRECTORY);
  if (!existsSync(sealRoot)) mkdirSync(sealRoot, { mode: 0o700 });
  const sealRootStat = lstatSync(sealRoot);
  if (
    !sealRootStat.isDirectory() ||
    sealRootStat.isSymbolicLink() ||
    sealRootStat.uid !== process.getuid?.() ||
    (sealRootStat.mode & 0o777) !== 0o700 ||
    realpathSync(sealRoot) !== sealRoot
  ) {
    throw new Error("Safe-release seal directory is not a private mode-0700 directory.");
  }
  const sealPath = resolve(sealRoot, `${release.releaseId}.json`);
  const sealContract = {
    schemaVersion: SAFE_RELEASE_SEAL_SCHEMA,
    releaseId: release.releaseId,
    commit,
    targetInventorySha256: deployment.targetInventorySha256,
    safeBaselineEvidenceSha256: release.safeBaselineEvidenceSha256,
    safeBaselineProviderProjectionSha256: release.safeBaselineProviderProjectionSha256,
    sites: release.sites,
    baselineDeployIds,
    successorDeployIds,
    checkpointSha256: Object.fromEntries(
      (["baseline", "successor", "restore"] as const).map((role) => [
        role,
        checkpoints[role].checkpointSha256,
      ]),
    ),
    containmentSha256: Object.fromEntries(
      (["baseline", "successor", "restore"] as const).map((role) => [
        role,
        checkpointContainmentIds(checkpoints[role]),
      ]),
    ),
    manualDashboardGate: EXPECTED_SAFE_BASELINE_MANUAL_DASHBOARD_GATE,
  };
  const pendingPath = `${sealPath}.pending`;
  const fsyncSealRoot = (): void => {
    const directoryDescriptor = openSync(
      sealRoot,
      fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
    );
    try {
      fsyncSync(directoryDescriptor);
    } finally {
      closeSync(directoryDescriptor);
    }
  };
  type SealStat = Stats;
  const sameSealFile = (left: SealStat, right: SealStat): boolean =>
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.size === right.size &&
    left.mode === right.mode &&
    left.uid === right.uid &&
    left.nlink === right.nlink &&
    left.mtimeMs === right.mtimeMs &&
    left.ctimeMs === right.ctimeMs;
  const validateSealStat = (
    stat: SealStat,
    path: string,
    allowedLinkCounts: readonly number[],
  ): void => {
    if (
      !stat.isFile() ||
      stat.isSymbolicLink() ||
      !allowedLinkCounts.includes(stat.nlink) ||
      stat.uid !== process.getuid?.() ||
      (stat.mode & 0o777) !== 0o600 ||
      stat.size <= 0 ||
      stat.size > 256 * 1024 ||
      realpathSync(path) !== path
    ) {
      throw new Error("Safe-release seal file contract is invalid.");
    }
  };
  const readAndValidateSeal = (path: string, allowedLinkCounts: readonly number[]): SealStat => {
    const pathBefore = lstatSync(path);
    validateSealStat(pathBefore, path, allowedLinkCounts);
    const descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    let bytes: Buffer;
    let descriptorAfter: SealStat;
    try {
      const descriptorBefore = fstatSync(descriptor);
      validateSealStat(descriptorBefore, path, allowedLinkCounts);
      if (!sameSealFile(pathBefore, descriptorBefore)) {
        throw new Error("Safe-release seal changed before descriptor validation.");
      }
      bytes = readFileSync(descriptor);
      descriptorAfter = fstatSync(descriptor);
      if (
        !sameSealFile(descriptorBefore, descriptorAfter) ||
        bytes.byteLength !== descriptorBefore.size
      ) {
        throw new Error("Safe-release seal changed during validation.");
      }
    } finally {
      closeSync(descriptor);
    }
    const pathAfter = lstatSync(path);
    validateSealStat(pathAfter, path, allowedLinkCounts);
    if (!sameSealFile(descriptorAfter!, pathAfter)) {
      throw new Error("Safe-release seal changed after descriptor validation.");
    }
    const candidate = parseJson(bytes!.toString("utf8"), "Safe-release seal") as Record<
      string,
      unknown
    >;
    const { sealedAt, sealSha256, ...candidateContract } = candidate;
    const unsignedCandidate = { ...candidateContract, sealedAt };
    if (
      Object.keys(candidate).length !== 14 ||
      typeof sealedAt !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(sealedAt) ||
      typeof sealSha256 !== "string" ||
      !Sha256Schema.safeParse(sealSha256).success ||
      canonicalEvidenceJson(candidateContract) !== canonicalEvidenceJson(sealContract) ||
      sealSha256 !== projectionSha256(unsignedCandidate)
    ) {
      throw new Error("Safe-release seal does not match the completed release proof.");
    }
    return pathAfter;
  };
  const publishPendingSeal = (): void => {
    const pendingBefore = readAndValidateSeal(pendingPath, [1]);
    try {
      linkSync(pendingPath, sealPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      readAndValidateSeal(sealPath, [1]);
      const pendingAfterConflict = lstatSync(pendingPath);
      if (!sameSealFile(pendingBefore, pendingAfterConflict)) {
        throw new Error("Pending safe-release seal changed during competing publication.");
      }
      unlinkSync(pendingPath);
      fsyncSealRoot();
      return;
    }
    fsyncSealRoot();
    const linkedPending = lstatSync(pendingPath);
    const linkedSeal = lstatSync(sealPath);
    validateSealStat(linkedPending, pendingPath, [2]);
    validateSealStat(linkedSeal, sealPath, [2]);
    if (!sameSealFile(linkedPending, linkedSeal) || linkedPending.ino !== pendingBefore.ino) {
      throw new Error("Safe-release seal hard-link publication changed identity.");
    }
    readAndValidateSeal(sealPath, [2]);
    unlinkSync(pendingPath);
    fsyncSealRoot();
    readAndValidateSeal(sealPath, [1]);
  };
  if (existsSync(sealPath)) {
    if (existsSync(pendingPath)) {
      const sealStat = lstatSync(sealPath);
      const pendingStat = lstatSync(pendingPath);
      if (
        sealStat.dev !== pendingStat.dev ||
        sealStat.ino !== pendingStat.ino ||
        sealStat.nlink !== 2 ||
        pendingStat.nlink !== 2
      ) {
        throw new Error("Safe-release seal and pending seal conflict.");
      }
      readAndValidateSeal(sealPath, [2]);
      readAndValidateSeal(pendingPath, [2]);
      unlinkSync(pendingPath);
      fsyncSealRoot();
      readAndValidateSeal(sealPath, [1]);
    }
    return assertCompletedSafeReleaseProof(evidenceRoot, commit);
  }
  if (existsSync(pendingPath)) {
    publishPendingSeal();
    return assertCompletedSafeReleaseProof(evidenceRoot, commit);
  }
  const unsigned = { ...sealContract, sealedAt: new Date().toISOString() };
  const seal = { ...unsigned, sealSha256: projectionSha256(unsigned) };
  const bytes = Buffer.from(`${canonicalEvidenceJson(seal)}\n`, "utf8");
  const descriptor = openSync(
    pendingPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
    0o600,
  );
  let descriptorStat: SealStat;
  try {
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(descriptor, bytes, offset);
    fchmodSync(descriptor, 0o600);
    fsyncSync(descriptor);
    descriptorStat = fstatSync(descriptor);
    validateSealStat(descriptorStat, pendingPath, [1]);
  } finally {
    closeSync(descriptor);
  }
  const pendingStat = lstatSync(pendingPath);
  validateSealStat(pendingStat, pendingPath, [1]);
  if (!sameSealFile(descriptorStat!, pendingStat)) {
    throw new Error("Pending safe-release seal changed before publication.");
  }
  publishPendingSeal();
  return assertCompletedSafeReleaseProof(evidenceRoot, commit);
}

export function resolvePinnedNetlifyApiEntry(repositoryRoot: string): string {
  const nodeModulesRoot = resolve(repositoryRoot, "node_modules");
  const packageManifestPath = realpathSync(resolve(nodeModulesRoot, "netlify-cli/package.json"));
  const packageRoot = dirname(packageManifestPath);
  const apiEntry = resolve(packageRoot, "dist/index.js");
  const packageManifest = JSON.parse(readFileSync(packageManifestPath, "utf8")) as {
    version?: unknown;
  };
  const rootManifest = JSON.parse(
    readFileSync(resolve(repositoryRoot, "package.json"), "utf8"),
  ) as { devDependencies?: Record<string, unknown> };
  const apiStat = lstatSync(apiEntry);
  if (
    !isWithinPath(resolve(nodeModulesRoot, ".pnpm"), packageManifestPath) ||
    packageManifest.version !== NETLIFY_CLI_VERSION ||
    rootManifest.devDependencies?.["netlify-cli"] !== NETLIFY_CLI_VERSION ||
    !apiStat.isFile() ||
    apiStat.isSymbolicLink() ||
    realpathSync(apiEntry) !== apiEntry ||
    !isWithinPath(packageRoot, apiEntry)
  ) {
    throw new Error("The pinned Netlify API entry is invalid.");
  }
  return apiEntry;
}

export async function loadSafeBaselineProviderApi(
  repositoryRoot: string,
): Promise<SafeBaselineProviderApi> {
  const token = process.env.NETLIFY_AUTH_TOKEN;
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{40}$/u.test(token)) {
    throw new Error("Safe-baseline restore requires the isolated Netlify authorization token.");
  }
  const apiEntry = resolvePinnedNetlifyApiEntry(repositoryRoot);
  type RawNetlifyApi = Pick<
    SafeBaselineProviderApi,
    | "deleteSiteDeploy"
    | "getSite"
    | "getSiteDeploy"
    | "getEnvVars"
    | "listSiteDeploys"
    | "listSiteFiles"
    | "restoreSiteDeploy"
    | "searchSiteFunctions"
  >;
  const imported = (await import(pathToFileURL(apiEntry).href)) as {
    NetlifyAPI?: new (authorization: string) => RawNetlifyApi;
  };
  if (typeof imported.NetlifyAPI !== "function") {
    throw new Error("The pinned Netlify API client export is missing.");
  }
  const client = new imported.NetlifyAPI(token);
  for (const method of [
    "deleteSiteDeploy",
    "getSite",
    "getSiteDeploy",
    "getEnvVars",
    "listSiteDeploys",
    "listSiteFiles",
    "restoreSiteDeploy",
    "searchSiteFunctions",
  ] as const) {
    if (typeof client[method] !== "function") {
      throw new Error("The pinned Netlify API cannot prove safe-baseline containment.");
    }
  }

  const readBoundedBody = async (
    response: Awaited<ReturnType<typeof fetch>>,
    maximumBytes: number,
  ): Promise<Buffer> => {
    const declaredLength = response.headers.get("content-length");
    if (
      !Number.isSafeInteger(maximumBytes) ||
      maximumBytes < 1 ||
      maximumBytes > 16 * 1_024 ||
      (declaredLength !== null &&
        (!/^\d{1,8}$/u.test(declaredLength) || Number(declaredLength) > maximumBytes)) ||
      response.body === null
    ) {
      throw new Error("Public Netlify readback exceeded its bounded body contract.");
    }
    const reader = response.body.getReader();
    const chunks: Buffer[] = [];
    let received = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > maximumBytes) {
          throw new Error("Public Netlify readback exceeded its bounded body contract.");
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, received);
  };
  const fetchExact = async (url: string): Promise<Awaited<ReturnType<typeof fetch>>> => {
    const response = await fetch(url, {
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (response.redirected || response.url !== url) {
      response.body?.cancel().catch(() => undefined);
      throw new Error("Public Netlify readback URL binding is invalid.");
    }
    return response;
  };
  const fetchAuthorizedExact = async (url: string): Promise<Awaited<ReturnType<typeof fetch>>> => {
    const response = await fetch(url, {
      cache: "no-store",
      credentials: "omit",
      headers: { authorization: `Bearer ${token}` },
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (response.redirected || response.url !== url) {
      response.body?.cancel().catch(() => undefined);
      throw Object.assign(new Error("Netlify Edge readback URL binding is invalid."), {
        status: response.status,
      });
    }
    return response;
  };

  return {
    deleteSiteDeploy: (input) => client.deleteSiteDeploy!(input),
    getSite: (input) => client.getSite(input),
    getSiteDeploy: (input) => client.getSiteDeploy(input),
    getEnvVars: (input) => client.getEnvVars!(input),
    listSiteDeploys: (input) => client.listSiteDeploys!(input),
    listSiteFiles: (input) => client.listSiteFiles!(input),
    restoreSiteDeploy: (input) => client.restoreSiteDeploy(input),
    searchSiteFunctions: (input) => client.searchSiteFunctions!(input),
    waitForDeployVisibility: (milliseconds) =>
      new Promise((resolvePromise) => setTimeout(resolvePromise, milliseconds)),
    async readPublicArtifact({ url, maximumBytes }) {
      const response = await fetchExact(url);
      const bytes = await readBoundedBody(response, maximumBytes);
      return {
        url,
        status: response.status,
        redirected: response.redirected,
        contentType: response.headers.get("content-type"),
        bytes: bytes.byteLength,
        sha256: sha256(bytes),
      };
    },
    async readIdentitySettings({ origin, maximumBytes }) {
      const url = `${origin}/.netlify/identity/settings`;
      const response = await fetchExact(url);
      if (response.status === 404) {
        await response.body?.cancel();
        return { status: 404 };
      }
      const bytes = await readBoundedBody(response, maximumBytes);
      return {
        status: response.status,
        body: parseJson(bytes.toString("utf8"), "Identity settings"),
      };
    },
    async readEdgeFunctions({ deployId, maximumBytes }) {
      const url = `https://api.netlify.com/api/v1/deploys/${encodeURIComponent(deployId)}/edge_functions`;
      const response = await fetchAuthorizedExact(url);
      if (response.status !== 200) {
        await response.body?.cancel();
        throw Object.assign(new Error("Netlify Edge inventory readback failed."), {
          status: response.status,
        });
      }
      const bytes = await readBoundedBody(response, maximumBytes);
      return {
        status: response.status,
        body: parseJson(bytes.toString("utf8"), "Netlify Edge inventory"),
      };
    },
    async readLiveProxyHttp({ url, maximumBytes }) {
      const response = await fetchExact(url);
      const bytes = await readBoundedBody(response, maximumBytes);
      return {
        bytes: bytes.byteLength,
        contentType: response.headers.get("content-type"),
        headers: {
          "cache-control": response.headers.get("cache-control"),
          "content-security-policy": response.headers.get("content-security-policy"),
          "permissions-policy": response.headers.get("permissions-policy"),
          "referrer-policy": response.headers.get("referrer-policy"),
          "strict-transport-security": response.headers.get("strict-transport-security"),
          "x-content-type-options": response.headers.get("x-content-type-options"),
          "x-frame-options": response.headers.get("x-frame-options"),
          "x-robots-tag": response.headers.get("x-robots-tag"),
        },
        redirected: response.redirected,
        sha256: sha256(bytes),
        status: response.status,
        url,
      };
    },
  };
}

export async function runCli(argv: readonly string[]): Promise<void> {
  const options = parseCliArguments(argv);
  if (options.action === "help") {
    printHelp();
    return;
  }

  const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
  const deployment = loadAndValidateDeployment(
    repositoryRoot,
    options.targetsFile,
    options.targetInventorySha256,
  );
  printLines(formatPreflightSummary(deployment));

  if (options.action === "rollback-plan") {
    printLines(formatRollbackPlan(deployment));
    return;
  }

  if (options.action === "safe-baseline-rehearsal") {
    const rehearsed = rehearseSafeBaseline(repositoryRoot);
    console.info(
      `Provider-free ${NETLIFY_SAFE_BASELINE_DEPLOY_MODE} rehearsal passed; evidence ${rehearsed.evidence.evidenceSha256}.`,
    );
    return;
  }

  const cliIntegrity = verifyPinnedPatchedNetlifyCli(repositoryRoot);
  if (options.action === "preflight") return;
  assertFixedArtifactEvidenceBase(repositoryRoot, options.evidenceFile!);
  const commit = assertCleanDeploymentSource(repositoryRoot);
  const safeReleaseEvidenceRoot = assertFixedSafeReleaseEvidenceBase(repositoryRoot);

  if (options.action === "safe-baseline-deploy" || options.action === "safe-baseline-successor") {
    const role = options.action === "safe-baseline-deploy" ? "baseline" : "successor";
    const checkpointContext: SafeBaselineCheckpointContext = {
      evidenceRoot: safeReleaseEvidenceRoot,
      release: createSafeBaselineReleaseIdentity(deployment, commit),
    };
    ensureSafeBaselineRoleCheckpoint({ ...checkpointContext, role });
    const provider = await loadSafeBaselineProviderApi(repositoryRoot);
    const results: { unitId: DeployUnitId; deployId: string }[] = [];
    for (const [index, baseCommand] of buildSafeBaselineDeployCommands(
      deployment,
      role,
    ).entries()) {
      const begun = beginSafeBaselineStep({
        ...checkpointContext,
        role,
        unitId: baseCommand.unitId,
      });
      const command = bindSafeBaselineAttemptTitle(baseCommand, begun.step.attemptTitle);
      console.info(
        `[${index + 1}/${DEPLOY_ORDER.length}] Guarded ${NETLIFY_SAFE_BASELINE_DEPLOY_MODE} ${role}: ${command.unitId}`,
      );
      let deployId: string;
      let invocation: NetlifyGuardInvocation | undefined;
      if (begun.decision === "execute") {
        invocation = createNetlifyGuardInvocation(
          commit,
          command.unitId,
          cliIntegrity,
          NETLIFY_SAFE_BASELINE_DEPLOY_MODE,
        );
        const result = await executeDeploy(command, invocation);
        deployId = result.deployId;
        identifySafeBaselineDeploy({
          ...checkpointContext,
          role,
          unitId: command.unitId,
          deployId,
        });
      } else if (begun.decision === "reconcile") {
        deployId = await reconcileSafeBaselineDeploy(
          provider,
          begun.checkpoint,
          command.unitId,
          command.siteId,
        );
        identifySafeBaselineDeploy({
          ...checkpointContext,
          role,
          unitId: command.unitId,
          deployId,
        });
      } else {
        if (begun.step.targetDeployId === null) {
          throw new Error(`${command.unitId} checkpoint deploy identity is missing.`);
        }
        deployId = begun.step.targetDeployId;
      }
      if (!NETLIFY_DEPLOY_ID_PATTERN.test(deployId)) {
        throw new Error(`${command.unitId} checkpoint deploy identity is invalid.`);
      }
      verifySafeBaselinePreuploadEvidence(
        repositoryRoot,
        { unitId: command.unitId, siteId: command.siteId, deployId },
        commit,
        invocation,
      );
      const providerEvidence = await readSafeBaselineProviderEvidence(
        provider,
        repositoryRoot,
        command.siteId,
        deployId,
        begun.step.attemptTitle,
        command.productionOrigin,
        command.unitId,
      );
      if (begun.decision === "skip") {
        if (JSON.stringify(begun.step.providerEvidence) !== JSON.stringify(providerEvidence)) {
          throw new Error(`${command.unitId} completed checkpoint provider evidence mismatch.`);
        }
      } else {
        completeSafeBaselineStep({
          ...checkpointContext,
          role,
          unitId: command.unitId,
          providerEvidence,
        });
      }
      if (assertCleanDeploymentSource(repositoryRoot) !== commit) {
        throw new Error("Deployment source identity changed during the safe-baseline deploy.");
      }
      results.push({ unitId: command.unitId, deployId });
      console.info(
        `${command.unitId}: ${role} deploy ${deployId}; stable origin ${command.productionOrigin}; checkpoint ${begun.decision}.`,
      );
    }
    if (results.length !== DEPLOY_ORDER.length) {
      throw new Error(`Safe-baseline ${role} result ledger is incomplete.`);
    }
    return;
  }

  if (options.action === "safe-baseline-restore") {
    const baselineDeployIds = options.baselineDeployIds!;
    const successorDeployIds = options.successorDeployIds!;
    const checkpointContext: SafeBaselineCheckpointContext = {
      evidenceRoot: safeReleaseEvidenceRoot,
      release: createSafeBaselineReleaseIdentity(deployment, commit),
    };
    ensureSafeBaselineRoleCheckpoint({
      ...checkpointContext,
      role: "restore",
      baselineDeployIds,
      successorDeployIds,
    });
    for (const unitId of DEPLOY_ORDER) {
      const identity = {
        unitId,
        siteId: deployment.targets.targets[unitId].siteId,
      };
      verifySafeBaselinePreuploadEvidence(
        repositoryRoot,
        { ...identity, deployId: baselineDeployIds[unitId] },
        commit,
      );
      verifySafeBaselinePreuploadEvidence(
        repositoryRoot,
        { ...identity, deployId: successorDeployIds[unitId] },
        commit,
      );
    }
    const provider = await loadSafeBaselineProviderApi(repositoryRoot);
    const restored = await executeSafeBaselineRestore(
      deployment,
      baselineDeployIds,
      successorDeployIds,
      provider,
      checkpointContext,
    );
    for (const result of restored) {
      console.info(`${result.unitId}: restored baseline deploy ${result.restoredDeployId}.`);
    }
    const sealed = writeCompletedSafeReleaseSeal(deployment, commit, safeReleaseEvidenceRoot);
    console.info(`Safe-release rollback proof sealed as ${sealed.sealSha256}.`);
    return;
  }

  const safeReleaseProof = checkedSealedSafeReleaseProof(
    assertCompletedSafeReleaseProof(safeReleaseEvidenceRoot, commit),
  );
  if (options.action === "contain-rejected-deploy") {
    const binding = options.rejectedContainment!;
    const baseCommand = buildNetlifyDeployCommands(deployment).find(
      ({ unitId }) => unitId === binding.unitId,
    );
    if (baseCommand === undefined) throw containmentRequired();
    const invocation: NetlifyGuardInvocation = Object.freeze({
      commit,
      evidenceBasePath: FIXED_ARTIFACT_EVIDENCE_BASE_PATH,
      guardModulePath: cliIntegrity.guardModulePath,
      guardModuleSha256: cliIntegrity.guardModuleSha256,
      guardCoreModulePath: cliIntegrity.guardCoreModulePath,
      guardCoreModuleSha256: cliIntegrity.guardCoreModuleSha256,
      invocationId: binding.invocationId,
      nonce: randomBytes(32).toString("hex"),
      unitId: binding.unitId,
    });
    const command = bindCorrectedDeployAttemptTitle(baseCommand, invocation);
    const provider = await loadSafeBaselineProviderApi(repositoryRoot);
    const contained = await containRejectedCorrectedDeployAttempt({
      acceptedDeployIds: [],
      authorizedExactRejectedInvocationDeletion: true,
      command,
      commit,
      deployment,
      evidenceRoot: safeReleaseEvidenceRoot,
      expectedDeployId: binding.deployId,
      invocation,
      proof: safeReleaseProof,
      provider,
    });
    if (contained.status !== "deleted" || contained.deployId !== binding.deployId) {
      throw containmentRequired();
    }
    if (assertCleanDeploymentSource(repositoryRoot) !== commit) {
      throw new Error("Deployment source identity changed during rejected-deploy containment.");
    }
    console.info(
      `${binding.unitId}: exact rejected invocation candidate ${binding.deployId} is provider-absent and its bounded atomic URLs return 404.`,
    );
    return;
  }
  if (options.action === "build-scan") {
    prepareBuildDirectories(deployment);
    for (const [index, command] of buildNetlifyBuildCommands(deployment).entries()) {
      console.info(`[${index + 1}/${DEPLOY_ORDER.length}] Local isolated build: ${command.unitId}`);
      await executeBuild(
        command,
        createNetlifyGuardInvocation(commit, command.unitId, cliIntegrity),
      );
    }
    const evidence = writeArtifactEvidence(deployment, options.evidenceFile!, commit);
    prepareBuildDirectories(deployment);
    console.info(
      `All four outputs passed the fail-closed scan at commit ${evidence.commit}; artifact values were not printed.`,
    );
    return;
  }

  loadAndVerifyArtifactEvidence(deployment, options.evidenceFile!, commit);
  prepareBuildDirectories(deployment);

  const provider = await loadSafeBaselineProviderApi(repositoryRoot);
  await revalidateSealedSafeBaselineProviderEvidence(
    provider,
    deployment,
    commit,
    safeReleaseEvidenceRoot,
    safeReleaseProof,
  );
  console.info(
    "All four sealed rollback deploys remain current and match their closed containment evidence.",
  );
  assertNoOpenCorrectedDeployAttempts(
    safeReleaseEvidenceRoot,
    deployment,
    safeReleaseProof,
    commit,
  );

  const completed: AcceptedCorrectedDeployBinding[] = [];
  const results: SafeDeployResult[] = [];
  const unitBuildCommands = new Map(
    buildNetlifyBuildCommands(deployment).map((command) => [command.unitId, command]),
  );
  for (const [index, baseCommand] of buildNetlifyDeployCommands(deployment).entries()) {
    const invocation = createNetlifyGuardInvocation(commit, baseCommand.unitId, cliIntegrity);
    const command = bindCorrectedDeployAttemptTitle(baseCommand, invocation);
    console.info(
      `[${index + 1}/${DEPLOY_ORDER.length}] Guarded build, rollback revalidation, and no-build deploy: ${command.unitId}`,
    );
    let providerAttemptStarted = false;
    let result: SafeDeployResult | undefined;
    try {
      const buildCommand = unitBuildCommands.get(command.unitId);
      if (buildCommand === undefined) {
        throw new Error(`${command.unitId} checked build command is missing.`);
      }
      await executeBuild(buildCommand, invocation);
      // Keep revalidation after the potentially long build. No build may occur between this read
      // and the no-build provider upload/registration for the exact bound output.
      await revalidateCorrectedRolloutRollbackState(
        provider,
        deployment,
        commit,
        safeReleaseEvidenceRoot,
        safeReleaseProof,
        completed,
      );
      recordCorrectedDeployAttemptStarted(
        safeReleaseEvidenceRoot,
        deployment,
        safeReleaseProof,
        invocation,
      );
      providerAttemptStarted = true;
      result = await executeDeploy(command, invocation);
      verifyAuthoritativePreuploadEvidence(repositoryRoot, result, invocation);
      if (assertCleanDeploymentSource(repositoryRoot) !== commit) {
        throw new Error("Deployment source identity changed during the checked deploy.");
      }
      const acceptedBinding: AcceptedCorrectedDeployBinding = Object.freeze({
        attemptTitle: correctedDeployAttemptTitle(invocation),
        deployId: result.deployId,
        unitId: command.unitId,
      });
      await revalidateCorrectedRolloutRollbackState(
        provider,
        deployment,
        commit,
        safeReleaseEvidenceRoot,
        safeReleaseProof,
        [...completed, acceptedBinding],
      );
      closeCorrectedDeployAttempt(
        safeReleaseEvidenceRoot,
        deployment,
        safeReleaseProof,
        invocation,
        result.deployId,
        "accepted",
      );
      results.push(result);
      completed.push(acceptedBinding);
      console.info(
        `${result.unitId}: deploy ${result.deployId}; stable origin ${result.productionOrigin}; returned URL ${result.deployUrl}.`,
      );
    } catch (error) {
      if (providerAttemptStarted) {
        await containRejectedCorrectedDeployAttempt({
          acceptedDeployIds: results.map(({ deployId }) => deployId),
          authorizedExactRejectedInvocationDeletion: false,
          command,
          commit,
          deployment,
          evidenceRoot: safeReleaseEvidenceRoot,
          ...(result === undefined ? {} : { expectedDeployId: result.deployId }),
          invocation,
          proof: safeReleaseProof,
          provider,
        });
        await revalidateCorrectedRolloutRollbackState(
          provider,
          deployment,
          commit,
          safeReleaseEvidenceRoot,
          safeReleaseProof,
          completed,
        );
        printLines(
          formatRollbackPlan(
            deployment,
            completed.map(({ unitId }) => unitId),
            safeReleaseProof.baselineDeployIds,
          ),
        );
      }
      throw error;
    }
  }
  await revalidateCorrectedRolloutRollbackState(
    provider,
    deployment,
    commit,
    safeReleaseEvidenceRoot,
    safeReleaseProof,
    completed,
  );
  console.info("Four-site isolated preview deployment completed in the checked order.");
  if (results.length !== DEPLOY_ORDER.length)
    throw new Error("Deployment result ledger is incomplete.");
  printLines(
    formatRollbackPlan(
      deployment,
      completed.map(({ unitId }) => unitId),
      safeReleaseProof.baselineDeployIds,
    ),
  );
}

const invokedAsScript =
  process.argv[1] !== undefined &&
  pathToFileURL(resolve(process.argv[1])).href ===
    pathToFileURL(fileURLToPath(import.meta.url)).href;

if (invokedAsScript) {
  runCli(process.argv.slice(2)).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : "Netlify runner failed.");
    process.exitCode = 1;
  });
}
