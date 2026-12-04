import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

import { describe, expect, it, onTestFinished } from "vitest";

import {
  SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
  SAFE_BASELINE_RELEASE_DEPLOY_ORDER,
  SAFE_BASELINE_RELEASE_RESTORE_ORDER,
  SAFE_BASELINE_CONTAINMENT_SCHEMA,
  SafeBaselineCheckpointError,
  beginSafeBaselineStep,
  completeSafeBaselineStep,
  createSafeBaselineContainmentEvidence,
  createSafeBaselineReleaseIdentity,
  ensureSafeBaselineRoleCheckpoint,
  identifySafeBaselineDeploy,
  readSafeBaselineRoleCheckpoint,
  reconcileSafeBaselineDeployCandidate,
  safeBaselineAttemptTitle,
  setSafeBaselineCheckpointReadHookForTest,
} from "../scripts/netlify-safe-baseline-checkpoint.mjs";

const SITE_IDS = Object.freeze({
  member: "742a0fab-3c8f-4df7-af56-bea812128f1b",
  device: "299e2911-0de3-48d5-a84a-52893306e8b7",
  "deletion-storage": "cbb0058b-a036-48ec-b31f-7636f27c6d05",
  retention: "37c39a3d-eae2-44b2-8440-33ee2bb8e18a",
});

const ORIGINS = Object.freeze({
  member: "https://agng-preview-member.netlify.app",
  device: "https://agng-preview-device.netlify.app",
  "deletion-storage": "https://agng-preview-deletion-storage.netlify.app",
  retention: "https://agng-preview-retention.netlify.app",
});

const DEPLOY_IDS = Object.freeze({
  baseline: Object.freeze({
    member: "100000000000000000000001",
    device: "100000000000000000000002",
    "deletion-storage": "100000000000000000000003",
    retention: "100000000000000000000004",
  }),
  successor: Object.freeze({
    member: "200000000000000000000001",
    device: "200000000000000000000002",
    "deletion-storage": "200000000000000000000003",
    retention: "200000000000000000000004",
  }),
});

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function fixture() {
  const evidenceRoot = realpathSync(mkdtempSync(resolve(tmpdir(), "agng-safe-checkpoint-")));
  chmodSync(evidenceRoot, 0o700);
  onTestFinished(() => rmSync(evidenceRoot, { force: true, recursive: true }));
  const release = createSafeBaselineReleaseIdentity({
    commit: "a".repeat(40),
    targetInventorySha256: "b".repeat(64),
    safeBaselineEvidenceSha256: "c".repeat(64),
    safeBaselineProviderProjectionSha256: "d".repeat(64),
    sites: SAFE_BASELINE_RELEASE_DEPLOY_ORDER.map((unitId) => ({
      unitId,
      siteId: SITE_IDS[unitId],
      productionOrigin: ORIGINS[unitId],
    })),
  });
  return { evidenceRoot, release };
}

function expectCode(callback, code) {
  try {
    callback();
  } catch (error) {
    expect(error).toBeInstanceOf(SafeBaselineCheckpointError);
    expect(error.code).toBe(code);
    expect(error.message).toBe(code);
    return;
  }
  throw new Error(`Expected ${code}.`);
}

function providerEvidence(checkpoint, unitId, role = checkpoint.role) {
  const step = checkpoint.steps.find((candidate) => candidate.unitId === unitId);
  const titleRole = role === "restore" ? "baseline" : role;
  const ordinal = SAFE_BASELINE_RELEASE_DEPLOY_ORDER.indexOf(unitId);
  const attemptKey = sha256(
    JSON.stringify({
      releaseId: checkpoint.releaseId,
      role: titleRole,
      unitId,
      ordinal,
    }),
  );
  return {
    deployId: step.targetDeployId,
    siteId: step.siteId,
    state: "ready",
    title: safeBaselineAttemptTitle(checkpoint.releaseId, titleRole, unitId, attemptKey),
    containment: createSafeBaselineContainmentEvidence({
      deployFunctionsSha256: sha256(`${unitId}:deploy-functions`),
      currentFunctionsSha256: sha256(`${unitId}:current-functions`),
      siteFilesSha256: sha256(`${unitId}:site-files`),
      stableHttpSha256: sha256(`${unitId}:stable-http`),
      atomicHttpSha256: sha256(`${unitId}:atomic-http`),
      identitySettingsSha256: sha256(`${unitId}:identity-settings`),
    }),
  };
}

function completeDeployRole(evidenceRoot, release, role, deployIds) {
  let checkpoint = ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role });
  for (const unitId of SAFE_BASELINE_RELEASE_DEPLOY_ORDER) {
    const begun = beginSafeBaselineStep({ evidenceRoot, release, role, unitId });
    expect(begun.decision).toBe("execute");
    checkpoint = identifySafeBaselineDeploy({
      evidenceRoot,
      release,
      role,
      unitId,
      deployId: deployIds[unitId],
    });
    checkpoint = completeSafeBaselineStep({
      evidenceRoot,
      release,
      role,
      unitId,
      providerEvidence: providerEvidence(checkpoint, unitId),
    });
  }
  return checkpoint;
}

function concurrentBegin(moduleUrl, evidenceRoot, release, startAt) {
  const source = `
    const [moduleUrl, evidenceRoot, encodedRelease, startAt] = process.argv.slice(1);
    const checkpoint = await import(moduleUrl);
    const delay = Number(startAt) - Date.now();
    if (delay > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);
    const result = checkpoint.beginSafeBaselineStep({
      evidenceRoot,
      release: JSON.parse(Buffer.from(encodedRelease, "base64url").toString("utf8")),
      role: "baseline",
      unitId: "device",
    });
    process.stdout.write(JSON.stringify({ decision: result.decision, revision: result.checkpoint.revision }));
  `;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      [
        "--input-type=module",
        "--eval",
        source,
        moduleUrl,
        evidenceRoot,
        Buffer.from(JSON.stringify(release), "utf8").toString("base64url"),
        String(startAt),
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.once("error", rejectPromise);
    child.once("close", (code) => {
      if (code !== 0) {
        rejectPromise(new Error(`checkpoint child exited ${String(code)}: ${stderr}`));
        return;
      }
      resolvePromise(JSON.parse(stdout));
    });
  });
}

function concurrentEnsure(moduleUrl, evidenceRoot, release, startAt) {
  const source = `
    const [moduleUrl, evidenceRoot, encodedRelease, startAt] = process.argv.slice(1);
    const checkpoint = await import(moduleUrl);
    const delay = Number(startAt) - Date.now();
    if (delay > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);
    const result = checkpoint.ensureSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release: JSON.parse(Buffer.from(encodedRelease, "base64url").toString("utf8")),
      role: "baseline",
    });
    process.stdout.write(JSON.stringify({ revision: result.revision, state: result.steps[0].state }));
  `;
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      [
        "--input-type=module",
        "--eval",
        source,
        moduleUrl,
        evidenceRoot,
        Buffer.from(JSON.stringify(release), "utf8").toString("base64url"),
        String(startAt),
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.once("error", rejectPromise);
    child.once("close", (code) => {
      if (code !== 0) {
        rejectPromise(new Error(`checkpoint child exited ${String(code)}: ${stderr}`));
        return;
      }
      resolvePromise(JSON.parse(stdout));
    });
  });
}

describe("Netlify safe-baseline durable checkpoint", () => {
  it("creates deterministic release and release-role-labeled mode-0600 evidence", () => {
    const { evidenceRoot, release } = fixture();
    const again = fixture().release;
    expect(release).toEqual(again);

    const checkpoint = ensureSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release,
      role: "baseline",
    });
    expect(checkpoint.releaseId).toMatch(/^[0-9a-f]{64}$/u);
    expect(checkpoint.role).toBe("baseline");
    expect(checkpoint.order).toEqual(SAFE_BASELINE_RELEASE_DEPLOY_ORDER);
    expect(checkpoint.steps.map(({ state }) => state)).toEqual(Array(4).fill("prepared"));
    expect(checkpoint.steps[0].attemptTitle).toContain(`${release.releaseId} baseline device`);
    const path = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
      "baseline.json",
    );
    expect(readFileSync(path, "utf8")).not.toMatch(/(?:token|password|secret)\s*[:=]/iu);
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it("persists attempting before mutation and resumes without authorizing a duplicate", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const begun = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    expect(begun.decision).toBe("execute");

    const resumed = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    expect(resumed.decision).toBe("reconcile");
    expect(() =>
      reconcileSafeBaselineDeployCandidate({
        checkpoint: resumed.checkpoint,
        unitId: "device",
        projectedDeploys: [],
      }),
    ).toThrow("safe-baseline-provider-candidate-absent");

    const match = reconcileSafeBaselineDeployCandidate({
      checkpoint: resumed.checkpoint,
      unitId: "device",
      projectedDeploys: [
        {
          deployId: DEPLOY_IDS.baseline.device,
          siteId: SITE_IDS.device,
          state: "ready",
          title: resumed.step.attemptTitle,
        },
        {
          deployId: "300000000000000000000001",
          siteId: SITE_IDS.device,
          state: "ready",
          title: "unrelated deploy",
        },
      ],
    });
    expect(match.deployId).toBe(DEPLOY_IDS.baseline.device);
  });

  it("publishes one immutable genesis under real multi-process contention", async () => {
    const { evidenceRoot, release } = fixture();
    const moduleUrl = new URL("../scripts/netlify-safe-baseline-checkpoint.mjs", import.meta.url)
      .href;
    const startAt = Date.now() + 1_500;
    const results = await Promise.all(
      Array.from({ length: 8 }, () => concurrentEnsure(moduleUrl, evidenceRoot, release, startAt)),
    );

    expect(results).toEqual(Array(8).fill({ revision: 1, state: "prepared" }));
    const directory = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
    );
    expect(readdirSync(directory)).toEqual(["baseline.json"]);
    expect(statSync(resolve(directory, "baseline.json")).nlink).toBe(1);
  });

  it("serializes a real multi-process begin transition so exactly one caller may execute", async () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const moduleUrl = new URL("../scripts/netlify-safe-baseline-checkpoint.mjs", import.meta.url)
      .href;
    const startAt = Date.now() + 1_500;
    const results = await Promise.all(
      Array.from({ length: 8 }, () => concurrentBegin(moduleUrl, evidenceRoot, release, startAt)),
    );

    expect(results.filter(({ decision }) => decision === "execute")).toHaveLength(1);
    expect(results.filter(({ decision }) => decision === "reconcile")).toHaveLength(7);
    expect(new Set(results.map(({ revision }) => revision))).toEqual(new Set([2]));
    const checkpoint = readSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release,
      role: "baseline",
    });
    expect(checkpoint.revision).toBe(2);
    expect(checkpoint.previousCheckpointSha256).toMatch(/^[0-9a-f]{64}$/u);
  });

  it("rejects ambiguous deterministic provider identities", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const begun = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    expectCode(
      () =>
        reconcileSafeBaselineDeployCandidate({
          checkpoint: begun.checkpoint,
          unitId: "device",
          projectedDeploys: [
            {
              deployId: DEPLOY_IDS.baseline.device,
              siteId: SITE_IDS.device,
              state: "ready",
              title: begun.step.attemptTitle,
            },
            {
              deployId: "300000000000000000000001",
              siteId: SITE_IDS.device,
              state: "ready",
              title: begun.step.attemptTitle,
            },
          ],
        }),
      "safe-baseline-provider-candidate-ambiguous",
    );
  });

  it("resumes after provider creation before local identification, then after identification", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const beforeProviderCreate = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });

    // Failpoint: the provider created this exact titled deploy, but the local result was not saved.
    const adopted = reconcileSafeBaselineDeployCandidate({
      checkpoint: beforeProviderCreate.checkpoint,
      unitId: "device",
      projectedDeploys: [
        {
          deployId: DEPLOY_IDS.baseline.device,
          siteId: SITE_IDS.device,
          state: "ready",
          title: beforeProviderCreate.step.attemptTitle,
        },
      ],
    });
    let checkpoint = identifySafeBaselineDeploy({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
      deployId: adopted.deployId,
    });

    // Failpoint: identification is durable, but evidence verification did not complete.
    const afterIdentify = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    expect(afterIdentify.decision).toBe("verify");
    expect(afterIdentify.step.targetDeployId).toBe(DEPLOY_IDS.baseline.device);
    checkpoint = completeSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
      providerEvidence: providerEvidence(checkpoint, "device"),
    });
    expect(checkpoint.steps[0].state).toBe("completed");
  });

  it("binds baseline, successor, and reverse-order restore roles to projected evidence", () => {
    const { evidenceRoot, release } = fixture();
    const baseline = completeDeployRole(evidenceRoot, release, "baseline", DEPLOY_IDS.baseline);
    expect(baseline.steps.every(({ state }) => state === "completed")).toBe(true);

    const successor = completeDeployRole(evidenceRoot, release, "successor", DEPLOY_IDS.successor);
    expect(successor.steps.every(({ baselineDeployId }) => baselineDeployId !== null)).toBe(true);

    let restore = ensureSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release,
      role: "restore",
      baselineDeployIds: DEPLOY_IDS.baseline,
      successorDeployIds: DEPLOY_IDS.successor,
    });
    expect(restore.order).toEqual(SAFE_BASELINE_RELEASE_RESTORE_ORDER);
    for (const unitId of SAFE_BASELINE_RELEASE_RESTORE_ORDER) {
      const begun = beginSafeBaselineStep({ evidenceRoot, release, role: "restore", unitId });
      expect(begun.decision).toBe("execute");
      restore = completeSafeBaselineStep({
        evidenceRoot,
        release,
        role: "restore",
        unitId,
        providerEvidence: providerEvidence(begun.checkpoint, unitId, "restore"),
      });
    }
    expect(restore.steps.map(({ unitId }) => unitId)).toEqual(SAFE_BASELINE_RELEASE_RESTORE_ORDER);
    expect(restore.steps.every(({ state }) => state === "completed")).toBe(true);
    expect(
      restore.steps.every(({ providerEvidenceSha256 }) => providerEvidenceSha256 !== null),
    ).toBe(true);
  });

  it("resumes a mid-restore failpoint in the exact reverse order", () => {
    const { evidenceRoot, release } = fixture();
    completeDeployRole(evidenceRoot, release, "baseline", DEPLOY_IDS.baseline);
    completeDeployRole(evidenceRoot, release, "successor", DEPLOY_IDS.successor);
    ensureSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release,
      role: "restore",
      baselineDeployIds: DEPLOY_IDS.baseline,
      successorDeployIds: DEPLOY_IDS.successor,
    });
    const firstUnit = SAFE_BASELINE_RELEASE_RESTORE_ORDER[0];
    const secondUnit = SAFE_BASELINE_RELEASE_RESTORE_ORDER[1];
    const first = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "restore",
      unitId: firstUnit,
    });
    completeSafeBaselineStep({
      evidenceRoot,
      release,
      role: "restore",
      unitId: firstUnit,
      providerEvidence: providerEvidence(first.checkpoint, firstUnit, "restore"),
    });

    // Failpoint: the second exact restore may have reached Netlify, but completion was not saved.
    beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "restore",
      unitId: secondUnit,
    });
    const resumedFirst = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "restore",
      unitId: firstUnit,
    });
    const resumedSecond = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "restore",
      unitId: secondUnit,
    });
    expect(resumedFirst.decision).toBe("skip");
    expect(resumedSecond.decision).toBe("reconcile");
    expect(resumedSecond.step.unitId).toBe(secondUnit);
  });

  it("skips completed units and refuses out-of-order progress", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    expectCode(
      () =>
        beginSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId: "retention",
        }),
      "safe-baseline-checkpoint-order-invalid",
    );
    beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId: "device" });
    let checkpoint = identifySafeBaselineDeploy({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
      deployId: DEPLOY_IDS.baseline.device,
    });
    completeSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
      providerEvidence: providerEvidence(checkpoint, "device"),
    });
    expect(
      beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId: "device" }).decision,
    ).toBe("skip");
  });

  it("recovers a published revision whose crash candidate alias was not reaped", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const directory = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
    );
    beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId: "device" });
    const revisionPath = resolve(directory, "baseline.revision-0000000000000002.json");
    const candidatePath = resolve(directory, `baseline.candidate-${"e".repeat(64)}.json`);
    linkSync(revisionPath, candidatePath);

    const recovered = readSafeBaselineRoleCheckpoint({
      evidenceRoot,
      release,
      role: "baseline",
    });
    expect(recovered.revision).toBe(2);
    expect(recovered.steps[0].state).toBe("attempting");
    expect(existsSync(candidatePath)).toBe(false);
    expect(statSync(revisionPath).nlink).toBe(1);
  });

  it("rejects a self-consistent revision that is not hash-linked to its predecessor", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId: "device" });
    const revisionPath = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
      "baseline.revision-0000000000000002.json",
    );
    const candidate = JSON.parse(readFileSync(revisionPath, "utf8"));
    candidate.previousCheckpointSha256 = "0".repeat(64);
    delete candidate.checkpointSha256;
    candidate.checkpointSha256 = sha256(JSON.stringify(candidate));
    writeFileSync(revisionPath, `${JSON.stringify(candidate)}\n`, { mode: 0o600 });

    expectCode(
      () => readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" }),
      "safe-baseline-checkpoint-identity-invalid",
    );
  });

  it("rejects hostile projected evidence and checkpoint filesystem substitution", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const begun = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    const getter = {
      deployId: DEPLOY_IDS.baseline.device,
      siteId: SITE_IDS.device,
      state: "ready",
    };
    Object.defineProperty(getter, "title", {
      enumerable: true,
      get() {
        throw new Error("must not execute");
      },
    });
    expectCode(
      () =>
        reconcileSafeBaselineDeployCandidate({
          checkpoint: begun.checkpoint,
          unitId: "device",
          projectedDeploys: [getter],
        }),
      "safe-baseline-provider-candidate-invalid",
    );

    const file = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
      "baseline.json",
    );
    const hardlink = resolve(tmpdir(), `agng-checkpoint-hardlink-${release.releaseId}.json`);
    onTestFinished(() => rmSync(hardlink, { force: true }));
    linkSync(file, hardlink);
    expectCode(
      () => readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" }),
      "safe-baseline-checkpoint-file-invalid",
    );
    unlinkSync(hardlink);

    const replacement = `${file}.opened-inode`;
    const originalBytes = readFileSync(file);
    setSafeBaselineCheckpointReadHookForTest((openedPath) => {
      renameSync(openedPath, replacement);
      writeFileSync(openedPath, originalBytes, { mode: 0o600 });
      chmodSync(openedPath, 0o600);
    });
    expectCode(
      () => readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" }),
      "safe-baseline-checkpoint-file-raced",
    );
    rmSync(replacement, { force: true });

    unlinkSync(file);
    symlinkSync("/etc/hosts", file);
    expectCode(
      () => readSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" }),
      "safe-baseline-checkpoint-file-invalid",
    );
  });

  it("ignores a partial pre-claim crash candidate and can still claim the next revision", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    const candidate = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
      `baseline.candidate-${"f".repeat(64)}.json`,
    );
    const emptyCandidate = resolve(
      evidenceRoot,
      SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY,
      release.releaseId,
      `baseline.candidate-${"0".repeat(64)}.json`,
    );
    writeFileSync(candidate, "{", { mode: 0o600 });
    writeFileSync(emptyCandidate, "", { mode: 0o600 });

    const begun = beginSafeBaselineStep({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
    });
    expect(begun.decision).toBe("execute");
    expect(begun.checkpoint.revision).toBe(2);
    expect(readFileSync(candidate, "utf8")).toBe("{");
    expect(existsSync(emptyCandidate)).toBe(false);
    expect(
      readdirSync(
        resolve(evidenceRoot, SAFE_BASELINE_RELEASE_CHECKPOINT_DIRECTORY, release.releaseId),
      ),
    ).toContain("baseline.revision-0000000000000002.json");
  });

  it("binds a closed, internally hash-verified containment record into provider evidence", () => {
    const { evidenceRoot, release } = fixture();
    ensureSafeBaselineRoleCheckpoint({ evidenceRoot, release, role: "baseline" });
    beginSafeBaselineStep({ evidenceRoot, release, role: "baseline", unitId: "device" });
    const checkpoint = identifySafeBaselineDeploy({
      evidenceRoot,
      release,
      role: "baseline",
      unitId: "device",
      deployId: DEPLOY_IDS.baseline.device,
    });
    const evidence = providerEvidence(checkpoint, "device");
    expect(evidence.containment.schemaVersion).toBe(SAFE_BASELINE_CONTAINMENT_SCHEMA);

    const extra = structuredClone(evidence);
    extra.containment.providerBody = "must-not-be-preserved";
    expectCode(
      () =>
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId: "device",
          providerEvidence: extra,
        }),
      "safe-baseline-containment-evidence-invalid",
    );

    const mismatched = structuredClone(evidence);
    mismatched.containment.siteFilesSha256 = "0".repeat(64);
    expectCode(
      () =>
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId: "device",
          providerEvidence: mismatched,
        }),
      "safe-baseline-containment-evidence-hash-invalid",
    );

    const hostile = structuredClone(evidence);
    let getterExecuted = false;
    Object.defineProperty(hostile.containment, "atomicHttpSha256", {
      enumerable: true,
      get() {
        getterExecuted = true;
        return "0".repeat(64);
      },
    });
    expectCode(
      () =>
        completeSafeBaselineStep({
          evidenceRoot,
          release,
          role: "baseline",
          unitId: "device",
          providerEvidence: hostile,
        }),
      "safe-baseline-containment-evidence-invalid",
    );
    expect(getterExecuted).toBe(false);
  });
});
