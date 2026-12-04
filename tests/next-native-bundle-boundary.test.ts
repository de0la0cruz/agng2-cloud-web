import { readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it, vi } from "vitest";

const cloudWebRoot = fileURLToPath(new URL("..", import.meta.url));
const repositoryRoot = fileURLToPath(new URL("../../..", import.meta.url));
const authoredSourceExtensions = new Set([
  ".cjs",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".mts",
  ".ts",
  ".tsx",
]);
const excludedDirectories = new Set([".netlify", ".next", "node_modules", "tests"]);

function authoredSourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    if (excludedDirectories.has(entry.name)) return [];
    const absolutePath = join(directory, entry.name);
    if (entry.isDirectory()) return authoredSourceFiles(absolutePath);
    if (!entry.isFile() || entry.name === "next-env.d.ts") return [];
    return authoredSourceExtensions.has(extname(entry.name)) ? [absolutePath] : [];
  });
}

afterEach(() => {
  vi.resetModules();
  vi.unstubAllEnvs();
});

describe("Next native image bundle boundary", () => {
  it("keeps generated Next declarations untracked and provides stable custom declarations", () => {
    const nextTypes = readFileSync(join(cloudWebRoot, "next-types.d.ts"), "utf8");
    const tsconfig = readFileSync(join(cloudWebRoot, "tsconfig.json"), "utf8");
    const gitignore = readFileSync(join(repositoryRoot, ".gitignore"), "utf8");

    expect(nextTypes).toContain('/// <reference types="next" />');
    expect(nextTypes).toContain('/// <reference types="next/image-types/global" />');
    expect(nextTypes).not.toContain("routes.d.ts");
    expect(tsconfig).toContain('"next-types.d.ts"');
    expect(tsconfig).toContain('"next-env.d.ts"');
    expect(gitignore.split("\n")).toContain("/apps/cloud-web/next-env.d.ts");
  });

  it("keeps the deterministic browser server conspicuously development-only", () => {
    const playwrightConfig = readFileSync(join(repositoryRoot, "playwright.config.ts"), "utf8");

    expect(playwrightConfig).toContain("pnpm --filter @agng/cloud-web dev");
    expect(playwrightConfig).toContain('NEXT_PUBLIC_CLOUD_PORTAL_MODE: "deterministic_mock"');
    expect(playwrightConfig).toContain('PORTAL_RUNTIME_MODE: "development"');
    expect(playwrightConfig).toContain('NODE_ENV: "development"');
  });

  it("disables image optimization without leaving dangling Sharp trace links", async () => {
    vi.stubEnv("PORTAL_RUNTIME_MODE", "development");
    vi.stubEnv("NEXT_PUBLIC_CLOUD_REGISTRATION_MODE", "invite_only");
    vi.stubEnv("NEXT_PUBLIC_SUPABASE_URL", "");
    vi.stubEnv("CLOUD_SUPABASE_PROJECT_URL", "");

    const { default: nextConfig } = await import("../next.config");

    expect(nextConfig.images?.unoptimized).toBe(true);
    expect(nextConfig.outputFileTracingExcludes).toBeUndefined();
  });

  it("keeps authored cloud-web source independent of next/image", () => {
    const imports = authoredSourceFiles(cloudWebRoot).flatMap((sourcePath) => {
      const source = readFileSync(sourcePath, "utf8");
      return source.includes('"next/image"') || source.includes("'next/image'") ? [sourcePath] : [];
    });

    expect(imports).toEqual([]);
  });
});
