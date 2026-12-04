import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

import { describe, expect, it } from "vitest";

const appRoot = join(import.meta.dirname, "..");

function walk(directory: string): string[] {
  return readdirSync(directory)
    .flatMap((entry) => {
      const path = join(directory, entry);
      if (entry === ".next" || entry === "node_modules") return [];
      return statSync(path).isDirectory() ? walk(path) : [path];
    })
    .filter((path) => /\.(?:ts|tsx|mts)$/u.test(path));
}

describe("cloud portal dependency boundary", () => {
  // Owner ruling 2026-08-19: the REGEX Library / Suite / Registry is linked to the
  // AEN portal, so "@agng/regex-ontology" is no longer forbidden. It stays confined
  // to lib/server/ by the server-module test below — the registry and its 28-file
  // REGEX SOURCE foundation must never be shipped to a browser bundle.
  it("does not import owner, worker, provider, or local-storage packages", () => {
    const forbidden = [
      "@agng/ai",
      "@agng/db",
      "@agng/dropbox",
      "@agng/document-processing",
      "@agng/retrieval",
      "bullmq",
      "better-auth",
      "apps/web",
      "apps/worker",
      "packages/db",
      "packages/dropbox",
      "packages/ai",
    ];
    const violations: string[] = [];
    for (const path of walk(appRoot)) {
      const source = readFileSync(path, "utf8");
      for (const specifier of forbidden) {
        if (source.includes(`from "${specifier}`) || source.includes(`import("${specifier}`)) {
          violations.push(`${relative(appRoot, path)} -> ${specifier}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("confines the REGEX ontology import to server-only modules", () => {
    const violations = walk(appRoot)
      .filter((path) => {
        const source = readFileSync(path, "utf8");
        return (
          source.includes('from "@agng/regex-ontology') ||
          source.includes('import("@agng/regex-ontology')
        );
      })
      .map((path) => relative(appRoot, path))
      .filter((path) => !path.startsWith("lib/server/") && !path.startsWith("tests/"));
    expect(violations).toEqual([]);
  });

  it("keeps server adapters out of client-marked modules", () => {
    const violations = walk(appRoot)
      .filter((path) => readFileSync(path, "utf8").startsWith('"use client"'))
      .filter((path) => readFileSync(path, "utf8").includes("/server/"))
      .map((path) => relative(appRoot, path));
    expect(violations).toEqual([]);
  });

  it("contains no general owner or administrator route", () => {
    const appDirectory = join(appRoot, "app");
    const paths = walk(appDirectory).map((path) => relative(appDirectory, path));
    expect(paths.some((path) => /(^|\/)(?:admin|owner|cloud-control)(\/|$)/u.test(path))).toBe(
      false,
    );
    expect(paths.some((path) => path.includes("pair-station/page.tsx"))).toBe(true);
    expect(paths.some((path) => path.includes("device-key-ceremony/page.tsx"))).toBe(true);
  });

  it("declares only the reduced cloud dependency set", () => {
    const manifest = JSON.parse(readFileSync(join(appRoot, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    // a7cc895 added product-application-contract for fail-closed product routes.
    // Owner ruling 2026-08-19 added regex-ontology for the REGEX Library / Suite /
    // Registry binding (lib/server/regex-library-binding.ts).
    // Boundary allowlist must stay reconciled with declared portal deps (D5).
    expect(Object.keys(manifest.dependencies).sort()).toEqual(
      [
        "@agng/cloud-contracts",
        "@agng/cloud-db",
        "@agng/product-application-contract",
        "@agng/regex-ontology",
        "@netlify/functions",
        "@netlify/identity",
        "next",
        "react",
        "react-dom",
        "zod",
      ].sort(),
    );
    expect(manifest.dependencies).toMatchObject({
      "@netlify/functions": "5.3.0",
      "@netlify/identity": "1.2.0",
    });
  });
});
