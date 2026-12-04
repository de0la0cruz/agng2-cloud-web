import { describe, expect, it } from "vitest";

import {
  loadRegexLibraryBinding,
  projectRegexLibraryBinding,
  REGEX_LIBRARY_BINDING_SCHEMA,
} from "../lib/server/regex-library-binding";
import { GET } from "../app/api/regex-library/route";

/**
 * A0 · COMPREHENSIVE EDGAR REGEX Registry portal binding.
 *
 * The binding is evidence about which corpus is live, so these tests assert the
 * loaded values rather than restating the constants the binding was built from.
 */
describe("REGEX library portal binding", () => {
  it("loads the registry and reports the 291-file REGEX SOURCE foundation as the live pin", () => {
    const binding = loadRegexLibraryBinding();

    expect(binding.schemaVersion).toBe(REGEX_LIBRARY_BINDING_SCHEMA);
    expect(binding.registryId).toBe("agng-comprehensive-edgar-regex-registry");
    expect(binding.registryVersion).toBe("2.0.0");
    expect(binding.registrySha256).toBe(
      "e333601177d87bb2755c4c61dd6f4582430abd6730b6bb4cbc3763cc9cde7027",
    );
    expect(binding.liveFoundationKind).toBe("regex_source_291");
    expect(binding.liveFoundationPath).toBe("REGEX SOURCE");
    expect(binding.liveFoundationFileCount).toBe(291);
    expect(binding.overlayId).toBe("regex-source-291-calibration");
    expect(binding.liveFoundationCarriedForward + binding.liveFoundationNewFiles).toBe(291);
  });

  it("keeps the superseded 28-file Suite/Registry archived rather than the live pin", () => {
    const binding = loadRegexLibraryBinding();

    expect(binding.archivedPredecessorId).toBe("suite-registry-v1-regex-source-28");
    expect(binding.archivedPredecessorRegistryId).toBe("agng-regex-library-suite-registry");
    expect(binding.archivedPredecessorRegistryVersion).toBe("1.0.0");
    expect(binding.archivedPredecessorFileCount).toBe(28);
    expect(binding.archivedPredecessorRelativePath).toBe(
      "knowledge/regex/archive/suite-registry-v1-regex-source-28",
    );
  });

  it("separates the open-ended shared source archive from historical foundation counts", () => {
    const binding = loadRegexLibraryBinding();
    expect(binding.foundationScope).toBe("historical_snapshot_not_current_archive");
    expect(binding.sourceArchiveId).toBe("cerg-rase-ldlomlan-source");
    expect(binding.sourceArchiveRelativePath).toBe("CERG-R(ASe)LDLOMLAN SOURCE");
    expect(binding.sourceArchiveCanonRelativePath).toBe("knowledge/corpus/source-archive.v1.json");
    expect(binding.sourceArchiveCanonSha256).toBe(
      "b9b521dde28a4619c936792572f30c5290d66aa8655c27a9fd88aeab8d65d9a0",
    );
    expect(binding.sourceArchiveGrowth).toBe("open_ended");
    expect(binding.sourceArchiveMaximumItems).toBeNull();
    expect(binding.liveFoundationFileCount).toBe(291);
  });

  it("reports measured corpus coverage instead of asserting it", () => {
    const binding = loadRegexLibraryBinding();

    expect(binding.coveragePriorTermsAttested).toBeGreaterThan(0);
    expect(binding.coveragePriorTermsAttested).toBeLessThanOrEqual(
      binding.coverageNormalizedPriorTerms,
    );
    expect(binding.coverageTotalOccurrences).toBeGreaterThan(binding.coveragePriorTermsAttested);
    expect(binding.liveFoundationCorpusWords).toBeGreaterThan(0);
    expect(binding.nonclaims).toContain(
      "Coverage counts report occurrence, not importance or truth",
    );
  });

  it("keeps C01-C18 archived rather than the live pin", () => {
    const binding = loadRegexLibraryBinding();

    expect(binding.archivedHistoryId).toBe("c01-c18-pinned-contract");
    expect(binding.archivedHistoryStatus).toBe("archived_not_live_pin");
    expect(binding.archivedSourceCount).toBe(18);
  });

  it("serves the binding derivation canon and the Graphify path with the registry", () => {
    const binding = loadRegexLibraryBinding();

    expect(binding.derivationCanonId).toBe("edgar-registry-derivation-canon");
    expect(binding.derivationCanonVersion).toBe("1.0.0");
    expect(binding.derivationCanonStatus).toBe("BINDING");
    expect(binding.derivationCanonRelativePath).toBe(
      "knowledge/regex/canon/EDGAR_REGISTRY_DERIVATION_CANON.v1.json",
    );
    expect(binding.derivationCanonRuleIds).toEqual(["EDC-01", "EDC-02", "EDC-03", "EDC-04"]);
    expect(binding.graphifyPathDocument).toBe("graphify-out/REGEX_REGISTRY_PATH.md");
    expect(binding.graphifyPathCommands.length).toBeGreaterThanOrEqual(6);
  });

  it("memoizes one frozen binding", () => {
    const first = loadRegexLibraryBinding();
    expect(loadRegexLibraryBinding()).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
  });

  it("never projects an absolute host path", () => {
    const projection = projectRegexLibraryBinding() as Record<string, unknown>;

    expect(projection.registryPath).toBeUndefined();
    expect(projection.archivedHistoryPath).toBeUndefined();
    expect(projection.archivedHistory).toBe("knowledge/regex/archive/c01-c18");
    for (const value of Object.values(projection)) {
      if (typeof value === "string") expect(value.startsWith("/")).toBe(false);
    }
  });

  it("serves the redacted projection read-only and uncached", async () => {
    const response = GET();

    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");

    const body = (await response.json()) as Record<string, unknown>;
    expect(body.liveFoundationFileCount).toBe(291);
    expect(body.sourceArchiveRelativePath).toBe("CERG-R(ASe)LDLOMLAN SOURCE");
    expect(body.sourceArchiveMaximumItems).toBeNull();
    expect(body.archivedHistoryStatus).toBe("archived_not_live_pin");
    expect(body.registryPath).toBeUndefined();
    expect(body.nonclaims).toContain("Hits are lexical correspondences, not truth verdicts");
    expect(body.derivationCanonId).toBe("edgar-registry-derivation-canon");
    expect(body.graphifyPathDocument).toBe("graphify-out/REGEX_REGISTRY_PATH.md");
  });
});
