import {
  loadOntologyDatabase,
  loadRegexLibrarySuiteRegistry,
  RegexOntology,
} from "@agng/regex-ontology";

/**
 * AEN portal binding for the COMPREHENSIVE EDGAR REGEX Registry.
 *
 * Server-only. Lives under lib/server/ so the portal boundary keeps it out of
 * every "use client" module — the registry and its corpus never reach the browser.
 *
 * Fail-closed by construction: loadRegexLibrarySuiteRegistry re-checksums the
 * registry, the C01-C18 archive catalogue, and the archived v1.0.0 predecessor on
 * read and throws on any drift, so a tampered or stale pin surfaces as a load
 * failure rather than a served answer.
 */

export const REGEX_LIBRARY_BINDING_SCHEMA = "agng-portal-regex-library-binding-v2" as const;

export type RegexLibraryBinding = {
  schemaVersion: typeof REGEX_LIBRARY_BINDING_SCHEMA;
  registryId: string;
  registryVersion: string;
  registrySha256: string;
  registryPath: string;
  liveFoundationKind: string;
  liveFoundationPath: string;
  liveFoundationFileCount: number;
  foundationScope: "historical_snapshot_not_current_archive";
  sourceArchiveId: string;
  sourceArchiveRelativePath: string;
  sourceArchiveCanonRelativePath: string;
  sourceArchiveCanonSha256: string;
  sourceArchiveGrowth: "open_ended";
  sourceArchiveMaximumItems: null;
  archivedHistoryId: string;
  archivedHistoryStatus: string;
  archivedHistoryPath: string;
  archivedHistoryRelativePath: string;
  archivedSourceCount: number;
  archivedPredecessorId: string;
  archivedPredecessorRelativePath: string;
  archivedPredecessorRegistryId: string;
  archivedPredecessorRegistryVersion: string;
  archivedPredecessorFileCount: number;
  liveFoundationCorpusBytes: number;
  liveFoundationCorpusWords: number;
  liveFoundationCarriedForward: number;
  liveFoundationNewFiles: number;
  overlayId: string;
  overlayVersion: string;
  overlaySha256: string;
  coverageNormalizedPriorTerms: number;
  coveragePriorTermsAttested: number;
  coverageTotalOccurrences: number;
  derivationCanonId: string;
  derivationCanonVersion: string;
  derivationCanonStatus: string;
  derivationCanonRelativePath: string;
  derivationCanonSha256: string;
  derivationCanonRuleIds: readonly string[];
  derivationCanonSummary: string;
  graphifyPathDocument: string;
  graphifyPathCommands: readonly string[];
  ontologyRuntimeSha256: string;
  nonclaims: readonly string[];
};

/** The portal reports lexical correspondence only — never a truth verdict. */
export const NONCLAIMS = [
  "Hits are lexical correspondences, not truth verdicts",
  "Archived C01-C18 is history, not the live pin",
  "The archived 28-file Suite/Registry v1.0.0 is history, not the live pin",
  "Coverage counts report occurrence, not importance or truth",
  "Registry identity is not an AEN commit",
  "Derivation canon EDC-01 through EDC-04 is binding on every registry-derived artifact",
  "Historical foundation counts do not cap the growing shared source archive",
  "Archive admission does not prove current component indexing coverage",
] as const;

/**
 * What the portal is allowed to serve. registryPath and archivedHistoryPath are
 * absolute host paths, so they are dropped here and never reach a response; the
 * repository-relative archivedHistory stays, because it is public repo geography.
 */
export type RegexLibraryProjection = Omit<
  RegexLibraryBinding,
  "registryPath" | "archivedHistoryPath" | "archivedHistoryRelativePath"
> & { archivedHistory: string };

let cached: RegexLibraryBinding | undefined;

export function loadRegexLibraryBinding(): RegexLibraryBinding {
  if (cached) return cached;

  const database = loadOntologyDatabase();
  const ontology = new RegexOntology(database);
  const { registry, checksum, path, archivePath, sourceArchive } = loadRegexLibrarySuiteRegistry(
    database.path,
  );

  const livePins = registry.suite.layers.filter((layer) => layer.live_source_pin);
  const livePin = livePins[0];
  if (
    livePins.length !== 1 ||
    livePin?.role !== "live_foundation" ||
    livePin.file_count !== registry.live_foundation.file_count
  ) {
    throw new Error("Portal binding requires exactly one live pin on the REGEX SOURCE foundation.");
  }
  if (registry.archived_history.status !== "archived_not_live_pin") {
    throw new Error("Portal binding requires C01-C18 to remain archived, not the live pin.");
  }
  const predecessor = registry.archived_predecessors[0];
  if (!predecessor || predecessor.status !== "archived_not_live_pin") {
    throw new Error(
      "Portal binding requires the superseded Suite/Registry v1.0.0 to remain archived, not the live pin.",
    );
  }

  cached = Object.freeze({
    schemaVersion: REGEX_LIBRARY_BINDING_SCHEMA,
    registryId: registry.registry_id,
    registryVersion: registry.registry_version,
    registrySha256: checksum,
    registryPath: path,
    liveFoundationKind: registry.live_foundation.kind,
    liveFoundationPath: registry.live_foundation.path,
    liveFoundationFileCount: registry.live_foundation.file_count,
    foundationScope: "historical_snapshot_not_current_archive",
    sourceArchiveId: sourceArchive.contract.archive_id,
    sourceArchiveRelativePath: sourceArchive.contract.root_relative_path,
    sourceArchiveCanonRelativePath: "knowledge/corpus/source-archive.v1.json",
    sourceArchiveCanonSha256: sourceArchive.checksum,
    sourceArchiveGrowth: sourceArchive.contract.growth_policy.kind,
    sourceArchiveMaximumItems: sourceArchive.contract.growth_policy.maximum_item_count,
    archivedHistoryId: registry.archived_history.archive_id,
    archivedHistoryStatus: registry.archived_history.status,
    archivedHistoryPath: archivePath,
    archivedHistoryRelativePath: registry.archived_history.path,
    archivedSourceCount: registry.archived_history.sources.length,
    archivedPredecessorId: predecessor.archive_id,
    archivedPredecessorRelativePath: predecessor.path,
    archivedPredecessorRegistryId: predecessor.former_registry_id,
    archivedPredecessorRegistryVersion: predecessor.former_registry_version,
    archivedPredecessorFileCount: predecessor.former_foundation_file_count,
    liveFoundationCorpusBytes: registry.live_foundation.corpus_bytes,
    liveFoundationCorpusWords: registry.live_foundation.corpus_words,
    liveFoundationCarriedForward: registry.live_foundation.carried_forward_from_28_file_foundation,
    liveFoundationNewFiles: registry.live_foundation.new_in_291_file_foundation,
    overlayId: registry.live_foundation.overlay_id,
    overlayVersion: registry.live_foundation.overlay_version,
    overlaySha256: registry.live_foundation.overlay_sha256,
    coverageNormalizedPriorTerms: registry.coverage.normalized_prior_terms,
    coveragePriorTermsAttested: registry.coverage.prior_terms_attested_in_corpus,
    coverageTotalOccurrences: registry.coverage.total_prior_term_occurrences,
    derivationCanonId: registry.derivation_canon.canon_id,
    derivationCanonVersion: registry.derivation_canon.canon_version,
    derivationCanonStatus: registry.derivation_canon.status,
    derivationCanonRelativePath: registry.derivation_canon.path,
    derivationCanonSha256: registry.derivation_canon.sha256,
    derivationCanonRuleIds: Object.freeze([...registry.derivation_canon.rule_ids]),
    derivationCanonSummary: registry.derivation_canon.summary,
    graphifyPathDocument: registry.graphify_path.document,
    graphifyPathCommands: Object.freeze([...registry.graphify_path.commands]),
    ontologyRuntimeSha256: ontology.runtimeChecksum,
    nonclaims: NONCLAIMS,
  });
  return cached;
}

/**
 * Redacted view for the live portal route. Absolute host paths are stripped so a
 * response can never disclose where the registry sits on the operator's machine.
 */
export function projectRegexLibraryBinding(): RegexLibraryProjection {
  const {
    registryPath: _registryPath,
    archivedHistoryPath: _archivedHistoryPath,
    archivedHistoryRelativePath,
    ...rest
  } = loadRegexLibraryBinding();
  return Object.freeze({ ...rest, archivedHistory: archivedHistoryRelativePath });
}
