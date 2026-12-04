/**
 * Closed, evidence-safe projections for provider readbacks used by the cloud release workflow.
 *
 * Provider objects are untrusted. A projector reads only named own data properties, never reads
 * unknown field values, and returns newly allocated primitive-only data. Callers must log or
 * persist the projection (or `serializeProviderReadback`) rather than the provider object itself.
 */

const MISSING = Symbol("missing-provider-field");
const INTERNAL_FAILURE = Symbol("invalid-provider-projection");

const NETLIFY_DEPLOY_STATES = new Set([
  "accepted",
  "building",
  "canceled",
  "cancelled",
  "enqueued",
  "error",
  "failed",
  "new",
  "pending_review",
  "prepared",
  "preparing",
  "processed",
  "processing",
  "ready",
  "rejected",
  "retrying",
  "uploaded",
  "uploading",
]);
const NETLIFY_CONTEXTS = new Set(["all", "branch-deploy", "deploy-preview", "dev", "production"]);
const NETLIFY_ENVIRONMENT_SCOPES = new Set([
  "builds",
  "functions",
  "post-processing",
  "post_processing",
  "runtime",
]);
const HTTP_METHODS = new Set(["DELETE", "GET", "OPTIONS", "PATCH", "POST", "PUT"]);
const NETLIFY_IDENTITY_PROVIDERS = Object.freeze([
  "bitbucket",
  "email",
  "facebook",
  "github",
  "gitlab",
  "google",
]);
const SUPABASE_PROJECT_STATES = new Set([
  "ACTIVE_HEALTHY",
  "COMING_UP",
  "GOING_DOWN",
  "INACTIVE",
  "PAUSED",
  "REMOVED",
  "RESTORING",
  "UNKNOWN",
]);
const ADVISOR_LEVELS = new Set(["ERROR", "INFO", "WARN"]);
const SECRET_BEARING_TEXT =
  /(?:authorization|bearer|credential|password|private[_ -]?key|refresh[_ -]?token|access[_ -]?token|skew[_ -]?token|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|sb_(?:secret|service_role)_[A-Za-z0-9_-]{16,}|(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])|postgres(?:ql)?:\/\/|-----BEGIN)/iu;

export const PROVIDER_READBACK_KINDS = Object.freeze([
  "netlify-current-user",
  "netlify-accounts",
  "netlify-site",
  "netlify-environment-variables",
  "netlify-environment-contract",
  "netlify-deploy",
  "netlify-deploys",
  "netlify-cli-deploy-result",
  "netlify-functions",
  "netlify-edge-functions",
  "netlify-site-function-search",
  "netlify-site-files",
  "netlify-public-http-artifact",
  "netlify-live-proxy-http",
  "netlify-identity-settings",
  "netlify-function-manifest",
  "supabase-project",
  "supabase-migration-ledger",
  "supabase-runtime-roles",
  "supabase-advisors",
  "supabase-storage-buckets",
]);

export class ProviderReadbackError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = "ProviderReadbackError";
    this.code = code;
  }
}

function invalid() {
  throw INTERNAL_FAILURE;
}

/** @param {unknown} value */
function record(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) invalid();
  return value;
}

/**
 * Require an exact plain-data key set without reading any property values. This is intentionally
 * stricter than the legacy projection shapes above: these live-audit responses have narrow,
 * independently observed contracts, so provider drift must stop the audit before an unknown or
 * secret-bearing property can be accessed.
 * @param {object} source
 * @param {readonly string[]} allowedKeys
 */
function closedDataRecord(source, allowedKeys) {
  const allowed = new Set(allowedKeys);
  for (const key of Reflect.ownKeys(source)) {
    if (typeof key !== "string" || !allowed.has(key)) invalid();
    const descriptor = Object.getOwnPropertyDescriptor(source, key);
    if (descriptor === undefined || !("value" in descriptor)) invalid();
  }
  return source;
}

/**
 * This deliberately rejects accessors. Provider SDK responses are JSON data; invoking a getter
 * would give an untrusted response an execution and secret-exfiltration surface.
 * @param {object} source
 * @param {string} key
 */
function ownData(source, key) {
  const descriptor = Object.getOwnPropertyDescriptor(source, key);
  if (descriptor === undefined) return MISSING;
  if (!("value" in descriptor)) invalid();
  return descriptor.value;
}

/** @param {object} source @param {string} key */
function requiredData(source, key) {
  const value = ownData(source, key);
  if (value === MISSING) invalid();
  return value;
}

/** @param {object} source @param {readonly string[]} keys */
function aliasedData(source, keys) {
  let selected = MISSING;
  for (const key of keys) {
    const value = ownData(source, key);
    if (value === MISSING) continue;
    if (selected !== MISSING) invalid();
    selected = value;
  }
  return selected;
}

/** @param {unknown} value @param {number} maximum */
function arrayItems(value, maximum = 1_000) {
  if (!Array.isArray(value)) invalid();
  const lengthDescriptor = Object.getOwnPropertyDescriptor(value, "length");
  const length = lengthDescriptor && "value" in lengthDescriptor ? lengthDescriptor.value : -1;
  if (!Number.isSafeInteger(length) || length < 0 || length > maximum) invalid();
  const items = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !("value" in descriptor)) invalid();
    items.push(descriptor.value);
  }
  return items;
}

/** @param {unknown} value @param {RegExp} pattern @param {number} maximum */
function exactString(value, pattern, maximum = 256) {
  if (typeof value !== "string" || value.length === 0 || value.length > maximum) invalid();
  pattern.lastIndex = 0;
  if (!pattern.test(value)) invalid();
  return value;
}

/** @param {unknown} value @param {RegExp} pattern @param {number} maximum */
function safeExactString(value, pattern, maximum = 256) {
  const result = exactString(value, pattern, maximum);
  if (SECRET_BEARING_TEXT.test(result)) invalid();
  return result;
}

/** @param {unknown} value @param {number} maximum */
function operationalText(value, maximum = 512) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maximum ||
    /[^\x20-\x7e]/u.test(value) ||
    SECRET_BEARING_TEXT.test(value)
  ) {
    invalid();
  }
  return value;
}

/** @param {unknown} value */
function netlifyOpaqueId(value) {
  return exactString(
    value,
    /^(?:[0-9a-f]{24}|[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/u,
    40,
  );
}

/** @param {unknown} value */
function netlifyDeployId(value) {
  return exactString(value, /^[0-9a-f]{24}$/u, 24);
}

/** @param {unknown} value */
function siteId(value) {
  return exactString(
    value,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    36,
  );
}

/** @param {unknown} value */
function sha(value) {
  return exactString(value, /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u, 64);
}

/** @param {unknown} value */
function timestamp(value) {
  if (
    typeof value !== "string" ||
    value.length > 64 ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u.test(value)
  ) {
    invalid();
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) invalid();
  return new Date(milliseconds).toISOString();
}

/** @param {unknown} value */
function httpsOrigin(value) {
  if (typeof value !== "string" || value.length > 512 || SECRET_BEARING_TEXT.test(value)) invalid();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    invalid();
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    (parsed.pathname !== "" && parsed.pathname !== "/") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    invalid();
  }
  return parsed.origin;
}

/** @param {object} source @param {string} preferredKey @param {string} fallbackKey */
function preferredHttpsOrigin(source, preferredKey, fallbackKey) {
  const preferred = ownData(source, preferredKey);
  if (preferred !== MISSING && preferred !== null) return httpsOrigin(preferred);
  const fallback = ownData(source, fallbackKey);
  return fallback === MISSING || fallback === null ? null : httpsOrigin(fallback);
}

/** @param {object} source @param {string} key */
function optionalTimestamp(source, key) {
  const value = ownData(source, key);
  return value === MISSING || value === null ? null : timestamp(value);
}

/** @param {unknown} value */
function boolean(value) {
  if (typeof value !== "boolean") invalid();
  return value;
}

/** @param {unknown} value @param {number} minimum @param {number} maximum */
function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) invalid();
  return value;
}

/** @param {unknown} value @param {Set<string>} allowed */
function enumeration(value, allowed) {
  if (typeof value !== "string" || !allowed.has(value)) invalid();
  return value;
}

/** @param {unknown} value */
function stringArray(value, allowed, maximum = 64) {
  const result = arrayItems(value, maximum).map((item) =>
    allowed ? enumeration(item, allowed) : operationalText(item, 256),
  );
  if (new Set(result).size !== result.length) invalid();
  return result.sort();
}

/** @param {unknown} value */
function projectCurrentUser(value) {
  const source = record(value);
  return {
    id: netlifyOpaqueId(requiredData(source, "id")),
    email: safeExactString(
      requiredData(source, "email"),
      /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/u,
      254,
    ),
  };
}

/** @param {unknown} value */
function projectAccounts(value) {
  return arrayItems(value, 100)
    .map((item) => {
      const source = record(item);
      return {
        id: netlifyOpaqueId(requiredData(source, "id")),
        slug: safeExactString(
          requiredData(source, "slug"),
          /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/u,
          63,
        ),
        name: safeExactString(
          requiredData(source, "name"),
          /^[A-Za-z0-9][A-Za-z0-9 _.:+-]{0,126}[A-Za-z0-9]$/u,
          128,
        ),
      };
    })
    .sort((left, right) => left.id.localeCompare(right.id));
}

/** @param {unknown} value */
function projectPublishedDeploy(value) {
  const source = record(value);
  const stateValue = ownData(source, "state");
  return {
    id: netlifyDeployId(requiredData(source, "id")),
    state:
      stateValue === MISSING || stateValue === null
        ? null
        : enumeration(stateValue, NETLIFY_DEPLOY_STATES),
    publishedAt: optionalTimestamp(source, "published_at"),
  };
}

/** @param {unknown} value */
function projectSite(value) {
  const source = record(value);
  const accountId = ownData(source, "account_id");
  const stateValue = ownData(source, "state");
  const published = ownData(source, "published_deploy");
  const origin = preferredHttpsOrigin(source, "ssl_url", "url");
  return {
    id: siteId(requiredData(source, "id")),
    name: safeExactString(requiredData(source, "name"), /^[a-z0-9][a-z0-9-]{1,62}$/u, 63),
    accountId: accountId === MISSING || accountId === null ? null : netlifyOpaqueId(accountId),
    accountSlug: safeExactString(
      requiredData(source, "account_slug"),
      /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/u,
      63,
    ),
    state:
      stateValue === MISSING || stateValue === null
        ? null
        : safeExactString(stateValue, /^[a-z][a-z0-9_-]{0,31}$/u, 32),
    origin: origin ?? invalid(),
    functionsRegion: exactString(
      requiredData(source, "functions_region"),
      /^[a-z]{2}-[a-z]+-[0-9]$/u,
      32,
    ),
    publishedDeploy:
      published === MISSING || published === null ? null : projectPublishedDeploy(published),
  };
}

/** @param {unknown} value */
function projectEnvironmentVariables(value) {
  const projected = arrayItems(value, 256).map((item) => {
    const source = record(item);
    const contexts = arrayItems(requiredData(source, "values"), 32).map((entry) => {
      const contextSource = record(entry);
      return enumeration(requiredData(contextSource, "context"), NETLIFY_CONTEXTS);
    });
    if (new Set(contexts).size !== contexts.length) invalid();
    return {
      key: exactString(requiredData(source, "key"), /^[A-Z][A-Z0-9_]{0,127}$/u, 128),
      secret: boolean(requiredData(source, "is_secret")),
      scopes: stringArray(requiredData(source, "scopes"), NETLIFY_ENVIRONMENT_SCOPES, 8),
      contexts: contexts.sort(),
    };
  });
  const keys = projected.map(({ key }) => key);
  if (new Set(keys).size !== keys.length) invalid();
  return projected.sort((left, right) => left.key.localeCompare(right.key));
}

/**
 * Project the exact provider environment contract used by the guarded launcher. The caller-owned
 * public-value contract is part of the projection input so an unexpected provider key is rejected
 * before its value is read. Secret values are never read. Returned public values come from the
 * checked caller contract only after exact comparison, never from the provider object.
 * @param {unknown} value
 */
function projectEnvironmentContract(value) {
  const envelope = record(value);
  const providerVariables = requiredData(envelope, "providerVariables");
  const publicContract = record(requiredData(envelope, "expectedPublicValues"));
  if (Object.getOwnPropertySymbols(publicContract).length !== 0) invalid();

  const publicKeys = Object.keys(publicContract);
  const expectedPublicValues = new Map(
    publicKeys.map((key) => [
      exactString(key, /^[A-Z][A-Z0-9_]{0,127}$/u, 128),
      operationalText(requiredData(publicContract, key), 512),
    ]),
  );
  if (expectedPublicValues.size !== publicKeys.length) invalid();

  const projected = arrayItems(providerVariables, 256).map((item) => {
    const source = record(item);
    const key = exactString(requiredData(source, "key"), /^[A-Z][A-Z0-9_]{0,127}$/u, 128);
    const secret = boolean(requiredData(source, "is_secret"));
    const values = arrayItems(requiredData(source, "values"), 32).map((entry) => {
      const contextSource = record(entry);
      const context = enumeration(requiredData(contextSource, "context"), NETLIFY_CONTEXTS);
      if (secret) return { context };

      // An unexpected provider-declared public variable may contain arbitrary data. Reject it
      // without touching its value. Expected public values are compared exactly and the trusted
      // contract value is returned after the comparison succeeds.
      if (!expectedPublicValues.has(key)) invalid();
      const expected = expectedPublicValues.get(key);
      if (requiredData(contextSource, "value") !== expected) invalid();
      return { context, value: expected };
    });
    const contexts = values.map(({ context }) => context);
    if (new Set(contexts).size !== contexts.length) invalid();
    return {
      key,
      isSecret: secret,
      scopes: stringArray(requiredData(source, "scopes"), NETLIFY_ENVIRONMENT_SCOPES, 8),
      values: values.sort((left, right) => left.context.localeCompare(right.context)),
    };
  });
  const keys = projected.map(({ key }) => key);
  if (
    new Set(keys).size !== keys.length ||
    publicKeys.some((key) => !projected.some((item) => item.key === key && !item.isSecret))
  ) {
    invalid();
  }
  return projected.sort((left, right) => left.key.localeCompare(right.key));
}

/** @param {unknown} value */
function schedule(value) {
  const candidate = operationalText(value, 64);
  if (!/^(?:@(daily|hourly|monthly|weekly|yearly)|[0-9*/?, -]+)$/u.test(candidate)) invalid();
  return candidate;
}

/** @param {unknown} value */
function functionName(value) {
  return safeExactString(value, /^[_A-Za-z0-9][-_A-Za-z0-9]{0,127}$/u, 128);
}

/** @param {unknown} value */
function projectFunctionSchedules(value) {
  const projected = arrayItems(value, 128).map((item) => {
    const source = record(item);
    return {
      name: functionName(requiredData(source, "name")),
      cron: schedule(requiredData(source, "cron")),
    };
  });
  if (new Set(projected.map(({ name }) => name)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.name.localeCompare(right.name));
}

/** @param {unknown} value */
function projectRegionOverrides(value) {
  const projected = arrayItems(value, 128).map((item) => {
    const source = record(item);
    return {
      name: functionName(requiredData(source, "name")),
      region: exactString(requiredData(source, "region"), /^[a-z]{2}-[a-z]+-[0-9]$/u, 32),
    };
  });
  if (new Set(projected.map(({ name }) => name)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.name.localeCompare(right.name));
}

/** @param {unknown} value */
function functionRoutePath(value) {
  const route = operationalText(value, 1_024);
  if (
    !route.startsWith("/") ||
    route.includes("\\") ||
    route.includes("?") ||
    route.includes("#") ||
    route.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    invalid();
  }
  return route;
}

/** @param {unknown} value */
function functionRoutes(value) {
  const routes =
    typeof value === "string"
      ? [functionRoutePath(value)]
      : arrayItems(value, 64).map((item) => functionRoutePath(item));
  if (new Set(routes).size !== routes.length) invalid();
  return routes.sort();
}

/**
 * Project the compact Function registration shape returned by Netlify's live API. The public
 * OpenAPI document models a different wrapper, while the pinned CLI consumes `functions` and the
 * compact aliases below. An unobserved field therefore stops release evidence rather than being
 * reflected or silently trusted.
 * @param {unknown} value
 */
function projectProviderFunction(value) {
  const source = closedDataRecord(record(value), [
    "a",
    "account_id",
    "branch",
    "id",
    "n",
    "name",
    "oid",
    "path",
    "routes",
    "runtime",
  ]);
  const accountValue = aliasedData(source, ["a", "account_id"]);
  const idValue = aliasedData(source, ["id", "oid"]);
  const nameValue = aliasedData(source, ["n", "name"]);
  const branchValue = ownData(source, "branch");
  const runtimeValue = ownData(source, "runtime");
  const routesValue = aliasedData(source, ["routes", "path"]);
  if (nameValue === MISSING) invalid();
  return {
    accountId:
      accountValue === MISSING || accountValue === null ? null : netlifyOpaqueId(accountValue),
    id: idValue === MISSING || idValue === null ? null : netlifyOpaqueId(idValue),
    name: functionName(nameValue),
    branch:
      branchValue === MISSING || branchValue === null
        ? null
        : safeExactString(branchValue, /^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$/u, 255),
    runtime:
      runtimeValue === MISSING || runtimeValue === null
        ? null
        : safeExactString(runtimeValue, /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u, 64),
    routes: routesValue === MISSING || routesValue === null ? [] : functionRoutes(routesValue),
  };
}

/** @param {unknown} value */
function projectProviderFunctions(value) {
  const projected = arrayItems(value, 256).map((item) => projectProviderFunction(item));
  if (new Set(projected.map(({ name }) => name)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.name.localeCompare(right.name));
}

/** @param {unknown} value */
function projectDeploy(value) {
  const source = record(value);
  const availableFunctions = ownData(source, "available_functions");
  const contextValue = ownData(source, "context");
  const commit = ownData(source, "commit_ref");
  const functionSchedules = ownData(source, "function_schedules");
  const region = ownData(source, "functions_region");
  const regionOverrides = ownData(source, "functions_region_overrides");
  const titleValue = ownData(source, "title");
  return {
    id: netlifyDeployId(requiredData(source, "id")),
    siteId: siteId(requiredData(source, "site_id")),
    state: enumeration(requiredData(source, "state"), NETLIFY_DEPLOY_STATES),
    context:
      contextValue === MISSING || contextValue === null
        ? null
        : enumeration(contextValue, NETLIFY_CONTEXTS),
    title: titleValue === MISSING || titleValue === null ? null : operationalText(titleValue, 256),
    commitRef: commit === MISSING || commit === null ? null : sha(commit),
    createdAt: optionalTimestamp(source, "created_at"),
    updatedAt: optionalTimestamp(source, "updated_at"),
    publishedAt: optionalTimestamp(source, "published_at"),
    productionOrigin: preferredHttpsOrigin(source, "ssl_url", "url"),
    deployOrigin: preferredHttpsOrigin(source, "deploy_ssl_url", "deploy_url"),
    // Netlify's site record reports the checked AWS region (`us-east-2`), while deploy-list
    // records for that same Ohio site use the provider's exact internal code (`cmh`). Preserve
    // either observed representation here without translating one into the other.
    functionsRegion:
      region === MISSING || region === null
        ? null
        : exactString(region, /^(?:cmh|[a-z]{2}-[a-z]+-[0-9])$/u, 32),
    functionRegionOverrides:
      regionOverrides === MISSING || regionOverrides === null
        ? []
        : projectRegionOverrides(regionOverrides),
    functionSchedules:
      functionSchedules === MISSING || functionSchedules === null
        ? []
        : projectFunctionSchedules(functionSchedules),
    functionSchedulesObserved: functionSchedules !== MISSING && functionSchedules !== null,
    availableFunctions:
      availableFunctions === MISSING || availableFunctions === null
        ? []
        : projectProviderFunctions(availableFunctions),
    availableFunctionsObserved: availableFunctions !== MISSING && availableFunctions !== null,
  };
}

/** @param {unknown} value */
function projectDeploys(value) {
  const projected = arrayItems(value, 1_000).map((item) => projectDeploy(item));
  if (new Set(projected.map(({ id }) => id)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.id.localeCompare(right.id));
}

/** @param {unknown} value */
function projectCliDeployResult(value) {
  const source = record(value);
  const productionOrigin = ownData(source, "url");
  return {
    siteId: siteId(requiredData(source, "site_id")),
    deployId: netlifyDeployId(requiredData(source, "deploy_id")),
    productionOrigin: productionOrigin === MISSING ? null : httpsOrigin(productionOrigin),
    deployOrigin: httpsOrigin(requiredData(source, "deploy_url")),
  };
}

/** @param {unknown} value */
function projectFunctions(value) {
  const projected = arrayItems(value, 256).map((item) => {
    const source = record(item);
    const id = ownData(source, "id");
    const digest = ownData(source, "sha");
    const region = ownData(source, "region");
    return {
      id: id === MISSING || id === null ? null : netlifyOpaqueId(id),
      name: functionName(requiredData(source, "name")),
      sha: digest === MISSING || digest === null ? null : sha(digest),
      region:
        region === MISSING || region === null
          ? null
          : exactString(region, /^[a-z]{2}-[a-z]+-[0-9]$/u, 32),
    };
  });
  if (new Set(projected.map(({ name }) => name)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.name.localeCompare(right.name));
}

/**
 * Project the direct deploy Edge inventory endpoint. The caller must provide the literal HTTP
 * status and parsed response body; only an explicit HTTP 200 with either the provider's exact
 * empty-array response or its exact empty `edge_functions` wrapper is accepted. Missing/error
 * responses can therefore never collapse into an apparently empty inventory.
 * @param {unknown} value
 */
function projectEdgeFunctions(value) {
  const source = closedDataRecord(record(value), ["body", "status"]);
  if (integer(requiredData(source, "status"), 100, 599) !== 200) invalid();
  const rawBody = requiredData(source, "body");
  const edgeFunctions = Array.isArray(rawBody)
    ? arrayItems(rawBody, 256)
    : arrayItems(
        requiredData(closedDataRecord(record(rawBody), ["edge_functions"]), "edge_functions"),
        256,
      );
  if (edgeFunctions.length !== 0) invalid();
  return { status: 200, edgeFunctions: [] };
}

/** @param {unknown} value */
function projectSiteFunctionSearch(value) {
  const source = closedDataRecord(record(value), ["functions"]);
  const functions = ownData(source, "functions");
  return { functions: functions === MISSING ? [] : projectProviderFunctions(functions) };
}

/** @param {unknown} value */
function siteFilePath(value) {
  const path = operationalText(value, 1_024);
  if (
    !path.startsWith("/") ||
    path.includes("\\") ||
    path.includes("?") ||
    path.includes("#") ||
    path.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    invalid();
  }
  return path;
}

/** @param {unknown} value */
function projectSiteFiles(value) {
  const projected = arrayItems(value, 100_000).map((item) => {
    const source = closedDataRecord(record(item), [
      "deploy_id",
      "id",
      "mime_type",
      "path",
      "sha",
      "site_id",
      "size",
    ]);
    const id = siteFilePath(requiredData(source, "id"));
    const path = siteFilePath(requiredData(source, "path"));
    const mimeTypeValue = requiredData(source, "mime_type");
    if (id !== path) invalid();
    return {
      deployId: netlifyDeployId(requiredData(source, "deploy_id")),
      id,
      path,
      sha: sha(requiredData(source, "sha")),
      siteId: siteId(requiredData(source, "site_id")),
      mimeType:
        mimeTypeValue === null
          ? null
          : safeExactString(
              mimeTypeValue,
              /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*$/u,
              128,
            ),
      size: integer(requiredData(source, "size"), 0, Number.MAX_SAFE_INTEGER),
    };
  });
  if (
    new Set(projected.map(({ path }) => path)).size !== projected.length ||
    new Set(projected.map(({ id }) => id)).size !== projected.length ||
    new Set(projected.map(({ deployId }) => deployId)).size > 1 ||
    new Set(projected.map(({ siteId: projectedSiteId }) => projectedSiteId)).size > 1
  ) {
    invalid();
  }
  return projected.sort((left, right) => left.path.localeCompare(right.path));
}

/** @param {unknown} value */
function httpsArtifactUrl(value) {
  const url = operationalText(value, 2_048);
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    invalid();
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    parsed.pathname !== "/404.html" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    invalid();
  }
  return parsed.href;
}

/**
 * Project a caller-created, body-free envelope after a bounded HTTP read. The response body is
 * never accepted by this boundary; only its byte count and digest may cross into release evidence.
 * @param {unknown} value
 */
function projectPublicHttpArtifact(value) {
  const source = closedDataRecord(record(value), [
    "bytes",
    "contentType",
    "redirected",
    "sha256",
    "status",
    "url",
  ]);
  const contentType = ownData(source, "contentType");
  return {
    url: httpsArtifactUrl(requiredData(source, "url")),
    status: integer(requiredData(source, "status"), 100, 599),
    redirected: boolean(requiredData(source, "redirected")),
    contentType:
      contentType === MISSING || contentType === null
        ? null
        : safeExactString(
            contentType,
            /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+;= \-/]{0,126}[A-Za-z0-9"]$/u,
            128,
          ),
    bytes: integer(requiredData(source, "bytes"), 0, 4_096),
    sha256: exactString(requiredData(source, "sha256"), /^[0-9a-f]{64}$/u, 64),
  };
}

const LIVE_PROXY_HEADER_NAMES = Object.freeze([
  "cache-control",
  "content-security-policy",
  "permissions-policy",
  "referrer-policy",
  "strict-transport-security",
  "x-content-type-options",
  "x-frame-options",
  "x-robots-tag",
]);

/** @param {unknown} value */
function liveProxyUrl(value) {
  const url = operationalText(value, 2_048);
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    invalid();
  }
  const stable = "agng-preview-member.netlify.app";
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    (parsed.hostname !== stable &&
      !/^[0-9a-f]{24}--agng-preview-member\.netlify\.app$/u.test(parsed.hostname)) ||
    !parsed.pathname.startsWith("/") ||
    parsed.pathname.includes("\\") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    invalid();
  }
  return parsed.href;
}

/**
 * Project a caller-created, bounded public response envelope. The wrapper copies only the eight
 * allowlisted security headers, so arbitrary provider/CDN headers never cross this boundary.
 * @param {unknown} value
 */
function projectLiveProxyHttp(value) {
  const source = closedDataRecord(record(value), [
    "bytes",
    "contentType",
    "headers",
    "redirected",
    "sha256",
    "status",
    "url",
  ]);
  const headersSource = closedDataRecord(
    record(requiredData(source, "headers")),
    LIVE_PROXY_HEADER_NAMES,
  );
  const headers = Object.fromEntries(
    LIVE_PROXY_HEADER_NAMES.map((name) => [
      name,
      operationalText(requiredData(headersSource, name), 1_024),
    ]),
  );
  const contentType = ownData(source, "contentType");
  return {
    url: liveProxyUrl(requiredData(source, "url")),
    status: integer(requiredData(source, "status"), 100, 599),
    redirected: boolean(requiredData(source, "redirected")),
    contentType:
      contentType === MISSING || contentType === null
        ? null
        : safeExactString(
            contentType,
            /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+;= \-/]{0,126}[A-Za-z0-9"]$/u,
            128,
          ),
    bytes: integer(requiredData(source, "bytes"), 0, 16 * 1_024),
    sha256: exactString(requiredData(source, "sha256"), /^[0-9a-f]{64}$/u, 64),
    headers,
  };
}

/** @param {unknown} value */
function projectIdentityProviders(value) {
  if (value === MISSING || value === null) {
    return Object.fromEntries(NETLIFY_IDENTITY_PROVIDERS.map((provider) => [provider, false]));
  }
  const source = closedDataRecord(record(value), NETLIFY_IDENTITY_PROVIDERS);
  return Object.fromEntries(
    NETLIFY_IDENTITY_PROVIDERS.map((provider) => {
      const enabled = ownData(source, provider);
      return [provider, enabled === MISSING ? false : boolean(enabled)];
    }),
  );
}

/**
 * Project a caller-created envelope for the public `/.netlify/identity/settings` response. A 404
 * is classified without accepting or reading a body. Only the documented public settings needed
 * to prove invitation-only registration are accepted for a 200 response.
 * @param {unknown} value
 */
function projectIdentitySettings(value) {
  const source = closedDataRecord(record(value), ["body", "status"]);
  const status = integer(requiredData(source, "status"), 100, 599);
  const bodyValue = ownData(source, "body");
  if (status === 404) {
    if (bodyValue !== MISSING) invalid();
    return { availability: "unavailable", status, settings: null };
  }
  if (status !== 200 || bodyValue === MISSING) invalid();
  const body = closedDataRecord(record(bodyValue), ["autoconfirm", "disable_signup", "external"]);
  const external = ownData(body, "external");
  return {
    availability: "available",
    status,
    settings: {
      autoconfirm: boolean(requiredData(body, "autoconfirm")),
      disableSignup: boolean(requiredData(body, "disable_signup")),
      providers: projectIdentityProviders(external),
    },
  };
}

/** @param {unknown} value @param {boolean} excluded */
function projectRoute(value, excluded = false) {
  const source = record(value);
  const expressionValue = ownData(source, "expression");
  const literalValue = ownData(source, "literal");
  const methodsValue = ownData(source, "methods");
  const preferStaticValue = ownData(source, "prefer_static");
  return {
    pattern: operationalText(requiredData(source, "pattern"), 512),
    literal:
      literalValue === MISSING || literalValue === null ? null : operationalText(literalValue, 512),
    expression:
      expressionValue === MISSING || expressionValue === null
        ? null
        : operationalText(expressionValue, 1_024),
    ...(excluded
      ? {}
      : {
          methods:
            methodsValue === MISSING || methodsValue === null
              ? []
              : stringArray(methodsValue, HTTP_METHODS, HTTP_METHODS.size),
          preferStatic:
            preferStaticValue === MISSING || preferStaticValue === null
              ? false
              : boolean(preferStaticValue),
        }),
  };
}

/** @param {unknown} value */
function projectTrafficRule(value) {
  if (value === null) return null;
  const source = record(value);
  const action = record(requiredData(source, "action"));
  if (requiredData(action, "type") !== "rate_limit") invalid();
  const config = record(requiredData(action, "config"));
  const rateLimitValue = aliasedData(config, ["rateLimitConfig", "rate_limit_config"]);
  if (rateLimitValue === MISSING) invalid();
  const rateLimit = record(rateLimitValue);
  const windowLimit = aliasedData(rateLimit, ["windowLimit", "window_limit"]);
  const windowSize = aliasedData(rateLimit, ["windowSize", "window_size"]);
  if (windowLimit === MISSING || windowSize === MISSING) invalid();
  const aggregate = record(requiredData(config, "aggregate"));
  const aggregateKeys = arrayItems(requiredData(aggregate, "keys"), 8).map((item) => {
    const key = record(item);
    return enumeration(requiredData(key, "type"), new Set(["domain", "ip"]));
  });
  if (new Set(aggregateKeys).size !== aggregateKeys.length) invalid();
  return {
    type: "rate_limit",
    algorithm: enumeration(requiredData(rateLimit, "algorithm"), new Set(["sliding_window"])),
    windowLimit: integer(windowLimit, 1, 1_000_000),
    windowSize: integer(windowSize, 1, 86_400),
    aggregateKeys: aggregateKeys.sort(),
  };
}

/** @param {unknown} value */
function projectManifestFunction(value) {
  const source = record(value);
  const eventSubscriptions = aliasedData(source, ["eventSubscriptions", "event_subscriptions"]);
  const excludedRoutes = aliasedData(source, ["excludedRoutes", "excluded_routes"]);
  const runtimeApiVersion = aliasedData(source, ["runtimeAPIVersion", "runtime_api_version"]);
  const trafficRules = aliasedData(source, ["trafficRules", "traffic_rules"]);
  const scheduleValue = ownData(source, "schedule");
  const routesValue = ownData(source, "routes");
  return {
    name: functionName(requiredData(source, "name")),
    runtimeApiVersion:
      runtimeApiVersion === MISSING || runtimeApiVersion === null
        ? null
        : integer(runtimeApiVersion, 1, 32),
    schedule: scheduleValue === MISSING || scheduleValue === null ? null : schedule(scheduleValue),
    eventSubscriptions:
      eventSubscriptions === MISSING || eventSubscriptions === null
        ? []
        : stringArray(eventSubscriptions, new Set(["identity_signup", "identity_validate"]), 16),
    routes:
      routesValue === MISSING || routesValue === null
        ? []
        : arrayItems(routesValue, 64).map((route) => projectRoute(route)),
    excludedRoutes:
      excludedRoutes === MISSING || excludedRoutes === null
        ? []
        : arrayItems(excludedRoutes, 64).map((route) => projectRoute(route, true)),
    trafficRule:
      trafficRules === MISSING || trafficRules === null ? null : projectTrafficRule(trafficRules),
  };
}

/** @param {unknown} value */
function projectFunctionManifest(value) {
  const source = record(value);
  const projected = arrayItems(requiredData(source, "functions"), 256).map((item) =>
    projectManifestFunction(item),
  );
  if (new Set(projected.map(({ name }) => name)).size !== projected.length) invalid();
  return { functions: projected.sort((left, right) => left.name.localeCompare(right.name)) };
}

/** @param {unknown} value */
function projectSupabaseProject(value) {
  const source = record(value);
  const projectId = aliasedData(source, ["id", "ref"]);
  if (projectId === MISSING) invalid();
  const createdAt = ownData(source, "created_at");
  const databaseValue = ownData(source, "database");
  let databaseVersion = null;
  if (databaseValue !== MISSING && databaseValue !== null) {
    const database = record(databaseValue);
    const version = ownData(database, "version");
    databaseVersion =
      version === MISSING || version === null
        ? null
        : exactString(version, /^[0-9]+(?:\.[0-9]+){0,3}$/u, 32);
  }
  return {
    projectRef: exactString(projectId, /^[a-z0-9]{20}$/u, 20),
    name: safeExactString(
      requiredData(source, "name"),
      /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,126}[A-Za-z0-9]$/u,
      128,
    ),
    region: exactString(requiredData(source, "region"), /^[a-z]{2}-[a-z]+-[0-9]$/u, 32),
    state: enumeration(requiredData(source, "status"), SUPABASE_PROJECT_STATES),
    createdAt: createdAt === MISSING || createdAt === null ? null : timestamp(createdAt),
    databaseVersion,
  };
}

/** @param {unknown} value */
function projectMigrationLedger(value) {
  const projected = arrayItems(value, 1_000).map((item) => {
    const source = record(item);
    const appliedAt = ownData(source, "applied_at");
    return {
      version: exactString(requiredData(source, "version"), /^[0-9]{1,20}$/u, 20),
      filename: safeExactString(
        requiredData(source, "filename"),
        /^[0-9]{4}_[a-z0-9_]+\.sql$/u,
        192,
      ),
      sha256: exactString(requiredData(source, "sha256"), /^[0-9a-f]{64}$/u, 64),
      appliedAt: appliedAt === MISSING || appliedAt === null ? null : timestamp(appliedAt),
    };
  });
  if (new Set(projected.map(({ version }) => version)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.version.localeCompare(right.version));
}

/** @param {unknown} value */
function postgresRole(value) {
  return safeExactString(value, /^[a-z][a-z0-9_]{2,62}$/u, 63);
}

/** @param {unknown} value */
function projectRuntimeRoles(value) {
  const projected = arrayItems(value, 64).map((item) => {
    const source = record(item);
    return {
      loginRole: postgresRole(requiredData(source, "login_role")),
      runtimeRole: postgresRole(requiredData(source, "runtime_role")),
      canLogin: boolean(requiredData(source, "can_login")),
      superuser: boolean(requiredData(source, "is_superuser")),
      createRole: boolean(requiredData(source, "can_create_role")),
      createDatabase: boolean(requiredData(source, "can_create_database")),
      replication: boolean(requiredData(source, "can_replicate")),
      bypassRls: boolean(requiredData(source, "bypass_rls")),
      assumableRoleCount: integer(requiredData(source, "assumable_role_count"), 0, 64),
    };
  });
  if (new Set(projected.map(({ loginRole }) => loginRole)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.loginRole.localeCompare(right.loginRole));
}

/** @param {unknown} value */
function projectAdvisors(value) {
  const counts = { ERROR: 0, INFO: 0, WARN: 0 };
  for (const item of arrayItems(value, 10_000)) {
    const source = record(item);
    const level = enumeration(requiredData(source, "level"), ADVISOR_LEVELS);
    counts[level] += 1;
  }
  return { total: counts.ERROR + counts.INFO + counts.WARN, counts };
}

/** @param {unknown} value */
function projectStorageBuckets(value) {
  const projected = arrayItems(value, 256).map((item) => {
    const source = record(item);
    return {
      id: safeExactString(requiredData(source, "id"), /^[a-z0-9][a-z0-9_-]{1,126}$/u, 127),
      name: safeExactString(requiredData(source, "name"), /^[a-z0-9][a-z0-9_-]{1,126}$/u, 127),
      public: boolean(requiredData(source, "public")),
      createdAt: optionalTimestamp(source, "created_at"),
      updatedAt: optionalTimestamp(source, "updated_at"),
    };
  });
  if (new Set(projected.map(({ id }) => id)).size !== projected.length) invalid();
  return projected.sort((left, right) => left.id.localeCompare(right.id));
}

const PROJECTORS = Object.freeze({
  "netlify-current-user": projectCurrentUser,
  "netlify-accounts": projectAccounts,
  "netlify-site": projectSite,
  "netlify-environment-variables": projectEnvironmentVariables,
  "netlify-environment-contract": projectEnvironmentContract,
  "netlify-deploy": projectDeploy,
  "netlify-deploys": projectDeploys,
  "netlify-cli-deploy-result": projectCliDeployResult,
  "netlify-functions": projectFunctions,
  "netlify-edge-functions": projectEdgeFunctions,
  "netlify-site-function-search": projectSiteFunctionSearch,
  "netlify-site-files": projectSiteFiles,
  "netlify-public-http-artifact": projectPublicHttpArtifact,
  "netlify-live-proxy-http": projectLiveProxyHttp,
  "netlify-identity-settings": projectIdentitySettings,
  "netlify-function-manifest": projectFunctionManifest,
  "supabase-project": projectSupabaseProject,
  "supabase-migration-ledger": projectMigrationLedger,
  "supabase-runtime-roles": projectRuntimeRoles,
  "supabase-advisors": projectAdvisors,
  "supabase-storage-buckets": projectStorageBuckets,
});

/** @param {unknown} value */
function deepFreeze(value) {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

/** @param {unknown} kind */
function projectorFor(kind) {
  if (typeof kind !== "string" || !Object.hasOwn(PROJECTORS, kind)) {
    throw new ProviderReadbackError("provider-response-kind-unsupported");
  }
  return PROJECTORS[kind];
}

/**
 * Project one provider response through the closed schema catalog.
 * @param {unknown} kind
 * @param {unknown} providerResponse
 */
export function projectProviderReadback(kind, providerResponse) {
  const projector = projectorFor(kind);
  try {
    return deepFreeze(projector(providerResponse));
  } catch {
    throw new ProviderReadbackError(`provider-response-${kind}-invalid`);
  }
}

/**
 * Produce the only JSON form suitable for logs, chat summaries, or durable release evidence.
 * @param {unknown} kind
 * @param {unknown} providerResponse
 */
export function serializeProviderReadback(kind, providerResponse) {
  return `${JSON.stringify(projectProviderReadback(kind, providerResponse))}\n`;
}

/** @param {unknown} error */
function safeProviderStatus(error) {
  if (typeof error !== "object" || error === null || Array.isArray(error)) return "unknown";
  try {
    for (const key of ["status", "statusCode"]) {
      const descriptor = Object.getOwnPropertyDescriptor(error, key);
      if (descriptor && "value" in descriptor) {
        const value = descriptor.value;
        if (Number.isSafeInteger(value) && value >= 100 && value <= 599) return String(value);
      }
    }
  } catch {
    return "unknown";
  }
  return "unknown";
}

/**
 * Run a read operation and release only its projection. Provider failures are replaced with a
 * stable status-only error and never become an Error `cause`.
 * @param {unknown} kind
 * @param {unknown} operation
 */
export async function readProjectedProviderResponse(kind, operation) {
  projectorFor(kind);
  if (typeof operation !== "function") {
    throw new ProviderReadbackError("provider-read-operation-invalid");
  }
  let response;
  try {
    response = await operation();
  } catch (error) {
    throw new ProviderReadbackError(`provider-read-${kind}-failed-${safeProviderStatus(error)}`);
  }
  return projectProviderReadback(kind, response);
}
