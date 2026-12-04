import { describe, expect, it, vi } from "vitest";

import {
  PROVIDER_READBACK_KINDS,
  ProviderReadbackError,
  projectProviderReadback,
  readProjectedProviderResponse,
  serializeProviderReadback,
} from "../scripts/provider-response-projector.mjs";

const CANARIES = [
  "TEST_ONLY_PROVIDER_CREDENTIAL_CANARY",
  "TEST_ONLY_AUTHORIZATION_HEADER_CANARY",
  "TEST_ONLY_SKEW_TOKEN_CANARY",
  "TEST_ONLY_DATABASE_PASSWORD_CANARY",
] as const;

function hostileExtras() {
  return {
    token: CANARIES[0],
    authorization: `Bearer ${CANARIES[1]}`,
    skew_protection_token: CANARIES[2],
    database_url: `postgresql://fixture:${CANARIES[3]}@database.invalid:5432/postgres`,
    headers: { authorization: `Bearer ${CANARIES[1]}` },
    body: { credential: CANARIES[0] },
  };
}

function expectCanariesAbsent(value: unknown) {
  const serialized = typeof value === "string" ? value : JSON.stringify(value);
  for (const canary of CANARIES) expect(serialized).not.toContain(canary);
}

const SITE_ID = "742a0fab-3c8f-4df7-af56-bea812128f1b";
const OTHER_SITE_ID = "742a0fab-3c8f-4df7-af56-bea812128f1c";
const DEPLOY_ID = "6a5cf7bd883fcb0a7f3652ba";
const USER_ID = "000000000000000000000000";
const PRODUCTION_ORIGIN = "https://agng-preview-member.netlify.app";

describe("allowlisted provider response projector", () => {
  it("exposes a closed catalog and rejects unknown kinds without reflecting attacker text", () => {
    expect(PROVIDER_READBACK_KINDS).toEqual([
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
    expect(() => projectProviderReadback(CANARIES[0], hostileExtras())).toThrow(
      "provider-response-kind-unsupported",
    );
    try {
      projectProviderReadback(CANARIES[0], hostileExtras());
    } catch (error) {
      expect(error).toBeInstanceOf(ProviderReadbackError);
      expectCanariesAbsent(error instanceof Error ? `${error.name}:${error.message}` : error);
    }
  });

  it("accepts only explicit HTTP-200 empty Edge inventories", () => {
    expect(projectProviderReadback("netlify-edge-functions", { status: 200, body: [] })).toEqual({
      status: 200,
      edgeFunctions: [],
    });
    expect(
      projectProviderReadback("netlify-edge-functions", {
        status: 200,
        body: { edge_functions: [] },
      }),
    ).toEqual({ status: 200, edgeFunctions: [] });
    for (const candidate of [
      { status: 500, body: [] },
      { status: 200 },
      { status: 200, body: {} },
      { status: 200, body: { edge_functions: [{}] } },
      { status: 200, body: [{ function: "unexpected" }] },
    ]) {
      expect(() => projectProviderReadback("netlify-edge-functions", candidate)).toThrow(
        "provider-response-netlify-edge-functions-invalid",
      );
    }
  });

  it("projects Netlify identity, account, site, deploy, and Function metadata without extras", () => {
    const outputs = [
      projectProviderReadback("netlify-current-user", {
        id: USER_ID,
        email: "operator@example.test",
        ...hostileExtras(),
      }),
      projectProviderReadback("netlify-accounts", [
        {
          id: "6a45abe82c5f7d196e5ab349",
          slug: "de0la0cruz",
          name: "Antigod_:_notgod",
          ...hostileExtras(),
        },
      ]),
      projectProviderReadback("netlify-site", {
        id: SITE_ID,
        name: "agng-preview-member",
        account_id: "6a45abe82c5f7d196e5ab349",
        account_slug: "de0la0cruz",
        state: "current",
        ssl_url: "https://agng-preview-member.netlify.app",
        functions_region: "us-east-2",
        published_deploy: {
          id: DEPLOY_ID,
          state: "ready",
          published_at: "2026-07-19T15:33:47Z",
          ...hostileExtras(),
        },
        ...hostileExtras(),
      }),
      projectProviderReadback("netlify-deploy", {
        id: DEPLOY_ID,
        site_id: SITE_ID,
        state: "ready",
        context: "production",
        title: "AGNG safe-baseline-v1 release baseline member attempt-1",
        commit_ref: "a".repeat(40),
        created_at: "2026-07-19T15:30:00Z",
        updated_at: "2026-07-19T15:33:47Z",
        published_at: "2026-07-19T15:33:47Z",
        url: "http://agng-preview-member.netlify.app",
        ssl_url: "https://agng-preview-member.netlify.app",
        deploy_url: `http://${DEPLOY_ID}--agng-preview-member.netlify.app`,
        deploy_ssl_url: `https://${DEPLOY_ID}--agng-preview-member.netlify.app`,
        functions_region: "us-east-2",
        functions_region_overrides: [{ name: "member-gateway", region: "us-east-2" }],
        function_schedules: [{ name: "retention-cleanup", cron: "@daily" }],
        available_functions: [
          {
            a: "6a45abe82c5f7d196e5ab349",
            oid: "b".repeat(40),
            n: "member-gateway",
            branch: "main",
            runtime: "js",
            path: "/.netlify/functions/member-gateway",
          },
        ],
        ...hostileExtras(),
      }),
      projectProviderReadback("netlify-functions", [
        {
          id: "b".repeat(40),
          name: "member-gateway",
          sha: "c".repeat(64),
          region: "us-east-2",
          ...hostileExtras(),
        },
      ]),
      projectProviderReadback("netlify-function-manifest", {
        functions: [
          {
            name: "member-gateway",
            runtimeAPIVersion: 2,
            routes: [
              {
                pattern: "/api/v1/*",
                expression: "^\\/api\\/v1(?:\\/(.*))\\/?$",
                methods: [],
              },
            ],
            trafficRules: {
              action: {
                type: "rate_limit",
                config: {
                  rateLimitConfig: {
                    algorithm: "sliding_window",
                    windowLimit: 120,
                    windowSize: 60,
                  },
                  aggregate: { keys: [{ type: "ip" }, { type: "domain" }] },
                },
              },
            },
            ...hostileExtras(),
          },
        ],
        ...hostileExtras(),
      }),
    ];
    expect(outputs[2]).toMatchObject({
      id: SITE_ID,
      publishedDeploy: { id: DEPLOY_ID, state: "ready" },
    });
    expect(outputs[3]).toMatchObject({
      id: DEPLOY_ID,
      title: "AGNG safe-baseline-v1 release baseline member attempt-1",
      functionSchedules: [{ cron: "@daily", name: "retention-cleanup" }],
      functionSchedulesObserved: true,
      availableFunctions: [{ name: "member-gateway" }],
      availableFunctionsObserved: true,
    });
    expect(outputs[5]).toMatchObject({
      functions: [
        {
          name: "member-gateway",
          trafficRule: {
            aggregateKeys: ["domain", "ip"],
            windowLimit: 120,
          },
        },
      ],
    });
    for (const output of outputs) {
      expect(Object.isFrozen(output)).toBe(true);
      expectCanariesAbsent(output);
    }
  });

  it("projects the observed Function-search wrapper and current-publish file metadata", () => {
    const functionSearch = projectProviderReadback("netlify-site-function-search", {
      functions: [
        {
          a: "6a45abe82c5f7d196e5ab349",
          oid: "b".repeat(40),
          n: "member-gateway",
          branch: "main",
          runtime: "js",
          routes: ["/.netlify/functions/member-gateway", "/internal/v1/member/*"],
        },
      ],
    });
    expect(functionSearch).toEqual({
      functions: [
        {
          accountId: "6a45abe82c5f7d196e5ab349",
          id: "b".repeat(40),
          name: "member-gateway",
          branch: "main",
          runtime: "js",
          routes: ["/.netlify/functions/member-gateway", "/internal/v1/member/*"],
        },
      ],
    });

    const files = projectProviderReadback("netlify-site-files", [
      {
        deploy_id: DEPLOY_ID,
        id: "/404.html",
        path: "/404.html",
        sha: "e".repeat(40),
        site_id: SITE_ID,
        mime_type: "text/html",
        size: 214,
      },
    ]);
    expect(files).toEqual([
      {
        deployId: DEPLOY_ID,
        id: "/404.html",
        path: "/404.html",
        sha: "e".repeat(40),
        siteId: SITE_ID,
        mimeType: "text/html",
        size: 214,
      },
    ]);
    expect(Object.isFrozen(functionSearch)).toBe(true);
    expect(Object.isFrozen(files)).toBe(true);
  });

  it("requires exact site-file relationships and rejects provider drift", () => {
    const file = {
      deploy_id: DEPLOY_ID,
      id: "/404.html",
      mime_type: "text/html",
      path: "/404.html",
      sha: "e".repeat(40),
      site_id: SITE_ID,
      size: 214,
    };
    for (const candidate of [
      [{ ...file, deploy_id: undefined }],
      [{ ...file, site_id: undefined }],
      [Object.fromEntries(Object.entries(file).filter(([key]) => key !== "deploy_id"))],
      [Object.fromEntries(Object.entries(file).filter(([key]) => key !== "id"))],
      [Object.fromEntries(Object.entries(file).filter(([key]) => key !== "mime_type"))],
      [Object.fromEntries(Object.entries(file).filter(([key]) => key !== "site_id"))],
      [{ ...file, id: "/index.html" }],
      [{ ...file, id: "d".repeat(40) }],
      [file, { ...file }],
      [{ ...file, relationship: SITE_ID }],
      [file, { ...file, id: "/index.html", path: "/index.html", deploy_id: "f".repeat(24) }],
      [file, { ...file, id: "/index.html", path: "/index.html", site_id: OTHER_SITE_ID }],
    ]) {
      expect(() => projectProviderReadback("netlify-site-files", candidate)).toThrow(
        "provider-response-netlify-site-files-invalid",
      );
    }
  });

  it("accepts the provider's exact empty Function-search object without widening the shape", () => {
    expect(projectProviderReadback("netlify-site-function-search", {})).toEqual({ functions: [] });
    expect(() =>
      projectProviderReadback("netlify-site-function-search", { unexpected: [] }),
    ).toThrow("provider-response-netlify-site-function-search-invalid");
  });

  it("projects only body-free bounded public HTTP artifact evidence", () => {
    expect(
      projectProviderReadback("netlify-public-http-artifact", {
        url: `${PRODUCTION_ORIGIN}/404.html`,
        status: 200,
        redirected: false,
        contentType: "text/html; charset=UTF-8",
        bytes: 214,
        sha256: "f".repeat(64),
      }),
    ).toEqual({
      url: `${PRODUCTION_ORIGIN}/404.html`,
      status: 200,
      redirected: false,
      contentType: "text/html; charset=UTF-8",
      bytes: 214,
      sha256: "f".repeat(64),
    });
    expect(() =>
      projectProviderReadback("netlify-public-http-artifact", {
        url: `${PRODUCTION_ORIGIN}/404.html?credential=not-allowed`,
        status: 200,
        redirected: false,
        contentType: "text/html",
        bytes: 214,
        sha256: "f".repeat(64),
      }),
    ).toThrow("provider-response-netlify-public-http-artifact-invalid");
  });

  it("classifies public Identity settings and a bodyless unavailable response", () => {
    expect(
      projectProviderReadback("netlify-identity-settings", {
        status: 200,
        body: {
          autoconfirm: false,
          disable_signup: true,
          external: { email: true, github: false },
        },
      }),
    ).toEqual({
      availability: "available",
      status: 200,
      settings: {
        autoconfirm: false,
        disableSignup: true,
        providers: {
          bitbucket: false,
          email: true,
          facebook: false,
          github: false,
          gitlab: false,
          google: false,
        },
      },
    });
    expect(projectProviderReadback("netlify-identity-settings", { status: 404 })).toEqual({
      availability: "unavailable",
      status: 404,
      settings: null,
    });
  });

  it.each([
    {
      kind: "netlify-site-function-search",
      makeResponse: (unknownGetter: () => never) => {
        const response = { functions: [] } as Record<string, unknown>;
        Object.defineProperty(response, "authorization", {
          enumerable: true,
          get: unknownGetter,
        });
        return response;
      },
    },
    {
      kind: "netlify-site-function-search",
      makeResponse: (unknownGetter: () => never) => {
        const entry = { n: "member-gateway" } as Record<string, unknown>;
        Object.defineProperty(entry, "private_key", {
          enumerable: true,
          get: unknownGetter,
        });
        return { functions: [entry] };
      },
    },
    {
      kind: "netlify-deploy",
      makeResponse: (unknownGetter: () => never) => {
        const entry = { n: "member-gateway" } as Record<string, unknown>;
        Object.defineProperty(entry, "access_token", {
          enumerable: true,
          get: unknownGetter,
        });
        return {
          id: DEPLOY_ID,
          site_id: SITE_ID,
          state: "ready",
          available_functions: [entry],
        };
      },
    },
    {
      kind: "netlify-site-files",
      makeResponse: (unknownGetter: () => never) => {
        const file = {
          deploy_id: DEPLOY_ID,
          id: "/404.html",
          mime_type: "text/html",
          path: "/404.html",
          sha: "e".repeat(40),
          site_id: SITE_ID,
          size: 214,
        } as Record<string, unknown>;
        Object.defineProperty(file, "token", {
          enumerable: true,
          get: unknownGetter,
        });
        return [file];
      },
    },
    {
      kind: "netlify-identity-settings",
      makeResponse: (unknownGetter: () => never) => {
        const body = {
          autoconfirm: false,
          disable_signup: true,
        } as Record<string, unknown>;
        Object.defineProperty(body, "password", {
          enumerable: true,
          get: unknownGetter,
        });
        return { status: 200, body };
      },
    },
  ])(
    "rejects $kind unknown secret-bearing fields without invoking them",
    ({ kind, makeResponse }) => {
      let unknownReads = 0;
      const response = makeResponse(() => {
        unknownReads += 1;
        throw new Error(CANARIES[0]);
      });
      expect(() => projectProviderReadback(kind, response)).toThrow(
        `provider-response-${kind}-invalid`,
      );
      expect(unknownReads).toBe(0);
    },
  );

  it("rejects an unavailable Identity body without reading it", () => {
    let bodyReads = 0;
    const response = { status: 404 } as { status: number; body?: unknown };
    Object.defineProperty(response, "body", {
      enumerable: true,
      get() {
        bodyReads += 1;
        throw new Error(CANARIES[0]);
      },
    });
    expect(() => projectProviderReadback("netlify-identity-settings", response)).toThrow(
      "provider-response-netlify-identity-settings-invalid",
    );
    expect(bodyReads).toBe(0);
  });

  it("never reads Netlify secret values, even when they are hostile accessors", () => {
    let secretValueReads = 0;
    const secretEntry = { context: "production" } as { context: string; value?: string };
    Object.defineProperty(secretEntry, "value", {
      enumerable: true,
      get() {
        secretValueReads += 1;
        throw new Error(CANARIES[0]);
      },
    });
    const projected = projectProviderReadback("netlify-environment-variables", [
      {
        key: "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
        is_secret: true,
        scopes: ["runtime", "functions", "builds"],
        values: [secretEntry],
        ...hostileExtras(),
      },
    ]);
    expect(projected).toEqual([
      {
        key: "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
        secret: true,
        scopes: ["builds", "functions", "runtime"],
        contexts: ["production"],
      },
    ]);
    expect(secretValueReads).toBe(0);
    expectCanariesAbsent(projected);
  });

  it("projects exact public environment values from the caller contract and never reads secrets", () => {
    let secretValueReads = 0;
    let unexpectedPublicValueReads = 0;
    const secretEntry = { context: "production" } as { context: string; value?: string };
    Object.defineProperty(secretEntry, "value", {
      enumerable: true,
      get() {
        secretValueReads += 1;
        throw new Error(CANARIES[0]);
      },
    });
    const unexpectedPublicEntry = { context: "production" } as {
      context: string;
      value?: string;
    };
    Object.defineProperty(unexpectedPublicEntry, "value", {
      enumerable: true,
      get() {
        unexpectedPublicValueReads += 1;
        throw new Error(CANARIES[1]);
      },
    });
    const expectedPublicValues = {
      CLOUD_PORTAL_BUILD_ID: `agng-preview-g4-${"a".repeat(40)}`,
      CLOUD_PORTAL_ENVIRONMENT: "preview",
    };
    const providerVariables = [
      {
        key: "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
        is_secret: true,
        scopes: ["runtime", "functions", "builds"],
        values: [secretEntry],
      },
      {
        key: "CLOUD_PORTAL_BUILD_ID",
        is_secret: false,
        scopes: ["runtime", "post_processing", "functions", "builds"],
        values: [{ context: "production", value: expectedPublicValues.CLOUD_PORTAL_BUILD_ID }],
      },
      {
        key: "CLOUD_PORTAL_ENVIRONMENT",
        is_secret: false,
        scopes: ["runtime", "post_processing", "functions", "builds"],
        values: [{ context: "production", value: "preview" }],
      },
    ];
    const projected = projectProviderReadback("netlify-environment-contract", {
      providerVariables,
      expectedPublicValues,
      ...hostileExtras(),
    });
    expect(projected).toEqual([
      {
        key: "CLOUD_DATABASE_URL_PORTAL_RUNTIME",
        isSecret: true,
        scopes: ["builds", "functions", "runtime"],
        values: [{ context: "production" }],
      },
      {
        key: "CLOUD_PORTAL_BUILD_ID",
        isSecret: false,
        scopes: ["builds", "functions", "post_processing", "runtime"],
        values: [{ context: "production", value: expectedPublicValues.CLOUD_PORTAL_BUILD_ID }],
      },
      {
        key: "CLOUD_PORTAL_ENVIRONMENT",
        isSecret: false,
        scopes: ["builds", "functions", "post_processing", "runtime"],
        values: [{ context: "production", value: "preview" }],
      },
    ]);
    expect(Object.isFrozen(projected)).toBe(true);
    expect(secretValueReads).toBe(0);
    expectCanariesAbsent(projected);

    expect(() =>
      projectProviderReadback("netlify-environment-contract", {
        providerVariables: [
          ...providerVariables,
          {
            key: "UNEXPECTED_PROVIDER_PUBLIC",
            is_secret: false,
            scopes: ["runtime"],
            values: [unexpectedPublicEntry],
          },
        ],
        expectedPublicValues,
      }),
    ).toThrow("provider-response-netlify-environment-contract-invalid");
    expect(unexpectedPublicValueReads).toBe(0);

    expect(() =>
      projectProviderReadback("netlify-environment-contract", {
        providerVariables,
        expectedPublicValues: {
          ...expectedPublicValues,
          CLOUD_PORTAL_ORIGIN: "https://agng-preview-member.netlify.app",
        },
      }),
    ).toThrow("provider-response-netlify-environment-contract-invalid");

    expect(() =>
      projectProviderReadback("netlify-environment-contract", {
        providerVariables: providerVariables.map((item) =>
          item.key === "CLOUD_PORTAL_ENVIRONMENT"
            ? { ...item, values: [{ context: "production", value: "production" }] }
            : item,
        ),
        expectedPublicValues,
      }),
    ).toThrow("provider-response-netlify-environment-contract-invalid");
    expect(secretValueReads).toBe(0);
  });

  it("projects the Netlify CLI deploy result before runner validation or logging", () => {
    const atomicOrigin = `https://${DEPLOY_ID}--agng-preview-member.netlify.app`;
    const projected = projectProviderReadback("netlify-cli-deploy-result", {
      site_id: SITE_ID,
      deploy_id: DEPLOY_ID,
      url: "https://agng-preview-member.netlify.app",
      deploy_url: atomicOrigin,
      ...hostileExtras(),
    });
    expect(projected).toEqual({
      siteId: SITE_ID,
      deployId: DEPLOY_ID,
      productionOrigin: "https://agng-preview-member.netlify.app",
      deployOrigin: atomicOrigin,
    });
    expect(Object.isFrozen(projected)).toBe(true);
    expectCanariesAbsent(projected);

    const draft = projectProviderReadback("netlify-cli-deploy-result", {
      site_id: SITE_ID,
      deploy_id: DEPLOY_ID,
      deploy_url: atomicOrigin,
      ...hostileExtras(),
    });
    expect(draft).toEqual({
      siteId: SITE_ID,
      deployId: DEPLOY_ID,
      productionOrigin: null,
      deployOrigin: atomicOrigin,
    });
    expect(Object.isFrozen(draft)).toBe(true);
    expectCanariesAbsent(draft);
    expect(() =>
      projectProviderReadback("netlify-cli-deploy-result", {
        site_id: SITE_ID,
        deploy_id: DEPLOY_ID,
        url: null,
        deploy_url: atomicOrigin,
      }),
    ).toThrow("provider-response-netlify-cli-deploy-result-invalid");
  });

  it("projects deploy-list readbacks as a sorted, duplicate-free closed ledger", () => {
    const secondDeployId = "7b6df8ce994fdb1b8f4763cb";
    const projected = projectProviderReadback("netlify-deploys", [
      {
        id: secondDeployId,
        site_id: SITE_ID,
        state: "ready",
        context: "production",
        functions_region: "cmh",
        created_at: "2026-07-19T16:30:00Z",
        ...hostileExtras(),
      },
      {
        id: DEPLOY_ID,
        site_id: SITE_ID,
        state: "ready",
        context: "production",
        created_at: "2026-07-19T15:30:00Z",
        ...hostileExtras(),
      },
    ]);
    expect(projected).toMatchObject([
      { id: DEPLOY_ID },
      { functionsRegion: "cmh", id: secondDeployId },
    ]);
    expectCanariesAbsent(projected);

    expect(() =>
      projectProviderReadback("netlify-deploys", [
        {
          id: DEPLOY_ID,
          site_id: SITE_ID,
          state: "ready",
        },
        {
          id: DEPLOY_ID,
          site_id: SITE_ID,
          state: "ready",
        },
      ]),
    ).toThrow("provider-response-netlify-deploys-invalid");

    expect(() =>
      projectProviderReadback("netlify-deploys", [
        {
          id: DEPLOY_ID,
          site_id: SITE_ID,
          state: "ready",
          functions_region: "ohio",
        },
      ]),
    ).toThrow("provider-response-netlify-deploys-invalid");
  });

  it("does not enumerate or invoke unknown provider fields", () => {
    let unknownReads = 0;
    const response = { id: USER_ID, email: "operator@example.test" } as Record<string, unknown>;
    Object.defineProperty(response, "authorization", {
      enumerable: true,
      get() {
        unknownReads += 1;
        throw new Error(CANARIES[1]);
      },
    });
    expect(projectProviderReadback("netlify-current-user", response)).toEqual({
      id: USER_ID,
      email: "operator@example.test",
    });
    expect(unknownReads).toBe(0);
  });

  it.each([
    `sk-proj-${"A".repeat(24)}`,
    `sb_secret_${"B".repeat(24)}`,
    `ghp_${"C".repeat(24)}`,
    "N".repeat(40),
    `eyJ${"D".repeat(12)}.eyJ${"E".repeat(12)}.${"F".repeat(12)}`,
    `postgresql://fixture:${"G".repeat(24)}@database.invalid:5432/postgres`,
    `-----BEGIN PRIVATE KEY----- ${"H".repeat(24)}`,
  ])("rejects a credential shape placed inside an allowlisted text field", (credential) => {
    expect(() =>
      projectProviderReadback("netlify-function-manifest", {
        functions: [
          {
            name: "member-gateway",
            routes: [{ pattern: `/api/${credential}`, methods: ["GET"] }],
          },
        ],
      }),
    ).toThrow("provider-response-netlify-function-manifest-invalid");
  });

  it("projects Supabase operational readbacks without provider bodies or authority", () => {
    const outputs = [
      projectProviderReadback("supabase-project", {
        id: "dnrqrvnatbqerzlmeeiq",
        organization_id: CANARIES[0],
        name: "agng-corpus-architect",
        region: "us-east-2",
        status: "ACTIVE_HEALTHY",
        created_at: "2026-07-18T12:00:00Z",
        database: {
          version: "17.6",
          host: CANARIES[0],
          password: CANARIES[3],
        },
        ...hostileExtras(),
      }),
      projectProviderReadback("supabase-migration-ledger", [
        {
          version: "0008",
          filename: "0008_revoke_recovery_composite_type_usage.sql",
          sha256: "d".repeat(64),
          applied_at: "2026-07-19T15:40:00Z",
          ...hostileExtras(),
        },
      ]),
      projectProviderReadback("supabase-runtime-roles", [
        {
          login_role: "agng_preview_portal_login",
          runtime_role: "cloud_portal_runtime",
          can_login: true,
          is_superuser: false,
          can_create_role: false,
          can_create_database: false,
          can_replicate: false,
          bypass_rls: false,
          assumable_role_count: 1,
          ...hostileExtras(),
        },
      ]),
      projectProviderReadback("supabase-advisors", [
        { level: "INFO", detail: CANARIES[0], ...hostileExtras() },
        { level: "WARN", detail: CANARIES[1], ...hostileExtras() },
      ]),
      projectProviderReadback("supabase-storage-buckets", [
        {
          id: "agng-preview-ingress",
          name: "agng-preview-ingress",
          public: false,
          created_at: "2026-07-19T15:00:00Z",
          updated_at: "2026-07-19T15:00:00Z",
          owner: CANARIES[0],
          ...hostileExtras(),
        },
      ]),
    ];
    expect(outputs[0]).toMatchObject({
      projectRef: "dnrqrvnatbqerzlmeeiq",
      state: "ACTIVE_HEALTHY",
      databaseVersion: "17.6",
    });
    expect(outputs[3]).toEqual({ total: 2, counts: { ERROR: 0, INFO: 1, WARN: 1 } });
    for (const output of outputs) expectCanariesAbsent(output);
  });

  it("withholds hostile provider failures and projection errors from logs, evidence, and messages", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const info = vi.spyOn(console, "info").mockImplementation(() => undefined);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      const providerFailure = Object.assign(new Error(`raw provider body ${CANARIES.join(" ")}`), {
        status: 401,
        response: hostileExtras(),
        cause: hostileExtras(),
      });
      await expect(
        readProjectedProviderResponse("netlify-deploy", async () => {
          throw providerFailure;
        }),
      ).rejects.toMatchObject({
        name: "ProviderReadbackError",
        message: "provider-read-netlify-deploy-failed-401",
      });

      let caught: unknown;
      try {
        projectProviderReadback("netlify-deploy", {
          id: CANARIES[0],
          site_id: SITE_ID,
          state: "ready",
          ...hostileExtras(),
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ProviderReadbackError);
      expect(caught).not.toHaveProperty("cause");
      expectCanariesAbsent(caught instanceof Error ? `${caught.name}:${caught.message}` : caught);
      expect(() =>
        projectProviderReadback("netlify-accounts", [
          {
            id: USER_ID,
            slug: "safe-slug",
            name: CANARIES[0],
          },
        ]),
      ).toThrow("provider-response-netlify-accounts-invalid");
      expect(log).not.toHaveBeenCalled();
      expect(info).not.toHaveBeenCalled();
      expect(warn).not.toHaveBeenCalled();
      expect(errorLog).not.toHaveBeenCalled();
    } finally {
      log.mockRestore();
      info.mockRestore();
      warn.mockRestore();
      errorLog.mockRestore();
    }
  });

  it("serializes only a fresh projection suitable for redacted evidence", () => {
    const serialized = serializeProviderReadback("netlify-deploy", {
      id: DEPLOY_ID,
      site_id: SITE_ID,
      state: "ready",
      context: "production",
      created_at: "2026-07-19T15:30:00Z",
      ...hostileExtras(),
    });
    expect(serialized.endsWith("\n")).toBe(true);
    expect(JSON.parse(serialized)).toEqual({
      id: DEPLOY_ID,
      siteId: SITE_ID,
      state: "ready",
      context: "production",
      title: null,
      commitRef: null,
      createdAt: "2026-07-19T15:30:00.000Z",
      updatedAt: null,
      publishedAt: null,
      productionOrigin: null,
      deployOrigin: null,
      functionsRegion: null,
      functionRegionOverrides: [],
      functionSchedules: [],
      functionSchedulesObserved: false,
      availableFunctions: [],
      availableFunctionsObserved: false,
    });
    expectCanariesAbsent(serialized);
  });
});
