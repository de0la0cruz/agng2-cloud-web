import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

type FrozenBlobStoreOptions = Readonly<{
  apiURL: string;
  deployID: string;
  region: "us-east-2";
  siteID: string;
  token: string;
}>;

type UploadFrozenBlobs = (entries: unknown, storeOptions: unknown) => Promise<void>;

interface NetlifyBuildFrozenBlobModule {
  readonly AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1: "AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1";
  readonly AGNG_FROZEN_BLOB_UPLOAD_V1: "AGNG_FROZEN_BLOB_UPLOAD_V1";
  readonly uploadFrozenBlobs: UploadFrozenBlobs;
}

interface DefaultBlobUploadCore {
  readonly condition: (input: unknown) => Promise<boolean>;
  readonly coreStep: (input: unknown) => Promise<unknown>;
}

const repositoryRoot = resolve(import.meta.dirname, "../../..");
const netlifyCliPackagePath = realpathSync(
  resolve(repositoryRoot, "node_modules/netlify-cli/package.json"),
);
const netlifyCliRequire = createRequire(netlifyCliPackagePath);
const netlifyBuildEntryPath = netlifyCliRequire.resolve("@netlify/build");
const netlifyBuildBlobUploaderPath = resolve(
  dirname(netlifyBuildEntryPath),
  "plugins_core/blobs_upload/index.js",
);
const fetchStub = vi.fn<typeof fetch>();
const signedUploadUrl = "https://signed-upload.netlify.test/blob";
const providerToken = "a".repeat(40);
const canonicalSemanticKeys = Object.freeze([
  "/_global-error",
  "/_not-found",
  "/about",
  "/auth/callback",
  "/confirmation",
  "/index",
  "/method",
  "/privacy",
  "/recovery",
  "/sign-in",
  "/sign-up",
  "/status",
  "/terms",
  "404.html",
  "500.html",
]);
const maxFrozenBlobBytes = 128 * 1024;

let defaultBlobUpload: DefaultBlobUploadCore;
let uploadFrozenBlobs: UploadFrozenBlobs;

const digest = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

function createEntry(
  semanticKey: string,
  data = Buffer.from(`payload:${semanticKey}`, "utf8"),
): Readonly<{
  data: Buffer;
  key: string;
  metadata: Readonly<Record<PropertyKey, never>>;
  semanticKey: string;
  sha256: string;
}> {
  return Object.freeze({
    data,
    key: Buffer.from(semanticKey, "utf8").toString("base64url"),
    metadata: Object.freeze({}),
    semanticKey,
    sha256: digest(data),
  });
}

function createCanonicalEntries(
  createForKey: (semanticKey: string) => unknown = createEntry,
): readonly unknown[] {
  return Object.freeze(canonicalSemanticKeys.map((semanticKey) => createForKey(semanticKey)));
}

function createStoreOptions(
  overrides: Partial<Record<keyof FrozenBlobStoreOptions, unknown>> & Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    apiURL: "https://api.netlify.com",
    deployID: "0123456789abcdef01234567",
    region: "us-east-2",
    siteID: "11111111-1111-4111-8111-111111111111",
    token: providerToken,
    ...overrides,
  };
}

beforeAll(async () => {
  vi.stubGlobal("fetch", fetchStub);

  const loadedModule: unknown = await import(
    /* @vite-ignore */ pathToFileURL(netlifyBuildEntryPath).href
  );
  const netlifyBuild = loadedModule as NetlifyBuildFrozenBlobModule;
  expect(netlifyBuild.AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1).toBe(
    "AGNG_DEFAULT_BLOB_UPLOAD_DISABLED_V1",
  );
  expect(netlifyBuild.AGNG_FROZEN_BLOB_UPLOAD_V1).toBe("AGNG_FROZEN_BLOB_UPLOAD_V1");
  expect(netlifyBuild.uploadFrozenBlobs).toBeTypeOf("function");
  uploadFrozenBlobs = netlifyBuild.uploadFrozenBlobs;
  const internalModule: unknown = await import(
    /* @vite-ignore */ pathToFileURL(netlifyBuildBlobUploaderPath).href
  );
  defaultBlobUpload = (internalModule as { uploadBlobs: DefaultBlobUploadCore }).uploadBlobs;
});

afterAll(() => {
  vi.unstubAllGlobals();
});

beforeEach(() => {
  fetchStub.mockReset();
});

describe("the patched @netlify/build frozen Blob uploader", () => {
  it("disables the ordinary rereading Blob core step and throws if it is invoked directly", async () => {
    await expect(defaultBlobUpload.condition({})).resolves.toBe(false);
    await expect(
      defaultBlobUpload.coreStep({
        buildDir: repositoryRoot,
        constants: {
          NETLIFY_API_HOST: "api.netlify.com",
          NETLIFY_API_TOKEN: providerToken,
          SITE_ID: "11111111-1111-4111-8111-111111111111",
        },
        deployId: "0123456789abcdef01234567",
        logs: {},
        packagePath: "apps/cloud-web/netlify/sites/member",
        systemLog: () => undefined,
      }),
    ).rejects.toThrow("agng-netlify-build-default-blob-upload-disabled");
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("returns for an empty frozen entry array without issuing a request", async () => {
    await expect(uploadFrozenBlobs(Object.freeze([]), undefined)).resolves.toBeUndefined();

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("uploads the identical attested bytes under the encoded wire key", async () => {
    const bytes = Buffer.from([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff]);
    const entry = createEntry("/about", bytes);
    const entries = createCanonicalEntries((semanticKey) =>
      semanticKey === "/about" ? entry : createEntry(semanticKey),
    );
    const storeOptions = Object.freeze(createStoreOptions()) as FrozenBlobStoreOptions;
    const wireKey = Buffer.from("/about", "utf8").toString("base64url");
    const expectedApiUrl = `https://api.netlify.com/api/v1/blobs/${storeOptions.siteID}/deploy:${storeOptions.deployID}/${wireKey}?region=us-east-2`;
    const capturedRequests: Request[] = [];
    fetchStub.mockImplementation(async (requestInput, requestOptions) => {
      const request = new Request(requestInput, requestOptions);
      capturedRequests.push(request.clone());
      if (request.url.startsWith("https://api.netlify.com/")) {
        return new Response(JSON.stringify({ url: signedUploadUrl }), {
          headers: { "content-type": "application/json" },
          status: 200,
        });
      }
      if (request.url === signedUploadUrl) {
        return new Response(null, { headers: { etag: "test-etag" }, status: 200 });
      }
      return new Response(null, { status: 500 });
    });

    await uploadFrozenBlobs(entries, storeOptions);

    expect(fetchStub).toHaveBeenCalledTimes(canonicalSemanticKeys.length * 2);
    const apiCallIndex = capturedRequests.findIndex((request) => request.url === expectedApiUrl);
    expect(apiCallIndex).toBeGreaterThanOrEqual(0);
    const apiRequest = capturedRequests[apiCallIndex]!;
    expect(apiRequest.url).toBe(expectedApiUrl);
    expect(apiRequest.method).toBe("PUT");
    expect(apiRequest.body).toBeNull();
    expect(Object.fromEntries(apiRequest.headers.entries())).toEqual({
      accept: "application/json;type=signed-url",
      authorization: `Bearer ${providerToken}`,
      "netlify-blobs-metadata": "b64;e30=",
    });

    const uploadRequest = capturedRequests[apiCallIndex + 1]!;
    expect(uploadRequest.url).toBe(signedUploadUrl);
    expect(uploadRequest.method).toBe("PUT");
    expect(Object.fromEntries(uploadRequest.headers.entries())).toEqual({
      "cache-control": "max-age=0, stale-while-revalidate=60",
      "x-amz-meta-user": "b64;e30=",
    });
    expect(Buffer.from(await uploadRequest.arrayBuffer())).toEqual(bytes);
  });

  it("rejects a mutated Buffer after attestation and never calls Store.set", async () => {
    const bytes = Buffer.from("attested bytes", "utf8");
    const entry = createEntry("/about", bytes);
    bytes[0] = bytes[0]! ^ 0xff;

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) =>
          semanticKey === "/about" ? entry : createEntry(semanticKey),
        ),
        Object.freeze(createStoreOptions()) as FrozenBlobStoreOptions,
      ),
    ).rejects.toThrow("agng-netlify-build-frozen-blobs:entry-sha256-mismatch");

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("validates every Buffer hash before constructing a Store or uploading an earlier entry", async () => {
    const firstEntry = createEntry("/about", Buffer.from("valid first payload", "utf8"));
    const laterBytes = Buffer.from("attested later payload", "utf8");
    const laterEntry = createEntry("/privacy", laterBytes);
    laterBytes[laterBytes.length - 1] = laterBytes[laterBytes.length - 1]! ^ 0xff;

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) => {
          if (semanticKey === "/about") {
            return firstEntry;
          }
          if (semanticKey === "/privacy") {
            return laterEntry;
          }
          return createEntry(semanticKey);
        }),
        Object.freeze(createStoreOptions()) as FrozenBlobStoreOptions,
      ),
    ).rejects.toThrow("agng-netlify-build-frozen-blobs:entry-sha256-mismatch");

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ["a missing canonical key", Object.freeze(createCanonicalEntries().slice(0, -1))],
    ["an extra key", Object.freeze([...createCanonicalEntries(), createEntry("/unexpected")])],
    [
      "a wrong replacement key",
      createCanonicalEntries((semanticKey) =>
        semanticKey === "/about" ? createEntry("/wrong") : createEntry(semanticKey),
      ),
    ],
  ])("rejects an inventory with %s before issuing a request", async (_label, entries) => {
    await expect(uploadFrozenBlobs(entries, createStoreOptions())).rejects.toThrow(
      "agng-netlify-build-frozen-blobs:entries-inventory-invalid",
    );

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("rejects a file above the 128 KiB cap before issuing a request", async () => {
    const oversizeEntry = createEntry("/about", Buffer.alloc(maxFrozenBlobBytes + 1, 0x61));

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) =>
          semanticKey === "/about" ? oversizeEntry : createEntry(semanticKey),
        ),
        createStoreOptions(),
      ),
    ).rejects.toThrow("agng-netlify-build-frozen-blobs:entry-data-too-large");

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("rejects an inventory above the 2 MiB aggregate cap before issuing a request", async () => {
    const aggregateOversizeEntries = Object.freeze(
      [...canonicalSemanticKeys, "/aggregate-extra-one", "/aggregate-extra-two"].map(
        (semanticKey) => createEntry(semanticKey, Buffer.alloc(maxFrozenBlobBytes, 0x61)),
      ),
    );

    await expect(uploadFrozenBlobs(aggregateOversizeEntries, createStoreOptions())).rejects.toThrow(
      "agng-netlify-build-frozen-blobs:entries-total-too-large",
    );

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ["a non-array", Object.freeze({})],
    ["an unfrozen array", [...createCanonicalEntries()]],
    [
      "an unfrozen entry",
      createCanonicalEntries((semanticKey) =>
        semanticKey === "/about" ? { ...createEntry(semanticKey) } : createEntry(semanticKey),
      ),
    ],
    [
      "an entry with an extra field",
      createCanonicalEntries((semanticKey) =>
        semanticKey === "/about"
          ? Object.freeze({ ...createEntry(semanticKey), unexpected: true })
          : createEntry(semanticKey),
      ),
    ],
  ])("rejects %s without issuing a request", async (_label, entries) => {
    await expect(uploadFrozenBlobs(entries, createStoreOptions())).rejects.toThrow(
      /agng-netlify-build-frozen-blobs:(entries|entry)-invalid/u,
    );

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("rejects duplicate encoded and semantic keys before constructing a Store", async () => {
    const entry = createEntry("/about");

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) =>
          semanticKey === "/privacy" ? entry : createEntry(semanticKey),
        ),
        createStoreOptions(),
      ),
    ).rejects.toThrow("agng-netlify-build-frozen-blobs:entry-duplicate");

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ["unfrozen empty metadata", {}],
    ["nonempty frozen metadata", Object.freeze({ contentType: "application/json" })],
  ])("rejects %s without issuing a request", async (_label, metadata) => {
    const entry = createEntry("/about");
    const invalidEntry = Object.freeze({ ...entry, metadata });

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) =>
          semanticKey === "/about" ? invalidEntry : createEntry(semanticKey),
        ),
        createStoreOptions(),
      ),
    ).rejects.toThrow("agng-netlify-build-frozen-blobs:entry-metadata-invalid");

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ["a key for a different semantic route", Buffer.from("/wrong", "utf8").toString("base64url")],
    ["a padded wire key", `${Buffer.from("/about", "utf8").toString("base64url")}=`],
  ])("rejects %s without issuing a request", async (_label, key) => {
    const entry = createEntry("/about");
    const invalidEntry = Object.freeze({ ...entry, key });

    await expect(
      uploadFrozenBlobs(
        createCanonicalEntries((semanticKey) =>
          semanticKey === "/about" ? invalidEntry : createEntry(semanticKey),
        ),
        createStoreOptions(),
      ),
    ).rejects.toThrow(/agng-netlify-build-frozen-blobs:entry-key-(invalid|mapping-invalid)/u);

    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ["a non-HTTPS API URL", createStoreOptions({ apiURL: "http://api.netlify.com" })],
    ["an API URL with a path", createStoreOptions({ apiURL: "https://api.netlify.com/v1" })],
    ["an alternate API host", createStoreOptions({ apiURL: "https://api.netlify.test" })],
    ["an API URL with a port", createStoreOptions({ apiURL: "https://api.netlify.com:444" })],
    ["the wrong region", createStoreOptions({ region: "us-east-1" })],
    ["a UUID deploy ID", createStoreOptions({ deployID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" })],
    ["an invalid site ID", createStoreOptions({ siteID: "site-id" })],
    ["an empty token", createStoreOptions({ token: "" })],
    ["a wrong-length token", createStoreOptions({ token: "a".repeat(39) })],
    ["an extra option", createStoreOptions({ unexpected: true })],
  ])("rejects store options with %s without issuing a request", async (_label, options) => {
    await expect(uploadFrozenBlobs(createCanonicalEntries(), options)).rejects.toThrow(
      "agng-netlify-build-frozen-blobs:store-options-invalid",
    );

    expect(fetchStub).not.toHaveBeenCalled();
  });
});
