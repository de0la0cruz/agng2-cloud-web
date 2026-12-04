import { OpaqueStorageObjectKeySchema } from "@agng/cloud-contracts";
import { z } from "zod";

import type { DeletionMaintenanceConfig } from "./config";
import type { ExactStorageDeletionAdapter } from "./portal-adapters";
import { providerTimeoutSignal, readBoundedProviderJson } from "./bounded-provider-io";

const DeleteResponseSchema = z.array(z.object({ name: z.string() }).passthrough()).max(1);

export class ExactStorageDeletionUnavailableError extends Error {
  constructor() {
    super("The exact private object deletion did not reconcile");
    this.name = "ExactStorageDeletionUnavailableError";
  }
}

/** One exact object delete only. No read, upload, list, bucket, or multi-object method exists. */
export class SupabaseExactStorageDeletionAdapter implements ExactStorageDeletionAdapter {
  readonly #origin: URL;
  readonly #secretKey: string;
  readonly #ingressBucket: string;
  readonly #egressBucket: string;
  readonly #request: typeof fetch;

  constructor(
    config: Pick<
      DeletionMaintenanceConfig,
      | "CLOUD_SUPABASE_PROJECT_URL"
      | "CLOUD_SUPABASE_SECRET_KEY"
      | "CLOUD_SUPABASE_INGRESS_BUCKET"
      | "CLOUD_SUPABASE_EGRESS_BUCKET"
    >,
    request: typeof fetch = fetch,
  ) {
    this.#origin = new URL(config.CLOUD_SUPABASE_PROJECT_URL);
    this.#secretKey = config.CLOUD_SUPABASE_SECRET_KEY;
    this.#ingressBucket = config.CLOUD_SUPABASE_INGRESS_BUCKET;
    this.#egressBucket = config.CLOUD_SUPABASE_EGRESS_BUCKET;
    this.#request = request;
  }

  async deleteExactObject(
    bucketKind: "ingress" | "egress",
    candidateKey: string,
  ): Promise<"applied" | "already_absent"> {
    const key = OpaqueStorageObjectKeySchema.parse(candidateKey);
    const bucket = bucketKind === "ingress" ? this.#ingressBucket : this.#egressBucket;
    let response: Response;
    try {
      response = await this.#request(
        new URL(`/storage/v1/object/${encodeURIComponent(bucket)}`, this.#origin),
        {
          method: "DELETE",
          redirect: "error",
          cache: "no-store",
          signal: providerTimeoutSignal(),
          headers: {
            accept: "application/json",
            apikey: this.#secretKey,
            authorization: `Bearer ${this.#secretKey}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ prefixes: [key] }),
        },
      );
    } catch {
      throw new ExactStorageDeletionUnavailableError();
    }
    if (!response.ok) throw new ExactStorageDeletionUnavailableError();
    let payload: unknown;
    try {
      payload = await readBoundedProviderJson(response, 8 * 1024);
    } catch {
      throw new ExactStorageDeletionUnavailableError();
    }
    const parsed = DeleteResponseSchema.safeParse(payload);
    if (!parsed.success) throw new ExactStorageDeletionUnavailableError();
    if (parsed.data.length === 0) return "already_absent";
    if (parsed.data[0]?.name !== key) throw new ExactStorageDeletionUnavailableError();
    return "applied";
  }
}
