import type { DeletionMaintenanceConfig } from "./config";
import {
  encodeIdentityDeletionCommand,
  IdentityDeletionCommandResultSchema,
  IDENTITY_DELETION_SIGNATURE_HEADER,
  parseIdentityDeletionPrivateKey,
  signIdentityDeletionCommand,
} from "./identity-deletion-command";
import type { IdentityDeletionAdapter } from "./portal-adapters";

const MAXIMUM_RESPONSE_BYTES = 4 * 1024;

export class RemoteIdentityDeletionUnavailableError extends Error {
  readonly code = "remote_identity_deletion_unavailable";

  constructor() {
    super("The exact Identity deletion command is unavailable");
    this.name = "RemoteIdentityDeletionUnavailableError";
  }
}

async function readBoundedResponse(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    total += chunk.value.byteLength;
    if (total > MAXIMUM_RESPONSE_BYTES) {
      await reader.cancel("response limit exceeded");
      throw new RemoteIdentityDeletionUnavailableError();
    }
    chunks.push(chunk.value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

/**
 * Deletion-site adapter. Its private key authorizes only the exact member-site command; it has no
 * Netlify Identity token, member session, or general Identity administration method.
 */
export class RemoteIdentityDeletionAdapter implements IdentityDeletionAdapter {
  readonly #endpoint: string;
  readonly #privateKey;

  constructor(
    config: Pick<
      DeletionMaintenanceConfig,
      | "CLOUD_IDENTITY_DELETION_ENDPOINT"
      | "CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL"
    >,
    private readonly request: typeof fetch = fetch,
    private readonly now: () => Date = () => new Date(),
  ) {
    this.#endpoint = config.CLOUD_IDENTITY_DELETION_ENDPOINT;
    this.#privateKey = parseIdentityDeletionPrivateKey(
      config.CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL,
    );
  }

  async deleteExactIdentity(
    identitySubject: string,
    commandId: string,
  ): Promise<"applied" | "already_absent"> {
    const exactBodyBytes = encodeIdentityDeletionCommand({
      commandId,
      identitySubject,
      now: this.now(),
    });
    const signature = signIdentityDeletionCommand(exactBodyBytes, this.#privateKey);
    try {
      const response = await this.request(this.#endpoint, {
        method: "POST",
        body: Uint8Array.from(exactBodyBytes).buffer,
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(5_000),
        headers: {
          "content-type": "application/json",
          [IDENTITY_DELETION_SIGNATURE_HEADER]: signature,
        },
      });
      if (
        !response.ok ||
        response.headers.get("content-type")?.split(";", 1)[0] !== "application/json"
      ) {
        throw new RemoteIdentityDeletionUnavailableError();
      }
      const parsed = IdentityDeletionCommandResultSchema.parse(
        JSON.parse(await readBoundedResponse(response)) as unknown,
      );
      if (parsed.commandId !== commandId) throw new RemoteIdentityDeletionUnavailableError();
      return parsed.outcome;
    } catch (error) {
      if (error instanceof RemoteIdentityDeletionUnavailableError) throw error;
      throw new RemoteIdentityDeletionUnavailableError();
    }
  }
}
