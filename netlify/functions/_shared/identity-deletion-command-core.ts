import type { KeyObject } from "node:crypto";

import {
  IdentityDeletionCommandSchema,
  IDENTITY_DELETION_COMMAND_PATH,
  IDENTITY_DELETION_SIGNATURE_HEADER,
  isIdentityDeletionCommandFresh,
  verifyIdentityDeletionCommand,
} from "../../../lib/server/identity-deletion-command";
import type { IdentityDeletionAdapter } from "../../../lib/server/portal-adapters";
import {
  errorResponse,
  GatewayRequestError,
  jsonResponse,
  readBoundedJson,
  requireNoQuery,
} from "./http";

interface IdentityDeletionCommandDependencies {
  identityDeletion: IdentityDeletionAdapter;
  verificationKey: KeyObject;
  now?: () => Date;
}

function authenticationError(): GatewayRequestError {
  return new GatewayRequestError(
    401,
    "identity_deletion_command_invalid",
    "request_authentication",
    false,
    "The Identity deletion command could not be authenticated.",
  );
}

export function createIdentityDeletionCommandHandler(
  dependencies: IdentityDeletionCommandDependencies,
): (request: Request) => Promise<Response> {
  return async (request) => {
    try {
      const url = new URL(request.url);
      requireNoQuery(url);
      if (url.pathname !== IDENTITY_DELETION_COMMAND_PATH) {
        throw new GatewayRequestError(404, "route_not_found", "routing", false, "Not found.");
      }
      if (request.method !== "POST") {
        throw new GatewayRequestError(
          405,
          "method_not_allowed",
          "request_validation",
          false,
          "Method not allowed.",
        );
      }
      const { rawBytes, value } = await readBoundedJson(request, 2 * 1024);
      if (
        !verifyIdentityDeletionCommand(
          rawBytes,
          request.headers.get(IDENTITY_DELETION_SIGNATURE_HEADER),
          dependencies.verificationKey,
        )
      ) {
        throw authenticationError();
      }
      const parsed = IdentityDeletionCommandSchema.safeParse(value);
      if (
        !parsed.success ||
        !isIdentityDeletionCommandFresh(parsed.data, (dependencies.now ?? (() => new Date()))())
      ) {
        throw authenticationError();
      }
      const outcome = await dependencies.identityDeletion.deleteExactIdentity(
        parsed.data.identitySubject,
        parsed.data.commandId,
      );
      return jsonResponse({
        resultVersion: "agng-identity-deletion-command-result-v1",
        commandId: parsed.data.commandId,
        outcome,
      });
    } catch (error) {
      return errorResponse(error);
    }
  };
}
