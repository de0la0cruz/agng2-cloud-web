import type { Config, Context } from "@netlify/functions";

import {
  parseIdentityDeletionVerifierConfig,
  readIdentityDeletionVerifierFunctionEnvironment,
} from "../../lib/server/config";
import { parseIdentityDeletionPublicKey } from "../../lib/server/identity-deletion-command";
import { NetlifyIdentityDeletionAdapter } from "../../lib/server/netlify-identity-deletion-adapter";
import { createIdentityDeletionCommandHandler } from "./_shared/identity-deletion-command-core";

const configValues = parseIdentityDeletionVerifierConfig(
  readIdentityDeletionVerifierFunctionEnvironment(),
);
const handler = createIdentityDeletionCommandHandler({
  identityDeletion: new NetlifyIdentityDeletionAdapter(),
  verificationKey: parseIdentityDeletionPublicKey(
    configValues.CLOUD_IDENTITY_DELETION_VERIFY_PUBLIC_KEY_SPKI_BASE64URL,
  ),
});

async function identityDeletionCommand(request: Request, _context: Context): Promise<Response> {
  return handler(request);
}

export default identityDeletionCommand;

export const config: Config = {
  path: "/internal/v1/identity-deletions",
  rateLimit: {
    windowLimit: 30,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
