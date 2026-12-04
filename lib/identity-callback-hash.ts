const CALLBACK_PATH = "/auth/callback";
const MAXIMUM_CALLBACK_HASH_CHARACTERS = 16_384;
const CALLBACK_TOKEN_NAMES = [
  "confirmation_token",
  "recovery_token",
  "invite_token",
  "email_change_token",
  "access_token",
] as const;

function isCallbackPath(pathname: string): boolean {
  return pathname === CALLBACK_PATH || pathname === `${CALLBACK_PATH}/`;
}

/**
 * Returns a same-origin fragment-only callback target. It never decodes, logs, persists, or moves a
 * token into a path/query parameter, and it refuses ambiguous hashes with multiple auth tokens.
 */
export function identityCallbackRedirectTarget(pathname: string, hash: string): string | undefined {
  if (isCallbackPath(pathname) || !identityCallbackHashRecognized(hash)) return undefined;
  return `${CALLBACK_PATH}${hash}`;
}

export function identityCallbackHashRecognized(hash: string): boolean {
  if (
    hash.length < 3 ||
    hash.length > MAXIMUM_CALLBACK_HASH_CHARACTERS ||
    !hash.startsWith("#") ||
    /[\u0000-\u001F\u007F]/u.test(hash)
  ) {
    return false;
  }

  const parameters = new URLSearchParams(hash.slice(1));
  const presentTokenNames = CALLBACK_TOKEN_NAMES.filter(
    (name) => parameters.getAll(name).length > 0,
  );
  if (presentTokenNames.length !== 1) return false;

  const tokenName = presentTokenNames[0]!;
  const values = parameters.getAll(tokenName);
  if (values.length !== 1 || values[0]?.trim() === "") return false;

  const firstName = hash.slice(1, hash.indexOf("=") === -1 ? undefined : hash.indexOf("="));
  return firstName === tokenName;
}
