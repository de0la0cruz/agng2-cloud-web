import { getUser, verifyRequestOrigin } from "@netlify/identity";

import type { IdentityAdapter, VerifiedIdentity } from "./portal-adapters";

export class NetlifyIdentityAdapter implements IdentityAdapter {
  readonly #allowedOrigin: string;

  constructor(allowedOrigin: string) {
    const parsed = new URL(allowedOrigin);
    if (
      parsed.protocol !== "https:" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      throw new Error("Identity request origin must be an exact HTTPS origin");
    }
    this.#allowedOrigin = parsed.origin;
  }

  async getVerifiedIdentity(_request: Request): Promise<VerifiedIdentity | null> {
    const user = await getUser();
    if (!user) return null;
    return {
      subject: user.id,
      roles: [...(user.roles ?? [])],
      identityConfirmed: user.confirmedAt !== undefined,
    };
  }

  verifyRequestOrigin(request: Request): void {
    verifyRequestOrigin(request, { allowedOrigins: [this.#allowedOrigin] });
  }
}
