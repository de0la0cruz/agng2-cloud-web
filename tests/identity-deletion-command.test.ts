import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it, vi } from "vitest";

import {
  encodeIdentityDeletionCommand,
  IDENTITY_DELETION_SIGNATURE_HEADER,
  parseIdentityDeletionPrivateKey,
  parseIdentityDeletionPublicKey,
  signIdentityDeletionCommand,
} from "../lib/server/identity-deletion-command";
import { RemoteIdentityDeletionAdapter } from "../lib/server/remote-identity-deletion-adapter";
import { createIdentityDeletionCommandHandler } from "../netlify/functions/_shared/identity-deletion-command-core";

const now = new Date("2026-07-16T12:00:00.000Z");
const commandId = "37958a5c-67a0-45d9-9156-465bf28a0990";

function keyMaterial() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKey,
    publicKey,
    privateKeyBase64Url: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"),
    publicKeyBase64Url: publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
  };
}

describe("signed cross-site Identity deletion command", () => {
  it("lets the deletion site invoke only one signed exact subject deletion", async () => {
    const keys = keyMaterial();
    const deleteExactIdentity = vi.fn(async () => "applied" as const);
    const handler = createIdentityDeletionCommandHandler({
      identityDeletion: { deleteExactIdentity },
      verificationKey: parseIdentityDeletionPublicKey(keys.publicKeyBase64Url),
      now: () => now,
    });
    const request = vi.fn<typeof fetch>(async (input, init) => {
      expect(input).toBe("https://member.example.test/internal/v1/identity-deletions");
      expect(init?.redirect).toBe("error");
      expect(init?.cache).toBe("no-store");
      return handler(new Request(input, init));
    });
    const adapter = new RemoteIdentityDeletionAdapter(
      {
        CLOUD_IDENTITY_DELETION_ENDPOINT:
          "https://member.example.test/internal/v1/identity-deletions",
        CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL: keys.privateKeyBase64Url,
      },
      request,
      () => now,
    );

    await expect(adapter.deleteExactIdentity("netlify-subject-0001", commandId)).resolves.toBe(
      "applied",
    );
    expect(deleteExactIdentity).toHaveBeenCalledWith("netlify-subject-0001", commandId);
    const response = await handler(
      new Request("https://member.example.test/internal/v1/identity-deletions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      }),
    );
    expect(await response.text()).not.toContain("netlify-subject-0001");
  });

  it("rejects tampering, stale commands, missing signatures, and query parameters", async () => {
    const keys = keyMaterial();
    const deleteExactIdentity = vi.fn(async () => "already_absent" as const);
    const handler = createIdentityDeletionCommandHandler({
      identityDeletion: { deleteExactIdentity },
      verificationKey: keys.publicKey,
      now: () => now,
    });
    const validBody = encodeIdentityDeletionCommand({
      commandId,
      identitySubject: "netlify-subject-0001",
      now,
    });
    const signature = signIdentityDeletionCommand(validBody, keys.privateKey);
    const tamperedBody = new TextEncoder().encode(
      new TextDecoder().decode(validBody).replace("subject-0001", "subject-0002"),
    );
    const staleBody = encodeIdentityDeletionCommand({
      commandId,
      identitySubject: "netlify-subject-0001",
      now: new Date(now.getTime() - 31_000),
    });

    const requests = [
      new Request("https://member.example.test/internal/v1/identity-deletions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [IDENTITY_DELETION_SIGNATURE_HEADER]: signature,
        },
        body: Uint8Array.from(tamperedBody).buffer,
      }),
      new Request("https://member.example.test/internal/v1/identity-deletions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [IDENTITY_DELETION_SIGNATURE_HEADER]: signIdentityDeletionCommand(
            staleBody,
            keys.privateKey,
          ),
        },
        body: Uint8Array.from(staleBody).buffer,
      }),
      new Request("https://member.example.test/internal/v1/identity-deletions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: Uint8Array.from(validBody).buffer,
      }),
      new Request("https://member.example.test/internal/v1/identity-deletions?subject=other", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [IDENTITY_DELETION_SIGNATURE_HEADER]: signature,
        },
        body: Uint8Array.from(validBody).buffer,
      }),
    ];

    for (const request of requests) {
      const response = await handler(request);
      expect(response.ok).toBe(false);
    }
    expect(deleteExactIdentity).not.toHaveBeenCalled();
  });

  it("replays the same signed command safely after a lost applied response", async () => {
    const keys = keyMaterial();
    const deleteExactIdentity = vi
      .fn()
      .mockResolvedValueOnce("applied" as const)
      .mockResolvedValueOnce("already_absent" as const);
    const handler = createIdentityDeletionCommandHandler({
      identityDeletion: { deleteExactIdentity },
      verificationKey: keys.publicKey,
      now: () => now,
    });
    const bodies: string[] = [];
    const signatures: string[] = [];
    let attempt = 0;
    const request = vi.fn<typeof fetch>(async (input, init) => {
      const body = Buffer.from(init?.body as ArrayBuffer);
      bodies.push(body.toString("utf8"));
      signatures.push(new Headers(init?.headers).get(IDENTITY_DELETION_SIGNATURE_HEADER) ?? "");
      const response = await handler(new Request(input, init));
      attempt += 1;
      if (attempt === 1) throw new TypeError("simulated lost response");
      return response;
    });
    const adapter = new RemoteIdentityDeletionAdapter(
      {
        CLOUD_IDENTITY_DELETION_ENDPOINT:
          "https://member.example.test/internal/v1/identity-deletions",
        CLOUD_IDENTITY_DELETION_SIGNING_PRIVATE_KEY_PKCS8_BASE64URL: keys.privateKeyBase64Url,
      },
      request,
      () => now,
    );

    await expect(
      adapter.deleteExactIdentity("netlify-subject-0001", commandId),
    ).rejects.toMatchObject({ code: "remote_identity_deletion_unavailable" });
    await expect(adapter.deleteExactIdentity("netlify-subject-0001", commandId)).resolves.toBe(
      "already_absent",
    );

    expect(deleteExactIdentity).toHaveBeenNthCalledWith(1, "netlify-subject-0001", commandId);
    expect(deleteExactIdentity).toHaveBeenNthCalledWith(2, "netlify-subject-0001", commandId);
    expect(bodies[1]).toBe(bodies[0]);
    expect(signatures[1]).toBe(signatures[0]);
  });

  it("rejects non-Ed25519 deployment key material before serving", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    expect(() =>
      parseIdentityDeletionPrivateKey(
        rsa.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"),
      ),
    ).toThrow("Identity deletion key must be Ed25519");
    expect(() =>
      parseIdentityDeletionPublicKey(
        rsa.publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
      ),
    ).toThrow("Identity deletion key must be Ed25519");
  });
});
