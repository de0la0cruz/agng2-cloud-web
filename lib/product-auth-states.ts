// Imported from the package root: product-1-bindings is re-exported by
// src/index.ts but is not in the package exports map, and adding a subpath
// there would mean editing the contracts package, which is outside A1's scope.
import { evaluateProductAuthClaim, evaluateProductIntent } from "@agng/cloud-contracts";

/**
 * A1-03 · product authorization states for the PRODUCT_1 canary.
 *
 * The sealed contract states plainly that "Product canary auth is device
 * pairing + bridge signing, not CAIP-122 wallet SIWE", and
 * ProductAuthClassRejectedSchema names the three things that must never be
 * accepted as authorization. This module is a thin, honest projection of
 * evaluateProductAuthClaim into UI states — it decides nothing the contract
 * does not already decide.
 *
 * Wallet/SIWE and on-chain rows are deliberately ABSENT rather than stubbed.
 * They are recorded as typed external gaps in PRODUCT_AUTH_EXTERNAL_GAPS so a
 * reader can see they were excluded on purpose, not forgotten.
 */

export type ProductAuthState =
  /** No pairing challenge and no bridge signature present. */
  | "SESSION_UNPAIRED"
  /** A pairing challenge exists but has not been admitted yet. */
  | "PAIRING_CHALLENGE_PENDING"
  /** The claim named device pairing but carried no challenge. */
  | "PAIRING_CHALLENGE_REQUIRED"
  /** The claim named bridge signing but carried no signature. */
  | "BRIDGE_SIGNATURE_REQUIRED"
  /** Signature present but its timestamp is outside the admitted skew. */
  | "BRIDGE_TIMESTAMP_STALE"
  /** Contract admitted the claim under a source-confirmed auth class. */
  | "PRODUCT_AUTH_ADMITTED"
  /** Contract refused the claim. Carries the exact contract reason. */
  | "PRODUCT_AUTH_REJECTED";

export type ProductAuthProjection = {
  state: ProductAuthState;
  /** The admitted class, only ever set when the contract admitted. */
  authClass?: "device_pairing_challenge" | "bridge_signed_request";
  /** The exact contract rejection reason, never a paraphrase. */
  reason?: string;
  /**
   * Whether a product-intent control may be enabled. Admission of an auth
   * claim is necessary but NOT sufficient — intent is separately evaluated.
   */
  intentControlEligible: boolean;
  /** Human-facing text. Never states more than the contract proved. */
  disclosure: string;
};

/**
 * Rows the order asks for that this product cut does not support. Kept as data
 * so the UI can render them truthfully disabled instead of pretending.
 */
export const PRODUCT_AUTH_EXTERNAL_GAPS = Object.freeze([
  {
    row: "wallet_siwe_session",
    absent_capability: "CAIP-122 / EIP-4361 wallet sign-in as product auth",
    contract_evidence: "ProductAuthClassRejectedSchema rejects caip122_siwe_as_product_auth",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "wallet_session_as_intent",
    absent_capability: "wallet session standing in for product intent",
    contract_evidence:
      "ProductAuthClassRejectedSchema rejects wallet_session_alone_as_product_intent",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "on_chain_ledger_destination",
    absent_capability: "AEN ledger submission and commit/finality states",
    contract_evidence:
      "ProductPrivacyModeSchema: PRODUCT_1 canary does not open an on-chain ledger destination",
    production_rendering: "DISABLED_TRUTHFUL",
  },
] as const);

export function projectProductAuthState(input: {
  claimedClass: string;
  hasPairingChallenge: boolean;
  hasBridgeSignature: boolean;
  bridgeTimestampIso?: string;
  now?: Date;
}): ProductAuthProjection {
  if (input.claimedClass.length === 0 && !input.hasPairingChallenge && !input.hasBridgeSignature) {
    return {
      state: "SESSION_UNPAIRED",
      intentControlEligible: false,
      disclosure: "No paired device. Pair a device to continue.",
    };
  }

  const verdict = evaluateProductAuthClaim(input);

  if (verdict.admitted) {
    return {
      state: "PRODUCT_AUTH_ADMITTED",
      authClass: verdict.authClass,
      // Admission authorises the CLAIM only. Product intent is a separate,
      // separately evaluated authorisation — see projectProductIntentState.
      intentControlEligible: true,
      disclosure:
        verdict.authClass === "device_pairing_challenge"
          ? "Device pairing admitted. This authorises the session, not a product action."
          : "Bridge-signed request admitted. This authorises the request, not a product action.",
    };
  }

  switch (verdict.reason) {
    case "pairing_challenge_required":
      return {
        state: "PAIRING_CHALLENGE_REQUIRED",
        reason: verdict.reason,
        intentControlEligible: false,
        disclosure: "A device pairing challenge is required.",
      };
    case "bridge_signature_required":
      return {
        state: "BRIDGE_SIGNATURE_REQUIRED",
        reason: verdict.reason,
        intentControlEligible: false,
        disclosure: "A bridge signature is required.",
      };
    case "bridge_timestamp_stale_or_invalid":
      return {
        state: "BRIDGE_TIMESTAMP_STALE",
        reason: verdict.reason,
        intentControlEligible: false,
        disclosure: "The bridge signature timestamp is outside the admitted freshness window.",
      };
    default:
      return {
        state: "PRODUCT_AUTH_REJECTED",
        reason: verdict.reason,
        intentControlEligible: false,
        disclosure: rejectionDisclosure(verdict.reason),
      };
  }
}

function rejectionDisclosure(reason: string): string {
  switch (reason) {
    case "caip122_siwe_as_product_auth":
      return "A wallet sign-in is not product authorization in this product.";
    case "wallet_session_alone_as_product_intent":
      return "A wallet session alone does not authorize a product action.";
    case "http_200_as_product_authorization":
      return "An HTTP 200 response is not product authorization.";
    default:
      return "This authorization class is not recognised.";
  }
}

export type ProductIntentProjection = {
  green: boolean;
  operationId?: string;
  workKind?: string;
  reason?: string;
  disclosure: string;
};

/**
 * Product intent is evaluated independently of the auth claim. An admitted
 * auth class never implies an authorised intent — that separation is the whole
 * point of ProductAuthClassRejectedSchema.
 */
export function projectProductIntentState(input: {
  requestKind: string;
  artifactType?: string;
  privacyVersion: string | null | undefined;
}): ProductIntentProjection {
  const verdict = evaluateProductIntent(input);
  if (verdict.green) {
    return {
      green: true,
      operationId: verdict.operation_id,
      workKind: verdict.work_kind,
      disclosure: `Allowlisted operation ${verdict.operation_id}.`,
    };
  }
  return {
    green: false,
    reason: verdict.reason,
    disclosure: intentDisclosure(verdict.reason),
  };
}

function intentDisclosure(reason: string): string {
  switch (reason) {
    case "privacy_version_required":
      return "A privacy policy version must be bound before an intent is reviewed.";
    case "privacy_version_mismatch":
      return "The bound privacy policy version does not match the current policy.";
    case "request_kind_invalid":
      return "This request kind is not a recognised product operation.";
    case "artifact_type_required":
      return "An artifact type is required for a generation request.";
    case "operation_not_allowlisted":
      return "This operation is not on the authoritative product allowlist.";
    default:
      return "This product intent cannot be authorized.";
  }
}
