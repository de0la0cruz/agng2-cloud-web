/**
 * A1-07 · onboarding, account, and device surfaces.
 *
 * Every state here comes from a source enum: AccountStatusSchema,
 * DeviceStatusSchema, DeviceKeyCeremonyKindSchema, and
 * DeviceKeyCeremonyTerminalStatusSchema. Nothing is invented.
 *
 * The rule this file enforces: an unready capability renders disabled WITH a
 * truthful reason. A control that looks operable but is not is worse than an
 * absent one, because it invites the Owner to try.
 */

/** Exact members of AccountStatusSchema. */
export const ACCOUNT_STATUSES = Object.freeze([
  "pending_owner_approval",
  "active",
  "suspended",
  "deletion_pending",
  "deleted",
] as const);
export type AccountStatus = (typeof ACCOUNT_STATUSES)[number];

/** Exact members of DeviceStatusSchema. */
export const DEVICE_STATUSES = Object.freeze([
  "enrollment_pending",
  "active",
  "revoked",
  "rotation_pending",
] as const);
export type DeviceStatus = (typeof DEVICE_STATUSES)[number];

/** Exact members of DeviceKeyCeremonyKindSchema. */
export const CEREMONY_KINDS = Object.freeze(["rotate", "re_pair"] as const);
export type CeremonyKind = (typeof CEREMONY_KINDS)[number];

/** Exact members of DeviceKeyCeremonyTerminalStatusSchema. */
export const CEREMONY_TERMINAL_STATUSES = Object.freeze([
  "expired",
  "cancelled",
  "failed",
] as const);
export type CeremonyTerminalStatus = (typeof CEREMONY_TERMINAL_STATUSES)[number];

export type CapabilityDisposition = {
  /** Whether the control may be operated. */
  enabled: boolean;
  /** Why, in text. Required whenever enabled is false. */
  reason: string;
  /** Rendered as a real control, or as inert text. */
  rendering: "operable" | "disabled_with_reason";
};

/**
 * Account-level gate. Only an active account may operate product controls;
 * every other status is disabled with the reason stated.
 */
export function accountDisposition(status: AccountStatus): CapabilityDisposition {
  switch (status) {
    case "active":
      return { enabled: true, reason: "", rendering: "operable" };
    case "pending_owner_approval":
      return {
        enabled: false,
        reason: "This account is waiting for owner approval.",
        rendering: "disabled_with_reason",
      };
    case "suspended":
      return {
        enabled: false,
        reason: "This account is suspended.",
        rendering: "disabled_with_reason",
      };
    case "deletion_pending":
      return {
        enabled: false,
        reason: "This account is scheduled for deletion.",
        rendering: "disabled_with_reason",
      };
    case "deleted":
      return {
        enabled: false,
        reason: "This account has been deleted.",
        rendering: "disabled_with_reason",
      };
  }
}

/**
 * Device-level gate. A device must be active before it can carry a
 * bridge-signed request; enrollment and rotation are in-progress states, not
 * operable ones.
 */
export function deviceDisposition(status: DeviceStatus): CapabilityDisposition {
  switch (status) {
    case "active":
      return { enabled: true, reason: "", rendering: "operable" };
    case "enrollment_pending":
      return {
        enabled: false,
        reason: "This device is still enrolling.",
        rendering: "disabled_with_reason",
      };
    case "rotation_pending":
      return {
        enabled: false,
        reason: "This device is rotating its key.",
        rendering: "disabled_with_reason",
      };
    case "revoked":
      return {
        enabled: false,
        reason: "This device has been revoked.",
        rendering: "disabled_with_reason",
      };
  }
}

/**
 * Combined gate. Both the account and the device must be operable; the
 * narrower reason is surfaced so the Owner is told the actual obstacle rather
 * than a generic refusal.
 */
export function onboardingDisposition(input: {
  account: AccountStatus;
  device: DeviceStatus;
}): CapabilityDisposition {
  const account = accountDisposition(input.account);
  if (!account.enabled) return account;
  const device = deviceDisposition(input.device);
  if (!device.enabled) return device;
  return { enabled: true, reason: "", rendering: "operable" };
}

export function ceremonyTerminalText(status: CeremonyTerminalStatus): string {
  switch (status) {
    case "expired":
      return "This key ceremony expired. Nothing was changed.";
    case "cancelled":
      return "This key ceremony was cancelled. Nothing was changed.";
    case "failed":
      return "This key ceremony did not complete. Nothing was changed.";
  }
}

/**
 * Surfaces the order names that this product does not have. Recorded rather
 * than rendered as decorative controls.
 */
export const ONBOARDING_EXTERNAL_GAPS = Object.freeze([
  {
    row: "nonvalidating_node_information",
    absent_capability: "node operation or validator information surface",
    contract_evidence: "no node or validator concept exists in cloud-contracts",
    production_rendering: "DISABLED_TRUTHFUL",
  },
  {
    row: "wallet_onboarding",
    absent_capability: "wallet connection onboarding",
    contract_evidence:
      "product auth is device pairing and bridge signing; wallet SIWE is a rejected auth class",
    production_rendering: "DISABLED_TRUTHFUL",
  },
] as const);

/** No onboarding surface may ever ask for these. */
export const NEVER_REQUESTED_FROM_OWNER = Object.freeze([
  "validator_key",
  "wallet_seed",
  "private_key",
  "native_rpc_credential",
  "admin_capability",
  "secret_value",
] as const);
