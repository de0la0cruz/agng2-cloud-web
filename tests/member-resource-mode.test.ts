import { describe, expect, it } from "vitest";

import { initialMemberResourceValue } from "../lib/use-member-resource";

describe("member resource mode isolation", () => {
  it("never initializes live or unconfigured resources from deterministic mock projections", () => {
    const mock = [{ id: "mock-secret-looking-projection" }];
    const empty: readonly { id: string }[] = [];
    expect(initialMemberResourceValue(false, mock, empty)).toBe(empty);
    expect(initialMemberResourceValue(true, mock, empty)).toBe(mock);
  });
});
