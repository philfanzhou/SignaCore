import { describe, expect, it } from "vitest";
import { readPolicy } from "./delegationPolicy";

describe("delegation editor", () => {
  it("keeps callback and scope values in mixed-case API data", () => {
    const raw = JSON.stringify({
      Enabled: true,
      Rules: [{ Source: "A", Target: "B", Role: "reader", Tenant: "t",
        RoleCallback: "https://example.test/check", Scopes: ["read", "list"] }],
    });
    expect(readPolicy(raw)).toEqual({
      enabled: true,
      rules: [{ source: "A", target: "B", role: "reader", tenant: "t",
        roleCallback: "https://example.test/check", scopes: ["read", "list"] }],
    });
  });

  it("distinguishes disabled delegation from unreadable settings", () => {
    expect(readPolicy('{"enabled":false,"rules":[]}')).toEqual({ enabled: false, rules: [] });
    expect(readPolicy('{"enabled":true,"rules":[{}]}')).toBeNull();
    expect(readPolicy("")).toBeNull();
    expect(readPolicy("{}")).toBeNull();
  });
});
