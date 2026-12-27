export interface DelegationRule {
  source: string;
  target: string;
  tenant: string;
  role: string;
  roleCallback?: string | null;
  scopes: string[];
}

interface Policy {
  enabled: boolean;
  rules: DelegationRule[];
}

// The server accepts case-insensitive names. Preserve every rule when editing a single field.
export function readPolicy(raw?: string): Policy | null {
  try {
    const policy: Policy = JSON.parse(raw ?? "", (_, value) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) return value;
      return Object.fromEntries(Object.entries(value).map(([name, item]) => {
        const key = name.toLowerCase();
        return [key === "rolecallback" ? "roleCallback" : key, item];
      }));
    });
    if (typeof policy.enabled !== "boolean" || !Array.isArray(policy.rules)) return null;
    if (!policy.rules.every(rule => rule && Array.isArray(rule.scopes))) return null;
    return policy;
  } catch {
    return null;
  }
}
