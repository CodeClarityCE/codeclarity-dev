// Removes keys and auth headers from anything headed for the scan record.

export const REDACTED = "[REDACTED]";

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "anthropic-api-key",
  "cookie",
  "set-cookie",
]);

export function isSensitiveHeader(name: string): boolean {
  return SENSITIVE_HEADERS.has(name.toLowerCase());
}

// Deep copy with sensitive header values and every known secret replaced.
export function redact<T>(value: T, secrets: string[]): T {
  const usable = secrets.filter((s) => typeof s === "string" && s.length >= 8);
  const scrub = (s: string): string => usable.reduce((acc, secret) => acc.split(secret).join(REDACTED), s);
  const walk = (v: unknown, inHeaders: boolean): unknown => {
    if (typeof v === "string") return scrub(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, false));
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, inner] of Object.entries(v)) {
        const key = scrub(k);
        if (inHeaders && isSensitiveHeader(k)) out[key] = REDACTED;
        else out[key] = walk(inner, k === "headers");
      }
      return out;
    }
    return v;
  };
  return walk(value, false) as T;
}
