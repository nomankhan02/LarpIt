/**
 * Privacy-preserving structured logger.
 *
 * SECURITY RULE:
 * Never pass raw transferred content, passphrases, or management tokens into logger metadata.
 * The sanitizer explicitly strips banned keys (`rawContent`, `raw_content`, `content`,
 * `passphrase`, `manageToken`, `accessSecretHash`, `manage_token_hash`) if accidentally passed.
 */

const REDACTED_KEYS = new Set([
  "rawcontent",
  "raw_content",
  "content",
  "passphrase",
  "secret",
  "managetoken",
  "manage_token",
  "managetokenhash",
  "manage_token_hash",
  "accesssecrethash",
  "access_secret_hash",
  "authorization",
]);

export function sanitizeLogMeta(meta?: Record<string, unknown>): Record<string, unknown> {
  if (!meta) return {};
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    if (REDACTED_KEYS.has(key.toLowerCase())) {
      clean[key] = "[REDACTED_SENSITIVE]";
    } else if (value && typeof value === "object" && !Array.isArray(value)) {
      clean[key] = sanitizeLogMeta(value as Record<string, unknown>);
    } else {
      clean[key] = value;
    }
  }
  return clean;
}

export const safeLogger = {
  info(event: string, meta?: Record<string, unknown>) {
    if (process.env.NODE_ENV === "test") return;
    console.info(
      JSON.stringify({
        level: "info",
        timestamp: new Date().toISOString(),
        event,
        ...sanitizeLogMeta(meta),
      })
    );
  },
  warn(event: string, meta?: Record<string, unknown>) {
    if (process.env.NODE_ENV === "test") return;
    console.warn(
      JSON.stringify({
        level: "warn",
        timestamp: new Date().toISOString(),
        event,
        ...sanitizeLogMeta(meta),
      })
    );
  },
  error(event: string, meta?: Record<string, unknown>) {
    if (process.env.NODE_ENV === "test") return;
    console.error(
      JSON.stringify({
        level: "error",
        timestamp: new Date().toISOString(),
        event,
        ...sanitizeLogMeta(meta),
      })
    );
  },
};
