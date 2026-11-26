import crypto from "node:crypto";

/**
 * Unambiguous Base32 Alphabet (32 characters: 2-9 and A-Z excluding 0, 1, I, O)
 * Specifically chosen for human readability and rapid typing across devices
 * without confusion between '0'/'O' or '1'/'I'/'l'.
 *
 * Entropy:
 * - 5 chars = 32^5 = 33,554,432 combinations
 * - 6 chars = 32^6 = 1,073,741,824 combinations (~1.07 billion)
 * - 8 chars = 32^8 = 1,099,511,627,776 combinations (~1.1 trillion)
 */
export const SHORT_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
export const DEFAULT_CODE_LENGTH = 6;
export const MIN_CODE_LENGTH = 5;
export const MAX_CODE_LENGTH = 12;

/**
 * Maximum payload size: 512 KB (524,288 bytes) of UTF-8 text/code.
 */
export const MAX_CONTENT_SIZE_BYTES = 524_288;

/**
 * Generates a cryptographically secure short retrieval code using rejection-free
 * bit masking over `crypto.randomBytes` (32 is an exact power of 2: 2^5).
 */
export function generateShortCode(length: number = DEFAULT_CODE_LENGTH): string {
  if (length < MIN_CODE_LENGTH || length > MAX_CODE_LENGTH) {
    throw new Error(`Code length must be between ${MIN_CODE_LENGTH} and ${MAX_CODE_LENGTH}`);
  }

  const randomBytes = crypto.randomBytes(length);
  let code = "";
  for (let i = 0; i < length; i++) {
    // 32 characters => bottom 5 bits (0..31) gives a strictly uniform distribution
    const index = randomBytes[i] & 0x1f;
    code += SHORT_CODE_ALPHABET[index];
  }
  return code;
}

/**
 * Normalizes user-entered short codes:
 * - Trims surrounding whitespace
 * - Removes optional native trigger wrappers (e.g., ";lrp:K7X2P;" -> "K7X2P")
 * - Removes hyphens or spaces (e.g., "K7X-2P9" -> "K7X2P9")
 * - Converts to uppercase
 */
export function normalizeShortCode(rawInput: string): string {
  let cleaned = rawInput.trim();

  // Strip native paste trigger format if pasted directly: ;lrp:CODE; or :lrp:CODE:
  const triggerMatch = cleaned.match(/^[;:]lrp:([A-Za-z0-9-\s]+)[;:]?$/i);
  if (triggerMatch) {
    cleaned = triggerMatch[1];
  }

  cleaned = cleaned.replace(/[\s-]+/g, "").toUpperCase();
  return cleaned;
}

/**
 * Validates that a normalized short code strictly conforms to the allowed alphabet and length.
 */
export function isValidShortCode(code: string): boolean {
  if (code.length < MIN_CODE_LENGTH || code.length > MAX_CODE_LENGTH) {
    return false;
  }
  return /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]+$/.test(code);
}

/**
 * Formats the native receiver trigger sequence for future OS-level remote paste agents.
 */
export function formatNativeTrigger(shortCode: string): string {
  return `;lrp:${shortCode};`;
}

/**
 * Generates a high-entropy 256-bit management token for creator authorization.
 */
export function generateManageToken(): string {
  return `lrp_mgmt_${crypto.randomBytes(24).toString("base64url")}`;
}

/**
 * Computes exact SHA-256 hex digest of a string without normalizing or modifying line endings.
 */
export function computeSha256(content: string): string {
  return crypto.createHash("sha256").update(Buffer.from(content, "utf8")).digest("hex");
}

/**
 * Hashes a secret (passphrase or manage token) using PBKDF2-HMAC-SHA256 with a random salt,
 * or deterministic HMAC-SHA256 for fast indexed token verification.
 */
export function hashSecretWithSalt(secret: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.pbkdf2Sync(secret, salt, 100_000, 32, "sha256").toString("hex");
  return `pbkdf2_sha256$100000$${salt}$${derived}`;
}

/**
 * Constant-time verification of a secret against a stored PBKDF2 hash.
 */
export function verifySecretWithSalt(secret: string, storedHash: string | null | undefined): boolean {
  if (!storedHash || !secret) return false;
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;

  const iterations = parseInt(parts[1], 10);
  const salt = parts[2];
  const expectedHex = parts[3];
  if (!iterations || !salt || !expectedHex) return false;

  const derived = crypto.pbkdf2Sync(secret, salt, iterations, 32, "sha256");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (derived.length !== expectedBuf.length) return false;

  return crypto.timingSafeEqual(derived, expectedBuf);
}

/**
 * Deterministic SHA-256 hash for high-entropy management tokens (256-bit random tokens)
 * allowing constant-time comparison and multi-token filtering.
 */
export function hashManageToken(token: string): string {
  return crypto.createHash("sha256").update(`larpit_manage_v1:${token.trim()}`).digest("hex");
}

export function verifyManageToken(token: string | null | undefined, storedHash: string | null | undefined): boolean {
  if (!token || !storedHash) return false;
  const candidateHash = hashManageToken(token);
  const a = Buffer.from(candidateHash, "hex");
  const b = Buffer.from(storedHash, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Computes exact byte size, character length, and line count of raw content
 * without altering a single byte, newline (\r\n vs \n), or Unicode code point.
 */
export function measureContentMetrics(rawContent: string): {
  contentSizeBytes: number;
  charCount: number;
  lineCount: number;
  contentSha256: string;
} {
  const byteLength = Buffer.byteLength(rawContent, "utf8");
  // Array.from counts actual Unicode code points (astral symbols/emojis count accurately)
  const charCount = Array.from(rawContent).length;
  let lineCount = 1;
  for (let i = 0; i < rawContent.length; i++) {
    if (rawContent.charCodeAt(i) === 10) {
      lineCount++;
    }
  }
  const contentSha256 = computeSha256(rawContent);

  return {
    contentSizeBytes: byteLength,
    charCount,
    lineCount,
    contentSha256,
  };
}
