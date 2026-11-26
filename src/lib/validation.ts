import { z } from "zod";
import {
  MAX_CONTENT_SIZE_BYTES,
  MIN_CODE_LENGTH,
  MAX_CODE_LENGTH,
  normalizeShortCode,
  isValidShortCode,
} from "./code-generator";
import { TransferServiceError } from "./types";

/**
 * Minimum temporary expiration: 30 seconds
 * Maximum temporary expiration: 365 days (31,536,000 seconds)
 */
export const MIN_EXPIRATION_SECONDS = 30;
export const MAX_EXPIRATION_SECONDS = 31_536_000;

export const PRESET_EXPIRATION_SECONDS: Record<string, number> = {
  "10m": 10 * 60,
  "1h": 60 * 60,
  "24h": 24 * 60 * 60,
  "7d": 7 * 24 * 60 * 60,
};

export const createTransferSchema = z
  .object({
    /**
     * Exact raw content string.
     * Note: We NEVER call .trim() on rawContent so every leading/trailing space,
     * newline, indentation, and Unicode character is preserved verbatim.
     */
    rawContent: z.string({
      required_error: "Content is required",
      invalid_type_error: "Content must be a string",
    }),
    title: z
      .string()
      .max(140, "Title cannot exceed 140 characters")
      .optional()
      .nullable()
      .transform((val) => (val && val.trim().length > 0 ? val.trim() : null)),
    contentType: z
      .enum(["text/plain", "code", "markdown", "json"])
      .optional()
      .default("text/plain"),
    language: z
      .string()
      .max(32)
      .regex(/^[a-zA-Z0-9_+#.-]+$/, "Invalid language identifier")
      .optional()
      .default("plaintext"),
    retentionMode: z
      .enum(["temporary", "persistent", "permanent"])
      .optional(),
    expiresInSeconds: z
      .number()
      .int()
      .min(MIN_EXPIRATION_SECONDS, `Minimum expiration is ${MIN_EXPIRATION_SECONDS} seconds`)
      .max(MAX_EXPIRATION_SECONDS, "Maximum temporary expiration is 365 days")
      .optional()
      .nullable(),
    visibility: z
      .enum(["public_code", "private_owner", "passphrase_protected"])
      .optional()
      .default("public_code"),
    passphrase: z
      .string()
      .min(4, "Passphrase must be at least 4 characters")
      .max(128, "Passphrase cannot exceed 128 characters")
      .optional()
      .nullable(),
    customCodeLength: z
      .number()
      .int()
      .min(MIN_CODE_LENGTH)
      .max(MAX_CODE_LENGTH)
      .optional(),
  })
  .superRefine((data, ctx) => {
    if (data.rawContent.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["rawContent"],
        message: "Content cannot be empty",
      });
      return;
    }

    const byteLength = Buffer.byteLength(data.rawContent, "utf8");
    if (byteLength > MAX_CONTENT_SIZE_BYTES) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["rawContent"],
        message: `Content size (${byteLength} bytes) exceeds maximum limit of ${MAX_CONTENT_SIZE_BYTES} bytes (512 KB)`,
      });
    }

    if (data.visibility === "passphrase_protected" && (!data.passphrase || data.passphrase.length < 4)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["passphrase"],
        message: "A passphrase of at least 4 characters is required when visibility is passphrase_protected",
      });
    }
  });

export const updateTransferSchema = z
  .object({
    rawContent: z.string().optional(),
    title: z
      .string()
      .max(140, "Title cannot exceed 140 characters")
      .optional()
      .nullable()
      .transform((val) => (val === undefined ? undefined : val && val.trim().length > 0 ? val.trim() : null)),
    contentType: z.enum(["text/plain", "code", "markdown", "json"]).optional(),
    language: z
      .string()
      .max(32)
      .regex(/^[a-zA-Z0-9_+#.-]+$/, "Invalid language identifier")
      .optional(),
    retentionMode: z.enum(["temporary", "persistent", "permanent"]).optional(),
    expiresInSeconds: z
      .number()
      .int()
      .min(MIN_EXPIRATION_SECONDS)
      .max(MAX_EXPIRATION_SECONDS)
      .optional()
      .nullable(),
    visibility: z.enum(["public_code", "private_owner", "passphrase_protected"]).optional(),
    passphrase: z.string().min(4).max(128).optional().nullable(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.rawContent !== undefined) {
      if (data.rawContent.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["rawContent"],
          message: "Content cannot be empty",
        });
      } else {
        const byteLength = Buffer.byteLength(data.rawContent, "utf8");
        if (byteLength > MAX_CONTENT_SIZE_BYTES) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["rawContent"],
            message: `Content size (${byteLength} bytes) exceeds maximum limit of ${MAX_CONTENT_SIZE_BYTES} bytes (512 KB)`,
          });
        }
      }
    }
  });

export function parseAndValidateShortCode(rawCode: string): string {
  const normalized = normalizeShortCode(rawCode || "");
  if (!isValidShortCode(normalized)) {
    throw new TransferServiceError(
      "VALIDATION_ERROR",
      "Invalid retrieval code format. Codes are 5–12 alphanumeric characters (excluding 0, 1, I, O).",
      400
    );
  }
  return normalized;
}
