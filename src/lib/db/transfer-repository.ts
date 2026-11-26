import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  CreateTransferInput,
  CreateTransferResult,
  DeletionStatus,
  ListTransfersQuery,
  PaginatedTransfers,
  RetentionMode,
  TransferMetadata,
  TransferRevision,
  TransferServiceError,
  TransferVisibility,
  TransferWithContent,
  UpdateTransferInput,
} from "../types";
import {
  DEFAULT_CODE_LENGTH,
  formatNativeTrigger,
  generateManageToken,
  generateShortCode,
  hashManageToken,
  hashSecretWithSalt,
  measureContentMetrics,
  verifyManageToken,
  verifySecretWithSalt,
} from "../code-generator";
import {
  createTransferSchema,
  parseAndValidateShortCode,
  updateTransferSchema,
} from "../validation";
import {
  assertDeployedDatabaseReady,
  getSupabaseServiceClient,
  isSupabaseConfigured,
} from "../supabase/server";
import { safeLogger } from "../logger";

/**
 * Internal database row representation matching `public.transfers` in 0001_initial_schema.sql
 */
interface DbTransferRow {
  id: string;
  short_code: string;
  owner_id: string | null;
  title: string | null;
  content_type: string;
  language: string;
  content_size_bytes: number;
  char_count: number;
  line_count: number;
  content_sha256: string;
  retention_mode: RetentionMode;
  expires_at: string | null;
  visibility: TransferVisibility;
  access_secret_hash: string | null;
  manage_token_hash: string | null;
  current_version: number;
  deletion_status: DeletionStatus;
  deleted_at: string | null;
  retrieval_count: number;
  last_retrieved_at: string | null;
  created_at: string;
  updated_at: string;
}

interface DbPayloadRow {
  transfer_id: string;
  raw_content: string;
  version: number;
  attachment_storage_path: string | null;
  updated_at: string;
}

interface DbRevisionRow {
  id: string;
  transfer_id: string;
  version: number;
  raw_content: string;
  content_size_bytes: number;
  content_sha256: string;
  created_at: string;
}

interface LocalDatabaseState {
  transfers: Record<string, DbTransferRow>;
  shortCodeIndex: Record<string, string>; // short_code -> transfer_id
  payloads: Record<string, DbPayloadRow>;
  revisions: Record<string, DbRevisionRow[]>;
}

function throwOnSupabaseQueryError(
  error: { code?: string; message?: string } | null,
  operation: string
): void {
  if (!error) return;
  safeLogger.error(`transfer.${operation}_db_error`, {
    errorCode: error.code,
    errorMessage: error.message,
  });

  const msg = error.message ?? "Database query failed.";
  const codeTag = error.code ? `${error.code}: ` : "";
  if (
    error.code === "42501" ||
    /permission denied|row-level security|invalid api key/i.test(msg)
  ) {
    throw new TransferServiceError(
      "CONFIGURATION_ERROR",
      `Supabase denied access during ${operation} (${codeTag}${msg}). Ensure service_role has table privileges on public.transfers/transfer_payloads/transfer_revisions and SUPABASE_SERVICE_ROLE_KEY is valid.`,
      503
    );
  }

  throw new TransferServiceError(
    "INTERNAL_ERROR",
    `Database error during transfer ${operation} (${codeTag}${msg})`,
    500
  );
}

function mapDbRowToMetadata(row: DbTransferRow): TransferMetadata {
  return {
    id: row.id,
    shortCode: row.short_code,
    ownerId: row.owner_id,
    title: row.title,
    contentType: row.content_type,
    language: row.language,
    contentSizeBytes: row.content_size_bytes,
    charCount: row.char_count,
    lineCount: row.line_count,
    contentSha256: row.content_sha256,
    retentionMode: row.retention_mode,
    expiresAt: row.expires_at,
    visibility: row.visibility,
    hasPassphrase: Boolean(row.access_secret_hash),
    currentVersion: row.current_version,
    deletionStatus: row.deletion_status,
    deletedAt: row.deleted_at,
    retrievalCount: row.retrieval_count,
    lastRetrievedAt: row.last_retrieved_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Determines whether a transfer has expired at the given reference timestamp.
 * Only `temporary` transfers with a non-null `expires_at` can ever expire.
 * `persistent` and `permanent` transfers NEVER expire automatically.
 */
export function isTransferExpired(row: Pick<DbTransferRow, "retention_mode" | "expires_at">, nowMs: number = Date.now()): boolean {
  if (row.retention_mode !== "temporary") {
    return false;
  }
  if (!row.expires_at) {
    return false;
  }
  const expiresMs = new Date(row.expires_at).getTime();
  return expiresMs <= nowMs;
}

/**
 * Checks if caller is authorized to mutate (update, change expiration, soft-delete, hard-delete, restore)
 * a transfer.
 *
 * Authorization requires EITHER:
 * 1. Matching authenticated `owner_id`, OR
 * 2. Matching constant-time verified `manageToken` (created when the transfer was initialized).
 *
 * Notice: Merely knowing the short retrieval code is NEVER sufficient to mutate or delete a transfer!
 */
export function assertMutationAuthorized(
  row: DbTransferRow,
  actor: { userId?: string | null; manageToken?: string | null }
): void {
  const isOwner = Boolean(row.owner_id && actor.userId && row.owner_id === actor.userId);
  const hasValidManageToken = verifyManageToken(actor.manageToken, row.manage_token_hash);

  if (!isOwner && !hasValidManageToken) {
    throw new TransferServiceError(
      "UNAUTHORIZED",
      "You are not authorized to modify or delete this transfer. Ownership or a valid management token is required.",
      403
    );
  }
}

/**
 * Checks if caller is authorized to read/retrieve a transfer.
 */
export function assertRetrievalAuthorized(
  row: DbTransferRow,
  actor: {
    userId?: string | null;
    passphrase?: string | null;
    manageToken?: string | null;
  }
): void {
  const isOwner = Boolean(row.owner_id && actor.userId && row.owner_id === actor.userId);
  const hasValidManageToken = verifyManageToken(actor.manageToken, row.manage_token_hash);

  if (row.visibility === "private_owner") {
    if (!isOwner && !hasValidManageToken) {
      throw new TransferServiceError(
        "UNAUTHORIZED",
        "This transfer is private and restricted to its owner.",
        403
      );
    }
  }

  if (row.visibility === "passphrase_protected") {
    if (!isOwner && !hasValidManageToken) {
      if (!actor.passphrase) {
        throw new TransferServiceError(
          "PASSPHRASE_REQUIRED",
          "This transfer is protected by a passphrase.",
          401
        );
      }
      if (!verifySecretWithSalt(actor.passphrase, row.access_secret_hash)) {
        throw new TransferServiceError(
          "INVALID_PASSPHRASE",
          "Invalid passphrase for this transfer.",
          403
        );
      }
    }
  }
}

// =============================================================================
// Local File-Backed Relational Engine (Used when Supabase env vars are absent
// or during automated test suites, implementing the exact same constraints,
// separation of metadata & payloads, optimistic locking, and atomic code reservation)
// =============================================================================
class LocalRelationalEngine {
  private filePath: string;
  private state: LocalDatabaseState;
  private mutexQueue: Promise<unknown> = Promise.resolve();
  private persistToDisk: boolean;
  private ForcedCodeGeneratorForTesting: (() => string) | null = null;

  constructor(options?: { storageFilePath?: string; inMemoryOnly?: boolean }) {
    this.persistToDisk = !options?.inMemoryOnly;
    const dataDir = path.join(process.cwd(), ".larpit-data");
    this.filePath = options?.storageFilePath ?? path.join(dataDir, "local-db.json");
    this.state = {
      transfers: {},
      shortCodeIndex: {},
      payloads: {},
      revisions: {},
    };
    this.loadFromDisk();
  }

  public setCustomCodeGeneratorForTesting(fn: (() => string) | null): void {
    this.ForcedCodeGeneratorForTesting = fn;
  }

  public resetForTesting(): void {
    this.state = {
      transfers: {},
      shortCodeIndex: {},
      payloads: {},
      revisions: {},
    };
    if (this.persistToDisk && fs.existsSync(this.filePath)) {
      try {
        fs.unlinkSync(this.filePath);
      } catch {
        // Ignore cleanup errors
      }
    }
  }

  private loadFromDisk(): void {
    if (!this.persistToDisk) return;
    try {
      if (fs.existsSync(this.filePath)) {
        const raw = fs.readFileSync(this.filePath, "utf8");
        const parsed = JSON.parse(raw) as LocalDatabaseState;
        if (parsed && parsed.transfers && parsed.payloads) {
          this.state = parsed;
        }
      }
    } catch {
      // Start fresh if corrupted
    }
  }

  private saveToDisk(): void {
    if (!this.persistToDisk) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const tempPath = `${this.filePath}.${process.pid}.tmp`;
      fs.writeFileSync(tempPath, JSON.stringify(this.state), "utf8");
      fs.renameSync(tempPath, this.filePath);
    } catch {
      // Non-fatal in read-only environments
    }
  }

  /**
   * Serializes concurrent transactions inside the local engine so concurrent requests
   * never interleave or corrupt state.
   */
  public async runInTransaction<T>(work: (state: LocalDatabaseState) => T | Promise<T>): Promise<T> {
    const resultPromise = this.mutexQueue.then(async () => {
      this.loadFromDisk();
      const res = await work(this.state);
      this.saveToDisk();
      return res;
    });
    this.mutexQueue = resultPromise.catch(() => { });
    return resultPromise;
  }

  public nextCandidateCode(length: number): string {
    if (this.ForcedCodeGeneratorForTesting) {
      return this.ForcedCodeGeneratorForTesting();
    }
    return generateShortCode(length);
  }
}

// =============================================================================
// Unified Transfer Service (Seamless Supabase PostgreSQL + Local Engine)
// =============================================================================
export class TransferService {
  private localEngine: LocalRelationalEngine;

  constructor(options?: { inMemoryOnly?: boolean; storageFilePath?: string }) {
    this.localEngine = new LocalRelationalEngine(options);
  }

  public getStorageBackendName(): "supabase-postgres" | "local-relational-engine" {
    return isSupabaseConfigured() ? "supabase-postgres" : "local-relational-engine";
  }

  public setCustomCodeGeneratorForTesting(fn: (() => string) | null): void {
    this.localEngine.setCustomCodeGeneratorForTesting(fn);
  }

  public resetLocalDatabaseForTesting(): void {
    this.localEngine.resetForTesting();
  }

  /**
   * Resolves retention mode and expiration timestamp according to product rules:
   * - Authenticated users default to `persistent` (no automatic expiration).
   * - Explicit `persistent` or `permanent` ALWAYS sets `expires_at = null`.
   * - `temporary` requires a valid expiration duration (defaults to 24 hours if omitted).
   */
  private resolveRetentionAndExpiry(
    inputMode: RetentionMode | undefined,
    expiresInSeconds: number | null | undefined,
    isAuthenticated: boolean,
    nowMs: number = Date.now()
  ): { retentionMode: RetentionMode; expiresAt: string | null } {
    const defaultMode: RetentionMode = isAuthenticated ? "persistent" : "persistent";
    const retentionMode: RetentionMode = inputMode ?? defaultMode;

    if (retentionMode === "persistent" || retentionMode === "permanent") {
      return { retentionMode, expiresAt: null };
    }

    // Temporary mode
    const durationSec = expiresInSeconds && expiresInSeconds > 0 ? expiresInSeconds : 24 * 60 * 60;
    const expiresAt = new Date(nowMs + durationSec * 1000).toISOString();
    return { retentionMode: "temporary", expiresAt };
  }

  /**
   * 1. CREATE A TRANSFER + ATOMIC UNIQUE SHORT CODE RESERVATION
   */
  public async createTransfer(
    rawInput: CreateTransferInput,
    nowMs: number = Date.now()
  ): Promise<CreateTransferResult> {
    assertDeployedDatabaseReady();
    const parsed = createTransferSchema.safeParse(rawInput);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const isTooLarge = firstIssue?.message.includes("exceeds maximum limit");
      throw new TransferServiceError(
        isTooLarge ? "CONTENT_TOO_LARGE" : "VALIDATION_ERROR",
        firstIssue?.message ?? "Invalid transfer input",
        isTooLarge ? 413 : 400
      );
    }

    const data = parsed.data;
    const ownerId = rawInput.ownerId ?? null;
    const metrics = measureContentMetrics(data.rawContent);
    const { retentionMode, expiresAt } = this.resolveRetentionAndExpiry(
      data.retentionMode,
      data.expiresInSeconds,
      Boolean(ownerId),
      nowMs
    );

    const visibility: TransferVisibility = data.visibility ?? "public_code";
    if (visibility === "private_owner" && !ownerId) {
      throw new TransferServiceError(
        "VALIDATION_ERROR",
        "Private owner-only visibility requires an authenticated user account. Use passphrase protection for anonymous private transfers.",
        400
      );
    }

    const accessSecretHash =
      visibility === "passphrase_protected" && data.passphrase
        ? hashSecretWithSalt(data.passphrase)
        : null;

    const manageToken = generateManageToken();
    const manageTokenHash = hashManageToken(manageToken);
    const codeLength = data.customCodeLength ?? DEFAULT_CODE_LENGTH;
    const MAX_COLLISION_RETRIES = 12;

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      for (let attempt = 1; attempt <= MAX_COLLISION_RETRIES; attempt++) {
        // Escalate code length by +1 if multiple collisions ever happen under extreme load
        const effectiveLen = attempt > 6 ? Math.min(12, codeLength + 1) : codeLength;
        const candidateCode = generateShortCode(effectiveLen);

        const { data: createdRow, error } = await supabase.rpc("create_transfer_atomic", {
          p_short_code: candidateCode,
          p_owner_id: ownerId,
          p_title: data.title ?? null,
          p_content_type: data.contentType,
          p_language: data.language,
          p_raw_content: data.rawContent,
          p_content_size_bytes: metrics.contentSizeBytes,
          p_char_count: metrics.charCount,
          p_line_count: metrics.lineCount,
          p_content_sha256: metrics.contentSha256,
          p_retention_mode: retentionMode,
          p_expires_at: expiresAt,
          p_visibility: visibility,
          p_access_secret_hash: accessSecretHash,
          p_manage_token_hash: manageTokenHash,
        });

        if (!error && createdRow) {
          const row = (Array.isArray(createdRow) ? createdRow[0] : createdRow) as DbTransferRow;
          safeLogger.info("transfer.created", {
            transferId: row.id,
            shortCode: row.short_code,
            retentionMode: row.retention_mode,
            contentSizeBytes: row.content_size_bytes,
          });
          return {
            transfer: {
              ...mapDbRowToMetadata(row),
              rawContent: data.rawContent,
            },
            manageToken,
            nativeTrigger: formatNativeTrigger(row.short_code),
          };
        }

        // Check if unique constraint collision on short_code (Postgres 23505)
        if (error && (error.code === "23505" || error.message?.includes("idx_transfers_short_code_unique"))) {
          continue;
        }

        safeLogger.error("transfer.create_failed", {
          errorCode: error?.code,
          errorMessage: error?.message,
        });
        throw new TransferServiceError(
          "INTERNAL_ERROR",
          "Failed to persist transfer in database.",
          500
        );
      }

      throw new TransferServiceError(
        "CODE_COLLISION_EXHAUSTED",
        "Unable to reserve a unique short retrieval code after maximum retries.",
        503
      );
    }

    // Local Relational Engine Path (Atomic Transaction)
    return this.localEngine.runInTransaction((state) => {
      let reservedCode: string | null = null;

      for (let attempt = 1; attempt <= MAX_COLLISION_RETRIES; attempt++) {
        const effectiveLen = attempt > 6 ? Math.min(12, codeLength + 1) : codeLength;
        const candidate = this.localEngine.nextCandidateCode(effectiveLen);

        const existingId = state.shortCodeIndex[candidate];
        if (!existingId) {
          reservedCode = candidate;
          break;
        }

        // If the existing transfer with that code is an expired temporary transfer,
        // purge it first so its short code can be cleanly reclaimed.
        const existingRow = state.transfers[existingId];
        if (existingRow && isTransferExpired(existingRow, nowMs)) {
          delete state.transfers[existingId];
          delete state.payloads[existingId];
          delete state.revisions[existingId];
          delete state.shortCodeIndex[candidate];
          reservedCode = candidate;
          break;
        }
      }

      if (!reservedCode) {
        throw new TransferServiceError(
          "CODE_COLLISION_EXHAUSTED",
          "Unable to reserve a unique short retrieval code after maximum retries.",
          503
        );
      }

      const id = crypto.randomUUID();
      const nowIso = new Date(nowMs).toISOString();

      const transferRow: DbTransferRow = {
        id,
        short_code: reservedCode,
        owner_id: ownerId,
        title: data.title ?? null,
        content_type: data.contentType,
        language: data.language,
        content_size_bytes: metrics.contentSizeBytes,
        char_count: metrics.charCount,
        line_count: metrics.lineCount,
        content_sha256: metrics.contentSha256,
        retention_mode: retentionMode,
        expires_at: expiresAt,
        visibility,
        access_secret_hash: accessSecretHash,
        manage_token_hash: manageTokenHash,
        current_version: 1,
        deletion_status: "active",
        deleted_at: null,
        retrieval_count: 0,
        last_retrieved_at: null,
        created_at: nowIso,
        updated_at: nowIso,
      };

      const payloadRow: DbPayloadRow = {
        transfer_id: id,
        raw_content: data.rawContent,
        version: 1,
        attachment_storage_path: null,
        updated_at: nowIso,
      };

      const revisionRow: DbRevisionRow = {
        id: crypto.randomUUID(),
        transfer_id: id,
        version: 1,
        raw_content: data.rawContent,
        content_size_bytes: metrics.contentSizeBytes,
        content_sha256: metrics.contentSha256,
        created_at: nowIso,
      };

      state.transfers[id] = transferRow;
      state.shortCodeIndex[reservedCode] = id;
      state.payloads[id] = payloadRow;
      state.revisions[id] = [revisionRow];

      safeLogger.info("transfer.created", {
        transferId: id,
        shortCode: reservedCode,
        retentionMode,
        contentSizeBytes: metrics.contentSizeBytes,
      });

      return {
        transfer: {
          ...mapDbRowToMetadata(transferRow),
          rawContent: data.rawContent,
        },
        manageToken,
        nativeTrigger: formatNativeTrigger(reservedCode),
      };
    });
  }

  /**
   * 2. RETRIEVE TRANSFER BY SHORT CODE (Metadata only or Metadata + Raw Content)
   */
  public async getTransferByCode(
    rawCode: string,
    options?: {
      includeContent?: boolean;
      actorUserId?: string | null;
      passphrase?: string | null;
      manageToken?: string | null;
      incrementCounter?: boolean;
      nowMs?: number;
    }
  ): Promise<TransferWithContent | TransferMetadata> {
    assertDeployedDatabaseReady();
    const shortCode = parseAndValidateShortCode(rawCode);
    const includeContent = options?.includeContent ?? true;
    const incrementCounter = options?.incrementCounter ?? includeContent;
    const nowMs = options?.nowMs ?? Date.now();

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data: rowData, error } = await supabase
        .from("transfers")
        .select("*")
        .eq("short_code", shortCode)
        .maybeSingle();

      throwOnSupabaseQueryError(error, "retrieve");

      if (!rowData) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      const row = rowData as DbTransferRow;

      if (row.deletion_status === "soft_deleted") {
        throw new TransferServiceError(
          "TRANSFER_DELETED",
          `Transfer "${shortCode}" has been deleted.`,
          410
        );
      }

      if (isTransferExpired(row, nowMs)) {
        throw new TransferServiceError(
          "TRANSFER_EXPIRED",
          `Transfer "${shortCode}" expired at ${row.expires_at}.`,
          410
        );
      }

      // If only metadata is requested (e.g. checking if passphrase is required before prompting)
      if (!includeContent) {
        if (row.visibility === "private_owner") {
          assertRetrievalAuthorized(row, {
            userId: options?.actorUserId,
            manageToken: options?.manageToken,
          });
        }
        return mapDbRowToMetadata(row);
      }

      assertRetrievalAuthorized(row, {
        userId: options?.actorUserId,
        passphrase: options?.passphrase,
        manageToken: options?.manageToken,
      });

      const { data: payloadData, error: payloadError } = await supabase
        .from("transfer_payloads")
        .select("raw_content, version")
        .eq("transfer_id", row.id)
        .single();

      if (payloadError || !payloadData) {
        throw new TransferServiceError(
          "INTERNAL_ERROR",
          "Transfer payload could not be loaded.",
          500
        );
      }

      if (incrementCounter) {
        const nowIso = new Date(nowMs).toISOString();
        await supabase
          .from("transfers")
          .update({
            retrieval_count: row.retrieval_count + 1,
            last_retrieved_at: nowIso,
          })
          .eq("id", row.id);
        row.retrieval_count += 1;
        row.last_retrieved_at = nowIso;
      }

      return {
        ...mapDbRowToMetadata(row),
        rawContent: payloadData.raw_content,
      };
    }

    // Local Relational Engine Path
    return this.localEngine.runInTransaction((state) => {
      const id = state.shortCodeIndex[shortCode];
      const row = id ? state.transfers[id] : undefined;

      if (!row) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      if (row.deletion_status === "soft_deleted") {
        throw new TransferServiceError(
          "TRANSFER_DELETED",
          `Transfer "${shortCode}" has been deleted.`,
          410
        );
      }

      if (isTransferExpired(row, nowMs)) {
        throw new TransferServiceError(
          "TRANSFER_EXPIRED",
          `Transfer "${shortCode}" expired at ${row.expires_at}.`,
          410
        );
      }

      if (!includeContent) {
        if (row.visibility === "private_owner") {
          assertRetrievalAuthorized(row, {
            userId: options?.actorUserId,
            manageToken: options?.manageToken,
          });
        }
        return mapDbRowToMetadata(row);
      }

      assertRetrievalAuthorized(row, {
        userId: options?.actorUserId,
        passphrase: options?.passphrase,
        manageToken: options?.manageToken,
      });

      const payload = state.payloads[row.id];
      if (!payload) {
        throw new TransferServiceError(
          "INTERNAL_ERROR",
          "Transfer payload record is missing.",
          500
        );
      }

      if (incrementCounter) {
        row.retrieval_count += 1;
        row.last_retrieved_at = new Date(nowMs).toISOString();
      }

      return {
        ...mapDbRowToMetadata(row),
        rawContent: payload.raw_content,
      };
    });
  }

  /**
   * 3. UPDATE EXISTING TRANSFER CONTENT &/OR SETTINGS WITHOUT CHANGING ITS SHORT CODE
   */
  public async updateTransferByCode(
    rawCode: string,
    rawInput: UpdateTransferInput,
    actor: { userId?: string | null; manageToken?: string | null },
    nowMs: number = Date.now()
  ): Promise<TransferWithContent> {
    assertDeployedDatabaseReady();
    const shortCode = parseAndValidateShortCode(rawCode);
    const parsed = updateTransferSchema.safeParse(rawInput);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const isTooLarge = firstIssue?.message.includes("exceeds maximum limit");
      throw new TransferServiceError(
        isTooLarge ? "CONTENT_TOO_LARGE" : "VALIDATION_ERROR",
        firstIssue?.message ?? "Invalid update payload",
        isTooLarge ? 413 : 400
      );
    }

    const input = parsed.data;

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data: rowData, error: findErr } = await supabase
        .from("transfers")
        .select("*")
        .eq("short_code", shortCode)
        .maybeSingle();

      throwOnSupabaseQueryError(findErr, "update_lookup");

      if (!rowData) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      let row = rowData as DbTransferRow;
      assertMutationAuthorized(row, actor);

      if (row.deletion_status === "soft_deleted") {
        throw new TransferServiceError(
          "TRANSFER_DELETED",
          "Cannot update a deleted transfer. Restore it first.",
          410
        );
      }

      if (isTransferExpired(row, nowMs)) {
        throw new TransferServiceError(
          "TRANSFER_EXPIRED",
          "Cannot update an expired temporary transfer.",
          410
        );
      }

      // 3a. If rawContent is being updated, execute atomic versioned RPC
      if (input.rawContent !== undefined) {
        const metrics = measureContentMetrics(input.rawContent);
        const { data: updatedRow, error: rpcErr } = await supabase.rpc(
          "update_transfer_content_atomic",
          {
            p_transfer_id: row.id,
            p_raw_content: input.rawContent,
            p_content_size_bytes: metrics.contentSizeBytes,
            p_char_count: metrics.charCount,
            p_line_count: metrics.lineCount,
            p_content_sha256: metrics.contentSha256,
            p_title: input.title === undefined ? row.title : input.title,
            p_content_type: input.contentType ?? row.content_type,
            p_language: input.language ?? row.language,
            p_expected_version: input.expectedVersion ?? null,
          }
        );

        if (rpcErr) {
          if (rpcErr.message?.includes("VERSION_CONFLICT")) {
            throw new TransferServiceError(
              "VERSION_CONFLICT",
              "Concurrent modification detected: transfer version has changed.",
              409
            );
          }
          throw new TransferServiceError("INTERNAL_ERROR", rpcErr.message, 500);
        }
        row = (Array.isArray(updatedRow) ? updatedRow[0] : updatedRow) as DbTransferRow;
      }

      // 3b. If metadata/retention/visibility settings are also updated
      const metaUpdates: Partial<DbTransferRow> = {};
      let hasMetaUpdates = false;

      if (input.rawContent === undefined) {
        if (input.title !== undefined) {
          metaUpdates.title = input.title;
          hasMetaUpdates = true;
        }
        if (input.contentType !== undefined) {
          metaUpdates.content_type = input.contentType;
          hasMetaUpdates = true;
        }
        if (input.language !== undefined) {
          metaUpdates.language = input.language;
          hasMetaUpdates = true;
        }
      }

      if (input.retentionMode !== undefined || input.expiresInSeconds !== undefined) {
        const targetMode = input.retentionMode ?? row.retention_mode;
        const { retentionMode, expiresAt } = this.resolveRetentionAndExpiry(
          targetMode,
          input.expiresInSeconds,
          Boolean(row.owner_id),
          nowMs
        );
        metaUpdates.retention_mode = retentionMode;
        metaUpdates.expires_at = expiresAt;
        hasMetaUpdates = true;
      }

      if (input.visibility !== undefined) {
        if (input.visibility === "private_owner" && !row.owner_id) {
          throw new TransferServiceError(
            "VALIDATION_ERROR",
            "Private owner-only visibility requires an authenticated owner.",
            400
          );
        }
        metaUpdates.visibility = input.visibility;
        if (input.visibility === "passphrase_protected") {
          if (!input.passphrase && !row.access_secret_hash) {
            throw new TransferServiceError(
              "VALIDATION_ERROR",
              "Passphrase is required when enabling passphrase protection.",
              400
            );
          }
          if (input.passphrase) {
            metaUpdates.access_secret_hash = hashSecretWithSalt(input.passphrase);
          }
        } else {
          metaUpdates.access_secret_hash = null;
        }
        hasMetaUpdates = true;
      } else if (input.passphrase && row.visibility === "passphrase_protected") {
        metaUpdates.access_secret_hash = hashSecretWithSalt(input.passphrase);
        hasMetaUpdates = true;
      }

      if (hasMetaUpdates) {
        const { data: afterMeta, error: metaErr } = await supabase
          .from("transfers")
          .update(metaUpdates)
          .eq("id", row.id)
          .select("*")
          .single();

        if (metaErr || !afterMeta) {
          throw new TransferServiceError("INTERNAL_ERROR", "Failed to update transfer metadata.", 500);
        }
        row = afterMeta as DbTransferRow;
      }

      const { data: payloadData } = await supabase
        .from("transfer_payloads")
        .select("raw_content")
        .eq("transfer_id", row.id)
        .single();

      return {
        ...mapDbRowToMetadata(row),
        rawContent: payloadData?.raw_content ?? input.rawContent ?? "",
      };
    }

    // Local Relational Engine Path
    return this.localEngine.runInTransaction((state) => {
      const id = state.shortCodeIndex[shortCode];
      const row = id ? state.transfers[id] : undefined;

      if (!row) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      assertMutationAuthorized(row, actor);

      if (row.deletion_status === "soft_deleted") {
        throw new TransferServiceError(
          "TRANSFER_DELETED",
          "Cannot update a deleted transfer. Restore it first.",
          410
        );
      }

      if (isTransferExpired(row, nowMs)) {
        throw new TransferServiceError(
          "TRANSFER_EXPIRED",
          "Cannot update an expired temporary transfer.",
          410
        );
      }

      if (
        input.expectedVersion !== undefined &&
        row.current_version !== input.expectedVersion
      ) {
        throw new TransferServiceError(
          "VERSION_CONFLICT",
          `Version conflict: expected v${input.expectedVersion}, but current version is v${row.current_version}.`,
          409
        );
      }

      const nowIso = new Date(nowMs).toISOString();
      const payload = state.payloads[row.id];

      if (input.rawContent !== undefined) {
        const metrics = measureContentMetrics(input.rawContent);
        const nextVersion = row.current_version + 1;

        row.content_size_bytes = metrics.contentSizeBytes;
        row.char_count = metrics.charCount;
        row.line_count = metrics.lineCount;
        row.content_sha256 = metrics.contentSha256;
        row.current_version = nextVersion;

        payload.raw_content = input.rawContent;
        payload.version = nextVersion;
        payload.updated_at = nowIso;

        if (!state.revisions[row.id]) {
          state.revisions[row.id] = [];
        }
        state.revisions[row.id].push({
          id: crypto.randomUUID(),
          transfer_id: row.id,
          version: nextVersion,
          raw_content: input.rawContent,
          content_size_bytes: metrics.contentSizeBytes,
          content_sha256: metrics.contentSha256,
          created_at: nowIso,
        });
      }

      if (input.title !== undefined) {
        row.title = input.title;
      }
      if (input.contentType !== undefined) {
        row.content_type = input.contentType;
      }
      if (input.language !== undefined) {
        row.language = input.language;
      }

      if (input.retentionMode !== undefined || input.expiresInSeconds !== undefined) {
        const targetMode = input.retentionMode ?? row.retention_mode;
        const { retentionMode, expiresAt } = this.resolveRetentionAndExpiry(
          targetMode,
          input.expiresInSeconds,
          Boolean(row.owner_id),
          nowMs
        );
        row.retention_mode = retentionMode;
        row.expires_at = expiresAt;
      }

      if (input.visibility !== undefined) {
        if (input.visibility === "private_owner" && !row.owner_id) {
          throw new TransferServiceError(
            "VALIDATION_ERROR",
            "Private owner-only visibility requires an authenticated owner.",
            400
          );
        }
        row.visibility = input.visibility;
        if (input.visibility === "passphrase_protected") {
          if (!input.passphrase && !row.access_secret_hash) {
            throw new TransferServiceError(
              "VALIDATION_ERROR",
              "Passphrase is required when enabling passphrase protection.",
              400
            );
          }
          if (input.passphrase) {
            row.access_secret_hash = hashSecretWithSalt(input.passphrase);
          }
        } else {
          row.access_secret_hash = null;
        }
      } else if (input.passphrase && row.visibility === "passphrase_protected") {
        row.access_secret_hash = hashSecretWithSalt(input.passphrase);
      }

      row.updated_at = nowIso;

      safeLogger.info("transfer.updated", {
        transferId: row.id,
        shortCode: row.short_code,
        version: row.current_version,
        retentionMode: row.retention_mode,
      });

      return {
        ...mapDbRowToMetadata(row),
        rawContent: payload.raw_content,
      };
    });
  }

  /**
   * 4. DELETE OR RESTORE A TRANSFER
   *
   * Clear distinction between Soft Deletion and Permanent Deletion:
   * - Soft Deletion (`permanent = false`):
   *   Sets `deletion_status = 'soft_deleted'` and `deleted_at = NOW()`.
   *   Immediately blocks public retrieval by short code (returns 410 TRANSFER_DELETED),
   *   while retaining the transfer in the owner's Trash so accidental deletions can be restored.
   * - Permanent Deletion (`permanent = true`):
   *   Irreversibly removes the row from `public.transfers` and cascades deletion to
   *   `public.transfer_payloads` and `public.transfer_revisions`, freeing the short code.
   */
  public async deleteTransferByCode(
    rawCode: string,
    actor: { userId?: string | null; manageToken?: string | null },
    options?: { permanent?: boolean; nowMs?: number }
  ): Promise<{ shortCode: string; deletionType: "soft_deleted" | "permanently_deleted" }> {
    assertDeployedDatabaseReady();
    const shortCode = parseAndValidateShortCode(rawCode);
    const permanent = options?.permanent ?? false;
    const nowMs = options?.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data: rowData, error } = await supabase
        .from("transfers")
        .select("*")
        .eq("short_code", shortCode)
        .maybeSingle();

      throwOnSupabaseQueryError(error, "retrieve");

      if (!rowData) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      const row = rowData as DbTransferRow;
      assertMutationAuthorized(row, actor);

      if (permanent) {
        const { error: delErr } = await supabase
          .from("transfers")
          .delete()
          .eq("id", row.id);
        if (delErr) {
          throw new TransferServiceError("INTERNAL_ERROR", "Failed to permanently delete transfer.", 500);
        }
        safeLogger.info("transfer.permanently_deleted", {
          transferId: row.id,
          shortCode,
        });
        return { shortCode, deletionType: "permanently_deleted" };
      } else {
        const { error: softErr } = await supabase
          .from("transfers")
          .update({
            deletion_status: "soft_deleted",
            deleted_at: nowIso,
            updated_at: nowIso,
          })
          .eq("id", row.id);
        if (softErr) {
          throw new TransferServiceError("INTERNAL_ERROR", "Failed to soft-delete transfer.", 500);
        }
        safeLogger.info("transfer.soft_deleted", {
          transferId: row.id,
          shortCode,
        });
        return { shortCode, deletionType: "soft_deleted" };
      }
    }

    // Local Relational Engine Path
    return this.localEngine.runInTransaction((state) => {
      const id = state.shortCodeIndex[shortCode];
      const row = id ? state.transfers[id] : undefined;

      if (!row) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      assertMutationAuthorized(row, actor);

      if (permanent) {
        delete state.transfers[row.id];
        delete state.payloads[row.id];
        delete state.revisions[row.id];
        delete state.shortCodeIndex[shortCode];

        safeLogger.info("transfer.permanently_deleted", {
          transferId: row.id,
          shortCode,
        });
        return { shortCode, deletionType: "permanently_deleted" };
      } else {
        row.deletion_status = "soft_deleted";
        row.deleted_at = nowIso;
        row.updated_at = nowIso;

        safeLogger.info("transfer.soft_deleted", {
          transferId: row.id,
          shortCode,
        });
        return { shortCode, deletionType: "soft_deleted" };
      }
    });
  }

  /**
   * 5. RESTORE A SOFT-DELETED TRANSFER
   */
  public async restoreTransferByCode(
    rawCode: string,
    actor: { userId?: string | null; manageToken?: string | null },
    nowMs: number = Date.now()
  ): Promise<TransferMetadata> {
    assertDeployedDatabaseReady();
    const shortCode = parseAndValidateShortCode(rawCode);
    const nowIso = new Date(nowMs).toISOString();

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data: rowData, error } = await supabase
        .from("transfers")
        .select("*")
        .eq("short_code", shortCode)
        .maybeSingle();

      throwOnSupabaseQueryError(error, "retrieve");

      if (!rowData) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      const row = rowData as DbTransferRow;
      assertMutationAuthorized(row, actor);

      const { data: updated, error: restoreErr } = await supabase
        .from("transfers")
        .update({
          deletion_status: "active",
          deleted_at: null,
          updated_at: nowIso,
        })
        .eq("id", row.id)
        .select("*")
        .single();

      if (restoreErr || !updated) {
        throw new TransferServiceError("INTERNAL_ERROR", "Failed to restore transfer.", 500);
      }

      return mapDbRowToMetadata(updated as DbTransferRow);
    }

    return this.localEngine.runInTransaction((state) => {
      const id = state.shortCodeIndex[shortCode];
      const row = id ? state.transfers[id] : undefined;

      if (!row) {
        throw new TransferServiceError(
          "TRANSFER_NOT_FOUND",
          `No transfer found for code "${shortCode}".`,
          404
        );
      }

      assertMutationAuthorized(row, actor);

      row.deletion_status = "active";
      row.deleted_at = null;
      row.updated_at = nowIso;

      return mapDbRowToMetadata(row);
    });
  }

  /**
   * 6. LIST, SEARCH, AND FILTER TRANSFERS WITH PAGINATION
   *
   * Security rule:
   * Only returns transfers owned by the authenticated user (`ownerId`) OR matching
   * valid device `manageTokens` explicitly supplied by the creator's session.
   * Never exposes unrelated users' transfers.
   */
  public async listTransfers(
    query: ListTransfersQuery,
    nowMs: number = Date.now()
  ): Promise<PaginatedTransfers> {
    assertDeployedDatabaseReady();
    const page = Math.max(1, query.page ?? 1);
    const pageSize = Math.min(50, Math.max(1, query.pageSize ?? 15));
    const search = query.search?.trim().toLowerCase() || "";
    const retentionFilter = query.retentionMode ?? "all";
    const statusFilter = query.deletionStatus ?? "active";

    const manageTokenHashes = (query.manageTokens ?? [])
      .filter((t) => typeof t === "string" && t.startsWith("lrp_mgmt_"))
      .slice(0, 100)
      .map((t) => hashManageToken(t));

    if (!query.ownerId && manageTokenHashes.length === 0) {
      return {
        items: [],
        total: 0,
        page,
        pageSize,
        totalPages: 0,
      };
    }

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      let dbQuery = supabase.from("transfers").select("*", { count: "exact" });

      if (query.ownerId && manageTokenHashes.length > 0) {
        dbQuery = dbQuery.or(
          `owner_id.eq.${query.ownerId},manage_token_hash.in.(${manageTokenHashes.join(",")})`
        );
      } else if (query.ownerId) {
        dbQuery = dbQuery.eq("owner_id", query.ownerId);
      } else {
        dbQuery = dbQuery.in("manage_token_hash", manageTokenHashes);
      }

      if (statusFilter !== "all") {
        dbQuery = dbQuery.eq("deletion_status", statusFilter);
      }
      if (retentionFilter !== "all") {
        dbQuery = dbQuery.eq("retention_mode", retentionFilter);
      }
      if (search) {
        const cleanSearch = search.replace(/[%_]/g, "");
        dbQuery = dbQuery.or(
          `short_code.ilike.%${cleanSearch}%,title.ilike.%${cleanSearch}%,language.ilike.%${cleanSearch}%`
        );
      }

      const from = (page - 1) * pageSize;
      const to = from + pageSize - 1;

      const { data: rows, count, error } = await dbQuery
        .order("created_at", { ascending: false })
        .range(from, to);

      if (error) {
        throw new TransferServiceError("INTERNAL_ERROR", "Failed to list transfers.", 500);
      }

      const total = count ?? 0;
      return {
        items: ((rows ?? []) as DbTransferRow[]).map(mapDbRowToMetadata),
        total,
        page,
        pageSize,
        totalPages: Math.ceil(total / pageSize),
      };
    }

    // Local Relational Engine Path
    return this.localEngine.runInTransaction((state) => {
      const hashSet = new Set(manageTokenHashes);

      const filtered = Object.values(state.transfers).filter((row) => {
        const matchesOwner = Boolean(query.ownerId && row.owner_id === query.ownerId);
        const matchesToken = Boolean(
          row.manage_token_hash && hashSet.has(row.manage_token_hash)
        );

        if (!matchesOwner && !matchesToken) return false;

        // Exclude expired temporary transfers when filtering active transfers
        if (statusFilter === "active" && isTransferExpired(row, nowMs)) {
          return false;
        }

        if (statusFilter !== "all" && row.deletion_status !== statusFilter) {
          return false;
        }

        if (retentionFilter !== "all" && row.retention_mode !== retentionFilter) {
          return false;
        }

        if (search) {
          const codeMatch = row.short_code.toLowerCase().includes(search);
          const titleMatch = (row.title ?? "").toLowerCase().includes(search);
          const langMatch = row.language.toLowerCase().includes(search);
          const typeMatch = row.content_type.toLowerCase().includes(search);
          if (!codeMatch && !titleMatch && !langMatch && !typeMatch) {
            return false;
          }
        }

        return true;
      });

      filtered.sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
      );

      const total = filtered.length;
      const start = (page - 1) * pageSize;
      const pageItems = filtered.slice(start, start + pageSize).map(mapDbRowToMetadata);

      return {
        items: pageItems,
        total,
        page,
        pageSize,
        totalPages: Math.ceil(total / pageSize),
      };
    });
  }

  /**
   * 7. GET REVISION HISTORY FOR AN AUTHORIZED TRANSFER
   */
  public async getTransferRevisions(
    rawCode: string,
    actor: { userId?: string | null; manageToken?: string | null }
  ): Promise<TransferRevision[]> {
    assertDeployedDatabaseReady();
    const shortCode = parseAndValidateShortCode(rawCode);

    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data: rowData, error } = await supabase
        .from("transfers")
        .select("*")
        .eq("short_code", shortCode)
        .maybeSingle();

      if (error || !rowData) {
        throw new TransferServiceError("TRANSFER_NOT_FOUND", "Transfer not found.", 404);
      }

      const row = rowData as DbTransferRow;
      assertMutationAuthorized(row, actor);

      const { data: revRows, error: revErr } = await supabase
        .from("transfer_revisions")
        .select("*")
        .eq("transfer_id", row.id)
        .order("version", { ascending: false });

      if (revErr) {
        throw new TransferServiceError("INTERNAL_ERROR", "Failed to load revisions.", 500);
      }

      return ((revRows ?? []) as DbRevisionRow[]).map((r) => ({
        id: r.id,
        transferId: r.transfer_id,
        version: r.version,
        rawContent: r.raw_content,
        contentSizeBytes: r.content_size_bytes,
        contentSha256: r.content_sha256,
        createdAt: r.created_at,
      }));
    }

    return this.localEngine.runInTransaction((state) => {
      const id = state.shortCodeIndex[shortCode];
      const row = id ? state.transfers[id] : undefined;
      if (!row) {
        throw new TransferServiceError("TRANSFER_NOT_FOUND", "Transfer not found.", 404);
      }
      assertMutationAuthorized(row, actor);

      const revs = state.revisions[row.id] ?? [];
      return [...revs]
        .sort((a, b) => b.version - a.version)
        .map((r) => ({
          id: r.id,
          transferId: r.transfer_id,
          version: r.version,
          rawContent: r.raw_content,
          contentSizeBytes: r.content_size_bytes,
          contentSha256: r.content_sha256,
          createdAt: r.created_at,
        }));
    });
  }

  /**
   * 8. PURGE EXPIRED TEMPORARY TRANSFERS
   * Never touches `persistent` or `permanent` transfers.
   */
  public async purgeExpiredTemporaryTransfers(nowMs: number = Date.now()): Promise<number> {
    assertDeployedDatabaseReady();
    if (isSupabaseConfigured()) {
      const supabase = getSupabaseServiceClient();
      const { data, error } = await supabase.rpc("purge_expired_temporary_transfers");
      if (error) {
        throw new TransferServiceError("INTERNAL_ERROR", error.message, 500);
      }
      return Number(data ?? 0);
    }

    return this.localEngine.runInTransaction((state) => {
      let purgedCount = 0;
      for (const [id, row] of Object.entries(state.transfers)) {
        if (row.retention_mode === "temporary" && isTransferExpired(row, nowMs)) {
          delete state.shortCodeIndex[row.short_code];
          delete state.payloads[id];
          delete state.revisions[id];
          delete state.transfers[id];
          purgedCount++;
        }
      }
      return purgedCount;
    });
  }
}

export const transferService = new TransferService();
