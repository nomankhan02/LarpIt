export type RetentionMode = "temporary" | "persistent" | "permanent";
export type DeletionStatus = "active" | "soft_deleted";
export type TransferVisibility = "public_code" | "private_owner" | "passphrase_protected";

export type ExpirationPreset = "10m" | "1h" | "24h" | "7d" | "custom";

export interface TransferMetadata {
  id: string;
  shortCode: string;
  ownerId: string | null;
  title: string | null;
  contentType: string;
  language: string;
  contentSizeBytes: number;
  charCount: number;
  lineCount: number;
  contentSha256: string;
  retentionMode: RetentionMode;
  expiresAt: string | null;
  visibility: TransferVisibility;
  hasPassphrase: boolean;
  currentVersion: number;
  deletionStatus: DeletionStatus;
  deletedAt: string | null;
  retrievalCount: number;
  lastRetrievedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface TransferPayload {
  transferId: string;
  rawContent: string;
  version: number;
  attachmentStoragePath: string | null;
  updatedAt: string;
}

export interface TransferRevision {
  id: string;
  transferId: string;
  version: number;
  rawContent: string;
  contentSizeBytes: number;
  contentSha256: string;
  createdAt: string;
}

export interface TransferWithContent extends TransferMetadata {
  rawContent: string;
}

export interface CreateTransferResult {
  transfer: TransferWithContent;
  /**
   * Secret management token returned ONLY once on creation.
   * Allows updating or deleting a transfer even if created anonymously or from a CLI/device.
   */
  manageToken: string;
  /**
   * Ready-to-use native receiver trigger string (e.g. ";lrp:K7X2P;")
   */
  nativeTrigger: string;
}

export interface CreateTransferInput {
  rawContent: string;
  title?: string | null;
  contentType?: string;
  language?: string;
  retentionMode?: RetentionMode;
  /**
   * Duration in seconds for temporary transfers (e.g., 600 = 10m, 3600 = 1h, 86400 = 24h)
   */
  expiresInSeconds?: number | null;
  visibility?: TransferVisibility;
  passphrase?: string | null;
  ownerId?: string | null;
  customCodeLength?: number;
}

export interface UpdateTransferInput {
  rawContent?: string;
  title?: string | null;
  contentType?: string;
  language?: string;
  retentionMode?: RetentionMode;
  expiresInSeconds?: number | null;
  visibility?: TransferVisibility;
  passphrase?: string | null;
  expectedVersion?: number;
}

export interface ListTransfersQuery {
  ownerId?: string | null;
  manageTokens?: string[];
  search?: string;
  retentionMode?: RetentionMode | "all";
  deletionStatus?: DeletionStatus | "all";
  page?: number;
  pageSize?: number;
}

export interface PaginatedTransfers {
  items: TransferMetadata[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export type TransferErrorCode =
  | "VALIDATION_ERROR"
  | "CONTENT_TOO_LARGE"
  | "TRANSFER_NOT_FOUND"
  | "TRANSFER_EXPIRED"
  | "TRANSFER_DELETED"
  | "UNAUTHORIZED"
  | "PASSPHRASE_REQUIRED"
  | "INVALID_PASSPHRASE"
  | "VERSION_CONFLICT"
  | "CODE_COLLISION_EXHAUSTED"
  | "RATE_LIMITED"
  | "CONFIGURATION_ERROR"
  | "INTERNAL_ERROR";

export class TransferServiceError extends Error {
  public readonly code: TransferErrorCode;
  public readonly statusCode: number;

  constructor(code: TransferErrorCode, message: string, statusCode: number = 400) {
    super(message);
    this.name = "TransferServiceError";
    this.code = code;
    this.statusCode = statusCode;
  }
}
