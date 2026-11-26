import { NextRequest, NextResponse } from "next/server";
import { transferService } from "@/lib/db/transfer-repository";
import { getAuthenticatedUserFromRequest } from "@/lib/supabase/server";
import { globalRateLimiter, RATE_LIMIT_PROFILES } from "@/lib/rate-limit";
import {
  enforceRateLimit,
  extractManageToken,
  extractPassphrase,
  getClientIp,
  handleApiError,
} from "@/lib/api-helpers";
import { RetentionMode, TransferServiceError, TransferWithContent } from "@/lib/types";
import { formatNativeTrigger } from "@/lib/code-generator";

export const dynamic = "force-dynamic";

interface RouteContext {
  params: Promise<{ code: string }>;
}

/**
 * GET /api/transfers/[code]
 * Retrieves transfer content or metadata by short code.
 *
 * Query parameters:
 * - `metadataOnly=true`: Returns only TransferMetadata without rawContent or incrementing counter.
 * - `format=raw`: Returns verbatim `text/plain; charset=utf-8` body (ideal for CLI, curl, or native receiver).
 */
export async function GET(req: NextRequest, context: RouteContext): Promise<NextResponse> {
  try {
    await enforceRateLimit(req, "code_lookup", RATE_LIMIT_PROFILES.CODE_LOOKUP);

    // Also check if IP is currently locked out from excessive failed code misses
    const clientIp = getClientIp(req);
    const missBucketKey = `failed_code_miss_check:${clientIp}`;
    const { searchParams } = new URL(req.url);
    const metadataOnly = searchParams.get("metadataOnly") === "true";
    const format = searchParams.get("format");

    const { code } = await context.params;
    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));
    const manageToken = extractManageToken(req);
    const passphrase = extractPassphrase(req);

    try {
      const result = await transferService.getTransferByCode(code, {
        includeContent: !metadataOnly,
        actorUserId: user?.id ?? null,
        manageToken,
        passphrase,
      });

      if (format === "raw" && !metadataOnly && "rawContent" in result) {
        const full = result as TransferWithContent;
        return new NextResponse(full.rawContent, {
          status: 200,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "X-LarpIt-Short-Code": full.shortCode,
            "X-LarpIt-Version": String(full.currentVersion),
            "X-LarpIt-SHA256": full.contentSha256,
            "X-LarpIt-Size-Bytes": String(full.contentSizeBytes),
            "X-LarpIt-Native-Trigger": formatNativeTrigger(full.shortCode),
          },
        });
      }

      return NextResponse.json(
        {
          transfer: result,
          nativeTrigger: formatNativeTrigger(result.shortCode),
        },
        {
          status: 200,
          headers: {
            "Cache-Control": "no-store",
            "X-LarpIt-Short-Code": result.shortCode,
            "X-LarpIt-Version": String(result.currentVersion),
            "X-LarpIt-SHA256": result.contentSha256,
          },
        }
      );
    } catch (lookupErr) {
      if (
        lookupErr instanceof TransferServiceError &&
        (lookupErr.code === "TRANSFER_NOT_FOUND" || lookupErr.code === "INVALID_PASSPHRASE")
      ) {
        const missStatus = globalRateLimiter.check(
          missBucketKey,
          RATE_LIMIT_PROFILES.FAILED_CODE_MISS
        );
        if (!missStatus.allowed) {
          throw new TransferServiceError(
            "RATE_LIMITED",
            `Too many invalid retrieval attempts. Locked for ${missStatus.retryAfterSeconds} seconds.`,
            429
          );
        }
      }
      throw lookupErr;
    }
  } catch (err) {
    return handleApiError(err);
  }
}

/**
 * PATCH /api/transfers/[code]
 * Updates existing transfer content, expiration/retention settings, title, or visibility
 * in-place WITHOUT changing its short retrieval code.
 * Also supports `action: "restore"` to restore a soft-deleted transfer.
 */
export async function PATCH(req: NextRequest, context: RouteContext): Promise<NextResponse> {
  try {
    await enforceRateLimit(req, "mutate_transfer", RATE_LIMIT_PROFILES.MUTATE_TRANSFER);

    const { code } = await context.params;
    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));
    const manageToken = extractManageToken(req);

    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return NextResponse.json(
        { error: { code: "VALIDATION_ERROR", message: "Invalid JSON body." } },
        { status: 400 }
      );
    }

    if (body.action === "restore") {
      const restored = await transferService.restoreTransferByCode(code, {
        userId: user?.id ?? null,
        manageToken,
      });
      return NextResponse.json(
        { transfer: restored },
        { status: 200, headers: { "Cache-Control": "no-store" } }
      );
    }

    const updated = await transferService.updateTransferByCode(
      code,
      {
        rawContent: typeof body.rawContent === "string" ? body.rawContent : undefined,
        title:
          body.title === null
            ? null
            : typeof body.title === "string"
            ? body.title
            : undefined,
        contentType: typeof body.contentType === "string" ? body.contentType : undefined,
        language: typeof body.language === "string" ? body.language : undefined,
        retentionMode:
          typeof body.retentionMode === "string"
            ? (body.retentionMode as RetentionMode)
            : undefined,
        expiresInSeconds:
          typeof body.expiresInSeconds === "number"
            ? body.expiresInSeconds
            : body.expiresInSeconds === null
            ? null
            : undefined,
        visibility:
          typeof body.visibility === "string"
            ? (body.visibility as "public_code" | "private_owner" | "passphrase_protected")
            : undefined,
        passphrase:
          typeof body.passphrase === "string"
            ? body.passphrase
            : body.passphrase === null
            ? null
            : undefined,
        expectedVersion:
          typeof body.expectedVersion === "number" ? body.expectedVersion : undefined,
      },
      {
        userId: user?.id ?? null,
        manageToken,
      }
    );

    return NextResponse.json(
      {
        transfer: updated,
        nativeTrigger: formatNativeTrigger(updated.shortCode),
      },
      { status: 200, headers: { "Cache-Control": "no-store" } }
    );
  } catch (err) {
    return handleApiError(err);
  }
}

/**
 * DELETE /api/transfers/[code]
 * Deletes a transfer.
 * - Default (`?permanent=false`): Soft deletion (marks `soft_deleted`, blocks code retrieval, keeps in owner trash).
 * - `?permanent=true`: Permanent deletion (irreversibly removes metadata, payload, and revisions).
 */
export async function DELETE(req: NextRequest, context: RouteContext): Promise<NextResponse> {
  try {
    await enforceRateLimit(req, "mutate_transfer", RATE_LIMIT_PROFILES.MUTATE_TRANSFER);

    const { code } = await context.params;
    const { searchParams } = new URL(req.url);
    const permanent = searchParams.get("permanent") === "true";

    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));
    const manageToken = extractManageToken(req);

    const result = await transferService.deleteTransferByCode(
      code,
      {
        userId: user?.id ?? null,
        manageToken,
      },
      { permanent }
    );

    return NextResponse.json(result, {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
