import { NextRequest, NextResponse } from "next/server";
import { transferService } from "@/lib/db/transfer-repository";
import { getAuthenticatedUserFromRequest } from "@/lib/supabase/server";
import { RATE_LIMIT_PROFILES } from "@/lib/rate-limit";
import { enforceRateLimit, handleApiError } from "@/lib/api-helpers";
import { DeletionStatus, RetentionMode } from "@/lib/types";

export const dynamic = "force-dynamic";

/**
 * POST /api/transfers
 * Creates a new content transfer and generates a unique short code.
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  try {
    await enforceRateLimit(req, "create_transfer", RATE_LIMIT_PROFILES.CREATE_TRANSFER);

    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return NextResponse.json(
        {
          error: {
            code: "VALIDATION_ERROR",
            message: "Invalid JSON request body.",
          },
        },
        { status: 400 }
      );
    }

    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));

    const result = await transferService.createTransfer({
      rawContent: typeof body.rawContent === "string" ? body.rawContent : "",
      title: typeof body.title === "string" ? body.title : null,
      contentType: typeof body.contentType === "string" ? body.contentType : undefined,
      language: typeof body.language === "string" ? body.language : undefined,
      retentionMode:
        typeof body.retentionMode === "string"
          ? (body.retentionMode as RetentionMode)
          : undefined,
      expiresInSeconds:
        typeof body.expiresInSeconds === "number" ? body.expiresInSeconds : null,
      visibility:
        typeof body.visibility === "string"
          ? (body.visibility as "public_code" | "private_owner" | "passphrase_protected")
          : undefined,
      passphrase: typeof body.passphrase === "string" ? body.passphrase : null,
      ownerId: user?.id ?? null,
    });

    return NextResponse.json(result, {
      status: 201,
      headers: {
        "Cache-Control": "no-store",
        "X-LarpIt-Short-Code": result.transfer.shortCode,
      },
    });
  } catch (err) {
    return handleApiError(err);
  }
}

/**
 * GET /api/transfers
 * Lists, filters, and searches transfers belonging to the authenticated user
 * or matching supplied creator management tokens.
 */
export async function GET(req: NextRequest): Promise<NextResponse> {
  try {
    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));
    const { searchParams } = new URL(req.url);

    const search = searchParams.get("search") ?? undefined;
    const retentionParam = searchParams.get("retentionMode") ?? "all";
    const statusParam = searchParams.get("deletionStatus") ?? "active";
    const page = parseInt(searchParams.get("page") ?? "1", 10) || 1;
    const pageSize = parseInt(searchParams.get("pageSize") ?? "15", 10) || 15;

    // Also allow passing comma-separated device manageTokens in header `x-larpit-manage-tokens`
    const tokensHeader = req.headers.get("x-larpit-manage-tokens") ?? "";
    const manageTokens = tokensHeader
      .split(",")
      .map((t) => t.trim())
      .filter((t) => t.startsWith("lrp_mgmt_"));

    const result = await transferService.listTransfers({
      ownerId: user?.id ?? null,
      manageTokens,
      search,
      retentionMode: retentionParam as RetentionMode | "all",
      deletionStatus: statusParam as DeletionStatus | "all",
      page,
      pageSize,
    });

    return NextResponse.json(result, {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
