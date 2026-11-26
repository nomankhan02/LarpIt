import { NextRequest, NextResponse } from "next/server";
import { transferService } from "@/lib/db/transfer-repository";
import { getAuthenticatedUserFromRequest } from "@/lib/supabase/server";
import { RATE_LIMIT_PROFILES } from "@/lib/rate-limit";
import {
  enforceRateLimit,
  extractManageToken,
  extractPassphrase,
  handleApiError,
} from "@/lib/api-helpers";
import { TransferWithContent } from "@/lib/types";
import { formatNativeTrigger } from "@/lib/code-generator";

/**
 * POST /api/receiver/resolve
 *
 * Dedicated ultra-low-overhead endpoint designed for a future Native OS Remote-Paste Receiver
 * (e.g. a lightweight Rust/Tauri/Go background keyboard-hook daemon on Windows/macOS/Linux).
 *
 * Workflow for future native receiver:
 * 1. User types `;lrp:K7X2P;` into Notepad, VS Code, Terminal, or a DM.
 * 2. Native daemon detects the `;lrp:<CODE>;` pattern via OS keyboard hook.
 * 3. Native daemon sends `POST /api/receiver/resolve` with `{ trigger: ";lrp:K7X2P;", passphrase?: "..." }`.
 * 4. Endpoint resolves exact raw content + byte length + SHA-256 checksum + backspace count needed
 *    to erase the typed trigger string before injecting the verbatim content at the cursor.
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  try {
    await enforceRateLimit(req, "code_lookup", RATE_LIMIT_PROFILES.CODE_LOOKUP);

    let body: { trigger?: string; code?: string; passphrase?: string };
    try {
      body = await req.json();
    } catch {
      return NextResponse.json(
        { error: { code: "VALIDATION_ERROR", message: "Invalid JSON payload." } },
        { status: 400 }
      );
    }

    const rawTriggerOrCode = (body.trigger ?? body.code ?? "").trim();
    const user = await getAuthenticatedUserFromRequest(req.headers.get("authorization"));
    const manageToken = extractManageToken(req);
    const passphrase = body.passphrase ?? extractPassphrase(req);

    const result = (await transferService.getTransferByCode(rawTriggerOrCode, {
      includeContent: true,
      actorUserId: user?.id ?? null,
      manageToken,
      passphrase,
    })) as TransferWithContent;

    const canonicalTrigger = formatNativeTrigger(result.shortCode);

    return NextResponse.json(
      {
        shortCode: result.shortCode,
        canonicalTrigger,
        triggerBackspaceCount: rawTriggerOrCode.length,
        rawContent: result.rawContent,
        contentType: result.contentType,
        language: result.language,
        contentSizeBytes: result.contentSizeBytes,
        charCount: result.charCount,
        lineCount: result.lineCount,
        contentSha256: result.contentSha256,
        currentVersion: result.currentVersion,
        retentionMode: result.retentionMode,
        expiresAt: result.expiresAt,
      },
      {
        status: 200,
        headers: {
          "Cache-Control": "no-store",
          "X-LarpIt-Short-Code": result.shortCode,
          "X-LarpIt-SHA256": result.contentSha256,
        },
      }
    );
  } catch (err) {
    return handleApiError(err);
  }
}
