import { NextResponse } from "next/server";
import { transferService } from "@/lib/db/transfer-repository";
import {
  assertDeployedDatabaseReady,
  isDeployedCloudRequired,
  isSupabaseAuthConfigured,
  isSupabaseConfigured,
} from "@/lib/supabase/server";
import { handleApiError } from "@/lib/api-helpers";

export const dynamic = "force-dynamic";

/**
 * GET /api/health
 * Returns operational status, active storage backend, and purges expired temporary transfers.
 * Fails clearly with 503 if deployed without Supabase credentials.
 */
export async function GET(): Promise<NextResponse> {
  try {
    assertDeployedDatabaseReady();
    const purgedExpiredCount = await transferService.purgeExpiredTemporaryTransfers();

    return NextResponse.json(
      {
        status: "ok",
        service: "larpit-transfer-engine",
        storageBackend: transferService.getStorageBackendName(),
        cloudDatabaseRequired: isDeployedCloudRequired(),
        supabaseDatabaseConnected: isSupabaseConfigured(),
        supabaseAuthConfigured: isSupabaseAuthConfigured(),
        purgedExpiredCount,
        timestamp: new Date().toISOString(),
      },
      {
        status: 200,
        headers: { "Cache-Control": "no-store" },
      }
    );
  } catch (err) {
    return handleApiError(err);
  }
}
