import { NextRequest, NextResponse } from "next/server";
import { TransferServiceError } from "./types";
import { globalRateLimiter, RateLimitConfig } from "./rate-limit";
import { safeLogger } from "./logger";

export function getClientIp(req: NextRequest): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0].trim();
  }
  const realIp = req.headers.get("x-real-ip");
  if (realIp) {
    return realIp.trim();
  }
  return "127.0.0.1";
}

export function extractManageToken(req: NextRequest): string | null {
  const headerToken = req.headers.get("x-larpit-manage-token");
  if (headerToken && headerToken.trim()) {
    return headerToken.trim();
  }
  const authHeader = req.headers.get("authorization");
  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token.startsWith("lrp_mgmt_")) {
      return token;
    }
  }
  return null;
}

export function extractPassphrase(req: NextRequest): string | null {
  const headerPass = req.headers.get("x-larpit-passphrase");
  if (headerPass !== null) {
    return headerPass;
  }
  return null;
}

export function enforceRateLimit(
  req: NextRequest,
  bucketPrefix: string,
  config: RateLimitConfig
): void {
  const ip = getClientIp(req);
  const key = `${bucketPrefix}:${ip}`;
  const result = globalRateLimiter.check(key, config);

    if(!result.allowed) {
    safeLogger.warn("rate_limit.exceeded", {
      bucketPrefix,
      retryAfterSeconds: result.retryAfterSeconds,
    });
    throw new TransferServiceError(
      "RATE_LIMITED",
      `Too many requests. Please wait ${result.retryAfterSeconds} seconds before trying again.`,
      429
    );
  }
}

export function handleApiError(error: unknown): NextResponse {
  if (error instanceof TransferServiceError) {
    const headers: Record<string, string> = {
      "Cache-Control": "no-store",
    };
    if (error.code === "RATE_LIMITED") {
      headers["Retry-After"] = "15";
    }
    return NextResponse.json(
      {
        error: {
          code: error.code,
          message: error.message,
        },
      },
      { status: error.statusCode, headers }
    );
  }

  safeLogger.error("api.unhandled_error", {
    errorName: error instanceof Error ? error.name : "Unknown",
    errorMessage: error instanceof Error ? error.message : String(error),
  });

  return NextResponse.json(
    {
      error: {
        code: "INTERNAL_ERROR",
        message: "An unexpected server error occurred.",
      },
    },
    { status: 500, headers: { "Cache-Control": "no-store" } }
  );
}
