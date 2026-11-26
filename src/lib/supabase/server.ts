import { createClient, SupabaseClient } from "@supabase/supabase-js";
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import { TransferServiceError } from "../types";

/**
 * Detects if a value placed in SUPABASE_SERVICE_ROLE_KEY is actually a public/anon key
 * (`sb_publishable_...`, identical to NEXT_PUBLIC_SUPABASE_ANON_KEY, or a JWT with role "anon").
 */
export function isAnonOrPublishableKey(key: string, anonKey?: string): boolean {
  const trimmed = key.trim();
  if (trimmed.startsWith("sb_publishable_")) {
    return true;
  }
  if (anonKey && trimmed === anonKey.trim()) {
    return true;
  }
  const parts = trimmed.split(".");
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(
        Buffer.from(parts[1], "base64url").toString("utf8")
      ) as { role?: string };
      if (payload?.role === "anon") {
        return true;
      }
    } catch {
      // Not a standard JWT; let Supabase validate it
    }
  }
  return false;
}

/**
 * Checks whether remote Supabase PostgreSQL credentials are configured.
 */
export function isSupabaseConfigured(): boolean {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  return Boolean(
    url &&
      serviceKey &&
      url.startsWith("http") &&
      !url.includes("your-project-ref") &&
      !serviceKey.includes("your-service-role-key")
  );
}

/**
 * Checks whether Supabase Auth client credentials (URL + Anon Key) are configured.
 */
export function isSupabaseAuthConfigured(): boolean {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  return Boolean(
    url &&
      anonKey &&
      url.startsWith("http") &&
      !url.includes("your-project-ref") &&
      !anonKey.includes("your-anon-key")
  );
}

/**
 * Returns true when running in a deployed/production environment where local
 * file-backed storage must never be silently used.
 * Local development (`npm run dev`) and tests (`npm test`) continue to allow local fallback.
 */
export function isDeployedCloudRequired(): boolean {
  if (process.env.LARPIT_ALLOW_LOCAL_FALLBACK === "true") {
    return false;
  }
  if (process.env.LARPIT_REQUIRE_CLOUD_DB === "true") {
    return true;
  }
  return (
    process.env.VERCEL === "1" ||
    process.env.VERCEL_ENV === "production" ||
    process.env.VERCEL_ENV === "preview" ||
    process.env.NODE_ENV === "production"
  );
}

/**
 * Fails clearly with HTTP 503 CONFIGURATION_ERROR if deployed without Supabase credentials,
 * preventing silent fallback to ephemeral local disk storage.
 */
export function assertDeployedDatabaseReady(): void {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY?.trim();

  if (serviceKey && isAnonOrPublishableKey(serviceKey, anonKey)) {
    throw new TransferServiceError(
      "CONFIGURATION_ERROR",
      "SUPABASE_SERVICE_ROLE_KEY is set to a public/anon key instead of a service_role or sb_secret_ key. Update SUPABASE_SERVICE_ROLE_KEY in your environment variables.",
      503
    );
  }

  if (!isDeployedCloudRequired()) {
    return;
  }

  const missing: string[] = [];

  if (!url || !url.startsWith("http") || url.includes("your-project-ref")) {
    missing.push("NEXT_PUBLIC_SUPABASE_URL");
  }
  if (!serviceKey || serviceKey.includes("your-service-role-key")) {
    missing.push("SUPABASE_SERVICE_ROLE_KEY");
  }

  if (missing.length > 0) {
    throw new TransferServiceError(
      "CONFIGURATION_ERROR",
      `Supabase cloud credentials are required in deployed environments. Missing: ${missing.join(
        ", "
      )}. Configure these environment variables in your deployment settings.`,
      503
    );
  }
}

/**
 * Server-only Supabase Admin Client using SUPABASE_SERVICE_ROLE_KEY.
 * Never import or expose this in client components.
 */
let cachedAdminClient: SupabaseClient | null = null;
let cachedAdminUrl: string | null = null;
let cachedAdminKey: string | null = null;

export function getSupabaseServiceClient(): SupabaseClient {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();

  if (!url || !serviceKey) {
    throw new TransferServiceError(
      "CONFIGURATION_ERROR",
      "Missing NEXT_PUBLIC_SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY environment variables.",
      503
    );
  }

  if (cachedAdminClient && cachedAdminUrl === url && cachedAdminKey === serviceKey) {
    return cachedAdminClient;
  }

  const isOpaqueSecretKey = serviceKey.startsWith("sb_secret_");

  cachedAdminUrl = url;
  cachedAdminKey = serviceKey;
  cachedAdminClient = createClient(url, serviceKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
    global: {
      fetch: (input, init) => {
        if (isOpaqueSecretKey && init?.headers) {
          const headers = new Headers(init.headers);
          if (headers.get("authorization") === `Bearer ${serviceKey}`) {
            headers.delete("authorization");
          }
          return fetch(input, { ...init, headers, cache: "no-store" });
        }
        return fetch(input, { ...init, cache: "no-store" });
      },
    },
  });

  return cachedAdminClient;
}

/**
 * Creates a request-scoped Supabase Server Client bound to Next.js cookies
 * for authenticating the currently logged-in user via Supabase Auth.
 */
export async function getAuthenticatedUserFromRequest(
  authHeader?: string | null
): Promise<{ id: string; email?: string } | null> {
  if (!isSupabaseAuthConfigured()) {
    return null;
  }

  const url = process.env.NEXT_PUBLIC_SUPABASE_URL!;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!;

  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token && !token.startsWith("lrp_mgmt_")) {
      try {
        const directClient = createClient(url, anonKey, {
          auth: { persistSession: false, autoRefreshToken: false },
        });
        const { data, error } = await directClient.auth.getUser(token);
        if (!error && data?.user) {
          return { id: data.user.id, email: data.user.email };
        }
      } catch {
        // Fall through to cookie check
      }
    }
  }

  try {
    const cookieStore = await cookies();
    const supabase = createServerClient(url, anonKey, {
      cookies: {
        getAll() {
          return cookieStore.getAll();
        },
        setAll(
          cookiesToSet: Array<{
            name: string;
            value: string;
            options?: Record<string, unknown>;
          }>
        ) {
          try {
            cookiesToSet.forEach(({ name, value, options }) =>
              cookieStore.set(name, value, options)
            );
          } catch {
            // Route Handler or RSC where setting cookies is ignored
          }
        },
      },
    });

    const { data, error } = await supabase.auth.getUser();
    if (!error && data?.user) {
      return { id: data.user.id, email: data.user.email };
    }
  } catch {
    // Outside request context (e.g. unit tests)
  }

  return null;
}
