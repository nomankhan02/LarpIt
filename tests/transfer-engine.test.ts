import { describe, it, expect, beforeEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { NextRequest } from "next/server";
import { TransferService } from "@/lib/db/transfer-repository";
import {
  generateShortCode,
  isValidShortCode,
  normalizeShortCode,
  computeSha256,
  MAX_CONTENT_SIZE_BYTES,
} from "@/lib/code-generator";
import { globalRateLimiter, RATE_LIMIT_PROFILES } from "@/lib/rate-limit";
import { sanitizeLogMeta } from "@/lib/logger";
import { POST as createTransferRoute, GET as listTransfersRoute } from "@/app/api/transfers/route";
import {
  GET as getTransferRoute,
  PATCH as patchTransferRoute,
  DELETE as deleteTransferRoute,
} from "@/app/api/transfers/[code]/route";
import { POST as resolveNativeTriggerRoute } from "@/app/api/receiver/resolve/route";

describe("LarpIt Core Backend, Database Engine, Security & API Verification", () => {
  let service: TransferService;
  const testDbFile = path.join(process.cwd(), ".larpit-data", "test-db.json");

  beforeEach(() => {
    globalRateLimiter.resetAll();
    if (fs.existsSync(testDbFile)) {
      try {
        fs.unlinkSync(testDbFile);
      } catch {
        // ignore
      }
    }
    service = new TransferService({ storageFilePath: testDbFile });
  });

  // ---------------------------------------------------------------------------
  // 1. Cryptographic Code Generation & Normalization
  // ---------------------------------------------------------------------------
  it("generates unambiguous Base32 short codes and normalizes native triggers", () => {
    for (let i = 0; i < 100; i++) {
      const code = generateShortCode(6);
      expect(code).toHaveLength(6);
      expect(isValidShortCode(code)).toBe(true);
      // Must never contain ambiguous 0, 1, I, O
      expect(code).not.toMatch(/[01IO]/);
    }

    expect(normalizeShortCode("  k7x-2p9 ")).toBe("K7X2P9");
    expect(normalizeShortCode(";lrp:k7x2p9;")).toBe("K7X2P9");
    expect(normalizeShortCode(":lrp:K7X2P9:")).toBe("K7X2P9");
  });

  // ---------------------------------------------------------------------------
  // 2. Creating & Retrieving Transfers + Persistent Across Reloads/Instances
  // ---------------------------------------------------------------------------
  it("creates persistent transfers by default and survives database reloads across devices", async () => {
    const sampleCode = "export const greeting = 'Hello from Device A';\n";
    const created = await service.createTransfer({
      rawContent: sampleCode,
      title: "greeting.ts",
      contentType: "code",
      language: "typescript",
      ownerId: "11111111-1111-1111-1111-111111111111",
    });

    expect(created.transfer.shortCode).toHaveLength(6);
    expect(created.transfer.retentionMode).toBe("persistent");
    expect(created.transfer.expiresAt).toBeNull();
    expect(created.manageToken).toMatch(/^lrp_mgmt_/);
    expect(created.nativeTrigger).toBe(`;lrp:${created.transfer.shortCode};`);

    // Simulate a brand new server instance / Device B reading from disk persistence
    const deviceBService = new TransferService({ storageFilePath: testDbFile });
    const retrieved = await deviceBService.getTransferByCode(created.transfer.shortCode);

    expect("rawContent" in retrieved && retrieved.rawContent).toBe(sampleCode);
    expect(retrieved.contentSha256).toBe(computeSha256(sampleCode));
    expect(retrieved.retrievalCount).toBe(1);
  });

  // ---------------------------------------------------------------------------
  // 3. Updating Existing Content In-Place Without Changing Short Code
  // ---------------------------------------------------------------------------
  it("updates transfer content and expiration settings in-place while preserving shortCode and recording revisions", async () => {
    const initial = await service.createTransfer({
      rawContent: "version 1 content",
      title: "Draft 1",
    });

    const code = initial.transfer.shortCode;

    const updated = await service.updateTransferByCode(
      code,
      {
        rawContent: "version 2 updated content\nwith second line",
        title: "Draft 2",
        retentionMode: "permanent",
        expectedVersion: 1,
      },
      { manageToken: initial.manageToken }
    );

    expect(updated.shortCode).toBe(code);
    expect(updated.currentVersion).toBe(2);
    expect(updated.rawContent).toBe("version 2 updated content\nwith second line");
    expect(updated.title).toBe("Draft 2");
    expect(updated.retentionMode).toBe("permanent");
    expect(updated.expiresAt).toBeNull();

    // Verify revision audit history
    const revisions = await service.getTransferRevisions(code, {
      manageToken: initial.manageToken,
    });
    expect(revisions).toHaveLength(2);
    expect(revisions[0].version).toBe(2);
    expect(revisions[1].version).toBe(1);
    expect(revisions[1].rawContent).toBe("version 1 content");

    // Verify optimistic concurrency version conflict detection
    await expect(
      service.updateTransferByCode(
        code,
        {
          rawContent: "stale update",
          expectedVersion: 1, // current is 2!
        },
        { manageToken: initial.manageToken }
      )
    ).rejects.toMatchObject({
      code: "VERSION_CONFLICT",
      statusCode: 409,
    });
  });

  // ---------------------------------------------------------------------------
  // 4. Soft Deletion vs. Permanent Deletion & Restoration
  // ---------------------------------------------------------------------------
  it("distinguishes soft deletion (restorable from trash) from permanent deletion (hard purge)", async () => {
    const created = await service.createTransfer({
      rawContent: "important config",
      ownerId: "22222222-2222-2222-2222-222222222222",
    });
    const code = created.transfer.shortCode;

    // 1. Soft delete
    const softDel = await service.deleteTransferByCode(
      code,
      { userId: "22222222-2222-2222-2222-222222222222" },
      { permanent: false }
    );
    expect(softDel.deletionType).toBe("soft_deleted");

    // Retrieval must now return 410 TRANSFER_DELETED
    await expect(service.getTransferByCode(code)).rejects.toMatchObject({
      code: "TRANSFER_DELETED",
      statusCode: 410,
    });

    // Must still appear in owner's soft_deleted trash list
    const trashList = await service.listTransfers({
      ownerId: "22222222-2222-2222-2222-222222222222",
      deletionStatus: "soft_deleted",
    });
    expect(trashList.items.some((i) => i.shortCode === code)).toBe(true);

    // 2. Restore from trash
    await service.restoreTransferByCode(code, {
      userId: "22222222-2222-2222-2222-222222222222",
    });
    const afterRestore = await service.getTransferByCode(code);
    expect("rawContent" in afterRestore && afterRestore.rawContent).toBe("important config");

    // 3. Permanent delete
    const hardDel = await service.deleteTransferByCode(
      code,
      { userId: "22222222-2222-2222-2222-222222222222" },
      { permanent: true }
    );
    expect(hardDel.deletionType).toBe("permanently_deleted");

    // Retrieval must now return 404 TRANSFER_NOT_FOUND
    await expect(service.getTransferByCode(code)).rejects.toMatchObject({
      code: "TRANSFER_NOT_FOUND",
      statusCode: 404,
    });
  });

  // ---------------------------------------------------------------------------
  // 5. Temporary Transfers Expiring Correctly While Persistent Transfers Never Expire
  // ---------------------------------------------------------------------------
  it("expires temporary transfers accurately while keeping persistent and permanent transfers untouched", async () => {
    const baseTime = 1_700_000_000_000;

    const tempTransfer = await service.createTransfer(
      {
        rawContent: "ephemeral OTP token",
        retentionMode: "temporary",
        expiresInSeconds: 600, // 10 minutes
      },
      baseTime
    );

    const persistentTransfer = await service.createTransfer(
      {
        rawContent: "long term SSH config",
        retentionMode: "persistent",
      },
      baseTime
    );

    // 5 minutes later: both are retrievable
    const fiveMinLater = baseTime + 5 * 60 * 1000;
    const okTemp = await service.getTransferByCode(tempTransfer.transfer.shortCode, {
      nowMs: fiveMinLater,
    });
    expect("rawContent" in okTemp && okTemp.rawContent).toBe("ephemeral OTP token");

    // 11 minutes later: temporary transfer is expired (410), persistent transfer is still alive
    const elevenMinLater = baseTime + 11 * 60 * 1000;
    await expect(
      service.getTransferByCode(tempTransfer.transfer.shortCode, {
        nowMs: elevenMinLater,
      })
    ).rejects.toMatchObject({
      code: "TRANSFER_EXPIRED",
      statusCode: 410,
    });

    // Far future (10 years later): persistent transfer still survives
    const tenYearsLater = baseTime + 10 * 365 * 24 * 60 * 60 * 1000;
    const okPersistent = await service.getTransferByCode(
      persistentTransfer.transfer.shortCode,
      { nowMs: tenYearsLater }
    );
    expect("rawContent" in okPersistent && okPersistent.rawContent).toBe("long term SSH config");

    // Running purge deletes only the expired temporary transfer
    const purgedCount = await service.purgeExpiredTemporaryTransfers(elevenMinLater);
    expect(purgedCount).toBe(1);
  });

  // ---------------------------------------------------------------------------
  // 6. Duplicate-Code Collision Prevention
  // ---------------------------------------------------------------------------
  it("automatically detects and resolves short-code collisions atomically", async () => {
    const sequence = ["AAAA22", "AAAA22", "AAAA22", "BBBB33"];
    let idx = 0;
    service.setCustomCodeGeneratorForTesting(() => sequence[idx++] ?? "CCCC44");

    const first = await service.createTransfer({ rawContent: "First payload" });
    expect(first.transfer.shortCode).toBe("AAAA22");

    // Next creation gets "AAAA22" twice (collision!) and automatically retries until "BBBB33"
    const second = await service.createTransfer({ rawContent: "Second payload" });
    expect(second.transfer.shortCode).toBe("BBBB33");

    service.setCustomCodeGeneratorForTesting(null);
  });

  // ---------------------------------------------------------------------------
  // 7. Byte-Exact Preservation: Large Multiline Code, CRLF/LF, Indentation & Unicode
  // ---------------------------------------------------------------------------
  it("preserves every character, tab, leading/trailing space, CRLF/LF newline, and Unicode sequence in large multiline blocks", async () => {
    const complexSegment =
      "  \t  // Leading whitespace & tab\r\n" +
      "function testUnicode() {\n" +
      '  const symbols = "🚀🔥漢字العربية∑∏∆∇≈≠≤≥╔═╗║╚╝\\0\\t\\r\\n";\n' +
      "  const emojiZWJ = '👨‍👩‍👧‍👦🏳️‍🌈';\n" +
      "    \t    \n" +
      "}\r\n\n  ";

    // Build a ~220 KB multiline code payload
    const largeMultilinePayload = complexSegment.repeat(1200);
    const expectedHash = computeSha256(largeMultilinePayload);

    const created = await service.createTransfer({
      rawContent: largeMultilinePayload,
      contentType: "code",
      language: "typescript",
    });

    const retrieved = await service.getTransferByCode(created.transfer.shortCode);
    expect("rawContent" in retrieved && retrieved.rawContent).toBe(largeMultilinePayload);
    expect(retrieved.contentSha256).toBe(expectedHash);
    expect(retrieved.contentSizeBytes).toBe(Buffer.byteLength(largeMultilinePayload, "utf8"));

    // Oversized payload (> 512 KB) must be rejected with 413 CONTENT_TOO_LARGE
    const oversized = "X".repeat(MAX_CONTENT_SIZE_BYTES + 100);
    await expect(service.createTransfer({ rawContent: oversized })).rejects.toMatchObject({
      code: "CONTENT_TOO_LARGE",
      statusCode: 413,
    });
  });

  // ---------------------------------------------------------------------------
  // 8. Unauthorized Access, Ownership Checks & Passphrase Protection
  // ---------------------------------------------------------------------------
  it("blocks unauthorized updates/deletions and enforces passphrase and owner-only access", async () => {
    // 8a. Passphrase-protected transfer
    const secretTransfer = await service.createTransfer({
      rawContent: "Production DB Root Credentials",
      visibility: "passphrase_protected",
      passphrase: "correct-horse-battery",
    });

    const code = secretTransfer.transfer.shortCode;

    // Missing passphrase -> 401 PASSPHRASE_REQUIRED
    await expect(service.getTransferByCode(code)).rejects.toMatchObject({
      code: "PASSPHRASE_REQUIRED",
      statusCode: 401,
    });

    // Wrong passphrase -> 403 INVALID_PASSPHRASE
    await expect(
      service.getTransferByCode(code, { passphrase: "wrong-password" })
    ).rejects.toMatchObject({
      code: "INVALID_PASSPHRASE",
      statusCode: 403,
    });

    // Correct passphrase -> 200 OK
    const unlocked = await service.getTransferByCode(code, {
      passphrase: "correct-horse-battery",
    });
    expect("rawContent" in unlocked && unlocked.rawContent).toBe(
      "Production DB Root Credentials"
    );

    // 8b. Knowing the short code or passphrase is NEVER enough to modify or delete
    await expect(
      service.updateTransferByCode(
        code,
        { rawContent: "hacked content" },
        { userId: "intruder-id", manageToken: "lrp_mgmt_invalidtoken" }
      )
    ).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      statusCode: 403,
    });

    await expect(
      service.deleteTransferByCode(code, { userId: "intruder-id" })
    ).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      statusCode: 403,
    });

    // 8c. Private owner-only transfer
    const ownerTransfer = await service.createTransfer({
      rawContent: "Private personal notes",
      visibility: "private_owner",
      ownerId: "owner-uuid-999",
    });

    await expect(
      service.getTransferByCode(ownerTransfer.transfer.shortCode, {
        actorUserId: "other-user-uuid",
      })
    ).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      statusCode: 403,
    });

    const ownerRead = await service.getTransferByCode(
      ownerTransfer.transfer.shortCode,
      { actorUserId: "owner-uuid-999" }
    );
    expect("rawContent" in ownerRead && ownerRead.rawContent).toBe("Private personal notes");
  });

  // ---------------------------------------------------------------------------
  // 9. Safe Concurrent Requests
  // ---------------------------------------------------------------------------
  it("handles 30 concurrent creation and retrieval requests safely without race conditions or duplicate codes", async () => {
    const concurrentCount = 30;
    const creations = await Promise.all(
      Array.from({ length: concurrentCount }, (_, i) =>
        service.createTransfer({
          rawContent: `Concurrent payload #${i} — ${crypto.randomUUID()}`,
          title: `Item ${i}`,
        })
      )
    );

    const codes = new Set(creations.map((c) => c.transfer.shortCode));
    expect(codes.size).toBe(concurrentCount);

    // Retrieve all 30 concurrently
    const retrievals = await Promise.all(
      creations.map((c) => service.getTransferByCode(c.transfer.shortCode))
    );

    retrievals.forEach((r, i) => {
      expect("rawContent" in r && r.rawContent).toBe(creations[i].transfer.rawContent);
    });
  });

  // ---------------------------------------------------------------------------
  // 10. Anti-Enumeration Rate Limiting & Privacy-Preserving Logging
  // ---------------------------------------------------------------------------
  it("enforces rate limiting against brute-force code guessing and strips private content from logs", async () => {
    // Verify logger redacts rawContent, passphrase, and manageToken
    const sanitized = sanitizeLogMeta({
      shortCode: "K7X2P9",
      rawContent: "SUPER_SECRET_PRIVATE_KEY",
      passphrase: "my-secret-passphrase",
      manageToken: "lrp_mgmt_secret",
      nested: {
        raw_content: "HIDDEN_CONTENT",
      },
    });
    expect(sanitized.rawContent).toBe("[REDACTED_SENSITIVE]");
    expect(sanitized.passphrase).toBe("[REDACTED_SENSITIVE]");
    expect(sanitized.manageToken).toBe("[REDACTED_SENSITIVE]");
    expect((sanitized.nested as Record<string, unknown>).raw_content).toBe(
      "[REDACTED_SENSITIVE]"
    );

    // Exhaust failed code miss rate limit (10 invalid code guesses per minute per IP)
    for (let i = 0; i < RATE_LIMIT_PROFILES.FAILED_CODE_MISS.maxRequests; i++) {
      const req = new NextRequest("http://localhost:3000/api/transfers/ZZZZZ9", {
        headers: { "x-forwarded-for": "203.0.113.55" },
      });
      const res = await getTransferRoute(req, {
        params: Promise.resolve({ code: "ZZZZZ9" }),
      });
      if (i < RATE_LIMIT_PROFILES.FAILED_CODE_MISS.maxRequests - 1) {
        expect(res.status).toBe(404);
      }
    }

    // The next brute-force attempt from the same IP is blocked with HTTP 429 RATE_LIMITED
    const blockedReq = new NextRequest("http://localhost:3000/api/transfers/ZZZZZ9", {
      headers: { "x-forwarded-for": "203.0.113.55" },
    });
    const blockedRes = await getTransferRoute(blockedReq, {
      params: Promise.resolve({ code: "ZZZZZ9" }),
    });
    expect(blockedRes.status).toBe(429);
    const blockedBody = await blockedRes.json();
    expect(blockedBody.error.code).toBe("RATE_LIMITED");
  });

  // ---------------------------------------------------------------------------
  // 11. End-to-End HTTP Route Handlers + Native Receiver Resolution Endpoint
  // ---------------------------------------------------------------------------
  it("executes full HTTP lifecycle via Next.js Route Handlers including native receiver trigger resolution", async () => {
    const createReq = new NextRequest("http://localhost:3000/api/transfers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": "198.51.100.10",
      },
      body: JSON.stringify({
        rawContent: "const remotePaste = true;\nconsole.log(remotePaste);",
        title: "Remote Paste Test",
        contentType: "code",
        language: "javascript",
        retentionMode: "persistent",
      }),
    });

    const createRes = await createTransferRoute(createReq);
    expect(createRes.status).toBe(201);
    const createdPayload = await createRes.json();
    const shortCode = createdPayload.transfer.shortCode;
    const manageToken = createdPayload.manageToken;

    // Resolve via future Native Receiver endpoint (`POST /api/receiver/resolve`)
    const triggerString = `;lrp:${shortCode};`;
    const receiverReq = new NextRequest("http://localhost:3000/api/receiver/resolve", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": "198.51.100.10",
      },
      body: JSON.stringify({ trigger: triggerString }),
    });

    const receiverRes = await resolveNativeTriggerRoute(receiverReq);
    expect(receiverRes.status).toBe(200);
    const receiverData = await receiverRes.json();
    expect(receiverData.shortCode).toBe(shortCode);
    expect(receiverData.triggerBackspaceCount).toBe(triggerString.length);
    expect(receiverData.rawContent).toBe(
      "const remotePaste = true;\nconsole.log(remotePaste);"
    );

    // Update via PATCH /api/transfers/[code]
    const patchReq = new NextRequest(
      `http://localhost:3000/api/transfers/${shortCode}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "x-larpit-manage-token": manageToken,
          "x-forwarded-for": "198.51.100.10",
        },
        body: JSON.stringify({
          rawContent: "const remotePaste = 'updated_v2';",
        }),
      }
    );
    const patchRes = await patchTransferRoute(patchReq, {
      params: Promise.resolve({ code: shortCode }),
    });
    expect(patchRes.status).toBe(200);
    const patchedData = await patchRes.json();
    expect(patchedData.transfer.currentVersion).toBe(2);
    expect(patchedData.transfer.shortCode).toBe(shortCode);

    // List via GET /api/transfers with manage token
    const listReq = new NextRequest(
      `http://localhost:3000/api/transfers?search=${shortCode}`,
      {
        headers: {
          "x-larpit-manage-tokens": manageToken,
          "x-forwarded-for": "198.51.100.10",
        },
      }
    );
    const listRes = await listTransfersRoute(listReq);
    expect(listRes.status).toBe(200);
    const listData = await listRes.json();
    expect(listData.items.some((item: { shortCode: string }) => item.shortCode === shortCode)).toBe(
      true
    );

    // Delete via DELETE /api/transfers/[code]?permanent=true
    const delReq = new NextRequest(
      `http://localhost:3000/api/transfers/${shortCode}?permanent=true`,
      {
        method: "DELETE",
        headers: {
          "x-larpit-manage-token": manageToken,
          "x-forwarded-for": "198.51.100.10",
        },
      }
    );
    const delRes = await deleteTransferRoute(delReq, {
      params: Promise.resolve({ code: shortCode }),
    });
    expect(delRes.status).toBe(200);
  });

  // ---------------------------------------------------------------------------
  // 12. PostgreSQL Migration & RLS Policy Verification
  // ---------------------------------------------------------------------------
  it("verifies database migration defines proper foreign keys, unique constraints, atomic RPCs, and strict RLS", () => {
    const sqlPath = path.join(
      process.cwd(),
      "supabase",
      "migrations",
      "0001_initial_schema.sql"
    );
    const sql = fs.readFileSync(sqlPath, "utf8");

    // Verify metadata and payload separation
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS public.transfers");
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS public.transfer_payloads");
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS public.transfer_revisions");

    // Verify foreign keys and cascade deletion
    expect(sql).toContain("REFERENCES public.transfers(id) ON DELETE CASCADE");

    // Verify unique index on short_code
    expect(sql).toContain("CREATE UNIQUE INDEX IF NOT EXISTS idx_transfers_short_code_unique");

    // Verify Row Level Security is enabled and forced on all tables
    expect(sql).toContain("ALTER TABLE public.transfers ENABLE ROW LEVEL SECURITY;");
    expect(sql).toContain("ALTER TABLE public.transfer_payloads ENABLE ROW LEVEL SECURITY;");
    expect(sql).toContain("ALTER TABLE public.transfers FORCE ROW LEVEL SECURITY;");

    // Verify anonymous enumeration is revoked and service_role granted table & RPC privileges
    expect(sql).toContain("REVOKE ALL ON public.transfers FROM anon;");
    expect(sql).toContain("REVOKE ALL ON public.transfer_payloads FROM anon;");
    expect(sql).toContain("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfers TO service_role;");
    expect(sql).toContain("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfer_payloads TO service_role;");
    expect(sql).toContain("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfer_revisions TO service_role;");
    expect(sql).toContain("GRANT EXECUTE ON FUNCTION public.create_transfer_atomic TO service_role;");
  });

  // ---------------------------------------------------------------------------
  // 13. Deployed Environment Cloud Guard & Supabase Storage Path Verification
  // ---------------------------------------------------------------------------
  it("fails clearly with 503 CONFIGURATION_ERROR in deployed environments without Supabase credentials", async () => {
    const prevVercel = process.env.VERCEL;
    process.env.VERCEL = "1";

    try {
      await expect(
        service.createTransfer({ rawContent: "cloud required test" })
      ).rejects.toMatchObject({
        code: "CONFIGURATION_ERROR",
        statusCode: 503,
      });

      const req = new NextRequest("http://localhost:3000/api/transfers", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-forwarded-for": "192.0.2.10",
        },
        body: JSON.stringify({ rawContent: "deployed without supabase" }),
      });

      const res = await createTransferRoute(req);
      expect(res.status).toBe(503);
      const body = await res.json();
      expect(body.error.code).toBe("CONFIGURATION_ERROR");
      expect(body.error.message).toContain("NEXT_PUBLIC_SUPABASE_URL");
      expect(body.error.message).toContain("SUPABASE_SERVICE_ROLE_KEY");
    } finally {
      if (prevVercel === undefined) delete process.env.VERCEL;
      else process.env.VERCEL = prevVercel;
    }
  });

  it("routes create, retrieve, update, and delete through Supabase when cloud credentials are configured", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const prevServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const origFetch = globalThis.fetch;

    process.env.NEXT_PUBLIC_SUPABASE_URL = "https://demo-project.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "sb_service_role_test_key";

    const cloudTransfers = new Map<string, Record<string, unknown>>();
    const cloudPayloads = new Map<string, { transfer_id: string; raw_content: string; version: number }>();
    const calledUrls: string[] = [];

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calledUrls.push(urlStr);
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : null;

      // 1. RPC create_transfer_atomic
      if (urlStr.includes("/rest/v1/rpc/create_transfer_atomic") && method === "POST") {
        const id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const nowIso = new Date().toISOString();
        const row = {
          id,
          short_code: body.p_short_code,
          owner_id: body.p_owner_id,
          title: body.p_title,
          content_type: body.p_content_type,
          language: body.p_language,
          content_size_bytes: body.p_content_size_bytes,
          char_count: body.p_char_count,
          line_count: body.p_line_count,
          content_sha256: body.p_content_sha256,
          retention_mode: body.p_retention_mode,
          expires_at: body.p_expires_at,
          visibility: body.p_visibility,
          access_secret_hash: body.p_access_secret_hash,
          manage_token_hash: body.p_manage_token_hash,
          current_version: 1,
          deletion_status: "active",
          deleted_at: null,
          retrieval_count: 0,
          last_retrieved_at: null,
          created_at: nowIso,
          updated_at: nowIso,
        };
        cloudTransfers.set(String(body.p_short_code), row);
        cloudPayloads.set(id, {
          transfer_id: id,
          raw_content: body.p_raw_content,
          version: 1,
        });
        return new Response(JSON.stringify(row), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      // 2. RPC update_transfer_content_atomic
      if (urlStr.includes("/rest/v1/rpc/update_transfer_content_atomic") && method === "POST") {
        const existing = Array.from(cloudTransfers.values()).find((r) => r.id === body.p_transfer_id);
        if (!existing) {
          return new Response(JSON.stringify({ message: "TRANSFER_NOT_FOUND" }), { status: 400 });
        }
        const nextVersion = Number(existing.current_version) + 1;
        existing.current_version = nextVersion;
        existing.content_size_bytes = body.p_content_size_bytes;
        existing.char_count = body.p_char_count;
        existing.line_count = body.p_line_count;
        existing.content_sha256 = body.p_content_sha256;
        cloudPayloads.set(String(existing.id), {
          transfer_id: String(existing.id),
          raw_content: body.p_raw_content,
          version: nextVersion,
        });
        return new Response(JSON.stringify(existing), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      // 3. SELECT / PATCH / DELETE on transfers
      if (urlStr.includes("/rest/v1/transfers")) {
        const parsedUrl = new URL(urlStr);
        const codeFilter = parsedUrl.searchParams.get("short_code")?.replace(/^eq\./, "");
        const idFilter = parsedUrl.searchParams.get("id")?.replace(/^eq\./, "");

        if (method === "GET") {
          const found = codeFilter
            ? cloudTransfers.get(codeFilter)
            : Array.from(cloudTransfers.values()).find((r) => r.id === idFilter);
          return new Response(JSON.stringify(found ?? null), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (method === "PATCH") {
          const found = Array.from(cloudTransfers.values()).find((r) => r.id === idFilter);
          if (found && body) {
            Object.assign(found, body);
          }
          return new Response(JSON.stringify(found ?? null), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (method === "DELETE") {
          for (const [k, v] of cloudTransfers.entries()) {
            if (v.id === idFilter) {
              cloudTransfers.delete(k);
              cloudPayloads.delete(String(v.id));
            }
          }
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
      }

      // 4. SELECT on transfer_payloads
      if (urlStr.includes("/rest/v1/transfer_payloads") && method === "GET") {
        const parsedUrl = new URL(urlStr);
        const idFilter = parsedUrl.searchParams.get("transfer_id")?.replace(/^eq\./, "");
        const payload = idFilter ? cloudPayloads.get(idFilter) : null;
        return new Response(JSON.stringify(payload ?? null), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ message: `Unhandled mock URL: ${urlStr}` }), { status: 404 });
    }) as typeof fetch;

    try {
      expect(service.getStorageBackendName()).toBe("supabase-postgres");

      // Create via Supabase
      const created = await service.createTransfer({
        rawContent: "Stored in Supabase cloud",
        retentionMode: "persistent",
      });
      expect(created.transfer.shortCode).toHaveLength(6);
      expect(calledUrls.some((u) => u.includes("demo-project.supabase.co/rest/v1/rpc/create_transfer_atomic"))).toBe(true);

      // Retrieve via Supabase
      const retrieved = await service.getTransferByCode(created.transfer.shortCode);
      expect("rawContent" in retrieved && retrieved.rawContent).toBe("Stored in Supabase cloud");

      // Update in-place via Supabase
      const updated = await service.updateTransferByCode(
        created.transfer.shortCode,
        { rawContent: "Updated in Supabase cloud v2", expectedVersion: 1 },
        { manageToken: created.manageToken }
      );
      expect(updated.currentVersion).toBe(2);
      expect(updated.rawContent).toBe("Updated in Supabase cloud v2");

      // Delete via Supabase
      const deleted = await service.deleteTransferByCode(
        created.transfer.shortCode,
        { manageToken: created.manageToken },
        { permanent: true }
      );
      expect(deleted.deletionType).toBe("permanently_deleted");
      expect(cloudTransfers.size).toBe(0);
    } finally {
      globalThis.fetch = origFetch;
      if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
      else process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
      if (prevServiceKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
      else process.env.SUPABASE_SERVICE_ROLE_KEY = prevServiceKey;
    }
  });

  // ---------------------------------------------------------------------------
  // 15. Regression: Immediate Create-Then-Retrieve & Surface Supabase 42501 Errors
  // ---------------------------------------------------------------------------
  it("immediately retrieves a newly created transfer via HTTP route using its exact returned code", async () => {
    const createReq = new NextRequest("http://localhost:3000/api/transfers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": "198.51.100.77",
      },
      body: JSON.stringify({
        rawContent: "Immediate retrieval regression payload",
        retentionMode: "persistent",
      }),
    });

    const createRes = await createTransferRoute(createReq);
    expect(createRes.status).toBe(201);
    const created = await createRes.json();
    const returnedCode: string = created.transfer.shortCode;
    expect(returnedCode).toMatch(/^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{6}$/);

    const getReq = new NextRequest(
      `http://localhost:3000/api/transfers/${encodeURIComponent(returnedCode)}`,
      {
        method: "GET",
        headers: {
          "x-forwarded-for": "198.51.100.77",
        },
      }
    );

    const getRes = await getTransferRoute(getReq, {
      params: Promise.resolve({ code: returnedCode }),
    });
    expect(getRes.status).toBe(200);
    const retrieved = await getRes.json();
    expect(retrieved.transfer.shortCode).toBe(returnedCode);
    expect(retrieved.transfer.rawContent).toBe("Immediate retrieval regression payload");
  });

  it("surfaces Supabase 42501 permission errors and publishable-key misconfiguration instead of masking them as 404 Not Found", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const prevServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const origFetch = globalThis.fetch;

    try {
      // 1. Misconfigured sb_publishable_ key in SUPABASE_SERVICE_ROLE_KEY fails clearly with 503
      process.env.NEXT_PUBLIC_SUPABASE_URL = "https://demo-project.supabase.co";
      process.env.SUPABASE_SERVICE_ROLE_KEY = "sb_publishable_wrong_key_here";

      await expect(service.getTransferByCode("7GZDHV")).rejects.toMatchObject({
        code: "CONFIGURATION_ERROR",
        statusCode: 503,
      });

      // 2. PostgREST 42501 permission denied on SELECT is surfaced as 503 CONFIGURATION_ERROR with the exact error code/message
      process.env.SUPABASE_SERVICE_ROLE_KEY = "sb_secret_valid_format_key";
      let capturedHeaders: Headers | null = null;
      globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        capturedHeaders = new Headers(init?.headers);
        return new Response(
          JSON.stringify({
            code: "42501",
            message: "permission denied for table transfers",
          }),
          {
            status: 403,
            headers: { "Content-Type": "application/json" },
          }
        );
      }) as typeof fetch;

      await expect(service.getTransferByCode("7GZDHV")).rejects.toMatchObject({
        code: "CONFIGURATION_ERROR",
        statusCode: 503,
        message: expect.stringContaining("42501: permission denied for table transfers"),
      });

      // 3. Verify sb_secret_ key is sent in apikey header and NOT as an invalid Bearer JWT
      expect(capturedHeaders).not.toBeNull();
      expect(capturedHeaders!.get("apikey")).toBe("sb_secret_valid_format_key");
      expect(capturedHeaders!.get("authorization")).toBeNull();
    } finally {
      globalThis.fetch = origFetch;
      if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
      else process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
      if (prevServiceKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
      else process.env.SUPABASE_SERVICE_ROLE_KEY = prevServiceKey;
    }
  });
});
