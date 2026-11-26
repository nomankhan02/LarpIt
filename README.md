# LarpIt — Persistent Cross-Device Content Transfer Platform

LarpIt is a fast, byte-exact cross-device content-transfer system focused on persistent storage, cryptographic short-code retrieval, cross-device synchronization, and readiness for OS-level remote pasting.

## Architecture Highlights

1. **Separated Metadata & Content Schema** ([0001_initial_schema.sql](supabase/migrations/0001_initial_schema.sql)):
   - `public.transfers`: Lightweight indexed transfer metadata, short code, ownership, retention mode (`temporary`, `persistent`, `permanent`), deletion lifecycle (`active`, `soft_deleted`), byte count, line count, SHA-256 integrity hash, and access controls.
   - `public.transfer_payloads`: 1:1 separated raw text/code payload table (`ON DELETE CASCADE`) so listing, searching, and indexing never scan multi-hundred-kilobyte payloads.
   - `public.transfer_revisions`: Immutable version history audit log recorded whenever a transfer is updated in-place without changing its short code.
2. **Three Retention Modes**:
   - **Persistent (Default)**: Stored indefinitely until explicitly deleted (`expires_at = NULL`).
   - **Temporary**: Preset (`10m`, `1h`, `24h`, `7d`) or custom expiration duration; automatically rejected on expiry and purged via `purge_expired_temporary_transfers()`.
   - **Permanent-style**: No automatic expiration (`expires_at = NULL`), explicit user deletion only.
3. **Soft Deletion vs. Permanent Deletion**:
   - **Soft Deletion (`DELETE /api/transfers/[code]?permanent=false`)**: Transitions `deletion_status` to `soft_deleted`, immediately blocking retrieval (`410 Gone`) while keeping the transfer restorable in the owner's Trash.
   - **Permanent Deletion (`DELETE /api/transfers/[code]?permanent=true`)**: Irreversibly deletes the row from `public.transfers` and cascades deletion across `transfer_payloads` and `transfer_revisions`.
4. **Native Remote-Paste Receiver Protocol**:
   - Canonical trigger format: `;lrp:<CODE>;` (e.g. `;lrp:K7X2P9;`).
   - Dedicated low-latency resolution endpoint: `POST /api/receiver/resolve`.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Configure environment variables (optional locally; strictly required in production)
cp .env.example .env.local

# 3. Run automated verification suite
npm test

# 4. Start development server
npm run dev
```

## Production Deployment & Cloud Persistence Guarantees

- **Strict Cloud Database Enforcement**: In production (`NODE_ENV=production` or `VERCEL_ENV=production`), LarpIt strictly requires `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY`. The local disk fallback (`.larpit-data/local-db.json`) is disabled in production; missing cloud credentials immediately return `HTTP 503 CONFIGURATION_ERROR` so deployments never silently write to ephemeral serverless filesystems.
- **Distributed Multi-Instance Rate Limiting**:
  1. **Primary (Upstash Redis)**: When `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are set, rate limits are enforced globally across all Vercel edge/serverless instances via atomic Redis `INCR` + `PEXPIRE` pipelines.
  2. **Secondary Shared Fallback (Supabase PostgreSQL)**: When Upstash Redis is not configured, rate limits are shared across all instances using the PostgreSQL `public.rate_limit_buckets` table and `public.check_rate_limit_atomic` RPC.

## Database Backup and Recovery Recommendations

To ensure long-term durability for `persistent` and `permanent` transfers:

1. **Automated Daily Backups & Point-in-Time Recovery (PITR)**:
   - Enable **Supabase Pro Automated Daily Backups** and **Point-in-Time Recovery (PITR)** (Write-Ahead Log archiving) so the database can be restored to any second within the retention window.
2. **Logical Off-Site `pg_dump` Snapshots**:
   - Schedule a daily off-site encrypted backup of `public.transfers`, `public.transfer_payloads`, and `public.transfer_revisions` to independent object storage (e.g. AWS S3 / Cloudflare R2 / Backblaze B2):
     ```bash
     pg_dump "$SUPABASE_DB_URL" \
       --schema=public \
       --table=public.transfers \
       --table=public.transfer_payloads \
       --table=public.transfer_revisions \
       --format=custom \
       --file="larpit-backup-$(date +%F).dump"
     ```
3. **Accidental Deletion Recovery**:
   - **User-level**: Default deletion (`DELETE /api/transfers/[code]`) performs a **soft delete** (`deletion_status = 'soft_deleted'`), allowing immediate restoration via `PATCH /api/transfers/[code]` with `{ "action": "restore" }`.
   - **Operator-level**: For hard-deleted records or schema rollback, restore from PITR or logical dump into a staging database and verify `content_sha256` against `transfer_payloads.raw_content` to guarantee zero data corruption.
4. **Scheduled Temporary Transfer Cleanup**:
   - Run `SELECT public.purge_expired_temporary_transfers();` via Supabase `pg_cron` every 15 minutes (or trigger `GET /api/health` via Vercel Cron). This function strictly filters `WHERE retention_mode = 'temporary' AND expires_at <= NOW()` and never touches `persistent` or `permanent` records.

