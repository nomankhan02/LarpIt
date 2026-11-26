-- =============================================================================
-- LarpIt — Persistent Cross-Device Content Transfer Platform
-- Database Migration: 0001_initial_schema.sql
--
-- Architecture:
--   1. public.transfers        (Lightweight metadata, short code, ownership, retention, status)
--   2. public.transfer_payloads (1:1 separated heavy text/code content + byte integrity hash)
--   3. public.transfer_revisions (Immutable version audit log on updates)
--   4. Atomic RPC functions for collision-free creation, retrieval, update, and purging.
--   5. Strict Row Level Security (RLS) preventing public table dumps or enumeration.
-- =============================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- -----------------------------------------------------------------------------
-- 1. Domain Enums & Types
-- -----------------------------------------------------------------------------
DO $$ BEGIN
    CREATE TYPE public.retention_mode AS ENUM ('temporary', 'persistent', 'permanent');
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.deletion_status AS ENUM ('active', 'soft_deleted');
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE public.transfer_visibility AS ENUM ('public_code', 'private_owner', 'passphrase_protected');
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;

-- -----------------------------------------------------------------------------
-- 2. Table: public.transfers (Metadata Only — Fast Indexing & Enumeration-Safe)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.transfers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Normalized uppercase short retrieval code (e.g., 'K7X2P', 5 to 12 chars)
    short_code VARCHAR(12) NOT NULL,
    
    -- Owner ID (references auth.users; NULL for anonymous transfers)
    owner_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    
    -- Optional human-readable label/title for user history & search
    title VARCHAR(140),
    
    -- Content classification ('text/plain', 'code', 'json', 'markdown', etc.)
    content_type VARCHAR(64) NOT NULL DEFAULT 'text/plain',
    
    -- Syntax language hint for code blocks (e.g., 'typescript', 'python', 'sql', 'plaintext')
    language VARCHAR(32) NOT NULL DEFAULT 'plaintext',
    
    -- Exact byte length of UTF-8 content (enforced <= 512 KB)
    content_size_bytes INTEGER NOT NULL CHECK (content_size_bytes >= 0 AND content_size_bytes <= 524288),
    
    -- Exact character count
    char_count INTEGER NOT NULL DEFAULT 0 CHECK (char_count >= 0),
    
    -- Exact line count
    line_count INTEGER NOT NULL DEFAULT 1 CHECK (line_count >= 1),
    
    -- SHA-256 hex digest of the exact raw payload for end-to-end integrity verification
    content_sha256 CHAR(64) NOT NULL,
    
    -- Retention policy: 'temporary', 'persistent', or 'permanent'
    retention_mode public.retention_mode NOT NULL DEFAULT 'persistent',
    
    -- Expiration timestamp:
    -- MUST be non-null when retention_mode = 'temporary'
    -- MUST be null when retention_mode IN ('persistent', 'permanent')
    expires_at TIMESTAMPTZ,
    
    -- Access & visibility controls
    visibility public.transfer_visibility NOT NULL DEFAULT 'public_code',
    
    -- Optional SHA-256 / Argon2 / scrypt secret hash for passphrase-protected transfers
    access_secret_hash TEXT,
    
    -- Anonymous mutation token hash (allows the creator of an anonymous or device transfer
    -- to update/delete without exposing ownership to anyone who only knows short_code)
    manage_token_hash TEXT,
    
    -- Current version counter (incremented atomically on every content update)
    current_version INTEGER NOT NULL DEFAULT 1 CHECK (current_version >= 1),
    
    -- Deletion lifecycle:
    -- 'active'       -> retrievable if not expired
    -- 'soft_deleted' -> hidden from retrieval, retained in owner trash until restored or hard-purged
    -- Hard/permanent deletion removes the row from public.transfers (cascading to payloads & revisions)
    deletion_status public.deletion_status NOT NULL DEFAULT 'active',
    deleted_at TIMESTAMPTZ,
    
    -- Telemetry counters (never logs actual content)
    retrieval_count INTEGER NOT NULL DEFAULT 0 CHECK (retrieval_count >= 0),
    last_retrieved_at TIMESTAMPTZ,
    
    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Domain integrity constraints
    CONSTRAINT chk_short_code_format CHECK (short_code ~ '^[A-Z2-9]{5,12}$'),
    CONSTRAINT chk_retention_expiry CHECK (
        (retention_mode = 'temporary' AND expires_at IS NOT NULL)
        OR
        (retention_mode IN ('persistent', 'permanent') AND expires_at IS NULL)
    ),
    CONSTRAINT chk_deletion_timestamp CHECK (
        (deletion_status = 'active' AND deleted_at IS NULL)
        OR
        (deletion_status = 'soft_deleted' AND deleted_at IS NOT NULL)
    ),
    CONSTRAINT chk_passphrase_secret CHECK (
        (visibility != 'passphrase_protected')
        OR
        (visibility = 'passphrase_protected' AND access_secret_hash IS NOT NULL)
    )
);

-- Unique active short_code constraint (guarantees zero collisions across all transfers)
CREATE UNIQUE INDEX IF NOT EXISTS idx_transfers_short_code_unique
    ON public.transfers (short_code);

-- Fast lookup index for active short-code retrieval
CREATE INDEX IF NOT EXISTS idx_transfers_active_lookup
    ON public.transfers (short_code)
    WHERE deletion_status = 'active';

-- Owner history & filtering index (pagination by created_at DESC)
CREATE INDEX IF NOT EXISTS idx_transfers_owner_history
    ON public.transfers (owner_id, deletion_status, created_at DESC)
    WHERE owner_id IS NOT NULL;

-- Expiration sweep index for temporary transfers
CREATE INDEX IF NOT EXISTS idx_transfers_expiration_sweep
    ON public.transfers (expires_at)
    WHERE retention_mode = 'temporary' AND deletion_status = 'active';

-- -----------------------------------------------------------------------------
-- 3. Table: public.transfer_payloads (Separated Heavy Content Storage)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.transfer_payloads (
    transfer_id UUID PRIMARY KEY REFERENCES public.transfers(id) ON DELETE CASCADE,
    
    -- Exact verbatim content (preserves every byte, newline, CR/LF, tab, and Unicode sequence)
    raw_content TEXT NOT NULL,
    
    -- Version number synchronized with public.transfers.current_version
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    
    -- Optional Supabase Storage object path for future binary/file attachments
    attachment_storage_path TEXT,
    
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- -----------------------------------------------------------------------------
-- 4. Table: public.transfer_revisions (Version History on In-Place Code Updates)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.transfer_revisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    transfer_id UUID NOT NULL REFERENCES public.transfers(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version >= 1),
    raw_content TEXT NOT NULL,
    content_size_bytes INTEGER NOT NULL,
    content_sha256 CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (transfer_id, version)
);

CREATE INDEX IF NOT EXISTS idx_transfer_revisions_transfer
    ON public.transfer_revisions (transfer_id, version DESC);

-- -----------------------------------------------------------------------------
-- 5. Triggers for Automatic Timestamp & Integrity Synchronization
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.handle_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_transfers_updated_at ON public.transfers;
CREATE TRIGGER trg_transfers_updated_at
    BEFORE UPDATE ON public.transfers
    FOR EACH ROW
    EXECUTE FUNCTION public.handle_updated_at();

DROP TRIGGER IF EXISTS trg_transfer_payloads_updated_at ON public.transfer_payloads;
CREATE TRIGGER trg_transfer_payloads_updated_at
    BEFORE UPDATE ON public.transfer_payloads
    FOR EACH ROW
    EXECUTE FUNCTION public.handle_updated_at();

-- -----------------------------------------------------------------------------
-- 6. Atomic Database RPC Functions (Collision-Safe Creation & Concurrent Updates)
-- -----------------------------------------------------------------------------

-- Create transfer + payload atomically in a single transaction
CREATE OR REPLACE FUNCTION public.create_transfer_atomic(
    p_short_code VARCHAR(12),
    p_owner_id UUID,
    p_title VARCHAR(140),
    p_content_type VARCHAR(64),
    p_language VARCHAR(32),
    p_raw_content TEXT,
    p_content_size_bytes INTEGER,
    p_char_count INTEGER,
    p_line_count INTEGER,
    p_content_sha256 CHAR(64),
    p_retention_mode public.retention_mode,
    p_expires_at TIMESTAMPTZ,
    p_visibility public.transfer_visibility,
    p_access_secret_hash TEXT,
    p_manage_token_hash TEXT
)
RETURNS public.transfers
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_transfer public.transfers;
BEGIN
    INSERT INTO public.transfers (
        short_code,
        owner_id,
        title,
        content_type,
        language,
        content_size_bytes,
        char_count,
        line_count,
        content_sha256,
        retention_mode,
        expires_at,
        visibility,
        access_secret_hash,
        manage_token_hash,
        current_version,
        deletion_status
    ) VALUES (
        UPPER(TRIM(p_short_code)),
        p_owner_id,
        p_title,
        COALESCE(p_content_type, 'text/plain'),
        COALESCE(p_language, 'plaintext'),
        p_content_size_bytes,
        p_char_count,
        p_line_count,
        p_content_sha256,
        p_retention_mode,
        p_expires_at,
        COALESCE(p_visibility, 'public_code'),
        p_access_secret_hash,
        p_manage_token_hash,
        1,
        'active'
    )
    RETURNING * INTO v_transfer;

    INSERT INTO public.transfer_payloads (
        transfer_id,
        raw_content,
        version
    ) VALUES (
        v_transfer.id,
        p_raw_content,
        1
    );

    INSERT INTO public.transfer_revisions (
        transfer_id,
        version,
        raw_content,
        content_size_bytes,
        content_sha256
    ) VALUES (
        v_transfer.id,
        1,
        p_raw_content,
        p_content_size_bytes,
        p_content_sha256
    );

    RETURN v_transfer;
END;
$$;

-- Update existing transfer content in-place without changing short_code (Optimistic Concurrency Control)
CREATE OR REPLACE FUNCTION public.update_transfer_content_atomic(
    p_transfer_id UUID,
    p_raw_content TEXT,
    p_content_size_bytes INTEGER,
    p_char_count INTEGER,
    p_line_count INTEGER,
    p_content_sha256 CHAR(64),
    p_title VARCHAR(140) DEFAULT NULL,
    p_content_type VARCHAR(64) DEFAULT NULL,
    p_language VARCHAR(32) DEFAULT NULL,
    p_expected_version INTEGER DEFAULT NULL
)
RETURNS public.transfers
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_transfer public.transfers;
    v_next_version INTEGER;
BEGIN
    -- Lock metadata row for safe concurrent update
    SELECT * INTO v_transfer
    FROM public.transfers
    WHERE id = p_transfer_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'TRANSFER_NOT_FOUND';
    END IF;

    IF v_transfer.deletion_status != 'active' THEN
        RAISE EXCEPTION 'TRANSFER_DELETED';
    END IF;

    IF v_transfer.retention_mode = 'temporary' AND v_transfer.expires_at <= NOW() THEN
        RAISE EXCEPTION 'TRANSFER_EXPIRED';
    END IF;

    IF p_expected_version IS NOT NULL AND v_transfer.current_version != p_expected_version THEN
        RAISE EXCEPTION 'VERSION_CONFLICT';
    END IF;

    v_next_version := v_transfer.current_version + 1;

    UPDATE public.transfers
    SET
        content_size_bytes = p_content_size_bytes,
        char_count = p_char_count,
        line_count = p_line_count,
        content_sha256 = p_content_sha256,
        title = COALESCE(p_title, title),
        content_type = COALESCE(p_content_type, content_type),
        language = COALESCE(p_language, language),
        current_version = v_next_version,
        updated_at = NOW()
    WHERE id = p_transfer_id
    RETURNING * INTO v_transfer;

    UPDATE public.transfer_payloads
    SET
        raw_content = p_raw_content,
        version = v_next_version,
        updated_at = NOW()
    WHERE transfer_id = p_transfer_id;

    INSERT INTO public.transfer_revisions (
        transfer_id,
        version,
        raw_content,
        content_size_bytes,
        content_sha256
    ) VALUES (
        p_transfer_id,
        v_next_version,
        p_raw_content,
        p_content_size_bytes,
        p_content_sha256
    );

    RETURN v_transfer;
END;
$$;

-- Purge expired temporary transfers (can be invoked by pg_cron or scheduled backend job)
CREATE OR REPLACE FUNCTION public.purge_expired_temporary_transfers()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_deleted_count INTEGER;
BEGIN
    -- Never touches 'persistent' or 'permanent' transfers!
    WITH deleted AS (
        DELETE FROM public.transfers
        WHERE retention_mode = 'temporary'
          AND expires_at IS NOT NULL
          AND expires_at <= NOW()
        RETURNING id
    )
    SELECT COUNT(*) INTO v_deleted_count FROM deleted;

    RETURN v_deleted_count;
END;
$$;

-- -----------------------------------------------------------------------------
-- 7. Row Level Security (RLS) — Zero Unrestricted Public Access
-- -----------------------------------------------------------------------------
ALTER TABLE public.transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.transfer_payloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.transfer_revisions ENABLE ROW LEVEL SECURITY;

-- Force RLS even for table owners unless bypassed by service_role
ALTER TABLE public.transfers FORCE ROW LEVEL SECURITY;
ALTER TABLE public.transfer_payloads FORCE ROW LEVEL SECURITY;
ALTER TABLE public.transfer_revisions FORCE ROW LEVEL SECURITY;

-- Policy 1: Authenticated users can SELECT their own transfers directly (for History/Dashboard)
-- Anonymous/public users CANNOT query public.transfers directly (prevents enumeration of short_codes).
-- Public code lookup happens exclusively through the rate-limited server-side API route.
DROP POLICY IF EXISTS "Owners can view their own transfers" ON public.transfers;
CREATE POLICY "Owners can view their own transfers"
    ON public.transfers
    FOR SELECT
    TO authenticated
    USING (auth.uid() = owner_id);

-- Policy 2: Authenticated users can INSERT transfers where they are the owner
DROP POLICY IF EXISTS "Authenticated users can insert own transfers" ON public.transfers;
CREATE POLICY "Authenticated users can insert own transfers"
    ON public.transfers
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = owner_id);

-- Policy 3: Authenticated users can UPDATE their own transfers
DROP POLICY IF EXISTS "Owners can update their own transfers" ON public.transfers;
CREATE POLICY "Owners can update their own transfers"
    ON public.transfers
    FOR UPDATE
    TO authenticated
    USING (auth.uid() = owner_id)
    WITH CHECK (auth.uid() = owner_id);

-- Policy 4: Authenticated users can DELETE (permanent delete) their own transfers
DROP POLICY IF EXISTS "Owners can permanently delete their own transfers" ON public.transfers;
CREATE POLICY "Owners can permanently delete their own transfers"
    ON public.transfers
    FOR DELETE
    TO authenticated
    USING (auth.uid() = owner_id);

-- Payloads policies: Owners can read/modify payloads belonging to their own transfers
DROP POLICY IF EXISTS "Owners can view their own transfer payloads" ON public.transfer_payloads;
CREATE POLICY "Owners can view their own transfer payloads"
    ON public.transfer_payloads
    FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.transfers t
            WHERE t.id = transfer_payloads.transfer_id
              AND t.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "Owners can update their own transfer payloads" ON public.transfer_payloads;
CREATE POLICY "Owners can update their own transfer payloads"
    ON public.transfer_payloads
    FOR UPDATE
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.transfers t
            WHERE t.id = transfer_payloads.transfer_id
              AND t.owner_id = auth.uid()
        )
    );

-- Revisions policies: Owners can view revisions of their own transfers
DROP POLICY IF EXISTS "Owners can view their own transfer revisions" ON public.transfer_revisions;
CREATE POLICY "Owners can view their own transfer revisions"
    ON public.transfer_revisions
    FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.transfers t
            WHERE t.id = transfer_revisions.transfer_id
              AND t.owner_id = auth.uid()
        )
    );

-- Explicitly revoke direct anon table enumeration and grant required privileges
-- to service_role (backend server) and authenticated (governed by RLS policies).
REVOKE ALL ON public.transfers FROM anon;
REVOKE ALL ON public.transfer_payloads FROM anon;
REVOKE ALL ON public.transfer_revisions FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfers TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfer_payloads TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfer_revisions TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.transfers TO authenticated;
GRANT SELECT, UPDATE ON TABLE public.transfer_payloads TO authenticated;
GRANT SELECT ON TABLE public.transfer_revisions TO authenticated;
REVOKE EXECUTE ON FUNCTION public.create_transfer_atomic FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.update_transfer_content_atomic FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.purge_expired_temporary_transfers FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.create_transfer_atomic TO service_role;
GRANT EXECUTE ON FUNCTION public.update_transfer_content_atomic TO service_role;
GRANT EXECUTE ON FUNCTION public.purge_expired_temporary_transfers TO service_role;

