-- =============================================================================
-- Logbook (AALMS) — Idempotent Migration: 30-day Sliding Sessions + Google Login
-- =============================================================================
-- Safe to run on an existing Supabase / Arianet database without losing data.
-- =============================================================================

ALTER TABLE public.users ADD COLUMN IF NOT EXISTS google_sub text;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub
  ON public.users (google_sub)
  WHERE google_sub IS NOT NULL AND length(trim(google_sub)) > 0;

ALTER TABLE public.lb_sessions
  ALTER COLUMN expires_at SET DEFAULT (now() + interval '30 days');

-- Issue a 256-bit CSPRNG session token with 30-day lifetime
CREATE OR REPLACE FUNCTION public._lb_create_session(p_user_id uuid)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
  v_raw_token text;
BEGIN
  DELETE FROM public.lb_sessions WHERE expires_at <= now();

  v_raw_token := 'lbs_' || encode(extensions.gen_random_bytes(32), 'hex');
  INSERT INTO public.lb_sessions (token_hash, user_id, expires_at)
  VALUES (public._lb_sha256_hex(v_raw_token), p_user_id, now() + interval '30 days');

  RETURN v_raw_token;
END;
$$;

-- Verify session token and apply sliding expiration renewal (< 15d remaining -> extend to 30d)
CREATE OR REPLACE FUNCTION public._lb_require_session(
  p_token text,
  p_require_password_updated boolean DEFAULT true
)
RETURNS public.users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
  v_user_id uuid;
  v_expires_at timestamp with time zone;
  v_token_hash text;
  v_user public.users%ROWTYPE;
BEGIN
  IF p_token IS NULL OR length(trim(p_token)) = 0 THEN
    RAISE EXCEPTION 'UNAUTHORIZED: Missing or invalid session token' USING ERRCODE = '42501';
  END IF;

  DELETE FROM public.lb_sessions WHERE expires_at <= now();

  v_token_hash := public._lb_sha256_hex(trim(p_token));

  SELECT s.user_id, s.expires_at INTO v_user_id, v_expires_at
  FROM public.lb_sessions s
  WHERE s.token_hash = v_token_hash
    AND s.expires_at > now()
  LIMIT 1;

  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'UNAUTHORIZED: Session expired' USING ERRCODE = '42501';
  END IF;

  IF v_expires_at < (now() + interval '15 days') THEN
    UPDATE public.lb_sessions
    SET expires_at = now() + interval '30 days'
    WHERE token_hash = v_token_hash;
  END IF;

  SELECT * INTO v_user FROM public.users WHERE id = v_user_id LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'UNAUTHORIZED: Account not found' USING ERRCODE = '42501';
  END IF;

  IF p_require_password_updated AND v_user.must_change_password THEN
    RAISE EXCEPTION 'PASSWORD_CHANGE_REQUIRED: Password change is required before accessing workspace data.'
      USING ERRCODE = 'P0001';
  END IF;

  RETURN v_user;
END;
$$;

-- Service-role Google Sign-In RPC (called exclusively by `public-auth` Edge Function)
CREATE OR REPLACE FUNCTION public.lb_service_google_login(
  p_email text,
  p_google_sub text,
  p_display_name text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
  v_email text := lower(trim(COALESCE(p_email, '')));
  v_sub text := trim(COALESCE(p_google_sub, ''));
  v_base_username text;
  v_candidate text;
  v_suffix integer := 0;
  v_user public.users%ROWTYPE;
  v_token text;
BEGIN
  IF v_email = '' OR v_email NOT LIKE '%_@_%._%' OR v_sub = '' THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_GOOGLE_PROFILE', 'message', 'Invalid verified Google profile.');
  END IF;

  SELECT * INTO v_user
  FROM public.users u
  WHERE u.google_sub = v_sub
  LIMIT 1;

  IF NOT FOUND THEN
    SELECT * INTO v_user
    FROM public.users u
    WHERE u.email IS NOT NULL AND lower(u.email) = v_email
    LIMIT 1;
  END IF;

  IF FOUND THEN
    IF v_user.google_sub IS NOT NULL AND v_user.google_sub <> v_sub THEN
      RETURN jsonb_build_object('ok', false, 'code', 'GOOGLE_ACCOUNT_MISMATCH', 'message', 'This email is linked to a different Google account.');
    END IF;
    UPDATE public.users
    SET google_sub = COALESCE(google_sub, v_sub),
        email_verified = true,
        email_verified_at = COALESCE(email_verified_at, now())
    WHERE id = v_user.id
    RETURNING * INTO v_user;
  ELSE
    v_base_username := regexp_replace(
      lower(COALESCE(NULLIF(trim(p_display_name), ''), split_part(v_email, '@', 1))),
      '[^a-z0-9_.-]+',
      '_',
      'g'
    );
    v_base_username := left(trim(BOTH '_.-' FROM v_base_username), 48);
    IF length(v_base_username) < 2 OR v_base_username = 'admin' THEN
      v_base_username := 'user_' || left(v_sub, 8);
    END IF;
    v_candidate := v_base_username;
    WHILE EXISTS (SELECT 1 FROM public.users u WHERE lower(u.username) = lower(v_candidate)) LOOP
      v_suffix := v_suffix + 1;
      v_candidate := left(v_base_username, 40) || '_' || v_suffix::text;
    END LOOP;

    INSERT INTO public.users (username, email, password_hash, email_verified, email_verified_at, must_change_password, google_sub)
    VALUES (
      v_candidate,
      v_email,
      extensions.crypt(encode(extensions.gen_random_bytes(32), 'hex'), extensions.gen_salt('bf', 10)),
      true,
      now(),
      false,
      v_sub
    )
    RETURNING * INTO v_user;
  END IF;

  v_token := public._lb_create_session(v_user.id);

  RETURN jsonb_build_object(
    'ok', true,
    'token', v_token,
    'user', jsonb_build_object(
      'id', v_user.id,
      'username', v_user.username,
      'must_change_password', v_user.must_change_password
    )
  );
END;
$$;

REVOKE ALL ON FUNCTION public._lb_create_session(uuid) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public._lb_require_session(text, boolean) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.lb_service_google_login(text, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.lb_service_google_login(text, text, text) TO service_role;

NOTIFY pgrst, 'reload schema';
