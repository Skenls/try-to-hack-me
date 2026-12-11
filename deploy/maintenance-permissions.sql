-- Apply as the table owner, in a transaction. Provision tthm_maintenance
-- as a LOGIN with no inherited roles before applying this file.
GRANT CONNECT ON DATABASE tthm TO tthm_maintenance;
GRANT USAGE ON SCHEMA public TO tthm_maintenance;
REVOKE ALL ON TABLE public.django_session, public.tthm_operatorsession,
    public.tthm_ratewindow, public.tthm_auth_cache FROM tthm_maintenance;
REVOKE SELECT (expire_date) ON public.django_session FROM tthm_maintenance;
REVOKE SELECT (bucket, expires_at) ON public.tthm_ratewindow FROM tthm_maintenance;
REVOKE SELECT (expires) ON public.tthm_auth_cache FROM tthm_maintenance;

CREATE OR REPLACE FUNCTION public.tthm_purge_expired() RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
  WITH sessions AS (
    DELETE FROM public.django_session
    WHERE expire_date < statement_timestamp() AND session_key IN (
      SELECT session_key FROM public.django_session WHERE expire_date < statement_timestamp() LIMIT 1000
    ) RETURNING 1
  ), operators AS (
    DELETE FROM public.tthm_operatorsession
    WHERE expire_date < statement_timestamp() AND session_key IN (
      SELECT session_key FROM public.tthm_operatorsession WHERE expire_date < statement_timestamp() LIMIT 1000
    ) RETURNING 1
  ), rates AS (
    DELETE FROM public.tthm_ratewindow
    WHERE expires_at < statement_timestamp() AND bucket IN (
      SELECT bucket FROM public.tthm_ratewindow WHERE expires_at < statement_timestamp() LIMIT 1000
    ) RETURNING 1
  ), cache AS (
    DELETE FROM public.tthm_auth_cache
    WHERE expires < statement_timestamp() AND cache_key IN (
      SELECT cache_key FROM public.tthm_auth_cache WHERE expires < statement_timestamp() LIMIT 1000
    ) RETURNING 1
  )
  SELECT ((SELECT count(*) FROM sessions) + (SELECT count(*) FROM operators)
        + (SELECT count(*) FROM rates) + (SELECT count(*) FROM cache))::integer;
$$;
REVOKE ALL ON FUNCTION public.tthm_purge_expired() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tthm_purge_expired() TO tthm_maintenance;
