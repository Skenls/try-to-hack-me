-- Apply after migrations as table owner in a single transaction.
-- tthm_response is an independent LOGIN without inherited roles.
GRANT CONNECT ON DATABASE tthm TO tthm_response;
GRANT USAGE ON SCHEMA public TO tthm_response;
REVOKE ALL ON TABLE public.django_session FROM tthm_response;

CREATE OR REPLACE FUNCTION public.tthm_revoke_session(reference bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    WITH revoked AS (
        DELETE FROM public.django_session
        WHERE octet_length(reference) = 32
          AND sha256(('tthm:session:v1:' || session_key)::bytea) = reference
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM revoked);
$$;
REVOKE ALL ON FUNCTION public.tthm_revoke_session(bytea) FROM PUBLIC, tthm_web, tthm_operator, tthm_maintenance;
GRANT EXECUTE ON FUNCTION public.tthm_revoke_session(bytea) TO tthm_response;
