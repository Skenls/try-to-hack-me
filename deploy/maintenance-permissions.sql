-- Run as the database owner after migrations using
-- psql --single-transaction --set ON_ERROR_STOP=1.
-- Provision tthm_maintenance as a dedicated LOGIN without elevated roles first.
GRANT CONNECT ON DATABASE tthm TO tthm_maintenance;
GRANT USAGE ON SCHEMA public TO tthm_maintenance;
GRANT SELECT (expire_date), DELETE ON django_session TO tthm_maintenance;
GRANT SELECT (bucket, expires_at), DELETE ON tthm_ratewindow TO tthm_maintenance;
