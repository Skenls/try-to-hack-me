-- Run as the owner after migrations. Login roles tthm_web and tthm_operator
-- must already exist, with passwords provisioned outside this file.
-- Run via psql --single-transaction --set ON_ERROR_STOP=1.
REVOKE ALL ON DATABASE tthm FROM PUBLIC;
GRANT CONNECT ON DATABASE tthm TO tthm_web, tthm_operator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO tthm_web, tthm_operator;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM tthm_web, tthm_operator;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM tthm_web, tthm_operator;

GRANT SELECT, INSERT ON tthm_user TO tthm_web;
GRANT UPDATE (password, last_login, display_name) ON tthm_user TO tthm_web;
GRANT SELECT ON account_emailaddress TO tthm_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON django_session TO tthm_web;
GRANT SELECT ON tthm_moderation TO tthm_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON tthm_auth_cache TO tthm_web;
GRANT SELECT, INSERT ON tthm_post TO tthm_web;
GRANT USAGE ON SEQUENCE tthm_user_id_seq, tthm_post_id_seq TO tthm_web;

GRANT SELECT (id, username, display_name) ON tthm_user TO tthm_operator;
GRANT SELECT, INSERT, UPDATE ON tthm_moderation TO tthm_operator;
GRANT SELECT, DELETE ON tthm_post TO tthm_operator;
GRANT INSERT ON tthm_auditevent TO tthm_operator;
REVOKE SELECT (id) ON tthm_auditevent FROM tthm_operator;
GRANT USAGE ON SEQUENCE tthm_auditevent_id_seq TO tthm_operator;

GRANT SELECT, INSERT, UPDATE ON tthm_ratewindow TO tthm_web, tthm_operator;
