-- Read-only role flagtrail uses to corroborate webhooks (audit_auditlog) and,
-- in strict mode, to fingerprint the flag tables. It never writes to Flagsmith.
-- Run with: psql -v ro_password=... -f grants.sql
--
-- The boundary is the SELECT-only grants below. default_transaction_read_only is
-- defence in depth only (a role can switch it off for itself). On PostgreSQL 14
-- and older every role may also CREATE in schema public by default; revoke that
-- if you haven't: REVOKE CREATE ON SCHEMA public FROM PUBLIC;
\set ON_ERROR_STOP on
SELECT 'CREATE ROLE flagtrail_ro LOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'flagtrail_ro') \gexec
SELECT format('ALTER ROLE flagtrail_ro LOGIN PASSWORD %L', :'ro_password') \gexec
ALTER ROLE flagtrail_ro SET default_transaction_read_only = on;
GRANT SELECT ON audit_auditlog TO flagtrail_ro;
-- Names the API key behind a change: two columns only, never the hashed key.
GRANT SELECT (id, name) ON api_keys_masterapikey TO flagtrail_ro;
GRANT SELECT ON features_featurestate, features_featurestatevalue,
    features_featuresegment, multivariate_multivariatefeaturestatevalue,
    environments_environment, features_feature, segments_segment,
    segments_segmentrule, segments_condition TO flagtrail_ro;
