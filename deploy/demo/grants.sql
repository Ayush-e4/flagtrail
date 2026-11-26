-- Read-only role flagtrail uses to corroborate webhooks (audit_auditlog) and,
-- in strict mode, to fingerprint the flag tables. It never writes to Flagsmith.
-- Run with: psql -v ro_password=... -f grants.sql
\set ON_ERROR_STOP on
SELECT format('CREATE ROLE flagtrail_ro LOGIN PASSWORD %L', :'ro_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'flagtrail_ro') \gexec
ALTER ROLE flagtrail_ro SET default_transaction_read_only = on;
GRANT SELECT ON audit_auditlog TO flagtrail_ro;
GRANT SELECT ON features_featurestate, features_featurestatevalue,
    features_featuresegment, multivariate_multivariatefeaturestatevalue,
    environments_environment, features_feature, segments_segment,
    segments_segmentrule, segments_condition TO flagtrail_ro;
