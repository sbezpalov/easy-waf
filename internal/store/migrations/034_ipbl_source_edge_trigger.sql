DROP TRIGGER IF EXISTS ipbl_sources_edge_generation_values ON ipbl_external_sources;
CREATE TRIGGER ipbl_sources_edge_generation_values
AFTER UPDATE OF name, url, enabled, auth_token, drop_private ON ipbl_external_sources
FOR EACH ROW EXECUTE FUNCTION easy_waf_bump_edge_generation();
