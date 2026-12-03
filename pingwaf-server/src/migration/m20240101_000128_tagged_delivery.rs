use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            CREATE FUNCTION site_delivery_matches(scope text, binding uuid, labels text[], site uuid, targets text[], assigned boolean)
            RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
                SELECT scope IN ('all','selected') AND (binding IS NULL OR binding=site)
                   AND CASE WHEN cardinality(targets)>0 THEN labels && targets ELSE scope='all' OR assigned END
            $$;
            CREATE VIEW site_delivery_nodes AS
                SELECT s.id AS site_id, a.id AS agent_id FROM agents a
                JOIN api_keys k ON k.id=a.api_key_id JOIN sites s ON s.user_id=k.user_id
                WHERE (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions))
                  AND (k.expires_at IS NULL OR k.expires_at>now())
                  AND EXISTS (SELECT FROM users u WHERE u.id=k.user_id AND NOT u.disabled)
                  AND site_delivery_matches(a.site_scope,a.site_id,a.tags,s.id,s.target_tags,
                    EXISTS(SELECT FROM agent_sites n WHERE n.agent_id=a.id AND n.site_id=s.id));
            CREATE OR REPLACE VIEW static_site_target_nodes AS
                SELECT d.site_id,d.agent_id FROM site_delivery_nodes d
                JOIN sites s ON s.id=d.site_id
                WHERE s.site_handler->>'kind' IN ('zip','static');
            CREATE OR REPLACE VIEW panel_site_listeners AS
                SELECT d.agent_id,d.site_id,s.status,split_part(listener,':',2)::integer AS port
                FROM site_delivery_nodes d JOIN sites s ON s.id=d.site_id JOIN agents a ON a.id=d.agent_id
                CROSS JOIN LATERAL unnest(CASE WHEN s.ingress_port IS NULL THEN ARRAY['http:80','https:443']
                    ELSE array_prepend(s.ingress_protocol||':'||s.ingress_port::text,s.additional_ingresses) END) listener
                WHERE s.ingress_port IS NULL OR (a.site_scope='selected' AND cardinality(s.target_tags)=0)
                    OR EXISTS(SELECT FROM managed_config_generations g WHERE g.agent_id=d.agent_id AND g.session_id IS NOT NULL);
            CREATE FUNCTION static_track_tags() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_TABLE_NAME='agents' THEN
                    PERFORM static_touch_scope(k.user_id) FROM api_keys k WHERE k.id=NEW.api_key_id;
                ELSE
                    PERFORM static_touch_scope(NEW.user_id);
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER static_agent_tags BEFORE UPDATE OF tags ON agents FOR EACH ROW
                WHEN (OLD.tags IS DISTINCT FROM NEW.tags) EXECUTE FUNCTION static_track_tags();
            CREATE TRIGGER static_site_tags BEFORE UPDATE OF target_tags ON sites FOR EACH ROW
                WHEN (OLD.target_tags IS DISTINCT FROM NEW.target_tags) EXECUTE FUNCTION static_track_tags();
            CREATE CONSTRAINT TRIGGER check_agent_tag_listeners AFTER UPDATE OF tags ON agents DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (OLD.tags IS DISTINCT FROM NEW.tags) EXECUTE FUNCTION check_panel_listeners();
            CREATE CONSTRAINT TRIGGER check_site_tag_listeners AFTER UPDATE OF target_tags ON sites DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (OLD.target_tags IS DISTINCT FROM NEW.target_tags) EXECUTE FUNCTION check_panel_listeners();
        "#).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            DROP TRIGGER check_site_tag_listeners ON sites;
            DROP TRIGGER check_agent_tag_listeners ON agents;
            DROP TRIGGER static_site_tags ON sites;
            DROP TRIGGER static_agent_tags ON agents;
            DROP FUNCTION static_track_tags();
            CREATE OR REPLACE VIEW static_site_target_nodes AS
                SELECT s.id site_id,a.id agent_id FROM sites s
                JOIN api_keys k ON k.user_id=s.user_id JOIN agents a ON a.api_key_id=k.id
                WHERE s.site_handler->>'kind' IN ('zip','static')
                    AND (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions))
                    AND (k.expires_at IS NULL OR k.expires_at>now())
                    AND ((a.site_scope='all' AND (a.site_id IS NULL OR a.site_id=s.id))
                    OR (a.site_scope='selected' AND EXISTS(SELECT FROM agent_sites m WHERE m.agent_id=a.id AND m.site_id=s.id)));
            CREATE OR REPLACE VIEW panel_site_listeners AS
                SELECT a.id AS agent_id, s.id AS site_id, s.status,
                       split_part(listener, ':', 2)::integer AS port
                FROM agents a JOIN api_keys k ON k.id = a.api_key_id
                JOIN sites s ON s.user_id = k.user_id AND (
                    (a.site_scope='all' AND (a.site_id IS NULL OR a.site_id=s.id)
                     AND (s.ingress_port IS NULL OR EXISTS (SELECT FROM managed_config_generations g
                         WHERE g.agent_id=a.id AND g.session_id IS NOT NULL)))
                    OR (a.site_scope='selected' AND EXISTS (SELECT FROM agent_sites n WHERE n.agent_id=a.id AND n.site_id=s.id))
                )
                CROSS JOIN LATERAL unnest(CASE WHEN s.ingress_port IS NULL THEN ARRAY['http:80','https:443']
                    ELSE array_prepend(s.ingress_protocol || ':' || s.ingress_port::text,s.additional_ingresses) END) listener;
            DROP VIEW site_delivery_nodes;
            DROP FUNCTION site_delivery_matches(text,uuid,text[],uuid,text[],boolean);
        "#).await?;
        Ok(())
    }
}
