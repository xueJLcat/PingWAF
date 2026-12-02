use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            CREATE VIEW static_site_target_nodes AS
                SELECT s.id site_id,a.id agent_id FROM sites s
                JOIN api_keys k ON k.user_id=s.user_id JOIN agents a ON a.api_key_id=k.id
                WHERE s.site_handler->>'kind' IN ('zip','static')
                    AND (cardinality(k.permissions)=0 OR 'agent'=ANY(k.permissions))
                    AND (k.expires_at IS NULL OR k.expires_at>now())
                    AND ((a.site_scope='all' AND (a.site_id IS NULL OR a.site_id=s.id))
                    OR (a.site_scope='selected' AND EXISTS(SELECT FROM agent_sites m WHERE m.agent_id=a.id AND m.site_id=s.id)));
            CREATE TABLE static_assignment_scopes (
                owner_id uuid PRIMARY KEY,
                revision bigint NOT NULL DEFAULT 0
            );
            CREATE FUNCTION static_touch_scope(owner_uuid uuid) RETURNS void LANGUAGE sql AS $$
                INSERT INTO static_assignment_scopes(owner_id, revision)
                SELECT owner_uuid, 1 WHERE owner_uuid IS NOT NULL
                ON CONFLICT (owner_id) DO UPDATE SET revision=static_assignment_scopes.revision+1
            $$;
            CREATE FUNCTION static_track_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE old_owner uuid; new_owner uuid;
            BEGIN
              IF TG_TABLE_NAME='agents' THEN
                IF TG_OP='UPDATE' AND (NEW.site_scope,NEW.site_id,NEW.api_key_id)
                    IS NOT DISTINCT FROM (OLD.site_scope,OLD.site_id,OLD.api_key_id) THEN RETURN NEW; END IF;
                IF TG_OP<>'INSERT' THEN SELECT user_id INTO old_owner FROM api_keys WHERE id=OLD.api_key_id; END IF;
                IF TG_OP<>'DELETE' THEN SELECT user_id INTO new_owner FROM api_keys WHERE id=NEW.api_key_id; END IF;
              ELSIF TG_TABLE_NAME='api_keys' THEN
                IF TG_OP='UPDATE' AND (OLD.user_id,OLD.expires_at,OLD.permissions)
                    IS NOT DISTINCT FROM (NEW.user_id,NEW.expires_at,NEW.permissions) THEN RETURN NEW; END IF;
                old_owner:=OLD.user_id;
                IF TG_OP='UPDATE' THEN new_owner:=NEW.user_id; END IF;
              ELSE
                IF TG_OP<>'INSERT' THEN SELECT k.user_id INTO old_owner FROM agents a JOIN api_keys k ON k.id=a.api_key_id WHERE a.id=OLD.agent_id; END IF;
                IF TG_OP<>'DELETE' THEN SELECT k.user_id INTO new_owner FROM agents a JOIN api_keys k ON k.id=a.api_key_id WHERE a.id=NEW.agent_id; END IF;
              END IF;
              PERFORM static_touch_scope(owner) FROM (SELECT DISTINCT unnest(ARRAY[old_owner,new_owner]) AS owner ORDER BY owner) owners;
              IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
            END $$;
            CREATE TRIGGER static_agent_scope BEFORE INSERT OR DELETE OR UPDATE OF site_scope,site_id,api_key_id ON agents
              FOR EACH ROW EXECUTE FUNCTION static_track_assignment();
            CREATE TRIGGER static_site_assignment BEFORE INSERT OR DELETE OR UPDATE ON agent_sites
              FOR EACH ROW EXECUTE FUNCTION static_track_assignment();
            CREATE TRIGGER static_key_owner BEFORE DELETE OR UPDATE OF user_id,expires_at,permissions ON api_keys
              FOR EACH ROW EXECUTE FUNCTION static_track_assignment();
            CREATE TABLE static_site_operations (
                id uuid PRIMARY KEY, site_id uuid NOT NULL, actor_id uuid NOT NULL,
                domain text NOT NULL, kind text NOT NULL CHECK(kind IN ('publish','delete','pause')),
                desired_revision text, created_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE INDEX static_operations_time ON static_site_operations(created_at DESC,id);
            CREATE TABLE static_operation_targets (
                operation_id uuid NOT NULL REFERENCES static_site_operations ON DELETE CASCADE,
                node_id uuid NOT NULL, name text NOT NULL, entries jsonb NOT NULL,
                state text NOT NULL CHECK(state IN ('pending','applied','withdrawn','superseded','paused')),
                session_id uuid, epoch uuid, generation bigint, config_hash text, observed_at timestamptz,
                PRIMARY KEY(operation_id,node_id)
            );
            CREATE INDEX static_pending_targets ON static_operation_targets(node_id) WHERE state='pending';
        "#).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            DO $$ BEGIN IF EXISTS(SELECT FROM static_operation_targets WHERE state='pending') THEN
                RAISE EXCEPTION 'resolve pending static site publications and withdrawals before downgrade';
            END IF; END $$;
            DROP TRIGGER static_agent_scope ON agents;
            DROP TRIGGER static_site_assignment ON agent_sites;
            DROP TRIGGER static_key_owner ON api_keys;
            DROP FUNCTION static_track_assignment();
            DROP FUNCTION static_touch_scope(uuid);
            DROP VIEW static_site_target_nodes;
            DROP TABLE static_operation_targets,static_site_operations,static_assignment_scopes;
        "#).await?;
        Ok(())
    }
}
