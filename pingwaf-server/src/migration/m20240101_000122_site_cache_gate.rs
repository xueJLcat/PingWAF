use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // NULL preserves the existing rule/category-derived behaviour until
        // an operator explicitly changes the site-wide switch.
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE sites ADD COLUMN cache_enabled boolean",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Old edges derive activation from the rule flags and type policy.
        // Refuse to silently reactivate a deliberately paused policy on downgrade.
        manager.get_connection().execute_unprepared(r#"
            DO $$ BEGIN
                IF EXISTS (SELECT FROM sites s WHERE s.cache_enabled IS FALSE AND (
                    EXISTS (SELECT FROM cache_rules r WHERE r.site_id = s.id AND r.enabled)
                    OR EXISTS (SELECT FROM unnest(ARRAY['web_assets','image','media','other','html']) AS c(name)
                               WHERE s.cache_type_policy->c.name->'enabled' = 'true'::jsonb
                                 AND jsonb_typeof(s.cache_type_policy->c.name->'extensions') = 'array'
                                 AND s.cache_type_policy->c.name->'extensions' <> '[]'::jsonb))) THEN
                    RAISE EXCEPTION 'Resolve paused cache policies before downgrading';
                END IF;
            END $$;
            ALTER TABLE sites DROP COLUMN cache_enabled
        "#).await?;
        Ok(())
    }
}
