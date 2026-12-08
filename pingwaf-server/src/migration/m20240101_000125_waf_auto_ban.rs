use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        // Existing sites had an implicit one-hit ban, including sites whose
        // WAF posture row had yet to be created. Preserve their effective mode.
        conn.execute_unprepared(
            r#"ALTER TABLE waf_settings ADD COLUMN auto_ban jsonb NOT NULL
               DEFAULT '{"enabled":true,"window_secs":60,"threshold":1,"duration_secs":600}'::jsonb"#,
        )
        .await?;
        conn.execute_unprepared(
            "INSERT INTO waf_settings
             (id, site_id, waf_enabled, advanced_mode, monitor_categories,
              monitor_stacks, monitor_managed_rules, mode, paranoia_level,
              body_stage_timeout_secs, created_at, updated_at)
             SELECT gen_random_uuid(), s.id, true, false, '{}', '{}', '{}',
                    CASE WHEN EXISTS (SELECT 1 FROM rules r
                         WHERE r.site_id = s.id AND r.enabled AND r.mode = 'block')
                    THEN 'block' ELSE 'monitor' END, 2, 30, now(), now()
             FROM sites s WHERE NOT EXISTS
                 (SELECT 1 FROM waf_settings w WHERE w.site_id = s.id)",
        )
        .await?;
        conn.execute_unprepared(
            r#"ALTER TABLE waf_settings ALTER COLUMN auto_ban SET DEFAULT
               '{"enabled":false,"window_secs":60,"threshold":5,"duration_secs":300}'::jsonb"#,
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("ALTER TABLE waf_settings DROP COLUMN auto_ban")
            .await?;
        Ok(())
    }
}
