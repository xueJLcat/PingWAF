use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(
            "ALTER TABLE rules ADD COLUMN skip_rule_id text;
             ALTER TABLE rules ADD CONSTRAINT ck_rules_scoped_exception CHECK (
                 skip_rule_id IS NULL OR (length(skip_rule_id) > 0 AND
                 managed_rule_id IS NULL AND action = 'log' AND mode = 'monitor')
             )",
        ).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Remove scoped exceptions when rolling the schema back.
        manager
            .get_connection()
            .execute_unprepared(
                "DELETE FROM rules WHERE skip_rule_id IS NOT NULL;
             ALTER TABLE rules DROP COLUMN skip_rule_id",
            )
            .await?;
        Ok(())
    }
}
