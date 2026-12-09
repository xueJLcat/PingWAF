use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                r#"ALTER TABLE login_history
                   ADD COLUMN method text,
                   ADD COLUMN provider_id uuid,
                   ADD CONSTRAINT ck_login_history_method
                   CHECK (method IS NULL OR method IN
                       ('password', 'passkey', 'oidc'))"#,
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE login_history
                 DROP CONSTRAINT IF EXISTS ck_login_history_method,
                 DROP COLUMN IF EXISTS provider_id,
                 DROP COLUMN IF EXISTS method",
            )
            .await?;
        Ok(())
    }
}
