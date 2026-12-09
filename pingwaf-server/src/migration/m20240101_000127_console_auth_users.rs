use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"ALTER TABLE users
               ADD COLUMN auth_source text NOT NULL DEFAULT 'local',
               ADD COLUMN break_glass boolean NOT NULL DEFAULT false"#,
        )
        .await?;
        conn.execute_unprepared(
            r#"ALTER TABLE users
               ADD CONSTRAINT ck_users_auth_source
               CHECK (auth_source IN ('local', 'oidc')),
               ADD CONSTRAINT ck_users_break_glass_local
               CHECK (NOT break_glass OR auth_source = 'local')"#,
        )
        .await?;
        // At most one break-glass administrator. The partial index is the
        // concurrency-safe guard; the API checks it first for a clear error.
        conn.execute_unprepared(
            "CREATE UNIQUE INDEX users_one_break_glass
             ON users ((break_glass)) WHERE break_glass",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP INDEX IF EXISTS users_one_break_glass")
            .await?;
        conn.execute_unprepared(
            "ALTER TABLE users
             DROP CONSTRAINT IF EXISTS ck_users_break_glass_local,
             DROP CONSTRAINT IF EXISTS ck_users_auth_source,
             DROP COLUMN IF EXISTS break_glass,
             DROP COLUMN IF EXISTS auth_source",
        )
        .await?;
        Ok(())
    }
}
