//! Deployment-wide TLS defaults: the downstream/upstream post-quantum
//! policy. One row, seeded with `prefer`, so a fresh deployment gets the
//! hybrid group first without any per-site edit.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in [
            "CREATE TABLE tls_settings (\
             id INTEGER PRIMARY KEY, \
             downstream_pq_mode TEXT NOT NULL DEFAULT 'prefer', \
             upstream_pq_mode TEXT NOT NULL DEFAULT 'prefer', \
             updated_at TIMESTAMPTZ NOT NULL DEFAULT now())",
            "INSERT INTO tls_settings \
             (id, downstream_pq_mode, upstream_pq_mode, updated_at) \
             VALUES (1, 'prefer', 'prefer', now())",
        ] {
            manager
                .get_connection()
                .execute_unprepared(statement)
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP TABLE tls_settings")
            .await?;
        Ok(())
    }
}
