//! Per-site downstream post-quantum key-exchange policy.
//!
//! `prefer` (the default) asks the data plane to offer `X25519MLKEM768`
//! first and fall back to the classical groups; `require` accepts only the
//! hybrid group (TLS 1.3); `off` keeps the classical order. The column is
//! additive, so a site that never touches it keeps the PQ-first default.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE site_ssl ADD COLUMN pq_mode TEXT NOT NULL \
                 DEFAULT 'prefer'",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("ALTER TABLE site_ssl DROP COLUMN pq_mode")
            .await?;
        Ok(())
    }
}
