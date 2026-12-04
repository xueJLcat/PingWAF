//! Per-pool upstream post-quantum policy and the probe snapshot.
//!
//! `inherit` (the default) follows the deployment setting; `prefer`,
//! `require` and `off` pin the pool. `last_kx_group` / `last_pq` /
//! `last_probed_at` hold the latest origin TLS probe reported by an agent,
//! so the console can answer "does this origin support PQ?" without a live
//! connection.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in [
            "ALTER TABLE site_upstream_pools ADD COLUMN pq_mode TEXT NOT NULL \
             DEFAULT 'inherit'",
            "ALTER TABLE site_upstream_pools ADD COLUMN last_kx_group TEXT",
            "ALTER TABLE site_upstream_pools ADD COLUMN last_pq BOOLEAN",
            "ALTER TABLE site_upstream_pools ADD COLUMN last_probed_at \
             TIMESTAMPTZ",
        ] {
            manager
                .get_connection()
                .execute_unprepared(statement)
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in [
            "ALTER TABLE site_upstream_pools DROP COLUMN pq_mode",
            "ALTER TABLE site_upstream_pools DROP COLUMN last_kx_group",
            "ALTER TABLE site_upstream_pools DROP COLUMN last_pq",
            "ALTER TABLE site_upstream_pools DROP COLUMN last_probed_at",
        ] {
            manager
                .get_connection()
                .execute_unprepared(statement)
                .await?;
        }
        Ok(())
    }
}
