//! The TLS backend and PQ capability of the agent that serves a site.
//!
//! The console's posture card otherwise reports the control plane's build,
//! which is wrong for a remote edge built with a different backend. The
//! heartbeat carries the agent's facts; the last one wins.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in [
            "ALTER TABLE site_ssl ADD COLUMN last_tls_backend TEXT",
            "ALTER TABLE site_ssl ADD COLUMN last_pq_available BOOLEAN",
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
            "ALTER TABLE site_ssl DROP COLUMN last_tls_backend",
            "ALTER TABLE site_ssl DROP COLUMN last_pq_available",
        ] {
            manager
                .get_connection()
                .execute_unprepared(statement)
                .await?;
        }
        Ok(())
    }
}
