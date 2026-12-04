//! Last downstream TLS posture observed per site: the negotiated TLS version
//! and key-exchange group reported by the serving agent. The SSL page's
//! posture card reads these; a NULL means no handshake sample has arrived
//! yet and the configured preference is shown instead.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for statement in [
            "ALTER TABLE site_ssl ADD COLUMN last_tls_version TEXT",
            "ALTER TABLE site_ssl ADD COLUMN last_kx_group TEXT",
            "ALTER TABLE site_ssl ADD COLUMN last_pq BOOLEAN",
            "ALTER TABLE site_ssl ADD COLUMN last_posture_at TIMESTAMPTZ",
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
            "ALTER TABLE site_ssl DROP COLUMN last_tls_version",
            "ALTER TABLE site_ssl DROP COLUMN last_kx_group",
            "ALTER TABLE site_ssl DROP COLUMN last_pq",
            "ALTER TABLE site_ssl DROP COLUMN last_posture_at",
        ] {
            manager
                .get_connection()
                .execute_unprepared(statement)
                .await?;
        }
        Ok(())
    }
}
