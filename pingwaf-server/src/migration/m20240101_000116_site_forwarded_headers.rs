//! Per-site forwarding of client-identity headers.
//!
//! The data plane only added `X-Forwarded-For` and friends when a global
//! environment flag was on. The default therefore passed the client's own
//! `X-Forwarded-For` through to the origin unchanged — spoofable, and useless
//! for an origin that needs the real client IP. This column makes the mode a
//! site setting with a safe default (`append`): the trusted hop chain plus the
//! peer, with any untrusted prefix dropped.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE sites ADD COLUMN forwarded_headers TEXT NOT NULL \
                 DEFAULT 'append'",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE sites DROP COLUMN forwarded_headers",
            )
            .await?;
        Ok(())
    }
}
