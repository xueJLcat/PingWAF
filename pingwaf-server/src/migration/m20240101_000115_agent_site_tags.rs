//! Tags for agents and tag-targeted site delivery.
//!
//! An agent used to receive a site either because it was the owner's only
//! agent (`site_scope = 'all'`) or because the site was assigned to it one by
//! one (`agent_sites`). Neither scales to a fleet: a site that should run on a
//! cluster of ten edges had to be assigned ten times, and a new edge joined
//! the cluster only after an operator remembered to assign every site to it.
//!
//! `agents.tags` labels the node; `sites.target_tags` names the clusters a
//! site runs on. A non-empty `target_tags` makes the site's whole bundle
//! (rules, TLS posture and certificate) follow the tag match, overriding the
//! per-agent site scope. Both default to `{}`, so an upgraded deployment keeps
//! its current behaviour until an operator opts in.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "ALTER TABLE agents ADD COLUMN tags TEXT[] NOT NULL DEFAULT '{}'",
        )
        .await?;
        conn.execute_unprepared(
            "ALTER TABLE sites ADD COLUMN target_tags TEXT[] NOT NULL DEFAULT '{}'",
        )
        .await?;
        // Both columns are matched with an intersection (`&&` / `@>`), which
        // the GIN operator classes serve. Visibility is resolved in Rust
        // today, so the indexes are for the tag vocabulary and any future SQL
        // filter rather than a hot path.
        conn.execute_unprepared(
            "CREATE INDEX idx_agents_tags ON agents USING GIN (tags)",
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX idx_sites_target_tags ON sites USING GIN (target_tags)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP INDEX IF EXISTS idx_sites_target_tags")
            .await?;
        conn.execute_unprepared("DROP INDEX IF EXISTS idx_agents_tags")
            .await?;
        conn.execute_unprepared("ALTER TABLE sites DROP COLUMN target_tags")
            .await?;
        conn.execute_unprepared("ALTER TABLE agents DROP COLUMN tags")
            .await?;
        Ok(())
    }
}
