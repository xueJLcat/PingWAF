//! Add stable, human-readable keys to IP groups.
//!
//! Keys are generated from the group name and a short UUID suffix. A unique
//! index enforces distinct keys. Once stored, the key does
//! not change when the display name is edited.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(IpGroups::Table)
                    .add_column(
                        ColumnDef::new(IpGroups::GroupKey)
                            .string_len(120)
                            .null(),
                    )
                    .to_owned(),
            )
            .await?;

        // Backfill without changing group IDs or any existing group data.
        // Match the slug and UUID suffix in api::ip_groups::make_group_key.
        manager
            .get_connection()
            .execute_unprepared(
                r#"UPDATE ip_groups
                   SET group_key =
                       left(
                           COALESCE(
                               NULLIF(
                                   trim(both '_' from lower(regexp_replace(
                                       btrim(name) COLLATE "C",
                                       '[^a-zA-Z0-9]+',
                                       '_',
                                       'g'
                                   ))),
                                   ''
                               ),
                               'ip_group'
                           ),
                           100
                       ) || '-' || substr(replace(id::text, '-', ''), 1, 12)
                   WHERE group_key IS NULL"#,
            )
            .await?;

        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE ip_groups ALTER COLUMN group_key SET NOT NULL",
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_groups_group_key ON ip_groups (group_key)",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP INDEX IF EXISTS idx_ip_groups_group_key")
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(IpGroups::Table)
                    .drop_column(IpGroups::GroupKey)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum IpGroups {
    Table,
    GroupKey,
}
