use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared("
            CREATE TABLE backup_zip_objects (
                backup_id uuid NOT NULL REFERENCES config_backups(id) ON DELETE CASCADE,
                digest text NOT NULL,
                archive bytea NOT NULL CHECK (octet_length(archive) BETWEEN 1 AND 8388608),
                PRIMARY KEY (backup_id, digest),
                CHECK (digest = encode(sha256(archive), 'hex'))
            );
            CREATE TABLE backup_zip_releases (
                backup_id uuid NOT NULL,
                site_id uuid NOT NULL,
                digest text NOT NULL,
                published_at timestamptz NOT NULL,
                PRIMARY KEY (backup_id, site_id, digest),
                FOREIGN KEY (backup_id, digest) REFERENCES backup_zip_objects ON DELETE CASCADE
            );
        ").await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared("
            DO $$ BEGIN IF EXISTS (SELECT FROM backup_zip_releases) THEN
                RAISE EXCEPTION 'retained pre-restore backups still own ZIP releases';
            END IF; END $$;
            DROP TABLE backup_zip_releases, backup_zip_objects;
        ").await?;
        Ok(())
    }
}
