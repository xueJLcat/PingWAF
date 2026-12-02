use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared("
            ALTER TABLE static_releases DROP CONSTRAINT static_releases_archive_check,
                ADD CONSTRAINT static_releases_archive_check CHECK(octet_length(archive) BETWEEN 1 AND 41943040);
            ALTER TABLE backup_zip_objects DROP CONSTRAINT backup_zip_objects_archive_check,
                ADD CONSTRAINT backup_zip_objects_archive_check CHECK(octet_length(archive) BETWEEN 1 AND 41943040);
            CREATE TABLE static_directory_imports (
                id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE, session_id uuid NOT NULL,
                site_id uuid REFERENCES sites(id) ON DELETE CASCADE, directory_id text NOT NULL,
                tree_digest text NOT NULL CHECK(tree_digest ~ '^[0-9a-f]{64}$'),
                state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','reading','validating','ready','failed','cancelled')),
                source_kind text CHECK(source_kind IN ('published_snapshot','current_source')),
                error text, archive_size integer CHECK(archive_size BETWEEN 1 AND 41943040),
                received integer NOT NULL DEFAULT 0, archive_digest text, archive bytea,
                progressed_at timestamptz NOT NULL DEFAULT now(),
                expires_at timestamptz NOT NULL DEFAULT now()+interval '30 minutes'
            );
            CREATE INDEX static_directory_imports_expiry ON static_directory_imports(expires_at);
            CREATE TABLE static_directory_import_chunks (
                job_id uuid REFERENCES static_directory_imports(id) ON DELETE CASCADE,
                at_offset integer NOT NULL, data bytea NOT NULL CHECK(octet_length(data) BETWEEN 1 AND 262144),
                PRIMARY KEY(job_id,at_offset)
            );
        ").await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared("
            DO $$ BEGIN IF EXISTS(SELECT FROM static_directory_imports WHERE expires_at>now() AND state NOT IN ('failed','cancelled'))
                THEN RAISE EXCEPTION 'discard or finish directory imports before downgrade'; END IF; END $$;
            ALTER TABLE static_releases DROP CONSTRAINT static_releases_archive_check,
                ADD CONSTRAINT static_releases_archive_check CHECK(octet_length(archive) BETWEEN 1 AND 8388608);
            ALTER TABLE backup_zip_objects DROP CONSTRAINT backup_zip_objects_archive_check,
                ADD CONSTRAINT backup_zip_objects_archive_check CHECK(octet_length(archive) BETWEEN 1 AND 8388608);
            DROP TABLE static_directory_import_chunks,static_directory_imports;
        ").await?;
        Ok(())
    }
}
