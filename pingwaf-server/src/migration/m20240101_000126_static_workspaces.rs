use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            CREATE TABLE static_workspaces (
                id uuid PRIMARY KEY,
                owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
                site_id uuid REFERENCES sites ON DELETE CASCADE,
                source text NOT NULL CHECK(source IN ('empty','upload','zip','directory')),
                source_digest text,
                source_info jsonb,
                source_archive bytea CHECK(octet_length(source_archive) <= 41943040),
                base_handler jsonb, base_token text NOT NULL,
                site jsonb,
                revision bigint NOT NULL DEFAULT 1,
                preview_hash text, preview_until timestamptz, preview_token text, preview_archive bytea CHECK(octet_length(preview_archive)<=41943040),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                expires_at timestamptz NOT NULL DEFAULT now()+interval '24 hours'
            );
            CREATE INDEX static_workspaces_owner ON static_workspaces(owner_id);
            CREATE INDEX static_workspaces_site ON static_workspaces(site_id);
            CREATE INDEX static_workspaces_expiry ON static_workspaces(expires_at);
            CREATE TABLE static_workspace_entries (
                workspace_id uuid REFERENCES static_workspaces ON DELETE CASCADE,
                path text NOT NULL CHECK(octet_length(path) BETWEEN 1 AND 512),
                kind text NOT NULL CHECK(kind IN ('file','directory','deleted')),
                source_path text,
                body bytea CHECK(octet_length(body)<=33554432),
                PRIMARY KEY(workspace_id,path)
            );
            CREATE TABLE static_workspace_uploads (
                id uuid PRIMARY KEY, workspace_id uuid NOT NULL UNIQUE REFERENCES static_workspaces ON DELETE CASCADE,
                path text NOT NULL, mode text NOT NULL, revision bigint NOT NULL,
                size integer NOT NULL CHECK(size BETWEEN 0 AND 33554432),
                received integer NOT NULL DEFAULT 0 CHECK(received BETWEEN 0 AND size)
            );
            CREATE TABLE static_workspace_parts (
                upload_id uuid REFERENCES static_workspace_uploads ON DELETE CASCADE,
                start_offset integer NOT NULL CHECK(start_offset>=0),
                bytes bytea NOT NULL CHECK(octet_length(bytes) BETWEEN 1 AND 98304),
                PRIMARY KEY(upload_id,start_offset)
            );
            CREATE TABLE static_workspace_publications (
                owner_id uuid REFERENCES users ON DELETE CASCADE, request_id uuid NOT NULL,
                fingerprint text NOT NULL, result jsonb NOT NULL, audit jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
                PRIMARY KEY(owner_id,request_id)
            );
        "#).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(r#"
            DO $$ BEGIN IF EXISTS(SELECT FROM static_workspaces WHERE expires_at>now()) THEN
                RAISE EXCEPTION 'complete or discard recoverable static workspaces before downgrade';
            END IF; END $$;
            DROP TABLE static_workspace_publications,static_workspace_parts,static_workspace_uploads,
                static_workspace_entries,static_workspaces;
        "#).await?;
        Ok(())
    }
}
