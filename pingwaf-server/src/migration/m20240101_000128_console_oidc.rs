use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();

        // Login policy is deployment state, not config-snapshot state. The
        // passkey value is carried over from the old instance_settings key so
        // an operator's existing switch keeps its meaning.
        conn.execute_unprepared(
            r#"CREATE TABLE console_auth_settings (
                   id integer PRIMARY KEY CHECK (id = 1),
                   password_enabled boolean NOT NULL DEFAULT true,
                   passkey_enabled boolean NOT NULL DEFAULT true,
                   oidc_enabled boolean NOT NULL DEFAULT false,
                   updated_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            r#"INSERT INTO console_auth_settings
                   (id, password_enabled, passkey_enabled, oidc_enabled,
                    updated_at)
               VALUES (1, true,
                   COALESCE((SELECT value = 'true' FROM instance_settings
                             WHERE key = 'passkey_enabled'), true),
                   false, now())"#,
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_oidc_providers (
                   id uuid PRIMARY KEY,
                   name text NOT NULL UNIQUE,
                   enabled boolean NOT NULL DEFAULT false,
                   issuer text NOT NULL,
                   client_id text NOT NULL,
                   client_secret text NOT NULL DEFAULT '',
                   scopes jsonb NOT NULL DEFAULT '["openid","email","profile"]'::jsonb,
                   auto_provision boolean NOT NULL DEFAULT false,
                   allow_private_network boolean NOT NULL DEFAULT false,
                   allow_insecure_http boolean NOT NULL DEFAULT false,
                   created_at timestamptz NOT NULL,
                   updated_at timestamptz NOT NULL
               )"#,
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_user_identities (
                   id uuid PRIMARY KEY,
                   user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   provider_id uuid NOT NULL REFERENCES console_oidc_providers(id)
                       ON DELETE RESTRICT,
                   issuer text NOT NULL,
                   subject text NOT NULL,
                   email_at_link text,
                   created_at timestamptz NOT NULL,
                   last_login_at timestamptz,
                   UNIQUE (provider_id, issuer, subject),
                   UNIQUE (user_id, provider_id)
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_user_identities_user_idx
             ON console_user_identities (user_id)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_role_mappings (
                   id uuid PRIMARY KEY,
                   provider_id uuid NOT NULL REFERENCES console_oidc_providers(id)
                       ON DELETE CASCADE,
                   claim text NOT NULL,
                   operator text NOT NULL CHECK (operator IN
                       ('eq', 'contains', 'in', 'exists')),
                   value text NOT NULL DEFAULT '',
                   role text NOT NULL CHECK (role IN
                       ('admin', 'auditor', 'viewer')),
                   priority integer NOT NULL DEFAULT 100,
                   enabled boolean NOT NULL DEFAULT true,
                   created_at timestamptz NOT NULL,
                   updated_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_role_mappings_provider_priority_idx
             ON console_role_mappings (provider_id, priority, id)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_oidc_states (
                   state_hash text PRIMARY KEY,
                   provider_id uuid NOT NULL REFERENCES console_oidc_providers(id)
                       ON DELETE CASCADE,
                   nonce text NOT NULL,
                   pkce_verifier text NOT NULL,
                   redirect_after text NOT NULL,
                   link_user_id uuid REFERENCES users(id) ON DELETE CASCADE,
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_oidc_states_expires_idx
             ON console_oidc_states (expires_at)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE console_oidc_codes (
                   code_hash text PRIMARY KEY,
                   user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   provider_id uuid REFERENCES console_oidc_providers(id)
                       ON DELETE SET NULL,
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL,
                   used_at timestamptz
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX console_oidc_codes_expires_idx
             ON console_oidc_codes (expires_at)",
        )
        .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "DROP TABLE IF EXISTS console_oidc_codes,
             console_oidc_states, console_role_mappings,
             console_user_identities, console_oidc_providers,
             console_auth_settings",
        )
        .await?;
        Ok(())
    }
}
