//! Console authentication state: login policy, console-only OIDC providers,
//! external identities, role mappings and the short-lived OIDC handshake rows.
//!
//! These tables are deliberately separate from `oidc_providers` (the site
//! identity sources). A console client secret must never be readable by the
//! data plane or selectable by a site, and the storage boundary is the
//! cheapest way to guarantee that.

use sea_orm::entity::prelude::*;
use serde::Deserialize;

/// `console_auth_settings` — the singleton login policy.
pub mod console_auth_settings {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_auth_settings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: i32,
        pub password_enabled: bool,
        pub passkey_enabled: bool,
        pub oidc_enabled: bool,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `console_oidc_providers` — identity providers used only by the console.
pub mod console_oidc_providers {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_oidc_providers")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub name: String,
        pub enabled: bool,
        pub issuer: String,
        pub client_id: String,
        /// Masked on every API read; never serialized from this model.
        pub client_secret: String,
        #[sea_orm(column_type = "JsonBinary")]
        pub scopes: Json,
        /// When true, an unknown external identity may create a console user
        /// after a role mapping matches. Off by default.
        pub auto_provision: bool,
        /// Explicit opt-in for an internal IdP. The URL guard still rejects
        /// link-local/metadata addresses.
        pub allow_private_network: bool,
        /// Development-only escape hatch; rejected unless private networking
        /// is also explicitly allowed.
        pub allow_insecure_http: bool,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `console_user_identities` — one external identity bound to a console user.
pub mod console_user_identities {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_user_identities")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub user_id: Uuid,
        pub provider_id: Uuid,
        pub issuer: String,
        pub subject: String,
        pub email_at_link: Option<String>,
        pub created_at: DateTimeUtc,
        pub last_login_at: Option<DateTimeUtc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `console_role_mappings` — claim predicates that assign a console role.
pub mod console_role_mappings {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_role_mappings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub provider_id: Uuid,
        pub claim: String,
        pub operator: String,
        pub value: String,
        pub role: String,
        pub priority: i32,
        pub enabled: bool,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `console_oidc_states` — the single-use handshake row behind the state cookie.
pub mod console_oidc_states {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_oidc_states")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub state_hash: String,
        pub provider_id: Uuid,
        pub nonce: String,
        pub pkce_verifier: String,
        pub redirect_after: String,
        pub link_user_id: Option<Uuid>,
        pub created_at: DateTimeUtc,
        pub expires_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `console_oidc_codes` — one-time code exchanged by the SPA for tokens.
pub mod console_oidc_codes {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "console_oidc_codes")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub code_hash: String,
        pub user_id: Uuid,
        pub provider_id: Option<Uuid>,
        pub created_at: DateTimeUtc,
        pub expires_at: DateTimeUtc,
        pub used_at: Option<DateTimeUtc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Operators accepted by a role mapping.
pub mod role_mapping_operator {
    pub const EQ: &str = "eq";
    pub const CONTAINS: &str = "contains";
    pub const IN: &str = "in";
    pub const EXISTS: &str = "exists";
    pub const ALL: [&str; 4] = [EQ, CONTAINS, IN, EXISTS];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }
}

/// A provider's role mapping, deserialized from the admin API.
#[derive(Clone, Debug, Deserialize)]
pub struct RoleMappingInput {
    pub claim: String,
    pub operator: String,
    pub value: String,
    pub role: String,
    pub priority: i32,
    pub enabled: bool,
}
