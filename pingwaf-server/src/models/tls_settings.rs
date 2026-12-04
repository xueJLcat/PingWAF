//! Deployment-wide TLS settings: the default post-quantum policy for
//! downstream and upstream TLS.
//!
//! One row (`id = 1`). A site's `site_ssl.pq_mode` overrides the downstream
//! default for new sites; an origin pool's `pq_mode = inherit` follows
//! `upstream_pq_mode`. The upstream value rides in every `RuleBundle`, so
//! saving here reaches the agents on the next config push.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(
    Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
)]
#[sea_orm(table_name = "tls_settings")]
pub struct Model {
    /// Always `1`: the settings are global, not per-site.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: i32,
    /// Default downstream PQ policy for a site that has not chosen one.
    pub downstream_pq_mode: String,
    /// Policy followed by origin pools whose `pq_mode` is `inherit`.
    pub upstream_pq_mode: String,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
