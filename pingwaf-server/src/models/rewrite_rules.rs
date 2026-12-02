//! `rewrite_rules` — per-site request/response rewrite rules.

use sea_orm::entity::prelude::*;
use sea_orm::{QueryOrder, Select};
use serde::{Deserialize, Serialize};

pub(crate) fn ordered(site_id: Uuid) -> Select<Entity> {
    Entity::find()
        .filter(Column::SiteId.eq(site_id))
        .order_by_asc(Column::Priority)
        .order_by_asc(Column::Name)
        .order_by_asc(Column::Id)
}

#[derive(
    Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
)]
#[sea_orm(table_name = "rewrite_rules")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub site_id: Uuid,
    pub name: String,
    pub direction: String,
    /// Match expression; `""` means "every request" (the column is NOT NULL
    /// since migration 000113 — an empty condition used to be stored as NULL,
    /// which the API then returned as `null` and the console could not parse).
    #[sea_orm(column_type = "Text")]
    pub condition_expr: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub operations: Json,
    pub priority: i32,
    pub enabled: bool,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
