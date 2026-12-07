//! Rebuilds the inventory metadata for existing PEM uploads.

use chrono::Utc;
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    Set,
};
use sea_orm_migration::prelude::*;
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::ssl::uploaded_cert_status;
use crate::api::validation::validate_pem_bundle;
use crate::models::site_certificates::{ActiveModel, Column, Entity};
use crate::pki::mtls::CertMeta;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let now = Utc::now();
        backfill_uploaded_certificates(manager, |meta, unowned| {
            let mut fields = ActiveModel::default();
            if unowned {
                fields.status = Set(uploaded_cert_status(
                    meta.not_after.unix_timestamp(),
                    now,
                )
                .to_string());
            }
            fields.set_pem_metadata(meta);
            Ok(fields)
        })
        .await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The corrected values are valid under the previous schema as well.
        Ok(())
    }
}

pub(super) async fn backfill_uploaded_certificates(
    manager: &SchemaManager<'_>,
    prepare: impl Fn(CertMeta, bool) -> Result<ActiveModel, ApiError> + Send + Sync,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let mut after = None;
    loop {
        let mut query = Entity::find()
            .select_only()
            .columns([Column::Id, Column::CertPem, Column::SiteId])
            .filter(Column::CertPem.is_not_null())
            .filter(manual_upload())
            .order_by_asc(Column::Id)
            .limit(100);
        if let Some(id) = after {
            query = query.filter(Column::Id.gt(id));
        }
        let rows = query
            .into_tuple::<(Uuid, String, Option<Uuid>)>()
            .all(db)
            .await?;
        if rows.is_empty() {
            break;
        }
        for (id, pem, site_id) in rows {
            after = Some(id);
            let fields = match validate_pem_bundle(&pem, "cert_pem")
                .and_then(|meta| prepare(meta, site_id.is_none()))
            {
                Ok(fields) => fields,
                Err(err) => {
                    tracing::warn!(cert_id = %id, %err, "skipping stored certificate PEM during backfill");
                    continue;
                },
            };
            Entity::update_many()
                .set(fields)
                .filter(Column::Id.eq(id))
                .filter(Column::CertPem.eq(pem))
                .filter(manual_upload())
                .filter(match site_id {
                    Some(site_id) => Column::SiteId.eq(site_id),
                    None => Column::SiteId.is_null(),
                })
                .exec(db)
                .await?;
        }
    }
    Ok(())
}

fn manual_upload() -> Condition {
    // Turning off renewal leaves an ACME row's contact and issuer intact.
    Condition::all()
        .add(Column::AcmeIssuerAgentId.is_null())
        .add(
            Condition::any()
                .add(Column::AcmeEmail.is_null())
                .add(Expr::cust("acme_email !~ '[^[:space:]]'")),
        )
}
