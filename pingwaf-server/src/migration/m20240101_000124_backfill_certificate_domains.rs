//! Derives the stored domains of manual uploads from leaf DNS SANs.

use sea_orm::Set;
use sea_orm_migration::prelude::*;

use super::m20240101_000123_backfill_certificate_metadata::backfill_uploaded_certificates;
use crate::api::ssl::uploaded_cert_domain;
use crate::models::site_certificates::ActiveModel;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        backfill_uploaded_certificates(manager, |meta, _| {
            Ok(ActiveModel {
                domain: Set(uploaded_cert_domain(&meta)?),
                ..Default::default()
            })
        })
        .await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use sea_orm::{
        Database, DbBackend, EntityTrait, QuerySelect, Statement,
        TransactionTrait,
    };
    use uuid::Uuid;

    use crate::migration::m20240101_000123_backfill_certificate_metadata;
    use crate::models::site_certificates::{Column, Entity};
    use crate::pki::tls::generate_self_signed;

    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn manual_certificate_backfill_preserves_legacy_and_acme_rows() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let db = Database::connect(url).await.unwrap();
        let txn = db.begin().await.unwrap();
        txn.execute_unprepared(
            "CREATE TEMP TABLE site_certificates (
                id uuid PRIMARY KEY, site_id uuid, cert_pem text, domain text,
                issuer text, not_before timestamptz, expires_at timestamptz,
                status text, auto_renew boolean, acme_email text,
                acme_issuer_agent_id uuid
            )",
        )
        .await
        .unwrap();
        let manager = SchemaManager::new(&txn);

        let mut params = rcgen::CertificateParams::new(vec![
            "*.Example.com".into(),
            "api.example.com".into(),
        ])
        .unwrap();
        params.not_before = time::OffsetDateTime::UNIX_EPOCH;
        params.not_after = params.not_before + time::Duration::days(1);
        let key = rcgen::KeyPair::generate().unwrap();
        let expired_pem = params.self_signed(&key).unwrap().pem();
        let ip_pem = generate_self_signed("IP only", &["127.0.0.1".into()], 10)
            .unwrap()
            .cert_pem;
        let cases = [
            (
                None,
                &expired_pem,
                None,
                "active",
                "*.example.com,api.example.com",
                "expired",
                true,
            ),
            (
                None,
                &ip_pem,
                None,
                "expired",
                "legacy.example.net",
                "active",
                true,
            ),
            (
                Some(Uuid::new_v4()),
                &expired_pem,
                None,
                "active",
                "*.example.com,api.example.com",
                "active",
                true,
            ),
            (
                None,
                &expired_pem,
                Some("ops@example.net"),
                "active",
                "legacy.example.net",
                "active",
                false,
            ),
        ];
        let mut expected = Vec::new();
        for (
            site_id,
            pem,
            email,
            status,
            domain,
            expected_status,
            backfilled,
        ) in cases
        {
            let id = Uuid::new_v4();
            txn.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO site_certificates
                 (id, site_id, cert_pem, domain, status, auto_renew, acme_email)
                 VALUES ($1, $2, $3, 'legacy.example.net', $4, false, $5)",
                [
                    id.into(),
                    site_id.into(),
                    pem.clone().into(),
                    status.into(),
                    email.map(str::to_owned).into(),
                ],
            ))
            .await
            .unwrap();
            expected.push((id, domain, expected_status, backfilled));
        }

        m20240101_000123_backfill_certificate_metadata::Migration
            .up(&manager)
            .await
            .unwrap();
        Migration.up(&manager).await.unwrap();
        for (id, domain, status, backfilled) in expected {
            let actual = Entity::find_by_id(id)
                .select_only()
                .columns([
                    Column::Domain,
                    Column::Status,
                    Column::Issuer,
                    Column::NotBefore,
                    Column::ExpiresAt,
                ])
                .into_tuple::<(
                    String,
                    String,
                    Option<String>,
                    Option<DateTime<Utc>>,
                    Option<DateTime<Utc>>,
                )>()
                .one(&txn)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (actual.0.as_str(), actual.1.as_str()),
                (domain, status)
            );
            assert_eq!(actual.2.is_some(), backfilled);
            assert_eq!(actual.3.is_some(), backfilled);
            assert_eq!(actual.4.is_some(), backfilled);
        }
        txn.rollback().await.unwrap();
    }
}
