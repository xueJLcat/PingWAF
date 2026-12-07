//! `site_certificates` — SSL/TLS certificates per site, supporting both manual
//! upload and ACME automated issuance.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

pub mod site_certificates {
    use super::*;
    use crate::pki::mtls::CertMeta;
    use sea_orm::Set;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "site_certificates")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        /// Owning site. `None` for a certificate uploaded before it was bound
        /// anywhere (`site_certificate_links` grants use without ownership).
        pub site_id: Option<Uuid>,
        pub domain: String,
        #[sea_orm(column_type = "Text")]
        pub cert_pem: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub key_pem: Option<String>,
        pub issuer: Option<String>,
        pub not_before: Option<DateTimeUtc>,
        pub expires_at: Option<DateTimeUtc>,
        pub auto_renew: bool,
        pub acme_email: Option<String>,
        pub acme_challenge_type: String,
        pub acme_dns_provider: Option<String>,
        #[sea_orm(column_type = "JsonBinary")]
        pub acme_dns_config: Option<Json>,
        /// Agent allowed to issue this certificate. `None` keeps the
        /// agent-level `agents.acme_issuer` behaviour; when set, only this
        /// agent receives the ACME material and only its publication is
        /// accepted.
        pub acme_issuer_agent_id: Option<Uuid>,
        pub status: String,
        /// Why the control plane last gave up on an ACME issuance; set when a
        /// `pending` order goes stale, cleared on retry or success.
        pub failure_reason: Option<String>,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}

    impl ActiveModel {
        pub(crate) fn clear_acme_settings(&mut self) {
            self.auto_renew = Set(false);
            self.acme_email = Set(None);
            self.acme_challenge_type =
                Set(crate::models::acme_challenge::HTTP_01.to_string());
            self.acme_dns_provider = Set(None);
            self.acme_dns_config = Set(None);
            self.acme_issuer_agent_id = Set(None);
        }

        pub(crate) fn set_pem_metadata(&mut self, meta: CertMeta) {
            // site_certificates.issuer is varchar(200).
            self.issuer = Set(Some(meta.issuer_dn.chars().take(200).collect()));
            self.not_before = Set(DateTimeUtc::from_timestamp(
                meta.not_before.unix_timestamp(),
                0,
            ));
            self.expires_at = Set(DateTimeUtc::from_timestamp(
                meta.not_after.unix_timestamp(),
                0,
            ));
        }
    }
}
