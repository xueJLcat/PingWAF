use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Older versions could leave a dangling selection or grant. Keep the
        // row available for repair while enforcing all new references. Defer
        // the checks until a multi-site restore has replaced both sides.
        manager.get_connection().execute_unprepared("
            ALTER TABLE site_ssl ADD CONSTRAINT fk_site_ssl_selected_certificate
                FOREIGN KEY (certificate_id) REFERENCES site_certificates(id)
                DEFERRABLE INITIALLY DEFERRED NOT VALID;
            ALTER TABLE site_certificate_links ADD CONSTRAINT fk_site_certificate_grant
                FOREIGN KEY (certificate_id) REFERENCES site_certificates(id)
                DEFERRABLE INITIALLY DEFERRED NOT VALID;
        ").await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared("
            ALTER TABLE site_certificate_links DROP CONSTRAINT fk_site_certificate_grant;
            ALTER TABLE site_ssl DROP CONSTRAINT fk_site_ssl_selected_certificate;
        ").await?;
        Ok(())
    }
}
