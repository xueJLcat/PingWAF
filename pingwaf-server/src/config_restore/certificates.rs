use super::*;

/// Send only the identities required for this check. An omitted legacy table
/// retains its live rows; a present, empty array replaces them.
fn references(
    plan: &RestorePlan,
    table: &str,
    certificate_key: &str,
) -> Option<Value> {
    let prepared = plan.tables.iter().find(|item| item.spec.name == table)?;
    Some(Value::Array(
        prepared
            .rows
            .iter()
            .filter_map(|row| {
                let id = row
                    .get(certificate_key)
                    .filter(|value| !value.is_null())?;
                Some(json!({"site_id": row["site_id"], "certificate_id": id}))
            })
            .collect(),
    ))
}

pub(super) async fn validate<C: ConnectionTrait>(
    db: &C,
    plan: &RestorePlan,
) -> Result<(), RestoreError> {
    let certificates = references(plan, "site_certificates", "id");
    let grants = references(plan, "site_certificate_links", "certificate_id");
    let selections = references(plan, "site_ssl", "certificate_id");
    if certificates.is_none() && grants.is_none() && selections.is_none() {
        return Ok(());
    }
    // Overlay this scope's proposed rows on the unaffected live rows. An
    // external certificate can be selected only through a final usage grant.
    // Existing unrelated legacy orphans do not prevent another site's repair.
    let issues = db.query_all_raw(statement(db, "
        WITH proposed AS (
            SELECT * FROM jsonb_to_recordset($2) AS r(site_id uuid, certificate_id uuid)
        ), certificates AS (
            SELECT site_id, id AS certificate_id FROM site_certificates
            WHERE $2 IS NULL OR ($1::uuid IS NOT NULL AND site_id IS DISTINCT FROM $1)
            UNION ALL SELECT * FROM proposed
        ), removed AS (
            SELECT id FROM site_certificates WHERE $2 IS NOT NULL
            AND ($1 IS NULL OR site_id = $1) AND id NOT IN (SELECT certificate_id FROM proposed)
        ), grants AS (
            SELECT site_id, certificate_id FROM site_certificate_links
            WHERE $3::jsonb IS NULL OR ($1 IS NOT NULL AND site_id <> $1)
            UNION ALL SELECT * FROM jsonb_to_recordset($3) AS r(site_id uuid, certificate_id uuid)
        ), selections AS (
            SELECT site_id, certificate_id FROM site_ssl WHERE certificate_id IS NOT NULL
            AND ($4::jsonb IS NULL OR ($1 IS NOT NULL AND site_id <> $1))
            UNION ALL SELECT * FROM jsonb_to_recordset($4) AS r(site_id uuid, certificate_id uuid)
        ), conflicts AS (
            SELECT l.site_id, l.certificate_id, 'missing granted certificate' AS problem
            FROM grants l WHERE NOT EXISTS (SELECT FROM certificates c WHERE c.certificate_id=l.certificate_id)
            AND ($1 IS NULL OR l.site_id=$1 OR l.certificate_id IN (SELECT id FROM removed))
            UNION ALL
            SELECT s.site_id, s.certificate_id, 'selected certificate is missing or has no usage grant'
            FROM selections s WHERE NOT EXISTS (
                SELECT FROM certificates c WHERE c.certificate_id=s.certificate_id
                AND (c.site_id=s.site_id OR EXISTS (
                    SELECT FROM grants l WHERE (l.site_id,l.certificate_id)=(s.site_id,s.certificate_id))))
            AND ($1 IS NULL OR s.site_id=$1 OR s.certificate_id IN (SELECT id FROM removed))
            UNION ALL
            SELECT p.site_id, p.certificate_id, 'certificate ID is already owned outside this site'
            FROM proposed p JOIN site_certificates c ON c.id=p.certificate_id
            WHERE $1 IS NOT NULL AND c.site_id IS DISTINCT FROM $1
        )
        SELECT site_id, certificate_id, problem FROM conflicts ORDER BY site_id, certificate_id, problem",
        vec![plan.scope.column_value().into(), certificates.into(), grants.into(), selections.into()],
    )).await?;
    if !issues.is_empty() {
        let mut details = Vec::with_capacity(issues.len());
        for row in issues {
            let site: Uuid = row.try_get("", "site_id")?;
            let certificate: Uuid = row.try_get("", "certificate_id")?;
            let problem: String = row.try_get("", "problem")?;
            details.push(format!(
                "site {site}, certificate {certificate}: {problem}"
            ));
        }
        return Err(RestoreError::CertificateConflict(details.join("; ")));
    }
    Ok(())
}

pub(super) async fn delete_omitted(
    tx: &DatabaseTransaction,
    site_id: Option<Uuid>,
    rows: &[Value],
    pruned_sites: &[Uuid],
) -> Result<(), DbErr> {
    let keep: Vec<Uuid> = rows
        .iter()
        .filter_map(|row| uuid_field(row, "id"))
        .collect();
    let args: Vec<DbValue> = vec![site_id.into(), keep.clone().into()];
    let omitted =
        "($1::uuid IS NULL OR site_id=$1) AND NOT (id=ANY($2::uuid[]))";
    // Event rows are independent audit data. Keep their association as long
    // as the certificate survives, including updates to the same UUID.
    tx.execute_raw(statement(tx, format!("UPDATE certificate_events SET certificate_id=NULL
        WHERE certificate_id IN (SELECT id FROM site_certificates WHERE {omitted})"), args.clone())).await?;
    tx.execute_raw(statement(
        tx,
        format!("DELETE FROM site_certificates WHERE {omitted}"),
        args,
    ))
    .await?;
    if !pruned_sites.is_empty() {
        // A deployment snapshot can retain a certificate under a different
        // owner. Prevent the old site's cascade before its final upsert.
        tx.execute_raw(statement(
            tx,
            "UPDATE site_certificates SET site_id=NULL
            WHERE site_id=ANY($1::uuid[]) AND id=ANY($2::uuid[])",
            vec![pruned_sites.to_vec().into(), keep.into()],
        ))
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, DatabaseConnection, TransactionTrait};
    use sea_orm_migration::MigratorTrait;

    async fn restore(
        db: &DatabaseConnection,
        scope: VersionScope,
        snapshot: &Value,
    ) -> RestoreReport {
        let tx = db.begin().await.unwrap();
        let plan = prepare_restore(&tx, scope, snapshot, Default::default())
            .await
            .unwrap();
        let report = apply_restore(&tx, plan).await.unwrap();
        tx.commit().await.unwrap();
        report
    }

    async fn assert_sql(db: &DatabaseConnection, sql: String) {
        let row = db
            .query_one_raw(statement(db, sql, vec![]))
            .await
            .unwrap()
            .unwrap();
        assert!(row.try_get::<bool>("", "ok").unwrap());
    }

    #[tokio::test]
    #[ignore = "requires an empty disposable PostgreSQL database"]
    async fn certificate_restore_dependencies_postgres() {
        use crate::{config_catalog::capture, migration::Migrator};
        let db = Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        let before_fk = Migrator::migrations()
            .iter()
            .position(|m| m.name() == "m20240101_000123_certificate_references")
            .unwrap();
        Migrator::up(&db, Some(before_fk as u32)).await.unwrap();
        let owner = Uuid::new_v4();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let grant_only = Uuid::new_v4();
        let cert = Uuid::new_v4();
        let missing = Uuid::new_v4();
        let event = Uuid::new_v4();
        db.execute_unprepared(&format!("
            INSERT INTO users(id,email,password_hash,created_at,updated_at)
              VALUES ('{owner}','cert-restore@example.test','unused',now(),now());
            INSERT INTO sites(id,user_id,name,domain,created_at,updated_at) VALUES
              ('{a}','{owner}','A','a.test',now(),now()),('{b}','{owner}','B','b.test',now(),now()),
              ('{grant_only}','{owner}','Granted','granted.test',now(),now());
            INSERT INTO site_certificate_links(site_id,certificate_id) VALUES ('{b}','{missing}');
        ")).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        // Legacy dangling rows survive migration; they cannot block a
        // different site, and removing them restores normal service.
        let a_scope = VersionScope::Site(a);
        let b_scope = VersionScope::Site(b);
        let original_a = capture(&db, a_scope, true).await.unwrap();
        restore(&db, a_scope, &original_a).await;
        let broken = capture(&db, b_scope, true).await.unwrap();
        assert!(matches!(
            prepare_restore(&db, b_scope, &broken, Default::default()).await,
            Err(RestoreError::CertificateConflict(_))
        ));
        db.execute_unprepared(&format!("DELETE FROM site_certificate_links WHERE certificate_id='{missing}'")).await.unwrap();
        let original_deployment =
            capture(&db, VersionScope::Deployment, true).await.unwrap();
        db.execute_unprepared(&format!("
            INSERT INTO site_certificates(id,site_id,domain,created_at,updated_at)
              VALUES ('{cert}','{a}','*.test',now(),now());
            INSERT INTO site_certificate_links(site_id,certificate_id) VALUES ('{b}','{cert}'),('{grant_only}','{cert}');
            INSERT INTO site_ssl(id,site_id,domain,certificate_id,created_at)
              VALUES (gen_random_uuid(),'{b}','b.test','{cert}',now());
            INSERT INTO certificate_events(id,site_id,certificate_id,event_type,message,created_at)
              VALUES ('{event}','{a}','{cert}','uploaded','test','2024-06-10T00:00:00Z');
        ")).await.unwrap();
        let consumer = capture(&db, b_scope, true).await.unwrap();
        restore(&db, b_scope, &consumer).await;
        // Legacy snapshots may omit the link table. The live grant must
        // still authorize selection of the external certificate.
        let mut legacy = consumer.clone();
        legacy["schema"] = json!(1);
        let legacy_tables = legacy["tables"].as_object_mut().unwrap();
        for name in [
            "site_certificate_links",
            "page_integrity_rules",
            "page_integrity_versions",
        ] {
            legacy_tables.remove(name);
        }
        restore(&db, b_scope, &legacy).await;
        let mut unauthorized = consumer.clone();
        unauthorized["tables"]["site_certificate_links"] = json!([]);
        assert!(matches!(
            prepare_restore(&db, b_scope, &unauthorized, Default::default())
                .await,
            Err(RestoreError::CertificateConflict(_))
        ));
        let in_use =
            prepare_restore(&db, a_scope, &original_a, Default::default())
                .await
                .unwrap_err();
        assert!(
            matches!(in_use, RestoreError::CertificateConflict(s) if s.contains(&b.to_string())
            && s.contains(&grant_only.to_string()) && s.contains(&cert.to_string()))
        );
        // Normal deletion cannot cascade a certificate out from under a
        // different site. The handler returns the mapped FK conflict.
        let blocked = db
            .execute_unprepared(&format!("DELETE FROM sites WHERE id='{a}'"))
            .await
            .unwrap_err();
        assert!(matches!(ApiError::from(blocked), ApiError::Conflict(_)));

        let with_cert = capture(&db, a_scope, true).await.unwrap();
        let unchanged = restore(&db, a_scope, &with_cert).await;
        assert!(unchanged.shared_certificate_sites.is_empty());
        db.execute_unprepared(&format!("
            UPDATE site_certificates SET domain='replacement.test' WHERE id='{cert}';
            UPDATE sites SET updated_at='2024-01-01' WHERE id IN ('{b}','{grant_only}');
        ")).await.unwrap();
        let changed = restore(&db, a_scope, &with_cert).await;
        assert_eq!(
            changed.shared_certificate_sites.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([b, grant_only])
        );
        assert_sql(&db, format!("SELECT count(*)=2 AS ok FROM sites
            WHERE id IN ('{b}','{grant_only}') AND updated_at>'2024-01-01'")).await;
        assert_sql(&db, format!("SELECT EXISTS (SELECT FROM certificate_events WHERE id='{event}'
            AND certificate_id='{cert}' AND created_at='2024-06-10T00:00:00Z') AS ok")).await;

        // The full restore removes both the grant and its selected parent in
        // one transaction. The audit row for the deleted certificate survives.
        restore(&db, VersionScope::Deployment, &original_deployment).await;
        assert_sql(&db, format!("SELECT EXISTS (SELECT FROM certificate_events WHERE id='{event}'
            AND certificate_id IS NULL AND created_at='2024-06-10T00:00:00Z')
            AND NOT EXISTS (SELECT FROM site_certificates WHERE id='{cert}') AS ok")).await;
        restore(&db, a_scope, &with_cert).await;
        // Two simultaneous transactions: an earlier restore plan cannot
        // commit a deletion after a new usage grant has committed.
        let tx = db.begin().await.unwrap();
        let plan =
            prepare_restore(&tx, a_scope, &original_a, Default::default())
                .await
                .unwrap();
        let grant = db.begin().await.unwrap();
        grant
            .execute_unprepared(&format!(
                "INSERT INTO site_certificate_links(site_id,certificate_id)
            VALUES ('{b}','{cert}')"
            ))
            .await
            .unwrap();
        grant.commit().await.unwrap();
        apply_restore(&tx, plan).await.unwrap();
        assert!(matches!(
            ApiError::from(tx.commit().await.unwrap_err()),
            ApiError::Conflict(_)
        ));
        db.execute_unprepared(&format!(
            "DELETE FROM site_certificate_links WHERE site_id='{b}'"
        ))
        .await
        .unwrap();
        restore(&db, a_scope, &original_a).await;
        assert_sql(&db, format!("SELECT NOT EXISTS(SELECT FROM site_certificates WHERE id='{cert}') AS ok")).await;
        restore(&db, a_scope, &with_cert).await;
        db.execute_unprepared(&format!("
            INSERT INTO site_certificate_links(site_id,certificate_id) VALUES ('{a}','{cert}');
            INSERT INTO site_ssl(id,site_id,domain,certificate_id,created_at)
                VALUES (gen_random_uuid(),'{a}','a.test','{cert}',now());
            DELETE FROM sites WHERE id='{a}';
        ")).await.unwrap();
        assert_sql(&db, format!("SELECT NOT EXISTS(SELECT FROM site_certificates WHERE id='{cert}')
            AND NOT EXISTS(SELECT FROM site_certificate_links WHERE certificate_id='{cert}') AS ok")).await;
    }
}
