use super::*;
use crate::api::{
    sites::{self, CreateSiteRequest, UpdateSiteRequest},
    static_operations as operations,
};
use crate::models::site_handler::SiteHandler;

pub(super) async fn lock_target(
    tx: &DatabaseTransaction,
    u: &AuthUser,
    id: Uuid,
) -> Result<(), ApiError> {
    let w = owned(tx, id, u, false).await?;
    let owner = match w.site_id {
        Some(site) => load_site_read(tx, site, u).await?.user_id,
        None => u.id,
    };
    operations::lock_scope(tx, owner).await?;
    if let Some(site) = w.site_id {
        crate::config_history::lock_site_change(tx, site).await?;
    }
    Ok(())
}
async fn verify_base(
    tx: &DatabaseTransaction,
    user: &AuthUser,
    w: &Workspace,
) -> Result<String, ApiError> {
    let expected = tx
        .query_one_raw(sql(
            "SELECT base_token,base_handler FROM static_workspaces WHERE id=$1",
            [w.id.into()],
        ))
        .await?
        .ok_or_else(|| missing("workspace not found"))?;
    let token = if let Some(site) = w.site_id {
        if load_site_read(tx, site, user).await?.site_handler
            != expected.try_get::<Option<Value>>("", "base_handler")?
        {
            return Err(conflict(
                "the site content changed; review the current version",
            ));
        }
        operations::site_token(tx, site).await?
    } else {
        operations::scope_token(tx, user.id).await?
    };
    if token != expected.try_get::<String>("", "base_token")? {
        return Err(conflict(
            "the site or node assignments changed; review the current configuration",
        ));
    }
    Ok(token)
}
async fn apply(
    tx: &DatabaseTransaction,
    s: &AppState,
    user: &AuthUser,
    w: &Workspace,
    digest: &str,
    bytes: &[u8],
) -> Result<Uuid, ApiError> {
    let handler = SiteHandler::Zip {
        digest: digest.to_owned(),
    };
    let site = match w.site_id {
        Some(id) => {
            store_release(tx, id, digest, bytes).await?;
            sites::update_in_transaction(
                s,
                user,
                tx,
                id,
                UpdateSiteRequest {
                    site_handler: Some(handler),
                    ..Default::default()
                },
            )
            .await?;
            id
        },
        None => {
            let mut create: CreateSiteRequest =
                serde_json::from_value(w.site.clone().ok_or_else(|| {
                    bad("enter the new site details before publication")
                })?)
                .map_err(bad)?;
            create.site_handler = Some(handler);
            let id = Uuid::new_v4();
            sites::create_in_transaction(
                s,
                user,
                tx,
                id,
                create,
                Some((digest, bytes)),
            )
            .await?;
            id
        },
    };
    if w.source == "directory" {
        let original = tx
            .query_one_raw(sql(
                "SELECT source_archive FROM static_workspaces WHERE id=$1",
                [w.id.into()],
            ))
            .await?
            .ok_or_else(|| missing("workspace not found"))?;
        let archive: Vec<u8> = original.try_get("", "source_archive")?;
        store_release(
            tx,
            site,
            w.source_digest
                .as_deref()
                .ok_or_else(|| bad("directory snapshot is incomplete"))?,
            &archive,
        )
        .await?;
    }
    Ok(site)
}
pub(super) async fn preview(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    lock_target(&tx, &u, id).await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    let token = verify_base(&tx, &u, &w).await?;
    let (base, t) = trees(&tx, &w).await?;
    // Selecting an unchanged historical ZIP restores that exact release digest,
    // including archives originally packed by another ZIP writer.
    let bytes = if base == t && w.source != "empty" {
        if w.source == "zip" {
            archive(
                &tx,
                w.site_id.ok_or_else(|| bad("missing source site"))?,
                w.source_digest
                    .as_deref()
                    .ok_or_else(|| bad("missing source digest"))?,
            )
            .await?
        } else {
            tx.query_one_raw(sql(
                "SELECT source_archive FROM static_workspaces WHERE id=$1",
                [id.into()],
            ))
            .await?
            .ok_or_else(|| missing("workspace not found"))?
            .try_get("", "source_archive")?
        }
    } else {
        tokio::task::spawn_blocking(move || tree::encode(&t))
            .await
            .map_err(ApiError::internal)??
    };
    let digest = sha(&bytes);
    // Run all site, ingress and TLS checks without exposing a temporary site or
    // consuming a durable revision. Only publication commits these changes.
    let probe = tx.begin().await?;
    let probe_site = apply(&probe, &s, &u, &w, &digest, &bytes).await?;
    let targets = operations::targets(&probe, probe_site).await?;
    let site = load_site_read(&probe, probe_site, &u).await?;
    let site = json!({"site_id":w.site_id,"name":site.name,"domain":site.domain,"alternate_domains":site.alternate_domains,
        "status":site.status,"ingress_port":site.ingress_port,"ingress_protocol":site.ingress_protocol,"additional_ingresses":site.additional_ingresses});
    probe.rollback().await?;
    let ticket = Uuid::new_v4().simple().to_string();
    let expires_at:DateTime<Utc>=tx.query_one_raw(sql("UPDATE static_workspaces SET preview_hash=$2,preview_until=now()+interval '10 minutes',preview_token=$3,preview_archive=$4 WHERE id=$1 RETURNING preview_until",
        [id.into(),sha(ticket.as_bytes()).into(),token.clone().into(),bytes.into()])).await?.ok_or_else(||missing("workspace not found"))?.try_get("","preview_until")?;
    tx.commit().await?;
    Ok(Json(
        json!({"revision":w.revision,"site_token":token,"digest":digest,"targets":targets,"site":site,"expires_at":expires_at,"url":format!("/api/v1/workspace-preview/{id}/{ticket}/index.html")}),
    ))
}
pub(super) async fn asset(
    State(s): State<AppState>,
    Path((id, ticket, path)): Path<(Uuid, String, String)>,
) -> Result<Response, ApiError> {
    if ticket.len() != 32 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(missing("preview unavailable"));
    }
    let permit = worker()?;
    let row=s.db.query_one_raw(sql("SELECT w.preview_archive FROM static_workspaces w JOIN users u ON u.id=w.owner_id
        WHERE w.id=$1 AND w.preview_hash=$2 AND w.preview_until>now() AND w.expires_at>now()
        AND u.role='admin' AND NOT u.disabled AND NOT u.must_change_password",
        [id.into(),sha(ticket.as_bytes()).into()])).await?.ok_or_else(||missing("preview unavailable"))?;
    super::super::static_drafts::render_asset(
        row.try_get("", "preview_archive")?,
        path,
        permit,
    )
    .await
}

#[derive(Deserialize)]
pub(super) struct Publish {
    pub(super) site_token: String,
    pub(super) request_id: Uuid,
}
pub(super) async fn commit(
    State(s): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(p): Json<Publish>,
) -> Result<Json<Value>, ApiError> {
    require_write(&user)?;
    let revision = revision(&h)?;
    let fingerprint = sha(serde_json::to_vec(&(id, revision, &p.site_token))
        .map_err(ApiError::internal)?);
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    // Serialize duplicate requests even after a successful commit consumed the draft.
    tx.query_one_raw(sql(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        [format!("static-publication/{}/{}", user.id, p.request_id).into()],
    ))
    .await?;
    if let Some(previous)=tx.query_one_raw(sql("SELECT fingerprint,result FROM static_workspace_publications WHERE owner_id=$1 AND request_id=$2",[user.id.into(),p.request_id.into()])).await?{
        if previous.try_get::<String>("","fingerprint")?!=fingerprint{return Err(conflict("request id already used for another publication"));}
        return Ok(Json(previous.try_get("","result")?));
    }
    lock_target(&tx, &user, id).await?;
    let w = locked(&tx, id, &user, revision).await?;
    if verify_base(&tx, &user, &w).await? != p.site_token {
        return Err(conflict("publication preflight is out of date"));
    }
    let row=tx.query_one_raw(sql("SELECT preview_archive FROM static_workspaces WHERE id=$1 AND preview_token=$2 AND preview_until>clock_timestamp() AND preview_hash IS NOT NULL",[id.into(),p.site_token.into()])).await?.ok_or_else(||conflict("preview this revision before publishing"))?;
    let bytes: Vec<u8> = row.try_get("", "preview_archive")?;
    let digest = sha(&bytes);
    let site = apply(&tx, &s, &user, &w, &digest, &bytes).await?;
    let operation = operations::record_publication(&tx, site, user.id).await?;
    let result =
        json!({"site_id":site,"operation_id":operation,"digest":digest});
    tx.execute_raw(sql("INSERT INTO static_workspace_publications(owner_id,request_id,fingerprint,result,audit)
        SELECT $1,$2,$3,$4,jsonb_build_object('workspace_id',w.id,'source',w.source,'source_info',w.source_info,'source_digest',w.source_digest,
            'base_handler',w.base_handler,'revision',w.revision,'changes',coalesce((SELECT jsonb_agg(jsonb_build_object(
            'path',e.path,'from',e.source_path,'change',CASE WHEN e.kind='deleted' THEN 'deleted' WHEN e.source_path IS NULL THEN 'added'
            WHEN e.source_path<>e.path THEN 'moved' ELSE 'modified' END) ORDER BY e.path) FROM static_workspace_entries e WHERE e.workspace_id=w.id),'[]'))
        FROM static_workspaces w WHERE id=$5", [user.id.into(),p.request_id.into(),fingerprint.into(),result.clone().into(),id.into()])).await?;
    tx.execute_raw(sql(
        "DELETE FROM static_workspaces WHERE id=$1",
        [id.into()],
    ))
    .await?;
    tx.commit().await.map_err(sites::map_site_domain_conflict)?;
    tracing::info!(site_id=%site, actor=%user.id, operation_id=%operation, workspace=%id, revision, %digest, "static content published");
    crate::grpc::notify_config_changed(&s, site, Some(&user.email)).await;
    Ok(Json(result))
}
