use super::*;

#[derive(Deserialize)]
pub(super) struct Start {
    path: String,
    mode: String,
    size: i32,
}
#[derive(Deserialize)]
pub(super) struct Offset {
    offset: i32,
}
pub(super) async fn start(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(p): Json<Start>,
) -> Result<Json<Value>, ApiError> {
    if !(0..=pingwaf_content::MAX_EXPANDED as i32).contains(&p.size) {
        return Err(bad("invalid upload size"));
    }
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    let (_, t) = trees(&tx, &w).await?;
    tree::check_mode(&t, &p.path, &p.mode)?;
    let retained: u64 = t
        .iter()
        .filter(|(path, _)| **path != p.path)
        .filter_map(|(_, e)| e.body.as_ref())
        .map(|b| b.len() as u64)
        .sum();
    if retained + p.size as u64 > pingwaf_content::MAX_EXPANDED {
        return Err(bad("workspace expanded size limit exceeded"));
    }
    let upload = Uuid::new_v4();
    // One in-flight file per draft. Starting again supersedes any incomplete upload.
    tx.execute_raw(sql(
        "DELETE FROM static_workspace_uploads WHERE workspace_id=$1",
        [id.into()],
    ))
    .await?;
    tx.execute_raw(sql("INSERT INTO static_workspace_uploads(id,workspace_id,path,mode,revision,size) VALUES($1,$2,$3,$4,$5,$6)",[upload.into(),id.into(),p.path.into(),p.mode.into(),w.revision.into(),p.size.into()])).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":upload,"offset":0})))
}
pub(super) async fn chunk(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, upload)): Path<(Uuid, Uuid)>,
    Query(q): Query<Offset>,
    h: HeaderMap,
    data: Bytes,
) -> Result<Json<Value>, ApiError> {
    if data.is_empty() || data.len() > CHUNK || q.offset < 0 {
        return Err(bad("invalid content chunk"));
    }
    let tx = s.db.begin().await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    let row=tx.query_one_raw(sql("SELECT received,size FROM static_workspace_uploads WHERE workspace_id=$1 AND id=$2 AND revision=$3",[id.into(),upload.into(),w.revision.into()])).await?.ok_or_else(||missing("upload not found"))?;
    let received: i32 = row.try_get("", "received")?;
    let size: i32 = row.try_get("", "size")?;
    let end = q
        .offset
        .checked_add(data.len() as i32)
        .ok_or_else(|| bad("invalid content offset"))?;
    if end < size && data.len() < 8192 {
        return Err(bad("non-final upload chunks must contain at least 8 KiB"));
    }
    let offset = if q.offset == received && end <= size {
        tx.execute_raw(sql(
            "INSERT INTO static_workspace_parts(upload_id,start_offset,bytes) VALUES($1,$2,$3)",
            [upload.into(), q.offset.into(), data.to_vec().into()],
        )).await?;
        tx.execute_raw(sql(
            "UPDATE static_workspace_uploads SET received=$2 WHERE id=$1",
            [upload.into(), end.into()],
        ))
        .await?;
        end
    } else {
        if end > received {
            return Err(conflict("unexpected chunk offset"));
        }
        let duplicate = tx.query_one_raw(sql(
            "SELECT 1 FROM static_workspace_parts WHERE upload_id=$1 AND start_offset=$2 AND bytes=$3",
            [upload.into(), q.offset.into(),data.to_vec().into()],
        )).await?;
        if duplicate.is_none() {
            return Err(conflict("chunk does not match the accepted contents"));
        }
        received
    };
    tx.commit().await?;
    Ok(Json(json!({"id":upload,"offset":offset})))
}
pub(super) async fn cancel(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, upload)): Path<(Uuid, Uuid)>,
    h: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let tx = s.db.begin().await?;
    locked(&tx, id, &u, revision(&h)?).await?;
    tx.execute_raw(sql(
        "DELETE FROM static_workspace_uploads WHERE workspace_id=$1 AND id=$2",
        [id.into(), upload.into()],
    ))
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn complete(
    State(s): State<AppState>,
    u: AuthUser,
    Path((id, upload)): Path<(Uuid, Uuid)>,
    h: HeaderMap,
) -> Result<Json<Workspace>, ApiError> {
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    let row=tx.query_one_raw(sql("SELECT path,mode,received,size FROM static_workspace_uploads WHERE workspace_id=$1 AND id=$2 AND revision=$3",[id.into(),upload.into(),w.revision.into()])).await?.ok_or_else(||missing("upload not found"))?;
    let size: i32 = row.try_get("", "size")?;
    if row.try_get::<i32>("", "received")? != size {
        return Err(conflict("upload is incomplete"));
    }
    let result=tx.query_one_raw(sql("SELECT COALESCE(string_agg(bytes,''::bytea ORDER BY start_offset),''::bytea) AS body FROM static_workspace_parts WHERE upload_id=$1",[upload.into()])).await?.unwrap();
    let body: Vec<u8> = result.try_get("", "body")?;
    if body.len() != size as usize {
        return Err(conflict("upload length changed"));
    }
    let (base, before) = trees(&tx, &w).await?;
    let mut after = before.clone();
    tree::put(
        &mut after,
        &row.try_get::<String>("", "path")?,
        &row.try_get::<String>("", "mode")?,
        body,
    )?;
    let saved = save(&tx, id, &base, &before, &after).await?;
    tx.commit().await?;
    Ok(Json(saved))
}
