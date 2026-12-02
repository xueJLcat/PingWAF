use super::super::static_operations as operations;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Side {
    Ours,
    Theirs,
}
#[derive(Deserialize)]
pub(super) struct Request {
    site_token: String,
    #[serde(default)]
    resolutions: BTreeMap<String, Side>,
}
struct Merge {
    old: Tree,
    local: Tree,
    remote: Tree,
    roots: BTreeSet<String>,
}
fn equal(a: Option<&Entry>, b: Option<&Entry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.body == b.body,
        _ => false,
    }
}
fn under(name: &str, root: &str) -> bool {
    name == root || name.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}
fn changed(old: &Tree, new: &Tree) -> BTreeSet<String> {
    old.keys()
        .chain(new.keys())
        .filter(|p| !equal(old.get(*p), new.get(*p)))
        .cloned()
        .collect()
}
fn merge(old: Tree, local: Tree, remote: Tree) -> Merge {
    let ours = changed(&old, &local);
    let theirs = changed(&old, &remote);
    let mut roots = BTreeSet::new();
    for p in ours {
        if equal(local.get(&p), remote.get(&p)) {
            continue;
        }
        let mut matched = false;
        for (at, _) in p.match_indices('/') {
            let parent = &p[..at];
            if theirs.contains(parent)
                && !equal(local.get(parent), remote.get(parent))
            {
                roots.insert(parent.to_string());
                matched = true;
                break;
            }
        }
        if !matched {
            let prefix = format!("{p}/");
            if theirs.contains(&p)
                || theirs
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|name| name.starts_with(&prefix))
            {
                roots.insert(p);
            }
        }
    }
    let all = roots.clone();
    roots.retain(|p| !p.match_indices('/').any(|(i, _)| all.contains(&p[..i])));
    Merge {
        old,
        local,
        remote,
        roots,
    }
}
struct Plan {
    token: String,
    handler: Option<Value>,
    merge: Option<Merge>,
}
async fn plan(
    tx: &DatabaseTransaction,
    u: &AuthUser,
    w: &Workspace,
) -> Result<Plan, ApiError> {
    let Some(id) = w.site_id else {
        return Ok(Plan {
            token: operations::scope_token(tx, u.id).await?,
            handler: None,
            merge: None,
        });
    };
    let token = operations::site_token(tx, id).await?;
    let current = load_site_read(tx, id, u).await?.site_handler;
    let old: Option<Value> = tx
        .query_one_raw(sql(
            "SELECT base_handler FROM static_workspaces WHERE id=$1",
            [w.id.into()],
        ))
        .await?
        .ok_or_else(|| missing("workspace not found"))?
        .try_get("", "base_handler")?;
    if current == old {
        return Ok(Plan {
            token,
            handler: current,
            merge: None,
        });
    }
    let digest = |v: &Option<Value>| {
        v.as_ref()
            .filter(|h| h["kind"] == "zip")
            .and_then(|h| h["digest"].as_str())
            .map(str::to_owned)
    };
    let current_digest=digest(&current).ok_or_else(||conflict("import the current registered directory to reconcile this site; the workspace is preserved"))?;
    let (base, local) = trees(tx, w).await?;
    let remote_bytes = archive(tx, id, &current_digest).await?;
    let old_bytes = if let Some(d) = digest(&old) {
        Some(archive(tx, id, &d).await?)
    } else if w.source == "directory" {
        None
    } else {
        return Err(conflict(
            "the original directory snapshot is unavailable; the workspace is preserved",
        ));
    };
    let data = tokio::task::spawn_blocking(move || {
        let remote = tree::decode(&remote_bytes)?;
        let old = if let Some(b) = old_bytes {
            tree::decode(&b)?
        } else {
            base
        };
        Ok::<_, ApiError>(merge(old, local, remote))
    })
    .await
    .map_err(ApiError::internal)??;
    Ok(Plan {
        token,
        handler: current,
        merge: Some(data),
    })
}
pub(super) async fn details(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let _permit = worker()?;
    let tx =
        s.db.begin_with_config(
            Some(sea_orm::IsolationLevel::RepeatableRead),
            Some(sea_orm::AccessMode::ReadOnly),
        )
        .await?;
    let w = owned(&tx, id, &u, false).await?;
    let p = plan(&tx, &u, &w).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"site_token":p.token,"conflicts":p.merge.map(|m|m.roots).unwrap_or_default()}),
    ))
}
pub(super) async fn apply(
    State(s): State<AppState>,
    u: AuthUser,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<Workspace>, ApiError> {
    let _permit = worker()?;
    let tx = s.db.begin().await?;
    publish::lock_target(&tx, &u, id).await?;
    let w = locked(&tx, id, &u, revision(&h)?).await?;
    let p = plan(&tx, &u, &w).await?;
    if p.token != req.site_token {
        return Err(conflict("site changed since conflict review"));
    }
    let choices = req.resolutions.keys().cloned().collect::<BTreeSet<_>>();
    let expected = p
        .merge
        .as_ref()
        .map(|m| m.roots.clone())
        .unwrap_or_default();
    if choices != expected {
        return Err(conflict("choose a resolution for every conflicting path"));
    }
    tx.execute_raw(sql("UPDATE static_workspaces SET base_token=$2,base_handler=$3 WHERE id=$1",[id.into(),p.token.into(),p.handler.clone().into()])).await?;
    let result = if let Some(m) = p.merge {
        let mut merged = Tree::new();
        for name in m
            .local
            .keys()
            .chain(m.remote.keys())
            .collect::<BTreeSet<_>>()
        {
            let choice = req
                .resolutions
                .iter()
                .find(|(root, _)| under(name, root))
                .map(|(_, s)| s);
            let local = match choice {
                Some(Side::Ours) => true,
                Some(Side::Theirs) => false,
                None => !equal(m.old.get(name), m.local.get(name)),
            };
            let selected = if local {
                m.local.get(name)
            } else {
                m.remote.get(name)
            };
            if let Some(entry) = selected {
                let mut entry = entry.clone();
                if equal(Some(&entry), m.remote.get(name)) {
                    entry.source = Some(name.clone());
                } else if entry
                    .source
                    .as_ref()
                    .is_some_and(|src| !m.remote.contains_key(src))
                {
                    entry.source = None;
                }
                merged.insert(name.clone(), entry);
            }
        }
        tree::bounds(&merged)?;
        tx.execute_raw(sql(
            "DELETE FROM static_workspace_entries WHERE workspace_id=$1",
            [id.into()],
        ))
        .await?;
        tx.execute_raw(sql("UPDATE static_workspaces SET source='zip',source_digest=$2,source_info=NULL,source_archive=NULL WHERE id=$1",
            [id.into(),p.handler.as_ref().and_then(|h|h["digest"].as_str()).ok_or_else(||bad("missing site digest"))?.into()])).await?;
        save(&tx, id, &m.remote, &m.remote, &merged).await?
    } else {
        touch(&tx, id).await?
    };
    tx.commit().await?;
    Ok(Json(result))
}
