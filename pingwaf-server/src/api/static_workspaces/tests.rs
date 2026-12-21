use super::*;
use sea_orm_migration::MigratorTrait;

fn headers(revision: i64) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("if-match", format!("\"{revision}\"").parse().unwrap());
    h
}
fn page(name: &str, data: &[u8]) -> (Query<FileQuery>, Bytes) {
    (
        Query(FileQuery {
            path: name.into(),
            mode: Some("create".into()),
            recursive: false,
        }),
        Bytes::copy_from_slice(data),
    )
}
#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database"]
async fn publication_is_atomic_private_and_idempotent_postgres() {
    let db = sea_orm::Database::connect(
        std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    let fresh=db.query_one_raw(sql("SELECT to_regclass('users') IS NULL AND to_regclass('seaql_migrations') IS NULL AS fresh",[])).await.unwrap().unwrap();
    assert!(fresh.try_get::<bool>("", "fresh").unwrap());
    crate::migration::Migrator::up(&db, None).await.unwrap();
    let s = AppState::new(
        db,
        Default::default(),
        crate::grpc::AgentRegistry::new(),
    );
    let admin = AuthUser::new(Uuid::new_v4(), "editor@example.test", "admin");
    let other = AuthUser::new(Uuid::new_v4(), "other@example.test", "admin");
    for user in [&admin, &other] {
        s.db.execute_raw(sql("INSERT INTO users(id,email,password_hash,role,must_change_password,created_at,updated_at) VALUES($1,$2,'unused','admin',false,now(),now())",[user.id.into(),user.email.clone().into()])).await.unwrap();
    }
    let new = Create {
        site: Some(
            json!({"domain":"workspace.example.test","name":"Workspace","ingress_port":8181,"ingress_protocol":"http","status":"paused"}),
        ),
        ..Default::default()
    };
    let Json(w) = create(State(s.clone()), admin.clone(), Json(new))
        .await
        .unwrap();
    assert!(matches!(
        owned(&s.db, w.id, &other, false).await,
        Err(ApiError::NotFound(_))
    ));
    let (q, b) = page("index.html", b"first");
    let Json(saved) = put_file(
        State(s.clone()),
        admin.clone(),
        Path(w.id),
        q,
        headers(w.revision),
        b,
    )
    .await
    .unwrap();
    for condition in [HeaderMap::new(), headers(saved.revision), headers(w.revision)] {
        let result = file(
            State(s.clone()),
            admin.clone(),
            Path(w.id),
            page("index.html", b"").0,
            condition.clone(),
        ).await;
        if condition == headers(w.revision) {
            assert!(matches!(result, Err(ApiError::PreconditionFailed(_))));
        } else {
            let bytes = axum::body::to_bytes(result.unwrap().into_body(), 64).await.unwrap();
            assert_eq!(&bytes[..], b"first");
        }
    }
    let (q, b) = page("stale.txt", b"stale");
    assert!(matches!(
        put_file(
            State(s.clone()),
            admin.clone(),
            Path(w.id),
            q,
            headers(w.revision),
            b
        )
        .await,
        Err(ApiError::PreconditionFailed(_))
    ));
    let earlier = publish::preview(
        State(s.clone()),
        admin.clone(),
        Path(w.id),
        headers(saved.revision),
    )
    .await
    .unwrap()
    .0;
    let ticket = earlier["url"]
        .as_str()
        .unwrap()
        .split('/')
        .nth(5)
        .unwrap()
        .to_owned();
    let active = publish::asset(
        State(s.clone()),
        Path((w.id, ticket.clone(), "index.html".into())),
    )
    .await
    .unwrap();
    assert_eq!(active.status(), StatusCode::OK);
    s.db.execute_raw(sql(
        "UPDATE users SET disabled=true WHERE id=$1",
        [admin.id.into()],
    ))
    .await
    .unwrap();
    assert!(matches!(
        publish::asset(
            State(s.clone()),
            Path((w.id, ticket.clone(), "index.html".into()))
        )
        .await,
        Err(ApiError::NotFound(_))
    ));
    s.db.execute_raw(sql(
        "UPDATE users SET disabled=false WHERE id=$1",
        [admin.id.into()],
    ))
    .await
    .unwrap();
    let start = serde_json::from_value(
        json!({"path":"asset.bin","mode":"create","size":CHUNK+70000}),
    )
    .unwrap();
    let upload = uploads::start(
        State(s.clone()),
        admin.clone(),
        Path(w.id),
        headers(saved.revision),
        Json(start),
    )
    .await
    .unwrap()
    .0;
    let up = Uuid::parse_str(upload["id"].as_str().unwrap()).unwrap();
    let chunk = |offset, bytes| {
        uploads::chunk(
            State(s.clone()),
            admin.clone(),
            Path((w.id, up)),
            Query(serde_json::from_value(json!({"offset":offset})).unwrap()),
            headers(saved.revision),
            bytes,
        )
    };
    assert!(matches!(
        chunk(1, Bytes::from_static(b"!")).await,
        Err(ApiError::BadRequest(_)) | Err(ApiError::Conflict(_))
    ));
    let part = Bytes::from(vec![23u8; CHUNK]);
    assert_eq!(chunk(0, part.clone()).await.unwrap().0["offset"], CHUNK);
    assert_eq!(chunk(0, part).await.unwrap().0["offset"], CHUNK);
    assert_eq!(
        chunk(CHUNK, Bytes::from(vec![31u8; 70000]))
            .await
            .unwrap()
            .0["offset"],
        CHUNK + 70000
    );
    let saved = uploads::complete(
        State(s.clone()),
        admin.clone(),
        Path((w.id, up)),
        headers(saved.revision),
    )
    .await
    .unwrap()
    .0;
    assert!(matches!(
        publish::asset(
            State(s.clone()),
            Path((w.id, ticket, "index.html".into()))
        )
        .await,
        Err(ApiError::NotFound(_))
    ));
    let (_, _, files) = read_tree(&s, &admin, w.id).await.unwrap();
    let blob = files["asset.bin"].body.as_deref().unwrap();
    assert_eq!(blob.len(), CHUNK + 70000);
    assert_eq!(blob[CHUNK - 1], 23);
    assert_eq!(blob[CHUNK], 31);
    let preview = publish::preview(
        State(s.clone()),
        admin.clone(),
        Path(w.id),
        headers(saved.revision),
    )
    .await
    .unwrap()
    .0;
    let before=s.db.query_one_raw(sql("SELECT count(*) AS n FROM sites WHERE domain='workspace.example.test'",[])).await.unwrap().unwrap();
    assert_eq!(before.try_get::<i64>("", "n").unwrap(), 0);
    let request = Uuid::new_v4();
    let token = preview["site_token"].as_str().unwrap();
    let run = || {
        publish::commit(
            State(s.clone()),
            admin.clone(),
            Path(w.id),
            headers(saved.revision),
            Json(publish::Publish {
                site_token: token.into(),
                request_id: request,
            }),
        )
    };
    let (first, second) = tokio::join!(run(), run());
    let first = first.unwrap().0;
    assert_eq!(first, second.unwrap().0);
    assert!(matches!(
        publish::commit(
            State(s.clone()),
            admin.clone(),
            Path(w.id),
            headers(saved.revision + 1),
            Json(publish::Publish {
                site_token: token.into(),
                request_id: request
            })
        )
        .await,
        Err(ApiError::Conflict(_))
    ));
    let id = Uuid::parse_str(first["site_id"].as_str().unwrap()).unwrap();
    // A durable pending receipt can remain when a node misses a publication.
    let prior_operation =
        Uuid::parse_str(first["operation_id"].as_str().unwrap()).unwrap();
    s.db.execute_raw(sql("INSERT INTO static_operation_targets(operation_id,node_id,name,entries,state) VALUES($1,$2,'offline fixture','[]','pending')",[prior_operation.into(),Uuid::new_v4().into()])).await.unwrap();
    let open = |user: AuthUser| {
        create(
            State(s.clone()),
            user,
            Json(Create {
                site_id: Some(id),
                ..Default::default()
            }),
        )
    };
    let a = open(admin.clone()).await.unwrap().0;
    let b = open(other.clone()).await.unwrap().0;
    let replace = |work: &Workspace, user: AuthUser, data: &'static [u8]| {
        put_file(
            State(s.clone()),
            user,
            Path(work.id),
            Query(FileQuery {
                path: "index.html".into(),
                mode: Some("replace".into()),
                recursive: false,
            }),
            headers(work.revision),
            Bytes::from_static(data),
        )
    };
    let a = replace(&a, admin.clone(), b"a").await.unwrap().0;
    let b = replace(&b, other.clone(), b"b").await.unwrap().0;
    let prep_a = publish::preview(
        State(s.clone()),
        admin.clone(),
        Path(a.id),
        headers(a.revision),
    )
    .await
    .unwrap()
    .0;
    let prep_b = publish::preview(
        State(s.clone()),
        other.clone(),
        Path(b.id),
        headers(b.revision),
    )
    .await
    .unwrap()
    .0;
    let commit = |w: Workspace, u: AuthUser, p: Value| {
        publish::commit(
            State(s.clone()),
            u,
            Path(w.id),
            headers(w.revision),
            Json(publish::Publish {
                request_id: Uuid::new_v4(),
                site_token: p["site_token"].as_str().unwrap().into(),
            }),
        )
    };
    let (result_a, result_b) = tokio::join!(
        commit(a.clone(), admin.clone(), prep_a),
        commit(b.clone(), other.clone(), prep_b)
    );
    assert_ne!(result_a.is_ok(), result_b.is_ok());
    let (loser, owner, err) = if result_a.is_ok() {
        (b, other, result_b.unwrap_err())
    } else {
        (a, admin.clone(), result_a.unwrap_err())
    };
    assert_eq!(err.status(), StatusCode::CONFLICT);
    assert_eq!(
        owned(&s.db, loser.id, &owner, false)
            .await
            .unwrap()
            .revision,
        loser.revision
    );
    let report =
        s.db.query_one_raw(sql(
            "SELECT state FROM static_operation_targets WHERE operation_id=$1",
            [prior_operation.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.try_get::<String>("", "state").unwrap(), "superseded");
    let details =
        rebase::details(State(s.clone()), owner.clone(), Path(loser.id))
            .await
            .unwrap()
            .0;
    assert_eq!(details["conflicts"], json!(["index.html"]));
    let selected=serde_json::from_value(json!({"site_token":details["site_token"],"resolutions":{"index.html":"ours"}})).unwrap();
    let rebased = rebase::apply(
        State(s.clone()),
        owner.clone(),
        Path(loser.id),
        headers(loser.revision),
        Json(selected),
    )
    .await
    .unwrap()
    .0;
    assert!(rebased.revision > loser.revision);
    let Json(rebased_preview) = publish::preview(
        State(s.clone()),
        owner.clone(),
        Path(loser.id),
        headers(rebased.revision),
    )
    .await
    .unwrap();
    assert_eq!(rebased_preview["revision"], rebased.revision);
    // Historical ZIP rollback selects the original immutable archive.
    let old = create(
        State(s.clone()),
        admin.clone(),
        Json(Create {
            site_id: Some(id),
            source_digest: Some(first["digest"].as_str().unwrap().into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .0;
    let pre = publish::preview(
        State(s.clone()),
        admin.clone(),
        Path(old.id),
        headers(old.revision),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(pre["digest"], first["digest"]);
    let rolled = commit(old, admin.clone(), pre).await.unwrap().0;
    assert_eq!(rolled["digest"], first["digest"]);
    let viewer = AuthUser::new(admin.id, "viewer@example.test", "viewer");
    assert!(matches!(
        version_bytes(&s, &viewer, id, first["digest"].as_str().unwrap()).await,
        Err(ApiError::Forbidden(_))
    ));
    let count =
        s.db.query_one_raw(sql(
            "SELECT count(*) AS n FROM static_releases WHERE site_id=$1",
            [id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(count.try_get::<i64>("", "n").unwrap(), 2);
    let invalid_digest = "0".repeat(64);
    s.db.execute_raw(sql(
        "INSERT INTO static_releases(site_id,digest,archive) VALUES($1,$2,$3)",
        [
            id.into(),
            invalid_digest.clone().into(),
            b"damaged".to_vec().into(),
        ],
    ))
    .await
    .unwrap();
    assert!(matches!(
        version_bytes(&s, &admin, id, &invalid_digest).await,
        Err(ApiError::Conflict(_))
    ));
}
