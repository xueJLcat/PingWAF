use super::sql;
use pingwaf_proto::DirectoryImportChunk;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr,
    TransactionTrait,
};
use sha2::{Digest, Sha256};
use tonic::Status;
use uuid::Uuid;

const CHUNK: usize = 262144;
static VALIDATORS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(2);

fn storage(err: DbErr) -> Status {
    tracing::warn!(error=%err,"directory export storage failed");
    Status::internal("directory export unavailable")
}

async fn discard_chunks(
    tx: &DatabaseTransaction,
    id: Uuid,
) -> Result<(), DbErr> {
    tx.execute_raw(sql(
        "DELETE FROM static_directory_import_chunks WHERE job_id=$1",
        [id.into()],
    ))
    .await?;
    Ok(())
}

async fn completed(
    db: &impl ConnectionTrait,
    id: Uuid,
    agent: Uuid,
    session: Uuid,
) -> Result<(), Status> {
    let row=db.query_one_raw(sql("SELECT 1 FROM static_directory_imports i JOIN managed_config_generations g
        ON g.agent_id=i.agent_id AND g.session_id=i.session_id
        WHERE i.id=$1 AND i.agent_id=$2 AND i.session_id=$3 AND i.state='ready' AND i.expires_at>now()",
        [id.into(),agent.into(),session.into()])).await.map_err(storage)?;
    row.map(|_| ())
        .ok_or_else(|| Status::failed_precondition("directory import ended"))
}

pub(crate) async fn write_chunk(
    db: &DatabaseConnection,
    agent: Uuid,
    session: Uuid,
    chunk: DirectoryImportChunk,
) -> Result<(), Status> {
    let id = Uuid::parse_str(&chunk.job_id)
        .map_err(|_| Status::invalid_argument("invalid import id"))?;
    let tx = db.begin().await.map_err(storage)?;
    let row = tx.query_one_raw(sql("SELECT i.state,i.site_id,i.received,i.archive_size,i.tree_digest,i.source_kind
        FROM static_directory_imports i JOIN managed_config_generations g ON g.agent_id=i.agent_id AND g.session_id=i.session_id
        WHERE i.id=$1 AND i.agent_id=$2 AND i.session_id=$3 AND i.expires_at>now() FOR UPDATE OF i",
        [id.into(),agent.into(),session.into()])).await.map_err(storage)?
        .ok_or_else(||Status::permission_denied("directory import unavailable"))?;
    let state: String = row.try_get("", "state").map_err(storage)?;
    if matches!(state.as_str(), "cancelled" | "failed") {
        return Err(Status::failed_precondition("directory import ended"));
    }
    if !chunk.failure.is_empty() {
        if matches!(state.as_str(), "queued" | "reading") {
            let reason = if chunk.failure == "node_busy" {
                "node_busy"
            } else {
                "source_unavailable_or_changed"
            };
            tx.execute_raw(sql("UPDATE static_directory_imports SET state='failed',error=$2 WHERE id=$1", [id.into(), reason.into()])).await.map_err(storage)?;
            discard_chunks(&tx, id).await.map_err(storage)?;
        }
        return tx.commit().await.map_err(storage);
    }
    let size = chunk.total_size as usize;
    let offset = chunk.offset as usize;
    let site: Option<Uuid> = row.try_get("", "site_id").map_err(storage)?;
    let source: Option<String> =
        row.try_get("", "source_kind").map_err(storage)?;
    let declared: Option<i32> =
        row.try_get("", "archive_size").map_err(storage)?;
    let received: i32 = row.try_get("", "received").map_err(storage)?;
    if size == 0
        || size > pingwaf_content::MAX_MANAGED_ARCHIVE
        || offset >= size
        || offset % CHUNK != 0
        || chunk.data.len() != CHUNK.min(size - offset)
        || !matches!(
            chunk.source_kind.as_str(),
            "current_source" | "published_snapshot"
        )
        || (chunk.source_kind == "published_snapshot" && site.is_none())
        || declared.is_some_and(|v| v as usize != size)
        || source.is_some_and(|v| v != chunk.source_kind)
        || offset > received as usize
    {
        return Err(Status::invalid_argument("invalid directory chunk"));
    }
    if state == "ready" {
        let equal = tx.query_one_raw(sql("SELECT 1 FROM static_directory_imports WHERE id=$1 AND substring(archive FROM $2 FOR $3)=$4",
            [id.into(),((offset+1) as i32).into(),(chunk.data.len() as i32).into(),chunk.data.into()])).await.map_err(storage)?;
        return if equal.is_some() {
            Ok(())
        } else {
            Err(Status::already_exists(
                "chunk differs from completed upload",
            ))
        };
    }
    if offset < received as usize {
        let equal = tx.query_one_raw(sql("SELECT 1 FROM static_directory_import_chunks WHERE job_id=$1 AND at_offset=$2 AND data=$3",
            [id.into(),(offset as i32).into(),chunk.data.into()])).await.map_err(storage)?;
        if equal.is_none() {
            return Err(Status::already_exists("retried chunk differs"));
        }
        if state != "validating" || offset + CHUNK < size {
            return Ok(());
        }
    } else {
        let end = offset + chunk.data.len();
        tx.execute_raw(sql("INSERT INTO static_directory_import_chunks(job_id,at_offset,data) VALUES($1,$2,$3)",
            [id.into(),(offset as i32).into(),chunk.data.into()])).await.map_err(storage)?;
        tx.execute_raw(sql("UPDATE static_directory_imports SET received=$2,archive_size=$3,source_kind=$4,
            state=CASE WHEN $2=$3 THEN 'validating' ELSE 'reading' END,progressed_at=now() WHERE id=$1",
            [id.into(),(end as i32).into(),(size as i32).into(),chunk.source_kind.into()])).await.map_err(storage)?;
        if end < size {
            return tx.commit().await.map_err(storage);
        }
    }
    let expected: String = row.try_get("", "tree_digest").map_err(storage)?;
    tx.commit().await.map_err(storage)?;
    validate(db, id, agent, session, &expected).await
}

async fn validate(
    db: &DatabaseConnection,
    id: Uuid,
    agent: Uuid,
    session: Uuid,
    expected: &str,
) -> Result<(), Status> {
    let _capacity = VALIDATORS
        .acquire()
        .await
        .map_err(|_| Status::unavailable("validation unavailable"))?;
    let row = db
        .query_one_raw(sql(
            "SELECT string_agg(data,''::bytea ORDER BY at_offset) AS bytes
        FROM static_directory_import_chunks WHERE job_id=$1",
            [id.into()],
        ))
        .await
        .map_err(storage)?
        .ok_or_else(|| Status::failed_precondition("directory import ended"))?;
    let Some(bytes): Option<Vec<u8>> =
        row.try_get("", "bytes").map_err(storage)?
    else {
        return completed(db, id, agent, session).await;
    };
    let (bytes, tree, archive_digest) =
        tokio::task::spawn_blocking(move || {
            let tree =
                pingwaf_content::directory_import::verified_tree_digest(&bytes);
            let digest = hex::encode(Sha256::digest(&bytes));
            (bytes, tree, digest)
        })
        .await
        .map_err(|_| Status::internal("directory validator unavailable"))?;
    let valid = tree.is_ok_and(|hash| hash == expected);
    let tx = db.begin().await.map_err(storage)?;
    let row=tx.execute_raw(sql("UPDATE static_directory_imports i SET state=$2,error=$3,archive=$4,archive_digest=$5,
        progressed_at=now() WHERE id=$1 AND state='validating' AND expires_at>now()
        AND EXISTS(SELECT FROM managed_config_generations WHERE agent_id=$6 AND session_id=$7)",
        [id.into(),(if valid {"ready"}else{"failed"}).into(),(!valid).then_some("archive_validation_failed").into(),
         valid.then_some(bytes).into(),valid.then_some(archive_digest).into(),agent.into(),session.into()])).await.map_err(storage)?;
    if row.rows_affected() == 1 {
        discard_chunks(&tx, id).await.map_err(storage)?;
    } else {
        return completed(&tx, id, agent, session).await;
    }
    tx.commit().await.map_err(storage)?;
    if valid {
        Ok(())
    } else {
        Err(Status::invalid_argument("directory failed verification"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::static_directory_imports::{consume, view};
    use crate::auth::AuthUser;
    use sea_orm_migration::MigratorTrait;
    use std::io::{Cursor, Write};
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database"]
    async fn directory_import_retries_owner_and_session_postgres() {
        let db = sea_orm::Database::connect(
            std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        let fresh = db
            .query_one_raw(sql(
                "SELECT to_regclass('users') IS NULL AS fresh",
                [],
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(fresh.try_get::<bool>("", "fresh").unwrap());
        crate::migration::Migrator::up(&db, None).await.unwrap();
        let owner =
            AuthUser::new(Uuid::new_v4(), "import-test@example.test", "admin");
        let other =
            AuthUser::new(Uuid::new_v4(), "other@example.test", "admin");
        let agent = Uuid::new_v4();
        let session = Uuid::new_v4();
        db.execute_raw(sql("INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES($1,$2,'unused',now(),now())",
            [owner.id.into(),owner.email.clone().into()])).await.unwrap();
        db.execute_raw(sql("INSERT INTO agents(id,hostname,ip_address,registered_at) VALUES($1,'import-test','127.0.0.1',now())",
            [agent.into()])).await.unwrap();
        db.execute_raw(sql("INSERT INTO managed_config_generations(agent_id,session_id) VALUES($1,$2)",
            [agent.into(),session.into()])).await.unwrap();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                "index.html",
                SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        writer.write_all(&vec![b'z'; CHUNK + 10]).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let hash =
            pingwaf_content::directory_import::verified_tree_digest(&bytes)
                .unwrap();
        for digest in [hash.clone(), "0".repeat(64)] {
            let id = Uuid::new_v4();
            db.execute_raw(sql("INSERT INTO static_directory_imports(id,owner_id,agent_id,session_id,directory_id,tree_digest)
                VALUES($1,$2,$3,$4,'public',$5)",[id.into(),owner.id.into(),agent.into(),session.into(),digest.clone().into()])).await.unwrap();
            let chunk = |offset: usize| DirectoryImportChunk {
                job_id: id.to_string(),
                source_kind: "current_source".into(),
                total_size: bytes.len() as u32,
                offset: offset as u32,
                data: bytes[offset..(offset + CHUNK).min(bytes.len())].to_vec(),
                ..Default::default()
            };
            assert_eq!(
                write_chunk(&db, agent, Uuid::new_v4(), chunk(0))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                write_chunk(&db, agent, session, chunk(CHUNK))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
            write_chunk(&db, agent, session, chunk(0)).await.unwrap();
            write_chunk(&db, agent, session, chunk(0)).await.unwrap();
            let mut different = chunk(0);
            different.data[0] ^= 1;
            assert_eq!(
                write_chunk(&db, agent, session, different)
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::AlreadyExists
            );
            let completed =
                write_chunk(&db, agent, session, chunk(CHUNK)).await;
            let job = view(&db, id, owner.id).await.unwrap();
            assert!(view(&db, id, other.id).await.is_err());
            let chunks=db.query_one_raw(sql("SELECT count(*) AS n FROM static_directory_import_chunks WHERE job_id=$1",[id.into()])).await.unwrap().unwrap();
            assert_eq!(chunks.try_get::<i64>("", "n").unwrap(), 0);
            if digest != hash {
                assert!(completed.is_err());
                assert_eq!(job.state, "failed");
                continue;
            }
            completed.unwrap();
            assert_eq!(job.state, "ready");
            write_chunk(&db, agent, session, chunk(CHUNK))
                .await
                .unwrap();
            for (actor, confirmed) in [(&other, true), (&owner, false)] {
                let tx = db.begin().await.unwrap();
                assert!(
                    consume(&tx, actor, id, None, confirmed).await.is_err()
                );
                tx.rollback().await.unwrap();
            }
            let tx = db.begin().await.unwrap();
            let baseline = consume(&tx, &owner, id, None, true).await.unwrap();
            assert_eq!(baseline.archive, bytes);
            assert_eq!(baseline.digest, hex::encode(Sha256::digest(&bytes)));
            tx.commit().await.unwrap();
            assert!(view(&db, id, owner.id).await.is_err());
        }
    }
}
