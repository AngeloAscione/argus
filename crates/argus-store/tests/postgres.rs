use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ApiKeyRecord, ArtifactRecord,
    AuditLogRecord, ImageRecord, SampleRecord, SampleSha256,
};
use argus_store::PostgresStore;
use postgresql_embedded::PostgreSQL;
use sqlx::postgres::PgPoolOptions;
use time::{Duration, OffsetDateTime};

static TEST_SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

enum TestDatabase {
    External(String),
    Embedded {
        postgres: Box<PostgreSQL>,
        url: String,
    },
}

impl TestDatabase {
    async fn start() -> Option<Self> {
        if let Ok(url) = std::env::var("ARGUS_TEST_DATABASE_URL")
            && !url.trim().is_empty()
        {
            return Some(Self::External(url));
        }

        if std::env::var("ARGUS_TEST_EMBEDDED").ok().as_deref() != Some("1") {
            eprintln!(
                "skipping PostgreSQL integration test: set ARGUS_TEST_DATABASE_URL (Docker Compose) or ARGUS_TEST_EMBEDDED=1"
            );
            return None;
        }

        let mut postgres = PostgreSQL::default();
        postgres.setup().await.expect("setup embedded postgres");
        postgres.start().await.expect("start embedded postgres");
        postgres
            .create_database("argus_test")
            .await
            .expect("create database");
        let url = postgres.settings().url("argus_test");
        Some(Self::Embedded {
            postgres: Box::new(postgres),
            url,
        })
    }

    fn url(&self) -> &str {
        match self {
            Self::External(url) | Self::Embedded { url, .. } => url,
        }
    }

    async fn reset(&self) {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(self.url())
            .await
            .expect("connect test database for reset");
        sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
            .execute(&pool)
            .await
            .expect("drop test schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create test schema");
        pool.close().await;
    }

    async fn stop(self) {
        if let Self::Embedded { postgres, .. } = self {
            postgres.stop().await.expect("stop embedded postgres");
        }
    }
}

fn sha(ch: char) -> SampleSha256 {
    SampleSha256::parse(&ch.to_string().repeat(64)).expect("valid digest")
}

fn sample(ch: char, created_at: OffsetDateTime) -> SampleRecord {
    SampleRecord {
        sha256: sha(ch),
        size_bytes: 4,
        original_filename: "sample.exe".into(),
        content_type: Some("application/octet-stream".into()),
        created_at,
    }
}

fn analysis(
    sample_sha256: SampleSha256,
    status: AnalysisStatus,
    created_at: OffsetDateTime,
    lease_expires_at: Option<OffsetDateTime>,
) -> Analysis {
    Analysis {
        id: AnalysisId::generate(),
        sample_sha256,
        status,
        profile: "windows-10-default".into(),
        image_id: None,
        network_mode: "isolated".into(),
        attempts: 0,
        worker_id: None,
        lease_expires_at,
        cancel_requested_at: None,
        created_at,
        started_at: None,
        finished_at: None,
        error_code: None,
        error_message: None,
    }
}

#[tokio::test]
async fn postgres_repository_queue_and_reconcile_roundtrip() {
    let _serial = TEST_SERIAL.lock().await;
    let Some(database) = TestDatabase::start().await else {
        return;
    };
    database.reset().await;

    let store = PostgresStore::connect(database.url())
        .await
        .expect("connect");
    store.ping().await.expect("ping");

    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
    let sample_a = sample('a', now);
    let analysis_a = analysis(sample_a.sha256.clone(), AnalysisStatus::Queued, now, None);
    store
        .create_analysis(&sample_a, &analysis_a)
        .await
        .expect("create first analysis");

    let stored_sample = store
        .get_sample(&sample_a.sha256)
        .await
        .expect("get sample")
        .expect("sample exists");
    assert_eq!(stored_sample.size_bytes, 4);
    assert_eq!(stored_sample.original_filename, "sample.exe");

    let analysis_b = analysis(
        sample_a.sha256.clone(),
        AnalysisStatus::Queued,
        now + Duration::seconds(1),
        None,
    );
    store
        .create_analysis(&sample_a, &analysis_b)
        .await
        .expect("create second analysis");

    let all = store
        .list_analyses(10, None, None)
        .await
        .expect("list analyses");
    assert_eq!(all.len(), 2);
    let queued = store
        .list_analyses(10, None, Some(AnalysisStatus::Queued))
        .await
        .expect("list queued");
    assert_eq!(queued.len(), 2);
    let cursor = all[0].id;
    let after_cursor = store
        .list_analyses(10, Some(cursor), None)
        .await
        .expect("list after cursor");
    assert_eq!(after_cursor.len(), 1);
    assert_eq!(after_cursor[0].id, all[1].id);

    let claimed_a = store
        .claim_next("worker-1", now, Duration::seconds(30))
        .await
        .expect("claim first")
        .expect("first job");
    assert_eq!(claimed_a.id, analysis_a.id);
    assert_eq!(claimed_a.status, AnalysisStatus::Provisioning);
    assert_eq!(claimed_a.worker_id.as_deref(), Some("worker-1"));
    assert_eq!(claimed_a.attempts, 1);
    assert_eq!(claimed_a.started_at, Some(now));
    assert_eq!(
        claimed_a.lease_expires_at,
        Some(now + Duration::seconds(30))
    );
    assert!(
        store
            .set_image_id(claimed_a.id, "linux-debian-test-image")
            .await
            .expect("set image id")
    );
    assert_eq!(
        store
            .get_analysis(analysis_a.id)
            .await
            .expect("get")
            .expect("exists")
            .image_id
            .as_deref(),
        Some("linux-debian-test-image")
    );

    let claimed_b = store
        .claim_next("worker-2", now, Duration::seconds(30))
        .await
        .expect("claim second")
        .expect("second job");
    assert_eq!(claimed_b.id, analysis_b.id);
    assert!(
        store
            .claim_next("worker-3", now, Duration::seconds(30))
            .await
            .expect("claim empty")
            .is_none()
    );

    let renewed = now + Duration::seconds(90);
    assert!(
        store
            .heartbeat(analysis_a.id, "worker-1", renewed)
            .await
            .expect("heartbeat")
    );
    assert!(
        !store
            .heartbeat(analysis_a.id, "worker-2", renewed)
            .await
            .expect("wrong worker heartbeat")
    );
    assert_eq!(
        store
            .get_analysis(analysis_a.id)
            .await
            .expect("get")
            .expect("exists")
            .lease_expires_at,
        Some(renewed)
    );

    let mut previous = AnalysisStatus::Provisioning;
    for next in [
        AnalysisStatus::Booting,
        AnalysisStatus::Transferring,
        AnalysisStatus::Running,
        AnalysisStatus::Collecting,
        AnalysisStatus::Analyzing,
        AnalysisStatus::Reporting,
        AnalysisStatus::Completed,
    ] {
        assert!(
            store
                .transition_status(analysis_a.id, previous, next, now, None, None)
                .await
                .expect("transition")
        );
        previous = next;
    }
    assert!(
        !store
            .transition_status(
                analysis_a.id,
                AnalysisStatus::Provisioning,
                AnalysisStatus::Booting,
                now,
                None,
                None,
            )
            .await
            .expect("stale transition")
    );
    let completed = store
        .get_analysis(analysis_a.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(completed.status, AnalysisStatus::Completed);
    assert_eq!(completed.finished_at, Some(now));
    assert!(completed.lease_expires_at.is_none());
    assert!(
        !store
            .request_cancel(analysis_a.id, now)
            .await
            .expect("cancel terminal")
    );

    assert!(
        store
            .request_cancel(analysis_b.id, now)
            .await
            .expect("request cancel")
    );
    let cancelled = store
        .get_analysis(analysis_b.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(cancelled.cancel_requested_at, Some(now));

    let expired = now - Duration::seconds(60);
    let requeue = analysis(
        sample_a.sha256.clone(),
        AnalysisStatus::Transferring,
        now,
        Some(expired),
    );
    let lost = analysis(
        sample_a.sha256.clone(),
        AnalysisStatus::Running,
        now,
        Some(expired),
    );
    let alive = analysis(
        sample_a.sha256.clone(),
        AnalysisStatus::Running,
        now,
        Some(now + Duration::seconds(300)),
    );
    // Reuse the same sample; each analysis has a unique id.
    store
        .create_analysis(&sample_a, &requeue)
        .await
        .expect("create requeue");
    store
        .create_analysis(&sample_a, &lost)
        .await
        .expect("create lost");
    store
        .create_analysis(&sample_a, &alive)
        .await
        .expect("create alive");

    let report = store.reconcile_expired(now).await.expect("reconcile");
    assert_eq!(report.requeued, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(
        store
            .get_analysis(requeue.id)
            .await
            .expect("get")
            .expect("exists")
            .status,
        AnalysisStatus::Queued
    );
    let failed = store
        .get_analysis(lost.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(failed.status, AnalysisStatus::Failed);
    assert_eq!(failed.error_code.as_deref(), Some("worker_lost"));
    assert_eq!(
        store
            .get_analysis(alive.id)
            .await
            .expect("get")
            .expect("exists")
            .status,
        AnalysisStatus::Running
    );

    let artifact = ArtifactRecord {
        analysis_id: analysis_a.id,
        kind: "events".into(),
        sha256: sha('b'),
        size_bytes: 128,
        content_type: Some("application/x-ndjson".into()),
        truncated: false,
        created_at: now,
    };
    store
        .insert_artifact(&artifact)
        .await
        .expect("insert artifact");
    store
        .insert_artifact(&artifact)
        .await
        .expect("idempotent artifact insert");
    let artifacts = store
        .list_artifacts(analysis_a.id)
        .await
        .expect("list artifacts");
    assert_eq!(artifacts, vec![artifact]);

    database.stop().await;
}

#[tokio::test]
async fn postgres_m7_keys_images_audit_queue_and_retention_roundtrip() {
    let _serial = TEST_SERIAL.lock().await;
    let Some(database) = TestDatabase::start().await else {
        return;
    };
    database.reset().await;
    let store = PostgresStore::connect(database.url())
        .await
        .expect("connect");
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");

    let queued_sample = sample('a', now);
    let queued = analysis(
        queued_sample.sha256.clone(),
        AnalysisStatus::Queued,
        now,
        None,
    );
    store
        .create_analysis(&queued_sample, &queued)
        .await
        .expect("create queued");
    assert_eq!(store.queue_depth().await.expect("queue depth"), 1);

    let key = ApiKeyRecord {
        id: "key-1".into(),
        name: "automation".into(),
        key_prefix: "argus_abcdef".into(),
        key_hash: "d".repeat(64),
        scopes: vec!["submit".into(), "read".into()],
        created_at: now,
        expires_at: Some(now + Duration::days(30)),
        revoked_at: None,
    };
    store.insert_api_key(&key).await.expect("insert key");
    let found = store
        .get_api_key_by_hash(&"d".repeat(64))
        .await
        .expect("get key")
        .expect("key exists");
    assert_eq!(found.id, "key-1");
    assert_eq!(store.list_api_keys().await.expect("list keys").len(), 1);
    assert!(store.revoke_api_key("key-1", now).await.expect("revoke"));
    assert!(
        !store
            .revoke_api_key("key-1", now)
            .await
            .expect("revoke again")
    );
    let revoked = store
        .get_api_key_by_hash(&"d".repeat(64))
        .await
        .expect("get revoked")
        .expect("exists");
    assert!(revoked.revoked_at.is_some());

    let image = ImageRecord {
        profile: "linux-debian-minimal".into(),
        image_id: "img-1".into(),
        sha256: sha('e'),
        created_at: now,
    };
    store.insert_image(&image).await.expect("image");
    assert_eq!(store.list_images().await.expect("images"), vec![image]);

    store
        .insert_audit_log(&AuditLogRecord {
            actor: Some("key-1".into()),
            action: "submit".into(),
            resource: Some(format!("analysis:{}", queued.id)),
            request_id: Some("req-1".into()),
            created_at: now,
        })
        .await
        .expect("audit");
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(store.pool())
        .await
        .expect("audit count");
    assert_eq!(audit_count, 1);

    let old = now - Duration::days(60);
    let old_sample = sample('b', old);
    let mut old_analysis = analysis(
        old_sample.sha256.clone(),
        AnalysisStatus::Completed,
        old,
        None,
    );
    old_analysis.finished_at = Some(old);
    store
        .create_analysis(&old_sample, &old_analysis)
        .await
        .expect("create old");
    for (kind, ch) in [("pcap", 'c'), ("report", 'd'), ("stix", 'f')] {
        store
            .insert_artifact(&ArtifactRecord {
                analysis_id: old_analysis.id,
                kind: kind.into(),
                sha256: sha(ch),
                size_bytes: 4,
                content_type: None,
                truncated: false,
                created_at: old,
            })
            .await
            .expect("insert old artifact");
    }

    let protected = vec!["report".to_string(), "stix".to_string()];
    let preview = store
        .retention_cleanup(
            now - Duration::days(30),
            now - Duration::days(90),
            &protected,
            50,
            true,
        )
        .await
        .expect("preview");
    assert_eq!(preview.artifacts_deleted, 1);
    assert_eq!(preview.analyses_deleted, 0);
    assert!(preview.blob_candidates.contains(&sha('c')));
    assert_eq!(
        store
            .list_artifacts(old_analysis.id)
            .await
            .expect("list")
            .len(),
        3
    );

    let applied = store
        .retention_cleanup(
            now - Duration::days(30),
            now - Duration::days(90),
            &protected,
            50,
            false,
        )
        .await
        .expect("apply");
    assert_eq!(applied.artifacts_deleted, 1);
    assert_eq!(applied.blob_candidates, vec![sha('c')]);
    assert!(
        store
            .list_artifacts(old_analysis.id)
            .await
            .expect("list")
            .iter()
            .all(|artifact| artifact.kind != "pcap")
    );
    assert!(!store.is_blob_referenced(&sha('c')).await.expect("ref"));
    assert!(
        store
            .is_blob_referenced(&sha('d'))
            .await
            .expect("report ref")
    );

    let pruned = store
        .retention_cleanup(
            now - Duration::days(1),
            now - Duration::days(1),
            &protected,
            50,
            false,
        )
        .await
        .expect("analyze retention");
    assert_eq!(pruned.analyses_deleted, 1);
    assert_eq!(pruned.samples_deleted, 1);
    assert!(
        store
            .get_analysis(old_analysis.id)
            .await
            .expect("get")
            .is_none()
    );
    assert!(
        store
            .get_analysis(queued.id)
            .await
            .expect("queued")
            .is_some()
    );
    database.stop().await;
}
