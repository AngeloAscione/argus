use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ArtifactRecord, ReconcileReport,
    SampleRecord, SampleSha256, StoreError,
};
use async_trait::async_trait;
use sqlx::postgres::{PgPoolOptions, PgRow};
use sqlx::{PgPool, Row};
use std::str::FromStr;
use time::OffsetDateTime;
use uuid::Uuid;

const SELECT_ANALYSIS: &str = "SELECT id, sample_sha256, status, profile, image_id, \
    network_mode, attempts, worker_id, lease_expires_at, cancel_requested_at, created_at, \
    started_at, finished_at, error_code, error_message FROM analyses";

/// PostgreSQL-backed repository and job queue.
#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    /// Connects to PostgreSQL and applies pending migrations.
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    /// Wraps an existing pool without running migrations.
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Returns the underlying connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Applies pending SQL migrations.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AnalysisRepository for PostgresStore {
    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(())
    }

    async fn create_analysis(
        &self,
        sample: &SampleRecord,
        analysis: &Analysis,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;

        sqlx::query(
            "INSERT INTO samples (sha256, size_bytes, original_filename, content_type, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(sample.sha256.as_str())
        .bind(sql_i64(sample.size_bytes, "sample size")?)
        .bind(sample.original_filename.as_str())
        .bind(sample.content_type.clone())
        .bind(sample.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        sqlx::query(
            "INSERT INTO analyses (id, sample_sha256, status, profile, image_id, network_mode, \
                attempts, worker_id, lease_expires_at, cancel_requested_at, created_at, \
                started_at, finished_at, error_code, error_message) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(*analysis.id.as_uuid())
        .bind(analysis.sample_sha256.as_str())
        .bind(analysis.status.as_str())
        .bind(analysis.profile.as_str())
        .bind(analysis.image_id.clone())
        .bind(analysis.network_mode.as_str())
        .bind(sql_i32_from_u32(analysis.attempts, "attempts")?)
        .bind(analysis.worker_id.clone())
        .bind(analysis.lease_expires_at)
        .bind(analysis.cancel_requested_at)
        .bind(analysis.created_at)
        .bind(analysis.started_at)
        .bind(analysis.finished_at)
        .bind(analysis.error_code.clone())
        .bind(analysis.error_message.clone())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_sample(&self, sha256: &SampleSha256) -> Result<Option<SampleRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT sha256, size_bytes, original_filename, content_type, created_at \
             FROM samples WHERE sha256 = $1",
        )
        .bind(sha256.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(row_to_sample).transpose()
    }

    async fn get_analysis(&self, id: AnalysisId) -> Result<Option<Analysis>, StoreError> {
        let sql = format!("{SELECT_ANALYSIS} WHERE id = $1");
        // `sql` is built exclusively from the static SELECT_ANALYSIS constant.
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(*id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(row_to_analysis).transpose()
    }

    async fn list_analyses(
        &self,
        limit: u32,
        cursor: Option<AnalysisId>,
        status: Option<AnalysisStatus>,
    ) -> Result<Vec<Analysis>, StoreError> {
        let limit = i64::from(limit.clamp(1, 500));
        let sql = format!(
            "{SELECT_ANALYSIS} \
             WHERE ($1::text IS NULL OR status = $1) \
               AND ($2::uuid IS NULL OR id < $2) \
             ORDER BY id DESC LIMIT $3"
        );
        // `sql` contains only the static SELECT_ANALYSIS constant and bind placeholders.
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(status.map(AnalysisStatus::as_str))
            .bind(cursor.map(|id| *id.as_uuid()))
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?;
        rows.iter().map(row_to_analysis).collect()
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        now: OffsetDateTime,
        lease: time::Duration,
    ) -> Result<Option<Analysis>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let sql = format!(
            "{SELECT_ANALYSIS} \
             WHERE status = 'queued' \
             ORDER BY created_at ASC, id ASC \
             FOR UPDATE SKIP LOCKED LIMIT 1"
        );
        // `sql` contains only the static SELECT_ANALYSIS constant.
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let Some(row) = row else {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(None);
        };

        let id: Uuid = row.try_get("id").map_err(map_sqlx)?;
        let expires_at = now
            .checked_add(lease)
            .ok_or_else(|| StoreError::InvalidData("lease expiration overflow".into()))?;

        sqlx::query(
            "UPDATE analyses \
             SET status = 'provisioning', worker_id = $2, lease_expires_at = $3, \
                 attempts = attempts + 1, started_at = COALESCE(started_at, $4) \
             WHERE id = $1",
        )
        .bind(id)
        .bind(worker_id)
        .bind(expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        tx.commit().await.map_err(map_sqlx)?;
        let analysis_id = AnalysisId::from_uuid(id);
        self.get_analysis(analysis_id)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("analysis {analysis_id}")))
            .map(Some)
    }

    async fn heartbeat(
        &self,
        id: AnalysisId,
        worker_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE analyses SET lease_expires_at = $3 \
             WHERE id = $1 AND worker_id = $2 \
               AND status NOT IN ('completed', 'failed', 'cancelled')",
        )
        .bind(*id.as_uuid())
        .bind(worker_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(result.rows_affected() > 0)
    }

    async fn transition_status(
        &self,
        id: AnalysisId,
        expected: AnalysisStatus,
        next: AnalysisStatus,
        now: OffsetDateTime,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE analyses SET \
                status = $3, \
                finished_at = CASE WHEN $3 IN ('completed', 'failed', 'cancelled') \
                                   THEN $4 ELSE finished_at END, \
                lease_expires_at = CASE WHEN $3 IN ('completed', 'failed', 'cancelled') \
                                        THEN NULL ELSE lease_expires_at END, \
                error_code = COALESCE($5, error_code), \
                error_message = COALESCE($6, error_message) \
             WHERE id = $1 AND status = $2",
        )
        .bind(*id.as_uuid())
        .bind(expected.as_str())
        .bind(next.as_str())
        .bind(now)
        .bind(error_code.map(str::to_owned))
        .bind(error_message.map(str::to_owned))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_image_id(&self, id: AnalysisId, image_id: &str) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE analyses SET image_id = $2 WHERE id = $1")
            .bind(*id.as_uuid())
            .bind(image_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(result.rows_affected() > 0)
    }

    async fn request_cancel(
        &self,
        id: AnalysisId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE analyses \
             SET cancel_requested_at = COALESCE(cancel_requested_at, $2) \
             WHERE id = $1 AND status NOT IN ('completed', 'failed', 'cancelled')",
        )
        .bind(*id.as_uuid())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(result.rows_affected() > 0)
    }

    async fn reconcile_expired(&self, now: OffsetDateTime) -> Result<ReconcileReport, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;

        let requeued = sqlx::query(
            "UPDATE analyses \
             SET status = 'queued', worker_id = NULL, lease_expires_at = NULL \
             WHERE lease_expires_at < $1 \
               AND status IN ('provisioning', 'booting', 'transferring')",
        )
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();

        let failed = sqlx::query(
            "UPDATE analyses \
             SET status = 'failed', worker_id = NULL, lease_expires_at = NULL, \
                 finished_at = $1, error_code = 'worker_lost', \
                 error_message = 'worker lease expired' \
             WHERE lease_expires_at < $1 \
               AND status IN ('running', 'collecting', 'analyzing', 'reporting', 'cancelling')",
        )
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();

        tx.commit().await.map_err(map_sqlx)?;
        Ok(ReconcileReport { requeued, failed })
    }

    async fn insert_artifact(&self, artifact: &ArtifactRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO artifacts (analysis_id, kind, sha256, size_bytes, content_type, \
                truncated, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (analysis_id, kind) DO NOTHING",
        )
        .bind(*artifact.analysis_id.as_uuid())
        .bind(artifact.kind.as_str())
        .bind(artifact.sha256.as_str())
        .bind(sql_i64(artifact.size_bytes, "artifact size")?)
        .bind(artifact.content_type.clone())
        .bind(artifact.truncated)
        .bind(artifact.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn list_artifacts(
        &self,
        analysis_id: AnalysisId,
    ) -> Result<Vec<ArtifactRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT analysis_id, kind, sha256, size_bytes, content_type, truncated, created_at \
             FROM artifacts WHERE analysis_id = $1 ORDER BY kind ASC",
        )
        .bind(*analysis_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(row_to_artifact).collect()
    }
}

fn row_to_sample(row: &PgRow) -> Result<SampleRecord, StoreError> {
    let sha_raw: String = row.try_get("sha256").map_err(map_sqlx)?;
    let sha256 = SampleSha256::parse(&sha_raw).map_err(map_domain)?;
    let size_raw: i64 = row.try_get("size_bytes").map_err(map_sqlx)?;
    let size_bytes = u64::try_from(size_raw)
        .map_err(|_| StoreError::InvalidData(format!("negative sample size: {size_raw}")))?;
    Ok(SampleRecord {
        sha256,
        size_bytes,
        original_filename: row.try_get("original_filename").map_err(map_sqlx)?,
        content_type: row.try_get("content_type").map_err(map_sqlx)?,
        created_at: row.try_get("created_at").map_err(map_sqlx)?,
    })
}

fn row_to_analysis(row: &PgRow) -> Result<Analysis, StoreError> {
    let id_raw: Uuid = row.try_get("id").map_err(map_sqlx)?;
    let sample_raw: String = row.try_get("sample_sha256").map_err(map_sqlx)?;
    let status_raw: String = row.try_get("status").map_err(map_sqlx)?;
    let attempts_raw: i32 = row.try_get("attempts").map_err(map_sqlx)?;

    Ok(Analysis {
        id: AnalysisId::from_uuid(id_raw),
        sample_sha256: SampleSha256::parse(&sample_raw).map_err(map_domain)?,
        status: AnalysisStatus::from_str(&status_raw).map_err(map_domain)?,
        profile: row.try_get("profile").map_err(map_sqlx)?,
        image_id: row.try_get("image_id").map_err(map_sqlx)?,
        network_mode: row.try_get("network_mode").map_err(map_sqlx)?,
        attempts: u32::try_from(attempts_raw)
            .map_err(|_| StoreError::InvalidData(format!("negative attempts: {attempts_raw}")))?,
        worker_id: row.try_get("worker_id").map_err(map_sqlx)?,
        lease_expires_at: row.try_get("lease_expires_at").map_err(map_sqlx)?,
        cancel_requested_at: row.try_get("cancel_requested_at").map_err(map_sqlx)?,
        created_at: row.try_get("created_at").map_err(map_sqlx)?,
        started_at: row.try_get("started_at").map_err(map_sqlx)?,
        finished_at: row.try_get("finished_at").map_err(map_sqlx)?,
        error_code: row.try_get("error_code").map_err(map_sqlx)?,
        error_message: row.try_get("error_message").map_err(map_sqlx)?,
    })
}

fn row_to_artifact(row: &PgRow) -> Result<ArtifactRecord, StoreError> {
    let analysis_raw: Uuid = row.try_get("analysis_id").map_err(map_sqlx)?;
    let sha_raw: String = row.try_get("sha256").map_err(map_sqlx)?;
    let size_raw: i64 = row.try_get("size_bytes").map_err(map_sqlx)?;
    let size_bytes = u64::try_from(size_raw)
        .map_err(|_| StoreError::InvalidData(format!("negative artifact size: {size_raw}")))?;
    Ok(ArtifactRecord {
        analysis_id: AnalysisId::from_uuid(analysis_raw),
        kind: row.try_get("kind").map_err(map_sqlx)?,
        sha256: SampleSha256::parse(&sha_raw).map_err(map_domain)?,
        size_bytes,
        content_type: row.try_get("content_type").map_err(map_sqlx)?,
        truncated: row.try_get("truncated").map_err(map_sqlx)?,
        created_at: row.try_get("created_at").map_err(map_sqlx)?,
    })
}

fn map_sqlx(error: sqlx::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}

fn map_domain(error: impl std::fmt::Display) -> StoreError {
    StoreError::InvalidData(error.to_string())
}

fn sql_i64(value: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::InvalidData(format!("{field} overflows i64")))
}

fn sql_i32_from_u32(value: u32, field: &str) -> Result<i32, StoreError> {
    i32::try_from(value).map_err(|_| StoreError::InvalidData(format!("{field} overflows i32")))
}
