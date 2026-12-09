//! Asynchronous upstream credential revocation outbox (F-6).

use async_trait::async_trait;
use re0auth_api::ports::{
    PendingUpstreamRevocation, RepoError, RepoResult, UpstreamRevocationOutboxRepo,
};
use re0auth_api::secret::SealedSecret;
use re0auth_api::{BindingId, Unix};
use sqlx::Row;

use super::{SqliteStore, db_error, parse_uuid};

pub(super) async fn insert_outbox<'e, E>(
    executor: E,
    item: &PendingUpstreamRevocation,
) -> RepoResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO pending_upstream_revocations \
         (id, binding_id, upstream_id, key_version, dek_nonce, wrapped_dek, nonce, ciphertext, \
          attempts, next_retry_at, last_error, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&item.id)
    .bind(item.binding_id.0.to_string())
    .bind(&item.upstream_id)
    .bind(i64::from(item.sealed.key_version()))
    .bind(item.sealed.dek_nonce())
    .bind(item.sealed.wrapped_dek())
    .bind(item.sealed.nonce())
    .bind(item.sealed.ciphertext())
    .bind(i64::from(item.attempts))
    .bind(item.next_retry_at)
    .bind(item.last_error.as_deref())
    .bind(item.created_at)
    .bind(item.updated_at)
    .execute(executor)
    .await
    .map_err(db_error)?;
    Ok(())
}

#[async_trait]
impl UpstreamRevocationOutboxRepo for SqliteStore {
    async fn enqueue(&self, item: &PendingUpstreamRevocation) -> RepoResult<()> {
        insert_outbox(&self.pool, item).await
    }

    async fn list_due(&self, now: Unix, limit: u32) -> RepoResult<Vec<PendingUpstreamRevocation>> {
        let rows = sqlx::query(
            "SELECT id, binding_id, upstream_id, key_version, dek_nonce, wrapped_dek, nonce, \
             ciphertext, attempts, next_retry_at, last_error, created_at, updated_at \
             FROM pending_upstream_revocations \
             WHERE next_retry_at <= ? \
             ORDER BY next_retry_at ASC, created_at ASC, id ASC \
             LIMIT ?",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let key_version: i64 = row.try_get("key_version").map_err(db_error)?;
            let key_version = u32::try_from(key_version)
                .map_err(|_| RepoError::Backend("invalid outbox key_version".into()))?;
            let attempts: i64 = row.try_get("attempts").map_err(db_error)?;
            let attempts = u32::try_from(attempts)
                .map_err(|_| RepoError::Backend("invalid outbox attempts".into()))?;
            let sealed = SealedSecret::new(
                key_version,
                row.try_get("dek_nonce").map_err(db_error)?,
                row.try_get("wrapped_dek").map_err(db_error)?,
                row.try_get("nonce").map_err(db_error)?,
                row.try_get("ciphertext").map_err(db_error)?,
            )
            .map_err(|error| RepoError::Backend(error.to_string()))?;
            out.push(PendingUpstreamRevocation {
                id: row.try_get("id").map_err(db_error)?,
                binding_id: BindingId(parse_uuid(
                    &row.try_get::<String, _>("binding_id").map_err(db_error)?,
                )?),
                upstream_id: row.try_get("upstream_id").map_err(db_error)?,
                sealed,
                attempts,
                next_retry_at: row.try_get("next_retry_at").map_err(db_error)?,
                last_error: row.try_get("last_error").map_err(db_error)?,
                created_at: row.try_get("created_at").map_err(db_error)?,
                updated_at: row.try_get("updated_at").map_err(db_error)?,
            });
        }
        Ok(out)
    }

    async fn mark_retry(
        &self,
        id: &str,
        attempts: u32,
        next_retry_at: Unix,
        last_error: &str,
        now: Unix,
    ) -> RepoResult<()> {
        let result = sqlx::query(
            "UPDATE pending_upstream_revocations \
             SET attempts = ?, next_retry_at = ?, last_error = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(i64::from(attempts))
        .bind(next_retry_at)
        .bind(last_error)
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(RepoError::NotFound);
        }
        Ok(())
    }

    async fn delete(&self, id: &str) -> RepoResult<()> {
        sqlx::query("DELETE FROM pending_upstream_revocations WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(())
    }
}
