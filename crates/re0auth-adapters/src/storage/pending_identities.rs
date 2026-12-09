//! Pending external identities awaiting first-login onboarding.

use async_trait::async_trait;
use re0auth_api::Unix;
use re0auth_api::ports::{PendingIdentity, PendingIdentityRepo, RepoError, RepoResult};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use super::{SqliteStore, db_error};

fn row_to_pending_identity(row: &SqliteRow) -> RepoResult<PendingIdentity> {
    Ok(PendingIdentity {
        ticket_hash: row.try_get("ticket_hash").map_err(db_error)?,
        provider: row.try_get("provider").map_err(db_error)?,
        issuer: row.try_get("issuer").map_err(db_error)?,
        subject: row.try_get("subject").map_err(db_error)?,
        display_name: row.try_get("display_name").map_err(db_error)?,
        return_to: row.try_get("return_to").map_err(db_error)?,
        created_at: row.try_get("created_at").map_err(db_error)?,
        expires_at: row.try_get("expires_at").map_err(db_error)?,
        consumed_at: row.try_get("consumed_at").map_err(db_error)?,
    })
}

#[async_trait]
impl PendingIdentityRepo for SqliteStore {
    async fn insert(&self, pending: &PendingIdentity) -> RepoResult<()> {
        sqlx::query(
            "INSERT INTO pending_identities \
             (ticket_hash, provider, issuer, subject, display_name, return_to, \
              created_at, expires_at, consumed_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(pending.ticket_hash.as_slice())
        .bind(&pending.provider)
        .bind(&pending.issuer)
        .bind(&pending.subject)
        .bind(&pending.display_name)
        .bind(&pending.return_to)
        .bind(pending.created_at)
        .bind(pending.expires_at)
        .bind(pending.consumed_at)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    async fn find_active(
        &self,
        ticket_hash: &[u8],
        now: Unix,
    ) -> RepoResult<Option<PendingIdentity>> {
        let row = sqlx::query(
            "SELECT ticket_hash, provider, issuer, subject, display_name, return_to, \
             created_at, expires_at, consumed_at \
             FROM pending_identities \
             WHERE ticket_hash = ? AND consumed_at IS NULL AND expires_at > ?",
        )
        .bind(ticket_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_pending_identity).transpose()
    }

    async fn consume(&self, ticket_hash: &[u8], now: Unix) -> RepoResult<PendingIdentity> {
        let row = sqlx::query(
            "UPDATE pending_identities SET consumed_at = ? \
             WHERE ticket_hash = ? AND consumed_at IS NULL AND expires_at > ? \
             RETURNING ticket_hash, provider, issuer, subject, display_name, return_to, \
              created_at, expires_at, consumed_at",
        )
        .bind(now)
        .bind(ticket_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        if let Some(row) = row {
            return row_to_pending_identity(&row);
        }

        let existing = sqlx::query(
            "SELECT consumed_at, expires_at FROM pending_identities WHERE ticket_hash = ?",
        )
        .bind(ticket_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        let Some(existing) = existing else {
            return Err(RepoError::NotFound);
        };
        let consumed_at: Option<i64> = existing.try_get("consumed_at").map_err(db_error)?;
        let expires_at: i64 = existing.try_get("expires_at").map_err(db_error)?;
        if consumed_at.is_some() {
            Err(RepoError::AlreadyConsumed)
        } else if expires_at <= now {
            Err(RepoError::Expired)
        } else {
            Err(RepoError::NotFound)
        }
    }

    async fn purge_expired(&self, before: Unix) -> RepoResult<u64> {
        let result = sqlx::query(
            "DELETE FROM pending_identities WHERE expires_at <= ? \
             OR (consumed_at IS NOT NULL AND consumed_at <= ?)",
        )
        .bind(before)
        .bind(before)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(result.rows_affected())
    }
}
