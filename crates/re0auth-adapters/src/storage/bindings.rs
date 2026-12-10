use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use re0auth_api::audit::SecurityFact;
use re0auth_api::ports::{
    ANONYMIZED_UPSTREAM_USER_ID, Binding, BindingQuery, BindingRepo, BindingStatus,
    PendingUpstreamRevocation, RepoError, RepoResult,
};
use re0auth_api::secret::SealedSecret;
use re0auth_api::{BindingId, Unix, UserId};

use super::audit::record_fact;
use super::outbox::insert_outbox;
use super::{SqliteStore, db_error, parse_uuid, row_to_binding, status_to_str};

#[async_trait]
impl BindingRepo for SqliteStore {
    async fn upsert(&self, binding: &Binding, fact: &SecurityFact) -> RepoResult<()> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_error)?;
        let existing = sqlx::query(
            "SELECT id, created_at, is_default, account_label FROM bindings \
             WHERE user_id = ? AND upstream_id = ? \
               AND ((status != 'revoked' AND upstream_user_id = ?) OR id = ?) \
             LIMIT 1",
        )
        .bind(binding.user_id.0.to_string())
        .bind(&binding.upstream_id)
        .bind(&binding.upstream_user_id)
        .bind(binding.id.0.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;

        let existing_id = existing
            .as_ref()
            .map(|row| row.try_get::<String, _>("id").map_err(db_error))
            .transpose()?;
        let check_id = existing_id
            .clone()
            .unwrap_or_else(|| binding.id.0.to_string());
        let has_other_default = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM bindings \
             WHERE user_id = ? AND upstream_id = ? AND status != 'revoked' AND is_default = 1 AND id != ? \
             LIMIT 1",
        )
        .bind(binding.user_id.0.to_string())
        .bind(&binding.upstream_id)
        .bind(&check_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .is_some();

        if let Some(row) = existing {
            let stored_id = row.try_get::<String, _>("id").map_err(db_error)?;
            let prev_default: i64 = row.try_get("is_default").map_err(db_error)?;
            let is_default = binding.status != BindingStatus::Revoked
                && (prev_default != 0 || !has_other_default);
            sqlx::query(
                "UPDATE bindings SET upstream_user_id = ?, upstream_display_name = ?, \
                 account_label = ?, is_default = ?, status = ?, updated_at = ?, \
                 last_refreshed_at = ?, last_error_code = ?, revoked_at = NULL \
                 WHERE id = ?",
            )
            .bind(&binding.upstream_user_id)
            .bind(&binding.upstream_display_name)
            .bind(&binding.account_label)
            .bind(i64::from(is_default))
            .bind(status_to_str(binding.status))
            .bind(binding.updated_at)
            .bind(binding.last_refreshed_at)
            .bind(binding.last_error_code.as_deref())
            .bind(stored_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        } else {
            let is_default = binding.status != BindingStatus::Revoked && !has_other_default;
            sqlx::query(
                "INSERT INTO bindings \
                 (id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
                  account_label, is_default, status, created_at, updated_at, \
                  last_refreshed_at, last_error_code) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(binding.id.0.to_string())
            .bind(binding.user_id.0.to_string())
            .bind(&binding.upstream_id)
            .bind(&binding.upstream_user_id)
            .bind(&binding.upstream_display_name)
            .bind(&binding.account_label)
            .bind(i64::from(is_default))
            .bind(status_to_str(binding.status))
            .bind(binding.created_at)
            .bind(binding.updated_at)
            .bind(binding.last_refreshed_at)
            .bind(binding.last_error_code.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn upsert_with_credential(
        &self,
        binding: &Binding,
        sealed: &SealedSecret,
        fact: &SecurityFact,
        flow_revocation_generation: u64,
        now: Unix,
    ) -> RepoResult<Binding> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_error)?;

        let max_generation = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT MAX(binding_revocation_epochs.generation) \
             FROM bindings LEFT JOIN binding_revocation_epochs \
             ON binding_revocation_epochs.binding_id = bindings.id \
             WHERE bindings.user_id = ? AND bindings.upstream_id = ?",
        )
        .bind(binding.user_id.0.to_string())
        .bind(&binding.upstream_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?
        .unwrap_or(0);
        if max_generation < 0 || max_generation as u64 != flow_revocation_generation {
            return Err(RepoError::Conflict("binding revoked"));
        }

        let existing = sqlx::query(
            "SELECT id, created_at, account_label, is_default \
             FROM bindings \
             WHERE user_id = ? AND upstream_id = ? \
               AND ((status != 'revoked' AND upstream_user_id = ?) OR id = ?) \
             LIMIT 1",
        )
        .bind(binding.user_id.0.to_string())
        .bind(&binding.upstream_id)
        .bind(&binding.upstream_user_id)
        .bind(binding.id.0.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;

        let has_other_default = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM bindings \
             WHERE user_id = ? AND upstream_id = ? AND status != 'revoked' AND is_default = 1 AND id != ? \
             LIMIT 1",
        )
        .bind(binding.user_id.0.to_string())
        .bind(&binding.upstream_id)
        .bind(binding.id.0.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .is_some();

        let stored = match existing {
            Some(row) => {
                let stored_id = BindingId(parse_uuid(
                    &row.try_get::<String, _>("id").map_err(db_error)?,
                )?);
                if stored_id != binding.id {
                    return Err(RepoError::Conflict("binding id"));
                }
                let prev_label: String = row.try_get("account_label").map_err(db_error)?;
                let prev_default: i64 = row.try_get("is_default").map_err(db_error)?;
                let stored = Binding {
                    created_at: row.try_get("created_at").map_err(db_error)?,
                    account_label: if binding.account_label.is_empty() {
                        prev_label
                    } else {
                        binding.account_label.clone()
                    },
                    is_default: prev_default != 0 || !has_other_default,
                    ..binding.clone()
                };
                sqlx::query(
                    "UPDATE bindings SET upstream_user_id = ?, upstream_display_name = ?, \
                     account_label = ?, is_default = ?, status = ?, updated_at = ?, \
                     last_refreshed_at = ?, last_error_code = ?, revoked_at = NULL \
                     WHERE id = ?",
                )
                .bind(&stored.upstream_user_id)
                .bind(&stored.upstream_display_name)
                .bind(&stored.account_label)
                .bind(i64::from(stored.is_default))
                .bind(status_to_str(stored.status))
                .bind(stored.updated_at)
                .bind(stored.last_refreshed_at)
                .bind(stored.last_error_code.as_deref())
                .bind(stored.id.0.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
                stored
            }
            None => {
                let stored = Binding {
                    is_default: !has_other_default,
                    ..binding.clone()
                };
                sqlx::query(
                    "INSERT INTO bindings \
                     (id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
                      account_label, is_default, status, created_at, updated_at, \
                      last_refreshed_at, last_error_code) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(stored.id.0.to_string())
                .bind(stored.user_id.0.to_string())
                .bind(&stored.upstream_id)
                .bind(&stored.upstream_user_id)
                .bind(&stored.upstream_display_name)
                .bind(&stored.account_label)
                .bind(i64::from(stored.is_default))
                .bind(status_to_str(stored.status))
                .bind(stored.created_at)
                .bind(stored.updated_at)
                .bind(stored.last_refreshed_at)
                .bind(stored.last_error_code.as_deref())
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
                stored
            }
        };

        sqlx::query(
            "INSERT INTO sub_credentials \
             (binding_id, key_version, dek_nonce, wrapped_dek, nonce, ciphertext, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(binding_id) DO UPDATE SET \
             key_version = excluded.key_version, dek_nonce = excluded.dek_nonce, \
             wrapped_dek = excluded.wrapped_dek, nonce = excluded.nonce, \
             ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
        )
        .bind(stored.id.0.to_string())
        .bind(i64::from(sealed.key_version()))
        .bind(sealed.dek_nonce())
        .bind(sealed.wrapped_dek())
        .bind(sealed.nonce())
        .bind(sealed.ciphertext())
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

        let mut fact = fact.clone();
        fact.target = format!("binding:{}", stored.id.0);
        record_fact(&mut tx, &fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(stored)
    }

    async fn revocation_generation(&self, user: &UserId, upstream: &str) -> RepoResult<u64> {
        let generation = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT MAX(binding_revocation_epochs.generation) FROM bindings \
             LEFT JOIN binding_revocation_epochs \
             ON binding_revocation_epochs.binding_id = bindings.id \
             WHERE bindings.user_id = ? AND bindings.upstream_id = ?",
        )
        .bind(user.0.to_string())
        .bind(upstream)
        .fetch_one(&self.pool)
        .await
        .map_err(db_error)?
        .unwrap_or(0);
        u64::try_from(generation)
            .map_err(|_| RepoError::Backend("negative binding revocation generation".into()))
    }

    async fn find(&self, user: &UserId, upstream: &str) -> RepoResult<Option<Binding>> {
        let row = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code \
             FROM bindings \
             WHERE user_id = ? AND upstream_id = ? \
             ORDER BY (status != 'revoked') DESC, is_default DESC, created_at ASC, id ASC \
             LIMIT 1",
        )
        .bind(user.0.to_string())
        .bind(upstream)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_binding).transpose()
    }

    async fn find_by_upstream_user(
        &self,
        user: &UserId,
        upstream: &str,
        upstream_user_id: &str,
    ) -> RepoResult<Option<Binding>> {
        let row = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code \
             FROM bindings \
             WHERE user_id = ? AND upstream_id = ? AND upstream_user_id = ? AND status != 'revoked' \
             LIMIT 1",
        )
        .bind(user.0.to_string())
        .bind(upstream)
        .bind(upstream_user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_binding).transpose()
    }

    async fn get(&self, id: &BindingId) -> RepoResult<Option<Binding>> {
        let row = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code \
             FROM bindings WHERE id = ?",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_binding).transpose()
    }

    async fn list_by_user(&self, user: &UserId) -> RepoResult<Vec<Binding>> {
        let rows = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code \
             FROM bindings \
             WHERE user_id = ? \
             ORDER BY upstream_id ASC, is_default DESC, created_at ASC, id ASC",
        )
        .bind(user.0.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        rows.iter().map(row_to_binding).collect()
    }

    async fn update_meta(
        &self,
        user: &UserId,
        id: &BindingId,
        account_label: Option<&str>,
        set_default: bool,
        now: Unix,
    ) -> RepoResult<Binding> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_error)?;
        let row = sqlx::query(
            "SELECT upstream_id, account_label FROM bindings \
             WHERE id = ? AND user_id = ? AND status != 'revoked'",
        )
        .bind(id.0.to_string())
        .bind(user.0.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        let Some(row) = row else {
            return Err(RepoError::NotFound);
        };
        let upstream_id: String = row.try_get("upstream_id").map_err(db_error)?;
        let existing_label: String = row.try_get("account_label").map_err(db_error)?;
        let next_label = account_label.unwrap_or(&existing_label);

        if set_default {
            sqlx::query(
                "UPDATE bindings SET is_default = 0 \
                 WHERE user_id = ? AND upstream_id = ? AND status != 'revoked' AND id != ?",
            )
            .bind(user.0.to_string())
            .bind(&upstream_id)
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
            sqlx::query(
                "UPDATE bindings SET account_label = ?, is_default = 1, updated_at = ? WHERE id = ?",
            )
            .bind(next_label)
            .bind(now)
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        } else {
            sqlx::query("UPDATE bindings SET account_label = ?, updated_at = ? WHERE id = ?")
                .bind(next_label)
                .bind(now)
                .bind(id.0.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
        }

        let updated = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code FROM bindings WHERE id = ?",
        )
        .bind(id.0.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        let binding = row_to_binding(&updated)?;
        tx.commit().await.map_err(db_error)?;
        Ok(binding)
    }

    async fn count_active(&self) -> RepoResult<u64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM bindings WHERE status = 'active'")
            .fetch_one(&self.pool)
            .await
            .map_err(db_error)?;
        row.try_get::<i64, _>("n")
            .map(|value| value as u64)
            .map_err(db_error)
    }

    async fn mark_needs_reauth(
        &self,
        id: &BindingId,
        reason: &str,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let result = sqlx::query(
            "UPDATE bindings SET status = 'needs_reauth', last_error_code = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(reason)
        .bind(now)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(RepoError::NotFound);
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn revoke(&self, id: &BindingId, fact: &SecurityFact, now: Unix) -> RepoResult<()> {
        self.revoke_with_outbox(id, None, fact, now)
            .await
            .map(|_| ())
    }

    async fn revoke_with_outbox(
        &self,
        id: &BindingId,
        outbox: Option<&PendingUpstreamRevocation>,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<Option<BindingId>> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_error)?;
        let existing = sqlx::query(
            "SELECT user_id, upstream_id, is_default, status FROM bindings WHERE id = ?",
        )
        .bind(id.0.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        let Some(existing) = existing else {
            return Err(RepoError::NotFound);
        };
        let status_str: String = existing.try_get("status").map_err(db_error)?;
        if status_str == "revoked" {
            tx.commit().await.map_err(db_error)?;
            return Ok(None);
        }
        let user_id: String = existing.try_get("user_id").map_err(db_error)?;
        let upstream_id: String = existing.try_get("upstream_id").map_err(db_error)?;
        let was_default: i64 = existing.try_get("is_default").map_err(db_error)?;

        sqlx::query(
            "UPDATE bindings SET status = 'revoked', is_default = 0, updated_at = ?, revoked_at = ? \
             WHERE id = ? AND status != 'revoked'",
        )
        .bind(now)
        .bind(now)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        sqlx::query(
            "INSERT INTO binding_revocation_epochs (binding_id, generation) VALUES (?, 1) \
             ON CONFLICT(binding_id) DO UPDATE SET generation = generation + 1",
        )
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        sqlx::query("DELETE FROM sub_credentials WHERE binding_id = ?")
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        if let Some(item) = outbox {
            insert_outbox(&mut *tx, item).await?;
        }

        let mut promoted = None;
        if was_default != 0 {
            let next_id = sqlx::query_scalar::<_, String>(
                "SELECT id FROM bindings \
                 WHERE user_id = ? AND upstream_id = ? AND status != 'revoked' AND id != ? \
                 ORDER BY created_at ASC, id ASC LIMIT 1",
            )
            .bind(&user_id)
            .bind(&upstream_id)
            .bind(id.0.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
            if let Some(next_id) = next_id {
                sqlx::query("UPDATE bindings SET is_default = 1, updated_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(&next_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_error)?;
                promoted = Some(BindingId(parse_uuid(&next_id)?));
            }
        }

        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(promoted)
    }

    async fn revoke_all(&self, user: &UserId, fact: &SecurityFact, now: Unix) -> RepoResult<u64> {
        self.revoke_all_with_outbox(user, &[], fact, now).await
    }

    async fn revoke_all_with_outbox(
        &self,
        user: &UserId,
        outbox: &[PendingUpstreamRevocation],
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<u64> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let rows = sqlx::query(
            "UPDATE bindings SET status = 'revoked', is_default = 0, updated_at = ?, revoked_at = ? \
             WHERE user_id = ? AND status != 'revoked' RETURNING id",
        )
        .bind(now)
        .bind(now)
        .bind(user.0.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        if rows.is_empty() {
            // Nothing moved, so there is no change for the fact to describe.
            return Ok(0);
        }
        let revoked = rows.len() as u64;
        for row in rows {
            let id: String = row.try_get("id").map_err(db_error)?;
            sqlx::query(
                "INSERT INTO binding_revocation_epochs (binding_id, generation) VALUES (?, 1) \
                 ON CONFLICT(binding_id) DO UPDATE SET generation = generation + 1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        sqlx::query(
            "DELETE FROM sub_credentials WHERE binding_id IN \
             (SELECT id FROM bindings WHERE user_id = ?)",
        )
        .bind(user.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        for item in outbox {
            insert_outbox(&mut *tx, item).await?;
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(revoked)
    }

    async fn anonymize_revoked_before(&self, before: Unix) -> RepoResult<u64> {
        // Batch the update so a large retention backlog does not hold the single
        // SQLite writer for the whole sweep. Each batch is its own transaction.
        const BATCH: u64 = 1_000;
        let mut total = 0u64;
        loop {
            let result = sqlx::query(
                "UPDATE bindings SET upstream_user_id = ? \
                 WHERE rowid IN ( \
                     SELECT rowid FROM bindings \
                     WHERE status = 'revoked' AND revoked_at IS NOT NULL \
                       AND revoked_at <= ? AND upstream_user_id != ? \
                     LIMIT ?)",
            )
            .bind(ANONYMIZED_UPSTREAM_USER_ID)
            .bind(before)
            .bind(ANONYMIZED_UPSTREAM_USER_ID)
            .bind(i64::try_from(BATCH).unwrap_or(i64::MAX))
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
            let rows = result.rows_affected();
            total = total.saturating_add(rows);
            if rows < BATCH {
                break;
            }
        }
        Ok(total)
    }

    async fn store_sub_credential(
        &self,
        binding: &BindingId,
        sealed: &SealedSecret,
        now: Unix,
    ) -> RepoResult<()> {
        sqlx::query(
            "INSERT INTO sub_credentials \
             (binding_id, key_version, dek_nonce, wrapped_dek, nonce, ciphertext, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(binding_id) DO UPDATE SET \
             key_version = excluded.key_version, dek_nonce = excluded.dek_nonce, \
             wrapped_dek = excluded.wrapped_dek, nonce = excluded.nonce, \
             ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
        )
        .bind(binding.0.to_string())
        .bind(i64::from(sealed.key_version()))
        .bind(sealed.dek_nonce())
        .bind(sealed.wrapped_dek())
        .bind(sealed.nonce())
        .bind(sealed.ciphertext())
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    async fn replace_sub_credential(
        &self,
        binding: &BindingId,
        expect: &SealedSecret,
        new: &SealedSecret,
        now: Unix,
    ) -> RepoResult<bool> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let result = sqlx::query(
            "UPDATE sub_credentials \
             SET key_version = ?, dek_nonce = ?, wrapped_dek = ?, nonce = ?, \
                 ciphertext = ?, updated_at = ? \
             WHERE binding_id = ? AND ciphertext = ?",
        )
        .bind(i64::from(new.key_version()))
        .bind(new.dek_nonce())
        .bind(new.wrapped_dek())
        .bind(new.nonce())
        .bind(new.ciphertext())
        .bind(now)
        .bind(binding.0.to_string())
        .bind(expect.ciphertext())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            tx.rollback().await.map_err(db_error)?;
            return Ok(false);
        }
        let stamped =
            sqlx::query("UPDATE bindings SET last_refreshed_at = ?, updated_at = ? WHERE id = ?")
                .bind(now)
                .bind(now)
                .bind(binding.0.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
        if stamped.rows_affected() != 1 {
            return Err(RepoError::NotFound);
        }
        tx.commit().await.map_err(db_error)?;
        Ok(true)
    }

    async fn load_sub_credential(&self, binding: &BindingId) -> RepoResult<Option<SealedSecret>> {
        let row = sqlx::query(
            "SELECT key_version, dek_nonce, wrapped_dek, nonce, ciphertext \
             FROM sub_credentials WHERE binding_id = ?",
        )
        .bind(binding.0.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let key_version: i64 = row.try_get("key_version").map_err(db_error)?;
        let key_version = u32::try_from(key_version)
            .map_err(|_| RepoError::Backend("invalid key_version".to_string()))?;
        Ok(Some(
            SealedSecret::new(
                key_version,
                row.try_get("dek_nonce").map_err(db_error)?,
                row.try_get("wrapped_dek").map_err(db_error)?,
                row.try_get("nonce").map_err(db_error)?,
                row.try_get("ciphertext").map_err(db_error)?,
            )
            .map_err(|error| RepoError::Backend(error.to_string()))?,
        ))
    }

    /// Replaces only the key envelope, and only when the row still holds the
    /// envelope that was read.
    ///
    /// Not assembled by the caller from a load-then-store: the window between
    /// those two is where a credential enrolled concurrently is silently rolled
    /// back, because the rotation writes back the payload it read while reporting
    /// success. The comparison on `wrapped_dek` is what makes it a swap: a
    /// concurrent enrol or a concurrent re-wrap both change it.
    async fn rewrap_sub_credential(
        &self,
        binding: &BindingId,
        expect: &SealedSecret,
        new: &SealedSecret,
        now: Unix,
    ) -> RepoResult<bool> {
        let result = sqlx::query(
            "UPDATE sub_credentials \
             SET key_version = ?, dek_nonce = ?, wrapped_dek = ?, updated_at = ? \
             WHERE binding_id = ? AND wrapped_dek = ?",
        )
        .bind(i64::from(new.key_version()))
        .bind(new.dek_nonce())
        .bind(new.wrapped_dek())
        .bind(now)
        .bind(binding.0.to_string())
        .bind(expect.wrapped_dek())
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn delete_sub_credential(&self, binding: &BindingId) -> RepoResult<()> {
        sqlx::query("DELETE FROM sub_credentials WHERE binding_id = ?")
            .bind(binding.0.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    /// Pages by binding id, so a rotation that re-wraps rows mid-scan cannot
    /// skip any: the cursor is the last id seen and re-wrapping never moves it.
    async fn scan_sub_credentials(
        &self,
        after: Option<&BindingId>,
        limit: u32,
    ) -> RepoResult<Vec<(BindingId, SealedSecret)>> {
        let cursor = after.map(|id| id.0.to_string()).unwrap_or_default();
        let rows = sqlx::query(
            "SELECT binding_id, key_version, dek_nonce, wrapped_dek, nonce, ciphertext \
             FROM sub_credentials WHERE binding_id > ? ORDER BY binding_id ASC LIMIT ?",
        )
        .bind(cursor)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let raw: String = row.try_get("binding_id").map_err(db_error)?;
            let binding = BindingId(
                Uuid::parse_str(&raw)
                    .map_err(|_| RepoError::Backend("invalid binding_id".to_string()))?,
            );
            let key_version: i64 = row.try_get("key_version").map_err(db_error)?;
            let key_version = u32::try_from(key_version)
                .map_err(|_| RepoError::Backend("invalid key_version".to_string()))?;
            let sealed = SealedSecret::new(
                key_version,
                row.try_get("dek_nonce").map_err(db_error)?,
                row.try_get("wrapped_dek").map_err(db_error)?,
                row.try_get("nonce").map_err(db_error)?,
                row.try_get("ciphertext").map_err(db_error)?,
            )
            .map_err(|error| RepoError::Backend(error.to_string()))?;
            out.push((binding, sealed));
        }
        Ok(out)
    }

    async fn list_all(
        &self,
        before: Option<&BindingId>,
        query: &BindingQuery,
        limit: u32,
    ) -> RepoResult<Vec<Binding>> {
        let cursor = before.map(|id| id.0.to_string());
        let user = query.user.map(|id| id.0.to_string());
        let status = query.status.map(status_to_str);
        let rows = sqlx::query(
            "SELECT id, user_id, upstream_id, upstream_user_id, upstream_display_name, \
             account_label, is_default, status, created_at, updated_at, last_refreshed_at, \
             last_error_code FROM bindings \
             WHERE (? IS NULL OR id < ?) \
               AND (? IS NULL OR user_id = ?) \
               AND (? IS NULL OR upstream_id = ?) \
               AND (? IS NULL OR status = ?) \
             ORDER BY id DESC LIMIT ?",
        )
        .bind(&cursor)
        .bind(&cursor)
        .bind(&user)
        .bind(&user)
        .bind(&query.upstream)
        .bind(&query.upstream)
        .bind(status)
        .bind(status)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        rows.iter().map(row_to_binding).collect()
    }
}
