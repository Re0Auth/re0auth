//! User and identity rows.
//!
//! Split out of `storage.rs` to stay inside the per-file line budget; the same
//! contract suite covers both halves.

use async_trait::async_trait;
use re0auth_api::audit::SecurityFact;
use re0auth_api::ports::{Identity, RepoError, RepoResult, User, UserRepo, UserRole, UserStatus};
use re0auth_api::{IdentityId, Unix, UserId};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use super::audit::record_fact;
use super::{SqliteStore, db_error, parse_uuid};

fn role_to_str(role: UserRole) -> &'static str {
    match role {
        UserRole::User => "user",
        UserRole::Admin => "admin",
    }
}

pub(super) fn role_from_str(value: &str) -> RepoResult<UserRole> {
    match value {
        "user" => Ok(UserRole::User),
        "admin" => Ok(UserRole::Admin),
        other => Err(RepoError::Backend(format!("unknown user role: {other}"))),
    }
}

fn user_status_to_str(status: UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "active",
        UserStatus::Banned => "banned",
    }
}

fn user_status_from_str(value: &str) -> RepoResult<UserStatus> {
    UserStatus::parse(value)
        .ok_or_else(|| RepoError::Backend(format!("unknown user status: {value}")))
}

fn row_to_user(row: &SqliteRow) -> RepoResult<User> {
    Ok(User {
        id: UserId(parse_uuid(
            &row.try_get::<String, _>("id").map_err(db_error)?,
        )?),
        display_name: row.try_get("display_name").map_err(db_error)?,
        role: role_from_str(&row.try_get::<String, _>("role").map_err(db_error)?)?,
        status: user_status_from_str(&row.try_get::<String, _>("status").map_err(db_error)?)?,
        created_at: row.try_get("created_at").map_err(db_error)?,
        updated_at: row.try_get("updated_at").map_err(db_error)?,
    })
}

fn row_to_identity(row: &SqliteRow) -> RepoResult<Identity> {
    Ok(Identity {
        id: IdentityId(parse_uuid(
            &row.try_get::<String, _>("id").map_err(db_error)?,
        )?),
        user_id: UserId(parse_uuid(
            &row.try_get::<String, _>("user_id").map_err(db_error)?,
        )?),
        provider: row.try_get("provider").map_err(db_error)?,
        display_label: row.try_get("display_label").map_err(db_error)?,
        issuer: row.try_get("issuer").map_err(db_error)?,
        subject: row.try_get("subject").map_err(db_error)?,
        created_at: row.try_get("created_at").map_err(db_error)?,
    })
}

#[async_trait]
impl UserRepo for SqliteStore {
    async fn create(&self, user: &User) -> RepoResult<()> {
        sqlx::query(
            "INSERT INTO users (id, display_name, role, status, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.0.to_string())
        .bind(&user.display_name)
        .bind(role_to_str(user.role))
        .bind(user_status_to_str(user.status))
        .bind(user.created_at)
        .bind(user.updated_at)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    async fn create_with_identity(
        &self,
        user: &User,
        identity: &Identity,
        fact: &SecurityFact,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        sqlx::query(
            "INSERT INTO users (id, display_name, role, status, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.0.to_string())
        .bind(&user.display_name)
        .bind(role_to_str(user.role))
        .bind(user_status_to_str(user.status))
        .bind(user.created_at)
        .bind(user.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        sqlx::query(
            "INSERT INTO identities (id, user_id, provider, display_label, issuer, subject, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(identity.id.0.to_string())
        .bind(identity.user_id.0.to_string())
        .bind(&identity.provider)
        .bind(&identity.display_label)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(identity.created_at)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn get(&self, id: &UserId) -> RepoResult<Option<User>> {
        let row = sqlx::query(
            "SELECT id, display_name, role, status, created_at, updated_at FROM users WHERE id = ?",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn link_identity(&self, identity: &Identity, fact: &SecurityFact) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        sqlx::query(
            "INSERT INTO identities (id, user_id, provider, display_label, issuer, subject, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(identity.id.0.to_string())
        .bind(identity.user_id.0.to_string())
        .bind(&identity.provider)
        .bind(&identity.display_label)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(identity.created_at)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn list_identities(&self, user: &UserId) -> RepoResult<Vec<Identity>> {
        let rows = sqlx::query(
            "SELECT id, user_id, provider, display_label, issuer, subject, created_at FROM identities \
             WHERE user_id = ? ORDER BY created_at, id",
        )
        .bind(user.0.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        rows.iter().map(row_to_identity).collect()
    }

    async fn unlink_identity(
        &self,
        user: &UserId,
        id: &IdentityId,
        fact: &SecurityFact,
    ) -> RepoResult<bool> {
        // The floor is enforced here, not by a caller-side count: two racing
        // detaches would both see two identities and remove both.
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let result = sqlx::query(
            "DELETE FROM identities \
             WHERE user_id = ? AND id = ? \
             AND (SELECT COUNT(*) FROM identities WHERE user_id = ?) > 1",
        )
        .bind(user.0.to_string())
        .bind(id.0.to_string())
        .bind(user.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(true)
    }

    async fn delete_with_fact(&self, id: &UserId, fact: &SecurityFact) -> RepoResult<bool> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // The fact goes first: its actor points at the row about to disappear, and
        // ON DELETE SET NULL is what turns that into no actor. Writing it after the
        // delete would have no actor to record at all.
        record_fact(&mut tx, fact).await?;
        let result = sqlx::query(
            "DELETE FROM users WHERE id = ? AND NOT EXISTS (\
             SELECT 1 FROM bindings WHERE user_id = ? AND status != 'revoked')",
        )
        .bind(id.0.to_string())
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        tx.commit().await.map_err(db_error)?;
        Ok(true)
    }

    async fn find_by_identity(&self, issuer: &str, subject: &str) -> RepoResult<Option<User>> {
        let row = sqlx::query(
            "SELECT u.id, u.display_name, u.role, u.status, u.created_at, u.updated_at \
             FROM users u JOIN identities i ON i.user_id = u.id \
             WHERE i.issuer = ? AND i.subject = ?",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn delete(&self, id: &UserId) -> RepoResult<bool> {
        let result = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id.0.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self, before: Option<&UserId>, limit: u32) -> RepoResult<Vec<User>> {
        let cursor = before.map(|id| id.0.to_string());
        let rows = sqlx::query(
            "SELECT id, display_name, role, status, created_at, updated_at FROM users \
             WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
        )
        .bind(&cursor)
        .bind(&cursor)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        rows.iter().map(row_to_user).collect()
    }

    async fn count(&self) -> RepoResult<u64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(db_error)?;
        row.try_get::<i64, _>("n")
            .map(|value| value as u64)
            .map_err(db_error)
    }

    async fn set_role(
        &self,
        id: &UserId,
        role: UserRole,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let guard = role_to_str(role);
        let result = sqlx::query(
            "UPDATE users SET role = ?, updated_at = ? WHERE id = ? \
             AND (role != 'admin' OR ? = 'admin' \
                  OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?) >= 1)",
        )
        .bind(guard)
        .bind(now)
        .bind(id.0.to_string())
        .bind(guard)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(user_update_error(&mut tx, id, "the last admin cannot be demoted").await);
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn set_status(
        &self,
        id: &UserId,
        status: UserStatus,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let guard = user_status_to_str(status);
        let result = sqlx::query(
            "UPDATE users SET status = ?, updated_at = ? WHERE id = ? \
             AND (role != 'admin' OR ? != 'banned' \
                  OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?) >= 1)",
        )
        .bind(guard)
        .bind(now)
        .bind(id.0.to_string())
        .bind(guard)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(user_update_error(&mut tx, id, "the last admin cannot be banned").await);
        }
        record_fact(&mut tx, fact).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn set_status_and_revoke_sessions(
        &self,
        id: &UserId,
        status: UserStatus,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let guard = user_status_to_str(status);
        let result = sqlx::query(
            "UPDATE users SET status = ?, updated_at = ? WHERE id = ? \
             AND (role != 'admin' OR ? != 'banned' \
                  OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?) >= 1)",
        )
        .bind(guard)
        .bind(now)
        .bind(id.0.to_string())
        .bind(guard)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(user_update_error(&mut tx, id, "the last admin cannot be banned").await);
        }
        record_fact(&mut tx, fact).await?;
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn set_role_and_status(
        &self,
        id: &UserId,
        role: UserRole,
        status: UserStatus,
        role_fact: &SecurityFact,
        status_fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let role_guard = role_to_str(role);
        let status_guard = user_status_to_str(status);
        let result = sqlx::query(
            "UPDATE users SET role = ?, status = ?, updated_at = ? WHERE id = ? \
             AND (role != 'admin' \
                  OR (? = 'admin' AND ? != 'banned') \
                  OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?) >= 1)",
        )
        .bind(role_guard)
        .bind(status_guard)
        .bind(now)
        .bind(id.0.to_string())
        .bind(role_guard)
        .bind(status_guard)
        .bind(id.0.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(user_update_error(
                &mut tx,
                id,
                "the last admin cannot be demoted or banned",
            )
            .await);
        }
        record_fact(&mut tx, role_fact).await?;
        record_fact(&mut tx, status_fact).await?;
        if status == UserStatus::Banned {
            sqlx::query(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        tx.commit().await.map_err(db_error)?;
        Ok(())
    }

    async fn count_admins(&self) -> RepoResult<u64> {
        let row =
            sqlx::query("SELECT COUNT(*) AS n FROM users WHERE role = ? AND status = 'active'")
                .bind(role_to_str(UserRole::Admin))
                .fetch_one(&self.pool)
                .await
                .map_err(db_error)?;
        let count: i64 = row.try_get("n").map_err(db_error)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn update_display_name(
        &self,
        id: &UserId,
        display_name: &str,
        now: Unix,
    ) -> RepoResult<User> {
        let row = sqlx::query(
            "UPDATE users SET display_name = ?, updated_at = ? WHERE id = ? \
             RETURNING id, display_name, role, status, created_at, updated_at",
        )
        .bind(display_name)
        .bind(now)
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        match row {
            Some(row) => row_to_user(&row),
            None => Err(RepoError::NotFound),
        }
    }
}

/// Maps a zero-row guarded update to NotFound or Conflict.
///
/// The SQL guard is what makes the last-admin check atomic; this only decides
/// which error the caller sees, so a missing row is not reported as a rule
/// violation and a surviving row is not reported as missing.
async fn user_update_error(
    executor: &mut sqlx::SqliteConnection,
    id: &UserId,
    conflict: &'static str,
) -> RepoError {
    let row = sqlx::query("SELECT 1 FROM users WHERE id = ?")
        .bind(id.0.to_string())
        .fetch_optional(executor)
        .await;
    match row {
        Ok(Some(_)) => RepoError::Conflict(conflict),
        _ => RepoError::NotFound,
    }
}
