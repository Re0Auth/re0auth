//! Binding repo for the in-memory store.
//!
//! Split out of `memory.rs` to keep that file within the line budget.

use super::MemoryStore;
use async_trait::async_trait;
use re0auth_api::audit::SecurityFact;
use re0auth_api::ports::{
    ANONYMIZED_UPSTREAM_USER_ID, Binding, BindingQuery, BindingRepo, BindingStatus,
    PendingUpstreamRevocation, RepoError, RepoResult,
};
use re0auth_api::secret::SealedSecret;
use re0auth_api::{BindingId, Unix, UserId};

#[async_trait]
impl BindingRepo for MemoryStore {
    async fn list_all(
        &self,
        before: Option<&BindingId>,
        query: &BindingQuery,
        limit: u32,
    ) -> RepoResult<Vec<Binding>> {
        let inner = self.lock();
        let mut bindings: Vec<Binding> = inner
            .bindings
            .values()
            .filter(|binding| {
                before.is_none_or(|cursor| binding.id.0 < cursor.0)
                    && query.user.is_none_or(|user| binding.user_id == user)
                    && query
                        .upstream
                        .as_ref()
                        .is_none_or(|upstream| binding.upstream_id == *upstream)
                    && query.status.is_none_or(|status| binding.status == status)
            })
            .cloned()
            .collect();
        bindings.sort_by_key(|binding| std::cmp::Reverse(binding.id.0));
        bindings.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(bindings)
    }

    async fn count_active(&self) -> RepoResult<u64> {
        Ok(self
            .lock()
            .bindings
            .values()
            .filter(|binding| binding.status == BindingStatus::Active)
            .count() as u64)
    }
    async fn upsert(&self, binding: &Binding, fact: &SecurityFact) -> RepoResult<()> {
        let mut inner = self.lock();
        if !inner.users.contains_key(&binding.user_id) {
            return Err(RepoError::NotFound);
        }
        let existing_id = inner
            .bindings
            .iter()
            .find(|(id, stored)| {
                stored.user_id == binding.user_id
                    && stored.upstream_id == binding.upstream_id
                    && ((stored.status != BindingStatus::Revoked
                        && stored.upstream_user_id == binding.upstream_user_id)
                        || **id == binding.id)
            })
            .map(|(id, _)| *id);
        let has_other_default = inner.bindings.iter().any(|(id, stored)| {
            Some(*id) != existing_id
                && stored.user_id == binding.user_id
                && stored.upstream_id == binding.upstream_id
                && stored.status != BindingStatus::Revoked
                && stored.is_default
        });
        if let Some(existing_id) = existing_id {
            let stored = inner
                .bindings
                .get_mut(&existing_id)
                .expect("binding found by pair");
            let created_at = stored.created_at;
            let is_default = if binding.status == BindingStatus::Revoked {
                false
            } else {
                stored.is_default || !has_other_default
            };
            *stored = Binding {
                id: existing_id,
                created_at,
                is_default,
                ..binding.clone()
            };
            // Re-binding replaces the account, so the old revoke clock is stale.
            inner.binding_revocations.remove(&existing_id);
            Self::push_fact(&mut inner, fact);
            return Ok(());
        }
        if inner.bindings.contains_key(&binding.id) {
            return Err(RepoError::Conflict("binding id"));
        }
        let mut stored = binding.clone();
        stored.is_default = if stored.status == BindingStatus::Revoked {
            false
        } else {
            !has_other_default
        };
        inner.bindings.insert(stored.id, stored);
        Self::push_fact(&mut inner, fact);
        Ok(())
    }

    async fn upsert_with_credential(
        &self,
        binding: &Binding,
        sealed: &SealedSecret,
        fact: &SecurityFact,
        flow_revocation_generation: u64,
        _now: Unix,
    ) -> RepoResult<Binding> {
        let mut inner = self.lock();
        if !inner.users.contains_key(&binding.user_id) {
            return Err(RepoError::NotFound);
        }
        let max_generation = inner
            .bindings
            .iter()
            .filter(|(_, stored)| {
                stored.user_id == binding.user_id && stored.upstream_id == binding.upstream_id
            })
            .filter_map(|(id, _)| inner.binding_revocation_epochs.get(id))
            .copied()
            .max()
            .unwrap_or(0);
        if max_generation != flow_revocation_generation {
            return Err(RepoError::Conflict("binding revoked"));
        }
        let existing_id = inner
            .bindings
            .iter()
            .find(|(id, stored)| {
                stored.user_id == binding.user_id
                    && stored.upstream_id == binding.upstream_id
                    && ((stored.status != BindingStatus::Revoked
                        && stored.upstream_user_id == binding.upstream_user_id)
                        || **id == binding.id)
            })
            .map(|(id, _)| *id);
        let has_other_default = inner.bindings.iter().any(|(id, stored)| {
            Some(*id) != existing_id
                && stored.user_id == binding.user_id
                && stored.upstream_id == binding.upstream_id
                && stored.status != BindingStatus::Revoked
                && stored.is_default
        });
        let stored = match existing_id {
            Some(existing_id) => {
                if existing_id != binding.id {
                    return Err(RepoError::Conflict("binding id"));
                }
                let prev = inner
                    .bindings
                    .get(&existing_id)
                    .expect("binding found by pair")
                    .clone();
                Binding {
                    created_at: prev.created_at,
                    account_label: if binding.account_label.is_empty() {
                        prev.account_label
                    } else {
                        binding.account_label.clone()
                    },
                    is_default: prev.is_default || !has_other_default,
                    ..binding.clone()
                }
            }
            None => {
                if inner.bindings.contains_key(&binding.id) {
                    return Err(RepoError::Conflict("binding id"));
                }
                Binding {
                    is_default: !has_other_default,
                    ..binding.clone()
                }
            }
        };
        inner.bindings.insert(stored.id, stored.clone());
        inner.binding_revocations.remove(&stored.id);
        inner.sub_credentials.insert(stored.id, sealed.clone());
        let mut fact = fact.clone();
        fact.target = format!("binding:{}", stored.id.0);
        Self::push_fact(&mut inner, &fact);
        Ok(stored)
    }

    async fn revocation_generation(&self, user: &UserId, upstream: &str) -> RepoResult<u64> {
        let inner = self.lock();
        Ok(inner
            .bindings
            .iter()
            .filter(|(_, binding)| binding.user_id == *user && binding.upstream_id == upstream)
            .filter_map(|(id, _)| inner.binding_revocation_epochs.get(id))
            .copied()
            .max()
            .unwrap_or(0))
    }

    async fn find(&self, user: &UserId, upstream: &str) -> RepoResult<Option<Binding>> {
        let inner = self.lock();
        let mut candidates: Vec<&Binding> = inner
            .bindings
            .values()
            .filter(|binding| binding.user_id == *user && binding.upstream_id == upstream)
            .collect();
        candidates.sort_by_key(|binding| {
            (
                binding.status == BindingStatus::Revoked,
                !binding.is_default,
                binding.created_at,
                binding.id.0,
            )
        });
        Ok(candidates.first().copied().cloned())
    }

    async fn find_by_upstream_user(
        &self,
        user: &UserId,
        upstream: &str,
        upstream_user_id: &str,
    ) -> RepoResult<Option<Binding>> {
        let inner = self.lock();
        Ok(inner
            .bindings
            .values()
            .find(|binding| {
                binding.user_id == *user
                    && binding.upstream_id == upstream
                    && binding.upstream_user_id == upstream_user_id
                    && binding.status != BindingStatus::Revoked
            })
            .cloned())
    }

    async fn get(&self, id: &BindingId) -> RepoResult<Option<Binding>> {
        let inner = self.lock();
        Ok(inner.bindings.get(id).cloned())
    }

    async fn list_by_user(&self, user: &UserId) -> RepoResult<Vec<Binding>> {
        let inner = self.lock();
        let mut bindings: Vec<_> = inner
            .bindings
            .values()
            .filter(|binding| binding.user_id == *user)
            .cloned()
            .collect();
        bindings.sort_by(|left, right| {
            left.upstream_id
                .cmp(&right.upstream_id)
                .then_with(|| right.is_default.cmp(&left.is_default))
                .then_with(|| left.created_at.cmp(&right.created_at))
                .then_with(|| left.id.0.cmp(&right.id.0))
        });
        Ok(bindings)
    }

    async fn update_meta(
        &self,
        user: &UserId,
        id: &BindingId,
        account_label: Option<&str>,
        set_default: bool,
        now: Unix,
    ) -> RepoResult<Binding> {
        let mut inner = self.lock();
        let (upstream_id, valid) = match inner.bindings.get(id) {
            Some(binding)
                if binding.user_id == *user && binding.status != BindingStatus::Revoked =>
            {
                (binding.upstream_id.clone(), true)
            }
            _ => (String::new(), false),
        };
        if !valid {
            return Err(RepoError::NotFound);
        }
        if set_default {
            for sibling in inner.bindings.values_mut() {
                if sibling.user_id == *user
                    && sibling.upstream_id == upstream_id
                    && sibling.status != BindingStatus::Revoked
                    && sibling.id != *id
                {
                    sibling.is_default = false;
                }
            }
        }
        let target = inner.bindings.get_mut(id).expect("checked binding");
        if let Some(label) = account_label {
            target.account_label = label.to_string();
        }
        if set_default {
            target.is_default = true;
        }
        target.updated_at = now;
        Ok(target.clone())
    }

    async fn mark_needs_reauth(
        &self,
        id: &BindingId,
        reason: &str,
        fact: &SecurityFact,
        now: Unix,
    ) -> RepoResult<()> {
        let mut inner = self.lock();
        let Some(binding) = inner.bindings.get_mut(id) else {
            return Err(RepoError::NotFound);
        };
        binding.status = BindingStatus::NeedsReauth;
        binding.last_error_code = Some(reason.to_string());
        binding.updated_at = now;
        Self::push_fact(&mut inner, fact);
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
        let mut inner = self.lock();
        let (user_id, upstream_id, was_default, already_revoked) = {
            let Some(binding) = inner.bindings.get_mut(id) else {
                return Err(RepoError::NotFound);
            };
            if binding.status == BindingStatus::Revoked {
                (binding.user_id, binding.upstream_id.clone(), false, true)
            } else {
                let was_default = binding.is_default;
                binding.status = BindingStatus::Revoked;
                binding.is_default = false;
                binding.updated_at = now;
                (
                    binding.user_id,
                    binding.upstream_id.clone(),
                    was_default,
                    false,
                )
            }
        };
        if already_revoked {
            return Ok(None);
        }
        inner.sub_credentials.remove(id);
        inner.binding_revocations.insert(*id, now);
        *inner.binding_revocation_epochs.entry(*id).or_insert(0) += 1;
        if let Some(item) = outbox {
            inner
                .upstream_revocations
                .insert(item.id.clone(), item.clone());
        }
        let mut promoted = None;
        if was_default {
            let candidate = inner
                .bindings
                .values()
                .filter(|b| {
                    b.user_id == user_id
                        && b.upstream_id == upstream_id
                        && b.status != BindingStatus::Revoked
                        && b.id != *id
                })
                .min_by_key(|b| (b.created_at, b.id.0))
                .map(|b| b.id);
            if let Some(next_id) = candidate
                && let Some(next) = inner.bindings.get_mut(&next_id)
            {
                next.is_default = true;
                next.updated_at = now;
                promoted = Some(next_id);
            }
        }
        Self::push_fact(&mut inner, fact);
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
        let mut inner = self.lock();
        let ids: Vec<BindingId> = inner
            .bindings
            .iter()
            .filter(|(_, binding)| {
                binding.user_id == *user && binding.status != BindingStatus::Revoked
            })
            .map(|(id, _)| *id)
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        for id in &ids {
            let binding = inner.bindings.get_mut(id).expect("selected binding");
            binding.status = BindingStatus::Revoked;
            binding.is_default = false;
            binding.updated_at = now;
            inner.sub_credentials.remove(id);
            inner.binding_revocations.insert(*id, now);
            *inner.binding_revocation_epochs.entry(*id).or_insert(0) += 1;
        }
        for item in outbox {
            inner
                .upstream_revocations
                .insert(item.id.clone(), item.clone());
        }
        Self::push_fact(&mut inner, fact);
        Ok(ids.len() as u64)
    }

    async fn anonymize_revoked_before(&self, before: Unix) -> RepoResult<u64> {
        let mut inner = self.lock();
        let targets: Vec<BindingId> = inner
            .bindings
            .iter()
            .filter(|(id, binding)| {
                binding.status == BindingStatus::Revoked
                    && binding.upstream_user_id != ANONYMIZED_UPSTREAM_USER_ID
                    && inner
                        .binding_revocations
                        .get(id)
                        .is_some_and(|at| *at <= before)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &targets {
            let binding = inner.bindings.get_mut(id).expect("selected binding");
            binding.upstream_user_id = ANONYMIZED_UPSTREAM_USER_ID.to_string();
        }
        Ok(targets.len() as u64)
    }

    async fn store_sub_credential(
        &self,
        binding: &BindingId,
        sealed: &SealedSecret,
        _now: Unix,
    ) -> RepoResult<()> {
        let mut inner = self.lock();
        if !inner.bindings.contains_key(binding) {
            return Err(RepoError::NotFound);
        }
        inner.sub_credentials.insert(*binding, sealed.clone());
        Ok(())
    }

    async fn replace_sub_credential(
        &self,
        binding: &BindingId,
        expect: &SealedSecret,
        new: &SealedSecret,
        now: Unix,
    ) -> RepoResult<bool> {
        let mut inner = self.lock();
        match inner.sub_credentials.get(binding) {
            Some(current) if current.same_payload_as(expect) => {
                inner.sub_credentials.insert(*binding, new.clone());
                let binding = inner.bindings.get_mut(binding).expect("credential binding");
                binding.last_refreshed_at = Some(now);
                binding.updated_at = now;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn load_sub_credential(&self, binding: &BindingId) -> RepoResult<Option<SealedSecret>> {
        Ok(self.lock().sub_credentials.get(binding).cloned())
    }

    async fn delete_sub_credential(&self, binding: &BindingId) -> RepoResult<()> {
        self.lock().sub_credentials.remove(binding);
        Ok(())
    }

    async fn rewrap_sub_credential(
        &self,
        binding: &BindingId,
        expect: &SealedSecret,
        new: &SealedSecret,
        _now: Unix,
    ) -> RepoResult<bool> {
        let mut inner = self.lock();
        match inner.sub_credentials.get(binding) {
            Some(current) if current == expect => {
                inner.sub_credentials.insert(*binding, new.clone());
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn scan_sub_credentials(
        &self,
        after: Option<&BindingId>,
        limit: u32,
    ) -> RepoResult<Vec<(BindingId, SealedSecret)>> {
        let inner = self.lock();
        let mut ids: Vec<&BindingId> = inner.sub_credentials.keys().collect();
        ids.sort_by_key(|id| id.0);
        Ok(ids
            .into_iter()
            .filter(|id| after.is_none_or(|cursor| id.0 > cursor.0))
            .take(limit as usize)
            .map(|id| (*id, inner.sub_credentials[id].clone()))
            .collect())
    }
}
