//! Binding contract (INV-BIND-01).

use super::{binding, fact, user};
use re0auth_api::audit::AuditAction;
use re0auth_api::ports::{
    ANONYMIZED_UPSTREAM_USER_ID, AuditFilter, Binding, BindingStatus, RepoError, Storage, User,
    UserRole,
};
use re0auth_api::secret::SealedSecret;
use re0auth_api::{BindingId, UserId};
pub async fn binding_contract<S: Storage>(store: &S) {
    let now = 1_000;
    let user = user(now);
    store.users().create(&user).await.expect("create user");

    let first = binding(user.id, BindingId::new(), BindingStatus::Pending, now);
    store
        .bindings()
        .upsert(&first, &fact(AuditAction::BindingCreated, now, "binding"))
        .await
        .expect("upsert binding");
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phigros")
            .await
            .expect("find binding"),
        Some(first.clone())
    );
    assert_eq!(
        store.bindings().get(&first.id).await.expect("get binding"),
        Some(first.clone()),
        "a binding is reachable by id, which is how the admin surface addresses it"
    );
    assert_eq!(
        store
            .bindings()
            .get(&BindingId::new())
            .await
            .expect("get unknown binding"),
        None,
        "an unknown id is None, not an error"
    );

    let replacement = Binding {
        id: BindingId::new(),
        status: BindingStatus::Active,
        updated_at: 1_100,
        ..first.clone()
    };
    store
        .bindings()
        .upsert(
            &replacement,
            &fact(AuditAction::BindingCreated, now, "binding"),
        )
        .await
        .expect("upsert replacement");
    let stored = store
        .bindings()
        .find(&user.id, "phigros")
        .await
        .expect("find replacement")
        .expect("binding exists");
    assert_eq!(stored.id, first.id, "upsert keeps the stored id");
    assert_eq!(stored.status, BindingStatus::Active);
    assert!(stored.is_default);

    let second = Binding {
        upstream_id: "phihub".to_string(),
        ..binding(user.id, BindingId::new(), BindingStatus::Active, now)
    };
    store
        .bindings()
        .upsert(&second, &fact(AuditAction::BindingCreated, now, "binding"))
        .await
        .expect("second binding");
    let listed = store
        .bindings()
        .list_by_user(&user.id)
        .await
        .expect("list bindings");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].upstream_id, "phigros");
    assert_eq!(listed[1].upstream_id, "phihub");

    store
        .bindings()
        .mark_needs_reauth(
            &first.id,
            "upstream_401",
            &fact(AuditAction::BindingNeedsReauth, 1_200, "binding"),
            1_200,
        )
        .await
        .expect("mark needs reauth");
    let needs_reauth = store
        .bindings()
        .find(&user.id, "phigros")
        .await
        .expect("find needs reauth")
        .expect("binding kept");
    assert_eq!(needs_reauth.status, BindingStatus::NeedsReauth);
    assert_eq!(
        needs_reauth.last_error_code.as_deref(),
        Some("upstream_401")
    );

    let sealed = SealedSecret::new(
        1,
        vec![0x10; 12],
        vec![0x33; 44],
        vec![0x11; 12],
        vec![0x22; 32],
    )
    .expect("sealed secret");
    store
        .bindings()
        .store_sub_credential(&first.id, &sealed, 1_250)
        .await
        .expect("store sub credential");
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load sub credential"),
        Some(sealed.clone())
    );
    assert!(
        matches!(
            store
                .bindings()
                .store_sub_credential(&BindingId::new(), &sealed, 1_250)
                .await,
            Err(RepoError::NotFound)
        ),
        "a sealed credential requires an existing binding"
    );

    // Re-wrapping is a compare-and-swap on the envelope. This is what lets a
    // rotation be re-run: a record that moved on (another rotation, or a fresh
    // enrol) reports `false` instead of being overwritten with stale bytes.
    let rewrapped = SealedSecret::new(
        2,
        vec![0x10; 12],
        vec![0x44; 44],
        vec![0x11; 12],
        vec![0x22; 32],
    )
    .expect("rewrapped envelope");

    assert!(
        store
            .bindings()
            .rewrap_sub_credential(&first.id, &sealed, &rewrapped, 1_260)
            .await
            .expect("rewrap"),
        "the matching envelope is swapped"
    );
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load after rewrap"),
        Some(rewrapped.clone()),
        "the payload survives the swap untouched"
    );
    assert!(
        !store
            .bindings()
            .rewrap_sub_credential(&first.id, &sealed, &rewrapped, 1_270)
            .await
            .expect("second rewrap"),
        "a stale expectation must report a miss, not overwrite the newer envelope"
    );
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load after missed rewrap"),
        Some(rewrapped.clone()),
        "a missed swap leaves the record exactly as it was"
    );

    let combined = SealedSecret::new(
        1,
        vec![0x14; 12],
        vec![0x35; 44],
        vec![0x15; 12],
        vec![0x25; 32],
    )
    .expect("combined sealed secret");
    let with_credential = Binding {
        id: first.id,
        upstream_user_id: "upstream-user-3".to_string(),
        status: BindingStatus::Active,
        updated_at: 1_280,
        ..first.clone()
    };
    let stored = store
        .bindings()
        .upsert_with_credential(
            &with_credential,
            &combined,
            &fact(AuditAction::BindingRebound, 1_280, "binding"),
            0,
            1_280,
        )
        .await
        .expect("upsert with credential");
    assert_eq!(stored.id, first.id, "the stored id is returned");
    assert_eq!(stored.created_at, first.created_at);
    assert_eq!(stored.upstream_user_id, "upstream-user-3");
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load combined credential"),
        Some(combined.clone())
    );
    let rebound_facts = store
        .audits()
        .query(
            &AuditFilter {
                action: Some(AuditAction::BindingRebound),
                ..Default::default()
            },
            None,
            100,
        )
        .await
        .expect("binding rebound audit");
    assert!(
        rebound_facts
            .iter()
            .any(|record| record.target == format!("binding:{}", first.id.0)),
        "the audit target must name the stored binding id"
    );

    let wrong = Binding {
        id: BindingId::new(),
        upstream_user_id: "upstream-user-3".to_string(),
        ..with_credential.clone()
    };
    let wrong_sealed = SealedSecret::new(
        1,
        vec![0x16; 12],
        vec![0x36; 44],
        vec![0x17; 12],
        vec![0x26; 32],
    )
    .expect("wrong sealed secret");
    assert!(matches!(
        store
            .bindings()
            .upsert_with_credential(
                &wrong,
                &wrong_sealed,
                &fact(AuditAction::BindingRebound, 1_290, "binding"),
                0,
                1_290,
            )
            .await,
        Err(RepoError::Conflict("binding id"))
    ));
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phigros")
            .await
            .expect("find after conflict")
            .expect("binding kept"),
        stored,
        "a mismatched id must not change the binding"
    );
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load after conflict"),
        Some(combined.clone()),
        "a mismatched id must not change the credential"
    );

    let refreshed = SealedSecret::new(
        1,
        vec![0x18; 12],
        vec![0x38; 44],
        vec![0x19; 12],
        vec![0x28; 32],
    )
    .expect("refreshed sealed secret");
    assert!(
        store
            .bindings()
            .replace_sub_credential(&first.id, &combined, &refreshed, 1_400)
            .await
            .expect("replace credential"),
        "the matching credential is replaced"
    );
    let after_refresh = store
        .bindings()
        .get(&first.id)
        .await
        .expect("get refreshed binding")
        .expect("refreshed binding");
    assert_eq!(after_refresh.last_refreshed_at, Some(1_400));
    assert_eq!(after_refresh.updated_at, 1_400);
    let current = store
        .bindings()
        .load_sub_credential(&first.id)
        .await
        .expect("load refreshed credential")
        .expect("refreshed credential");
    assert!(current.same_payload_as(&refreshed));

    assert!(
        !store
            .bindings()
            .replace_sub_credential(&first.id, &combined, &combined, 1_500)
            .await
            .expect("reject stale credential expectation")
    );
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load after stale replacement")
            .expect("credential after stale replacement"),
        current,
        "a stale replacement leaves the ciphertext untouched"
    );
    assert_eq!(
        store
            .bindings()
            .get(&first.id)
            .await
            .expect("get after stale replacement")
            .expect("binding after stale replacement"),
        after_refresh,
        "a stale replacement leaves both refreshed timestamps untouched"
    );

    let before_revocation = store
        .bindings()
        .revocation_generation(&user.id, "phigros")
        .await
        .expect("generation before revoke");
    store
        .bindings()
        .revoke(
            &first.id,
            &fact(AuditAction::BindingRevoked, 1_300, "binding"),
            1_300,
        )
        .await
        .expect("revoke binding");
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("load after revoke"),
        None
    );
    let revoked = store
        .bindings()
        .find(&user.id, "phigros")
        .await
        .expect("find revoked")
        .expect("binding kept");
    assert_eq!(revoked.status, BindingStatus::Revoked);
    assert!(matches!(
        store
            .bindings()
            .upsert_with_credential(
                &with_credential,
                &wrong_sealed,
                &fact(AuditAction::BindingRebound, 1_300, "binding"),
                before_revocation,
                1_300,
            )
            .await,
        Err(RepoError::Conflict("binding revoked"))
    ));
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&first.id)
            .await
            .expect("stale flow credential"),
        None
    );

    let fresh = Binding {
        updated_at: 1_301,
        ..with_credential.clone()
    };
    let current_generation = store
        .bindings()
        .revocation_generation(&user.id, "phigros")
        .await
        .expect("generation after revoke");
    store
        .bindings()
        .upsert_with_credential(
            &fresh,
            &wrong_sealed,
            &fact(AuditAction::BindingRebound, 1_301, "binding"),
            current_generation,
            1_301,
        )
        .await
        .expect("flow started after revocation");
    store
        .bindings()
        .revoke(
            &first.id,
            &fact(AuditAction::BindingRevoked, 1_302, "binding"),
            1_302,
        )
        .await
        .expect("restore revoked binding");
    let revoked = store
        .bindings()
        .find(&user.id, "phigros")
        .await
        .expect("find revoked")
        .expect("binding kept");
    assert_eq!(revoked.status, BindingStatus::Revoked);
    assert!(matches!(
        store
            .bindings()
            .mark_needs_reauth(
                &BindingId::new(),
                "missing",
                &fact(AuditAction::BindingNeedsReauth, 1_400, "binding"),
                1_400
            )
            .await,
        Err(RepoError::NotFound)
    ));

    // The batch killswitch: one transaction, every non-revoked binding of this
    // user, and nothing belonging to anyone else.
    let other_user = User {
        id: UserId::new(),
        display_name: "contract-user-2".to_string(),
        role: UserRole::User,
        status: re0auth_api::ports::UserStatus::Active,
        created_at: 1_500,
        updated_at: 1_500,
    };
    store
        .users()
        .create(&other_user)
        .await
        .expect("create other user");
    let other = binding(
        other_user.id,
        BindingId::new(),
        BindingStatus::Active,
        1_500,
    );
    store
        .bindings()
        .upsert(&other, &fact(AuditAction::BindingCreated, 1_500, "binding"))
        .await
        .expect("other binding");
    let sealed_second = SealedSecret::new(
        1,
        vec![0x12; 12],
        vec![0x34; 44],
        vec![0x13; 12],
        vec![0x24; 32],
    )
    .expect("sealed secret");
    store
        .bindings()
        .store_sub_credential(&second.id, &sealed_second, 1_450)
        .await
        .expect("store second credential");

    let revoked_count = store
        .bindings()
        .revoke_all(
            &user.id,
            &fact(AuditAction::BindingRevoked, 1_500, "binding"),
            1_500,
        )
        .await
        .expect("revoke all");
    assert_eq!(
        revoked_count, 1,
        "only the still-active binding moves; the already-revoked one is skipped"
    );
    assert_eq!(
        store
            .bindings()
            .load_sub_credential(&second.id)
            .await
            .expect("load second after killswitch"),
        None,
        "the killswitch deletes every credential it covers"
    );
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phihub")
            .await
            .expect("find second")
            .expect("second kept")
            .status,
        BindingStatus::Revoked
    );
    assert_eq!(
        store
            .bindings()
            .find(&other_user.id, "phigros")
            .await
            .expect("find other")
            .expect("other kept")
            .status,
        BindingStatus::Active,
        "another user's binding must not be touched"
    );

    // Idempotent: a retry after an uncertain response reports zero, not an error.
    let again = store
        .bindings()
        .revoke_all(
            &user.id,
            &fact(AuditAction::BindingRevoked, 1_600, "binding"),
            1_600,
        )
        .await
        .expect("revoke all again");
    assert_eq!(again, 0);

    // Anonymization clears the upstream account identity from bindings revoked
    // long enough ago, leaves newer revocations and active bindings alone, and
    // is idempotent.
    let anonymized = store
        .bindings()
        .anonymize_revoked_before(1_400)
        .await
        .expect("anonymize");
    assert_eq!(
        anonymized, 1,
        "only the binding revoked at 1_300 is older than the 1_400 window"
    );
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phigros")
            .await
            .expect("find phigros")
            .expect("kept")
            .upstream_user_id,
        ANONYMIZED_UPSTREAM_USER_ID,
        "the upstream account identity must be gone"
    );
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phihub")
            .await
            .expect("find phihub")
            .expect("kept")
            .upstream_user_id,
        "upstream-user",
        "a revocation newer than the window is untouched"
    );
    assert_eq!(
        store
            .bindings()
            .find(&other_user.id, "phigros")
            .await
            .expect("find other")
            .expect("other kept")
            .upstream_user_id,
        "upstream-user",
        "an active binding is never anonymized"
    );
    let anonymized_again = store
        .bindings()
        .anonymize_revoked_before(1_400)
        .await
        .expect("anonymize again");
    assert_eq!(anonymized_again, 0, "a second sweep reports zero");

    assert!(store.users().delete(&user.id).await.expect("delete user"));
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phigros")
            .await
            .expect("binding after cascade"),
        None
    );
    assert_eq!(
        store
            .bindings()
            .find(&user.id, "phihub")
            .await
            .expect("second binding after cascade"),
        None
    );

    // G03 multi-account + update_meta + outbox + default auto-promotion.
    let mut primary = binding(
        other_user.id,
        BindingId::new(),
        BindingStatus::Active,
        1_600,
    );
    primary.upstream_id = "lxns".to_string();
    primary.upstream_user_id = "lx-1".to_string();
    primary.account_label = "Main".to_string();
    let secondary = Binding {
        id: BindingId::new(),
        upstream_user_id: "lx-2".to_string(),
        account_label: "Alt".to_string(),
        is_default: false,
        created_at: 1_610,
        updated_at: 1_610,
        ..primary.clone()
    };
    let s1 = SealedSecret::new(
        1,
        vec![0x21; 12],
        vec![0x31; 44],
        vec![0x41; 12],
        vec![0x51; 32],
    )
    .expect("sealed 1");
    let s2 = SealedSecret::new(
        1,
        vec![0x22; 12],
        vec![0x32; 44],
        vec![0x42; 12],
        vec![0x52; 32],
    )
    .expect("sealed 2");
    let stored_primary = store
        .bindings()
        .upsert_with_credential(
            &primary,
            &s1,
            &fact(AuditAction::BindingCreated, 1_600, "binding"),
            0,
            1_600,
        )
        .await
        .expect("primary lxns");
    assert!(stored_primary.is_default);
    let stored_secondary = store
        .bindings()
        .upsert_with_credential(
            &secondary,
            &s2,
            &fact(AuditAction::BindingCreated, 1_610, "binding"),
            0,
            1_610,
        )
        .await
        .expect("secondary lxns");
    assert!(!stored_secondary.is_default);

    let switched = store
        .bindings()
        .update_meta(&other_user.id, &secondary.id, Some("Sub"), true, 1_620)
        .await
        .expect("switch default");
    assert!(switched.is_default);
    assert_eq!(switched.account_label, "Sub");
    assert_eq!(
        store
            .bindings()
            .find(&other_user.id, "lxns")
            .await
            .expect("find default")
            .expect("some")
            .id,
        secondary.id
    );

    let outbox_item = re0auth_api::ports::PendingUpstreamRevocation {
        id: "outbox-1".to_string(),
        binding_id: secondary.id,
        upstream_id: "lxns".to_string(),
        sealed: s2,
        attempts: 0,
        next_retry_at: 1_630,
        last_error: Some("timeout".to_string()),
        created_at: 1_630,
        updated_at: 1_630,
    };
    let promoted = store
        .bindings()
        .revoke_with_outbox(
            &secondary.id,
            Some(&outbox_item),
            &fact(AuditAction::BindingRevoked, 1_630, "binding"),
            1_630,
        )
        .await
        .expect("revoke with outbox");
    assert_eq!(promoted, Some(primary.id));
    assert_eq!(
        store
            .bindings()
            .find(&other_user.id, "lxns")
            .await
            .expect("find promoted")
            .expect("some")
            .id,
        primary.id
    );
    let due = store
        .upstream_revocations()
        .list_due(1_630, 10)
        .await
        .expect("due outbox");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].id, "outbox-1");
    store
        .upstream_revocations()
        .delete("outbox-1")
        .await
        .expect("delete outbox");
    assert!(
        store
            .upstream_revocations()
            .list_due(1_700, 10)
            .await
            .expect("empty")
            .is_empty()
    );
}
