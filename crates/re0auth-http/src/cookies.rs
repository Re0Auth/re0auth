//! Cookie construction for the two browser lanes.
//!
//! Session cookies authenticate; the login-intent cookie only proves that the
//! callback belongs to the browser that started the login (INV-LOGIN-05). Both
//! are built here so no call site can forget `Path`, `SameSite` or `Secure`.

use axum::http::{HeaderMap, header};
use axum::response::Response;
use cookie::{Cookie, SameSite};
use re0auth_app::auth::CreatedSession;

use crate::parsers::cookie_value;

pub(crate) fn with_session_cookies(
    state: &crate::AppState,
    created: CreatedSession,
    mut response: Response,
) -> Response {
    let secure = state.auth.secure_cookies();
    let max_age = created
        .session
        .absolute_expires_at
        .saturating_sub(created.session.created_at);
    append_set_cookie(
        &mut response,
        session_set_cookie(
            session_cookie_name(secure),
            &created.cookie,
            max_age,
            secure,
            true,
        ),
    );
    append_set_cookie(
        &mut response,
        session_set_cookie(
            csrf_cookie_name(secure),
            &created.csrf_token,
            max_age,
            secure,
            false,
        ),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) fn clear_session_cookies(response: &mut Response, secure: bool) {
    append_set_cookie(
        response,
        session_set_cookie(session_cookie_name(secure), "", 0, secure, true),
    );
    append_set_cookie(
        response,
        session_set_cookie(csrf_cookie_name(secure), "", 0, secure, false),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
}

/// How long a login may take between the redirect and the callback.
const LOGIN_INTENT_TTL_SECS: i64 = 600;

const LOGIN_INTENT_COOKIE: &str = "re0auth_login";
const LOGIN_INTENT_COOKIE_HOST: &str = "__Host-re0auth_login";

const ONBOARDING_TTL_SECS: i64 = 600;
const ONBOARDING_COOKIE: &str = "re0auth_onboarding";
const ONBOARDING_COOKIE_HOST: &str = "__Host-re0auth_onboarding";

const SESSION_COOKIE: &str = "re0auth_session";
const SESSION_COOKIE_HOST: &str = "__Host-re0auth_session";
const CSRF_COOKIE: &str = "re0auth_csrf";
const CSRF_COOKIE_HOST: &str = "__Host-re0auth_csrf";

/// `__Host-` 阻止子域覆盖同名 Cookie
#[must_use]
pub(crate) fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        SESSION_COOKIE_HOST
    } else {
        SESSION_COOKIE
    }
}

#[must_use]
pub(crate) fn csrf_cookie_name(secure: bool) -> &'static str {
    if secure {
        CSRF_COOKIE_HOST
    } else {
        CSRF_COOKIE
    }
}

/// `__Host-` pins the cookie to this origin: no `Domain`, `Path=/`, `Secure`.
///
/// The plain name is used only when the issuer is not https, where browsers
/// reject the prefix.
fn login_intent_name(secure: bool) -> &'static str {
    if secure {
        LOGIN_INTENT_COOKIE_HOST
    } else {
        LOGIN_INTENT_COOKIE
    }
}

pub(crate) fn login_intent_cookie(secure: bool, state: &str) -> Cookie<'static> {
    let mut cookie = Cookie::new(login_intent_name(secure).to_string(), state.to_string());
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(cookie::time::Duration::seconds(LOGIN_INTENT_TTL_SECS));
    cookie.set_secure(secure);
    cookie
}

/// INV-LOGIN-05: the callback must present the state this browser was issued.
pub(crate) fn login_intent_from(headers: &HeaderMap, secure: bool) -> Option<String> {
    cookie_value(headers, login_intent_name(secure))
}

fn onboarding_cookie_name(secure: bool) -> &'static str {
    if secure {
        ONBOARDING_COOKIE_HOST
    } else {
        ONBOARDING_COOKIE
    }
}

pub(crate) fn onboarding_cookie(secure: bool, ticket: &str) -> Cookie<'static> {
    session_set_cookie(
        onboarding_cookie_name(secure),
        ticket,
        ONBOARDING_TTL_SECS,
        secure,
        true,
    )
}

pub(crate) fn onboarding_ticket_from(headers: &HeaderMap, secure: bool) -> Option<String> {
    cookie_value(headers, onboarding_cookie_name(secure))
}

pub(crate) fn clear_onboarding_cookie(response: &mut Response, secure: bool) {
    append_set_cookie(
        response,
        session_set_cookie(onboarding_cookie_name(secure), "", 0, secure, true),
    );
}

/// Builds a session-family cookie.
///
/// Every attribute is set here rather than at the call site, so a cookie cannot
/// ship without `Path`, `SameSite` or an expiry. The value is written as-is: it
/// is a URL-safe base64 token that our own parser hashes, so percent-encoding it
/// would change the value the client sends back.
pub(crate) fn session_set_cookie(
    name: &str,
    value: &str,
    max_age: i64,
    secure: bool,
    http_only: bool,
) -> Cookie<'static> {
    let mut cookie = Cookie::new(name.to_string(), value.to_string());
    cookie.set_path("/");
    cookie.set_http_only(http_only);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(cookie::time::Duration::seconds(max_age));
    cookie.set_secure(secure);
    cookie
}

pub(crate) fn append_set_cookie(response: &mut Response, cookie: Cookie<'_>) {
    if let Ok(value) = header::HeaderValue::from_str(&cookie.to_string()) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secure_session_cookie_carries_the_host_prefix() {
        // 子域无法用 __Host- 名覆盖，这正是前缀的意义
        assert_eq!(session_cookie_name(true), "__Host-re0auth_session");
        assert_eq!(csrf_cookie_name(true), "__Host-re0auth_csrf");
        assert_eq!(session_cookie_name(false), "re0auth_session");
        assert_eq!(csrf_cookie_name(false), "re0auth_csrf");
    }

    #[test]
    fn a_host_prefixed_cookie_is_secure_and_path_rooted() {
        for secure in [true, false] {
            let cookie = session_set_cookie(session_cookie_name(secure), "v", 60, secure, true);
            assert_eq!(cookie.path(), Some("/"));
            assert_eq!(cookie.http_only(), Some(true));
            assert_eq!(cookie.same_site(), Some(SameSite::Lax));
            assert_eq!(cookie.secure(), Some(secure));
            if secure {
                assert_eq!(cookie.domain(), None, "__Host- forbids a Domain attribute");
            }
        }
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn the_host_prefix_tracks_the_secure_flag(secure in any::<bool>()) {
            prop_assert_eq!(session_cookie_name(secure).starts_with("__Host-"), secure);
            prop_assert_eq!(csrf_cookie_name(secure).starts_with("__Host-"), secure);
        }

        #[test]
        fn every_session_cookie_carries_the_same_attributes(
            name in "[A-Za-z0-9_-]{1,20}",
            value in "[A-Za-z0-9._~-]{0,40}",
            max_age in 0i64..1_000_000,
            secure in any::<bool>(),
            http_only in any::<bool>(),
        ) {
            let cookie = session_set_cookie(&name, &value, max_age, secure, http_only);
            prop_assert_eq!(cookie.path(), Some("/"));
            prop_assert_eq!(cookie.http_only(), Some(http_only));
            prop_assert_eq!(cookie.same_site(), Some(SameSite::Lax));
            prop_assert_eq!(cookie.secure(), Some(secure));
            prop_assert_eq!(cookie.domain(), None);
            prop_assert_eq!(
                cookie.max_age(),
                Some(cookie::time::Duration::seconds(max_age))
            );
        }

        #[test]
        fn the_login_intent_cookie_is_scoped_to_the_browser(
            secure in any::<bool>(),
            state in "[A-Za-z0-9_-]{0,64}",
        ) {
            let cookie = login_intent_cookie(secure, &state);
            prop_assert_eq!(cookie.name().starts_with("__Host-"), secure);
            prop_assert_eq!(cookie.path(), Some("/"));
            prop_assert_eq!(cookie.http_only(), Some(true));
            prop_assert_eq!(cookie.same_site(), Some(SameSite::Lax));
            prop_assert_eq!(cookie.secure(), Some(secure));
            prop_assert_eq!(cookie.max_age(), Some(cookie::time::Duration::seconds(600)));
        }
    }
}
