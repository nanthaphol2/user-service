//! HTTP routes and handlers for users, passwords, consents, and login.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRequest, FromRequestParts, State},
    http::StatusCode,
    routing::{get, post, put},
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    domain::{Consent, ConsentInput, ConsentPurpose, Password, User, Username},
    error::AppError,
    password::PasswordService,
    repo::UserRepository,
};

/// Page size used when the client does not send `limit`.
const DEFAULT_PAGE_SIZE: u32 = 20;
/// Largest page size a client may request.
const MAX_PAGE_SIZE: u32 = 100;

/// Shared state handed to every handler.
///
/// Generic over the repository so tests can use the in-memory implementation.
/// Python comparison: like dependency injection of a repository object, but
/// resolved at compile time with no runtime dispatch.
pub struct AppState<R> {
    repo: Arc<R>,
    passwords: PasswordService,
}

impl<R> AppState<R> {
    /// Build the state from a repository and a password service.
    pub fn new(repo: Arc<R>, passwords: PasswordService) -> Self {
        Self { repo, passwords }
    }
}

// Written by hand because `#[derive(Clone)]` would wrongly require `R: Clone`;
// only the `Arc` is cloned, never the repository itself.
impl<R> Clone for AppState<R> {
    fn clone(&self) -> Self {
        Self {
            repo: Arc::clone(&self.repo),
            passwords: self.passwords.clone(),
        }
    }
}

/// `axum::Json`, but rejections become `AppError` so they get the JSON error body.
#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct AppJson<T>(pub T);

/// `axum::extract::Path` with `AppError` rejections (e.g. 400 for a non-UUID id).
#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(AppError))]
pub struct AppPath<T>(pub T);

/// `axum::extract::Query` with `AppError` rejections.
#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct AppQuery<T>(pub T);

/// Body of `POST /users`.
#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    username: Username,
    password: Password,
    consents: Vec<ConsentInput>,
}

/// Query string of `GET /users`.
#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    limit: Option<u32>,
    after: Option<Uuid>,
}

/// Response of `GET /users`.
#[derive(Debug, Serialize)]
pub struct UserPage {
    items: Vec<User>,
    /// Pass as `after` to fetch the next page; `null` on the last page.
    next_cursor: Option<Uuid>,
}

/// Body of `PATCH /users/{id}`.
#[derive(Debug, Deserialize)]
pub struct UpdateUserRequest {
    username: Username,
}

/// Body of `PUT /users/{id}/password`.
#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    /// Not policy-checked: it only has to match the stored hash.
    current_password: SecretString,
    new_password: Password,
}

/// Body of `POST /auth/login`.
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// Not validated as `Username`, so a malformed name gets 401 like any wrong one.
    username: String,
    password: SecretString,
}

/// Build the API router.
///
/// `::<R>` ("turbofish") picks the concrete repository type for each generic handler.
pub fn router<R: UserRepository>(state: AppState<R>) -> Router {
    Router::new()
        .route("/users", post(create_user::<R>).get(list_users::<R>))
        .route(
            "/users/{id}",
            get(get_user::<R>)
                .patch(update_user::<R>)
                .delete(delete_user::<R>),
        )
        .route("/users/{id}/password", put(change_password::<R>))
        .route(
            "/users/{id}/consents",
            get(current_consents::<R>).post(add_consent::<R>),
        )
        .route("/users/{id}/consents/history", get(consent_history::<R>))
        .route("/auth/login", post(login::<R>))
        .with_state(state)
}

/// `POST /users`: register a user. The privacy policy must be among the granted consents.
async fn create_user<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppJson(request): AppJson<CreateUserRequest>,
) -> Result<(StatusCode, Json<User>), AppError> {
    let privacy_granted = request
        .consents
        .iter()
        .any(|consent| consent.purpose == ConsentPurpose::PrivacyPolicy && consent.granted);
    if !privacy_granted {
        return Err(AppError::Validation(
            "consent to privacy_policy is required".to_owned(),
        ));
    }
    let password_hash = state.passwords.hash(request.password).await?;
    let user = state
        .repo
        .create_user(&request.username, &password_hash, &request.consents)
        .await?;
    Ok((StatusCode::CREATED, Json(user)))
}

/// `GET /users`: list active users with keyset pagination.
async fn list_users<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppQuery(query): AppQuery<ListUsersQuery>,
) -> Result<Json<UserPage>, AppError> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(AppError::Validation(format!(
            "limit must be between 1 and {MAX_PAGE_SIZE}"
        )));
    }
    // Fetch one extra row: if it comes back, another page exists. That avoids a COUNT query.
    let mut items = state.repo.list_users(query.after, limit + 1).await?;
    let next_cursor = if items.len() > limit as usize {
        items.truncate(limit as usize);
        items.last().map(|user| user.id)
    } else {
        None
    };
    Ok(Json(UserPage { items, next_cursor }))
}

/// `GET /users/{id}`.
async fn get_user<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
) -> Result<Json<User>, AppError> {
    state
        .repo
        .find_user(id)
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

/// `PATCH /users/{id}`: change the username.
async fn update_user<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
    AppJson(request): AppJson<UpdateUserRequest>,
) -> Result<Json<User>, AppError> {
    state
        .repo
        .update_username(id, &request.username)
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

/// `PUT /users/{id}/password`: change the password after checking the current one.
async fn change_password<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
    AppJson(request): AppJson<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    let stored_hash = state
        .repo
        .find_password_hash(id)
        .await?
        .ok_or(AppError::NotFound)?;
    if !state
        .passwords
        .verify(request.current_password, Some(stored_hash))
        .await?
    {
        return Err(AppError::Unauthorized);
    }
    let new_hash = state.passwords.hash(request.new_password).await?;
    if state.repo.update_password_hash(id, &new_hash).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

/// `DELETE /users/{id}`: soft delete.
async fn delete_user<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
) -> Result<StatusCode, AppError> {
    if state.repo.soft_delete(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

/// `GET /users/{id}/consents`: latest consent per purpose.
async fn current_consents<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
) -> Result<Json<Vec<Consent>>, AppError> {
    state
        .repo
        .current_consents(id)
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

/// `GET /users/{id}/consents/history`: every consent action, newest first.
async fn consent_history<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
) -> Result<Json<Vec<Consent>>, AppError> {
    state
        .repo
        .consent_history(id)
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

/// `POST /users/{id}/consents`: record a grant or withdrawal.
async fn add_consent<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppPath(id): AppPath<Uuid>,
    AppJson(consent): AppJson<ConsentInput>,
) -> Result<(StatusCode, Json<Consent>), AppError> {
    let recorded = state
        .repo
        .add_consent(id, &consent)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok((StatusCode::CREATED, Json(recorded)))
}

/// `POST /auth/login`: verify credentials and return the user.
///
/// Unknown users still go through a full hash check, so timing does not reveal
/// which usernames exist.
async fn login<R: UserRepository>(
    State(state): State<AppState<R>>,
    AppJson(request): AppJson<LoginRequest>,
) -> Result<Json<User>, AppError> {
    let credentials = state.repo.find_credentials(&request.username).await?;
    // `unzip` on an Option turns `Option<(A, B)>` into `(Option<A>, Option<B>)`.
    let (user, stored_hash) = credentials
        .map(|found| (found.user, found.password_hash))
        .unzip();
    if state
        .passwords
        .verify(request.password, stored_hash)
        .await?
    {
        user.map(Json).ok_or(AppError::Unauthorized)
    } else {
        Err(AppError::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Method, Request, header},
    };
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::{password::test_params, repo::memory::InMemoryRepo};

    const PASSWORD: &str = "s3cret-pass";

    /// Router on a fresh mock, plus a handle to the mock for direct inspection.
    fn app() -> (Router, Arc<InMemoryRepo>) {
        let repo = Arc::new(InMemoryRepo::default());
        let passwords = PasswordService::new(test_params()).expect("password service builds");
        (router(AppState::new(Arc::clone(&repo), passwords)), repo)
    }

    /// Run one request and return the status and JSON body (`Null` if empty).
    /// Every response is also checked for leaked password hashes.
    async fn request(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("router is infallible");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body is readable")
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("password_hash") && !text.contains("$argon2"),
            "{text}"
        );
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("body is JSON")
        };
        (status, body)
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let builder = Request::builder().method(method).uri(uri);
        let req = match body {
            Some(json) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json.to_string())),
            None => builder.body(Body::empty()),
        };
        request(app, req.expect("valid request")).await
    }

    fn register_body(username: &str) -> Value {
        json!({
            "username": username,
            "password": PASSWORD,
            "consents": [{ "purpose": "privacy_policy", "policy_version": "v1", "granted": true }]
        })
    }

    /// Register a user with valid input and return its id.
    async fn create_user(app: &Router, username: &str) -> String {
        let (status, body) = send(app, Method::POST, "/users", Some(register_body(username))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().expect("id is a string").to_owned()
    }

    async fn login(app: &Router, username: &str, password: &str) -> (StatusCode, Value) {
        let body = json!({ "username": username, "password": password });
        send(app, Method::POST, "/auth/login", Some(body)).await
    }

    async fn delete(app: &Router, id: &str) -> StatusCode {
        send(app, Method::DELETE, &format!("/users/{id}"), None)
            .await
            .0
    }

    async fn post_consent(
        app: &Router,
        id: &str,
        purpose: &str,
        granted: bool,
    ) -> (StatusCode, Value) {
        let body = json!({ "purpose": purpose, "policy_version": "v2", "granted": granted });
        send(
            app,
            Method::POST,
            &format!("/users/{id}/consents"),
            Some(body),
        )
        .await
    }

    fn unknown_id() -> String {
        Uuid::now_v7().to_string()
    }

    /// Ids for a missing user and a soft-deleted user: the two "not found" cases.
    async fn missing_and_deleted_ids(app: &Router) -> [String; 2] {
        let deleted = create_user(app, "ghost").await;
        assert_eq!(delete(app, &deleted).await, StatusCode::NO_CONTENT);
        [unknown_id(), deleted]
    }

    // ---- POST /users ----

    #[tokio::test]
    async fn t01_create_user_returns_created_user() {
        let (app, _) = app();

        let (status, body) = send(&app, Method::POST, "/users", Some(register_body("alice"))).await;

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["username"], "alice");
        assert!(
            body["id"]
                .as_str()
                .is_some_and(|id| Uuid::parse_str(id).is_ok())
        );
        assert!(body["created_at"].is_string() && body["updated_at"].is_string());
    }

    #[tokio::test]
    async fn t02_create_user_requires_privacy_consent() {
        let (app, _) = app();
        let consent_variants = [
            json!([]),
            json!([{ "purpose": "marketing", "policy_version": "v1", "granted": true }]),
            json!([{ "purpose": "privacy_policy", "policy_version": "v1", "granted": false }]),
        ];

        for consents in consent_variants {
            let body = json!({ "username": "alice", "password": PASSWORD, "consents": consents });
            let (status, response) = send(&app, Method::POST, "/users", Some(body)).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(response["error"], "consent to privacy_policy is required");
        }
    }

    #[tokio::test]
    async fn t03_create_user_rejects_invalid_username() {
        let (app, _) = app();

        for username in ["ab", "has space", "bad-char!", &"a".repeat(33)] {
            let (status, body) =
                send(&app, Method::POST, "/users", Some(register_body(username))).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{username}");
            assert!(
                body["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("username"))
            );
        }
    }

    #[tokio::test]
    async fn t04_create_user_rejects_invalid_password() {
        let (app, _) = app();

        for password in ["short", &"p".repeat(129)] {
            let mut body = register_body("alice");
            body["password"] = json!(password);
            let (status, response) = send(&app, Method::POST, "/users", Some(body)).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert!(
                response["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("password"))
            );
        }
    }

    #[tokio::test]
    async fn t05_create_user_rejects_duplicate_username_case_insensitive() {
        let (app, _) = app();
        create_user(&app, "alice").await;

        let (status, body) = send(&app, Method::POST, "/users", Some(register_body("ALICE"))).await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "username already taken");
    }

    #[tokio::test]
    async fn t06_create_user_reuses_username_of_deleted_user() {
        let (app, _) = app();
        let old_id = create_user(&app, "alice").await;
        assert_eq!(delete(&app, &old_id).await, StatusCode::NO_CONTENT);

        let (status, body) = send(&app, Method::POST, "/users", Some(register_body("alice"))).await;

        assert_eq!(status, StatusCode::CREATED);
        assert_ne!(body["id"], old_id);
    }

    #[tokio::test]
    async fn t07_create_user_rejects_malformed_json_and_missing_fields() {
        let (app, _) = app();
        let malformed = Request::builder()
            .method(Method::POST)
            .uri("/users")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{not json"))
            .expect("valid request");

        let (malformed_status, malformed_body) = request(&app, malformed).await;
        let (missing_status, _) = send(
            &app,
            Method::POST,
            "/users",
            Some(json!({ "username": "alice" })),
        )
        .await;

        assert_eq!(malformed_status, StatusCode::BAD_REQUEST);
        assert!(malformed_body["error"].is_string());
        assert_eq!(missing_status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // ---- GET /users ----

    #[tokio::test]
    async fn t08_list_users_paginates_with_cursor() {
        let (app, _) = app();
        for name in ["alice", "bob", "carol"] {
            create_user(&app, name).await;
        }

        let (first_status, first) = send(&app, Method::GET, "/users?limit=2", None).await;
        let cursor = first["next_cursor"]
            .as_str()
            .expect("cursor on first page")
            .to_owned();
        let (second_status, second) = send(
            &app,
            Method::GET,
            &format!("/users?limit=2&after={cursor}"),
            None,
        )
        .await;

        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(first["items"].as_array().map(Vec::len), Some(2));
        assert_eq!(first["items"][1]["id"], cursor);
        assert_eq!(second_status, StatusCode::OK);
        assert_eq!(second["items"].as_array().map(Vec::len), Some(1));
        assert!(second["next_cursor"].is_null());
    }

    #[tokio::test]
    async fn t09_list_users_hides_deleted_users() {
        let (app, _) = app();
        create_user(&app, "alice").await;
        let deleted = create_user(&app, "bob").await;
        delete(&app, &deleted).await;

        let (status, body) = send(&app, Method::GET, "/users", None).await;

        assert_eq!(status, StatusCode::OK);
        let names: Vec<&str> = body["items"]
            .as_array()
            .expect("items array")
            .iter()
            .filter_map(|user| user["username"].as_str())
            .collect();
        assert_eq!(names, ["alice"]);
    }

    #[tokio::test]
    async fn t10_list_users_rejects_out_of_range_limit() {
        let (app, _) = app();

        for uri in ["/users?limit=0", "/users?limit=101"] {
            let (status, body) = send(&app, Method::GET, uri, None).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}");
            assert_eq!(body["error"], "limit must be between 1 and 100");
        }
    }

    // ---- GET /users/{id} ----

    #[tokio::test]
    async fn t11_get_user_returns_user() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;

        let (status, body) = send(&app, Method::GET, &format!("/users/{id}"), None).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], id);
        assert_eq!(body["username"], "alice");
    }

    #[tokio::test]
    async fn t12_get_user_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            let (status, body) = send(&app, Method::GET, &format!("/users/{id}"), None).await;

            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body["error"], "resource not found");
        }
    }

    #[tokio::test]
    async fn t13_get_user_rejects_non_uuid_id() {
        let (app, _) = app();

        let (status, body) = send(&app, Method::GET, "/users/not-a-uuid", None).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());
    }

    // ---- PATCH /users/{id} ----

    #[tokio::test]
    async fn t14_update_user_changes_username() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        let (_, before) = send(&app, Method::GET, &format!("/users/{id}"), None).await;

        let (status, body) = send(
            &app,
            Method::PATCH,
            &format!("/users/{id}"),
            Some(json!({ "username": "alice2" })),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["username"], "alice2");
        // RFC 3339 timestamps with the same offset sort lexicographically.
        assert!(body["updated_at"].as_str() >= before["updated_at"].as_str());
        assert_eq!(login(&app, "alice2", PASSWORD).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn t15_update_user_rejects_username_taken_by_other() {
        let (app, _) = app();
        create_user(&app, "alice").await;
        let id = create_user(&app, "bob").await;

        let (status, _) = send(
            &app,
            Method::PATCH,
            &format!("/users/{id}"),
            Some(json!({ "username": "Alice" })),
        )
        .await;

        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn t16_update_user_rejects_invalid_username() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;

        let (status, _) = send(
            &app,
            Method::PATCH,
            &format!("/users/{id}"),
            Some(json!({ "username": "x" })),
        )
        .await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn t17_update_user_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            let body = Some(json!({ "username": "newname" }));
            let (status, _) = send(&app, Method::PATCH, &format!("/users/{id}"), body).await;

            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }

    // ---- PUT /users/{id}/password ----

    fn change_password_body(current: &str, new: &str) -> Option<Value> {
        Some(json!({ "current_password": current, "new_password": new }))
    }

    #[tokio::test]
    async fn t18_change_password_succeeds_with_correct_current_password() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;

        let (status, body) = send(
            &app,
            Method::PUT,
            &format!("/users/{id}/password"),
            change_password_body(PASSWORD, "brand-new-pass"),
        )
        .await;

        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(body.is_null());
        assert_eq!(
            login(&app, "alice", "brand-new-pass").await.0,
            StatusCode::OK
        );
        assert_eq!(
            login(&app, "alice", PASSWORD).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn t19_change_password_rejects_wrong_current_password() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;

        let (status, body) = send(
            &app,
            Method::PUT,
            &format!("/users/{id}/password"),
            change_password_body("wrong-pass", "brand-new-pass"),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid credentials");
        assert_eq!(login(&app, "alice", PASSWORD).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn t20_change_password_rejects_invalid_new_password() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;

        let (status, _) = send(
            &app,
            Method::PUT,
            &format!("/users/{id}/password"),
            change_password_body(PASSWORD, "short"),
        )
        .await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn t21_change_password_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            let (status, _) = send(
                &app,
                Method::PUT,
                &format!("/users/{id}/password"),
                change_password_body(PASSWORD, "brand-new-pass"),
            )
            .await;

            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }

    // ---- DELETE /users/{id} ----

    #[tokio::test]
    async fn t22_delete_user_is_soft_delete() {
        let (app, repo) = app();
        let id = create_user(&app, "alice").await;

        let status = delete(&app, &id).await;

        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            send(&app, Method::GET, &format!("/users/{id}"), None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let row = repo
            .stored_user(Uuid::parse_str(&id).expect("uuid"))
            .expect("row is kept after soft delete");
        assert!(row.deleted_at.is_some());
    }

    #[tokio::test]
    async fn t23_delete_user_twice_or_unknown_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            assert_eq!(delete(&app, &id).await, StatusCode::NOT_FOUND);
        }
    }

    // ---- GET /users/{id}/consents ----

    #[tokio::test]
    async fn t24_current_consents_returns_latest_per_purpose() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        post_consent(&app, &id, "marketing", true).await;
        post_consent(&app, &id, "marketing", false).await;

        let (status, body) = send(&app, Method::GET, &format!("/users/{id}/consents"), None).await;

        assert_eq!(status, StatusCode::OK);
        let consents = body.as_array().expect("array");
        assert_eq!(consents.len(), 2);
        let granted_for = |purpose: &str| {
            consents
                .iter()
                .find(|c| c["purpose"] == purpose)
                .map(|c| c["granted"].clone())
        };
        assert_eq!(granted_for("marketing"), Some(json!(false)));
        assert_eq!(granted_for("privacy_policy"), Some(json!(true)));
    }

    #[tokio::test]
    async fn t25_current_consents_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            let (status, _) = send(&app, Method::GET, &format!("/users/{id}/consents"), None).await;

            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }

    // ---- GET /users/{id}/consents/history ----

    #[tokio::test]
    async fn t26_consent_history_lists_all_newest_first() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        post_consent(&app, &id, "marketing", true).await;
        post_consent(&app, &id, "marketing", false).await;

        let (status, body) = send(
            &app,
            Method::GET,
            &format!("/users/{id}/consents/history"),
            None,
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let actions: Vec<(&str, bool)> = body
            .as_array()
            .expect("array")
            .iter()
            .map(|c| {
                let purpose = c["purpose"].as_str().expect("purpose");
                (purpose, c["granted"].as_bool().expect("granted"))
            })
            .collect();
        assert_eq!(
            actions,
            [
                ("marketing", false),
                ("marketing", true),
                ("privacy_policy", true)
            ]
        );
    }

    #[tokio::test]
    async fn t27_consent_history_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            let uri = format!("/users/{id}/consents/history");
            assert_eq!(
                send(&app, Method::GET, &uri, None).await.0,
                StatusCode::NOT_FOUND
            );
        }
    }

    // ---- POST /users/{id}/consents ----

    #[tokio::test]
    async fn t28_add_consent_appends_grant_and_withdrawal() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        let history_len = || async {
            let uri = format!("/users/{id}/consents/history");
            send(&app, Method::GET, &uri, None)
                .await
                .1
                .as_array()
                .map(Vec::len)
        };

        let (grant_status, grant) = post_consent(&app, &id, "analytics", true).await;
        let (withdraw_status, withdraw) = post_consent(&app, &id, "analytics", false).await;

        assert_eq!(grant_status, StatusCode::CREATED);
        assert_eq!(grant["purpose"], "analytics");
        assert_eq!(grant["policy_version"], "v2");
        assert_eq!(grant["granted"], true);
        assert_eq!(withdraw_status, StatusCode::CREATED);
        assert_eq!(withdraw["granted"], false);
        assert_eq!(history_len().await, Some(3));
    }

    #[tokio::test]
    async fn t29_add_consent_rejects_invalid_input() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        let uri = format!("/users/{id}/consents");
        let invalid_bodies = [
            json!({ "purpose": "selling_data", "policy_version": "v1", "granted": true }),
            json!({ "purpose": "marketing", "policy_version": "", "granted": true }),
            json!({ "purpose": "marketing", "policy_version": "v1" }),
        ];

        for body in invalid_bodies {
            let (status, _) = send(&app, Method::POST, &uri, Some(body.clone())).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        }
    }

    #[tokio::test]
    async fn t30_add_consent_missing_or_deleted_is_not_found() {
        let (app, _) = app();

        for id in missing_and_deleted_ids(&app).await {
            assert_eq!(
                post_consent(&app, &id, "marketing", true).await.0,
                StatusCode::NOT_FOUND
            );
        }
    }

    // ---- POST /auth/login ----

    #[tokio::test]
    async fn t31_login_succeeds_case_insensitive_username() {
        let (app, _) = app();
        let id = create_user(&app, "Alice").await;

        let (status, body) = login(&app, "aLICE", PASSWORD).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], id);
        assert_eq!(body["username"], "Alice");
    }

    #[tokio::test]
    async fn t32_login_rejects_wrong_password() {
        let (app, _) = app();
        create_user(&app, "alice").await;

        let (status, body) = login(&app, "alice", "wrong-pass").await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid credentials");
    }

    #[tokio::test]
    async fn t33_login_unknown_user_is_indistinguishable_from_wrong_password() {
        let (app, _) = app();
        create_user(&app, "alice").await;

        let wrong_password = login(&app, "alice", "wrong-pass").await;
        let unknown_user = login(&app, "nobody", "wrong-pass").await;

        assert_eq!(unknown_user, wrong_password);
    }

    #[tokio::test]
    async fn t34_login_rejects_deleted_user() {
        let (app, _) = app();
        let id = create_user(&app, "alice").await;
        delete(&app, &id).await;

        let (status, _) = login(&app, "alice", PASSWORD).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
