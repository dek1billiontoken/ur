//! Rust baseline for examples/backend_api/SPEC.md (axum + tokio-postgres).

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderValue, Method, Request, Response, StatusCode};
use blake2::digest::{consts::U32, Digest, KeyInit, Mac};
use blake2::{Blake2b, Blake2bMac};
use deadpool_postgres::{Manager, Pool};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const MAX_BODY: usize = 65536;
const NOTE_COLS: &str = "id, title, body, floor(extract(epoch FROM created_at))::bigint";

struct App {
    db: Pool,
    token_ttl: i64,
    kdf_rounds: u32,
}

struct ApiErr {
    status: u16,
    code: &'static str,
    message: &'static str,
    allow: Option<&'static str>,
}

fn err(status: u16, code: &'static str, message: &'static str) -> ApiErr {
    ApiErr { status, code, message, allow: None }
}
fn bad(message: &'static str) -> ApiErr {
    err(400, "invalid_input", message)
}
fn not_found() -> ApiErr {
    err(404, "not_found", "not found")
}
fn unauthorized() -> ApiErr {
    err(401, "unauthorized", "a valid token is required")
}
fn bad_credentials() -> ApiErr {
    err(401, "invalid_credentials", "wrong username or password")
}
fn too_large() -> ApiErr {
    err(413, "body_too_large", "body is too large")
}
fn internal<E: std::fmt::Display>(e: E) -> ApiErr {
    eprintln!("internal error: {e}");
    err(500, "internal", "internal error")
}

type Reply = Result<(u16, Option<Vec<u8>>), ApiErr>;

fn reply<T: Serialize>(status: u16, v: &T) -> Reply {
    Ok((status, Some(serde_json::to_vec(v).map_err(internal)?)))
}

#[derive(Serialize)]
struct Note {
    id: i64,
    title: String,
    body: Option<String>,
    created_at: i64,
}

impl Note {
    fn from_row(r: &tokio_postgres::Row) -> Note {
        Note { id: r.get(0), title: r.get(1), body: r.get(2), created_at: r.get(3) }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn kdf(password: &[u8], salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut key = [0u8; 20];
    key[..16].copy_from_slice(salt);
    key[16..].copy_from_slice(&rounds.to_le_bytes());
    let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&key).expect("key length");
    Mac::update(&mut mac, password);
    let mut state: [u8; 32] = mac.finalize().into_bytes().into();
    let mut step = [0u8; 52];
    step[32..48].copy_from_slice(salt);
    for r in 0..rounds.max(1) {
        step[..32].copy_from_slice(&state);
        step[48..].copy_from_slice(&r.to_le_bytes());
        state = Blake2b::<U32>::digest(step).into();
    }
    state
}

async fn kdf_blocking(password: String, salt: [u8; 16], rounds: u32) -> Result<[u8; 32], ApiErr> {
    tokio::task::spawn_blocking(move || kdf(password.as_bytes(), &salt, rounds)).await.map_err(internal)
}

fn random<const N: usize>() -> Result<[u8; N], ApiErr> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(internal)?;
    Ok(b)
}

fn token_hash(token: &str) -> String {
    hex(&Blake2b::<U32>::digest(token.as_bytes()))
}

fn object(raw: &[u8]) -> Result<Map<String, Value>, ApiErr> {
    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(bad("body must be an object")),
        Err(_) => Err(err(400, "invalid_json", "body is not valid JSON")),
    }
}

fn text<'a>(m: &'a Map<String, Value>, key: &str) -> Result<&'a str, ApiErr> {
    match m.get(key) {
        Some(Value::String(s)) if !s.contains('\0') => Ok(s),
        _ => Err(bad("a string field is missing or invalid")),
    }
}

fn valid_name(s: &str) -> bool {
    (3..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

async fn signup(app: &App, raw: &[u8]) -> Reply {
    let m = object(raw)?;
    let (name, pw) = (text(&m, "username")?, text(&m, "password")?);
    if !valid_name(name) || !(8..=128).contains(&pw.len()) {
        return Err(bad("invalid username or password"));
    }
    let salt: [u8; 16] = random()?;
    let hash = kdf_blocking(pw.to_string(), salt, app.kdf_rounds).await?;
    let stored = format!("isurus-kdf${}${}${}", app.kdf_rounds, hex(&salt), hex(&hash));
    let db = app.db.get().await.map_err(internal)?;
    let st = db
        .prepare_cached(
            "INSERT INTO users (username, password_hash) VALUES ($1, $2) \
             ON CONFLICT (username) DO NOTHING RETURNING id",
        )
        .await
        .map_err(internal)?;
    match db.query_opt(&st, &[&name, &stored]).await.map_err(internal)? {
        Some(row) => reply(201, &json!({"id": row.get::<_, i64>(0), "username": name})),
        None => Err(err(409, "username_taken", "username is taken")),
    }
}

async fn login(app: &App, raw: &[u8]) -> Reply {
    let m = object(raw)?;
    let (name, pw) = (text(&m, "username")?, text(&m, "password")?);
    if !valid_name(name) || pw.len() > 128 {
        return Err(bad_credentials());
    }
    let row = {
        let db = app.db.get().await.map_err(internal)?;
        let st = db
            .prepare_cached("SELECT id, password_hash FROM users WHERE username = $1")
            .await
            .map_err(internal)?;
        db.query_opt(&st, &[&name]).await.map_err(internal)?
    };
    let Some(row) = row else {
        kdf_blocking(pw.to_string(), [0; 16], app.kdf_rounds).await?; // same work
        return Err(bad_credentials());
    };
    let uid: i64 = row.get(0);
    let stored: String = row.get(1);
    let parts: Vec<&str> = stored.split('$').collect();
    let (rounds, salt, want) = match parts.as_slice() {
        [_, r, s, h] => (
            r.parse::<u32>().map_err(internal)?,
            unhex(s).and_then(|v| <[u8; 16]>::try_from(v).ok()),
            unhex(h).and_then(|v| <[u8; 32]>::try_from(v).ok()),
        ),
        _ => return Err(internal("bad stored hash")),
    };
    let (Some(salt), Some(want)) = (salt, want) else {
        return Err(internal("bad stored hash"));
    };
    let got = kdf_blocking(pw.to_string(), salt, rounds).await?;
    if got.iter().zip(want.iter()).fold(0u8, |d, (a, b)| d | (a ^ b)) != 0 {
        return Err(bad_credentials());
    }
    let token = hex(&random::<32>()?);
    let db = app.db.get().await.map_err(internal)?;
    let st = db
        .prepare_cached(
            "INSERT INTO tokens (token_hash, user_id, expires_at) \
             VALUES ($1, $2, now() + $3::bigint * interval '1 second') \
             RETURNING floor(extract(epoch FROM expires_at))::bigint",
        )
        .await
        .map_err(internal)?;
    let row = db
        .query_one(&st, &[&token_hash(&token), &uid, &app.token_ttl])
        .await
        .map_err(internal)?;
    reply(200, &json!({"token": token, "expires_at": row.get::<_, i64>(0)}))
}

async fn authenticate(app: &App, header: Option<&HeaderValue>) -> Result<i64, ApiErr> {
    let token = header
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .filter(|t| t.len() == 64)
        .ok_or_else(unauthorized)?;
    let db = app.db.get().await.map_err(internal)?;
    let st = db
        .prepare_cached("SELECT user_id FROM tokens WHERE token_hash = $1 AND expires_at > now()")
        .await
        .map_err(internal)?;
    let row = db.query_opt(&st, &[&token_hash(token)]).await.map_err(internal)?;
    row.map(|r| r.get(0)).ok_or_else(unauthorized)
}

fn digits(s: &str, min: i64) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok().filter(|n| *n >= min)
}

async fn list_notes(app: &App, uid: i64, query: &str) -> Reply {
    let (mut limit, mut after) = (20i64, 0i64);
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let invalid = || bad("invalid limit or after");
        match k {
            "limit" => limit = digits(v, 1).filter(|n| *n <= 100).ok_or_else(invalid)?,
            "after" => after = digits(v, 0).ok_or_else(invalid)?,
            _ => {}
        }
    }
    let db = app.db.get().await.map_err(internal)?;
    let st = db.prepare_cached("SELECT note_count FROM users WHERE id = $1").await.map_err(internal)?;
    let total: i64 = db.query_one(&st, &[&uid]).await.map_err(internal)?.get(0);
    let sql = format!("SELECT {NOTE_COLS} FROM notes WHERE user_id = $1 AND id > $2 ORDER BY id LIMIT $3");
    let st = db.prepare_cached(&sql).await.map_err(internal)?;
    let rows = db.query(&st, &[&uid, &after, &(limit + 1)]).await.map_err(internal)?;
    let notes: Vec<Note> = rows.iter().take(limit as usize).map(Note::from_row).collect();
    let next = if rows.len() > limit as usize { notes.last().map(|n| n.id) } else { None };
    reply(200, &json!({"notes": notes, "next_after": next, "total": total}))
}

async fn create_note(app: &App, uid: i64, raw: &[u8]) -> Reply {
    let m = object(raw)?;
    let title = text(&m, "title")?;
    if !(1..=200).contains(&title.len()) {
        return Err(bad("title must be 1 to 200 bytes"));
    }
    let body = match m.get("body") {
        None | Some(Value::Null) => None,
        _ => Some(text(&m, "body")?),
    };
    if body.is_some_and(|b| b.len() > 10000) {
        return Err(bad("body must be at most 10000 bytes"));
    }
    let mut db = app.db.get().await.map_err(internal)?;
    let update = db
        .prepare_cached("UPDATE users SET note_count = note_count + 1 WHERE id = $1")
        .await
        .map_err(internal)?;
    let sql = format!("INSERT INTO notes (user_id, title, body) VALUES ($1, $2, $3) RETURNING {NOTE_COLS}");
    let insert = db.prepare_cached(&sql).await.map_err(internal)?;
    let tx = db.transaction().await.map_err(internal)?;
    tx.execute(&update, &[&uid]).await.map_err(internal)?;
    let row = tx.query_one(&insert, &[&uid, &title, &body]).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    reply(201, &Note::from_row(&row))
}

async fn get_note(app: &App, uid: i64, id: i64) -> Reply {
    let db = app.db.get().await.map_err(internal)?;
    let sql = format!("SELECT {NOTE_COLS} FROM notes WHERE id = $1 AND user_id = $2");
    let st = db.prepare_cached(&sql).await.map_err(internal)?;
    match db.query_opt(&st, &[&id, &uid]).await.map_err(internal)? {
        Some(row) => reply(200, &Note::from_row(&row)),
        None => Err(not_found()),
    }
}

async fn delete_note(app: &App, uid: i64, id: i64) -> Reply {
    let mut db = app.db.get().await.map_err(internal)?;
    let delete = db
        .prepare_cached("DELETE FROM notes WHERE id = $1 AND user_id = $2")
        .await
        .map_err(internal)?;
    let update = db
        .prepare_cached("UPDATE users SET note_count = note_count - 1 WHERE id = $1")
        .await
        .map_err(internal)?;
    let tx = db.transaction().await.map_err(internal)?;
    if tx.execute(&delete, &[&id, &uid]).await.map_err(internal)? == 0 {
        return Err(not_found());
    }
    tx.execute(&update, &[&uid]).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok((204, None))
}

async fn route(app: &App, req: Request<Body>) -> Reply {
    let (parts, body) = req.into_parts();
    let declared = parts.headers.get(header::CONTENT_LENGTH);
    let declared_too_large =
        declared.and_then(|v| v.to_str().ok()?.parse::<u64>().ok()).is_some_and(|n| n > MAX_BODY as u64);
    // Read the body before any check can refuse the request, so that the
    // connection stays usable.
    let raw = if declared_too_large { None } else { to_bytes(body, MAX_BODY).await.ok() };
    let path = parts.uri.path();
    let mut id = 0;
    let allow = match path {
        "/healthz" => "GET",
        "/signup" | "/login" => "POST",
        "/notes" => "GET, POST",
        _ => {
            id = path
                .strip_prefix("/notes/")
                .filter(|r| !r.starts_with('0'))
                .and_then(|r| digits(r, 1))
                .ok_or_else(not_found)?;
            "GET, DELETE"
        }
    };
    let method = parts.method;
    if !allow.split(", ").any(|a| a == method.as_str()) {
        let mut e = err(405, "method_not_allowed", "method not allowed");
        e.allow = Some(allow);
        return Err(e);
    }
    let Some(raw) = raw else {
        return Err(too_large());
    };
    if path == "/healthz" {
        let down = |_| err(503, "unavailable", "database unavailable");
        let db = app.db.get().await.map_err(|_| err(503, "unavailable", "database unavailable"))?;
        db.query_one("SELECT 1", &[]).await.map_err(down)?;
        return reply(200, &json!({"status": "ok"}));
    }
    let uid = if path == "/signup" || path == "/login" {
        0
    } else {
        authenticate(app, parts.headers.get(header::AUTHORIZATION)).await?
    };
    match path {
        "/signup" => signup(app, &raw).await,
        "/login" => login(app, &raw).await,
        "/notes" if method == Method::GET => list_notes(app, uid, parts.uri.query().unwrap_or("")).await,
        "/notes" => create_note(app, uid, &raw).await,
        _ if method == Method::GET => get_note(app, uid, id).await,
        _ => delete_note(app, uid, id).await,
    }
}

async fn handle(app: Arc<App>, req: Request<Body>) -> Response<Body> {
    let mut res = Response::new(Body::empty());
    let (status, body) = match route(&app, req).await {
        Ok(ok) => ok,
        Err(e) => {
            if let Some(allow) = e.allow {
                res.headers_mut().insert(header::ALLOW, HeaderValue::from_static(allow));
            }
            if e.status == 401 {
                res.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            if e.status == 413 {
                res.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            let body = json!({"error": {"code": e.code, "message": e.message}});
            (e.status, Some(body.to_string().into_bytes()))
        }
    };
    *res.status_mut() = StatusCode::from_u16(status).expect("valid status");
    if let Some(body) = body {
        res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        *res.body_mut() = Body::from(body);
    }
    res
}

fn env_int(name: &str, default: i64) -> i64 {
    match std::env::var(name) {
        Ok(s) if !s.is_empty() => s.parse().ok().filter(|n| *n > 0).expect("positive integer setting"),
        _ => default,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let mut pg = tokio_postgres::Config::new();
    pg.host(var("PGHOST")?)
        .port(var("PGPORT")?.parse()?)
        .user(var("PGUSER")?)
        .dbname(var("PGDATABASE")?)
        .password(var("PGPASSWORD")?);
    let db = Pool::builder(Manager::new(pg, tokio_postgres::NoTls))
        .max_size(env_int("DB_POOL_SIZE", 16) as usize)
        .build()?;
    let app = Arc::new(App {
        db,
        token_ttl: env_int("TOKEN_TTL_SECONDS", 3600),
        kdf_rounds: env_int("KDF_ROUNDS", 600000) as u32,
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", var("PORT")?.parse::<u16>()?)).await?;
    let router = axum::Router::new().fallback(move |req: Request<Body>| handle(app.clone(), req));
    axum::serve(listener, router).await?;
    Ok(())
}
