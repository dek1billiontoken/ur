mod server

// The notes API of SPEC.md: login, notes in PostgreSQL, many requests at once.
//
//   examples/backend_api/run.sh isurus
//
// Values from the client reach the database as parameters only.
import http_server

struct App {
    db: i64,
    ttl: i64,
    memory_kib: u32,
    passes: u32,
    // Checked when the user is unknown, so that both cases cost the same.
    decoy: str,
}

#[derive(Json)]
struct Credentials {
    username: str,
    password: str,
}

#[derive(Json)]
struct NoteIn {
    title: str,
    body: opt[str],
}

#[derive(Json)]
struct TitleIn {
    title: str,
}

#[derive(Json, Row)]
struct Note {
    id: i64,
    title: str,
    body: opt[str],
    created_at: i64,
}

#[derive(Json)]
struct NotePage {
    notes: vec[Note],
    next_after: opt[i64],
    total: i64,
}

#[derive(Json, Row)]
struct NewUser {
    id: i64,
    username: str,
}

#[derive(Row)]
struct Account {
    id: i64,
    password_hash: str,
}

#[derive(Json, Row)]
struct Session {
    token: str,
    expires_at: i64,
}

#[derive(Row)]
struct Caller {
    user_id: i64,
}

#[derive(Row)]
struct Total {
    total: i64,
}

#[derive(Json)]
struct Problem {
    code: str,
    message: str,
}

#[derive(Json)]
struct ProblemBody {
    error: Problem,
}

fn fail(status: i64, code: str, message: str) -> Response {
    return json_response(status, ProblemBody_to_json(ProblemBody { error: Problem { code: code, message: message } }))
}

// The reason goes to the log, never to the client.
fn broken(why: str) -> Response
    uses [IO]
{
    print(f"database: {why}")
    return fail(500, "internal", "something went wrong")
}

// ---- text helpers ----
fn hex_value(c: str) -> i64 {
    let digits = "0123456789abcdef"
    for i in 0..16 {
        if str_eq(str_slice(digits, i, i + 1), c) {
            return i
        }
    }
    return -1
}

fn hex16(b: bytes[16]) -> str {
    let digits = "0123456789abcdef"
    let mut parts: vec[str] = []
    for x in b {
        let n = x as i64
        parts.push(str_slice(digits, n / 16, n / 16 + 1))
        parts.push(str_slice(digits, n % 16, n % 16 + 1))
    }
    return str_join(parts, "")
}

fn salt_from_hex(text: str) -> opt[bytes[16]] {
    let mut out: bytes[16] = bytes_zero()
    if str_len(text) != 32 {
        return None
    }
    for i in 0..16 {
        let hi = hex_value(str_slice(text, 2 * i, 2 * i + 1))
        let lo = hex_value(str_slice(text, 2 * i + 1, 2 * i + 2))
        if hi < 0 || lo < 0 {
            return None
        }
        out.set(i, (hi * 16 + lo) as u8)
    }
    return Some(out)
}

fn only(text: str, allowed: str) -> bool {
    for i in 0..str_len(text) {
        if !str_contains(allowed, str_slice(text, i, i + 1)) {
            return false
        }
    }
    return true
}

// Decimal digits that fit in an i64. `strict` also refuses 0 and leading zeros.
fn digits_to_i64(text: str, strict: bool) -> opt[i64] {
    if str_len(text) == 0 || !only(text, "0123456789") {
        return None
    }
    if strict && str_starts_with(text, "0") {
        return None
    }
    let mut start = 0
    while start < str_len(text) - 1 && str_eq(str_slice(text, start, start + 1), "0") {
        start += 1
    }
    match json_parse_i64(str_slice(text, start, str_len(text))) {
        Ok(n) => return Some(n),
        Err(_) => return None,
    }
}

fn query_value(query: str, name: str) -> opt[str] {
    let prefix = str_concat(name, "=")
    for part in str_split(query, "&") {
        if str_starts_with(part, prefix) {
            return Some(str_slice(part, str_len(prefix), str_len(part)))
        }
        if str_eq(part, name) {
            return Some("")
        }
    }
    return None
}

// ---- passwords and tokens ----
fn kdf_hex(password: secret[str], salt: bytes[16], memory_kib: u32, passes: u32) -> str {
    // The hash is what the database stores.
    return crypto_bytes_to_hex(declassify(crypto_argon2id(password, salt, memory_kib, passes)))
}

fn hash_password(password: secret[str], memory_kib: u32, passes: u32) -> str
    uses [Crypto.Rng]
{
    let salt: bytes[16] = csprng_bytes()
    let hash = kdf_hex(password, salt, memory_kib, passes)
    let salt_hex = hex16(salt)
    return f"argon2id${memory_kib}${passes}${salt_hex}${hash}"
}

fn password_matches(password: secret[str], stored: str) -> bool {
    let parts = str_split(stored, "$")
    if parts.len() != 5 || !str_eq(parts[0], "argon2id") {
        return false
    }
    let memory_kib = json_parse_i64(parts[1]).unwrap_or(0)
    let passes = json_parse_i64(parts[2]).unwrap_or(0)
    if memory_kib < 8 || memory_kib > 1048576 || passes < 1 || passes > 100 {
        return false
    }
    match salt_from_hex(parts[3]) {
        Some(salt) => return ct_eq(kdf_hex(password, salt, memory_kib as u32, passes as u32), parts[4]),
        None => return false,
    }
}

fn token_hash(token: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(token))
}

// Some(user id) for a live token.
fn caller(app: App, req: Request) -> res[opt[i64], str]
    uses [Net]
{
    match request_header(req, "authorization") {
        Some(value) => {
            let text = trust(value)
            if str_len(text) != 71 || !str_starts_with(text, "Bearer ") {
                return Ok(None)
            }
            let token = str_slice(text, 7, 71)
            if !only(token, "0123456789abcdef") {
                return Ok(None)
            }
            let found = pg_exec(app.db, "select user_id from tokens where token_hash = $1 and expires_at > now()", [pg_text(token_hash(token))])?
            if found.rows.len() == 0 {
                return Ok(None)
            }
            let who = Caller_from_row(found.rows[0])?
            return Ok(Some(who.user_id))
        }
        None => return Ok(None),
    }
}

// ---- handlers ----
fn health(app: App) -> Response
    uses [Net]
{
    match pg_exec(app.db, "select 1", []) {
        Ok(_) => return json_response(200, "{\"status\":\"ok\"}"),
        Err(_) => return fail(503, "unavailable", "the database does not answer"),
    }
}

fn body_error(body: str) -> Response {
    if !json_is_valid(body) {
        return fail(400, "invalid_json", "the body is not valid JSON")
    }
    return fail(400, "invalid_input", "a field is missing or has the wrong type")
}

fn signup(app: App, body: str) -> res[Response, str]
    uses [Net, Crypto.Rng]
{
    match Credentials_from_json(body) {
        Ok(c) => {
            let n = str_len(c.username)
            if n < 3 || n > 32 || !only(c.username, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") {
                return Ok(fail(400, "invalid_input", "username must be 3 to 32 letters, digits or _"))
            }
            let m = str_len(c.password)
            if m < 8 || m > 128 {
                return Ok(fail(400, "invalid_input", "password must be 8 to 128 bytes"))
            }
            let hash = hash_password(secret(c.password), app.memory_kib, app.passes)
            let made = pg_exec(app.db, "insert into users (username, password_hash) values ($1, $2) on conflict (username) do nothing returning id, username", [pg_text(c.username), pg_text(hash)])?
            if made.rows.len() == 0 {
                return Ok(fail(409, "username_taken", "that username is taken"))
            }
            return Ok(json_response(201, NewUser_to_json(NewUser_from_row(made.rows[0])?)))
        }
        Err(_) => return Ok(body_error(body)),
    }
}

fn login(app: App, body: str) -> res[Response, str]
    uses [Net, Crypto.Rng]
{
    match Credentials_from_json(body) {
        Ok(c) => {
            let found = pg_exec(app.db, "select id, password_hash from users where username = $1", [pg_text(c.username)])?
            let mut user = Account { id: 0, password_hash: app.decoy }
            if found.rows.len() == 1 {
                user = Account_from_row(found.rows[0])?
            }
            if !password_matches(secret(c.password), user.password_hash) || user.id == 0 {
                return Ok(fail(401, "invalid_credentials", "wrong username or password"))
            }
            let random: bytes[32] = csprng_bytes()
            let token = crypto_bytes_to_hex(random)
            let made = pg_exec(app.db, "insert into tokens (token_hash, user_id, expires_at) values ($1, $2, now() + make_interval(secs => $3::int8)) returning $4::text as token, extract(epoch from expires_at)::int8 as expires_at", [pg_text(token_hash(token)), pg_int(user.id), pg_int(app.ttl), pg_text(token)])?
            return Ok(json_response(200, Session_to_json(Session_from_row(made.rows[0])?)))
        }
        Err(_) => return Ok(body_error(body)),
    }
}

fn list_notes(app: App, user: i64, query: str) -> res[Response, str]
    uses [Net]
{
    let limit = digits_to_i64(query_value(query, "limit").unwrap_or("20"), false).unwrap_or(0)
    let after = digits_to_i64(query_value(query, "after").unwrap_or("0"), false).unwrap_or(-1)
    if limit < 1 || limit > 100 || after < 0 {
        return Ok(fail(400, "invalid_input", "bad limit or after"))
    }
    let found = pg_exec(app.db, "select id, title, body, extract(epoch from created_at)::int8 as created_at from notes where user_id = $1 and id > $2 order by id limit $3", [pg_int(user), pg_int(after), pg_int(limit + 1)])?
    let count = pg_exec(app.db, "select note_count as total from users where id = $1", [pg_int(user)])?
    if count.rows.len() == 0 {
        return Err("user is gone")
    }
    let mut notes: vec[Note] = []
    for row in found.rows {
        if notes.len() < limit {
            notes.push(Note_from_row(row)?)
        }
    }
    let mut next: opt[i64] = None
    if found.rows.len() > limit {
        next = Some(notes[limit - 1].id)
    }
    let total = Total_from_row(count.rows[0])?
    return Ok(json_response(200, NotePage_to_json(NotePage { notes: notes, next_after: next, total: total.total })))
}

// A missing `body` means null, but a derived decoder wants every field.
fn read_note(text: str) -> res[NoteIn, str] {
    if json_has_key(text, "body") {
        return NoteIn_from_json(text)
    }
    let t = TitleIn_from_json(text)?
    return Ok(NoteIn { title: t.title, body: None })
}

fn insert_note(conn: i64, user: i64, note: NoteIn) -> res[Note, str]
    uses [Net]
{
    pg_begin(conn)?
    pg_exec(conn, "update users set note_count = note_count + 1 where id = $1", [pg_int(user)])?
    let mut text = pg_null()
    match note.body {
        Some(b) => {
            text = pg_text(b)
        }
        None => {
        }
    }
    let made = pg_exec(conn, "insert into notes (user_id, title, body) values ($1, $2, $3) returning id, title, body, extract(epoch from created_at)::int8 as created_at", [pg_int(user), pg_text(note.title), text])?
    pg_commit(conn)?
    return Note_from_row(made.rows[0])
}

fn create_note(app: App, user: i64, body: str) -> res[Response, str]
    uses [Net]
{
    match read_note(body) {
        Ok(note) => {
            let n = str_len(note.title)
            if n < 1 || n > 200 || str_len(note.body.unwrap_or("")) > 10000 {
                return Ok(fail(400, "invalid_input", "title or body has the wrong length"))
            }
            let conn = pg_acquire(app.db)?
            let made = insert_note(conn, user, note)
            // Rolls back when insert_note stopped early.
            pg_release(conn)
            return Ok(json_response(201, Note_to_json(made?)))
        }
        Err(_) => return Ok(body_error(body)),
    }
}

fn get_note(app: App, user: i64, id: i64) -> res[Response, str]
    uses [Net]
{
    let found = pg_exec(app.db, "select id, title, body, extract(epoch from created_at)::int8 as created_at from notes where id = $1 and user_id = $2", [pg_int(id), pg_int(user)])?
    if found.rows.len() == 0 {
        return Ok(fail(404, "not_found", "no such note"))
    }
    return Ok(json_response(200, Note_to_json(Note_from_row(found.rows[0])?)))
}

fn remove_note(conn: i64, user: i64, id: i64) -> res[bool, str]
    uses [Net]
{
    pg_begin(conn)?
    let gone = pg_exec(conn, "delete from notes where id = $1 and user_id = $2", [pg_int(id), pg_int(user)])?
    if gone.affected == 0 {
        return Ok(false)
    }
    pg_exec(conn, "update users set note_count = note_count - 1 where id = $1", [pg_int(user)])?
    return pg_commit(conn)
}

fn delete_note(app: App, user: i64, id: i64) -> res[Response, str]
    uses [Net]
{
    let conn = pg_acquire(app.db)?
    let gone = remove_note(conn, user, id)
    pg_release(conn)
    if gone? {
        return Ok(respond(204, "application/json", ""))
    }
    return Ok(fail(404, "not_found", "no such note"))
}

fn answer(app: App, req: Request) -> res[Response, str]
    uses [Net, Crypto.Rng]
{
    let hit = route(req, ["GET /healthz", "POST /signup", "POST /login", "GET /notes", "POST /notes", "GET /notes/:id", "DELETE /notes/:id"])
    // `:id` in the table takes any text, so a bad id is an unknown path.
    let path = trust(req.path)
    let mut id = 0
    if str_starts_with(path, "/notes/") {
        id = digits_to_i64(str_slice(path, 7, str_len(path)), true).unwrap_or(0)
    }
    if hit.index == -1 || str_starts_with(path, "/notes/") && id == 0 {
        return Ok(fail(404, "not_found", "no such path"))
    }
    if hit.index == -2 {
        return Ok(with_header(fail(405, "method_not_allowed", "wrong method for this path"), "Allow", hit.allow))
    }
    let body = trust(req.body)
    if hit.index == 0 {
        return Ok(health(app))
    }
    if hit.index == 1 {
        return signup(app, body)
    }
    if hit.index == 2 {
        return login(app, body)
    }
    match caller(app, req)? {
        Some(user) => {
            if hit.index == 3 {
                return list_notes(app, user, trust(req.query))
            }
            if hit.index == 4 {
                return create_note(app, user, body)
            }
            if hit.index == 5 {
                return get_note(app, user, id)
            }
            return delete_note(app, user, id)
        }
        None => return Ok(with_header(fail(401, "unauthorized", "a valid token is required"), "WWW-Authenticate", "Bearer")),
    }
}

fn handle(app: App, req: Request) -> Response
    uses [Net, Crypto.Rng, IO]
{
    match answer(app, req) {
        Ok(resp) => return resp,
        Err(why) => return broken(why),
    }
}

// ---- start ----
fn number(name: str, fallback: i64) -> i64
    uses [Env]
{
    return json_parse_i64(env_get(name).unwrap_or("")).unwrap_or(fallback)
}

fn text(name: str) -> str
    uses [Env]
{
    return env_get(name).unwrap_or("")
}

fn main()
    uses [Net, Net.Listen, IO, Env, Crypto.Rng]
{
    let size = number("DB_POOL_SIZE", 16)
    match pg_pool(text("PGHOST"), number("PGPORT", 5432), text("PGUSER"), text("PGDATABASE"), secret(text("PGPASSWORD")), f"max={size}") {
        Ok(db) => {
            let memory_kib = number("ARGON2_MEMORY_KIB", 19456) as u32
            let passes = number("ARGON2_PASSES", 2) as u32
            let app = App { db: db, ttl: number("TOKEN_TTL_SECONDS", 3600), memory_kib: memory_kib, passes: passes, decoy: hash_password(secret("no such user"), memory_kib, passes) }
            match httpd_listen("127.0.0.1", number("PORT", 8080)) {
                Ok(server) => {
                    let mut config = server_config()
                    config.workers = size
                    config.max_body_bytes = 65536
                    config.max_requests_per_connection = 1000000000
                    print(f"listening on http://127.0.0.1:{httpd_port(server)}")
                    let served = httpd_serve(server, config, fn(req: Request) -> Response uses [Net, Crypto.Rng, IO] {
    return handle(app, req)
})
                    match served {
                        Ok(n) => print(f"served {n} requests"),
                        Err(e) => print(e),
                    }
                }
                Err(e) => print(e),
            }
            pg_pool_close(db)
        }
        Err(e) => print(e),
    }
}
