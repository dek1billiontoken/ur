# Notes API

A small HTTP + Postgres API. It exists to prove that an Isurus server can do a
real backend job. Any implementation that follows this page must pass
`conformance.py`. MUST, SHOULD and "unspecified" are used in the usual sense.

## Process contract

The server is configured by environment variables. `run.sh` sets all of them.

| Variable | Meaning | Default |
| --- | --- | --- |
| `PORT` | TCP port. Listen on `127.0.0.1`. | required |
| `PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE` | Postgres 16 server. TCP, `scram-sha-256`, no TLS. | required |
| `PGPASSWORD` | Database password. A secret: never print it or put it in an error. | required |
| `DB_POOL_SIZE` | Largest number of open database connections. | 16 |
| `TOKEN_TTL_SECONDS` | Lifetime of a login token. | 3600 |
| `KDF_ROUNDS` | Password hashing cost for new passwords. | 600000 |

The schema (`schema.sql`) is loaded before the server starts.

## HTTP rules

- HTTP/1.1 with keep-alive. The server MUST serve many requests on one connection
  and MUST serve many connections at once.
- Requests with a body carry `Content-Length`. Chunked requests are unspecified.
  The server does not look at the request `Content-Type`.
- Every response with a body has `Content-Type: application/json` and
  `Content-Length`. `204` has no body.
- Request body limit: **65536 bytes**. A longer body gets `413`. The server MAY
  close the connection after a `413`.
- After any other refusal (`401`, `404`, `405`, `400`), the connection stays
  usable: read the request body even when you do not need it.
- `HEAD`, `OPTIONS` and `Expect: 100-continue` are unspecified.

### Order of checks

The first failing check decides the answer.

1. Unknown path: `404 not_found`. Paths are exact. A trailing slash is unknown.
   `:id` is decimal digits with no sign and no leading zero, from 1 to
   9223372036854775807. Anything else is an unknown path.
2. Known path, wrong method: `405 method_not_allowed`, with an `Allow` header
   that lists the allowed methods.
3. Body too large: `413 body_too_large`.
4. Missing or bad token, on routes that need one: `401 unauthorized`. SHOULD send
   `WWW-Authenticate: Bearer`.
5. Body is not valid UTF-8 JSON: `400 invalid_json`.
6. Wrong shape or value: `400 invalid_input`.
7. State conflicts (`404 not_found` for a note, `409 username_taken`).

### Error body

Every `4xx` and `5xx` response has this body. `message` is for people and its
text is unspecified. It MUST NOT contain SQL, database error text, passwords,
tokens or hashes.

```json
{"error": {"code": "invalid_input", "message": "title is too long"}}
```

| Status | `code` |
| --- | --- |
| 400 | `invalid_json`, `invalid_input` |
| 401 | `unauthorized`, `invalid_credentials` |
| 404 | `not_found` |
| 405 | `method_not_allowed` |
| 409 | `username_taken` |
| 413 | `body_too_large` |
| 500 | `internal` |
| 503 | `unavailable` |

## JSON input

- The body MUST be a JSON object. Another JSON value is `400 invalid_input`.
- Unknown fields are ignored. Duplicate keys are unspecified.
- A field of the wrong JSON type is `400 invalid_input`.
- No string value may contain U+0000 (`\u0000`): `400 invalid_input`. A raw zero
  byte or invalid UTF-8 anywhere in the body is `400 invalid_json`.
- Unpaired surrogate escapes (`\ud800`) are unspecified, but never `500`.
- All lengths below are **UTF-8 bytes**, after JSON unescaping.
- Text is stored and returned byte for byte. No trimming, no case change, no
  Unicode normalisation.

## Routes

A **note** is:

```json
{"id": 7, "title": "milk", "body": "two litres", "created_at": 1800000000}
```

`id` is a positive integer. `body` is a string or `null`. `""` and `null` are
different and MUST stay different. `created_at` is Unix time in whole seconds.

| Route | Auth | Request | Success |
| --- | --- | --- | --- |
| `GET /healthz` | no | none | `200 {"status":"ok"}` when the database answers, else `503` |
| `POST /signup` | no | `{"username":s,"password":s}` | `201 {"id":n,"username":s}` |
| `POST /login` | no | `{"username":s,"password":s}` | `200 {"token":s,"expires_at":n}` |
| `GET /notes` | yes | query `limit`, `after` | `200 {"notes":[note],"next_after":n\|null,"total":n}` |
| `POST /notes` | yes | `{"title":s,"body":s\|null}` | `201` note |
| `GET /notes/:id` | yes | none | `200` note |
| `DELETE /notes/:id` | yes | none | `204`, empty |

### Signup

- `username`: 3 to 32 characters from `A-Z a-z 0-9 _`. Case matters.
- `password`: 8 to 128 bytes.
- A taken name gets `409 username_taken`. When many signups for one name arrive
  together, exactly one gets `201` and the others get `409`. The unique
  constraint decides, not a check done before the insert.

### Login

- Both fields MUST be strings (else `400`).
- Unknown user and wrong password give the same `401 invalid_credentials`. The
  server SHOULD do the same hashing work in both cases.
- Each login makes a new token. Older tokens stay valid until they expire.

### Notes

- `title`: required string, 1 to 200 bytes.
- `body`: string of 0 to 10000 bytes, or `null`. A missing `body` means `null`.
- `total` in the list is the number of notes the user has now. It is read from
  `users.note_count`. Creating or deleting a note MUST change the row and the
  counter in **one transaction**, and concurrent requests MUST NOT lose an
  update.

### Paging

- `limit`: 1 to 100, default 20. `after`: a note id, 0 to 9223372036854775807,
  default 0. Both are decimal digits only. Anything else is `400 invalid_input`.
  Unknown query parameters are ignored.
- The list holds the user's notes with `id > after`, smallest id first, at most
  `limit` of them.
- `next_after` is the last id in the list when more notes follow it, else `null`.

### Ownership

A user can only see and delete their own notes. Another user's note id answers
exactly like an id that does not exist: `404 not_found`. Never `403`. Every note
query filters by the owner in SQL.

## Passwords

Store a salted slow hash, never the password. The stored text is:

```
isurus-kdf$<rounds>$<salt: 32 hex>$<hash: 64 hex>
```

The salt is 16 bytes from the operating system CSPRNG, new for each user. The
hash is exactly what the Isurus builtin `crypto_kdf(password, salt, rounds)`
returns, so hashes are interchangeable between implementations and the hashing
cost is equal in load tests:

```
state = BLAKE2b-256(message = password, key = salt || le32(rounds))
for r in 0 .. rounds-1:            (at least once)
    state = BLAKE2b-256(message = state || salt || le32(r))
hash = state
```

Compare hashes in constant time.

What exists today:

- `crypto_kdf`: declared at `src/checker.rs:1426`, runtime at
  `runtime/isurus_rt.h:4936`. This is the **only** password hashing an Isurus
  program can call. It is iterated BLAKE2b. It is slow on a CPU but **not
  memory-hard**, so it is much weaker against GPUs than Argon2id or scrypt. It is
  not a published standard.
- Argon2id exists in C (`runtime/isurus_crypto_audited.h:253`, over the vendored
  Monocypher) but is **not** callable from Isurus.
- `packages/` has no password hashing. `packages/password_policy` only checks
  password rules.

If Argon2id is exposed to Isurus later, change this section and both baselines
together.

## Tokens

- 32 bytes from the operating system CSPRNG, sent as 64 lowercase hex
  characters.
- The database stores only `hex(BLAKE2b-256(token text))`, which is
  `crypto_bytes_to_hex(crypto_blake2b(token))` in Isurus, with `expires_at`.
  A fast hash is enough here because the token is random.
- A request authenticates with `Authorization: Bearer <token>`, exactly that
  form. A token is valid while `expires_at > now()`. Use the database clock.
- `expires_at` in the login response is Unix seconds.

## Database use

All user data goes to Postgres as query **parameters**. SQL text is never built
from input. Connections are reused through a pool.
