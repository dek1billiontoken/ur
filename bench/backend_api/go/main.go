// Go baseline for examples/backend_api/SPEC.md (net/http + pgx).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/blake2b"
)

const maxBody = 65536

var (
	db        *pgxpool.Pool
	tokenTTL  int64
	kdfRounds uint32
)

type apiErr struct {
	status        int
	code, message string
	allow         string
}

func bad(msg string) *apiErr { return &apiErr{status: 400, code: "invalid_input", message: msg} }

var (
	errNotFound = &apiErr{status: 404, code: "not_found", message: "not found"}
	errAuth     = &apiErr{status: 401, code: "unauthorized", message: "a valid token is required"}
	errCreds    = &apiErr{status: 401, code: "invalid_credentials", message: "wrong username or password"}
	errTooLarge = &apiErr{status: 413, code: "body_too_large", message: "body is too large"}
	errInternal = &apiErr{status: 500, code: "internal", message: "internal error"}
)

type note struct {
	ID        int64   `json:"id"`
	Title     string  `json:"title"`
	Body      *string `json:"body"`
	CreatedAt int64   `json:"created_at"`
}

const noteCols = "id, title, body, floor(extract(epoch FROM created_at))::bigint"

func kdf(password string, salt []byte, rounds uint32) []byte {
	var le [4]byte
	binary.LittleEndian.PutUint32(le[:], rounds)
	h, err := blake2b.New256(append(append([]byte{}, salt...), le[:]...))
	if err != nil {
		panic(err)
	}
	h.Write([]byte(password))
	state := h.Sum(nil)
	var step [52]byte
	copy(step[32:48], salt)
	for r := uint32(0); r < max(rounds, 1); r++ {
		copy(step[:32], state)
		binary.LittleEndian.PutUint32(step[48:], r)
		s := blake2b.Sum256(step[:])
		copy(state, s[:])
	}
	return state
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func tokenHash(token string) string {
	s := blake2b.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

// object parses the request body as a JSON object.
func object(raw []byte) (map[string]any, *apiErr) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, &apiErr{status: 400, code: "invalid_json", message: "body is not valid JSON"}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, bad("unsupported JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, bad("body must be an object")
	}
	return m, nil
}

func str(m map[string]any, key string) (string, *apiErr) {
	s, ok := m[key].(string)
	if !ok || strings.ContainsRune(s, 0) {
		return "", bad(key + " must be a string")
	}
	return s, nil
}

func validName(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func signup(ctx context.Context, raw []byte) (int, any, *apiErr) {
	m, e := object(raw)
	if e != nil {
		return 0, nil, e
	}
	name, e1 := str(m, "username")
	pw, e2 := str(m, "password")
	if e1 != nil || e2 != nil || !validName(name) || len(pw) < 8 || len(pw) > 128 {
		return 0, nil, bad("invalid username or password")
	}
	salt := randomBytes(16)
	stored := "isurus-kdf$" + strconv.FormatUint(uint64(kdfRounds), 10) + "$" +
		hex.EncodeToString(salt) + "$" + hex.EncodeToString(kdf(pw, salt, kdfRounds))
	var id int64
	err := db.QueryRow(ctx, "INSERT INTO users (username, password_hash) VALUES ($1, $2) "+
		"ON CONFLICT (username) DO NOTHING RETURNING id", name, stored).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, &apiErr{status: 409, code: "username_taken", message: "username is taken"}
	}
	if err != nil {
		return 0, nil, internal(err)
	}
	return 201, map[string]any{"id": id, "username": name}, nil
}

func internal(err error) *apiErr {
	log.Print(err)
	return errInternal
}

func login(ctx context.Context, raw []byte) (int, any, *apiErr) {
	m, e := object(raw)
	if e != nil {
		return 0, nil, e
	}
	name, e1 := str(m, "username")
	pw, e2 := str(m, "password")
	if e1 != nil || e2 != nil {
		return 0, nil, bad("username and password must be strings")
	}
	if !validName(name) || len(pw) > 128 {
		return 0, nil, errCreds
	}
	var id int64
	var stored string
	err := db.QueryRow(ctx, "SELECT id, password_hash FROM users WHERE username = $1", name).Scan(&id, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		kdf(pw, make([]byte, 16), kdfRounds) // same work for an unknown user
		return 0, nil, errCreds
	}
	if err != nil {
		return 0, nil, internal(err)
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 4 {
		return 0, nil, errInternal
	}
	rounds, err1 := strconv.ParseUint(parts[1], 10, 32)
	salt, err2 := hex.DecodeString(parts[2])
	want, err3 := hex.DecodeString(parts[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, nil, errInternal
	}
	if subtle.ConstantTimeCompare(kdf(pw, salt, uint32(rounds)), want) != 1 {
		return 0, nil, errCreds
	}
	token := hex.EncodeToString(randomBytes(32))
	var expires int64
	err = db.QueryRow(ctx, "INSERT INTO tokens (token_hash, user_id, expires_at) "+
		"VALUES ($1, $2, now() + $3::bigint * interval '1 second') "+
		"RETURNING floor(extract(epoch FROM expires_at))::bigint",
		tokenHash(token), id, tokenTTL).Scan(&expires)
	if err != nil {
		return 0, nil, internal(err)
	}
	return 200, map[string]any{"token": token, "expires_at": expires}, nil
}

func authenticate(ctx context.Context, r *http.Request) (int64, *apiErr) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 64 {
		return 0, errAuth
	}
	var uid int64
	err := db.QueryRow(ctx, "SELECT user_id FROM tokens WHERE token_hash = $1 AND expires_at > now()",
		tokenHash(token)).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errAuth
	}
	if err != nil {
		return 0, internal(err)
	}
	return uid, nil
}

func digits(s string, min, max int64) (int64, bool) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n >= min && n <= max
}

func listNotes(ctx context.Context, uid int64, rawQuery string) (int, any, *apiErr) {
	// Not url.Query(): it silently drops pairs that contain ';'.
	limit, after := int64(20), int64(0)
	for _, pair := range strings.Split(rawQuery, "&") {
		k, v, _ := strings.Cut(pair, "=")
		ok := true
		switch k {
		case "limit":
			limit, ok = digits(v, 1, 100)
		case "after":
			after, ok = digits(v, 0, 1<<63-1)
		}
		if !ok {
			return 0, nil, bad("invalid limit or after")
		}
	}
	var total int64
	if err := db.QueryRow(ctx, "SELECT note_count FROM users WHERE id = $1", uid).Scan(&total); err != nil {
		return 0, nil, internal(err)
	}
	rows, err := db.Query(ctx, "SELECT "+noteCols+" FROM notes WHERE user_id = $1 AND id > $2 ORDER BY id LIMIT $3",
		uid, after, limit+1)
	if err != nil {
		return 0, nil, internal(err)
	}
	notes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[note])
	if err != nil {
		return 0, nil, internal(err)
	}
	var next *int64
	if int64(len(notes)) > limit {
		notes = notes[:limit]
		next = &notes[limit-1].ID
	}
	if notes == nil {
		notes = []note{}
	}
	return 200, map[string]any{"notes": notes, "next_after": next, "total": total}, nil
}

func createNote(ctx context.Context, uid int64, raw []byte) (int, any, *apiErr) {
	m, e := object(raw)
	if e != nil {
		return 0, nil, e
	}
	title, e := str(m, "title")
	if e != nil || len(title) < 1 || len(title) > 200 {
		return 0, nil, bad("title must be 1 to 200 bytes")
	}
	var body *string
	if m["body"] != nil {
		s, e := str(m, "body")
		if e != nil || len(s) > 10000 {
			return 0, nil, bad("body must be null or at most 10000 bytes")
		}
		body = &s
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return 0, nil, internal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "UPDATE users SET note_count = note_count + 1 WHERE id = $1", uid); err != nil {
		return 0, nil, internal(err)
	}
	var n note
	err = tx.QueryRow(ctx, "INSERT INTO notes (user_id, title, body) VALUES ($1, $2, $3) RETURNING "+noteCols,
		uid, title, body).Scan(&n.ID, &n.Title, &n.Body, &n.CreatedAt)
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return 0, nil, internal(err)
	}
	return 201, n, nil
}

func getNote(ctx context.Context, uid, id int64) (int, any, *apiErr) {
	var n note
	err := db.QueryRow(ctx, "SELECT "+noteCols+" FROM notes WHERE id = $1 AND user_id = $2", id, uid).
		Scan(&n.ID, &n.Title, &n.Body, &n.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, errNotFound
	}
	if err != nil {
		return 0, nil, internal(err)
	}
	return 200, n, nil
}

func deleteNote(ctx context.Context, uid, id int64) (int, any, *apiErr) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return 0, nil, internal(err)
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, "DELETE FROM notes WHERE id = $1 AND user_id = $2", id, uid)
	if err != nil {
		return 0, nil, internal(err)
	}
	if tag.RowsAffected() == 0 {
		return 0, nil, errNotFound
	}
	if _, err = tx.Exec(ctx, "UPDATE users SET note_count = note_count - 1 WHERE id = $1", uid); err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return 0, nil, internal(err)
	}
	return 204, nil, nil
}

func route(r *http.Request) (int, any, *apiErr) {
	ctx, path := r.Context(), r.URL.EscapedPath()
	var allow string
	var id int64
	switch path {
	case "/healthz":
		allow = "GET"
	case "/signup", "/login":
		allow = "POST"
	case "/notes":
		allow = "GET, POST"
	default:
		rest, ok := strings.CutPrefix(path, "/notes/")
		if !ok || rest == "" || rest[0] == '0' {
			return 0, nil, errNotFound
		}
		if id, ok = digits(rest, 1, 1<<63-1); !ok {
			return 0, nil, errNotFound
		}
		allow = "GET, DELETE"
	}
	method := r.Method
	permitted := false
	for _, a := range strings.Split(allow, ", ") {
		permitted = permitted || a == method
	}
	if !permitted {
		return 0, nil, &apiErr{status: 405, code: "method_not_allowed", message: "method not allowed", allow: allow}
	}
	if r.ContentLength > maxBody {
		return 0, nil, errTooLarge
	}
	switch path {
	case "/healthz":
		var one int
		if err := db.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
			return 0, nil, &apiErr{status: 503, code: "unavailable", message: "database unavailable"}
		}
		return 200, map[string]any{"status": "ok"}, nil
	}
	var uid int64
	if path != "/signup" && path != "/login" {
		var e *apiErr
		if uid, e = authenticate(ctx, r); e != nil {
			return 0, nil, e
		}
	}
	var raw []byte
	if method == "POST" {
		var err error
		if raw, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1)); err != nil {
			return 0, nil, bad("could not read body")
		}
		if len(raw) > maxBody {
			return 0, nil, errTooLarge
		}
	}
	switch {
	case path == "/signup":
		return signup(ctx, raw)
	case path == "/login":
		return login(ctx, raw)
	case path == "/notes" && method == "GET":
		return listNotes(ctx, uid, r.URL.RawQuery)
	case path == "/notes":
		return createNote(ctx, uid, raw)
	case method == "GET":
		return getNote(ctx, uid, id)
	default:
		return deleteNote(ctx, uid, id)
	}
}

func handle(w http.ResponseWriter, r *http.Request) {
	status, v, e := route(r)
	if e != nil {
		status = e.status
		v = map[string]any{"error": map[string]string{"code": e.code, "message": e.message}}
		if e.allow != "" {
			w.Header().Set("Allow", e.allow)
		}
		if status == 401 {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		if status == 413 {
			w.Header().Set("Connection", "close")
		}
	}
	if status == 204 {
		w.WriteHeader(status)
		return
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		log.Print(err)
		status = 500
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func envInt(name string, def int64) int64 {
	if s := os.Getenv(name); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			log.Fatalf("%s must be a positive integer", name)
		}
		return n
	}
	return def
}

func main() {
	tokenTTL = envInt("TOKEN_TTL_SECONDS", 3600)
	kdfRounds = uint32(envInt("KDF_ROUNDS", 600000))
	// PGHOST, PGPORT, PGUSER, PGPASSWORD and PGDATABASE are read by pgx.
	cfg, err := pgxpool.ParseConfig("sslmode=disable")
	if err != nil {
		log.Fatal("bad database configuration")
	}
	cfg.MaxConns = int32(envInt("DB_POOL_SIZE", 16))
	db, err = pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	s := &http.Server{
		Addr:              "127.0.0.1:" + os.Getenv("PORT"),
		Handler:           http.HandlerFunc(handle),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(s.ListenAndServe())
}
