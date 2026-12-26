#!/usr/bin/env python3
"""Black-box conformance test for the Notes API (see SPEC.md).

    conformance.py http://127.0.0.1:8080 [--token-ttl N] [--pg-dsn DSN] [-k NAME]

--token-ttl N  the value of TOKEN_TTL_SECONDS on the server. With N <= 30 the
               expiry test waits for a token to expire. Without it that test is
               skipped.
--pg-dsn DSN   optional white-box check: read the database with psql and make
               sure no password or token is stored in clear. The password for
               psql comes from PGPASSWORD.

Standard library only. It creates users with random names, so it can run again
against the same database.
"""
import argparse
import hashlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
from urllib.parse import urlsplit

TIMEOUT = 30
MAX_BODY = 65536
ARGS = None
HOST = PORT = None
TESTS = []


class Skip(Exception):
    pass


def test(fn):
    TESTS.append(fn)
    return fn


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


class Resp:
    def __init__(self, status, headers, raw):
        self.status = status
        self.headers = headers
        self.raw = raw
        self._json = None

    @property
    def json(self):
        if self._json is None:
            self._json = json.loads(self.raw.decode("utf-8"))
        return self._json


class Client:
    """One keep-alive connection, optionally logged in."""

    def __init__(self, token=None):
        self.token = token
        self.conn = None

    def req(self, method, path, body=None, raw=None, headers=None, auth=True):
        h = {}
        if auth and self.token:
            h["Authorization"] = "Bearer " + self.token
        h.update(headers or {})
        if body is not None:
            raw = json.dumps(body).encode()
        if raw is not None:
            h["Content-Type"] = "application/json"
        if self.conn is None:
            self.conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT)
        try:
            self.conn.request(method, path, body=raw, headers=h)
            r = self.conn.getresponse()
            data = r.read()
        except Exception:
            self.close()
            raise
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        if r.will_close:
            self.close()
        return Resp(r.status, hdrs, data)

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None


def expect(r, status, code=None, what=""):
    check(r.status == status, "%s: want %d, got %d %r" % (what, status, r.status, r.raw[:300]))
    if status == 204:
        check(r.raw == b"", "%s: 204 must have no body" % what)
        return None
    ctype = r.headers.get("content-type", "").split(";")[0].strip()
    check(ctype == "application/json", "%s: content-type is %r" % (what, ctype))
    check("content-length" in r.headers, "%s: no content-length" % what)
    j = r.json
    if status >= 400:
        err = j.get("error")
        check(isinstance(err, dict), "%s: error body %r" % (what, j))
        check(isinstance(err.get("code"), str) and isinstance(err.get("message"), str),
              "%s: error body %r" % (what, j))
        if code:
            check(err["code"] == code, "%s: want code %s, got %s" % (what, code, err["code"]))
        low = r.raw.lower()
        for leak in (b"sqlstate", b"syntax error", b"select ", b"insert into", b"pq:", b"argon2id"):
            check(leak not in low, "%s: error leaks internals: %r" % (what, r.raw))
    return j


def new_name():
    return "u_" + secrets.token_hex(8)


def signup(name=None, password=None):
    name = name or new_name()
    password = password or "pw-" + secrets.token_hex(12)
    j = expect(Client().req("POST", "/signup", {"username": name, "password": password}),
               201, what="signup")
    check(j.get("username") == name and type(j.get("id")) is int and j["id"] > 0, "signup body %r" % j)
    return name, password


def login(name, password):
    j = expect(Client().req("POST", "/login", {"username": name, "password": password}),
               200, what="login")
    check(isinstance(j.get("token"), str) and type(j.get("expires_at")) is int, "login body %r" % j)
    return j


def user():
    return Client(login(*signup())["token"])


def check_note(j, title, body):
    check(type(j.get("id")) is int and j["id"] > 0, "note id %r" % j)
    check(type(j.get("created_at")) is int and abs(j["created_at"] - time.time()) < 3600,
          "created_at %r" % j)
    check("body" in j, "note has no body key: %r" % j)
    check(j["title"] == title and j["body"] == body,
          "text changed: sent %r/%r got %r/%r" % (title[:80], (body or "")[:80] if body is not None else None,
                                                 j.get("title", "")[:80], j.get("body")))


def create(c, title, body=None):
    j = expect(c.req("POST", "/notes", {"title": title, "body": body}), 201, what="create note")
    check_note(j, title, body)
    return j


def list_page(c, query=""):
    j = expect(c.req("GET", "/notes" + query), 200, what="list " + query)
    check(isinstance(j.get("notes"), list) and "next_after" in j and type(j.get("total")) is int,
          "list body %r" % j)
    return j


def list_all(c, limit=100):
    notes, after = [], 0
    for _ in range(10000):
        j = list_page(c, "?limit=%d&after=%d" % (limit, after))
        notes += j["notes"]
        if j["next_after"] is None:
            return notes, j["total"]
        check(j["next_after"] > after, "next_after does not advance")
        after = j["next_after"]
    raise AssertionError("paging never ends")


def parallel(n, fn):
    """Run fn(i) in n threads released together. Returns results, raises the first error."""
    out, errs = [None] * n, []
    gate = threading.Barrier(n)

    def run(i):
        try:
            gate.wait(TIMEOUT)
            out[i] = fn(i)
        except BaseException as e:  # noqa: BLE001 - reported below
            errs.append(e)

    ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if errs:
        raise errs[0]
    return out


def raw_exchange(payload, read_timeout=TIMEOUT):
    """Send raw bytes, return the status of the first response. Tolerates an
    early close while we are still sending (allowed after 413)."""
    s = socket.create_connection((HOST, PORT), timeout=read_timeout)
    try:
        try:
            s.sendall(payload)
        except OSError:
            pass
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        check(data.startswith(b"HTTP/1."), "no HTTP response: %r" % data[:100])
        return int(data.split(None, 2)[1])
    finally:
        s.close()


# ---------------------------------------------------------------- tests

@test
def healthz():
    check(expect(Client().req("GET", "/healthz"), 200, what="healthz") == {"status": "ok"}, "healthz body")


@test
def normal_flow():
    name, pw = signup()
    info = login(name, pw)
    tok = info["token"]
    check(len(tok) == 64 and all(ch in "0123456789abcdef" for ch in tok), "token must be 64 lowercase hex")
    if ARGS.token_ttl:
        left = info["expires_at"] - time.time()
        check(ARGS.token_ttl - 60 < left < ARGS.token_ttl + 60, "expires_at is %ds away" % left)
    c = Client(tok)
    empty = list_page(c)
    check(empty["notes"] == [] and empty["next_after"] is None and empty["total"] == 0, "new user list %r" % empty)
    n = create(c, "first", "hello")
    got = expect(c.req("GET", "/notes/%d" % n["id"]), 200, what="get")
    check(got == n, "get differs from create: %r %r" % (got, n))
    lst = list_page(c)
    check(lst["notes"] == [n] and lst["total"] == 1, "list %r" % lst)
    expect(c.req("DELETE", "/notes/%d" % n["id"]), 204, what="delete")
    expect(c.req("GET", "/notes/%d" % n["id"]), 404, "not_found", "get deleted")
    expect(c.req("DELETE", "/notes/%d" % n["id"]), 404, "not_found", "delete twice")
    check(list_page(c)["total"] == 0, "total after delete")


@test
def two_tokens_both_work():
    name, pw = signup()
    a, b = login(name, pw)["token"], login(name, pw)["token"]
    check(a != b, "tokens repeat")
    list_page(Client(a))
    list_page(Client(b))


@test
def paging():
    c = user()
    ids = [create(c, "n%d" % i)["id"] for i in range(25)]
    check(ids == sorted(ids) and len(set(ids)) == 25, "ids not increasing")
    p = list_page(c)
    check([n["id"] for n in p["notes"]] == ids[:20] and p["next_after"] == ids[19] and p["total"] == 25,
          "default page %r" % p["next_after"])
    p = list_page(c, "?after=%d" % ids[19])
    check([n["id"] for n in p["notes"]] == ids[20:] and p["next_after"] is None, "second page")
    p = list_page(c, "?limit=25")
    check(len(p["notes"]) == 25 and p["next_after"] is None, "exact-size page must end")
    p = list_page(c, "?limit=1&unknown=1")
    check(len(p["notes"]) == 1 and p["next_after"] == ids[0], "limit=1")
    check([n["id"] for n in list_all(c, 7)[0]] == ids, "walk with limit 7")
    p = list_page(c, "?after=9223372036854775807")
    check(p["notes"] == [] and p["next_after"] is None, "after=max")
    for q in ("limit=0", "limit=101", "limit=-1", "limit=abc", "limit=", "after=-1", "after=x",
              "after=1.5", "after=9223372036854775808", "limit=1;DROP"):
        expect(c.req("GET", "/notes?" + q), 400, "invalid_input", q)


@test
def signup_validation():
    c = Client()
    ok_pw = "long enough password"
    for u in ("ab", "a" * 33, "has space", "semi;colon", "quote'", "ünïcode", ""):
        expect(c.req("POST", "/signup", {"username": u, "password": ok_pw}), 400, "invalid_input", "username %r" % u)
    for p in ("", "short77", "x" * 129, "é" * 65):
        expect(c.req("POST", "/signup", {"username": new_name(), "password": p}), 400, "invalid_input",
               "password of %d bytes" % len(p.encode()))
    signup(password="x" * 8)
    signup(password="é" * 64)
    signup(name=("Z" + secrets.token_hex(16))[:32])
    for body in ({}, {"username": new_name()}, {"password": ok_pw}, {"username": 5, "password": ok_pw},
                 {"username": new_name(), "password": None}, {"username": new_name(), "password": ["x" * 10]}):
        expect(c.req("POST", "/signup", body), 400, "invalid_input", "signup %r" % (body,))
    name = new_name()
    expect(c.req("POST", "/signup", {"username": name, "password": ok_pw, "extra": {"a": [1]}}), 201,
           what="unknown field ignored")
    expect(c.req("POST", "/signup", {"username": name, "password": "another password"}), 409,
           "username_taken", "duplicate")
    signup(name=name.upper())  # names are case sensitive


@test
def wrong_password_and_unknown_user():
    name, pw = signup()
    c = Client()
    a = c.req("POST", "/login", {"username": name, "password": pw + "x"})
    b = c.req("POST", "/login", {"username": new_name(), "password": pw})
    expect(a, 401, "invalid_credentials", "wrong password")
    expect(b, 401, "invalid_credentials", "unknown user")
    check(a.json == b.json, "wrong password and unknown user must look the same")
    for u, p in ((name, ""), (name.upper(), pw), (name + "' --", pw), ("' OR '1'='1", "' OR '1'='1"),
                 (name, "' OR '1'='1")):
        expect(c.req("POST", "/login", {"username": u, "password": p}), 401, "invalid_credentials",
               "login %r" % u)
    expect(c.req("POST", "/login", {"username": name}), 400, "invalid_input", "no password")
    login(name, pw)


@test
def bad_tokens():
    good = login(*signup())["token"]
    hashed = hashlib.blake2b(good.encode(), digest_size=32).hexdigest()
    flipped = good[:-1] + ("0" if good[-1] != "0" else "1")
    bad = [None, "", "Bearer", "Bearer ", "Bearer x", "Basic " + good, good, "Bearer " + good[:-1],
           "Bearer " + good + "0", "Bearer " + flipped, "Bearer " + hashed, "Bearer ' OR '1'='1",
           "Bearer " + "a" * 4000]
    c = Client()
    for value in bad:
        for method, path in (("GET", "/notes"), ("POST", "/notes"), ("GET", "/notes/1"), ("DELETE", "/notes/1")):
            h = {} if value is None else {"Authorization": value}
            body = {"title": "t"} if method == "POST" else None
            expect(c.req(method, path, body, headers=h), 401, "unauthorized",
                   "%s %s with %r" % (method, path, (value or "")[:40]))
    list_page(Client(good))


@test
def expired_token():
    ttl = ARGS.token_ttl
    if not ttl or ttl > 30:
        raise Skip("needs --token-ttl <= 30")
    c = Client(login(*signup())["token"])
    note = create(c, "before expiry")
    time.sleep(ttl + 1.5)
    expect(c.req("GET", "/notes"), 401, "unauthorized", "expired token list")
    expect(c.req("GET", "/notes/%d" % note["id"]), 401, "unauthorized", "expired token get")
    expect(c.req("POST", "/notes", {"title": "late"}), 401, "unauthorized", "expired token create")
    expect(c.req("DELETE", "/notes/%d" % note["id"]), 401, "unauthorized", "expired token delete")


@test
def other_users_note():
    a, b = user(), user()
    n = create(a, "private", "secret text")
    missing = b.req("GET", "/notes/9223372036854775807")
    expect(missing, 404, "not_found", "missing id")
    for method in ("GET", "DELETE"):
        r = b.req(method, "/notes/%d" % n["id"])
        expect(r, 404, "not_found", method + " another user's note")
        check(r.json == missing.json, "another user's note must look like a missing one")
    p = list_page(b, "?after=%d" % (n["id"] - 1))
    check(p["notes"] == [] and p["total"] == 0, "b sees a's notes: %r" % p)
    check(expect(a.req("GET", "/notes/%d" % n["id"]), 200, what="owner get") == n, "owner's note changed")
    check(list_page(a)["total"] == 1, "owner's total changed")


@test
def sql_injection_stored_verbatim():
    c = user()
    attacks = ["'", "''", "\\", "\\'", "'); DROP TABLE notes; --", "' OR '1'='1", "1; SELECT pg_sleep(5)",
               "$1", "$$", "%s %d ?", "\" OR 1=1 --", "E'\\x41'", "{a,b}", "NULL", "null", "/* c */ ;",
               "a\tb\r\nc\\n"]
    made = [create(c, s, s) for s in attacks]
    for n in made:
        check(expect(c.req("GET", "/notes/%d" % n["id"]), 200, what="get injected") == n, "changed on read")
    notes, total = list_all(c)
    check(notes == made and total == len(attacks), "list of injected notes differs")
    signup(password="'); DROP TABLE users; --")
    healthz()


@test
def unicode_text():
    c = user()
    for s in ("สวัสดีครับ", "日本語テキスト", "emoji \U0001F600\U0001F469\u200D\U0001F4BB", "e\u0301 vs \u00e9",
              "\u202eRTL", "line\u2028sep", "\u0001\u001f\u007f", "\ufffd\uffff"):
        n = create(c, s, s)
        check(expect(c.req("GET", "/notes/%d" % n["id"]), 200, what="get unicode") == n, "unicode changed")
    # Escaped and raw forms of the same text must give the same note.
    j = expect(c.req("POST", "/notes", raw=b'{"title":"\\u0e01\\ud83d\\ude00\\/\\"","body":null}'), 201,
               what="escapes")
    check(j["title"] == "\u0e01\U0001F600/\"", "escapes decoded wrongly: %r" % j["title"])
    name, pw = signup(password="รหัสผ่านยาว ๆ \U0001F511")
    login(name, pw)


@test
def empty_string_versus_null():
    c = user()
    a, b = create(c, "empty", ""), create(c, "null", None)
    j = expect(c.req("POST", "/notes", {"title": "absent"}), 201, what="absent body")
    check("body" in j and j["body"] is None, "missing body must be null: %r" % j)
    notes, _ = list_all(c)
    check([n["body"] for n in notes] == ["", None, None], "bodies %r" % [n["body"] for n in notes])
    for n, want in ((a, ""), (b, None)):
        got = expect(c.req("GET", "/notes/%d" % n["id"]), 200, what="get")
        check(got["body"] == want and type(got["body"]) is type(want), "body %r want %r" % (got["body"], want))


@test
def note_validation():
    c = user()
    for body in ({}, {"title": ""}, {"title": None}, {"title": 1}, {"title": ["a"]}, {"body": "b"},
                 {"title": "x" * 201}, {"title": "é" * 101}, {"title": "t", "body": 1},
                 {"title": "t", "body": {}}, {"title": "t", "body": False},
                 {"title": "t", "body": "x" * 10001}, {"title": "a\u0000b"}, {"title": "t", "body": "\u0000"}):
        expect(c.req("POST", "/notes", body), 400, "invalid_input", "note %s" % json.dumps(body)[:60])
    create(c, "x" * 200, "y" * 10000)
    create(c, "é" * 100, "é" * 5000)
    create(c, "literal \\u0000 is fine")
    check(list_page(c)["total"] == 3, "rejected notes were counted")


@test
def bad_json():
    c = user()
    bad = [b"", b"{", b"}", b"{\"title\":\"a\"", b"{title:\"a\"}", b"{'title':'a'}", b"{\"title\":\"a\",}",
           b"{\"title\":\"a\"} x", b"not json", b"{\"title\":\"\x01\"}", b"{\"title\":\"\\q\"}",
           b"{\"title\":\"\xff\xfe\"}",
           b"[" * 5000, b"{\"a\":" * 3000]
    for raw in bad:
        for path in ("/notes", "/signup", "/login"):
            expect(c.req("POST", path, raw=raw), 400, "invalid_json", "%s %r" % (path, raw[:40]))
    # The HTTP layer may refuse a zero byte itself, so only the status is fixed.
    for raw in (b"{\"title\":\"a\x00b\"}", b"{\"title\":\"a\"}\x00"):
        for path in ("/notes", "/signup", "/login"):
            got = c.req("POST", path, raw=raw).status
            check(got == 400, "%s with a zero byte: want 400, got %d" % (path, got))
    for raw in (b"[]", b"1", b"\"s\"", b"null", b"true"):
        expect(c.req("POST", "/notes", raw=raw), 400, "invalid_input", "non-object %r" % raw)
    r = c.req("POST", "/notes", raw=b"{\"title\":\"\\ud800\"}")
    check(r.status in (201, 400), "lone surrogate gave %d" % r.status)
    check(list_page(c)["total"] in (0, 1), "bad json created notes")
    healthz()


@test
def body_too_large():
    c = user()

    def payload(size):
        head, tail = b'{"title":"big","pad":"', b'"}'
        return head + b"a" * (size - len(head) - len(tail)) + tail

    expect(c.req("POST", "/notes", raw=payload(MAX_BODY)), 201, what="body of exactly the limit")
    for size in (MAX_BODY + 1, 4 * 1024 * 1024):
        for path, tok in (("/notes", c.token), ("/signup", None)):
            body = payload(size)
            head = "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n" % (path, len(body))
            if tok:
                head += "Authorization: Bearer %s\r\n" % tok
            got = raw_exchange(head.encode() + b"\r\n" + body)
            check(got == 413, "%s with %d bytes: want 413, got %d" % (path, size, got))
    # A huge declared length must be refused without waiting for the body.
    head = "POST /signup HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999999\r\n\r\n{"
    got = raw_exchange(head.encode(), read_timeout=10)
    check(got == 413, "huge Content-Length: got %d" % got)
    healthz()


@test
def unknown_route():
    c = user()
    for path in ("/", "/nope", "/notes/", "/notes/abc", "/notes/-1", "/notes/0", "/notes/01", "/notes/1.5",
                 "/notes/9223372036854775808", "/notes/1/x", "/login/", "/healthz/", "/Notes"):
        for method in ("GET", "POST", "DELETE"):
            expect(c.req(method, path), 404, "not_found", "%s %s" % (method, path))
    expect(Client().req("GET", "/nope"), 404, "not_found", "404 before auth")


@test
def wrong_method():
    routes = {"/healthz": {"GET"}, "/signup": {"POST"}, "/login": {"POST"}, "/notes": {"GET", "POST"},
              "/notes/1": {"GET", "DELETE"}}
    for c in (Client(), user()):
        for path, allowed in routes.items():
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                if method in allowed:
                    continue
                r = c.req(method, path)
                expect(r, 405, "method_not_allowed", "%s %s" % (method, path))
                got = {m.strip() for m in r.headers.get("allow", "").split(",")} - {"HEAD", "OPTIONS"}
                check(got == allowed, "Allow for %s is %r" % (path, r.headers.get("allow")))


@test
def keep_alive_and_split_writes():
    tok = user().token
    c = Client(tok)
    list_page(c)
    sock = c.conn.sock
    check(sock is not None, "server closed the connection")
    for _ in range(20):
        list_page(c)
    check(c.conn.sock is sock, "server does not keep connections alive")
    big = {"title": "t", "body": "x" * 60000}
    for method, path, auth, want in (("POST", "/notes", False, 401), ("POST", "/nope", True, 404),
                                     ("PUT", "/notes", True, 405)):
        for _ in range(3):
            expect(c.req(method, path, big, auth=auth), want, what="refused with a body")
            list_page(c)
            check(c.conn is not None and c.conn.sock is sock, "%d closed the connection" % want)
    # A request that arrives in pieces.
    body = b'{"title":"slow"}'
    req = ("POST /notes HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n"
           % (tok, len(body))).encode() + body
    s = socket.create_connection((HOST, PORT), timeout=TIMEOUT)
    try:
        for part in (req[:7], req[7:60], req[60:-5], req[-5:]):
            s.sendall(part)
            time.sleep(0.05)
        check(s.recv(64).startswith(b"HTTP/1.1 201"), "split request failed")
    finally:
        s.close()


@test
def idle_connections_do_not_block():
    idle = [socket.create_connection((HOST, PORT), timeout=TIMEOUT) for _ in range(32)]
    try:
        for s in idle[:16]:
            s.sendall(b"POST /notes HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
        t = time.time()
        healthz()
        check(time.time() - t < 3, "healthz blocked by idle connections")
    finally:
        for s in idle:
            s.close()


@test
def concurrent_signup_same_name():
    for _ in range(3):
        name = new_name()
        got = parallel(16, lambda i: Client().req("POST", "/signup",
                                                  {"username": name, "password": "password-%02d" % i}))
        codes = sorted(r.status for r in got)
        check(codes == [201] + [409] * 15, "statuses %r" % codes)
        for r in got:
            if r.status == 409:
                expect(r, 409, "username_taken", "loser")
        winner = next(i for i, r in enumerate(got) if r.status == 201)
        login(name, "password-%02d" % winner)


@test
def concurrent_writes_none_lost():
    tok = user().token
    n, each = 16, 15

    def writer(i):
        c = Client(tok)
        return [create(c, "w%d-%d" % (i, k))["id"] for k in range(each)]

    ids = [x for ids in parallel(n, writer) for x in ids]
    check(len(set(ids)) == n * each, "duplicate ids")
    c = Client(tok)
    notes, total = list_all(c)
    check(sorted(x["id"] for x in notes) == sorted(ids), "notes lost: %d of %d" % (len(notes), n * each))
    check(total == n * each, "total is %d, want %d (lost update)" % (total, n * each))

    victims = sorted(ids)[: n * 4]

    def deleter(i):
        c = Client(tok)
        return [c.req("DELETE", "/notes/%d" % v).status for v in victims[i // 2::n // 2]]

    # Every victim is deleted by two threads at once: exactly one must win.
    got = [s for part in parallel(n, deleter) for s in part]
    check(set(got) <= {204, 404}, "delete statuses %r" % sorted(set(got)))
    check(got.count(204) == len(victims), "%d deletes succeeded for %d notes" % (got.count(204), len(victims)))
    notes, total = list_all(c)
    check(len(notes) == n * each - len(victims) and total == len(notes),
          "after delete: %d notes, total %d" % (len(notes), total))


@test
def concurrent_users_stay_separate():
    clients = [user() for _ in range(8)]

    def work(i):
        c = clients[i]
        for k in range(20):
            n = create(c, "user%d note%d" % (i, k), "b%d" % i)
            check(expect(c.req("GET", "/notes/%d" % n["id"]), 200, what="own get") == n, "mixed up response")
        notes, total = list_all(c)
        check(total == 20 and all(n["title"].startswith("user%d " % i) for n in notes), "notes mixed between users")

    parallel(8, work)


@test
def nothing_secret_in_database():
    if not ARGS.pg_dsn:
        raise Skip("needs --pg-dsn")
    name, pw = signup()
    tok = login(name, pw)["token"]

    def q(sql):
        return subprocess.run(["psql", "-X", "-w", "-At", "-v", "ON_ERROR_STOP=1", ARGS.pg_dsn, "-c", sql],
                              check=True, capture_output=True, text=True).stdout

    dump = q("SELECT row_to_json(t) FROM users t") + q("SELECT row_to_json(t) FROM tokens t") \
        + q("SELECT row_to_json(t) FROM notes t")
    check(pw not in dump, "password stored in clear")
    check(tok not in dump, "token stored in clear")
    want = hashlib.blake2b(tok.encode(), digest_size=32).hexdigest()
    check(q("SELECT count(*) FROM tokens WHERE token_hash = '%s'" % want).strip() == "1", "token hash missing")
    stored = q("SELECT password_hash FROM users WHERE username = '%s'" % name).strip().split("$")
    check(len(stored) == 5 and stored[0] == "argon2id", "password hash format")
    check(int(stored[1]) >= 8 and int(stored[2]) >= 1, "password hash cost")
    check(len(bytes.fromhex(stored[3])) == 16 and len(bytes.fromhex(stored[4])) == 32, "salt or hash length")
    salts = q("SELECT split_part(password_hash, '$', 4) FROM users").split()
    check(len(salts) == len(set(salts)), "salts repeat")
    # A hash made by the reference implementation, with another cost than the server's.
    known = "argon2id$1024$1$30313233343536373839616263646566$" \
        "f9c4371e74b5e496ce881451b989e7302cef5ccbb53825147d15fc3c3260da10"
    other = "ref_" + secrets.token_hex(6)
    q("INSERT INTO users (username, password_hash) VALUES ('%s', '%s')" % (other, known))
    login(other, "conformance pw")
    expect(Client().req("POST", "/login", {"username": other, "password": "conformance pW"}), 401, "invalid_credentials")


def main():
    global ARGS, HOST, PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--token-ttl", type=int)
    ap.add_argument("--pg-dsn")
    ap.add_argument("-k", action="append", help="run only tests whose name contains this")
    ARGS = ap.parse_args()
    url = urlsplit(ARGS.base_url)
    if url.scheme != "http" or not url.hostname:
        ap.error("base_url must be http://host:port")
    HOST, PORT = url.hostname, url.port or 80
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for fn in TESTS:
        if ARGS.k and not any(k in fn.__name__ for k in ARGS.k):
            continue
        start, note = time.time(), ""
        try:
            fn()
            res = "PASS"
        except Skip as e:
            res, note = "SKIP", str(e)
        except AssertionError as e:
            res, note = "FAIL", str(e) or traceback.format_exc(limit=-3)
        except Exception as e:  # noqa: BLE001 - a dead server is a failure, not a crash
            res, note = "FAIL", "%s: %s" % (type(e).__name__, e)
        counts[res] += 1
        print("%s %-36s %5.1fs %s" % (res, fn.__name__, time.time() - start, note[:400]), flush=True)
    print("%(PASS)d passed, %(FAIL)d failed, %(SKIP)d skipped" % counts)
    sys.exit(1 if counts["FAIL"] or not counts["PASS"] else 0)


if __name__ == "__main__":
    main()
