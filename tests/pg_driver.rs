//! `pg_pool` / `pg_exec`: compile-time rules, hostile servers, and a real server.
//!
//! The real-server test uses `DATABASE_URL`
//! (`postgresql://user:password@host:port/db`) when set. Otherwise it starts a
//! private server from `initdb` (`ISURUS_PG_BIN`, `/usr/lib/postgresql/*/bin`
//! or `PATH`). Without either it prints `SKIP` and passes.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_pgt_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Builds `src`; `None` when the C compiler cannot build with `cc_flags`.
fn try_build(dir: &Path, name: &str, src: &str, cc_flags: &str, link: &str, manifest: Option<&str>) -> Result<PathBuf, String> {
    let path = dir.join(format!("{name}.isr"));
    fs::write(&path, src).unwrap();
    let bin = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let mut cmd = Command::new(isurus_bin());
    cmd.arg("build").arg("--no-cache").arg(&path).arg("-o").arg(&bin);
    if let Some(m) = manifest {
        let mpath = dir.join("isurus.toml");
        fs::write(&mpath, m).unwrap();
        cmd.arg("--manifest").arg(&mpath);
    }
    if !cc_flags.is_empty() {
        cmd.env("ISURUS_CC_FLAGS", cc_flags);
    }
    if !link.is_empty() {
        cmd.env("ISURUS_CC_LINK_FLAGS", link);
    }
    if cc_flags.contains("-fsanitize") {
        cmd.env("CC", "gcc");
    }
    let out = cmd.output().expect("run isurus build");
    if out.status.success() {
        Ok(bin)
    } else {
        Err(text(&out))
    }
}

fn build(dir: &Path, name: &str, src: &str) -> PathBuf {
    try_build(dir, name, src, "", "", None).unwrap_or_else(|e| panic!("build {name} failed:\n{e}"))
}

/// Sanitizer flags if gcc can link them, otherwise empty.
fn sanitizer(kind: &str) -> String {
    if !cfg!(target_os = "linux") {
        return String::new();
    }
    let dir = TempDir::new("probe_san");
    let src = dir.0.join("p.c");
    fs::write(&src, "int main(void) { return 0; }\n").unwrap();
    let flag = format!("-fsanitize={kind}");
    let ok = Command::new("gcc")
        .arg(&flag)
        .arg(&src)
        .arg("-o")
        .arg(dir.0.join("p"))
        .output()
        .is_ok_and(|o| o.status.success());
    if ok {
        format!("{flag} -fno-omit-frame-pointer -Wall -Wextra -Werror")
    } else {
        eprintln!("skipping: gcc {flag} is not available");
        String::new()
    }
}

// ---------------------------------------------------------------------------
// Compile-time rules

fn check(src: &str) -> String {
    let dir = TempDir::new("check");
    let path = dir.0.join("c.isr");
    fs::write(&path, src).unwrap();
    text(&Command::new(isurus_bin()).arg("check").arg(&path).output().unwrap())
}

#[test]
fn untrusted_sql_and_secrets_are_rejected_at_compile_time() {
    for sql in [
        "u",
        "str_concat(\"select \", u)",
        "f\"select {u}\"",
        "untrusted(\"select 1\")",
    ] {
        let out = check(&format!(
            "mod c\nfn q(h: i64, u: untrusted[str]) uses [Net] {{\n    let r = pg_exec(h, {sql}, [])\n}}\n"
        ));
        assert!(
            out.contains("E223_UNTRUSTED_SINK") || out.contains("E202_TYPE_MISMATCH"),
            "{sql} was accepted:\n{out}"
        );
    }
    let out = check("mod c\nfn q(h: i64, u: untrusted[str]) uses [Net] {\n    let f = pg_exec\n    let r = f(h, u, [])\n}\n");
    assert!(out.contains("cannot be used as a value"), "{out}");

    let out = check("mod c\nfn q(h: i64, s: secret[str]) uses [Net] {\n    let r = pg_exec(h, s, [])\n}\n");
    assert!(out.contains("E216_SECRET_LEAK"), "{out}");
    let out = check("mod c\nfn q(s: secret[str]) {\n    let p = pg_text(s)\n}\n");
    assert!(out.contains("E216_SECRET_LEAK"), "{out}");
    let out = check("mod c\nfn q() uses [Net] {\n    let p = pg_pool(\"h\", 1, \"u\", \"d\", \"plain\", \"\")\n}\n");
    assert!(out.contains("expected secret[str]"), "{out}");
}

#[test]
fn untrusted_values_are_accepted_as_parameters() {
    let out = check(
        "mod c\nfn q(h: i64, u: untrusted[str]) uses [Net] {\n    let r = pg_exec(h, \"select $1\", [pg_text(u), pg_text(\"x\"), pg_int(1), pg_null()])\n}\n",
    );
    assert!(out.contains("check passed") || !out.contains("[E"), "{out}");
}

#[test]
fn net_capability_is_required() {
    for call in [
        "let a = pg_pool(\"h\", 1, \"u\", \"d\", secret(\"x\"), \"\")",
        "let a = pg_pool_close(1)",
        "let a = pg_acquire(1)",
        "let a = pg_release(1)",
        "let a = pg_exec(1, \"select 1\", [])",
        "let a = pg_begin(1)",
        "let a = pg_commit(1)",
        "let a = pg_rollback(1)",
    ] {
        let out = check(&format!("mod c\nfn q() {{\n    {call}\n}}\n"));
        assert!(out.contains("E204_MISSING_CAPABILITY"), "{call}:\n{out}");
    }
}

#[test]
fn programs_own_names_win_over_the_builtins() {
    let dir = TempDir::new("shadow");
    let bin = build(
        &dir.0,
        "shadow",
        "mod shadow\nstruct PgRow { a: i64 }\nfn pg_exec(a: i64) -> i64 { return a }\nfn pg_text(a: str) -> str { return a }\nfn main() uses [IO] {\n    let r = PgRow { a: pg_exec(7) }\n    print_i64(r.a)\n    print(pg_text(\"own\"))\n}\n",
    );
    assert_eq!(text(&Command::new(bin).output().unwrap()), "7\nown\n");

    let out = check("mod c\nstruct PgRow { a: i64 }\nfn main() uses [Net] {\n    let a = pg_release(1)\n}\n");
    assert!(out.contains("'PgRow' is a built-in type"), "{out}");
    let out = check("mod c\n#[derive(Row)]\nstruct S { a: vec[i64] }\n");
    assert!(out.contains("field 'S.a' has unsupported type"), "{out}");
}

#[test]
fn row_derive_names_the_column_in_errors() {
    let dir = TempDir::new("row");
    let src = r#"mod row
#[derive(Row)]
struct S { id: i64, small: u8, name: str, nick: opt[str], ok: bool, score: opt[f64], token: secret[str], raw: untrusted[str] }

fn show(cols: vec[str], vals: vec[opt[str]]) uses [IO] {
    let row = PgRow { columns: cols, values: vals }
    match S_from_row(row) {
        Ok(s) => {
            print(f"{s.id} {s.small} {s.name} {s.ok}")
            match s.nick { Some(n) => print(f"nick=[{n}]"), None => print("nick=NULL") }
        }
        Err(e) => print(e),
    }
}

fn main() uses [IO] {
    let cols: vec[str] = ["id", "small", "name", "nick", "ok", "score", "token", "raw"]
    show(cols, [Some("-5"), Some("255"), Some("a"), None, Some("t"), Some("NaN"), Some("k"), Some("r")])
    show(cols, [Some("1"), Some("0"), Some(""), Some(""), Some("f"), None, Some("k"), Some("r")])
    show(cols, [Some("1.5"), Some("0"), Some("a"), None, Some("t"), None, Some("k"), Some("r")])
    show(cols, [Some("9223372036854775808"), Some("0"), Some("a"), None, Some("t"), None, Some("k"), Some("r")])
    show(cols, [Some("1"), Some("256"), Some("a"), None, Some("t"), None, Some("k"), Some("r")])
    show(cols, [Some("1"), Some("2"), None, None, Some("t"), None, Some("k"), Some("r")])
    show(cols, [Some("1"), Some("2"), Some("a"), None, Some("yes"), None, Some("k"), Some("r")])
    show(cols, [Some("1"), Some("2"), Some("a"), None, Some("t"), Some("1x"), Some("k"), Some("r")])
    show(["id", "small"], [Some("1"), Some("2")])
    show(["id", "id"], [Some("1"), Some("2")])
}
"#;
    let flags = sanitizer("address,undefined");
    let bin = try_build(&dir.0, "row", src, &flags, "", None).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(bin).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        text(&out),
        "-5 255 a true\nnick=NULL\n1 0  false\nnick=[]\n\
         column 'id': not a i64\ncolumn 'id': not a i64\ncolumn 'small': not a u8\n\
         column 'name': NULL in a non-opt field\ncolumn 'ok': not a bool\ncolumn 'score': not a number\n\
         column 'name': not in the row\ncolumn 'id': appears more than once\n"
    );
}

// ---------------------------------------------------------------------------
// Fake server

fn send(s: &mut TcpStream, kind: u8, payload: &[u8]) {
    let mut msg = vec![kind];
    msg.extend_from_slice(&(payload.len() as u32 + 4).to_be_bytes());
    msg.extend_from_slice(payload);
    let _ = s.write_all(&msg);
}

fn read_startup(s: &mut TcpStream) {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut rest = vec![0u8; u32::from_be_bytes(len) as usize - 4];
    s.read_exact(&mut rest).unwrap();
}

fn read_msg(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).ok()?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body).ok()?;
    Some((hdr[0], body))
}

fn auth(s: &mut TcpStream, code: u32, rest: &[u8]) {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(rest);
    send(s, b'R', &p);
}

/// Trust login, then reads one extended-protocol statement up to Sync.
fn login_and_read_statement(s: &mut TcpStream) {
    read_startup(s);
    auth(s, 0, b"");
    send(s, b'Z', b"I");
    read_statement(s);
}

fn read_statement(s: &mut TcpStream) {
    while let Some((kind, _)) = read_msg(s) {
        if kind == b'S' {
            break;
        }
    }
}

fn row_description(names: &[&str]) -> Vec<u8> {
    let mut p = (names.len() as u16).to_be_bytes().to_vec();
    for n in names {
        p.extend_from_slice(n.as_bytes());
        p.extend_from_slice(&[0u8; 19]);
    }
    p
}

fn data_row(cells: &[Option<&[u8]>]) -> Vec<u8> {
    let mut p = (cells.len() as u16).to_be_bytes().to_vec();
    for c in cells {
        match c {
            Some(v) => {
                p.extend_from_slice(&(v.len() as u32).to_be_bytes());
                p.extend_from_slice(v);
            }
            None => p.extend_from_slice(&u32::MAX.to_be_bytes()),
        }
    }
    p
}

fn good_result(s: &mut TcpStream) {
    send(s, b'1', b"");
    send(s, b'2', b"");
    send(s, b'T', &row_description(&["a"]));
    send(s, b'D', &data_row(&[Some(b"ok")]));
    send(s, b'C', b"SELECT 1\0");
    send(s, b'Z', b"I");
}

/// Waits for the client to close, so that it can read everything sent.
fn linger(mut s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut sink = [0u8; 256];
    while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
}

type Script = Box<dyn FnOnce(TcpStream) + Send>;

/// Serves one script per accepted connection.
fn fake_server(scripts: Vec<Script>) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for script in scripts {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            script(sock);
        }
    });
    (port, handle)
}

const PROBE: &str = r#"mod probe
fn one(pool: i64) uses [Net, IO] {
    match pg_exec(pool, "select a", []) {
        Ok(r) => {
            print(f"rows={r.rows.len()}")
            for row in r.rows {
                for v in row.values {
                    match v { Some(s) => print(f"v=[{s}]"), None => print("v=NULL") }
                }
            }
        }
        Err(e) => print(e),
    }
}

fn main() uses [Net, IO, Env] {
    let port = json_parse_i64(env_get("PG_PORT").unwrap_or("0")).unwrap_or(0)
    let host = env_get("PG_HOST").unwrap_or("127.0.0.1")
    let pw = secret(env_get("PG_PW").unwrap_or(""))
    let opts = env_get("PG_OPTS").unwrap_or("")
    match pg_pool(host, port, "app", "db", pw, opts) {
        Ok(pool) => {
            one(pool)
            if env_get("PG_TWICE").is_some() {
                one(pool)
            }
            pg_pool_close(pool)
        }
        Err(e) => print(e),
    }
}
"#;

struct Probe {
    _dir: TempDir,
    bin: PathBuf,
}

impl Probe {
    fn new() -> Self {
        let dir = TempDir::new("probe");
        let flags = sanitizer("address,undefined");
        let bin = try_build(&dir.0, "probe", PROBE, &flags, "", None).unwrap_or_else(|e| panic!("{e}"));
        Self { _dir: dir, bin }
    }

    fn run(&self, port: u16, password: &str, opts: &str, twice: bool) -> String {
        let mut cmd = Command::new(&self.bin);
        cmd.env("PG_PORT", port.to_string())
            .env("PG_PW", password)
            .env("PG_OPTS", opts)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if twice {
            cmd.env("PG_TWICE", "1");
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "probe crashed: {}", text(&out));
        text(&out)
    }

    fn expect(&self, script: impl FnOnce(TcpStream) + Send + 'static, password: &str, opts: &str, want: &str) {
        let (port, server) = fake_server(vec![Box::new(script)]);
        let out = self.run(port, password, opts, false);
        assert!(out.contains(want), "expected {want:?}, got {out:?}");
        if !password.is_empty() {
            assert!(!out.contains(password), "password leaked: {out:?}");
        }
        server.join().unwrap();
    }
}

/// Runs SCRAM up to the client's final message.
fn scram_to_final(s: &mut TcpStream, nonce_prefix: Option<&str>, iterations: &str) {
    read_startup(s);
    auth(s, 10, b"SCRAM-SHA-256\0\0");
    let (kind, body) = read_msg(s).unwrap();
    assert_eq!(kind, b'p');
    let body = String::from_utf8_lossy(&body).into_owned();
    let nonce = body.split("r=").nth(1).unwrap().to_string();
    let nonce = nonce_prefix.map_or(nonce, str::to_string);
    auth(s, 11, format!("r={nonce}SERVER,s=c2FsdHNhbHQ=,i={iterations}").as_bytes());
}

#[test]
fn hostile_authentication_replies_fail_closed() {
    let p = Probe::new();
    let pw = "hunter2-S3cret";

    // wrong server signature
    p.expect(
        |mut s| {
            scram_to_final(&mut s, None, "4096");
            let (_, last) = read_msg(&mut s).unwrap();
            assert!(String::from_utf8_lossy(&last).starts_with("c=biws,r="));
            auth(&mut s, 12, b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
            auth(&mut s, 0, b"");
            send(&mut s, b'Z', b"I");
            linger(s);
        },
        pw,
        "",
        "server signature verification failed",
    );
    // AuthenticationOk without any server signature
    p.expect(
        |mut s| {
            scram_to_final(&mut s, None, "4096");
            let _ = read_msg(&mut s);
            auth(&mut s, 0, b"");
            send(&mut s, b'Z', b"I");
            linger(s);
        },
        pw,
        "",
        "unexpected or malformed message",
    );
    p.expect(
        |mut s| {
            scram_to_final(&mut s, Some("attacker"), "4096");
            linger(s);
        },
        pw,
        "",
        "nonce",
    );
    p.expect(
        |mut s| {
            scram_to_final(&mut s, None, "2000000000");
            linger(s);
        },
        pw,
        "",
        "iteration count is too large",
    );
    p.expect(
        |mut s| {
            read_startup(&mut s);
            auth(&mut s, 10, b"SCRAM-SHA-256-PLUS\0\0");
            linger(s);
        },
        pw,
        "",
        "no supported SASL mechanism",
    );
    // no authentication although a password was given
    p.expect(
        |mut s| {
            read_startup(&mut s);
            auth(&mut s, 0, b"");
            send(&mut s, b'Z', b"I");
            linger(s);
        },
        pw,
        "",
        "did not ask for the password",
    );
    // cleartext and MD5 are refused, and nothing is sent back
    for (code, salt, want) in [(3u32, &b""[..], "cleartext password; refusing"), (5, &b"salt"[..], "MD5 authentication; refusing")] {
        p.expect(
            move |mut s| {
                read_startup(&mut s);
                auth(&mut s, code, salt);
                assert!(read_msg(&mut s).is_none_or(|(kind, _)| kind != b'p'));
            },
            pw,
            "",
            want,
        );
    }
    // cleartext on loopback when opted in
    p.expect(
        move |mut s| {
            read_startup(&mut s);
            auth(&mut s, 3, b"");
            let (kind, body) = read_msg(&mut s).unwrap();
            assert_eq!((kind, body), (b'p', b"hunter2-S3cret\0".to_vec()));
            auth(&mut s, 0, b"");
            send(&mut s, b'Z', b"I");
            read_statement(&mut s);
            good_result(&mut s);
            linger(s);
        },
        pw,
        "allow_cleartext=1",
        "v=[ok]",
    );
    // a server that echoes the password in its error message
    p.expect(
        |mut s| {
            read_startup(&mut s);
            auth(&mut s, 3, b"");
            let _ = read_msg(&mut s);
            send(&mut s, b'E', b"SFATAL\0C28000\0Myour password hunter2-S3cret is wrong\0\0");
            linger(s);
        },
        pw,
        "allow_cleartext=1",
        "message withheld",
    );
    p.expect(
        |mut s| {
            read_startup(&mut s);
            let _ = s.write_all(&[b'R', 0xff, 0xff, 0xff, 0xff]);
            linger(s);
        },
        pw,
        "",
        "exceeds the size limit",
    );
    p.expect(
        |mut s| {
            read_startup(&mut s);
            let _ = s.write_all(&[b'R', 0, 0, 0, 2]);
            linger(s);
        },
        pw,
        "",
        "malformed message length",
    );
    p.expect(
        |mut s| {
            read_startup(&mut s);
            let _ = s.write_all(&[b'R', 0, 0, 0, 40, 0, 0]);
        },
        pw,
        "",
        "inside a message",
    );
    // a server that never answers
    p.expect(
        |mut s| {
            read_startup(&mut s);
            linger(s);
        },
        pw,
        "connect_ms=300",
        "connection lost or timed out",
    );
}

#[test]
fn hostile_results_fail_and_the_connection_is_replaced() {
    let p = Probe::new();
    let cases: Vec<(&str, Box<dyn Fn(&mut TcpStream) + Send>)> = vec![
        ("inside a message", Box::new(|s| {
            send(s, b'T', &row_description(&["a"]));
            let _ = s.write_all(&[b'D', 0, 0, 0, 50, 0, 1]);
        })),
        // drop between two rows
        ("connection lost", Box::new(|s| {
            send(s, b'T', &row_description(&["a"]));
            send(s, b'D', &data_row(&[Some(b"1")]));
        })),
        ("exceeds the size limit", Box::new(|s| {
            let _ = s.write_all(&[b'D', 0x7f, 0xff, 0xff, 0xff]);
        })),
        ("malformed", Box::new(|s| {
            send(s, b'T', &row_description(&["a"]));
            // cell length far beyond the frame
            send(s, b'D', &[0, 1, 0x7f, 0xff, 0xff, 0xff, b'x']);
        })),
        ("malformed", Box::new(|s| {
            send(s, b'T', &row_description(&["a"]));
            send(s, b'D', &data_row(&[Some(b"1"), Some(b"2")]));
        })),
        ("malformed", Box::new(|s| {
            send(s, b'T', &row_description(&["a"]));
            send(s, b'D', &data_row(&[Some(b"a\0b")]));
        })),
        ("malformed", Box::new(|s| {
            send(s, b'T', &[0xff, 0xff, b'a', 0]);
        })),
        ("malformed", Box::new(|s| {
            send(s, b'D', &data_row(&[Some(b"1")]));
        })),
        ("malformed", Box::new(|s| send(s, b'Z', b"I"))),
        ("malformed", Box::new(|s| send(s, b'Z', b"Q"))),
        ("malformed", Box::new(|s| send(s, b'?', b""))),
        ("COPY is not supported", Box::new(|s| send(s, b'G', &[0, 0, 0]))),
        ("malformed error response", Box::new(|s| send(s, b'E', b"Mno terminator"))),
    ];
    for (want, script) in cases {
        let (port, server) = fake_server(vec![
            Box::new(move |mut s| {
                login_and_read_statement(&mut s);
                script(&mut s);
                s.shutdown(std::net::Shutdown::Write).unwrap();
                linger(s);
            }),
            // the broken connection was dropped: the pool opens a new one
            Box::new(|mut s| {
                login_and_read_statement(&mut s);
                good_result(&mut s);
                linger(s);
            }),
        ]);
        let out = p.run(port, "", "max=1", true);
        assert!(out.contains(want), "expected {want:?}, got {out:?}");
        assert!(out.ends_with("rows=1\nv=[ok]\n"), "pool did not recover: {out:?}");
        server.join().unwrap();
    }
}

#[test]
fn result_cap_errors_instead_of_truncating() {
    let p = Probe::new();
    p.expect(
        |mut s| {
            login_and_read_statement(&mut s);
            send(&mut s, b'T', &row_description(&["a"]));
            for _ in 0..100 {
                send(&mut s, b'D', &data_row(&[Some(&[b'x'; 100])]));
            }
            send(&mut s, b'C', b"SELECT 100\0");
            send(&mut s, b'Z', b"I");
            linger(s);
        },
        "",
        "max_result_bytes=4096",
        "result exceeds max_result_bytes",
    );
}

#[test]
fn bad_pool_options_are_errors() {
    let p = Probe::new();
    for opts in ["maxx=3", "max=0", "max=9999", "tls=require", "allow_md5=yes", "wait_ms"] {
        let out = p.run(1, "pw", opts, false);
        assert!(out.contains("invalid pool option"), "{opts}: {out}");
    }
}

#[test]
fn cleartext_is_never_sent_off_loopback_without_tls() {
    // an address of this machine that is not loopback; connecting a UDP socket sends nothing
    let local = UdpSocket::bind("0.0.0.0:0")
        .and_then(|u| {
            u.connect("192.0.2.1:9")?;
            u.local_addr()
        })
        .map(|a| a.ip());
    let Some(ip) = local.ok().filter(|ip| !ip.is_loopback() && !ip.is_unspecified()) else {
        eprintln!("SKIP: no non-loopback address");
        return;
    };
    let Ok(listener) = TcpListener::bind((ip, 0)) else {
        eprintln!("SKIP: cannot listen on {ip}");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        read_startup(&mut s);
        auth(&mut s, 3, b"");
        read_msg(&mut s)
    });
    let p = Probe::new();
    let out = Command::new(&p.bin)
        .env("PG_HOST", ip.to_string())
        .env("PG_PORT", port.to_string())
        .env("PG_PW", "pw-over-the-wire")
        .env("PG_OPTS", "allow_cleartext=1")
        .output()
        .unwrap();
    assert!(text(&out).contains("unencrypted non-loopback"), "{}", text(&out));
    assert!(server.join().unwrap().is_none(), "the password was sent");
}

#[test]
fn allow_hosts_policy_applies_to_the_database_host() {
    let dir = TempDir::new("policy");
    let src = "mod policy\nfn main() uses [Net, IO] {\n    match pg_pool(\"127.0.0.1\", 1, \"u\", \"d\", secret(\"\"), \"\") { Ok(_) => print(\"ok\"), Err(e) => print(e) }\n    print(pg_query(\"127.0.0.1\", 1, \"u\", \"d\", \"select 1\").unwrap_or(\"query refused\"))\n}\n";
    let manifest = "[package]\nname = \"policy\"\nversion = \"0.1.0\"\nentry = \"policy.isr\"\n\n[policy]\nallow_hosts = [\"db.internal\"]\n";
    let bin = try_build(&dir.0, "policy", src, "", "", Some(manifest)).unwrap_or_else(|e| panic!("{e}"));
    let out = text(&Command::new(bin).output().unwrap());
    assert_eq!(out, "pg: host is not in [policy].allow_hosts\nquery refused\n");
}

// ---------------------------------------------------------------------------
// Real server

struct Server {
    host: String,
    port: u16,
    user: String,
    password: String,
    db: String,
    private: Option<(PathBuf, TempDir)>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some((bin, dir)) = &self.private {
            let _ = as_postgres(&bin.join("pg_ctl"))
                .args(["-m", "immediate", "-w", "stop", "-D"])
                .arg(dir.0.join("data"))
                .output();
        }
    }
}

fn is_root() -> bool {
    cfg!(unix)
        && Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"0"))
}

/// The server refuses to run as root.
fn as_postgres(program: &Path) -> Command {
    let mut cmd = if is_root() {
        let mut c = Command::new("runuser");
        c.args(["-u", "postgres", "--"]).arg(program);
        c
    } else {
        Command::new(program)
    };
    cmd.current_dir(std::env::temp_dir());
    cmd
}

fn postgres_bin_dir() -> Option<PathBuf> {
    let exe = format!("initdb{}", std::env::consts::EXE_SUFFIX);
    if let Ok(dir) = std::env::var("ISURUS_PG_BIN") {
        return Some(PathBuf::from(dir)).filter(|d| d.join(&exe).is_file());
    }
    let mut found: Vec<PathBuf> = fs::read_dir("/usr/lib/postgresql")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("bin"))
        .filter(|d| d.join(&exe).is_file())
        .collect();
    found.sort();
    found.pop().or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?).find(|d| d.join(&exe).is_file())
    })
}

fn server_from_url(url: &str) -> Option<Server> {
    let rest = url.split_once("://")?.1;
    let rest = rest.split('?').next()?;
    let (creds, addr) = rest.rsplit_once('@')?;
    let (user, password) = creds.split_once(':').unwrap_or((creds, ""));
    let (addr, db) = addr.split_once('/')?;
    let (host, port) = addr.rsplit_once(':').unwrap_or((addr, "5432"));
    Some(Server {
        host: host.into(),
        port: port.parse().ok()?,
        user: user.into(),
        password: password.into(),
        db: db.into(),
        private: None,
    })
}

const PASSWORD: &str = "isurus-Test_pw 1";

fn start_server() -> Option<Server> {
    if let Ok(url) = std::env::var("DATABASE_URL") {
        if url.starts_with("postgres") {
            return server_from_url(&url);
        }
    }
    if cfg!(windows) {
        return None;
    }
    let bin = postgres_bin_dir()?;
    let dir = TempDir::new("srv");
    let data = dir.0.join("data");
    fs::write(dir.0.join("pwfile"), format!("{PASSWORD}\n")).unwrap();
    if is_root() {
        let ok = Command::new("chown").args(["-R", "postgres"]).arg(&dir.0).status();
        if !ok.is_ok_and(|s| s.success()) {
            return None;
        }
    }
    let init = as_postgres(&bin.join("initdb"))
        .arg("-D")
        .arg(&data)
        .args(["-U", "isurus", "--auth-host=scram-sha-256", "--auth-local=trust", "-E", "UTF8"])
        .arg(format!("--pwfile={}", dir.0.join("pwfile").display()))
        .output()
        .ok()?;
    if !init.status.success() {
        eprintln!("SKIP: initdb failed: {}", text(&init));
        return None;
    }
    let port = TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
    let start = as_postgres(&bin.join("pg_ctl"))
        .arg("-D")
        .arg(&data)
        .arg("-l")
        .arg(dir.0.join("log"))
        .arg("-o")
        .arg(format!(
            "-p {port} -k {} -c listen_addresses=127.0.0.1 -c max_connections=60 -c fsync=off",
            dir.0.display()
        ))
        .args(["-w", "start"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    assert!(start.success(), "pg_ctl start failed: {}", fs::read_to_string(dir.0.join("log")).unwrap_or_default());
    Some(Server {
        host: "127.0.0.1".into(),
        port,
        user: "isurus".into(),
        password: PASSWORD.into(),
        db: "postgres".into(),
        private: Some((bin, dir)),
    })
}

impl Server {
    fn run(&self, bin: &Path, extra: &[(&str, &str)]) -> String {
        let mut cmd = Command::new(bin);
        cmd.env("PG_HOST", &self.host)
            .env("PG_PORT", self.port.to_string())
            .env("PG_USER", &self.user)
            .env("PG_PW", &self.password)
            .env("PG_DB", &self.db)
            .env("PG_TABLE", format!("isurus_pgtest_{}", std::process::id()));
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "program failed: {}", text(&out));
        assert!(!text(&out).contains("Sanitizer"), "{}", text(&out));
        text(&out)
    }
}

const PRELUDE: &str = r#"
fn env(name: str) -> str uses [Env] {
    return env_get(name).unwrap_or("")
}

fn open(opts: str) -> res[i64, str] uses [Net, Env] {
    let port = json_parse_i64(env("PG_PORT"))?
    return pg_pool(env("PG_HOST"), port, env("PG_USER"), env("PG_DB"), secret(env("PG_PW")), opts)
}

fn sql(h: i64, text: str, params: vec[PgParam]) -> i64 uses [Net, IO] {
    match pg_exec(h, text, params) {
        Ok(r) => { return r.affected }
        Err(e) => {
            print(e)
            return -1
        }
    }
}

fn cell(h: i64, text: str, params: vec[PgParam]) -> str uses [Net] {
    match pg_exec(h, text, params) {
        Ok(r) => {
            if r.rows.len() == 0 { return "<none>" }
            return r.rows[0].values[0].unwrap_or("<null>")
        }
        Err(e) => { return e }
    }
}
"#;

const BEHAVIOUR: &str = r#"mod behaviour
#[derive(Row)]
struct Item { id: i64, name: str, note: opt[str] }

fn items(pool: i64, t: str) -> res[i64, str] uses [Net, IO] {
    let r = pg_exec(pool, f"select id, name, note from {t} order by id", [])?
    print(r.columns[2])
    for row in r.rows {
        let item = Item_from_row(row)?
        match item.note { Some(n) => print(f"{item.id} {item.name} [{n}]"), None => print(f"{item.id} {item.name} NULL") }
    }
    return Ok(r.rows.len())
}

fn run(pool: i64, t: str) -> res[i64, str] uses [Net, IO, Env] {
    sql(pool, f"drop table if exists {t}", [])
    sql(pool, f"create table {t} (id int8 primary key, name text not null, note text)", [])
    // injection: the payload is stored as data
    let evil: untrusted[str] = untrusted(f"x'); DROP TABLE {t}; --")
    print_i64(sql(pool, f"insert into {t} values ($1, $2, $3), ($4, $5, $6)",
        [pg_int(1), pg_text(evil), pg_null(), pg_int(2), pg_text("$1 \\ ' é"), pg_text("")]))
    items(pool, t)?
    print(cell(pool, f"select count(*) from {t} where name = $1", [pg_text(evil)]))
    print(cell(pool, "select $1::bool and not $2::bool", [pg_bool(true), pg_bool(false)]))
    print(cell(pool, "select $1::float8 * 2", [pg_float(1.25)]))
    print(cell(pool, "select 1; select 2", []))
    print(cell(pool, f"insert into {t} values (1, 'dup', null)", []))

    let c = pg_acquire(pool)?
    pg_begin(c)?
    print(cell(c, f"insert into {t} values (3, 'rolled', null) returning name", []))
    pg_rollback(c)?
    pg_begin(c)?
    print_i64(sql(c, f"insert into {t} values (4, 'committed', null)", []))
    pg_commit(c)?
    print(cell(pool, f"select string_agg(name, ',' order by id) from {t} where id > 2", []))
    // a failed transaction must not report a successful commit
    pg_begin(c)?
    print_i64(sql(c, f"insert into {t} values (5, 'lost', null)", []))
    print(cell(c, "select no_such_column", []))
    match pg_commit(c) { Ok(_) => print("BAD"), Err(e) => print(e) }
    match pg_commit(c) { Ok(_) => print("BAD"), Err(e) => print(e) }
    // released with an open transaction: rolled back
    pg_begin(c)?
    print_i64(sql(c, f"insert into {t} values (6, 'open', null)", []))
    print_bool(pg_release(c))
    print_bool(pg_release(c))
    print(cell(c, "select 1", []))
    print(cell(pool, f"select count(*) from {t} where id > 4", []))
    print(cell(pool, "begin", []))
    match pg_begin(pool) { Ok(_) => print("BAD"), Err(e) => print(e) }
    sql(pool, f"drop table {t}", [])
    return Ok(0)
}

// one connection: the pool is exhausted, then a killed backend is replaced
fn limits() -> res[i64, str] uses [Net, IO, Env] {
    let small = open("max=1 wait_ms=200 max_result_bytes=4096")?
    let held = pg_acquire(small)?
    match pg_acquire(small) { Ok(_) => print("BAD"), Err(e) => print(e) }
    let pid = cell(held, "select pg_backend_pid()", [])
    pg_release(held)
    let other = open("max=1")?
    print(cell(other, "select pg_terminate_backend($1::int4, 5000)", [pg_text(pid)]))
    print(cell(other, "select count(*) from pg_stat_activity where pid = $1::int4", [pg_text(pid)]))
    print(cell(small, "select 'reconnected'", []))
    let first = cell(small, "select pg_backend_pid()", [])
    print_bool(first != pid && cell(small, "select pg_backend_pid()", []) == first)
    print(cell(small, "select repeat('x', 8000)", []))
    print(cell(small, "select 'still works'", []))
    print(cell(small, "set statement_timeout = 0", []))
    let slow = open("max=1 timeout_ms=200")?
    print(cell(slow, "select pg_sleep(5)::text", []))
    print(cell(slow, "select 'after timeout'", []))
    let big = open("max=1")?
    let r = pg_exec(big, "select g, repeat('y', 1000) from generate_series(1, 5000) g", [])?
    print_i64(r.rows.len())
    print_i64(r.affected)
    print_bool(pg_pool_close(small))
    print_bool(pg_pool_close(small))
    print(cell(small, "select 1", []))
    pg_pool_close(other)
    pg_pool_close(slow)
    pg_pool_close(big)
    return Ok(0)
}

fn main() uses [Net, IO, Env] {
    match open("max=3") {
        Ok(pool) => {
            match run(pool, env("PG_TABLE")) { Ok(_) => print("done"), Err(e) => print(e) }
            pg_pool_close(pool)
        }
        Err(e) => print(e),
    }
    match limits() { Ok(_) => print("done"), Err(e) => print(e) }
    match pg_pool(env("PG_HOST"), json_parse_i64(env("PG_PORT")).unwrap_or(0), env("PG_USER"), env("PG_DB"), secret("not the password"), "") {
        Ok(_) => print("BAD"),
        Err(e) => print(e),
    }
}
"#;

const CONCURRENCY: &str = r#"mod concurrency
fn work(pool: i64, t: str, id: i64) uses [Net, IO] {
    let mut i = 0
    let mut errors = 0
    while i < 20 {
        let want = id * 1000 + i
        if cell(pool, "select $1::int8", [pg_int(want)]) != i64_to_str(want) { errors = errors + 1 }
        match pg_acquire(pool) {
            Ok(c) => {
                match pg_begin(c) { Ok(_) => {}, Err(_) => { errors = errors + 1 } }
                if sql(c, f"insert into {t} values ($1)", [pg_int(id)]) != 1 { errors = errors + 1 }
                if i < 10 { match pg_commit(c) { Ok(_) => {}, Err(_) => { errors = errors + 1 } } }
                if !pg_release(c) { errors = errors + 1 }
            }
            Err(e) => {
                print(e)
                errors = errors + 1
            }
        }
        i = i + 1
    }
    print(f"errors={errors}")
}

// pools opened and closed while other threads do the same
fn churn() uses [Net, IO, Env] {
    let mut i = 0
    while i < 4 {
        match open("max=1") {
            Ok(p) => {
                if cell(p, "select 'c'", []) != "c" { print("churn failed") }
                pg_pool_close(p)
            }
            Err(e) => print(e),
        }
        i = i + 1
    }
}

fn main() uses [Net, IO, Env] {
    match open("max=3 wait_ms=60000") {
        Ok(pool) => {
            let t = env("PG_TABLE")
            let t2 = str_concat(t, "_c")
            sql(pool, f"drop table if exists {t2}", [])
            sql(pool, f"create table {t2} (w int8)", [])
            scope {
                spawn work(pool, t2, 1)
                spawn work(pool, t2, 2)
                spawn work(pool, t2, 3)
                spawn work(pool, t2, 4)
                spawn work(pool, t2, 5)
                spawn work(pool, t2, 6)
                spawn churn()
                spawn churn()
            }
            print(cell(pool, f"select count(*) from {t2}", []))
            sql(pool, f"drop table {t2}", [])
            pg_pool_close(pool)
        }
        Err(e) => print(e),
    }
}
"#;

/// Counts descriptors before and after many pool and connection cycles.
const DESCRIPTORS: &str = r#"mod descriptors
fn fds() -> i64 uses [FS.Read] {
    match fs_list_dir("/proc/self/fd") {
        Ok(list) => { return str_split(list, "\n").len() }
        Err(_) => { return -1 }
    }
}

fn cycle() uses [Net, IO, Env] {
    match open("max=4") {
        Ok(p) => {
            match pg_acquire(p) {
                Ok(c) => {
                    cell(c, "select 1", [])
                    match pg_acquire(p) {
                        Ok(d) => { pg_release(d) }
                        Err(e) => print(e),
                    }
                    pg_release(c)
                }
                Err(e) => print(e),
            }
            cell(p, "select pg_terminate_backend(pg_backend_pid())", [])
            cell(p, "select 2", [])
            pg_pool_close(p)
        }
        Err(e) => print(e),
    }
    // every way of failing to connect
    match pg_pool("127.0.0.1", 1, "u", "d", secret(""), "") { Ok(_) => print("BAD"), Err(_) => {} }
    match pg_pool(env("PG_HOST"), json_parse_i64(env("PG_PORT")).unwrap_or(0), env("PG_USER"), env("PG_DB"), secret("wrong"), "") {
        Ok(_) => print("BAD"),
        Err(_) => {}
    }
}

fn main() uses [Net, IO, Env, FS.Read] {
    cycle()
    let before = fds()
    let mut i = 0
    while i < 25 {
        cycle()
        i = i + 1
    }
    print_bool(before > 0 && fds() == before)
}
"#;

/// Statements stay prepared on a connection. A schema change, DEALLOCATE and
/// eviction must not surface, except inside a transaction, which has failed.
const PREPARED: &str = r#"mod prepared
fn show(what: str, r: res[PgRows, str]) uses [IO] {
    match r {
        Ok(rows) => {
            let mut line = what
            for row in rows.rows { for v in row.values { let t = v.unwrap_or("null")
                line = f"{line} {t}" } }
            let n = rows.columns.len()
            print(f"{line} cols={n}")
        }
        Err(e) => print(f"{what}: {e}"),
    }
}
fn main() uses [Net, IO, Env] {
    match pg_pool(env("PG_HOST"), json_parse_i64(env("PG_PORT")).unwrap_or(0), env("PG_USER"), env("PG_DB"), secret(env("PG_PW")), "max=1") {
        Err(e) => print(e),
        Ok(db) => {
            show("drop", pg_exec(db, "drop table if exists isurus_pgtest_prepared", []))
            show("create", pg_exec(db, "create table isurus_pgtest_prepared (a int8)", []))
            show("insert", pg_exec(db, "insert into isurus_pgtest_prepared values (1)", []))
            show("one", pg_exec(db, "select * from isurus_pgtest_prepared", []))
            show("alter", pg_exec(db, "alter table isurus_pgtest_prepared add column b text default 'x'", []))
            show("two", pg_exec(db, "select * from isurus_pgtest_prepared", []))
            show("dealloc", pg_exec(db, "deallocate all", []))
            show("two", pg_exec(db, "select * from isurus_pgtest_prepared", []))
            for i in 0..150 {
                match pg_exec(db, f"select {i}::int8", []) { Ok(r) => { if r.rows[0].values[0].unwrap_or("") != f"{i}" { print("WRONG") } }
                    Err(e) => print(e) }
            }
            show("two", pg_exec(db, "select * from isurus_pgtest_prepared", []))
            match pg_acquire(db) {
                Ok(c) => {
                    show("one", pg_exec(c, "select * from isurus_pgtest_prepared", []))
                    show("alter", pg_exec(c, "alter table isurus_pgtest_prepared drop column b", []))
                    pg_begin(c)
                    show("in tx", pg_exec(c, "select * from isurus_pgtest_prepared", []))
                    pg_rollback(c)
                    show("after", pg_exec(c, "select * from isurus_pgtest_prepared", []))
                    show("bad", pg_exec(c, "select $1::int8 / 0", [pg_int(1)]))
                    show("bad", pg_exec(c, "select $1::int8 / 0", [pg_int(1)]))
                    show("syntax", pg_exec(c, "selec", []))
                    show("syntax", pg_exec(c, "selec", []))
                    show("dealloc one", pg_exec(c, "deallocate s3", []))
                    for i in 0..70 { match pg_exec(c, f"select {i}::int4", []) { Ok(_) => {}
                        Err(e) => print(e) } }
                    show("empty", pg_exec(c, "", []))
                    show("end", pg_exec(c, "select 7", []))
                    pg_release(c)
                }
                Err(e) => print(e),
            }
            show("drop", pg_exec(db, "drop table isurus_pgtest_prepared", []))
            pg_pool_close(db)
        }
    }
}
"#;

#[test]
fn real_server() {
    let Some(server) = start_server() else {
        eprintln!("SKIP: no DATABASE_URL and no initdb; pg real-server tests not run");
        return;
    };
    let dir = TempDir::new("real");
    let asan = sanitizer("address,undefined");
    let program = |name: &str, body: &str, flags: &str| {
        let src = format!("{body}{PRELUDE}");
        try_build(&dir.0, name, &src, flags, "", None).unwrap_or_else(|e| panic!("build {name}:\n{e}"))
    };

    let out = server.run(&program("behaviour", BEHAVIOUR, &asan), &[]);
    let expected = [
        "2",
        "note",
        "1 x'); DROP TABLE",
        "2 $1 \\ ' é []",
        "1\nt\n2.5\n",
        "cannot insert multiple commands",
        "duplicate key value",
        "rolled\n1\ncommitted\n1\n",
        "column \"no_such_column\" does not exist",
        "the transaction had failed and was rolled back\npg: no transaction is open\n1\ntrue\nfalse\n",
        "invalid, closed or released handle\n0\n",
        "left a transaction open",
        "needs a connection from pg_acquire",
        "done\npg: timed out waiting for a pooled connection\nt\n0\nreconnected\ntrue\n",
        "result exceeds max_result_bytes",
        "still works\n",
        "connection lost or timed out",
        "after timeout\n5000\n5000\ntrue\nfalse\npg: invalid, closed or released handle\ndone\n",
        "password authentication failed",
    ];
    let mut rest = out.as_str();
    for want in expected {
        let at = rest.find(want).unwrap_or_else(|| panic!("missing {want:?} in order in:\n{out}"));
        rest = &rest[at + want.len()..];
    }
    assert!(!out.contains("BAD") && !out.contains("not the password"), "{out}");

    let want = format!("{}60\n", "errors=0\n".repeat(6));
    let tsan = sanitizer("thread");
    for (name, flags) in [("conc_tsan", &tsan), ("conc_asan", &asan)] {
        let out = server.run(&program(name, CONCURRENCY, flags), &[("TSAN_OPTIONS", "halt_on_error=1")]);
        assert_eq!(out, want, "{name}");
    }

    let out = server.run(&program("prepared", PREPARED, &asan), &[]);
    let want = "drop cols=0\ncreate cols=0\ninsert cols=0\none 1 cols=1\nalter cols=0\ntwo 1 x cols=2\ndealloc cols=0\n\
        two 1 x cols=2\ntwo 1 x cols=2\none 1 x cols=2\nalter cols=0\n\
        in tx: pg: cached plan must not change result type (SQLSTATE 0A000)\nafter 1 cols=1\n\
        bad: pg: division by zero (SQLSTATE 22012)\nbad: pg: division by zero (SQLSTATE 22012)\n\
        syntax: pg: syntax error at or near \"selec\" (SQLSTATE 42601)\nsyntax: pg: syntax error at or near \"selec\" (SQLSTATE 42601)\n\
        dealloc one cols=0\nempty cols=0\nend 7 cols=1\ndrop cols=0\n";
    assert_eq!(out, want);

    if cfg!(target_os = "linux") {
        let out = server.run(&program("descriptors", DESCRIPTORS, ""), &[]);
        assert_eq!(out, "true\n", "descriptor leak");
    }

    example_runs(&server, &dir.0, &asan);
    if server.private.is_some() {
        md5_needs_opt_in(&server, &dir.0);
        tls_verifies_the_server(&server, &dir.0);
    }
}

fn example_runs(server: &Server, dir: &Path, flags: &str) {
    let src = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/pg_backend.isr")).unwrap();
    let bin = try_build(dir, "example", &src, flags, "", None).unwrap_or_else(|e| panic!("{e}"));
    let out = server.run(&bin, &[]);
    assert_eq!(
        out,
        "inserted 2\n1 Ada (countess) balance=100\n2 Grace balance=50\n\
         transfer failed: insufficient funds\ntransfer ok\n1 Ada balance=70\n2 Grace balance=80\n"
    );
}

fn psql(server: &Server, sql: &str) {
    let (bin, dir) = server.private.as_ref().unwrap();
    let out = as_postgres(&bin.join("psql"))
        .arg("-h")
        .arg(&dir.0)
        .args(["-p", &server.port.to_string(), "-U", "isurus", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql])
        .output()
        .unwrap();
    assert!(out.status.success(), "psql: {}", text(&out));
}

fn rewrite_hba(server: &Server, first_line: &str) {
    let (_, dir) = server.private.as_ref().unwrap();
    let hba = dir.0.join("data/pg_hba.conf");
    let old = fs::read_to_string(&hba).unwrap();
    fs::write(&hba, format!("{first_line}\n{old}")).unwrap();
}

const ONE_QUERY: &str = r#"mod one_query
fn main() uses [Net, IO, Env] {
    match open(env("PG_OPTS")) {
        Ok(p) => print(cell(p, "select current_user", [])),
        Err(e) => print(e),
    }
}
"#;

const TLS_REUSE: &str = r#"mod tls_reuse
fn main() uses [Net, IO, Env] {
    match open(env("PG_OPTS")) {
        Ok(p) => {
            let first = cell(p, "select pg_backend_pid()", [])
            print_bool(cell(p, "select pg_backend_pid()", []) == first)
            match pg_exec(p, "select repeat($1, 3000) from generate_series(1, 2000)", [pg_text("z")]) {
                Ok(r) => print_i64(r.rows.len()),
                Err(e) => print(e),
            }
            pg_pool_close(p)
        }
        Err(e) => print(e),
    }
}
"#;

fn md5_needs_opt_in(server: &Server, dir: &Path) {
    psql(server, "set password_encryption = 'md5'; create user md5user password 'md5 secret'");
    rewrite_hba(server, "host all md5user 127.0.0.1/32 md5");
    psql(server, "select pg_reload_conf()");
    let flags = sanitizer("address,undefined");
    let bin = try_build(dir, "md5", &format!("{ONE_QUERY}{PRELUDE}"), &flags, "", None).unwrap_or_else(|e| panic!("{e}"));
    let creds = [("PG_USER", "md5user"), ("PG_PW", "md5 secret")];
    let out = server.run(&bin, &creds);
    assert!(out.contains("server asks for MD5"), "{out}");
    let out = server.run(&bin, &[creds[0], creds[1], ("PG_OPTS", "allow_md5=1")]);
    assert_eq!(out, "md5user\n");
    let out = server.run(&bin, &[creds[0], ("PG_PW", "nope"), ("PG_OPTS", "allow_md5=1")]);
    assert!(out.contains("password authentication failed"), "{out}");
}

fn tls_verifies_the_server(server: &Server, dir: &Path) {
    let link = "-lssl -lcrypto";
    let flags = "-DISURUS_TLS_ENABLE_OPENSSL";
    let src = format!("{ONE_QUERY}{PRELUDE}");
    let plain = try_build(dir, "tls_off", &src, "", "", None).unwrap_or_else(|e| panic!("{e}"));
    let out = server.run(&plain, &[("PG_OPTS", "tls=verify-full")]);
    assert!(out.contains("needs a build with"), "{out}");
    let bin = match try_build(dir, "tls", &src, flags, link, None) {
        Ok(bin) => bin,
        Err(e) => {
            eprintln!("SKIP: OpenSSL is not available: {e}");
            return;
        }
    };
    let out = server.run(&bin, &[("PG_OPTS", "tls=verify-full")]);
    assert!(out.contains("server refused TLS"), "{out}");

    let (_, srv) = server.private.as_ref().unwrap();
    let data = srv.0.join("data");
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=isurus-test", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout"])
        .arg(data.join("server.key"))
        .arg("-out")
        .arg(data.join("server.crt"))
        .output();
    if !made.is_ok_and(|o| o.status.success()) {
        eprintln!("SKIP: openssl command is not available");
        return;
    }
    let ca = dir.join("ca.crt");
    fs::copy(data.join("server.crt"), &ca).unwrap();
    if is_root() {
        let _ = Command::new("chown").arg("postgres").arg(data.join("server.key")).arg(data.join("server.crt")).status();
    }
    psql(server, "alter system set ssl = on");
    psql(server, "select pg_reload_conf()");
    thread::sleep(Duration::from_millis(500));
    let trust = [("SSL_CERT_FILE", ca.to_str().unwrap()), ("PG_OPTS", "tls=verify-full")];
    let out = server.run(&bin, &trust);
    assert_eq!(out, "isurus\n", "TLS with a trusted certificate");
    let reuse = try_build(dir, "tls_reuse", &format!("{TLS_REUSE}{PRELUDE}"), &format!("{flags} {}", sanitizer("address,undefined")), link, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(server.run(&reuse, &trust), "true\n2000\n", "TLS pool reuse");
    let out = server.run(&bin, &[("PG_OPTS", "tls=verify-full")]);
    assert!(out.contains("certificate verification failed"), "untrusted CA: {out}");
    // the certificate names 127.0.0.1 only
    let out = server.run(&bin, &[trust[0], trust[1], ("PG_HOST", "localhost")]);
    assert!(out.contains("certificate verification failed"), "wrong host name accepted: {out}");
}
