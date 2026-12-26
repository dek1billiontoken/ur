//! `httpd_serve` over real sockets. The server program is
//! `tests/http_serve_app.isr`; it inherits `CC` and `ISURUS_CC_FLAGS`, so the
//! same tests run under the sanitizers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

fn app_exe() -> &'static PathBuf {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("isurus_http_serve_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(format!("app{}", std::env::consts::EXE_SUFFIX));
        let out = Command::new(env!("CARGO_BIN_EXE_isurus"))
            .args(["build", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/http_serve_app.isr"), "-o"])
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "build failed: {}", String::from_utf8_lossy(&out.stderr));
        exe
    })
}

struct Server {
    child: Child,
    out: BufReader<ChildStdout>,
    port: u16,
}

impl Server {
    fn start() -> Server {
        Server::start_with(&[])
    }

    fn start_with(env: &[(&str, &str)]) -> Server {
        let mut child = Command::new(app_exe())
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let port = line.trim().parse().unwrap_or_else(|_| panic!("no port: {line:?}"));
        Server { child, out, port }
    }

    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        s
    }

    /// One request on a fresh connection; returns (status, headers, body).
    fn request(&self, method: &str, path: &str, body: &str) -> Reply {
        let mut s = self.connect();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        read_reply(&mut BufReader::new(s), method == "HEAD").expect("no reply")
    }

    /// Sends raw bytes, half-closes, and returns everything the server says.
    fn raw(&self, bytes: &[u8]) -> String {
        let mut s = self.connect();
        // The server may reject early and close while we are still writing.
        let _ = s.write_all(bytes);
        let _ = s.shutdown(Shutdown::Write);
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all);
        String::from_utf8_lossy(&all).into_owned()
    }

    /// Stops through `httpd_stop`, checks a clean exit and returns stdout.
    fn stop(mut self) -> String {
        assert_eq!(self.request("POST", "/stop", "").status, 200);
        self.finish()
    }

    fn finish(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                break st;
            }
            assert!(Instant::now() < deadline, "server did not exit");
            thread::sleep(Duration::from_millis(10));
        };
        let mut out = String::new();
        self.out.read_to_string(&mut out).unwrap();
        let mut err = String::new();
        self.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        // A sanitizer report or a leak makes the status non-zero.
        assert!(status.success(), "{status:?}: {out}{err}");
        assert!(!err.contains("ThreadSanitizer") && !err.contains("runtime error"), "{err}");
        out
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

fn read_reply(r: &mut BufReader<TcpStream>, head: bool) -> Option<Reply> {
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return None;
    }
    let status = line.split(' ').nth(1)?.parse().ok()?;
    let mut headers = String::new();
    let mut length = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            return None;
        }
        if h == "\r\n" {
            break;
        }
        if let Some(v) = h.strip_prefix("Content-Length: ") {
            length = v.trim().parse().ok()?;
        }
        headers.push_str(&h);
    }
    let mut body = vec![0u8; if head { 0 } else { length }];
    r.read_exact(&mut body).ok()?;
    Some(Reply { status, headers, body: String::from_utf8_lossy(&body).into_owned() })
}

fn status_of(reply: &str) -> u16 {
    reply.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

#[test]
fn routes_params_headers_and_json() {
    let s = Server::start();
    assert_eq!(s.request("GET", "/", "").body, "hello");
    assert_eq!(s.request("GET", "/users/42/posts/a%20b", "").body, "42/a%20b");
    assert_eq!(s.request("GET", "/users/42", "").status, 404);
    assert_eq!(s.request("GET", "/users//posts/1", "").status, 404);
    assert_eq!(s.request("GET", "/nope", "").status, 404);
    let r = s.request("DELETE", "/echo", "");
    assert_eq!(r.status, 405);
    assert!(r.headers.contains("Allow: POST\r\n"), "{}", r.headers);

    let r = s.request("HEAD", "/", "");
    assert_eq!((r.status, r.body.as_str()), (200, ""));
    assert!(r.headers.contains("Content-Length: 5\r\n"));

    let got = s.raw(b"GET /describe?a=1&b=2 HTTP/1.1\r\nHost: t\r\nX-AGENT:  curl  \r\nConnection: close\r\n\r\n");
    assert!(got.ends_with("GET /describe a=1&b=2 curl"), "{got}");

    let r = s.request("POST", "/users", r#"{"id":7,"name":"Ada \"A\""}"#);
    assert_eq!((r.status, r.body.as_str()), (201, r#"{"id":7,"name":"Ada \"A\""}"#));
    assert!(r.headers.contains("Content-Type: application/json\r\n"));
    for bad in ["", "{", "[]", r#"{"id":"x","name":"n"}"#, r#"{"id":1}"#] {
        let r = s.request("POST", "/users", bad);
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
        assert!(r.body.starts_with("{\"error\":"), "{}", r.body);
    }
    let out = s.stop();
    assert!(out.contains("served "), "{out}");
}

#[test]
fn many_parallel_clients_on_kept_alive_connections() {
    let s = Server::start();
    const CLIENTS: usize = 64;
    const EACH: usize = 40;
    thread::scope(|scope| {
        for c in 0..CLIENTS {
            let s = &s;
            scope.spawn(move || {
                let mut conn = BufReader::new(s.connect());
                for i in 0..EACH {
                    let body = format!("client {c} request {i}");
                    write!(conn.get_mut(), "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                    let r = read_reply(&mut conn, false).expect("reply");
                    assert_eq!((r.status, r.body), (200, body));
                    write!(conn.get_mut(), "GET /count HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
                    assert_eq!(read_reply(&mut conn, false).expect("reply").status, 200);
                }
            });
        }
    });
    // Shared state: no increment was lost.
    assert_eq!(s.request("GET", "/count", "").body, (CLIENTS * EACH + 1).to_string());
    let out = s.stop();
    assert!(out.contains(&format!("served {}", CLIENTS * EACH * 2 + 2)), "{out}");
}

#[test]
fn handlers_run_at_the_same_time() {
    let s = Server::start();
    let t = Instant::now();
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert_eq!(s.request("GET", "/slow", "").body, "slept"));
        }
    });
    // Four 700 ms handlers on four workers; in series they would take 2.8 s.
    assert!(t.elapsed() < Duration::from_millis(2400), "{:?}", t.elapsed());
    s.stop();
}

#[test]
fn slow_clients_hold_no_worker_and_get_408() {
    let s = Server::start();
    // More than the workers, and close to the connection limit of 300.
    let mut slow: Vec<TcpStream> = (0..200)
        .map(|i| {
            let mut c = s.connect();
            c.write_all(if i % 2 == 0 { b"GET / HTTP/1.1\r\nHos" } else { b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 9\r\n\r\nab" }).unwrap();
            c
        })
        .collect();
    let t = Instant::now();
    for _ in 0..20 {
        assert_eq!(s.request("GET", "/", "").body, "hello");
    }
    assert!(t.elapsed() < Duration::from_millis(1400), "{:?}", t.elapsed());
    // Trickling bytes does not extend the request deadline.
    for _ in 0..4 {
        thread::sleep(Duration::from_millis(400));
        for c in &mut slow {
            let _ = c.write_all(b"t");
        }
    }
    let mut timed_out = 0;
    for mut c in slow {
        let mut all = String::new();
        let _ = c.read_to_string(&mut all);
        // The bodies of the POSTs may have completed after the deadline reset
        // the socket; what matters is that none is left open and unanswered.
        if status_of(&all) == 408 {
            timed_out += 1;
        }
    }
    assert!(timed_out >= 100, "{timed_out} of 200 got 408");
    s.stop();
}

/// Sends one byte every 200 ms until the server answers. Returns the answer and
/// how long it took.
fn trickle(s: &Server, start: &[u8]) -> (String, Duration) {
    let t = Instant::now();
    let mut c = s.connect();
    c.write_all(start).unwrap();
    let mut reader = c.try_clone().unwrap();
    let answer = thread::spawn(move || {
        let mut all = String::new();
        let _ = reader.read_to_string(&mut all);
        (all, t.elapsed())
    });
    while !answer.is_finished() && t.elapsed() < Duration::from_secs(15) {
        thread::sleep(Duration::from_millis(200));
        let _ = c.write_all(b"a");
    }
    answer.join().unwrap()
}

/// One deadline for the headers (1.5 s here) and one for the whole request
/// (3 s), however steadily the bytes keep coming.
#[test]
fn trickled_bytes_do_not_extend_the_deadlines() {
    let s = Server::start();
    let (got, took) = trickle(&s, b"GET / HTTP/1.1\r\nHost: t\r\nX: ");
    assert_eq!(status_of(&got), 408, "{got}");
    assert!(took >= Duration::from_millis(1400) && took < Duration::from_millis(2900), "header: {took:?}");
    for head in [
        &b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\n"[..],
        &b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n"[..],
    ] {
        let (got, took) = trickle(&s, head);
        assert_eq!(status_of(&got), 408, "{got}");
        assert!(took >= Duration::from_millis(2900) && took < Duration::from_millis(6000), "request: {took:?}");
    }
    s.stop();
}

/// Connections that send nothing hold no worker, so the server answers at once.
#[test]
fn idle_clients_do_not_stop_the_server() {
    let s = Server::start();
    let idle: Vec<TcpStream> = (0..40).map(|_| s.connect()).collect();
    let t = Instant::now();
    assert_eq!(s.request("GET", "/", "").body, "hello");
    assert!(t.elapsed() < Duration::from_millis(1000), "{:?}", t.elapsed());
    drop(idle);
    s.stop();
}

#[test]
fn idle_connections_make_room_when_full() {
    let s = Server::start();
    let idle: Vec<TcpStream> = (0..300).map(|_| s.connect()).collect();
    assert_eq!(s.request("GET", "/", "").body, "hello");
    drop(idle);
    s.stop();
}

#[test]
fn pipelined_requests_and_half_close() {
    let s = Server::start();
    let mut burst = Vec::new();
    for i in 0..200 {
        let body = format!("n{i}");
        burst.extend_from_slice(format!("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
    }
    let mut c = s.connect();
    c.write_all(&burst).unwrap();
    // Half-closed: the client still expects every reply.
    c.shutdown(Shutdown::Write).unwrap();
    let mut r = BufReader::new(c);
    for i in 0..200 {
        assert_eq!(read_reply(&mut r, false).expect("reply").body, format!("n{i}"));
    }
    assert!(read_reply(&mut r, false).is_none());

    // A half-closed partial request is just closed.
    assert_eq!(s.raw(b"GET / HTTP/1.1\r\nHost"), "");
    // Byte by byte, with a chunked body.
    let mut c = s.connect();
    c.set_nodelay(true).unwrap();
    let msg = b"\r\nPOST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: Chunked\r\n\r\n3;x=y\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n";
    for b in msg {
        c.write_all(&[*b]).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(read_reply(&mut BufReader::new(c), false).unwrap().body, "abc0123456789");
    s.stop();
}

#[test]
fn malformed_and_smuggling_attempts_are_refused() {
    let s = Server::start();
    let cases: &[(&str, u16)] = &[
        ("GET / HTTP/1.1\nHost: t\n\n", 400),
        ("GET / HTTP/1.1\r\nHost: t\r\nX: a\rb\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
        ("GET  / HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        ("GET /a b HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        ("GET http://x/ HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        ("GET /#f HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        ("G(T / HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        ("garbage\r\n\r\n", 400),
        ("GET / HTTP/2.0\r\nHost: t\r\n\r\n", 505),
        ("GET / HTTP/1.1\r\nHost : t\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: t\r\nX: 1\r\n  folded\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: t\r\n: v\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3, 3\r\n\r\nabc", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: +3\r\n\r\nabc", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: -1\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 0x3\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: \r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501),
        ("POST /echo HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3 \r\nabc\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\nabc\r\n0\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n", 400),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffff\r\n", 413),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 999999999999999999999999\r\n\r\n", 413),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 200001\r\n\r\n", 413),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nExpect: nonsense\r\n\r\n", 417),
        ("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\na\0c", 400),
        ("GET / HTTP/1.1\r\nHost: t\r\nX: a\0c\r\n\r\n", 400),
    ];
    for (req, want) in cases {
        // A second request behind each bad one must never be answered.
        let got = s.raw(format!("{req}GET / HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes());
        assert_eq!(status_of(&got), *want, "{req:?} -> {got}");
        assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "{req:?} -> {got}");
        assert!(got.contains("Connection: close\r\n"), "{got}");
    }
    // Random bytes: the server answers or closes, and keeps serving.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let alphabet = b"GETPOST /:;=\r\n\r\n0123456789abcXY\0\x80Content-Length Transfer-Encoding chunked Host";
    for round in 0..300 {
        let mut junk = if round % 2 == 0 { b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec() } else { b"GET / HTTP/1.1\r\n".to_vec() };
        for _ in 0..(round % 90) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            junk.push(alphabet[(seed % alphabet.len() as u64) as usize]);
        }
        s.raw(&junk);
    }
    assert_eq!(s.request("GET", "/", "").body, "hello");
    s.stop();
}

#[test]
fn size_limits_large_bodies_and_replies() {
    let s = Server::start();
    let body = "x".repeat(200_000);
    assert_eq!(s.request("POST", "/echo", &body).body, body);

    // 413 must survive the client still sending.
    let mut c = s.connect();
    write!(c, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5000000\r\n\r\n").unwrap();
    let _ = c.write_all(&vec![b'x'; 100_000]);
    assert_eq!(read_reply(&mut BufReader::new(c), false).unwrap().status, 413);

    let chunk = format!("10000\r\n{}\r\n", "y".repeat(0x10000));
    let got = s.raw(format!("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n", chunk.repeat(4)).as_bytes());
    assert_eq!(status_of(&got), 413, "{got}");

    let long = "a".repeat(5000);
    assert_eq!(status_of(&s.raw(format!("GET / HTTP/1.1\r\nHost: t\r\nX: {long}\r\n\r\n").as_bytes())), 431);
    assert_eq!(status_of(&s.raw(format!("GET /{long}").as_bytes())), 431);
    let many = "X: 1\r\n".repeat(101);
    assert_eq!(status_of(&s.raw(format!("GET / HTTP/1.1\r\nHost: t\r\n{many}\r\n").as_bytes())), 431);
    let trailers = "T: 1234567890\r\n".repeat(400);
    let got = s.raw(format!("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n{trailers}\r\n").as_bytes());
    assert_eq!(status_of(&got), 431, "{got}");

    // Expect: 100-continue.
    let mut c = s.connect();
    write!(c, "POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n").unwrap();
    let mut r = BufReader::new(c);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert_eq!(line, "HTTP/1.1 100 Continue\r\n");
    r.read_line(&mut line).unwrap();
    r.get_mut().write_all(b"ok").unwrap();
    assert_eq!(read_reply(&mut r, false).unwrap().body, "ok");

    // A 4 MiB reply to a client that reads late goes out in pieces.
    let mut c = s.connect();
    write!(c, "GET /big HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    thread::sleep(Duration::from_millis(300));
    assert_eq!(s.request("GET", "/", "").body, "hello");
    assert_eq!(read_reply(&mut BufReader::new(c), false).unwrap().body.len(), 4096 * 1024);
    s.stop();
}

#[test]
fn reply_headers_and_status_are_checked() {
    let s = Server::start();
    let r = s.request("POST", "/header", "fine value");
    assert!(r.headers.contains("X-Value: fine value\r\n"), "{}", r.headers);
    for evil in ["a\r\nSet-Cookie: x=1", "a\nb", "a\rb", "a\x01b"] {
        let r = s.request("POST", "/header", evil);
        assert_eq!(r.status, 500, "{evil:?}");
        assert!(!r.headers.contains("Set-Cookie") && !r.headers.contains("X-Value"), "{}", r.headers);
    }
    assert_eq!(s.request("POST", "/status", "204").status, 204);
    assert_eq!(s.request("POST", "/status", "599").status, 599);
    assert_eq!(s.request("POST", "/status", "100").status, 500);
    let got = s.raw(b"POST /echo-header HTTP/1.1\r\nHost: t\r\nX-In: 1\r\nConnection: close\r\n\r\n");
    assert!(got.contains("X-Out: 1\r\n"), "{got}");
    s.stop();
}

/// A trap ends the process with its documented exit code; it is not turned into
/// a 500.
#[test]
fn a_trap_in_a_handler_ends_the_process() {
    for (path, code) in [("/oob", 102), ("/overflow", 106), ("/contract", 101)] {
        let mut s = Server::start();
        let got = s.raw(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes());
        assert_eq!(got, "", "{path}");
        let status = s.child.wait().unwrap();
        assert_eq!(status.code(), Some(code), "{path}: {status:?}");
    }
}

/// Requests in a handler finish; idle and new connections are turned away.
#[test]
fn stop_lets_running_requests_finish() {
    let mut s = Server::start();
    let mut idle = s.connect();
    let mut busy: Vec<BufReader<TcpStream>> = (0..8)
        .map(|_| {
            let mut c = s.connect();
            write!(c, "GET /slow HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
            BufReader::new(c)
        })
        .collect();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(s.request("POST", "/echo", "x").body, "x", "the I/O thread still serves");
    // All four workers are sleeping, so this waits in the queue behind them.
    assert_eq!(s.request("POST", "/stop", "").status, 200);
    for c in &mut busy {
        let r = read_reply(c, false).expect("running and queued requests are answered");
        assert_eq!(r.body, "slept");
    }
    let mut rest = Vec::new();
    idle.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    s.finish();
    assert!(TcpStream::connect(("127.0.0.1", s.port)).is_err());
}

#[cfg(unix)]
fn signal(server: &Server, name: &str) {
    assert!(Command::new("kill").arg(name).arg(server.child.id().to_string()).status().unwrap().success());
}

#[cfg(unix)]
#[test]
fn sigterm_and_sigint_drain_under_load() {
    for sig in ["-TERM", "-INT"] {
        let mut s = Server::start();
        let port = s.port;
        let load: Vec<_> = (0..16)
            .map(|_| {
                thread::spawn(move || {
                    let mut answered = 0u32;
                    while let Ok(c) = TcpStream::connect(("127.0.0.1", port)) {
                        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                        let mut conn = BufReader::new(c);
                        while write!(conn.get_mut(), "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi").is_ok() {
                            match read_reply(&mut conn, false) {
                                Some(r) => {
                                    assert_eq!(r.body, "hi", "no half replies");
                                    answered += 1;
                                }
                                None => break,
                            }
                        }
                    }
                    answered
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(300));
        signal(&s, sig);
        let out = s.finish();
        let answered: u32 = load.into_iter().map(|t| t.join().unwrap()).sum();
        assert!(answered > 0);
        assert!(out.contains("served "), "{out}");
    }
}

#[cfg(unix)]
#[test]
fn the_drain_deadline_bounds_shutdown() {
    // The stuck handler and the server are left allocated on purpose, and TSan
    // would otherwise sleep a second at exit.
    let mut s = Server::start_with(&[
        ("HTTP_TEST_DRAIN_MS", "1"),
        ("ASAN_OPTIONS", "detect_leaks=0"),
        ("TSAN_OPTIONS", "atexit_sleep_ms=0:report_thread_leaks=0"),
    ]);
    let mut c = s.connect();
    write!(c, "GET /slow HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    signal(&s, "-TERM");
    let out = s.finish();
    assert!(t.elapsed() < Duration::from_millis(550), "{:?}", t.elapsed());
    assert!(out.contains("drain deadline passed"), "{out}");
    let mut rest = Vec::new();
    let _ = c.read_to_end(&mut rest);
    assert!(rest.is_empty());
}

fn check(name: &str, source: &str) -> String {
    let dir = std::env::temp_dir().join(format!("isurus_http_check_{}_{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("p.isr");
    std::fs::write(&file, source).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("check").arg(&file).output().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn program(main_uses: &str, before: &str, handler: &str) -> String {
    format!(
        "mod p\nimport http_server\n\
         fn run(srv: i64) uses [{main_uses}] {{\n{before}\n let r = httpd_serve(srv, server_config(), {handler})\n}}\n"
    )
}

#[test]
fn the_checker_guards_httpd_serve() {
    let pure = "fn(req: Request) -> Response { return text_response(200, \"\") }";
    let ok = check("ok", &program("Net.Listen", "", pure));
    assert!(!ok.contains("E2"), "{ok}");

    let out = check("nolisten", &program("IO", "", pure));
    assert!(out.contains("E204") && out.contains("Net.Listen"), "{out}");
    let out = check("net", &program("Net.Http", "", pure));
    assert!(out.contains("E204"), "{out}");

    // The handler's capabilities have to be the caller's.
    let writes = "fn(req: Request) -> Response uses [FS.Write] { let w = fs_write(\"x\", \"y\")\n return text_response(200, \"\") }";
    let out = check("cap", &program("Net.Listen", "", writes));
    assert!(out.contains("FS.Write"), "{out}");
    let named = "mod p\nimport http_server\nfn h(req: Request) -> Response uses [IO] { print(\"x\")\n return text_response(200, \"\") }\n\
                 fn run(srv: i64) uses [Net.Listen] { let r = httpd_serve(srv, server_config(), h) }\n";
    let out = check("named", named);
    assert!(out.contains("E204") && out.contains("IO"), "{out}");

    // A vec may be shared (see shared_captures_are_copied_on_write), an iterator may not.
    let shared = "fn(req: Request) -> Response { return text_response(200, i64_to_str(v.len())) }";
    let out = check("vec", &program("Net.Listen", "let v: vec[i64] = vec[i64]()", shared));
    assert!(!out.contains("E2"), "{out}");
    let out = check("iter", &program("Net.Listen", "let v = [1, 2].iter()", "fn(req: Request) -> Response { return text_response(200, i64_to_str(v.collect().len())) }"));
    assert!(out.contains("E215") && out.contains("'v'"), "{out}");
    let out = check("mut", &program("Net.Listen", "let mut n = 0", "fn(req: Request) -> Response { n = n + 1\n return text_response(200, \"\") }"));
    assert!(out.contains("E256") || out.contains("E203"), "{out}");
    let out = check("fnval", &program("Net.Listen", "let v: vec[i64] = vec[i64]()\nlet f = fn() -> i64 { return v.len() }", "fn(req: Request) -> Response { return text_response(200, i64_to_str(f())) }"));
    assert!(out.contains("E215") && out.contains("'f'"), "{out}");
    let out = check("held", &program("Net.Listen", &format!("let h = {pure}"), "h"));
    assert!(out.contains("E215"), "{out}");
    let out = check("sig", &program("Net.Listen", "", "fn(n: i64) -> i64 { return n }"));
    assert!(out.contains("E202"), "{out}");

    // Client data stays untrusted; reply headers cannot take it as it is.
    for (name, body) in [
        ("sink", "let p = req.path\n let r = fs_read(p)\n return text_response(200, \"\")"),
        ("body", "return text_response(200, req.body)"),
        ("hdr", "return with_header(text_response(200, \"\"), \"X\", req.query)"),
    ] {
        let handler = format!("fn(req: Request) -> Response uses [FS.Read] {{ {body} }}");
        let out = check(name, &program("Net.Listen, FS.Read", "", &handler));
        assert!(out.contains("E223") || out.contains("E202"), "{name}: {out}");
    }

    let out = check("noimport", "mod p\nfn run() uses [Net.Listen] { let r = httpd_serve(0, 0, 0) }\n");
    assert!(out.contains("import http_server"), "{out}");
}

/// Two servers on spawned threads, stopped from a third; a stop before
/// `httpd_serve` makes it return at once.
#[test]
fn servers_can_run_on_spawned_threads_and_be_stopped_from_outside() {
    let dir = std::env::temp_dir().join(format!("isurus_http_two_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("p.isr");
    std::fs::write(
        &file,
        r#"mod p
import http_server

fn serve(srv: i64, name: str, out: chan[i64]) uses [Net.Listen] {
    let done = httpd_serve(srv, server_config(), fn(req: Request) -> Response {
        return text_response(200, name)
    })
    match done {
        Ok(n) => chan_send(out, n),
        Err(_) => chan_send(out, -1),
    }
}

fn listen() -> i64 uses [Net.Listen] {
    match httpd_listen("127.0.0.1", 0) {
        Ok(s) => return s,
        Err(_) => return -1,
    }
}

fn main() uses [IO, Clock, Net.Listen] {
    let out: chan[i64] = chan_new(3)
    let early = listen()
    print_bool(httpd_stop(early))
    serve(early, "early", out)
    let a = listen()
    let b = listen()
    scope {
        spawn serve(a, str_concat("server ", "a"), out)
        spawn serve(b, str_concat("server ", "b"), out)
        sleep_ms(200)
        print_bool(httpd_stop(a))
        spawn httpd_stop(b)
    }
    print_bool(httpd_stop(a))
    let mut i = 0
    while i < 3 {
        match chan_recv(out) {
            Some(n) => print_i64(n),
            None => print("closed"),
        }
        i = i + 1
    }
}
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("run").arg(&file).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout, "true\ntrue\nfalse\n0\n0\n0\n");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Every worker writes to its own copy of a captured vec and map.
#[test]
fn shared_captures_are_copied_on_write() {
    let dir = std::env::temp_dir().join(format!("isurus_http_shared_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("p.isr");
    std::fs::write(
        &file,
        r#"mod shared
import http_server
struct Cfg { names: vec[str], extra: map[str, vec[i64]] }
fn main() uses [IO, Net.Listen] {
    let v = [3, 1, 2]
    let mut m = map[str, vec[i64]]()
    m.set("a", [1, 2])
    let cfg = Cfg { names: [f"x{1}", "y"], extra: m }
    match httpd_listen("127.0.0.1", 0) {
        Ok(s) => {
            print_i64(httpd_port(s))
            let mut c = server_config()
            c.workers = 8
            let r = httpd_serve(s, c, fn(req: Request) -> Response uses [Net.Listen] {
                if str_eq(trust(req.path), "/stop") { httpd_stop(s) }
                let mut w = v
                w.push(9)
                w.sort()
                w[0] = 100
                let mut names = cfg.names
                names.push(trust(req.path))
                names[0] = str_concat(names[0], "!")
                let mut e = cfg.extra
                let mut inner = e.get("a").unwrap_or([])
                inner.push(7)
                e.set("a", inner)
                e.set("b", w)
                let total = w[0] + w.len() + v[0] + v.len() + e.get("a").unwrap_or([]).len() + cfg.extra.get("a").unwrap_or([]).len()
                let j = str_join(names, ",")
                return text_response(200, f"{total} {j}")
            })
            match r { Ok(n) => print_i64(n), Err(x) => print(x) }
            print(f"{v.len()} {cfg.names[0]} {cfg.names.len()}")
        }
        Err(e) => print(e),
    }
}
"#,
    )
    .unwrap();
    let exe = dir.join(if cfg!(windows) { "p.exe" } else { "p" });
    let built = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("build").arg(&file).arg("-o").arg(&exe).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let mut child = Command::new(&exe).stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let port: u16 = lines.next().unwrap().unwrap().trim().parse().unwrap();
    let ask = move |path: &str, n: usize| {
        let mut out = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut input = BufReader::new(out.try_clone().unwrap());
        for _ in 0..n {
            write!(out, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let reply = read_reply(&mut input, false).unwrap();
            if path == "/p" {
                assert_eq!(reply.body, "115 x1!,y,/p");
            }
        }
    };
    let clients: Vec<_> = (0..8).map(|_| std::thread::spawn(move || ask("/p", 100))).collect();
    for c in clients {
        c.join().unwrap();
    }
    ask("/stop", 1);
    let rest: Vec<String> = lines.map(|l| l.unwrap().trim().to_string()).collect();
    assert!(child.wait().unwrap().success(), "{rest:?}");
    assert_eq!(rest, ["801", "3 x1 2"]);
    let _ = std::fs::remove_dir_all(&dir);
}
