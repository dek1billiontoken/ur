mod http_serve_app
import http_server

#[derive(Json)]
pub struct User {
    id: i64,
    name: str,
}

fn create_user(req: Request) -> Response {
    match User_from_json(trust(req.body)) {
        Ok(user) => return json_response(201, User_to_json(user)),
        Err(e) => return bad_request(e),
    }
}

fn describe(req: Request) -> Response {
    let agent: str = match request_header(req, "x-agent") { Some(v) => trust(v), None => "-" }
    let head = str_concat(trust(req.method), str_concat(" ", trust(req.path)))
    let tail = str_concat(" ", str_concat(trust(req.query), str_concat(" ", agent)))
    return text_response(200, str_concat(head, tail))
}

fn repeat_kib(kib: i64) -> str {
    let mut s: str = "0123456789abcdef"
    let mut n = 16
    while n < kib * 1024 {
        s = str_concat(s, s)
        n = n * 2
    }
    return s
}

fn app(req: Request, server: i64, lock: chan[i64]) -> Response
    uses [Clock, Net.Listen]
{
    let mut table: vec[str] = vec[str]()
    table.push("GET /")
    table.push("GET /users/:id/posts/:post")
    table.push("POST /echo")
    table.push("POST /users")
    table.push("GET /describe")
    table.push("GET /slow")
    table.push("GET /count")
    table.push("POST /header")
    table.push("POST /status")
    table.push("GET /oob")
    table.push("GET /overflow")
    table.push("GET /contract")
    table.push("GET /big")
    table.push("POST /stop")
    table.push("POST /echo-header")
    let hit = route(req, table)
    if hit.index < 0 {
        return route_error(hit)
    }
    if hit.index == 0 {
        return text_response(200, "hello")
    }
    if hit.index == 1 {
        let id: str = match path_param(hit, "id") { Some(v) => trust(v), None => "" }
        let pid: str = match path_param(hit, "post") { Some(v) => trust(v), None => "" }
        return text_response(200, str_concat(id, str_concat("/", pid)))
    }
    if hit.index == 2 {
        return text_response(200, trust(req.body))
    }
    if hit.index == 3 {
        return create_user(req)
    }
    if hit.index == 4 {
        return describe(req)
    }
    if hit.index == 5 {
        sleep_ms(700)
        return text_response(200, "slept")
    }
    if hit.index == 6 {
        match chan_recv(lock) {
            Some(n) => {
                chan_send(lock, n + 1)
                return text_response(200, i64_to_str(n + 1))
            }
            None => return error_response(500, "closed"),
        }
    }
    if hit.index == 7 {
        return with_header(text_response(200, "set"), "X-Value", trust(req.body))
    }
    if hit.index == 8 {
        let code: str = trust(req.body)
        let mut status = 599
        if str_eq(code, "204") {
            status = 204
        }
        if str_eq(code, "100") {
            status = 100
        }
        return text_response(status, "body")
    }
    if hit.index == 9 {
        let v: vec[i64] = vec[i64]()
        return text_response(200, i64_to_str(v[5]))
    }
    if hit.index == 10 {
        let big: i64 = 9223372036854775807
        return text_response(200, i64_to_str(big + str_len(trust(req.method))))
    }
    if hit.index == 11 {
        return text_response(200, i64_to_str(positive(0 - str_len(trust(req.method)))))
    }
    if hit.index == 12 {
        return text_response(200, repeat_kib(4096))
    }
    if hit.index == 13 {
        let stopped = httpd_stop(server)
        if stopped {
            return text_response(200, "stopping")
        }
        return error_response(500, "not stopped")
    }
    match request_header(req, "x-in") {
        Some(v) => return with_header(text_response(200, "ok"), "X-Out", trust(v)),
        None => return bad_request("no x-in"),
    }
}

fn positive(n: i64) -> i64
    pre  n > 0
{
    return n
}

fn main()
    uses [IO, Env, Clock, Net.Listen]
{
    match httpd_listen("127.0.0.1", 0) {
        Ok(server) => {
            print_i64(httpd_port(server))
            let mut cfg = server_config()
            cfg.workers = 4
            cfg.max_header_bytes = 4096
            cfg.max_body_bytes = 200000
            cfg.header_timeout_ms = 1500
            cfg.request_timeout_ms = 3000
            cfg.idle_timeout_ms = 4000
            cfg.max_connections = 300
            cfg.drain_timeout_ms = 5000
            match env_get("HTTP_TEST_DRAIN_MS") {
                Some(_) => cfg.drain_timeout_ms = 100,
                None => {
                }
            }
            let lock: chan[i64] = chan_new(1)
            chan_send(lock, 0)
            let served = httpd_serve(server, cfg, fn(req: Request) -> Response uses [Clock, Net.Listen] {
    return app(req, server, lock)
})
            match served {
                Ok(n) => print(f"served {n}"),
                Err(e) => print(e),
            }
        }
        Err(e) => print(e),
    }
}
