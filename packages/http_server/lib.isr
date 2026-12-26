mod http_server

// Types and pure helpers for the concurrent HTTP server builtins
// (httpd_listen, httpd_port, httpd_serve, httpd_stop). The compiler embeds this
// file, so `import http_server` works without a manifest entry.
pub struct RequestHeader {
    name: untrusted[str],
    value: untrusted[str],
}

/// Everything here comes from the client. Header names are lower-cased.
pub struct Request {
    method: untrusted[str],
    path: untrusted[str],
    query: untrusted[str],
    headers: vec[RequestHeader],
    body: untrusted[str],
}

pub struct Header {
    name: str,
    value: str,
}

pub struct Response {
    status: i64,
    headers: vec[Header],
    body: str,
}

pub struct ServerConfig {
    workers: i64,
    max_connections: i64,
    max_header_bytes: i64,
    max_body_bytes: i64,
    header_timeout_ms: i64,
    request_timeout_ms: i64,
    idle_timeout_ms: i64,
    write_timeout_ms: i64,
    drain_timeout_ms: i64,
    max_requests_per_connection: i64,
}

pub fn server_config() -> ServerConfig {
    return ServerConfig { workers: 4, max_connections: 1024, max_header_bytes: 16384, max_body_bytes: 1048576, header_timeout_ms: 5000, request_timeout_ms: 10000, idle_timeout_ms: 30000, write_timeout_ms: 10000, drain_timeout_ms: 10000, max_requests_per_connection: 1000 }
}

// ---- responses ----
pub fn respond(status: i64, content_type: str, body: str) -> Response {
    let mut headers: vec[Header] = vec[Header]()
    headers.push(Header { name: "Content-Type", value: content_type })
    return Response { status: status, headers: headers, body: body }
}

pub fn text_response(status: i64, body: str) -> Response {
    return respond(status, "text/plain; charset=utf-8", body)
}

pub fn json_response(status: i64, body: str) -> Response {
    return respond(status, "application/json", body)
}

/// `{"error":"..."}` with the given status.
pub fn error_response(status: i64, message: str) -> Response {
    let quoted: str = str_concat(str_concat("{\"error\":\"", json_escape(message)), "\"}")
    return json_response(status, quoted)
}

/// The short way to answer 400, for example on bad JSON.
pub fn bad_request(message: str) -> Response {
    return error_response(400, message)
}

/// A copy of `resp` with one more header. The server answers 500 instead of
/// sending a header that holds CR, LF or other control characters.
pub fn with_header(resp: Response, name: str, value: str) -> Response {
    let mut headers: vec[Header] = vec[Header]()
    let mut i = 0
    while i < resp.headers.len() {
        headers.push(resp.headers[i])
        i = i + 1
    }
    headers.push(Header { name: name, value: value })
    return Response { status: resp.status, headers: headers, body: resp.body }
}

// ---- requests ----
/// The first header with this name. Pass the name in lower case.
pub fn request_header(req: Request, name: str) -> opt[untrusted[str]] {
    let mut i = 0
    while i < req.headers.len() {
        let h = req.headers[i]
        if str_eq(trust(h.name), name) {
            return Some(h.value)
        }
        i = i + 1
    }
    return None
}

// ---- routing ----
pub struct PathParam {
    name: str,
    value: untrusted[str],
}

/// `index` is the matching entry of the route table, or -1 when no path matches
/// and -2 when a path matches but not the method.
pub struct RouteHit {
    index: i64,
    params: vec[PathParam],
    allow: str,
}

fn route_segments_match(pattern: vec[str], path: vec[str]) -> bool {
    if pattern.len() != path.len() {
        return false
    }
    let mut i = 0
    while i < pattern.len() {
        let want = pattern[i]
        let got = path[i]
        if str_starts_with(want, ":") {
            if str_len(got) == 0 {
                return false
            }
        } else if !str_eq(want, got) {
            return false
        }
        i = i + 1
    }
    return true
}

/// Matches the request against entries such as "GET /users/:id", in order.
/// Paths are compared byte for byte: no percent-decoding, and a trailing or
/// doubled slash does not match. HEAD also matches GET entries.
pub fn route(req: Request, table: vec[str]) -> RouteHit {
    let method: str = trust(req.method)
    let path = str_split(trust(req.path), "/")
    let mut allow: str = ""
    let mut i = 0
    while i < table.len() {
        let entry = str_split(table[i], " ")
        if entry.len() == 2 {
            let verb = entry[0]
            let pattern = str_split(entry[1], "/")
            if route_segments_match(pattern, path) {
                if str_eq(verb, method) || str_eq(verb, "GET") && str_eq(method, "HEAD") {
                    let mut params: vec[PathParam] = vec[PathParam]()
                    let mut j = 0
                    while j < pattern.len() {
                        let seg = pattern[j]
                        if str_starts_with(seg, ":") {
                            let value = path[j]
                            params.push(PathParam { name: str_slice(seg, 1, str_len(seg)), value: untrusted(value) })
                        }
                        j = j + 1
                    }
                    return RouteHit { index: i, params: params, allow: "" }
                }
                if str_len(allow) == 0 {
                    allow = verb
                } else if !str_contains(allow, verb) {
                    allow = str_concat(str_concat(allow, ", "), verb)
                }
            }
        }
        i = i + 1
    }
    let none: vec[PathParam] = vec[PathParam]()
    if str_len(allow) == 0 {
        return RouteHit { index: -1, params: none, allow: "" }
    }
    return RouteHit { index: -2, params: none, allow: allow }
}

pub fn path_param(hit: RouteHit, name: str) -> opt[untrusted[str]] {
    let mut i = 0
    while i < hit.params.len() {
        let p = hit.params[i]
        if str_eq(p.name, name) {
            return Some(p.value)
        }
        i = i + 1
    }
    return None
}

/// The 404 or 405 answer for a request that matched no entry.
pub fn route_error(hit: RouteHit) -> Response {
    if hit.index == -2 {
        return with_header(error_response(405, "method not allowed"), "Allow", hit.allow)
    }
    return error_response(404, "not found")
}
