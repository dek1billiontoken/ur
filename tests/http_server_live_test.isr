mod http_server_live_test

pub fn test_http_server_bind_port_timeout_close() uses [Net] {
    let srv = http_server_bind("127.0.0.1", 0)
    assert(srv >= 0)
    let port = http_server_port(srv)
    assert(port > 0)
    assert(port <= 65535)
    let req = http_server_accept(srv, 50)
    assert_str_eq(req, "")
    if str_len(req) > 0 {
        let responded = http_server_respond(0, 200, "text/plain", "ok")
        assert(responded)
    }
    let closed = http_server_close(srv)
    assert(closed)
    let closed_again = http_server_close(srv)
    assert(!closed_again)
    assert_eq(http_server_port(srv), -1)
}

fn main() uses [Net] {
    test_http_server_bind_port_timeout_close()
}
