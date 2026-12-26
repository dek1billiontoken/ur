mod isurus_h2_tls

pub enum AlpnProtocol {
    H2,
    Http11,
    Unknown,
}

pub struct TlsPolicy {
    min_version: str,
    require_mtls: bool,
    allow_h2: bool,
    hsts_max_age: i64,
}

pub struct H2FlowWindow {
    conn_window: i64,
    stream_window: i64,
    max_frame_size: i64,
}

pub fn alpn_name(p: AlpnProtocol) -> str {
    return match p {
        AlpnProtocol.H2 => "h2",
        AlpnProtocol.Http11 => "http/1.1",
        AlpnProtocol.Unknown => "unknown",
    }
}

pub fn negotiate_alpn(client_offers: vec[str], allow_h2: bool) -> AlpnProtocol {
    let mut has_h1: bool = false
    let n: i64 = client_offers.len()
    let mut i: i64 = 0
    while i < n {
        let offer: str = client_offers[i]
        if allow_h2 && str_eq(offer, "h2") {
            return AlpnProtocol.H2
        }
        if str_eq(offer, "http/1.1") {
            has_h1 = true
        }
        i = i + 1
    }
    if has_h1 {
        return AlpnProtocol.Http11
    }
    return AlpnProtocol.Unknown
}

pub fn validate_tls_policy(p: TlsPolicy) -> res[TlsPolicy, str] {
    if !str_eq(p.min_version, "1.3") && !str_eq(p.min_version, "1.2") {
        return Err("min_version must be 1.3 or 1.2")
    }
    if p.hsts_max_age < 0 || p.hsts_max_age > 63072000 {
        return Err("hsts_max_age out of range")
    }
    return Ok(p)
}

pub fn h2_default_window() -> H2FlowWindow {
    return H2FlowWindow {
        conn_window: 65535,
        stream_window: 65535,
        max_frame_size: 16384,
    }
}

pub fn h2_consume_window(w: H2FlowWindow, bytes: i64) -> res[H2FlowWindow, str] {
    if bytes < 0 || bytes > w.max_frame_size {
        return Err("frame size exceeds max_frame_size")
    }
    if bytes > w.conn_window || bytes > w.stream_window {
        return Err("flow control window exhausted")
    }
    return Ok(H2FlowWindow {
        conn_window: w.conn_window - bytes,
        stream_window: w.stream_window - bytes,
        max_frame_size: w.max_frame_size,
    })
}

pub fn h2_should_send_window_update(w: H2FlowWindow) -> bool {
    return w.conn_window < 32768 || w.stream_window < 32768
}

pub fn h2_apply_window_update(w: H2FlowWindow, inc: i64) -> res[H2FlowWindow, str] {
    if inc <= 0 || inc > 2147483647 {
        return Err("invalid window increment")
    }
    let nc: i64 = w.conn_window + inc
    let ns: i64 = w.stream_window + inc
    if nc > 2147483647 || ns > 2147483647 {
        return Err("flow control window overflow")
    }
    return Ok(H2FlowWindow {
        conn_window: nc,
        stream_window: ns,
        max_frame_size: w.max_frame_size,
    })
}

pub fn h2_goaway_accepts_stream(last_stream_id: i64, incoming_id: i64) -> bool {
    if incoming_id <= 0 || (incoming_id % 2) == 0 {
        return false
    }
    return incoming_id <= last_stream_id
}

fn test_alpn_prefers_h2() {
    let offers: vec[str] = ["http/1.1", "h2"]
    assert(str_eq(alpn_name(negotiate_alpn(offers, true)), "h2"))
    let offers2: vec[str] = ["http/1.1", "h2"]
    assert(str_eq(alpn_name(negotiate_alpn(offers2, false)), "http/1.1"))
}

fn test_alpn_unknown() {
    let offers: vec[str] = ["spdy/3"]
    assert(str_eq(alpn_name(negotiate_alpn(offers, true)), "unknown"))
}

fn test_tls_policy_validation() {
    let ok_p: TlsPolicy = TlsPolicy { min_version: "1.3", require_mtls: true, allow_h2: true, hsts_max_age: 31536000 }
    assert(validate_tls_policy(ok_p).is_ok())
    let bad_p: TlsPolicy = TlsPolicy { min_version: "1.0", require_mtls: false, allow_h2: false, hsts_max_age: 0 }
    assert(validate_tls_policy(bad_p).is_err())
}

fn test_h2_consume_and_update() {
    let w0: H2FlowWindow = h2_default_window()
    let w1: H2FlowWindow = h2_consume_window(w0, 16384).unwrap_or(w0)
    let w2: H2FlowWindow = h2_consume_window(w1, 16384).unwrap_or(w0)
    let w3: H2FlowWindow = h2_consume_window(w2, 16384).unwrap_or(w0)
    assert(h2_should_send_window_update(w3))
    let w4: H2FlowWindow = h2_apply_window_update(w3, 49152).unwrap_or(w0)
    assert(w4.conn_window == 65535)
}

fn test_h2_frame_limit_err() {
    let w0: H2FlowWindow = h2_default_window()
    assert(h2_consume_window(w0, 32768).is_err())
}

fn test_h2_goaway_stream_rules() {
    assert(h2_goaway_accepts_stream(15, 15))
    assert(h2_goaway_accepts_stream(15, 13))
    assert(!h2_goaway_accepts_stream(15, 17))
    assert(!h2_goaway_accepts_stream(15, 14))
}
