mod isurus_net_server

pub struct ServerConfig {
    host: str,
    port: i64,
    workers: i64,
    max_conns: i64,
    idle_timeout_ms: i64,
    drain_timeout_ms: i64,
    reuse_port: bool,
}

pub enum LifecyclePhase {
    Starting,
    Ready,
    Draining,
    Stopped,
}

pub struct RouteMatch {
    matched: bool,
    exact: bool,
    pattern: str,
}

pub fn default_server_config() -> ServerConfig {
    return ServerConfig {
        host: "0.0.0.0",
        port: 8080,
        workers: 4,
        max_conns: 100000,
        idle_timeout_ms: 60000,
        drain_timeout_ms: 15000,
        reuse_port: true,
    }
}

pub fn validate_server_config(cfg: ServerConfig) -> res[ServerConfig, str] {
    if cfg.host.len() == 0 {
        return Err("host cannot be empty")
    }
    if cfg.port < 0 || cfg.port > 65535 {
        return Err("port out of range 0..=65535")
    }
    if cfg.workers < 1 || cfg.workers > 256 {
        return Err("workers must be in 1..=256")
    }
    if cfg.max_conns < 1 || cfg.max_conns > 1000000 {
        return Err("max_conns must be in 1..=1000000")
    }
    if cfg.idle_timeout_ms < 100 {
        return Err("idle_timeout_ms must be >= 100")
    }
    if cfg.drain_timeout_ms < 0 {
        return Err("drain_timeout_ms must be >= 0")
    }
    return Ok(cfg)
}

pub fn probe_healthz_status(phase: LifecyclePhase) -> i64 {
    return match phase {
        LifecyclePhase.Ready => 200,
        LifecyclePhase.Draining => 200,
        LifecyclePhase.Starting => 503,
        LifecyclePhase.Stopped => 503,
    }
}

pub fn probe_readyz_status(phase: LifecyclePhase) -> i64 {
    return match phase {
        LifecyclePhase.Ready => 200,
        LifecyclePhase.Starting => 503,
        LifecyclePhase.Draining => 503,
        LifecyclePhase.Stopped => 503,
    }
}

pub fn should_accept_new_conn(phase: LifecyclePhase) -> bool {
    return match phase {
        LifecyclePhase.Ready => true,
        LifecyclePhase.Starting => false,
        LifecyclePhase.Draining => false,
        LifecyclePhase.Stopped => false,
    }
}

pub fn response_connection_header(phase: LifecyclePhase) -> str {
    return match phase {
        LifecyclePhase.Ready => "keep-alive",
        LifecyclePhase.Starting => "close",
        LifecyclePhase.Draining => "close",
        LifecyclePhase.Stopped => "close",
    }
}

pub fn drain_remaining_ms(budget_ms: i64, elapsed_ms: i64) -> i64 {
    let rem: i64 = budget_ms - elapsed_ms
    if rem < 0 {
        return 0
    }
    return rem
}

pub fn route_match_exact_or_prefix(path: str, pattern: str, allow_prefix: bool) -> RouteMatch {
    if str_eq(path, pattern) {
        return RouteMatch { matched: true, exact: true, pattern: pattern }
    }
    if allow_prefix && str_starts_with(path, pattern) {
        let plen: i64 = pattern.len()
        if plen > 0 && path.len() > plen {
            let next_ch: str = str_slice(path, plen, plen + 1)
            if str_eq(next_ch, "/") || str_eq(pattern, "/") {
                return RouteMatch { matched: true, exact: false, pattern: pattern }
            }
        }
    }
    return RouteMatch { matched: false, exact: false, pattern: pattern }
}

pub fn estimate_c10k_ram_kib(max_conns: i64, bytes_per_conn: i64) -> i64 {
    if max_conns <= 0 || bytes_per_conn <= 0 {
        return 0
    }
    return (max_conns * bytes_per_conn + 1023) / 1024
}

fn test_validate_server_config_ok() {
    let cfg: ServerConfig = default_server_config()
    let r: res[ServerConfig, str] = validate_server_config(cfg)
    assert(r.is_ok())
}

fn test_validate_server_config_err() {
    let bad: ServerConfig = ServerConfig {
        host: "127.0.0.1",
        port: 70000,
        workers: 2,
        max_conns: 1000,
        idle_timeout_ms: 5000,
        drain_timeout_ms: 1000,
        reuse_port: true,
    }
    assert(validate_server_config(bad).is_err())
}

fn test_lifecycle_probes() {
    assert(probe_healthz_status(LifecyclePhase.Ready) == 200)
    assert(probe_healthz_status(LifecyclePhase.Draining) == 200)
    assert(probe_readyz_status(LifecyclePhase.Ready) == 200)
    assert(probe_readyz_status(LifecyclePhase.Draining) == 503)
    assert(probe_readyz_status(LifecyclePhase.Stopped) == 503)
}

fn test_accept_and_connection_hdr() {
    assert(should_accept_new_conn(LifecyclePhase.Ready))
    assert(!should_accept_new_conn(LifecyclePhase.Draining))
    assert(str_eq(response_connection_header(LifecyclePhase.Ready), "keep-alive"))
    assert(str_eq(response_connection_header(LifecyclePhase.Draining), "close"))
}

fn test_route_match_boundary() {
    let m1: RouteMatch = route_match_exact_or_prefix("/api/v1/users", "/api/v1", true)
    assert(m1.matched && !m1.exact)
    let m2: RouteMatch = route_match_exact_or_prefix("/api/v10/users", "/api/v1", true)
    assert(!m2.matched)
    let m3: RouteMatch = route_match_exact_or_prefix("/healthz", "/healthz", false)
    assert(m3.matched && m3.exact)
}

fn test_drain_and_ram_estimate() {
    assert(drain_remaining_ms(15000, 4000) == 11000)
    assert(drain_remaining_ms(15000, 20000) == 0)
    assert(estimate_c10k_ram_kib(100000, 96) == 9375)
}
