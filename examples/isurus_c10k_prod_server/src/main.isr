mod isurus_c10k_prod_server

// Production Edge Gateway & Telemetry Service (Wave 16 Track 10)
// Demonstrates Isurus v3.2.0 + Wave 15 features:
//   - `dyn Trait` middleware/handler dispatch
//   - Zero-alloc `vec.iter()` fusion pipeline for request metrics
//   - `Result`/`Option` combinators + `backtrace_capture()`
//   - Structured `async` fan-out / fan-in backend probes
//   - Graceful shutdown & `/healthz` / `/readyz` 503 flip state machine

// ---- 1. Graceful Shutdown & Probe State Machine ----

enum ServerState {
    Running,
    Draining,
    Stopped,
}

enum ShutdownSignal {
    SigTerm,
    SigInt,
    DrainComplete,
}

fn state_name(s: ServerState) -> str {
    let name: str = match s {
        ServerState.Running => "RUNNING",
        ServerState.Draining => "DRAINING",
        ServerState.Stopped => "STOPPED",
    }
    return name
}

fn transition_from_running(sig: ShutdownSignal, in_flight: i64) -> ServerState {
    return match sig {
        ShutdownSignal.SigTerm if in_flight <= 0 => ServerState.Stopped,
        ShutdownSignal.SigInt if in_flight <= 0 => ServerState.Stopped,
        ShutdownSignal.SigTerm | ShutdownSignal.SigInt => ServerState.Draining,
        ShutdownSignal.DrainComplete => ServerState.Running,
    }
}

fn transition_from_draining(sig: ShutdownSignal, in_flight: i64) -> ServerState {
    return match sig {
        ShutdownSignal.DrainComplete if in_flight <= 0 => ServerState.Stopped,
        ShutdownSignal.DrainComplete => ServerState.Draining,
        ShutdownSignal.SigTerm | ShutdownSignal.SigInt => ServerState.Draining,
    }
}

fn transition_state(cur: ServerState, sig: ShutdownSignal, in_flight: i64) -> ServerState {
    return match cur {
        ServerState.Running => transition_from_running(sig, in_flight),
        ServerState.Draining => transition_from_draining(sig, in_flight),
        ServerState.Stopped => ServerState.Stopped,
    }
}

fn probe_http_status(state: ServerState, path: str) -> i64 {
    if str_eq(path, "/healthz") {
        let code: i64 = match state {
            ServerState.Running | ServerState.Draining => 200,
            ServerState.Stopped => 503,
        }
        return code
    }
    if str_eq(path, "/readyz") {
        let code: i64 = match state {
            ServerState.Running => 200,
            ServerState.Draining | ServerState.Stopped => 503,
        }
        return code
    }
    return match state {
        ServerState.Running => 200,
        ServerState.Draining | ServerState.Stopped => 503,
    }
}

// ---- 2. `dyn Trait` Middleware & Handler Dispatch ----

trait RequestHandler {
    fn handle_status(self: Self, path: str, payload_len: i64) -> i64
    fn handler_name(self: Self) -> str
}

struct HealthHandler {
    draining: bool,
    ready_probe: bool,
}

struct MetricsHandler {
    max_body_bytes: i64,
    emit_h2_alt_svc: bool,
}

struct ApiProxyHandler {
    rate_limit_remaining: i64,
    route_prefix: str,
}

impl RequestHandler for HealthHandler {
    fn handle_status(self: HealthHandler, path: str, payload_len: i64) -> i64 {
        if payload_len < 0 {
            return 400
        }
        if self.ready_probe && str_eq(path, "/readyz") {
            if self.draining {
                return 503
            }
            return 200
        }
        if str_eq(path, "/healthz") {
            return 200
        }
        return 404
    }
    fn handler_name(self: HealthHandler) -> str {
        if self.ready_probe {
            return "readyz"
        }
        return "healthz"
    }
}

impl RequestHandler for MetricsHandler {
    fn handle_status(self: MetricsHandler, path: str, payload_len: i64) -> i64 {
        if !str_eq(path, "/metrics") {
            return 404
        }
        if payload_len > self.max_body_bytes {
            return 413
        }
        if self.emit_h2_alt_svc {
            return 200
        }
        return 200
    }
    fn handler_name(self: MetricsHandler) -> str {
        if self.emit_h2_alt_svc {
            return "metrics-h2"
        }
        return "metrics-h1"
    }
}

impl RequestHandler for ApiProxyHandler {
    fn handle_status(self: ApiProxyHandler, path: str, payload_len: i64) -> i64 {
        if !path.starts_with(self.route_prefix) {
            return 404
        }
        if self.rate_limit_remaining <= 0 {
            return 429
        }
        if payload_len < 0 {
            return 400
        }
        return 200
    }
    fn handler_name(self: ApiProxyHandler) -> str {
        if self.rate_limit_remaining <= 0 {
            return "api-proxy-throttled"
        }
        return "api-proxy"
    }
}

fn dispatch_handler(h: dyn RequestHandler, path: str, payload_len: i64) -> i64 {
    return h.handle_status(path, payload_len)
}

fn dispatch_pipeline_first_match(handlers: vec[dyn RequestHandler], path: str, payload_len: i64) -> i64 {
    for h in handlers {
        let status: i64 = h.handle_status(path, payload_len)
        if status != 404 {
            return status
        }
    }
    return 404
}

// ---- 3. Zero-Alloc `vec.iter()` Telemetry Pipeline ----

fn compute_sla_breach_count(latencies_us: vec[i64], sla_limit_us: i64) -> i64 {
    return latencies_us.iter()
        .filter(|x| x > sla_limit_us)
        .count()
}

fn compute_warmed_weighted_latency(latencies_us: vec[i64], warmup_skip: i64, weight: i64, max_samples: i64) -> i64 {
    return latencies_us.iter()
        .skip(warmup_skip)
        .filter(|x| x > 0)
        .map(|x| x * weight)
        .take(max_samples)
        .sum()
}

fn compute_latency_penalty_fold(latencies_us: vec[i64], base_score: i64, penalty_floor: i64) -> i64 {
    return latencies_us.iter()
        .filter(|x| x >= penalty_floor)
        .fold(base_score, |acc, x| acc + (x / 100))
}

fn has_critical_spike(latencies_us: vec[i64], spike_us: i64) -> bool {
    return latencies_us.iter()
        .any(|x| x >= spike_us)
}

fn all_within_hard_cap(latencies_us: vec[i64], hard_cap_us: i64) -> bool {
    return latencies_us.iter()
        .all(|x| x <= hard_cap_us)
}

fn find_first_breach(latencies_us: vec[i64], sla_limit_us: i64) -> opt[i64] {
    return latencies_us.iter()
        .filter(|x| x > sla_limit_us)
        .find(|x| x > 0)
}

// ---- 4. Result / Option Combinators + Programmable Backtraces ----

fn capture_gateway_trace() -> str {
    let depth: i64 = backtrace_depth()
    if depth >= 1 {
        return backtrace_capture()
    }
    return "empty-trace"
}

fn trace_on_invalid_config() -> str {
    return capture_gateway_trace()
}

fn validate_max_conns(raw: i64) -> res[i64, str] {
    if raw < 100 {
        return Err("max_conns below C10K floor")
    }
    if raw > 1000000 {
        return Err("max_conns exceeds descriptor budget")
    }
    return Ok(raw)
}

fn validate_h2_window(bytes: i64) -> res[i64, str] {
    if bytes < 16384 {
        return Err("h2 window below RFC 9113 minimum")
    }
    return Ok(bytes)
}

fn window_to_kib(bytes: i64) -> res[i64, str] {
    if bytes % 1024 != 0 {
        return Err("h2 window must be 1 KiB aligned")
    }
    return Ok(bytes / 1024)
}

fn validate_gateway_budget(raw_conns: i64, h2_window: i64) -> res[i64, str] {
    let conns: i64 = validate_max_conns(raw_conns)
        .context("gateway config")?
    let win: i64 = validate_h2_window(h2_window)
        .and_then(|w| window_to_kib(w))
        .context("h2 flow control")?
    let base: res[i64, str] = Ok(conns)
    return base.map(|c| c * win)
}

fn lookup_sni_alpn_mode(sni_host: str) -> opt[str] {
    if str_eq(sni_host, "api.edge.internal") {
        return Some("h2")
    }
    if str_eq(sni_host, "legacy.edge.internal") {
        return Some("http/1.1")
    }
    return None
}

fn effective_alpn(sni_host: str) -> str {
    return lookup_sni_alpn_mode(sni_host).unwrap_or("h2")
}

// ---- 5. Structured Async Fan-Out / Fan-In Backend Probes ----

async fn probe_backend_async(shard_id: i64, rtt_us: i64, active_streams: i64) -> i64 {
    let load_penalty: i64 = active_streams * 10
    return rtt_us + load_penalty + shard_id
}

async fn format_shard_status_async(shard_id: i64, score: i64) -> str {
    let mut tier: str = "healthy"
    if score >= 1000 {
        tier = "degraded"
    } else if score >= 500 {
        tier = "warn"
    }
    return f"shard-{shard_id}:{tier}"
}

async fn fan_out_cluster_probe() -> i64 {
    let p1: Task[i64] = spawn probe_backend_async(1, 180, 12)
    let p2: Task[i64] = spawn probe_backend_async(2, 240, 8)
    let p3: Task[i64] = spawn probe_backend_async(3, 150, 5)
    let p4: Task[i64] = spawn probe_backend_async(4, 310, 20)

    let r1: i64 = await p1
    let r2: i64 = await p2
    let r3: i64 = await p3
    let r4: i64 = await p4
    return r1 + r2 + r3 + r4
}

// ---- Entrypoint ----

pub fn main() uses [IO] {
    let s0: ServerState = ServerState.Running
    let s1: ServerState = transition_state(s0, ShutdownSignal.SigTerm, 3)
    let s2: ServerState = transition_state(s1, ShutdownSignal.DrainComplete, 0)

    let latencies: vec[i64] = [120, 450, 980, 1500, 620, 310, 2100]
    let breaches: i64 = compute_sla_breach_count(latencies, 1000)
    let warmed_sum: i64 = compute_warmed_weighted_latency(latencies, 1, 2, 4)

    let h_ready: dyn RequestHandler = HealthHandler { draining: true, ready_probe: true }
    let ready_code: i64 = dispatch_handler(h_ready, "/readyz", 0)

    let budget_mb_units: i64 = validate_gateway_budget(10000, 65536).unwrap_or(0)
    let alpn: str = effective_alpn("api.edge.internal")
    let cluster_score: i64 = await fan_out_cluster_probe()
    let shard_lbl: str = await format_shard_status_async(1, 301)

    print(f"state_flow={state_name(s0)}->{state_name(s1)}->{state_name(s2)}")
    print(f"readyz_while_draining={ready_code} alpn={alpn}")
    print(f"breaches={breaches} warmed_sum={warmed_sum} budget_units={budget_mb_units}")
    print(f"cluster_score={cluster_score} {shard_lbl}")
}

// ---- Automated Tests (run via `isurus test` and ASan/UBSan C99 binary) ----

fn test_dyn_trait_middleware_dispatch() {
    let mut routes: vec[dyn RequestHandler] = []
    routes.push(HealthHandler { draining: false, ready_probe: false })
    routes.push(HealthHandler { draining: true, ready_probe: true })
    routes.push(MetricsHandler { max_body_bytes: 1024, emit_h2_alt_svc: true })
    routes.push(ApiProxyHandler { rate_limit_remaining: 42, route_prefix: "/v1/" })

    assert(dispatch_pipeline_first_match(routes, "/healthz", 0) == 200)
    assert(dispatch_pipeline_first_match(routes, "/readyz", 0) == 503)
    assert(dispatch_pipeline_first_match(routes, "/metrics", 512) == 200)
    assert(dispatch_pipeline_first_match(routes, "/metrics", 4096) == 413)
    assert(dispatch_pipeline_first_match(routes, "/v1/orders", 128) == 200)
    assert(dispatch_pipeline_first_match(routes, "/unknown", 0) == 404)

    let throttled: dyn RequestHandler = ApiProxyHandler { rate_limit_remaining: 0, route_prefix: "/v1/" }
    assert(dispatch_handler(throttled, "/v1/orders", 64) == 429)
    assert(str_eq(throttled.handler_name(), "api-proxy-throttled"))
}

fn test_zero_alloc_iter_telemetry_pipeline() {
    let latencies: vec[i64] = [120, 450, 980, 1500, 620, 310, 2100]

    assert(compute_sla_breach_count(latencies, 1000) == 2)
    // skip(1)->[450,980,1500,620,310,2100], map(*2), take(4)->[900,1960,3000,1240] = 7100
    assert(compute_warmed_weighted_latency(latencies, 1, 2, 4) == 7100)
    // >= 1000 -> [1500, 2100], fold(10) + 15 + 21 = 46
    assert(compute_latency_penalty_fold(latencies, 10, 1000) == 46)
    assert(has_critical_spike(latencies, 2000))
    assert(!has_critical_spike(latencies, 5000))
    assert(all_within_hard_cap(latencies, 3000))
    assert(!all_within_hard_cap(latencies, 1000))

    let first_breach: opt[i64] = find_first_breach(latencies, 1000)
    assert(first_breach.is_some())
    assert(first_breach.unwrap_or(0) == 1500)
}

fn test_result_option_combinators_and_backtrace() {
    let ok_budget: res[i64, str] = validate_gateway_budget(10000, 65536)
    assert(ok_budget.is_ok())
    assert(ok_budget.unwrap_or(0) == 640000)

    let bad_conns: res[i64, str] = validate_gateway_budget(10, 65536)
    assert(bad_conns.is_err())
    match bad_conns {
        Ok(_) => { assert(false) },
        Err(msg) => { assert(msg.contains("gateway config")) },
    }

    let bad_win: res[i64, str] = validate_gateway_budget(10000, 4096)
    assert(bad_win.is_err())
    let mapped_err: res[i64, str] = bad_win.map_err(|e| f"fatal:{e}")
    match mapped_err {
        Ok(_) => { assert(false) },
        Err(msg) => { assert(msg.contains("fatal:h2 flow control")) },
    }

    assert(str_eq(effective_alpn("api.edge.internal"), "h2"))
    assert(str_eq(effective_alpn("legacy.edge.internal"), "http/1.1"))
    assert(str_eq(effective_alpn("unknown.edge.internal"), "h2"))

    let trace: str = trace_on_invalid_config()
    assert(trace.contains("capture_gateway_trace"))
    assert(trace.contains("trace_on_invalid_config"))
}

fn test_async_fan_out_cluster_probe() {
    let p1: Task[i64] = spawn probe_backend_async(1, 180, 12)
    let p2: Task[i64] = spawn probe_backend_async(2, 240, 8)
    let p3: Task[i64] = spawn probe_backend_async(3, 150, 5)
    let p4: Task[i64] = spawn probe_backend_async(4, 310, 20)

    let r1: i64 = await p1
    let r2: i64 = await p2
    let r3: i64 = await p3
    let r4: i64 = await p4

    assert(r1 == 301)
    assert(r2 == 322)
    assert(r3 == 203)
    assert(r4 == 514)
    assert((r1 + r2 + r3 + r4) == 1340)

    let lbl_t1: Task[str] = spawn format_shard_status_async(1, r1)
    let lbl_t4: Task[str] = spawn format_shard_status_async(4, r4)
    assert(str_eq(await lbl_t1, "shard-1:healthy"))
    assert(str_eq(await lbl_t4, "shard-4:warn"))
}

fn test_graceful_shutdown_probe_state_machine() {
    let s0: ServerState = ServerState.Running
    assert(probe_http_status(s0, "/healthz") == 200)
    assert(probe_http_status(s0, "/readyz") == 200)
    assert(probe_http_status(s0, "/v1/items") == 200)

    // SIGTERM with in-flight work flips state to Draining: /healthz=200, /readyz=503
    let s1: ServerState = transition_state(s0, ShutdownSignal.SigTerm, 4)
    assert(str_eq(state_name(s1), "DRAINING"))
    assert(probe_http_status(s1, "/healthz") == 200)
    assert(probe_http_status(s1, "/readyz") == 503)
    assert(probe_http_status(s1, "/v1/items") == 503)

    // DrainComplete while work remains stays in Draining
    let s1_wait: ServerState = transition_state(s1, ShutdownSignal.DrainComplete, 1)
    assert(str_eq(state_name(s1_wait), "DRAINING"))

    // DrainComplete with 0 in-flight transitions to Stopped
    let s2: ServerState = transition_state(s1_wait, ShutdownSignal.DrainComplete, 0)
    assert(str_eq(state_name(s2), "STOPPED"))
    assert(probe_http_status(s2, "/healthz") == 503)
    assert(probe_http_status(s2, "/readyz") == 503)

    // SIGINT with 0 in-flight goes straight to Stopped
    let fast_stop: ServerState = transition_state(ServerState.Running, ShutdownSignal.SigInt, 0)
    assert(str_eq(state_name(fast_stop), "STOPPED"))
}
