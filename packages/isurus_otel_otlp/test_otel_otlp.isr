mod otel_otlp_test

import lib

fn check(cond: bool, label: str) -> bool {
    assert(cond)
    return cond
}

pub fn test_w3c_traceparent_valid_and_roundtrip() {
    let valid_sampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    let r1 = parse_traceparent(valid_sampled)
    check(r1.ok, "valid sampled traceparent ok")
    check(str_eq(r1.ctx.version, "00"), "version 00")
    check(str_eq(r1.ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736"), "trace_id match")
    check(str_eq(r1.ctx.span_id, "00f067aa0ba902b7"), "span_id match")
    check(str_eq(r1.ctx.trace_flags, "01"), "trace_flags 01")
    check(is_sampled(r1.ctx), "sampled flag true")
    check(str_eq(format_traceparent(r1.ctx), valid_sampled), "roundtrip exact match")

    let unsampled = with_sampled(r1.ctx, false)
    check(!is_sampled(unsampled), "with_sampled false clears bit")
    check(str_eq(format_traceparent(unsampled), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"), "unsampled format")
    let resampled = with_sampled(unsampled, true)
    check(is_sampled(resampled), "with_sampled true sets bit")
}

pub fn test_w3c_traceparent_invalid_cases() {
    let zero_trace = "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
    let r_zt = parse_traceparent(zero_trace)
    check(!r_zt.ok && str_eq(r_zt.err, "invalid_trace_id"), "reject all-zero trace_id")

    let zero_span = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
    let r_zs = parse_traceparent(zero_span)
    check(!r_zs.ok && str_eq(r_zs.err, "invalid_span_id"), "reject all-zero span_id")

    let ver_ff = "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    let r_ff = parse_traceparent(ver_ff)
    check(!r_ff.ok && str_eq(r_ff.err, "invalid_version_ff"), "reject version ff")

    let ver_01 = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    let r_01 = parse_traceparent(ver_01)
    check(!r_01.ok && str_eq(r_01.err, "unsupported_version"), "reject version 01")

    let upper_hex = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
    check(!is_valid_traceparent(upper_hex), "reject uppercase hex")

    let crlf_hdr = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n"
    check(!is_valid_traceparent(crlf_hdr), "reject CRLF")

    let bad_len = "00-4bf92f35-00f067aa-01"
    check(!is_valid_traceparent(bad_len), "reject wrong length")

    let bad_delim = "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    check(!is_valid_traceparent(bad_delim), "reject bad delimiter")

    check(str_eq(format_traceparent(empty_trace_context()), ""), "format invalid returns empty")
}

pub fn test_w3c_tracestate() {
    let ts = parse_tracestate("rojo=00f067aa0ba902b7, congo=t61rcWkgMzE, , badentry")
    check(ts.len() == 2, "parsed 2 valid tracestate entries")
    check(str_eq(get_tracestate(ts, "rojo"), "00f067aa0ba902b7"), "get rojo")
    check(str_eq(get_tracestate(ts, "congo"), "t61rcWkgMzE"), "get congo")
    check(str_eq(get_tracestate(ts, "missing"), ""), "get missing")

    let updated = set_tracestate(ts, "congo", "newval")
    check(updated.len() == 2, "update preserves count")
    check(str_eq(format_tracestate(updated), "congo=newval,rojo=00f067aa0ba902b7"), "updated moved to front")

    let crlf_ts = parse_tracestate("a=1\r\nb=2")
    check(crlf_ts.len() == 0, "reject CRLF tracestate")
}

pub fn test_w3c_baggage() {
    let bg = parse_baggage("userId=alice, serverNode=DF28;ttl=10, empty=, noeq")
    check(bg.len() == 2, "parsed 2 valid baggage entries")
    check(str_eq(get_baggage(bg, "userId"), "alice"), "get userId")
    check(str_eq(get_baggage(bg, "serverNode"), "DF28"), "get serverNode")
    check(str_eq(bg[1].metadata, "ttl=10"), "baggage metadata preserved")
    check(str_eq(format_baggage(bg), "userId=alice,serverNode=DF28;ttl=10"), "baggage format roundtrip")

    let crlf_bg = parse_baggage("k=v\nInjected: 1")
    check(crlf_bg.len() == 0, "reject CRLF baggage")
}

pub fn test_sampling_decisions() {
    let tid_low = "0000000177b34da6a3ce929d0e0e4736"
    let tid_high = "fffffffe77b34da6a3ce929d0e0e4736"

    check(should_sample(sampler_always_on(), tid_high, false, false), "always on samples")
    check(!should_sample(sampler_always_off(), tid_low, false, true), "always off drops")

    let ratio_half = sampler_trace_id_ratio(0.5)
    check(should_sample(ratio_half, tid_low, false, false), "low trace_id sampled at 0.5")
    check(!should_sample(ratio_half, tid_high, false, false), "high trace_id dropped at 0.5")
    // Deterministic repeat check
    check(should_sample(ratio_half, tid_low, false, false) == should_sample(ratio_half, tid_low, false, false), "ratio deterministic")
    check(!should_sample(sampler_trace_id_ratio(0.0), tid_low, false, false), "ratio 0.0 drops all")
    check(should_sample(sampler_trace_id_ratio(1.0), tid_high, false, false), "ratio 1.0 samples all")

    let pb = sampler_parent_based(sampler_always_off())
    check(should_sample(pb, tid_high, true, true), "parent sampled=true honored")
    check(!should_sample(pb, tid_low, true, false), "parent sampled=false honored")
    check(!should_sample(pb, tid_low, false, true), "root uses root sampler when no parent")
}

pub fn test_parent_child_span_linkage_and_traces_json() {
    let res = resource_with_attr(make_resource("pay\"svc", "1.2.3", "prod"), "cloud.region", "ap-southeast-1")
    let root = span_with_attr(
        make_span(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            "",
            "GET /checkout",
            span_kind_server(),
            1000,
            5000,
            status_ok(),
            ""
        ),
        "http.method",
        "GET"
    )
    let mut ev_attrs: vec[OtlpAttr] = []
    ev_attrs.push(OtlpAttr { key: "detail", value: "line1\n\"quoted\"" })
    let ev = SpanEvent { name: "cache.miss", time_unix_nano: 2000, attributes: ev_attrs }
    let child = span_with_status(
        span_with_event(
            make_child_span(root, "1111222233334444", "db.query", span_kind_client(), 1500, 4500),
            ev
        ),
        status_error(),
        "timeout \"5s\""
    )

    check(str_eq(child.trace_id, root.trace_id), "child inherits trace_id")
    check(str_eq(child.parent_span_id, root.span_id), "child links parent_span_id")
    check(str_eq(span_kind_name(span_kind_producer()), "Producer"), "kind Producer name")
    check(str_eq(span_kind_name(span_kind_consumer()), "Consumer"), "kind Consumer name")
    check(str_eq(status_name(child.status_code), "Error"), "status Error name")

    let mut spans: vec[Span] = []
    spans.push(root)
    spans.push(child)
    let json = encode_otlp_traces_json(res, spans)

    check(str_starts_with(json, "{\"resourceSpans\":["), "traces root key")
    check(str_contains(json, "\"service.name\",\"value\":{\"stringValue\":\"pay\\\"svc\"}"), "escaped service.name")
    check(str_contains(json, "\"service.version\",\"value\":{\"stringValue\":\"1.2.3\"}"), "service.version")
    check(str_contains(json, "\"deployment.environment\",\"value\":{\"stringValue\":\"prod\"}"), "deployment.environment")
    check(str_contains(json, "\"parentSpanId\":\"00f067aa0ba902b7\""), "parentSpanId encoded")
    check(str_contains(json, "\"events\":[{\"timeUnixNano\":\"2000\",\"name\":\"cache.miss\""), "event encoded")
    check(str_contains(json, "line1\\n\\\"quoted\\\""), "event attribute escaped")
    check(str_contains(json, "\"status\":{\"code\":2,\"message\":\"timeout \\\"5s\\\"\"}"), "status error escaped")
}

pub fn test_otlp_metrics_json_schema() {
    let res = make_resource("api", "0.1.0", "staging")
    let mut attrs: vec[OtlpAttr] = []
    attrs.push(OtlpAttr { key: "route", value: "/orders" })

    let c = make_counter("http.server.requests", "Total requests", "1", 100, 200, 42.0, attrs)
    let g = make_gauge("process.memory.rss", "RSS bytes", "By", 200, 1024.5, attrs)

    let mut bounds: vec[f64] = []
    bounds.push(10.0)
    bounds.push(50.0)
    bounds.push(100.0)
    let mut counts: vec[i64] = []
    counts.push(3)
    counts.push(5)
    counts.push(2)
    counts.push(1)
    let h = make_histogram("http.server.duration", "Latency", "ms", 100, 200, bounds, counts, 11, 315.5, attrs)

    let mut metrics: vec[MetricPoint] = []
    metrics.push(c)
    metrics.push(g)
    metrics.push(h)

    let json = encode_otlp_metrics_json(res, metrics)
    check(str_starts_with(json, "{\"resourceMetrics\":["), "metrics root key")
    check(str_contains(json, "\"scopeMetrics\":["), "scopeMetrics present")
    check(str_contains(json, "\"sum\":{\"dataPoints\":["), "counter sum encoded")
    check(str_contains(json, "\"isMonotonic\":true"), "counter monotonic true")
    check(str_contains(json, "\"gauge\":{\"dataPoints\":["), "gauge encoded")
    check(str_contains(json, "\"histogram\":{\"dataPoints\":["), "histogram encoded")
    check(str_contains(json, "\"count\":\"11\""), "histogram count string")
    check(str_contains(json, "\"bucketCounts\":[\"3\",\"5\",\"2\",\"1\"]"), "histogram bucketCounts")
    check(str_contains(json, "\"explicitBounds\":["), "histogram explicitBounds")
}

pub fn test_otlp_logs_json_schema_and_escaping() {
    let res = make_resource("worker", "2.0.0", "prod")
    let mut attrs: vec[OtlpAttr] = []
    attrs.push(OtlpAttr { key: "job", value: "billing" })

    check(is_valid_severity_number(1) && is_valid_severity_number(24), "severity 1..24 valid")
    check(!is_valid_severity_number(0) && !is_valid_severity_number(25), "severity out of range invalid")
    check(str_eq(severity_text_for_number(17), "ERROR"), "severity 17 -> ERROR")

    let rec = make_log_record(
        1700000000000,
        17,
        "",
        "failed: \"boom\"\nretry",
        "4bf92f3577b34da6a3ce929d0e0e4736",
        "00f067aa0ba902b7",
        attrs
    )
    let mut logs: vec[LogRecord] = []
    logs.push(rec)

    let json = encode_otlp_logs_json(res, logs)
    check(str_starts_with(json, "{\"resourceLogs\":["), "logs root key")
    check(str_contains(json, "\"scopeLogs\":["), "scopeLogs present")
    check(str_contains(json, "\"severityNumber\":17"), "severityNumber encoded")
    check(str_contains(json, "\"severityText\":\"ERROR\""), "severityText inferred")
    check(str_contains(json, "\"body\":{\"stringValue\":\"failed: \\\"boom\\\"\\nretry\"}"), "body escaped")
    check(str_contains(json, "\"traceId\":\"4bf92f3577b34da6a3ce929d0e0e4736\""), "traceId correlated")
    check(str_contains(json, "\"spanId\":\"00f067aa0ba902b7\""), "spanId correlated")
}

pub fn test_batch_exporter_config_and_partitioning() {
    let default_cfg = default_exporter_config("https://otel.example.com/v1/traces")
    check(is_valid_exporter_config(default_cfg), "default exporter config valid")
    check(default_cfg.max_batch_size == 512, "default batch size 512")
    check(default_cfg.flush_interval_ms == 5000, "default flush interval 5000ms")

    let mut bad_headers: vec[OtlpAttr] = []
    bad_headers.push(OtlpAttr { key: "Authorization", value: "Bearer tok\r\nEvil: 1" })
    let bad_cfg = make_exporter_config("https://otel.example.com/v1/traces", bad_headers, 10, 1000)
    check(!is_valid_exporter_config(bad_cfg), "CRLF header rejected")

    let bad_ep_cfg = default_exporter_config("ftp://invalid/v1/traces")
    check(!is_valid_exporter_config(bad_ep_cfg), "non-http endpoint rejected")

    let mut spans: vec[Span] = []
    let mut i = 0
    while i < 5 {
        spans.push(make_span(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            str_concat("100000000000000", i64_to_str(i)),
            "",
            str_concat("op-", i64_to_str(i)),
            span_kind_internal(),
            i * 100,
            (i + 1) * 100,
            status_ok(),
            ""
        ))
        i = i + 1
    }
    let batches = partition_spans(spans, 2)
    check(batches.len() == 3, "5 spans split by 2 -> 3 batches")
    check(batches[0].len() == 2, "batch 0 len 2")
    check(batches[1].len() == 2, "batch 1 len 2")
    check(batches[2].len() == 1, "batch 2 len 1")

    let empty_spans: vec[Span] = []
    check(partition_spans(empty_spans, 2).len() == 0, "empty input -> 0 batches")

    let clamped = partition_spans(spans, 0)
    check(clamped.len() == 5, "non-positive batch size clamps to 1")
}

pub fn main() {
    test_w3c_traceparent_valid_and_roundtrip()
    test_w3c_traceparent_invalid_cases()
    test_w3c_tracestate()
    test_w3c_baggage()
    test_sampling_decisions()
    test_parent_child_span_linkage_and_traces_json()
    test_otlp_metrics_json_schema()
    test_otlp_logs_json_schema_and_escaping()
    test_batch_exporter_config_and_partitioning()
}
