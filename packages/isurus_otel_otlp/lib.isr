mod isurus_otel_otlp

// ============================================================================
// Constants & Enums (matching OpenTelemetry OTLP ProtoJSON enum numbers)
// ============================================================================

pub fn span_kind_unspecified() -> i64 uses [] { return 0 }
pub fn span_kind_internal() -> i64 uses [] { return 1 }
pub fn span_kind_server() -> i64 uses [] { return 2 }
pub fn span_kind_client() -> i64 uses [] { return 3 }
pub fn span_kind_producer() -> i64 uses [] { return 4 }
pub fn span_kind_consumer() -> i64 uses [] { return 5 }

pub fn status_unset() -> i64 uses [] { return 0 }
pub fn status_ok() -> i64 uses [] { return 1 }
pub fn status_error() -> i64 uses [] { return 2 }

pub fn sampler_kind_always_on() -> i64 uses [] { return 1 }
pub fn sampler_kind_always_off() -> i64 uses [] { return 2 }
pub fn sampler_kind_trace_id_ratio() -> i64 uses [] { return 3 }
pub fn sampler_kind_parent_based() -> i64 uses [] { return 4 }

pub fn metric_kind_counter() -> i64 uses [] { return 1 }
pub fn metric_kind_gauge() -> i64 uses [] { return 2 }
pub fn metric_kind_histogram() -> i64 uses [] { return 3 }

pub fn span_kind_name(kind: i64) -> str
    uses []
{
    if kind == 1 { return "Internal" }
    if kind == 2 { return "Server" }
    if kind == 3 { return "Client" }
    if kind == 4 { return "Producer" }
    if kind == 5 { return "Consumer" }
    return "Unspecified"
}

pub fn status_name(code: i64) -> str
    uses []
{
    if code == 1 { return "Ok" }
    if code == 2 { return "Error" }
    return "Unset"
}

// ============================================================================
// Core Structs
// ============================================================================

pub struct OtlpAttr {
    key: str,
    value: str,
}

pub struct TraceContext {
    version: str,
    trace_id: str,
    span_id: str,
    trace_flags: str,
}

pub struct TraceParseResult {
    ok: bool,
    ctx: TraceContext,
    err: str,
}

pub struct TracestateEntry {
    key: str,
    value: str,
}

pub struct BaggageEntry {
    key: str,
    value: str,
    metadata: str,
}

pub struct Resource {
    service_name: str,
    service_version: str,
    deployment_environment: str,
    attributes: vec[OtlpAttr],
}

pub struct SpanEvent {
    name: str,
    time_unix_nano: i64,
    attributes: vec[OtlpAttr],
}

pub struct Span {
    trace_id: str,
    span_id: str,
    parent_span_id: str,
    name: str,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64,
    status_code: i64,
    status_message: str,
    attributes: vec[OtlpAttr],
    events: vec[SpanEvent],
}

pub struct Sampler {
    kind: i64,
    ratio: f64,
    root_kind: i64,
}

pub struct MetricPoint {
    name: str,
    description: str,
    unit: str,
    kind: i64,
    start_time_unix_nano: i64,
    time_unix_nano: i64,
    value: f64,
    is_monotonic: bool,
    explicit_bounds: vec[f64],
    bucket_counts: vec[i64],
    count: i64,
    sum: f64,
    attributes: vec[OtlpAttr],
}

pub struct LogRecord {
    time_unix_nano: i64,
    observed_time_unix_nano: i64,
    severity_number: i64,
    severity_text: str,
    body: str,
    trace_id: str,
    span_id: str,
    attributes: vec[OtlpAttr],
}

pub struct BatchExporterConfig {
    endpoint: str,
    headers: vec[OtlpAttr],
    max_batch_size: i64,
    flush_interval_ms: i64,
}

// ============================================================================
// Low-level Validation Helpers
// ============================================================================

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

pub fn is_lower_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let hex_chars = "0123456789abcdef"
    let mut i = 0
    while i < n {
        if !str_contains(hex_chars, str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn is_all_zero_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !str_eq(str_slice(s, i, i + 1), "0") {
            return false
        }
        i = i + 1
    }
    return true
}

fn hex_nibble(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") { return 10 }
    if str_eq(ch, "b") { return 11 }
    if str_eq(ch, "c") { return 12 }
    if str_eq(ch, "d") { return 13 }
    if str_eq(ch, "e") { return 14 }
    if str_eq(ch, "f") { return 15 }
    return -1
}

fn nibble_to_hex(v: i64) -> str
    uses []
{
    let digits = "0123456789abcdef"
    let mut idx = v % 16
    if idx < 0 {
        idx = idx + 16
    }
    return str_slice(digits, idx, idx + 1)
}

fn find_char(s: str, ch: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ch) {
            return i
        }
        i = i + 1
    }
    return -1
}

// ============================================================================
// W3C TraceContext (traceparent + tracestate)
// ============================================================================

pub fn empty_trace_context() -> TraceContext
    uses []
{
    return TraceContext {
        version: "",
        trace_id: "",
        span_id: "",
        trace_flags: "",
    }
}

pub fn is_valid_version(version: str) -> bool
    uses []
{
    if str_len(version) != 2 {
        return false
    }
    if str_eq(version, "ff") {
        return false
    }
    return str_eq(version, "00")
}

pub fn is_valid_trace_id(trace_id: str) -> bool
    uses []
{
    return str_len(trace_id) == 32 && is_lower_hex(trace_id) && !is_all_zero_hex(trace_id)
}

pub fn is_valid_span_id(span_id: str) -> bool
    uses []
{
    return str_len(span_id) == 16 && is_lower_hex(span_id) && !is_all_zero_hex(span_id)
}

pub fn is_valid_trace_flags(flags: str) -> bool
    uses []
{
    return str_len(flags) == 2 && is_lower_hex(flags)
}

pub fn is_sampled_flags(flags: str) -> bool
    uses []
{
    if !is_valid_trace_flags(flags) {
        return false
    }
    let lo = hex_nibble(str_slice(flags, 1, 2))
    return (lo % 2) == 1
}

pub fn is_sampled(ctx: TraceContext) -> bool
    uses []
{
    return is_sampled_flags(ctx.trace_flags)
}

pub fn with_sampled(ctx: TraceContext, sampled: bool) -> TraceContext
    uses []
{
    if !is_valid_trace_flags(ctx.trace_flags) {
        return ctx
    }
    let hi = str_slice(ctx.trace_flags, 0, 1)
    let lo = hex_nibble(str_slice(ctx.trace_flags, 1, 2))
    let is_odd = (lo % 2) == 1
    let mut new_lo = lo
    if sampled && !is_odd {
        new_lo = lo + 1
    }
    if !sampled && is_odd {
        new_lo = lo - 1
    }
    return TraceContext {
        version: ctx.version,
        trace_id: ctx.trace_id,
        span_id: ctx.span_id,
        trace_flags: str_concat(hi, nibble_to_hex(new_lo)),
    }
}

// Strict W3C traceparent parser: `00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>`.
// Rejects CRLF, wrong length, bad delimiters, version `ff` / non-`00`, uppercase/non-hex,
// and all-zero trace_id or span_id.
pub fn parse_traceparent(header: str) -> TraceParseResult
    uses []
{
    if has_crlf(header) {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "crlf_not_allowed" }
    }
    if str_len(header) != 55 {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_length" }
    }
    if !str_eq(str_slice(header, 2, 3), "-")
        || !str_eq(str_slice(header, 35, 36), "-")
        || !str_eq(str_slice(header, 52, 53), "-")
    {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_delimiters" }
    }
    let version = str_slice(header, 0, 2)
    let trace_id = str_slice(header, 3, 35)
    let span_id = str_slice(header, 36, 52)
    let trace_flags = str_slice(header, 53, 55)

    if str_eq(version, "ff") {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_version_ff" }
    }
    if !is_valid_version(version) {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "unsupported_version" }
    }
    if !is_valid_trace_id(trace_id) {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_trace_id" }
    }
    if !is_valid_span_id(span_id) {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_span_id" }
    }
    if !is_valid_trace_flags(trace_flags) {
        return TraceParseResult { ok: false, ctx: empty_trace_context(), err: "invalid_trace_flags" }
    }
    return TraceParseResult {
        ok: true,
        ctx: TraceContext {
            version: version,
            trace_id: trace_id,
            span_id: span_id,
            trace_flags: trace_flags,
        },
        err: "",
    }
}

pub fn is_valid_traceparent(header: str) -> bool
    uses []
{
    let res = parse_traceparent(header)
    return res.ok
}

pub fn format_traceparent(ctx: TraceContext) -> str
    uses []
{
    if !is_valid_version(ctx.version)
        || !is_valid_trace_id(ctx.trace_id)
        || !is_valid_span_id(ctx.span_id)
        || !is_valid_trace_flags(ctx.trace_flags)
    {
        return ""
    }
    let mut out = str_concat(ctx.version, "-")
    out = str_concat(out, ctx.trace_id)
    out = str_concat(out, "-")
    out = str_concat(out, ctx.span_id)
    out = str_concat(out, "-")
    out = str_concat(out, ctx.trace_flags)
    return out
}

// Parses W3C `tracestate` header (`k1=v1,k2=v2`) into key-value entries.
// Ignores empty items, CRLF-containing items, and malformed entries without `=`.
pub fn parse_tracestate(header: str) -> vec[TracestateEntry]
    uses []
{
    let mut entries: vec[TracestateEntry] = []
    if str_len(str_trim(header)) <= 0 || has_crlf(header) {
        return entries
    }
    let parts = str_split(header, ",")
    let mut i = 0
    while i < parts.len() {
        let item = str_trim(parts[i])
        if str_len(item) > 0 {
            let eq = find_char(item, "=")
            if eq > 0 && eq < str_len(item) - 1 {
                let k = str_trim(str_slice(item, 0, eq))
                let v = str_trim(str_slice(item, eq + 1, str_len(item)))
                if str_len(k) > 0 && str_len(v) > 0 && !str_contains(v, "=") && !str_contains(k, " ") {
                    entries.push(TracestateEntry { key: k, value: v })
                }
            }
        }
        i = i + 1
    }
    return entries
}

pub fn format_tracestate(entries: vec[TracestateEntry]) -> str
    uses []
{
    let mut out = ""
    let mut i = 0
    while i < entries.len() {
        let e = entries[i]
        if str_len(e.key) > 0 && str_len(e.value) > 0 && !has_crlf(e.key) && !has_crlf(e.value) {
            if str_len(out) > 0 {
                out = str_concat(out, ",")
            }
            out = str_concat(out, str_concat(str_concat(e.key, "="), e.value))
        }
        i = i + 1
    }
    return out
}

pub fn get_tracestate(entries: vec[TracestateEntry], key: str) -> str
    uses []
{
    let mut i = 0
    while i < entries.len() {
        if str_eq(entries[i].key, key) {
            return entries[i].value
        }
        i = i + 1
    }
    return ""
}

// Updates or prepends `key=value` per W3C tracestate ordering rules.
pub fn set_tracestate(entries: vec[TracestateEntry], key: str, value: str) -> vec[TracestateEntry]
    uses []
{
    let mut next: vec[TracestateEntry] = []
    if str_len(key) > 0 && str_len(value) > 0 {
        next.push(TracestateEntry { key: key, value: value })
    }
    let mut i = 0
    while i < entries.len() {
        if !str_eq(entries[i].key, key) {
            next.push(entries[i])
        }
        i = i + 1
    }
    return next
}

// ============================================================================
// W3C Baggage Header Parser / Formatter
// ============================================================================

pub fn parse_baggage(header: str) -> vec[BaggageEntry]
    uses []
{
    let mut entries: vec[BaggageEntry] = []
    if str_len(str_trim(header)) <= 0 || has_crlf(header) {
        return entries
    }
    let members = str_split(header, ",")
    let mut i = 0
    while i < members.len() {
        let member = str_trim(members[i])
        if str_len(member) > 0 {
            let semi = find_char(member, ";")
            let mut kv_part = member
            let mut meta_part = ""
            if semi >= 0 {
                kv_part = str_trim(str_slice(member, 0, semi))
                meta_part = str_trim(str_slice(member, semi + 1, str_len(member)))
            }
            let eq = find_char(kv_part, "=")
            if eq > 0 && eq < str_len(kv_part) - 1 {
                let k = str_trim(str_slice(kv_part, 0, eq))
                let v = str_trim(str_slice(kv_part, eq + 1, str_len(kv_part)))
                if str_len(k) > 0 && str_len(v) > 0 {
                    entries.push(BaggageEntry {
                        key: k,
                        value: v,
                        metadata: meta_part,
                    })
                }
            }
        }
        i = i + 1
    }
    return entries
}

pub fn format_baggage(entries: vec[BaggageEntry]) -> str
    uses []
{
    let mut out = ""
    let mut i = 0
    while i < entries.len() {
        let e = entries[i]
        if str_len(e.key) > 0 && str_len(e.value) > 0 && !has_crlf(e.key) && !has_crlf(e.value) {
            if str_len(out) > 0 {
                out = str_concat(out, ",")
            }
            let mut item = str_concat(str_concat(e.key, "="), e.value)
            if str_len(e.metadata) > 0 && !has_crlf(e.metadata) {
                item = str_concat(item, str_concat(";", e.metadata))
            }
            out = str_concat(out, item)
        }
        i = i + 1
    }
    return out
}

pub fn get_baggage(entries: vec[BaggageEntry], key: str) -> str
    uses []
{
    let mut i = 0
    while i < entries.len() {
        if str_eq(entries[i].key, key) {
            return entries[i].value
        }
        i = i + 1
    }
    return ""
}

// ============================================================================
// Resource
// ============================================================================

pub fn make_resource(
    service_name: str,
    service_version: str,
    deployment_environment: str
) -> Resource
    uses []
{
    let attrs: vec[OtlpAttr] = []
    return Resource {
        service_name: service_name,
        service_version: service_version,
        deployment_environment: deployment_environment,
        attributes: attrs,
    }
}

pub fn resource_with_attr(res: Resource, key: str, value: str) -> Resource
    uses []
{
    let mut attrs = res.attributes
    attrs.push(OtlpAttr { key: key, value: value })
    return Resource {
        service_name: res.service_name,
        service_version: res.service_version,
        deployment_environment: res.deployment_environment,
        attributes: attrs,
    }
}

// ============================================================================
// Span Model
// ============================================================================

pub fn make_span(
    trace_id: str,
    span_id: str,
    parent_span_id: str,
    name: str,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64,
    status_code: i64,
    status_message: str
) -> Span
    uses []
{
    let attrs: vec[OtlpAttr] = []
    let events: vec[SpanEvent] = []
    return Span {
        trace_id: trace_id,
        span_id: span_id,
        parent_span_id: parent_span_id,
        name: name,
        kind: kind,
        start_time_unix_nano: start_time_unix_nano,
        end_time_unix_nano: end_time_unix_nano,
        status_code: status_code,
        status_message: status_message,
        attributes: attrs,
        events: events,
    }
}

pub fn make_child_span(
    parent: Span,
    span_id: str,
    name: str,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64
) -> Span
    uses []
{
    return make_span(
        parent.trace_id,
        span_id,
        parent.span_id,
        name,
        kind,
        start_time_unix_nano,
        end_time_unix_nano,
        status_unset(),
        ""
    )
}

pub fn span_with_attr(span: Span, key: str, value: str) -> Span
    uses []
{
    let mut attrs = span.attributes
    attrs.push(OtlpAttr { key: key, value: value })
    return Span {
        trace_id: span.trace_id,
        span_id: span.span_id,
        parent_span_id: span.parent_span_id,
        name: span.name,
        kind: span.kind,
        start_time_unix_nano: span.start_time_unix_nano,
        end_time_unix_nano: span.end_time_unix_nano,
        status_code: span.status_code,
        status_message: span.status_message,
        attributes: attrs,
        events: span.events,
    }
}

pub fn span_with_event(span: Span, event: SpanEvent) -> Span
    uses []
{
    let mut events = span.events
    events.push(event)
    return Span {
        trace_id: span.trace_id,
        span_id: span.span_id,
        parent_span_id: span.parent_span_id,
        name: span.name,
        kind: span.kind,
        start_time_unix_nano: span.start_time_unix_nano,
        end_time_unix_nano: span.end_time_unix_nano,
        status_code: span.status_code,
        status_message: span.status_message,
        attributes: span.attributes,
        events: events,
    }
}

pub fn span_with_status(span: Span, status_code: i64, status_message: str) -> Span
    uses []
{
    return Span {
        trace_id: span.trace_id,
        span_id: span.span_id,
        parent_span_id: span.parent_span_id,
        name: span.name,
        kind: span.kind,
        start_time_unix_nano: span.start_time_unix_nano,
        end_time_unix_nano: span.end_time_unix_nano,
        status_code: status_code,
        status_message: status_message,
        attributes: span.attributes,
        events: span.events,
    }
}

// ============================================================================
// Samplers (AlwaysOn, AlwaysOff, TraceIdRatio, ParentBased)
// ============================================================================

fn clamp_ratio(ratio: f64) -> f64
    uses []
{
    if ratio < 0.0 { return 0.0 }
    if ratio > 1.0 { return 1.0 }
    return ratio
}

pub fn sampler_always_on() -> Sampler
    uses []
{
    return Sampler { kind: sampler_kind_always_on(), ratio: 1.0, root_kind: sampler_kind_always_on() }
}

pub fn sampler_always_off() -> Sampler
    uses []
{
    return Sampler { kind: sampler_kind_always_off(), ratio: 0.0, root_kind: sampler_kind_always_off() }
}

pub fn sampler_trace_id_ratio(ratio: f64) -> Sampler
    uses []
{
    return Sampler {
        kind: sampler_kind_trace_id_ratio(),
        ratio: clamp_ratio(ratio),
        root_kind: sampler_kind_trace_id_ratio(),
    }
}

pub fn sampler_parent_based(root: Sampler) -> Sampler
    uses []
{
    return Sampler {
        kind: sampler_kind_parent_based(),
        ratio: clamp_ratio(root.ratio),
        root_kind: root.kind,
    }
}

// Converts the first 8 lowercase hex chars of a trace_id into a deterministic [0.0, 1.0) score.
pub fn trace_id_ratio_score(trace_id: str) -> f64
    uses []
{
    if !is_valid_trace_id(trace_id) {
        return 1.0
    }
    let mut acc: i64 = 0
    let mut i = 0
    while i < 8 {
        let n = hex_nibble(str_slice(trace_id, i, i + 1))
        if n < 0 {
            return 1.0
        }
        acc = (acc * 16) + n
        i = i + 1
    }
    return i64_to_f64(acc) / 4294967296.0
}

fn eval_sampler_kind(kind: i64, ratio: f64, trace_id: str) -> bool
    uses []
{
    if kind == sampler_kind_always_on() {
        return true
    }
    if kind == sampler_kind_always_off() {
        return false
    }
    if kind == sampler_kind_trace_id_ratio() {
        if ratio <= 0.0 { return false }
        if ratio >= 1.0 { return true }
        return trace_id_ratio_score(trace_id) < ratio
    }
    return false
}

pub fn should_sample(sampler: Sampler, trace_id: str, has_parent: bool, parent_sampled: bool) -> bool
    uses []
{
    if sampler.kind == sampler_kind_parent_based() {
        if has_parent {
            return parent_sampled
        }
        return eval_sampler_kind(sampler.root_kind, sampler.ratio, trace_id)
    }
    return eval_sampler_kind(sampler.kind, sampler.ratio, trace_id)
}

// ============================================================================
// MetricPoint (Counter, Gauge, Histogram)
// ============================================================================

pub fn make_counter(
    name: str,
    description: str,
    unit: str,
    start_time_unix_nano: i64,
    time_unix_nano: i64,
    value: f64,
    attributes: vec[OtlpAttr]
) -> MetricPoint
    uses []
{
    let empty_bounds: vec[f64] = []
    let empty_counts: vec[i64] = []
    return MetricPoint {
        name: name,
        description: description,
        unit: unit,
        kind: metric_kind_counter(),
        start_time_unix_nano: start_time_unix_nano,
        time_unix_nano: time_unix_nano,
        value: value,
        is_monotonic: true,
        explicit_bounds: empty_bounds,
        bucket_counts: empty_counts,
        count: 0,
        sum: 0.0,
        attributes: attributes,
    }
}

pub fn make_gauge(
    name: str,
    description: str,
    unit: str,
    time_unix_nano: i64,
    value: f64,
    attributes: vec[OtlpAttr]
) -> MetricPoint
    uses []
{
    let empty_bounds: vec[f64] = []
    let empty_counts: vec[i64] = []
    return MetricPoint {
        name: name,
        description: description,
        unit: unit,
        kind: metric_kind_gauge(),
        start_time_unix_nano: 0,
        time_unix_nano: time_unix_nano,
        value: value,
        is_monotonic: false,
        explicit_bounds: empty_bounds,
        bucket_counts: empty_counts,
        count: 0,
        sum: 0.0,
        attributes: attributes,
    }
}

pub fn make_histogram(
    name: str,
    description: str,
    unit: str,
    start_time_unix_nano: i64,
    time_unix_nano: i64,
    explicit_bounds: vec[f64],
    bucket_counts: vec[i64],
    count: i64,
    sum: f64,
    attributes: vec[OtlpAttr]
) -> MetricPoint
    uses []
{
    return MetricPoint {
        name: name,
        description: description,
        unit: unit,
        kind: metric_kind_histogram(),
        start_time_unix_nano: start_time_unix_nano,
        time_unix_nano: time_unix_nano,
        value: 0.0,
        is_monotonic: false,
        explicit_bounds: explicit_bounds,
        bucket_counts: bucket_counts,
        count: count,
        sum: sum,
        attributes: attributes,
    }
}

// ============================================================================
// LogRecord
// ============================================================================

pub fn is_valid_severity_number(n: i64) -> bool
    uses []
{
    return n >= 1 && n <= 24
}

pub fn severity_text_for_number(n: i64) -> str
    uses []
{
    if n >= 1 && n <= 4 { return "TRACE" }
    if n >= 5 && n <= 8 { return "DEBUG" }
    if n >= 9 && n <= 12 { return "INFO" }
    if n >= 13 && n <= 16 { return "WARN" }
    if n >= 17 && n <= 20 { return "ERROR" }
    if n >= 21 && n <= 24 { return "FATAL" }
    return "UNSPECIFIED"
}

pub fn make_log_record(
    time_unix_nano: i64,
    severity_number: i64,
    severity_text: str,
    body: str,
    trace_id: str,
    span_id: str,
    attributes: vec[OtlpAttr]
) -> LogRecord
    uses []
{
    let mut sev_text = severity_text
    if str_len(sev_text) <= 0 {
        sev_text = severity_text_for_number(severity_number)
    }
    return LogRecord {
        time_unix_nano: time_unix_nano,
        observed_time_unix_nano: time_unix_nano,
        severity_number: severity_number,
        severity_text: sev_text,
        body: body,
        trace_id: trace_id,
        span_id: span_id,
        attributes: attributes,
    }
}

// ============================================================================
// OTLP/HTTP JSON Wire Serializers
// ============================================================================

pub fn encode_attr_json(attr: OtlpAttr) -> str
    uses []
{
    let mut out = "{\"key\":"
    out = str_concat(out, json_quote(attr.key))
    out = str_concat(out, ",\"value\":{\"stringValue\":")
    out = str_concat(out, json_quote(attr.value))
    out = str_concat(out, "}}")
    return out
}

pub fn encode_attrs_array_json(attrs: vec[OtlpAttr]) -> str
    uses []
{
    let mut out = "["
    let mut i = 0
    while i < attrs.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_attr_json(attrs[i]))
        i = i + 1
    }
    out = str_concat(out, "]")
    return out
}

pub fn encode_resource_json(res: Resource) -> str
    uses []
{
    let mut all_attrs: vec[OtlpAttr] = []
    all_attrs.push(OtlpAttr { key: "service.name", value: res.service_name })
    if str_len(res.service_version) > 0 {
        all_attrs.push(OtlpAttr { key: "service.version", value: res.service_version })
    }
    if str_len(res.deployment_environment) > 0 {
        all_attrs.push(OtlpAttr { key: "deployment.environment", value: res.deployment_environment })
    }
    let mut i = 0
    while i < res.attributes.len() {
        all_attrs.push(res.attributes[i])
        i = i + 1
    }
    let mut out = "{\"attributes\":"
    out = str_concat(out, encode_attrs_array_json(all_attrs))
    out = str_concat(out, "}")
    return out
}

pub fn encode_event_json(event: SpanEvent) -> str
    uses []
{
    let mut out = "{\"timeUnixNano\":"
    out = str_concat(out, json_quote(i64_to_str(event.time_unix_nano)))
    out = str_concat(out, ",\"name\":")
    out = str_concat(out, json_quote(event.name))
    out = str_concat(out, ",\"attributes\":")
    out = str_concat(out, encode_attrs_array_json(event.attributes))
    out = str_concat(out, "}")
    return out
}

pub fn encode_span_json(span: Span) -> str
    uses []
{
    let mut out = "{\"traceId\":"
    out = str_concat(out, json_quote(span.trace_id))
    out = str_concat(out, ",\"spanId\":")
    out = str_concat(out, json_quote(span.span_id))
    if str_len(span.parent_span_id) > 0 {
        out = str_concat(out, ",\"parentSpanId\":")
        out = str_concat(out, json_quote(span.parent_span_id))
    }
    out = str_concat(out, ",\"name\":")
    out = str_concat(out, json_quote(span.name))
    out = str_concat(out, ",\"kind\":")
    out = str_concat(out, i64_to_str(span.kind))
    out = str_concat(out, ",\"startTimeUnixNano\":")
    out = str_concat(out, json_quote(i64_to_str(span.start_time_unix_nano)))
    out = str_concat(out, ",\"endTimeUnixNano\":")
    out = str_concat(out, json_quote(i64_to_str(span.end_time_unix_nano)))
    out = str_concat(out, ",\"attributes\":")
    out = str_concat(out, encode_attrs_array_json(span.attributes))
    out = str_concat(out, ",\"events\":[")
    let mut i = 0
    while i < span.events.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_event_json(span.events[i]))
        i = i + 1
    }
    out = str_concat(out, "],\"status\":{\"code\":")
    out = str_concat(out, i64_to_str(span.status_code))
    if str_len(span.status_message) > 0 {
        out = str_concat(out, ",\"message\":")
        out = str_concat(out, json_quote(span.status_message))
    }
    out = str_concat(out, "}}")
    return out
}

// Encodes traces payload matching POST /v1/traces OTLP/HTTP JSON schema.
pub fn encode_otlp_traces_json(resource: Resource, spans: vec[Span]) -> str
    uses []
{
    let mut out = "{\"resourceSpans\":[{\"resource\":"
    out = str_concat(out, encode_resource_json(resource))
    out = str_concat(out, ",\"scopeSpans\":[{\"scope\":{\"name\":\"isurus_otel_otlp\",\"version\":\"0.1.0\"},\"spans\":[")
    let mut i = 0
    while i < spans.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_span_json(spans[i]))
        i = i + 1
    }
    out = str_concat(out, "]}]}]}")
    return out
}

fn encode_f64_array_json(vals: vec[f64]) -> str
    uses []
{
    let mut out = "["
    let mut i = 0
    while i < vals.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, f64_to_str(vals[i]))
        i = i + 1
    }
    out = str_concat(out, "]")
    return out
}

fn encode_i64_str_array_json(vals: vec[i64]) -> str
    uses []
{
    let mut out = "["
    let mut i = 0
    while i < vals.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, json_quote(i64_to_str(vals[i])))
        i = i + 1
    }
    out = str_concat(out, "]")
    return out
}

pub fn encode_metric_json(m: MetricPoint) -> str
    uses []
{
    let mut out = "{\"name\":"
    out = str_concat(out, json_quote(m.name))
    out = str_concat(out, ",\"description\":")
    out = str_concat(out, json_quote(m.description))
    out = str_concat(out, ",\"unit\":")
    out = str_concat(out, json_quote(m.unit))

    if m.kind == metric_kind_counter() {
        let mut mono = "false"
        if m.is_monotonic {
            mono = "true"
        }
        out = str_concat(out, ",\"sum\":{\"dataPoints\":[{\"attributes\":")
        out = str_concat(out, encode_attrs_array_json(m.attributes))
        out = str_concat(out, ",\"startTimeUnixNano\":")
        out = str_concat(out, json_quote(i64_to_str(m.start_time_unix_nano)))
        out = str_concat(out, ",\"timeUnixNano\":")
        out = str_concat(out, json_quote(i64_to_str(m.time_unix_nano)))
        out = str_concat(out, ",\"asDouble\":")
        out = str_concat(out, f64_to_str(m.value))
        out = str_concat(out, "}],\"aggregationTemporality\":2,\"isMonotonic\":")
        out = str_concat(out, mono)
        out = str_concat(out, "}}")
        return out
    }

    if m.kind == metric_kind_gauge() {
        out = str_concat(out, ",\"gauge\":{\"dataPoints\":[{\"attributes\":")
        out = str_concat(out, encode_attrs_array_json(m.attributes))
        out = str_concat(out, ",\"timeUnixNano\":")
        out = str_concat(out, json_quote(i64_to_str(m.time_unix_nano)))
        out = str_concat(out, ",\"asDouble\":")
        out = str_concat(out, f64_to_str(m.value))
        out = str_concat(out, "}]}}")
        return out
    }

    // Histogram
    out = str_concat(out, ",\"histogram\":{\"dataPoints\":[{\"attributes\":")
    out = str_concat(out, encode_attrs_array_json(m.attributes))
    out = str_concat(out, ",\"startTimeUnixNano\":")
    out = str_concat(out, json_quote(i64_to_str(m.start_time_unix_nano)))
    out = str_concat(out, ",\"timeUnixNano\":")
    out = str_concat(out, json_quote(i64_to_str(m.time_unix_nano)))
    out = str_concat(out, ",\"count\":")
    out = str_concat(out, json_quote(i64_to_str(m.count)))
    out = str_concat(out, ",\"sum\":")
    out = str_concat(out, f64_to_str(m.sum))
    out = str_concat(out, ",\"bucketCounts\":")
    out = str_concat(out, encode_i64_str_array_json(m.bucket_counts))
    out = str_concat(out, ",\"explicitBounds\":")
    out = str_concat(out, encode_f64_array_json(m.explicit_bounds))
    out = str_concat(out, "}],\"aggregationTemporality\":2}}")
    return out
}

// Encodes metrics payload matching POST /v1/metrics OTLP/HTTP JSON schema.
pub fn encode_otlp_metrics_json(resource: Resource, metrics: vec[MetricPoint]) -> str
    uses []
{
    let mut out = "{\"resourceMetrics\":[{\"resource\":"
    out = str_concat(out, encode_resource_json(resource))
    out = str_concat(out, ",\"scopeMetrics\":[{\"scope\":{\"name\":\"isurus_otel_otlp\",\"version\":\"0.1.0\"},\"metrics\":[")
    let mut i = 0
    while i < metrics.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_metric_json(metrics[i]))
        i = i + 1
    }
    out = str_concat(out, "]}]}]}")
    return out
}

pub fn encode_log_record_json(rec: LogRecord) -> str
    uses []
{
    let mut out = "{\"timeUnixNano\":"
    out = str_concat(out, json_quote(i64_to_str(rec.time_unix_nano)))
    out = str_concat(out, ",\"observedTimeUnixNano\":")
    out = str_concat(out, json_quote(i64_to_str(rec.observed_time_unix_nano)))
    out = str_concat(out, ",\"severityNumber\":")
    out = str_concat(out, i64_to_str(rec.severity_number))
    out = str_concat(out, ",\"severityText\":")
    out = str_concat(out, json_quote(rec.severity_text))
    out = str_concat(out, ",\"body\":{\"stringValue\":")
    out = str_concat(out, json_quote(rec.body))
    out = str_concat(out, "},\"attributes\":")
    out = str_concat(out, encode_attrs_array_json(rec.attributes))
    if str_len(rec.trace_id) > 0 {
        out = str_concat(out, ",\"traceId\":")
        out = str_concat(out, json_quote(rec.trace_id))
    }
    if str_len(rec.span_id) > 0 {
        out = str_concat(out, ",\"spanId\":")
        out = str_concat(out, json_quote(rec.span_id))
    }
    out = str_concat(out, "}")
    return out
}

// Encodes logs payload matching POST /v1/logs OTLP/HTTP JSON schema.
pub fn encode_otlp_logs_json(resource: Resource, logs: vec[LogRecord]) -> str
    uses []
{
    let mut out = "{\"resourceLogs\":[{\"resource\":"
    out = str_concat(out, encode_resource_json(resource))
    out = str_concat(out, ",\"scopeLogs\":[{\"scope\":{\"name\":\"isurus_otel_otlp\",\"version\":\"0.1.0\"},\"logRecords\":[")
    let mut i = 0
    while i < logs.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_log_record_json(logs[i]))
        i = i + 1
    }
    out = str_concat(out, "]}]}]}")
    return out
}

// ============================================================================
// BatchExporterConfig & Batch Partitioning Helpers
// ============================================================================

pub fn make_exporter_config(
    endpoint: str,
    headers: vec[OtlpAttr],
    max_batch_size: i64,
    flush_interval_ms: i64
) -> BatchExporterConfig
    uses []
{
    return BatchExporterConfig {
        endpoint: endpoint,
        headers: headers,
        max_batch_size: max_batch_size,
        flush_interval_ms: flush_interval_ms,
    }
}

pub fn default_exporter_config(endpoint: str) -> BatchExporterConfig
    uses []
{
    let empty_headers: vec[OtlpAttr] = []
    return BatchExporterConfig {
        endpoint: endpoint,
        headers: empty_headers,
        max_batch_size: 512,
        flush_interval_ms: 5000,
    }
}

pub fn is_valid_exporter_config(cfg: BatchExporterConfig) -> bool
    uses []
{
    if str_len(cfg.endpoint) <= 0 || has_crlf(cfg.endpoint) {
        return false
    }
    if !str_starts_with(cfg.endpoint, "http://") && !str_starts_with(cfg.endpoint, "https://") {
        return false
    }
    if cfg.max_batch_size <= 0 || cfg.flush_interval_ms <= 0 {
        return false
    }
    let mut i = 0
    while i < cfg.headers.len() {
        if has_crlf(cfg.headers[i].key) || has_crlf(cfg.headers[i].value) {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn partition_spans(spans: vec[Span], max_batch_size: i64) -> vec[vec[Span]]
    uses []
{
    let mut batches: vec[vec[Span]] = []
    let n = spans.len()
    if n == 0 {
        return batches
    }
    let mut size = max_batch_size
    if size <= 0 {
        size = 1
    }
    let mut i = 0
    while i < n {
        let mut chunk: vec[Span] = []
        let mut j = 0
        while j < size && (i + j) < n {
            chunk.push(spans[i + j])
            j = j + 1
        }
        batches.push(chunk)
        i = i + size
    }
    return batches
}

pub fn partition_metrics(metrics: vec[MetricPoint], max_batch_size: i64) -> vec[vec[MetricPoint]]
    uses []
{
    let mut batches: vec[vec[MetricPoint]] = []
    let n = metrics.len()
    if n == 0 {
        return batches
    }
    let mut size = max_batch_size
    if size <= 0 {
        size = 1
    }
    let mut i = 0
    while i < n {
        let mut chunk: vec[MetricPoint] = []
        let mut j = 0
        while j < size && (i + j) < n {
            chunk.push(metrics[i + j])
            j = j + 1
        }
        batches.push(chunk)
        i = i + size
    }
    return batches
}

pub fn partition_logs(logs: vec[LogRecord], max_batch_size: i64) -> vec[vec[LogRecord]]
    uses []
{
    let mut batches: vec[vec[LogRecord]] = []
    let n = logs.len()
    if n == 0 {
        return batches
    }
    let mut size = max_batch_size
    if size <= 0 {
        size = 1
    }
    let mut i = 0
    while i < n {
        let mut chunk: vec[LogRecord] = []
        let mut j = 0
        while j < size && (i + j) < n {
            chunk.push(logs[i + j])
            j = j + 1
        }
        batches.push(chunk)
        i = i + size
    }
    return batches
}
