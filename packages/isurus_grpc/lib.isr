mod isurus_grpc

// gRPC Framing, Status, Timeout, Metadata, Trailers, Service Router & Envelopes
// Pure 0-capability Isurus core library (`uses []`).

// ---------------------------------------------------------------------------
// 1. Canonical gRPC Status Codes (0..=16)
// ---------------------------------------------------------------------------

pub fn grpc_ok() -> i64 uses [] { return 0 }
pub fn grpc_cancelled() -> i64 uses [] { return 1 }
pub fn grpc_unknown() -> i64 uses [] { return 2 }
pub fn grpc_invalid_argument() -> i64 uses [] { return 3 }
pub fn grpc_deadline_exceeded() -> i64 uses [] { return 4 }
pub fn grpc_not_found() -> i64 uses [] { return 5 }
pub fn grpc_already_exists() -> i64 uses [] { return 6 }
pub fn grpc_permission_denied() -> i64 uses [] { return 7 }
pub fn grpc_resource_exhausted() -> i64 uses [] { return 8 }
pub fn grpc_failed_precondition() -> i64 uses [] { return 9 }
pub fn grpc_aborted() -> i64 uses [] { return 10 }
pub fn grpc_out_of_range() -> i64 uses [] { return 11 }
pub fn grpc_unimplemented() -> i64 uses [] { return 12 }
pub fn grpc_internal() -> i64 uses [] { return 13 }
pub fn grpc_unavailable() -> i64 uses [] { return 14 }
pub fn grpc_data_loss() -> i64 uses [] { return 15 }
pub fn grpc_unauthenticated() -> i64 uses [] { return 16 }

pub fn status_name(code: i64) -> str
    uses []
{
    if code == 0 { return "OK" }
    if code == 1 { return "CANCELLED" }
    if code == 2 { return "UNKNOWN" }
    if code == 3 { return "INVALID_ARGUMENT" }
    if code == 4 { return "DEADLINE_EXCEEDED" }
    if code == 5 { return "NOT_FOUND" }
    if code == 6 { return "ALREADY_EXISTS" }
    if code == 7 { return "PERMISSION_DENIED" }
    if code == 8 { return "RESOURCE_EXHAUSTED" }
    if code == 9 { return "FAILED_PRECONDITION" }
    if code == 10 { return "ABORTED" }
    if code == 11 { return "OUT_OF_RANGE" }
    if code == 12 { return "UNIMPLEMENTED" }
    if code == 13 { return "INTERNAL" }
    if code == 14 { return "UNAVAILABLE" }
    if code == 15 { return "DATA_LOSS" }
    if code == 16 { return "UNAUTHENTICATED" }
    return "UNKNOWN"
}

// Per gRPC over HTTP/2 status code mapping specification.
pub fn status_from_http(http_status: i64) -> i64
    uses []
{
    if http_status == 200 { return 0 }  // OK
    if http_status == 400 { return 13 } // INTERNAL
    if http_status == 401 { return 16 } // UNAUTHENTICATED
    if http_status == 403 { return 7 }  // PERMISSION_DENIED
    if http_status == 404 { return 12 } // UNIMPLEMENTED
    if http_status == 429 { return 14 } // UNAVAILABLE
    if http_status == 499 { return 1 }  // CANCELLED
    if http_status == 502 { return 14 } // UNAVAILABLE
    if http_status == 503 { return 14 } // UNAVAILABLE
    if http_status == 504 { return 14 } // UNAVAILABLE
    return 2 // UNKNOWN
}

// Retryable canonical gRPC statuses: UNAVAILABLE, RESOURCE_EXHAUSTED, ABORTED.
pub fn is_retryable_status(code: i64) -> bool
    uses []
{
    return code == 14 || code == 8 || code == 10
}

// ---------------------------------------------------------------------------
// 2. Internal ASCII & Byte Helpers (pure, 0-capability)
// ---------------------------------------------------------------------------

fn ascii_upper_to_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

fn to_lower_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        out = str_concat(out, ascii_upper_to_lower(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn digit_value(ch: str) -> i64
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
    return -1
}

fn hex_value(ch: str) -> i64
    uses []
{
    let d = digit_value(ch)
    if d >= 0 { return d }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return -1
}

fn hex_digit_upper(n: i64) -> str
    uses []
{
    if n == 0 { return "0" }
    if n == 1 { return "1" }
    if n == 2 { return "2" }
    if n == 3 { return "3" }
    if n == 4 { return "4" }
    if n == 5 { return "5" }
    if n == 6 { return "6" }
    if n == 7 { return "7" }
    if n == 8 { return "8" }
    if n == 9 { return "9" }
    if n == 10 { return "A" }
    if n == 11 { return "B" }
    if n == 12 { return "C" }
    if n == 13 { return "D" }
    if n == 14 { return "E" }
    return "F"
}

fn is_ident_char(ch: str) -> bool
    uses []
{
    let allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    return str_len(ch) == 1 && str_contains(allowed, ch)
}

fn is_metadata_key_char(ch: str) -> bool
    uses []
{
    let allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_."
    return str_len(ch) == 1 && str_contains(allowed, ch)
}

fn is_unreserved_grpc_msg_char(ch: str) -> bool
    uses []
{
    let allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/?[]^`{|}"
    return str_len(ch) == 1 && str_contains(allowed, ch)
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// ---------------------------------------------------------------------------
// 3. 5-byte gRPC Length-Prefixed-Message (LPM) Framing
// ---------------------------------------------------------------------------

pub fn default_max_msg_size() -> i64
    uses []
{
    return 4194304 // 4 MiB default gRPC limit
}

pub struct DecodedFrame {
    compressed: bool,
    payload: vec[i64],
    length: i64,
    next_offset: i64,
}

// Encodes a single gRPC LPM frame:
// [1-byte compression flag (0 or 1)] [4-byte big-endian length] [payload bytes]
pub fn encode_grpc_frame(compressed: bool, payload: vec[i64]) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    if compressed {
        out.push(1)
    } else {
        out.push(0)
    }

    let len = payload.len()
    let b0 = (len / 16777216) % 256
    let b1 = (len / 65536) % 256
    let b2 = (len / 256) % 256
    let b3 = len % 256

    out.push(b0)
    out.push(b1)
    out.push(b2)
    out.push(b3)

    let mut i: i64 = 0
    while i < len {
        out.push(payload[i] % 256)
        i = i + 1
    }
    return out
}

// Decodes a single gRPC LPM frame starting at `offset` with strict bounds & flag validation.
pub fn decode_grpc_frame(buf: vec[i64], offset: i64, max_msg_size: i64) -> res[DecodedFrame, str]
    uses []
{
    let total = buf.len()
    if offset < 0 || offset > total {
        return Err("offset out of bounds")
    }
    if max_msg_size < 0 {
        return Err("max_msg_size must be non-negative")
    }
    if total - offset < 5 {
        return Err("truncated gRPC frame header: fewer than 5 bytes remaining")
    }

    let flag = buf[offset]
    if flag < 0 || flag > 1 {
        return Err(str_concat("invalid gRPC compression flag: ", i64_to_str(flag)))
    }
    let compressed = flag == 1

    let b0 = buf[offset + 1]
    let b1 = buf[offset + 2]
    let b2 = buf[offset + 3]
    let b3 = buf[offset + 4]
    if b0 < 0 || b0 > 255 || b1 < 0 || b1 > 255 || b2 < 0 || b2 > 255 || b3 < 0 || b3 > 255 {
        return Err("invalid byte value in gRPC frame length header")
    }

    let msg_len = (b0 * 16777216) + (b1 * 65536) + (b2 * 256) + b3
    if msg_len > max_msg_size {
        return Err(str_concat("gRPC frame exceeds max_msg_size: ", i64_to_str(msg_len)))
    }
    if total - (offset + 5) < msg_len {
        return Err("truncated gRPC frame payload")
    }

    let mut payload: vec[i64] = []
    let mut i: i64 = 0
    let start = offset + 5
    while i < msg_len {
        let byte_val = buf[start + i]
        if byte_val < 0 || byte_val > 255 {
            return Err("invalid byte value in gRPC frame payload")
        }
        payload.push(byte_val)
        i = i + 1
    }

    return Ok(DecodedFrame {
        compressed: compressed,
        payload: payload,
        length: msg_len,
        next_offset: start + msg_len,
    })
}

// Decodes a sequential stream of 0 or more gRPC LPM frames from `buf`.
pub fn decode_grpc_stream(buf: vec[i64], max_msg_size: i64) -> res[vec[DecodedFrame], str]
    uses []
{
    let mut frames: vec[DecodedFrame] = []
    let mut offset: i64 = 0
    let total = buf.len()
    while offset < total {
        let decoded = decode_grpc_frame(buf, offset, max_msg_size)
        match decoded {
            Ok(frame) => {
                frames.push(frame)
                offset = frame.next_offset
            },
            Err(msg) => return Err(msg),
        }
    }
    return Ok(frames)
}

// ---------------------------------------------------------------------------
// 4. gRPC Timeout Header (`grpc-timeout`: H, M, S, m, u, n)
// ---------------------------------------------------------------------------

pub struct GrpcTimeout {
    value: i64,
    unit: str,
    nanos: i64,
    millis: i64,
}

fn timeout_unit_nanos(unit: str) -> i64
    uses []
{
    if str_eq(unit, "H") { return 3600000000000 }
    if str_eq(unit, "M") { return 60000000000 }
    if str_eq(unit, "S") { return 1000000000 }
    if str_eq(unit, "m") { return 1000000 }
    if str_eq(unit, "u") { return 1000 }
    if str_eq(unit, "n") { return 1 }
    return -1
}

// Parses a gRPC `grpc-timeout` value: 1..=8 ASCII digits followed by unit in {H,M,S,m,u,n}.
pub fn parse_grpc_timeout(raw: str) -> res[GrpcTimeout, str]
    uses []
{
    let n = str_len(raw)
    if n < 2 || n > 9 {
        return Err("grpc-timeout must be 1..=8 digits followed by a unit")
    }
    let unit = str_slice(raw, n - 1, n)
    let mult = timeout_unit_nanos(unit)
    if mult < 0 {
        return Err(str_concat("invalid grpc-timeout unit: ", unit))
    }

    let mut val: i64 = 0
    let mut i: i64 = 0
    while i < n - 1 {
        let ch = str_slice(raw, i, i + 1)
        let d = digit_value(ch)
        if d < 0 {
            return Err("grpc-timeout value must contain only ASCII digits")
        }
        val = (val * 10) + d
        i = i + 1
    }

    let nanos = val * mult
    let millis = nanos / 1000000
    return Ok(GrpcTimeout {
        value: val,
        unit: unit,
        nanos: nanos,
        millis: millis,
    })
}

pub fn format_grpc_timeout(value: i64, unit: str) -> res[str, str]
    uses []
{
    if value < 0 || value > 99999999 {
        return Err("grpc-timeout value must be in 0..=99999999")
    }
    if timeout_unit_nanos(unit) < 0 {
        return Err(str_concat("invalid grpc-timeout unit: ", unit))
    }
    return Ok(str_concat(i64_to_str(value), unit))
}

pub fn format_grpc_timeout_ms(ms: i64) -> res[str, str]
    uses []
{
    if ms < 0 {
        return Err("timeout milliseconds must be non-negative")
    }
    if ms <= 99999999 {
        return format_grpc_timeout(ms, "m")
    }
    let secs = ms / 1000
    if secs <= 99999999 {
        return format_grpc_timeout(secs, "S")
    }
    let mins = secs / 60
    if mins <= 99999999 {
        return format_grpc_timeout(mins, "M")
    }
    let hours = mins / 60
    return format_grpc_timeout(hours, "H")
}

// ---------------------------------------------------------------------------
// 5. gRPC Metadata & Trailers
// ---------------------------------------------------------------------------

pub struct MetadataEntry {
    key: str,
    value: str,
    is_binary: bool,
}

pub struct GrpcHeaders {
    content_type: str,
    te: str,
    authorization: str,
    traceparent: str,
    timeout: str,
    metadata: vec[MetadataEntry],
}

pub struct GrpcTrailers {
    status: i64,
    message: str,
    encoded_message: str,
    metadata: vec[MetadataEntry],
}

pub fn is_binary_header(key: str) -> bool
    uses []
{
    let norm = to_lower_ascii(str_trim(key))
    let n = str_len(norm)
    if n < 5 {
        return false
    }
    return str_eq(str_slice(norm, n - 4, n), "-bin")
}

pub fn is_safe_metadata_value(val: str) -> bool
    uses []
{
    return !has_crlf(val)
}

// Percent-encodes gRPC status message per gRPC HTTP/2 protocol spec.
pub fn percent_encode_grpc_message(msg: str) -> str
    uses []
{
    let n = str_len(msg)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(msg, i, i + 1)
        if str_eq(ch, "%") {
            out = str_concat(out, "%25")
        } else if str_eq(ch, " ") {
            out = str_concat(out, "%20")
        } else if str_eq(ch, "\r") {
            out = str_concat(out, "%0D")
        } else if str_eq(ch, "\n") {
            out = str_concat(out, "%0A")
        } else if str_eq(ch, "\t") {
            out = str_concat(out, "%09")
        } else if str_eq(ch, "\"") {
            out = str_concat(out, "%22")
        } else if str_eq(ch, "\\") {
            out = str_concat(out, "%5C")
        } else if str_eq(ch, "<") {
            out = str_concat(out, "%3C")
        } else if str_eq(ch, ">") {
            out = str_concat(out, "%3E")
        } else if is_unreserved_grpc_msg_char(ch) {
            out = str_concat(out, ch)
        } else {
            out = str_concat(out, ch)
        }
        i = i + 1
    }
    return out
}

// Decodes common percent-encoded escapes produced by gRPC trailers.
pub fn percent_decode_grpc_message(encoded: str) -> res[str, str]
    uses []
{
    let n = str_len(encoded)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(encoded, i, i + 1)
        if str_eq(ch, "%") {
            if i + 2 >= n {
                return Err("incomplete percent-escape sequence")
            }
            let hi = hex_value(str_slice(encoded, i + 1, i + 2))
            let lo = hex_value(str_slice(encoded, i + 2, i + 3))
            if hi < 0 || lo < 0 {
                return Err("invalid hex digits in percent-escape")
            }
            let code = (hi * 16) + lo
            if code == 37 {
                out = str_concat(out, "%")
            } else if code == 32 {
                out = str_concat(out, " ")
            } else if code == 13 {
                out = str_concat(out, "\r")
            } else if code == 10 {
                out = str_concat(out, "\n")
            } else if code == 9 {
                out = str_concat(out, "\t")
            } else if code == 34 {
                out = str_concat(out, "\"")
            } else if code == 92 {
                out = str_concat(out, "\\")
            } else if code == 60 {
                out = str_concat(out, "<")
            } else if code == 62 {
                out = str_concat(out, ">")
            } else {
                out = str_concat(out, str_concat("%", str_concat(hex_digit_upper(hi), hex_digit_upper(lo))))
            }
            i = i + 3
        } else {
            out = str_concat(out, ch)
            i = i + 1
        }
    }
    return Ok(out)
}

pub fn make_grpc_headers(content_type: str, auth_token: str, traceparent: str, timeout: str) -> GrpcHeaders
    uses []
{
    let mut ct = str_trim(content_type)
    if str_len(ct) == 0 {
        ct = "application/grpc+proto"
    }
    let mut auth = ""
    let trimmed_tok = str_trim(auth_token)
    if str_len(trimmed_tok) > 0 {
        if str_len(trimmed_tok) >= 7 && str_eq(to_lower_ascii(str_slice(trimmed_tok, 0, 7)), "bearer ") {
            auth = trimmed_tok
        } else {
            auth = str_concat("Bearer ", trimmed_tok)
        }
    }
    let empty_meta: vec[MetadataEntry] = []
    return GrpcHeaders {
        content_type: ct,
        te: "trailers",
        authorization: auth,
        traceparent: str_trim(traceparent),
        timeout: str_trim(timeout),
        metadata: empty_meta,
    }
}

pub fn validate_metadata_key(key: str) -> res[str, str]
    uses []
{
    let norm = to_lower_ascii(str_trim(key))
    let n = str_len(norm)
    if n == 0 {
        return Err("metadata key must not be empty")
    }
    if has_crlf(norm) {
        return Err("metadata key contains forbidden CRLF")
    }
    let mut i: i64 = 0
    while i < n {
        if !is_metadata_key_char(str_slice(norm, i, i + 1)) {
            return Err(str_concat("invalid character in metadata key: ", norm))
        }
        i = i + 1
    }
    return Ok(norm)
}

pub fn headers_add_metadata(h: GrpcHeaders, key: str, value: str) -> res[GrpcHeaders, str]
    uses []
{
    let norm_res = validate_metadata_key(key)
    let mut norm_key = ""
    match norm_res {
        Ok(k) => norm_key = k,
        Err(e) => return Err(e),
    }
    if !is_safe_metadata_value(value) {
        return Err("metadata value contains forbidden CRLF")
    }
    let mut meta = h.metadata
    meta.push(MetadataEntry {
        key: norm_key,
        value: value,
        is_binary: is_binary_header(norm_key),
    })
    return Ok(GrpcHeaders {
        content_type: h.content_type,
        te: h.te,
        authorization: h.authorization,
        traceparent: h.traceparent,
        timeout: h.timeout,
        metadata: meta,
    })
}

pub fn headers_get(h: GrpcHeaders, key: str) -> str
    uses []
{
    let norm = to_lower_ascii(str_trim(key))
    if str_eq(norm, "content-type") { return h.content_type }
    if str_eq(norm, "te") { return h.te }
    if str_eq(norm, "authorization") { return h.authorization }
    if str_eq(norm, "traceparent") { return h.traceparent }
    if str_eq(norm, "grpc-timeout") { return h.timeout }

    let mut i: i64 = 0
    while i < h.metadata.len() {
        let entry = h.metadata[i]
        if str_eq(entry.key, norm) {
            return entry.value
        }
        i = i + 1
    }
    return ""
}

pub fn make_grpc_trailers(status: i64, message: str) -> GrpcTrailers
    uses []
{
    let empty_meta: vec[MetadataEntry] = []
    let encoded = percent_encode_grpc_message(message)
    return GrpcTrailers {
        status: status,
        message: message,
        encoded_message: encoded,
        metadata: empty_meta,
    }
}

pub fn trailers_add_metadata(t: GrpcTrailers, key: str, value: str) -> res[GrpcTrailers, str]
    uses []
{
    let norm_res = validate_metadata_key(key)
    let mut norm_key = ""
    match norm_res {
        Ok(k) => norm_key = k,
        Err(e) => return Err(e),
    }
    if !is_safe_metadata_value(value) {
        return Err("trailer value contains forbidden CRLF")
    }
    let mut meta = t.metadata
    meta.push(MetadataEntry {
        key: norm_key,
        value: value,
        is_binary: is_binary_header(norm_key),
    })
    return Ok(GrpcTrailers {
        status: t.status,
        message: t.message,
        encoded_message: t.encoded_message,
        metadata: meta,
    })
}

pub fn encode_trailers_header_block(t: GrpcTrailers) -> str
    uses []
{
    let mut out = str_concat("grpc-status: ", i64_to_str(t.status))
    if str_len(t.encoded_message) > 0 {
        out = str_concat(out, str_concat("\r\ngrpc-message: ", t.encoded_message))
    }
    let mut i: i64 = 0
    while i < t.metadata.len() {
        let entry = t.metadata[i]
        out = str_concat(out, "\r\n")
        out = str_concat(out, entry.key)
        out = str_concat(out, ": ")
        out = str_concat(out, entry.value)
        i = i + 1
    }
    return out
}

// ---------------------------------------------------------------------------
// 6. Service Path Parser & Router (`/package.Service/Method`)
// ---------------------------------------------------------------------------

pub struct ServicePath {
    full_path: str,
    package_name: str,
    service_name: str,
    full_service: str,
    method_name: str,
}

fn validate_dotted_ident(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    if str_eq(str_slice(s, 0, 1), ".") || str_eq(str_slice(s, n - 1, n), ".") {
        return false
    }
    let mut prev_dot = false
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, ".") {
            if prev_dot {
                return false
            }
            prev_dot = true
        } else if is_ident_char(ch) {
            prev_dot = false
        } else {
            return false
        }
        i = i + 1
    }
    return true
}

fn validate_simple_ident(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i: i64 = 0
    while i < n {
        if !is_ident_char(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Parses and validates a canonical gRPC path of the form `/package.Service/Method`.
pub fn parse_service_path(path: str) -> res[ServicePath, str]
    uses []
{
    let n = str_len(path)
    if n < 5 {
        return Err("gRPC service path too short")
    }
    if has_crlf(path) {
        return Err("gRPC service path contains forbidden CRLF")
    }
    if !str_eq(str_slice(path, 0, 1), "/") {
        return Err("gRPC service path must start with '/'")
    }

    // Find the single separator slash after index 0.
    let mut slash_idx: i64 = -1
    let mut i: i64 = 1
    while i < n {
        if str_eq(str_slice(path, i, i + 1), "/") {
            if slash_idx >= 0 {
                return Err("gRPC service path must contain exactly two slashes")
            }
            slash_idx = i
        }
        i = i + 1
    }

    if slash_idx <= 1 || slash_idx >= n - 1 {
        return Err("gRPC service path must match /package.Service/Method")
    }

    let full_service = str_slice(path, 1, slash_idx)
    let method_name = str_slice(path, slash_idx + 1, n)

    if !validate_dotted_ident(full_service) {
        return Err(str_concat("invalid gRPC service name: ", full_service))
    }
    if !validate_simple_ident(method_name) {
        return Err(str_concat("invalid gRPC method name: ", method_name))
    }

    // Split package.Service at the last dot.
    let s_len = str_len(full_service)
    let mut last_dot: i64 = -1
    let mut j: i64 = 0
    while j < s_len {
        if str_eq(str_slice(full_service, j, j + 1), ".") {
            last_dot = j
        }
        j = j + 1
    }
    if last_dot <= 0 || last_dot >= s_len - 1 {
        return Err("gRPC service path must include package qualifier (/package.Service/Method)")
    }

    let pkg = str_slice(full_service, 0, last_dot)
    let svc = str_slice(full_service, last_dot + 1, s_len)

    return Ok(ServicePath {
        full_path: path,
        package_name: pkg,
        service_name: svc,
        full_service: full_service,
        method_name: method_name,
    })
}

pub struct RouteEntry {
    path: str,
    handler_id: str,
    allow_streaming: bool,
}

pub struct GrpcRouter {
    routes: vec[RouteEntry],
}

pub fn router_new() -> GrpcRouter
    uses []
{
    let empty: vec[RouteEntry] = []
    return GrpcRouter { routes: empty }
}

pub fn router_register(r: GrpcRouter, path: str, handler_id: str, allow_streaming: bool) -> res[GrpcRouter, str]
    uses []
{
    let parsed = parse_service_path(path)
    match parsed {
        Err(msg) => return Err(msg),
        Ok(_) => {},
    }
    if str_len(str_trim(handler_id)) == 0 {
        return Err("handler_id must not be empty")
    }
    let mut i: i64 = 0
    while i < r.routes.len() {
        if str_eq(r.routes[i].path, path) {
            return Err(str_concat("route already registered: ", path))
        }
        i = i + 1
    }
    let mut next_routes = r.routes
    next_routes.push(RouteEntry {
        path: path,
        handler_id: handler_id,
        allow_streaming: allow_streaming,
    })
    return Ok(GrpcRouter { routes: next_routes })
}

pub fn router_dispatch(r: GrpcRouter, path: str) -> res[RouteEntry, str]
    uses []
{
    let parsed = parse_service_path(path)
    match parsed {
        Err(msg) => return Err(msg),
        Ok(_) => {},
    }
    let mut i: i64 = 0
    while i < r.routes.len() {
        let entry = r.routes[i]
        if str_eq(entry.path, path) {
            return Ok(entry)
        }
        i = i + 1
    }
    return Err(str_concat("UNIMPLEMENTED: no route for ", path))
}

// ---------------------------------------------------------------------------
// 7. Unary Request / Response Envelopes
// ---------------------------------------------------------------------------

pub struct GrpcRequest {
    path: str,
    deadline_ms: i64,
    headers: GrpcHeaders,
    payload: vec[i64],
    compressed: bool,
}

pub struct GrpcResponse {
    status: i64,
    headers: GrpcHeaders,
    payload: vec[i64],
    compressed: bool,
    trailers: GrpcTrailers,
}

pub fn make_grpc_request(path: str, deadline_ms: i64, headers: GrpcHeaders, payload: vec[i64], compressed: bool) -> res[GrpcRequest, str]
    uses []
{
    let parsed = parse_service_path(path)
    match parsed {
        Err(msg) => return Err(msg),
        Ok(_) => {},
    }
    if deadline_ms < 0 {
        return Err("deadline_ms must be non-negative")
    }
    return Ok(GrpcRequest {
        path: path,
        deadline_ms: deadline_ms,
        headers: headers,
        payload: payload,
        compressed: compressed,
    })
}

pub fn make_grpc_response(status: i64, message: str, payload: vec[i64], compressed: bool) -> GrpcResponse
    uses []
{
    let headers = make_grpc_headers("application/grpc+proto", "", "", "")
    let trailers = make_grpc_trailers(status, message)
    return GrpcResponse {
        status: status,
        headers: headers,
        payload: payload,
        compressed: compressed,
        trailers: trailers,
    }
}

pub fn encode_request_frame(req: GrpcRequest) -> vec[i64]
    uses []
{
    return encode_grpc_frame(req.compressed, req.payload)
}

pub fn encode_response_frame(resp: GrpcResponse) -> vec[i64]
    uses []
{
    return encode_grpc_frame(resp.compressed, resp.payload)
}
