mod grpc_test

import lib

fn main() {
    test_status_codes_and_names()
    test_status_from_http_mapping()
    test_retryable_statuses()
    test_lpm_frame_encode_decode_uncompressed()
    test_lpm_frame_encode_decode_compressed_large_len()
    test_lpm_decode_rejections()
    test_lpm_stream_multi_frame()
    test_timeout_parse_all_six_units()
    test_timeout_format_and_validation()
    test_metadata_headers_and_binary_detection()
    test_trailers_percent_encoding_and_block()
    test_service_path_parser_and_validation()
    test_router_register_and_dispatch()
    test_unary_request_response_envelopes()
}

fn test_status_codes_and_names() {
    assert_eq(grpc_ok(), 0)
    assert_eq(grpc_cancelled(), 1)
    assert_eq(grpc_unknown(), 2)
    assert_eq(grpc_invalid_argument(), 3)
    assert_eq(grpc_deadline_exceeded(), 4)
    assert_eq(grpc_not_found(), 5)
    assert_eq(grpc_already_exists(), 6)
    assert_eq(grpc_permission_denied(), 7)
    assert_eq(grpc_resource_exhausted(), 8)
    assert_eq(grpc_failed_precondition(), 9)
    assert_eq(grpc_aborted(), 10)
    assert_eq(grpc_out_of_range(), 11)
    assert_eq(grpc_unimplemented(), 12)
    assert_eq(grpc_internal(), 13)
    assert_eq(grpc_unavailable(), 14)
    assert_eq(grpc_data_loss(), 15)
    assert_eq(grpc_unauthenticated(), 16)

    assert_str_eq(status_name(0), "OK")
    assert_str_eq(status_name(1), "CANCELLED")
    assert_str_eq(status_name(2), "UNKNOWN")
    assert_str_eq(status_name(3), "INVALID_ARGUMENT")
    assert_str_eq(status_name(4), "DEADLINE_EXCEEDED")
    assert_str_eq(status_name(5), "NOT_FOUND")
    assert_str_eq(status_name(6), "ALREADY_EXISTS")
    assert_str_eq(status_name(7), "PERMISSION_DENIED")
    assert_str_eq(status_name(8), "RESOURCE_EXHAUSTED")
    assert_str_eq(status_name(9), "FAILED_PRECONDITION")
    assert_str_eq(status_name(10), "ABORTED")
    assert_str_eq(status_name(11), "OUT_OF_RANGE")
    assert_str_eq(status_name(12), "UNIMPLEMENTED")
    assert_str_eq(status_name(13), "INTERNAL")
    assert_str_eq(status_name(14), "UNAVAILABLE")
    assert_str_eq(status_name(15), "DATA_LOSS")
    assert_str_eq(status_name(16), "UNAUTHENTICATED")
    assert_str_eq(status_name(99), "UNKNOWN")
}

fn test_status_from_http_mapping() {
    assert_eq(status_from_http(200), grpc_ok())
    assert_eq(status_from_http(400), grpc_internal())
    assert_eq(status_from_http(401), grpc_unauthenticated())
    assert_eq(status_from_http(403), grpc_permission_denied())
    assert_eq(status_from_http(404), grpc_unimplemented())
    assert_eq(status_from_http(429), grpc_unavailable())
    assert_eq(status_from_http(499), grpc_cancelled())
    assert_eq(status_from_http(502), grpc_unavailable())
    assert_eq(status_from_http(503), grpc_unavailable())
    assert_eq(status_from_http(504), grpc_unavailable())
    assert_eq(status_from_http(418), grpc_unknown())
}

fn test_retryable_statuses() {
    assert(is_retryable_status(grpc_unavailable()))
    assert(is_retryable_status(grpc_resource_exhausted()))
    assert(is_retryable_status(grpc_aborted()))
    assert(!is_retryable_status(grpc_ok()))
    assert(!is_retryable_status(grpc_invalid_argument()))
    assert(!is_retryable_status(grpc_not_found()))
    assert(!is_retryable_status(grpc_permission_denied()))
    assert(!is_retryable_status(grpc_unauthenticated()))
    assert(!is_retryable_status(grpc_internal()))
}

fn test_lpm_frame_encode_decode_uncompressed() {
    let mut payload: vec[i64] = []
    payload.push(10)
    payload.push(20)
    payload.push(30)
    payload.push(40)

    let frame = encode_grpc_frame(false, payload)
    assert_eq(frame.len(), 9)
    assert_eq(frame[0], 0) // uncompressed flag
    assert_eq(frame[1], 0)
    assert_eq(frame[2], 0)
    assert_eq(frame[3], 0)
    assert_eq(frame[4], 4) // big-endian length = 4
    assert_eq(frame[5], 10)
    assert_eq(frame[8], 40)

    let res = decode_grpc_frame(frame, 0, default_max_msg_size())
    assert(res.is_ok())
    match res {
        Ok(decoded) => {
            assert(!decoded.compressed)
            assert_eq(decoded.length, 4)
            assert_eq(decoded.next_offset, 9)
            assert_eq(decoded.payload[0], 10)
            assert_eq(decoded.payload[3], 40)
        },
        Err(_) => assert(false),
    }
}

fn test_lpm_frame_encode_decode_compressed_large_len() {
    let mut payload: vec[i64] = []
    let mut i: i64 = 0
    while i < 300 {
        payload.push(i % 256)
        i = i + 1
    }

    let frame = encode_grpc_frame(true, payload)
    assert_eq(frame.len(), 305)
    assert_eq(frame[0], 1)   // compressed flag
    assert_eq(frame[1], 0)
    assert_eq(frame[2], 0)
    assert_eq(frame[3], 1)   // 300 / 256 = 1
    assert_eq(frame[4], 44)  // 300 % 256 = 44

    let res = decode_grpc_frame(frame, 0, 1024)
    assert(res.is_ok())
    match res {
        Ok(decoded) => {
            assert(decoded.compressed)
            assert_eq(decoded.length, 300)
            assert_eq(decoded.next_offset, 305)
            assert_eq(decoded.payload[299], 43)
        },
        Err(_) => assert(false),
    }
}

fn test_lpm_decode_rejections() {
    // 1. Truncated header (< 5 bytes)
    let mut short_buf: vec[i64] = []
    short_buf.push(0)
    short_buf.push(0)
    short_buf.push(0)
    assert(decode_grpc_frame(short_buf, 0, 1024).is_err())

    // 2. Invalid compression flag (> 1)
    let mut bad_flag: vec[i64] = []
    bad_flag.push(2)
    bad_flag.push(0)
    bad_flag.push(0)
    bad_flag.push(0)
    bad_flag.push(0)
    assert(decode_grpc_frame(bad_flag, 0, 1024).is_err())

    // 3. Exceeds max_msg_size
    let mut payload: vec[i64] = []
    payload.push(1)
    payload.push(2)
    payload.push(3)
    payload.push(4)
    payload.push(5)
    let big_frame = encode_grpc_frame(false, payload)
    assert(decode_grpc_frame(big_frame, 0, 4).is_err())

    // 4. Truncated payload
    let mut truncated: vec[i64] = []
    truncated.push(0)
    truncated.push(0)
    truncated.push(0)
    truncated.push(0)
    truncated.push(10)
    truncated.push(1)
    truncated.push(2)
    assert(decode_grpc_frame(truncated, 0, 1024).is_err())

    // 5. Invalid offset
    assert(decode_grpc_frame(big_frame, -1, 1024).is_err())
}

fn test_lpm_stream_multi_frame() {
    let mut p1: vec[i64] = []
    p1.push(7)
    p1.push(8)

    let mut p2: vec[i64] = []
    p2.push(9)

    let f1 = encode_grpc_frame(false, p1)
    let f2 = encode_grpc_frame(true, p2)

    let mut stream: vec[i64] = []
    let mut i: i64 = 0
    while i < f1.len() {
        stream.push(f1[i])
        i = i + 1
    }
    let mut j: i64 = 0
    while j < f2.len() {
        stream.push(f2[j])
        j = j + 1
    }

    let res = decode_grpc_stream(stream, 64)
    assert(res.is_ok())
    match res {
        Ok(frames) => {
            assert_eq(frames.len(), 2)
            assert(!frames[0].compressed)
            assert_eq(frames[0].length, 2)
            assert_eq(frames[0].payload[0], 7)
            assert(frames[1].compressed)
            assert_eq(frames[1].length, 1)
            assert_eq(frames[1].payload[0], 9)
        },
        Err(_) => assert(false),
    }

    // Empty stream -> 0 frames
    let empty: vec[i64] = []
    let empty_res = decode_grpc_stream(empty, 64)
    assert(empty_res.is_ok())
    match empty_res {
        Ok(frames) => assert_eq(frames.len(), 0),
        Err(_) => assert(false),
    }
}

fn test_timeout_parse_all_six_units() {
    // Hours
    match parse_grpc_timeout("2H") {
        Ok(t) => {
            assert_eq(t.value, 2)
            assert_str_eq(t.unit, "H")
            assert_eq(t.millis, 7200000)
        },
        Err(_) => assert(false),
    }
    // Minutes
    match parse_grpc_timeout("5M") {
        Ok(t) => {
            assert_eq(t.value, 5)
            assert_str_eq(t.unit, "M")
            assert_eq(t.millis, 300000)
        },
        Err(_) => assert(false),
    }
    // Seconds
    match parse_grpc_timeout("30S") {
        Ok(t) => {
            assert_eq(t.value, 30)
            assert_str_eq(t.unit, "S")
            assert_eq(t.millis, 30000)
        },
        Err(_) => assert(false),
    }
    // Milliseconds
    match parse_grpc_timeout("250m") {
        Ok(t) => {
            assert_eq(t.value, 250)
            assert_str_eq(t.unit, "m")
            assert_eq(t.millis, 250)
            assert_eq(t.nanos, 250000000)
        },
        Err(_) => assert(false),
    }
    // Microseconds
    match parse_grpc_timeout("1500u") {
        Ok(t) => {
            assert_eq(t.value, 1500)
            assert_str_eq(t.unit, "u")
            assert_eq(t.nanos, 1500000)
            assert_eq(t.millis, 1)
        },
        Err(_) => assert(false),
    }
    // Nanoseconds
    match parse_grpc_timeout("500n") {
        Ok(t) => {
            assert_eq(t.value, 500)
            assert_str_eq(t.unit, "n")
            assert_eq(t.nanos, 500)
            assert_eq(t.millis, 0)
        },
        Err(_) => assert(false),
    }
}

fn test_timeout_format_and_validation() {
    match format_grpc_timeout(120, "S") {
        Ok(s) => assert_str_eq(s, "120S"),
        Err(_) => assert(false),
    }
    match format_grpc_timeout_ms(500) {
        Ok(s) => assert_str_eq(s, "500m"),
        Err(_) => assert(false),
    }
    assert(parse_grpc_timeout("10X").is_err())
    assert(parse_grpc_timeout("S").is_err())
    assert(parse_grpc_timeout("").is_err())
    assert(parse_grpc_timeout("123456789S").is_err())
    assert(parse_grpc_timeout("12aS").is_err())
}

fn test_metadata_headers_and_binary_detection() {
    assert(is_binary_header("x-trace-bin"))
    assert(is_binary_header("Custom-Key-BIN"))
    assert(!is_binary_header("x-trace-id"))
    assert(!is_binary_header("-bin"))

    let h0 = make_grpc_headers("", "tok-abc-123", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "5S")
    assert_str_eq(h0.content_type, "application/grpc+proto")
    assert_str_eq(h0.te, "trailers")
    assert_str_eq(h0.authorization, "Bearer tok-abc-123")
    assert_str_eq(headers_get(h0, "Content-Type"), "application/grpc+proto")
    assert_str_eq(headers_get(h0, "TE"), "trailers")
    assert_str_eq(headers_get(h0, "grpc-timeout"), "5S")

    match headers_add_metadata(h0, "X-Custom-Bin", "AQID") {
        Ok(h1) => {
            assert_eq(h1.metadata.len(), 1)
            assert(h1.metadata[0].is_binary)
            assert_str_eq(h1.metadata[0].key, "x-custom-bin")
            assert_str_eq(headers_get(h1, "x-custom-bin"), "AQID")
        },
        Err(_) => assert(false),
    }

    assert(headers_add_metadata(h0, "x-bad", "line1\r\nline2").is_err())
    assert(headers_add_metadata(h0, "bad key!", "val").is_err())
}

fn test_trailers_percent_encoding_and_block() {
    let encoded = percent_encode_grpc_message("rate limit exceeded 100%")
    assert_str_eq(encoded, "rate%20limit%20exceeded%20100%25")

    match percent_decode_grpc_message(encoded) {
        Ok(dec) => assert_str_eq(dec, "rate limit exceeded 100%"),
        Err(_) => assert(false),
    }

    let t0 = make_grpc_trailers(grpc_resource_exhausted(), "rate limit 100%")
    match trailers_add_metadata(t0, "retry-after-ms", "250") {
        Ok(t1) => {
            let block = encode_trailers_header_block(t1)
            assert(str_contains(block, "grpc-status: 8"))
            assert(str_contains(block, "grpc-message: rate%20limit%20100%25"))
            assert(str_contains(block, "retry-after-ms: 250"))
        },
        Err(_) => assert(false),
    }

    assert(percent_decode_grpc_message("bad%2").is_err())
    assert(percent_decode_grpc_message("bad%ZZ").is_err())
}

fn test_service_path_parser_and_validation() {
    match parse_service_path("/acme.v1.OrderService/CreateOrder") {
        Ok(sp) => {
            assert_str_eq(sp.package_name, "acme.v1")
            assert_str_eq(sp.service_name, "OrderService")
            assert_str_eq(sp.full_service, "acme.v1.OrderService")
            assert_str_eq(sp.method_name, "CreateOrder")
        },
        Err(_) => assert(false),
    }

    assert(parse_service_path("acme.v1.OrderService/CreateOrder").is_err())
    assert(parse_service_path("/OrderService/CreateOrder").is_err())
    assert(parse_service_path("/acme.v1.OrderService/Create/Extra").is_err())
    assert(parse_service_path("/acme.v1.OrderService/").is_err())
    assert(parse_service_path("/acme..OrderService/Create").is_err())
    assert(parse_service_path("/acme.OrderService/bad\r\n").is_err())
}

fn test_router_register_and_dispatch() {
    let r0 = router_new()
    let r1_res = router_register(r0, "/acme.v1.Greeter/SayHello", "greeter_say_hello", false)
    assert(r1_res.is_ok())
    match r1_res {
        Ok(r1) => {
            let r2_res = router_register(r1, "/acme.v1.Greeter/StreamUpdates", "greeter_stream", true)
            assert(r2_res.is_ok())
            match r2_res {
                Ok(r2) => {
                    // Duplicate registration rejected
                    assert(router_register(r2, "/acme.v1.Greeter/SayHello", "dup", false).is_err())

                    // Dispatch hit
                    match router_dispatch(r2, "/acme.v1.Greeter/SayHello") {
                        Ok(entry) => {
                            assert_str_eq(entry.handler_id, "greeter_say_hello")
                            assert(!entry.allow_streaming)
                        },
                        Err(_) => assert(false),
                    }

                    // Dispatch streaming route hit
                    match router_dispatch(r2, "/acme.v1.Greeter/StreamUpdates") {
                        Ok(entry) => assert(entry.allow_streaming),
                        Err(_) => assert(false),
                    }

                    // Dispatch miss -> UNIMPLEMENTED error
                    assert(router_dispatch(r2, "/acme.v1.Greeter/Missing").is_err())
                },
                Err(_) => assert(false),
            }
        },
        Err(_) => assert(false),
    }
}

fn test_unary_request_response_envelopes() {
    let h = make_grpc_headers("", "secret-jwt", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01", "2S")
    let mut req_payload: vec[i64] = []
    req_payload.push(8)
    req_payload.push(150)
    req_payload.push(1)

    match make_grpc_request("/acme.v1.Greeter/SayHello", 2000, h, req_payload, false) {
        Ok(req) => {
            let frame = encode_request_frame(req)
            assert_eq(frame.len(), 8)
            assert_eq(frame[0], 0)
            assert_eq(frame[4], 3)
        },
        Err(_) => assert(false),
    }

    let mut resp_payload: vec[i64] = []
    resp_payload.push(18)
    resp_payload.push(2)
    resp_payload.push(79)
    resp_payload.push(75)
    let resp = make_grpc_response(grpc_ok(), "ok", resp_payload, false)
    assert_eq(resp.status, 0)
    assert_str_eq(resp.headers.content_type, "application/grpc+proto")
    assert_str_eq(resp.trailers.encoded_message, "ok")
    let resp_frame = encode_response_frame(resp)
    assert_eq(resp_frame.len(), 9)
}
