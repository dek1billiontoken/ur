use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_derive_json_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .isr fixture");
        path
    }

    fn run_isurus(&self, subcmd: &str, file: &Path) -> std::process::Output {
        Command::new(isurus_bin())
            .args([subcmd, file.to_str().expect("utf-8 fixture path")])
            .output()
            .expect("invoke isurus binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn roundtrip_scalars_escapes_nested_and_declaration_order() {
    let case = TempCase::new("roundtrip");
    let src = r#"mod derive_roundtrip
#[derive(Json)]
struct Outer {
    id: i64,
    score: f64,
    active: bool,
    name: str,
    inner: Inner,
}

@derive(Json)
struct Inner {
    tag: str,
    count: i64,
}

pub fn main() uses [IO] {
    let orig: Outer = Outer {
        id: 42,
        score: 3.5,
        active: true,
        name: "a\"b\\c\nd",
        inner: Inner { tag: "nested", count: -7 },
    }
    let encoded: str = Outer_to_json(orig)
    print(encoded)
    match Outer_from_json(encoded) {
        Ok(o) => {
            let reencoded: str = Outer_to_json(o)
            print(reencoded)
            if o.id == 42 && o.active && o.name == "a\"b\\c\nd" && o.inner.tag == "nested" && o.inner.count == -7 {
                print("roundtrip_ok")
            } else {
                print("roundtrip_mismatch")
            }
        }
        Err(e) => {
            print("err:")
            print(e)
        }
    }
}
"#;
    let file = case.write_file("roundtrip.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected_json =
        r#"{"id":42,"score":3.5,"active":true,"name":"a\"b\\c\nd","inner":{"tag":"nested","count":-7}}"#;
    let expected = format!("{expected_json}\n{expected_json}\nroundtrip_ok\n");
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn unknown_extra_json_fields_are_ignored() {
    let case = TempCase::new("extra_fields");
    let src = r#"mod derive_extra
@derive(Json)
struct Item {
    id: i64,
    label: str,
}

pub fn main() uses [IO] {
    let raw: str = "{\"id\":99,\"unknown\":123,\"extra_obj\":{\"a\":[1,2]},\"label\":\"ok\"}"
    match Item_from_json(raw) {
        Ok(it) => {
            print(Item_to_json(it))
        }
        Err(e) => {
            print("err:")
            print(e)
        }
    }
}
"#;
    let file = case.write_file("extra_fields.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(stdout_norm(&out), "{\"id\":99,\"label\":\"ok\"}\n");
}

#[test]
fn missing_required_field_returns_err() {
    let case = TempCase::new("missing_field");
    let src = r#"mod derive_missing
#[derive(Json)]
struct Item {
    id: i64,
    label: str,
}

pub fn main() uses [IO] {
    match Item_from_json("{\"id\":99}") {
        Ok(_) => { print("unexpected_ok") }
        Err(e) => { print("err:") print(e) }
    }
}
"#;
    let file = case.write_file("missing_field.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(stdout_norm(&out), "err:\nmissing field: label\n");
}

#[test]
fn wrong_json_field_type_returns_err() {
    let case = TempCase::new("wrong_type");
    let src = r#"mod derive_wrong_type
#[derive(Json)]
struct Rec {
    n: i64,
    f: f64,
    b: bool,
    s: str,
}

pub fn main() uses [IO] {
    match Rec_from_json("{\"n\":\"nope\",\"f\":1.5,\"b\":true,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_n") }
        Err(e) => { print("n_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":\"nope\",\"b\":true,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_f") }
        Err(e) => { print("f_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":1.5,\"b\":1,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_b") }
        Err(e) => { print("b_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":1.5,\"b\":true,\"s\":42}") {
        Ok(_) => { print("unexpected_ok_s") }
        Err(e) => { print("s_err:") print(e) }
    }
}
"#;
    let file = case.write_file("wrong_type.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(
        stdout_norm(&out),
        concat!(
            "n_err:\ninvalid type for field: n\n",
            "f_err:\ninvalid type for field: f\n",
            "b_err:\ninvalid type for field: b\n",
            "s_err:\ninvalid type for field: s\n",
        )
    );
}

#[test]
fn malformed_json_and_oversized_depth_return_err() {
    let case = TempCase::new("malformed_and_depth");
    // ISURUS_MAX_JSON_DEPTH is 64 in runtime/isurus_rt.h; nesting 70 levels exceeds it.
    let deep = format!("{}{}{}", "{\"a\":".repeat(70), "1", "}".repeat(70)).replace('"', "\\\"");
    let src = format!(
        r#"mod derive_bad_json
#[derive(Json)]
struct Pair {{
    x: i64,
}}

pub fn main() uses [IO] {{
    match Pair_from_json("{{not valid") {{
        Ok(_) => {{ print("unexpected_ok_syntax") }}
        Err(e) => {{ print("syntax_err:") print(e) }}
    }}
    match Pair_from_json("[1,2,3]") {{
        Ok(_) => {{ print("unexpected_ok_array") }}
        Err(e) => {{ print("array_err:") print(e) }}
    }}
    match Pair_from_json("{deep}") {{
        Ok(_) => {{ print("unexpected_ok_depth") }}
        Err(e) => {{ print("depth_err:") print(e) }}
    }}
}}
"#
    );
    let file = case.write_file("malformed_and_depth.isr", &src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(
        stdout_norm(&out),
        concat!(
            "syntax_err:\ninvalid json\n",
            "array_err:\nexpected json object\n",
            "depth_err:\ninvalid json\n",
        )
    );
}

#[test]
fn checker_rejects_unknown_derive_name() {
    let case = TempCase::new("check_unknown");
    let file = case.write_file(
        "check_unknown.isr",
        "mod derive_unknown\n#[derive(Bogus)]\nstruct A { x: i64 }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for unknown derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E201_UNKNOWN_SYMBOL"), "stderr:\n{stderr}");
    assert!(stderr.contains("unknown derive 'Bogus' on struct 'A'"), "stderr:\n{stderr}");
    assert!(stderr.contains("supported derives: Json"), "stderr:\n{stderr}");
}

#[test]
fn checker_rejects_linear_struct_derive() {
    let case = TempCase::new("check_linear");
    let file = case.write_file(
        "check_linear.isr",
        "mod derive_linear\n#[derive(Json)]\nlinear struct L { x: i64 }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for linear struct derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] is not supported on linear struct 'L'"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn checker_rejects_generic_struct_derive() {
    let case = TempCase::new("check_generic");
    let file = case.write_file(
        "check_generic.isr",
        "mod derive_generic\n#[derive(Json)]\nstruct Box[T] { val: T }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for generic struct derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] is not supported on generic struct 'Box'"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn checker_rejects_secret_field_derive() {
    let case = TempCase::new("check_secret");
    let file = case.write_file(
        "check_secret.isr",
        "mod derive_secret\n#[derive(Json)]\nstruct S { key: secret[i64] }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for secret[T] field derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] field 'S.key' has forbidden type 'secret[i64]' (secret[T] cannot be auto-serialized)"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn roundtrip_vec_opt_and_nested_collections() {
    let case = TempCase::new("collections");
    let src = r#"mod derive_collections
#[derive(Json)]
struct Inner {
    tag: str,
    n: i64,
}

#[derive(Json)]
struct Payload {
    ids: vec[i64],
    names: vec[str],
    maybe: opt[str],
    missing: opt[i64],
    inner: opt[Inner],
    inners: vec[Inner],
    nested: vec[vec[i64]],
    opts: vec[opt[str]],
}

pub fn main() uses [IO] {
    let ids: vec[i64] = [1, 2, 3]
    let names: vec[str] = ["a", "b"]
    let inners: vec[Inner] = [Inner { tag: "x", n: 1 }, Inner { tag: "y", n: 2 }]
    let n1: vec[i64] = [4, 5]
    let nested: vec[vec[i64]] = [n1]
    let o1: opt[str] = Some("p")
    let o2: opt[str] = None
    let opts: vec[opt[str]] = [o1, o2]
    let orig = Payload {
        ids: ids, names: names, maybe: Some("hi"), missing: None,
        inner: Some(Inner { tag: "solo", n: -9 }),
        inners: inners, nested: nested, opts: opts,
    }
    let encoded = Payload_to_json(orig)
    print(encoded)
    match Payload_from_json(encoded) {
        Ok(v) => {
            let re = Payload_to_json(v)
            print(re)
            if str_eq(re, encoded) { print("roundtrip_ok") } else { print("roundtrip_mismatch") }
        }
        Err(e) => { print("err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[],\"names\":[],\"maybe\":null,\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(v) => {
            let mut nulls_ok = true
            match v.maybe { None => {} Some(_) => { nulls_ok = false } }
            match v.missing { None => {} Some(_) => { nulls_ok = false } }
            match v.inner { None => {} Some(_) => { nulls_ok = false } }
            if nulls_ok { print("nulls_ok") } else { print("nulls_bad") }
        }
        Err(e) => { print("null_err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[1,\"x\"],\"names\":[],\"maybe\":null,\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(_) => print("unexpected_ok"),
        Err(e) => { print("vec_err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[],\"names\":[],\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(_) => print("unexpected_ok_missing"),
        Err(e) => { print("missing_err:") print(e) }
    }
}
"#;
    let file = case.write_file("collections.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let encoded = r#"{"ids":[1,2,3],"names":["a","b"],"maybe":"hi","missing":null,"inner":{"tag":"solo","n":-9},"inners":[{"tag":"x","n":1},{"tag":"y","n":2}],"nested":[[4,5]],"opts":["p",null]}"#;
    let expected = format!(
        "{encoded}\n{encoded}\nroundtrip_ok\nnulls_ok\nvec_err:\ninvalid type for field: ids\nmissing_err:\nmissing field: maybe\n"
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn checker_rejects_map_field_derive() {
    let case = TempCase::new("check_map");
    let file = case.write_file(
        "check_map.isr",
        "mod derive_map\n#[derive(Json)]\nstruct V { items: map[i64, i64] }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for map[K, V] field derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] field 'V.items' has unsupported type 'map[i64, i64]' (supported: i64, u8, u32, u64, f32, f64, bool, str, opt[T], vec[T], map[str, V], and nested #[derive(Json)] structs/enums)"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn roundtrip_enum_unit_and_payload_and_nested_in_struct() {
    let case = TempCase::new("enum_roundtrip");
    let src = r#"mod derive_enum_roundtrip
#[derive(Json)]
struct Point {
    x: i64,
    y: i64,
}

#[derive(Json)]
enum Event {
    Ping,
    Text(str),
    Move(Point),
    Tags(vec[str]),
}

#[derive(Json)]
struct Envelope {
    id: i64,
    ev: Event,
    extra: opt[Event],
    history: vec[Event],
}

pub fn main() uses [IO] {
    let e1 = Event.Ping
    let e2 = Event.Text("hello")
    let e3 = Event.Move(Point { x: 10, y: -20 })
    let tags: vec[str] = ["a", "b"]
    let e4 = Event.Tags(tags)

    print(Event_to_json(e1))
    print(Event_to_json(e2))
    print(Event_to_json(e3))
    print(Event_to_json(e4))

    match Event_from_json("\"Ping\"") {
        Ok(v) => {
            match v {
                Event.Ping => print("ping_ok"),
                _ => print("ping_bad"),
            }
        }
        Err(e) => { print("ping_err:") print(e) }
    }

    match Event_from_json("{\"Move\":{\"x\":3,\"y\":4}}") {
        Ok(v) => print(Event_to_json(v)),
        Err(e) => { print("move_err:") print(e) }
    }

    let hist: vec[Event] = [Event.Ping, Event.Text("hi")]
    let env = Envelope {
        id: 7,
        ev: Event.Move(Point { x: 1, y: 2 }),
        extra: Some(Event.Text("opt")),
        history: hist,
    }
    let enc = Envelope_to_json(env)
    print(enc)
    match Envelope_from_json(enc) {
        Ok(dec) => {
            let re = Envelope_to_json(dec)
            if str_eq(re, enc) { print("env_ok") } else { print("env_bad") }
        }
        Err(e) => { print("env_err:") print(e) }
    }
}
"#;
    let file = case.write_file("enum_roundtrip.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "\"Ping\"\n",
        "{\"Text\":\"hello\"}\n",
        "{\"Move\":{\"x\":10,\"y\":-20}}\n",
        "{\"Tags\":[\"a\",\"b\"]}\n",
        "ping_ok\n",
        "{\"Move\":{\"x\":3,\"y\":4}}\n",
        "{\"id\":7,\"ev\":{\"Move\":{\"x\":1,\"y\":2}},\"extra\":{\"Text\":\"opt\"},\"history\":[\"Ping\",{\"Text\":\"hi\"}]}\n",
        "env_ok\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn enum_strict_validation_errors() {
    let case = TempCase::new("enum_errors");
    let src = r#"mod derive_enum_errors
#[derive(Json)]
enum Msg {
    Idle,
    Data(vec[str]),
}

pub fn main() uses [IO] {
    match Msg_from_json("\"Unknown\"") {
        Ok(_) => print("unexpected_unknown_unit"),
        Err(e) => { print("unknown_unit:") print(e) }
    }
    match Msg_from_json("{\"Unknown\":1}") {
        Ok(_) => print("unexpected_unknown_obj"),
        Err(e) => { print("unknown_obj:") print(e) }
    }
    match Msg_from_json("{\"Idle\":1}") {
        Ok(_) => print("unexpected_unit_as_obj"),
        Err(e) => { print("unit_as_obj:") print(e) }
    }
    match Msg_from_json("\"Data\"") {
        Ok(_) => print("unexpected_payload_as_str"),
        Err(e) => { print("payload_as_str:") print(e) }
    }
    match Msg_from_json("{\"Data\":[\"ok\"],\"Extra\":2}") {
        Ok(_) => print("unexpected_multi_key"),
        Err(e) => { print("multi_key:") print(e) }
    }
    match Msg_from_json("{}") {
        Ok(_) => print("unexpected_empty_obj"),
        Err(e) => { print("empty_obj:") print(e) }
    }
    match Msg_from_json("123") {
        Ok(_) => print("unexpected_num"),
        Err(e) => { print("num:") print(e) }
    }
    match Msg_from_json("{\"Data\":[\"ok\",123]}") {
        Ok(_) => print("unexpected_bad_payload"),
        Err(e) => { print("bad_payload:") print(e) }
    }
}
"#;
    let file = case.write_file("enum_errors.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "unknown_unit:\nunknown enum variant\n",
        "unknown_obj:\nunknown enum variant\n",
        "unit_as_obj:\nunknown enum variant\n",
        "payload_as_str:\nunknown enum variant\n",
        "multi_key:\nexpected single-key object for enum\n",
        "empty_obj:\nexpected enum variant object\n",
        "num:\nexpected enum json string or object\n",
        "bad_payload:\ninvalid type for field: Data\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn roundtrip_and_bounds_unsigned_ints_and_f32() {
    let case = TempCase::new("unsigned_f32");
    let src = r#"mod derive_unsigned_f32
#[derive(Json)]
struct Nums {
    a: u8,
    b: u32,
    c: u64,
    d: f32,
}

pub fn main() uses [IO] {
    let a: u8 = 255
    let b: u32 = 4294967295
    let c: u64 = 18446744073709551615
    let d: f32 = 1.5
    let n = Nums {
        a: a,
        b: b,
        c: c,
        d: d,
    }
    let enc = Nums_to_json(n)
    print(enc)
    match Nums_from_json(enc) {
        Ok(dec) => {
            let re = Nums_to_json(dec)
            if str_eq(re, enc) { print("roundtrip_ok") } else { print("roundtrip_bad") }
        }
        Err(e) => { print("err:") print(e) }
    }
    // Bounds & format checks
    match Nums_from_json("{\"a\":256,\"b\":0,\"c\":0,\"d\":0.0}") {
        Ok(_) => print("u8_over_ok"),
        Err(e) => { print("u8_over:") print(e) }
    }
    match Nums_from_json("{\"a\":-1,\"b\":0,\"c\":0,\"d\":0.0}") {
        Ok(_) => print("u8_neg_ok"),
        Err(e) => { print("u8_neg:") print(e) }
    }
    match Nums_from_json("{\"a\":0,\"b\":4294967296,\"c\":0,\"d\":0.0}") {
        Ok(_) => print("u32_over_ok"),
        Err(e) => { print("u32_over:") print(e) }
    }
    match Nums_from_json("{\"a\":0,\"b\":0,\"c\":18446744073709551616,\"d\":0.0}") {
        Ok(_) => print("u64_over_ok"),
        Err(e) => { print("u64_over:") print(e) }
    }
    match Nums_from_json("{\"a\":0,\"b\":0,\"c\":01,\"d\":0.0}") {
        Ok(_) => print("u64_lz_ok"),
        Err(e) => { print("u64_lz:") print(e) }
    }
    match Nums_from_json("{\"a\":0,\"b\":0,\"c\":1.5,\"d\":0.0}") {
        Ok(_) => print("u64_frac_ok"),
        Err(e) => { print("u64_frac:") print(e) }
    }
    match Nums_from_json("{\"a\":0,\"b\":0,\"c\":0,\"d\":\"bad\"}") {
        Ok(_) => print("f32_str_ok"),
        Err(e) => { print("f32_str:") print(e) }
    }
}
"#;
    let file = case.write_file("unsigned_f32.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "{\"a\":255,\"b\":4294967295,\"c\":18446744073709551615,\"d\":1.5}\n",
        "roundtrip_ok\n",
        "u8_over:\ninvalid type for field: a\n",
        "u8_neg:\ninvalid type for field: a\n",
        "u32_over:\ninvalid type for field: b\n",
        "u64_over:\ninvalid type for field: c\n",
        "u64_lz:\ninvalid json\n",
        "u64_frac:\ninvalid type for field: c\n",
        "f32_str:\ninvalid type for field: d\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn roundtrip_map_str_primitives_and_structs() {
    let case = TempCase::new("map_str");
    let src = r#"mod derive_map_str
#[derive(Json)]
struct Entry {
    count: i64,
    label: str,
}

#[derive(Json)]
struct Store {
    counts: map[str, i64],
    entries: map[str, Entry],
}

pub fn main() uses [IO] {
    let mut counts: map[str, i64] = map[str, i64]()
    counts.set("alpha", 1)
    counts.set("beta", -2)
    let mut entries: map[str, Entry] = map[str, Entry]()
    entries.set("first", Entry { count: 10, label: "x\"y" })
    let s = Store { counts: counts, entries: entries }
    let enc = Store_to_json(s)
    print(enc)
    match Store_from_json(enc) {
        Ok(dec) => {
            let re = Store_to_json(dec)
            if str_eq(re, enc) { print("map_ok") } else { print("map_bad") }
        }
        Err(e) => { print("map_err:") print(e) }
    }
    match Store_from_json("{\"counts\":{},\"entries\":{}}") {
        Ok(dec) => {
            if dec.counts.len() == 0 && dec.entries.len() == 0 { print("empty_ok") } else { print("empty_bad") }
        }
        Err(e) => { print("empty_err:") print(e) }
    }
    match Store_from_json("{\"counts\":{\"a\":\"nope\"},\"entries\":{}}") {
        Ok(_) => print("bad_val_ok"),
        Err(e) => { print("bad_val:") print(e) }
    }
}
"#;
    let file = case.write_file("map_str.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "{\"counts\":{\"alpha\":1,\"beta\":-2},\"entries\":{\"first\":{\"count\":10,\"label\":\"x\\\"y\"}}}\n",
        "map_ok\n",
        "empty_ok\n",
        "bad_val:\ninvalid type for field: counts\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn checker_rejects_generic_and_secret_enum_derive() {
    let case = TempCase::new("check_enum_reject");
    let generic_file = case.write_file(
        "check_generic_enum.isr",
        "mod derive_gen_enum\n#[derive(Json)]\nenum Boxed[T] { Empty, Full(T) }\n",
    );
    let out_gen = case.run_isurus("check", &generic_file);
    assert!(!out_gen.status.success());
    let stderr_gen = stderr_norm(&out_gen);
    assert!(stderr_gen.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr_gen}");
    assert!(
        stderr_gen.contains("#[derive(Json)] is not supported on generic enum 'Boxed'"),
        "stderr:\n{stderr_gen}"
    );

    let secret_file = case.write_file(
        "check_secret_enum.isr",
        "mod derive_sec_enum\n#[derive(Json)]\nenum Tok { None, Key(secret[i64]) }\n",
    );
    let out_sec = case.run_isurus("check", &secret_file);
    assert!(!out_sec.status.success());
    let stderr_sec = stderr_norm(&out_sec);
    assert!(stderr_sec.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr_sec}");
    assert!(
        stderr_sec.contains("#[derive(Json)] variant 'Tok.Key' has forbidden type 'secret[i64]' (secret[T] cannot be auto-serialized)"),
        "stderr:\n{stderr_sec}"
    );
}


/// `str` cannot hold U+0000, so `"a\u0000b"` used to decode as `"a"` and could
/// pass a check meant for the whole value. Keys had the same problem.
#[test]
fn escaped_nul_and_invalid_utf8_are_rejected() {
    let case = TempCase::new("nul_utf8");
    let src = r#"mod nul_utf8
#[derive(Json)]
struct Item {
    name: str,
}

fn show(raw: str) uses [IO] {
    match Item_from_json(raw) {
        Ok(i) => print(str_concat("ok ", i.name)),
        Err(e) => print(e),
    }
    match json_get_str(raw, "name") {
        Some(s) => print(str_concat("get ", s)),
        None => print("none"),
    }
}

pub fn main() uses [IO] {
    show("{\"name\":\"a\\u0000b\"}")
    show("{\"name\\u0000x\":\"evil\"}")
    show("{\"name\":\"lit \\\\u0000\"}")
    show("{\"name\":\"é😀\"}")
    show(env_get("BAD_JSON").unwrap_or("unset"))
}
"#
    .replace("uses [IO] {\n    show(", "uses [IO, Env] {\n    show(");
    let file = case.write_file("nul_utf8.isr", &src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert!(
        stdout_norm(&out).starts_with(
            "invalid type for field: name\nnone\nmissing field: name\nnone\nok lit \\u0000\nget lit \\u0000\nok é😀\nget é😀\n"
        ),
        "{}",
        stdout_norm(&out)
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bad: [&[u8]; 6] = [b"\xff", b"\xc0\xaf", b"\xe0\x80\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"];
        for bytes in bad {
            let raw = [b"{\"name\":\"".as_slice(), bytes, b"\"}"].concat();
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_isurus"))
                .arg("run")
                .arg(&file)
                .env("BAD_JSON", std::ffi::OsStr::from_bytes(&raw))
                .output()
                .unwrap();
            assert!(stdout_norm(&out).ends_with("invalid json\nnone\n"), "{bytes:x?}: {}", stdout_norm(&out));
        }
    }
}
