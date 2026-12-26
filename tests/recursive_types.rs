//! Structs and enums that refer to themselves through `vec[...]` and `map[K, ...]`.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const TREES: (&str, &str) = (
    include_str!("fixtures/recursive_trees.isr"),
    include_str!("fixtures/recursive_trees.expected"),
);

const SHAPES: (&str, &str) = (
    include_str!("fixtures/recursive_shapes.isr"),
    include_str!("fixtures/recursive_shapes.expected"),
);

const MODULES: &str = include_str!("fixtures/recursive_modules.isr");
const MODULES_LIB: &str = include_str!("fixtures/recursive_modules_lib.isr");
const MODULES_OUT: &str = include_str!("fixtures/recursive_modules.expected");

fn module_files() -> [(&'static str, &'static str); 2] {
    [("main.isr", MODULES), ("recursive_modules_lib.isr", MODULES_LIB)]
}

/// Chains deep enough to overflow any stack if dropping them recursed: a
/// 1,000,000-level `vec` chain, then chains through enums, maps, `opt` and `res`,
/// and the same again with three threads dropping at once.
const DEEP: &str = r#"mod main

struct Node { val: i64, kids: vec[Node] }
enum Json { Null, Arr(vec[Json]), Obj(map[str, Json]) }
struct Mix { bs: map[str, Mix], n: opt[vec[Mix]], r: res[vec[Mix], str], s: str }

fn chain(n: i64) -> i64 {
    let mut t = Node { val: 0, kids: [] }
    for i in 0..n {
        t = Node { val: i, kids: [t] }
    }
    return t.val
}

fn jchain(n: i64) -> i64 {
    let mut t = Json.Null
    for i in 0..n {
        if i % 2 == 0 {
            t = Json.Arr([t])
        } else {
            let mut m = map[str, Json]()
            m.set("k", t)
            t = Json.Obj(m)
        }
    }
    return n
}

fn mchain(n: i64) -> i64 {
    let mut t = Mix { bs: map[str, Mix](), n: None, r: Err("x"), s: "leaf" }
    for i in 0..n {
        let k = i % 3
        if k == 0 {
            let mut m = map[str, Mix]()
            m.set("k", t)
            t = Mix { bs: m, n: None, r: Err("x"), s: str_concat("a", "b") }
        } else {
            if k == 1 {
                t = Mix { bs: map[str, Mix](), n: Some([t]), r: Err("x"), s: "" }
            } else {
                t = Mix { bs: map[str, Mix](), n: None, r: Ok([t]), s: "" }
            }
        }
    }
    return n
}

fn main() -> unit uses [IO] {
    print_i64(chain(1000000))
    print_i64(jchain(200000))
    print_i64(mchain(200000))
    scope {
        let a = spawn chain(100000)
        let b = spawn jchain(100000)
        let c = spawn mchain(100000)
        print_i64(await a)
        print_i64(await b)
        print_i64(await c)
    }
}
"#;
const DEEP_OUT: &str = "999999\n200000\n200000\n99999\n100000\n100000\n";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_recursive_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes `files` into a fresh directory and runs `isurus <args> main.isr` there.
fn isurus_files(name: &str, args: &[&str], files: &[(&str, &str)]) -> Output {
    let dir = temp_dir(name);
    for (file, src) in files {
        fs::write(dir.join(file), src).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_isurus"))
        .args(args)
        .arg(dir.join("main.isr"))
        .current_dir(&dir)
        .output()
        .expect("run isurus");
    let _ = fs::remove_dir_all(&dir);
    out
}

fn isurus(name: &str, args: &[&str], src: &str) -> Output {
    isurus_files(name, args, &[("main.isr", src)])
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn text(out: &Output) -> String {
    format!("{}{}", stdout(out), String::from_utf8_lossy(&out.stderr))
}

fn assert_runs(name: &str, files: &[(&str, &str)], expected: &str) {
    let out = isurus_files(name, &["run"], files);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(stdout(&out), expected.replace("\r\n", "\n"));
}

/// Compiles the generated C with `cc` and `flags`. `None` if `cc` cannot build
/// even an empty program that way, so the test has nothing to check with.
#[cfg(unix)]
fn compile_c(name: &str, cc: &str, flags: &[&str], files: &[(&str, &str)]) -> Option<PathBuf> {
    let dir = temp_dir(&format!("{name}_cc"));
    let build = |source: &str, bin: &str| {
        Command::new(cc)
            .args(["-std=c99", "-pthread"])
            .args(flags)
            .arg(dir.join(source))
            .arg("-o")
            .arg(dir.join(bin))
            .arg("-lm")
            .output()
    };
    fs::write(dir.join("probe.c"), "int main(void) { return 0; }\n").unwrap();
    if !build("probe.c", "probe").is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: {cc} {flags:?} is not available");
        let _ = fs::remove_dir_all(&dir);
        return None;
    }
    let out = isurus_files(&format!("{name}_emit"), &["emit-c"], files);
    assert!(out.status.success(), "{}", text(&out));
    fs::write(dir.join("main.c"), &out.stdout).unwrap();
    let out = build("main.c", "main").unwrap();
    assert!(out.status.success(), "{name} with {cc}:\n{}", text(&out));
    Some(dir.join("main"))
}

/// Builds the generated C with AddressSanitizer, UBSan and the leak checker.
#[cfg(target_os = "linux")]
fn assert_sanitized(name: &str, files: &[(&str, &str)], expected: &str) {
    let flags = ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"];
    let Some(bin) = compile_c(&format!("{name}_asan"), "gcc", &flags, files) else {
        return;
    };
    let run = Command::new(&bin)
        .env("ASAN_OPTIONS", "detect_leaks=1")
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(bin.parent().unwrap());
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(stdout(&run), expected.replace("\r\n", "\n"));
}

fn assert_rejected(name: &str, src: &str, code: &str, needle: &str) {
    let out = isurus(name, &["check"], src);
    let msg = text(&out);
    assert!(!out.status.success(), "{name} should be rejected:\n{msg}");
    assert!(msg.contains(code), "{name} should report {code}:\n{msg}");
    assert!(msg.contains(needle), "{name} should say `{needle}`:\n{msg}");
}

#[test]
fn trees_run() {
    assert_runs("trees", &[("main.isr", TREES.0)], TREES.1);
}

#[test]
fn enums_maps_generics_and_closures_run() {
    assert_runs("shapes", &[("main.isr", SHAPES.0)], SHAPES.1);
}

#[test]
fn recursive_types_cross_modules() {
    assert_runs("modules", &module_files(), MODULES_OUT);
}

#[cfg(target_os = "linux")]
#[test]
fn recursive_types_are_clean_under_sanitizers() {
    assert_sanitized("trees", &[("main.isr", TREES.0)], TREES.1);
    assert_sanitized("shapes", &[("main.isr", SHAPES.0)], SHAPES.1);
    assert_sanitized("modules", &module_files(), MODULES_OUT);
}

#[cfg(unix)]
#[test]
fn generated_c_is_strict() {
    let flags = ["-Wall", "-Wextra", "-Werror"];
    for cc in ["gcc", "clang"] {
        for (name, src) in [("trees", TREES.0), ("shapes", SHAPES.0), ("deep", DEEP)] {
            if let Some(bin) = compile_c(&format!("{name}_{cc}"), cc, &flags, &[("main.isr", src)]) {
                let _ = fs::remove_dir_all(bin.parent().unwrap());
            }
        }
    }
}

#[test]
fn deep_values_drop_without_recursion() {
    assert_runs("deep", &[("main.isr", DEEP)], DEEP_OUT);
}

/// The default Windows stack is 1 MB.
#[cfg(unix)]
#[test]
fn deep_values_drop_on_a_small_stack() {
    let Some(bin) = compile_c("deep_small", "cc", &["-O2"], &[("main.isr", DEEP)]) else {
        return;
    };
    let run = Command::new("sh")
        .args(["-c", "ulimit -s 1024 && exec \"$0\""])
        .arg(&bin)
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(bin.parent().unwrap());
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(stdout(&run), DEEP_OUT);
}

/// `==`, `debug` and `to_json` recurse, so they stop at a fixed depth.
#[test]
fn derived_routines_stop_at_a_depth_limit() {
    let program = |levels: u32, call: &str| {
        format!(
            "mod main\n\n#[derive(Eq, Debug, Json)]\nstruct N {{ kids: vec[N] }}\n\n\
             fn chain(n: i64) -> N {{\n    let mut t = N {{ kids: [] }}\n    \
             for i in 0..n {{\n        t = N {{ kids: [t] }}\n    }}\n    return t\n}}\n\n\
             fn main() -> unit uses [IO] {{\n    let v = chain({levels})\n    {call}\n}}\n"
        )
    };
    let eq = "print_bool(N_eq(v, v))";
    let debug = "print_i64(str_len(N_debug(v)))";
    // Each level is an object around an array, and JSON is limited to 64 of those.
    let json = "match N_from_json(N_to_json(v)) { Ok(b) => { print_bool(N_eq(b, v)) } Err(e) => { print(e) } }";
    for (name, levels, call, fits) in [
        ("eq_ok", 999, eq, true),
        ("eq_deep", 1000, eq, false),
        ("eq_very_deep", 200000, eq, false),
        ("debug_ok", 999, debug, true),
        ("debug_deep", 200000, debug, false),
        ("json_ok", 31, json, true),
        ("json_deep", 32, json, false),
        ("json_very_deep", 200000, json, false),
    ] {
        let out = isurus(name, &["run"], &program(levels, call));
        if fits {
            assert!(out.status.success(), "{name}:\n{}", text(&out));
        } else {
            assert_eq!(out.status.code(), Some(108), "{name}:\n{}", text(&out));
            assert!(text(&out).contains("ISURUS DEPTH FAILURE"), "{name}:\n{}", text(&out));
        }
    }
}

#[test]
fn types_without_a_finite_size_are_rejected() {
    for (name, decls) in [
        ("field", "struct N { next: N }"),
        ("opt", "struct N { val: i64, next: opt[N] }"),
        ("res", "struct N { next: res[N, str] }"),
        ("payload", "enum N { Nil, Cons(N) }"),
        ("mutual", "struct A { b: opt[B] }\nstruct B { a: opt[A] }"),
        // One cycle is fine, the other is not.
        ("mixed", "struct A { b: vec[B] }\nstruct B { a: A, next: opt[B] }"),
    ] {
        let src = format!("mod m\n\n{decls}\n\nfn main() {{}}\n");
        assert_rejected(name, &src, "E228_CYCLIC_TYPE", "no finite size");
        assert_rejected(name, &src, "E228_CYCLIC_TYPE", "put the reference in a vec");
    }
    let generic = "mod m\n\nstruct L[T] { v: T, next: opt[L[T]] }\n\n\
                   fn main() {\n    let x: L[i64] = L { v: 1, next: None }\n}\n";
    assert_rejected("generic", generic, "E228_CYCLIC_TYPE", "no finite size");
}

#[test]
fn cycles_through_shared_handles_are_rejected() {
    for (name, decls, through) in [
        ("chan", "struct N { c: chan[vec[N]] }", "chan"),
        ("task", "struct N { kids: vec[N], t: opt[Task[N]] }", "Task"),
        ("function", "struct N { kids: vec[N], f: fn(N) -> i64 }", "a function type"),
        ("closures", "struct N { f: vec[fn() -> N] }", "a function type"),
        ("key", "struct N { m: map[N, i64] }", "a map key"),
    ] {
        let src = format!("mod m\n\n{decls}\n\nfn main() {{}}\n");
        assert_rejected(name, &src, "E228_CYCLIC_TYPE", &format!("passes through {through}"));
    }
}

/// Writing into a recursive value needs a variable that owns it; otherwise the
/// write would reach a value someone else holds.
#[test]
fn writes_through_borrowed_values_are_rejected() {
    let types = "struct N { kids: vec[N], m: map[str, N] }";
    for (name, rest) in [
        ("param_push", "fn f(n: N) { n.kids.push(n) }"),
        ("param_pop", "fn f(n: N) { let a = n.kids.pop() }"),
        ("param_set", "fn f(n: N) { n.m.set(\"a\", n) }"),
        ("param_remove", "fn f(n: N) { let a = n.m.remove(\"a\") }"),
        ("param_index", "fn f(v: vec[N]) { v[0].kids.push(v[0]) }"),
        ("let", "fn f(a: N) {\n    let n = a\n    n.kids.push(a)\n}"),
        ("loop", "fn f(a: N) {\n    let mut n = a\n    for k in n.kids { k.kids.push(a) }\n}"),
        (
            "match",
            "fn f(a: N) {\n    let mut n = a\n    match n.kids.get(0) { Some(k) => { k.kids.push(a) } None => {} }\n}",
        ),
    ] {
        let src = format!("mod m\n\n{types}\n\n{rest}\n\nfn main() {{}}\n");
        assert_rejected(name, &src, "E203_IMMUTABLE_ASSIGN", "immutable variable");
    }
}

#[test]
fn recursive_types_keep_their_other_checks() {
    let send = "mod m\n\nstruct N { kids: vec[N] }\n\nfn w(n: N) {}\n\n\
                fn main() {\n    let n = N { kids: [] }\n    scope {\n        spawn w(n)\n    }\n}\n";
    assert_rejected("send", send, "E215_NON_SEND_SPAWN_ARG", "non-Send");
    let secret = "mod m\n\nstruct N { s: secret[str], kids: vec[N] }\n\n\
                  fn f(n: N) uses [IO] { print(n.s) }\n\nfn main() {}\n";
    assert_rejected("secret", secret, "E216_SECRET_LEAK", "secret");
    let no_heap = "mod m\n\nstruct N { kids: vec[N] }\n\n#[no_heap]\nfn f(n: N) -> i64 {\n    \
                   let m = n\n    return 0\n}\n\nfn main() {}\n";
    assert_rejected("no_heap", no_heap, "E262_NO_HEAP_VIOLATION", "heap");
}

#[test]
fn backends_without_support_say_so() {
    let src = "mod main\n\nstruct N { val: i64, kids: vec[N] }\n\n\
               fn size(n: N) -> i64\n    uses []\n    post (r) => r > 5\n{\n    return n.val\n}\n\n\
               fn main() -> unit uses [IO] {\n    print_i64(size(N { val: 1, kids: [] }))\n}\n";
    for (name, args) in [
        ("wasm", &["build", "--target", "wasm32-wasi"][..]),
        ("wgsl", &["build", "--target", "wgsl"][..]),
        ("cranelift", &["run", "--backend", "cranelift"][..]),
    ] {
        let out = isurus(name, args, src);
        assert!(!out.status.success(), "{name}:\n{}", text(&out));
        assert!(text(&out).contains("recursive type 'N'"), "{name}:\n{}", text(&out));
    }
    let out = isurus("prove", &["prove"], src);
    assert!(text(&out).contains("[UNSUPPORTED] size"), "{}", text(&out));
}
