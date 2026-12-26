//! Structs and enums that refer to themselves: through `vec[...]` and
//! `map[K, ...]`, or through `opt`, `res` and enum payloads, which are boxed.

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

const BOXED_TREES: (&str, &str) = (
    include_str!("fixtures/boxed_trees.isr"),
    include_str!("fixtures/boxed_trees.expected"),
);
const BOXED_SHAPES: (&str, &str) = (
    include_str!("fixtures/boxed_shapes.isr"),
    include_str!("fixtures/boxed_shapes.expected"),
);
const BOXED_SHARING: (&str, &str) = (
    include_str!("fixtures/boxed_sharing.isr"),
    include_str!("fixtures/boxed_sharing.expected"),
);
const BOXED_MODULES: &str = include_str!("fixtures/boxed_modules.isr");
const BOXED_MODULES_LIB: &str = include_str!("fixtures/boxed_modules_lib.isr");
const BOXED_MODULES_OUT: &str = include_str!("fixtures/boxed_modules.expected");

fn boxed_module_files() -> [(&'static str, &'static str); 2] {
    [
        ("main.isr", BOXED_MODULES),
        ("boxed_modules_lib.isr", BOXED_MODULES_LIB),
    ]
}

/// Long chains through boxes: a list, a left-leaning tree, enum, `res` and
/// mixed `vec`/`map`/`opt` chains, then a tree that two threads share.
const DEEP_BOXED: &str = r#"mod main

struct List { v: i64, next: opt[List] }
struct Tree { v: i64, left: opt[Tree], right: opt[Tree] }
enum N { Z, S(N) }
struct R { r: res[R, str] }
enum Expr { Num(i64), Neg(Expr), Add(Pair) }
struct Pair { a: Expr, b: Expr }
struct Mix { next: opt[Mix], kids: vec[Mix], m: map[str, Mix], s: str }

fn list(n: i64) -> i64 {
    let mut l = List { v: 0, next: None }
    for i in 0..n {
        l = List { v: i, next: Some(l) }
    }
    return l.v
}

fn lefty(n: i64) -> i64 {
    let mut t = Tree { v: 0, left: None, right: None }
    for i in 0..n {
        let leaf = Tree { v: i, left: None, right: None }
        t = Tree { v: i, left: Some(t), right: Some(leaf) }
    }
    return t.v
}

fn others(n: i64) -> i64 {
    let mut a = N.Z
    let mut r = R { r: Err("end") }
    let mut e = Expr.Num(1)
    let mut x = Mix { next: None, kids: [], m: map[str, Mix](), s: "" }
    for i in 0..n {
        a = N.S(a)
        r = R { r: Ok(r) }
        if i % 2 == 0 {
            e = Expr.Neg(e)
        } else {
            e = Expr.Add(Pair { a: Expr.Num(i), b: e })
        }
        let k = i % 3
        if k == 0 {
            x = Mix { next: Some(x), kids: [], m: map[str, Mix](), s: str_concat("a", "b") }
        }
        if k == 1 {
            x = Mix { next: None, kids: [x], m: map[str, Mix](), s: "" }
        }
        if k == 2 {
            let mut m = map[str, Mix]()
            m.set("k", x)
            x = Mix { next: None, kids: [], m: m, s: "" }
        }
    }
    return n
}

fn share(t: Tree, n: i64) -> i64 {
    let mut total = 0
    for i in 0..n {
        let mut mine = t
        mine.right = Some(t)
        total += mine.v
    }
    return total
}

fn main() -> unit uses [IO] {
    print_i64(list(1000000))
    print_i64(lefty(500000))
    print_i64(others(100000))
    let shared = Tree { v: 1, left: Some(Tree { v: 2, left: None, right: None }), right: None }
    scope {
        let a = spawn share(shared, 100000)
        let b = spawn share(shared, 100000)
        print_i64(await a)
        print_i64(await b)
        print_i64(share(shared, 100000))
        spawn others(10000)
        spawn others(10000)
    }
}
"#;
const DEEP_BOXED_OUT: &str = "999999\n499999\n100000\n100000\n100000\n100000\n";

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

#[test]
fn boxed_trees_lists_and_expressions_run() {
    assert_runs("boxed_trees", &[("main.isr", BOXED_TREES.0)], BOXED_TREES.1);
}

#[test]
fn boxed_generics_mutual_recursion_and_mixed_cycles_run() {
    assert_runs("boxed_shapes", &[("main.isr", BOXED_SHAPES.0)], BOXED_SHAPES.1);
}

/// Copies share boxes, so none of them may change what another one holds.
#[test]
fn values_that_share_boxes_stay_independent() {
    assert_runs("boxed_sharing", &[("main.isr", BOXED_SHARING.0)], BOXED_SHARING.1);
}

#[test]
fn boxed_types_cross_modules() {
    assert_runs("boxed_modules", &boxed_module_files(), BOXED_MODULES_OUT);
}

#[cfg(target_os = "linux")]
#[test]
fn boxed_types_are_clean_under_sanitizers() {
    assert_sanitized("boxed_trees", &[("main.isr", BOXED_TREES.0)], BOXED_TREES.1);
    assert_sanitized("boxed_shapes", &[("main.isr", BOXED_SHAPES.0)], BOXED_SHAPES.1);
    assert_sanitized("boxed_sharing", &[("main.isr", BOXED_SHARING.0)], BOXED_SHARING.1);
    assert_sanitized("boxed_modules", &boxed_module_files(), BOXED_MODULES_OUT);
}

#[test]
fn deep_boxed_values_drop_without_recursion() {
    assert_runs("deep_boxed", &[("main.isr", DEEP_BOXED)], DEEP_BOXED_OUT);
}

#[cfg(unix)]
#[test]
fn deep_boxed_values_drop_on_a_256k_stack() {
    let Some(bin) = compile_c("deep_boxed_small", "cc", &["-O2"], &[("main.isr", DEEP_BOXED)])
    else {
        return;
    };
    // Threads get their own stacks; only the main thread is limited here.
    let run = Command::new("sh")
        .args(["-c", "ulimit -s 256 && exec \"$0\""])
        .arg(&bin)
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(bin.parent().unwrap());
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(stdout(&run), DEEP_BOXED_OUT);
}

#[cfg(unix)]
#[test]
fn generated_c_is_strict() {
    let flags = ["-Wall", "-Wextra", "-Werror"];
    for cc in ["gcc", "clang"] {
        for (name, src) in [
            ("trees", TREES.0),
            ("shapes", SHAPES.0),
            ("deep", DEEP),
            ("boxed_trees", BOXED_TREES.0),
            ("boxed_shapes", BOXED_SHAPES.0),
            ("boxed_sharing", BOXED_SHARING.0),
            ("deep_boxed", DEEP_BOXED),
        ] {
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
        ("wrapper", "struct N { next: secret[N] }"),
        ("res_both", "struct N { next: res[N, N] }"),
        ("payload", "enum N { Cons(N) }"),
        ("res_payload", "enum N { Cons(res[N, N]) }"),
        ("mutual", "struct A { b: B }\nstruct B { a: A }"),
        ("mutual_enum", "enum A { X(B) }\nstruct B { a: A }"),
        // The optional link does not help the required one.
        ("mixed", "struct A { o: opt[A], b: B }\nstruct B { a: A }"),
    ] {
        let src = format!("mod m\n\n{decls}\n\nfn main() {{}}\n");
        assert_rejected(name, &src, "E228_CYCLIC_TYPE", "no finite size");
        assert_rejected(name, &src, "E228_CYCLIC_TYPE", "put the reference in a vec");
    }
    let generic = "mod m\n\nstruct L[T] { v: T, next: L[T] }\n\n\
                   fn main() {\n    let x: L[i64] = L { v: 1, next: 2 }\n}\n";
    assert_rejected("generic", generic, "E228_CYCLIC_TYPE", "no finite size");
}

#[test]
fn types_with_a_finite_value_are_accepted() {
    for (name, decls) in [
        ("opt", "struct N { val: i64, next: opt[N] }"),
        ("res", "struct N { next: res[N, str] }"),
        ("variant", "enum N { Nil, Cons(N) }"),
        ("mutual", "struct A { b: opt[B] }\nstruct B { a: A }"),
        ("enum_struct", "enum A { Z, X(B) }\nstruct B { a: A, b: A }"),
        ("container", "struct A { b: vec[B] }\nstruct B { a: A, next: opt[B] }"),
    ] {
        let src = format!("mod m\n\n{decls}\n\nfn main() {{}}\n");
        let out = isurus(name, &["run"], &src);
        assert!(out.status.success(), "{name}:\n{}", text(&out));
    }
}

#[test]
fn cycles_through_shared_handles_are_rejected() {
    for (name, decls, through) in [
        ("chan", "struct N { c: chan[vec[N]] }", "chan"),
        ("task", "struct N { kids: vec[N], t: opt[Task[N]] }", "Task"),
        ("function", "struct N { kids: vec[N], f: fn(N) -> i64 }", "a function type"),
        ("closures", "struct N { f: vec[fn() -> N] }", "a function type"),
        ("key", "struct N { m: map[N, i64] }", "a map key"),
        ("opt_chan", "struct N { c: opt[chan[N]] }", "chan"),
        ("opt_function", "struct N { f: opt[fn(N) -> i64] }", "a function type"),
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
fn boxed_types_keep_their_other_checks() {
    let send = "mod m\n\nstruct N { next: opt[N], k: vec[i64] }\n\nfn w(n: N) {}\n\n\
                fn main() {\n    let n = N { next: None, k: [] }\n    scope {\n        spawn w(n)\n    }\n}\n";
    assert_rejected("boxed_send", send, "E215_NON_SEND_SPAWN_ARG", "non-Send");
    let no_heap = "mod m\n\nenum N { Z, S(N) }\n\n#[no_heap]\nfn f() -> i64 {\n    \
                   let n = N.Z\n    return 0\n}\n\nfn main() {}\n";
    assert_rejected("boxed_no_heap", no_heap, "E262_NO_HEAP_VIOLATION", "recursive type");
    let secret = "mod m\n\nstruct N { s: secret[str], next: opt[N] }\n\n\
                  fn f(n: N) uses [IO] {\n    match n.next { Some(m) => { print(m.s) } None => {} }\n}\n\n\
                  fn main() {}\n";
    assert_rejected("boxed_secret", secret, "E216_SECRET_LEAK", "secret");
    let untrusted = "mod m\n\nstruct N { s: untrusted[str], next: opt[N] }\n\n\
                     fn f(n: N) uses [FS.Read] {\n    match n.next { Some(m) => { let x = fs_read(m.s) } None => {} }\n}\n\n\
                     fn main() {}\n";
    assert_rejected("boxed_untrusted", untrusted, "E223_UNTRUSTED_SINK", "untrusted");
    let linear = "mod m\n\nlinear struct N { v: i64, next: opt[N] }\n\n\
                  fn main() {\n    let a = N { v: 1, next: None }\n    \
                  let b = N { v: 2, next: Some(a) }\n    let c = a\n}\n";
    assert_rejected("boxed_linear", linear, "E219_USE_AFTER_MOVE", "consumed");
    let immutable = "mod m\n\nstruct N { next: opt[N] }\n\n\
                     fn main() {\n    let n = N { next: None }\n    n.next = Some(n)\n}\n";
    assert_rejected("boxed_immutable", immutable, "E203_IMMUTABLE_ASSIGN", "immutable");
}

#[test]
fn boxed_backends_without_support_say_so() {
    let src = "mod main\n\nenum N { Z, S(N) }\n\n\
               fn size(n: N, k: i64) -> i64\n    uses []\n    post (r) => r > 5\n{\n    return k\n}\n\n\
               fn main() -> unit uses [IO] {\n    print_i64(size(N.Z, 9))\n}\n";
    for (name, args) in [
        ("boxed_wasm", &["build", "--target", "wasm32-wasi"][..]),
        ("boxed_wgsl", &["build", "--target", "wgsl"][..]),
        ("boxed_cranelift", &["run", "--backend", "cranelift"][..]),
    ] {
        let out = isurus(name, args, src);
        assert!(!out.status.success(), "{name}:\n{}", text(&out));
        assert!(text(&out).contains("recursive type 'N'"), "{name}:\n{}", text(&out));
    }
    let out = isurus("boxed_prove", &["prove"], src);
    assert!(text(&out).contains("[UNSUPPORTED] size"), "{}", text(&out));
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
