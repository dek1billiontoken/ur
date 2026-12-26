//! `vec`, `map` and values holding them, shared between threads.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VALUES: &str = include_str!("fixtures/cross_thread_values.isr");

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("isurus_ct_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn isurus(d: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_isurus")).current_dir(d).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

/// Builds `src` once and runs the program `runs` times.
fn run_many(name: &str, src: &str, runs: usize, flags: Option<&str>, expected: &str) {
    let d = dir(name);
    fs::write(d.join("main.isr"), src).unwrap();
    let exe = d.join(if cfg!(windows) { "app.exe" } else { "app" });
    let mut build = Command::new(env!("CARGO_BIN_EXE_isurus"));
    build.current_dir(&d).args(["build", "main.isr", "-o"]).arg(&exe);
    // The build cache does not look at C flags.
    build.env("ISURUS_NO_CACHE", "1");
    if let Some(flags) = flags {
        let inherited = std::env::var("ISURUS_CC_FLAGS").unwrap_or_default();
        build.env("ISURUS_CC_FLAGS", format!("{inherited} {flags}"));
    }
    let o = build.output().unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    for run in 0..runs {
        let o = Command::new(&exe).current_dir(&d).output().unwrap();
        assert!(o.status.success(), "run {run}: {}", text(&o.stderr));
        assert_eq!(text(&o.stdout), expected, "run {run}: {}", text(&o.stderr));
    }
    let _ = fs::remove_dir_all(&d);
}

fn check(name: &str, src: &str) -> (bool, String) {
    let d = dir(name);
    fs::write(d.join("main.isr"), src).unwrap();
    let o = isurus(&d, &["check", "main.isr"]);
    let _ = fs::remove_dir_all(&d);
    (o.status.success(), text(&o.stdout) + &text(&o.stderr))
}

fn assert_e215(name: &str, src: &str, why: &str) {
    let (ok, out) = check(name, src);
    assert!(!ok && out.contains("E215_NON_SEND_SPAWN_ARG") && out.contains(why), "{name}: {out}");
}

/// Shares, writes on both sides, returns, nests and drops values on several
/// threads, and ends with no buffer left alive.
#[test]
fn threads_keep_value_semantics() {
    run_many("values", VALUES, 10, None, "wrong 0, live 0\n");
}

/// The locked counts that stand in where the compiler has no atomic builtins.
#[cfg(unix)]
#[test]
fn counts_work_without_atomic_builtins() {
    run_many("locked", VALUES, 3, Some("-DISURUS_RC_NO_ATOMICS"), "wrong 0, live 0\n");
}

#[test]
fn values_that_may_not_cross_are_rejected() {
    let prelude = "mod main\ntrait Sh { fn area(s: Self) -> i64 }\nstruct Sq { a: i64 }\n\
                   impl Sh for Sq { fn area(s: Sq) -> i64 { return s.a } }\n\
                   linear struct L { fd: i64 }\nstruct HoldL { items: vec[L] }\nstruct Deep { d: vec[dyn Sh] }\n";
    for (i, (ty, why)) in [
        ("ptr", "raw pointer"),
        ("vec[ptr]", "raw pointer"),
        ("map[str, ptr]", "raw pointer"),
        ("dyn Sh", "dyn value"),
        ("Deep", "dyn value"),
        ("chan[dyn Sh]", "dyn value"),
        ("vec[L]", "linear value"),
        ("map[str, L]", "linear value"),
        ("vec[opt[L]]", "linear value"),
        ("HoldL", "linear value"),
        ("Task[vec[i64]]", "task handle"),
    ]
    .iter()
    .enumerate()
    {
        for spawn in ["    let t = spawn w(v)\n", "    scope {\n        spawn w(v)\n    }\n"] {
            let src = format!("{prelude}fn w(v: {ty}) {{}}\nfn f(v: {ty}) {{\n{spawn}}}\nfn main() {{}}\n");
            assert_e215(&format!("rej{i}"), &src, why);
        }
    }
}

#[test]
fn closures_cannot_carry_rejected_values_across() {
    let prelude = "mod main\ntrait Sh { fn area(s: Self) -> i64 }\nstruct Sq { a: i64 }\n\
                   impl Sh for Sq { fn area(s: Sq) -> i64 { return s.a } }\n\
                   struct F { f: fn() -> i64 }\nfn run(f: fn() -> i64) -> i64 { return f() }\n\
                   fn held(f: F) {}\nfn many(f: vec[fn() -> i64]) {}\nfn piped(c: chan[fn() -> i64]) {}\n";
    for (i, body) in [
        "    let t = spawn run(fn() -> i64 { return s.area() })",
        "    let f = fn() -> i64 { return s.area() }\n    scope { spawn run(f) }",
        "    let f = fn() -> i64 { return s.area() }\n    let g = fn() -> i64 { return f() }\n    \
             let h = fn() -> i64 { return g() }\n    let t = spawn run(h)",
        "    let f = fn() -> i64 { return s.area() }\n    let t = spawn held(F { f: f })",
        "    let f = fn() -> i64 { return s.area() }\n    let t = spawn many([f])",
        "    let c: chan[fn() -> i64] = chan_new(1)\n    let f = fn() -> i64 { return s.area() }\n    \
             chan_send(c, f)\n    let t = spawn piped(c)",
    ]
    .iter()
    .enumerate()
    {
        let src = format!("{prelude}fn f(s: dyn Sh) {{\n{body}\n}}\nfn main() {{}}\n");
        assert_e215(&format!("clo{i}"), &src, "dyn value");
    }
    let iter = "mod main\nfn run(f: fn() -> i64) -> i64 { return f() }\nfn main() -> i64 {\n    \
                let it = [1, 2].iter()\n    let f = fn() -> i64 { return it.count() }\n    \
                let t = spawn run(f)\n    return await t\n}\n";
    assert_e215("clo_iter", iter, "iterator");
}

/// A closure over a `dyn` value does not stop closures of other types.
#[test]
fn unrelated_closures_still_cross() {
    let src = "mod main\ntrait Sh { fn area(s: Self) -> i64 }\nstruct Sq { a: i64 }\n\
               impl Sh for Sq { fn area(s: Sq) -> i64 { return s.a } }\n\
               fn run(f: fn(i64) -> i64) -> i64 { return f(1) }\n\
               fn f(s: dyn Sh) -> i64 {\n    let here = fn() -> i64 { return s.area() }\n    \
               let v = [1, 2]\n    let t = spawn run(fn(x: i64) -> i64 { return x + v.len() })\n    \
               return here() + await t\n}\n\
               fn main() -> i64\n    uses [IO]\n{\n    let s: dyn Sh = Sq { a: 4 }\n    print_i64(f(s))\n    return 0\n}\n";
    let (ok, out) = check("unrelated", src);
    assert!(ok, "{out}");
}

#[test]
fn secret_contents_are_still_guarded() {
    let src = "mod main\nfn w(v: vec[secret[str]]) uses [IO] {\n    for s in v { print(s) }\n}\nfn main() {}\n";
    let (ok, out) = check("secret", src);
    assert!(!ok && out.contains("E216_SECRET_LEAK"), "{out}");
}
