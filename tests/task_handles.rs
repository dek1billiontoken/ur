//! A task is awaited once; spawned tasks are never lost.

use std::fs;
use std::process::{Command, Output};

/// Builds and runs `src` as a program.
fn run(name: &str, src: &str) -> Output {
    run_with(name, src, &[])
}

/// For programs that end with memory still held: by the locals of a trap, or
/// by a task nobody awaited. A leak checker would report those.
fn run_leaky(name: &str, src: &str) -> Output {
    run_with(name, src, &[("ASAN_OPTIONS", "detect_leaks=0")])
}

fn run_with(name: &str, src: &str, env: &[(&str, &str)]) -> Output {
    let d = std::env::temp_dir().join(format!("isurus_th_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("main.isr"), src).unwrap();
    let exe = d.join(if cfg!(windows) { "app.exe" } else { "app" });
    let o = Command::new(env!("CARGO_BIN_EXE_isurus"))
        .current_dir(&d)
        .env("ISURUS_NO_CACHE", "1") // the build cache does not look at C flags
        .args(["build", "main.isr", "-o"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new(&exe).current_dir(&d).envs(env.iter().copied()).output().unwrap();
    let _ = fs::remove_dir_all(&d);
    o
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

const PRELUDE: &str = "mod main
fn sq(x: i64) -> i64 { return x * x }
fn three() -> vec[i64] { return [1, 2, 3] }
fn take(t: Task[i64]) -> i64 { return await t }
fn slow(x: i64) -> i64
    uses [Clock]
{
    sleep_ms(x)
    return x
}
";

fn program(body: &str) -> String {
    format!("{PRELUDE}fn main() -> i64\n    uses [IO, Clock]\n{{\n{body}\n    return 0\n}}\n")
}

#[test]
fn a_second_await_stops_with_104() {
    let cases = [
        ("variable", "    let t = spawn sq(2)\n    print_i64(await t)\n    print_i64(await t)", "4\n"),
        ("copy", "    let t = spawn sq(2)\n    let u = t\n    print_i64(await t)\n    print_i64(await u)", "4\n"),
        ("argument", "    let t = spawn sq(2)\n    print_i64(take(t))\n    print_i64(take(t))", "4\n"),
        ("loop", "    let t = spawn sq(2)\n    for i in 0..3 { print_i64(await t) }", "4\n"),
        ("buffer", "    let t = spawn three()\n    let a = await t\n    print_i64(a.len())\n    let b = await t\n    print_i64(b.len())", "3\n"),
        (
            "concurrent",
            "    let t = spawn slow(100)\n    let a = spawn take(t)\n    let b = spawn take(t)\n    print_i64(await a)\n    print_i64(await b)",
            "",
        ),
        (
            "after_timeout",
            "    let t = spawn slow(300)\n    match async_timeout_task(t, 1) {\n        Some(v) => { print_i64(v) }\n        None => { print_i64(-1) }\n    }\n    print_i64(await t)",
            "-1\n",
        ),
        ("race", "    let t = spawn sq(2)\n    print_i64(async_race_2(t, t))", ""),
    ];
    for (name, body, out) in cases {
        let o = run(name, &program(body));
        let err = text(&o.stderr);
        assert_eq!(o.status.code(), Some(104), "{name}: {err}");
        assert!(err.contains("ISURUS CONCURRENCY FAILURE: task was already awaited"), "{name}: {err}");
        // The two concurrent awaiters may stop the program before either value is printed.
        assert_eq!(text(&o.stdout), out, "{name}: {err}");
    }
}

/// One await on each path is fine, and tasks can be kept in lists and structs.
/// Tasks that await their own subtasks finish however many there are.
#[test]
fn many_tasks_all_finish() {
    let src = "mod main
struct Job { t: Task[i64] }
fn leaf(x: i64) -> i64 { return x }
fn either(x: i64) -> i64 {
    let t = spawn leaf(x)
    if x > 1 { return await t } else { return await t }
}
fn tree(d: i64) -> i64 {
    if d == 0 { return 1 }
    let a = spawn tree(d - 1)
    let b = spawn tree(d - 1)
    let x = await a
    let y = await b
    return x + y
}
fn chain(n: i64) -> i64 {
    let mut s = 0
    for i in 0..n { s += await leaf(i) }
    return s
}
fn main() -> i64
    uses [IO]
{
    let mut ts: vec[Task[i64]] = []
    for i in 0..3000 { ts.push(spawn leaf(i)) }
    let mut s = 0
    for t in ts { s += await t }
    print_i64(s)
    let j = Job { t: spawn leaf(7) }
    print_i64(await j.t)
    print_i64(either(3))
    print_i64(await (spawn tree(10)))
    let mut cs: vec[Task[i64]] = []
    for i in 0..32 { cs.push(spawn chain(1000)) }
    let mut c = 0
    for t in cs { c += await t }
    print_i64(c)
    let mut one = 0
    for i in 0..100000 { one += await leaf(i) }
    print_i64(one)
    return 0
}
";
    let o = run("many", src);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "4498500\n7\n3\n1024\n15984000\n4999950000\n");
}

/// A trap inside a task ends the process with its own code.
#[test]
fn a_trap_inside_a_task_exits() {
    let src = "mod main
fn bad(i: i64) -> i64 {
    let v = [1]
    return v[i]
}
fn main() -> i64
    uses [IO]
{
    let t = spawn bad(5)
    print_i64(await t)
    return 0
}
";
    let o = run_leaky("trap", src);
    assert_eq!(o.status.code(), Some(102), "{}", text(&o.stderr));
}

/// Tasks spawned by tasks while `main` is returning still run.
#[test]
fn tasks_spawned_during_exit_run() {
    let src = "mod main
fn down(n: i64) -> i64
    uses [IO, Clock]
{
    sleep_ms(1)
    if n == 0 { print(\"done\") } else {
        let t = spawn down(n - 1)
        return await t
    }
    return n
}
fn up(n: i64) -> Task[i64]
    uses [IO, Clock]
{
    return spawn down(n)
}
fn main() -> i64
    uses [IO, Clock]
{
    let t = up(20)
    if 1 > 2 { print_i64(await t) }
    return 0
}
";
    let o = run_leaky("exit", src);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "done\n");
}
