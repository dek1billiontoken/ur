//! The hash index behind `map[K, V]`, reference counts under `let t = spawn f(..)`,
//! and stack traces in release builds.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MAP_MODEL: &str = include_str!("fixtures/map_model.isr");

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("isurus_hm_{}_{}", name, std::process::id()));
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

fn run_ok(d: &Path, src: &str, extra: &[&str]) -> String {
    fs::write(d.join("main.isr"), src).unwrap();
    let mut args = vec!["run", "main.isr", "--allow", "IO"];
    args.extend(extra);
    let o = isurus(d, &args);
    assert!(o.status.success(), "{}", text(&o.stderr));
    text(&o.stdout)
}

#[test]
fn map_matches_a_linear_model() {
    let d = dir("model");
    assert_eq!(run_ok(&d, MAP_MODEL, &[]), "mismatches 0\n124 62\n");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn large_maps_do_not_scan() {
    // 400,000 keys: a linear scan would need about 80 billion comparisons.
    let d = dir("large");
    let src = r#"mod main
fn main() -> i64
    uses [IO]
{
    let mut m = map[i64, i64]()
    for i in 0..400000 {
        m.set(i * 4096, i)
    }
    let mut sum = 0
    for i in 0..400000 {
        sum += m.get(i * 4096).unwrap_or(0)
        let _gone = m.remove(i * 4096)
    }
    print(f"{sum} {m.len()}")
    return 0
}
"#;
    assert_eq!(run_ok(&d, src, &["--release"]), "79999800000 0\n");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn siphash_matches_the_published_vectors() {
    let d = dir("sip");
    // SipHash-2-4 of 00, 01, .. under the key 00..0f, from the paper and vectors.h.
    let c = r#"#define ISURUS_SIP_C_ROUNDS 2
#define ISURUS_SIP_D_ROUNDS 4
#include "isurus_rt.h"
int main(void) {
    unsigned char m[16];
    uint64_t k0 = UINT64_C(0x0706050403020100), k1 = UINT64_C(0x0f0e0d0c0b0a0908);
    for (int i = 0; i < 16; i++) m[i] = (unsigned char)i;
    if (isurus_siphash(m, 0, k0, k1) != UINT64_C(0x726fdb47dd0e0e31)) return 1;
    if (isurus_siphash(m, 1, k0, k1) != UINT64_C(0x74f839c593dc67fd)) return 2;
    if (isurus_siphash(m, 15, k0, k1) != UINT64_C(0xa129ca6149be45e5)) return 3;
    isurus_print("ok");
    return 0;
}
"#;
    let src = d.join("sip.c");
    let rt = Path::new(env!("CARGO_MANIFEST_DIR")).join("runtime");
    fs::copy(rt.join("isurus_rt.h"), d.join("isurus_rt.h")).unwrap();
    fs::write(&src, c).unwrap();
    let cc = std::env::var("CC").unwrap_or_else(|_| if cfg!(windows) { "clang" } else { "cc" }.into());
    let exe = d.join(if cfg!(windows) { "sip.exe" } else { "sip" });
    let mut cmd = Command::new(cc);
    cmd.args(["-std=c99", "-Wall", "-Wextra", "-Werror"]).arg(&src).arg("-o").arg(&exe);
    if cfg!(windows) {
        cmd.args(["-lws2_32", "-lbcrypt"]);
    } else {
        cmd.arg("-pthread");
    }
    let o = cmd.output().unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = Command::new(&exe).output().unwrap();
    assert_eq!((o.status.code(), text(&o.stdout).as_str()), (Some(0), "ok\n"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn strings_shared_with_spawned_tasks_stay_alive() {
    let d = dir("task_str");
    let src = r#"mod main
fn work(s: str, n: i64) -> i64 {
    let mut total = 0
    for i in 0..n {
        let copy = s
        let held = [copy, s]
        total += str_len(held[1])
    }
    return total
}
fn main() -> i64
    uses [IO]
{
    let s = str_concat("ab", i64_to_str(7))
    let a = spawn work(s, 200000)
    let b = spawn work(s, 200000)
    let c = work(s, 200000)
    let x = await a
    let y = await b
    print(f"{x} {y} {c} {s}")
    return 0
}
"#;
    for _ in 0..3 {
        assert_eq!(run_ok(&d, src, &[]), "600000 600000 600000 ab7\n");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn spawn_expression_rejects_shared_buffers() {
    let d = dir("e215");
    for (ty, value) in [("vec[i64]", "[1]"), ("map[str, i64]", "map[str, i64]()"), ("opt[vec[i64]]", "Some([1])")] {
        let src = format!(
            "mod main\nfn w(v: {ty}) -> i64 {{\n    return 1\n}}\nfn main() -> i64 {{\n    let v: {ty} = {value}\n    let t = spawn w(v)\n    return await t\n}}\n"
        );
        fs::write(d.join("main.isr"), src).unwrap();
        let o = isurus(&d, &["check", "main.isr"]);
        let all = text(&o.stdout) + &text(&o.stderr);
        assert!(!o.status.success() && all.contains("E215_NON_SEND_SPAWN_ARG"), "{ty}: {all}");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn release_builds_trace_the_stack_only_on_request() {
    let d = dir("trace");
    let trap = "mod main\nfn pick(v: vec[i64], i: i64) -> i64 {\n    return v[i]\n}\nfn main() -> i64 {\n    return pick([1], 5)\n}\n";
    fs::write(d.join("main.isr"), trap).unwrap();
    let mut codes = Vec::new();
    for (flags, traced) in [
        (&[][..], true),
        (&["--release"][..], false),
        (&["--release", "--stack-trace"][..], true),
        (&["--hardened", "--stack-trace"][..], false),
    ] {
        let mut args = vec!["run", "main.isr"];
        args.extend(flags);
        let o = isurus(&d, &args);
        let err = text(&o.stderr);
        assert_eq!(err.contains("at pick (main.isr:"), traced, "{flags:?}: {err}");
        assert!(!err.is_empty());
        codes.push(o.status.code());
    }
    assert!(codes.iter().all(|c| *c == codes[0] && *c != Some(0)), "{codes:?}");

    // A program that reads its own stack keeps it.
    let own = "mod main\nfn main() -> i64\n    uses [IO]\n{\n    print(i64_to_str(backtrace_depth()))\n    return 0\n}\n";
    assert_eq!(run_ok(&d, own, &["--release"]), "1\n");
    let _ = fs::remove_dir_all(&d);
}
