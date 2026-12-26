//! `v[i] = x`, `vec.swap(i, j)` and `vec.sort()`.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const FIXTURE: &str = include_str!("fixtures/vec_mutation.isr");
const EXPECTED: &str = include_str!("fixtures/vec_mutation.expected");

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_vec_mut_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn isurus(name: &str, args: &[&str], src: &str) -> Output {
    let dir = temp_dir(name);
    let file = dir.join("main.isr");
    fs::write(&file, src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus"))
        .args(args)
        .arg(&file)
        .output()
        .expect("run isurus");
    let _ = fs::remove_dir_all(&dir);
    out
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .replace("\r\n", "\n")
}

fn assert_rejected(name: &str, src: &str, code: &str) {
    let out = isurus(name, &["check"], src);
    let msg = text(&out);
    assert!(!out.status.success(), "{name} should be rejected:\n{msg}");
    assert!(msg.contains(code), "{name} should report {code}:\n{msg}");
}

/// Covers copy-on-write, borrowed elements, nested places, loops over a mutated
/// collection, and that every reference is released (`live 0`).
#[test]
fn mutation_keeps_value_semantics_and_does_not_leak() {
    let out = isurus("fixture", &["run"], FIXTURE);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        EXPECTED.replace("\r\n", "\n")
    );
}

/// The same program under AddressSanitizer and UBSan, which catch a use-after-free
/// that happens to print the right text.
#[cfg(target_os = "linux")]
#[test]
fn mutation_is_clean_under_sanitizers() {
    let out = isurus("asan_emit", &["emit-c"], FIXTURE);
    assert!(out.status.success(), "{}", text(&out));
    let dir = temp_dir("asan");
    let c = dir.join("main.c");
    let bin = dir.join("main_asan");
    fs::write(&c, &out.stdout).unwrap();
    let cc = Command::new("gcc")
        .args(["-std=c99", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-pthread"])
        .arg(&c)
        .arg("-o")
        .arg(&bin)
        .arg("-lm")
        .output();
    let built = matches!(&cc, Ok(o) if o.status.success());
    if !built {
        eprintln!("skipping: gcc with sanitizers is not available");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let run = Command::new(&bin).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(String::from_utf8_lossy(&run.stdout), EXPECTED);
}

#[test]
fn out_of_bounds_writes_trap() {
    for (name, stmt) in [
        ("oob_assign", "v[2] = 0"),
        ("oob_negative", "v[0 - 1] = 0"),
        ("oob_swap", "v.swap(0, 2)"),
    ] {
        let src = format!("mod m\n\npub fn main() {{\n    let mut v = [1, 2]\n    {stmt}\n}}\n");
        let out = isurus(name, &["run"], &src);
        assert_eq!(out.status.code(), Some(102), "{name}:\n{}", text(&out));
    }
}

#[test]
fn immutable_and_unsupported_targets_are_rejected() {
    let body = |stmts: &str| format!("mod m\n\npub fn main() {{\n    {stmts}\n}}\n");
    let immutable = "E203_IMMUTABLE_ASSIGN";
    let mismatch = "E202_TYPE_MISMATCH";
    assert_rejected("imm_assign", &body("let v = [1]\n    v[0] = 2"), immutable);
    assert_rejected("imm_sort", &body("let v = [1]\n    v.sort()"), immutable);
    assert_rejected("imm_swap", &body("let v = [1]\n    v.swap(0, 0)"), immutable);
    assert_rejected("imm_loop_var", &body("let mut g = [[1]]\n    for r in g { r[0] = 2 }"), immutable);
    assert_rejected("imm_param", "mod m\n\nfn f(v: vec[i64]) {\n    v[0] = 1\n}\n", immutable);
    assert_rejected(
        "imm_field",
        "mod m\n\nstruct B { x: vec[i64] }\n\nfn f(b: B) {\n    b.x[0] = 1\n}\n",
        immutable,
    );
    assert_rejected("bad_type", &body("let mut v = [1]\n    v[0] = \"a\""), mismatch);
    assert_rejected("map_index", &body("let mut m = map[str, i64]()\n    m[\"a\"] = 1"), "m.set(key, value)");
    assert_rejected("sort_vecs", &body("let mut v = [[1]]\n    v.sort()"), mismatch);
    assert_rejected(
        "untrusted_into_str",
        "mod m\n\nfn f(u: untrusted[str]) {\n    let mut v = [\"a\"]\n    v[0] = u\n}\n",
        mismatch,
    );
}

/// A trait method called `sort` that a program already defines keeps working.
#[test]
fn user_defined_sort_wins() {
    let src = "mod m\n\ntrait S {\n    fn sort(self: Self) -> i64\n}\n\nimpl S for vec[i64] {\n    fn sort(self: vec[i64]) -> i64 {\n        return 42\n    }\n}\n\npub fn main()\n    uses [IO]\n{\n    let v = [1]\n    print_i64(v.sort())\n}\n";
    let out = isurus("user_sort", &["run"], src);
    assert_eq!(text(&out).trim(), "42");
}

#[test]
fn prover_does_not_ignore_element_writes() {
    let src = "mod m\n\npub fn f() -> i64\n    post (r) => r == 1\n{\n    let mut v = [1]\n    v[0] = 2\n    return 1\n}\n";
    let out = isurus("prove", &["prove"], src);
    assert!(text(&out).contains("[UNSUPPORTED] f"), "{}", text(&out));
}

#[test]
fn formatter_is_canonical() {
    let src = "mod m\n\npub fn f() -> i64 {\n    let mut g = [[1, 2]]\n    g[0][1] = 5 + 1\n    g[0].swap(0, 1)\n    g[0].sort()\n    return g[0][0]\n}\n";
    let out = isurus("fmt", &["fmt", "--check"], src);
    assert!(out.status.success(), "{}", text(&out));
}
