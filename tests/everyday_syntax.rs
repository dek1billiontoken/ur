//! Compound assignment, constants, `if` expressions, `sort_by`, `insert`,
//! `remove` and slices.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const COMPOUND: (&str, &str) = (
    include_str!("fixtures/everyday_compound.isr"),
    include_str!("fixtures/everyday_compound.expected"),
);

const CONSTS: &str = include_str!("fixtures/everyday_const.isr");
const CONSTS_LIB: &str = include_str!("fixtures/everyday_const_lib.isr");
const CONSTS_OUT: &str = include_str!("fixtures/everyday_const.expected");

fn consts_files() -> [(&'static str, &'static str); 2] {
    [("main.isr", CONSTS), ("everyday_const_lib.isr", CONSTS_LIB)]
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_everyday_{}_{}", name, std::process::id()));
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

/// Builds the generated C with AddressSanitizer, UBSan and the leak checker.
#[cfg(target_os = "linux")]
fn assert_sanitized(name: &str, files: &[(&str, &str)], expected: &str) {
    let out = isurus_files(&format!("{name}_emit"), &["emit-c"], files);
    assert!(out.status.success(), "{}", text(&out));
    let dir = temp_dir(&format!("{name}_asan"));
    let c = dir.join("main.c");
    let bin = dir.join("main_asan");
    fs::write(&c, &out.stdout).unwrap();
    let cc = Command::new("gcc")
        .args(["-std=c99", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"])
        .args(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])
        .arg(&c)
        .arg("-o")
        .arg(&bin)
        .arg("-lm")
        .output();
    match cc {
        Ok(o) if o.status.success() => {}
        Ok(o) if !String::from_utf8_lossy(&o.stderr).contains("asan") => {
            panic!("generated C does not compile:\n{}", text(&o))
        }
        _ => {
            eprintln!("skipping: gcc with sanitizers is not available");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    }
    let run = Command::new(&bin)
        .env("ASAN_OPTIONS", "detect_leaks=1")
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(run.status.success(), "{}", text(&run));
    assert_eq!(stdout(&run), expected.replace("\r\n", "\n"));
}

fn assert_rejected(name: &str, src: &str, code: &str) {
    let out = isurus(name, &["check"], src);
    let msg = text(&out);
    assert!(!out.status.success(), "{name} should be rejected:\n{msg}");
    assert!(msg.contains(code), "{name} should report {code}:\n{msg}");
}

fn assert_traps(name: &str, src: &str, code: i32) {
    let out = isurus(name, &["run"], src);
    assert_eq!(out.status.code(), Some(code), "{name}:\n{}", text(&out));
}

fn main_body(stmts: &str) -> String {
    format!("mod m\n\npub fn main() {{\n    {stmts}\n}}\n")
}

/// `isurus fmt` rewrites `messy` to `canonical`, which it then leaves alone.
fn assert_formats(name: &str, messy: &str, canonical: &str) {
    let dir = temp_dir(name);
    let file = dir.join("main.isr");
    fs::write(&file, messy).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_isurus"))
            .args(args)
            .arg(&file)
            .output()
            .expect("run isurus")
    };
    let first = run(&["fmt"]);
    assert!(first.status.success(), "{}", text(&first));
    assert_eq!(fs::read_to_string(&file).unwrap(), canonical);
    let again = run(&["fmt", "--check"]);
    assert!(again.status.success(), "{}", text(&again));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compound_assignment_runs() {
    assert_runs("compound", &[("main.isr", COMPOUND.0)], COMPOUND.1);
}

#[cfg(target_os = "linux")]
#[test]
fn compound_assignment_is_clean_under_sanitizers() {
    assert_sanitized("compound", &[("main.isr", COMPOUND.0)], COMPOUND.1);
}

#[test]
fn compound_assignment_traps_like_the_plain_form() {
    let max = "9223372036854775807";
    for (name, stmts, code) in [
        ("add", format!("let mut x = {max}\n    x += 1"), 106),
        ("mul_elem", format!("let mut v = [{max}]\n    v[0] *= 2"), 106),
        ("sub_field", format!("let mut v = [[0 - {max}]]\n    v[0][0] -= 2"), 106),
        ("oob", "let mut v = [1]\n    v[1] += 1".to_string(), 102),
    ] {
        assert_traps(&format!("compound_{name}"), &main_body(&stmts), code);
    }
    // Division by zero exits the same way in both forms.
    let plain = isurus("div_plain", &["run"], &main_body("let mut x = 1\n    x = x / 0"));
    let compound = isurus("div_compound", &["run"], &main_body("let mut x = 1\n    x /= 0"));
    assert!(!plain.status.success());
    assert_eq!(plain.status.code(), compound.status.code());
}

#[test]
fn compound_assignment_is_type_and_mutability_checked() {
    let immutable = "E203_IMMUTABLE_ASSIGN";
    let mismatch = "E202_TYPE_MISMATCH";
    assert_rejected("cmp_imm", &main_body("let x = 1\n    x += 1"), immutable);
    assert_rejected("cmp_imm_elem", &main_body("let v = [1]\n    v[0] += 1"), immutable);
    assert_rejected(
        "cmp_imm_field",
        "mod m\n\nstruct B { x: i64 }\n\nfn f(b: B) {\n    b.x += 1\n}\n",
        immutable,
    );
    assert_rejected("cmp_type", &main_body("let mut x = 1\n    x += 1.5"), mismatch);
    assert_rejected("cmp_str", &main_body("let mut s = \"a\"\n    s += \"b\""), mismatch);
    assert_rejected(
        "cmp_map",
        &main_body("let mut m = map[str, i64]()\n    m[\"a\"] += 1"),
        "m.set(key, value)",
    );
    assert_rejected("cmp_temp", &main_body("let mut x = 1\n    (x + 1) += 1"), "E102");
    assert_rejected(
        "cmp_untrusted",
        "mod m\n\nfn f(u: untrusted[i64]) {\n    let mut x = 1\n    x += u\n}\n",
        mismatch,
    );
    assert_rejected(
        "cmp_secret_value",
        "mod m\n\nfn f(s: secret[i64]) {\n    let mut v = [1]\n    v[0] += s\n}\n",
        mismatch,
    );
    assert_rejected(
        "cmp_secret_index",
        "mod m\n\nfn f(s: secret[i64]) {\n    let mut v = [1]\n    v[s] += 1\n}\n",
        "E217",
    );
}

#[test]
fn prover_does_not_ignore_compound_assignment() {
    let src = "mod m\n\npub fn f() -> i64\n    post (r) => r == 1\n{\n    let mut x = 1\n    x += 1\n    return x\n}\n";
    let out = isurus("cmp_prove", &["prove"], src);
    assert!(!text(&out).contains("[PROVED] f"), "{}", text(&out));
    let elem = "mod m\n\npub fn f() -> i64\n    post (r) => r == 1\n{\n    let mut v = [1]\n    v[0] += 1\n    return 1\n}\n";
    let out = isurus("cmp_prove_elem", &["prove"], elem);
    assert!(text(&out).contains("[UNSUPPORTED] f"), "{}", text(&out));
}

#[test]
fn formatter_keeps_compound_assignment() {
    assert_formats(
        "fmt_compound",
        "mod m\n\nfn f(i: i64) -> i64 {\n  let mut g=[[1]]\n  let mut x=0\n  x+=i\n  x -= 1\n  x*=2\n  x/=2\n  x%=3\n  g[0][i+0]+=x\n  g[f(0)][0] += 1\n  return x\n}\n",
        "mod m\n\nfn f(i: i64) -> i64 {\n    let mut g = [[1]]\n    let mut x = 0\n    x += i\n    x -= 1\n    x *= 2\n    x /= 2\n    x %= 3\n    g[0][i + 0] += x\n    g[f(0)][0] += 1\n    return x\n}\n",
    );
}

#[test]
fn constants_run_across_modules() {
    assert_runs("consts", &consts_files(), CONSTS_OUT);
}

#[cfg(target_os = "linux")]
#[test]
fn constants_are_clean_under_sanitizers() {
    assert_sanitized("consts", &consts_files(), CONSTS_OUT);
}

#[test]
fn constant_initializers_are_checked() {
    let eval = "E270_CONST_EVAL";
    let mismatch = "E202_TYPE_MISMATCH";
    for (name, decls, code) in [
        ("cycle", "const A: i64 = B\nconst B: i64 = A", "depends on itself: A -> B -> A"),
        ("self", "const A: i64 = A + 1", eval),
        ("overflow", "const A: i64 = 9223372036854775807 + 1", eval),
        ("u8_high", "const A: u8 = 256", eval),
        ("u8_low", "const A: u8 = 0 - 1", eval),
        ("neg_min", "const A: i64 = -9223372036854775808\nconst B: i64 = -A", eval),
        ("div", "const A: i64 = 1 / 0", eval),
        ("mod_min", "const A: i64 = -9223372036854775808 % -1", eval),
        ("shift", "const A: i64 = 1 << 64", eval),
        ("float_inf", "const A: f64 = 1.0 / 0.0", eval),
        ("unknown", "const A: i64 = B", eval),
        ("call", "fn f() -> i64 { return 1 }\nconst A: i64 = f()", eval),
        ("fstr", "const A: str = f\"x\"", eval),
        ("vec", "const A: vec[i64] = [1]", mismatch),
        ("wrong_type", "const A: i64 = 1.5", mismatch),
        ("mixed", "const A: u8 = 1\nconst B: i64 = A", mismatch),
    ] {
        assert_rejected(&format!("const_{name}"), &format!("mod m\n\n{decls}\n"), code);
    }
}

#[test]
fn constants_cannot_be_written_or_shadowed() {
    let assign = "E203_IMMUTABLE_ASSIGN";
    let clash = "E263_SYMBOL_CONFLICT";
    let mismatch = "E202_TYPE_MISMATCH";
    for (name, item, code) in [
        ("assign", "fn f() { A = 2 }", assign),
        ("compound", "fn f() { A += 2 }", assign),
        ("element", "fn f() { A[0] = 1 }", assign),
        ("let", "fn f() { let A = 2 }", clash),
        ("param", "fn f(A: i64) { }", clash),
        ("loop", "fn f() { for A in 0..2 { } }", clash),
        ("pattern", "fn f(x: i64) { match x { A => { } _ => { } } }", clash),
        ("closure", "fn f() { let g = |A: i64| 1 }", clash),
        ("function", "fn A() { }", clash),
        ("twice", "const A: i64 = 2", clash),
        ("adapt", "fn f(x: u8) -> u8 { return x + A }", mismatch),
        ("annotated", "fn f() { let x: u8 = A }", mismatch),
        ("generic", "fn id[T](x: T) -> T { return x }\nfn f() { let x: u8 = id(A) }", mismatch),
    ] {
        let src = format!("mod m\n\nconst A: i64 = 1\n{item}\n");
        assert_rejected(&format!("const_{name}"), &src, code);
    }
}

#[test]
fn private_constants_stay_in_their_module() {
    let lib = ("lib.isr", "mod lib\n\nconst HIDDEN: i64 = 1\npub const SHOWN: i64 = HIDDEN\n");
    for (name, body, code) in [
        ("private", "fn f() -> i64 { return HIDDEN }", "E201_UNKNOWN_SYMBOL"),
        ("imported_assign", "fn f() { SHOWN = 2 }", "E203_IMMUTABLE_ASSIGN"),
        ("imported_shadow", "fn f() { let SHOWN = 2 }", "E263_SYMBOL_CONFLICT"),
        ("imported_clash", "const SHOWN: i64 = 2", "E263_SYMBOL_CONFLICT"),
    ] {
        let main = format!("mod main\n\nimport lib\n\n{body}\n");
        let out = isurus_files(name, &["check"], &[("main.isr", &main), lib]);
        assert!(!out.status.success(), "{name}: {}", text(&out));
        assert!(text(&out).contains(code), "{name}: {}", text(&out));
    }
}

/// `const` is only a keyword where an item starts.
#[test]
fn const_is_still_an_identifier() {
    let src = "mod m\n\nfn const(x: i64) -> i64 {\n    return x\n}\n\npub fn main()\n    uses [IO]\n{\n    print_i64(const(3))\n}\n";
    let out = isurus("const_ident", &["run"], src);
    assert_eq!(stdout(&out).trim(), "3", "{}", text(&out));
}

#[test]
fn prover_sees_constant_values() {
    let src = "mod m\n\nconst N: i64 = 5\n\npub fn f(x: i64) -> i64\n    pre x >= 0\n    pre x <= N\n    post (r) => r <= N\n{\n    return x\n}\n";
    let out = isurus("const_prove", &["prove", "--emit-smt2"], src);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains("N "), "{}", text(&out));
}

#[test]
fn formatter_keeps_constants() {
    assert_formats(
        "fmt_const",
        "mod m\n\n// limits\nconst A:i64=1\npub const B : f64 = -(1.5+2.0) // trailing\nfn f() -> i64 { return A }\n",
        "mod m\n\n// limits\nconst A: i64 = 1\npub const B: f64 = -(1.5 + 2.0) // trailing\n\nfn f() -> i64 {\n    return A\n}\n",
    );
}
