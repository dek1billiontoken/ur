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

const IF_EXPR: (&str, &str) = (
    include_str!("fixtures/everyday_if.isr"),
    include_str!("fixtures/everyday_if.expected"),
);

const SORT_BY: (&str, &str) = (
    include_str!("fixtures/everyday_sort_by.isr"),
    include_str!("fixtures/everyday_sort_by.expected"),
);

const VEC_EDIT: (&str, &str) = (
    include_str!("fixtures/everyday_vec_edit.isr"),
    include_str!("fixtures/everyday_vec_edit.expected"),
);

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
        .args(["-std=c99", "-g", "-pthread"])
        .args(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])
        .arg(&c)
        .arg("-o")
        .arg(&bin)
        .arg("-lm")
        .output();
    match cc {
        Ok(o) if o.status.success() => {}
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

/// The generated C must be warning-free for both compilers CI uses.
#[cfg(unix)]
fn assert_strict_c99(name: &str, files: &[(&str, &str)]) {
    let out = isurus_files(&format!("{name}_strict"), &["emit-c"], files);
    assert!(out.status.success(), "{}", text(&out));
    let dir = temp_dir(&format!("{name}_c99"));
    let c = dir.join("main.c");
    fs::write(&c, &out.stdout).unwrap();
    for compiler in ["gcc", "clang"] {
        let built = Command::new(compiler)
            .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pthread"])
            .arg(&c)
            .arg("-o")
            .arg(dir.join(compiler))
            .arg("-lm")
            .output();
        if let Ok(built) = built {
            assert!(built.status.success(), "{compiler}: {}", text(&built));
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn generated_c_is_strict_c99() {
    assert_strict_c99("compound", &[("main.isr", COMPOUND.0)]);
    assert_strict_c99("consts", &consts_files());
    assert_strict_c99("if_expr", &[("main.isr", IF_EXPR.0)]);
    assert_strict_c99("sort_by", &[("main.isr", SORT_BY.0)]);
    assert_strict_c99("vec_edit", &[("main.isr", VEC_EDIT.0)]);
}

#[test]
fn if_expressions_run() {
    assert_runs("if_expr", &[("main.isr", IF_EXPR.0)], IF_EXPR.1);
}

#[cfg(target_os = "linux")]
#[test]
fn if_expressions_are_clean_under_sanitizers() {
    assert_sanitized("if_expr", &[("main.isr", IF_EXPR.0)], IF_EXPR.1);
}

#[test]
fn if_expression_does_not_hide_secrets_moves_or_capabilities() {
    let mismatch = "E202_TYPE_MISMATCH";
    let moved = "E219_USE_AFTER_MOVE";
    let linear = "linear struct L { x: i64 }\nfn eat(l: L) -> i64 { return 1 }\n";
    for (name, items, code) in [
        ("secret_cond", "fn f(s: secret[bool]) -> i64 { return if s { 1 } else { 2 } }".to_string(), "E217"),
        ("secret_then", "fn f(c: bool, s: secret[i64]) -> i64 { let x = if c { s } else { 0 }\n return x }".to_string(), mismatch),
        ("secret_else", "fn f(c: bool, s: secret[i64]) -> i64 { let x = if c { 0 } else { s }\n return x }".to_string(), mismatch),
        ("secret_both", "fn f(c: bool, s: secret[i64]) -> i64 { return if c { s } else { s } }".to_string(), "E220"),
        ("untrusted_value", "fn f(c: bool, u: untrusted[str]) -> str { return if c { u } else { u } }".to_string(), mismatch),
        ("untrusted_cond", "fn f(u: untrusted[bool]) -> i64 { return if u { 1 } else { 0 } }".to_string(), mismatch),
        ("capability", "fn h() -> i64 uses [IO] { print(\"x\")\n return 1 }\nfn f(c: bool) -> i64 { return if c { 0 } else { h() } }".to_string(), "E204"),
        ("move_then", format!("{linear}fn f(c: bool) -> i64 {{ let l = L {{ x: 1 }}\n let a = if c {{ eat(l) }} else {{ 0 }}\n return a + eat(l) }}"), moved),
        ("move_else", format!("{linear}fn f(c: bool) -> i64 {{ let l = L {{ x: 1 }}\n let a = if c {{ 0 }} else {{ eat(l) }}\n return a + eat(l) }}"), moved),
        ("mismatch", "fn f(c: bool) -> i64 { return if c { 1 } else { \"a\" } }".to_string(), mismatch),
        ("condition", "fn f(c: i64) -> i64 { return if c { 1 } else { 2 } }".to_string(), mismatch),
        ("unit", "fn f(c: bool) uses [IO] { let x = if c { print(\"a\") } else { print(\"b\") } }".to_string(), mismatch),
        ("no_else", "fn f(c: bool) -> i64 { return if c { 1 } }".to_string(), "needs an 'else' branch"),
        ("block", "fn f(c: bool) -> i64 { return if c { let y = 1\n y } else { 2 } }".to_string(), "single expression"),
    ] {
        assert_rejected(&format!("if_{name}"), &format!("mod m\n\n{items}\n"), code);
    }
}

#[test]
fn prover_reports_if_expressions_as_unsupported() {
    let src = "mod m\n\npub fn f(a: i64) -> i64\n    post (r) => r == 1\n{\n    return if a > 0 { 1 } else { 2 }\n}\n";
    let out = isurus("if_prove", &["prove"], src);
    assert!(text(&out).contains("[UNSUPPORTED] f"), "{}", text(&out));
}

#[test]
fn formatter_keeps_if_expressions() {
    assert_formats(
        "fmt_if",
        "mod m\n\nfn f(a: i64) -> i64 {\n  let x=if a>0{1}else if a<0 {2}   else {3}\n  if a > 0 { return 1 }\n  return (if a == 0 { x } else { a }) + if a > 1 { 1 } else { 0 }\n}\n",
        "mod m\n\nfn f(a: i64) -> i64 {\n    let x = if a > 0 { 1 } else if a < 0 { 2 } else { 3 }\n    if a > 0 {\n        return 1\n    }\n    return (if a == 0 { x } else { a }) + (if a > 1 { 1 } else { 0 })\n}\n",
    );
}

/// A bounds check may only be dropped while the length it was proven against
/// still holds: not after a `pop` anywhere in an expression or loop, and not for
/// a different vector that shadows the name.
#[test]
fn elided_bounds_checks_follow_the_vector() {
    for (name, body) in [
        ("pop_in_literal", "let mut v = [1, 2, 3, 4]\n    let i = 3\n    if i < v.len() {\n        let x = [v.pop()]\n        print_i64(v[i])\n    }"),
        ("pop_in_for", "let mut v = [1, 2, 3, 4]\n    let i = 3\n    if i < v.len() {\n        for j in 0..2 {\n            print_i64(v[i])\n            v.pop()\n        }\n    }"),
        ("pop_in_condition", "let mut v = [1, 2, 3, 4]\n    let i = 3\n    if i < v.len() && match v.pop() { Some(x) => x > 0, None => false } {\n        print_i64(v[i])\n    }"),
        ("shadow_let", "let v = [1, 2, 3, 4]\n    let i = 3\n    if i < v.len() {\n        let v = [9]\n        print_i64(v[i])\n    }"),
        ("shadow_for", "let w = [1, 2, 3, 4]\n    let i = 3\n    if i < w.len() {\n        for w in [[7]] {\n            print_i64(w[i])\n        }\n    }"),
        ("shadow_binding", "let w = [1, 2, 3, 4]\n    let i = 3\n    if i < w.len() {\n        match Some([8]) {\n            Some(w) => print_i64(w[i]),\n            None => print_i64(0),\n        }\n    }"),
    ] {
        let src = format!("mod m\n\npub fn main()\n    uses [IO]\n{{\n    {body}\n}}\n");
        assert_traps(&format!("elide_{name}"), &src, 102);
    }
}

#[test]
fn sort_by_runs() {
    assert_runs("sort_by", &[("main.isr", SORT_BY.0)], SORT_BY.1);
}

#[cfg(target_os = "linux")]
#[test]
fn sort_by_is_clean_under_sanitizers() {
    assert_sanitized("sort_by", &[("main.isr", SORT_BY.0)], SORT_BY.1);
}

#[test]
fn sort_by_is_checked() {
    let mismatch = "E202_TYPE_MISMATCH";
    let body = |b: &str| format!("mod m\n\nfn lt(a: i64, b: i64) -> bool\n    uses [IO]\n{{\n    print(\"x\")\n    return a < b\n}}\n\nfn f() {{\n    {b}\n}}\n");
    let less = "|a: i64, b: i64| a < b";
    for (name, stmts, code) in [
        ("immutable", format!("let v = [1]\n    v.sort_by({less})"), "E203"),
        ("arity", "let mut v = [1]\n    v.sort_by()".to_string(), "E205"),
        ("one_param", "let mut v = [1]\n    v.sort_by(|a: i64| a < 1)".to_string(), mismatch),
        ("not_bool", "let mut v = [1]\n    v.sort_by(|a: i64, b: i64| a - b)".to_string(), mismatch),
        ("wrong_elem", "let mut v = [1]\n    v.sort_by(|a: str, b: str| true)".to_string(), mismatch),
        ("not_fn", "let mut v = [1]\n    v.sort_by(3)".to_string(), mismatch),
        ("capability", "let mut v = [1]\n    v.sort_by(lt)".to_string(), "E204"),
        ("secret", "let mut v = [secret(1)]\n    v.sort_by(|a: secret[i64], b: secret[i64]| a < b)".to_string(), "E217"),
        ("captured", format!("let mut v = [1]\n    v.sort_by(|a: i64, b: i64| a < v[0])"), "E256"),
    ] {
        assert_rejected(&format!("sort_by_{name}"), &body(&stmts), code);
    }
}

#[test]
fn user_defined_sort_by_wins() {
    let src = "mod m\n\ntrait S {\n    fn sort_by(self: Self, k: i64) -> i64\n}\n\nimpl S for vec[i64] {\n    fn sort_by(self: vec[i64], k: i64) -> i64 {\n        return self.len() + k\n    }\n}\n\npub fn main()\n    uses [IO]\n{\n    let v = [1, 2]\n    print_i64(v.sort_by(10))\n}\n";
    assert_runs("user_sort_by", &[("main.isr", src)], "12\n");
}

#[test]
fn a_trap_inside_a_comparator_stops_the_program() {
    assert_traps("sort_by_trap", &main_body("let mut v = [1, 2]\n    v.sort_by(|a: i64, b: i64| 10 / (a - a) > b)"), 106);
}

#[test]
fn prover_does_not_ignore_sort_by() {
    let src = "mod m\n\npub fn f() -> i64\n    post (r) => r == 2\n{\n    let mut v = [2, 1]\n    v.sort_by(|a: i64, b: i64| a < b)\n    return v[0]\n}\n";
    let out = isurus("sort_by_prove", &["prove"], src);
    assert!(text(&out).contains("[UNSUPPORTED] f"), "{}", text(&out));
}

#[test]
fn insert_remove_and_slice_run() {
    assert_runs("vec_edit", &[("main.isr", VEC_EDIT.0)], VEC_EDIT.1);
}

#[cfg(target_os = "linux")]
#[test]
fn insert_remove_and_slice_are_clean_under_sanitizers() {
    assert_sanitized("vec_edit", &[("main.isr", VEC_EDIT.0)], VEC_EDIT.1);
}

#[test]
fn insert_remove_and_slice_bounds_trap() {
    for (name, stmt) in [
        ("insert_past_end", "v.insert(3, 1)"),
        ("insert_negative", "v.insert(0 - 1, 1)"),
        ("remove_at_len", "let x = v.remove(2)"),
        ("remove_negative", "v.remove(0 - 1)"),
        ("slice_past_end", "let x = v[0..3]"),
        ("slice_backwards", "let x = v[2..1]"),
        ("slice_negative", "let x = v[0 - 1..1]"),
        ("slice_starts_past_end", "let x = v[3..3]"),
        // The bounds check on `v[1]` must survive the removal before it.
        ("index_after_remove", "if 1 < v.len() {\n        v.remove(0)\n        let x = v[1]\n    }"),
    ] {
        assert_traps(&format!("edit_{name}"), &main_body(&format!("let mut v = [1, 2]\n    {stmt}")), 102);
    }
}

#[test]
fn insert_remove_and_slice_are_checked() {
    let mismatch = "E202_TYPE_MISMATCH";
    let linear = "linear struct L { x: i64 }\nfn eat(l: L) {}\n";
    let body = |b: &str| format!("mod m\n\n{linear}\nfn f(s: secret[i64], u: untrusted[str]) {{\n    {b}\n}}\n");
    for (name, stmts, code) in [
        ("insert_immutable", "let v = [1]\n    v.insert(0, 1)", "E203"),
        ("remove_immutable", "let v = [1]\n    let x = v.remove(0)", "E203"),
        ("insert_arity", "let mut v = [1]\n    v.insert(0)", "E205"),
        ("insert_type", "let mut v = [1]\n    v.insert(0, \"a\")", mismatch),
        ("insert_untrusted", "let mut v = [\"a\"]\n    v.insert(0, u)", mismatch),
        ("insert_secret", "let mut v = [1]\n    v.insert(0, s)", mismatch),
        ("insert_at_secret", "let mut v = [1]\n    v.insert(s, 1)", "E217"),
        ("remove_at_secret", "let mut v = [1]\n    let x = v.remove(s)", "E217"),
        ("slice_at_secret", "let v = [1]\n    let x = v[0..s]", "E217"),
        ("slice_str", "let v = \"abc\"\n    let x = v[0..1]", "only a vec can be sliced"),
        ("slice_inclusive", "let v = [1]\n    let x = v[0..=1]", "range expressions"),
        ("slice_assign", "let mut v = [1]\n    v[0..1] = [2]", "E102"),
        ("slice_compound", "let mut v = [1]\n    v[0..1] += 2", "E102"),
        ("slice_element_assign", "let mut v = [1]\n    v[0..1][0] = 2", "E203"),
        ("slice_insert", "let mut v = [1]\n    v[0..1].insert(0, 2)", "E203"),
        ("slice_linear", "let v = vec[L]()\n    let x = v[0..0]", "linear"),
        ("insert_moves", "let mut v = vec[L]()\n    let l = L { x: 1 }\n    v.insert(0, l)\n    eat(l)", "E219"),
    ] {
        assert_rejected(&format!("edit_{name}"), &body(stmts), code);
    }
}

#[test]
fn user_defined_insert_and_remove_win() {
    let src = "mod m\n\ntrait S {\n    fn insert(self: Self, k: i64) -> i64\n    fn remove(self: Self) -> i64\n}\n\nimpl S for vec[i64] {\n    fn insert(self: vec[i64], k: i64) -> i64 {\n        return self.len() + k\n    }\n    fn remove(self: vec[i64]) -> i64 {\n        return 7\n    }\n}\n\npub fn main()\n    uses [IO]\n{\n    let v = [1, 2]\n    print_i64(v.insert(10))\n    print_i64(v.remove())\n}\n";
    assert_runs("user_insert", &[("main.isr", src)], "12\n7\n");
}

#[test]
fn prover_does_not_ignore_insert_or_remove() {
    let src = "mod m\n\npub fn f() -> i64\n    post (r) => r == 1\n{\n    let mut v = [1, 2]\n    let x = v.remove(0)\n    return v[0]\n}\n\npub fn g() -> i64\n    post (r) => r == 1\n{\n    let mut v = [1, 2]\n    if true { v.insert(0, 5) }\n    return v[0]\n}\n";
    let out = isurus("edit_prove", &["prove"], src);
    for name in ["f", "g"] {
        assert!(text(&out).contains(&format!("[UNSUPPORTED] {name}")), "{}", text(&out));
    }
}

#[test]
fn formatter_keeps_slices() {
    assert_formats(
        "fmt_slice",
        "mod m\n\nfn f(a: vec[i64]) {\n  let mut v=a\n  v.insert( 0,1 )\n  let x = v.remove(0)+v[ 1 .. v.len() - 1 ].len()\n}\n",
        "mod m\n\nfn f(a: vec[i64]) {\n    let mut v = a\n    v.insert(0, 1)\n    let x = v.remove(0) + v[1..v.len() - 1].len()\n}\n",
    );
}
