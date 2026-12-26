//! Temporaries of a `match` or `for` head are released when the body returns early.

use std::path::PathBuf;
use std::process::Command;

const PROGRAM: &str = r#"mod early_exit
fn f(v: vec[i64], s: str) -> res[vec[i64], str] { if v.len() > 90 { return Err(s) }
    return Ok(v) }
fn a() -> i64 { match f([1, 2], f"x{1}") { Ok(_) => return 1, Err(_) => return 2 } }
fn b() -> i64 { match f([1, 2], f"x{1}") { Ok(v) => { return v.len() }
    Err(e) => { return str_len(e) } } }
fn c() -> i64 { if f([1], "a").is_ok() { return 1 }
    return 2 }
fn d() -> res[i64, str] { let r = f([1, 2, 3], "q")?
    return Ok(r.len()) }
fn e() -> i64 { match f([1, 2], f"x{1}") { Ok(v) => { let n = v.len()
        if n > 1 { return n } }
    Err(_) => {} }
    return 0 }
fn g() -> i64 { for x in [1, 2, 3] { match f([x], "z") { Ok(v) => { if v[0] == 2 { return 5 } }
        Err(_) => { break } } }
    return 0 }
fn h() -> i64 { for x in f([4, 5], f"x{1}").unwrap_or([]) { return x }
    return 0 }
fn i2() -> i64 { for x in 0..f([4, 5], f"x{1}").unwrap_or([]).len() { return x + 1 }
    return 0 }
fn j(o: opt[vec[i64]]) -> i64 { match o { Some(v) => { return v.len() }
    None => return 0 } }
fn mk(n: i64) -> map[str, vec[i64]] { let mut m = map[str, vec[i64]]()
    m.set(f"k{n}", [n])
    return m }
fn k() -> i64 { for (a, b) in mk(f([1], "q").unwrap_or([]).len()) { return b[0] + str_len(a) }
    return 0 }
fn l() -> res[i64, str] { match f([1, 2], f"x{1}") { Ok(v) => { let w = f(v, f"y{2}")?
        return Ok(w.len()) }
    Err(e) => return Err(e) } }
fn main() uses [IO] { print_i64(a() + b() + c() + d().unwrap_or(0) + e() + g() + h() + i2() + j(Some([1, 2])) + k() + l().unwrap_or(0))
    print_i64(rc_live()) }
"#;

#[test]
fn temporaries_are_released_when_an_arm_or_loop_body_returns() {
    let dir: PathBuf = std::env::temp_dir().join(format!("isurus_early_exit_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("early_exit.isr");
    std::fs::write(&src, PROGRAM).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("run").arg(&src).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    // The second line is rc_live(): buffers still allocated at the end.
    assert_eq!(text, "26\n0\n", "{}", String::from_utf8_lossy(&out.stderr));
}
