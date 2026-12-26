//! Trait methods in the C backend: temporaries used as receivers, methods that
//! return structs, and `pre` / `post` contracts.

use std::fs;
use std::process::{Command, Output};

const TYPES: &str = r#"mod main
trait Ops {
    fn total(self: Self) -> i64
    fn grow(self: Self, by: i64) -> Self
    fn label(self: Self) -> str
}
struct Q { k: vec[i64], n: str }
fn add(v: vec[i64], x: i64) -> vec[i64] {
    let mut w = v
    w.push(x)
    return w
}
impl Ops for Q {
    fn total(self: Q) -> i64 { return self.k.len() + str_len(self.n) }
    fn grow(self: Q, by: i64) -> Q { return Q { k: add(self.k, by), n: str_concat(self.n, i64_to_str(by)) } }
    fn label(self: Q) -> str { return self.n }
}
fn mk() -> Q { return Q { k: [1, 2], n: str_concat("a", i64_to_str(7)) } }
"#;

const CONTRACTS: &str = r#"mod main
trait Div { fn div(self: Self, by: i64) -> i64 }
struct Q { n: i64 }
impl Div for Q {
    fn div(self: Q, by: i64) -> i64
        pre by != 0
        post(r) => r > 0
    { return self.n / by }
}
fn through_dyn(o: dyn Div, by: i64) -> i64 { return o.div(by) }
"#;

fn run(name: &str, src: &str) -> Output {
    let d = std::env::temp_dir().join(format!("isurus_tm_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("main.isr"), src).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_isurus"))
        .current_dir(&d)
        .args(["run", "main.isr", "--allow", "IO"])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&d);
    o
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

#[test]
fn temporary_receivers_are_released() {
    let src = format!(
        r#"{TYPES}
fn go() -> i64 {{
    let mut n = mk().total()
    n += mk().grow(3).grow(4).total()
    n += str_len(mk().grow(5).label())
    if mk().total() > 3 && mk().grow(1).total() > 4 {{ n += 1 }}
    let q = mk().grow(3)
    n += q.total() + q.grow(2).total() + str_len(q.label())
    return n
}}
fn main() -> i64
    uses [IO]
{{
    let first = go()
    let live = rc_live()
    for i in 0..20 {{ let n = go() }}
    print(f"{{first}} {{rc_live() - live}}")
    return 0
}}
"#
    );
    let o = run("temps", &src);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "33 0\n");
}

#[test]
fn contracts_on_trait_methods_are_checked() {
    let body = |call: &str| {
        format!("{CONTRACTS}fn main() -> i64\n    uses [IO]\n{{\n    print(i64_to_str({call}))\n    return 0\n}}\n")
    };
    let ok = run("ok", &body("through_dyn(Q { n: 4 }, 2)"));
    assert_eq!(text(&ok.stdout), "2\n", "{}", text(&ok.stderr));
    for (name, call, clause) in [
        ("pre", "Q { n: 4 }.div(0)", "[pre]"),
        ("pre_dyn", "through_dyn(Q { n: 4 }, 0)", "[pre]"),
        ("post", "Q { n: 4 }.div(0 - 2)", "[post]"),
        ("post_dyn", "through_dyn(Q { n: 4 }, 0 - 2)", "[post]"),
    ] {
        let o = run(name, &body(call));
        assert_eq!(o.status.code(), Some(101), "{name}: {}", text(&o.stderr));
        assert!(text(&o.stderr).contains(clause), "{name}: {}", text(&o.stderr));
    }
}
