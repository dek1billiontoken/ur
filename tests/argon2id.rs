//! `crypto_argon2id` against hashes from the reference implementation.

use std::process::{Command, Output};

const PRELUDE: &str = r#"mod argon
fn salt(first: i64, step: i64) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    for i in 0..16 { out.set(i, (first + i * step) as u8) }
    return out
}
fn show(p: str, s: bytes[16], memory_kib: u32, passes: u32) uses [IO] {
    print(crypto_bytes_to_hex(declassify(crypto_argon2id(secret(p), s, memory_kib, passes))))
}
"#;

fn run(name: &str, main: &str) -> Output {
    let dir = std::env::temp_dir().join(format!("isurus_argon2_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("argon.isr");
    std::fs::write(&file, format!("{PRELUDE}{main}")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("run").arg(&file).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn matches_the_reference_implementation() {
    let out = run(
        "known",
        r#"fn main() uses [IO] {
    show("password", salt(0, 1), 19456 as u32, 2 as u32)
    show("", salt(0, 0), 8 as u32, 1 as u32)
    show("รหัสผ่าน", salt(255, 0), 64 as u32, 3 as u32)
}
"#,
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        "39903a34cd393876436e671cd690dfe8ab9ce7b13459a7e04ec0e4f0694ddb0d\n\
         cfa0d2d242da6703d311d7eefc922e39cc60c9f4ec93a67d20995be541a06be4\n\
         2faf0c68b66a3320b232d355e5b638e2a8445a9d55ad42507b74299be73ded89\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_cost_out_of_range_stops_the_program() {
    for (name, cost) in [("mem", "7 as u32, 1 as u32"), ("max", "4194304 as u32, 1 as u32"), ("pass", "64 as u32, 0 as u32")] {
        let out = run(name, &format!("fn main() uses [IO] {{ show(\"p\", salt(0, 1), {cost}) }}\n"));
        assert_eq!(out.status.code(), Some(101), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty(), "{name}");
    }
}

#[test]
fn the_password_and_the_result_are_secret() {
    let out = run("plain", "fn main() uses [IO] { let h = crypto_argon2id(\"p\", salt(0, 1), 8 as u32, 1 as u32) }\n");
    assert!(!out.status.success());
    let out = run("leak", "fn main() uses [IO] { print(crypto_bytes_to_hex(crypto_argon2id(secret(\"p\"), salt(0, 1), 8 as u32, 1 as u32))) }\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("E2") || String::from_utf8_lossy(&out.stdout).contains("E2"));
    assert!(!out.status.success());
}
