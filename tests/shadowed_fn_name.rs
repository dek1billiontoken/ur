use std::process::Command;

/// A local with the same name as a top-level function is the local.
#[test]
fn a_local_may_shadow_a_function_name() {
    let dir = std::env::temp_dir().join(format!("isurus_shadow_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("p.isr");
    std::fs::write(
        &file,
        "mod p\nfn name() -> str { return \"fn\" }\n\
         fn main() uses [IO] {\n let name: str = \"local\"\n print(name)\n}\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_isurus")).arg("run").arg(&file).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "local");
    std::fs::remove_dir_all(dir).unwrap();
}
