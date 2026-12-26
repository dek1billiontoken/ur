//! The example backend against its own specification: a private PostgreSQL, the
//! server built from `examples/backend_api/server.isr`, and `conformance.py`.

#[cfg(target_os = "linux")]
#[test]
fn example_backend_passes_its_conformance_test() {
    use std::process::Command;
    let has = |cmd: &str| Command::new("sh").arg("-c").arg(cmd).output().is_ok_and(|o| o.status.success());
    if !has("command -v python3 && command -v curl && test -x /usr/lib/postgresql/16/bin/initdb") {
        eprintln!("SKIP: needs python3, curl and PostgreSQL 16");
        return;
    }
    let out = Command::new("bash")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/backend_api/run.sh"))
        .arg("isurus")
        .env("ISURUS", env!("CARGO_BIN_EXE_isurus"))
        .env("SKIP_LOAD", "1")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("RESULT: PASS"), "{text}");
}
