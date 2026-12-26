use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_attest_{}_{}", tag, std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn sample_src() -> &'static str {
    r#"
mod attest_demo

pub fn add_one(x: i64) -> i64
    pre x >= 0
    post (r) => r == x + 1
{
    return x + 1
}

pub fn prop_id(x: i64) -> i64
    pre x >= -10 && x <= 10
    post (r) => r == x
{
    return x
}

fn main() -> i64 {
    return 0
}
"#
}

#[test]
fn attest_unsigned_verify_and_source_digest() {
    let dir = tmp_dir("unsigned");
    let src_path = dir.join("sample.isr");
    fs::write(&src_path, sample_src()).unwrap();

    let out = Command::new(isurus_bin())
        .args(["attest"])
        .arg(&src_path)
        .output()
        .expect("attest create");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert!(text.contains("schema = \"isurus.attest/v1\""), "{}", text);
    assert!(text.contains("module = \"attest_demo\""), "{}", text);
    assert!(text.contains("functions = 3"), "{}", text);
    assert!(text.contains("pre_contracts = 2"), "{}", text);
    assert!(text.contains("post_contracts = 2"), "{}", text);
    assert!(text.contains("properties = 1"), "{}", text);
    assert!(!text.contains("[signature]"), "{}", text);

    let att_path = dir.join("sample.attest");
    fs::write(&att_path, &text).unwrap();

    // Unsigned attestations are not accepted by default.
    let rejected = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&att_path)
        .arg(&src_path)
        .output()
        .expect("verify unsigned");
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("unsigned"));

    // With --allow-unsigned the digest check passes and reports JSON.
    let ok = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&att_path)
        .arg(&src_path)
        .args(["--allow-unsigned", "--ai"])
        .output()
        .expect("verify unsigned allowed");
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let json = String::from_utf8_lossy(&ok.stdout);
    assert!(json.contains("\"ok\":true"), "{}", json);
    assert!(json.contains("\"module\":\"attest_demo\""), "{}", json);
    assert!(json.contains("\"signed\":false"), "{}", json);
    assert!(json.contains("\"source_checked\":true"), "{}", json);

    // A modified source file must fail the digest check.
    let changed = dir.join("changed.isr");
    fs::write(&changed, format!("{} ", sample_src())).unwrap();
    let mismatch = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&att_path)
        .arg(&changed)
        .args(["--allow-unsigned", "--ai"])
        .output()
        .expect("verify mismatch");
    assert!(!mismatch.status.success());
    let mismatch_json = String::from_utf8_lossy(&mismatch.stdout);
    assert!(mismatch_json.contains("\"ok\":false"), "{}", mismatch_json);
    assert!(
        mismatch_json.contains("sha256 mismatch"),
        "{}",
        mismatch_json
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn attest_signed_verifies_and_detects_tampering() {
    let dir = tmp_dir("signed");
    let src_path = dir.join("sample.isr");
    let key_path = dir.join("key.toml");
    let att_path = dir.join("sample.attest");
    fs::write(&src_path, sample_src()).unwrap();

    let keygen = Command::new(isurus_bin())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .expect("keygen");
    assert!(
        keygen.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let create = Command::new(isurus_bin())
        .args(["attest"])
        .arg(&src_path)
        .args(["--key"])
        .arg(&key_path)
        .args(["--out"])
        .arg(&att_path)
        .output()
        .expect("attest signed");
    assert!(
        create.status.success(),
        "attest stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let signed_text = fs::read_to_string(&att_path).unwrap();
    assert!(signed_text.contains("[signature]"), "{}", signed_text);
    assert!(
        signed_text.contains("algorithm = \"ML-DSA-65\""),
        "{}",
        signed_text
    );

    let verify = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&att_path)
        .arg(&src_path)
        .args(["--ai"])
        .output()
        .expect("verify signed");
    assert!(
        verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_json.contains("\"ok\":true"), "{}", verify_json);
    assert!(verify_json.contains("\"signed\":true"), "{}", verify_json);
    assert!(
        verify_json.contains("\"algorithm\":\"ML-DSA-65\""),
        "{}",
        verify_json
    );
    assert!(
        verify_json.contains("\"key_fingerprint\":\""),
        "{}",
        verify_json
    );

    // Tampering with the signed body must break verification.
    let tampered = dir.join("tampered.attest");
    let mutated = signed_text.replace("functions = 3", "functions = 4");
    assert_ne!(mutated, signed_text);
    fs::write(&tampered, mutated).unwrap();
    let bad = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&tampered)
        .arg(&src_path)
        .args(["--ai"])
        .output()
        .expect("verify tampered");
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stdout).contains("signature verification failed"),
        "{}",
        String::from_utf8_lossy(&bad.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_attest_tool_returns_unsigned_json() {
    let mut child = Command::new(isurus_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isurus mcp");
    let requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"isurus_attest","arguments":{"code":"mod mcp_att\npub fn f(x: i64) -> i64\n    pre x >= 0\n    post (r) => r >= 0\n{\n    return x\n}\n"}}}"#,
        "\n"
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait mcp");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "got:\n{}", stdout);
    assert!(lines[0].contains("\"isurus_attest\""), "{}", lines[0]);
    assert!(
        lines[1].contains("\\\"schema\\\":\\\"isurus.attest/v1\\\""),
        "{}",
        lines[1]
    );
    assert!(lines[1].contains("\"isError\":false"), "{}", lines[1]);
}

#[test]
fn attest_signs_with_isurus_signing_key_env_and_ai_json() {
    let dir = tmp_dir("envkey");
    let src_path = dir.join("sample.isr");
    let key_path = dir.join("key.toml");
    let att_path = dir.join("sample.attest");
    fs::write(&src_path, sample_src()).unwrap();

    let keygen = Command::new(isurus_bin())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .expect("keygen");
    assert!(keygen.status.success());

    let create = Command::new(isurus_bin())
        .args(["attest"])
        .arg(&src_path)
        .args(["--ai", "--out"])
        .arg(&att_path)
        .env("ISURUS_SIGNING_KEY", &key_path)
        .output()
        .expect("attest env key");
    assert!(
        create.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let json = String::from_utf8_lossy(&create.stdout);
    assert!(json.contains("\"schema\":\"isurus.attest/v1\""), "{}", json);
    assert!(json.contains("\"signed\":true"), "{}", json);
    assert!(json.contains("\"key_fingerprint\":\""), "{}", json);
    let written = fs::read_to_string(&att_path).unwrap();
    assert!(written.contains("[signature]"), "{}", written);

    let verify = Command::new(isurus_bin())
        .args(["attest", "--verify"])
        .arg(&att_path)
        .arg(&src_path)
        .output()
        .expect("verify env key");
    assert!(
        verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let human = String::from_utf8_lossy(&verify.stdout);
    assert!(human.contains("attestation: ok"), "{}", human);
    assert!(human.contains("ML-DSA-65"), "{}", human);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_first_use_builds_the_signing_helper_safely() {
    // A fresh home directory, so every process has to build the helper itself.
    let dir = tmp_dir("race");
    let children: Vec<_> = (0..4)
        .map(|i| {
            Command::new(isurus_bin())
                .args(["keygen", "--out"])
                .arg(dir.join(format!("key{i}.toml")))
                .env("HOME", &dir)
                .env("USERPROFILE", &dir)
                .stderr(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("keygen")
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    let _ = fs::remove_dir_all(&dir);
}
