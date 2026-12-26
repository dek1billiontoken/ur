use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn isurus_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_isurus"))
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "isurus_pkg_inc_e2e_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_isurus(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(isurus_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("failed to run isurus")
}

#[test]
fn pkg_add_lock_tamper_and_remove_e2e() {
    let root = fresh_temp_dir("pkg");
    let lib_dir = root.join("mathlib");
    let app_dir = root.join("app");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::create_dir_all(app_dir.join("src")).unwrap();

    fs::write(
        lib_dir.join("isurus.toml"),
        "[package]\nname = \"mathlib\"\nversion = \"0.1.0\"\nentry = \"lib.isr\"\n",
    )
    .unwrap();
    fs::write(
        lib_dir.join("lib.isr"),
        "mod mathlib\npub fn add_magic(x: i64) -> i64 {\n    return x + 40\n}\n",
    )
    .unwrap();

    fs::write(
        app_dir.join("isurus.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n",
    )
    .unwrap();
    fs::write(
        app_dir.join("src/main.isr"),
        "mod main\nimport mathlib\npub fn main() uses [IO] {\n    print_i64(add_magic(2))\n}\n",
    )
    .unwrap();

    // 1. isurus add mathlib --path ../mathlib
    let add_out = run_isurus(&app_dir, &["add", "mathlib", "--path", "../mathlib"]);
    assert!(
        add_out.status.success(),
        "isurus add failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );
    let toml_text = fs::read_to_string(app_dir.join("isurus.toml")).unwrap();
    assert!(toml_text.contains("mathlib"), "isurus.toml missing mathlib:\n{}", toml_text);
    let lock_text = fs::read_to_string(app_dir.join("isurus.lock")).unwrap();
    assert!(lock_text.contains("sha256:"), "isurus.lock missing sha256:\n{}", lock_text);

    // 2. isurus check --locked & isurus build --locked
    let chk = run_isurus(&app_dir, &["check", "--locked", "src/main.isr"]);
    assert!(
        chk.status.success(),
        "isurus check --locked failed:\n{}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let bin_path = app_dir.join("app_bin");
    let bld = run_isurus(
        &app_dir,
        &["build", "--locked", "src/main.isr", "-o", bin_path.to_str().unwrap()],
    );
    assert!(
        bld.status.success(),
        "isurus build --locked failed:\n{}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let run_out = Command::new(&bin_path).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "42");

    // 3. Tampering dependency must fail --locked
    fs::write(
        lib_dir.join("lib.isr"),
        "mod mathlib\npub fn add_magic(x: i64) -> i64 {\n    return x + 99\n}\n",
    )
    .unwrap();
    let tampered = run_isurus(&app_dir, &["check", "--locked", "src/main.isr"]);
    assert!(
        !tampered.status.success(),
        "expected tampered dependency to fail --locked"
    );

    // Restore and verify remove
    fs::write(
        lib_dir.join("lib.isr"),
        "mod mathlib\npub fn add_magic(x: i64) -> i64 {\n    return x + 40\n}\n",
    )
    .unwrap();
    let rm_out = run_isurus(&app_dir, &["remove", "mathlib"]);
    assert!(
        rm_out.status.success(),
        "isurus remove failed:\n{}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    let toml_after = fs::read_to_string(app_dir.join("isurus.toml")).unwrap();
    assert!(!toml_after.contains("mathlib"), "mathlib still in isurus.toml:\n{}", toml_after);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn incremental_build_cache_hit_invalidation_and_no_cache() {
    let root = fresh_temp_dir("inc");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("isurus.toml"),
        "[package]\nname = \"incdemo\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/helper.isr"),
        "mod helper\npub fn version_tag() -> str {\n    return \"v1\"\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main.isr"),
        "mod main\nimport helper\npub fn main() uses [IO] {\n    print(version_tag())\n}\n",
    )
    .unwrap();

    let bin_path = root.join("inc_bin");

    // 1. Cold build
    let t0 = Instant::now();
    let cold = run_isurus(
        &root,
        &["build", "src/main.isr", "-o", bin_path.to_str().unwrap()],
    );
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        cold.status.success(),
        "cold build failed:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let out1 = Command::new(&bin_path).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out1.stdout).trim(), "v1");

    // 2. Cached build (must hit cache and skip C compilation)
    let t1 = Instant::now();
    let cached = run_isurus(
        &root,
        &["build", "src/main.isr", "-o", bin_path.to_str().unwrap()],
    );
    let cached_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(cached.status.success());
    let cached_stderr = String::from_utf8_lossy(&cached.stderr);
    assert!(
        cached_stderr.contains("cached"),
        "expected cached build message in stderr, got: {}",
        cached_stderr
    );
    let out2 = Command::new(&bin_path).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "v1");

    // 3. Edit imported module -> invalidates cache and updates output
    fs::write(
        root.join("src/helper.isr"),
        "mod helper\npub fn version_tag() -> str {\n    return \"v2\"\n}\n",
    )
    .unwrap();
    let rebuilt = run_isurus(
        &root,
        &["build", "src/main.isr", "-o", bin_path.to_str().unwrap()],
    );
    assert!(rebuilt.status.success());
    let out3 = Command::new(&bin_path).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out3.stdout).trim(), "v2");

    // 4. --no-cache bypasses cache cleanly
    let nocache = run_isurus(
        &root,
        &[
            "build",
            "--no-cache",
            "src/main.isr",
            "-o",
            bin_path.to_str().unwrap(),
        ],
    );
    assert!(nocache.status.success());
    assert!(
        !String::from_utf8_lossy(&nocache.stderr).contains("cached build"),
        "--no-cache should bypass cache"
    );

    eprintln!(
        "incremental_build_e2e: cold={:.1}ms cached={:.1}ms",
        cold_ms, cached_ms
    );
    let _ = fs::remove_dir_all(&root);
}

/// A changed compiler flag must not reuse a binary built without it.
#[test]
fn build_cache_depends_on_compiler_flags() {
    let root = fresh_temp_dir("ccflags");
    fs::write(root.join("a.isr"), "mod a\nfn main() uses [IO] {\n    print(\"ok\")\n}\n").unwrap();
    let build = |flags: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_isurus"));
        cmd.current_dir(&root).args(["build", "a.isr", "-o", "a_bin"]);
        cmd.env_remove("ISURUS_CC_FLAGS").env_remove("ISURUS_NO_CACHE");
        if let Some(f) = flags {
            cmd.env("ISURUS_CC_FLAGS", f);
        }
        let out = cmd.output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{err}");
        err.contains("cached build")
    };
    assert!(!build(None));
    assert!(build(None), "the same build is reused");
    assert!(!build(Some("-DISURUS_CACHE_PROBE=1")), "new flags rebuild");
    assert!(build(Some("-DISURUS_CACHE_PROBE=1")), "the same flags are reused");
    assert!(build(None), "going back finds the first build");
    let _ = fs::remove_dir_all(&root);
}
