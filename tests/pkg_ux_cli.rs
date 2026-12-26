use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempProject {
    dir: PathBuf,
}

impl TempProject {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_pkg_ux_cli_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("deps")).expect("create deps dir");
        fs::create_dir_all(dir.join("src")).expect("create src dir");
        fs::write(
            dir.join("src/main.isr"),
            "mod demo_app\npub fn main() uses [IO] {\n  print(\"ok\")\n}\n",
        )
        .expect("write src/main.isr");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn write_manifest(&self, content: &str) {
        fs::write(self.dir.join("isurus.toml"), content).expect("write isurus.toml");
    }

    fn read_manifest(&self) -> String {
        fs::read_to_string(self.dir.join("isurus.toml"))
            .expect("read isurus.toml")
            .replace("\r\n", "\n")
    }

    fn write_dep(&self, rel_path: &str, content: &str) {
        let p = self.dir.join(rel_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create dep parent dir");
        }
        fs::write(p, content).expect("write dep file");
    }

    fn lockfile_path(&self) -> PathBuf {
        self.dir.join("isurus.lock")
    }

    fn read_lockfile(&self) -> String {
        fs::read_to_string(self.lockfile_path())
            .expect("read isurus.lock")
            .replace("\r\n", "\n")
    }
}

impl Drop for TempProject {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const BASE_MANIFEST: &str = "\
# Project manifest comment
[package]
name = \"demo_app\"
version = \"0.1.0\"
entry = \"src/main.isr\"

[dependencies]
# Keep this comment
";

const HELPER_READ_ONLY: &str = "\
mod helper
pub fn read_it() -> i64 uses [FS.Read] { return 1 }
";

const HELPER_ESCALATED: &str = "\
mod helper
pub fn read_it() -> i64 uses [FS.Read, Net.Connect] { return 1 }
";

#[test]
fn add_dry_run_does_not_modify_manifest() {
    let proj = TempProject::new("add_dry_run");
    proj.write_manifest(BASE_MANIFEST);
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    let out = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["add", "helper", "--path", "deps/helper.isr", "--dry-run"])
        .output()
        .expect("run isurus add --dry-run");

    assert!(
        out.status.success(),
        "stderr: {}",
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("dry-run: would add dependency 'helper' = \"deps/helper.isr\""),
        "unexpected stdout:\n{}",
        stdout
    );
    assert_eq!(
        proj.read_manifest(),
        BASE_MANIFEST,
        "dry-run must not modify isurus.toml"
    );
}

#[test]
fn add_path_dep_adds_entry_and_preserves_comments() {
    let proj = TempProject::new("add_path_dep");
    proj.write_manifest(BASE_MANIFEST);
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    let out = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["add", "helper", "--path", "deps/helper.isr"])
        .output()
        .expect("run isurus add");

    assert!(
        out.status.success(),
        "stderr: {}",
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("added dependency 'helper' = \"deps/helper.isr\""),
        "unexpected stdout:\n{}",
        stdout
    );

    let manifest = proj.read_manifest();
    assert!(
        manifest.contains("# Project manifest comment"),
        "top-level comment must be preserved:\n{}",
        manifest
    );
    assert!(
        manifest.contains("# Keep this comment"),
        "dependencies section comment must be preserved:\n{}",
        manifest
    );
    assert!(
        manifest.contains("helper = \"deps/helper.isr\""),
        "expected plain string path dep in isurus.toml:\n{}",
        manifest
    );
}

#[test]
fn update_dry_run_reports_cap_diff_without_creating_or_modifying_lockfile() {
    let proj = TempProject::new("update_dry_run");
    proj.write_manifest(&format!(
        "{}\nhelper = \"deps/helper.isr\"\n",
        BASE_MANIFEST.trim_end()
    ));
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    // Case A: no isurus.lock yet -> reports diff and does not create isurus.lock.
    let dry_new = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["update", "--dry-run"])
        .output()
        .expect("run isurus update --dry-run (no lockfile)");

    assert!(
        dry_new.status.success(),
        "stderr: {}",
        stderr_norm(&dry_new)
    );
    let dry_new_out = stdout_norm(&dry_new);
    assert!(
        dry_new_out.contains("capability diff (1 changed):"),
        "unexpected stdout:\n{}",
        dry_new_out
    );
    assert!(
        dry_new_out.contains("helper: +FS.Read"),
        "expected +FS.Read diff in stdout:\n{}",
        dry_new_out
    );
    assert!(
        dry_new_out.contains("dry-run: 0 -> 1 dependencies (0 removed)"),
        "expected dry-run summary in stdout:\n{}",
        dry_new_out
    );
    assert!(
        !proj.lockfile_path().exists(),
        "update --dry-run must not create isurus.lock"
    );

    // Create initial lockfile, then escalate helper and re-run --dry-run.
    let init = Command::new(isurus_bin())
        .current_dir(proj.path())
        .arg("update")
        .output()
        .expect("run initial isurus update");
    assert!(init.status.success(), "stderr: {}", stderr_norm(&init));
    let original_lock = proj.read_lockfile();

    proj.write_dep("deps/helper.isr", HELPER_ESCALATED);

    let dry_mod = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["update", "--dry-run"])
        .output()
        .expect("run isurus update --dry-run (existing lockfile)");

    assert!(
        dry_mod.status.success(),
        "stderr: {}",
        stderr_norm(&dry_mod)
    );
    let dry_mod_out = stdout_norm(&dry_mod);
    assert!(
        dry_mod_out.contains("capability diff (1 changed):"),
        "unexpected stdout:\n{}",
        dry_mod_out
    );
    assert!(
        dry_mod_out.contains("helper: !Net.Connect"),
        "expected Net.Connect escalation diff in stdout:\n{}",
        dry_mod_out
    );
    assert!(
        dry_mod_out.contains("dry-run: 1 -> 1 dependencies (0 removed)"),
        "expected dry-run summary in stdout:\n{}",
        dry_mod_out
    );
    assert_eq!(
        proj.read_lockfile(),
        original_lock,
        "update --dry-run must not modify existing isurus.lock"
    );
}

#[test]
fn update_writes_lockfile() {
    let proj = TempProject::new("update_write_lock");
    proj.write_manifest(&format!(
        "{}\nhelper = \"deps/helper.isr\"\n",
        BASE_MANIFEST.trim_end()
    ));
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    let out = Command::new(isurus_bin())
        .current_dir(proj.path())
        .arg("update")
        .output()
        .expect("run isurus update");

    assert!(
        out.status.success(),
        "stderr: {}",
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("capability diff (1 changed):"),
        "unexpected stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("helper: +FS.Read"),
        "unexpected stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("updated 0 -> 1 dependencies in isurus.lock (0 removed)"),
        "unexpected stdout:\n{}",
        stdout
    );

    assert!(
        proj.lockfile_path().is_file(),
        "isurus update must create isurus.lock"
    );
    let lock = proj.read_lockfile();
    assert!(lock.contains("[[dependency]]"), "missing [[dependency]] in:\n{}", lock);
    assert!(lock.contains("name = \"helper\""), "missing dep name in:\n{}", lock);
    assert!(lock.contains("path = \"deps/helper.isr\""), "missing dep path in:\n{}", lock);
    assert!(
        lock.contains("capabilities = [\"FS.Read\"]"),
        "missing FS.Read capability in:\n{}",
        lock
    );
    assert!(lock.contains("checksum = \"sha256:"), "missing sha256 checksum in:\n{}", lock);
}

#[test]
fn update_fail_on_escalation_exits_nonzero_when_dep_adds_capability() {
    let proj = TempProject::new("update_fail_escalation");
    proj.write_manifest(&format!(
        "{}\nhelper = \"deps/helper.isr\"\n",
        BASE_MANIFEST.trim_end()
    ));
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    let init = Command::new(isurus_bin())
        .current_dir(proj.path())
        .arg("update")
        .output()
        .expect("run initial isurus update");
    assert!(init.status.success(), "stderr: {}", stderr_norm(&init));
    let original_lock = proj.read_lockfile();

    // Add Net.Connect capability to helper.
    proj.write_dep("deps/helper.isr", HELPER_ESCALATED);

    // With --dry-run --fail-on-escalation: exits non-zero and preserves isurus.lock.
    let dry_esc = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["update", "--dry-run", "--fail-on-escalation"])
        .output()
        .expect("run isurus update --dry-run --fail-on-escalation");

    assert!(
        !dry_esc.status.success(),
        "expected non-zero exit on capability escalation"
    );
    let dry_stdout = stdout_norm(&dry_esc);
    let dry_stderr = stderr_norm(&dry_esc);
    assert!(
        dry_stdout.contains("helper: !Net.Connect"),
        "expected escalation diff in stdout:\n{}",
        dry_stdout
    );
    assert!(
        dry_stderr.contains("capability escalation detected (--fail-on-escalation)"),
        "expected escalation error in stderr:\n{}",
        dry_stderr
    );
    assert_eq!(
        proj.read_lockfile(),
        original_lock,
        "--dry-run --fail-on-escalation must not modify isurus.lock"
    );

    // Without --dry-run: also exits non-zero on escalation and preserves isurus.lock.
    let esc = Command::new(isurus_bin())
        .current_dir(proj.path())
        .arg("update")
        .arg("--fail-on-escalation")
        .output()
        .expect("run isurus update --fail-on-escalation");

    assert!(
        !esc.status.success(),
        "expected non-zero exit on capability escalation"
    );
    let esc_stdout = stdout_norm(&esc);
    let esc_stderr = stderr_norm(&esc);
    assert!(
        esc_stdout.contains("helper: !Net.Connect"),
        "expected escalation diff in stdout:\n{}",
        esc_stdout
    );
    assert!(
        !esc_stdout.contains("updated "),
        "must not report isurus.lock updated on escalation failure:\n{}",
        esc_stdout
    );
    assert!(
        esc_stderr.contains("capability escalation detected (--fail-on-escalation)"),
        "expected escalation error in stderr:\n{}",
        esc_stderr
    );
    assert_eq!(
        proj.read_lockfile(),
        original_lock,
        "--fail-on-escalation must not modify isurus.lock"
    );
}

#[test]
fn remove_existing_dep_removes_entry_cleanly() {
    let proj = TempProject::new("remove_existing");
    proj.write_manifest(&format!(
        "{}\nhelper = \"deps/helper.isr\"\n",
        BASE_MANIFEST.trim_end()
    ));
    proj.write_dep("deps/helper.isr", HELPER_READ_ONLY);

    let out = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["remove", "helper"])
        .output()
        .expect("run isurus remove helper");

    assert!(
        out.status.success(),
        "stderr: {}",
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("removed dependency 'helper' from"),
        "unexpected stdout:\n{}",
        stdout
    );

    let manifest = proj.read_manifest();
    assert!(
        !manifest.contains("helper = \"deps/helper.isr\""),
        "dependency line should be removed:\n{}",
        manifest
    );
    assert!(
        manifest.contains("# Project manifest comment"),
        "top-level comment should remain:\n{}",
        manifest
    );
    assert!(
        manifest.contains("# Keep this comment"),
        "dependencies comment should remain:\n{}",
        manifest
    );
}

#[test]
fn remove_nonexistent_dep_exits_nonzero() {
    let proj = TempProject::new("remove_nonexistent");
    proj.write_manifest(BASE_MANIFEST);

    let out = Command::new(isurus_bin())
        .current_dir(proj.path())
        .args(["remove", "nonexistent"])
        .output()
        .expect("run isurus remove nonexistent");

    assert!(
        !out.status.success(),
        "removing a missing dependency must exit non-zero"
    );
    let stderr = stderr_norm(&out);
    assert!(
        stderr.contains("dependency 'nonexistent' not found in"),
        "unexpected stderr:\n{}",
        stderr
    );
    assert_eq!(
        proj.read_manifest(),
        BASE_MANIFEST,
        "failed remove must not modify isurus.toml"
    );
}
