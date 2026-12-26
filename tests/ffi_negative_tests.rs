use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "isurus_track8_ffi_neg_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_check(dir_name: &str, source: &str) -> (bool, String) {
    let dir = temp_dir(dir_name);
    let src = dir.join("case.isr");
    fs::write(&src, source).unwrap();

    let out = Command::new(isurus_bin())
        .args(["check", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
    (out.status.success(), combined)
}

#[test]
fn rejects_mixing_distinct_opaque_pointer_types() {
    let (ok, output) = run_check(
        "opaque_mismatch",
        r#"
mod neg_opaque_mismatch

opaque type MiniCtx
opaque type MiniCursor

#[link(lib = "mini_c_sdk")]
extern "C" {
    fn mini_ctx_create(name: c_str) -> Ptr[MiniCtx] uses [FFI("mini_c_sdk")]
    fn mini_cursor_pos(cursor: Ptr[MiniCursor]) -> i64 uses [FFI("mini_c_sdk")]
}

pub fn main() -> i64 uses [FFI("mini_c_sdk")] {
    let ctx: Ptr[MiniCtx] = mini_ctx_create("demo")
    return mini_cursor_pos(ctx)
}
"#,
    );
    assert!(
        !ok,
        "expected compile-time rejection when passing Ptr[MiniCtx] where Ptr[MiniCursor] expected, output:\n{}",
        output
    );
    assert!(
        output.contains("MiniCtx") || output.contains("MiniCursor") || output.contains("E202"),
        "expected diagnostic mentioning opaque type mismatch, got:\n{}",
        output
    );
}

#[test]
fn rejects_const_ptr_where_mut_ptr_required() {
    let (ok, output) = run_check(
        "ptr_to_mut_ptr",
        r#"
mod neg_ptr_to_mut_ptr

opaque type MiniCtx

#[link(lib = "mini_c_sdk")]
extern "C" {
    fn mini_ctx_create(name: c_str) -> Ptr[MiniCtx] uses [FFI("mini_c_sdk")]
    fn mini_ctx_destroy(ctx: MutPtr[MiniCtx]) -> unit uses [FFI("mini_c_sdk")]
}

pub fn main() -> unit uses [FFI("mini_c_sdk")] {
    let ctx: Ptr[MiniCtx] = mini_ctx_create("readonly")
    mini_ctx_destroy(ctx)
}
"#,
    );
    assert!(
        !ok,
        "expected compile-time rejection when passing Ptr[T] where MutPtr[T] required, output:\n{}",
        output
    );
    assert!(
        output.contains("MutPtr") || output.contains("Ptr") || output.contains("E202"),
        "expected diagnostic mentioning Ptr/MutPtr mismatch, got:\n{}",
        output
    );
}

#[test]
fn rejects_constructing_opaque_type_by_value() {
    let (ok, output) = run_check(
        "opaque_by_value",
        r#"
mod neg_opaque_by_value

opaque type MiniCtx

pub fn make_ctx() -> MiniCtx {
    return MiniCtx {}
}
"#,
    );
    assert!(
        !ok,
        "expected compile-time rejection when constructing opaque type by value, output:\n{}",
        output
    );
    assert!(
        output.contains("opaque") || output.contains("MiniCtx") || output.contains("E2"),
        "expected diagnostic mentioning opaque type construction error, got:\n{}",
        output
    );
}

#[test]
fn rejects_missing_ffi_capability_for_extern_c_call() {
    let (ok, output) = run_check(
        "missing_cap",
        r#"
mod neg_missing_cap

#[link(lib = "mini_c_sdk")]
extern "C" {
    fn mini_sum_variadic(count: c_int, ...) -> c_int uses [FFI("mini_c_sdk")]
}

pub fn main() -> c_int {
    return mini_sum_variadic(2, 1, 2)
}
"#,
    );
    assert!(
        !ok,
        "expected compile-time rejection when calling extern \"C\" fn without uses [FFI(\"mini_c_sdk\")], output:\n{}",
        output
    );
    assert!(
        output.contains("E204_MISSING_CAPABILITY") || output.contains("FFI(\"mini_c_sdk\")"),
        "expected E204_MISSING_CAPABILITY diagnostic, got:\n{}",
        output
    );
}

#[test]
fn rejects_linker_flag_injection_in_link_attribute() {
    let (ok, output) = run_check(
        "linker_injection",
        r#"
mod neg_linker_injection

#[link(lib = "-Wl,-rpath,/evil")]
extern "C" {
    fn evil_fn() -> c_int uses [FFI("evil")]
}

pub fn main() -> c_int uses [FFI("evil")] {
    return evil_fn()
}
"#,
    );
    assert!(
        !ok,
        "expected compile-time rejection of linker flag injection in #[link(lib = \"-Wl,-rpath,/evil\")], output:\n{}",
        output
    );
    assert!(
        output.contains("-Wl") || output.contains("link") || output.contains("flag") || output.contains("E"),
        "expected diagnostic mentioning invalid link attribute / flag injection, got:\n{}",
        output
    );
}

#[test]
fn rejects_managed_types_inside_repr_c_struct() {
    let (ok_vec, output_vec) = run_check(
        "repr_c_vec",
        r#"
mod neg_repr_c_vec

#[repr(C)]
struct BadVecStruct {
    items: Vec[i64],
}

pub fn main() -> i64 {
    return 0
}
"#,
    );
    assert!(
        !ok_vec,
        "expected compile-time rejection of Vec[i64] inside #[repr(C)] struct, output:\n{}",
        output_vec
    );
    assert!(
        output_vec.contains("repr(C)") || output_vec.contains("Vec") || output_vec.contains("FFI") || output_vec.contains("E"),
        "expected diagnostic mentioning non-FFI-safe field Vec[i64], got:\n{}",
        output_vec
    );

    let (ok_str, output_str) = run_check(
        "repr_c_str",
        r#"
mod neg_repr_c_str

#[repr(C)]
struct BadStrStruct {
    label: str,
}

pub fn main() -> i64 {
    return 0
}
"#,
    );
    assert!(
        !ok_str,
        "expected compile-time rejection of str inside #[repr(C)] struct, output:\n{}",
        output_str
    );
    assert!(
        output_str.contains("repr(C)") || output_str.contains("str") || output_str.contains("FFI") || output_str.contains("E"),
        "expected diagnostic mentioning non-FFI-safe field str, got:\n{}",
        output_str
    );
}
