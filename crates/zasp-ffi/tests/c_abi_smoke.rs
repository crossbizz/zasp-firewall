use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::process::Command;

fn shared_lib_filename() -> &'static str {
    if cfg!(target_os = "macos") {
        "libzasp_ffi.dylib"
    } else if cfg!(target_os = "windows") {
        "zasp_ffi.dll"
    } else {
        "libzasp_ffi.so"
    }
}

fn ensure_cdylib_built(manifest_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let deps_dir = exe
        .parent()
        .ok_or("unable to determine integration test deps dir")?;
    let profile_dir = deps_dir
        .parent()
        .ok_or("unable to determine cargo profile dir")?;
    let target_root = profile_dir
        .parent()
        .ok_or("unable to determine cargo target root")?;

    // Build cdylib/staticlib in an isolated target subdir so cargo never contends on the
    // workspace lock held by `cargo test`.
    let ffi_target_dir = target_root.join("ffi-smoke-build");
    let workspace_manifest = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("unable to locate workspace root")?
        .join("Cargo.toml");

    let cargo_bin = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let build_out = Command::new(cargo_bin)
        .arg("build")
        .arg("--manifest-path")
        .arg(&workspace_manifest)
        .arg("-p")
        .arg("zasp-ffi")
        .arg("--lib")
        .arg("--target-dir")
        .arg(&ffi_target_dir)
        .output()?;

    if !build_out.status.success() {
        let stderr = String::from_utf8_lossy(&build_out.stderr);
        return Err(format!("cargo build -p zasp-ffi --lib failed:\n{stderr}").into());
    }

    let lib_dir = ffi_target_dir.join("debug");
    let lib_file = lib_dir.join(shared_lib_filename());
    if !lib_file.exists() {
        return Err(format!("expected built FFI library at {}", lib_file.display()).into());
    }
    Ok(lib_dir)
}

#[test]
fn c_abi_smoke_program_compiles_links_and_passes() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("include");
    let c_source = manifest_dir.join("tests").join("c_smoke.c");
    let lib_dir = ensure_cdylib_built(&manifest_dir)?;

    let out_bin = std::env::temp_dir().join(format!("zasp_ffi_c_smoke_{}", std::process::id()));

    let mut compile = Command::new("cc");
    compile
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg(format!("-I{}", include_dir.display()))
        .arg(&c_source)
        .arg(format!("-L{}", lib_dir.display()))
        .arg("-lzasp_ffi")
        .arg(format!("-Wl,-rpath,{}", lib_dir.display()))
        .arg("-o")
        .arg(&out_bin);

    let compile_out = compile.output()?;
    if !compile_out.status.success() {
        let stderr = String::from_utf8_lossy(&compile_out.stderr);
        let stdout = String::from_utf8_lossy(&compile_out.stdout);
        return Err(format!("cc compilation failed:\nstdout: {stdout}\nstderr: {stderr}").into());
    }

    let run_out = Command::new(&out_bin).output()?;
    let _ = std::fs::remove_file(&out_bin);

    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "c_smoke binary failed (status={:?}):\nstdout: {stdout}\nstderr: {stderr}",
        run_out.status
    );
    assert!(
        stdout.contains("ALL CHECKS PASSED"),
        "unexpected c_smoke output: {stdout}"
    );
    Ok(())
}

#[test]
fn ffi_remote_config_kill_switch_and_null_safety() -> Result<(), Box<dyn std::error::Error>> {
    unsafe {
        let engine = zasp_ffi::zasp_engine_new();
        assert!(!engine.is_null());

        let dialect = CString::new("postgres")?;
        let sql = CString::new("SELECT * FROM users WHERE id = 1 OR 1=1")?;
        let inputs = CString::new(r#"["1 OR 1=1"]"#)?;

        let kill_json = r#"{"schema":"zasp.firewall.config/v1","version":3,"enabled":true,"kill_switch":true,"default_mode":"block","rules":{"sql_injection":{"mode":"block"}}}"#;
        let rc = zasp_ffi::zasp_engine_apply_remote_config_json(
            engine,
            kill_json.as_ptr().cast(),
            kill_json.len(),
        );
        assert_eq!(rc, 0);

        let allowed_ptr = zasp_ffi::zasp_engine_check_sql(
            engine,
            dialect.as_ptr(),
            sql.as_ptr(),
            inputs.as_ptr(),
        );
        let allowed_str = CStr::from_ptr(allowed_ptr).to_str()?.to_owned();
        zasp_ffi::zasp_string_free(allowed_ptr);
        assert!(
            allowed_str.contains("\"action\":\"allow\""),
            "expected kill switch allow, got {allowed_str}"
        );

        let enable_json = r#"{"schema":"zasp.firewall.config/v1","version":4,"enabled":true,"kill_switch":false,"default_mode":"block","rules":{"sql_injection":{"mode":"block"}}}"#;
        let rc2 = zasp_ffi::zasp_engine_apply_remote_config_json(
            engine,
            enable_json.as_ptr().cast(),
            enable_json.len(),
        );
        assert_eq!(rc2, 0);

        let blocked_ptr = zasp_ffi::zasp_engine_check_sql(
            engine,
            dialect.as_ptr(),
            sql.as_ptr(),
            inputs.as_ptr(),
        );
        let blocked_str = CStr::from_ptr(blocked_ptr).to_str()?.to_owned();
        zasp_ffi::zasp_string_free(blocked_ptr);
        assert!(
            blocked_str.contains("\"action\":\"block\""),
            "expected block after re-enable, got {blocked_str}"
        );

        zasp_ffi::zasp_engine_free(engine);
    }
    Ok(())
}
