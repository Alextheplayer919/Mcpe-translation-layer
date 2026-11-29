use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring, JNI_TRUE};
use jni::JNIEnv;
use serde_json::json;

use crate::inspector::{
    analyze_121111_and_write_json, decompile_target_json, inspect_vtable_json,
    open_or_reuse_session, search_session_json, session_status_json,
};

fn to_jstring<'local>(env: &mut JNIEnv<'local>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn read_jstring<'local>(env: &mut JNIEnv<'local>, js: &JString<'local>) -> Result<String, String> {
    if js.is_null() {
        return Ok(String::new());
    }
    env.get_string(js)
        .map(|v| v.into())
        .map_err(|e| format!("JNI get_string failed: {e}"))
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativePing<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let payload = json!({
        "ok": true,
        "engine": "mcpe_ghidra_rust",
        "version": env!("CARGO_PKG_VERSION"),
        "ghidraCore": "Reverse++ / Ghidra 12.2 SLEIGH + P-Code (pure Rust)",
        "processors": ["AARCH64:LE:64:v8A", "ARM:LE:32:v8", "x86:LE:64"],
    })
    .to_string();
    to_jstring(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeOpenSession<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    so_path: JString<'local>,
) -> jstring {
    let path_str = match read_jstring(&mut env, &so_path) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };
    let resp = match catch_unwind(AssertUnwindSafe(|| {
        open_or_reuse_session(Path::new(&path_str))?;
        Ok::<String, String>(session_status_json())
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => json!({ "ok": false, "error": err }).to_string(),
        Err(_) => json!({ "ok": false, "error": "Rust panic during nativeOpenSession" }).to_string(),
    };
    to_jstring(&mut env, &resp)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeSessionStatus<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let resp = catch_unwind(AssertUnwindSafe(session_status_json))
        .unwrap_or_else(|_| json!({ "ok": false, "loaded": false, "error": "panic" }).to_string());
    to_jstring(&mut env, &resp)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeSearchSession<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    query: JString<'local>,
    limit: jint,
) -> jstring {
    let q = match read_jstring(&mut env, &query) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };
    let lim = if limit <= 0 { 80usize } else { limit as usize };
    let resp = catch_unwind(AssertUnwindSafe(|| search_session_json(&q, lim)))
        .unwrap_or_else(|_| json!({ "ok": false, "error": "Rust panic during search" }).to_string());
    to_jstring(&mut env, &resp)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeInspectVtable<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    class_name: JString<'local>,
) -> jstring {
    let cls = match read_jstring(&mut env, &class_name) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };
    let resp = catch_unwind(AssertUnwindSafe(|| inspect_vtable_json(&cls)))
        .unwrap_or_else(|_| json!({ "ok": false, "error": "Rust panic during vtable inspect" }).to_string());
    to_jstring(&mut env, &resp)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeDecompileTarget<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    target_spec: JString<'local>,
) -> jstring {
    let spec = match read_jstring(&mut env, &target_spec) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };
    let resp = catch_unwind(AssertUnwindSafe(|| decompile_target_json(&spec)))
        .unwrap_or_else(|_| json!({ "ok": false, "error": "Rust panic during Ghidra decompile" }).to_string());
    to_jstring(&mut env, &resp)
}

#[no_mangle]
pub extern "system" fn Java_io_mcpe_extractor_nativebridge_RustGhidraBridge_nativeAnalyze121111ToFile<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    so_path: JString<'local>,
    apk_version_hint: JString<'local>,
    decompile_packets: jboolean,
    extract_registries: jboolean,
    include_all_vtables: jboolean,
    output_json_path: JString<'local>,
) -> jstring {
    let so_str = match read_jstring(&mut env, &so_path) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };
    let ver_hint = read_jstring(&mut env, &apk_version_hint).unwrap_or_default();
    let out_str = match read_jstring(&mut env, &output_json_path) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &json!({ "ok": false, "error": e }).to_string()),
    };

    let hint_opt = if ver_hint.trim().is_empty() {
        None
    } else {
        Some(ver_hint.as_str())
    };

    let resp = match catch_unwind(AssertUnwindSafe(|| {
        analyze_121111_and_write_json(
            Path::new(&so_str),
            hint_opt,
            decompile_packets == JNI_TRUE,
            extract_registries == JNI_TRUE,
            include_all_vtables == JNI_TRUE,
            Path::new(&out_str),
        )
    })) {
        Ok(Ok(summary)) => summary,
        Ok(Err(err)) => json!({ "ok": false, "error": err }).to_string(),
        Err(_) => json!({ "ok": false, "error": "Rust panic during 1.21.111 analysis" }).to_string(),
    };
    to_jstring(&mut env, &resp)
}
