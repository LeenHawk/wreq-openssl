//! Links OpenSSL next to the BoringSSL that `wreq` brings in.
//!
//! Both ship a `libssl` and a `libcrypto`. `openssl-sys` asks the linker for `-lssl`, which finds
//! BoringSSL's `libssl.a` first because `btls-sys` adds its output to the search path. Asking
//! for the exact shared library name cannot match an archive.
//!
//! Linux only. Distinct archive names in `btls-sys` would make this script unnecessary.

use std::{env, ffi::OsString, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let linux = env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os == "linux");
    if !linux || !links_shared_openssl() {
        return;
    }
    for lib in ["libssl.so", "libcrypto.so"] {
        println!("cargo:rustc-link-lib=dylib:+verbatim={lib}");
    }
}

/// Whether `openssl-sys` links the shared libraries under their usual names.
///
/// This follows its build script. Static archives are bundled into its rlib and need no help.
fn links_shared_openssl() -> bool {
    // Read every variable first, so that changing any of them reruns this script.
    let [static_, libs, lib_dir, dir] = [
        "OPENSSL_STATIC",
        "OPENSSL_LIBS",
        "OPENSSL_LIB_DIR",
        "OPENSSL_DIR",
    ]
    .map(openssl_env);

    if env::var_os("DEP_OPENSSL_VENDORED").is_some() || libs.is_some() {
        return false;
    }
    if let Some(value) = static_ {
        return value == "0";
    }

    let dirs = match (&lib_dir, &dir) {
        (Some(dirs), _) => env::split_paths(dirs).collect(),
        (None, Some(dir)) => ["lib64", "lib"]
            .map(|lib| Path::new(dir).join(lib))
            .to_vec(),
        (None, None) => return true,
    };
    dirs.iter().any(|dir| dir.join("libssl.so").exists())
}

/// Reads a variable the way `openssl-sys` does, preferring its target-specific form.
fn openssl_env(name: &str) -> Option<OsString> {
    let target = env::var("TARGET").unwrap_or_default();
    let prefixed = format!("{}_{name}", target.to_uppercase().replace('-', "_"));
    println!("cargo:rerun-if-env-changed={prefixed}");
    println!("cargo:rerun-if-env-changed={name}");
    env::var_os(prefixed).or_else(|| env::var_os(name))
}
