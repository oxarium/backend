//! Links the DuckDB extensions that come with the released static library
//! (`libduckdb_static.a` registers them, so they must be in the link) and the
//! C++ runtime. `libduckdb-sys` links `libduckdb_static.a` itself.

fn main() {
    println!("cargo:rerun-if-env-changed=DUCKDB_LIB_DIR");
    let Ok(dir) = std::env::var("DUCKDB_LIB_DIR") else {
        panic!("DUCKDB_LIB_DIR is not set: build with scripts/cargo.sh");
    };
    println!("cargo:rustc-link-search=native={dir}");
    for ext in ["parquet_extension", "json_extension", "core_functions_extension", "icu_extension"] {
        println!("cargo:rustc-link-lib=static={ext}");
    }
    println!("cargo:rustc-link-lib=stdc++");
    // Static (musl): libduckdb-sys bundles DuckDB's objects into its rlib,
    // which comes after this crate's libraries on the link line, so the C++
    // runtime is named again at the end (link args go last).
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl") {
        println!("cargo:rustc-link-arg=-lstdc++");
    }
}
