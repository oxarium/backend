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
}
