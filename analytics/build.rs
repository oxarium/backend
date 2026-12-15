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
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl") {
        // Static (musl): the archive itself, at the end of the link line
        // (link args go last): libduckdb-sys bundles DuckDB's objects into its
        // rlib, which follows this crate's libraries, and a `dylib` library
        // would make rustc pass -Bdynamic, so libstdc++.so would be linked.
        // libc again after it: rustc links with -nodefaultlibs, and libc came
        // earlier, so what libstdc++ needs from it would stay unresolved.
        println!("cargo:rustc-link-arg=-l:libstdc++.a");
        println!("cargo:rustc-link-arg=-lc");
    } else {
        println!("cargo:rustc-link-lib=stdc++");
    }
}
