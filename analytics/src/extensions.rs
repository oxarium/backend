//! DuckDB's extensions linked statically (build.rs), registered before any
//! database opens (`duckdb_static_extension.h`).
type Describe = unsafe extern "C" fn(*mut core::ffi::c_void) -> i32;
unsafe extern "C" {
    fn duckdb_register_static_extension(describe: Describe) -> i32;
    fn duckdb_extension_parquet_describe(d: *mut core::ffi::c_void) -> i32;
    fn duckdb_extension_json_describe(d: *mut core::ffi::c_void) -> i32;
    fn duckdb_extension_core_functions_describe(d: *mut core::ffi::c_void) -> i32;
    fn duckdb_extension_icu_describe(d: *mut core::ffi::c_void) -> i32;
}

pub fn register() -> Result<(), String> {
    let all: [(&str, Describe); 4] = [
        ("parquet", duckdb_extension_parquet_describe),
        ("json", duckdb_extension_json_describe),
        ("core_functions", duckdb_extension_core_functions_describe),
        ("icu", duckdb_extension_icu_describe),
    ];
    for (name, describe) in all {
        // SAFETY: the describe functions come from the linked static libraries and
        // match the header's signature; registering twice is a no-op.
        let rc = unsafe { duckdb_register_static_extension(describe) };
        if rc != 0 {
            return Err(format!("registering the {name} extension failed ({rc})"));
        }
    }
    Ok(())
}
