//! The memory of the process, for a test that holds it to a limit: what the system has given the process, not our own
//! counts. Such a test runs again in a process of its own ([`alone`]), with the server's allocator set as its unit has
//! it. The test's file names the allocator, as `main.rs` does:
//! `#[global_allocator] static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;`

use std::process::Command;

/// Set in the process that a measured test has for itself.
const ALONE: &str = "OXARIUM_TEST_ALONE";

/// Whether this is the process that `test` has for itself. If not, it runs there to its end.
pub fn alone(test: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    let ended = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(ALONE, "yes")
        .env("MIMALLOC_PURGE_DELAY", "0")
        .status()
        .unwrap();
    assert!(ended.success(), "{test} has failed in its own process, see above");
    false
}

/// A number of this process's status.
pub fn kib(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// What `work` answers, and how many KiB the process had meanwhile more than before, at the most.
pub async fn most<T>(work: impl Future<Output = T>) -> (T, u64) {
    // The highest number begins again.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = kib("VmRSS:");
    let answer = work.await;
    (answer, kib("VmHWM:").saturating_sub(before))
}
