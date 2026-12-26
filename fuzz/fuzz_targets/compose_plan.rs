//! A compose file, and before a line `---` the settings beside it: never a panic, an end that comes
//! soon, and no value that somebody gave in anything that is said about the file.
#![no_main]

use std::collections::BTreeMap;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use oxa_compose::{Given, Plan, Settings};

/// Somebody's value. Nothing is said about a file that has it already.
const VALUE: &str = "kV7qZ2mX9w";

fuzz_target!(|data: &str| {
    if data.contains(VALUE) {
        return;
    }
    let (settings, file) = data.split_once("\n---\n").unwrap_or(("{}", data));
    let settings = Settings::read(settings).ok();
    let answers: BTreeMap<String, Arc<str>> = ["A", "NAME"].map(|name| (name.to_owned(), VALUE.into())).into();
    for databases in [true, false] {
        let given = Given { settings: settings.as_ref(), answers: &answers, databases, ..Given::default() };
        let said: Vec<String> = match Plan::of(file, &given) {
            Ok(plan) => plan.notes.iter().chain(&plan.errors).map(ToString::to_string).collect(),
            Err(refused) => vec![refused.to_string()],
        };
        assert!(said.iter().all(|text| !text.contains(VALUE)));
    }
});
