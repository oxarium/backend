//! The newest catalogue of our own (github.com/oxarium/apps): each of its apps can be installed as it
//! stands there. `COMPOSE_CATALOG` is its `catalog.json`; without it there is nothing to test.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value as Json;

use crate::{Finding, Given, Kind, Plan, Question, Settings, Version};

/// What a person could answer.
fn answer(question: &Question) -> Arc<str> {
    match question.kind {
        Kind::Email => "someone@example.com".into(),
        Kind::Url => "https://example.com".into(),
        Kind::Number => "1".into(),
        Kind::Choice => question.choices.first().map(String::as_str).unwrap_or_default().into(),
        Kind::Text | Kind::Secret => "something-long-enough".into(),
    }
}

/// Reads one app and says everything that a person would read. The error is why nobody could install it.
fn read(app: &Json) -> Result<Vec<Finding>, String> {
    let all = |wrong: Vec<Finding>| wrong.iter().map(Finding::to_string).collect::<Vec<_>>().join("; ");
    let compose = app["compose"].as_str().ok_or("no file")?;
    let settings = Settings::of_catalogue(&app["settings"].to_string(), Version([99, 0, 0])).map_err(all)?;
    let settings = settings.ok_or("it needs an Oxarium that there never will be")?;
    let given = Given { settings: Some(&settings), catalogue: true, databases: true, ..Given::default() };
    let first = Plan::of(compose, &given).map_err(|wrong| wrong.to_string())?;
    let asked = first.questions.iter().filter(|question| !question.optional && question.default.is_none());
    let answers: BTreeMap<String, Arc<str>> = asked.map(|q| (q.name.clone(), answer(q))).collect();
    let plan = Plan::of(compose, &Given { answers: &answers, ..given }).map_err(|wrong| wrong.to_string())?;
    if !plan.errors.is_empty() {
        return Err(all(plan.errors));
    }
    // One address, or as many as its settings name; none for what is only added to a project.
    let named = settings.web.as_ref().map_or(usize::from(settings.alone()), |web| web.len().max(1));
    if plan.web.len() != named {
        return Err(format!("{} addresses instead of {named}", plan.web.len()));
    }
    if !settings.gives.is_empty() {
        let added = Given { answers: &answers, addon: Some("added"), ..given };
        let plan = Plan::of(compose, &added).map_err(|wrong| wrong.to_string())?;
        if !plan.errors.is_empty() || plan.gives.len() != settings.gives.len() {
            return Err(format!("beside others: {}", all(plan.errors)));
        }
        plan.gives.iter().for_each(|gift| println!("    {} = {}", gift.name, gift.shown));
    }
    let shared = |service: &&String| plan.databases.iter().any(|db| db.service == **service && db.reason.is_none());
    if let Some(service) = settings.managed.iter().flatten().find(|service| !shared(service)) {
        return Err(format!("`{service}` is not shared"));
    }
    Ok(plan.notes)
}

#[test]
fn every_app_of_the_catalogue_can_be_installed() {
    let Some(file) = std::env::var_os("COMPOSE_CATALOG") else { return };
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let catalogue: Json = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
    let apps = catalogue["apps"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut wrong = 0;
    for app in apps {
        let slug = app["slug"].as_str().unwrap_or_default();
        match read(app) {
            Ok(notes) => {
                println!("{slug}: {}", if notes.is_empty() { "no note" } else { "" });
                notes.iter().for_each(|note| println!("    {} {note}", note.code.as_str()));
            }
            Err(why) => {
                println!("{slug}: CANNOT BE INSTALLED: {why}");
                wrong += 1;
            }
        }
    }
    println!("{} apps, {wrong} of them cannot be installed", apps.len());
    assert!(wrong == 0 && !apps.is_empty());
}
