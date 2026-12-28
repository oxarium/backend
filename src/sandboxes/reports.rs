//! What a server says of its sandboxes (contract fleet-protocol.md "Report additions for a sandbox"), and what that
//! means. The clocks of the two are never compared: a sandbox has begun when the console hears that it runs.

use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use super::numbers::IMAGE_BYTES_MAX;
use crate::compute::exec;
use crate::error::AppResult;
use crate::fleet::model::{InstanceReport, ReportedState};
use crate::repo;
use crate::repo::sandboxes::Said;

/// The words of a server for an end. What else it may say is none that anybody knows.
const ENDS: [&str; 6] = ["ended", "time_over", "out_of_memory", "too_many_processes", "failed", "server_restarted"];
/// So much of a server's own words is shown.
const WHY_MAX: usize = 300;

/// What a report has told of sandboxes.
#[derive(Debug, Default)]
pub struct Heard {
    /// Those with something new, and commands in them.
    pub of: Vec<Uuid>,
    /// The container of one of them is gone, or a command has ended: the server need not have it in its desired state
    /// any longer.
    pub gone: bool,
    /// The routers lead to one of them now, or no longer.
    pub ports: bool,
}

/// Writes down what is new. The caller has the server locked.
pub async fn heard(conn: &mut PgConnection, node_id: Uuid, instances: &[InstanceReport]) -> AppResult<Heard> {
    let said: Vec<Said> = instances.iter().filter_map(|of| Some(said(of, of.sandbox.as_ref()?))).collect();
    if said.is_empty() {
        return Ok(Heard::default());
    }
    // How a command has ended is said better by its own word than by the end of its sandbox.
    let ends: Vec<_> =
        instances.iter().filter_map(|of| Some(exec::ends(of.id, of.sandbox.as_ref()?))).flatten().collect();
    let commands = exec::ran_on(&mut *conn, node_id, &ends).await?;
    let changed = repo::sandboxes::record(&mut *conn, node_id, &said).await?;
    let news = super::follow_up(&mut *conn, &changed, None).await?;
    let (ids, ran): (Vec<Uuid>, Vec<bool>) = said.iter().filter(|s| s.gone).map(|s| (s.id, s.ran)).unzip();
    let gone = !ids.is_empty() && repo::sandboxes::gone(conn, node_id, &ids, &ran).await? > 0;
    Ok(Heard { of: [commands.of, news.of].concat(), gone: gone || commands.ended, ports: news.ports })
}

/// What the words about one of them mean. What cannot be read of the block was not said.
fn said(of: &InstanceReport, block: &Value) -> Said {
    use ReportedState::{Failed, Running, Stopped, Stopping};
    let word = block.get("end").and_then(Value::as_str);
    let known = word.map(|word| ENDS.into_iter().find(|end| *end == word).unwrap_or("failed"));
    // It is on its way out, and nobody has said why.
    let ended_as = known.or(matches!(of.state, Stopping | Stopped | Failed).then_some("failed"));
    Said {
        id: of.id,
        runs: ended_as.is_none() && of.state == Running,
        ended_as,
        detail: ended_as.filter(|end| *end == "failed").map(|_| why(of.message.as_deref().unwrap_or_default())),
        ran: of.started_at.is_some() || of.state == Running,
        gone: matches!(of.state, Stopped | Failed),
        written_bytes: block.get("disk_bytes").and_then(Value::as_i64).map(|bytes| bytes.max(0)),
    }
}

/// A sentence for whoever made it.
fn why(word: &str) -> String {
    match word {
        "start_cut_off" => {
            "The server agent was restarted while the sandbox started. Nothing has run in it.".to_owned()
        }
        "image_too_large" => format!("Its image has more than {} GB.", IMAGE_BYTES_MAX >> 30),
        "disk_full" => "The server's disk was full.".to_owned(),
        "sandbox_unavailable" => "The server has no gVisor.".to_owned(),
        _ => {
            // Its server's own words, which may have some of a registry's in them.
            let line: String = word.chars().map(|c| if c.is_control() { ' ' } else { c }).take(WHY_MAX).collect();
            match line.trim() {
                "" => "It broke down, and its server has not said why.".to_owned(),
                line => format!("Its server says: {line}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn heard(state: &str, more: Value) -> Said {
        let mut of = json!({ "id": Uuid::nil(), "generation": 1, "state": state, "sandbox": {} });
        if let (Some(of), Some(more)) = (of.as_object_mut(), more.as_object()) {
            of.extend(more.clone());
        }
        let of: InstanceReport = serde_json::from_value(of).unwrap_or_else(|e| panic!("{e}"));
        said(&of, of.sandbox.as_ref().unwrap_or(&Value::Null))
    }

    #[test]
    fn what_a_server_says_of_one() {
        for state in ["pending", "pulling", "starting"] {
            assert_eq!(heard(state, json!({})), Said::default(), "{state}");
        }
        let runs = heard("running", json!({ "sandbox": { "end": null, "disk_bytes": 4096 } }));
        assert_eq!(runs, Said { runs: true, ran: true, written_bytes: Some(4096), ..Said::default() });
        // It has ended for everybody before its container is gone.
        let started = json!({ "started_at": "2026-12-27T20:00:00Z", "sandbox": { "end": "time_over" } });
        let leaves = heard("stopping", started.clone());
        assert_eq!(leaves, Said { ended_as: Some("time_over"), ran: true, ..Said::default() });
        assert_eq!(heard("stopped", started), Said { gone: true, ..leaves });
        let hungry = heard("stopped", json!({ "sandbox": { "end": "out_of_memory" } }));
        assert_eq!((hungry.ended_as, hungry.detail, hungry.ran), (Some("out_of_memory"), None, false));
        let many = heard("stopping", json!({ "sandbox": { "end": "too_many_processes" } }));
        assert_eq!((many.ended_as, many.detail, many.gone), (Some("too_many_processes"), None, false));
    }

    #[test]
    fn an_end_that_nobody_knows_is_a_failure() {
        for (state, block) in [
            ("stopped", json!({})),
            ("stopped", json!("gone")),
            ("stopping", json!({ "end": 7, "disk_bytes": -1 })),
            ("failed", json!({ "end": null })),
            ("running", json!({ "end": "melted" })),
        ] {
            let said = heard(state, json!({ "sandbox": block }));
            assert_eq!((said.ended_as, said.runs), (Some("failed"), false), "{state} {block}");
            assert_eq!(said.detail.as_deref(), Some("It broke down, and its server has not said why."));
            assert_eq!(said.gone, matches!(state, "stopped" | "failed"));
            assert!(said.written_bytes.is_none_or(|bytes| bytes == 0));
        }
    }

    #[test]
    fn why_one_has_failed_is_a_sentence() {
        let says = |message: &str| heard("failed", json!({ "message": message })).detail.unwrap_or_default();
        assert_eq!(says("image_too_large"), "Its image has more than 2 GB.");
        assert!(says("start_cut_off").ends_with("Nothing has run in it."));
        assert_eq!(says("no such\nimage\u{7}"), "Its server says: no such image");
        assert_eq!(says(&"é".repeat(5000)).chars().count(), "Its server says: ".len() + WHY_MAX);
    }
}
