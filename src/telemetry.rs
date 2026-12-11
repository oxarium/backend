//! Structured logging (JSON in production, human-readable for development).

use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;

use crate::config::LogFormat;

/// Installs the global subscriber. `filter` uses the `target=level,...`
/// syntax (`info`, `warn,oxarium_backend=debug`).
pub fn init(format: LogFormat, filter: &str) -> Result<(), String> {
    let targets: Targets = filter.parse().map_err(|err| format!("invalid LOG_LEVEL {filter:?}: {err}"))?;
    let result = match format {
        LogFormat::Json => {
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_current_span(true)
                .with_span_list(false)
                .finish()
                .with(targets);
            tracing::subscriber::set_global_default(subscriber)
        }
        LogFormat::Pretty => {
            let subscriber = tracing_subscriber::fmt().finish().with(targets);
            tracing::subscriber::set_global_default(subscriber)
        }
    };
    result.map_err(|err| err.to_string())
}
