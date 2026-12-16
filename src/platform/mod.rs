//! Platform billing (contract platform-billing.md, PRD WS-05): Oxarium bills its own
//! workspaces. A plan is the resource tier it allows plus a price, included usage and overage
//! prices; usage is sampled every hour into daily rows in Postgres (nothing is held in
//! memory); on the 1st (WIB) each workspace gets one invoice for the month that ended.
//!
//! With `PLATFORM_BILLING=off` (the default) usage is still metered and shown, every workspace
//! is on `self_host`, and no invoices are made.

pub mod cloud_switch;
pub mod credit;
pub mod free;
pub mod gateways;
pub mod invoices;
pub mod limits;
pub mod mail_quota;
pub mod meter;
pub mod notify;
pub mod prepaid;
pub mod review;
pub mod service;
pub mod usage;

use time::{Date, Month, OffsetDateTime, UtcOffset};

use crate::state::AppState;

/// `PLATFORM_BILLING`.
#[derive(Clone, Debug, Default)]
pub struct PlatformConfig {
    pub enabled: bool,
    /// `PLATFORM_BILLING_PROJECT`: the operator's project whose billing collects platform
    /// payments (platform-billing.md "Prepaid plans"), as its id or `<workspace>/<project>`
    /// slugs. Without it paid plans cannot be bought.
    pub billing_project: Option<String>,
    /// `PLATFORM_BILLING_PROJECT_USD`: the same for workspaces paying in USD
    /// (platform-billing.md "Currencies"; a billing project has one currency).
    pub billing_project_usd: Option<String>,
    /// Free-tier safety (prd.md "Cloud plans"), with platform billing on.
    pub free: free::FreeTier,
    /// The seller on platform invoices (platform-billing.md "Prepaid plans"):
    /// `PLATFORM_LEGAL_NAME` (default `Oxarium`), `PLATFORM_LEGAL_ADDRESS`, `PLATFORM_TAX_ID`.
    pub seller: invoices::Party,
    /// The platform's Midtrans and Xendit keys (platform-billing.md "Gateways").
    pub gateways: gateways::Gateways,
    /// `PLATFORM_ANALYTICS_ENVIRONMENT`: the operator's own site, where console sign-ins and
    /// platform payments become events (insights.md "Payments become events"), as an
    /// environment id or `<workspace-slug>/<project-slug>` (its production environment).
    /// Unset: none are sent.
    pub analytics_environment: Option<String>,
}

pub fn parse_config(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> PlatformConfig {
    let enabled = match get("PLATFORM_BILLING").map(|v| v.to_ascii_lowercase()).as_deref() {
        None | Some("off") => false,
        Some("on") => true,
        Some(_) => {
            errors.push("PLATFORM_BILLING must be on or off".into());
            false
        }
    };
    let project = |name: &str, errors: &mut Vec<String>| {
        let raw = get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())?;
        let slugs = raw.split_once('/').is_some_and(|(w, p)| {
            let ok =
                |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            ok(w) && ok(p)
        });
        if uuid::Uuid::parse_str(&raw).is_err() && !slugs {
            errors.push(format!("{name} must be an id or <workspace-slug>/<project-slug>"));
        }
        Some(raw)
    };
    let billing_project = project("PLATFORM_BILLING_PROJECT", errors);
    let billing_project_usd = project("PLATFORM_BILLING_PROJECT_USD", errors);
    let text = |name: &str| get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let seller = invoices::Party {
        name: text("PLATFORM_LEGAL_NAME").unwrap_or_else(|| "Oxarium".to_owned()),
        address: text("PLATFORM_LEGAL_ADDRESS"),
        tax_id: text("PLATFORM_TAX_ID"),
    };
    let analytics_environment = project("PLATFORM_ANALYTICS_ENVIRONMENT", errors);
    PlatformConfig {
        enabled,
        billing_project,
        billing_project_usd,
        free: free::parse(get, errors),
        seller,
        gateways: gateways::parse(get, errors),
        analytics_environment,
    }
}

impl PlatformConfig {
    /// The billing project that collects `currency` (`IDR` or `USD`).
    pub fn billing_project_for(&self, currency: &str) -> Option<&str> {
        match currency {
            "USD" => self.billing_project_usd.as_deref(),
            _ => self.billing_project.as_deref(),
        }
    }
}

/// The currencies a workspace may pay in (platform-billing.md "Currencies").
pub const CURRENCIES: &[&str] = &["IDR", "USD"];

/// Days and months of platform billing are in WIB (UTC+7, no daylight saving).
pub const WIB: UtcOffset = match UtcOffset::from_hms(7, 0, 0) {
    Ok(offset) => offset,
    Err(_) => panic!("UTC+7 is a valid offset"),
};

/// One replica samples and invoices at a time (`pg_try_advisory_xact_lock`).
pub const LOCK: i64 = 0x706c_6174_0001;

/// The nil UUID stands for "the workspace itself" in `platform_usage.project_id`.
pub const WORKSPACE_LEVEL: uuid::Uuid = uuid::Uuid::nil();

/// A calendar month in WIB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BillingMonth {
    pub year: i32,
    pub month: Month,
}

impl BillingMonth {
    pub fn containing(at: OffsetDateTime) -> Self {
        let local = at.to_offset(WIB);
        Self { year: local.year(), month: local.month() }
    }

    /// `YYYY-MM`, months 01–12.
    pub fn parse(text: &str) -> Option<Self> {
        let (year, month) = text.split_once('-')?;
        if year.len() != 4 || month.len() != 2 {
            return None;
        }
        let year: i32 = year.parse().ok()?;
        let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
        Some(Self { year, month })
    }

    pub fn first_day(self) -> Date {
        Date::from_calendar_date(self.year, self.month, 1).unwrap_or(Date::MIN)
    }

    pub fn last_day(self) -> Date {
        self.next().first_day().previous_day().unwrap_or(Date::MIN)
    }

    pub fn days(self) -> u8 {
        self.month.length(self.year)
    }

    pub fn next(self) -> Self {
        match self.month {
            Month::December => Self { year: self.year + 1, month: Month::January },
            month => Self { year: self.year, month: month.next() },
        }
    }

    pub fn previous(self) -> Self {
        match self.month {
            Month::January => Self { year: self.year - 1, month: Month::December },
            month => Self { year: self.year, month: month.previous() },
        }
    }

    /// Midnight WIB of the month's first day.
    pub fn starts_at(self) -> OffsetDateTime {
        self.first_day().midnight().assume_offset(WIB)
    }
}

impl std::fmt::Display for BillingMonth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}", self.year, u8::from(self.month))
    }
}

/// Every minute from the maintenance loop: the hourly sample, the 400-day purge, on the 1st
/// the month's invoices, and prepaid payments (applied when paid; unpaid pending workspaces
/// deleted after 72 h). Errors are logged; the next minute tries again.
pub async fn maintenance(state: &AppState) {
    // Usage is sampled for billing only: a self-hosted install has none.
    if state.config.platform.enabled {
        match meter::sample(&state.db, OffsetDateTime::now_utc()).await {
            Ok(Some(hours)) => tracing::debug!(hours, "platform usage sampled"),
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "platform usage sample failed"),
        }
    }
    if state.config.platform.enabled
        && let Err(err) = service::invoice_due(state, OffsetDateTime::now_utc()).await
    {
        tracing::warn!(error = %err, "platform invoices failed");
    }
    if state.config.platform.enabled
        && let Err(err) = prepaid::tick(state).await
    {
        tracing::warn!(error = %err, "prepaid plan payments failed");
    }
    // Usage above the plan is drawn from prepaid credit once an hour.
    match credit::draw(state, OffsetDateTime::now_utc()).await {
        Ok(0) => {}
        Ok(n) => tracing::debug!(workspaces = n, "credit drawn"),
        Err(err) => tracing::warn!(error = %err, "credit draw failed"),
    }
    // Resources follow the plan in force (a period that started or ended).
    match limits::sweep(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(workspaces = n, "plan limits applied"),
        Err(err) => tracing::warn!(error = %err, "plan limits sweep failed"),
    }
    // Free web services idle for a week are paused (after a notice).
    match free::pause_idle(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(services = n, "idle free services paused"),
        Err(err) => tracing::warn!(error = %err, "idle pause failed"),
    }
    if let Err(err) = notify::cleanup(&state.db).await {
        tracing::warn!(error = %err, "operator notices cleanup failed");
    }
    if let Err(err) = mail_quota::cleanup(&state.db).await {
        tracing::warn!(error = %err, "instance mail hours cleanup failed");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn utc(year: i32, month: Month, day: u8, hour: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, month, day).unwrap().with_hms(hour, 0, 0).unwrap().assume_utc()
    }

    #[test]
    fn months_in_wib() {
        let m = BillingMonth::parse("2026-12").unwrap();
        assert_eq!(m.to_string(), "2026-12");
        assert_eq!(m.days(), 31);
        assert_eq!(m.next().to_string(), "2027-01");
        assert_eq!(m.previous().to_string(), "2026-11");
        assert_eq!(m.last_day(), Date::from_calendar_date(2026, Month::December, 31).unwrap());
        assert_eq!(BillingMonth::parse("2026-02").unwrap().days(), 28);
        for bad in ["2026-13", "2026-00", "26-01", "2026-1", "2026/01", ""] {
            assert!(BillingMonth::parse(bad).is_none(), "{bad}");
        }
        // 31 Dec 18:00 UTC is already 1 Jan in Jakarta.
        let late = utc(2026, Month::December, 31, 18);
        assert_eq!(BillingMonth::containing(late).to_string(), "2027-01");
        assert_eq!(BillingMonth::parse("2027-01").unwrap().starts_at(), utc(2026, Month::December, 31, 17));
    }
}
