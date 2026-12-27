//! A workspace's month: quantities per meter and project, and the lines its invoice has
//! (platform-billing.md "Invoices"). The usage API and the monthly invoice run the same
//! computation; the line arithmetic is pure and unit-tested.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};
use sqlx::{PgConnection, PgExecutor};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use super::{BillingMonth, WIB, WORKSPACE_LEVEL};

/// Every meter, in the order the API lists them, with its unit.
pub const METERS: &[(&str, &str)] = &[
    ("compute", "gib_hours"),
    ("database_compute", "gib_hours"),
    ("database_storage", "gib_days"),
    ("egress", "gib"),
    ("analytics_events", "events"),
    ("build_minutes", "minutes"),
    ("projects", "project_days"),
    ("payment_volume", "idr"),
];

/// Meters that are never charged per unit: `projects` prices the plan, `payment_volume` the fee.
const NOT_PER_UNIT: &[&str] = &["projects", "payment_volume"];

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct PlanRow {
    pub plan: String,
    pub tier: String,
    /// Deprecated copy of `prices.IDR`.
    pub price_idr: i64,
    #[serde(skip)]
    pub price_usd: i64,
    /// The price per currency, minor units (platform-billing.md "Currencies").
    #[sqlx(skip)]
    pub prices: Prices,
    /// In a workspace's plan view: the price in its currency.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price: Option<i64>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    pub price_per: String,
    pub included: Value,
    /// Rupiah per unit above the included amount.
    pub unit_prices: Value,
    /// US cents per unit above the included amount (platform-billing.md "Usage above the plan").
    pub unit_prices_usd: Value,
    pub fee_rate: f64,
}

/// A plan's price per currency (openapi `PlatformPlan.prices`).
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Prices {
    #[serde(rename = "IDR")]
    pub idr: i64,
    #[serde(rename = "USD")]
    pub usd: i64,
}

impl PlanRow {
    /// Fills `prices` from the row's price columns.
    pub fn priced(mut self) -> Self {
        self.prices = Prices { idr: self.price_idr, usd: self.price_usd };
        self
    }

    /// The plan as a workspace paying in `currency` sees it.
    pub fn in_currency(mut self, currency: &str) -> Self {
        self.price = Some(if currency == "USD" { self.price_usd } else { self.price_idr });
        self.currency = Some(currency.to_owned());
        self
    }

    /// Platform billing off: no price, no limits beyond the tiers.
    pub fn self_host() -> Self {
        Self {
            plan: "self_host".into(),
            tier: "paid".into(),
            price_idr: 0,
            price_usd: 0,
            prices: Prices::default(),
            price: None,
            currency: None,
            price_per: "workspace".into(),
            included: Value::Object(Map::new()),
            unit_prices: Value::Object(Map::new()),
            unit_prices_usd: Value::Object(Map::new()),
            fee_rate: 0.0,
        }
    }

    fn number(map: &Value, meter: &str) -> Option<f64> {
        map.get(meter).and_then(Value::as_f64)
    }

    pub fn included_of(&self, meter: &str) -> f64 {
        Self::number(&self.included, meter).unwrap_or(0.0)
    }

    pub fn unit_price_of(&self, meter: &str) -> Option<f64> {
        if NOT_PER_UNIT.contains(&meter) { None } else { Self::number(&self.unit_prices, meter) }
    }

    /// The unit price in `currency`'s minor units (Rupiah, US cents).
    pub fn unit_price_in(&self, meter: &str, currency: &str) -> Option<f64> {
        match currency {
            "USD" if !NOT_PER_UNIT.contains(&meter) => Self::number(&self.unit_prices_usd, meter),
            "USD" => None,
            _ => self.unit_price_of(meter),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Line {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    pub description: String,
    pub quantity: f64,
    pub unit_price: f64,
    pub amount_idr: i64,
}

#[derive(Debug, Serialize)]
pub struct MeterView {
    pub meter: &'static str,
    pub unit: &'static str,
    pub quantity: f64,
    pub included: f64,
    pub billable: f64,
    pub unit_price: Option<f64>,
    pub charge_idr: i64,
    /// What the billable quantity costs in the workspace's currency (minor units).
    pub charge: i64,
}

#[derive(Debug, Serialize)]
pub struct ProjectView {
    pub project_id: Uuid,
    pub name: String,
    pub quantities: BTreeMap<&'static str, f64>,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceUsage {
    pub workspace_id: Uuid,
    pub month: String,
    pub estimate: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub as_of: Option<OffsetDateTime>,
    pub meters: Vec<MeterView>,
    pub projects: Vec<ProjectView>,
    pub lines: Vec<Line>,
    pub total_idr: i64,
    /// The workspace's currency (`charge` and `credit` are in it).
    pub currency: String,
    /// Prepaid credit (platform billing on): the balance and the month's draws.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<CreditView>,
}

/// The balance, the last top-up and what the month drew per meter (minor units).
#[derive(Debug, Serialize)]
pub struct CreditView {
    pub balance: i64,
    pub last_topup: Option<i64>,
    pub drawn: BTreeMap<String, i64>,
}

/// The meters drawn from credit; compute is sold as prepaid sizes.
pub const DRAWN: &[&str] = &["egress", "database_storage", "analytics_events", "build_minutes"];

/// Half up to whole Rupiah (amounts are never negative).
pub fn rupiah(amount: f64) -> i64 {
    // Amounts are far below 2^53; the cast cannot truncate a meaningful value.
    #[allow(clippy::cast_possible_truncation)]
    let whole = (amount.max(0.0) + 0.5).floor() as i64;
    whole
}

/// Three decimals, as the API shows quantities.
pub fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// The plan lines: each plan's price for the days it covered (a day is billed on the plan it
/// started on). `days` is (plan, project-days of that day) per day counted; `month_days` is the
/// month's length.
pub fn plan_lines(days: &[(&PlanRow, f64)], month_days: u8) -> Vec<Line> {
    let mut lines: Vec<Line> = Vec::new();
    for (plan, project_days) in days {
        if plan.price_idr == 0 {
            continue;
        }
        let quantity = if plan.price_per == "project" { *project_days } else { 1.0 };
        if let Some(line) = lines.iter_mut().find(|l| l.plan.as_deref() == Some(plan.plan.as_str())) {
            line.quantity += quantity;
        } else {
            lines.push(Line {
                kind: "plan",
                meter: None,
                plan: Some(plan.plan.clone()),
                description: String::new(),
                quantity,
                // Lossless for prices below 2^53.
                #[allow(clippy::cast_precision_loss)]
                unit_price: plan.price_idr as f64 / f64::from(month_days),
                amount_idr: 0,
            });
        }
    }
    for line in &mut lines {
        let plan = line.plan.as_deref().unwrap_or_default();
        let per_project = days.iter().any(|(p, _)| p.plan == plan && p.price_per == "project");
        line.quantity = round3(line.quantity);
        line.description = if per_project {
            format!("{} plan, {} project-days of {month_days}", title(plan), line.quantity)
        } else {
            format!("{} plan, {} days of {month_days}", title(plan), line.quantity)
        };
        line.amount_idr = rupiah(line.quantity * line.unit_price);
    }
    lines
}

/// Usage above the plan's included amount, per meter that has a unit price, and the fee on
/// payment volume.
pub fn usage_lines(plan: &PlanRow, quantities: &BTreeMap<&str, f64>, currency: &str) -> (Vec<MeterView>, Vec<Line>) {
    let mut views = Vec::new();
    let mut lines = Vec::new();
    for &(meter, unit) in METERS {
        let quantity = round3(quantities.get(meter).copied().unwrap_or(0.0));
        let included = plan.included_of(meter);
        let unit_price = plan.unit_price_of(meter);
        let billable = if unit_price.is_some() { round3((quantity - included).max(0.0)) } else { 0.0 };
        let mut charge = unit_price.map_or(0, |price| rupiah(billable * price));
        if meter == "payment_volume" && plan.fee_rate > 0.0 {
            charge = rupiah(quantity * plan.fee_rate);
            if charge > 0 {
                lines.push(Line {
                    kind: "fee",
                    meter: Some(meter.into()),
                    plan: Some(plan.plan.clone()),
                    description: format!(
                        "Payment orchestration fee, {:.1} % of Rp{quantity:.0}",
                        plan.fee_rate * 100.0
                    ),
                    quantity,
                    unit_price: plan.fee_rate,
                    amount_idr: charge,
                });
            }
        } else if let Some(price) = unit_price
            && charge > 0
        {
            lines.push(Line {
                kind: "usage",
                meter: Some(meter.into()),
                plan: None,
                description: format!("{} above the included {included}", label(meter)),
                quantity: billable,
                unit_price: price,
                amount_idr: charge,
            });
        }
        let in_currency = plan.unit_price_in(meter, currency).map_or(0, |price| rupiah(billable * price));
        views.push(MeterView {
            meter,
            unit,
            quantity,
            included,
            billable,
            unit_price,
            charge_idr: charge,
            charge: if meter == "payment_volume" { charge } else { in_currency },
        });
    }
    (views, lines)
}

fn title(plan: &str) -> String {
    let mut chars = plan.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

fn label(meter: &str) -> &'static str {
    match meter {
        "compute" => "Compute (GiB-hours)",
        "database_compute" => "Database compute (GiB-hours)",
        "database_storage" => "Database storage (GiB-days)",
        "egress" => "Egress (GiB)",
        "analytics_events" => "Analytics events",
        "build_minutes" => "Build minutes",
        _ => "Usage",
    }
}

/// A plan period of the workspace (`workspace_plans`).
#[derive(Debug, sqlx::FromRow)]
pub struct Period {
    pub plan: String,
    pub starts_at: OffsetDateTime,
    pub ends_at: Option<OffsetDateTime>,
}

/// The plan in force at `at` (no period: `free`).
pub fn plan_at(periods: &[Period], at: OffsetDateTime) -> &str {
    periods
        .iter()
        .find(|p| p.starts_at <= at && p.ends_at.is_none_or(|end| end > at))
        .map_or("free", |p| p.plan.as_str())
}

pub async fn plans(db: impl PgExecutor<'_>) -> Result<Vec<PlanRow>, sqlx::Error> {
    let rows: Vec<PlanRow> = sqlx::query_as(
        "SELECT plan, tier, price_idr, price_usd, price_per, included, unit_prices, unit_prices_usd, \
                fee_rate::float8 AS fee_rate \
         FROM platform_plans ORDER BY array_position(ARRAY['free','pro','team','enterprise'], plan)",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(PlanRow::priced).collect())
}

pub async fn periods(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<Period>, sqlx::Error> {
    sqlx::query_as("SELECT plan, starts_at, ends_at FROM workspace_plans WHERE workspace_id = $1 ORDER BY starts_at")
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

/// The month's usage and lines. `enabled`: platform billing is on (otherwise `self_host`,
/// quantities only). The current month is counted up to now (`estimate`).
pub async fn month(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    month: BillingMonth,
    enabled: bool,
    now: OffsetDateTime,
) -> Result<WorkspaceUsage, sqlx::Error> {
    let first = month.first_day();
    let today = now.to_offset(WIB).date();
    let estimate = today <= month.last_day();
    let currency: String = sqlx::query_scalar("SELECT COALESCE(currency, 'IDR') FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_optional(&mut *conn)
        .await?
        .unwrap_or_else(|| "IDR".to_owned());
    let last = if estimate { today } else { month.last_day() };

    // Stored meters per project and day; derived ones per project.
    let stored: Vec<(Uuid, Date, String, f64)> = sqlx::query_as(
        "SELECT project_id, day, meter, quantity::float8 FROM platform_usage \
         WHERE workspace_id = $1 AND day BETWEEN $2 AND $3",
    )
    .bind(workspace_id)
    .bind(first)
    .bind(month.last_day())
    .fetch_all(&mut *conn)
    .await?;
    let derived: Vec<(Uuid, String, f64)> = sqlx::query_as(
        "SELECT c.project_id, 'analytics_events', sum(c.events)::float8 \
         FROM analytics_event_counts c WHERE c.workspace_id = $1 AND c.day BETWEEN $2 AND $3 GROUP BY c.project_id \
         UNION ALL \
         SELECT e.project_id, 'analytics_events', sum(a.pageviews)::float8 \
         FROM analytics_daily a JOIN environments e ON e.id = a.environment_id JOIN projects p ON p.id = e.project_id \
         WHERE p.workspace_id = $1 AND a.day BETWEEN $2 AND $3 AND a.dimension IN (0, 5) \
           AND NOT EXISTS (SELECT 1 FROM analytics_event_counts c WHERE c.environment_id = a.environment_id \
                             AND c.day BETWEEN $2 AND $3) \
         GROUP BY e.project_id \
         UNION ALL \
         SELECT b.project_id, 'build_minutes', sum(extract(epoch FROM b.finished_at - b.started_at))::float8 / 60 \
         FROM builds b WHERE b.workspace_id = $1 AND b.finished_at IS NOT NULL AND b.started_at IS NOT NULL \
           AND (b.finished_at AT TIME ZONE 'Asia/Jakarta')::date BETWEEN $2 AND $3 GROUP BY b.project_id \
         UNION ALL \
         SELECT v.project_id, 'payment_volume', sum(v.paid_amount - v.refunded_amount)::float8 \
         FROM billing_volume_daily v WHERE v.workspace_id = $1 AND v.mode = 'live' AND v.currency = 'IDR' \
           AND v.day BETWEEN $2 AND $3 GROUP BY v.project_id",
    )
    .bind(workspace_id)
    .bind(first)
    .bind(month.last_day())
    .fetch_all(&mut *conn)
    .await?;

    let mut totals: BTreeMap<&str, f64> = BTreeMap::new();
    let mut per_project: BTreeMap<Uuid, BTreeMap<&'static str, f64>> = BTreeMap::new();
    let mut project_days: BTreeMap<Date, f64> = BTreeMap::new();
    let meter_name = |m: &str| METERS.iter().find(|(name, _)| *name == m).map(|(name, _)| *name);
    for (project, day, meter, quantity) in &stored {
        let Some(name) = meter_name(meter) else { continue };
        *totals.entry(name).or_default() += quantity;
        *per_project.entry(*project).or_default().entry(name).or_default() += quantity;
        if name == "projects" {
            *project_days.entry(*day).or_default() += quantity;
        }
    }
    for (project, meter, quantity) in &derived {
        let Some(name) = meter_name(meter) else { continue };
        *totals.entry(name).or_default() += quantity;
        *per_project.entry(*project).or_default().entry(name).or_default() += quantity;
    }

    let names: BTreeMap<Uuid, String> =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM projects WHERE id = ANY($1)")
            .bind(per_project.keys().copied().collect::<Vec<_>>())
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
    let projects = per_project
        .into_iter()
        .map(|(project_id, quantities)| ProjectView {
            name: if project_id == WORKSPACE_LEVEL {
                "Workspace".into()
            } else {
                names.get(&project_id).cloned().unwrap_or_else(|| "(deleted project)".into())
            },
            project_id,
            quantities: quantities.into_iter().map(|(k, v)| (k, round3(v))).collect(),
        })
        .collect();

    let as_of: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT sampled_at FROM platform_meter_state").fetch_one(&mut *conn).await?;

    let (meters, lines, total_idr) = if enabled {
        let all = plans(&mut *conn).await?;
        let periods = periods(&mut *conn, workspace_id).await?;
        let find = |name: &str| all.iter().find(|p| p.plan == name);
        let free = find("free").cloned().unwrap_or_else(PlanRow::self_host);
        let mut days: Vec<(&PlanRow, f64)> = Vec::new();
        let mut day = first;
        while day <= last {
            let starts = day.midnight().assume_offset(WIB);
            let plan = find(plan_at(&periods, starts)).unwrap_or(&free);
            days.push((plan, project_days.get(&day).copied().unwrap_or(0.0)));
            day = match day.next_day() {
                Some(next) => next,
                None => break,
            };
        }
        // Meters are priced by the plan at the month's end, or for the current month by the plan
        // now (a day is otherwise priced by the plan at its start).
        let closing = if estimate {
            find(plan_at(&periods, now)).unwrap_or(&free)
        } else {
            days.last().map_or(&free, |(plan, _)| *plan)
        };
        let mut lines = plan_lines(&days, month.days());
        let (meters, usage) = usage_lines(closing, &totals, &currency);
        lines.extend(usage);
        let total = lines.iter().map(|l| l.amount_idr).sum();
        (meters, lines, total)
    } else {
        let (meters, _) = usage_lines(&PlanRow::self_host(), &totals, &currency);
        (meters, Vec::new(), 0)
    };

    let credit = if enabled { Some(credit_view(conn, workspace_id, &month.to_string()).await?) } else { None };
    Ok(WorkspaceUsage {
        workspace_id,
        month: month.to_string(),
        estimate,
        as_of,
        meters,
        projects,
        lines,
        total_idr,
        currency,
        credit,
    })
}

async fn credit_view(conn: &mut PgConnection, workspace_id: Uuid, month: &str) -> Result<CreditView, sqlx::Error> {
    let (balance, last_topup): (i64, Option<i64>) =
        sqlx::query_as("SELECT credit_idr, credit_last_topup FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&mut *conn)
            .await?;
    let drawn: Vec<(String, i64)> =
        sqlx::query_as("SELECT meter, amount FROM credit_draws WHERE workspace_id = $1 AND month = $2")
            .bind(workspace_id)
            .bind(month)
            .fetch_all(conn)
            .await?;
    Ok(CreditView { balance, last_topup, drawn: drawn.into_iter().collect() })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn plan(name: &str, price: i64, per: &str) -> PlanRow {
        PlanRow {
            plan: name.into(),
            tier: "paid".into(),
            price_idr: price,
            price_usd: 0,
            prices: Prices::default(),
            price: None,
            currency: None,
            price_per: per.into(),
            included: json!({ "compute": 100, "egress": 10 }),
            unit_prices: json!({ "compute": 250, "egress": 1500, "projects": 999 }),
            unit_prices_usd: json!({ "egress": 5 }),
            fee_rate: 0.007,
        }
    }

    #[test]
    fn plan_lines_prorate_by_days_and_projects() {
        let free = plan("free", 0, "workspace");
        let pro = plan("pro", 300_000, "project");
        let team = plan("team", 2_000_000, "workspace");
        // 10 free days, 15 pro days with 2 projects, 6 team days: a 31-day month.
        let mut days: Vec<(&PlanRow, f64)> = vec![(&free, 1.0); 10];
        days.extend(vec![(&pro, 2.0); 15]);
        days.extend(vec![(&team, 2.0); 6]);
        let lines = plan_lines(&days, 31);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].description, "Pro plan, 30 project-days of 31");
        assert_eq!(lines[0].amount_idr, 290_323); // 300 000 × 30 / 31 = 290 322.58
        assert_eq!(lines[1].description, "Team plan, 6 days of 31");
        assert_eq!(lines[1].amount_idr, 387_097); // 2 000 000 × 6 / 31 = 387 096.77
    }

    #[test]
    fn usage_above_included_and_the_fee() {
        let pro = plan("pro", 300_000, "project");
        let quantities = BTreeMap::from([
            ("compute", 130.4),
            ("egress", 9.0),
            ("projects", 62.0),
            ("payment_volume", 12_345_678.0),
            ("build_minutes", 50.0),
        ]);
        let (views, lines) = usage_lines(&pro, &quantities, "IDR");
        let compute = views.iter().find(|v| v.meter == "compute").unwrap();
        assert_eq!((compute.billable, compute.charge_idr), (30.4, 7600));
        let egress = views.iter().find(|v| v.meter == "egress").unwrap();
        assert_eq!((egress.billable, egress.charge_idr), (0.0, 0), "under the included amount");
        let builds = views.iter().find(|v| v.meter == "build_minutes").unwrap();
        assert_eq!(builds.unit_price, None, "no unit price: not billed");
        let projects = views.iter().find(|v| v.meter == "projects").unwrap();
        assert_eq!(projects.unit_price, None, "projects price the plan, never per unit");
        let kinds: Vec<_> = lines.iter().map(|l| (l.kind, l.amount_idr)).collect();
        assert_eq!(kinds, vec![("usage", 7600), ("fee", 86_420)]); // 12 345 678 × 0.7 % = 86 419.75
    }

    #[test]
    fn plan_periods() {
        let t = |h: i64| OffsetDateTime::UNIX_EPOCH + time::Duration::hours(h);
        let periods = vec![
            Period { plan: "pro".into(), starts_at: t(10), ends_at: Some(t(20)) },
            Period { plan: "free".into(), starts_at: t(20), ends_at: None },
        ];
        assert_eq!(plan_at(&periods, t(5)), "free");
        assert_eq!(plan_at(&periods, t(10)), "pro");
        assert_eq!(plan_at(&periods, t(19)), "pro");
        assert_eq!(plan_at(&periods, t(20)), "free");
        assert_eq!(rupiah(0.5), 1);
        assert_eq!(rupiah(1.49), 1);
        assert_eq!(rupiah(-3.0), 0);
    }
}
