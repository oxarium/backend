//! Compute sizes for the cloud plans (compute.md "Compute sizes"; the limits
//! are in prd.md "Cloud plans"). A size is a named CPU and memory pair; a
//! service (per environment) and a database carry one when platform billing is
//! on. Free has one fixed size, Pro picks any: up to the included one at once,
//! a larger one as a prepaid add-on.
//!
//! The catalog is configuration: `COMPUTE_SIZES` is a comma list of
//! `name:cpu_millis:memory_mib[:monthly_price_idr]`, the first entry being the
//! Free size; `COMPUTE_SIZE_INCLUDED` names Pro's included size and
//! `COMPUTE_PRO_INCLUDED` whether Pro includes it for every service and
//! database (`per_resource`) or for one per workspace (`per_workspace`, the
//! default by the owner's decision of 2026-12-15: the others pay the included
//! size's price as an add-on). The default add-on prices are placeholders.

use std::sync::OnceLock;

use serde::Serialize;

const MIB: i64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Size {
    pub name: String,
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    /// IDR a month as an add-on (sizes above the included one).
    pub monthly_price: Option<i64>,
}

impl Size {
    /// What users see: "1 vCPU · 1 GB RAM" (no node, host or capacity behind it).
    pub fn label(&self) -> String {
        let cpu = f64::from(self.cpu_millis) / 1000.0;
        let cpu = if self.cpu_millis % 1000 == 0 { format!("{cpu:.0}") } else { format!("{cpu}") };
        let memory = if self.memory_bytes % (1024 * MIB) == 0 {
            format!("{} GB", self.memory_bytes / (1024 * MIB))
        } else {
            format!("{} MB", self.memory_bytes / MIB)
        };
        format!("{cpu} vCPU · {memory} RAM")
    }
}

#[derive(Clone, Debug)]
pub struct Catalog {
    /// Smallest first; `sizes[0]` is the Free size.
    pub sizes: Vec<Size>,
    /// Index of Pro's included size.
    included: usize,
    pub per_workspace: bool,
}

const DEFAULT: &str =
    "nano:500:512,micro:1000:1024:75000,small:2000:2048:150000,medium:2000:4096:300000,large:4000:8192:600000";

impl Catalog {
    pub fn parse(list: &str, included: &str, per_workspace: bool) -> Result<Self, String> {
        let mut sizes: Vec<Size> = Vec::new();
        for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let parts: Vec<&str> = entry.split(':').collect();
            let bad = || format!("COMPUTE_SIZES: `{entry}` is not name:cpu_millis:memory_mib[:monthly_price_idr]");
            if !(3..=4).contains(&parts.len()) {
                return Err(bad());
            }
            let name = parts[0];
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(bad());
            }
            let cpu: i32 = parts[1].parse().map_err(|_| bad())?;
            let mib: i64 = parts[2].parse().map_err(|_| bad())?;
            // The runtime limits the API and the schema accept (50 m–4000 m, 32 MiB–8 GiB).
            if !(50..=4000).contains(&cpu) || !(32..=8192).contains(&mib) {
                return Err(format!("COMPUTE_SIZES: `{entry}` is outside 50–4000 m and 32–8192 MiB"));
            }
            let monthly_price = match parts.get(3) {
                Some(p) => Some(p.parse::<i64>().ok().filter(|p| *p >= 0).ok_or_else(bad)?),
                None => None,
            };
            if sizes.iter().any(|s| s.name == name) {
                return Err(format!("COMPUTE_SIZES: `{name}` appears twice"));
            }
            if sizes.last().is_some_and(|prev| prev.memory_bytes > mib * MIB || prev.cpu_millis > cpu) {
                return Err(format!("COMPUTE_SIZES: list sizes smallest first (`{name}`)"));
            }
            sizes.push(Size { name: name.to_owned(), cpu_millis: cpu, memory_bytes: mib * MIB, monthly_price });
        }
        if sizes.len() < 2 {
            return Err("COMPUTE_SIZES needs the Free size and at least one more".to_owned());
        }
        let included = sizes
            .iter()
            .position(|s| s.name == included)
            .ok_or_else(|| format!("COMPUTE_SIZE_INCLUDED: `{included}` is not in COMPUTE_SIZES"))?;
        Ok(Self { sizes, included, per_workspace })
    }

    pub fn defaults() -> Self {
        let size = |name: &str, cpu_millis: i32, mib: i64, monthly_price: Option<i64>| Size {
            name: name.to_owned(),
            cpu_millis,
            memory_bytes: mib * MIB,
            monthly_price,
        };
        Self {
            sizes: vec![
                size("nano", 500, 512, None),
                size("micro", 1000, 1024, Some(75_000)),
                size("small", 2000, 2048, Some(150_000)),
                size("medium", 2000, 4096, Some(300_000)),
                size("large", 4000, 8192, Some(600_000)),
            ],
            included: 1,
            per_workspace: false,
        }
    }

    pub fn get(&self, name: &str) -> Option<&Size> {
        self.sizes.iter().find(|s| s.name == name)
    }

    /// The fixed size on Free.
    pub fn free(&self) -> &Size {
        &self.sizes[0]
    }

    /// Pro's included size (and a new Pro service's default).
    pub fn included(&self) -> &Size {
        &self.sizes[self.included]
    }

    fn rank(&self, name: &str) -> Option<usize> {
        self.sizes.iter().position(|s| s.name == name)
    }

    /// The default size on a plan.
    pub fn default_for(&self, plan: &str) -> &Size {
        if selectable(plan) { self.included() } else { self.free() }
    }

    /// What `name` is on `plan`. `included_taken`: with `per_workspace`, another
    /// service or database of the workspace already has a size above the Free one.
    pub fn availability(&self, plan: &str, name: &str, included_taken: bool) -> Availability {
        match self.rank(name) {
            None => Availability::NotAllowed,
            Some(0) if !selectable(plan) => Availability::Included,
            Some(_) if !selectable(plan) => Availability::NotAllowed,
            Some(0) => Availability::Included,
            Some(_) if self.per_workspace && included_taken => Availability::AddOn,
            Some(rank) if rank <= self.included => Availability::Included,
            Some(_) => Availability::AddOn,
        }
    }

    /// Whether a size counts against `per_workspace`'s one included size.
    pub fn above_free(&self, name: &str) -> bool {
        self.rank(name).is_some_and(|rank| rank > 0)
    }
}

/// Plans whose workspaces choose their compute size (prd.md "Cloud plans": Pro;
/// the hidden `team` and the operators' `enterprise` are at least Pro).
pub fn selectable(plan: &str) -> bool {
    matches!(plan, "pro" | "team" | "enterprise")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Included,
    AddOn,
    NotAllowed,
}

/// The catalog this process uses (read once from the environment).
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let list = std::env::var("COMPUTE_SIZES").ok().filter(|v| !v.trim().is_empty());
        let included = std::env::var("COMPUTE_SIZE_INCLUDED").ok().filter(|v| !v.trim().is_empty());
        let per_workspace = match std::env::var("COMPUTE_PRO_INCLUDED").ok().as_deref().map(str::trim) {
            None | Some("" | "per_workspace") => true,
            Some("per_resource") => false,
            Some(other) => {
                tracing::error!(
                    value = other,
                    "COMPUTE_PRO_INCLUDED is per_resource or per_workspace; using per_workspace"
                );
                true
            }
        };
        match Catalog::parse(list.as_deref().unwrap_or(DEFAULT), included.as_deref().unwrap_or("micro"), per_workspace)
        {
            Ok(catalog) => catalog,
            Err(err) => {
                tracing::error!(%err, "invalid compute size catalog; using the defaults");
                Catalog::defaults()
            }
        }
    })
}

/// `GET /v1/compute/sizes` entries.
#[derive(Debug, Serialize)]
pub struct SizeView {
    pub name: String,
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    pub label: String,
    pub availability: Option<Availability>,
    pub monthly_price: Option<i64>,
}

pub fn views(catalog: &Catalog, plan: Option<&str>, included_taken: bool) -> Vec<SizeView> {
    catalog
        .sizes
        .iter()
        .map(|s| {
            let availability = plan.map(|p| catalog.availability(p, &s.name, included_taken));
            SizeView {
                name: s.name.clone(),
                cpu_millis: s.cpu_millis,
                memory_bytes: s.memory_bytes,
                label: s.label(),
                availability,
                // A price only where the size is (or may be) an add-on.
                monthly_price: s.monthly_price.filter(|_| match availability {
                    Some(a) => a == Availability::AddOn,
                    None => {
                        catalog.rank(&s.name) > Some(catalog.included)
                            || (catalog.per_workspace && catalog.above_free(&s.name))
                    }
                }),
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_default_catalog_and_its_labels() {
        let c = Catalog::defaults();
        let labels: Vec<String> = c.sizes.iter().map(Size::label).collect();
        assert_eq!(
            labels,
            [
                "0.5 vCPU · 512 MB RAM",
                "1 vCPU · 1 GB RAM",
                "2 vCPU · 2 GB RAM",
                "2 vCPU · 4 GB RAM",
                "4 vCPU · 8 GB RAM"
            ]
        );
        assert_eq!(c.free().name, "nano");
        assert_eq!(c.included().name, "micro");
        assert_eq!(c.default_for("free").name, "nano");
        assert_eq!(c.default_for("pro").name, "micro");
    }

    #[test]
    fn the_default_list_parses_to_the_defaults() {
        let parsed = Catalog::parse(DEFAULT, "micro", false).unwrap();
        assert_eq!(parsed.sizes, Catalog::defaults().sizes);
        assert_eq!(parsed.included, Catalog::defaults().included);
    }

    #[test]
    fn availability_by_plan() {
        let c = Catalog::defaults();
        assert_eq!(c.availability("free", "nano", false), Availability::Included);
        assert_eq!(c.availability("free", "micro", false), Availability::NotAllowed);
        assert_eq!(c.availability("pro", "nano", false), Availability::Included);
        assert_eq!(c.availability("pro", "micro", true), Availability::Included, "per resource");
        assert_eq!(c.availability("pro", "small", false), Availability::AddOn);
        assert_eq!(c.availability("pro", "huge", false), Availability::NotAllowed);
        let prices: Vec<Option<i64>> = views(&c, Some("pro"), false).iter().map(|v| v.monthly_price).collect();
        assert_eq!(prices, [None, None, Some(150_000), Some(300_000), Some(600_000)]);

        // Per workspace: one micro is included, the next is an add-on at micro's price.
        let one = Catalog::parse(DEFAULT, "micro", true).unwrap();
        assert_eq!(one.availability("pro", "micro", false), Availability::Included);
        assert_eq!(one.availability("pro", "micro", true), Availability::AddOn);
        assert_eq!(one.availability("pro", "nano", true), Availability::Included);
        let prices: Vec<Option<i64>> = views(&one, Some("pro"), true).iter().map(|v| v.monthly_price).collect();
        assert_eq!(prices, [None, Some(75_000), Some(150_000), Some(300_000), Some(600_000)]);
    }

    #[test]
    fn bad_catalogs_are_refused() {
        assert!(Catalog::parse("nano:500:512", "nano", false).is_err(), "one size");
        assert!(Catalog::parse("nano:500:512,micro:1000:1024", "large", false).is_err(), "unknown included");
        assert!(Catalog::parse("micro:1000:1024,nano:500:512", "micro", false).is_err(), "not smallest first");
        assert!(Catalog::parse("nano:500:512,big:8000:1024", "nano", false).is_err(), "beyond 4000 m");
        assert!(Catalog::parse("nano:500:512,Nano2:600:600", "nano", false).is_err(), "bad name");
        assert!(Catalog::parse("nano:500:512,micro:1000:1024:-1", "nano", false).is_err(), "negative price");
        assert!(Catalog::parse("a:100:64,b:200:128:9", "b", false).is_ok());
    }
}
