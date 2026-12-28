//! What a deployment of a compose file is made from (apps.md "Model"), and the plan of it.
//!
//! A file is planned when somebody looks at it, when it is installed or changed, and once more when
//! its deployment begins: only then its addresses are known, and its variables may have changed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use oxa_compose::{
    Code, Finding, Given, Image, ImageHealth, Plan, Reason, Repository, Role, Secret, Service, Settings,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::catalogue::ours;
use super::repository::Choice;
use crate::compute::config::{Compose, ServiceConfig, Until, Wait};
use crate::compute::image_lookup::{self, ImageConfig};
use crate::crypto::{Aad, Keyring, Sealed, fill_random};
use crate::domain::ServiceKind;
use crate::error::{AppError, AppResult};
use crate::repo::apps::SourceRow;
use crate::repo::compute::ServiceRow;

/// Texts by their names: variables, or what somebody answers.
pub type Values = BTreeMap<String, Arc<str>>;

/// Former services whose databases are remembered.
const PLACES_MAX: usize = 100;

/// What is kept of a file as long as one of its deployments is. People paste passwords into these
/// files, so it is stored sealed and cannot be printed.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Source {
    pub compose: String,
    /// The `oxarium.json` beside it, as it was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// What lies beside a file in a repository, as the build has found it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<Repository>,
    /// Where the data of each Postgres is, by the service's name in the file: null in the one that
    /// Oxarium provides, else in a container of its own, and why. That stays, also for a service that
    /// the file no longer has: one that comes back finds its data.
    pub databases: BTreeMap<String, Option<String>>,
    /// The image of each service by its name in the file. A restart starts the same ones.
    pub images: BTreeMap<String, SourceImage>,
    /// What an API token gave for production. These become variables once a person has said yes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending: BTreeMap<String, String>,
    /// Those of them that builds see from then on.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub for_builds: BTreeSet<String>,
    /// How that token wants the file of the repository to run: what the project does once a person has said yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wish: Option<Choice>,
}

/// An image as it was when somebody asked for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceImage {
    /// Its name in the file, with every `${NAME}` filled in. Empty: a build of the project has made it.
    pub text: String,
    /// The same with its digest: what a server pulls.
    pub image: String,
    pub bytes: i64,
    pub config: ImageConfig,
}

impl Source {
    pub fn seal(&self, keyring: &Keyring, id: Uuid) -> AppResult<Sealed> {
        let mut plain = serde_json::to_vec(self).map_err(AppError::internal)?;
        let sealed = keyring.seal(&plain, Aad::AppSource { source_id: id });
        plain.fill(0);
        sealed
    }

    pub fn open(keyring: &Keyring, row: &SourceRow) -> AppResult<Self> {
        let mut plain = keyring.open(&row.key_id, &row.sealed, Aad::AppSource { source_id: row.id })?;
        // What serde says can have a value in it.
        let source = serde_json::from_slice(&plain).map_err(|_| AppError::internal("an app's source cannot be read"));
        plain.fill(0);
        source
    }

    /// Where its databases are, in the words of a plan.
    pub fn placed(&self) -> BTreeMap<String, Option<Reason>> {
        let read = |word: &String| Reason::read(word).unwrap_or(Reason::Chosen);
        self.databases.iter().map(|(service, reason)| (service.clone(), reason.as_ref().map(read))).collect()
    }

    /// Whether it has this name in it anywhere: of a variable that one of its services could be told.
    pub fn mentions(&self, name: &str) -> bool {
        let beside = self.repository.iter().flat_map(|repository| repository.files.values());
        self.compose.contains(name) || beside.into_iter().any(|file| file.text.contains(name))
    }

    /// Its images, in the words of a plan.
    pub fn images_of(&self) -> BTreeMap<String, Image> {
        self.images.iter().map(|(service, image)| (service.clone(), image.known())).collect()
    }

    /// Those of others, by their texts in the file.
    pub fn images_of_others(&self) -> BTreeMap<String, SourceImage> {
        let others = self.images.values().filter(|image| !image.text.is_empty());
        others.map(|image| (image.text.clone(), image.clone())).collect()
    }

    /// The same file planned once more, with the same images and its databases where they are, and what
    /// is wrong in its settings. What the project has by now is still missing in it.
    pub fn draft(&self, catalogue: bool) -> (Draft, Vec<Finding>) {
        let (settings, unread) = settings(self.settings.as_deref(), catalogue);
        let draft = Draft {
            compose: self.compose.clone(),
            settings,
            catalogue,
            placed: self.placed(),
            images_of: self.images_of(),
            repository: self.repository.clone().map(Arc::new),
            ..Draft::default()
        };
        (draft, unread)
    }
}

/// What a build says about an image that it has made, as it is kept.
pub fn config_of_image(image: &Image) -> ImageConfig {
    let Image { volumes, ports, command, health } = image.clone();
    let health = health.map(|health| image_lookup::ImageHealth {
        test: health.test,
        interval: health.interval,
        timeout: health.timeout,
        start_period: health.start_period,
        retries: health.retries,
    });
    ImageConfig { volumes, ports, command, health }
}

impl SourceImage {
    pub fn known(&self) -> Image {
        let ImageConfig { volumes, ports, command, health } = self.config.clone();
        let health = health.map(|health| ImageHealth {
            test: health.test,
            interval: health.interval,
            timeout: health.timeout,
            start_period: health.start_period,
            retries: health.retries,
        });
        Image { volumes, ports, command, health }
    }
}

/// Where the databases of a new source are: as its plan says, and those of former services as before.
pub fn databases(plan: &Plan, placed: &BTreeMap<String, Option<Reason>>) -> BTreeMap<String, Option<String>> {
    let word = |reason: Option<Reason>| reason.map(|reason| reason.as_str().to_owned());
    let mut all: BTreeMap<_, _> =
        plan.databases.iter().map(|database| (database.service.clone(), word(database.reason))).collect();
    for (service, reason) in placed {
        if all.len() < PLACES_MAX {
            all.entry(service.clone()).or_insert_with(|| word(*reason));
        }
    }
    all
}

/// The settings of an app, and what is wrong in them. An app of the catalogue may have some that this
/// version does not know.
pub fn settings(text: Option<&str>, catalogue: bool) -> (Option<Settings>, Vec<Finding>) {
    let Some(text) = text else { return (None, Vec::new()) };
    if !catalogue {
        return match Settings::read(text) {
            Ok(settings) => {
                let too_new = settings.too_new(ours()).into_iter().collect();
                (Some(settings), too_new)
            }
            Err(wrong) => (None, wrong),
        };
    }
    match Settings::of_catalogue(text, ours()) {
        Ok(Some(settings)) => (Some(settings), Vec::new()),
        Ok(None) => {
            let message = format!("This app needs a newer Oxarium than {}", ours());
            let key = Some("settings.oxarium".to_owned());
            (None, vec![Finding { service: None, key, place: None, code: Code::Invalid, message }])
        }
        Err(wrong) => (None, wrong),
    }
}

/// An app that is to be planned: its file, what somebody says now, and what is known already.
#[derive(Default)]
pub struct Draft {
    pub compose: String,
    pub settings: Option<Settings>,
    /// It is an app of the catalogue.
    pub catalogue: bool,
    /// It is added to a project, and called so there.
    pub addon: Option<String>,
    /// The variables that the project has.
    pub kept: Values,
    pub answers: Values,
    pub managed: BTreeMap<String, bool>,
    pub placed: BTreeMap<String, Option<Reason>>,
    /// Whether this server provides databases to apps.
    pub databases: bool,
    /// The names of the project's services, by those in the file.
    pub names: BTreeMap<String, String>,
    /// The addresses of the services, by their names in the file.
    pub addresses: BTreeMap<String, String>,
    /// What is known of the images, by their texts in the file and by the services' names there.
    pub images: BTreeMap<String, Image>,
    pub images_of: BTreeMap<String, Image>,
    /// What lies beside a file in a repository.
    pub repository: Option<Arc<Repository>>,
    /// Names that have a value which is not known yet, or which whoever plans it does not see.
    pub hidden: BTreeSet<String>,
}

impl Draft {
    /// Err: Docker Compose would refuse the file as well.
    pub fn plan(&self) -> Result<Plan, Finding> {
        let given = Given {
            settings: self.settings.as_ref(),
            catalogue: self.catalogue,
            addon: self.addon.as_deref(),
            kept: &self.kept,
            answers: &self.answers,
            managed: &self.managed,
            placed: &self.placed,
            databases: self.databases,
            names: &self.names,
            addresses: &self.addresses,
            images: &self.images,
            images_of: &self.images_of,
            repository: self.repository.as_deref(),
            hidden: &self.hidden,
        };
        Plan::of(&self.compose, &given)
    }
}

/// A new value of this kind.
pub fn made(secret: Secret) -> AppResult<String> {
    let mut failed = None;
    let text = secret.make(&mut |bytes| {
        if let Err(err) = fill_random(bytes) {
            failed = Some(err);
        }
    });
    failed.map_or(Ok(text), Err)
}

/// The names that the project's services have, by those in the compose file.
pub fn names_of(services: &[ServiceRow]) -> BTreeMap<String, String> {
    let of = |service: &ServiceRow| {
        let compose = ServiceConfig::from_stored(&service.config).compose?;
        Some((compose.name, service.name.clone()))
    };
    services.iter().filter_map(of).collect()
}

pub fn kind_of(role: Role) -> ServiceKind {
    match role {
        Role::Web => ServiceKind::Web,
        Role::Api => ServiceKind::Api,
        Role::Worker => ServiceKind::Worker,
    }
}

/// The settings of a service, as far as they hang on no value: the rest comes when its deployment
/// begins ([`super::containers`]).
pub fn config_of(service: &Service) -> ServiceConfig {
    let bytes = |bytes: u64| i64::try_from(bytes).unwrap_or(i64::MAX);
    let millis = |millis: u32| i32::try_from(millis).unwrap_or(i32::MAX);
    let waits = service.waits_for.iter().map(|wait| Wait {
        service: wait.service.clone(),
        until: match wait.until {
            oxa_compose::Until::Started => Until::Started,
            oxa_compose::Until::Healthy => Until::Healthy,
            oxa_compose::Until::Completed => Until::Completed,
        },
    });
    let compose = Compose {
        name: service.compose_name.clone(),
        names: service.names.clone(),
        databases: Vec::new(),
        job: service.job,
        on_failure: service.on_failure,
        retries: None,
        waits_for: waits.collect(),
        before: service.before.clone(),
        ends: service.ends.clone(),
        cpu_millis: millis(service.cpu_millis),
        cpu_max_millis: service.cpu_max_millis.map(millis),
        memory_bytes: bytes(service.memory_bytes),
        memory_max_bytes: service.memory_max_bytes.map(bytes),
    };
    ServiceConfig { port: service.port, compose: Some(Box::new(compose)), ..ServiceConfig::default() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyMaterial;

    fn draft(compose: &str) -> Draft {
        Draft { compose: compose.into(), databases: true, ..Draft::default() }
    }

    fn planned(draft: &Draft) -> Plan {
        draft.plan().unwrap_or_else(|finding| panic!("{finding}"))
    }

    const FILE: &str = "
services:
  My_Web:
    image: nginx:1
    ports: ['80:80']
    depends_on: { db: { condition: service_healthy }, cache: { condition: service_started } }
    mem_limit: 512m
  cache: { image: redis:8, restart: on-failure }
  db: { image: postgres:18, environment: { POSTGRES_PASSWORD: secret } }
";

    #[test]
    fn a_source_is_sealed_with_its_own_id() {
        let ring = Keyring::new(&KeyMaterial { id: "k1".into(), key: [7; 32] }, &[]);
        let config = ImageConfig { volumes: vec!["/data".into()], ports: vec![80], ..ImageConfig::default() };
        let image =
            SourceImage { text: "nginx:1".into(), image: "docker.io/library/nginx:1@x".into(), bytes: 5, config };
        let source = Source {
            compose: "services: {}".into(),
            databases: [("db".to_owned(), None), ("old".to_owned(), Some("chosen".to_owned()))].into(),
            images: [("My_Web".to_owned(), image.clone())].into(),
            ..Source::default()
        };
        let id = Uuid::from_u128(1);
        let Sealed { key_id, blob } = source.seal(&ring, id).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(!blob.windows(8).any(|part| part == b"services"));
        let row = |id| SourceRow { id, slug: None, revision: None, key_id: key_id.clone(), sealed: blob.clone() };
        let opened = Source::open(&ring, &row(id)).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!((opened.compose.as_str(), &opened.images["My_Web"]), ("services: {}", &image));
        assert_eq!(opened.placed(), [("db".to_owned(), None), ("old".to_owned(), Some(Reason::Chosen))].into());
        let (again, unread) = opened.draft(false);
        assert_eq!((again.images_of["My_Web"].volumes.as_slice(), unread.len()), (["/data".to_owned()].as_slice(), 0));
        assert_eq!((again.compose.as_str(), again.placed["old"]), ("services: {}", Some(Reason::Chosen)));
        assert!(Source::open(&ring, &row(Uuid::from_u128(3))).is_err());
    }

    #[test]
    fn what_a_service_is_told_before_its_values_are_known() {
        let plan = planned(&draft(FILE));
        let web = plan.services.iter().find(|service| service.compose_name == "My_Web").unwrap();
        assert_eq!((web.name.as_str(), kind_of(web.role)), ("my-web", ServiceKind::Web));
        let config = config_of(web);
        assert_eq!(config.port, Some(80));
        let compose = config.compose.unwrap();
        assert_eq!((compose.name.as_str(), compose.job, compose.on_failure), ("My_Web", false, false));
        assert_eq!((compose.memory_bytes, compose.memory_max_bytes), (256 << 20, Some(512 << 20)));
        assert_eq!((compose.cpu_millis, compose.cpu_max_millis), (250, None));
        let waits: Vec<_> = compose.waits_for.iter().map(|wait| (wait.service.as_str(), wait.until)).collect();
        assert_eq!(waits, [("db", Until::Healthy), ("cache", Until::Started)]);
        // The database has no container, so it is no service of the project.
        let [_, cache] = plan.services.as_slice() else { panic!("{} services", plan.services.len()) };
        assert!(config_of(cache).may_end());
    }

    /// An update leaves each database where it is, and one that comes back finds its data.
    #[test]
    fn where_the_databases_are() {
        let first = draft(FILE);
        assert_eq!(databases(&planned(&first), &first.placed), [("db".to_owned(), None)].into());

        let own = Draft { managed: [("db".to_owned(), false)].into(), ..draft(FILE) };
        let kept = databases(&planned(&own), &own.placed);
        assert_eq!(kept, [("db".to_owned(), Some("chosen".to_owned()))].into());

        let placed = Source { databases: kept, ..Source::default() }.placed();
        let without = Draft { placed: placed.clone(), ..draft("services: { web: { image: nginx } }") };
        let still = databases(&planned(&without), &without.placed);
        assert_eq!(still, [("db".to_owned(), Some("chosen".to_owned()))].into());
        let again = Draft { placed, ..draft(FILE) };
        assert_eq!(planned(&again).services.len(), 3);
    }

    #[test]
    fn what_is_wrong_in_the_settings() {
        let (settings_of_own, wrong) = settings(Some(r#"{ "name": "Mine", "memory": 5 }"#), false);
        assert!(settings_of_own.is_none());
        assert_eq!(wrong[0].key.as_deref(), Some("settings.memory"));
        // A key that nobody knows is passed over in the catalogue only.
        let (read, wrong) = settings(Some(r#"{ "name": "Mine", "later": true }"#), true);
        assert!(read.is_some_and(|read| read.name.as_deref() == Some("Mine")) && wrong.is_empty());
        for catalogue in [false, true] {
            let (_, wrong) = settings(Some(r#"{ "oxarium": "99.0.0" }"#), catalogue);
            assert_eq!(wrong[0].key.as_deref(), Some("settings.oxarium"), "{}", wrong[0]);
        }
        assert!(settings(None, false).0.is_none());
    }

    #[test]
    fn two_made_values_are_different() {
        let secret = Secret::Password(32);
        let (one, two) = (made(secret).unwrap(), made(secret).unwrap());
        assert_eq!((one.len(), two.len()), (32, 32));
        assert_ne!(one, two);
    }
}
