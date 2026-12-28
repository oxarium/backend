//! The images of an app as their registries have them when somebody looks at it (apps.md "Looking up
//! an image"): their digests, and what they say about themselves.

use std::collections::BTreeMap;
use std::time::Duration;

use oxa_compose::{Plan, Service};
use uuid::Uuid;

use super::source::SourceImage;
use crate::cache::TtlCache;
use crate::compute::image_lookup::{ImageConfig, ImageRef, Resolved, resolve};
use crate::error::{AppError, AppFinding, AppResult};
use crate::state::AppState;

/// A form asks for the same images whenever somebody has stopped typing, and then comes the install.
const KNOWN_FOR: Duration = Duration::from_secs(300);
const KNOWN_MAX: usize = 256;
/// An image that says more about itself is asked for each time.
const KNOWN_WORDS_MAX: usize = 4 * 1024;
/// A registry is somebody else's server: a person has so many different images looked up at once, and
/// then one in each period.
pub const AT_ONCE: u32 = 90;
pub const ONE_MORE: Duration = Duration::from_secs(2);

pub struct Known(TtlCache<ImageRef, Resolved>);

impl Default for Known {
    fn default() -> Self {
        Self(TtlCache::new(KNOWN_FOR, KNOWN_MAX))
    }
}

/// What is known of the images of a plan, by their texts in the file.
pub type Images = BTreeMap<String, SourceImage>;

/// What the build of a deployment has made of the services of its compose file.
#[derive(Clone)]
pub struct Made {
    pub deployment_id: Uuid,
    /// Where it was built.
    pub location: String,
    /// By their names in the build's report.
    pub images: BTreeMap<String, MadeImage>,
}

#[derive(Clone)]
pub struct MadeImage {
    pub image: SourceImage,
    pub duration_ms: Option<i64>,
}

/// The services of a plan whose images are somebody else's.
fn of_others(plan: &Plan) -> impl Iterator<Item = &Service> {
    plan.services.iter().filter(|service| service.built.is_none())
}

/// Whether nobody has to be asked for an image of this plan any more.
pub fn all_there(plan: &Plan, images: &Images) -> bool {
    of_others(plan).all(|service| images.contains_key(&*service.image))
}

/// What is known already when somebody looks images up, by their texts in the file.
#[derive(Clone, Copy)]
pub struct Before<'a> {
    /// These are not asked for.
    pub images: &'a Images,
    /// What runs now. One of these goes on where its registry does not say what its text means by now.
    pub older: &'a Images,
    /// The digests that the makers of the catalogue have tried an app with.
    pub tested: &'a BTreeMap<String, String>,
}

/// Looks up the images of a plan that are not there yet, and says which ones cannot be had.
pub async fn look_up(
    state: &AppState,
    person: Uuid,
    plan: &Plan,
    before: Before<'_>,
) -> AppResult<(Images, Vec<AppFinding>)> {
    let Before { images: there, older, tested } = before;
    let mut texts: Vec<&str> =
        of_others(plan).map(|service| &*service.image).filter(|text| !there.contains_key(*text)).collect();
    texts.sort_unstable();
    texts.dedup();
    let mut found: BTreeMap<&str, Result<SourceImage, (&'static str, String)>> = BTreeMap::new();
    let (mut asked, mut images) = (Vec::new(), Vec::new());
    let known = &state.apps.images.0;
    // A service without an image has an error of its own.
    for text in texts.into_iter().filter(|text| !text.is_empty()) {
        let named = ImageRef::parse(text);
        let image = match (named, tested.get(text)) {
            (Some(image), Some(digest)) => ImageRef::parse(&image.at(digest)),
            (image, _) => image,
        };
        let Some(image) = image else {
            found.insert(text, Err(("image_not_found", "This is no name of an image".to_owned())));
            continue;
        };
        if let Some(resolved) = known.get(&image) {
            found.insert(text, Ok(of(text, &image, resolved)));
        } else if let Some(why) = state.compute.images.refused(&image) {
            // Nobody asks for it now, so it does not count.
            found.insert(text, Err((why.code(), why.to_string())));
        } else {
            asked.push(text);
            images.push(image);
        }
    }
    let count = u32::try_from(images.len()).unwrap_or(u32::MAX);
    state.limits.app_images_person.check_n(&person, count)?;
    let epoch = known.epoch();
    let answers = if images.is_empty() { Vec::new() } else { resolve(state, &images).await };
    for ((text, image), answer) in asked.into_iter().zip(images).zip(answers) {
        let answer = match answer {
            Ok(resolved) => {
                if words(&resolved.config) <= KNOWN_WORDS_MAX {
                    known.insert_if_epoch(epoch, image.clone(), resolved.clone());
                }
                Ok(of(text, &image, resolved))
            }
            Err(why) => Err((why.code(), why.to_string())),
        };
        found.insert(text, answer);
    }

    for (text, answer) in found.iter_mut().filter(|(_, answer)| answer.is_err()) {
        if let Some(image) = older.get(*text) {
            *answer = Ok(image.clone());
        }
    }

    let mut findings = Vec::new();
    for service in of_others(plan) {
        if let Some(Err((code, message))) = found.get(&*service.image) {
            findings.push(AppFinding {
                service: Some(service.compose_name.clone()),
                key: Some("image".to_owned()),
                line: Some(service.image_place.line),
                column: Some(service.image_place.column),
                code,
                message: message.clone(),
            });
        }
    }
    let images = found.into_iter().filter_map(|(text, image)| Some((text.to_owned(), image.ok()?))).collect();
    Ok((images, findings))
}

fn of(text: &str, image: &ImageRef, resolved: Resolved) -> SourceImage {
    let Resolved { digest, bytes, config } = resolved;
    SourceImage { text: text.to_owned(), image: image.at(&digest), bytes, config }
}

fn words(config: &ImageConfig) -> usize {
    let test = config.health.iter().flat_map(|health| &health.test);
    config.volumes.iter().chain(&config.command).chain(test).map(String::len).sum()
}

/// What a server without any of the images of a plan downloads, beside what is built. None: not all of them are known.
pub fn download_bytes(plan: &Plan, images: &Images) -> Option<i64> {
    // Two services of one image download it once.
    let used: BTreeMap<&str, i64> = of_others(plan)
        .map(|service| Some((&*service.image, images.get(&*service.image)?.bytes)))
        .collect::<Option<_>>()?;
    Some(used.into_values().fold(0, i64::saturating_add))
}

/// The images of a plan by the names of its services in the file.
pub fn by_service(plan: &Plan, images: &Images, made: Option<&Made>) -> AppResult<Images> {
    let of = |service: &Service| -> AppResult<(String, SourceImage)> {
        let image = match &service.built {
            Some(name) => made.and_then(|made| Some(&made.images.get(name)?.image)),
            None => images.get(&*service.image),
        };
        let image = image.ok_or_else(|| AppError::internal("an app's image is not known"))?;
        Ok((service.compose_name.clone(), image.clone()))
    };
    plan.services.iter().map(of).collect()
}
