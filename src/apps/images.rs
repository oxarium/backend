//! The images of an app as their registries have them when somebody looks at it (apps.md "Looking up
//! an image"): their digests, and what they say about themselves.

use std::collections::BTreeMap;
use std::time::Duration;

use oxa_compose::Plan;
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

/// Looks up the images of a plan, and says which ones cannot be had. `tested` are the digests that
/// the makers of the catalogue have tried an app with, by the same texts.
pub async fn look_up(
    state: &AppState,
    person: Uuid,
    plan: &Plan,
    tested: &BTreeMap<String, String>,
) -> AppResult<(Images, Vec<AppFinding>)> {
    let mut texts: Vec<&str> = plan.services.iter().map(|service| &*service.image).collect();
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

    let mut findings = Vec::new();
    for service in &plan.services {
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

/// What a server without any of the images of a plan downloads. None: not all of them are known.
pub fn download_bytes(plan: &Plan, images: &Images) -> Option<i64> {
    // Two services of one image download it once.
    let used: BTreeMap<&str, i64> = plan
        .services
        .iter()
        .map(|service| Some((&*service.image, images.get(&*service.image)?.bytes)))
        .collect::<Option<_>>()?;
    Some(used.into_values().fold(0, i64::saturating_add))
}

/// The images of a plan by the names of its services in the file.
pub fn by_service(plan: &Plan, images: &Images) -> AppResult<Images> {
    let of = |service: &oxa_compose::Service| -> AppResult<(String, SourceImage)> {
        let image = images.get(&*service.image).ok_or_else(|| AppError::internal("an app's image is not known"))?;
        Ok((service.compose_name.clone(), image.clone()))
    };
    plan.services.iter().map(of).collect()
}
