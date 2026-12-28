//! The image of a sandbox: a public one, or one that the project has pushed to the server's own registry.

use std::time::Duration;

use uuid::Uuid;

use super::numbers::IMAGE_BYTES_MAX;
use crate::cache::TtlCache;
use crate::compute::image_lookup::{ImageRef, LookupError, Resolved, resolve, resolve_own};
use crate::compute::registry::{self, Access};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// A tag is asked for at its registry so often at most. What a digest names never changes, and the lookup itself keeps
/// that for a day.
const KNOWN_FOR: Duration = Duration::from_secs(3600);
const KNOWN_MAX: usize = 512;
/// How long Docker Hub counts what it has been asked for, and what is said of another registry that takes no more.
const DOCKER_HUB_S: u64 = 3600;
const BUSY_S: u64 = 60;

/// The digests of tags, and how large these images are.
pub struct Tags(TtlCache<ImageRef, (String, i64)>);

impl Default for Tags {
    fn default() -> Self {
        Self(TtlCache::new(KNOWN_FOR, KNOWN_MAX))
    }
}

/// An image that a server can load.
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    /// As somebody has named it.
    pub name: String,
    /// By its digest alone, as a server gets it: two tags of one image are one image there.
    pub pinned: String,
    pub digest: String,
}

/// Whose sandbox it is to be.
pub struct Whose<'a> {
    pub project_id: Uuid,
    pub project_ref: &'a str,
    /// Whether they may have the project's own images: these are its code.
    pub own_images: bool,
}

fn refused(why: &LookupError) -> AppError {
    let sentence = format!("{why}.");
    match why {
        LookupError::TooMany { docker_hub } => {
            let seconds = if *docker_hub { DOCKER_HUB_S } else { BUSY_S };
            AppError::rate_limited(seconds).with_detail(sentence)
        }
        _ => AppError::field("image", "not_found").with_detail(sentence),
    }
}

/// What `named` is now, or the image that this server's sandboxes have when nobody names one.
pub async fn find(state: &AppState, whose: &Whose<'_>, named: Option<&str>) -> AppResult<Image> {
    let compute = &state.config.compute;
    let Some(name) = named.or(compute.sandbox_image.as_deref()) else {
        return Err(AppError::field("image", "required"));
    };
    let image = ImageRef::parse(name).ok_or_else(|| AppError::field("image", "invalid_format"))?;
    let (digest, bytes) = if let (None, Some(digest)) = (named, image.digest()) {
        // The release says which one it is, so no registry has to answer before a server's first sandbox is made.
        (digest.to_owned(), 0)
    } else if compute.registry_host.as_deref() == Some(image.host()) {
        own(state, whose, &image).await?
    } else if state.config.former().any(|was| was.registry.as_deref() == Some(image.host())) {
        // The registry had that name once. Whoever has it now would be sent what opens the one that we have.
        return Err(refused(&LookupError::NotFound));
    } else {
        public(state, whose, &image).await?
    };
    if bytes > IMAGE_BYTES_MAX {
        return Err(AppError::field("image", "too_large")
            .with_detail(format!("The image of a sandbox may have {} GB.", IMAGE_BYTES_MAX >> 30)));
    }
    let pinned = format!("{}/{}@{digest}", image.host(), image.repository());
    Ok(Image { name: name.to_owned(), pinned, digest })
}

async fn public(state: &AppState, whose: &Whose<'_>, image: &ImageRef) -> AppResult<(String, i64)> {
    let tags = &state.compute.sandbox_tags.0;
    if let Some(known) = tags.get(image) {
        return Ok(known);
    }
    if let Some(why) = state.compute.images.refused(image) {
        // Nobody asks for it now, so it does not count.
        return Err(refused(&why));
    }
    state.limits.app_images_person.check(&whose.project_id)?;
    let epoch = tags.epoch();
    let found = resolve(state, std::slice::from_ref(image)).await.pop().unwrap_or(Err(LookupError::NotFound));
    let Resolved { digest, bytes, .. } = found.map_err(|why| refused(&why))?;
    tags.insert_if_epoch(epoch, image.clone(), (digest.clone(), bytes));
    Ok((digest, bytes))
}

/// One of the server's own registry. Its first folder says whose it is.
async fn own(state: &AppState, whose: &Whose<'_>, image: &ImageRef) -> AppResult<(String, i64)> {
    if !whose.own_images {
        return Err(AppError::forbidden().with_detail(
            "An image of this server's registry is the project's code: a token needs `deployments:write` for it too.",
        ));
    }
    if image.repository().split_once('/').is_none_or(|(of, _)| of != whose.project_ref) {
        return Err(refused(&LookupError::NotFound));
    }
    let access = [Access { repository: image.repository().to_owned(), actions: vec!["pull"] }];
    let (token, _) = registry::signer(state).await?.token(image.host(), "sandboxes", &access, registry::TOKEN_TTL_S)?;
    let found = resolve_own(state, image, token).await;
    let Resolved { digest, bytes, .. } = found.map_err(|why| refused(&why))?;
    Ok((digest, bytes))
}
