//! The caller's language for problem texts (contract README "Errors"): `id`
//! (Bahasa Indonesia) or `en` (the default), from `Accept-Language`. [`layer`]
//! sets it for the request; [`pick`] chooses a text.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Id,
}

tokio::task_local! {
    static LANG: Lang;
}

/// The language of the request being served (English outside one).
pub fn current() -> Lang {
    LANG.try_with(|l| *l).unwrap_or(Lang::En)
}

/// `en` or `id`, whichever the caller reads.
pub fn pick(en: impl Into<String>, id: impl Into<String>) -> String {
    match current() {
        Lang::En => en.into(),
        Lang::Id => id.into(),
    }
}

/// The preferred of `id` and `en` in an `Accept-Language` value; English when
/// it names neither.
pub fn parse(header: Option<&str>) -> Lang {
    let mut best: Option<(f32, Lang)> = None;
    for part in header.unwrap_or_default().split(',') {
        let mut fields = part.split(';');
        let tag = fields.next().unwrap_or_default().trim().to_ascii_lowercase();
        let lang = match tag.split('-').next() {
            Some("id" | "in") => Lang::Id,
            Some("en") => Lang::En,
            _ => continue,
        };
        let q =
            fields.find_map(|f| f.trim().strip_prefix("q=")).and_then(|q| q.trim().parse::<f32>().ok()).unwrap_or(1.0);
        if q > 0.0 && best.is_none_or(|(b, _)| q > b) {
            best = Some((q, lang));
        }
    }
    best.map_or(Lang::En, |(_, l)| l)
}

/// Runs `work` in `lang` (tests of code that reads the request's language).
#[cfg(test)]
pub async fn scoped<F: std::future::Future>(lang: Lang, work: F) -> F::Output {
    LANG.scope(lang, work).await
}

/// `work` in the language of the current request, wherever it runs (a task
/// of its own does not see the request's task-locals).
pub fn carried<F: std::future::Future>(work: F) -> impl std::future::Future<Output = F::Output> {
    let lang = LANG.try_with(|l| *l).ok();
    async move {
        match lang {
            Some(lang) => LANG.scope(lang, work).await,
            None => work.await,
        }
    }
}

/// Middleware: serves the request in the language it asks for.
pub async fn layer(req: Request, next: Next) -> Response {
    let lang = parse(req.headers().get(http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()));
    LANG.scope(lang, next.run(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preferred_of_id_and_en() {
        assert_eq!(parse(None), Lang::En);
        assert_eq!(parse(Some("id-ID,id;q=0.9,en-US;q=0.8")), Lang::Id);
        assert_eq!(parse(Some("en-US,en;q=0.9,id;q=0.8")), Lang::En);
        assert_eq!(parse(Some("fr-FR, id;q=0.5")), Lang::Id);
        assert_eq!(parse(Some("de")), Lang::En);
        assert_eq!(parse(Some("id;q=0, en;q=0.1")), Lang::En);
    }

    #[tokio::test]
    async fn texts_follow_the_request() {
        assert_eq!(pick("Hello", "Halo"), "Hello");
        assert_eq!(LANG.scope(Lang::Id, async { pick("Hello", "Halo") }).await, "Halo");
    }
}
