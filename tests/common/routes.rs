//! Every route of the console, read from the router's source: a new one is covered without another list of them.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use http::Method;

/// The methods and the paths, these with their parameters in braces.
pub fn all() -> Vec<(Method, &'static str)> {
    let source = include_str!("../../src/http/mod.rs");
    let mut routes = Vec::new();
    for chunk in source.split(".route(").skip(1) {
        let Some(start) = chunk.find('"') else { continue };
        let Some(len) = chunk[start + 1..].find('"') else { continue };
        let path = &chunk[start + 1..start + 1 + len];
        let handlers = &chunk[start + 1 + len..];
        for (name, method) in [
            ("get(", Method::GET),
            ("post(", Method::POST),
            ("put(", Method::PUT),
            ("patch(", Method::PATCH),
            ("delete(", Method::DELETE),
        ] {
            let routed = handlers.match_indices(name).any(|(at, _)| {
                // `get(` as a method router, not the end of a handler's name (`admin_get(`).
                let part_of_a_name = |c: char| c.is_alphanumeric() || c == '_' || c == ':';
                handlers[..at].ends_with("axum::routing::") || !handlers[..at].ends_with(part_of_a_name)
            });
            if routed {
                routes.push((method, path));
            }
        }
    }
    routes
}

/// A path with what `of` has for each of its parameters.
pub fn filled(path: &str, of: impl Fn(&str) -> String) -> String {
    let part = |part: &str| match part.strip_prefix('{').and_then(|name| name.strip_suffix('}')) {
        Some(name) => of(name),
        None => part.to_owned(),
    };
    path.split('/').map(part).collect::<Vec<_>>().join("/")
}
