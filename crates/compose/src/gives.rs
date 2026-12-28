//! What a project gets when an app is added to it (`gives` of `oxarium.json`): variables that lead the
//! project's own services there.

use std::sync::Arc;

use crate::finding::{Finding, shown};
use crate::plan::Service;
use crate::settings::about;
use crate::values::{Names, Values};

/// What stands for a password in a text that everybody may see.
pub(crate) const HIDDEN: &str = "••••••••";

/// One of these variables.
pub struct Gift {
    pub name: String,
    /// Its value without the passwords in it.
    pub shown: String,
    pub(crate) value: Arc<str>,
}

enum Piece<'t> {
    Text(&'t str),
    /// `${NAME}`: a value of the app.
    Value(&'t str),
    /// `${name}`: where the first service is, or `${name.<service>}`.
    Host(Option<&'t str>),
}

/// None: a `$` stands there for something else.
fn pieces(text: &str) -> Option<Vec<Piece<'_>>> {
    let word = |name: &str| name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (name, after) = rest[at..].strip_prefix("${")?.split_once('}')?;
        pieces.push(Piece::Text(&rest[..at]));
        pieces.push(match name.split_once('.') {
            Some(("name", service)) if !service.is_empty() => Piece::Host(Some(service)),
            None if name == "name" => Piece::Host(None),
            None if !name.is_empty() && word(name) => Piece::Value(name),
            _ => return None,
        });
        rest = after;
    }
    pieces.push(Piece::Text(rest));
    Some(pieces)
}

/// Whether a text of `gives` can be read.
pub(crate) fn fits(text: &str) -> bool {
    pieces(text).is_some()
}

/// The variables with their values. `services` are the containers of the app.
pub(crate) fn of(
    gives: &[(String, String)],
    services: &[Service],
    values: &Values<'_>,
    names: &Names,
    errors: &mut Vec<Finding>,
) -> Vec<Gift> {
    let mut gifts = Vec::with_capacity(gives.len());
    for (name, text) in gives {
        let (mut open, mut hidden) = (String::new(), String::new());
        let mut wrong = |message: String| errors.push(about(&format!("gives.{name}"), message));
        for piece in pieces(text).unwrap_or_default() {
            match piece {
                Piece::Text(text) => {
                    open.push_str(text);
                    hidden.push_str(text);
                }
                Piece::Host(of) => {
                    let mut containers = services.iter();
                    let service = match of {
                        Some(name) => containers.find(|service| service.compose_name == name),
                        None => containers.next(),
                    };
                    match service {
                        Some(service) => {
                            open.push_str(&service.name);
                            hidden.push_str(&service.name);
                        }
                        None => wrong(match of {
                            Some(name) => format!("No container of the compose file has the name `{}`", shown(name)),
                            None => "The compose file has no container".to_owned(),
                        }),
                    }
                }
                Piece::Value(name) => {
                    if !names.has(name) {
                        wrong(format!("The compose file does not use the name `{}`", shown(name)));
                    }
                    let value = values.value(name, true).or_else(|| values.default(name).map(Into::into));
                    let value = value.unwrap_or_default();
                    open.push_str(&value);
                    hidden.push_str(if values.secret(name) { HIDDEN } else { &value });
                }
            }
        }
        gifts.push(Gift { name: name.clone(), shown: hidden, value: open.into() });
    }
    gifts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_text_may_have() {
        let read = |text: &str| {
            let word = |piece: Piece<'_>| match piece {
                Piece::Text(text) => text.to_owned(),
                Piece::Value(name) => format!("<{name}>"),
                Piece::Host(service) => format!("[{}]", service.unwrap_or_default()),
            };
            pieces(text).map(|pieces| pieces.into_iter().map(word).collect::<String>())
        };
        for (text, wanted) in [
            ("6379", "6379"),
            ("${name}", "[]"),
            ("a://b:${A_1}@${name}:1/${name.my-db}", "a://b:<A_1>@[]:1/[my-db]"),
            ("${host}", "<host>"),
        ] {
            assert_eq!(read(text).as_deref(), Some(wanted), "{text}");
        }
        for text in ["$A", "a$", "$$", "${A", "${}", "${A:-b}", "${name.}", "${host.db}", "${a b}"] {
            assert!(!fits(text), "{text}");
        }
    }
}
