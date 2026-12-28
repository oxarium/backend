//! `${NAME}` in the values, filled in exactly as Docker Compose does it (compose-go, `template`).
//!
//! Compose finds these places with a pattern whose `.*` takes everything up to the last `}` of the
//! line, and then looks for the brace that belongs to the first name; what stands behind it is read
//! again. The same is done here in one pass, with limits: files come from strangers.

use std::sync::Arc;

/// Defaults inside defaults.
const DEPTH_MAX: usize = 32;
/// The letters of a name. A variable of a project has no more.
pub(crate) const NAME_MAX: usize = 128;

/// The value of a name, if it has one.
pub(crate) type Values<'v> = dyn Fn(&str) -> Option<Arc<str>> + 'v;

/// How a text uses a name.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum How {
    /// It has a value.
    Set,
    /// `${NAME}` without a value: Compose warns and takes an empty text.
    Missing,
    /// `${NAME:-text}` without a value.
    Default(String),
    /// `${NAME:?text}` without a value: Compose stops with this text.
    Required(String),
    /// The text of one of the `secrets` that is not here.
    Secret,
    /// `${NAME:+text}` without a value: nothing is missing.
    Without,
    /// `environment: [NAME]` without a value: Compose leaves it out.
    Handed,
    /// The example of a file with variables shows this text for it.
    Example(String),
}

#[derive(Clone)]
pub(crate) struct Use {
    pub name: String,
    pub how: How,
}

/// Why a text cannot be filled in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    Form,
    Deep,
    Long,
}

impl Broken {
    pub fn message(self) -> &'static str {
        match self {
            Self::Form => "`${` needs a name and a closing brace, as in `${NAME}`. For the sign itself write `$$`",
            Self::Deep => "Defaults stand more than 32 deep inside each other",
            Self::Long => "The file grows too large once its values are filled in",
        }
    }
}

/// Fills in one text. `left` is how many bytes may still be read and written: the caller keeps it
/// for the whole file.
pub(crate) fn fill(text: &str, values: &Values<'_>, left: &mut usize) -> Result<(String, Vec<Use>), Broken> {
    let mut filling = Filling { values, left, uses: Vec::new() };
    let text = filling.text(text, 0)?;
    Ok((text, filling.uses))
}

struct Filling<'a, 'v> {
    values: &'a Values<'v>,
    left: &'a mut usize,
    uses: Vec<Use>,
}

impl Filling<'_, '_> {
    fn spend(&mut self, bytes: usize) -> Result<(), Broken> {
        *self.left = self.left.checked_sub(bytes).ok_or(Broken::Long)?;
        Ok(())
    }

    fn text(&mut self, text: &str, depth: usize) -> Result<String, Broken> {
        if depth > DEPTH_MAX {
            return Err(Broken::Deep);
        }
        self.spend(text.len())?;
        let bytes = text.as_bytes();
        let mut line = Line::default();
        let mut out = String::with_capacity(text.len());
        // Everything before `copied` is in `out`; the search goes on at `at`.
        let (mut copied, mut at) = (0, 0);
        while let Some(found) = text[at..].find('$') {
            let dollar = at + found;
            let name = name_at(text, dollar + 1);
            at = match bytes.get(dollar + 1) {
                Some(b'$') => {
                    out.push_str(&text[copied..=dollar]);
                    dollar + 2
                }
                Some(b'{') => {
                    out.push_str(&text[copied..dollar]);
                    self.braced(text, dollar + 2, &mut line, depth, &mut out)?
                }
                _ if !name.is_empty() => {
                    out.push_str(&text[copied..dollar]);
                    self.value(name, &mut out)?;
                    dollar + 1 + name.len()
                }
                // A `$` before anything else is an ordinary sign.
                _ => {
                    at = dollar + 1;
                    continue;
                }
            };
            copied = at;
        }
        out.push_str(&text[copied..]);
        Ok(out)
    }

    /// What begins behind `${`. Gives back where the text goes on.
    fn braced(
        &mut self,
        text: &str,
        from: usize,
        line: &mut Line,
        depth: usize,
        out: &mut String,
    ) -> Result<usize, Broken> {
        let bytes = text.as_bytes();
        let name = name_at(text, from);
        let after = from + name.len();
        if name.is_empty() {
            return Err(Broken::Form);
        }
        if bytes.get(after) == Some(&b'}') {
            self.value(name, out)?;
            return Ok(after + 1);
        }
        // `:-` and the like also mean an empty value.
        let colon = bytes.get(after) == Some(&b':');
        let sign = after + usize::from(colon);
        let Some(sign_byte @ (b'-' | b'?' | b'+')) = bytes.get(sign).copied() else { return Err(Broken::Form) };
        let body = sign + 1;
        let last = line.last_brace(bytes, body).ok_or(Broken::Form)?;
        let close = closing(&bytes[from - 1..=last]).map_or(last, |n| from - 1 + n);
        let body = &text[body..close];

        let value = (self.values)(name).filter(|v| !(colon && v.is_empty()));
        let at = self.uses.len();
        self.uses.push(Use { name: name.to_owned(), how: How::Set });
        match (sign_byte, value) {
            (b'+', Some(_)) => out.push_str(&self.text(body, depth + 1)?),
            (b'+', None) => self.uses[at].how = How::Without,
            (_, Some(value)) => {
                self.spend(value.len())?;
                out.push_str(&value);
            }
            (b'-', None) => {
                let default = self.text(body, depth + 1)?;
                out.push_str(&default);
                self.uses[at].how = How::Default(default);
            }
            (_, None) => self.uses[at].how = How::Required(self.text(body, depth + 1)?),
        }
        Ok(close + 1)
    }

    fn value(&mut self, name: &str, out: &mut String) -> Result<(), Broken> {
        let value = (self.values)(name);
        self.uses.push(Use { name: name.to_owned(), how: if value.is_some() { How::Set } else { How::Missing } });
        if let Some(value) = value {
            self.spend(value.len())?;
            out.push_str(&value);
        }
        Ok(())
    }
}

/// Whether a variable of a project can have this name.
pub(crate) fn is_name(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len()) && name_at(name, 0).len() == name.len()
}

/// `[_a-zA-Z][_a-zA-Z0-9]*` at `from`, or nothing.
fn name_at(text: &str, from: usize) -> &str {
    let bytes = &text.as_bytes()[from.min(text.len())..];
    let length = bytes.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
    if bytes.first().is_some_and(u8::is_ascii_digit) { "" } else { &text[from..from + length] }
}

/// Where the last `}` of a line stands, looked for once a line.
#[derive(Default)]
struct Line {
    end: usize,
    brace: Option<usize>,
}

impl Line {
    fn last_brace(&mut self, bytes: &[u8], from: usize) -> Option<usize> {
        if from > self.end {
            self.end = bytes[from..].iter().position(|b| *b == b'\n').map_or(bytes.len(), |n| from + n);
            self.brace = bytes[from..self.end].iter().rposition(|b| *b == b'}').map(|n| from + n);
        }
        self.brace.filter(|at| *at >= from)
    }
}

/// The brace that closes the first one of `bytes`. Compose does not look at the sign behind an
/// opening brace, so neither does this.
fn closing(bytes: &[u8]) -> Option<usize> {
    let (mut open, mut at) = (0_usize, 0);
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'{' => {
                open += 1;
                at += 1;
            }
            b'}' if open <= 1 => return Some(at),
            b'}' => open -= 1,
            _ => {}
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled(text: &str) -> Result<String, Broken> {
        let values = |name: &str| match name {
            "FOO" => Some("first".into()),
            "BAR" => Some("".into()),
            "foo_1" => Some("small".into()),
            _ => None,
        };
        fill(text, &values, &mut 100_000).map(|(text, _)| text)
    }

    #[test]
    fn as_compose_does_it() {
        for (text, wanted) in [
            ("plain", "plain"),
            ("$FOO and ${FOO}", "first and first"),
            ("$foo_1", "small"),
            ("$$FOO $${FOO}", "$FOO ${FOO}"),
            ("cost: 5$", "cost: 5$"),
            ("$1 $ $-", "$1 $ $-"),
            ("${NONE}", ""),
            ("${NONE:-ok}", "ok"),
            ("${BAR:-ok}", "ok"),
            ("${BAR-ok}", ""),
            ("${FOO-no}", "first"),
            ("${FOO:+yes}", "yes"),
            ("${BAR:+yes}", ""),
            ("${BAR+yes}", "yes"),
            ("${NONE+yes}", ""),
            ("${FOO:?why}", "first"),
            ("${BAR?why}", ""),
            // Defaults inside defaults, and more behind them on the same line.
            ("${NONE:-${FOO}}", "first"),
            ("${NONE:-${NONE:-${NONE:-deep}}}/x", "deep/x"),
            ("${NONE:-a}-${NONE:-b}-$FOO}", "a-b-first}"),
            ("${NONE:-{\"a\": {\"b\": 1}}}", "{\"a\": {\"b\": 1}}"),
            ("${NONE:-$$x}", "$x"),
            // The sign behind an opening brace is skipped, so the last brace of the line closes it.
            ("${NONE:-{}}", "{}"),
            ("${NONE:-{} x}", "{} x"),
            // An operator belongs to the name it stands behind.
            ("${NONE:-a-b:?c}", "a-b:?c"),
            ("${NONE-:-x}", ":-x"),
        ] {
            assert_eq!(filled(text).as_deref(), Ok(wanted), "{text}");
        }
    }

    #[test]
    fn what_compose_refuses() {
        for text in ["${}", "${", "${FOO", "${1}", "${FOO:x}", "${ FOO}", "${FOO:-a\n}", "${NONE:-${}}"] {
            assert_eq!(filled(text), Err(Broken::Form), "{text}");
        }
    }

    #[test]
    fn names_are_told_with_their_defaults() {
        let values = |name: &str| (name == "SET").then(|| "x".into());
        let (_, uses) = fill("$SET $A ${B:-${C}} ${D:?say it} ${E:+f}", &values, &mut 1000).unwrap_or_default();
        let told: Vec<(&str, &str)> = uses
            .iter()
            .map(|u| {
                let how = match &u.how {
                    How::Set => "set",
                    How::Missing => "missing",
                    How::Default(text) | How::Required(text) | How::Example(text) => text,
                    How::Without => "without",
                    How::Handed => "handed",
                    How::Secret => "secret",
                };
                (u.name.as_str(), how)
            })
            .collect();
        assert_eq!(
            told,
            [("SET", "set"), ("A", "missing"), ("B", ""), ("C", "missing"), ("D", "say it"), ("E", "without")]
        );
    }

    #[test]
    fn limits() {
        let deep = |n: usize| format!("{}x{}", "${N:-".repeat(n), "}".repeat(n));
        assert_eq!(filled(&deep(32)).as_deref(), Ok("x"));
        assert_eq!(filled(&deep(33)), Err(Broken::Deep));
        // Many beginnings on one line, none of which ends: the line is looked at once.
        assert_eq!(filled(&"${N:-".repeat(10_000)), Err(Broken::Form));
        let long = |_: &str| Some("0123456789".into());
        let mut left = 100;
        assert_eq!(fill(&"$A".repeat(20), &long, &mut left).map(|(text, _)| text), Err(Broken::Long));
    }
}
