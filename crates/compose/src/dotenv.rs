//! Files of variables, line by line as Docker Compose reads them (compose-go, `dotenv`).

/// More variables than any service can have.
const LINES_MAX: usize = 1000;

/// One variable of such a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub name: String,
    pub text: String,
    /// It stood in single quotes: nothing is filled in.
    pub literal: bool,
}

/// What a file sets. A name that stands there twice has its last text, and what is no variable is passed over.
pub(crate) fn lines(text: &str) -> Vec<Line> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    let mut lines: Vec<Line> = Vec::new();
    let mut rest = text.as_str();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || lines.len() >= LINES_MAX {
            return lines;
        }
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let Some((name, value)) = variable(line) else {
            rest = after;
            continue;
        };
        let value = &rest[value..];
        let mut one = Line { name: name.to_owned(), text: String::new(), literal: false };
        rest = match value.chars().next().filter(|sign| matches!(sign, '"' | '\'')) {
            Some(quote) => {
                let (text, after) = quoted(&value[1..], quote);
                (one.text, one.literal) = (text, quote == '\'');
                after
            }
            None => {
                let line = value.split('\n').next().unwrap_or_default();
                let text = if line.starts_with('#') { "" } else { line.split(" #").next().unwrap_or_default() };
                one.text = text.trim_end().to_owned();
                after
            }
        };
        lines.retain(|known| known.name != one.name);
        lines.push(one);
    }
}

/// The name in a line, and where its text begins.
fn variable(line: &str) -> Option<(&str, usize)> {
    let named = line.strip_prefix("export ").map_or(line, str::trim_start);
    let end = named.find(['=', ':']).filter(|_| !line.starts_with('#'))?;
    let name = named[..end].trim_end();
    let odd = |sign: char| !(sign.is_ascii_alphanumeric() || matches!(sign, '_' | '.' | '-' | '[' | ']'));
    if name.is_empty() || name.contains(odd) {
        return None;
    }
    let behind = &named[end + 1..];
    Some((name, line.len() - behind.trim_start_matches([' ', '\t']).len()))
}

/// The text up to the closing quote, which may stand some lines further down, and what follows its line.
fn quoted(text: &str, quote: char) -> (String, &str) {
    let mut out = String::new();
    let mut signs = text.char_indices();
    let mut end = text.len();
    while let Some((at, sign)) = signs.next() {
        match sign {
            '\\' if quote == '"' => match signs.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, sign @ ('"' | '\\'))) => out.push(sign),
                // A `$` that stays one.
                Some((_, '$')) => out.push_str("$$"),
                Some((_, sign)) => out.extend(['\\', sign]),
                None => out.push('\\'),
            },
            _ if sign == quote => {
                end = at + 1;
                break;
            }
            _ => out.push(sign),
        }
    }
    (out, text[end..].split_once('\n').map_or("", |(_, after)| after))
}

/// Whether a file with this name has variables in it: `.env`, `.env.prod`, `web.env`.
pub(crate) fn is_env(name: &str) -> bool {
    words(name).any(|word| matches!(word.as_str(), "env" | "dotenv"))
}

/// `.env.example`, `env-sample`, `.env.prod.dist`: a file that shows what the real one would have.
pub fn is_example(name: &str) -> bool {
    is_env(name) && words(name).any(|word| shows(&word))
}

/// Whether `example` shows what `file` would have: `.env.prod-sample` and `.env.prod`.
pub(crate) fn is_example_of(example: &str, file: &str) -> bool {
    is_example(example) && words(example).filter(|word| !shows(word)).eq(words(file))
}

fn shows(word: &str) -> bool {
    matches!(word, "example" | "sample" | "template" | "dist" | "default" | "defaults")
}

fn words(name: &str) -> impl Iterator<Item = String> + '_ {
    name.split(['.', '-', '_']).filter(|word| !word.is_empty()).map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file() {
        let text = "\u{feff}# first\r\nA=1\r\n  export B = two words # and why\nC=\"x # y\\n\\\"z\\\" \\$A\" # c\nD='$A\n  \\n'\n\
                    E=\nF: yes\nG=#none\nH=a#b\nno line\nmy.name-1=v\n#I=1\nA=2\nJ=\"never closed\nK=1";
        let is = |name: &str, text: &str, literal| Line { name: name.into(), text: text.into(), literal };
        assert_eq!(
            lines(text),
            [
                is("B", "two words", false),
                is("C", "x # y\n\"z\" $$A", false),
                is("D", "$A\n  \\n", true),
                is("E", "", false),
                is("F", "yes", false),
                is("G", "", false),
                is("H", "a#b", false),
                is("my.name-1", "v", false),
                is("A", "2", false),
                is("J", "never closed\nK=1", false),
            ]
        );
        assert_eq!(lines("\n \n# a=b"), []);
        assert_eq!(lines("A="), [is("A", "", false)]);
    }

    #[test]
    fn names_of_files() {
        for name in [".env.example", "env.sample", ".env.prod-sample", "sample.env", ".env.dist", "dotenv-template"] {
            assert!(is_env(name) && is_example(name), "{name}");
        }
        for name in [".env", ".env.prod", "web.env", ".env-dev"] {
            assert!(is_env(name) && !is_example(name), "{name}");
        }
        for name in ["example.json", "environment.sample", "nginx.conf"] {
            assert!(!is_env(name) && !is_example(name), "{name}");
        }
        assert!(is_example_of(".env.prod-sample", ".env.prod") && is_example_of("example.env", ".env"));
        assert!(!is_example_of(".env.prod.db-sample", ".env.prod") && !is_example_of(".env", ".env"));
    }
}
