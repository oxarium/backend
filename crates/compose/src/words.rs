//! `command: npm start` as a list of words, as Docker Compose splits it (go-shellwords).
//!
//! No shell runs: `$( )` and backticks stay as they are, and what stands behind a `;`, `&`, `|`, `<`
//! or `>` without quotes is dropped. Compose does that without a word; here it is told.

/// The words, and whether something behind them was dropped. None: quotes that never close.
pub(crate) fn split(line: &str) -> Option<(Vec<String>, bool)> {
    let mut words = Vec::new();
    let mut word = String::new();
    // Whether `word` counts even when it is empty (`""`).
    let mut begun = false;
    let (mut escaped, mut single, mut double, mut backtick, mut dollar) = (false, false, false, false, false);
    let mut dropped = false;
    for sign in line.chars() {
        if escaped {
            word.push(sign);
            (escaped, begun) = (false, true);
            continue;
        }
        let quoted = single || double || backtick || dollar;
        match sign {
            '\\' if single => word.push(sign),
            '\\' => escaped = true,
            ' ' | '\t' | '\r' | '\n' if quoted => word.push(sign),
            ' ' | '\t' | '\r' | '\n' => {
                if begun {
                    words.push(std::mem::take(&mut word));
                    begun = false;
                }
            }
            '"' if !single && !dollar => {
                begun |= double;
                double = !double;
            }
            '\'' if !double && !dollar => {
                begun |= single;
                single = !single;
            }
            ';' | '&' | '|' | '<' | '>' if !quoted => {
                // `2>`: the number belongs to the sign.
                if sign == '>' && word.starts_with(|c: char| c.is_ascii_digit()) {
                    begun = false;
                }
                dropped = true;
                break;
            }
            _ => {
                match sign {
                    '`' if !single && !double && !dollar => backtick = !backtick,
                    ')' if !single && !double && !backtick => dollar = !dollar,
                    '(' if !single && !double && !backtick => {
                        if dollar || !word.ends_with('$') {
                            return None;
                        }
                        dollar = true;
                    }
                    _ => {}
                }
                word.push(sign);
                begun = true;
            }
        }
    }
    if begun {
        words.push(word);
    }
    (!(escaped || single || double || backtick || dollar)).then_some((words, dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_go_shellwords() {
        let cases: [(&str, &[&str], bool); 14] = [
            ("npm start", &["npm", "start"], false),
            ("  a\t b\n", &["a", "b"], false),
            ("sh -c 'a && b'", &["sh", "-c", "a && b"], false),
            ("a \"b c\" d", &["a", "b c", "d"], false),
            ("a \"\" b", &["a", "", "b"], false),
            ("a\\ b c", &["a b", "c"], false),
            ("--x=\"1 2\"y", &["--x=1 2y"], false),
            ("'a\\b'", &["a\\b"], false),
            ("a && b", &["a"], true),
            ("a 2>/dev/null", &["a"], true),
            ("a b>c", &["a", "b"], true),
            ("a; b", &["a"], true),
            ("echo $(date +%s)", &["echo", "$(date +%s)"], false),
            ("", &[], false),
        ];
        for (line, words, dropped) in cases {
            assert_eq!(split(line), Some((words.iter().map(|w| (*w).to_owned()).collect(), dropped)), "{line}");
        }
        for line in ["a 'b", "a \"b", "a\\", "f(x)", "`date", "a )"] {
            assert_eq!(split(line), None, "{line}");
        }
    }
}
