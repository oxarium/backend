//! The small notations of a compose file: `1m30s`, `512m`, `"0440"`, `8080:80/tcp`, `data:/srv:ro`.
//! Each is read as Docker Compose reads it. None: Compose refuses it.

use std::net::IpAddr;

/// `1m30s`, `1.5h`, `2d` in nanoseconds (go-str2duration).
pub(crate) fn duration(text: &str) -> Option<i64> {
    const S: i64 = 1_000_000_000;
    let (negative, mut rest) = match text.as_bytes().first()? {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0_i64;
    while !rest.is_empty() {
        let (whole, after) = rest.split_at(digits(rest));
        let (part, after) = match after.strip_prefix('.') {
            Some(after) => after.split_at(digits(after)),
            None => ("", after),
        };
        if whole.is_empty() && part.is_empty() {
            return None;
        }
        let end = after.find(|c: char| c == '.' || c.is_ascii_digit()).unwrap_or(after.len());
        let (unit, next) = after.split_at(end);
        let unit = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => S,
            "m" => 60 * S,
            "h" => 3600 * S,
            "d" => 86_400 * S,
            "w" => 604_800 * S,
            _ => return None,
        };
        let whole: i64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        total = total.checked_add(whole.checked_mul(unit)?)?;
        // Go stops where the digits no longer fit a number.
        let part = &part[..part.len().min(18)];
        if let Ok(number) = part.parse::<i64>() {
            let scale = 10_f64.powi(i32::try_from(part.len()).unwrap_or(0));
            total = total.checked_add((number as f64 * (unit as f64 / scale)) as i64)?;
        }
        rest = next;
    }
    Some(if negative { -total } else { total })
}

/// How many digits a text begins with.
fn digits(text: &str) -> usize {
    text.bytes().take_while(u8::is_ascii_digit).count()
}

/// `512m`, `1.5g`, `64kb`, `1048576` in bytes. The units are powers of 1024.
pub(crate) fn bytes(text: &str) -> Option<i64> {
    if let Ok(number) = text.parse() {
        return Some(number);
    }
    let (amount, rest) = text.split_at(text.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count());
    let dots = amount.bytes().filter(|b| *b == b'.').count();
    if dots > 1 || amount.len() == dots {
        return None;
    }
    let exponent = rest.strip_prefix(['e', 'E']).map_or(0, |more| {
        let unsigned = more.strip_prefix(['+', '-']).unwrap_or(more);
        match digits(unsigned) {
            0 => 0,
            n => 1 + more.len() - unsigned.len() + n,
        }
    });
    let (exponent, unit) = rest.split_at(exponent);
    let unit = unit.strip_prefix(' ').unwrap_or(unit).to_ascii_lowercase();
    let power = match unit.as_str() {
        "" | "b" => 0,
        "k" | "kb" | "kib" => 1,
        "m" | "mb" | "mib" => 2,
        "g" | "gb" | "gib" => 3,
        "t" | "tb" | "tib" => 4,
        "p" | "pb" | "pib" => 5,
        _ => return None,
    };
    let bytes = format!("{amount}{exponent}").parse::<f64>().ok()? * 1024_f64.powi(power);
    let fits = bytes < 9_223_372_036_854_775_808.0 && (power > 0 || bytes.fract() == 0.0);
    fits.then_some(bytes as i64)
}

/// The mode of a file as a text: `440` is octal, and so are `0440` and `0o440`.
pub(crate) fn mode(text: &str) -> Option<u32> {
    let (radix, digits) = match text.as_bytes() {
        [b'0', b'x' | b'X', _, ..] => (16, &text[2..]),
        [b'0', b'b' | b'B', _, ..] => (2, &text[2..]),
        [b'0', b'o' | b'O', _, ..] => (8, &text[2..]),
        _ => (8, text),
    };
    let fits = digits.chars().all(|c| c.is_digit(radix));
    u32::from_str_radix(digits, radix).ok().filter(|_| fits)
}

/// A published port. Ranges stay ranges: a file can name 65,535 ports in one line.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Port {
    pub ip: Option<IpAddr>,
    /// The port of the server, first and last. None: any free one.
    pub host: Option<(u16, u16)>,
    /// The port of the container, first and last.
    pub container: (u16, u16),
    pub protocol: &'static str,
}

impl Port {
    /// Whether only the server itself reaches it.
    pub fn is_own(&self) -> bool {
        self.ip.is_some_and(|ip| ip.is_loopback())
    }
}

/// `[ip:][port of the server:]port of the container[/protocol]` (Docker's `nat`).
pub(crate) fn port(text: &str) -> Option<Port> {
    let (before, container) = text.rsplit_once(':').unwrap_or(("", text));
    let (ip, host) = before.rsplit_once(':').unwrap_or(("", before));
    let mut parts = container.split('/');
    let container = parts.next().filter(|c| !c.is_empty())?;
    let protocol = protocol(parts.next().filter(|p| !p.is_empty()).unwrap_or("tcp"))?;
    let container = range(container)?;
    let host = if host.is_empty() { None } else { Some(range(host)?) };
    let ip = match ip.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')).unwrap_or(ip) {
        "" => None,
        // Without its brackets an IPv6 address cannot be told from a port.
        bare if bare == ip && bare.contains(':') => return None,
        bare => Some(bare.parse().ok()?),
    };
    // One port of the container may take any of a range of the server's; two ranges are as long.
    let long = |(first, last): (u16, u16)| last - first;
    if long(container) > 0 && host.is_some_and(|h| long(h) != long(container)) {
        return None;
    }
    Some(Port { ip, host, container, protocol })
}

pub(crate) fn protocol(text: &str) -> Option<&'static str> {
    ["tcp", "udp", "sctp"].into_iter().find(|p| p.eq_ignore_ascii_case(text))
}

/// `8000` or `8000-8010`.
pub(crate) fn range(text: &str) -> Option<(u16, u16)> {
    let number = |s: &str| s.parse::<u16>().ok().filter(|_| !s.starts_with('+'));
    let mut parts = text.split('-');
    let first = number(parts.next()?)?;
    let last = parts.next().map_or(Some(first), number)?;
    (first <= last).then_some((first, last))
}

/// A mount in the short form.
#[derive(Default)]
pub(crate) struct Mount {
    /// None: an anonymous volume.
    pub source: Option<String>,
    pub target: String,
    pub read_only: bool,
    pub nocopy: bool,
    /// Coolify's `is_directory: true`: whatever its name looks like.
    pub folder: bool,
}

/// `[source:]target[:options]` (compose-go, `format.ParseVolume`).
pub(crate) fn mount(text: &str) -> Option<Mount> {
    let mut mount = Mount::default();
    if text.is_empty() {
        return None;
    }
    if text.len() <= 2 {
        mount.target = clean(text);
        return Some(mount);
    }
    let mut parts: Vec<String> = Vec::new();
    let mut part = String::new();
    // A colon inside of `${…}` parts nothing: a value may still have one.
    let mut inside = 0;
    let mut signs = text.chars().peekable();
    while let Some(sign) = signs.next() {
        match sign {
            '$' if signs.peek() == Some(&'{') => inside += 1,
            '}' if inside > 0 => inside -= 1,
            // `C:\data`: one letter and a colon is a drive.
            ':' if inside == 0 && !(part.chars().count() == 1 && part.starts_with(char::is_alphabetic)) => {
                parts.push(std::mem::take(&mut part));
                continue;
            }
            _ => {}
        }
        part.push(sign);
    }
    if inside == 0 {
        parts.push(part);
    }
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(String::is_empty) {
        return None;
    }
    let mut parts = parts.into_iter();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(target), None, _) => mount.target = clean(&target),
        (source, Some(target), options) => {
            (mount.source, mount.target) = (source, clean(&target));
            // An option that Compose does not know is left out without a word.
            for option in options.iter().flat_map(|o| o.split(',')) {
                match option {
                    "ro" => mount.read_only = true,
                    "rw" => mount.read_only = false,
                    "nocopy" => mount.nocopy = true,
                    _ => {}
                }
            }
        }
        (None, None, _) => return None,
    }
    Some(mount)
}

/// Whether the source of a mount is a path of the server and no name.
pub(crate) fn is_path(source: &str) -> bool {
    let mut signs = source.chars();
    source.starts_with(['.', '/', '~'])
        || source.starts_with(r"\\")
        || (signs.next().is_some_and(char::is_alphabetic) && signs.next() == Some(':'))
}

/// `SIGINT`, `INT`, `2` or `SIGRTMIN+3`.
pub(crate) fn is_signal(text: &str) -> bool {
    const NAMES: &str = "ABRT ALRM BUS CHLD CONT FPE HUP ILL INT IO KILL PIPE PROF PWR QUIT RTMIN SEGV STKFLT STOP \
                         SYS TERM TRAP TSTP TTIN TTOU URG USR1 USR2 VTALRM WINCH XCPU XFSZ";
    let text = text.to_ascii_uppercase();
    let name = text.strip_prefix("SIG").unwrap_or(&text);
    let above = name.strip_prefix("RTMIN+").and_then(|n| n.parse::<u8>().ok());
    above.is_some_and(|n| n <= 30)
        || name.parse::<u8>().is_ok_and(|n| (1..=64).contains(&n))
        || NAMES.split(' ').any(|known| known == name)
}

/// Whether Docker takes it as the name of a volume.
pub(crate) fn is_name(name: &str) -> bool {
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.starts_with(|c: char| c.is_ascii_alphanumeric()) && name.len() > 1 && name.bytes().all(fits)
}

/// A path without `.`, `..` and doubled slashes (Go's `path.Clean`).
pub(crate) fn clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            _ => parts.push(part),
        }
    }
    match (rooted, parts.is_empty()) {
        (true, _) => format!("/{}", parts.join("/")),
        (false, true) => ".".into(),
        (false, false) => parts.join("/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals() {
        for text in ["SIGINT", "int", "2", "64", "SIGRTMIN+3", "RTMIN", "SIGWINCH"] {
            assert!(is_signal(text), "{text}");
        }
        for text in ["", "SIG", "0", "65", "SIGRTMIN+31", "SIGRTMAX-1", "SIGNAL"] {
            assert!(!is_signal(text), "{text}");
        }
    }

    #[test]
    fn durations() {
        for (text, wanted) in [
            ("30s", Some(30_000_000_000)),
            ("1m30s", Some(90_000_000_000)),
            ("1.5h", Some(5_400_000_000_000)),
            ("500ms", Some(500_000_000)),
            ("2d", Some(172_800_000_000_000)),
            (".5s", Some(500_000_000)),
            ("0", Some(0)),
            ("-5s", Some(-5_000_000_000)),
            ("30", None),
            ("", None),
            ("s", None),
            ("5 s", None),
            ("9999999999999h", None),
        ] {
            assert_eq!(duration(text), wanted, "{text}");
        }
    }

    #[test]
    fn sizes() {
        for (text, wanted) in [
            ("1048576", Some(1_048_576)),
            ("512m", Some(536_870_912)),
            ("512MB", Some(536_870_912)),
            ("1.5g", Some(1_610_612_736)),
            ("1 GiB", Some(1_073_741_824)),
            ("1e3", Some(1000)),
            ("2e1k", Some(20_480)),
            ("100b", Some(100)),
            ("-1", Some(-1)),
            ("0.5", None),
            ("1e", None),
            ("1x", None),
            ("m", None),
            (".", None),
            ("", None),
            ("9e18", Some(9_000_000_000_000_000_000)),
            ("9e30", None),
        ] {
            assert_eq!(bytes(text), wanted, "{text}");
        }
    }

    #[test]
    fn modes() {
        for (text, wanted) in [
            ("0440", Some(0o440)),
            ("440", Some(0o440)),
            ("0o440", Some(0o440)),
            ("0x1ff", Some(0x1ff)),
            ("0b101", Some(5)),
        ] {
            assert_eq!(mode(text), wanted, "{text}");
        }
        for text in ["", "9", "rw", "+7", "0o", "-1"] {
            assert_eq!(mode(text), None, "{text}");
        }
    }

    #[test]
    fn ports() {
        let shown = |text: &str| {
            port(text).map(|p| {
                let ip = p.ip.map(|ip| ip.to_string()).unwrap_or_default();
                format!("{ip}|{:?}|{:?}|{}", p.host.unwrap_or_default(), p.container, p.protocol)
            })
        };
        for (text, wanted) in [
            ("80", "|(0, 0)|(80, 80)|tcp"),
            ("8080:80", "|(8080, 8080)|(80, 80)|tcp"),
            ("53:53/UDP", "|(53, 53)|(53, 53)|udp"),
            ("80/", "|(0, 0)|(80, 80)|tcp"),
            (":80", "|(0, 0)|(80, 80)|tcp"),
            ("127.0.0.1:8080:80", "127.0.0.1|(8080, 8080)|(80, 80)|tcp"),
            ("127.0.0.1::80", "127.0.0.1|(0, 0)|(80, 80)|tcp"),
            ("[::1]:8080:80", "::1|(8080, 8080)|(80, 80)|tcp"),
            ("5060-5063:5060-5063", "|(5060, 5063)|(5060, 5063)|tcp"),
            ("8000-9000:80", "|(8000, 9000)|(80, 80)|tcp"),
        ] {
            assert_eq!(shown(text).as_deref(), Some(wanted), "{text}");
        }
        for text in ["", "a", "80:", "/udp", "80/icmp", "70000", "::1:80:80", "x:80:80", "1-3:5-6", "9-8", "+80"] {
            assert!(port(text).is_none(), "{text}");
        }
    }

    #[test]
    fn mounts() {
        let shown = |text: &str| {
            mount(text).map(|m| {
                let source = m.source.unwrap_or_default();
                format!(
                    "{source}|{}|{}{}",
                    m.target,
                    if m.read_only { "ro" } else { "rw" },
                    if m.nocopy { "!" } else { "" }
                )
            })
        };
        for (text, wanted) in [
            ("data:/srv", "data|/srv|rw"),
            ("/srv", "|/srv|rw"),
            ("/a", "|/a|rw"),
            ("data:/srv/:ro", "data|/srv|ro"),
            ("./x:/etc/x.conf:ro,z", "./x|/etc/x.conf|ro"),
            ("data:/srv:nocopy", "data|/srv|rw!"),
            ("C:\\data:/srv", "C:\\data|/srv|rw"),
            ("a:/b:what", "a:/b|what|rw"),
        ] {
            assert_eq!(shown(text).as_deref(), Some(wanted), "{text}");
        }
        for text in ["", "data:", ":/srv", "data::ro", "aa:/b:ro:x"] {
            assert!(mount(text).is_none(), "{text}");
        }
        assert!(["./a", "/a", "~/a", "C:/a", r"\\pipe"].into_iter().all(is_path));
        assert!(!["data", "", "a", "my.data"].into_iter().any(is_path));
    }

    #[test]
    fn paths() {
        for (text, wanted) in
            [("/a//b/./c/", "/a/b/c"), ("/a/../..", "/"), ("a/../..", ".."), ("", "."), ("./a", "a"), ("/", "/")]
        {
            assert_eq!(clean(text), wanted, "{text}");
        }
    }
}
