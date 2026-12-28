//! The app's own addresses in a file that was written for one computer. `http://localhost:8000` is where a browser finds
//! the service that publishes this port there, and here that service has an address of its own.

use crate::guess::{self, Guess};

/// Words of a name that say that its value is for browsers.
const FOR_BROWSERS: [&str; 7] = ["CORS", "CSRF", "FRONTEND", "ORIGIN", "ORIGINS", "PUBLIC", "SITE"];

/// A service with an address.
pub(crate) struct Door {
    pub service: String,
    /// `https://api.example.com`
    pub address: String,
    /// The ports of the server that lead to it in the file, first and last.
    pub ports: Vec<(u16, u16)>,
    /// The hosts at which the labels for a proxy have it.
    pub hosts: Vec<String>,
}

pub(crate) struct Own {
    /// The first one is the app's.
    pub doors: Vec<Door>,
    /// The ports of the server that lead to services without an address.
    pub others: Vec<(u16, u16)>,
}

impl Own {
    /// The same value with the addresses that the app has here, and the first service whose address changed in it. None:
    /// there is none in it.
    pub fn here(&self, name: &str, text: &str) -> Option<(String, &str)> {
        if name.to_ascii_uppercase().ends_with("ALLOWED_HOSTS") {
            return self.allowed(text);
        }
        let (mut out, mut copied, mut first) = (String::new(), 0, None);
        for one in addresses(text) {
            let Some(door) = self.door(name, &one) else { continue };
            let rest = door.address.split_once("://").map_or("", |(_, rest)| rest).trim_end_matches('/');
            let secure = door.address.starts_with("https://");
            let scheme = match (one.socket, secure) {
                (false, true) => "https",
                (false, false) => "http",
                (true, true) => "wss",
                (true, false) => "ws",
            };
            out.push_str(&text[copied..one.from]);
            out.push_str(&format!("{scheme}://{rest}"));
            copied = one.to;
            first.get_or_insert(door.service.as_str());
        }
        out.push_str(&text[copied..]);
        Some((out, first?))
    }

    fn door(&self, name: &str, one: &Address<'_>) -> Option<&Door> {
        let name = name.to_ascii_uppercase();
        if name.split('_').any(|word| word == "INTERNAL") {
            return None;
        }
        let for_browsers = name.split('_').any(|word| FOR_BROWSERS.contains(&word))
            || matches!(guess::guess(&name), Some(Guess::Address { .. }));
        let is_local = matches!(one.host, "localhost" | "127.0.0.1") || (one.host == "0.0.0.0" && for_browsers);
        if !is_local {
            return self.doors.iter().find(|door| door.hosts.iter().any(|host| host.eq_ignore_ascii_case(one.host)));
        }
        let leads = |ports: &[(u16, u16)]| ports.iter().any(|(first, last)| (*first..=*last).contains(&one.port));
        let door = self.doors.iter().find(|door| leads(&door.ports));
        // Nothing has this port here: the program that the code's makers have for the page while they write it.
        door.or_else(|| self.doors.first().filter(|_| for_browsers && !leads(&self.others)))
    }

    /// `localhost 127.0.0.1 [::1]`: the hosts at which an app answers, with those that it has here.
    fn allowed(&self, text: &str) -> Option<(String, &str)> {
        let first = self.doors.first()?;
        let hosts: Vec<&str> = self.doors.iter().filter_map(|door| host(&door.address)).collect();
        let known = |host: &&&str| !text.split([',', ' ', '"', '\'', '[', ']']).any(|one| one == **host);
        let hosts: Vec<&str> = hosts.iter().filter(known).copied().collect();
        if text.contains('*') || hosts.is_empty() {
            return None;
        }
        let trimmed = text.trim();
        let list = trimmed.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).filter(|_| {
            // `[::1]` alone is a host.
            !trimmed.contains("::") || trimmed.contains('"')
        });
        let all = match list {
            Some(list) => {
                let hosts: Vec<String> = hosts.iter().map(|host| format!("\"{host}\"")).collect();
                let before = if list.trim().is_empty() { String::new() } else { format!("{},", list.trim_end()) };
                format!("[{before}{}]", hosts.join(","))
            }
            None if trimmed.is_empty() => hosts.join(","),
            None => {
                let blank = !trimmed.contains(',') && trimmed.contains(' ');
                let sign = if blank { " " } else { "," };
                format!("{trimmed}{sign}{}", hosts.join(sign))
            }
        };
        Some((all, &first.service))
    }
}

/// `scheme://host:port` in a text, and where it stands there.
struct Address<'t> {
    from: usize,
    to: usize,
    /// `ws://` or `wss://`.
    socket: bool,
    host: &'t str,
    port: u16,
}

fn addresses(text: &str) -> impl Iterator<Item = Address<'_>> {
    text.match_indices("://").filter_map(move |(at, sign)| {
        let scheme = text[..at].rsplit(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or_default();
        let (socket, usual) = match scheme.to_ascii_lowercase().as_str() {
            "http" => (false, 80),
            "https" => (false, 443),
            "ws" => (true, 80),
            "wss" => (true, 443),
            _ => return None,
        };
        let start = at + sign.len();
        let rest = &text[start..];
        let part_of_a_host = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
        let host = &rest[..rest.find(|c: char| !part_of_a_host(c)).unwrap_or(rest.len())];
        let behind = &rest[host.len()..];
        let digits = behind.strip_prefix(':').unwrap_or_default();
        let digits = &digits[..digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len())];
        let colon = usize::from(!digits.is_empty());
        let to = start + host.len() + colon + digits.len();
        // `user:password@host` is none of these.
        if host.is_empty() || text[to..].starts_with(['@', ':']) {
            return None;
        }
        let port = if digits.is_empty() { usual } else { digits.parse().ok()? };
        Some(Address { from: at - scheme.len(), to, socket, host, port })
    })
}

/// The host of an address, without its port.
fn host(address: &str) -> Option<&str> {
    let (_, rest) = address.split_once("://")?;
    rest.split(['/', ':']).next().filter(|host| !host.is_empty())
}

/// The ports of this computer that a text names: `curl -f http://localhost:3000/health`.
pub(crate) fn ports(text: &str) -> Vec<u16> {
    addresses(text).filter(|one| matches!(one.host, "localhost" | "127.0.0.1")).map(|one| one.port).collect()
}

/// The hosts in the rule of a proxy: ``Host(`a.example.com`) || Host(`b.example.com`)``.
pub(crate) fn hosts_of(rule: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for part in rule.split("Host(").skip(1) {
        let inside = part.split(')').next().unwrap_or_default();
        let names = inside.split(',').map(|name| name.trim().trim_matches(['`', '"', '\'']));
        hosts.extend(names.filter(|name| !name.is_empty()).map(Into::into));
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own() -> Own {
        let door = |service: &str, port: u16, host: &str| Door {
            service: service.into(),
            address: format!("https://{service}.example.com"),
            ports: vec![(port, port)],
            hosts: vec![host.into()],
        };
        Own {
            doors: vec![door("web", 80, "dashboard.localhost"), door("api", 8000, "api.localhost")],
            others: vec![(8080, 8080)],
        }
    }

    #[test]
    fn addresses_that_lead_to_a_service() {
        for (name, text, wanted) in [
            ("API_URL", "http://localhost:8000", Some("https://api.example.com")),
            ("API_URL", "http://localhost:8000/v1?a=b", Some("https://api.example.com/v1?a=b")),
            ("API_URL", "http://127.0.0.1:8000", Some("https://api.example.com")),
            ("API_URL", "http://localhost", Some("https://web.example.com")),
            ("SOCKET", "ws://localhost:8000/ws", Some("wss://api.example.com/ws")),
            ("VITE_API_URL", "https://api.localhost", Some("https://api.example.com")),
            (
                "ANY",
                "a http://localhost:8000, http://localhost:80",
                Some("a https://api.example.com, https://web.example.com"),
            ),
            // Nobody publishes it, and only a name says whether that is the page.
            ("FRONTEND_HOST", "http://localhost:5173", Some("https://web.example.com")),
            ("BACKEND_CORS_ORIGINS", r#"["http://localhost:5173"]"#, Some(r#"["https://web.example.com"]"#)),
            ("NEXTAUTH_URL", "http://localhost:3000", Some("https://web.example.com")),
            ("OTEL_ENDPOINT", "http://localhost:4318", None),
            // It has no address here.
            ("PUBLIC_DB_PAGE", "http://localhost:8080", None),
            ("ASPNETCORE_URLS", "http://0.0.0.0:80", None),
            ("API_INTERNAL_URL", "http://localhost:8000", None),
            ("API_URL", "http://api:8000", None),
            ("API_URL", "http://localhost.example.com:8000", None),
            ("API_URL", "http://localhost:8000@example.com", None),
            ("API_URL", "http://localhost:80000", None),
            ("API_URL", "://localhost http:// http://:80", None),
            ("DATABASE_URL", "postgres://localhost:8000/app", None),
        ] {
            assert_eq!(own().here(name, text).map(|(text, _)| text).as_deref(), wanted, "{name}={text}");
        }
        assert_eq!(own().here("X", "http://localhost:8000").map(|(_, service)| service.to_owned()), Some("api".into()));
    }

    #[test]
    fn hosts_that_an_app_answers_to() {
        let both = "web.example.com api.example.com";
        for (text, wanted) in [
            ("localhost 127.0.0.1 [::1]", Some(format!("localhost 127.0.0.1 [::1] {both}"))),
            ("localhost,web.example.com", Some("localhost,web.example.com,api.example.com".into())),
            ("localhost", Some("localhost,web.example.com,api.example.com".into())),
            ("", Some("web.example.com,api.example.com".into())),
            (r#"["localhost"]"#, Some(r#"["localhost","web.example.com","api.example.com"]"#.into())),
            ("[]", Some(r#"["web.example.com","api.example.com"]"#.into())),
            ("*", None),
            (both, None),
        ] {
            assert_eq!(own().here("DJANGO_ALLOWED_HOSTS", text).map(|(text, _)| text), wanted, "{text}");
        }
    }

    #[test]
    fn ports_and_hosts() {
        assert_eq!(ports("curl -f http://localhost:3000/health || wget http://127.0.0.1"), [3000, 80]);
        assert_eq!(ports("curl http://api:3000"), [0; 0]);
        assert_eq!(hosts_of("Host(`a.b`) && PathPrefix(`/c`)"), ["a.b"]);
        assert_eq!(hosts_of("Host(`a`, `b`) || Host(\"c\")"), ["a", "b", "c"]);
        assert_eq!(hosts_of("PathPrefix(`/c`)"), [""; 0]);
    }
}
