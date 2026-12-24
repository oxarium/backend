//! How the account page and the new-device notice name a browser (auth.md
//! "Account page": browser and OS from the User-Agent, the address
//! shortened to /24 or /48).

use std::net::IpAddr;

use time::OffsetDateTime;

/// `2026-12-13 09:41 UTC`.
pub fn utc_minute(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute())
}

/// "Firefox on Linux", from a User-Agent; "Unknown browser" when it says
/// nothing we know.
pub fn label(user_agent: Option<&str>) -> String {
    match browser_and_os(user_agent) {
        (None, None) => "Unknown browser".to_owned(),
        (None, Some(os)) => format!("Browser on {os}"),
        (Some(browser), None) => browser.to_owned(),
        (Some(browser), Some(os)) => format!("{browser} on {os}"),
    }
}

/// The browser and the system a `User-Agent` names, coarsely; `None` for
/// what it does not tell.
pub fn browser_and_os(user_agent: Option<&str>) -> (Option<&'static str>, Option<&'static str>) {
    let ua = user_agent.unwrap_or("");
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") || ua.contains("Opera") {
        "Opera"
    } else if ua.contains("Firefox/") {
        "Firefox"
    } else if ua.contains("SamsungBrowser/") {
        "Samsung Internet"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        ""
    };
    let os = if ua.contains("Android") {
        "Android"
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        ""
    };
    let named = |s: &'static str| (!s.is_empty()).then_some(s);
    (named(browser), named(os))
}

/// The address shortened: IPv4 to its /24 (`198.51.100.0/24`), IPv6 to
/// its /48; `None` for what does not parse.
pub fn short_ip(ip: Option<&str>) -> Option<String> {
    match ip?.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => short_ip(Some(&v4.to_string())),
            None => {
                let s = v6.segments();
                Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browsers_and_addresses_are_named_coarsely() {
        let firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
        assert_eq!(label(Some(firefox)), "Firefox on Linux");
        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
        assert_eq!(label(Some(chrome)), "Chrome on Windows");
        let safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1";
        assert_eq!(label(Some(safari)), "Safari on iOS");
        assert_eq!(label(None), "Unknown browser");
        assert_eq!(short_ip(Some("198.51.100.77")).as_deref(), Some("198.51.100.0/24"));
        assert_eq!(short_ip(Some("2001:db8:1:2::9")).as_deref(), Some("2001:db8:1::/48"));
        assert_eq!(short_ip(Some("::ffff:192.0.2.9")).as_deref(), Some("192.0.2.0/24"));
        assert_eq!(short_ip(Some("nope")), None);
    }
}
