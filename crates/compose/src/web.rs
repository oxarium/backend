//! Which services get a web address, and at which of their ports.

use std::sync::Arc;

use crate::coolify::{Magic, magic};
use crate::service::Service;
use crate::units::Port;

/// Ports that no browser talks to: databases, caches, queues, mail, name servers, SSH, calls.
const NO_PAGE: [u16; 28] = [
    22, 25, 53, 110, 143, 465, 587, 993, 995, 1433, 1883, 1935, 2181, 2525, 3306, 3478, 4369, 5432, 5433, 5672, 6379,
    6543, 7687, 8883, 9042, 9092, 11211, 27017,
];

/// A port of a service.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Door {
    pub service: Arc<str>,
    pub port: u16,
}

#[derive(Default)]
pub(crate) struct Doors {
    /// What gets an address. The first one is the app's.
    pub web: Vec<Door>,
    /// What else it could be, these included.
    pub choices: Vec<Door>,
    /// Somebody has to say which one it is.
    pub unclear: bool,
}

/// The ports of a service, in one way or another.
type Ports<'p> = &'p dyn Fn(&Service) -> Vec<u16>;

/// Looks for the web page of a file that comes without a word about it. `services` are those that
/// can have one, `images` the ports that an image names itself.
pub(crate) fn find(text: &str, services: &[&Service], images: Ports<'_>) -> Doors {
    let declared = declared(text, services, images);
    if !declared.is_empty() {
        let mut doors = pick(declared, false);
        // Nothing says at which port.
        doors.unclear = doors.web.is_empty();
        return doors;
    }
    // The first way that leads anywhere counts.
    let ways: [Ports<'_>; 3] = [&|s| tcp(&s.ports), &|s| tcp(&s.expose), images];
    for (n, ports) in ways.into_iter().enumerate() {
        let found: Vec<_> = services.iter().map(|s| (s.name.clone(), pages(ports(s)))).collect();
        let found: Vec<_> = found.into_iter().filter(|(_, ports)| !ports.is_empty()).collect();
        if !found.is_empty() {
            // An image may name a port that nobody uses: that is a proposal, and no question.
            return pick(found, n < 2);
        }
    }
    Doors::default()
}

fn pick(found: Vec<(Arc<str>, Vec<u16>)>, ask: bool) -> Doors {
    let first =
        |(service, ports): &(Arc<str>, Vec<u16>)| Some(Door { service: service.clone(), port: *ports.first()? });
    let several = found.len() > 1;
    // Services that are declared all get an address.
    let web = if several && ask { Vec::new() } else { found.iter().filter_map(first).collect() };
    let choices: Vec<Door> = found
        .into_iter()
        .flat_map(|(service, ports)| ports.into_iter().map(move |port| Door { service: service.clone(), port }))
        .collect();
    let choices = if choices == web { Vec::new() } else { choices };
    Doors { web, choices, unclear: several && ask }
}

/// Coolify's own way: `SERVICE_URL_APP_3000` in the environment of a service.
fn declared(text: &str, services: &[&Service], images: Ports<'_>) -> Vec<(Arc<str>, Vec<u16>)> {
    let mut found = Vec::new();
    for service in services {
        let mut declares = false;
        let mut ports = Vec::new();
        for variable in &service.environment {
            if let Some(Magic::Address { port, .. }) = magic(&variable.name) {
                declares = true;
                ports.extend(port);
            }
        }
        if !declares {
            continue;
        }
        if ports.is_empty() {
            ports = [pages(tcp(&service.ports)), pages(tcp(&service.expose)), comment(text), pages(images(service))]
                .into_iter()
                .find(|ports| !ports.is_empty())
                .unwrap_or_default();
        }
        found.push((service.name.clone(), once(ports)));
    }
    found
}

/// `# port: 3000` at the top of one of Coolify's files.
fn comment(text: &str) -> Vec<u16> {
    let top = text.lines().take(20).filter_map(|line| line.strip_prefix('#')?.trim().strip_prefix("port:"));
    top.filter_map(|port| port.trim().parse().ok()).take(1).collect()
}

fn tcp(ports: &[(Port, crate::finding::Place)]) -> Vec<u16> {
    // The first one of a range: hundreds of ports are no hundred pages.
    ports.iter().filter(|(port, _)| port.protocol == "tcp").map(|(port, _)| port.container.0).collect()
}

/// Those that can be a web page. TLS ends before the app, so its port counts only when it is alone.
fn pages(ports: Vec<u16>) -> Vec<u16> {
    let pages: Vec<u16> = once(ports).into_iter().filter(|port| *port != 0 && !NO_PAGE.contains(port)).collect();
    let plain: Vec<u16> = pages.iter().copied().filter(|port| !matches!(port, 443 | 8443)).collect();
    if plain.is_empty() { pages } else { plain }
}

fn once(ports: Vec<u16>) -> Vec<u16> {
    let mut all = Vec::with_capacity(ports.len());
    for port in ports {
        if !all.contains(&port) {
            all.push(port);
        }
    }
    all
}
