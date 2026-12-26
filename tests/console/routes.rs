//! The routes of a server's console and sign-in host, for a router that is measured with the real ones behind it
//! (not for main). Writes the router's identity and this control plane's address into a folder and stays.

use std::net::SocketAddr;
use std::path::PathBuf;

use oxarium_http_router_testkit::fakecp::FakeCp;
use oxarium_http_router_testkit::pki::TestPki;
use oxarium_http_router_testkit::routes::{CertSpec, ServiceSpec, UpstreamSpec};

#[tokio::main]
async fn main() {
    oxarium_http_router_testkit::init_crypto();
    let dir = PathBuf::from(std::env::args().nth(1).expect("a folder"));
    let (fleet, sites) = (TestPki::new(), TestPki::with_name("Bench Public CA"));
    let cp = FakeCp::start(&fleet).await;
    fleet.write_identity(&dir.join("identity"), &fleet.service("http-router-bench"));
    let names = ["console.example.test", "acme.auth.example.test"];
    let leaf = sites.site(&names);
    cp.update(|r| {
        r.certificate(CertSpec::new("site", &names, &leaf));
        for (id, host, port) in [("console", names[0], 8080u16), ("auth", names[1], 8081)] {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            r.service(ServiceSpec::platform(id, id).upstream(UpstreamSpec::running(id, addr)));
            r.host(host, id, Some("site"));
        }
    });
    std::fs::write(dir.join("url"), cp.url()).unwrap();
    std::future::pending::<()>().await;
}
