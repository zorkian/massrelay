use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::{Endpoint, RelayUrl, SecretKey, Watcher as _};
use iroh_relay::server::{QuicConfig, RelayConfig, Server, ServerConfig};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::{RelayPin, ca_config, certificate, server_config};

/// The relay URL host the certificates name; ports do not take part in the TLS check.
fn named() -> RelayUrl {
    "http://127.0.0.1:3340".parse().unwrap()
}

/// A relay transport with address discovery on loopback, as `massrelay relay` runs it.
async fn relay(key: &SecretKey) -> (Server, RelayUrl, u16) {
    relay_with(server_config(&key.to_bytes(), &named()).unwrap()).await
}

async fn relay_with(tls: rustls::ServerConfig) -> (Server, RelayUrl, u16) {
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new(loopback));
    let mut quic = QuicConfig::new(loopback);
    quic.server_config = Some(tls);
    config.quic = Some(quic);
    let server = Server::spawn(config).await.unwrap();
    let url = format!("http://{}", server.http_addr().unwrap())
        .parse()
        .unwrap();
    let port = server.quic_addr().unwrap().port();
    (server, url, port)
}

async fn device(pin: RelayPin) -> Endpoint {
    crate::bind_endpoint(
        SecretKey::from_bytes(&rand_key()),
        "127.0.0.1:0".parse().unwrap(),
        Some(pin),
        b"massrelay/qad-test",
        false,
    )
    .await
    .unwrap()
}

fn rand_key() -> [u8; 32] {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    key
}

/// A device that pins the relay's key learns the address the relay observed for it, and
/// offers it to peers.
#[tokio::test]
async fn pinned_relay_reports_the_observed_address() {
    let key = SecretKey::from_bytes(&rand_key());
    let (_server, url, port) = relay(&key).await;
    let endpoint = device(RelayPin {
        url,
        id: key.public(),
        qad_port: port,
    })
    .await;
    let bound = endpoint.bound_sockets()[0];
    let mut reports = endpoint.net_report();
    let observed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(addr) = reports.get().and_then(|report| report.global_v4) {
                return addr;
            }
            reports.updated().await.unwrap();
        }
    })
    .await
    .expect("address discovery answered");
    assert_eq!(SocketAddr::V4(observed), bound);
    let view = crate::private::runtime::network_view(&endpoint);
    assert_eq!(view.public_v4, Some(bound.to_string()));
    endpoint.close().await;
}

/// A relay holding another key is not trusted for address discovery, even though it
/// answers on the expected port: the device learns no public address from it.
#[tokio::test]
async fn relay_with_another_key_is_not_trusted() {
    let key = SecretKey::from_bytes(&rand_key());
    let (_server, url, port) = relay(&key).await;
    let endpoint = device(RelayPin {
        url,
        id: SecretKey::from_bytes(&rand_key()).public(),
        qad_port: port,
    })
    .await;
    let mut reports = endpoint.net_report();
    let report = tokio::time::timeout(Duration::from_secs(20), reports.initialized())
        .await
        .expect("a network check completed");
    assert_eq!(report.global_v4, None);
    // Nothing reaches the relay for a later check either.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(reports.get().and_then(|report| report.global_v4), None);
    endpoint.close().await;
}

/// A server that presents the relay's certificate without holding the relay's key, so its
/// TLS 1.3 handshake signature comes from another key.
#[derive(Debug)]
struct Borrowed(Arc<CertifiedKey>);

impl ResolvesServerCert for Borrowed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Copying the relay's certificate is not enough: without the relay's private key the
/// handshake signature fails and the device learns no address from that server.
#[tokio::test]
async fn relay_certificate_without_its_key_is_not_trusted() {
    let key = SecretKey::from_bytes(&rand_key());
    let (cert, _) = certificate(&key.to_bytes(), &named()).unwrap();
    let (_, other) = certificate(&rand_key(), &named()).unwrap();
    let signer = rustls::crypto::ring::sign::any_eddsa_type(&other).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Borrowed(Arc::new(CertifiedKey::new(
        vec![cert],
        signer,
    )))));
    let (_server, url, port) = relay_with(tls).await;
    let endpoint = device(RelayPin {
        url,
        id: key.public(),
        qad_port: port,
    })
    .await;
    let mut reports = endpoint.net_report();
    let report = tokio::time::timeout(Duration::from_secs(20), reports.initialized())
        .await
        .expect("a network check completed");
    assert_eq!(report.global_v4, None);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(reports.get().and_then(|report| report.global_v4), None);
    endpoint.close().await;
}

/// The pin vouches for the relay URL's host only. The same certificate offered for any
/// other name, such as a DNS-over-HTTPS server the endpoint might reach, must pass WebPKI,
/// which a self-signed certificate does not.
#[test]
fn pin_applies_only_to_the_relay_host() {
    let key = SecretKey::from_bytes(&rand_key());
    let (cert, _) = certificate(&key.to_bytes(), &named()).unwrap();
    let pin = RelayPin::new(named(), key.public());
    let verifier = ca_config(&pin)
        .server_cert_verifier(Arc::new(rustls::crypto::ring::default_provider()))
        .unwrap();
    let check = |name: &str| {
        let name = ServerName::try_from(name.to_string()).unwrap();
        verifier.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
    };
    assert!(check("127.0.0.1").is_ok());
    assert!(check("127.0.0.2").is_err());
    assert!(check("dns.example").is_err());

    // Another relay key, on the right host, is not the pinned relay.
    let other = RelayPin::new(named(), SecretKey::from_bytes(&rand_key()).public());
    let verifier = ca_config(&other)
        .server_cert_verifier(Arc::new(rustls::crypto::ring::default_provider()))
        .unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    assert!(
        verifier
            .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .is_err()
    );
}

/// A relay addressed by DNS name matches regardless of case or a trailing dot.
#[test]
fn pin_matches_a_dns_relay_host() {
    let url: RelayUrl = "https://Relay.Example.:443".parse().unwrap();
    let key = SecretKey::from_bytes(&rand_key());
    let (cert, _) = certificate(&key.to_bytes(), &url).unwrap();
    let verifier = ca_config(&RelayPin::new(url, key.public()))
        .server_cert_verifier(Arc::new(rustls::crypto::ring::default_provider()))
        .unwrap();
    for name in ["relay.example", "RELAY.EXAMPLE"] {
        let name = ServerName::try_from(name).unwrap();
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok(),
            "{name:?}"
        );
    }
}
