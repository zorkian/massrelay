//! QUIC address discovery (QAD) against the network's own relay.
//!
//! Hole punching needs every device to advertise the public address its NAT maps it to.
//! Iroh learns that address only by asking a relay over QAD: a QUIC connection to the
//! relay's host on [`DEFAULT_PORT`], where the relay reports the source address it saw.
//!
//! QAD runs over TLS 1.3, and Iroh checks the relay's certificate against the relay URL's
//! host. A MassRelay relay is usually addressed by IP over plain HTTP, so no public CA can
//! vouch for it. The locator already pins the relay's Ed25519 endpoint key, so the relay
//! signs a self-signed certificate with that key ([`server_config`]) and devices accept a
//! certificate only if its key is exactly the pinned one ([`ca_config`]). Any other
//! certificate, such as an operator's real certificate on an `https://` relay URL, is
//! checked against the embedded WebPKI roots as before.
//!
//! QAD only tells a device its own observed address. A forged answer could at worst make a
//! direct path fail and leave traffic on the relay, which stays end-to-end encrypted.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use iroh::{EndpointId, RelayUrl};
use iroh_relay::tls::CaTlsConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// The UDP port devices use for QAD, from the relay URL's host. Devices do not learn
/// another port from the locator, so a relay must be reachable for QAD on this one.
pub const DEFAULT_PORT: u16 = iroh_relay::defaults::DEFAULT_RELAY_QUIC_PORT;

/// The DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410), followed by the key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The DER prefix of an Ed25519 PKCS #8 v1 private key (RFC 8410), followed by the seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The relay a device uses: its URL, the endpoint key the locator pins, and the QAD port.
#[derive(Clone, Debug)]
pub struct RelayPin {
    pub url: RelayUrl,
    pub id: EndpointId,
    pub qad_port: u16,
}

impl RelayPin {
    pub fn new(url: RelayUrl, id: EndpointId) -> Self {
        Self {
            url,
            id,
            qad_port: DEFAULT_PORT,
        }
    }
}

/// TLS trust for the endpoint's outside connections. For the relay URL's own host, a
/// certificate whose key is the pinned relay key is trusted; everything else, including any
/// other host presenting that key, must pass the embedded WebPKI roots.
pub fn ca_config(relay: &RelayPin) -> CaTlsConfig {
    let spki = spki(relay.id.as_bytes());
    let host = relay_host(&relay.url);
    CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider: Arc<CryptoProvider>| {
        Ok(Arc::new(PinnedRelay {
            spki,
            host: host.clone(),
            fallback: CaTlsConfig::embedded().server_cert_verifier(provider)?,
        }) as Arc<dyn ServerCertVerifier>)
    }))
}

/// The TLS server name Iroh uses for the relay URL: its IP address or DNS name.
fn relay_host(url: &RelayUrl) -> Option<ServerName<'static>> {
    let host = url.host_str()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(ip) => Some(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(host.trim_end_matches('.').to_ascii_lowercase()).ok(),
    }
}

fn same_host(expected: &ServerName<'_>, actual: &ServerName<'_>) -> bool {
    match (expected, actual) {
        (ServerName::IpAddress(a), ServerName::IpAddress(b)) => a == b,
        (ServerName::DnsName(a), ServerName::DnsName(b)) => a
            .as_ref()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.as_ref().trim_end_matches('.')),
        _ => false,
    }
}

/// The relay's QAD TLS configuration: a self-signed certificate for the relay URL's host,
/// signed by the relay's endpoint key. Nothing is stored; it is made again at each start.
pub fn server_config(secret: &[u8; 32], url: &RelayUrl) -> Result<rustls::ServerConfig> {
    let (cert, key) = certificate(secret, url)?;
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS 1.3 for address discovery")?
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(key))
        .context("configure the relay's address discovery certificate")
}

/// A self-signed certificate for the relay URL's host, signed by `secret`, and that key.
fn certificate(
    secret: &[u8; 32],
    url: &RelayUrl,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let mut pkcs8 = ED25519_PKCS8_PREFIX.to_vec();
    pkcs8.extend_from_slice(secret);
    let der = PrivatePkcs8KeyDer::from(pkcs8);
    let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ED25519)
        .context("load the relay key for address discovery")?;
    let host = url
        .host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .filter(|host| !host.is_empty())
        .unwrap_or("massrelay-relay");
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_string(),
    };
    let cert = rcgen::CertificateParams::new(vec![name])
        .and_then(|params| params.self_signed(&key))
        .context("make the relay's address discovery certificate")?;
    Ok((cert.der().clone(), der))
}

fn spki(key: &[u8; 32]) -> [u8; 44] {
    let mut spki = [0; 44];
    spki[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    spki[12..].copy_from_slice(key);
    spki
}

struct PinnedRelay {
    spki: [u8; 44],
    /// The only server name the pin applies to; `None` if the relay URL has no usable host.
    host: Option<ServerName<'static>>,
    fallback: Arc<dyn ServerCertVerifier>,
}

impl fmt::Debug for PinnedRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedRelay").finish_non_exhaustive()
    }
}

impl PinnedRelay {
    fn pinned(&self, cert: &CertificateDer<'_>) -> bool {
        webpki::EndEntityCert::try_from(cert)
            .is_ok_and(|cert| cert.subject_public_key_info().as_ref() == self.spki.as_slice())
    }
}

impl ServerCertVerifier for PinnedRelay {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // For the relay's own host the key is the identity, and the TLS 1.3 handshake
        // signature, checked against this certificate's key, proves the server holds it.
        let relay = self
            .host
            .as_ref()
            .is_some_and(|host| same_host(host, server_name));
        if relay && self.pinned(end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        self.fallback
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The pinned certificate is only served over TLS 1.3.
        if self.pinned(cert) {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ));
        }
        self.fallback.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // WebPKI checks the signature with the presented certificate's own key, which for an
        // accepted pinned certificate is the relay key.
        self.fallback.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.fallback.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests;
