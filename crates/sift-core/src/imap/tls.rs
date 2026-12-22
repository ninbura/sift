//! TLS client configuration for IMAP and SMTP transports.
//!
//! Supports three certificate trust modes:
//! 1. Standard WebPKI root certificates (default for remote servers).
//! 2. Pinned PEM CA/server certificate via `ca_cert_path`.
//! 3. Loopback-only self-signed certificate acceptance for Proton Mail Bridge
//!    (`127.0.0.1`, `::1`, `localhost`), strictly rejected for remote hosts.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};

use crate::config::is_loopback_host;
use crate::error::{Error, Result};

/// Build a [`rustls::ClientConfig`] for connecting to `host`.
pub fn build_tls_client_config(
    host: &str,
    allow_localhost_self_signed: bool,
    ca_cert_path: Option<&Path>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    if allow_localhost_self_signed && !is_loopback_host(host) {
        return Err(Error::SafetyViolation {
            target: host.to_owned(),
            reason: "allow_localhost_self_signed is only permitted for loopback hosts".to_owned(),
        });
    }

    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Tls {
            reason: format!("failed to configure TLS protocol versions: {err}"),
        })?;

    let config = if let Some(cert_path) = ca_cert_path {
        let roots = load_pinned_roots(cert_path)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    } else if allow_localhost_self_signed {
        let verifier = LoopbackSelfSignedVerifier {
            supported: provider.signature_verification_algorithms,
        };
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    Ok(Arc::new(config))
}

/// Convert a hostname or IP literal (including bracketed IPv6 like `[::1]`) into a [`ServerName`].
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }

    ServerName::try_from(unbracketed.to_owned()).map_err(|_| Error::Tls {
        reason: format!("invalid TLS server name '{host}'"),
    })
}

fn load_pinned_roots(path: &Path) -> Result<RootCertStore> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|err| Error::Tls {
            reason: format!("failed to read PEM certificate '{}': {err}", path.display()),
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls {
            reason: format!(
                "failed to parse PEM certificate '{}': {err}",
                path.display()
            ),
        })?;

    if certs.is_empty() {
        return Err(Error::Tls {
            reason: format!(
                "PEM certificate file '{}' contained no certificates",
                path.display()
            ),
        });
    }

    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(Error::Tls {
            reason: format!(
                "no valid X.509 certificates could be loaded from '{}'",
                path.display()
            ),
        });
    }
    Ok(store)
}

/// Certificate verifier that accepts self-signed certificates strictly for loopback
/// addresses (`127.0.0.1`, `::1`, `localhost`) while still verifying TLS handshake signatures.
#[derive(Debug)]
struct LoopbackSelfSignedVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for LoopbackSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let is_loopback = match server_name {
            ServerName::IpAddress(ip) => IpAddr::from(*ip).is_loopback(),
            ServerName::DnsName(dns) => dns.as_ref().eq_ignore_ascii_case("localhost"),
            _ => false,
        };
        if !is_loopback {
            return Err(TlsError::General(
                "self-signed certificates are only permitted for loopback hosts".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_self_signed_tls_for_remote_host() {
        let err = build_tls_client_config("imap.example.test", true, None).unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    #[test]
    fn builds_tls_config_for_loopback_and_standard_hosts() {
        assert!(build_tls_client_config("127.0.0.1", true, None).is_ok());
        assert!(build_tls_client_config("imap.example.test", false, None).is_ok());
    }

    #[test]
    fn parses_ip_and_dns_server_names() {
        assert!(matches!(
            parse_server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("localhost").unwrap(),
            ServerName::DnsName(_)
        ));
    }
}
