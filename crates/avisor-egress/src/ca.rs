//! The TLS-interception certificate authority and per-host leaf issuance.
//!
//! The gateway terminates guest TLS, so it must present a certificate for
//! the CONNECT host that the guest trusts. A per-run CA (generated here,
//! never written to disk unless the operator pins one in the config) signs
//! short-lived leaf certificates on demand; the supervisor receives only the
//! CA's public certificate for injection into the guest's trust store. This
//! is the same shape as OpenShell's hostname-certificate minting in its
//! supervisor network pipeline, reduced to one authority per gateway
//! process.
//!
//! Leaf issuance is deliberately narrow: certificates are produced only for
//! hosts the route table admits (the proxy checks before asking), carry a
//! single SAN, and chain to the one CA. There is no arbitrary-name signing
//! oracle here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::config::CaSource;

/// The gateway's CA: the signing key stays in this process's memory.
pub struct CaAuthority {
    /// The CA certificate (public; handed to the supervisor for the guest).
    ca_cert: rcgen::Certificate,
    /// The CA private key (never leaves this process).
    ca_key: KeyPair,
    /// Per-host leaf cache: issuing is cheap but not free, and keep-alive
    /// connections reuse the same host repeatedly.
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl CaAuthority {
    /// Generate a fresh ephemeral CA (the default; no key on disk).
    pub fn generate() -> Result<Self, String> {
        let ca_key = KeyPair::generate().map_err(|e| format!("CA key: {e}"))?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "avisor egress CA");
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| format!("CA self-sign: {e}"))?;
        Ok(Self {
            ca_cert,
            ca_key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Load a pinned CA from PEM files, or generate an ephemeral one.
    pub fn load_or_generate(source: &CaSource) -> Result<Self, String> {
        match source {
            CaSource::Ephemeral => Self::generate(),
            CaSource::Files { cert, key } => {
                let cert_pem = std::fs::read_to_string(cert)
                    .map_err(|e| format!("read CA cert {}: {e}", cert.display()))?;
                let key_pem = std::fs::read_to_string(key)
                    .map_err(|e| format!("read CA key {}: {e}", key.display()))?;
                let ca_key =
                    KeyPair::from_pem(&key_pem).map_err(|e| format!("parse CA key: {e}"))?;
                let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                    .map_err(|e| format!("parse CA cert: {e}"))?;
                // Re-materialize the issuer certificate from its parameters;
                // leaf signing needs the issuer's name and key identifier,
                // both derived from these params and the loaded key.
                let ca_cert = params
                    .self_signed(&ca_key)
                    .map_err(|e| format!("CA reload: {e}"))?;
                Ok(Self {
                    ca_cert,
                    ca_key,
                    leaves: Mutex::new(HashMap::new()),
                })
            }
        }
    }

    /// The public CA certificate in PEM form — the only byte string that
    /// crosses to the supervisor (for the guest's trust store).
    pub fn ca_pem(&self) -> String {
        self.ca_cert.pem()
    }

    /// Issue (or recall) the leaf certificate for `host`.
    fn certified_key_for(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let mut cache = self.leaves.lock().unwrap();
        if let Some(certified) = cache.get(host) {
            return Ok(Arc::clone(certified));
        }
        let leaf_key = KeyPair::generate().map_err(|e| format!("leaf key: {e}"))?;
        let mut params =
            CertificateParams::new(vec![host.to_string()]).map_err(|e| format!("leaf: {e}"))?;
        params.is_ca = IsCa::NoCa;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        let leaf = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("leaf sign: {e}"))?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| format!("leaf signing key: {e}"))?;
        let certified = CertifiedKey::new(vec![leaf.der().clone()], signing_key);
        let certified = Arc::new(certified);
        cache.insert(host.to_string(), Arc::clone(&certified));
        Ok(certified)
    }

    /// Build a TLS server configuration that serves exactly `host`.
    ///
    /// The resolver refuses the handshake when the client sends an SNI that
    /// is not the CONNECT authority — the design doc's "check the tunnel
    /// authority and TLS name" rule. A missing SNI (IP-literal or legacy
    /// clients) gets the tunnel's certificate, since the tunnel authority
    /// was already validated before this config was built.
    pub fn server_config_for(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        let certified = self.certified_key_for(host)?;
        let resolver = HostCertResolver {
            host: host.to_string(),
            certified,
        };
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        // The gateway speaks HTTP/1.1 only; advertising it keeps h2-only
        // clients from negotiating a protocol we cannot parse.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

/// Serves the tunnel host's certificate; refuses a mismatched SNI.
#[derive(Debug)]
struct HostCertResolver {
    host: String,
    certified: Arc<CertifiedKey>,
}

impl ResolvesServerCert for HostCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(sni) if !sni.eq_ignore_ascii_case(&self.host) => None,
            _ => Some(Arc::clone(&self.certified)),
        }
    }
}

/// Parse one PEM file into a rustls root store (upstream verification).
pub fn root_store_from_pem(path: &std::path::Path) -> Result<rustls::RootCertStore, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0;
    for cert in rustls_pemfile::certs(&mut &bytes[..]) {
        let cert: CertificateDer<'_> = cert.map_err(|e| format!("PEM cert: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("root {}: {e}", path.display()))?;
        added += 1;
    }
    if added == 0 {
        return Err(format!("{}: no certificates found", path.display()));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_pem_encoded_ca() {
        let ca = CaAuthority::generate().expect("generate");
        let pem = ca.ca_pem();
        let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes())
            .collect::<Result<_, _>>()
            .expect("parse PEM");
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn leaf_issuance_is_cached_per_host() {
        let ca = CaAuthority::generate().expect("generate");
        let first = ca.certified_key_for("api.example.com").expect("issue");
        let second = ca.certified_key_for("api.example.com").expect("recall");
        assert!(Arc::ptr_eq(&first, &second));
        let other = ca.certified_key_for("other.example.com").expect("issue");
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[test]
    fn server_config_advertises_http11_only() {
        let ca = CaAuthority::generate().expect("generate");
        let config = ca.server_config_for("api.example.com").expect("config");
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn pinned_ca_round_trips_through_pem_files() {
        let dir = std::env::temp_dir().join(format!("avisor-egress-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = CaAuthority::generate().expect("generate");
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");
        std::fs::write(&cert_path, ca.ca_pem()).unwrap();
        std::fs::write(&key_path, ca.ca_key.serialize_pem()).unwrap();
        let loaded = CaAuthority::load_or_generate(&CaSource::Files {
            cert: cert_path,
            key: key_path,
        })
        .expect("load");
        // The reloaded authority signs leaves that chain to the same key.
        loaded.certified_key_for("api.example.com").expect("issue");
        std::fs::remove_dir_all(&dir).ok();
    }
}
