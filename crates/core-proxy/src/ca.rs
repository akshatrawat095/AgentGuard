use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("rcgen error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("trust store command failed: {0}")]
    TrustFailed(String),
}

pub type Result<T> = std::result::Result<T, CaError>;

pub struct CaAuthority {
    ca_cert_pem: String,
    ca_cert_path: PathBuf,
    issuer: Issuer<'static, KeyPair>,
    leaf_cache: DashMap<String, Arc<ServerConfig>>,
}

impl CaAuthority {
    pub fn load_or_create() -> Result<Self> {
        Self::load_or_create_in(&core_store::ca_dir())
    }

    pub fn load_or_create_in(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("root.pem");
        let key_path = dir.join("root.key");

        let (ca_cert_pem, key_pem) = if cert_path.exists() && key_path.exists() {
            (
                std::fs::read_to_string(&cert_path)?,
                std::fs::read_to_string(&key_path)?,
            )
        } else {
            let params = ca_params();
            let key_pair = KeyPair::generate()?;
            let cert = params.self_signed(&key_pair)?;
            let cert_pem = cert.pem();
            let key_pem = key_pair.serialize_pem();
            std::fs::write(&cert_path, &cert_pem)?;
            std::fs::write(&key_path, &key_pem)?;
            (cert_pem, key_pem)
        };

        let key_pair = KeyPair::from_pem(&key_pem)?;
        let issuer = Issuer::new(ca_params(), key_pair);

        let ca = Self {
            ca_cert_pem,
            ca_cert_path: cert_path,
            issuer,
            leaf_cache: DashMap::new(),
        };
        let _ = ca.write_combined_bundle();
        Ok(ca)
    }

    /// Writes a combined CA bundle (`bundle.pem`) containing OS native roots,
    /// any pre-existing user CA files, and AgentGuard's local Root CA so tools
    /// that replace their trust store via `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`
    /// still verify direct `NO_PROXY` and corporate HTTPS connections.
    pub fn write_combined_bundle(&self) -> Result<PathBuf> {
        let bundle_path = self.ca_cert_path.with_file_name("bundle.pem");
        let mut out = String::new();

        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            append_der_as_pem(&mut out, cert.as_ref());
        }

        let canonical_bundle = std::fs::canonicalize(&bundle_path).ok();
        let canonical_root = std::fs::canonicalize(&self.ca_cert_path).ok();
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
        ] {
            if let Ok(existing) = std::env::var(key) {
                let p = Path::new(existing.trim());
                let canon = std::fs::canonicalize(p).ok();
                if canon.is_some() && (canon == canonical_bundle || canon == canonical_root) {
                    continue;
                }
                if let Ok(txt) = std::fs::read_to_string(p) {
                    if !txt.is_empty() {
                        out.push_str(&txt);
                        if !out.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                }
            }
        }

        out.push_str(&self.ca_cert_pem);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        std::fs::write(&bundle_path, out.as_bytes())?;
        Ok(bundle_path)
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.to_ascii_lowercase();
        if let Some(cached) = self.leaf_cache.get(&key) {
            return Ok(cached.clone());
        }

        let mut params = CertificateParams::new(vec![key.clone()])?;
        params.distinguished_name.push(DnType::CommonName, &key);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.issuer)?;

        let cert_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)?;
        // Force HTTP/1.1 on the local MITM leg so SSE & WebSocket upgrades stream cleanly.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(cfg);
        self.leaf_cache.insert(key, arc.clone());
        Ok(arc)
    }

    pub fn install_in_os_trust_store(&self) -> Result<String> {
        #[cfg(windows)]
        {
            // Check if already trusted so repeated runs don't re-trigger Windows' Root prompt.
            let check = Command::new("certutil")
                .args(["-user", "-verifystore", "Root", "AgentGuard Local Root CA"])
                .output();
            if let Ok(out) = check {
                if out.status.success() {
                    return Ok("AgentGuard Local Root CA is already in CurrentUser\\Root".into());
                }
            }
            let out = Command::new("certutil")
                .arg("-user")
                .arg("-addstore")
                .arg("Root")
                .arg(&self.ca_cert_path)
                .output()?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(CaError::TrustFailed(format!("{stdout} {stderr}").trim().into()));
            }
            Ok(format!(
                "Installed {} into Windows CurrentUser\\Root store",
                self.ca_cert_path.display()
            ))
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_default();
            let keychain = format!("{home}/Library/Keychains/login.keychain-db");
            let out = Command::new("security")
                .args(["add-trusted-cert", "-d", "-r", "trustRoot", "-k", &keychain])
                .arg(&self.ca_cert_path)
                .output()?;
            if !out.status.success() {
                return Err(CaError::TrustFailed(
                    String::from_utf8_lossy(&out.stderr).trim().into(),
                ));
            }
            Ok(format!(
                "Installed {} into macOS login keychain",
                self.ca_cert_path.display()
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let target = Path::new("/usr/local/share/ca-certificates/agentguard-ca.crt");
            std::fs::copy(&self.ca_cert_path, target).map_err(|e| {
                CaError::TrustFailed(format!(
                    "copy to {} failed ({e}); try running with sudo or trust-ca --print-path",
                    target.display()
                ))
            })?;
            let out = Command::new("update-ca-certificates").output()?;
            if !out.status.success() {
                return Err(CaError::TrustFailed(
                    String::from_utf8_lossy(&out.stderr).trim().into(),
                ));
            }
            Ok("Installed into Linux system CA store via update-ca-certificates".into())
        }
    }

    pub fn remove_from_os_trust_store(&self) -> Result<String> {
        #[cfg(windows)]
        {
            let check = Command::new("certutil")
                .args(["-user", "-verifystore", "Root", "AgentGuard Local Root CA"])
                .output();
            if let Ok(out) = check {
                if !out.status.success() {
                    return Ok("AgentGuard Local Root CA is not present in CurrentUser\\Root".into());
                }
            }
            let out = Command::new("certutil")
                .args(["-user", "-delstore", "Root", "AgentGuard Local Root CA"])
                .output()?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(CaError::TrustFailed(format!("{stdout} {stderr}").trim().into()));
            }
            Ok("Removed AgentGuard Local Root CA from Windows CurrentUser\\Root store".into())
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_default();
            let keychain = format!("{home}/Library/Keychains/login.keychain-db");
            if self.ca_cert_path.exists() {
                let _ = Command::new("security")
                    .args(["remove-trusted-cert", "-d"])
                    .arg(&self.ca_cert_path)
                    .output();
            }
            let out = Command::new("security")
                .args(["delete-certificate", "-c", "AgentGuard Local Root CA", &keychain])
                .output()?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if stderr.contains("could not be found") {
                    return Ok("AgentGuard Local Root CA is not present in macOS login keychain".into());
                }
                return Err(CaError::TrustFailed(stderr));
            }
            Ok("Removed AgentGuard Local Root CA from macOS login keychain".into())
        }

        #[cfg(target_os = "linux")]
        {
            let target = Path::new("/usr/local/share/ca-certificates/agentguard-ca.crt");
            if !target.exists() {
                return Ok("AgentGuard CA is not installed in /usr/local/share/ca-certificates".into());
            }
            std::fs::remove_file(target).map_err(|e| {
                CaError::TrustFailed(format!("remove {} failed ({e}); try running with sudo", target.display()))
            })?;
            let out = Command::new("update-ca-certificates").arg("--fresh").output()?;
            if !out.status.success() {
                return Err(CaError::TrustFailed(
                    String::from_utf8_lossy(&out.stderr).trim().into(),
                ));
            }
            Ok("Removed AgentGuard CA from Linux system CA store".into())
        }
    }
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "AgentGuard Local Root CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "AgentGuard");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn append_der_as_pem(out: &mut String, der: &[u8]) {
    let encoded = STANDARD.encode(der);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
}
