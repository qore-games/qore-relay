//! The tunnel's TLS certificate: the configured one, or a self-signed one made at first start and kept in `data_dir`.

use std::{fs, io::Write, path::Path};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tracing::info;

use crate::{Config, Error};

pub(crate) struct TunnelCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub fingerprint: String,
}

pub(crate) fn load_or_create(config: &Config) -> Result<TunnelCert, Error> {
    let (cert, key) = match (&config.cert, &config.key) {
        (Some(cert), Some(key)) => (cert.clone(), key.clone()),
        _ => {
            let cert = config.data_dir.join("cert.pem");
            let key = config.data_dir.join("key.pem");
            if !cert.exists() || !key.exists() {
                generate(&config.domain, &cert, &key)?;
            }
            (cert, key)
        }
    };
    let chain = CertificateDer::pem_file_iter(&cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let Some(leaf) = chain.first() else {
        return Err(format!("{}: no certificate", cert.display()).into());
    };
    let fingerprint = qore_relay_proto::fingerprint(leaf);
    let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok(TunnelCert { chain, key, fingerprint })
}

fn generate(domain: &str, cert_path: &Path, key_path: &Path) -> Result<(), Error> {
    let made = rcgen::generate_simple_self_signed(vec![domain.to_string(), format!("*.{domain}")])?;
    if let Some(dir) = cert_path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(key_path)?.write_all(made.signing_key.serialize_pem().as_bytes())?;
    fs::write(cert_path, made.cert.pem())?;
    info!(path = %cert_path.display(), "made a self-signed tunnel certificate");
    Ok(())
}
