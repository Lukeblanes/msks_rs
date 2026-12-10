//! The daemon's own CA and serving certificate (original: `msks.server.tls`).
//! The CA is minted at first serve into the state dir; the leaf is signed by
//! it, so a client verifies with `msks-ca.pem` alone.

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

pub const CA_CERT: &str = "msks-ca.pem";
pub const CA_KEY: &str = "msks-ca-key.pem";
pub const LEAF_CERT: &str = "msks-cert.pem";
pub const LEAF_KEY: &str = "msks-key.pem";
const CA_DAYS: i64 = 3650;
const CERT_DAYS: i64 = 825;

pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

pub(crate) fn write(path: &Path, data: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    std::io::Write::write_all(&mut f, data.as_bytes())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

fn name(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn ca_params() -> CertificateParams {
    ca_params_cn("msksd local CA")
}

pub(crate) fn ca_params_cn(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = name(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(CA_DAYS);
    p
}

pub fn generate_ca() -> Result<(String, String, rcgen::Certificate, KeyPair), rcgen::Error> {
    generate_ca_cn("msksd local CA")
}

pub(crate) fn generate_ca_cn(
    cn: &str,
) -> Result<(String, String, rcgen::Certificate, KeyPair), rcgen::Error> {
    let key = KeyPair::generate()?;
    let cert = ca_params_cn(cn).self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem(), cert, key))
}

pub fn generate_leaf(
    ca: &rcgen::Certificate,
    ca_key: &KeyPair,
    host: &str,
) -> Result<(String, String), rcgen::Error> {
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::default();
    p.distinguished_name = name(host);
    let mut sans = vec![SanType::DnsName("localhost".try_into()?)];
    let mut ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    match host.parse::<IpAddr>() {
        Ok(ip) => ips.push(ip),
        Err(_) if !host.is_empty() && host != "localhost" => {
            sans.push(SanType::DnsName(host.try_into()?))
        }
        Err(_) => {}
    }
    ips.sort();
    ips.dedup();
    sans.extend(
        ips.into_iter()
            .filter(|ip| !ip.is_unspecified())
            .map(SanType::IpAddress),
    );
    p.subject_alt_names = sans;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(CERT_DAYS);
    let cert = p.signed_by(&key, ca, ca_key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Ensure CA and serving certificate exist in `state_dir`; an operator-
/// supplied cert/key pair is used as given.
pub fn ensure_tls(
    state_dir: &Path,
    host: &str,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> anyhow::Result<TlsFiles> {
    std::fs::create_dir_all(state_dir)?;
    let ca = state_dir.join(CA_CERT);
    if let (Some(c), Some(k)) = (cert, key) {
        return Ok(TlsFiles {
            cert: c.to_path_buf(),
            key: k.to_path_buf(),
            ca,
        });
    }
    let ca_key_path = state_dir.join(CA_KEY);
    if !ca.exists() || !ca_key_path.exists() {
        let (cert_pem, key_pem, ..) = generate_ca()?;
        write(&ca, &cert_pem, 0o644)?;
        write(&ca_key_path, &key_pem, 0o600)?;
    }
    let (leaf, leaf_key) = (state_dir.join(LEAF_CERT), state_dir.join(LEAF_KEY));
    if !leaf.exists() || !leaf_key.exists() {
        // Rebuild the signing handle from the stored CA key; the CA subject and
        // key are what verification chains on.
        let ca_key = KeyPair::from_pem(&std::fs::read_to_string(&ca_key_path)?)?;
        let ca_cert = ca_params().self_signed(&ca_key)?;
        let (c, k) = generate_leaf(&ca_cert, &ca_key, host)?;
        write(&leaf, &c, 0o644)?;
        write(&leaf_key, &k, 0o600)?;
    }
    Ok(TlsFiles {
        cert: leaf,
        key: leaf_key,
        ca,
    })
}
