//! The workspace image catalog (original: `msks.imagestore`).
//!
//! Images are container-image tars in the containerDisk convention: one layer
//! whose root carries `boot/vmlinuz`, `boot/initrd.img`, `disk/rootfs.ext4`
//! and `disk/image.json` (schema 2). The store lives under
//! `<state_dir>/images`:
//!
//! - `<sha256>/` — the unpacked boot files plus `image.json`, an `imported`
//!   stamp and an optional `override.json` (a rename).
//! - `archive-<sha256>.tar` — the retained archive.
//! - `default` — one line naming the default image's hash.
//!
//! The catalog is the filesystem: an interrupted import leaves a directory
//! without a complete file set, which listings ignore.

pub mod storage;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

pub const NO_SUCH_IMAGE: &str = "no such image:";
const IMPORTED_STAMP: &str = "imported";
const OVERRIDE_FILE: &str = "override.json";
const KEYS: [&str; 2] = ["name", "version"];
const PROVISIONERS: [&str; 1] = ["cloud-init"];

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("{0}")]
    Invalid(String),
    /// A name:version another catalog row already holds.
    #[error("{0}")]
    Collision(String),
}

fn bad<T>(m: impl Into<String>) -> Result<T, ImageError> {
    Err(ImageError::Invalid(m.into()))
}
impl From<std::io::Error> for ImageError {
    fn from(e: std::io::Error) -> Self {
        ImageError::Invalid(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct ImageRecord {
    pub hash: String,
    pub name: String,
    pub version: String,
    pub origin_name: String,
    pub origin_version: String,
    pub cmdline: String,
    pub kernel_version: String,
    pub kernel_format: String,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub rootfs: PathBuf,
    pub imported: Option<DateTime<Utc>>,
    pub provisioner: Option<String>,
    pub description: String,
    pub arch: String,
}

impl ImageRecord {
    pub fn reference(&self) -> String {
        format!("{}:{}", self.name, self.version)
    }
    pub fn origin_ref(&self) -> String {
        format!("{}:{}", self.origin_name, self.origin_version)
    }
}

pub fn images_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("images")
}

/// 64 lowercase hex characters.
pub fn is_hash_shape(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `13.6-beta` → `[13, 6]`: each segment's leading digits; the first purely
/// alphabetic segment ends the walk.
pub fn version_numbers(version: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for piece in version.replace('-', ".").split('.') {
        if !piece.is_empty() && piece.chars().all(char::is_alphabetic) {
            break;
        }
        let digits: String = piece.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(n) = digits.parse() {
            out.push(n);
        }
    }
    out
}

// ---- manifest checks ------------------------------------------------------

fn manifest_str(m: &Value, key: &str) -> String {
    match m.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

pub fn validate_manifest(raw: &[u8]) -> Result<Value, ImageError> {
    let m: Value = serde_json::from_slice(raw)
        .map_err(|e| ImageError::Invalid(format!("image.json is not JSON: {e}")))?;
    if !m.is_object() {
        return bad("image.json is not a JSON object");
    }
    if m.get("schema") != Some(&json!(2)) {
        let got = m
            .get("schema")
            .map(|v| v.to_string())
            .unwrap_or("None".into());
        return bad(format!("image.json schema {got}, expected 2"));
    }
    for f in ["name", "version", "cmdline"] {
        if m.get(f).is_none() {
            return bad(format!("image.json missing '{f}'"));
        }
    }
    provisioner_of(&m)?;
    check_arch(&m)?;
    Ok(m)
}

fn provisioner_of(m: &Value) -> Result<Option<String>, ImageError> {
    let Some(caps) = m.get("capabilities") else {
        return Ok(None);
    };
    if caps.is_null() {
        return Ok(None);
    }
    let Some(obj) = caps.as_object() else {
        return bad("image.json capabilities must be an object");
    };
    match obj.get("provisioner") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(p)) if PROVISIONERS.contains(&p.as_str()) => Ok(Some(p.clone())),
        Some(p) => bad(format!(
            "image.json capabilities.provisioner {p} is unknown; expected one of {PROVISIONERS:?}"
        )),
    }
}

fn host_machine() -> String {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `u` is a valid out-parameter for uname(2).
    unsafe { libc::uname(&mut u) };
    let bytes: Vec<u8> = u
        .machine
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn check_arch(m: &Value) -> Result<(), ImageError> {
    let arch = manifest_str(m, "arch");
    if arch.is_empty() {
        return Ok(());
    }
    let host = host_machine();
    if arch != host {
        return bad(format!(
            "image.json arch '{arch}' does not match this host ('{host}'): the image declares \
             another architecture, and its kernel would hang wordlessly at boot here"
        ));
    }
    Ok(())
}

fn checked_pair(key: &str, value: &str) -> Result<(), ImageError> {
    if value.is_empty() || value != value.trim() {
        return bad(format!(
            "image {key} override must be a non-empty string with no surrounding whitespace, got {value:?}"
        ));
    }
    if value.contains(':') || value.contains('@') {
        return bad(format!(
            "image {key} override must not contain ':' or '@' — the reference forms key on them, got {value:?}"
        ));
    }
    Ok(())
}

type Override = Vec<(&'static str, String)>;

fn validated_override(
    name: Option<&str>,
    version: Option<&str>,
) -> Result<Option<Override>, ImageError> {
    let mut o = Vec::new();
    for (k, v) in [("name", name), ("version", version)] {
        if let Some(v) = v {
            checked_pair(k, v)?;
            o.push((k, v.to_string()));
        }
    }
    Ok(if o.is_empty() { None } else { Some(o) })
}

fn override_get<'a>(o: &'a Option<Override>, key: &str) -> Option<&'a str> {
    o.as_ref()?
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

fn read_override(cache: &Path) -> Option<Override> {
    let raw: Value = serde_json::from_slice(&fs::read(cache.join(OVERRIDE_FILE)).ok()?).ok()?;
    let obj = raw.as_object()?;
    let mut o = Vec::new();
    for k in KEYS {
        if let Some(v) = obj.get(k).and_then(Value::as_str)
            && checked_pair(k, v).is_ok()
        {
            o.push((k, v.to_string()));
        }
    }
    if o.is_empty() { None } else { Some(o) }
}

fn write_override(dir: &Path, name: &str, version: &str) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{OVERRIDE_FILE}.{}.tmp", std::process::id()));
    fs::write(&tmp, json!({"name": name, "version": version}).to_string())?;
    fs::rename(tmp, dir.join(OVERRIDE_FILE))
}

fn registered_pair(o: &Option<Override>, m: &Value) -> (String, String) {
    (
        override_get(o, "name")
            .map(str::to_string)
            .unwrap_or_else(|| manifest_str(m, "name")),
        override_get(o, "version")
            .map(str::to_string)
            .unwrap_or_else(|| manifest_str(m, "version")),
    )
}

// ---- records ----------------------------------------------------------------

fn iso(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

fn imported_at(cache: &Path) -> Option<DateTime<Utc>> {
    if let Ok(s) = fs::read_to_string(cache.join(IMPORTED_STAMP))
        && let Ok(t) = DateTime::parse_from_rfc3339(s.trim())
    {
        return Some(t.with_timezone(&Utc));
    }
    let m = fs::metadata(cache).ok()?.modified().ok()?;
    Some(m.into())
}

pub fn iso_imported(r: &ImageRecord) -> Option<String> {
    r.imported.as_ref().map(iso)
}

fn record_from(
    cache: &Path,
    digest: &str,
    m: &Value,
    imported: Option<DateTime<Utc>>,
) -> Result<ImageRecord, ImageError> {
    let (name, version) = registered_pair(&read_override(cache), m);
    Ok(ImageRecord {
        hash: digest.to_string(),
        name,
        version,
        origin_name: manifest_str(m, "name"),
        origin_version: manifest_str(m, "version"),
        cmdline: manifest_str(m, "cmdline"),
        kernel_version: manifest_str(m, "kernel_version"),
        kernel_format: manifest_str(m, "kernel_format"),
        kernel: cache.join("kernel"),
        initrd: cache.join("initrd"),
        rootfs: cache.join("rootfs.ext4"),
        imported,
        provisioner: provisioner_of(m)?,
        description: manifest_str(m, "description"),
        arch: manifest_str(m, "arch"),
    })
}

pub fn load_record(cache: &Path) -> Option<ImageRecord> {
    let m: Value = serde_json::from_slice(&fs::read(cache.join("image.json")).ok()?).ok()?;
    let name = cache.file_name()?.to_str()?;
    let r = record_from(cache, name, &m, imported_at(cache)).ok()?;
    for f in ["kernel", "initrd", "rootfs.ext4"] {
        if !cache.join(f).is_file() {
            return None;
        }
    }
    Some(r)
}

pub fn list_images(state_dir: &Path) -> Vec<ImageRecord> {
    let Ok(rd) = fs::read_dir(images_dir(state_dir)) else {
        return vec![];
    };
    let mut v: Vec<ImageRecord> = rd
        .flatten()
        .filter(|e| e.path().is_dir() && !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| load_record(&e.path()))
        .collect();
    v.sort_by(|a, b| (&a.name, &a.version, a.imported).cmp(&(&b.name, &b.version, b.imported)));
    v
}

/// Hash, `name:version`, bare name (newest), or `name@hash`.
pub fn resolve(reference: &str, state_dir: &Path) -> Result<Option<ImageRecord>, ImageError> {
    let images = list_images(state_dir);
    if is_hash_shape(reference) {
        return Ok(images.into_iter().find(|i| i.hash == reference));
    }
    if let Some((name, digest)) = reference.split_once('@') {
        if !is_hash_shape(digest) {
            return bad(format!("malformed image hash in {reference:?}"));
        }
        return Ok(images
            .into_iter()
            .find(|i| i.hash == digest && i.name == name));
    }
    if let Some((name, version)) = reference.split_once(':') {
        return Ok(images
            .into_iter()
            .find(|i| i.name == name && i.version == version));
    }
    let rank = |i: &ImageRecord| {
        (
            version_numbers(&i.version),
            i.imported.as_ref().map(iso).unwrap_or_default(),
            i.hash.clone(),
        )
    };
    Ok(images
        .into_iter()
        .filter(|i| i.name == reference)
        .max_by_key(rank))
}

fn refuse_collision(
    pair: &(String, String),
    own: &str,
    state_dir: &Path,
) -> Result<(), ImageError> {
    for i in list_images(state_dir) {
        if i.hash != own && (&i.name, &i.version) == (&pair.0, &pair.1) {
            let mut holder = i.hash[..12].to_string();
            if (&i.name, &i.version) != (&i.origin_name, &i.origin_version) {
                holder += &format!(" (renamed from {})", i.origin_ref());
            }
            return Err(ImageError::Collision(format!(
                "{}:{} is already held by {holder}",
                pair.0, pair.1
            )));
        }
    }
    Ok(())
}

pub fn rename_image(
    digest: &str,
    state_dir: &Path,
    name: Option<&str>,
    version: Option<&str>,
) -> Result<Option<ImageRecord>, ImageError> {
    let dir = images_dir(state_dir).join(digest);
    let Some(mut rec) = (if is_hash_shape(digest) {
        load_record(&dir)
    } else {
        None
    }) else {
        return Ok(None);
    };
    let o = validated_override(name, version)?;
    let pair = (
        override_get(&o, "name").unwrap_or(&rec.name).to_string(),
        override_get(&o, "version")
            .unwrap_or(&rec.version)
            .to_string(),
    );
    checked_pair("name", &pair.0)?;
    checked_pair("version", &pair.1)?;
    refuse_collision(&pair, digest, state_dir)?;
    write_override(&dir, &pair.0, &pair.1)?;
    if !dir.join(IMPORTED_STAMP).is_file()
        && let Some(t) = &rec.imported
    {
        fs::write(dir.join(IMPORTED_STAMP), iso(t) + "\n")?;
    }
    rec.name = pair.0;
    rec.version = pair.1;
    Ok(Some(rec))
}

pub fn remove(digest: &str, state_dir: &Path) {
    if !is_hash_shape(digest) {
        return;
    }
    let root = images_dir(state_dir);
    let _ = fs::remove_dir_all(root.join(digest));
    let _ = fs::remove_file(root.join(format!("archive-{digest}.tar")));
}

pub fn set_default(digest: &str, state_dir: &Path) -> std::io::Result<()> {
    let root = images_dir(state_dir);
    fs::create_dir_all(&root)?;
    fs::write(root.join("default"), format!("{digest}\n"))
}

pub fn unset_default(state_dir: &Path) {
    let _ = fs::remove_file(images_dir(state_dir).join("default"));
}

/// The designated default, else the sole catalog entry.
pub fn default_image(state_dir: &Path) -> Option<ImageRecord> {
    let root = images_dir(state_dir);
    if let Ok(p) = fs::read_to_string(root.join("default")) {
        let p = p.trim();
        if is_hash_shape(p)
            && let Some(r) = load_record(&root.join(p))
        {
            return Some(r);
        }
    }
    let mut all = list_images(state_dir);
    if all.len() == 1 { all.pop() } else { None }
}

/// Drop import debris an interrupted run left in the images tree.
pub fn sweep_crash_leftovers(state_dir: &Path) {
    let Ok(rd) = fs::read_dir(images_dir(state_dir)) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with('.') || n.ends_with(".tmp") || n.ends_with(".old") {
            let p = e.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(p);
            } else {
                let _ = fs::remove_file(p);
            }
        }
    }
}

// ---- import -------------------------------------------------------------------

/// Wrap a stream in the decoder its first bytes announce (gz, bz2, xz), or
/// pass it through as a plain tar.
fn decoded<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>, ImageError> {
    let mut r = BufReader::with_capacity(1 << 16, r);
    let head = r.fill_buf()?.to_vec();
    Ok(if head.starts_with(&[0x1f, 0x8b, 0x08]) {
        Box::new(flate2::bufread::MultiGzDecoder::new(r))
    } else if head.len() > 10 && head.starts_with(b"BZh") && head[4..10] == *b"1AY&SY" {
        Box::new(bzip2::bufread::MultiBzDecoder::new(r))
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z'])
        || head.starts_with(&[0x5d, 0, 0, 0x80])
    {
        Box::new(xz2::bufread::XzDecoder::new_multi_decoder(r))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return bad(
            "zstd-compressed archives are not supported yet; decompress with another codec",
        );
    } else {
        Box::new(r)
    })
}

fn tar_err(what: &str, e: std::io::Error) -> ImageError {
    ImageError::Invalid(format!("{what}: {e}"))
}

fn layer_name(archive_path: &Path) -> Result<String, ImageError> {
    let mut ar = tar::Archive::new(decoded(fs::File::open(archive_path)?)?);
    for entry in ar.entries().map_err(|e| tar_err("not a tar archive", e))? {
        let mut entry = entry.map_err(|e| tar_err("not a tar archive", e))?;
        if entry
            .path()
            .ok()
            .map(|p| p.to_string_lossy().trim_start_matches("./").to_string())
            .as_deref()
            == Some("manifest.json")
        {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| tar_err("malformed container image", e))?;
            let v: Value = serde_json::from_slice(&buf)
                .map_err(|e| ImageError::Invalid(format!("malformed container image: {e}")))?;
            return v
                .get(0)
                .and_then(|o| o.get("Layers"))
                .and_then(|l| l.get(0))
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| ImageError::Invalid("image manifest carries no layers".into()));
        }
    }
    bad("no manifest.json: not a container image")
}

const CACHE_FILES: [(&str, &str); 4] = [
    ("disk/image.json", "image.json"),
    ("boot/vmlinuz", "kernel"),
    ("boot/initrd.img", "initrd"),
    ("disk/rootfs.ext4", "rootfs.ext4"),
];

fn extract_layer(archive_path: &Path, layer: &str, staging: &Path) -> Result<Value, ImageError> {
    let mut ar = tar::Archive::new(decoded(fs::File::open(archive_path)?)?);
    let mut seen = std::collections::HashSet::new();
    let mut found = false;
    for entry in ar.entries().map_err(|e| tar_err("not a tar archive", e))? {
        let entry = entry.map_err(|e| tar_err("not a tar archive", e))?;
        if entry
            .path()
            .ok()
            .map(|p| p.to_string_lossy().trim_start_matches("./").to_string())
            .as_deref()
            != Some(layer)
        {
            continue;
        }
        found = true;
        let mut inner = tar::Archive::new(decoded(entry)?);
        for m in inner
            .entries()
            .map_err(|e| tar_err("malformed container image", e))?
        {
            let mut m = m.map_err(|e| tar_err("malformed container image", e))?;
            if !m.header().entry_type().is_file() {
                continue;
            }
            let path = m
                .path()
                .map_err(|e| tar_err("malformed container image", e))?;
            let name = path.to_string_lossy().trim_start_matches("./").to_string();
            if let Some((member, dest)) = CACHE_FILES.iter().find(|(n, _)| *n == name) {
                let mut out = fs::File::create(staging.join(dest))?;
                std::io::copy(&mut m, &mut out)
                    .map_err(|e| tar_err("malformed container image", e))?;
                out.flush()?;
                seen.insert(*member);
            }
        }
        break;
    }
    if !found {
        return bad("layer member missing from archive");
    }
    for (member, _) in CACHE_FILES {
        if !seen.contains(member) {
            return if member == "disk/image.json" {
                bad("no disk/image.json in the layer: not a containerDisk")
            } else {
                bad(format!("containerDisk member missing: {member}"))
            };
        }
    }
    validate_manifest(&fs::read(staging.join("image.json"))?)
}

/// Copy `src` to `dst` while hashing it.
fn copy_hashing(src: &Path, dst: &Path) -> Result<String, ImageError> {
    let mut r = fs::File::open(src)
        .map_err(|_| ImageError::Invalid(format!("no such image archive: {}", src.display())))?;
    let mut w = fs::File::create(dst)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        w.write_all(&buf[..n])?;
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Register one archive. Idempotent in identity: a re-import refreshes the
/// cache and keeps a rename made since. The caller serializes imports.
pub fn import_archive(
    path: &Path,
    state_dir: &Path,
    name: Option<&str>,
    version: Option<&str>,
) -> Result<ImageRecord, ImageError> {
    if !path.is_file() {
        return bad(format!("no such image archive: {}", path.display()));
    }
    let root = images_dir(state_dir);
    fs::create_dir_all(&root)?;
    let attempt = format!("{}-{:08x}", std::process::id(), rand_u32());
    let copy = root.join(format!(".src-{attempt}.tar"));
    let staging = root.join(format!(".{attempt}.tmp"));
    let result = import_inner(path, &root, &copy, &staging, state_dir, name, version);
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_file(&copy);
    result
}

fn rand_u32() -> u32 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (t.subsec_nanos() ^ (t.as_secs() as u32).rotate_left(7)) ^ std::process::id().rotate_left(13)
}

fn import_inner(
    path: &Path,
    root: &Path,
    copy: &Path,
    staging: &Path,
    state_dir: &Path,
    name: Option<&str>,
    version: Option<&str>,
) -> Result<ImageRecord, ImageError> {
    let given = validated_override(name, version)?;
    fs::create_dir_all(staging)?;
    let digest = copy_hashing(path, copy)?;
    let layer = layer_name(copy)?;
    let manifest = extract_layer(copy, &layer, staging)?;
    let cache = root.join(&digest);
    if let Some(g) = &given {
        let pair = registered_pair(&Some(g.clone()), &manifest);
        refuse_collision(&pair, &digest, state_dir)?;
    }
    let register = given.or_else(|| read_override(&cache));
    if register.is_some() {
        let (n, v) = registered_pair(&register, &manifest);
        fs::write(
            staging.join(OVERRIDE_FILE),
            json!({"name": n, "version": v}).to_string(),
        )?;
    }
    let now = Utc::now();
    fs::write(staging.join(IMPORTED_STAMP), iso(&now) + "\n")?;
    let aside = root.join(format!(".{digest}.{}.old", std::process::id()));
    let _ = fs::rename(&cache, &aside);
    if let Err(e) = fs::rename(staging, &cache) {
        let _ = fs::rename(&aside, &cache);
        return Err(e.into());
    }
    let _ = fs::remove_dir_all(&aside);
    fs::rename(copy, root.join(format!("archive-{digest}.tar")))?;
    record_from(&cache, &digest, &manifest, Some(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A containerDisk archive: outer tar with manifest.json + a layer tar.
    pub fn make_archive(dir: &Path, name: &str, version: &str, gz: bool, rootfs: &[u8]) -> PathBuf {
        fn add(b: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, data).unwrap();
        }
        let mut layer = tar::Builder::new(Vec::new());
        let manifest = json!({"schema": 2, "name": name, "version": version, "cmdline": "console=ttyS0 root=/dev/vda rw",
            "description": "test image", "kernel_version": "6.1", "kernel_format": "bzImage"});
        add(
            &mut layer,
            "disk/image.json",
            manifest.to_string().as_bytes(),
        );
        add(&mut layer, "boot/vmlinuz", b"kernel");
        add(&mut layer, "boot/initrd.img", b"initrd");
        add(&mut layer, "disk/rootfs.ext4", rootfs);
        let layer = layer.into_inner().unwrap();
        let mut outer = tar::Builder::new(Vec::new());
        add(&mut outer, "abc/layer.tar", &layer);
        add(
            &mut outer,
            "manifest.json",
            br#"[{"Layers":["abc/layer.tar"]}]"#,
        );
        let bytes = outer.into_inner().unwrap();
        let p = dir.join(format!(
            "{name}-{version}.tar{}",
            if gz { ".gz" } else { "" }
        ));
        if gz {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&bytes).unwrap();
            fs::write(&p, e.finish().unwrap()).unwrap();
        } else {
            fs::write(&p, bytes).unwrap();
        }
        p
    }

    #[test]
    fn import_resolve_default_rename_remove() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("state");
        let a = make_archive(d.path(), "dev", "1.2", true, b"rootfs-a");
        let r = import_archive(&a, &st, None, None).unwrap();
        assert_eq!(r.reference(), "dev:1.2");
        assert!(is_hash_shape(&r.hash));
        assert_eq!(fs::read(&r.rootfs).unwrap(), b"rootfs-a");
        assert!(st.join(format!("images/archive-{}.tar", r.hash)).is_file());
        // Idempotent in identity.
        let again = import_archive(&a, &st, None, None).unwrap();
        assert_eq!(again.hash, r.hash);
        assert_eq!(list_images(&st).len(), 1);
        // Sole entry is the default; the pointer wins once set.
        assert_eq!(default_image(&st).unwrap().hash, r.hash);
        // A second image, plain tar, newer version.
        let b = make_archive(d.path(), "dev", "1.10", false, b"rootfs-b");
        let r2 = import_archive(&b, &st, None, None).unwrap();
        assert!(default_image(&st).is_none());
        assert_eq!(
            resolve("dev", &st).unwrap().unwrap().hash,
            r2.hash,
            "numeric newest"
        );
        assert_eq!(resolve("dev:1.2", &st).unwrap().unwrap().hash, r.hash);
        assert_eq!(resolve(&r.hash, &st).unwrap().unwrap().hash, r.hash);
        assert!(resolve(&format!("dev@{}", r2.hash), &st).unwrap().is_some());
        assert!(
            resolve(&format!("other@{}", r2.hash), &st)
                .unwrap()
                .is_none()
        );
        assert!(resolve("dev@zz", &st).is_err());
        set_default(&r.hash, &st).unwrap();
        assert_eq!(default_image(&st).unwrap().hash, r.hash);
        // Rename: collision refused, free pair accepted, origin kept.
        let e = rename_image(&r.hash, &st, Some("dev"), Some("1.10")).unwrap_err();
        assert!(matches!(e, ImageError::Collision(_)), "{e}");
        assert!(rename_image(&r.hash, &st, Some("a:b"), None).is_err());
        let ren = rename_image(&r.hash, &st, Some("prod"), None)
            .unwrap()
            .unwrap();
        assert_eq!(ren.reference(), "prod:1.2");
        let back = resolve("prod:1.2", &st).unwrap().unwrap();
        assert_eq!(back.origin_ref(), "dev:1.2");
        // A re-import keeps the rename.
        import_archive(&a, &st, None, None).unwrap();
        assert_eq!(resolve("prod:1.2", &st).unwrap().unwrap().hash, r.hash);
        // Import-time override collides.
        let c = import_archive(&b, &st, Some("prod"), Some("1.2")).unwrap_err();
        assert!(matches!(c, ImageError::Collision(_)));
        remove(&r.hash, &st);
        assert!(resolve(&r.hash, &st).unwrap().is_none());
    }

    #[test]
    fn bad_archives_have_named_errors() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("s");
        let junk = d.path().join("junk.tar");
        fs::write(&junk, b"not a tar").unwrap();
        assert!(import_archive(&junk, &st, None, None).is_err());
        let e = import_archive(&d.path().join("none.tar"), &st, None, None).unwrap_err();
        assert!(e.to_string().contains("no such image archive"), "{e}");
        assert!(list_images(&st).is_empty());
        assert!(
            !fs::read_dir(images_dir(&st)).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
        );
    }

    #[test]
    fn version_ordering() {
        assert_eq!(version_numbers("13.6-beta"), vec![13, 6]);
        assert_eq!(version_numbers("26.05pre-git-54w4wrbv"), vec![26, 5]);
    }

    #[test]
    fn manifest_rules() {
        assert!(validate_manifest(br#"{"schema":1}"#).is_err());
        assert!(validate_manifest(br#"{"schema":2,"name":"a"}"#).is_err());
        let bad_prov = br#"{"schema":2,"name":"a","version":"1","cmdline":"x","capabilities":{"provisioner":"nope"}}"#;
        assert!(validate_manifest(bad_prov).is_err());
        let bad_arch = br#"{"schema":2,"name":"a","version":"1","cmdline":"x","arch":"vax"}"#;
        assert!(validate_manifest(bad_arch).is_err());
    }
}
