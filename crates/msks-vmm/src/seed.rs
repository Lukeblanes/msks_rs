//! The cloud-init NoCloud seed (original: `msks.identity` + `msks.persist`).
//!
//! The seed is an iso9660 volume labeled `cidata` holding `user-data` and
//! `meta-data`. `user-data` is the operator's payload, the identity's seeding
//! script (authorized_keys for root and the msks user, the login user, the
//! timezone), or both as a MIME multipart. The blocks that depend on later
//! subsystems (the interceptor CA, the LLM proxy environment and the
//! host-share mounts) ride the `extra` argument of [`seed_script`].

use msks_core::mounts;
use msks_core::settings::VmmSettings;
use msks_core::spec::VmSpec;
use msks_core::{MicrovmError, Result};
use std::path::{Path, PathBuf};

use crate::paths;

pub const SEED_LABEL: &str = "cidata";
const MIME_BOUNDARY: &str = "============msks-identity==";
const KEYS_PER_BOOT_DIR: &str = "/var/lib/cloud/scripts/per-boot";
const KEYS_PER_BOOT_INSTALLER: &str = "/var/lib/cloud/scripts/per-boot/40-msks-keys";

/// `meta-data`: the instance id is the workspace id (run-once semantics key
/// off it), the hostname is the creation name or the id.
pub fn seed_metadata(id: &str, name: Option<&str>, instance_suffix: Option<&str>) -> String {
    let instance = match instance_suffix {
        Some(s) => format!("{id}-{s}"),
        None => id.to_string(),
    };
    format!(
        "instance-id: {instance}\nlocal-hostname: {}\n",
        name.unwrap_or(id)
    )
}

/// Whether anything beyond the operator's payload rides the seed.
fn nothing_else_rides(spec: &VmSpec, extra: &str) -> bool {
    spec.ssh_pubkey.is_none() && spec.timezone.is_none() && extra.is_empty()
}

/// Whether this workspace gets a seed at all.
pub fn seed_wanted(spec: &VmSpec, extra: &str) -> bool {
    spec.user_data.is_some() || !nothing_else_rides(spec, extra)
}

/// The `user-data` document, or `None` when there is nothing to seed.
pub fn compose_user_data(spec: &VmSpec, extra: &str) -> Result<Option<String>> {
    if nothing_else_rides(spec, extra) {
        return Ok(spec.user_data.clone());
    }
    let script = seed_script(spec, extra)?;
    Ok(Some(match &spec.user_data {
        None => script,
        Some(op) => multipart_document(op, &script),
    }))
}

pub fn seed_script(spec: &VmSpec, extra: &str) -> Result<String> {
    let mut s = String::new();
    match &spec.ssh_pubkey {
        None => {
            s.push_str("#!/bin/sh\n# msks: the workspace's seed.\nset -eu\n");
            s.push_str(HOME_MOUNT_WAIT);
            s.push_str(HOME_SEED);
        }
        Some(key) => {
            check_single_quotable(key, "ssh public key")?;
            s.push_str(
                "#!/bin/sh\n# msks: the workspace identity — authorized_keys for root and the \
                 msks user, planted first boot.\nset -eu\n",
            );
            s.push_str(&format!("key='{key}'\n"));
            s.push_str(&identity_per_boot_block(key, spec.login_user.as_deref())?);
            s.push_str(HOME_MOUNT_WAIT);
            s.push_str(HOME_SEED);
            s.push_str(&fixed_account_plant("/root", "root"));
            s.push_str(&fixed_account_plant("/home/msks", "msks"));
            if let Some(u) = spec.login_user.as_deref()
                && !matches!(u, "root" | "msks")
            {
                s.push_str(&named_user_block(u)?);
            }
        }
    }
    s.push_str(extra);
    if let Some(tz) = &spec.timezone {
        s.push_str(&timezone_block(tz)?);
    }
    Ok(s)
}

fn check_single_quotable(v: &str, what: &str) -> Result<()> {
    if v.contains('\'') || v.contains('\n') {
        return Err(MicrovmError::failed(format!(
            "{what} cannot be embedded in the seed"
        )));
    }
    Ok(())
}

fn valid_zone(z: &str) -> bool {
    !z.is_empty()
        && z.split('/').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'-'))
        })
}

fn valid_login_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

pub fn timezone_block(tz: &str) -> Result<String> {
    if !valid_zone(tz) {
        return Err(MicrovmError::failed(format!(
            "not a timezone zone name: {tz:?}"
        )));
    }
    Ok(format!(
        "if command -v timedatectl >/dev/null 2>&1; then\n  timedatectl set-timezone '{tz}' \
         2>/dev/null || true\nfi\nln -nsf /usr/share/zoneinfo/{tz} /etc/localtime 2>/dev/null \
         || true\nprintf '%s\\n' '{tz}' > /etc/timezone 2>/dev/null || true\n"
    ))
}

const HOME_MOUNT_WAIT: &str = r#"# msks: everything this seed writes under /home must land on the persistent
# volume, not on the root filesystem's empty /home — wait for the mount first.
vol_present() {
for d in /dev/vd[b-z]; do
[ -e "$d" ] || continue
[ "$(cat "/sys/block/${d##*/}/ro" 2>/dev/null)" = 0 ] && return 0
done
return 1
}
read -r up _ < /proc/uptime
now=${up%%.*}
cap=$((now + 1200))
devcap=$((now + 60))
try=$now
while ! grep -qs ' /home ' /proc/mounts; do
read -r up _ < /proc/uptime
now=${up%%.*}
if [ "$now" -ge "$cap" ]; then
printf 'msks: the /home volume did not mount within 1200s; seeding under the root filesystem /home\n' >&2
break
fi
if [ "$now" -ge "$devcap" ]; then
if ! vol_present; then
printf 'msks: the guest carries no writable volume disk, so /home will not mount this boot; seeding under the root filesystem /home\n' >&2
break
fi
fi
if [ "$now" -ge "$try" ] && vol_present; then
command -v systemctl >/dev/null 2>&1 && systemctl start home.mount >/dev/null 2>&1 || :
try=$((now + 30))
fi
sleep 1
done
"#;

const HOME_SEED: &str = "install -d -m 0755 -o msks -g msks /home/msks\n\
if [ ! -e /home/msks/.profile ]; then\n\
cp -a /etc/skel/. /home/msks/ || true\n\
chown -R msks:msks /home/msks\n\
fi\n";

fn fixed_account_plant(home: &str, owner: &str) -> String {
    format!(
        "install -d -m 0700 -o {owner} -g {owner} {home}/.ssh\n\
         touch {home}/.ssh/authorized_keys\n\
         grep -qxF \"$key\" {home}/.ssh/authorized_keys || printf '%s\\n' \"$key\" >> {home}/.ssh/authorized_keys\n\
         chown {owner}:{owner} {home}/.ssh/authorized_keys\n\
         chmod 0600 {home}/.ssh/authorized_keys\n"
    )
}

fn per_boot_keys_script(key: &str, login_user: Option<&str>) -> String {
    let luser = match login_user {
        Some(u) if !matches!(u, "root" | "msks") => u,
        _ => "",
    };
    format!(
        "#!/bin/sh\n# msks: the identity's per-boot half — authorized_keys replanted every boot.\n\
         set -eu\nkey='{key}'\nluser='{luser}'\n{HOME_MOUNT_WAIT}{}{}\
         if [ -n \"$luser\" ] && [ \"$(id -u \"$luser\" 2>/dev/null || echo 0)\" -ge 1000 ]\nthen\n\
         \x20 install -d -m 0700 \"/home/$luser/.ssh\"\n\
         \x20 touch \"/home/$luser/.ssh/authorized_keys\"\n\
         \x20 grep -qxF \"$key\" \"/home/$luser/.ssh/authorized_keys\" || printf '%s\\n' \"$key\" >> \"/home/$luser/.ssh/authorized_keys\"\n\
         \x20 chown \"$luser:\" \"/home/$luser/.ssh\" \"/home/$luser/.ssh/authorized_keys\"\n\
         \x20 chmod 0600 \"/home/$luser/.ssh/authorized_keys\"\nfi\n",
        fixed_account_plant("/root", "root"),
        fixed_account_plant("/home/msks", "msks"),
    )
}

fn identity_per_boot_block(key: &str, login_user: Option<&str>) -> Result<String> {
    if let Some(u) = login_user
        && !matches!(u, "root" | "msks")
        && !valid_login_name(u)
    {
        return Err(MicrovmError::failed(format!("bad login user name {u:?}")));
    }
    Ok(format!(
        "install -d -m 0755 {KEYS_PER_BOOT_DIR}\ncat > '{KEYS_PER_BOOT_INSTALLER}' <<'MSEOF'\n{}MSEOF\n\
         chmod 0755 '{KEYS_PER_BOOT_INSTALLER}'\n",
        per_boot_keys_script(key, login_user)
    ))
}

fn named_user_block(user: &str) -> Result<String> {
    if !valid_login_name(user) {
        return Err(MicrovmError::failed(format!(
            "bad login user name {user:?}"
        )));
    }
    Ok(format!(
        "luser='{user}'\n\
seed_user=yes\n\
luid=$(grep \"^$luser:\" /etc/passwd | cut -d: -f3)\n\
wshell=$(grep \"^msks:\" /etc/passwd | cut -d: -f7)\n\
[ -n \"$wshell\" ] || wshell=/bin/bash\n\
if [ -z \"$luid\" ]; then\n\
if ! useradd -m -s \"$wshell\" -G wheel \"$luser\" 2>/dev/null; then\n\
if ! useradd -m -s \"$wshell\" \"$luser\"; then\n\
printf \"msks: login user %s could not be created; msks will not seed it\\n\" \"$luser\" >&2\n\
seed_user=no\n\
fi\n\
fi\n\
elif [ \"$luid\" -lt 1000 ] && [ \"$luid\" -ne 0 ]; then\n\
printf \"msks: login user %s names a system account, uid %s; msks will not seed it\\n\" \"$luser\" \"$luid\" >&2\n\
seed_user=no\n\
fi\n\
if [ \"$seed_user\" = yes ]; then\n\
if ! id -nG \"$luser\" 2>/dev/null | grep -qw wheel; then\n\
usermod -aG wheel \"$luser\" 2>/dev/null || printf \"msks: login user %s could not join the wheel group; it gets no passwordless sudo\\n\" \"$luser\" >&2\n\
fi\n\
install -d -m 0755 \"/home/$luser\"\n\
if [ ! -e \"/home/$luser/.profile\" ]; then\n\
cp -a /etc/skel/. \"/home/$luser/\" || true\n\
fi\n\
install -d -m 0700 \"/home/$luser/.ssh\"\n\
touch \"/home/$luser/.ssh/authorized_keys\"\n\
grep -qxF \"$key\" \"/home/$luser/.ssh/authorized_keys\" || printf '%s\\n' \"$key\" >> \"/home/$luser/.ssh/authorized_keys\"\n\
chown -R \"$luser:\" \"/home/$luser\"\n\
chmod 0600 \"/home/$luser/.ssh/authorized_keys\"\n\
fi\n"
    ))
}

fn operator_content_type(payload: &str) -> &'static str {
    match payload.split('\n').next().unwrap_or("").trim() {
        "#cloud-config" => "text/cloud-config",
        "#cloud-config-archive" => "text/cloud-config-archive",
        _ => "text/x-shellscript",
    }
}

fn multipart_document(operator: &str, script: &str) -> String {
    let boundary = if operator.contains(MIME_BOUNDARY) || script.contains(MIME_BOUNDARY) {
        use std::hash::{BuildHasher, Hasher};
        let mut n = 0u128;
        for _ in 0..2 {
            n = (n << 64)
                | u128::from(
                    std::collections::hash_map::RandomState::new()
                        .build_hasher()
                        .finish(),
                );
        }
        format!("==msks-{n:032x}")
    } else {
        MIME_BOUNDARY.to_string()
    };
    let body = if operator.ends_with('\n') {
        operator.to_string()
    } else {
        format!("{operator}\n")
    };
    format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\nMIME-Version: 1.0\n\n--{boundary}\n\
         Content-Type: text/x-shellscript; charset=\"utf-8\"\nMIME-Version: 1.0\n\n{script}\n--{boundary}\n\
         Content-Type: {}; charset=\"utf-8\"\nMIME-Version: 1.0\n\n{body}\n--{boundary}--\n",
        operator_content_type(operator)
    )
}

const MOUNTS_MARK: &str = "seed-mounts.sha";

fn mounts_mark(dir: &Path) -> PathBuf {
    dir.join(MOUNTS_MARK)
}

/// Blocks of the subsystems that ride the seed (mounts now; CA and LLM
/// environment come later). `with_prune` bakes the empty mounts block so
/// the last mount's units are removed on a renewal.
fn seed_extra(spec: &VmSpec, settings: &VmmSettings, with_prune: bool) -> String {
    let mut out = if spec.mounts.is_empty() && !with_prune {
        String::new()
    } else {
        mounts::mounts_seed_block(&spec.mounts)
    };
    out.push_str(&interceptor_ca_block(&settings.state_dir));
    out.push_str(&llm_block(settings.llm_port));
    out
}

/// `/etc/profile.d/msks-llm.sh`: where the workspace's LLM proxy listens (the
/// DHCP gateway, i.e. the tap address) and a placeholder key for clients that
/// refuse an empty one. Empty when no models are configured.
pub fn llm_block(port: Option<u16>) -> String {
    let Some(port) = port else {
        return String::new();
    };
    format!(
        r#"# msks: the LLM proxy environment.
mkdir -p /etc/profile.d
cat > /etc/profile.d/msks-llm.sh <<'MSKS_LLM_EOF'
_msks_gw=$(ip route show default 2>/dev/null | awk '{{print $3; exit}}')
export MSKSWS_BASE_URL="http://${{_msks_gw:-host.msks}}:{port}/v1"
export MSKSWS_API_KEY=msks-local-proxy
unset _msks_gw
MSKS_LLM_EOF
"#
    )
}

/// The interceptor CA the guest must trust so the proxy can swap secrets in
/// TLS: planted at `/etc/msks/interceptor-ca.crt`, folded into a bundle with
/// the system roots, exported for the common clients, and added to the
/// system store where the distro has a tool for it. Empty while the daemon
/// has not minted a CA.
pub fn interceptor_ca_block(state_dir: &Path) -> String {
    let Ok(pem) = std::fs::read_to_string(state_dir.join("interceptor-ca.crt")) else {
        return String::new();
    };
    if pem.contains("MSKS_CA_EOF") {
        return String::new();
    }
    format!(
        r#"# msks: trust the interceptor CA.
mkdir -p /etc/msks
cat > /etc/msks/interceptor-ca.crt <<'MSKS_CA_EOF'
{pem}MSKS_CA_EOF
: > /etc/msks/interceptor-ca.folded
for b in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
  if [ -f "$b" ]; then cat "$b" >> /etc/msks/interceptor-ca.folded; break; fi
done
cat /etc/msks/interceptor-ca.crt >> /etc/msks/interceptor-ca.folded
mkdir -p /etc/profile.d
cat > /etc/profile.d/msks-interceptor-ca.sh <<'MSKS_CA_EOF'
export SSL_CERT_FILE=/etc/msks/interceptor-ca.folded
export CURL_CA_BUNDLE=/etc/msks/interceptor-ca.folded
export REQUESTS_CA_BUNDLE=/etc/msks/interceptor-ca.folded
export GIT_SSL_CAINFO=/etc/msks/interceptor-ca.folded
export NODE_EXTRA_CA_CERTS=/etc/msks/interceptor-ca.crt
MSKS_CA_EOF
if command -v update-ca-certificates >/dev/null 2>&1; then
  mkdir -p /usr/local/share/ca-certificates
  cp /etc/msks/interceptor-ca.crt /usr/local/share/ca-certificates/msks-interceptor-ca.crt
  update-ca-certificates >/dev/null 2>&1 || true
elif command -v update-ca-trust >/dev/null 2>&1; then
  cp /etc/msks/interceptor-ca.crt /etc/pki/ca-trust/source/anchors/msks-interceptor-ca.crt
  update-ca-trust >/dev/null 2>&1 || true
fi
"#
    )
}

/// Whether the baked mount set differs from the spec's: a present marker
/// speaks plainly; an absent one is stale only when there are mounts.
fn mounts_stale(dir: &Path, fingerprint: &str) -> bool {
    match std::fs::read_to_string(mounts_mark(dir)) {
        Ok(m) => m != fingerprint,
        Err(_) => !fingerprint.is_empty(),
    }
}

/// Whether the next [`ensure_seed`] bakes or renews the seed. The caller
/// bumps the row's seed epoch before it does.
pub fn seed_bake_pending(spec: &VmSpec, settings: &VmmSettings) -> bool {
    let seed = paths::seed_path(&settings.state_dir, &spec.workspace_id);
    if seed.is_file() {
        let dir = seed.parent().unwrap_or(Path::new("."));
        return mounts_stale(dir, &mounts::mounts_fingerprint(&spec.mounts));
    }
    seed_wanted(spec, &seed_extra(spec, settings, false))
}

/// The instance-id suffix a renewal pins: keyed to the mount set and the
/// seed epoch so cloud-init re-runs the (idempotent) seed script.
pub fn renewal_suffix(mounts_fp: &str, seed_epoch: u64) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"");
    h.update([0u8]);
    h.update(mounts_fp.as_bytes());
    h.update([0u8]);
    h.update(seed_epoch.to_string().as_bytes());
    hex::encode(h.finalize())[..12].to_string()
}

/// Build the seed disk if it wants one and none exists, or renew an
/// existing one whose baked mount set drifted. Returns whether a seed
/// was written.
pub async fn ensure_seed(spec: &VmSpec, settings: &VmmSettings) -> Result<bool> {
    let target = paths::seed_path(&settings.state_dir, &spec.workspace_id);
    let fp = mounts::mounts_fingerprint(&spec.mounts);
    if target.is_file() {
        let dir = target.parent().unwrap_or(Path::new("."));
        if !mounts_stale(dir, &fp) {
            return Ok(false);
        }
        let suffix = renewal_suffix(&fp, spec.seed_epoch);
        let extra = seed_extra(spec, settings, true);
        create_seed(spec, settings, &extra, &target, Some(&suffix)).await?;
        std::fs::write(mounts_mark(dir), &fp).map_err(io)?;
        return Ok(true);
    }
    let extra = seed_extra(spec, settings, false);
    if !seed_wanted(spec, &extra) {
        return Ok(false);
    }
    create_seed(spec, settings, &extra, &target, None).await?;
    if let Some(dir) = target.parent() {
        std::fs::write(mounts_mark(dir), &fp).map_err(io)?;
    }
    Ok(true)
}

pub async fn create_seed(
    spec: &VmSpec,
    settings: &VmmSettings,
    extra: &str,
    target: &Path,
    instance_suffix: Option<&str>,
) -> Result<()> {
    let user_data = compose_user_data(spec, extra)?
        .ok_or_else(|| MicrovmError::failed("seed requested with nothing to carry"))?;
    let dir = target
        .parent()
        .ok_or_else(|| MicrovmError::failed("seed path has no parent"))?;
    std::fs::create_dir_all(dir).map_err(io)?;
    let stage = dir.join(format!(".seed-stage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir(&stage).map_err(io)?;
    let r = build(spec, settings, &user_data, &stage, target, instance_suffix).await;
    let _ = std::fs::remove_dir_all(&stage);
    r
}

fn io(e: std::io::Error) -> MicrovmError {
    MicrovmError::failed(e.to_string())
}

async fn build(
    spec: &VmSpec,
    settings: &VmmSettings,
    user_data: &str,
    stage: &Path,
    target: &Path,
    instance_suffix: Option<&str>,
) -> Result<()> {
    std::fs::write(stage.join("user-data"), user_data).map_err(io)?;
    std::fs::write(
        stage.join("meta-data"),
        seed_metadata(&spec.workspace_id, spec.name.as_deref(), instance_suffix),
    )
    .map_err(io)?;
    let out = tokio::process::Command::new(&settings.mkisofs)
        .args([
            "-quiet",
            "-output",
            "seed.img",
            "-volid",
            SEED_LABEL,
            "-joliet",
            "-rock",
            "user-data",
            "meta-data",
        ])
        .current_dir(stage)
        .output()
        .await
        .map_err(|e| MicrovmError::failed(format!("mkisofs on the cidata seed: {e}")))?;
    if !out.status.success() {
        return Err(MicrovmError::failed(format!(
            "mkisofs on the cidata seed failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    use std::os::unix::fs::PermissionsExt;
    let img = stage.join("seed.img");
    std::fs::set_permissions(&img, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
    std::fs::rename(&img, target).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn spec() -> VmSpec {
        VmSpec::new("abc1234567", PathBuf::from("/k"), PathBuf::from("/r"))
    }

    #[test]
    fn payload_alone_travels_verbatim() {
        let mut s = spec();
        s.user_data = Some("#cloud-config\nx: 1".into());
        assert_eq!(
            compose_user_data(&s, "").unwrap().unwrap(),
            "#cloud-config\nx: 1"
        );
        assert!(seed_wanted(&s, ""));
    }

    #[test]
    fn nothing_means_no_seed() {
        assert!(!seed_wanted(&spec(), ""));
        assert!(compose_user_data(&spec(), "").unwrap().is_none());
    }

    #[test]
    fn key_and_payload_make_a_multipart() {
        let mut s = spec();
        s.user_data = Some("#cloud-config\nx: 1".into());
        s.ssh_pubkey = Some("ssh-ed25519 AAAA msks-client:w".into());
        s.login_user = Some("alice".into());
        let d = compose_user_data(&s, "").unwrap().unwrap();
        assert!(d.starts_with("Content-Type: multipart/mixed;"));
        assert!(d.contains("text/cloud-config"));
        assert!(d.contains("key='ssh-ed25519 AAAA msks-client:w'"));
        assert!(d.contains("luser='alice'"));
        assert!(d.contains(KEYS_PER_BOOT_INSTALLER));
    }

    #[test]
    fn timezone_alone_is_a_keyless_script() {
        let mut s = spec();
        s.timezone = Some("Europe/Madrid".into());
        let d = compose_user_data(&s, "").unwrap().unwrap();
        assert!(d.starts_with("#!/bin/sh"));
        assert!(d.contains("/usr/share/zoneinfo/Europe/Madrid"));
        assert!(!d.contains("authorized_keys"));
    }

    #[test]
    fn hostile_inputs_are_refused() {
        let mut s = spec();
        s.timezone = Some("x'; rm -rf /".into());
        assert!(compose_user_data(&s, "").is_err());
        let mut s = spec();
        s.ssh_pubkey = Some("k".into());
        s.login_user = Some("a;b".into());
        assert!(compose_user_data(&s, "").is_err());
    }

    #[test]
    fn metadata_names_instance_and_host() {
        assert_eq!(
            seed_metadata("id1", Some("web"), None),
            "instance-id: id1\nlocal-hostname: web\n"
        );
        assert_eq!(
            seed_metadata("id1", None, Some("r2")),
            "instance-id: id1-r2\nlocal-hostname: id1\n"
        );
    }

    #[tokio::test]
    async fn mount_set_bakes_renews_and_prunes() {
        if std::process::Command::new("mkisofs")
            .arg("-version")
            .output()
            .is_err()
        {
            eprintln!("mkisofs missing; skipped");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let settings = VmmSettings {
            state_dir: d.path().to_path_buf(),
            ..Default::default()
        };
        let mut s = spec();
        let m = mounts::MountSpec {
            host: "/srv/a".into(),
            guest: "/mnt/a".into(),
            mode: "rw".into(),
        };
        // nothing rides: no seed, nothing pending
        assert!(!seed_bake_pending(&s, &settings));
        assert!(!ensure_seed(&s, &settings).await.unwrap());
        s.mounts = vec![m.clone()];
        assert!(seed_bake_pending(&s, &settings));
        assert!(ensure_seed(&s, &settings).await.unwrap());
        let dir = paths::vm_dir(&settings.state_dir, &s.workspace_id);
        let fp = mounts::mounts_fingerprint(&s.mounts);
        assert_eq!(std::fs::read_to_string(dir.join(MOUNTS_MARK)).unwrap(), fp);
        // unchanged set: no rebuild
        assert!(!seed_bake_pending(&s, &settings));
        assert!(!ensure_seed(&s, &settings).await.unwrap());
        // another set renews
        s.mounts = vec![mounts::MountSpec {
            guest: "/mnt/b".into(),
            ..m
        }];
        assert!(seed_bake_pending(&s, &settings));
        assert!(ensure_seed(&s, &settings).await.unwrap());
        // the last mount going away bakes the prune-only block
        s.mounts.clear();
        assert!(seed_bake_pending(&s, &settings));
        assert!(ensure_seed(&s, &settings).await.unwrap());
        assert_eq!(std::fs::read_to_string(dir.join(MOUNTS_MARK)).unwrap(), "");
        assert!(!ensure_seed(&s, &settings).await.unwrap());
    }

    #[test]
    fn renewal_suffix_moves_with_epoch_and_set() {
        let a = renewal_suffix("fp", 1);
        assert_eq!(a.len(), 12);
        assert_ne!(a, renewal_suffix("fp", 2));
        assert_ne!(a, renewal_suffix("fq", 1));
    }

    #[test]
    fn interceptor_ca_block_needs_the_ca_and_plants_it() {
        let d = std::env::temp_dir().join(format!("msks-ca-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(interceptor_ca_block(&d), "");
        std::fs::write(
            d.join("interceptor-ca.crt"),
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let b = interceptor_ca_block(&d);
        assert!(
            b.contains("AAAA") && b.contains("SSL_CERT_FILE") && b.contains("NODE_EXTRA_CA_CERTS")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn llm_block_only_with_models() {
        assert_eq!(llm_block(None), "");
        let b = llm_block(Some(8770));
        assert!(b.contains(":8770/v1") && b.contains("MSKSWS_API_KEY"));
    }
}
