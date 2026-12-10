//! age encryption to ssh recipients (ssh-ed25519 and ssh-rsa) for msks secrets.
//!
//! The daemon only stores ciphertext; the client decrypts with the private
//! half of the workspace's ssh key. Files are standard age v1 files, so they
//! interoperate with the original msks and with `age -i <ssh key>`.

use std::io::{BufReader, Read, Write};

use age::secrecy::SecretString;
use age::ssh;
use sha2::{Digest, Sha256};

/// Key types we can encrypt to.
pub const AGE_CAPABLE_TYPES: [&str; 2] = ["ssh-ed25519", "ssh-rsa"];

/// Largest age header we accept when decrypting (the original: 2 MiB).
pub const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AgeError {
    #[error("{0}")]
    Msg(String),
    #[error("not for this key")]
    NotForThisKey,
}

fn err(s: impl Into<String>) -> AgeError {
    AgeError::Msg(s.into())
}

/// SHA-256 hex of the ssh public key line (the blob staleness token).
pub fn secret_key_hash(line: &str) -> String {
    hex::encode(Sha256::digest(line.as_bytes()))
}

/// Whether `line` names a key type we can encrypt to.
pub fn age_capable(line: &str) -> bool {
    let mut f = line.split_whitespace();
    matches!((f.next(), f.next()), (Some(t), Some(_)) if AGE_CAPABLE_TYPES.contains(&t))
}

/// Encrypt `value` to one ssh public key line; returns a whole age file.
pub fn encrypt(value: &[u8], public_line: &str) -> Result<Vec<u8>, AgeError> {
    if !age_capable(public_line) {
        return Err(err("age defines no recipient for this key type"));
    }
    // Only type and base64 body matter; drop the comment.
    let mut f = public_line.split_whitespace();
    let short = format!("{} {}", f.next().unwrap_or(""), f.next().unwrap_or(""));
    let rcpt: ssh::Recipient = short
        .parse()
        .map_err(|e| err(format!("bad ssh public key: {e:?}")))?;
    let enc = age::Encryptor::with_recipients(std::iter::once(&rcpt as &dyn age::Recipient))
        .map_err(|e| err(e.to_string()))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| err(e.to_string()))?;
    w.write_all(value).map_err(|e| err(e.to_string()))?;
    w.finish().map_err(|e| err(e.to_string()))?;
    Ok(out)
}

#[derive(Clone)]
struct Prompt(std::sync::Arc<dyn Fn() -> Option<String> + Send + Sync>);

impl age::Callbacks for Prompt {
    fn display_message(&self, _message: &str) {}
    fn confirm(&self, _m: &str, _y: &str, _n: Option<&str>) -> Option<bool> {
        Some(true)
    }
    fn request_public_string(&self, _d: &str) -> Option<String> {
        None
    }
    fn request_passphrase(&self, _d: &str) -> Option<SecretString> {
        (self.0)().map(SecretString::from)
    }
}

/// Whether the OpenSSH private key file asks for a passphrase.
pub fn key_is_encrypted(key: &[u8]) -> Result<bool, AgeError> {
    match ssh::Identity::from_buffer(BufReader::new(key), None)
        .map_err(|_| err("not a private key file"))?
    {
        ssh::Identity::Encrypted(_) => Ok(true),
        ssh::Identity::Unencrypted(_) => Ok(false),
        ssh::Identity::Unsupported(_) => Err(err("age defines no recipient for this key type")),
    }
}

/// Decrypt an age file with an ssh private key file. `prompt` supplies the
/// passphrase of an encrypted key (called when needed).
pub fn decrypt(
    blob: &[u8],
    key: &[u8],
    prompt: impl Fn() -> Option<String> + Send + Sync + 'static,
) -> Result<Vec<u8>, AgeError> {
    let ident = ssh::Identity::from_buffer(BufReader::new(key), None)
        .map_err(|_| err("not a private key file"))?;
    let ident = match ident {
        ssh::Identity::Unsupported(_) => {
            return Err(err("age defines no recipient for this key type"));
        }
        other => other.with_callbacks(Prompt(std::sync::Arc::new(prompt))),
    };
    // Header cap: the header ends at the first "\n--- " line.
    let hdr_end = blob
        .windows(5)
        .position(|w| w == b"\n--- ")
        .unwrap_or(blob.len());
    if hdr_end > MAX_HEADER_BYTES {
        return Err(err("age header too large"));
    }
    let dec = age::Decryptor::new_buffered(blob).map_err(|e| err(e.to_string()))?;
    let mut r = dec
        .decrypt(std::iter::once(&ident as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => AgeError::NotForThisKey,
            age::DecryptError::KeyDecryptionFailed => err("the private key's passphrase is wrong"),
            other => err(other.to_string()),
        })?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(|e| err(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capable_and_hash() {
        assert!(age_capable("ssh-ed25519 AAAA c"));
        assert!(age_capable("ssh-rsa AAAA"));
        assert!(!age_capable("ecdsa-sha2-nistp256 AAAA"));
        assert!(!age_capable("ssh-ed25519"));
        assert_eq!(secret_key_hash("x").len(), 64);
    }

    fn fixtures() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../reference/msks-python/src/msks/tests/agefixtures")
    }

    #[test]
    fn decrypts_original_fixture_and_roundtrips() {
        let d = fixtures();
        let Ok(blob) = std::fs::read(d.join("ed25519.age")) else {
            eprintln!("fixtures absent, skipping");
            return;
        };
        let key = std::fs::read(d.join("ed25519")).unwrap();
        let pt = std::fs::read(d.join("plain.txt")).unwrap();
        assert_eq!(decrypt(&blob, &key, || None).unwrap(), pt);
        let pubkey = std::fs::read_to_string(d.join("ed25519.pub")).unwrap();
        let ct = encrypt(b"s3cret", pubkey.trim()).unwrap();
        assert_eq!(decrypt(&ct, &key, || None).unwrap(), b"s3cret");
        assert!(!key_is_encrypted(&key).unwrap());
    }

    #[test]
    fn encrypted_key_needs_passphrase() {
        let d = fixtures();
        let Ok(blob) = std::fs::read(d.join("ed25519_enc.age")) else {
            return;
        };
        let key = std::fs::read(d.join("ed25519_enc")).unwrap();
        assert!(key_is_encrypted(&key).unwrap());
        let r = decrypt(&blob, &key, || Some("wrong".into()));
        assert!(r.is_err());
        let pt = std::fs::read(d.join("plain.txt")).unwrap();
        let ok = decrypt(&blob, &key, || Some("correct horse battery staple".into()));
        assert_eq!(ok.unwrap(), pt);
    }

    #[test]
    fn rsa_fixture_and_roundtrip() {
        let d = fixtures();
        let Ok(blob) = std::fs::read(d.join("rsa.age")) else {
            return;
        };
        let key = std::fs::read(d.join("rsa")).unwrap();
        let pt = std::fs::read(d.join("plain.txt")).unwrap();
        assert_eq!(decrypt(&blob, &key, || None).unwrap(), pt);
        let pubkey = std::fs::read_to_string(d.join("rsa.pub")).unwrap();
        let ct = encrypt(b"v", pubkey.trim()).unwrap();
        assert_eq!(decrypt(&ct, &key, || None).unwrap(), b"v");
        // an ed25519 key is not addressed by an rsa file
        let ed = std::fs::read(d.join("ed25519")).unwrap();
        assert!(matches!(
            decrypt(&ct, &ed, || None),
            Err(AgeError::NotForThisKey)
        ));
    }
}
