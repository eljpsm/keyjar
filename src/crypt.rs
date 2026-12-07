//! age identity handling and encrypt/decrypt. The identity file uses the
//! standard age format so `age` and `rage` can read the store directly. A
//! post-quantum identity needs an age or rage release that supports it.
//!
//! This is the only module that names age key types. Moving to a new kind is
//! a new `Identity` variant plus `CURRENT` and `generate()`; `keyjar rekey`
//! then migrates stores to it.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::str::FromStr;

use age::secrecy::{ExposeSecret, SecretString};
use age::{pq, x25519};
use anyhow::{Context, anyhow, bail};

/// The kind keyjar creates. rekey moves stores to it.
pub(crate) const CURRENT: &str = "pq";

/// Every kind keyjar can read. Kinds other than `CURRENT` stay readable so
/// existing stores keep working until `keyjar rekey` moves them.
pub(crate) enum Identity {
    X25519(x25519::Identity),
    Pq(pq::Identity),
}

impl Identity {
    /// Must produce the `CURRENT` kind.
    pub(crate) fn generate() -> Self {
        Identity::Pq(pq::Identity::generate())
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Identity::X25519(_) => "x25519",
            Identity::Pq(_) => "pq",
        }
    }

    pub(crate) fn is_current(&self) -> bool {
        self.kind() == CURRENT
    }

    /// The public recipient string, as stored in a store's marker.
    pub(crate) fn recipient(&self) -> String {
        match self {
            Identity::X25519(identity) => identity.to_public().to_string(),
            Identity::Pq(identity) => identity.to_public().to_string(),
        }
    }

    fn secret(&self) -> SecretString {
        match self {
            Identity::X25519(identity) => identity.to_string(),
            Identity::Pq(identity) => identity.to_string(),
        }
    }
}

pub(crate) enum IdentitySource {
    Created,
    Existed,
}

/// Load the identity, generating one on first use. The caller reports
/// creation to the user; this module never prints.
pub(crate) fn load_or_create_identity(path: &Path) -> anyhow::Result<(Identity, IdentitySource)> {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let identity = parse_identity(&contents)
                .with_context(|| format!("reading identity {}", path.display()))?;
            Ok((identity, IdentitySource::Existed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            generate_identity(path).with_context(|| format!("creating identity {}", path.display()))
        }
        Err(err) => Err(err).with_context(|| format!("reading identity {}", path.display())),
    }
}

/// For reads. A missing identity cannot decrypt anything, so generating one
/// here would only bury the real problem under a key-mismatch error.
pub(crate) fn load_identity(path: &Path) -> anyhow::Result<Identity> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("no identity at {}", path.display()))?;
    parse_identity(&contents).with_context(|| format!("reading identity {}", path.display()))
}

fn generate_identity(path: &Path) -> anyhow::Result<(Identity, IdentitySource)> {
    let identity = Identity::generate();
    match write_identity_file(path, &identity) {
        Ok(()) => Ok((identity, IdentitySource::Created)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok((load_identity(path)?, IdentitySource::Existed))
        }
        Err(err) => Err(err.into()),
    }
}

/// Write an identity file atomically, 0600 from the first byte: the key must
/// never be readable by others, not even between write and chmod. Refuses an
/// existing file; the caller decides what one means.
pub(crate) fn write_identity_file(path: &Path, identity: &Identity) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::other("identity path has no parent"));
    };
    create_private_dirs(parent)?;
    let mut file = tempfile::Builder::new()
        .prefix(".keyjar-")
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    writeln!(file, "# created by keyjar")?;
    writeln!(file, "# public key: {}", identity.recipient())?;
    writeln!(file, "{}", identity.secret().expose_secret())?;
    file.flush()?;
    file.persist_noclobber(path)
        .map(|_| ())
        .map_err(|err| err.error)
}

/// Directories that hold key material are 0700. create_dir_all applies the
/// mode only to directories it creates; existing ones are left alone.
pub(crate) fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir)
}

/// Lines, `#` comments, first AGE-SECRET-KEY line wins. Hand-parsed to stay
/// compatible with rage-keygen output without pulling in age's identity-file
/// machinery. The prefix picks the kind, so a damaged key reports an error
/// for its own kind rather than another's.
fn parse_identity(contents: &str) -> anyhow::Result<Identity> {
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        return if line.starts_with("AGE-SECRET-KEY-PQ-") {
            pq::Identity::from_str(line)
                .map(Identity::Pq)
                .map_err(|e| anyhow!(e))
        } else if line.starts_with("AGE-SECRET-KEY-1") {
            x25519::Identity::from_str(line)
                .map(Identity::X25519)
                .map_err(|e| anyhow!(e))
        } else {
            bail!("unsupported identity type")
        };
    }
    bail!("no identity line found");
}

pub(crate) fn encrypt(identity: &Identity, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    match identity {
        Identity::X25519(identity) => age::encrypt(&identity.to_public(), plaintext),
        Identity::Pq(identity) => age::encrypt(&identity.to_public(), plaintext),
    }
    .context("encrypting")
}

pub(crate) fn decrypt(identity: &Identity, ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    match identity {
        Identity::X25519(identity) => age::decrypt(identity, ciphertext),
        Identity::Pq(identity) => age::decrypt(identity, ciphertext),
    }
    .context("decrypting")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn a_generated_identity_loads_back_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyjar/identity");
        let (created, source) = load_or_create_identity(&path).unwrap();
        assert!(matches!(source, IdentitySource::Created));
        let (loaded, source) = load_or_create_identity(&path).unwrap();
        assert!(matches!(source, IdentitySource::Existed));

        let ciphertext = encrypt(&created, b"secret").unwrap();
        assert_eq!(decrypt(&loaded, &ciphertext).unwrap(), b"secret");
    }

    // Key material readable by group or others defeats the whole design.
    #[test]
    fn the_identity_file_and_directory_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyjar/identity");
        load_or_create_identity(&path).unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            path.parent().unwrap().metadata().unwrap().mode() & 0o777,
            0o700
        );
    }

    // rage-keygen writes comments and a trailing newline; keyjar must accept
    // its files unchanged.
    #[test]
    fn parsing_skips_comments_and_blank_lines() {
        let identity = Identity::generate();
        let contents = format!(
            "# comment\n\n# public key: {}\n{}\n",
            identity.recipient(),
            identity.secret().expose_secret()
        );
        let parsed = parse_identity(&contents).unwrap();
        assert!(parsed.is_current());
        let ciphertext = encrypt(&parsed, b"x").unwrap();
        assert_eq!(decrypt(&identity, &ciphertext).unwrap(), b"x");
    }

    // age's own x25519 test key. Fixed rather than generated because
    // generating x25519 keys is deprecated.
    const X25519_KEY: &str =
        "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";
    const X25519_RECIPIENT: &str = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";

    // Identities from keyjar 0.1 must keep working until rekeyed.
    #[test]
    fn an_x25519_identity_parses_and_round_trips() {
        let identity = parse_identity(&format!("{X25519_KEY}\n")).unwrap();
        assert_eq!(identity.kind(), "x25519");
        assert!(!identity.is_current());
        assert_eq!(identity.recipient(), X25519_RECIPIENT);
        let ciphertext = encrypt(&identity, b"x").unwrap();
        assert_eq!(decrypt(&identity, &ciphertext).unwrap(), b"x");
    }

    #[test]
    fn a_generated_identity_is_the_current_kind() {
        let identity = Identity::generate();
        assert_eq!(identity.kind(), CURRENT);
        assert!(identity.recipient().starts_with("age1pq1"));
    }

    #[test]
    fn garbage_identity_contents_are_an_error() {
        assert!(parse_identity("").is_err());
        assert!(parse_identity("# only comments\n").is_err());
        assert!(parse_identity("AGE-SECRET-KEY-NOT-A-KEY").is_err());
        assert!(parse_identity("AGE-SECRET-KEY-1NOTAKEY").is_err());
        assert!(parse_identity("AGE-SECRET-KEY-PQ-1NOTAKEY").is_err());
    }

    #[test]
    fn an_unknown_key_kind_is_an_error() {
        let Err(err) = parse_identity("AGE-PLUGIN-YUBIKEY-1XYZ\n") else {
            panic!("a plugin identity parsed");
        };
        assert!(err.to_string().contains("unsupported"), "{err:#}");
    }

    #[test]
    fn decrypting_with_the_wrong_identity_fails() {
        let a = Identity::generate();
        let b = Identity::generate();
        let ciphertext = encrypt(&a, b"secret").unwrap();
        assert!(decrypt(&b, &ciphertext).is_err());
    }

    // Whoever loses the race must return the winner's key, not its own. A
    // second identity here would silently orphan the first writer's entries.
    #[test]
    fn concurrent_creation_returns_one_identity() {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().join("keyjar/identity"));
        let barrier = Arc::new(Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let path = Arc::clone(&path);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    load_or_create_identity(&path).unwrap()
                })
            })
            .collect();
        let identities: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();

        let public = identities[0].0.recipient();
        assert!(
            identities
                .iter()
                .all(|(identity, _)| identity.recipient() == public)
        );
        assert_eq!(
            identities
                .iter()
                .filter(|(_, source)| matches!(source, IdentitySource::Created))
                .count(),
            1
        );
    }
}
