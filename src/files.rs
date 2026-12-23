//! Private, durable writes. Everything keyjar writes is key material or
//! ciphertext: files are 0600 from the first byte, directories 0700, and a
//! write is on disk before the caller relies on it.

use std::fs::{DirBuilder, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

/// Replace `path` atomically: readers see the old bytes or the new ones,
/// never half. Without `overwrite`, an existing file is an `AlreadyExists`
/// error and stays as it was.
pub(crate) fn write_private(path: &Path, bytes: &[u8], overwrite: bool) -> io::Result<()> {
    let dir = parent(path).ok_or_else(|| io::Error::other("path has no parent"))?;
    let mut file = tempfile::Builder::new()
        .prefix(&temp_prefix(path))
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)?;
    file.write_all(bytes)?;
    // The contents must be on disk before a name points at them.
    file.as_file().sync_all()?;
    let persisted = if overwrite {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    };
    persisted.map_err(|err| err.error)?;
    sync_dir(dir)
}

/// Make the last write into `path`'s directory durable. For a reader that
/// relies on a file another process may not have synced yet.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    sync_dir(parent(path).ok_or_else(|| io::Error::other("path has no parent"))?)
}

/// Remove temp files that a write cut short left beside `path` or its
/// siblings (`path.old`). For an identity they hold a secret key, which must
/// not outlive the key file the user deletes. Only call this while no other
/// write to those files can be in flight.
pub(crate) fn remove_stale_temps(path: &Path) -> io::Result<()> {
    let (Some(dir), Some(name)) = (parent(path), path.file_name()) else {
        return Ok(());
    };
    let prefix = format!(".{:.100}", name.to_string_lossy());
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if file_name.starts_with(&prefix) && file_name.contains(".tmp-") {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Named after the target so a leftover is traceable to it, and so
/// `remove_stale_temps` can find it. Cut short, so any name that fits the
/// filesystem still fits with the suffix.
fn temp_prefix(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    format!(".{name:.100}.tmp-")
}

/// Create `dir` and any missing ancestors as 0700. Each new directory is
/// synced into its parent: a first-run identity directory must be durable
/// before entries that need its key. Losing a race to create one is fine.
pub(crate) fn create_private_dirs(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = parent(dir);
    if let Some(parent) = parent {
        create_private_dirs(parent)?;
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => parent.map_or(Ok(()), sync_dir),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

/// A bare relative name lives in the current directory.
fn parent(path: &Path) -> Option<&Path> {
    path.parent().map(|dir| {
        if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        }
    })
}

/// A rename or a new name is durable only once its directory is synced.
fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        // Some filesystems cannot sync a directory. PostgreSQL ignores this
        // too; failing every write there would be worse.
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn a_write_is_private_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_private(&path, b"one", false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn without_overwrite_an_existing_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_private(&path, b"one", false).unwrap();
        let err = write_private(&path, b"two", false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
    }

    #[test]
    fn overwrite_replaces_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_private(&path, b"one", false).unwrap();
        write_private(&path, b"two", true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_longest_file_name_can_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x".repeat(255));
        write_private(&path, b"one", false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
    }

    #[test]
    fn stale_temps_are_removed_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity");
        write_private(&path, b"key", false).unwrap();
        for name in [
            ".identity.tmp-a",
            ".identity.old.tmp-b",
            ".other.tmp-c",
            "identity.lock",
        ] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        remove_stale_temps(&path).unwrap();
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [".other.tmp-c", "identity", "identity.lock"]);
    }

    #[test]
    fn created_directories_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a/b/c");
        create_private_dirs(&deep).unwrap();
        create_private_dirs(&deep).unwrap();
        for path in [dir.path().join("a"), dir.path().join("a/b"), deep] {
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o700);
        }
    }
}
