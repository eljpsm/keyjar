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
        .prefix(".keyjar-")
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
