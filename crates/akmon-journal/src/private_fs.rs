//! Owner-only file modes for on-disk journals, and the one helper that creates or opens them.
//!
//! A journal stores prompts, tool output and file contents verbatim, so on Unix its directory is
//! created with mode `0700` and its database with mode `0600` regardless of the process umask.
//! Every command that writes a journal should go through [`open_or_create_journal_store`]. On
//! platforms without Unix modes the files inherit the access control of their parent directory.

use std::path::Path;

use crate::error::Result;
use crate::hash::HashAlgorithm;
use crate::object_store::RedbObjectStore;
use crate::open::journal_db_path;

/// Who chose the journal directory, which decides whether its mode may be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalDirOwner {
    /// The per-user default directory, used only by Akmon: an existing loose mode is tightened.
    Akmon,
    /// A directory the user named (for example `--journal`): an existing directory keeps its mode
    /// and a warning is logged when other accounts can read it. A new one is created private.
    User,
}

/// Creates `dir` (and missing parents) with mode `0700`, and applies the [`JournalDirOwner`] rule
/// when it already exists.
///
/// Returns whether other local accounts are shut out of the directory afterwards. Always `true` on
/// platforms without Unix modes.
pub fn prepare_journal_dir(dir: &Path, owner: JournalDirOwner) -> std::io::Result<bool> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    if owner == JournalDirOwner::Akmon {
        restrict_to_owner(dir)?;
    }
    is_owner_only(dir)
}

/// Opens the journal database inside `dir`, creating the directory and database when missing.
///
/// A new database uses `algorithm`; an existing one keeps its own. The database file ends up with
/// mode `0600` in every case, including a journal an older release left readable by other accounts.
pub fn open_or_create_journal_store(
    dir: &Path,
    algorithm: HashAlgorithm,
    owner: JournalDirOwner,
) -> Result<RedbObjectStore> {
    if !prepare_journal_dir(dir, owner)? {
        tracing::warn!(
            target: "akmon::journal",
            dir = %dir.display(),
            "journal directory is accessible to other local accounts; its mode was left unchanged"
        );
    }
    let db_path = journal_db_path(dir);
    // An empty file is a database whose creation was interrupted, so it is created again.
    let initialized = std::fs::metadata(&db_path).is_ok_and(|m| m.is_file() && m.len() > 0);
    if initialized {
        restrict_to_owner(&db_path)?;
        RedbObjectStore::open(&db_path)
    } else {
        RedbObjectStore::create(&db_path, algorithm)
    }
}

/// Makes sure `path` exists as an owner-only file before a database library opens it.
pub(crate) fn precreate_private_file(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?;
    restrict_to_owner(path)
}

#[cfg(unix)]
fn restrict_to_owner(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 == 0 {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700))
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn is_owner_only(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn is_owner_only(_path: &Path) -> std::io::Result<bool> {
    Ok(true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn new_journal_is_owner_only_for_both_owners() {
        for owner in [JournalDirOwner::Akmon, JournalDirOwner::User] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("akmon").join("journal");
            drop(open_or_create_journal_store(&dir, HashAlgorithm::Sha256, owner).unwrap());
            assert_eq!(mode(&dir), 0o700, "{owner:?}");
            assert_eq!(mode(&journal_db_path(&dir)), 0o600, "{owner:?}");
        }
    }

    #[test]
    fn plain_store_create_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.redb");
        drop(RedbObjectStore::create(&path, HashAlgorithm::Sha256).unwrap());
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn existing_loose_journal_is_tightened_but_a_user_directory_keeps_its_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("journal");
        let db = journal_db_path(&dir);
        drop(
            open_or_create_journal_store(&dir, HashAlgorithm::Sha256, JournalDirOwner::User)
                .unwrap(),
        );
        chmod(&dir, 0o755);
        chmod(&db, 0o644);

        assert!(!prepare_journal_dir(&dir, JournalDirOwner::User).unwrap());
        drop(
            open_or_create_journal_store(&dir, HashAlgorithm::Sha256, JournalDirOwner::User)
                .unwrap(),
        );
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&db), 0o600);

        chmod(&db, 0o644);
        drop(
            open_or_create_journal_store(&dir, HashAlgorithm::Sha256, JournalDirOwner::Akmon)
                .unwrap(),
        );
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&db), 0o600);
    }

    #[test]
    fn interrupted_creation_is_repaired() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(journal_db_path(tmp.path()), b"").unwrap();
        assert!(
            open_or_create_journal_store(tmp.path(), HashAlgorithm::Sha256, JournalDirOwner::User)
                .is_ok()
        );
    }
}
