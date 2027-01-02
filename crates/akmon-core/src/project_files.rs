//! Files below the project root that Akmon reads and writes on its own, without a tool call.
//!
//! No prompt and no policy rule covers these files, and a cloned project can contain symbolic
//! links at their names. So Akmon never leaves the project through a link, never writes through a
//! link at the file name itself, and reads only other instruction files through a link.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

/// Instruction files without a Markdown extension.
const INSTRUCTION_FILES: [&str; 3] = [".cursorrules", ".windsurfrules", ".clinerules"];
/// Extensions of instruction files, in lower case.
const INSTRUCTION_EXTENSIONS: [&str; 4] = ["md", "mdc", "mdx", "markdown"];
/// Largest file that [`read_project_bytes`] reads.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Kind of the errors that mean "Akmon refuses this path", as opposed to a failure of the system.
pub const REFUSED: ErrorKind = ErrorKind::InvalidInput;

fn shown(path: &Path) -> String {
    crate::escape_inline(&path.to_string_lossy()).into_owned()
}

fn refused(path: &Path, why: &str) -> io::Error {
    io::Error::new(REFUSED, format!("{} {why}", shown(path)))
}

/// Path of `rel` below `root`, which is canonical; `rel` has only normal components.
fn below(root: &Path, rel: &Path) -> io::Result<PathBuf> {
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(refused(rel, "is not a path inside the project"));
    }
    Ok(root.join(rel))
}

/// Reads the file `rel` of the project at `root`.
///
/// # Errors
///
/// [`ErrorKind::NotFound`] when there is no such file, and [`REFUSED`] when it is not a regular
/// file, is larger than 4 MiB, or lies behind a symbolic link that leads out of the project, into
/// `.git`, or to a file of another kind. Instruction files (Markdown, `.cursorrules` and the like)
/// may be linked freely inside the project, and a manifest such as `package.json` or the readme
/// only to a file of the same name.
pub fn read_project_bytes(root: &Path, rel: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let rel = rel.as_ref();
    let root = fs::canonicalize(root)?;
    let path = below(&root, rel)?;
    let real = fs::canonicalize(&path)?;
    // On a case-insensitive disk, the canonical path can differ in letter case without any link.
    let linked = !real.as_os_str().eq_ignore_ascii_case(&path);
    let manifest = is_manifest(rel);
    let allowed = || is_instruction_file(&real) && !manifest || may_be_linked_by_name(rel, &real);
    if linked && !(real.starts_with(&root) && !in_git(&root, &real) && allowed()) {
        let advice = if manifest {
            "Replace the link with a copy"
        } else {
            "Replace the link with a copy, or link to a .md file of the project"
        };
        return Err(refused(
            rel,
            &format!(
                "is behind a link to {}, which Akmon does not follow. {advice}",
                shown(real.strip_prefix(&root).unwrap_or(&real))
            ),
        ));
    }
    let meta = fs::metadata(&real)?;
    if !meta.is_file() {
        return Err(refused(rel, "is not a regular file"));
    }
    let too_large = || refused(rel, "is larger than 4 MiB");
    if meta.len() > MAX_FILE_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    fs::File::open(real)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(too_large());
    }
    Ok(bytes)
}

/// [`read_project_bytes`] for a UTF-8 text file.
///
/// # Errors
///
/// As for [`read_project_bytes`], and [`ErrorKind::InvalidData`] when the file is not UTF-8.
pub fn read_project_file(root: &Path, rel: impl AsRef<Path>) -> io::Result<String> {
    String::from_utf8(read_project_bytes(root, rel)?)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.utf8_error()))
}

/// Project files whose name alone says what they are.
fn is_manifest(rel: &Path) -> bool {
    const NAMES: [&str; 5] = [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "requirements.txt",
    ];
    NAMES.iter().any(|name| rel == Path::new(name))
}

fn may_be_linked_by_name(rel: &Path, real: &Path) -> bool {
    let same = |a: Option<&OsStr>, b: Option<&OsStr>| matches!((a, b), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b));
    if rel == Path::new("README.md") {
        return same(rel.file_stem(), real.file_stem());
    }
    is_manifest(rel) && same(rel.file_name(), real.file_name())
}

/// Whether `path` lies in a `.git` directory below `root`.
fn in_git(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case(".git"))
}

fn is_instruction_file(path: &Path) -> bool {
    let extension = path.extension().map(|x| x.to_string_lossy().to_lowercase());
    extension.is_some_and(|x| INSTRUCTION_EXTENSIONS.contains(&x.as_str()))
        || path
            .file_name()
            .is_some_and(|n| INSTRUCTION_FILES.iter().any(|f| n == *f))
}

/// Entries of the directory `rel` of the project at `root`; none when it is missing or a link
/// leads out of the project.
#[must_use]
pub fn list_project_dir(root: &Path, rel: &str) -> Vec<PathBuf> {
    let inside = |root: &Path| Some(fs::canonicalize(root.join(rel)).ok()?.starts_with(root));
    let root_ok = fs::canonicalize(root).ok().and_then(|r| inside(&r));
    if root_ok != Some(true) {
        return Vec::new();
    }
    let entries = fs::read_dir(root.join(rel)).into_iter().flatten().flatten();
    entries.map(|e| e.path()).collect()
}

/// Creates the directory `rel` of the project at `root` and returns its canonical path.
///
/// # Errors
///
/// [`REFUSED`] when a part of `rel` is not a directory, or is a symbolic link that leads out of
/// the project or into `.git`.
pub fn project_dir(root: &Path, rel: impl AsRef<Path>) -> io::Result<PathBuf> {
    let root = fs::canonicalize(root)?;
    below(&root, rel.as_ref())?;
    let mut dir = root.clone();
    for part in rel.as_ref().components() {
        let next = dir.join(part);
        match fs::create_dir(&next) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists && !next.is_dir() => return Err(e),
            _ => {}
        }
        // A link that leads nowhere exists, but has no canonical path.
        let real = fs::canonicalize(&next).unwrap_or_default();
        if !real.starts_with(&root) || !real.is_dir() || (real != next && in_git(&root, &real)) {
            return Err(refused(
                &next,
                "is not a folder inside the project, so Akmon does not write there. \
                 If it is a link, replace it with a folder",
            ));
        }
        dir = real;
    }
    Ok(dir)
}

/// Replaces the file `rel` of the project at `root` with `body` and returns its path.
///
/// A symbolic link at `rel` is replaced; the file it leads to stays as it is.
///
/// # Errors
///
/// As for [`project_dir`], and when the file cannot be written.
pub fn write_project_file(
    root: &Path,
    rel: impl AsRef<Path>,
    body: impl AsRef<[u8]>,
) -> io::Result<PathBuf> {
    let rel = rel.as_ref();
    let dir = project_dir(root, rel.parent().unwrap_or(Path::new("")))?;
    let name = rel
        .file_name()
        .ok_or_else(|| refused(rel, "is not a file name"))?;
    let path = dir.join(name);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = dir.join(format!(".akmon-{}-{nanos}.tmp", std::process::id()));
    // `create_new` never follows a link at the temporary name, and `rename` replaces the name.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = (|| {
        if let Ok(old) = fs::symlink_metadata(&path)
            && old.is_file()
        {
            file.set_permissions(old.permissions())?;
        }
        file.write_all(body.as_ref())?;
        drop(file);
        fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(root.join(rel))
}

/// The part of `path` below the project at `root`, which is canonical, without `..`; [`None`]
/// when `path` names something outside.
///
/// The project is recognized by what a directory is, not by its spelling: `/tmp` and
/// `/private/tmp`, or another letter case, can name the same one.
fn inside_project(root: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    let absolute = std::path::absolute(path)?;
    let Some((base, real)) = absolute.ancestors().skip(1).find_map(|a| {
        let real = fs::canonicalize(a).ok()?;
        real.starts_with(root).then_some((a, real))
    }) else {
        return Ok(None);
    };
    if in_git(root, &real) && !in_git(Path::new(""), &absolute) {
        return Err(refused(path, "goes through a link into .git"));
    }
    let mut rel = real.strip_prefix(root).unwrap_or(&real).to_path_buf();
    for part in absolute
        .strip_prefix(base)
        .into_iter()
        .flat_map(Path::components)
    {
        if part != Component::ParentDir {
            rel.push(part);
        } else if rel.as_os_str().is_empty() {
            return Ok(None);
        } else if root.join(&rel).is_symlink() {
            return Err(refused(path, "goes through a link in the project and back"));
        } else {
            rel.pop();
        }
    }
    Ok(Some(rel))
}

/// Prepares `path` for a file that Akmon writes itself, such as the audit log.
///
/// Below `root`, the parent directories are created as in [`project_dir`], and `path` must be a
/// regular file or not exist. Elsewhere the user chose the path, and nothing is checked.
///
/// # Errors
///
/// As for [`project_dir`].
pub fn prepare_project_output(root: &Path, path: &Path) -> io::Result<()> {
    let root = fs::canonicalize(root)?;
    let Some(rel) = inside_project(&root, path)? else {
        return Ok(());
    };
    let dir = project_dir(&root, rel.parent().unwrap_or(Path::new("")))?;
    match rel.file_name().map(|n| fs::symlink_metadata(dir.join(n))) {
        Some(Ok(meta)) if meta.is_symlink() => Err(refused(
            path,
            "is a link, and Akmon does not write through it. Name the file itself",
        )),
        Some(Ok(meta)) if !meta.is_file() => Err(refused(
            path,
            "exists and is not a regular file, so Akmon does not write to it",
        )),
        _ => Ok(()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A project next to a `secret` file and an `outside` directory.
    fn project() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("p");
        fs::create_dir(&root).expect("root");
        fs::create_dir(tmp.path().join("outside")).expect("outside");
        fs::write(tmp.path().join("secret.md"), "secret").expect("secret");
        (tmp, root)
    }

    #[test]
    fn a_link_is_read_only_when_it_leads_to_an_instruction_file_of_the_project() {
        let (_tmp, root) = project();
        fs::write(root.join("AGENTS.md"), "rules").expect("write");
        fs::write(root.join(".env"), "KEY=1").expect("write");
        fs::create_dir(root.join("dir.md")).expect("dir");
        let read_via = |target: &str| {
            let _ = fs::remove_file(root.join("AKMON.md"));
            symlink(target, root.join("AKMON.md")).expect("link");
            read_project_file(&root, "AKMON.md").map_err(|e| e.kind())
        };
        assert_eq!(read_via("AGENTS.md").as_deref(), Ok("rules"));
        for target in ["../secret.md", ".env", "dir.md", "/dev/null"] {
            assert_eq!(read_via(target), Err(REFUSED), "{target}");
        }
        assert_eq!(read_via("gone.md"), Err(ErrorKind::NotFound));
        symlink("../", root.join("up")).expect("link");
        assert!(read_project_file(&root, "up/secret.md").is_err());
        assert!(read_project_file(&root, "../secret.md").is_err());
        assert_eq!(read_project_file(&root, ".env").expect("plain"), "KEY=1");
    }

    #[test]
    fn a_write_replaces_a_link_and_leaves_its_target_alone() {
        let (tmp, root) = project();
        fs::create_dir(root.join(".akmon")).expect("dir");
        symlink("../../secret.md", root.join(".akmon/HANDOFF.md")).expect("link");
        write_project_file(&root, ".akmon/HANDOFF.md", "new").expect("write");
        let read = |p: PathBuf| fs::read_to_string(p).expect("read");
        assert_eq!(read(tmp.path().join("secret.md")), "secret");
        assert_eq!(read(root.join(".akmon/HANDOFF.md")), "new");
        assert_eq!(fs::read_dir(root.join(".akmon")).expect("dir").count(), 1);
    }

    #[test]
    fn a_link_may_keep_the_name_or_lead_to_any_markdown_file() {
        let (_tmp, root) = project();
        for (target, link) in [
            ("docs/RULES.MD", "AKMON.md"),
            ("README.rst", "README.md"),
            ("docs/package.json", "package.json"),
        ] {
            fs::create_dir_all(root.join("docs")).expect("dir");
            fs::write(root.join(target), "x").expect("write");
            symlink(target, root.join(link)).expect("link");
            assert_eq!(read_project_file(&root, link).expect(link), "x");
        }
        fs::write(root.join("big.md"), vec![b'x'; 4 * 1024 * 1024 + 1]).expect("write");
        assert!(read_project_file(&root, "big.md").is_err());
    }

    /// The folder is the link, and every file in it keeps its name.
    #[test]
    fn a_linked_folder_shows_only_instruction_files() {
        let (_tmp, root) = project();
        for dir in [".windsurf", ".git", "conf"] {
            fs::create_dir(root.join(dir)).expect("dir");
        }
        for file in [
            ".env",
            ".git/config",
            ".git/a.md",
            "conf/key.json",
            "conf/a.md",
        ] {
            fs::write(root.join(file), "x").expect("write");
        }
        let via = |target: &str, name: &str| {
            let _ = fs::remove_file(root.join(".windsurf/rules"));
            symlink(target, root.join(".windsurf/rules")).expect("link");
            read_project_file(&root, Path::new(".windsurf/rules").join(name)).is_ok()
        };
        assert!(!via("..", ".env"));
        assert!(!via("../.git", "config"));
        assert!(!via("../.git", "a.md"));
        assert!(!via("../conf", "key.json"));
        assert!(via("../conf", "a.md"));
    }

    #[test]
    fn another_letter_case_is_not_a_link() {
        let (_tmp, root) = project();
        fs::write(root.join("cargo.toml"), "x").expect("write");
        if root.join("Cargo.toml").exists() {
            assert_eq!(read_project_file(&root, "Cargo.toml").expect("read"), "x");
        }
    }

    #[test]
    fn nothing_leaves_the_project_through_a_linked_directory() {
        let (tmp, root) = project();
        let outside = tmp.path().join("outside");
        fs::write(outside.join("name.md"), "x").expect("write");
        fs::create_dir_all(root.join("real")).expect("dir");
        fs::create_dir_all(root.join(".git")).expect("dir");
        symlink(&outside, root.join(".akmon")).expect("link");
        symlink(&outside, root.join("real/plans")).expect("link");
        symlink(outside.join("gone"), root.join("gone")).expect("link");
        symlink(".git", root.join("g")).expect("link");
        for link in [".akmon", "real/plans", "gone", "g"] {
            let file = Path::new(link).join("x/f.md");
            assert!(project_dir(&root, link).is_err(), "{link}");
            assert!(write_project_file(&root, &file, "x").is_err(), "{link}");
            assert!(
                prepare_project_output(&root, &root.join(&file)).is_err(),
                "{link}"
            );
        }
        assert!(list_project_dir(&root, ".akmon").is_empty());
        assert_eq!(fs::read_dir(&outside).expect("dir").count(), 1);
        assert_eq!(fs::read_dir(root.join(".git")).expect("dir").count(), 0);

        symlink("real", root.join("own")).expect("link");
        write_project_file(&root, "own/f.md", "x").expect("a link inside the project");
        assert!(root.join("real/f.md").is_file());
        assert_eq!(list_project_dir(&root, "own").len(), 2);
    }

    #[test]
    fn output_paths_outside_the_project_are_the_users_choice() {
        let (tmp, root) = project();
        fs::create_dir(root.join("s")).expect("dir");
        symlink(tmp.path().join("outside"), tmp.path().join("mine")).expect("link");
        for path in [
            "mine/a.jsonl",
            "p/../mine/a.jsonl",
            "p/s/../../outside/a.jsonl",
        ] {
            prepare_project_output(&root, &tmp.path().join(path)).expect(path);
        }
        for path in ["logs/a.jsonl", "s/../a.jsonl", "new/../logs/a.jsonl"] {
            prepare_project_output(&root, &root.join(path)).expect(path);
        }
        assert!(root.join("logs").is_dir());
        prepare_project_output(&root, Path::new("/dev/null")).expect("device");
        prepare_project_output(&root, &root.join(".git/akmon/a.jsonl")).expect("spelled out");

        symlink(root.join("logs"), tmp.path().join("into")).expect("link");
        symlink("../../secret.md", root.join("logs/b.jsonl")).expect("link");
        prepare_project_output(&root, &tmp.path().join("into/a.jsonl")).expect("inside");
        assert!(prepare_project_output(&root, &tmp.path().join("into/b.jsonl")).is_err());
    }

    #[test]
    fn another_spelling_of_the_project_changes_nothing() {
        let (tmp, root) = project();
        symlink("p", tmp.path().join("alias")).expect("link");
        symlink("../outside", root.join("logs")).expect("link");
        symlink("../secret.md", root.join("a.jsonl")).expect("link");
        let upper = tmp.path().join("P");
        let mut roots = vec![root.clone(), tmp.path().join("alias"), root.join("../p")];
        if upper.exists() {
            roots.push(upper);
        }
        for spelled in roots {
            for file in ["logs/a.jsonl", "a.jsonl", "logs/../b.jsonl"] {
                let path = spelled.join(file);
                let kind = prepare_project_output(&root, &path).map_err(|e| e.kind());
                assert_eq!(kind, Err(REFUSED), "{}", path.display());
            }
        }
    }
}
