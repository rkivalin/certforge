//! Writing files whole: under a temporary name beside the file that they
//! replace, which is then renamed over it.

use std::ffi::OsString;
use std::fs::{self, File, Permissions};
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

/// The mode and the owner of a file.
#[derive(Debug, Clone, Copy)]
pub struct Attributes {
    pub mode: u32,
    /// The user that owns the file. Without it, a file that replaces another
    /// keeps the owner of that one.
    pub uid: Option<u32>,
    /// The group of the file. Without it, a file that replaces another keeps
    /// the group of that one.
    pub gid: Option<u32>,
}

impl Attributes {
    /// The attributes of a file with `mode` whose owner isn't set.
    pub const fn mode(mode: u32) -> Self {
        Self {
            mode,
            uid: None,
            gid: None,
        }
    }
}

/// What becomes of a file that is at the path of a new one already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// The new file replaces it.
    Replace,
    /// It stays as it is, and there is no new file.
    Refuse,
}

/// Writes `contents` to `path` with `attributes`, creating the directory if it
/// is missing. Whoever reads `path` gets what was there before or all of
/// `contents`, and an error leaves the file as it was.
pub fn write(path: &Path, contents: &[u8], attributes: &Attributes) -> io::Result<()> {
    Staged::new(path, contents, attributes)?
        .commit(Existing::Replace)?
        .sync();
    Ok(())
}

/// A file that is written, synced and has its attributes, but under a
/// temporary name beside its path. [`Staged::commit`] gives it its name, and
/// dropping it removes it.
pub struct Staged {
    file: NamedTempFile,
    path: PathBuf,
}

impl Staged {
    /// Writes `contents` with `attributes` beside `path`, creating the
    /// directory if it is missing and removing what a run that was killed
    /// left there. The file is open to its owner alone until it has its owner
    /// and its group. When `path` is a symbolic link, the file goes beside
    /// the one that it points to.
    pub fn new(path: &Path, contents: &[u8], attributes: &Attributes) -> io::Result<Self> {
        let path = follow_links(path)?;
        fs::create_dir_all(directory(&path))?;
        remove_leftovers(&path);
        let old = match fs::metadata(&path) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(io::Error::other("not a regular file"));
            }
            Ok(metadata) => Some(metadata),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let mut file = create(&path, attributes.mode)?;

        let new = file.as_file().metadata()?;
        let uid = attributes.uid.or(old.as_ref().map(MetadataExt::uid));
        let gid = attributes.gid.or(old.as_ref().map(MetadataExt::gid));
        let uid = uid.filter(|uid| *uid != new.uid());
        let gid = gid.filter(|gid| *gid != new.gid());
        if uid.is_some() || gid.is_some() {
            fchown(file.as_file(), uid, gid)?;
        }
        file.as_file()
            .set_permissions(Permissions::from_mode(attributes.mode))?;

        file.write_all(contents)?;
        file.as_file().sync_all()?;
        Ok(Self { file, path })
    }

    /// Renames the file to its path, where `existing` says what becomes of a
    /// file that is there.
    pub fn commit(self, existing: Existing) -> io::Result<Committed> {
        if existing == Existing::Refuse {
            self.file.persist_noclobber(&self.path)?;
            return Ok(Committed {
                path: self.path,
                old: Old::Missing,
            });
        }
        let old = tempfile::Builder::new()
            .prefix(&temporary_prefix(&self.path))
            .make_in(directory(&self.path), |name| {
                fs::hard_link(&self.path, name)
            });
        let old = match old {
            Ok(old) => Old::Kept(old),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Old::Missing,
            Err(_) => Old::Lost,
        };
        self.file.persist(&self.path)?;
        Ok(Committed {
            path: self.path,
            old,
        })
    }
}

/// A file that [`Staged::commit`] put in its place.
pub struct Committed {
    path: PathBuf,
    old: Old,
}

/// What was at the path of a file before it.
enum Old {
    /// A file, which has this name too.
    Kept(NamedTempFile<()>),
    Missing,
    /// A file on a file system without hard links, which is gone.
    Lost,
}

impl Committed {
    /// Has the new name of the file outlast a crash of the system, where the
    /// file system can.
    pub fn sync(&self) {
        let _ = File::open(directory(&self.path)).and_then(|directory| directory.sync_all());
    }

    /// Puts back what was at the path before.
    pub fn undo(self) -> io::Result<()> {
        match self.old {
            Old::Kept(old) => {
                old.persist(&self.path)?;
                Ok(())
            }
            Old::Missing => fs::remove_file(&self.path),
            Old::Lost => Err(io::Error::other("the old file is gone")),
        }
    }
}

/// Creates the empty file beside `path` that is to have `mode`, with no more
/// than the part of it that is the owner's.
fn create(path: &Path, mode: u32) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(&temporary_prefix(path))
        .permissions(Permissions::from_mode(mode & 0o600))
        .tempfile_in(directory(path))
}

/// What the temporary names of the file at `path` start with.
fn temporary_prefix(path: &Path) -> OsString {
    let mut prefix = OsString::from(".");
    prefix.push(path.file_name().unwrap_or_default());
    prefix.push(".certforge-");
    prefix
}

/// Removes the temporary files of `path`, as far as it can: a new one gets a
/// name of its own whatever is there.
fn remove_leftovers(path: &Path) {
    let prefix = temporary_prefix(path);
    for entry in fs::read_dir(directory(path))
        .into_iter()
        .flatten()
        .flatten()
    {
        if entry.file_name().as_bytes().starts_with(prefix.as_bytes()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn follow_links(path: &Path) -> io::Result<PathBuf> {
    let mut path = path.to_path_buf();
    for _ in 0..40 {
        match fs::read_link(&path) {
            Ok(target) => path = directory(&path).join(target),
            Err(_) => return Ok(path),
        }
    }
    Err(io::Error::other("too many levels of symbolic links"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn never_opens_a_file_wider_than_its_mode_whatever_the_umask() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        for umask in [0o000, 0o022, 0o077] {
            // The umask is that of the whole process: this is the one test
            // that sets it, and what the others check doesn't depend on it.
            let before = unsafe { libc::umask(umask) };
            for final_mode in [0o600, 0o640, 0o644, 0o440] {
                let created = create(&path, final_mode).unwrap();
                let first = mode(created.path());
                drop(created);
                let staged = Staged::new(&path, b"key", &Attributes::mode(final_mode)).unwrap();
                let beside = mode(staged.file.path());
                staged.commit(Existing::Replace).unwrap();
                assert_eq!(
                    first & !(final_mode & 0o600),
                    0,
                    "a file that is to have the mode {final_mode:04o} is created with \
                     {first:04o} under the umask {umask:04o}: more than its owner may open it"
                );
                assert_eq!(
                    (beside, mode(&path)),
                    (final_mode, final_mode),
                    "the file has its mode before and after it gets its name, under the umask \
                     {umask:04o}"
                );
            }
            unsafe { libc::umask(before) };
        }
    }

    #[test]
    fn leaves_the_file_as_it_was_until_the_new_one_is_whole() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.pem");
        fs::write(&path, "old").unwrap();
        let mut reader = File::open(&path).unwrap();

        let staged = Staged::new(&path, b"new", &Attributes::mode(0o644)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        drop(staged);
        assert_eq!(names(directory.path()), ["mail.pem"]);

        write(&path, b"new", &Attributes::mode(0o644)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(
            io::read_to_string(&mut reader).unwrap(),
            "old",
            "a reader that has the old file open goes on to read it, not a mix of the two"
        );
        assert_eq!(names(directory.path()), ["mail.pem"]);
    }

    #[test]
    fn puts_back_what_was_there() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        let commit = || {
            let staged = Staged::new(&path, b"new", &Attributes::mode(0o600)).unwrap();
            staged.commit(Existing::Replace).unwrap()
        };

        commit().undo().unwrap();
        assert_eq!(names(directory.path()), [""; 0], "there was no file");

        fs::write(&path, "old").unwrap();
        let old = fs::metadata(&path).unwrap().ino();
        let committed = commit();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        committed.undo().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(fs::metadata(&path).unwrap().ino(), old);
        assert_eq!(names(directory.path()), ["mail.key"]);
    }

    #[test]
    fn leaves_a_file_that_appeared_meanwhile() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        let commit = || {
            let staged = Staged::new(&path, b"new", &Attributes::mode(0o600)).unwrap();
            staged.commit(Existing::Refuse)
        };
        fs::write(&path, "theirs").unwrap();
        let error = commit().err().expect("a file is there");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "theirs");
        assert_eq!(names(directory.path()), ["mail.key"]);

        fs::remove_file(&path).unwrap();
        let committed = commit().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        committed.undo().unwrap();
        assert_eq!(names(directory.path()), [""; 0]);
    }

    #[test]
    fn writes_over_what_a_killed_run_left() {
        let files = [
            "mail.pem",
            "mail.key",
            "mail-tls-key",
            "account.key",
            "state.json",
            "pending/mail.key",
            ".well-known/acme-challenge/token",
        ];
        for file in files {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join(file);
            let staged = Staged::new(&path, b"half", &Attributes::mode(0o600)).unwrap();
            let (_, left) = staged.file.keep().unwrap();
            assert!(left.exists());

            write(&path, b"new", &Attributes::mode(0o600)).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), "new");
            assert_eq!(
                names(path.parent().unwrap()),
                [path.file_name().unwrap().to_str().unwrap()],
                "the temporary file that a killed run left beside {file} is removed"
            );
        }
    }

    #[test]
    fn leaves_the_temporary_files_of_others_alone() {
        let directory = tempfile::tempdir().unwrap();
        let other = ".mail.key.old.certforge-Ab12Cd";
        fs::write(directory.path().join(other), "").unwrap();
        write(
            &directory.path().join("mail.key"),
            b"new",
            &Attributes::mode(0o600),
        )
        .unwrap();
        assert_eq!(names(directory.path()), [other, "mail.key"]);
    }

    #[test]
    fn writes_the_file_that_a_link_points_to() {
        let directory = tempfile::tempdir().unwrap();
        let link = directory.path().join("mail.pem");
        std::os::unix::fs::symlink("certs/mail.pem", &link).unwrap();
        for contents in ["one", "two"] {
            write(&link, contents.as_bytes(), &Attributes::mode(0o644)).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(
                fs::read_to_string(directory.path().join("certs/mail.pem")).unwrap(),
                contents
            );
        }
    }

    #[test]
    fn replaces_nothing_but_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let error = write(directory.path(), b"new", &Attributes::mode(0o600)).unwrap_err();
        assert_eq!(error.to_string(), "not a regular file");
    }

    /// A group that this process may give a file to, other than its own, or
    /// any for root. Without one there is nothing to try.
    fn another_group() -> Option<u32> {
        let own = unsafe { libc::getegid() };
        if unsafe { libc::geteuid() } == 0 {
            return Some(own + 1);
        }
        let mut groups = [0; 64];
        let count = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
        let groups = &groups[..count.max(0) as usize];
        groups.iter().copied().find(|group| *group != own)
    }

    #[test]
    fn sets_the_group_before_the_file_has_its_name_and_keeps_it() {
        let Some(group) = another_group() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        let attributes = Attributes {
            gid: Some(group),
            ..Attributes::mode(0o640)
        };
        let staged = Staged::new(&path, b"one", &attributes).unwrap();
        assert_eq!(fs::metadata(staged.file.path()).unwrap().gid(), group);
        staged.commit(Existing::Replace).unwrap();

        write(&path, b"two", &Attributes::mode(0o640)).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().gid(),
            group,
            "a file whose group isn't set keeps that of the file that it replaces"
        );
    }
}
