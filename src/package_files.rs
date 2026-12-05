use std::{ffi::OsStr, fs::File, io::Read, path::Path};

use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat},
    io::Errno,
};

pub(crate) struct PackageDirectory(OwnedFd);

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

impl PackageDirectory {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        open(path, DIRECTORY, Mode::empty())
            .map(Self)
            .map_err(|error| format!("{}: {error}", path.display()))
    }

    pub(crate) fn subdirectory(&self, name: &str) -> Result<Option<Self>, String> {
        match openat(&self.0, name, DIRECTORY, Mode::empty()) {
            Ok(file) => Ok(Some(Self(file))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(format!("{name}: expected a package directory ({error})")),
        }
    }

    pub(crate) fn file(&self, name: &OsStr, label: &str) -> Result<Option<String>, String> {
        match statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(None),
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {}
            Ok(_) => return Err(format!("{label}: expected a regular package file")),
            Err(error) => return Err(format!("{label}: {error}")),
        }
        // Open relative to the checked directory descriptor. NOFOLLOW prevents
        // a symlink swap and NONBLOCK prevents a substituted FIFO from hanging.
        let file = openat(
            &self.0,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("{label}: {error}"))?;
        let stat = fstat(&file).map_err(|error| format!("{label}: {error}"))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(format!("{label}: expected a regular package file"));
        }
        let mut text = String::new();
        File::from(file)
            .read_to_string(&mut text)
            .map_err(|error| format!("{label}: {error}"))?;
        Ok(Some(text))
    }

    pub(crate) fn required_file(&self, name: &OsStr, label: &str) -> Result<String, String> {
        self.file(name, label)?
            .ok_or_else(|| format!("{label}: file is missing"))
    }

    pub(crate) fn skill_directories(&self) -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        for entry in Dir::read_from(&self.0).map_err(|error| format!("skills: {error}"))? {
            let entry = entry.map_err(|error| format!("skills: {error}"))?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let stat = statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| format!("skills: {error}"))?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => continue,
                FileType::Directory => {}
                _ => return Err("skills: expected regular files or skill directories".into()),
            }
            let name = name
                .to_str()
                .map_err(|_| "skill directory name must be UTF-8")?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return Err(format!("invalid skill directory name {name}"));
            }
            names.push(name.to_owned());
        }
        Ok(names)
    }
}
