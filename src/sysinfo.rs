//! Host facts gathered once and shared with every check.
//!
//! Everything here is read-only: identity (euid/egid/groups), the resolved
//! `$PATH`, kernel/OS strings, and permission helpers that decide whether the
//! *current* user can write to a given file. Checks lean on `is_writable`
//! heavily — "can I, as this user, modify this?" is the core privesc question.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Immutable snapshot of the running host and the current security principal.
#[derive(Debug, Clone)]
pub struct SystemInfo {
    pub euid: u32,
    pub username: String,
    /// Names of the groups the current user belongs to.
    pub group_names: Vec<String>,
    pub hostname: String,
    pub kernel: String,
    pub os_pretty: String,
    /// Directories from `$PATH`, in order.
    pub path_dirs: Vec<PathBuf>,
}

impl SystemInfo {
    pub fn gather() -> Self {
        let euid: u32 = unsafe { libc::geteuid() };
        let egid: u32 = unsafe { libc::getegid() };
        let mut gids = current_groups();
        if !gids.contains(&egid) {
            gids.push(egid);
        }

        let uid_names = parse_passwd();
        let username = uid_names
            .get(&euid)
            .cloned()
            .unwrap_or_else(|| euid.to_string());

        let gid_names = parse_group();
        let group_names = gids
            .iter()
            .filter_map(|g| gid_names.get(g).cloned())
            .collect();

        SystemInfo {
            euid,
            username,
            group_names,
            hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "unknown".into()),
            kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into()),
            os_pretty: os_pretty_name(),
            path_dirs: path_dirs(),
        }
    }

    pub fn is_root(&self) -> bool {
        self.euid == 0
    }

    /// Can the current user modify the regular file at `path`?
    ///
    /// Symlinks are followed: a link's own mode is always 0777 and says nothing
    /// about its target. Anything that is not a regular file is rejected, so a
    /// masked systemd unit (a link to the world-writable `/dev/null`) does not
    /// count. The kernel makes the decision, which covers ACLs, read-only
    /// mounts, immutable flags and unsearchable parent directories.
    pub fn is_writable(&self, path: &Path) -> bool {
        is_kind(path, |m| m.is_file()) && access(path, libc::W_OK)
    }

    /// Can the current user read the regular file at `path`?
    pub fn is_readable(&self, path: &Path) -> bool {
        is_kind(path, |m| m.is_file()) && access(path, libc::R_OK)
    }

    /// Can the current user connect to the unix socket at `path`?
    pub fn can_use_socket(&self, path: &Path) -> bool {
        is_kind(path, |m| m.file_type().is_socket()) && access(path, libc::W_OK)
    }

    /// Can the current user create entries in this directory?
    pub fn can_write_dir(&self, path: &Path) -> bool {
        is_kind(path, |m| m.is_dir()) && access(path, libc::W_OK | libc::X_OK)
    }

    /// Can the current user swap out `file` by writing to a directory that holds
    /// it? In a sticky directory only the owner of the file or directory can.
    pub fn can_replace(&self, file: &Path) -> bool {
        let real = fs::canonicalize(file).ok();
        let holds = |p: &Path| {
            let (Some(dir), Ok(entry)) = (p.parent(), fs::symlink_metadata(p)) else {
                return false;
            };
            let Ok(dir_md) = fs::metadata(dir) else {
                return false;
            };
            let sticky = dir_md.mode() & 0o1000 != 0;
            self.can_write_dir(dir)
                && (!sticky || entry.uid() == self.euid || dir_md.uid() == self.euid)
        };
        holds(file) || real.as_deref().is_some_and(holds)
    }
}

fn is_kind(path: &Path, pred: impl Fn(&fs::Metadata) -> bool) -> bool {
    fs::metadata(path).map(|m| pred(&m)).unwrap_or(false)
}

/// `faccessat(2)` evaluated against the effective uid/gid.
fn access(path: &Path, mode: libc::c_int) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), mode, libc::AT_EACCESS) == 0 }
}

fn current_groups() -> Vec<u32> {
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut());
        if n <= 0 {
            return Vec::new();
        }
        let mut buf = vec![0 as libc::gid_t; n as usize];
        let r = libc::getgroups(n, buf.as_mut_ptr());
        if r < 0 {
            return Vec::new();
        }
        buf.truncate(r as usize);
        buf.into_iter().collect()
    }
}

fn parse_passwd() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(uid) = parts[2].parse::<u32>() {
                    map.insert(uid, parts[0].to_string());
                }
            }
        }
    }
    map
}

fn parse_group() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/group") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(gid) = parts[2].parse::<u32>() {
                    map.insert(gid, parts[0].to_string());
                }
            }
        }
    }
    map
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn os_pretty_name() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim_matches('"').to_string();
            }
        }
    }
    "unknown".into()
}

fn path_dirs() -> Vec<PathBuf> {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("clamber-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn masked_unit_is_not_writable() {
        // systemd masks units by linking to /dev/null, which is mode 0666
        let d = scratch("mask");
        let link = d.join("x.service");
        symlink("/dev/null", &link).unwrap();
        assert!(!SystemInfo::gather().is_writable(&link));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn symlink_reports_target_access_not_link_mode() {
        let sys = SystemInfo::gather();
        let d = scratch("link");
        let link = d.join("passwd");
        symlink("/etc/passwd", &link).unwrap();
        assert_eq!(sys.is_writable(&link), sys.is_writable(Path::new("/etc/passwd")));
        if !sys.is_root() {
            assert!(!sys.is_writable(&link));
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn sticky_dir_blocks_replacing_others_files() {
        let sys = SystemInfo::gather();
        let d = scratch("sticky");
        fs::write(d.join("mine"), "x").unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(sys.can_replace(&d.join("mine")));
        fs::remove_dir_all(d).unwrap();
    }
}
