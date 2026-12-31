//! Single-pass filesystem index.
//!
//! clamber walks each root exactly once and buckets everything interesting as
//! it goes, so cost is roughly O(files) regardless of how many checks consume
//! the result. Pseudo-filesystems are pruned, symlinks are never followed, and
//! capability xattrs are only probed on executable regular files.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// Minimal record for a filesystem object a check might care about.
#[derive(Debug, Clone)]
pub struct FileRec {
    pub path: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// A path carrying a `security.capability` xattr (raw bytes, decoded later).
#[derive(Debug, Clone)]
pub struct CapRec {
    pub path: PathBuf,
    pub raw: Vec<u8>,
}

/// Aggregate counters for the report footer.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub errors: u64,
}

/// Buckets populated by one traversal.
#[derive(Debug, Default)]
pub struct FsIndex {
    pub suid: Vec<FileRec>,
    pub sgid: Vec<FileRec>,
    pub world_writable_files: Vec<FileRec>,
    pub world_writable_dirs: Vec<FileRec>,
    pub capabilities: Vec<CapRec>,
    pub stats: Stats,
}

/// Directory prefixes that are never worth descending into for privesc triage.
fn is_pruned(path: &Path) -> bool {
    const PRUNE: [&str; 5] = ["/proc", "/sys", "/dev", "/run/udev", "/var/lib/docker/overlay2"];
    PRUNE.iter().any(|p| path.starts_with(p))
}

impl FsIndex {
    pub fn build(roots: &[PathBuf], max_depth: Option<usize>) -> Self {
        let mut idx = FsIndex::default();
        for root in roots {
            idx.walk_root(root, max_depth);
        }
        idx
    }

    fn walk_root(&mut self, root: &Path, max_depth: Option<usize>) {
        let mut walker = WalkDir::new(root).follow_links(false);
        if let Some(d) = max_depth {
            walker = walker.max_depth(d);
        }

        let iter = walker
            .into_iter()
            .filter_entry(|e| !is_pruned(e.path()));

        for entry in iter {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    self.stats.errors += 1;
                    continue;
                }
            };

            // metadata without following symlinks
            let md = match entry.metadata() {
                Ok(m) => m,
                Err(_) => {
                    self.stats.errors += 1;
                    continue;
                }
            };

            let ft = md.file_type();
            if ft.is_symlink() {
                continue;
            }

            let mode = md.mode();
            let rec = FileRec {
                path: entry.path().to_path_buf(),
                uid: md.uid(),
                gid: md.gid(),
                mode,
            };

            if ft.is_dir() {
                self.stats.dirs += 1;
                // world-writable, non-sticky directory: anyone can drop/rename files
                if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                    self.world_writable_dirs.push(rec);
                }
                continue;
            }

            if !ft.is_file() {
                continue; // sockets, fifos, devices — skip
            }

            self.stats.files += 1;

            if mode & 0o4000 != 0 {
                self.suid.push(rec.clone());
            }
            if mode & 0o2000 != 0 {
                self.sgid.push(rec.clone());
            }
            if mode & 0o002 != 0 {
                self.world_writable_files.push(rec.clone());
            }

            // Only executable files can carry meaningful file capabilities.
            if mode & 0o111 != 0 {
                if let Some(raw) = get_capability_xattr(entry.path()) {
                    self.capabilities.push(CapRec {
                        path: entry.path().to_path_buf(),
                        raw,
                    });
                }
            }
        }
    }
}

/// Read the raw `security.capability` extended attribute, if present.
fn get_capability_xattr(path: &Path) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = CString::new("security.capability").ok()?;

    unsafe {
        let len = libc::getxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            std::ptr::null_mut(),
            0,
        );
        if len <= 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let r = libc::getxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        );
        if r < 0 {
            return None;
        }
        buf.truncate(r as usize);
        Some(buf)
    }
}
