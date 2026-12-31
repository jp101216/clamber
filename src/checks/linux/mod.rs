//! Linux check suite and shared helpers.

use crate::engine::Check;

mod capabilities;
mod containers;
mod credentials;
mod cron;
mod groups;
mod kernel;
mod nfs;
mod suid_sgid;
mod sudo;
mod systemd;
mod world_writable;
mod writable_path;

/// Registry for the Linux platform, in display order.
pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(suid_sgid::SuidSgidCheck),
        Box::new(capabilities::CapabilitiesCheck),
        Box::new(sudo::SudoCheck),
        Box::new(writable_path::WritablePathCheck),
        Box::new(cron::CronCheck),
        Box::new(systemd::SystemdCheck),
        Box::new(world_writable::WorldWritableCheck),
        Box::new(credentials::CredentialsCheck),
        Box::new(containers::ContainersCheck),
        Box::new(groups::GroupsCheck),
        Box::new(nfs::NfsCheck),
        Box::new(kernel::KernelCheck),
    ]
}

/// Render a mode as symbolic permissions, e.g. `rwsr-xr-x`.
pub fn symbolic_mode(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (i, (bit, ch)) in bits.iter().enumerate() {
        let set = mode & bit != 0;
        // apply setuid/setgid/sticky overlays on the execute positions
        let c = match i {
            2 => overlay(set, mode & 0o4000 != 0, 's', 'S', *ch),
            5 => overlay(set, mode & 0o2000 != 0, 's', 'S', *ch),
            8 => overlay(set, mode & 0o1000 != 0, 't', 'T', *ch),
            _ => {
                if set {
                    *ch
                } else {
                    '-'
                }
            }
        };
        s.push(c);
    }
    s
}

fn overlay(exec: bool, special: bool, lower: char, upper: char, normal: char) -> char {
    match (special, exec) {
        (true, true) => lower,
        (true, false) => upper,
        (false, true) => normal,
        (false, false) => '-',
    }
}

/// Octal permission string, e.g. `4755`.
pub fn octal(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// Basenames of binaries that grant a trivial root shell (or arbitrary file
/// read/write as root) when they run SUID-root or via sudo. Sourced from the
/// Hand-curated with the GTFOBins project (https://gtfobins.github.io) as the
/// reference, not imported from it: confirm each hit against its entry. Not
/// exhaustive, so absence is not an all-clear.
pub const GTFOBINS: &[&str] = &[
    "aria2c", "arp", "ash", "awk", "base32", "base64", "bash", "busybox", "cat",
    "chmod", "chown", "chroot", "cp", "csh", "csplit", "cut", "dash", "dd",
    "dialog", "diff", "dmesg", "docker", "ed", "emacs", "env", "eqn", "ex",
    "expand", "expect", "file", "find", "flock", "fmt", "fold", "gawk", "gdb",
    "genie", "gimp", "git", "grep", "gtester", "hd", "head", "hexdump", "highlight",
    "iconv", "ionice", "ip", "jjs", "join", "jq", "jrunscript", "ksh", "ld.so",
    "less", "logsave", "look", "lua", "make", "man", "mawk", "more", "mv",
    "nano", "nawk", "nice", "nl", "nmap", "node", "nohup", "od", "openssl",
    "perl", "pg", "php", "pico", "pr", "python", "python2", "python3", "readelf",
    "restic", "rlwrap", "rpm", "rpmquery", "rsync", "ruby", "run-parts", "rvim",
    "scp", "screen", "script", "sed", "setarch", "sftp", "sh", "shuf", "socat",
    "soelim", "sort", "sqlite3", "ssh", "start-stop-daemon", "stdbuf", "strace",
    "strings", "sysv", "tac", "tail", "tar", "taskset", "tclsh", "tee", "tftp",
    "time", "timeout", "tmux", "ul", "unexpand", "uniq", "unshare", "unzip",
    "update-alternatives", "vi", "view", "vim", "vimdiff", "watch", "wc", "wget",
    "xargs", "xxd", "zip", "zsh",
];

/// The GTFOBins name matching `path`'s basename, if any. Distros install
/// versioned or flavoured names (`python3.12`, `perl5.38.2`, `vim.basic`), so
/// those are reduced to the base name when there is no exact match.
pub fn gtfobin_name(path: &std::path::Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    let find = |n: &str| GTFOBINS.iter().copied().find(|g| *g == n);
    let stem = name.split('.').next().unwrap_or(name);
    find(name)
        .or_else(|| find(stem))
        .or_else(|| find(stem.trim_end_matches(|c: char| c.is_ascii_digit())))
}

/// True if `path`'s basename is a known GTFOBins privesc primitive.
pub fn is_gtfobin(path: &std::path::Path) -> bool {
    gtfobin_name(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn symbolic_mode_renders_suid() {
        assert_eq!(symbolic_mode(0o4755), "rwsr-xr-x");
        assert_eq!(symbolic_mode(0o2755), "rwxr-sr-x");
        assert_eq!(symbolic_mode(0o1777), "rwxrwxrwt");
        assert_eq!(symbolic_mode(0o0644), "rw-r--r--");
    }

    #[test]
    fn octal_formats_special_bits() {
        assert_eq!(octal(0o4755), "4755");
        assert_eq!(octal(0o0644), "0644");
    }

    #[test]
    fn gtfobins_detection_by_basename() {
        assert!(is_gtfobin(Path::new("/usr/bin/find")));
        assert!(is_gtfobin(Path::new("/opt/custom/vim")));
        assert!(!is_gtfobin(Path::new("/usr/bin/passwd")));
        assert_eq!(gtfobin_name(Path::new("/usr/bin/python3.12")), Some("python3"));
        assert_eq!(gtfobin_name(Path::new("/usr/bin/perl5.38.2")), Some("perl"));
        assert_eq!(gtfobin_name(Path::new("/usr/bin/vim.basic")), Some("vim"));
    }
}
