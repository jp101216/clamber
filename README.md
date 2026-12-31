# clamber

**Linux privilege-escalation enumeration engine.**

`clamber` enumerates local privilege-escalation exposure on a host and reports
each misconfiguration with a severity, an exploitability score, the MITRE ATT&CK
technique it maps to, concrete evidence, and a remediation. It is a read-only
auditing tool for **authorized** assessments and system hardening.

It is a single binary that makes **one filesystem pass**, produces structured
output you can diff and pipe, and uses a deterministic scoring model so a long
report sorts itself by what is most likely to matter.

> clamber **detects and reports** conditions. It never exploits them, never
> modifies the system, and reads no secret material — it checks *accessibility*
> (can this user read/write this?), not contents. Run it only on systems you own
> or are authorized to assess.

---

## Highlights

- **Single-pass filesystem index.** SUID/SGID, world-writable, and file-capability
  checks all consume one traversal. Cost is ~O(files), not O(files × checks).
- **Exploitability scoring.** `score = severity_base × confidence_multiplier`,
  clamped to 0–100. "Confirmed" means the access was verified for
  this user, not that the path was exploited.
- **MITRE ATT&CK mapping** (v20): T1548.*, T1574.*, T1053.*, T1543.002,
  T1552.*, T1611, T1068 and others.
- **Three renderers:** colorized terminal, structured JSON (for pipelines and
  scan-diffing), and Markdown (drops straight into an engagement writeup).
- **CI-friendly exit codes:** `2` if any critical, `1` if any high, else `0`.
- **Low-noise by design:** expected system SUID binaries are collapsed; sticky
  scratch dirs and user homes are excluded from world-writable results; sudo is
  parsed from readable files rather than invoked (no auth-log noise) unless you
  opt in with `--use-sudo`.
- **Single binary, about 1 MB.** The default build links glibc; build the musl
  target below for a fully static one.
- **Access decided by the kernel.** Writability uses `faccessat(2)` on the
  resolved target, so symlinks, ACLs and read-only mounts are handled.

## Checks (Linux)

| Check | Category | Example finding | ATT&CK |
|---|---|---|---|
| `linux.suid_sgid` | SUID/SGID | writable SUID-root binary; SUID GTFOBins primitive | T1548.001 |
| `linux.capabilities` | File Capabilities | `cap_setuid` / `cap_dac_read_search` on a binary | T1548 |
| `linux.sudo` | Sudo | `NOPASSWD: ALL`; `env_keep` keeps `LD_PRELOAD` | T1548.003 |
| `linux.writable_path` | PATH Hijacking | writable `$PATH` dir preceding system dirs; `.` in PATH | T1574.007 |
| `linux.cron` | Scheduled Jobs | writable cron-invoked script; writable cron definition | T1053.003 |
| `linux.systemd` | Systemd Units | writable `.service`/`.timer` or writable `ExecStart` target | T1543.002 / T1053.006 |
| `linux.world_writable` | World-Writable | world-writable executables/files/dirs under system roots | T1574 |
| `linux.credentials` | Credentials | readable `/etc/shadow`; writable `/etc/passwd`; other users' private keys | T1003.008 / T1552.* |
| `linux.containers` | Containers | writable Docker/LXD socket; in-container detection | T1611 |
| `linux.groups` | Group Membership | membership in `docker`, `lxd`, `disk`, `shadow`, … | T1611 / T1548 |
| `linux.nfs` | Network Shares | export with `no_root_squash` | T1548.001 |
| `linux.kernel` | Kernel / OS | kernel/distro report; aging-kernel advisory pointer | T1068 |

The kernel check is deliberately informational: it reports the version and points
you at vendor advisories. It does **not** match an exploit database, name CVEs, or
suggest exploits — version triage is left to the operator.

## Build

Requires a recent stable Rust toolchain.

```sh
cargo build --release
# binary at target/release/clamber
```

Cross-compile (example, static musl for dropping onto a target):

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Usage

```sh
clamber                      # full scan of / with the terminal report
clamber --min-severity high  # only high/critical
clamber -f json -o scan.json # structured output to a file
clamber -f markdown -o report.md
clamber --root /opt --root /srv --max-depth 6   # scope the filesystem walk
clamber --no-walk            # skip the FS walk; run only targeted checks (fast)
clamber --use-sudo           # also run `sudo -n -l` to enumerate sudo rights
CLAMBER_TRACE=1 clamber      # per-check timing + finding counts on stderr
```

### Options

| Flag | Meaning |
|---|---|
| `-f, --format <terminal\|json\|markdown>` | output format (default: terminal) |
| `-o, --output <FILE>` | write report to a file instead of stdout |
| `-r, --root <DIR>` | root to walk (repeatable; default `/`) |
| `--max-depth <N>` | cap the walk depth |
| `--no-walk` | skip the filesystem walk entirely |
| `--use-sudo` | additionally run `sudo -n -l` (non-interactive) |
| `--min-severity <LEVEL>` | filter findings below this severity |
| `--no-color` | disable ANSI colors |

## Scoring model

```
base:        INFO 5 · LOW 25 · MEDIUM 50 · HIGH 75 · CRITICAL 92
confidence:  low ×0.55 · medium ×0.78 · high ×0.92 · confirmed ×1.0
score = clamp(0..=100, base × confidence)
```

Findings are sorted by score descending, then severity, then category. The model
is intentionally simple and deterministic so results are stable across runs and
comparable across hosts.

## JSON shape

```json
{
  "tool": "clamber",
  "version": "0.1.2",
  "host": { "hostname": "...", "os": "...", "kernel": "...", "user": "...", "uid": 0, "is_root": false },
  "findings": [
    {
      "check_id": "linux.suid_sgid",
      "title": "SUID-root GTFOBins primitive: find",
      "severity": "HIGH",
      "confidence": "HIGH",
      "category": "suid_sgid",
      "attack": [{ "id": "T1548.001", "name": "..." }],
      "description": "...",
      "evidence": ["/opt/lab/find [4755 rwsr-xr-x]"],
      "remediation": "...",
      "references": ["https://gtfobins.github.io/gtfobins/find/"],
      "score": 69.0
    }
  ],
  "summary": { "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 3 },
  "checks_run": 12, "files_scanned": 265657, "dirs_scanned": 33405,
  "walk_errors": 29, "duration_ms": 771
}
```

## Architecture

```
main → cli → engine::scan
                 ├── sysinfo::gather        host facts + identity + $PATH
                 ├── fsindex::build         ONE filesystem pass → shared buckets
                 └── engine::run            drive every Check, score, sort
checks/                                     trait Check { id, name, run(&ctx) }
  linux/   12 checks
  windows/ placeholder, does not build yet
  macos/   placeholder, does not build yet
report/   terminal · json · markdown
```

Adding a check is one file implementing `Check` and one line in the platform
registry. The finding model, scoring, and renderers are all platform-agnostic,
so porting to Windows/macOS means adding a host/index backend plus the
platform-specific checks (each placeholder module lists what is planned).

## Platform status

- **Linux** — 12 checks implemented; tested on one Ubuntu 24.04 host so far.
- **macOS** — planned. Does not compile yet; the filesystem index uses
  Linux-only calls.
- **Windows** — planned. Does not compile yet; it needs its own host and registry
  backend.

## Changelog

**0.1.2**
- World-writable findings are tagged T1574 (Hijack Execution Flow) instead of
  T1222.002, which covers an attacker changing permissions.
- Described as a Linux tool: macOS and Windows builds do not compile yet.

**0.1.1**
- Fixed false positives: symlinked and masked systemd units, and files reached
  through symlinks, were reported as writable. Findings were also doubled where
  `/lib` links to `/usr/lib`.
- Writable SUID-root binary lowered from Critical: Linux clears the SUID bit on
  an unprivileged write.
- Writable cron definitions lowered to Medium: Debian's cron ignores files that
  are group- or other-writable.
- Sudo: `NOPASSWD` rules for specific commands no longer match as `ALL`.
- GTFOBins matching handles versioned names such as `python3.12`.
- Container groups drop to low confidence when no daemon socket is present.

## Responsible use

clamber is an auditing tool. Use it only where you have explicit authorization.
It makes no changes and performs no exploitation; findings are observations and
remediation guidance for defenders and authorized assessors.

## License

MIT — see [LICENSE](LICENSE).

Credits: GTFOBins (https://gtfobins.github.io), the reference for the
hand-curated binary list; MITRE ATT&CK (https://attack.mitre.org) for technique mappings.
