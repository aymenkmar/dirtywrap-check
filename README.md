# dirtywrap-check

Read-only shell scanner for **CVE-2026-145930 ("Dirty Wrap")**, a Linux kernel
kTLS out-of-bounds write (CWE-787) that lets an unprivileged local user
overwrite the page-cache copy of a read-only file (e.g. `/usr/bin/su`),
leading to local root / container-to-host escape. CVSS 7.8.

Root cause: the kTLS `send()` copy path didn't account for where the
`sendfile()`/splice path had left the ring cursor. A wraparound writes
attacker-controlled bytes into a spliced page-cache page instead of a fresh
buffer. Fixed upstream by commit
[`80a141905909`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=80a141905909ae1f46938180e7fb8c7291363c9a)
("tls: set the copy cursor before cloning plaintext").

Affects kernels v4.20 (Dec 2018) through pre-2026-12-14 stable, including
distro backports. Fixed upstream in 6.1.195, 6.6.165, 6.12.122, 6.18.68,
7.3.9, and mainline 7.4-rc6+.

This script is **passive**: it inspects the running kernel version, the
installed kernel package where detectable, and whether the `tls`/`bonding`
modules are loaded. It does **not** attempt to trigger or reproduce the bug.

## Usage

```sh
curl -fsSL https://raw.githubusercontent.com/aymenkmar/dirtywrap-check/master/dirtywrap-check.sh | sudo sh
```

or locally:

```sh
sudo sh dirtywrap-check.sh
```

## Output

A single `RESULT:` line at the end:

- `PATCHED` (exit 0) — running kernel is at or above the fixed version for
  its branch/distro.
- `VULNERABLE` (exit 1) — running kernel predates the fix; prints an
  upgrade command and an interim mitigation (blocking the `tls` module).
- `UNKNOWN` (exit 2) — couldn't confirm either way (e.g. no vendor-confirmed
  patched build yet for that distro, or the kernel release string didn't
  parse) — check the vendor's own advisory.
- `NOT_APPLICABLE` (exit 3) — not running on Linux.

## Distro coverage

| Distro | Method |
|---|---|
| AlmaLinux 8/9/10 | confirmed patched build numbers (`el8_10`/`el9_9`/`el10_3`) |
| RHEL / Rocky / CentOS / Oracle Linux | same table as AlmaLinux (RHEL-derived build numbers) — verify against your vendor's own errata |
| Debian 12 (bookworm) / 13 (trixie) / unstable | installed `linux-image` package version |
| Ubuntu / SUSE / openSUSE | no vendor-confirmed patched build yet as of 2026-12-17 — reported as `UNKNOWN`, check your distro's security tracker |
| Everything else (vanilla/self-compiled kernels, Fedora, Arch, Amazon Linux, etc.) | generic upstream `x.y.z` version comparison against the fixed-versions table |

Update the version tables at the top of the script as vendors publish their
own fixed builds.

## Interim mitigation (until reboot into a patched kernel)

```sh
echo "install tls /bin/false" | sudo tee /etc/modprobe.d/dirtywrap.conf
sudo modprobe -r bonding tls
lsmod | grep -w tls   # should print nothing
```

`blacklist tls` alone is **not** enough — `bonding` can pull `tls` back in
as a dependency. **Do not apply this on hosts using bonded network
interfaces** — it will take the bond down and it won't come back while the
rule is in place. Remove the workaround (`rm /etc/modprobe.d/dirtywrap.conf`)
once the patched kernel is running.

## See also

- [node2shell-check](https://github.com/aymenkmar/node2shell-check) — same
  approach, for CVE-2026-111497 (Node.js/Bun Brotli decoder OOB write).
