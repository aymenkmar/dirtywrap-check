#!/bin/sh
# dirtywrap-check.sh
# Read-only vulnerability checker for CVE-2026-145930 ("Dirty Wrap")
# Linux kernel kTLS out-of-bounds write (CWE-787) -> local root privilege
# escalation / container-to-host escape.
#
# Root cause: the kTLS copy path (send()) did not account for where the
# splice/sendpage path (sendfile() on a read-only file) had left the ring
# cursor. A wraparound then writes attacker-controlled bytes into the
# *page-cache* copy of a read-only file (e.g. /usr/bin/su), giving an
# unprivileged local user root. Fixed upstream by commit 80a141905909
# ("tls: set the copy cursor before cloning plaintext").
#
# This script is PASSIVE / READ-ONLY: it inspects the running kernel
# version, the installed kernel package (where detectable), and whether
# the `tls`/`bonding` modules are loaded. It does NOT attempt to trigger
# or reproduce the bug.
#
# Usage:  curl -fsSL <raw-url>/dirtywrap-check.sh | sudo sh
#         sudo sh dirtywrap-check.sh
#
# Exit codes: 0 = patched, 1 = vulnerable, 2 = unknown/needs manual check

# ---------------------------------------------------------------------------
# Known-good reference data (update this block as vendors publish fixes)
# ---------------------------------------------------------------------------
# Upstream kernel.org stable branches: minimum patch level that contains
# the fix (commit 80a141905909, landed in stable trees 2026-12-14; mainline
# fix is in 7.4-rc6). Any x.y branch not listed below was already EOL
# before the fix shipped and never received a backport -- those must be
# upgraded to one of the branches below (or newer) to be patched.
UPSTREAM_FIXED_6_1="6.1.195"
UPSTREAM_FIXED_6_6="6.6.165"
UPSTREAM_FIXED_6_12="6.12.122"
UPSTREAM_FIXED_6_18="6.18.68"
UPSTREAM_FIXED_7_3="7.3.9"
# 7.4 and newer (mainline/rc or released) already contain the fix.

# Distro-specific patched kernel package builds, confirmed from vendor
# advisories as of 2026-12-17. uname -r on these distros does NOT follow
# upstream x.y.z numbering -- it's <upstream_major.minor>.0-<build>.<tag>,
# so these need their own comparison against the "<build>" segment.
ALMA_EL8_FIXED="553.200.2"     # kernel-4.18.0-553.200.2.el8_10
ALMA_EL9_FIXED="741.37.2"      # kernel-5.14.0-741.37.2.el9_9
ALMA_EL10_FIXED="264.27.2"     # kernel-6.12.0-264.27.2.el10_3

# Debian: package version (not uname -r) carries the real patch level.
DEBIAN_12_FIXED="6.1.195-1"    # bookworm
DEBIAN_13_FIXED="6.12.122-1"   # trixie
DEBIAN_UNSTABLE_FIXED="7.3.9-1" # sid

# Ubuntu: confirmed directly from ubuntu.com/security/CVE-2026-145930 as of
# 2026-12-17 (Ubuntu priority: High). No USN/fixed linux-image has shipped
# for ANY currently-supported release yet -- the `linux` source package is
# marked "Vulnerable" for every release below. Only releases already past
# EOL at disclosure time are "Not affected". Update this list once Canonical
# ships a fix (watch for a USN mentioning CVE-2026-145930).
UBUNTU_CONFIRMED_VULNERABLE="20.04 22.04 24.04 26.04 26.10"
UBUNTU_CONFIRMED_NOT_AFFECTED="18.04 16.04 14.04"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

# ver_ge A B -> exit 0 (true) if dotted-numeric version A >= B
ver_ge() {
    have awk || return 2
    awk -v a="$1" -v b="$2" '
        function split_ver(s, arr,    n) { n = split(s, arr, ".") ; return n }
        BEGIN {
            na = split_ver(a, va); nb = split_ver(b, vb)
            n = (na > nb) ? na : nb
            for (i = 1; i <= n; i++) {
                x = (i <= na) ? va[i] : 0
                y = (i <= nb) ? vb[i] : 0
                x += 0; y += 0
                if (x > y) { exit 0 }
                if (x < y) { exit 1 }
            }
            exit 0
        }'
}

KERNEL_NAME="$(uname -s 2>/dev/null || echo unknown)"
if [ "$KERNEL_NAME" != "Linux" ]; then
    echo "== dirtywrap-check (CVE-2026-145930 / \"Dirty Wrap\") =="
    echo "This is a Linux kernel vulnerability; detected OS: $KERNEL_NAME -- not applicable."
    echo "RESULT: NOT_APPLICABLE"
    exit 3
fi

KERNEL_RELEASE="$(uname -r 2>/dev/null || echo unknown)"
# major.minor pulled off the front, e.g. "6.12.0-264...el10_3.x86_64" -> "6.12"
MM="$(printf '%s\n' "$KERNEL_RELEASE" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
# leading dotted-numeric triplet, e.g. "6.12.0" / "6.12.122"
XYZ="$(printf '%s\n' "$KERNEL_RELEASE" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"

DISTRO_ID="unknown"
DISTRO_VER="unknown"
if [ -r /etc/os-release ]; then
    DISTRO_ID="$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | head -n1)"
    DISTRO_VER="$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"' | head -n1)"
fi

echo "== dirtywrap-check (CVE-2026-145930 / \"Dirty Wrap\") =="
echo "Host kernel release : $KERNEL_RELEASE"
echo "Detected distro      : ${DISTRO_ID} ${DISTRO_VER}"

# ---------------------------------------------------------------------------
# Container context (kernel is shared with the host either way)
# ---------------------------------------------------------------------------
IN_CONTAINER=no
if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || \
   grep -qE 'docker|kubepods|containerd|lxc' /proc/1/cgroup 2>/dev/null; then
    IN_CONTAINER=yes
    echo "Container context    : yes -- this process shares the HOST kernel."
    echo "                        The verdict below is the HOST's patch status."
    echo "                        The container-to-host escape variant ALSO"
    echo "                        requires the 'tls' module loaded on the HOST,"
    echo "                        which cannot be observed from inside a container."
fi

# ---------------------------------------------------------------------------
# tls / bonding module exposure (context only -- not the patch verdict)
# ---------------------------------------------------------------------------
TLS_LOADED=unknown
BONDING_LOADED=unknown
if have lsmod; then
    if lsmod 2>/dev/null | awk '$1=="tls"{f=1} END{exit !f}'; then TLS_LOADED=yes; else TLS_LOADED=no; fi
    if lsmod 2>/dev/null | awk '$1=="bonding"{f=1} END{exit !f}'; then BONDING_LOADED=yes; else BONDING_LOADED=no; fi
fi
echo "tls module loaded    : $TLS_LOADED"
echo "bonding module loaded: $BONDING_LOADED (can auto-load tls as a dependency)"

# ---------------------------------------------------------------------------
# Patch-status verdict
# ---------------------------------------------------------------------------
VERDICT="UNKNOWN"
DETAIL=""

upstream_family_fixed() {
    # $1 = "major.minor" -> prints the min fixed x.y.z for that family, or
    # "EOL" if that family never got a backport, or "" if family >= 7.4
    case "$1" in
        6.1)  echo "$UPSTREAM_FIXED_6_1" ;;
        6.6)  echo "$UPSTREAM_FIXED_6_6" ;;
        6.12) echo "$UPSTREAM_FIXED_6_12" ;;
        6.18) echo "$UPSTREAM_FIXED_6_18" ;;
        7.3)  echo "$UPSTREAM_FIXED_7_3" ;;
        *)
            if [ -n "$1" ] && ver_ge "$1" "7.4"; then
                echo "ALWAYS_FIXED"
            else
                echo "EOL"
            fi
            ;;
    esac
}

case "$DISTRO_ID" in
    almalinux|rhel|rocky|centos|ol)
        EL_TAG="$(printf '%s\n' "$KERNEL_RELEASE" | sed -n 's/.*\.el\([0-9][0-9_]*\)\..*/\1/p')"
        BUILD="$(printf '%s\n' "$KERNEL_RELEASE" | sed -n 's/^[0-9.]*-\([0-9][0-9.]*\)\.el.*/\1/p')"
        CAVEAT=""
        [ "$DISTRO_ID" = "almalinux" ] || CAVEAT=" (table confirmed on AlmaLinux; ${DISTRO_ID} normally ships the same RHEL-derived build numbers but verify against your vendor's own errata)"
        case "$EL_TAG" in
            8_*|8)   FIXED="$ALMA_EL8_FIXED" ;;
            9_*|9)   FIXED="$ALMA_EL9_FIXED" ;;
            10_*|10) FIXED="$ALMA_EL10_FIXED" ;;
            *) FIXED="" ;;
        esac
        if [ -n "$FIXED" ] && [ -n "$BUILD" ]; then
            if ver_ge "$BUILD" "$FIXED"; then
                VERDICT="PATCHED"; DETAIL="build $BUILD >= fixed $FIXED (el$EL_TAG)$CAVEAT"
            else
                VERDICT="VULNERABLE"; DETAIL="build $BUILD < fixed $FIXED (el$EL_TAG)$CAVEAT -- update: dnf clean metadata && dnf upgrade kernel && reboot"
            fi
        else
            VERDICT="UNKNOWN"; DETAIL="could not parse an el8/el9/el10 build+release tag out of '$KERNEL_RELEASE' -- compare manually against your vendor's advisory for CVE-2026-145930"
        fi
        ;;
    debian)
        PKG_VER=""
        if have dpkg-query; then
            PKG_VER="$(dpkg-query -W -f='${Version}' "linux-image-$KERNEL_RELEASE" 2>/dev/null)"
        fi
        case "$DISTRO_VER" in
            12) FIXED="$DEBIAN_12_FIXED" ;;
            13) FIXED="$DEBIAN_13_FIXED" ;;
            unstable|*sid*) FIXED="$DEBIAN_UNSTABLE_FIXED" ;;
            *) FIXED="" ;;
        esac
        if [ -n "$FIXED" ] && [ -n "$PKG_VER" ]; then
            if ver_ge "$PKG_VER" "$FIXED"; then
                VERDICT="PATCHED"; DETAIL="linux-image $PKG_VER >= fixed $FIXED"
            else
                VERDICT="VULNERABLE"; DETAIL="linux-image $PKG_VER < fixed $FIXED -- update: apt update && apt install linux-image-amd64 && reboot"
            fi
        else
            VERDICT="UNKNOWN"; DETAIL="could not read installed linux-image package version (package manager unavailable or Debian release '$DISTRO_VER' not in table) -- compare uname -r's upstream family against the fixed-versions table manually"
        fi
        ;;
    ubuntu)
        case " $UBUNTU_CONFIRMED_VULNERABLE " in
            *" $DISTRO_VER "*)
                VERDICT="VULNERABLE"
                DETAIL="Ubuntu's own CVE tracker (ubuntu.com/security/CVE-2026-145930, checked 2026-12-17) lists the 'linux' source package as Vulnerable for $DISTRO_VER with no USN/fixed linux-image published yet (Ubuntu priority: High). Apply the interim tls-module mitigation below and watch for a USN mentioning this CVE -- re-run this script after installing it and rebooting."
                ;;
            *)
                case " $UBUNTU_CONFIRMED_NOT_AFFECTED " in
                    *" $DISTRO_VER "*)
                        VERDICT="PATCHED"
                        DETAIL="Ubuntu's own CVE tracker lists $DISTRO_VER as Not affected (release predates the vulnerable code / already EOL)"
                        ;;
                    *)
                        VERDICT="UNKNOWN"
                        DETAIL="Ubuntu release '$DISTRO_VER' wasn't in this script's confirmed snapshot of ubuntu.com/security/CVE-2026-145930 -- check that page directly"
                        ;;
                esac
                ;;
        esac
        ;;
    sles|opensuse*|sle-micro)
        VERDICT="UNKNOWN"
        DETAIL="no vendor-confirmed patched build for ${DISTRO_ID} was available as of 2026-12-17 (advisory was pending) -- check your distro's own security tracker for CVE-2026-145930 rather than trusting this script's upstream table, since ${DISTRO_ID} kernel versioning does not track upstream x.y.z numbers 1:1"
        ;;
    *)
        # Generic fallback: vanilla/self-compiled kernels, Amazon Linux,
        # Fedora, Arch, openSUSE Tumbleweed, etc. that DO track upstream
        # x.y.z numbering directly in uname -r.
        if [ -n "$MM" ]; then
            FAMILY_STATUS="$(upstream_family_fixed "$MM")"
            case "$FAMILY_STATUS" in
                ALWAYS_FIXED)
                    VERDICT="PATCHED"; DETAIL="kernel family $MM is >= 7.4, which already includes the upstream fix"
                    ;;
                EOL)
                    VERDICT="VULNERABLE"; DETAIL="kernel family $MM predates 6.1 or falls in a stable branch that was already EOL before 2026-12-14 and never received this backport -- upgrade to a maintained branch (6.1.195+, 6.6.165+, 6.12.122+, 6.18.68+, 7.3.9+, or 7.4+)"
                    ;;
                "")
                    VERDICT="UNKNOWN"; DETAIL="could not evaluate kernel family $MM"
                    ;;
                *)
                    if [ -n "$XYZ" ]; then
                        if ver_ge "$XYZ" "$FAMILY_STATUS"; then
                            VERDICT="PATCHED"; DETAIL="$XYZ >= fixed $FAMILY_STATUS"
                        else
                            VERDICT="VULNERABLE"; DETAIL="$XYZ < fixed $FAMILY_STATUS -- upgrade kernel to at least $FAMILY_STATUS and reboot"
                        fi
                    else
                        VERDICT="UNKNOWN"; DETAIL="kernel release '$KERNEL_RELEASE' did not parse as upstream x.y.z -- this distro likely uses its own build numbering; compare manually"
                    fi
                    ;;
            esac
        else
            VERDICT="UNKNOWN"; DETAIL="could not parse kernel version out of '$KERNEL_RELEASE'"
        fi
        ;;
esac

echo ""
echo "Verdict detail       : $DETAIL"
echo ""

if [ "$VERDICT" = "VULNERABLE" ]; then
    echo "Interim mitigation (until rebooted into a patched kernel):"
    echo "  Do NOT use this on hosts with bonded network interfaces -- it will"
    echo "  drop the bond, and it will not come back while the rule is in place."
    echo "    echo \"install tls /bin/false\" | sudo tee /etc/modprobe.d/dirtywrap.conf"
    echo "    sudo modprobe -r bonding tls 2>/dev/null"
    echo "    lsmod | grep -w tls   # should print nothing"
    echo "  'blacklist tls' alone is NOT enough -- 'bonding' can pull tls back in."
    echo "  Remove the workaround after the patched kernel is running:"
    echo "    sudo rm -f /etc/modprobe.d/dirtywrap.conf"
    echo ""
fi

echo "RESULT: $VERDICT"

case "$VERDICT" in
    PATCHED) exit 0 ;;
    VULNERABLE) exit 1 ;;
    *) exit 2 ;;
esac
