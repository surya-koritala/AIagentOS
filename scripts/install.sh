#!/usr/bin/env bash
# Starlings — install the prebuilt Linux CLI archive without sudo.
#
# Download this file, read it, then run it. Do not pipe it into a shell:
#
#   curl --proto '=https' --tlsv1.2 -fsSLO \
#     https://raw.githubusercontent.com/surya-koritala/AIagentOS/main/scripts/install.sh
#   bash install.sh
#
# What it does, in order:
#   1. detects the operating system, CPU architecture and C library;
#   2. downloads `starlings-<tag>-<target>.zip` and `SHA256SUMS` for one release;
#   3. refuses to continue unless the archive's SHA-256 is the one listed;
#   4. verifies the Sigstore signature of `SHA256SUMS` when `cosign` is installed;
#   5. checks the archive holds exactly the expected binaries, and copies them
#      to `<prefix>/bin` (default `~/.local/bin`).
# Nothing downloaded is executed before step 3 (and 4, when it applies) passed.
#
# See docs/QUICKSTART.md for the two commands that follow installation.
set -euo pipefail

# GitHub repository that publishes the releases. The repository is being
# renamed to `starlings`; change this default (or export STARLINGS_REPO) when
# that happens. GitHub redirects release downloads after a rename, but the
# Sigstore certificate identity below is built from this value and must match
# the name the release workflow ran under.
STARLINGS_REPO="${STARLINGS_REPO:-surya-koritala/AIagentOS}"

# Binaries every release archive contains, exactly. Keep in step with
# BINARIES in scripts/build_cli_archive.py (scripts/tests/test_install_sh.py
# fails when they differ).
EXPECTED_BINARIES="starlings starlings-code starlings-server starlings-tui starlingsctl"

# Release binaries are built on Ubuntu 22.04 and link against its glibc.
MIN_GLIBC="2.35"
MAX_ARCHIVE_BYTES=$((512 * 1024 * 1024))

PROGRAM="install.sh"
version=""
prefix="${STARLINGS_PREFIX:-${HOME:-}/.local}"
base_url="${STARLINGS_INSTALL_BASE_URL:-}"
signature_mode="auto"
action="install"
dry_run=0
workdir=""

usage() {
    cat <<EOF
Usage: $PROGRAM [OPTIONS]

Install the prebuilt Starlings command-line binaries for Linux.

OPTIONS:
  --version <TAG>      Release tag to install, for example v0.4.0
                       (default: the latest published release)
  --prefix <DIR>       Install under <DIR>/bin (default: ~/.local)
  --dry-run            Print what would be downloaded and written; change nothing
  --uninstall          Remove the binaries a previous run installed under the prefix
  --from-source        Build with cargo from the checkout this script is in
                       instead of downloading (needs the Rust toolchain)
  --signature <MODE>   auto (default): verify with cosign when it is installed;
                       require: fail when cosign is missing; skip: checksum only
  --base-url <URL>     Download from <URL>/<TAG>/ instead of GitHub Releases
                       (https://, file://, or http:// on loopback; needs --version)
  -h, --help           Print this help

ENVIRONMENT:
  STARLINGS_REPO              owner/name of the publishing repository
                              (currently $STARLINGS_REPO)
  STARLINGS_PREFIX            same as --prefix
  STARLINGS_INSTALL_BASE_URL  same as --base-url
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}
usage_error() {
    printf 'error: %s\n\n' "$*" >&2
    usage >&2
    exit 2
}

cleanup() {
    if [ -n "$workdir" ] && [ -d "$workdir" ]; then
        rm -rf -- "$workdir"
    fi
}
trap cleanup EXIT

need_value() {
    [ "$#" -ge 2 ] || usage_error "$1 needs a value"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            need_value "$@"
            version="$2"
            shift 2
            ;;
        --version=*)
            version="${1#*=}"
            shift
            ;;
        --prefix)
            need_value "$@"
            prefix="$2"
            shift 2
            ;;
        --prefix=*)
            prefix="${1#*=}"
            shift
            ;;
        --base-url)
            need_value "$@"
            base_url="$2"
            shift 2
            ;;
        --base-url=*)
            base_url="${1#*=}"
            shift
            ;;
        --signature)
            need_value "$@"
            signature_mode="$2"
            shift 2
            ;;
        --signature=*)
            signature_mode="${1#*=}"
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        --uninstall)
            action="uninstall"
            shift
            ;;
        --from-source)
            action="source"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage_error "unrecognized argument '$1'"
            ;;
    esac
done

case "$signature_mode" in
    auto | require | skip) ;;
    *) usage_error "--signature must be auto, require or skip" ;;
esac
case "$STARLINGS_REPO" in
    */*/* | /* | */ | *[!A-Za-z0-9._/-]*) die "STARLINGS_REPO must look like owner/name, got '$STARLINGS_REPO'" ;;
    */*) ;;
    *) die "STARLINGS_REPO must look like owner/name, got '$STARLINGS_REPO'" ;;
esac
if [ -n "$version" ]; then
    case "$version" in
        v[0-9]*) ;;
        *) usage_error "--version must be a release tag such as v0.4.0, got '$version'" ;;
    esac
    case "$version" in
        *[!A-Za-z0-9._+-]*) usage_error "--version contains unsupported characters: '$version'" ;;
    esac
fi
[ -n "$prefix" ] || die "no install prefix: HOME is unset, pass --prefix <DIR>"
case "$prefix" in
    /*) ;;
    *) die "--prefix must be an absolute path, got '$prefix'" ;;
esac
prefix="${prefix%/}"
[ -n "$prefix" ] || die "refusing to install into the filesystem root"
bin_dir="$prefix/bin"
manifest_dir="$prefix/share/starlings"
manifest="$manifest_dir/install-manifest"

have() { command -v "$1" >/dev/null 2>&1; }

sha256_of() {
    if have sha256sum; then
        sha256sum -- "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 -- "$1" | cut -d' ' -f1
    else
        die "need sha256sum or shasum to verify the download; install coreutils and retry"
    fi
}

# ---------------------------------------------------------------- uninstall --

uninstall() {
    local removed=0 name path
    if [ "$dry_run" -eq 1 ]; then
        say "Dry run: nothing will be removed."
    fi
    for name in $EXPECTED_BINARIES; do
        path="$bin_dir/$name"
        if [ -f "$path" ] || [ -L "$path" ]; then
            if [ "$dry_run" -eq 1 ]; then
                say "would remove $path"
            else
                rm -f -- "$path"
                say "removed $path"
            fi
            removed=$((removed + 1))
        fi
    done
    if [ -f "$manifest" ]; then
        if [ "$dry_run" -eq 1 ]; then
            say "would remove $manifest"
        else
            rm -f -- "$manifest"
            rmdir -- "$manifest_dir" 2>/dev/null || true
        fi
    fi
    if [ "$removed" -eq 0 ]; then
        say "No Starlings binaries found under $bin_dir; nothing to remove."
    fi
    say "Configuration and data were left in place:"
    say "  ${XDG_CONFIG_HOME:-${HOME:-~}/.config}/starlings   (configuration, key file)"
    say "  ${XDG_DATA_HOME:-${HOME:-~}/.local/share}/starlings   (database, checkpoints)"
    say "Delete those directories yourself if you no longer want them."
}

# --------------------------------------------------------- platform support --

detect_target() {
    local os machine libc
    os="${STARLINGS_INSTALL_TEST_OS:-$(uname -s)}"
    machine="${STARLINGS_INSTALL_TEST_ARCH:-$(uname -m)}"
    if [ "$os" != "Linux" ]; then
        die "no prebuilt archive for $os: this installer supports Linux only.
  Build from source instead: cargo install --locked --path crates/cli
  (see docs/QUICKSTART.md, \"Build from source\")."
    fi
    case "$machine" in
        x86_64 | amd64) arch="x86_64" ;;
        aarch64 | arm64) arch="aarch64" ;;
        *)
            die "no prebuilt archive for CPU architecture '$machine' (supported: x86_64, aarch64).
  Build from source instead: cargo install --locked --path crates/cli"
            ;;
    esac
    libc="${STARLINGS_INSTALL_TEST_LIBC:-$(detect_libc)}"
    case "$libc" in
        glibc-*)
            if ! version_at_least "${libc#glibc-}" "$MIN_GLIBC"; then
                die "this system has glibc ${libc#glibc-}; the prebuilt binaries need glibc $MIN_GLIBC or newer
  (they are built on Ubuntu 22.04). Build from source instead:
  cargo install --locked --path crates/cli"
            fi
            ;;
        musl)
            die "this system uses the musl C library (for example Alpine); the prebuilt
  binaries are linked against glibc and will not run here.
  Build from source instead: cargo install --locked --path crates/cli"
            ;;
        *)
            warn "could not determine the C library; continuing on the assumption of glibc >= $MIN_GLIBC"
            ;;
    esac
    target="${arch}-unknown-linux-gnu"
}

detect_libc() {
    local reported
    if have getconf && reported="$(getconf GNU_LIBC_VERSION 2>/dev/null)"; then
        # "glibc 2.39"
        say "glibc-${reported##* }"
        return
    fi
    if have ldd && ldd --version 2>&1 | grep -qi musl; then
        say "musl"
        return
    fi
    if ls /lib/ld-musl-* >/dev/null 2>&1; then
        say "musl"
        return
    fi
    say "unknown"
}

# version_at_least <have> <need>: dotted numeric comparison.
version_at_least() {
    local have_major have_minor need_major need_minor
    have_major="${1%%.*}"
    have_minor="${1#*.}"
    have_minor="${have_minor%%.*}"
    need_major="${2%%.*}"
    need_minor="${2#*.}"
    need_minor="${need_minor%%.*}"
    case "$have_major$have_minor" in
        *[!0-9]* | "") return 0 ;; # unparseable: do not block
    esac
    [ "$have_major" -gt "$need_major" ] ||
        { [ "$have_major" -eq "$need_major" ] && [ "$have_minor" -ge "$need_minor" ]; }
}

# ----------------------------------------------------------------- download --

# Transport rules: HTTPS for anything remote. file:// and loopback http://
# exist for mirrors on the same machine and for the offline tests.
check_base_url() {
    case "$1" in
        https://* | file:///*) ;;
        http://127.0.0.1[:/]* | http://localhost[:/]* | http://\[::1\][:/]*) ;;
        http://*) die "refusing plain http:// download from a non-loopback host: $1" ;;
        *) die "--base-url must start with https://, file:/// or loopback http://, got '$1'" ;;
    esac
}

fetch() {
    # fetch <url> <destination>
    local url="$1" destination="$2" protocols
    case "$url" in
        https://*) protocols="=https" ;;
        file://*) protocols="=file" ;;
        *) protocols="=http" ;;
    esac
    curl --proto "$protocols" --tlsv1.2 --fail --silent --show-error --location \
        --proto-redir "=https" --retry 3 --max-filesize "$MAX_ARCHIVE_BYTES" \
        --output "$destination" "$url"
}

resolve_latest() {
    # GitHub answers /releases/latest with a redirect to /releases/tag/<tag>.
    local effective
    effective="$(curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
        --output /dev/null --write-out '%{url_effective}' \
        "https://github.com/${STARLINGS_REPO}/releases/latest")" ||
        die "could not look up the latest release of ${STARLINGS_REPO}.
  Check the network connection, or name a release: --version <TAG>"
    case "$effective" in
        */releases/tag/v[0-9]*) say "${effective##*/}" ;;
        *)
            die "${STARLINGS_REPO} has no published release yet.
  Build from source instead: cargo install --locked --path crates/cli
  (see docs/QUICKSTART.md, \"Build from source\")."
            ;;
    esac
}

# expected_sha256 <manifest> <file name>: the one digest listed for the name.
expected_sha256() {
    local manifest_file="$1" name="$2" line digest listed found=""
    while IFS= read -r line || [ -n "$line" ]; do
        digest="${line%%  *}"
        listed="${line#*  }"
        listed="${listed#./}"
        if [ "$listed" = "$name" ]; then
            [ -z "$found" ] || die "SHA256SUMS lists $name more than once; refusing to install"
            found="$digest"
        fi
    done <"$manifest_file"
    [ -n "$found" ] || die "SHA256SUMS does not list $name; refusing to install"
    case "$found" in
        *[!0-9a-f]*) die "SHA256SUMS has a malformed digest for $name; refusing to install" ;;
    esac
    [ "${#found}" -eq 64 ] || die "SHA256SUMS has a malformed digest for $name; refusing to install"
    say "$found"
}

verify_signature() {
    # verify_signature <checksum manifest> <release url>
    local sums="$1" release_url="$2" workflow identity bundle="$1.sigstore.json"
    if [ "$signature_mode" = "skip" ]; then
        say "Signature check skipped (--signature skip); only the SHA-256 was verified."
        return
    fi
    if ! have cosign; then
        if [ "$signature_mode" = "require" ]; then
            die "--signature require was given but cosign is not installed.
  Install it from https://docs.sigstore.dev/cosign/system_config/installation/ and retry."
        fi
        say "cosign is not installed: the Sigstore signature was NOT checked."
        say "  The SHA-256 check detects a corrupted download, not a replaced release."
        say "  Install cosign and re-run with --signature require to verify the publisher."
        return
    fi
    # Stable tags are signed by release.yml; release candidates are re-signed
    # by the Phase 1 promotion workflow (docs/LINUX_CLI_RC.md).
    case "$version" in
        *-rc.*) workflow="phase1-promotion-qualification.yml" ;;
        *) workflow="release.yml" ;;
    esac
    identity="https://github.com/${STARLINGS_REPO}/.github/workflows/${workflow}@refs/tags/${version}"
    fetch "$release_url/SHA256SUMS.sigstore.json" "$bundle" ||
        die "cosign is installed but the release has no SHA256SUMS.sigstore.json; refusing to install.
  Pass --signature skip to accept checksum-only verification."
    cosign verify-blob \
        --bundle "$bundle" \
        --certificate-identity "$identity" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$sums" >/dev/null 2>"$workdir/cosign.log" || {
        cat "$workdir/cosign.log" >&2
        die "Sigstore verification of SHA256SUMS failed for identity
  $identity
  Nothing was installed."
    }
    say "Sigstore signature of SHA256SUMS verified ($workflow@$version)."
}

# extract <archive> <directory>: exactly the expected flat entries, or refuse.
extract() {
    local archive="$1" destination="$2" listing expected name
    if have unzip; then
        listing="$(unzip -Z1 -- "$archive" | LC_ALL=C sort)" || die "the downloaded archive is not a readable zip file"
    elif have python3; then
        listing="$(python3 -I -c 'import sys, zipfile
print("\n".join(sorted(zipfile.ZipFile(sys.argv[1]).namelist())))' "$archive")" ||
            die "the downloaded archive is not a readable zip file"
    else
        die "need unzip (or python3) to unpack the archive; install unzip and retry"
    fi
    expected="$(printf '%s\n' $EXPECTED_BINARIES | LC_ALL=C sort)"
    if [ "$listing" != "$expected" ]; then
        die "the archive does not contain exactly the expected binaries; refusing to install.
  expected: $(printf '%s ' $expected)
  found:    $(printf '%s ' $listing)"
    fi
    if have unzip; then
        unzip -q -- "$archive" -d "$destination"
    else
        python3 -I -c 'import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$archive" "$destination"
    fi
    for name in $EXPECTED_BINARIES; do
        if [ ! -f "$destination/$name" ] || [ -L "$destination/$name" ]; then
            die "archive entry $name is not a regular file; refusing to install"
        fi
    done
}

# ------------------------------------------------------------------ install --

place_binaries() {
    # place_binaries <source directory> <label for the manifest>
    local source="$1" label="$2" name staged
    mkdir -p -- "$bin_dir" "$manifest_dir"
    for name in $EXPECTED_BINARIES; do
        [ -f "$source/$name" ] || continue
        staged="$bin_dir/.$name.starlings-install.$$"
        cp -- "$source/$name" "$staged"
        chmod 0755 "$staged"
        mv -f -- "$staged" "$bin_dir/$name"
        say "installed $bin_dir/$name"
    done
    {
        say "version=$label"
        say "repository=$STARLINGS_REPO"
        for name in $EXPECTED_BINARIES; do
            [ -f "$bin_dir/$name" ] && say "file=$bin_dir/$name"
        done
    } >"$manifest"
}

after_install() {
    local reported
    reported="$("$bin_dir/starlings" --version 2>&1)" ||
        die "the installed binary does not run on this system:
  $reported
  Remove it with: $PROGRAM --uninstall --prefix $prefix"
    say ""
    say "Installed: $reported"
    case ":${PATH:-}:" in
        *":$bin_dir:"*) ;;
        *)
            say ""
            say "$bin_dir is not on your PATH. Add it for this and future shells:"
            say "  export PATH=\"$bin_dir:\$PATH\""
            ;;
    esac
    if ! have bwrap; then
        say ""
        say "Note: bubblewrap (bwrap) is not installed. Starlings works without it, but an"
        say "agent can then only read and edit files in its workspace: with"
        say "[sandbox] isolation = \"process\" every command is refused rather than run"
        say "unconfined. Install the 'bubblewrap' package to let agents run commands."
    fi
    say ""
    say "Next:"
    say "  1. Point Starlings at a model   (docs/QUICKSTART.md, step 2)"
    say "  2. starlings models             (lists the models the endpoint reports)"
    say "  3. starlings -c \"summarize the README in this directory\""
    say ""
    say "Uninstall with: $PROGRAM --uninstall --prefix $prefix"
}

install_from_source() {
    local script_dir root
    script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    root="$(dirname -- "$script_dir")"
    [ -f "$root/crates/cli/Cargo.toml" ] ||
        die "--from-source must be run from a Starlings checkout (expected $root/crates/cli/Cargo.toml).
  git clone https://github.com/${STARLINGS_REPO}.git and run scripts/install.sh --from-source there."
    if [ "$dry_run" -eq 1 ]; then
        say "Dry run: nothing will be built or written."
        say "would run: cargo install --locked --path $root/crates/cli --root $prefix"
        say "would install: $bin_dir/starlings $bin_dir/starlings-server $bin_dir/starlingsctl"
        return
    fi
    have cargo || die "cargo is not installed. Install the Rust toolchain from https://rustup.rs and retry."
    cargo install --locked --path "$root/crates/cli" --root "$prefix"
    mkdir -p -- "$manifest_dir"
    {
        say "version=source"
        say "repository=$STARLINGS_REPO"
        for name in $EXPECTED_BINARIES; do
            [ -f "$bin_dir/$name" ] && say "file=$bin_dir/$name"
        done
    } >"$manifest"
    after_install
}

install_release() {
    local archive_name release_url expected actual size
    detect_target
    have curl || {
        [ "$dry_run" -eq 1 ] || die "curl is required to download the release; install curl and retry"
    }
    if [ -n "$base_url" ]; then
        check_base_url "$base_url"
        [ -n "$version" ] || usage_error "--base-url needs an explicit --version <TAG>"
    fi
    if [ -z "$version" ]; then
        if [ "$dry_run" -eq 1 ]; then
            say "Dry run: nothing will be downloaded or written."
            say "would look up the latest release of https://github.com/${STARLINGS_REPO}"
            say "would download starlings-<latest tag>-${target}.zip and SHA256SUMS"
            say "would verify the archive's SHA-256 against SHA256SUMS before unpacking"
            say "would install into $bin_dir: $EXPECTED_BINARIES"
            return
        fi
        version="$(resolve_latest)"
    fi
    archive_name="starlings-${version}-${target}.zip"
    if [ -n "$base_url" ]; then
        release_url="${base_url%/}/${version}"
    else
        release_url="https://github.com/${STARLINGS_REPO}/releases/download/${version}"
    fi
    if [ "$dry_run" -eq 1 ]; then
        say "Dry run: nothing will be downloaded or written."
        say "would download $release_url/$archive_name"
        say "would download $release_url/SHA256SUMS"
        say "would verify the archive's SHA-256 against SHA256SUMS before unpacking"
        case "$signature_mode" in
            skip) say "would skip the Sigstore signature check (--signature skip)" ;;
            require) say "would require a valid Sigstore signature of SHA256SUMS (cosign)" ;;
            auto) say "would verify the Sigstore signature of SHA256SUMS if cosign is installed" ;;
        esac
        say "would install into $bin_dir: $EXPECTED_BINARIES"
        say "would record the installation in $manifest"
        return
    fi

    workdir="$(mktemp -d "${TMPDIR:-/tmp}/starlings-install.XXXXXXXX")"
    say "Downloading Starlings $version for $target ..."
    fetch "$release_url/SHA256SUMS" "$workdir/SHA256SUMS" ||
        die "could not download $release_url/SHA256SUMS
  Check that release $version exists and publishes Linux CLI archives:
  https://github.com/${STARLINGS_REPO}/releases
  Or build from source: cargo install --locked --path crates/cli"
    fetch "$release_url/$archive_name" "$workdir/$archive_name" ||
        die "could not download $release_url/$archive_name
  Release $version may not publish an archive for $target.
  Or build from source: cargo install --locked --path crates/cli"

    size="$(wc -c <"$workdir/$archive_name")"
    [ "$size" -gt 0 ] || die "the downloaded archive is empty; refusing to install"
    expected="$(expected_sha256 "$workdir/SHA256SUMS" "$archive_name")"
    actual="$(sha256_of "$workdir/$archive_name")"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for $archive_name; refusing to install.
  expected: $expected
  actual:   $actual
  The download is corrupt or was altered. Nothing was installed."
    fi
    say "SHA-256 verified: $actual"
    verify_signature "$workdir/SHA256SUMS" "$release_url"

    mkdir "$workdir/unpacked"
    extract "$workdir/$archive_name" "$workdir/unpacked"
    place_binaries "$workdir/unpacked" "$version"
    after_install
}

case "$action" in
    uninstall) uninstall ;;
    source) install_from_source ;;
    install) install_release ;;
esac
