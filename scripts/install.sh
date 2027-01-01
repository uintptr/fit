#!/bin/bash
# Installs the latest release of fit, or upgrades to it:
#   curl -fsSL https://raw.githubusercontent.com/uintptr/fit/main/scripts/install.sh | bash
# Somewhere other than ~/.local/bin:
#   curl -fsSL <the same> | sudo bash -s -- --location /usr/local/bin
set -euo pipefail

RELEASE="https://github.com/uintptr/fit/releases/latest/download"
TMP_DIR=""

cleanup() {
    if [ -n "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

fail() {
    echo "Error: $*" >&2
    exit 1
}

detect_platform() {
    local system
    system="$(uname -s)-$(uname -m)"
    # A shell that runs under Rosetta says that this is an Intel Mac.
    if [ "$system" = Darwin-x86_64 ] && [ "$(sysctl -in hw.optional.arm64)" = 1 ]; then
        system=Darwin-arm64
    fi
    case "$system" in
        Linux-x86_64 | Linux-amd64) echo linux-amd64 ;;
        Linux-aarch64 | Linux-arm64) echo linux-arm64 ;;
        Darwin-arm64) echo darwin-arm64 ;;
        *)
            fail "there's no release for $system. With Rust installed, build it yourself:
  cargo install --git https://github.com/uintptr/fit"
            ;;
    esac
}

download() {
    curl -fsSL --proto '=https' -o "$TMP_DIR/$1" "$RELEASE/$1" || fail "can't download $RELEASE/$1"
}

check_sum() {
    local sum=(sha256sum)
    type -P sha256sum >/dev/null || sum=(shasum -a 256)
    (cd "$TMP_DIR" && grep " $1\$" SHA256SUMS | "${sum[@]}" -c - >/dev/null) ||
        fail "$1 isn't what the release says it should be. Try again later"
}

main() {
    local dir platform archive program found
    dir="$HOME/.local/bin"
    while [ $# -gt 0 ]; do
        case "$1" in
            --location)
                [ -n "${2:-}" ] || fail "--location needs a directory"
                dir="$2"
                shift 2
                ;;
            *) fail "unknown option $1. There's only --location <directory>" ;;
        esac
    done
    platform=$(detect_platform)
    archive="fit-$platform.tar.gz"

    mkdir -p "$dir" || fail "can't create $dir"
    dir=$(cd "$dir" && pwd)
    # In there, so that moving the programs into place is a single step each.
    TMP_DIR=$(mktemp -d "$dir/.fit-install.XXXXXX") || fail "can't write to $dir"

    echo "Downloading fit for $platform..."
    download "$archive"
    download SHA256SUMS
    check_sum "$archive"

    # As whoever runs this, not as the user who made the archive.
    tar -xzof "$TMP_DIR/$archive" -C "$TMP_DIR" git-fit git-remote-fit
    chmod 755 "$TMP_DIR/git-fit" "$TMP_DIR/git-remote-fit"
    "$TMP_DIR/git-fit" --version >/dev/null || fail "this release doesn't run here"
    mv -f "$TMP_DIR/git-remote-fit" "$TMP_DIR/git-fit" "$dir/"
    echo "Installed $("$dir/git-fit" --version) in $dir"

    type -P git >/dev/null || echo "Note: fit needs git, which isn't installed."
    for program in git-fit git-remote-fit; do
        found=$(type -P "$program" || true)
        if [ -z "$found" ]; then
            echo "Note: $dir isn't on your PATH. Add this to your shell's startup file:"
            echo "  export PATH=\"$dir:\$PATH\""
            break
        elif [ ! "$found" -ef "$dir/$program" ]; then
            echo "Note: git will use another copy, $found, which comes first on your PATH."
        fi
    done
}

# Last, so that nothing happens if only a part of this script arrives.
main "$@"
