#!/bin/sh
# Unprivileged half: build as the normal user, `sudo` only the install step,
# which is what docs/install-common.md tells the reader to do.
set -eu

# This script's `sudo make install` overwrites whatever secret-manager build
# is on the machine's install paths. See vagrant/guard.sh for why that is
# confined to the Vagrant box.
. "$(dirname "$0")/guard.sh"

cd "$HOME/secret-manager"

# The crate's MSRV is 1.100 (`rust-version` in Cargo.toml). No Debian 12
# package is that new — `rustc` is 1.63, `rustc-web` 1.96, and `rustup` is
# not packaged for bookworm — so the install doc installs the upstream
# toolchain as the user. Run that line verbatim, then check the version we
# actually got rather than trusting the installer.
if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
. "$HOME/.cargo/env"
if ! command -v cargo >/dev/null 2>&1; then
    echo "FAIL: no cargo on PATH after the documented rustup install" >&2
    exit 1
fi

echo "== toolchain =="
rustc --version
cargo --version

RUSTV="$(rustc --version | awk '{print $2}')"
MAJOR="${RUSTV%%.*}"; REST="${RUSTV#*.}"; MINOR="${REST%%.*}"
if [ "$MAJOR" -eq 1 ] && [ "$MINOR" -lt 100 ]; then
    echo "FAIL: rustc $RUSTV is below the crate's MSRV (need >= 1.100)" >&2
    exit 1
fi
echo "rustc $RUSTV satisfies the MSRV (>= 1.100)"

echo "== make =="
make

echo "== sudo make install =="
sudo make install

echo "== where things landed =="
MULTIARCH="$(dpkg-architecture -qDEB_HOST_MULTIARCH)"
missing=0
for p in /usr/bin/secret-manager /usr/bin/sm /usr/bin/sm-askpass \
         "/usr/lib/$MULTIARCH/security/pam_secret_manager.so" \
         /usr/lib/systemd/user/secret-manager.service \
         /usr/share/dbus-1/services/org.freedesktop.secrets.service; do
    if [ -e "$p" ]; then
        printf 'ok      %s\n' "$p"
    else
        printf 'MISSING %s\n' "$p"
        missing=$((missing + 1))
    fi
done
if [ "$missing" -gt 0 ]; then
    echo "FAIL: $missing documented install path(s) missing after sudo make install" >&2
    exit 1
fi
