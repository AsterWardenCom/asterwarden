#!/bin/sh
set -e
AW_BIN="/opt/Aster Warden/resources/bin/aw"
LINK_PATH="/usr/local/bin/aw"
if [ -x "$AW_BIN" ]; then
  mkdir -p /usr/local/bin
  if [ -L "$LINK_PATH" ]; then
    TARGET="$(readlink "$LINK_PATH" || true)"
    case "$TARGET" in
      "/opt/Aster Warden/"*|*"/Aster Warden/resources/bin/aw"*)
        ln -sfn "$AW_BIN" "$LINK_PATH" || true
        ;;
    esac
  elif [ ! -e "$LINK_PATH" ]; then
    ln -sfn "$AW_BIN" "$LINK_PATH" || true
  fi
fi

# Ensure Electron's SUID sandbox helper has the required root:root 4755 mode.
SANDBOX_BIN="/opt/Aster Warden/chrome-sandbox"
if [ -f "$SANDBOX_BIN" ] && [ ! -L "$SANDBOX_BIN" ]; then
  chown root:root "$SANDBOX_BIN" || true
  chmod 4755 "$SANDBOX_BIN" || true
fi

# Ubuntu 24.04+ (including 26.04) restricts unprivileged user namespaces via AppArmor.
# Install a matching profile when AppArmor ABI 4.0 is available so the .deb launches cleanly.
APPARMOR_PROFILE="/etc/apparmor.d/aster-warden"
if [ -d /etc/apparmor.d ] && [ -f /etc/apparmor.d/abi/4.0 ] && [ ! -L "$APPARMOR_PROFILE" ]; then
  cat > "$APPARMOR_PROFILE" <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile aster-warden "/opt/Aster Warden/aster-warden" flags=(unconfined) {
  userns,

  include if exists <local/aster-warden>
}
EOF
  chmod 644 "$APPARMOR_PROFILE" || true
  if command -v apparmor_parser >/dev/null 2>&1; then
    apparmor_parser -r -T -W "$APPARMOR_PROFILE" >/dev/null 2>&1 || true
  fi
fi

# Refresh desktop & hicolor icon caches so GNOME/KDE displays the app icon immediately.
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
