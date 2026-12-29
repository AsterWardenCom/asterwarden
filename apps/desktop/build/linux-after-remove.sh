#!/bin/sh
set -e
if [ -L /usr/local/bin/aw ]; then
  TARGET="$(readlink /usr/local/bin/aw || true)"
  case "$TARGET" in
    *"/Aster Warden/resources/bin/aw"*) rm -f /usr/local/bin/aw || true ;;
  esac
fi

APPARMOR_PROFILE="/etc/apparmor.d/aster-warden"
if [ "${1:-remove}" = "remove" ] || [ "${1:-remove}" = "purge" ]; then
  if [ -f "$APPARMOR_PROFILE" ] && [ ! -L "$APPARMOR_PROFILE" ]; then
    if command -v apparmor_parser >/dev/null 2>&1; then
      apparmor_parser -R "$APPARMOR_PROFILE" >/dev/null 2>&1 || true
    fi
    rm -f "$APPARMOR_PROFILE" || true
  fi
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
