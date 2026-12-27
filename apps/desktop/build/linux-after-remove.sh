#!/bin/sh
set -e
if [ -L /usr/local/bin/aw ]; then
  TARGET="$(readlink /usr/local/bin/aw || true)"
  case "$TARGET" in
    *"/Aster Warden/resources/bin/aw"*) rm -f /usr/local/bin/aw || true ;;
  esac
fi
