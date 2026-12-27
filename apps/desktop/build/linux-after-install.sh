#!/bin/sh
set -e
AW_BIN="/opt/Aster Warden/resources/bin/aw"
if [ -x "$AW_BIN" ]; then
  mkdir -p /usr/local/bin
  ln -sf "$AW_BIN" /usr/local/bin/aw || true
fi
