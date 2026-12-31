#!/usr/bin/env bash
set -euo pipefail

APK="${1:?usage: scripts/verify-android-signing.sh <apk>}"
EXPECTED="${TOLOO_ANDROID_CERT_SHA256:-91dbca889060cf2dc54deabf71ca49d5a6c945dbdd2862ad5cb2e4b140ea0676}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"

APKSIGNER="${APKSIGNER:-}"
if [[ -z "$APKSIGNER" ]]; then
  if [[ -n "$SDK_ROOT" && -d "$SDK_ROOT/build-tools" ]]; then
    APKSIGNER="$(find "$SDK_ROOT/build-tools" -type f -name apksigner 2>/dev/null | sort -V | tail -1)"
  fi
fi
if [[ -z "$APKSIGNER" || ! -x "$APKSIGNER" ]]; then
  echo "error: apksigner not found (set ANDROID_SDK_ROOT or APKSIGNER)" >&2
  exit 1
fi

certs="$("$APKSIGNER" verify --verbose --print-certs "$APK")"
printf '%s\n' "$certs"
if ! printf '%s\n' "$certs" | tr '[:upper:]' '[:lower:]' | grep -Fq "certificate sha-256 digest: $EXPECTED"; then
  echo "error: APK signing certificate does not match stable test key ($EXPECTED)" >&2
  exit 1
fi
