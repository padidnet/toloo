#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Match the Xcode project's minimum iOS version so Rust, cc-built C
# dependencies (zstd-sys), and the Xcode link all agree on the deployment target.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

PROFILE="release"
CONFIGURATION="Release"
RUST_TARGET="aarch64-apple-ios"
SDK="iphoneos"
DESTINATION="generic/platform=iOS"
CARGO_FLAGS=(--release)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      CONFIGURATION="Debug"
      CARGO_FLAGS=()
      ;;
    --release)
      ;;
    --simulator)
      RUST_TARGET="aarch64-apple-ios-sim"
      SDK="iphonesimulator"
      DESTINATION="generic/platform=iOS Simulator"
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: scripts/build-ios.sh [--debug|--release] [--simulator]

Builds the GPUI iOS app with an unsigned device build and packages an unsigned
.ipa at mobile/ios/build/toloo-ios-<profile>-unsigned.ipa.
Requires macOS, Xcode, XcodeGen (brew install xcodegen), and Rust with the
aarch64-apple-ios target.
USAGE
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "error: xcodegen not found. Install with: brew install xcodegen" >&2
  exit 1
fi

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "error: xcodebuild not found (macOS with Xcode required)" >&2
  exit 1
fi

rustup target add "$RUST_TARGET" >/dev/null 2>&1 || true

echo "Building Rust staticlib for $RUST_TARGET ($PROFILE)..."
cargo build --locked --lib --target "$RUST_TARGET" "${CARGO_FLAGS[@]}"

LIB_PATH="$ROOT/target/$RUST_TARGET/$PROFILE/libtoloo.a"
if [[ ! -f "$LIB_PATH" ]]; then
  echo "error: expected static library not found at $LIB_PATH" >&2
  exit 1
fi

echo "Generating Xcode project with XcodeGen..."
(
  cd "$ROOT/mobile/ios"
  xcodegen generate --spec project.yml
)

echo "Building unsigned iOS app ($CONFIGURATION / $SDK)..."
TOLOO_SKIP_RUST_XCODE_BUILD=1 xcodebuild \
  -project "$ROOT/mobile/ios/Toloo.xcodeproj" \
  -scheme Toloo \
  -configuration "$CONFIGURATION" \
  -sdk "$SDK" \
  -destination "$DESTINATION" \
  -derivedDataPath "$ROOT/mobile/ios/build/DerivedData" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  build

APP_PATH="$ROOT/mobile/ios/build/DerivedData/Build/Products/${CONFIGURATION}-${SDK}/Toloo.app"
if [[ ! -d "$APP_PATH" ]]; then
  echo "error: expected app bundle not found at $APP_PATH" >&2
  exit 1
fi

if [[ "$SDK" == "iphoneos" ]]; then
  PAYLOAD_DIR="$ROOT/mobile/ios/build/Payload"
  IPA_PATH="$ROOT/mobile/ios/build/toloo-ios-${PROFILE}-unsigned.ipa"
  rm -rf "$PAYLOAD_DIR" "$IPA_PATH"
  mkdir -p "$PAYLOAD_DIR"
  cp -R "$APP_PATH" "$PAYLOAD_DIR/"
  (
    cd "$ROOT/mobile/ios/build"
    zip -qry "$IPA_PATH" Payload
  )
  echo "Unsigned iOS IPA: $IPA_PATH"
else
  echo "Simulator app bundle: $APP_PATH"
fi
