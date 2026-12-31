#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILE="release"
GRADLE_TASK="assembleRelease"
CARGO_FLAGS=(--release)
APK_PATH="mobile/android/app/build/outputs/apk/release/app-release.apk"
ABI="arm64-v8a"
NDK_PLATFORM="31"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      GRADLE_TASK="assembleDebug"
      CARGO_FLAGS=()
      APK_PATH="mobile/android/app/build/outputs/apk/debug/app-debug.apk"
      ;;
    --release)
      ;;
    --abi)
      shift
      ABI="${1:?--abi requires a value}"
      ;;
    --api)
      shift
      NDK_PLATFORM="${1:?--api requires a value}"
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: scripts/build-android.sh [--debug|--release] [--abi <abi>] [--api <level>]

Builds the Toloo Android arm64 release APK using cargo-ndk and Gradle.
Requires Rust (aarch64-linux-android), cargo-ndk, Android SDK, NDK, and JDK 17.
The release APK is test-signed with the committed stable test-signing.p12 keystore and written to mobile/android/app/build/outputs/apk/release/app-release.apk.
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

if ! command -v cargo-ndk >/dev/null 2>&1 && [[ ! -x "$HOME/.cargo/bin/cargo-ndk" ]]; then
  echo "error: cargo-ndk not found. Install with: cargo install cargo-ndk" >&2
  exit 1
fi

if [[ -z "${ANDROID_NDK_HOME:-}" && -z "${ANDROID_NDK_ROOT:-}" ]]; then
  for candidate in \
    "$HOME/Android/Sdk/ndk" \
    "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk" \
    "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk"; do
    if [[ -d "$candidate" ]]; then
      latest="$(find "$candidate" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
      if [[ -n "$latest" ]]; then
        export ANDROID_NDK_HOME="$latest"
        break
      fi
    fi
  done
fi

JNI_LIBS_DIR="$ROOT/mobile/android/app/src/main/jniLibs"
mkdir -p "$JNI_LIBS_DIR"

echo "Building Rust cdylib for $ABI ($PROFILE, API $NDK_PLATFORM)..."
cargo ndk \
  -t "$ABI" \
  -P "$NDK_PLATFORM" \
  -o "$JNI_LIBS_DIR" \
  build \
  --locked \
  --lib \
  "${CARGO_FLAGS[@]}"

SO_PATH="$JNI_LIBS_DIR/$ABI/libtoloo.so"
if [[ ! -f "$SO_PATH" ]]; then
  echo "error: expected native library not found at $SO_PATH" >&2
  exit 1
fi
file "$SO_PATH"

echo "Assembling APK ($GRADLE_TASK)..."
(
  cd "$ROOT/mobile/android"
  ./gradlew --no-daemon "$GRADLE_TASK"
)

if [[ ! -f "$ROOT/$APK_PATH" ]]; then
  echo "error: expected APK not found at $APK_PATH" >&2
  exit 1
fi

echo "Android APK: $ROOT/$APK_PATH"
