#!/usr/bin/env bash
set -euo pipefail

# Build Rust `asterwarden-mobile-ffi` native JNI `.so` libraries for Android on Linux / macOS.
# Usage:
#   ./scripts/build-android-ffi.sh           # debug build
#   ./scripts/build-android-ffi.sh --release # release build

RELEASE_MODE=false
if [[ "${1:-}" == "--release" ]]; then
  RELEASE_MODE=true
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
  NDK_DIR="${ANDROID_NDK_HOME}"
else
  NDK_ROOT="${SDK_ROOT}/ndk"
  if [[ ! -d "${NDK_ROOT}" ]]; then
    echo "ERROR: Android NDK not found under ${NDK_ROOT}. Set ANDROID_NDK_HOME or ANDROID_HOME." >&2
    exit 1
  fi
  NDK_VER="$(ls -1 "${NDK_ROOT}" | sort -V | tail -n 1)"
  NDK_DIR="${NDK_ROOT}/${NDK_VER}"
fi

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [[ "${HOST_OS}" == "Darwin" ]]; then
  PREBUILT_TAG="darwin-x86_64"
  [[ -d "${NDK_DIR}/toolchains/llvm/prebuilt/darwin-arm64" ]] && PREBUILT_TAG="darwin-arm64"
else
  PREBUILT_TAG="linux-x86_64"
fi

TOOLCHAIN="${NDK_DIR}/toolchains/llvm/prebuilt/${PREBUILT_TAG}/bin"
if [[ ! -x "${TOOLCHAIN}/clang" ]]; then
  echo "ERROR: Valid NDK clang not found at ${TOOLCHAIN}/clang" >&2
  exit 1
fi

echo "Using Android NDK: ${NDK_DIR} (${PREBUILT_TAG})"

PROFILE="debug"
CARGO_FLAGS=("build" "--locked" "-p" "asterwarden-mobile-ffi" "--features" "v2-create")
if [[ "${RELEASE_MODE}" == "true" ]]; then
  PROFILE="release"
  CARGO_FLAGS+=("--release")
fi

cd "${REPO_ROOT}"

build_target() {
  local rust_target="$1"
  local abi="$2"
  local clang_wrapper="$3"
  local env_upper="$4"
  local env_lower="${rust_target//-/_}"

  export "CARGO_TARGET_${env_upper}_LINKER=${TOOLCHAIN}/${clang_wrapper}"
  export "CC_${env_lower}=${TOOLCHAIN}/clang"
  export "CFLAGS_${env_lower}=--target=${rust_target}28"
  export "AR_${env_lower}=${TOOLCHAIN}/llvm-ar"

  echo "Building ${rust_target} (${PROFILE})..."
  cargo "${CARGO_FLAGS[@]}" --target "${rust_target}"

  local target_root="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
  local src_so="${target_root}/${rust_target}/${PROFILE}/libasterwarden_mobile.so"
  local dst_dir="${REPO_ROOT}/apps/android/app/src/main/jniLibs/${abi}"
  mkdir -p "${dst_dir}"
  cp -f "${src_so}" "${dst_dir}/libasterwarden_mobile.so"
  echo "Copied -> ${dst_dir}/libasterwarden_mobile.so"
}

build_target "aarch64-linux-android" "arm64-v8a" "aarch64-linux-android28-clang" "AARCH64_LINUX_ANDROID"
build_target "x86_64-linux-android"  "x86_64"    "x86_64-linux-android28-clang"  "X86_64_LINUX_ANDROID"

echo "Android native Rust libraries ready!"
