#!/usr/bin/env bash
# 在 macOS 上从官方源码编译 hev-socks5-tunnel（Universal arm64 + x86_64，供净窗全机 utun 隧道内嵌使用）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HEV_VERSION="${HEV_VERSION:-2.21.0}"
OUT_DIR="${ROOT_DIR}/Vendor/bin"
OUT_BIN="${OUT_DIR}/hev-socks5-tunnel"
NATIVE_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --native-only) NATIVE_ONLY=1 ;;
    *) ;;
  esac
done

mkdir -p "${OUT_DIR}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/jing-hev-build.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "==> 克隆官方 hev-socks5-tunnel (${HEV_VERSION})…"
git clone --depth 1 --branch "${HEV_VERSION}" --recurse-submodules --shallow-submodules \
  https://github.com/heiher/hev-socks5-tunnel.git "${WORK_DIR}/src"

cd "${WORK_DIR}/src"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

build_arch() {
  local arch="$1"
  local dest="$2"
  local arch_dir="${WORK_DIR}/src-${arch}"
  echo "==> 编译 hev-socks5-tunnel (${arch})…"
  rm -rf "${arch_dir}"
  cp -R "${WORK_DIR}/src" "${arch_dir}"
  (
    cd "${arch_dir}"
    make -j"${JOBS}" \
      CC="clang -arch ${arch} -mmacosx-version-min=14.0" \
      CFLAGS="-O2 -arch ${arch} -mmacosx-version-min=14.0" \
      LFLAGS="-arch ${arch} -mmacosx-version-min=14.0"
    test -f bin/hev-socks5-tunnel
    cp -f bin/hev-socks5-tunnel "${dest}"
    lipo -archs "${dest}" | grep -qx "${arch}"
  )
}

if [ "${NATIVE_ONLY}" -eq 1 ]; then
  HOST_ARCH="$(uname -m)"
  build_arch "${HOST_ARCH}" "${OUT_BIN}"
else
  build_arch "arm64" "${WORK_DIR}/hev-arm64"
  build_arch "x86_64" "${WORK_DIR}/hev-x86_64"
  echo "==> 合并为 Universal Binary (arm64 + x86_64)…"
  lipo -create "${WORK_DIR}/hev-arm64" "${WORK_DIR}/hev-x86_64" -output "${OUT_BIN}"
fi

chmod 755 "${OUT_BIN}"
codesign --force --sign - "${OUT_BIN}" >/dev/null 2>&1 || true

echo "==> 编译完成："
lipo -info "${OUT_BIN}" || file "${OUT_BIN}"
shasum -a 256 "${OUT_BIN}" | tee "${OUT_DIR}/hev-socks5-tunnel.sha256"
