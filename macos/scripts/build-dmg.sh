#!/usr/bin/env bash
# 净窗 macOS 一键单测、编译并打包 .dmg 脚本（适用于 M 系列 Mac 真机与 GitHub Actions macos-latest）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

VERSION="${VERSION:-1.0.0}"
NATIVE_ONLY=0
SKIP_TESTS=0
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
BUNDLE_ID_MAIN="${BUNDLE_ID_MAIN:-com.jingchuang.macos}"

for arg in "$@"; do
  case "$arg" in
    --native-only) NATIVE_ONLY=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    *) ;;
  esac
done

echo "==> 1/6 检查 macOS 编译依赖…"
command -v swift >/dev/null 2>&1 || { echo "错误：未找到 swift 工具链，请先安装 Xcode。"; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { echo "错误：未找到 xcodebuild，请先安装 Xcode 命令行工具。"; exit 1; }
command -v xcodegen >/dev/null 2>&1 || { echo "错误：未找到 xcodegen，请执行：brew install xcodegen"; exit 1; }

if [ "${SKIP_TESTS}" -eq 0 ]; then
  echo "==> 2/6 运行 JingCore SwiftPM 全部单元测试…"
  swift test --package-path Packages/JingCore --verbose
else
  echo "==> 2/6 已跳过单元测试 (--skip-tests)"
fi

echo "==> 3/6 准备内嵌 hev-socks5-tunnel 内核…"
if [ ! -x "${ROOT_DIR}/Vendor/bin/hev-socks5-tunnel" ]; then
  if [ "${NATIVE_ONLY}" -eq 1 ]; then
    bash "${ROOT_DIR}/scripts/build-hev.sh" --native-only
  else
    bash "${ROOT_DIR}/scripts/build-hev.sh"
  fi
else
  echo "复用已有 Vendor/bin/hev-socks5-tunnel"
fi

echo "==> 4/6 生成 Xcode 工程并编译 JingChuang.app + jing-tunnel-helper…"
xcodegen generate

DERIVED_DATA="${ROOT_DIR}/build/DerivedData"
rm -rf "${DERIVED_DATA}"

BUILD_ARCHS="arm64 x86_64"
DMG_ARCH_LABEL="Universal"
if [ "${NATIVE_ONLY}" -eq 1 ]; then
  BUILD_ARCHS="$(uname -m)"
  DMG_ARCH_LABEL="${BUILD_ARCHS}"
fi

HARDENED="NO"
if [ "${SIGN_IDENTITY}" != "-" ]; then
  HARDENED="YES"
fi

xcodebuild build \
  -project JingChuangMac.xcodeproj \
  -scheme JingChuangMac \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath "${DERIVED_DATA}" \
  ARCHS="${BUILD_ARCHS}" \
  ONLY_ACTIVE_ARCH=NO \
  JING_BUNDLE_ID_MAIN="${BUNDLE_ID_MAIN}" \
  CODE_SIGN_STYLE=Manual \
  CODE_SIGN_IDENTITY="${SIGN_IDENTITY}" \
  ENABLE_HARDENED_RUNTIME="${HARDENED}"

APP_PATH="${DERIVED_DATA}/Build/Products/Release/JingChuang.app"
test -d "${APP_PATH}"
test -x "${APP_PATH}/Contents/Helpers/jing-tunnel-helper"
test -x "${APP_PATH}/Contents/Helpers/hev-socks5-tunnel"

echo "==> 5/6 对内嵌辅助进程与主应用执行一致性签名校验…"
if [ "${SIGN_IDENTITY}" = "-" ]; then
  codesign --force --sign - "${APP_PATH}/Contents/Helpers/hev-socks5-tunnel"
  codesign --force --sign - "${APP_PATH}/Contents/Helpers/jing-tunnel-helper"
  codesign --force --entitlements JingChuangMac/JingChuangMac.entitlements --sign - "${APP_PATH}"
else
  codesign --force --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${APP_PATH}/Contents/Helpers/hev-socks5-tunnel"
  codesign --force --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${APP_PATH}/Contents/Helpers/jing-tunnel-helper"
  codesign --force --options runtime --timestamp --entitlements JingChuangMac/JingChuangMac.entitlements --sign "${SIGN_IDENTITY}" "${APP_PATH}"
fi
codesign --verify --deep --strict --verbose=2 "${APP_PATH}"

echo "==> 架构核验："
lipo -info "${APP_PATH}/Contents/MacOS/JingChuang" || true
lipo -info "${APP_PATH}/Contents/Helpers/jing-tunnel-helper" || true
lipo -info "${APP_PATH}/Contents/Helpers/hev-socks5-tunnel" || true

echo "==> 6/6 打包输出标准 macOS .dmg 安装镜像…"
mkdir -p "${ROOT_DIR}/dist"
STAGE_DIR="${ROOT_DIR}/build/dmg-stage"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"
cp -R "${APP_PATH}" "${STAGE_DIR}/JingChuang.app"
ln -s /Applications "${STAGE_DIR}/Applications"

DMG_NAME="JingChuang-macOS-v${VERSION}-${DMG_ARCH_LABEL}.dmg"
DMG_PATH="${ROOT_DIR}/dist/${DMG_NAME}"
rm -f "${DMG_PATH}" "${DMG_PATH}.sha256"

hdiutil create \
  -volname "净窗 JingChuang ${VERSION}" \
  -srcfolder "${STAGE_DIR}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}"

if [ "${SIGN_IDENTITY}" != "-" ]; then
  echo "==> 对 .dmg 安装镜像执行 Developer ID 签名…"
  codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
  codesign --verify --verbose=2 "${DMG_PATH}"
fi

shasum -a 256 "${DMG_PATH}" | tee "${DMG_PATH}.sha256"
ls -lh "${DMG_PATH}"
echo "==> 打包完成：${DMG_PATH}"
