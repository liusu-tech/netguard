#!/usr/bin/env bash
set -euo pipefail

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${GITHUB_REF_NAME:-}" && "${GITHUB_REF_NAME}" == v* ]]; then
  VERSION="${GITHUB_REF_NAME#v}"
else
  VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${ROOT}/src-tauri/tauri.conf.json" | head -n 1)"
  VERSION="${VERSION:-0.1.0}"
fi
UNIVERSAL=0

for arg in "$@"; do
  case "${arg}" in
    --universal)
      UNIVERSAL=1
      ;;
    *)
      echo "Unknown option: ${arg} (supported: --universal)" >&2
      exit 1
      ;;
  esac
done

HOST_UNAME="$(uname -m)"
if [[ "${UNIVERSAL}" -eq 1 ]]; then
  ARCH_LABEL="universal"
elif [[ "${HOST_UNAME}" == "arm64" || "${HOST_UNAME}" == "aarch64" ]]; then
  ARCH_LABEL="arm64"
else
  ARCH_LABEL="x64"
fi

OUT_DIR="${ROOT}/release"
STAGE="${OUT_DIR}/macos-stage-${ARCH_LABEL}"
APP_BUNDLE="${STAGE}/root/Applications/NetGuard.app"
DMG_STAGE="${STAGE}/dmg-root"
PKG_SCRIPTS="${STAGE}/pkg-scripts"
COMPONENT_PLIST="${STAGE}/component.plist"
DMG_PATH="${OUT_DIR}/NetGuard_${VERSION}_macos-${ARCH_LABEL}.dmg"
PKG_PATH="${OUT_DIR}/NetGuard_${VERSION}_macos-${ARCH_LABEL}.pkg"

echo "[1/5] Building frontend dist..."
(cd "${ROOT}" && npm run build)

build_target() {
  local target="$1"
  echo "  -> Compiling Rust workspace & Tauri host for ${target} (MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET})..."
  (cd "${ROOT}" && cargo build --release --target "${target}" -p guard-daemon -p guard-cli)
  (cd "${ROOT}/src-tauri" && cargo build --release --features custom-protocol --target "${target}")
}

rm -rf "${STAGE}" "${DMG_PATH}" "${PKG_PATH}"
mkdir -p \
  "${APP_BUNDLE}/Contents/MacOS" \
  "${APP_BUNDLE}/Contents/Resources" \
  "${STAGE}/root/Library/PrivilegedHelperTools" \
  "${STAGE}/root/Library/LaunchDaemons" \
  "${DMG_STAGE}" \
  "${PKG_SCRIPTS}" \
  "${OUT_DIR}"

echo "[2/5] Building release binaries (${ARCH_LABEL})..."
if [[ "${UNIVERSAL}" -eq 1 ]]; then
  build_target "aarch64-apple-darwin"
  build_target "x86_64-apple-darwin"
  /usr/bin/lipo -create \
    "${ROOT}/src-tauri/target/aarch64-apple-darwin/release/netguard-app" \
    "${ROOT}/src-tauri/target/x86_64-apple-darwin/release/netguard-app" \
    -output "${APP_BUNDLE}/Contents/MacOS/netguard-app"
  /usr/bin/lipo -create \
    "${ROOT}/target/aarch64-apple-darwin/release/netguardd" \
    "${ROOT}/target/x86_64-apple-darwin/release/netguardd" \
    -output "${APP_BUNDLE}/Contents/MacOS/netguardd"
  /usr/bin/lipo -create \
    "${ROOT}/target/aarch64-apple-darwin/release/netguard-ctl" \
    "${ROOT}/target/x86_64-apple-darwin/release/netguard-ctl" \
    -output "${APP_BUNDLE}/Contents/MacOS/netguard-ctl"
else
  (cd "${ROOT}" && cargo build --release -p guard-daemon -p guard-cli)
  (cd "${ROOT}/src-tauri" && cargo build --release --features custom-protocol)
  install -m 0755 "${ROOT}/src-tauri/target/release/netguard-app" "${APP_BUNDLE}/Contents/MacOS/netguard-app"
  install -m 0755 "${ROOT}/target/release/netguardd" "${APP_BUNDLE}/Contents/MacOS/netguardd"
  install -m 0755 "${ROOT}/target/release/netguard-ctl" "${APP_BUNDLE}/Contents/MacOS/netguard-ctl"
fi
chmod 0755 \
  "${APP_BUNDLE}/Contents/MacOS/netguard-app" \
  "${APP_BUNDLE}/Contents/MacOS/netguardd" \
  "${APP_BUNDLE}/Contents/MacOS/netguard-ctl"

# Guard against accidental devUrl builds (`dev = true` without `tauri/custom-protocol`),
# which omit `EmbeddedAssets` (`/assets/index-*`) and cause a blank white WKWebView in production!
APP_STRINGS_TMP="${STAGE}/app-strings.txt"
/usr/bin/strings "${APP_BUNDLE}/Contents/MacOS/netguard-app" > "${APP_STRINGS_TMP}"
if ! grep -q "/assets/index-" "${APP_STRINGS_TMP}"; then
  echo "ERROR: netguard-app is missing embedded dist/assets bundle (tauri/custom-protocol not active)!" >&2
  exit 1
fi
rm -f "${APP_STRINGS_TMP}"

echo "[3/5] Generating NetGuard.app bundle metadata & icons..."
ICONSET="${STAGE}/icon.iconset"
mkdir -p "${ICONSET}"
SRC_ICON="${ROOT}/src-tauri/icons/icon.png"
ICON_FILE_NAME="icon.icns"
for sz in 16 32 128 256 512; do
  /usr/bin/sips -z "${sz}" "${sz}" "${SRC_ICON}" --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  /usr/bin/sips -z "${sz2}" "${sz2}" "${SRC_ICON}" --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
done
if ! /usr/bin/iconutil -c icns "${ICONSET}" -o "${APP_BUNDLE}/Contents/Resources/icon.icns" 2>/dev/null; then
  install -m 0644 "${SRC_ICON}" "${APP_BUNDLE}/Contents/Resources/icon.png"
  ICON_FILE_NAME="icon.png"
fi
rm -rf "${ICONSET}"
install -m 0644 "${ROOT}/LICENSE" "${APP_BUNDLE}/Contents/Resources/LICENSE"
install -m 0755 "${ROOT}/deploy/macos/uninstall-macos.sh" "${APP_BUNDLE}/Contents/Resources/uninstall-macos.sh"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>zh_CN</string>
        <string>en</string>
    </array>
    <key>CFBundleDisplayName</key>
    <string>NetGuard</string>
    <key>CFBundleExecutable</key>
    <string>netguard-app</string>
    <key>CFBundleIconFile</key>
    <string>${ICON_FILE_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>org.netguard.isolation</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>NetGuard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppleEventsUsageDescription</key>
    <string>NetGuard 需要调用系统管理员授权与终端组件以完成内核级网络隔离配置。</string>
</dict>
</plist>
EOF

SIGN_IDENTITY="${APPLE_SIGNING_IDENTITY:--}"
SIGN_FLAGS=(--force --sign "${SIGN_IDENTITY}")
if [[ "${SIGN_IDENTITY}" != "-" ]]; then
  SIGN_FLAGS+=(--options runtime --timestamp)
fi
/usr/bin/codesign "${SIGN_FLAGS[@]}" "${APP_BUNDLE}/Contents/MacOS/netguardd"
/usr/bin/codesign "${SIGN_FLAGS[@]}" "${APP_BUNDLE}/Contents/MacOS/netguard-ctl"
/usr/bin/codesign "${SIGN_FLAGS[@]}" "${APP_BUNDLE}/Contents/MacOS/netguard-app"
/usr/bin/codesign "${SIGN_FLAGS[@]}" "${APP_BUNDLE}"

echo "[4/5] Auditing license boundary (forbidding bundled third-party proxy cores)..."
FORBIDDEN_FOUND="$(find "${STAGE}/root" -type f \( -iname "mihomo*" -o -iname "xray*" -o -iname "v2ray*" -o -iname "sing-box*" \) || true)"
if [[ -n "${FORBIDDEN_FOUND}" ]]; then
  echo "ERROR: Forbidden third-party proxy engine binary found in bundle:" >&2
  echo "${FORBIDDEN_FOUND}" >&2
  exit 1
fi

echo "[5/5] Packaging macOS .dmg and .pkg installers..."
/usr/bin/ditto "${APP_BUNDLE}" "${DMG_STAGE}/NetGuard.app"
ln -s /Applications "${DMG_STAGE}/Applications"
/usr/bin/hdiutil create \
  -volname "NetGuard ${VERSION}" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}" >/dev/null
if [[ "${SIGN_IDENTITY}" != "-" ]]; then
  /usr/bin/codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
fi

# Note: do NOT stage `/usr/local/bin` inside `--root` so `pkgbuild` never clobbers Homebrew's `/usr/local/bin` directory ownership;
# `postinstall` installs `/usr/local/bin/netguard-ctl` directly from `/Applications/NetGuard.app/Contents/MacOS/netguard-ctl`.
install -m 0755 "${APP_BUNDLE}/Contents/MacOS/netguardd" "${STAGE}/root/Library/PrivilegedHelperTools/netguardd"
install -m 0644 "${ROOT}/deploy/macos/org.netguard.daemon.plist" "${STAGE}/root/Library/LaunchDaemons/org.netguard.daemon.plist"

cat > "${PKG_SCRIPTS}/postinstall" <<'EOF'
#!/bin/bash
set -e

if ! /usr/bin/id -u _netguard >/dev/null 2>&1; then
  for cand in $(seq 400 499) $(seq 300 399); do
    if ! /usr/bin/dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "${cand}" && \
       ! /usr/bin/dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "${cand}"; then
      /usr/bin/dscl . -create /Groups/_netguard
      /usr/bin/dscl . -create /Groups/_netguard PrimaryGroupID "${cand}"
      /usr/bin/dscl . -create /Groups/_netguard Password "*"
      /usr/bin/dscl . -create /Users/_netguard
      /usr/bin/dscl . -create /Users/_netguard UniqueID "${cand}"
      /usr/bin/dscl . -create /Users/_netguard PrimaryGroupID "${cand}"
      /usr/bin/dscl . -create /Users/_netguard UserShell /usr/bin/false
      /usr/bin/dscl . -create /Users/_netguard NFSHomeDirectory /var/empty
      /usr/bin/dscl . -create /Users/_netguard RealName "NetGuard Core Sandbox"
      /usr/bin/dscl . -create /Users/_netguard IsHidden 1
      /usr/bin/dscl . -create /Users/_netguard Password "*"
      break
    fi
  done
fi

# Keep `/Library/Application Support/NetGuard` and `.../engines` at `0755` (`root:wheel`) so unprivileged
# `_netguard` proxy cores can traverse and `execve` managed binaries, while isolating WAL/snapshots in `.../state` (`0700`).
mkdir -p \
  "/Library/Application Support/NetGuard/engines" \
  "/Library/Application Support/NetGuard/state" \
  "/var/run/netguard" \
  "/Library/Logs"
chown root:wheel \
  "/Library/Application Support/NetGuard" \
  "/Library/Application Support/NetGuard/engines" \
  "/Library/Application Support/NetGuard/state" \
  "/var/run/netguard"
chmod 0755 "/Library/Application Support/NetGuard" "/Library/Application Support/NetGuard/engines" "/var/run/netguard"
chmod 0700 "/Library/Application Support/NetGuard/state"

# Migrate any legacy top-level WAL/snapshot files into `state/` (`0600`).
for f in wal_state.json mac_network_snapshot.json pf_token; do
  if [[ -f "/Library/Application Support/NetGuard/${f}" && ! -f "/Library/Application Support/NetGuard/state/${f}" ]]; then
    mv "/Library/Application Support/NetGuard/${f}" "/Library/Application Support/NetGuard/state/${f}"
    chmod 0600 "/Library/Application Support/NetGuard/state/${f}"
  fi
done

touch /Library/Logs/netguardd.log
chown root:wheel /Library/Logs/netguardd.log
chmod 0600 /Library/Logs/netguardd.log

if [[ ! -d "/usr/local/bin" ]]; then
  mkdir -p /usr/local/bin
  chmod 0755 /usr/local/bin
fi
if [[ -x "/Applications/NetGuard.app/Contents/MacOS/netguard-ctl" ]]; then
  install -o root -g wheel -m 0755 \
    "/Applications/NetGuard.app/Contents/MacOS/netguard-ctl" \
    "/usr/local/bin/netguard-ctl"
fi

chown root:wheel /Library/LaunchDaemons/org.netguard.daemon.plist /Library/PrivilegedHelperTools/netguardd
chmod 0644 /Library/LaunchDaemons/org.netguard.daemon.plist
chmod 0755 /Library/PrivilegedHelperTools/netguardd

/bin/launchctl bootout system/org.netguard.daemon 2>/dev/null || true
sleep 0.3
/bin/launchctl bootstrap system /Library/LaunchDaemons/org.netguard.daemon.plist || true
/bin/launchctl kickstart -k system/org.netguard.daemon || true
exit 0
EOF
chmod 0755 "${PKG_SCRIPTS}/postinstall"

/usr/bin/pkgbuild --analyze --root "${STAGE}/root" "${COMPONENT_PLIST}" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "${COMPONENT_PLIST}" 2>/dev/null || true

PKG_SIGN_ARGS=()
if [[ -n "${APPLE_INSTALLER_IDENTITY:-}" ]]; then
  PKG_SIGN_ARGS+=(--sign "${APPLE_INSTALLER_IDENTITY}" --timestamp)
fi
/usr/bin/pkgbuild \
  --root "${STAGE}/root" \
  --component-plist "${COMPONENT_PLIST}" \
  --scripts "${PKG_SCRIPTS}" \
  --identifier "org.netguard.isolation.pkg" \
  --version "${VERSION}" \
  --install-location "/" \
  ${PKG_SIGN_ARGS[@]+"${PKG_SIGN_ARGS[@]}"} \
  "${PKG_PATH}" >/dev/null

rm -rf "${STAGE}"

echo "Packaged macOS DMG: ${DMG_PATH}"
echo "Packaged macOS PKG: ${PKG_PATH}"
ls -lh "${DMG_PATH}" "${PKG_PATH}"
