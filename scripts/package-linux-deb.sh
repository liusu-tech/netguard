#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="0.1.0"
ARCH="$(dpkg --print-architecture)"
OUT_DIR="${ROOT}/release"
STAGE="${OUT_DIR}/deb-stage"
DEB_PATH="${OUT_DIR}/netguard_${VERSION}_${ARCH}.deb"

APP_BIN="${ROOT}/src-tauri/target/release/netguard-app"
DAEMON_BIN="${ROOT}/target/release/netguardd"
CTL_BIN="${ROOT}/target/release/netguard-ctl"

for f in "${APP_BIN}" "${DAEMON_BIN}" "${CTL_BIN}"; do
  if [[ ! -x "${f}" ]]; then
    echo "Missing release binary: ${f}" >&2
    exit 1
  fi
done

rm -rf "${STAGE}" "${DEB_PATH}" "${OUT_DIR}/netguard-linux-${ARCH}"
mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/local/sbin" \
  "${STAGE}/usr/local/bin" \
  "${STAGE}/usr/lib/systemd/system" \
  "${STAGE}/usr/lib/sysusers.d" \
  "${STAGE}/usr/share/polkit-1/actions" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/icons/hicolor/32x32/apps" \
  "${STAGE}/usr/share/icons/hicolor/128x128/apps" \
  "${STAGE}/usr/share/icons/hicolor/256x256/apps" \
  "${STAGE}/usr/share/icons/hicolor/512x512/apps"

install -m 0755 "${APP_BIN}" "${STAGE}/usr/bin/netguard"
install -m 0755 "${DAEMON_BIN}" "${STAGE}/usr/local/sbin/netguardd"
install -m 0755 "${CTL_BIN}" "${STAGE}/usr/local/bin/netguard-ctl"

install -m 0644 "${ROOT}/deploy/linux/netguardd.service" "${STAGE}/usr/lib/systemd/system/netguardd.service"
install -m 0644 "${ROOT}/deploy/linux/netguard.sysusers" "${STAGE}/usr/lib/sysusers.d/netguard.conf"
install -m 0644 "${ROOT}/deploy/linux/org.netguard.isolation.policy" "${STAGE}/usr/share/polkit-1/actions/org.netguard.isolation.policy"

install -m 0644 "${ROOT}/src-tauri/icons/32x32.png" "${STAGE}/usr/share/icons/hicolor/32x32/apps/netguard.png"
install -m 0644 "${ROOT}/src-tauri/icons/128x128.png" "${STAGE}/usr/share/icons/hicolor/128x128/apps/netguard.png"
install -m 0644 "${ROOT}/src-tauri/icons/128x128@2x.png" "${STAGE}/usr/share/icons/hicolor/256x256/apps/netguard.png"
install -m 0644 "${ROOT}/src-tauri/icons/icon.png" "${STAGE}/usr/share/icons/hicolor/512x512/apps/netguard.png"

cat > "${STAGE}/usr/share/applications/netguard.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=NetGuard
GenericName=Network Isolator
Comment=跨平台多引擎内核级 Fail-Closed 网络隔离客户端
Exec=/usr/bin/netguard
Icon=netguard
Terminal=false
Categories=Network;Security;System;
StartupWMClass=netguard-app
EOF
chmod 0644 "${STAGE}/usr/share/applications/netguard.desktop"

INSTALLED_KB="$(du -sk "${STAGE}/usr" | awk '{print $1}')"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: netguard
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, nftables, iproute2, polkitd | policykit-1
Maintainer: NetGuard Maintainers <noreply@netguard.local>
Description: Cross-platform multi-engine kernel Fail-Closed network isolator
 NetGuard provides engine-agnostic kernel-level Fail-Closed network isolation
 supporting Xray-core, V2Ray, Mihomo, sing-box, and custom sandboxed engines,
 with zero-leak TUN handover, 2-hop residential proxy chains, LAN peer allowlists,
 and real-time Sankey connection flow monitoring.
EOF

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/netguard.conf || true
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now netguardd.service || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop netguardd.service || true
  systemctl disable netguardd.service || true
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

dpkg-deb --root-owner-group --build "${STAGE}" "${DEB_PATH}"
rm -rf "${STAGE}"

# Also copy a standalone portable directory for direct testing without installing .deb.
PORTABLE="${OUT_DIR}/netguard-linux-${ARCH}"
mkdir -p "${PORTABLE}"
install -m 0755 "${APP_BIN}" "${PORTABLE}/netguard"
install -m 0755 "${DAEMON_BIN}" "${PORTABLE}/netguardd"
install -m 0755 "${CTL_BIN}" "${PORTABLE}/netguard-ctl"

echo "Packaged Debian bundle: ${DEB_PATH}"
echo "Portable binaries dir:  ${PORTABLE}"
ls -lh "${DEB_PATH}" "${PORTABLE}"
