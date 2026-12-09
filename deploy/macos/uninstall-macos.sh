#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 sudo 运行卸载恢复脚本: sudo $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CTL_BIN=""
if [[ -x "/usr/local/bin/netguard-ctl" ]]; then
  CTL_BIN="/usr/local/bin/netguard-ctl"
elif [[ -x "${SCRIPT_DIR}/../MacOS/netguard-ctl" ]]; then
  CTL_BIN="${SCRIPT_DIR}/../MacOS/netguard-ctl"
elif [[ -x "/Applications/NetGuard.app/Contents/MacOS/netguard-ctl" ]]; then
  CTL_BIN="/Applications/NetGuard.app/Contents/MacOS/netguard-ctl"
fi

if [[ -n "${CTL_BIN}" ]]; then
  "${CTL_BIN}" disable --emergency || true
fi

/bin/launchctl bootout system/org.netguard.daemon 2>/dev/null || true
/usr/bin/killall netguardd 2>/dev/null || true

# Fallback full kernel & network cleanup even if netguard-ctl was already removed
/sbin/pfctl -a com.apple/000.netguard.isolation -F all 2>/dev/null || true
for tok_file in "/Library/Application Support/NetGuard/state/pf_token" "/Library/Application Support/NetGuard/pf_token"; do
  if [[ -f "${tok_file}" ]]; then
    tok="$(tr -cd '0-9' < "${tok_file}")"
    if [[ -n "${tok}" ]]; then
      /sbin/pfctl -X "${tok}" 2>/dev/null || true
    fi
  fi
done

/sbin/ifconfig lo0 -alias 127.77.0.1 2>/dev/null || true
while IFS= read -r svc; do
  [[ -z "${svc}" || "${svc}" == An\ asterisk* || "${svc}" == \** ]] && continue
  dns_cur="$(/usr/sbin/networksetup -getdnsservers "${svc}" 2>/dev/null || true)"
  if [[ "${dns_cur}" == "127.77.0.1" ]]; then
    /usr/sbin/networksetup -setdnsservers "${svc}" Empty 2>/dev/null || true
  fi
done < <(/usr/sbin/networksetup -listallnetworkservices 2>/dev/null || true)
/usr/bin/dscacheutil -flushcache 2>/dev/null || true
/usr/bin/killall -HUP mDNSResponder 2>/dev/null || true

rm -f /Library/LaunchDaemons/org.netguard.daemon.plist
rm -f /Library/PrivilegedHelperTools/netguardd
rm -f /usr/local/bin/netguard-ctl
rm -f /Library/Logs/netguardd.log
rm -rf /var/run/netguard
rm -rf "/Library/Application Support/NetGuard/state"

/usr/sbin/pkgutil --forget org.netguard.isolation.pkg >/dev/null 2>&1 || true

echo "NetGuard macOS 特权守护进程、PF 锚点、引用计数与 DNS 状态已安全卸载并恢复正常网络。"
