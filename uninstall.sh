#!/usr/bin/env bash
# Remove Sallyport and give nginx back its original configuration.
#   sudo ./uninstall.sh            # keep database, certificates and backups
#   sudo ./uninstall.sh --purge    # also drop the local database and all Sallyport data
set -Eeuo pipefail
PURGE=0; [[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
VENV=/usr/local/lib/sallyport/venv

echo "==> Restoring the original nginx.conf"
if [[ -f /var/lib/sallyport/backups/original/nginx.conf ]]; then
  "$VENV/bin/python" -m sallyport.cli restore-original || {
    cp /var/lib/sallyport/backups/original/nginx.conf /etc/nginx/nginx.conf
    rm -rf /etc/nginx/sallyport
    restorecon -F /etc/nginx/nginx.conf || true
    nginx -t && systemctl reload nginx
  }
else
  echo "    no original backup found; leaving nginx.conf as is"
fi

echo "==> Firewall rules added by Sallyport"
if [[ -f /var/lib/sallyport/firewall.json ]] && firewall-cmd --state >/dev/null 2>&1; then
  python3 - <<'PY'
import json, subprocess
st = json.load(open("/var/lib/sallyport/firewall.json"))
zone = st.get("zone") or "public"
for p in st.get("ports", []):
    for perm in ([], ["--permanent"]):
        subprocess.run(["firewall-cmd", *perm, f"--zone={zone}", f"--remove-port={p}"], capture_output=True)
for r in st.get("rich", []):
    for perm in ([], ["--permanent"]):
        subprocess.run(["firewall-cmd", *perm, f"--zone={zone}", f"--remove-rich-rule={r}"], capture_output=True)
print("    removed", len(st.get("ports", [])), "ports and", len(st.get("rich", [])), "rich rules")
PY
fi

echo "==> Services"
systemctl disable --now sallyport-cloudflared sallyport-web sallyport-collector sallyport-agent >/dev/null 2>&1 || true
rm -f /etc/systemd/system/sallyport-*.service /etc/logrotate.d/sallyport /usr/local/sbin/sallyport-ctl
systemctl daemon-reload
rm -rf /usr/local/lib/sallyport

if [[ $PURGE -eq 1 ]]; then
  echo "==> Purging data"
  if command -v psql >/dev/null && id postgres >/dev/null 2>&1; then
    sudo -u postgres psql -qc "drop database if exists sallyport" || true
    for r in sallyport_web sallyport_agent sallyport_collector sallyport_owner; do sudo -u postgres psql -qc "drop role if exists $r" || true; done
  fi
  rm -rf /etc/sallyport /var/lib/sallyport /var/log/nginx/sallyport
  userdel sallyport 2>/dev/null || true; userdel sallyport-col 2>/dev/null || true; groupdel sallyport-rpc 2>/dev/null || true
  for t in "/etc/sallyport/ssl(/.*)?" "/etc/sallyport/letsencrypt(/.*)?" "/var/lib/sallyport/acme-webroot(/.*)?" "/var/log/nginx/sallyport(/.*)?"; do
    semanage fcontext -d "$t" 2>/dev/null || true
  done
else
  echo "    kept /etc/sallyport, /var/lib/sallyport and the database (use --purge to remove)"
fi
echo "==> Sallyport removed. nginx is running its original configuration."
