#!/usr/bin/env bash
# Install or upgrade Sallyport on RHEL 9 and its rebuilds (Rocky, Alma, CentOS Stream).
#   sudo ./install.sh                     # interactive
#   sudo ./install.sh --yes --admin-cidrs 192.168.1.0/24,192.168.20.50
#   sudo ./install.sh --upgrade           # what the updater runs; also fine after a manual git pull
# Re-running upgrades code, units and schema in place; secrets, env files and data are kept.
set -Eeuo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/usr/local/lib/sallyport
VENV="$PREFIX/venv"
ETC=/etc/sallyport
STATE=/var/lib/sallyport
NGX_LOG=/var/log/nginx/sallyport
PG_MAJOR=17
WEB_PORT=8099
INTERNAL_PORTS=10440-10499

ASSUME_YES=0
DB_MODE=local            # local | remote
DB_ADMIN_URL=""
LOG_DB_ADMIN_URL=""
DB_SSLMODE=require
ADMIN_CIDRS=""
ADMIN_PORT=8443
LISTEN_IP=""
SERVER_IP=""
ACME_EMAIL=""
ADMIN_USER=admin
ADOPT=ask                # ask | yes | no
SKIP_PACKAGES=0
NO_MASK=0
WITH_CLOUDFLARED=0
UPGRADE=0

usage() {
  cat <<EOF
Usage: sudo $0 [options]

  --yes                    answer yes to every prompt (non-interactive)
  --admin-cidrs LIST       comma-separated IPs/subnets allowed to reach the admin panel
                           (default: this host's LAN subnet + your SSH client address)
  --admin-port PORT        admin panel port on the LAN IP (default 8443)
  --listen-ip IP           local IP the admin panel binds to (default: primary IPv4)
  --admin-user NAME        initial admin username (default: admin)
  --acme-email EMAIL       Let's Encrypt account e-mail
  --db local|remote        PostgreSQL on this host (default) or an existing server
  --db-admin-url URL       remote mode: postgresql://superuser:pw@host:5432/postgres
  --log-db-admin-url URL   put traffic logs on a different PostgreSQL server
  --db-sslmode MODE        remote mode sslmode (default require)
  --adopt / --no-adopt     take over nginx.conf now / leave nginx untouched for now
  --skip-packages          do not call dnf
  --no-mask                leave installed-but-disabled web servers (e.g. httpd) unmasked
  --with-cloudflared       install cloudflared from Cloudflare's package repo (Cloudflare Tunnel support)
  --upgrade                upgrade an existing install without prompts; leaves other services alone
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1 ;;
    --admin-cidrs) ADMIN_CIDRS="$2"; shift ;;
    --admin-port) ADMIN_PORT="$2"; shift ;;
    --listen-ip) LISTEN_IP="$2"; shift ;;
    --admin-user) ADMIN_USER="$2"; shift ;;
    --acme-email) ACME_EMAIL="$2"; shift ;;
    --db) DB_MODE="$2"; shift ;;
    --db-admin-url) DB_ADMIN_URL="$2"; shift ;;
    --log-db-admin-url) LOG_DB_ADMIN_URL="$2"; shift ;;
    --db-sslmode) DB_SSLMODE="$2"; shift ;;
    --adopt) ADOPT=yes ;;
    --no-adopt) ADOPT=no ;;
    --skip-packages) SKIP_PACKAGES=1 ;;
    --no-mask) NO_MASK=1 ;;
    --with-cloudflared) WITH_CLOUDFLARED=1 ;;
    --upgrade) UPGRADE=1; ASSUME_YES=1; NO_MASK=1; ADOPT=no ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option $1"; usage; exit 2 ;;
  esac
  shift
done

c_bold=$'\e[1m'; c_red=$'\e[31m'; c_yel=$'\e[33m'; c_grn=$'\e[32m'; c_off=$'\e[0m'
step()  { echo; echo "${c_bold}==> $*${c_off}"; }
info()  { echo "    $*"; }
ok()    { echo "    ${c_grn}✓${c_off} $*"; }
warn()  { echo "    ${c_yel}!${c_off} $*"; }
die()   { echo "${c_red}ERROR:${c_off} $*" >&2; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

confirm() {   # confirm "question" [default y|n]
  local q="$1" def="${2:-n}" ans
  if [[ $ASSUME_YES -eq 1 ]]; then return 0; fi
  if [[ ! -t 0 ]]; then [[ $def == y ]]; return; fi
  read -r -p "    $q [$( [[ $def == y ]] && echo Y/n || echo y/N )] " ans || true
  ans="${ans:-$def}"
  [[ "$ans" =~ ^[Yy] ]]
}

ctl() { "$VENV/bin/python" -m sallyport.cli "$@"; }
# Tolerate unreachable repos (e.g. a lapsed RHEL subscription) as long as what we need is reachable.
DNF=(dnf -y --setopt=skip_if_unavailable=True)

step "Preflight"
[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
. /etc/os-release
[[ " ${ID} ${ID_LIKE:-} " =~ (rhel|fedora|centos) ]] || die "unsupported OS: $PRETTY_NAME"
[[ "${VERSION_ID%%.*}" -ge 9 ]] || warn "tested on EL9; detected $PRETTY_NAME"
ok "$PRETTY_NAME"
command -v systemctl >/dev/null || die "systemd required"
if [[ $UPGRADE -eq 1 ]]; then [[ -s "$ETC/web.env" ]] || die "--upgrade needs an existing install ($ETC/web.env missing)"; fi
SELINUX_MODE=$(getenforce 2>/dev/null || echo Disabled)
ok "SELinux: $SELINUX_MODE"

PRIMARY_IF=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
PRIMARY_IP=$(ip -4 -o addr show dev "${PRIMARY_IF:-lo}" 2>/dev/null | awk '{print $4; exit}')
[[ -n "$LISTEN_IP" ]] || LISTEN_IP="${PRIMARY_IP%%/*}"
SERVER_IP="$LISTEN_IP"
if [[ -z "$ADMIN_CIDRS" ]]; then
  LAN=$(python3 -c "import ipaddress,sys;print(ipaddress.ip_interface(sys.argv[1]).network)" "$PRIMARY_IP" 2>/dev/null || true)
  SSH_IP="${SSH_CLIENT:-}"; SSH_IP="${SSH_IP%% *}"
  ADMIN_CIDRS="$LAN"
  if [[ -n "$SSH_IP" ]]; then ADMIN_CIDRS="$ADMIN_CIDRS,$SSH_IP"; fi
fi
[[ $UPGRADE -eq 1 ]] || ok "admin panel: https://$LISTEN_IP:$ADMIN_PORT  allowed from: $ADMIN_CIDRS"

PY=""
find_python() {
  for cand in python3.12 python3.11 python3; do
    if command -v "$cand" >/dev/null && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
      PY=$(command -v "$cand"); return 0
    fi
  done
  return 1
}
if ! find_python; then
  # RHEL 9 ships 3.9 as python3; 3.11 comes from AppStream (needs a registered system).
  dnf -y -q --setopt=skip_if_unavailable=True install python3.11 python3.11-pip >/dev/null 2>&1 || true
  find_python || die "Python >= 3.11 is required (dnf install python3.11; on RHEL register the system first)"
fi
ok "Python: $($PY -V)"

step "Checking for conflicting web servers"
for svc in httpd apache2 lighttpd caddy haproxy traefik varnish envoy; do
  load=$(systemctl show "$svc.service" -p LoadState --value 2>/dev/null || echo not-found)
  [[ "$load" == "not-found" || -z "$load" ]] && continue
  active=$(systemctl show "$svc.service" -p ActiveState --value)
  enabled=$(systemctl show "$svc.service" -p UnitFileState --value)
  if [[ "$load" == "masked" || "$enabled" == "masked" ]]; then ok "$svc is masked"; continue; fi
  if [[ $UPGRADE -eq 1 ]]; then warn "$svc is $active / $enabled; left alone during an upgrade"; continue; fi
  if [[ "$active" == "active" || "$enabled" == "enabled" ]]; then
    warn "$svc is $active / $enabled and would fight nginx for ports 80/443"
    if confirm "Stop, disable and mask $svc?" y; then
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
      systemctl mask "$svc" >/dev/null
      ok "$svc stopped, disabled and masked"
    else
      die "resolve the $svc conflict first"
    fi
  else
    warn "$svc is installed but disabled"
    if [[ $NO_MASK -eq 0 ]] && confirm "Mask $svc so it can never start by accident?" y; then
      systemctl mask "$svc" >/dev/null; ok "$svc masked"
    fi
  fi
done
for port in 80 443 "$ADMIN_PORT"; do
  holder=$(ss -Htlnp "sport = :$port" 2>/dev/null | grep -o '(("[^"]*"' | sed 's/(("//; s/"//' | sort -u | grep -v '^nginx$' || true)
  [[ -z "$holder" ]] || die "port $port is in use by: $holder"
done
ok "ports 80, 443 and $ADMIN_PORT are free or held by nginx"

step "Packages"
need=(nginx nginx-mod-stream policycoreutils-python-utils firewalld openssl logrotate tar iproute git-core openssh)
missing=()
for p in "${need[@]}"; do rpm -q "$p" >/dev/null 2>&1 || missing+=("$p"); done
if [[ ${#missing[@]} -gt 0 ]]; then
  [[ $SKIP_PACKAGES -eq 1 ]] && die "missing packages: ${missing[*]}"
  info "installing: ${missing[*]}"
  "${DNF[@]}" install "${missing[@]}" || die "dnf could not install ${missing[*]}. Is the system subscribed / are repos reachable?"
fi
ok "nginx $(nginx -v 2>&1 | sed 's/.*\///'), stream module, SELinux tools, firewalld present"
systemctl enable nginx >/dev/null 2>&1
systemctl is-active --quiet nginx || systemctl start nginx
systemctl is-active --quiet firewalld || { systemctl enable --now firewalld >/dev/null 2>&1 && ok "firewalld started"; } || warn "firewalld not running"

pin_pgdg_repos() {
  # Stock PGDG repo URLs embed the OS minor release, which 404s once superseded and breaks all of dnf.
  # pgdg-common is left out on purpose: its libpq5 would replace RHEL's libpq.
  local el="${VERSION_ID%%.*}"
  cat > /etc/yum.repos.d/sallyport-pgdg.repo <<REPO
# Written by Sallyport install.sh (pin_pgdg_repos)
[sallyport-pgdg${PG_MAJOR}]
name=PostgreSQL ${PG_MAJOR} for EL${el} (PGDG, pinned by Sallyport)
baseurl=https://download.postgresql.org/pub/repos/yum/${PG_MAJOR}/redhat/rhel-${el}-\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL
REPO
  if [[ -f /etc/yum.repos.d/pgdg-redhat-all.repo ]]; then
    sed -i -E 's/^enabled[[:space:]]*=[[:space:]]*1/enabled=0/' /etc/yum.repos.d/pgdg-redhat-all.repo
  fi
}

if [[ "$DB_MODE" == "local" ]]; then
  if ! rpm -q "postgresql${PG_MAJOR}-server" >/dev/null 2>&1; then
    [[ $SKIP_PACKAGES -eq 1 ]] && die "postgresql${PG_MAJOR}-server missing"
    info "installing PostgreSQL $PG_MAJOR from the PostgreSQL project repository (PGDG)"
    # The repo package is only needed for its GPG key.
    rpm -q pgdg-redhat-repo >/dev/null 2>&1 || \
      "${DNF[@]}" install --disablerepo='*' \
        "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${VERSION_ID%%.*}-$(uname -m)/pgdg-redhat-repo-latest.noarch.rpm"
    pin_pgdg_repos
    "${DNF[@]}" -q module disable postgresql >/dev/null 2>&1 || true
    "${DNF[@]}" install --disablerepo='*' --enablerepo="sallyport-pgdg${PG_MAJOR}" "postgresql${PG_MAJOR}-server"
  fi
  if rpm -q pgdg-redhat-repo >/dev/null 2>&1; then pin_pgdg_repos; fi
  ok "PostgreSQL $PG_MAJOR installed (repo pinned to the EL major release)"
fi

if [[ $WITH_CLOUDFLARED -eq 1 ]]; then
  if ! command -v cloudflared >/dev/null; then
    [[ $SKIP_PACKAGES -eq 1 ]] && die "cloudflared missing"
    info "installing cloudflared from pkg.cloudflare.com (signed repository, updates with dnf)"
    curl -fsSL https://pkg.cloudflare.com/cloudflared-ascii.repo -o /etc/yum.repos.d/cloudflared.repo
    "${DNF[@]}" install --disablerepo='*' --enablerepo=cloudflared-stable cloudflared
  fi
  ok "$(cloudflared --version 2>&1 | head -1)"
fi

step "Service accounts (least privilege)"
getent group sallyport-rpc >/dev/null || groupadd -r sallyport-rpc
for u in sallyport sallyport-col; do
  id "$u" >/dev/null 2>&1 || useradd -r -U -M -d "$STATE" -s /sbin/nologin -c "sallyport $u" "$u"
  usermod -aG sallyport-rpc "$u"
done
ok "sallyport (web panel), sallyport-col (collector); root only for the agent"

step "Directories and permissions"
install -d -m 0750 -o root -g sallyport "$ETC"
install -d -m 0755 -o root -g root "$ETC/keys"
install -d -m 0750 -o root -g root "$ETC/ssl" "$ETC/ssl/live"
install -d -m 0700 -o root -g root "$ETC/letsencrypt" "$ETC/cloudflared"
install -d -m 0755 -o root -g root "$STATE" "$STATE/geo" "$STATE/acme-webroot" "$STATE/acme-webroot/.well-known/acme-challenge"
install -d -m 0700 -o root -g root "$STATE/credentials" "$STATE/backups" "$STATE/letsencrypt-work" "$STATE/letsencrypt-logs"
install -d -m 0750 -o sallyport-col -g sallyport-col "$STATE/collector"
install -d -m 0750 -o nginx -g sallyport-col "$NGX_LOG"
for f in access.json stream.json; do
  [[ -e "$NGX_LOG/$f" ]] || install -m 0640 -o nginx -g sallyport-col /dev/null "$NGX_LOG/$f"
done
install -d -m 0755 "$PREFIX"
ok "config $ETC, state $STATE, logs $NGX_LOG"

step "Python environment"
# Each install gets its own environment under envs/; $VENV is a symlink to the active one, so an
# update can be undone by pointing it back.
ENVS="$PREFIX/envs"
install -d -m 0755 "$ENVS"
if [[ -d "$VENV" && ! -L "$VENV" ]]; then
  OLD_ENV="$ENVS/previous-$(date +%Y%m%d%H%M%S)"
  mv "$VENV" "$OLD_ENV" && ln -s "$OLD_ENV" "$VENV"
fi
VERSION=$(sed -n 's/^__version__ = "\([^"]*\)"$/\1/p' "$SRC_DIR/sallyport/__init__.py")
[[ -n "$VERSION" ]] || die "cannot read the version from $SRC_DIR/sallyport/__init__.py"
NEW_ENV="$ENVS/$VERSION-$(date +%Y%m%d%H%M%S)"
"$PY" -m venv "$NEW_ENV"
"$NEW_ENV/bin/pip" install -q --upgrade pip wheel setuptools
"$NEW_ENV/bin/pip" install -q -r "$SRC_DIR/requirements.txt"
"$NEW_ENV/bin/pip" install -q --no-deps "$SRC_DIR"
"$NEW_ENV/bin/python" -m compileall -q "$NEW_ENV/lib" >/dev/null 2>&1 || true
"$NEW_ENV/bin/python" -c 'import sallyport.web.app, sallyport.agent.server' || die "the new environment does not import"
ln -sfn "$NEW_ENV" "$PREFIX/venv.next" && mv -Tf "$PREFIX/venv.next" "$VENV"
ln -sf "$VENV/bin/sallyport-ctl" /usr/local/sbin/sallyport-ctl
install -m 0644 "$SRC_DIR/README.md" "$PREFIX/README.md"
# Keep the active environment and the two before it.
KEPT=0
for env_dir in $(ls -1dt "$ENVS"/*/ 2>/dev/null); do
  env_dir="${env_dir%/}"; KEPT=$((KEPT + 1))
  [[ $KEPT -le 3 || "$env_dir" == "$NEW_ENV" ]] || rm -rf "$env_dir"
done
rm -rf "$PREFIX/venv.old"
ok "Sallyport $VERSION installed in $NEW_ENV; CLI: sallyport-ctl"

step "SELinux"
if [[ "$SELINUX_MODE" != "Disabled" ]]; then
  # Only add missing rules; each semanage call rebuilds the policy
  FCTX_LOCAL=$(semanage fcontext -l -C 2>/dev/null || true)
  PORTS_LOCAL=$(semanage port -l -C 2>/dev/null || true)
  RELABEL_ALL=$(( UPGRADE == 0 ))
  fctx() {  # fctx TYPE REGEX
    awk -v r="$2" -v t=":$1:" '$1 == r && index($NF, t) { f = 1 } END { exit !f }' <<<"$FCTX_LOCAL" && return 0
    semanage fcontext -a -t "$1" "$2" 2>/dev/null || semanage fcontext -m -t "$1" "$2"
    RELABEL_ALL=1
  }
  fctx cert_t "$ETC/ssl(/.*)?"
  fctx cert_t "$ETC/letsencrypt(/.*)?"
  fctx httpd_sys_content_t "$STATE/acme-webroot(/.*)?"
  fctx httpd_log_t "$NGX_LOG(/.*)?"
  if [[ $RELABEL_ALL -eq 1 ]]; then
    restorecon -RF "$ETC" "$STATE" "$NGX_LOG" "$PREFIX" >/dev/null
  else
    # Relabel only the new environment on upgrades
    restorecon -RF "$ETC" "$STATE" "$NGX_LOG" "$NEW_ENV" >/dev/null
    restorecon -F "$PREFIX" "$PREFIX"/* "$ENVS"/* >/dev/null
  fi
  label_port() {  # label_port PROTO PORT|RANGE
    awk -v p="$1" -v n="$2" '$1 == "http_port_t" && $2 == p { for (i = 3; i <= NF; i++) { gsub(",", "", $i); if ($i == n) f = 1 } } END { exit !f }' <<<"$PORTS_LOCAL" && return 0
    if ! semanage port -a -t http_port_t -p "$1" "$2" 2>/dev/null; then
      semanage port -m -t http_port_t -p "$1" "$2" 2>/dev/null || true
    fi
  }
  for proto in tcp udp; do label_port "$proto" "$INTERNAL_PORTS"; done
  label_port tcp "$ADMIN_PORT"
  for sebool in httpd_can_network_connect httpd_setrlimit; do
    [[ "$(getsebool "$sebool" 2>/dev/null)" == *"--> on" ]] || setsebool -P "$sebool" on
  done
  ok "file contexts, http_port_t for $ADMIN_PORT and $INTERNAL_PORTS, httpd_can_network_connect, httpd_setrlimit"
else
  warn "SELinux disabled; skipping"
fi

step "Database ($DB_MODE)"
write_env() {  # write_env FILE OWNER_GROUP MODE  (stdin = content); never overwrites
  local f="$1"
  if [[ ! -e "$f" ]]; then
    install -m "$3" -o root -g "$2" /dev/null "$f"
    cat > "$f"
  fi
  chown "root:$2" "$f"; chmod "$3" "$f"
}
SOCK="host=/run/postgresql"
if [[ "$DB_MODE" == "local" ]]; then
  PGDATA="/var/lib/pgsql/$PG_MAJOR/data"
  pg_conf_sum() { cat "$PGDATA"/{sallyport.conf,postgresql.conf,pg_hba.conf,pg_ident.conf} 2>/dev/null | md5sum; }
  PG_BEFORE=$(pg_conf_sum)
  if [[ ! -s "$PGDATA/PG_VERSION" ]]; then
    "/usr/pgsql-$PG_MAJOR/bin/postgresql-$PG_MAJOR-setup" initdb
    ok "cluster initialised in $PGDATA"
  fi
  install -m 0640 -o postgres -g postgres "$SRC_DIR/deploy/postgresql/sallyport.conf" "$PGDATA/sallyport.conf"
  grep -q "include_if_exists = 'sallyport.conf'" "$PGDATA/postgresql.conf" || \
    echo "include_if_exists = 'sallyport.conf'" >> "$PGDATA/postgresql.conf"
  if ! grep -q "map=sallyport" "$PGDATA/pg_hba.conf"; then
    sed -i '0,/^local/s//local   sallyport   all   peer map=sallyport\n&/' "$PGDATA/pg_hba.conf"
  fi
  if ! grep -q "^sallyport " "$PGDATA/pg_ident.conf"; then
    cat >> "$PGDATA/pg_ident.conf" <<EOF
# Sallyport: unix user -> database role (no passwords on the local socket)
sallyport  postgres       postgres
sallyport  root           sallyport_owner
sallyport  root           sallyport_agent
sallyport  sallyport      sallyport_web
sallyport  sallyport-col  sallyport_collector
EOF
  fi
  grep -q "^sallyport  postgres" "$PGDATA/pg_ident.conf" || echo "sallyport  postgres     postgres" >> "$PGDATA/pg_ident.conf"
  systemctl enable "postgresql-$PG_MAJOR" >/dev/null 2>&1
  if ! systemctl is-active --quiet "postgresql-$PG_MAJOR"; then
    systemctl start "postgresql-$PG_MAJOR"
  elif [[ "$(pg_conf_sum)" != "$PG_BEFORE" ]]; then
    systemctl restart "postgresql-$PG_MAJOR"
  fi
  for i in $(seq 1 30); do sudo -u postgres psql -qAtc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
  psql_su() { sudo -u postgres psql -v ON_ERROR_STOP=1 -qAt "$@"; }
  for role in sallyport_owner sallyport_web sallyport_agent sallyport_collector; do
    [[ "$(psql_su -c "select 1 from pg_roles where rolname='$role'")" == 1 ]] || psql_su -c "create role $role login"
  done
  [[ "$(psql_su -c "select 1 from pg_database where datname='sallyport'")" == 1 ]] || psql_su -c "create database sallyport owner sallyport_owner"
  psql_su -c "revoke all on database sallyport from public" \
          -c "grant connect on database sallyport to sallyport_web, sallyport_agent, sallyport_collector"
  psql_su -d sallyport -c "revoke create on schema public from public"
  ok "PostgreSQL $PG_MAJOR on the unix socket only; peer authentication per service account"
  URL() { echo "postgresql+psycopg://$1@/sallyport?$SOCK"; }
  write_env "$ETC/owner.env" root 0600 <<EOF
SALLYPORT_OWNER_DB_URL=$(URL sallyport_owner)
SALLYPORT_OWNER_LOG_DB_URL=$(URL sallyport_owner)
EOF
  write_env "$ETC/agent.env" root 0600 <<EOF
SALLYPORT_DB_URL=$(URL sallyport_agent)
SALLYPORT_LOG_DB_URL=$(URL sallyport_agent)
SALLYPORT_WEB_PORT=$WEB_PORT
EOF
  write_env "$ETC/web.env" sallyport 0640 <<EOF
SALLYPORT_DB_URL=$(URL sallyport_web)
SALLYPORT_LOG_DB_URL=$(URL sallyport_web)
SALLYPORT_SECRET_KEY=$(head -c 48 /dev/urandom | base64 | tr -d '\n/+=')
SALLYPORT_WEB_BIND=127.0.0.1
SALLYPORT_WEB_PORT=$WEB_PORT
EOF
  write_env "$ETC/collector.env" sallyport-col 0640 <<EOF
SALLYPORT_DB_URL=$(URL sallyport_collector)
SALLYPORT_LOG_DB_URL=$(URL sallyport_collector)
EOF
else
  [[ -n "$DB_ADMIN_URL" || -s "$ETC/owner.env" ]] || die "--db remote needs --db-admin-url (or existing env files)"
  write_env "$ETC/owner.env" root 0600 </dev/null
  write_env "$ETC/agent.env" root 0600 <<EOF
SALLYPORT_WEB_PORT=$WEB_PORT
EOF
  write_env "$ETC/web.env" sallyport 0640 <<EOF
SALLYPORT_SECRET_KEY=$(head -c 48 /dev/urandom | base64 | tr -d '\n/+=')
SALLYPORT_WEB_BIND=127.0.0.1
SALLYPORT_WEB_PORT=$WEB_PORT
EOF
  write_env "$ETC/collector.env" sallyport-col 0640 </dev/null
  if [[ -n "$DB_ADMIN_URL" ]]; then
    kind=both; [[ -n "$LOG_DB_ADMIN_URL" ]] && kind=config
    ctl provision-db --admin-url "$DB_ADMIN_URL" --kind "$kind" --sslmode "$DB_SSLMODE"
  fi
  [[ -n "$LOG_DB_ADMIN_URL" ]] && ctl provision-db --admin-url "$LOG_DB_ADMIN_URL" --kind log --sslmode "$DB_SSLMODE"
  chown root:sallyport "$ETC/web.env"; chown root:sallyport-col "$ETC/collector.env"
  ok "remote database configured"
fi
grep -q '^SALLYPORT_WEB_PORT=' "$ETC/agent.env" || echo "SALLYPORT_WEB_PORT=$WEB_PORT" >> "$ETC/agent.env"

step "Secrets and schema"
ctl init-secrets >/dev/null
chown root:sallyport "$ETC/proxy-secret"; chmod 0640 "$ETC/proxy-secret"
chmod 0600 "$ETC/keys/agent.key"; chmod 0644 "$ETC/keys/agent.pub"
ok "agent X25519 keypair (DNS credentials are sealed to it) and proxy secret"
ctl migrate | sed 's/^/    /'
ctl bootstrap --server-ip "$SERVER_IP" --listen-ip "$LISTEN_IP" --admin-port "$ADMIN_PORT" \
              --admin-cidrs "$ADMIN_CIDRS" ${ACME_EMAIL:+--acme-email "$ACME_EMAIL"} | sed 's/^/    /'

step "Updates"
install -d -m 0755 -o root -g root "$ETC/update"
if [[ ! -s "$ETC/update.conf" ]]; then
  REPO=$(git -C "$SRC_DIR" remote get-url origin 2>/dev/null | sed -E 's#^git@([^:]+):#https://\1/#' || true)
  [[ "$REPO" =~ ^https:// ]] || REPO=""
  install -m 0644 -o root -g root /dev/null "$ETC/update.conf"
  printf '%s\n' "# Git repository Sallyport checks for signed release tags (https://)." \
    "SALLYPORT_UPDATE_REPO=$REPO" > "$ETC/update.conf"
fi
# A release may rotate the trusted keys; it was already verified with the old ones before this runs.
if grep -qv '^[[:space:]]*\(#\|$\)' "$SRC_DIR/deploy/release/allowed_signers"; then
  install -m 0644 -o root -g root "$SRC_DIR/deploy/release/allowed_signers" "$ETC/update/allowed_signers"
elif [[ ! -e "$ETC/update/allowed_signers" ]]; then
  install -m 0644 -o root -g root "$SRC_DIR/deploy/release/allowed_signers" "$ETC/update/allowed_signers"
fi
KEYS=$(grep -cv '^[[:space:]]*\(#\|$\)' "$ETC/update/allowed_signers" || true)
UPDATE_REPO=$(sed -n 's/^SALLYPORT_UPDATE_REPO=//p' "$ETC/update.conf")
if [[ -n "$UPDATE_REPO" && "$KEYS" -gt 0 ]]; then
  ok "updates from $UPDATE_REPO, $KEYS trusted release key(s)"
else
  warn "updates are off until $ETC/update.conf names a repository and $ETC/update/allowed_signers has a key"
fi

step "Services"
install -m 0644 "$SRC_DIR"/deploy/systemd/sallyport-*.service "$SRC_DIR"/deploy/systemd/sallyport-*.timer /etc/systemd/system/
install -m 0644 "$SRC_DIR/deploy/logrotate/sallyport" /etc/logrotate.d/sallyport
if [[ "$DB_MODE" != "local" ]]; then
  sed -i 's/ postgresql-17.service//' /etc/systemd/system/sallyport-*.service
fi
systemctl daemon-reload
systemctl enable sallyport-agent sallyport-web sallyport-collector >/dev/null 2>&1
systemctl enable --now sallyport-feeds.timer >/dev/null 2>&1 || true
# sallyport-cloudflared is enabled by the agent once a tunnel is configured.
[[ -s "$ETC/cloudflared/token" ]] && systemctl try-restart sallyport-cloudflared >/dev/null 2>&1 || true
systemctl restart sallyport-agent
for i in $(seq 1 20); do [[ -S /run/sallyport/agent.sock ]] && break; sleep 0.5; done
[[ -S /run/sallyport/agent.sock ]] || die "agent did not start: journalctl -u sallyport-agent"
systemctl restart sallyport-web sallyport-collector
ok "sallyport-agent (root), sallyport-web (sallyport), sallyport-collector (sallyport-col)"

step "Admin account"
if ctl user list | grep -q .; then
  ok "users already exist ($(ctl user list | wc -l))"
elif [[ $UPGRADE -eq 1 ]]; then
  warn "no panel users; create one with: sallyport-ctl user add admin --role admin"
else
  if [[ $ASSUME_YES -eq 1 || ! -t 0 ]]; then
    ctl user add "$ADMIN_USER" --role admin --generate | sed 's/^/    /'
    warn "note the generated password above; you must change it at first login"
  else
    info "create the first admin ($ADMIN_USER)"
    ctl user add "$ADMIN_USER" --role admin
  fi
fi

step "nginx configuration"
if grep -q "Managed by Sallyport" /etc/nginx/nginx.conf 2>/dev/null; then
  info "nginx.conf is already managed; applying the current configuration"
  ctl apply --summary "installer upgrade" | sed 's/^/    /' || warn "apply failed; see Apply & history in the panel"
else
  cat <<EOF
    Sallyport will now take over /etc/nginx/nginx.conf:
      * the original is saved to $STATE/backups/original/
      * every file in /etc/nginx/conf.d and /etc/nginx/stream.d keeps loading ("legacy")
      * unknown hosts and bare-IP requests are dropped by a catch-all (no certificate leaks)
      * the admin panel listens on https://$LISTEN_IP:$ADMIN_PORT (allowlist: $ADMIN_CIDRS)
      * the config is validated with nginx -t first and rolled back if the reload fails
EOF
  if [[ "$ADOPT" == yes ]] || { [[ "$ADOPT" == ask ]] && confirm "Apply now?" y; }; then
    ctl apply --summary "initial adoption by installer" | sed 's/^/    /' || die "apply failed; nginx still runs the previous config"
  else
    warn "skipped. Run 'sallyport-ctl apply' when ready."
  fi
fi

step "Done"
cat <<EOF
    Admin panel : https://$(ctl get admin.listen_ip || echo "$LISTEN_IP"):$(ctl get admin.port || echo "$ADMIN_PORT")   (self-signed certificate)
    Allowed from: $(ctl get admin.allowed_cidrs || echo "$ADMIN_CIDRS")   (change under Settings → Admin access)
    CLI         : sallyport-ctl doctor | status | apply | update | user ...
    Logs        : journalctl -u sallyport-agent -u sallyport-web -u sallyport-collector
    Geo data (DB-IP Lite) downloads in the background within a minute.
EOF
