# Sallyport
A least-privilege control panel for nginx: route your domains to the right backends, manage certificates, and filter, block and log traffic. Built for RHEL and SELinux.

> **Sallyport** turns nginx into a managed reverse proxy for one public IP. From a web panel, you send each domain, and each path within it, to the backend that serves it: a VM, a container or a Kubernetes load balancer. Certificates come from Let's Encrypt through Cloudflare or Route 53 DNS, or traffic can arrive through a Cloudflare Tunnel. Every change is tested with `nginx -t` before it goes live, checked after the reload, and rolled back automatically if anything fails.
>
> It's built around least privilege. The web panel runs unprivileged and can only ask a small root agent to apply changes, which the agent validates first. Each service connects to the database with its own role, and the admin panel answers only from networks you allow. Requests for unknown hostnames or the bare IP are dropped. Every request is logged with its location, device and whether it came from a bot. That data feeds an analytics page, geo-blocking, and automatic bans for scanners and exploit attempts.

**Feature list**, if you want one under the introduction:

> - Routing by domain and path, with several domains able to share one backend
> - TLS termination or passthrough, with Let's Encrypt certificates over Cloudflare or Route 53 DNS
> - Cloudflare Tunnel support, with cloudflared on the same server or another machine
> - Sends backends the hostname they expect when it differs from the public one
> - Admin panel with SQL-backed accounts, roles, MFA and an allowlist of networks
> - Traffic logs and analytics with geolocation, device details and bot detection
> - Geo-blocking, bot blocking, an exploit shield and automatic bans
> - TCP and UDP port forwarding, with the firewall opened for you
> - SELinux and firewalld aware; finds conflicting web servers at setup and offers to fix them
> - Optional remote PostgreSQL and remote syslog

A self-hosted, SELinux-aware management layer for an **nginx edge reverse proxy**: one public IP, ports 80/443
forwarded to this box, and traffic routed by FQDN (and optionally by path) to internal services, Kubernetes
load balancers, or raw TCP/UDP backends.

* **Routing**: hosts with any number of domains (wildcards OK), path routing per host (prefix / exact / regex,
  strip or replace prefixes), upstream pools shared by many hosts (e.g. one MetalLB / ingress IP for dozens of
  domains), redirects and fixed responses, WebSockets, upstream HTTPS with SNI.
* **TLS**: terminate here, **pass through** to a backend that holds its own certificate (SNI multiplexer on :443,
  client IPs preserved with PROXY protocol), or plain HTTP. Let's Encrypt via **DNS-01 (Cloudflare, AWS Route 53)**
  or HTTP-01, existing certificate files, self-signed. Automatic renewal.
* **Port forwarding**: TCP/UDP stream forwards with automatic nginx, **SELinux port labelling and firewalld**
  provisioning.
* **Catch-all block**: unknown hosts and bare-IP scans are dropped (`444`), and TLS handshakes for unknown names
  are refused, so scanners never learn your hostnames from a default certificate.
* **Protection**: global IP bans (manual + automatic), per-host IP allow/deny, path-level allowlists,
  **geo-blocking** (allow-only or block lists), bot blocking (scanners, AI crawlers, scripted clients),
  global **exploit shield** with first-hit bans, vulnerability-probe shield, per-host rate limits, maintenance gate
  with unlock key.
* **Visibility**: JSON access logs enriched with **geolocation, ASN, device / browser / OS, bot score** and stored in
  PostgreSQL; searchable traffic log, per-IP profile, analytics dashboard; optional syslog forwarding to a SIEM.
* **Least privilege**: see below.

## Architecture

```
            Internet ──► router :80/:443 ──► nginx (this host)
                                               │  JSON logs ─────────────► sallyport-collector (sallyport-col)
                                               │                              geo/ASN · UA/device · bot score
                                               │                              auto-ban ─┐      │
  admin ──► https://LAN-IP:8443 ─► nginx ─► sallyport-web (sallyport, 127.0.0.1:8099)    │      ▼
            (allowlist ×3)                      │ writes desired state                 │  PostgreSQL
                                                ▼                                      │  (local socket
                                      PostgreSQL ◄───────── reads ─── sallyport-agent ◄─┘   or remote)
                                                            (root, unix socket RPC)
                                                 renders → nginx -t → swap → reload → verify → rollback
                                                 certbot · semanage · firewall-cmd
```

| Component | Runs as | Can do |
|---|---|---|
| `sallyport-web` | `sallyport` | Admin UI. Reads/writes desired state in the DB. Cannot write any file, cannot read DNS credentials (they're sealed to the agent's key), cannot touch nginx: it can only ask the agent to *render & apply what's in the DB*. Heavily sandboxed systemd unit. |
| `sallyport-collector` | `sallyport-col` | Reads only the Sallyport JSON logs, writes the log DB and bans. Its only agent permission is `bans.sync`. |
| `sallyport-agent` | root | The only privileged process. No "run command"/"write file" API: it renders config itself from re-validated DB rows. Callers are identified by kernel-verified `SO_PEERCRED`. |
| PostgreSQL | `postgres` | Unix socket only by default. Each service has its own role with table-level grants (peer auth, no passwords locally). |

Admin panel access is enforced **three times**: firewalld rich rules on the admin port, nginx `allow/deny`, and
the app itself (plus a shared secret header so the app only accepts requests that came through nginx).
Users have roles **viewer / operator / admin**, argon2 passwords, optional/required TOTP MFA, lockout, CSRF
protection, strict CSP, and every action is in the audit log.

## Install

Requirements: RHEL 9 family (RHEL, Rocky, Alma), systemd, SELinux enforcing or permissive, ~300 MB RAM.

```bash
git clone <this repo> /opt/sallyport
cd /opt/sallyport
sudo ./install.sh
```

The installer:

1. checks for conflicting web servers (httpd, lighttpd, caddy, haproxy, traefik, varnish…) and **asks** before
   stopping/disabling/masking them, and refuses to continue if something else holds 80/443/the admin port;
2. makes sure nginx, the nginx stream module, SELinux tooling and firewalld are installed;
3. installs PostgreSQL 17 from the PostgreSQL project's repo (works even when RHEL repos are unreachable), or
   provisions a **remote** server;
4. creates the service accounts, directories, SELinux file contexts / port labels / booleans
   (`httpd_can_network_connect`, `httpd_setrlimit`);
5. installs the Python environment in `/usr/local/lib/sallyport/venv`, the systemd units and logrotate config;
6. creates the schema and roles, an admin user, and then **asks** before taking over `nginx.conf`.

Useful options: `--yes`, `--admin-cidrs 192.168.1.0/24,192.168.20.50`, `--admin-port 8443`, `--acme-email`,
`--no-adopt`, `--no-mask`. To upgrade, use the built-in updater (below) or run `git pull` and then
`sudo ./install.sh --upgrade`.

### Remote database / remote logging

```bash
# everything on a remote server
sudo ./install.sh --db remote --db-admin-url postgresql://postgres:PW@db.lan:5432/postgres
# config local, traffic logs on a separate (e.g. bigger) server
sudo ./install.sh --log-db-admin-url postgresql://postgres:PW@logs.lan:5432/postgres --db remote --db-admin-url ...
```

`sallyport-ctl provision-db` creates the four roles with random passwords and updates `/etc/sallyport/*.env`;
`deploy/sql/remote-roles.sql` is the manual equivalent. Independently of the database, **Settings → Logging**
can forward every enriched event as JSON over syslog (UDP/TCP) to Graylog, Loki, Splunk, etc.

## Existing nginx configuration

Nothing is lost on adoption:

* the original `nginx.conf` is kept in `/var/lib/sallyport/backups/original/` (`sallyport-ctl restore-original`
  puts it back; `uninstall.sh` does that automatically);
* every file in `/etc/nginx/conf.d/*.conf` and `/etc/nginx/stream.d/*.conf` keeps loading as **legacy** config.
  *Config → Legacy* shows what each file does, can **import** simple proxy servers as managed hosts (created
  disabled, for review), and can disable the file once the managed host is live;
* existing Let's Encrypt certificates can be imported in place (*Certificates → Import existing*); their current
  renewal (e.g. a system certbot timer) keeps working and Sallyport picks up renewed files.

## Day-to-day

1. Create upstreams and hosts (or a host with a new upstream in one step), add paths, pick or issue a certificate.
2. The **pending changes** banner appears; *Apply & history* shows the exact diff and an `nginx -t` result.
3. *Apply* validates in a staging tree, swaps atomically, reloads, checks the error log and listeners, and rolls
   back automatically on failure. Every apply is a revision you can inspect or restore.

Bans (including automatic ones) go live immediately without applying pending edits.

## TLS passthrough

Enable *Settings → Edge → TLS passthrough*. :443 is then owned by an nginx `stream` SNI router: passthrough
hostnames go straight to their backend (optionally with PROXY protocol), everything else to an internal TLS
listener with the real client address carried via PROXY protocol. Legacy files must not listen on :443 directly
(import them first). Turning it on or off restarts nginx on the next apply.

## Cloudflare Tunnel

Publish hosts through Cloudflare without port-forwarding, or alongside it. By default `cloudflared` runs on this
box and hands every request to nginx on a loopback listener (`127.0.0.1:10480`); it can also
[run on another machine](#cloudflared-on-another-machine). Tunnel traffic gets the same paths, bans, geo and bot
rules, rate limits and analytics as direct traffic, and the visitor's real IP is taken from Cloudflare's
`CF-Connecting-IP` header (trusted only on the tunnel listener).

**Install the connector** (adds Cloudflare's signed package repo, so `dnf update` keeps it current):

```bash
sudo ./install.sh --with-cloudflared
```

`cloudflared` runs as `sallyport-cloudflared.service`: a throwaway DynamicUser with no capabilities and a
read-only filesystem. Its token reaches it through systemd `LoadCredential`, never through the environment.
Nothing listens publicly; it only makes outbound connections to Cloudflare on **port 7844 (TCP and UDP)**,
which some routers block. Allow it outbound if the Tunnel page reports the edge as unreachable.

Then pick a mode on **Cloudflare Tunnel** in the panel, and tick **Serve through Cloudflare Tunnel** on each host
you want published. Apply once after turning the tunnel on, which opens the loopback listener.

### Mode 1: routes managed in the Cloudflare dashboard

1. In [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) go to **Networks → Tunnels** (newer
   dashboards: **Networking → Tunnels**) → **Create a tunnel** → **Cloudflared**, and name it (e.g. `sallyport`).
2. On **Install and run connectors**, copy the token: the long string after `--token`. Don't run the command.
   Paste the token in Sallyport (Cloudflare Tunnel → Setup → *Dashboard-managed*) and save. Sallyport starts
   `cloudflared` and shows when it is connected.
3. On the tunnel's **Routes** tab: **Add route → Published application**, once per hostname:

   | Field | Value |
   |---|---|
   | Subdomain | e.g. `app` (empty for the apex) |
   | Domain | your Cloudflare zone, e.g. `example.com` |
   | Path | empty (Sallyport does path routing) |
   | Service URL | `http://127.0.0.1:10480` |

   Leave *Additional application settings* at their defaults. The Host header must stay the public hostname,
   because that is how nginx selects the host. The Tunnel page in the panel lists the exact rows for every
   tunnel-enabled host.
4. Cloudflare creates the DNS record for zones in the same account. If the hostname already has an A record
   pointing at your public IP, Cloudflare offers to replace it. Replacing it moves that hostname from the
   port-forward to the tunnel.

### Mode 2: automatic (Cloudflare API)

Sallyport creates (or adopts) a remotely-managed tunnel and pushes one ingress rule per tunnel-enabled
hostname, followed by a 404 catch-all. It creates proxied `CNAME → <tunnel-id>.cfargotunnel.com` records and
re-syncs after every Apply. It only deletes DNS records it created itself. Existing A/AAAA records are reported
and left alone unless you enable *Replace existing DNS records*.

1. Create an API token (My Profile → API Tokens → Custom token) with **Account · Cloudflare Tunnel · Edit**,
   **Zone · DNS · Edit** and **Zone · Zone · Read**, scoped to your account and zones.
2. Add it under **DNS providers** as a Cloudflare provider (the same token can also issue DNS-01 certificates).
3. On the Tunnel page choose *Automatic*, select the provider, and enter the account ID (32 hex characters,
   shown on the account overview page).

### cloudflared on another machine

`cloudflared` doesn't have to run on this server, which helps when this network blocks outbound 7844 but another
one doesn't, or when you already run a connector in Kubernetes. On the Tunnel page set *cloudflared runs on* to
**Another machine** and list that machine's IP or a small subnet, then Apply.

Sallyport then:

- moves the tunnel listener to this server's LAN IP (`http://<server-ip>:10480`) and opens that port in firewalld
  only for the listed addresses;
- believes `CF-Connecting-IP` only from those addresses, and drops any other machine that connects. The check
  uses the connection's own address, because nginx's `allow`/`deny` would see the visitor IP instead;
- keeps the listener closed until at least one address is listed, and refuses ranges wider than a /16 (IPv4) or
  /48 (IPv6), since anything in the list can state any visitor IP;
- stops any `cloudflared` it was running locally.

The Tunnel page shows each host's Service URL for step 3 above. That is `http://<server-ip>:80` for most hosts, a port
already open on this server. A host that redirects HTTP to HTTPS uses `http://<server-ip>:10480` instead, as does
every host when the SNI multiplexer is on. Any firewall between the connector and this server has to allow the port
shown. To run the connector, use the command Cloudflare shows for that machine (on Linux, `sudo cloudflared service
install <token>`). In automatic mode, get the token on this server with `sudo sallyport-ctl tunnel-token`.

Traffic between that machine and nginx is plain HTTP, so keep the connector on a network you trust. In Kubernetes,
pods usually connect from their node's address, so list the node IPs. If `firewall.manage` is off, open the port
yourself.

### Notes

- **HTTPS**: Cloudflare terminates TLS at its edge, and cloudflared reaches nginx over loopback HTTP. Turn on
  *Always Use HTTPS* in Cloudflare (SSL/TLS → Edge Certificates). nginx doesn't redirect tunnel requests, and it
  tells upstreams the original scheme (`X-Forwarded-Proto: https`).
- **Direct and tunnel together**: a host can be reachable both ways. DNS decides which path visitors take.
  *Analytics → Entry point* shows the split.
- **Tunnel only**: DNS doesn't stop someone sending a real hostname to your public IP, which skips Cloudflare's WAF
  and challenges. *Refuse direct connections* on the host drops anything that didn't arrive from a listed connector
  and logs it as `direct`. Requests for a bare IP or an unknown name never reach a host: the catch-all handles them
  (*Settings → Edge & catch-all*).
- **Routes on port 80**: nginx recognises the connector on a tunnel host's normal port and still takes the visitor's
  address and scheme from Cloudflare. Without that, every visitor would look like the connector: bans and IP
  allowlists wouldn't see them, and sites forcing HTTPS would redirect forever.
- **Not supported through the tunnel**: TLS passthrough hosts and port forwards (raw TCP/UDP through a
  Cloudflare Tunnel needs `cloudflared` on the client side).
- **Wildcards / deep subdomains**: `*.example.com` needs a proxied `*` CNAME to the tunnel (automatic mode
  creates it). `a.b.example.com` needs an Advanced Certificate in Cloudflare.
- **Troubleshooting**: `systemctl status sallyport-cloudflared`, `journalctl -u sallyport-cloudflared`. A 502
  from Cloudflare usually means the tunnel listener isn't applied yet (Apply), or the route's Service URL is
  wrong. Hostnames no host claims are dropped by a loopback catch-all and show as `catchall` in the traffic
  log.

## Geolocation, bots and analytics

* IP data comes from the free **DB-IP Lite** databases (country, city, ASN; CC BY 4.0), downloaded monthly and
  queried **locally**: no third-party API, no per-request latency, no rate limits, no visitor data leaves the box.
  Geo-blocking uses nginx `geo` tables generated only for the countries your policies reference. IPv6 blocking is
  optional (large tables); IPv6 visitors are always geolocated in the logs.
* Bot detection combines signatures (search engines, AI crawlers, social previews, monitors, SEO tools,
  scanners, scripted clients, headless browsers), **forward-confirmed reverse DNS** for search engines (fake
  Googlebots are flagged), datacenter ASNs, missing headers, request rate and error ratio.
* Auto-ban triggers on vulnerability probes that a host refused, scanner user-agents, unknown-host scanning or error
  floods within a window, with exponentially longer bans for repeat offenders. Private ranges and the admin
  allowlist are exempt.

## Exploit shield

Requests no legitimate client sends are dropped on every host (`444`) and the client is banned on the first hit,
for a week by default, doubling for repeat offenders up to 30 days. The rules are in `sallyport/exploits.py`: secrets
and backups (`.env`, `.git`, keys, dumps), known CVEs (PHP-CGI, Log4Shell, Spring, Confluence, VPN and router
exploits) and generic injection. Requests to unknown hosts are matched too, so bare-IP scanners get banned as well.
Security → Exploit shield shows hits per rule, switches rules off, and takes your own patterns for a new exploit.

A first hit does not ban private ranges or the admin allowlist, browsers sent there by another page (`Sec-Fetch-Site`
is not `none`, which stops a third party embedding `<img src="/.env">` to get your visitors banned), search crawlers
until reverse DNS proves them fake, or Cloudflare addresses. These are still dropped, and repeat offenders reach the
normal probe threshold.

nginx sees the URL and headers, not the request body. It is not a WAF: an exploit carried in a POST body gets through.
**PHP2Shell** (CVE-2026-109618, CVE-2026-109619) is one of these. It uses crafted multipart bodies against any PHP
script and has no published URL or header signature, so there is no rule for it. Patch PHP on the backends. On hosts
that never take uploads, *Reject multipart uploads* answers such requests with `415`, and a low body size limit helps.

## Restricting a path by IP

Any path can be limited to chosen addresses: open the host, add a path, and fill in *Only allow these IPs/subnets*.
Everyone else is refused (`403`, or `444` if that is your blocked-bots response) and logged as `allowlist`. A refused
path the probe list knows about, such as `/wp-login.php`, counts towards the auto-ban threshold. A path with its own
allowlist skips the probe shield, so the shield can stay on for the rest of the site.

For WordPress, restrict `/wp-login.php` (exact) and `/wp-admin` (prefix). If the theme or plugins use `ajaxurl`, add
`/wp-admin/admin-ajax.php` (exact) with `0.0.0.0/0` and `::/0`, because visitors' browsers call it. Behind Cloudflare,
list your public IP: that is the address nginx sees, even from the LAN.

## Sending a different hostname to the backend

A backend may only answer to its internal name, such as a Kubernetes ingress that serves `app.lan.example.org` when
visitors use `app.example.com`. Put the public name on the host, point the upstream at the load balancer's IP, and set
the path's *Hostname sent upstream* to *A different hostname*. A new host asks for this under *Default route*.

nginx sends that name as `Host`, and as SNI to an HTTPS upstream unless the upstream sets its own, so the ingress
presents the certificate for its internal name and *Verify the backend certificate* checks against that name. One
upstream can serve many names this way. `X-Forwarded-Host` keeps the public name, and redirects and cookie domains
naming the internal host are changed back to it. Links inside page bodies are not rewritten, so set the application's
own base URL to the public name. If the backend redirects HTTP to HTTPS, use an HTTPS upstream on its TLS port, or
visitors will loop.

## Updates and releases

Servers install **signed release tags** (`vX.Y.Z`) from the repository named in `/etc/sallyport/update.conf`
(set from the clone's `origin` at install). A tag is only installed if its SSH signature matches a key in
`/etc/sallyport/update/allowed_signers`. That file and the source live on the server and are root-owned, so
neither a stolen GitHub login nor the admin panel can make a server install something you didn't sign.

* **Checking:** the agent looks for a newer tag twice a day and shows it under *System → Updates* with the
  release notes. It can post new releases and update results to the exploit-feeds webhook.
* **Installing:** an admin clicks *Install*, or runs `sudo sallyport-ctl update`. With *Install new releases
  automatically* on, the agent does it inside the window you set (server time).
* **What an update does:** verifies the tag, backs up the database (local PostgreSQL only), unit files and
  the current Python environment, then runs the release's `install.sh --upgrade` in its own
  `sallyport-update` unit. Each release gets a new environment under `/usr/local/lib/sallyport/envs/`.
* **If it fails:** when the installer fails or the new version doesn't pass its checks (services running,
  agent reporting the new version, `nginx -t`, panel answering), the updater switches back to the previous
  environment and unit files, restores the database if the schema changed, and re-applies the nginx
  configuration. A release that rolled back isn't installed automatically again.

```
sudo sallyport-ctl update --check     # look for a release
sudo sallyport-ctl update             # install the newest one (asks first)
sudo sallyport-ctl update --status    # result and log of the last update
journalctl -u sallyport-update        # the same log, from systemd
```

Updates stay off until both files are filled in. The installer copies the keys from
`deploy/release/allowed_signers` in the checkout it runs from, so check that file before a first install.

### Cutting a release (maintainers)

One-time setup, on your own machine rather than a server:

```bash
ssh-keygen -t ed25519 -C "sallyport release" -f ~/.ssh/sallyport_release
git config gpg.format ssh
git config user.signingkey ~/.ssh/sallyport_release.pub
echo "release namespaces=\"git\" $(cat ~/.ssh/sallyport_release.pub)" >> deploy/release/allowed_signers
git commit -am "Trust the release signing key"
```

Add the public key to GitHub as a **signing key** too, so tags show as Verified. Keep the private key off the
servers. Rotating it works the same way: add the new key in a release signed with the old one.

Each release:

```bash
scripts/release.sh 0.2.0      # bumps the version, commits, signs the tag and verifies it
git push origin HEAD v0.2.0
```

The release workflow checks the signature again on GitHub and publishes the release notes from the tag
message. Schema changes only go forward, so a release that changes existing columns relies on the
updater's database restore to roll back.

## CLI

```
sallyport-ctl doctor            # health check: nginx, SELinux, ports, firewalld, agent, DB, denials
sallyport-ctl status            # agent status (JSON)
sallyport-ctl preview | apply   # show diff / apply
sallyport-ctl user add NAME --role operator|viewer|admin [--generate]
sallyport-ctl user passwd|disable|enable|reset-mfa NAME
sallyport-ctl geo-update        # refresh DB-IP data now
sallyport-ctl update [--check|--status]  # signed-release updates
sallyport-ctl restore-original  # give nginx its pre-sallyport nginx.conf back
```

## Files

| Path | Contents |
|---|---|
| `/etc/sallyport/` | env files per service, agent keypair, proxy secret, admin/fallback certs, ACME state, update source and trusted release keys |
| `/etc/nginx/sallyport/` | generated config (root-only; never edit) |
| `/var/lib/sallyport/` | backups, geo databases, ACME webroot, collector state, update backups and logs |
| `/usr/local/lib/sallyport/envs/` | one Python environment per installed release; `venv` points at the active one |
| `/var/log/nginx/sallyport/` | JSON access / stream logs (rotated daily) |

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
sudo .venv/bin/pytest          # renderer tests run the real `nginx -t` when available
```

## MCP server (AI agents)

AI is shrinking the gap between a vulnerability going public and attacks in the wild from weeks to hours, often
faster than vendors can ship a patch. Sallyport answers at the same speed: the exploit feed watcher turns new nuclei
templates and CISA KEV entries into shield patterns within minutes, and `sallyport-mcp` lets an AI agent review
traffic, hunt for attacks and respond through Sallyport's own database and agent (never by editing nginx files).

It is a standard MCP server over stdio with no extra dependencies, so any MCP client can use it: Claude Desktop,
Claude Code, Cursor, VS Code (GitHub Copilot), OpenAI Codex, Gemini CLI, Windsurf and others. It runs as root on
this host and the client starts it over SSH.

* **Traffic and threats**: overview, request search, top values, time series, IP profile, exploit activity, attack
  sources by IP / subnet / ASN / country, shield gaps (attacks that got through, with possible exposure),
  brute-force and scanner suspects, ban candidates, error/upstream health, stream sessions, nginx error log,
  raw log tail, audit log, one-call `security_report`.
* **Defence**: ban / ban many / unban (refuses the admin allowlist, this server, and without `force` exempt and
  Cloudflare ranges), exploit rules on/off, custom patterns (validated and replayed over logged traffic first),
  shield settings, any setting with type checks, per-host security switches, path IP allowlists, geo policies,
  preview / apply / rollback.
* **Host**: health, journal, SELinux denials, firewalld and listeners, OS security updates, NVD CVEs for nginx and
  OpenSSL, certificates, TLS probe, upstream reachability, `sallyport-ctl doctor`, and a root shell
  (`SALLYPORT_MCP_ALLOW_SHELL=0` turns it off).
* **Edge and reputation** (optional keys): FortiGate address-group blocks, Cloudflare IP access rules, AbuseIPDB
  check and report.

### Connecting a client

Every client runs the same command:

```bash
ssh -i ~/.ssh/<key> -o BatchMode=yes root@<sallyport-ip> /usr/local/lib/sallyport/venv/bin/sallyport-mcp
```

| Client | Where the entry goes |
|---|---|
| Claude Desktop, Cursor, Windsurf, Gemini CLI | `mcpServers` in the client's MCP config (JSON below) |
| VS Code (GitHub Copilot) | `servers` in `mcp.json`, with `"type": "stdio"` |
| Claude Code | `claude mcp add sallyport --scope user -- ssh …` |
| OpenAI Codex | `[mcp_servers.sallyport]` in `~/.codex/config.toml` |

```json
{
  "mcpServers": {
    "sallyport": {
      "command": "ssh",
      "args": ["-i", "~/.ssh/<key>", "-o", "BatchMode=yes", "root@<sallyport-ip>",
               "/usr/local/lib/sallyport/venv/bin/sallyport-mcp"]
    }
  }
}
```

On Windows, `deploy/mcp/Add-SallyportMcp.ps1 -SshHost <sallyport-ip>` tests the SSH connection and adds the entry
to Claude Desktop; add `-PrintConfig` to print ready-made entries for the other clients instead.

Every change is in the audit log as user `mcp`. Give the agent only what it needs: `SALLYPORT_MCP_ALLOW_SHELL=0`
removes the root shell, and each integration stays off until its key is set in `/etc/sallyport/mcp.env` (see
`deploy/mcp/mcp.env.example`).
