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
