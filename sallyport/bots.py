"""Bot and scanner signatures shared by the nginx renderer and the collector.

Patterns must be valid in both PCRE (nginx) and Python `re`.
"""
from __future__ import annotations

import functools
import re
from typing import List, NamedTuple, Optional, Tuple


class Sig(NamedTuple):
    pattern: str
    name: str
    category: str  # search|ai|social|monitor|seo|archive|scanner|tool|headless|crawler
    verify: Optional[Tuple[str, ...]] = None  # rDNS suffixes for verifiable crawlers


SIGNATURES: List[Sig] = [
    # Scanners, recon and exploit kits (always hostile)
    Sig(r"censysinspect|censys", "Censys", "scanner"),
    Sig(r"expanse|xpanse|paloaltonetworks", "Palo Alto Xpanse", "scanner"),
    Sig(r"internet-measurement|driftnet", "Driftnet", "scanner"),
    Sig(r"zgrab", "zgrab", "scanner"),
    Sig(r"masscan", "masscan", "scanner"),
    Sig(r"nmap", "Nmap", "scanner"),
    Sig(r"nuclei", "Nuclei", "scanner"),
    Sig(r"sqlmap", "sqlmap", "scanner"),
    Sig(r"nikto", "Nikto", "scanner"),
    Sig(r"wpscan", "WPScan", "scanner"),
    Sig(r"dirbuster|gobuster|feroxbuster|dirsearch", "dir-bruteforce", "scanner"),
    Sig(r"fuzz faster|ffuf|wfuzz", "ffuf", "scanner"),
    Sig(r"acunetix|netsparker|invicti|appscan|burp", "web-vuln-scanner", "scanner"),
    Sig(r"qualys|openvas|nessus|tenable|rapid7|nexpose", "vuln-scanner", "scanner"),
    Sig(r"l9explore|l9tcpid|leakix", "LeakIX", "scanner"),
    Sig(r"odin\.io|shadowserver|stretchoid|onyphe|binaryedge|criminalip", "recon-scanner", "scanner"),
    Sig(r"modatscanner|researchscan|visionheight|netcraftsurvey|keydrop|libredtail", "recon-scanner", "scanner"),
    Sig(r"zmeu|morfeus|muieblackcat|jorgee|mozi\.|hakai|hello,? ?world", "exploit-bot", "scanner"),
    Sig(r"jaeles|projectdiscovery|httpx - open-source", "projectdiscovery", "scanner"),
    # AI crawlers and agents
    Sig(r"gptbot", "GPTBot", "ai"),
    Sig(r"chatgpt-user|chatgpt-agent", "ChatGPT-User", "ai"),
    Sig(r"oai-searchbot", "OAI-SearchBot", "ai"),
    Sig(r"claudebot|claude-web|claude-user|claude-searchbot|anthropic-ai", "ClaudeBot", "ai"),
    Sig(r"ccbot", "CCBot", "ai"),
    Sig(r"perplexitybot|perplexity-user", "PerplexityBot", "ai"),
    Sig(r"bytespider", "Bytespider", "ai"),
    Sig(r"amazonbot", "Amazonbot", "ai"),
    Sig(r"google-extended|google-cloudvertexbot", "Google-Extended", "ai"),
    Sig(r"applebot-extended", "Applebot-Extended", "ai"),
    Sig(r"meta-externalagent|meta-externalfetcher|facebookbot", "Meta-AI", "ai"),
    Sig(r"diffbot", "Diffbot", "ai"),
    Sig(r"cohere-ai|cohere-training", "Cohere", "ai"),
    Sig(r"mistralai-user", "MistralAI", "ai"),
    Sig(r"youbot|imagesiftbot|omgili|timpibot|ai2bot|img2dataset|friendlycrawler|iaskspider|kangaroo bot|duckassistbot|novaact|pangubot", "ai-crawler", "ai"),
    # Verifiable search engines
    Sig(r"googlebot|google-inspectiontool|googleother|adsbot-google|mediapartners-google|storebot-google", "Googlebot", "search",
        (".googlebot.com", ".google.com", ".googleusercontent.com")),
    Sig(r"bingbot|bingpreview|msnbot|adidxbot", "Bingbot", "search", (".search.msn.com",)),
    Sig(r"applebot", "Applebot", "search", (".applebot.apple.com",)),
    Sig(r"yandex(?:bot|images|mobilebot|accessibilitybot|metrika|renderresources)", "YandexBot", "search",
        (".yandex.ru", ".yandex.net", ".yandex.com")),
    Sig(r"baiduspider", "Baiduspider", "search", (".baidu.com", ".baidu.jp")),
    Sig(r"petalbot", "PetalBot", "search", (".petalsearch.com",)),
    Sig(r"duckduckbot|duckduckgo-favicons-bot", "DuckDuckBot", "search"),
    Sig(r"seznambot|qwantbot|mojeekbot|sogou|yeti/|naverbot|coccocbot|exabot", "search-engine", "search"),
    # Link previews and social
    Sig(r"facebookexternalhit|facebot", "Facebook", "social"),
    Sig(r"twitterbot", "Twitterbot", "social"),
    Sig(r"slackbot|slack-imgproxy", "Slackbot", "social"),
    Sig(r"discordbot", "Discordbot", "social"),
    Sig(r"whatsapp", "WhatsApp", "social"),
    Sig(r"telegrambot", "TelegramBot", "social"),
    Sig(r"linkedinbot", "LinkedInBot", "social"),
    Sig(r"pinterest", "Pinterest", "social"),
    Sig(r"redditbot|skypeuripreview|embedly|vkshare|mastodon|iframely|cardyb|snapchat|teams", "link-preview", "social"),
    # Monitoring
    Sig(r"uptimerobot", "UptimeRobot", "monitor"),
    Sig(r"pingdom", "Pingdom", "monitor"),
    Sig(r"statuscake|site24x7|betteruptime|better stack|freshping|hetrixtools|uptime-kuma|gatus|healthchecks", "uptime-monitor", "monitor"),
    Sig(r"kube-probe|prometheus|blackbox-exporter|zabbix|check_http|nagios|elb-healthchecker|googlehc|datadog", "infra-monitor", "monitor"),
    # SEO
    Sig(r"ahrefsbot|ahrefssiteaudit", "AhrefsBot", "seo"),
    Sig(r"semrushbot|siteauditbot", "SemrushBot", "seo"),
    Sig(r"mj12bot", "MJ12bot", "seo"),
    Sig(r"dotbot|blexbot|dataforseobot|barkrowler|serpstatbot|seokicks|megaindex|rogerbot|screaming frog|sitebulb|linkdexbot|zoominfobot|awariobot", "seo-crawler", "seo"),
    # Archivers
    Sig(r"ia_archiver|archive\.org_bot|heritrix", "Internet Archive", "archive"),
    # Headless browsers
    Sig(r"headlesschrome|phantomjs|puppeteer|playwright|selenium|slimerjs|electron/.*headless", "headless-browser", "headless"),
    # Scripted HTTP clients
    Sig(r"^curl/|\bcurl/", "curl", "tool"),
    Sig(r"\bwget/", "wget", "tool"),
    Sig(r"python-requests|python-urllib|python-httpx|aiohttp|python/\d", "python", "tool"),
    Sig(r"go-http-client|\bgo \d\.\d+ package http|fasthttp", "go-http", "tool"),
    Sig(r"libwww-perl|\blwp-|mechanize", "perl", "tool"),
    Sig(r"\bjava/|apache-httpclient|okhttp|jakarta", "java", "tool"),
    Sig(r"\baxios/|node-fetch|undici|\bnode\.js|got \(", "node", "tool"),
    Sig(r"guzzlehttp|\bphp/", "php", "tool"),
    Sig(r"\bruby\b|faraday|http\.rb", "ruby", "tool"),
    Sig(r"powershell|winhttp|wininet", "windows-http", "tool"),
    Sig(r"httpie|postmanruntime|insomnia|\breqwest|\bdart:io|colly|scrapy|custom-asynchttpclient", "http-tool", "tool"),
    # Generic catch-all, must stay last
    Sig(r"(?<!cu)bot\b|crawler|spider|crawl\b|scraper|fetcher\b|scanner\b|\bprobe\b", "generic-bot", "crawler"),
]

# Categories that the nginx `$sp_ua_class` map exposes for blocking.
NGINX_CLASSES = ("scanner", "ai", "tool")
NGINX_CLASS_MEMBERS = {
    "scanner": ("scanner",),
    "ai": ("ai",),
    "tool": ("tool", "headless"),
}

GOOD_CATEGORIES = {"search", "social", "monitor", "archive"}

# Paths no real visitor requests, matched against the decoded $uri.
# /wp-includes/ and /wp-content/plugins/ are left out: real WordPress visitors load them.
PROBE_PATTERNS: List[str] = [
    r"/\.env(?:$|[./])", r"/\.git(?:/|$)", r"/\.svn/", r"/\.hg/", r"/\.aws/", r"/\.ssh/",
    r"/\.docker", r"/\.vscode/", r"/\.idea/", r"/\.ds_store", r"/\.htpasswd", r"/\.htaccess",
    r"/wp-login\.php", r"/wp-admin(?:/|$)", r"/xmlrpc\.php",
    r"/wp-config", r"/wlwmanifest\.xml",
    r"/phpmyadmin", r"/pma/", r"/myadmin", r"/mysqladmin", r"/adminer", r"/phpinfo", r"/info\.php$",
    r"/shell\.php", r"/cmd\.php", r"/eval-stdin\.php", r"/vendor/phpunit",
    r"/cgi-bin/", r"/boaform", r"/hnap1", r"/gponform", r"/setup\.cgi", r"/goform/", r"/manager/html",
    r"/jmx-console", r"/invoker/", r"/solr/admin", r"/actuator/(?:env|heapdump|gateway|jolokia)",
    r"/_ignition", r"/telescope/requests", r"/debug/default/view", r"/owa/auth", r"/ecp/",
    r"/autodiscover/autodiscover\.xml", r"/remote/fgt_lang", r"/dana-na/", r"/global-protect/",
    r"/sslvpn", r"/druid/", r"/nacos/", r"/geoserver/", r"/rdweb", r"/hudson", r"/jenkins/script",
    r"/server-status", r"/backup\.(?:zip|tar|tgz|sql|gz)$", r"\.(?:bak|old|orig|swp|sql)$",
    r"/(?:etc/passwd|win\.ini|proc/self)", r"\.\./",
    # Secrets, credentials and tooling config hunted by newer scanners
    r"/\.dev\.vars", r"^/(?:claude|agents|gemini)\.md$", r"/\.claude/", r"/\.cursor/",
    r"/secrets?\.(?:json|ya?ml|txt|env)$", r"/credentials(?:\.json)?$", r"/\.npmrc", r"/\.pypirc",
    r"/\.netrc", r"/\.git-credentials", r"/\.bash_history", r"/id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$",
    r"/\.kube/", r"/\.terraform", r"/terraform\.tfstate", r"/\.s3cfg", r"/sftp-config\.json",
    r"/_vti_pvt", r"/storage/logs/laravel\.log", r"/wp-config\.php\.(?:bak|old|save|txt)",
    r"^/\.github/", r"/litellm(?:[_-]config)?\.ya?ml$", r"/\.aider", r"/\.continue/", r"/\.windsurf",
]

_COMPILED = [(re.compile(s.pattern, re.I), s) for s in SIGNATURES]
_PROBE_RE = re.compile("(?:" + "|".join(PROBE_PATTERNS) + ")", re.I)


@functools.lru_cache(maxsize=8192)
def match_signature(user_agent: str) -> Optional[Sig]:
    if not user_agent:
        return None
    for rx, sig in _COMPILED:
        if rx.search(user_agent):
            return sig
    return None


def is_probe(path: str) -> bool:
    return bool(path) and bool(_PROBE_RE.search(path))


def nginx_ua_map_entries() -> List[Tuple[str, str]]:
    """Ordered (regex, class) pairs for `map $http_user_agent $sp_ua_class`."""
    out = []
    for cls in NGINX_CLASSES:
        members = NGINX_CLASS_MEMBERS[cls]
        pats = [s.pattern for s in SIGNATURES if s.category in members]
        out.append(("(?:" + "|".join(pats) + ")", cls))
    return out


def nginx_probe_regex() -> str:
    return "(?:" + "|".join(PROBE_PATTERNS) + ")"
