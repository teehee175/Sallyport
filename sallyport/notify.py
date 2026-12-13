"""Webhook notifications: ntfy / generic text, Discord, Slack-compatible and Microsoft Teams."""
from __future__ import annotations

import logging
import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

import requests

from . import __version__
from . import validate as v

log = logging.getLogger("sallyport.notify")
UA = f"Sallyport/{__version__}"
MAX_CHARS = 1900


def clean_url(value: Optional[str]) -> str:
    """Validated webhook URL, or empty for off."""
    url = (value or "").strip()
    if not url:
        return ""
    if len(url) > 500 or re.search(r"[\s\"'<>\\]", url):
        raise v.ValidationError("Webhook URL may not contain spaces, quotes or angle brackets")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise v.ValidationError("Webhook URL must be an http(s):// URL")
    return url


def kind(url: str) -> str:
    """Payload style for the webhook host."""
    host = (urlsplit(url).hostname or "").lower()
    path = urlsplit(url).path
    if host.endswith(("discord.com", "discordapp.com")) and "/api/webhooks/" in path:
        return "discord"
    if (host.endswith(("logic.azure.com", "powerplatform.com", "webhook.office.com"))
            and ("/workflows/" in path or "/webhookb2/" in path or "/powerautomate/" in path)):
        return "teams"
    if host == "hooks.slack.com" or "/hooks/" in path and host.startswith("mattermost"):
        return "slack"
    return "text"


def _teams_card(title: str, lines: list) -> dict:
    """Adaptive Card message for Teams Workflows and legacy incoming webhooks."""
    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
    body += [{"type": "TextBlock", "text": line, "wrap": True, "spacing": "Small"} for line in lines]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4", "body": body}}]}


def send(url: str, title: str, lines: Iterable[str], timeout: int = 10) -> Optional[str]:
    """Post a notification; returns an error message or None."""
    lines = [str(x) for x in lines if x]
    if not url or not lines:
        return None
    body = "\n".join(lines)
    if len(body) > MAX_CHARS:
        body = body[:MAX_CHARS].rsplit("\n", 1)[0] + "\n…"
    style = kind(url)
    headers = {"User-Agent": UA}
    try:
        if style == "discord":
            r = requests.post(url, json={"content": f"**{title}**\n{body}", "username": "Sallyport"},
                              headers=headers, timeout=timeout)
        elif style == "teams":
            r = requests.post(url, json=_teams_card(title, body.split("\n")), headers=headers, timeout=timeout)
        elif style == "slack":
            r = requests.post(url, json={"text": f"*{title}*\n{body}"}, headers=headers, timeout=timeout)
        else:
            headers.update({"Title": title, "Content-Type": "text/plain; charset=utf-8"})
            r = requests.post(url, data=body.encode(), headers=headers, timeout=timeout)
        if r.status_code >= 300:
            return f"HTTP {r.status_code}"
    except requests.RequestException as exc:
        log.warning("notify failed: %s", exc)
        return type(exc).__name__
    return None
