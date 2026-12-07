"""Rule validation, semantic deduplication, DNS extraction, and atomic file writing."""

from __future__ import annotations

import logging
import os
import re
import tempfile
from pathlib import Path

from .domains import is_valid_hostname, normalize_domain

logger = logging.getLogger("adfilters.rules")

# Matches bare domain rules: ||example.com^ or ||example.com^$3p / $third-party (with optional domain=~...)
_PURE_DOMAIN_RE = re.compile(r"^\|\|([a-zA-Z0-9\-\.]+)\^$")
_TP_DOMAIN_RE = re.compile(
    r"^\|\|([a-zA-Z0-9\-\.]+)\^\$(?:third-party|3p)(?:,domain=~[^\s$]+)?$"
)
_DNS_EXTRACT_RE = re.compile(
    r"^\|\|([a-zA-Z0-9\-\.]+)\^(?:\$(?:third-party|3p))?$"
)
_MALFORMED_ANCHOR_RE = re.compile(r"^\|\|[\.\*]?\^$")
_COSMETIC_TOKENS = ("##", "#?#", "#@#", "#$#", "#%#", "#@%#")


def is_valid_adblock_rule(rule: str) -> bool:
    """
    Validate a single uBlock Origin / Adblock Plus filter rule.

    Unlike the legacy build script, this DOES NOT reject rules containing '%'
    (which broke valid URL-encoded tracking paths and YouTube scriptlets/qoe rules).
    Instead, it rejects only genuinely invalid or uBO-incompatible rules.
    """
    if not rule or rule.startswith(("!", "[")):
        return False
    # Reject raw AdGuard JS/scriptlet syntax if it ever slips past uBO endpoints
    if "#%#" in rule or "#@%#" in rule:
        return False
    # Reject control characters
    if any(ord(ch) < 32 for ch in rule):
        return False
    # Reject empty/wildcard-only domain anchors like ||^, ||.^, ||*^
    if _MALFORMED_ANCHOR_RE.match(rule):
        return False
    # Reject broken '/^' path suffix (can never match a path segment after '/')
    if "/^$" in rule or rule.endswith("/^"):
        return False
    return True


def is_cosmetic_rule(rule: str) -> bool:
    """Return True if rule is cosmetic/scriptlet/HTML-filtering rather than network."""
    return any(tok in rule for tok in _COSMETIC_TOKENS)


def get_network_rules(rules: set[str]) -> set[str]:
    """Extract only network rules (excluding cosmetic/scriptlet rules)."""
    return {r for r in rules if not is_cosmetic_rule(r)}


def is_unanchored_email_image_rule(rule: str) -> bool:
    """
    Detect unanchored email-tracking pixel rules (e.g. 'email.foo.com$image')
    that AdGuard's compiled filter #3 bundles by the hundreds of thousands.
    Used to keep the 'Optimized' variant genuinely compact for mobile/routers.
    """
    return (
        rule.endswith("$image")
        and not rule.startswith(("||", "/", "@@", "|", "$", "."))
        and " " not in rule
    )


def deduplicate_rules(rules: set[str]) -> list[str]:
    """
    Filter invalid rules and perform safe semantic deduplication:
      - If '||domain^' (blocks 1p+3p) is present, drop strictly redundant
        '||domain^$3p', '||domain^$third-party', and '||domain^$third-party,domain=~...'
        for that exact same domain.
      - Never touch exceptions (@@), path rules, cosmetic rules, or scriptlets.
    """
    valid = {r for r in rules if is_valid_adblock_rule(r)}

    pure_domains: set[str] = set()
    for r in valid:
        m = _PURE_DOMAIN_RE.match(r)
        if m:
            pure_domains.add(m.group(1).lower())

    deduped: list[str] = []
    dropped_redundant = 0
    for r in valid:
        m = _TP_DOMAIN_RE.match(r)
        if m and m.group(1).lower() in pure_domains:
            dropped_redundant += 1
            continue
        deduped.append(r)

    if dropped_redundant:
        logger.info("Semantic dedup removed %d redundant $3p rules", dropped_redundant)

    return sorted(deduped)


def extract_dns_domains(rules: list[str] | set[str]) -> list[str]:
    """
    Extract valid DNS-blockable hostnames from Adblock rules.
    Skips exceptions (@@), path rules, cosmetic/scriptlet rules, and domain-scoped rules.
    """
    domains: set[str] = set()
    for r in rules:
        if r.startswith("@@"):
            continue
        m = _DNS_EXTRACT_RE.match(r)
        if not m:
            continue
        d = normalize_domain(m.group(1))
        if is_valid_hostname(d):
            domains.add(d)
    return sorted(domains)


def _strip_volatile_headers(content: str) -> str:
    """Strip Version timestamp lines so we can detect genuine rule changes."""
    return "\n".join(
        line
        for line in content.splitlines()
        if not line.startswith(("! Version:", "# Version:"))
    )


def atomic_write_if_changed(path: Path, content: str, dry_run: bool = False) -> bool:
    """
    Atomically write content to path ONLY if non-timestamp content actually changed.
    Prevents partial/corrupted files on crash AND prevents empty daily git commits.
    Returns True if the file was written (or would be written in dry_run).
    """
    if path.exists():
        existing = path.read_text(encoding="utf-8", errors="replace")
        if _strip_volatile_headers(existing) == _strip_volatile_headers(content):
            logger.info("Unchanged (skipping write): %s", path.name)
            return False

    if dry_run:
        logger.info("[dry-run] Would write: %s (%d bytes)", path.name, len(content))
        return True

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    logger.info("Written atomically: %s (%d bytes)", path.name, len(content))
    return True


def build_adblock_text(
    title: str,
    description: str,
    rules: list[str],
    timestamp: str,
    homepage: str,
    license_name: str,
    expires: str = "1 day",
) -> str:
    """Format a complete Adblock Plus / uBO filter file."""
    header = (
        f"[Adblock Plus 2.0]\n"
        f"! Title: {title}\n"
        f"! Description: {description}\n"
        f"! Version: {timestamp}\n"
        f"! Expires: {expires} (update frequency)\n"
        f"! Homepage: {homepage}\n"
        f"! License: {license_name}\n"
        f"! Rules: {len(rules):,}\n"
        f"!\n"
    )
    return header + "\n".join(rules) + "\n"


def build_dns_text(
    title: str,
    domains: list[str],
    timestamp: str,
    homepage: str,
    license_name: str,
) -> str:
    """Format a complete hosts-format DNS blocklist file."""
    header = (
        f"# Title: {title} (DNS/hosts format)\n"
        f"# Version: {timestamp}\n"
        f"# Homepage: {homepage}\n"
        f"# License: {license_name}\n"
        f"# Domains: {len(domains):,}\n"
        f"#\n"
    )
    return header + "\n".join(f"0.0.0.0 {d}" for d in domains) + "\n"
