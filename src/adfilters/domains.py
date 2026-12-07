"""Domain normalization, registrable-domain matching, and entity-exclusion helpers."""

from __future__ import annotations

import re

# Common multi-part public suffixes (eSLDs) so we extract registrable domains accurately
MULTI_PART_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tw", "org.tw", "net.tw",
    "co.kr", "or.kr", "ne.kr",
    "co.nz", "net.nz", "org.nz",
    "co.za", "org.za", "net.za",
    "com.mx", "com.ar", "com.sg", "com.hk", "com.my", "com.tr", "com.ua", "com.pl",
})

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)


def normalize_domain(domain: str) -> str:
    """Lowercase and strip leading/trailing dots and whitespace."""
    return domain.strip().lower().lstrip(".*").rstrip(".")


def is_valid_hostname(domain: str) -> bool:
    """Return True if domain is a syntactically valid DNS hostname."""
    return bool(_DOMAIN_RE.match(domain))


def get_registrable_domain(domain: str) -> str:
    """Extract eTLD+1 (e.g. 'sub.example.co.uk' -> 'example.co.uk')."""
    d = normalize_domain(domain)
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def matches_domain_set(domain: str, domain_set: set[str]) -> bool:
    """
    Return True if domain or any parent suffix is in domain_set.
    Example: 'cdn.google.com' matches 'google.com', without false-matching 'notgoogle.com'.
    """
    d = normalize_domain(domain)
    if d in domain_set:
        return True
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in domain_set:
            return True
    return False


def matches_risky_pattern(domain: str, patterns: list[str]) -> bool:
    """Check whether domain matches any configured risky substring/suffix pattern."""
    d = normalize_domain(domain)
    for pat in patterns:
        p = pat.lower()
        if p.startswith("."):
            # Suffix match: '.cloudfront.net' matches 'abc.cloudfront.net' and 'cloudfront.net'
            bare = p[1:]
            if d == bare or d.endswith(p):
                return True
        elif p.endswith("."):
            # Label prefix match: 'api.' matches 'api.example.com' or 'sub.api.example.com'
            if d.startswith(p) or f".{p}" in d:
                return True
        else:
            # Exact domain or subdomain match (e.g. 'spotify.com' matches 'open.spotify.com')
            if d == p or d.endswith(f".{p}"):
                return True
    return False


def build_ddg_entity_map(tds: dict) -> dict[str, list[str]]:
    """Map each domain in DDG entities to its sorted sister domains (owned by same entity)."""
    entity_map: dict[str, list[str]] = {}
    for entity in tds.get("entities", {}).values():
        raw_domains = entity.get("domains") or []
        domains = sorted({normalize_domain(d) for d in raw_domains if "." in d})
        if len(domains) > 1:
            for d in domains:
                entity_map[d] = [s for s in domains if s != d]
    return entity_map


def build_ddg_safe_domains(tds: dict, critical_safe: list[str]) -> set[str]:
    """
    Return the set of exact domains that should NEVER be wholesale root-blocked
    by third-party aggregators (DDG default=ignore domains + critical_safe_domains).
    """
    safe = {normalize_domain(d) for d in critical_safe if d}
    for dom, entry in tds.get("trackers", {}).items():
        if entry.get("default") == "ignore":
            safe.add(normalize_domain(dom))
    return safe


def format_third_party_rule(domain: str, entity_map: dict[str, list[str]]) -> str:
    """
    Format a root-domain third-party block rule.
    If the domain belongs to a multi-domain entity in DDG's entity map,
    exclude its sister domains so cross-domain first-party features don't break.
    """
    d = normalize_domain(domain)
    sisters = entity_map.get(d) or entity_map.get(get_registrable_domain(d))
    if sisters:
        exclusions = "|".join(f"~{s}" for s in sisters if s != d)
        if exclusions:
            return f"||{d}^$third-party,domain={exclusions}"
    return f"||{d}^$third-party"
