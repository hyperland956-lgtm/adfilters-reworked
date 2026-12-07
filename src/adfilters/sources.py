"""Upstream source parsers: Adblock lists, DDG TDS, Privacy Badger, Ghostery, Disconnect."""

from __future__ import annotations

import io
import json
import logging
import re
import zipfile
from typing import Any

from .domains import (
    build_ddg_entity_map,
    build_ddg_safe_domains,
    format_third_party_rule,
    is_valid_hostname,
    matches_domain_set,
    matches_risky_pattern,
    normalize_domain,
)
from .fetcher import HttpFetcher

logger = logging.getLogger("adfilters.sources")

_HASH_PREFIX_RE = re.compile(r"^/?[0-9a-f\-]{8,}", re.IGNORECASE)
_GHOSTERY_CAT_RE = re.compile(r"trackerdb_category:([a-z_]+)")
_GHOSTERY_DOM_RE = re.compile(r"^\|\|([^\^/]+)")


def fetch_adblock_list(fetcher: HttpFetcher, url: str) -> set[str]:
    """Fetch and parse a standard Adblock Plus / uBO filter list."""
    raw = fetcher.fetch_text(url)
    rules: set[str] = set()
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith(("!", "#", "[")):
            continue
        rules.add(s)
    logger.info("Parsed Adblock list (%s): %d rules", url.rsplit("/", 1)[-1], len(rules))
    return rules


def ddg_regex_to_path_rule(domain: str, pattern: str) -> str | None:
    """
    Convert a DDG TDS regex rule into a safe adblock path prefix.

    Fixes legacy bug: never appends '^' after a trailing '/' (which created
    broken '||domain/path/^$third-party' rules that could never match URLs).
    """
    if not pattern:
        return None
    p = pattern.strip().lstrip("^")
    if not p or p == "/":
        return None
    if _HASH_PREFIX_RE.match(p):
        return None

    # Strip leading domain echo if DDG regex includes the domain itself
    dom_escaped = re.escape(domain)
    p = re.sub(rf"^(?:https?:\\?/\\?/)?(?:[a-z0-9\-\*\.]+\\?\.)?{dom_escaped}", "", p, flags=re.I)
    p = p.lstrip("^")
    if not p or p == "/":
        return None

    literal_chars: list[str] = []
    i = 0
    n = len(p)
    while i < n:
        ch = p[i]
        if ch == "\\" and i + 1 < n and p[i + 1] in "./-_":
            literal_chars.append(p[i + 1])
            i += 2
            continue
        if ch in r"\.+*?[](){}|^$":
            break
        literal_chars.append(ch)
        i += 1

    literal = "".join(literal_chars).lstrip("/")
    # Discard overly generic 1-2 char prefixes (high false-positive risk)
    if len(literal) < 3:
        return None

    return f"||{domain}/{literal}"


class SourceRegistry:
    """Loads and caches shared DDG metadata once per build run."""

    def __init__(self, fetcher: HttpFetcher, cfg: dict[str, Any]) -> None:
        self.fetcher = fetcher
        self.cfg = cfg
        self._tds: dict[str, Any] | None = None
        self._entity_map: dict[str, list[str]] | None = None
        self._safe_domains: set[str] | None = None

    @property
    def tds(self) -> dict[str, Any]:
        if self._tds is None:
            self._tds = self.fetcher.fetch_json(self.cfg["sources"]["ddg_tds_url"])
        return self._tds

    @property
    def entity_map(self) -> dict[str, list[str]]:
        if self._entity_map is None:
            self._entity_map = build_ddg_entity_map(self.tds)
            logger.info("DDG entity map built: %d domains with sister exclusions", len(self._entity_map))
        return self._entity_map

    @property
    def safe_domains(self) -> set[str]:
        if self._safe_domains is None:
            self._safe_domains = build_ddg_safe_domains(
                self.tds, self.cfg["critical_safe_domains"]
            )
            logger.info("Safe domain guard loaded: %d protected domains", len(self._safe_domains))
        return self._safe_domains

    def fetch_ddg_rules(self, mode: str) -> set[str]:
        """
        Build adblock rules from DuckDuckGo's compiled v6 extension-tds.json.

        Enforces:
          1. Exact v6 category names (fixes legacy misnamed categories).
          2. Hard exclusion categories checked FIRST in all modes (CDN, Payment, SSO, Login, Chat).
          3. Complete/Optimized also exclude Embedded Content, Social, and Badge.
          4. Optimized genuinely enforces prevalence >= optimized_prevalence_threshold.
          5. Scoped @@ exceptions emitted ONLY when DDG specifies exceptions.domains.
          6. No broken '/^' suffixes on path rules.
        """
        ddg_cfg = self.cfg["ddg"]
        hard_excl = set(ddg_cfg["hard_excluded_categories"])
        comp_excl = set(ddg_cfg["complete_excluded_categories"])
        track_cats = set(ddg_cfg["tracking_categories"])
        ext_extra = set(ddg_cfg["extended_extra_categories"])
        opt_prev = float(ddg_cfg["optimized_prevalence_threshold"])

        critical_safe = {normalize_domain(d) for d in self.cfg["critical_safe_domains"]}
        trackers = self.tds.get("trackers", {})

        rules: set[str] = set()
        stats = {"block": 0, "paths": 0, "scoped_exc": 0, "skip_cat": 0, "skip_prev": 0, "skip_safe": 0}

        for raw_domain, tracker in trackers.items():
            domain = normalize_domain(raw_domain)
            if not is_valid_hostname(domain):
                continue

            default = tracker.get("default")
            cats = set(tracker.get("categories") or [])
            prevalence = float(tracker.get("prevalence") or 0.0)
            tds_rules = tracker.get("rules") or []

            # 1. Hard-excluded functional categories are NEVER root-blocked
            is_hard_excluded = bool(cats & hard_excl)

            # 2. Mode-specific category & prevalence gating
            if mode == "optimized":
                if is_hard_excluded or (cats & comp_excl):
                    stats["skip_cat"] += 1
                    continue
                if not (cats & track_cats):
                    stats["skip_cat"] += 1
                    continue
                if default != "block":
                    continue
                if prevalence < opt_prev:
                    stats["skip_prev"] += 1
                    continue
            elif mode == "complete":
                if is_hard_excluded or (cats & comp_excl):
                    stats["skip_cat"] += 1
                    continue
                if cats and not (cats & track_cats):
                    stats["skip_cat"] += 1
                    continue
            elif mode == "extended":
                if is_hard_excluded:
                    stats["skip_cat"] += 1
                    continue
                allowed = track_cats | ext_extra
                if cats and not (cats & allowed):
                    stats["skip_cat"] += 1
                    continue
            else:
                raise ValueError(f"Unknown DDG mode: {mode}")

            # 3. Emit domain or path rules
            if default == "block":
                if matches_domain_set(domain, critical_safe):
                    stats["skip_safe"] += 1
                    continue
                rules.add(format_third_party_rule(domain, self.entity_map))
                stats["block"] += 1

                # Emit ONLY domain-scoped @@ exceptions (never global @@)
                for r in tds_rules:
                    if r.get("action") != "ignore":
                        continue
                    exc_domains = (r.get("exceptions") or {}).get("domains") or []
                    clean_exc = sorted(
                        normalize_domain(d) for d in exc_domains if is_valid_hostname(normalize_domain(d))
                    )
                    if not clean_exc:
                        continue
                    path_prefix = ddg_regex_to_path_rule(domain, r.get("rule", ""))
                    if path_prefix:
                        dom_list = "|".join(clean_exc)
                        rules.add(f"@@{path_prefix}$third-party,domain={dom_list}")
                        stats["scoped_exc"] += 1
            elif mode != "optimized":
                # default=ignore: emit ONLY specific tracking path rules
                for r in tds_rules:
                    if r.get("action") == "ignore":
                        continue
                    path_prefix = ddg_regex_to_path_rule(domain, r.get("rule", ""))
                    if path_prefix:
                        rules.add(f"{path_prefix}$third-party")
                        stats["paths"] += 1

        logger.info("DDG [%s]: %s (total=%d)", mode, stats, len(rules))
        return rules

    def fetch_privacy_badger_rules(self, mode: str) -> set[str]:
        """
        Build adblock rules from EFF Privacy Badger seed.json + pbconfig.json.

        Enforces:
          - heuristicAction == 'block' only
          - pbconfig.json yellowlist + sitefixes (ignore & yellowlist)
          - risky_domain_patterns (actually enforced now!)
          - complete_extra_excluded_patterns in Complete mode (actually enforced now!)
          - safe_domains guard + DDG entity_map sister exclusions
        """
        seed = self.fetcher.fetch_json(self.cfg["sources"]["privacy_badger_seed"])
        pbconfig = self.fetcher.fetch_json(self.cfg["sources"]["privacy_badger_config"])
        pb_cfg = self.cfg["privacy_badger"]

        risky_patterns = list(pb_cfg["risky_domain_patterns"])
        if mode == "complete":
            risky_patterns.extend(pb_cfg["complete_extra_excluded_patterns"])

        yellowlist = {normalize_domain(d) for d in pbconfig.get("yellowlist", [])}
        for section in ("ignore", "yellowlist"):
            for domains in pbconfig.get("sitefixes", {}).get(section, {}).values():
                if isinstance(domains, list):
                    yellowlist.update(normalize_domain(d) for d in domains)

        action_map = seed.get("action_map", {})
        rules: set[str] = set()
        stats = {"added": 0, "skip_safe": 0, "skip_yellow": 0, "skip_risky": 0}

        for raw_domain, entry in action_map.items():
            if entry.get("heuristicAction") != "block":
                continue
            domain = normalize_domain(raw_domain)
            if not is_valid_hostname(domain):
                continue
            if matches_domain_set(domain, self.safe_domains):
                stats["skip_safe"] += 1
                continue
            if matches_domain_set(domain, yellowlist):
                stats["skip_yellow"] += 1
                continue
            if matches_risky_pattern(domain, risky_patterns):
                stats["skip_risky"] += 1
                continue

            rules.add(format_third_party_rule(domain, self.entity_map))
            stats["added"] += 1

        logger.info("Privacy Badger [%s]: %s", mode, stats)
        return rules

    def fetch_ghostery_rules(self, mode: str) -> set[str]:
        """
        Build adblock rules from Ghostery Tracker DB.

        Enforces category allowlists, safe_domains guard (prevents root-blocking
        critical/dual-use sites), and DDG entity_map sister exclusions.
        """
        gh_cfg = self.cfg["ghostery"]
        allowed_cats = set(gh_cfg["complete_categories"])
        if mode == "extended":
            allowed_cats |= set(gh_cfg["extended_extra_categories"])

        raw = self.fetcher.fetch_text(self.cfg["sources"]["ghostery_trackerdb_url"])
        rules: set[str] = set()
        current_cat: str | None = None
        stats = {"kept": 0, "skip_cat": 0, "skip_safe": 0}

        for line in raw.splitlines():
            s = line.strip()
            if s.startswith("! trackerdb_"):
                m = _GHOSTERY_CAT_RE.search(s)
                current_cat = m.group(1) if m else None
                continue
            if not s or not s.startswith("||"):
                continue
            if current_cat not in allowed_cats:
                stats["skip_cat"] += 1
                continue

            dom_match = _GHOSTERY_DOM_RE.match(s)
            if dom_match:
                domain = normalize_domain(dom_match.group(1))
                is_root_rule = s.endswith("^") or s.endswith("^$3p") or s.endswith("^$third-party")
                if is_root_rule and matches_domain_set(domain, self.safe_domains):
                    stats["skip_safe"] += 1
                    continue

                if is_root_rule:
                    # Convert bare/3p Ghostery root rule with entity-map exclusions if applicable
                    sisters = self.entity_map.get(domain)
                    if sisters:
                        exclusions = "|".join(f"~{x}" for x in sisters if x != domain)
                        if exclusions:
                            rules.add(f"||{domain}^$third-party,domain={exclusions}")
                            stats["kept"] += 1
                            continue

            rules.add(s)
            stats["kept"] += 1

        logger.info("Ghostery [%s]: %s", mode, stats)
        return rules

    def fetch_disconnect_rules(self, mode: str) -> set[str]:
        """
        Build adblock rules from Disconnect.me plaintext tracker list.

        Excludes Content (fonts/payments/CDNs), Anti-fraud (CAPTCHAs), and EmailAggressive.
        """
        dc_cfg = self.cfg["disconnect"]
        allowed_cats = set(dc_cfg["complete_categories"])
        if mode == "extended":
            allowed_cats |= set(dc_cfg["extended_extra_categories"])

        data = self.fetcher.fetch_json(self.cfg["sources"]["disconnect_plaintext_url"])
        rules: set[str] = set()
        stats = {"kept": 0, "skip_safe": 0}

        for category, entities in data.get("categories", {}).items():
            if category not in allowed_cats or not isinstance(entities, list):
                continue
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                for content in entity.values():
                    if not isinstance(content, dict):
                        continue
                    for domains in content.values():
                        if not isinstance(domains, list):
                            continue
                        for raw_domain in domains:
                            domain = normalize_domain(raw_domain)
                            if not is_valid_hostname(domain):
                                continue
                            if matches_domain_set(domain, self.safe_domains):
                                stats["skip_safe"] += 1
                                continue
                            rules.add(format_third_party_rule(domain, self.entity_map))
                            stats["kept"] += 1

        logger.info("Disconnect [%s]: %s", mode, stats)
        return rules

    def fetch_mb_scams_rules(self) -> tuple[set[str], str]:
        """
        Fetch the latest Malwarebytes Browser Guard .xpi from Mozilla AMO,
        decompress its readable scam & malware databases (zstd JSON/text),
        and return (rules, extension_version).
        """
        import zstandard as zstd

        amo_url = self.cfg["sources"]["mb_amo_api_url"]
        amo_meta = self.fetcher.fetch_json(amo_url)
        cur_ver = amo_meta.get("current_version") or {}
        version = str(cur_ver.get("version") or "unknown")
        xpi_url = (cur_ver.get("file") or {}).get("url")
        if not xpi_url:
            raise RuntimeError(f"Mozilla AMO response missing current_version.file.url: {amo_url}")

        logger.info("Fetching Malwarebytes Browser Guard v%s from AMO: %s", version, xpi_url)
        xpi_bytes = self.fetcher.fetch_bytes(xpi_url)

        critical_safe = {normalize_domain(d) for d in self.cfg.get("critical_safe_domains", [])}
        skip_domains = {normalize_domain(d) for d in self.cfg.get("mb_scams_skip_domains", [])}
        dctx = zstd.ZstdDecompressor()

        max_decomp_bytes = 100_000_000

        def load_db(zf: zipfile.ZipFile, name: str) -> Any:
            raw = zf.read(name)
            if raw[:4] == b"\x28\xb5\x2f\xfd":
                chunks: list[bytes] = []
                total_len = 0
                with dctx.stream_reader(io.BytesIO(raw)) as reader:
                    while True:
                        chunk = reader.read(65536)
                        if not chunk:
                            break
                        total_len += len(chunk)
                        if total_len > max_decomp_bytes:
                            raise RuntimeError(f"Decompressed {name} exceeded {max_decomp_bytes} bytes")
                        chunks.append(chunk)
                raw = b"".join(chunks)
            return json.loads(raw.decode("utf-8", errors="replace"))

        domain_rules: set[str] = set()
        url_rules: set[str] = set()

        with zipfile.ZipFile(io.BytesIO(xpi_bytes), "r") as zf:
            names = set(zf.namelist())
            for db_name in ("db/mbgc.db.scams.json.2", "db/mbgc.db.malware.json.2"):
                if db_name not in names:
                    continue
                for batch in load_db(zf, db_name):
                    for raw_d in (batch.get("trigger") or {}).get("if-domain") or []:
                        dom = normalize_domain(raw_d)
                        if not is_valid_hostname(dom):
                            continue
                        if dom in skip_domains or matches_domain_set(dom, critical_safe):
                            continue
                        domain_rules.add(f"||{dom}^")

            if "db/mbgc.mv3.malware_1.json" in names:
                for entry in load_db(zf, "db/mbgc.mv3.malware_1.json"):
                    uf = (entry.get("condition") or {}).get("urlFilter", "")
                    dom = normalize_domain(uf.strip("|^*"))
                    if not is_valid_hostname(dom):
                        continue
                    if dom in skip_domains or matches_domain_set(dom, critical_safe):
                        continue
                    domain_rules.add(f"||{dom}^")

            if "db/mbgc.db.malware.urls.2" in names:
                for raw_u in load_db(zf, "db/mbgc.db.malware.urls.2"):
                    u = re.sub(r"^https?://", "", str(raw_u).strip(), flags=re.I).lstrip("|")
                    if not u or " " in u:
                        continue
                    host = normalize_domain(u.split("/")[0].split(":")[0])
                    if not is_valid_hostname(host):
                        continue
                    if host in skip_domains:
                        continue
                    if f"||{host}^" in domain_rules:
                        continue
                    # If no path segment exists, anchor with '^' and enforce critical_safe guard
                    if "/" not in u:
                        if matches_domain_set(host, critical_safe):
                            continue
                        domain_rules.add(f"||{host}^")
                    else:
                        url_rules.add(f"||{u}")

        total = domain_rules | url_rules
        logger.info(
            "Malwarebytes [v%s]: %d domain rules + %d URL rules = %d total",
            version,
            len(domain_rules),
            len(url_rules),
            len(total),
        )
        return total, version
