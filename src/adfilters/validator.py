"""Post-build circuit-breaker validation to prevent shipping broken filter lists."""

from __future__ import annotations

import logging
import re
from typing import Any

from .domains import is_valid_hostname, normalize_domain
from .rules import is_valid_adblock_rule

logger = logging.getLogger("adfilters.validator")

_ROOT_BLOCK_RE = re.compile(r"^\|\|([a-zA-Z0-9\-\.]+)\^(?:\$(?:third-party|3p)(?:,domain=~[^\s$]+)?)?$")


class ValidationError(RuntimeError):
    """Raised when a generated filter list fails safety or integrity checks."""


def validate_target(
    target_name: str,
    rules: list[str],
    dns_domains: list[str],
    cfg: dict[str, Any],
) -> list[str]:
    """
    Validate a generated target before writing to output/.
    Returns a list of error strings (empty list = PASS).
    """
    errors: list[str] = []

    # 1. Minimum rule count circuit-breaker
    min_rules_map = cfg.get("validation", {}).get("min_rules", {})
    min_rules = int(min_rules_map.get(target_name, 1))
    if len(rules) < min_rules:
        errors.append(
            f"[{target_name}] Rule count {len(rules):,} is below safety floor {min_rules:,}"
        )

    # 2. Syntax validity check (zero invalid rules allowed)
    invalid = [r for r in rules if not is_valid_adblock_rule(r)]
    if invalid:
        errors.append(
            f"[{target_name}] Found {len(invalid)} invalid rules (sample: {invalid[:3]})"
        )

    # 3. Critical safe domains must NEVER be wholesale root-blocked
    critical = {normalize_domain(d) for d in cfg.get("critical_safe_domains", [])}
    blocked_critical: list[str] = []
    for r in rules:
        if r.startswith("@@"):
            continue
        m = _ROOT_BLOCK_RE.match(r)
        if m:
            dom = normalize_domain(m.group(1))
            if dom in critical:
                blocked_critical.append(r)
    if blocked_critical:
        errors.append(
            f"[{target_name}] CRITICAL: Root-blocked protected domain(s): {blocked_critical[:5]}"
        )

    # 4. DNS domain validity & critical-domain check
    bad_dns = [d for d in dns_domains if not is_valid_hostname(d)]
    if bad_dns:
        errors.append(
            f"[{target_name}] Invalid DNS hostnames extracted: {bad_dns[:5]}"
        )
    dns_critical = [d for d in dns_domains if d in critical]
    if dns_critical:
        errors.append(
            f"[{target_name}] CRITICAL: Protected domain(s) in DNS blocklist: {dns_critical[:5]}"
        )

    # 5. Tracking protection sanity checks (ensure % bug didn't strip YouTube rules & #17 removeparam present)
    if target_name in ("advanced_tracking_protection", "advanced_tracking_protection_extended"):
        rule_set = set(rules)
        has_removeparam = any("$removeparam=" in r or ",removeparam=" in r for r in rules)
        if not has_removeparam:
            errors.append(f"[{target_name}] Missing AdGuard URL Tracking ($removeparam) rules!")
        has_pct_rules = any("%" in r for r in rules)
        if not has_pct_rules:
            errors.append(f"[{target_name}] Zero rules containing '%' — percent-stripping regression!")
        if "||youtube.com/api/stats/ads?" not in rule_set:
            errors.append(f"[{target_name}] Missing core YouTube ads telemetry rule!")

    if errors:
        for e in errors:
            logger.error("VALIDATION FAILED: %s", e)
    else:
        logger.info(
            "Validation PASSED [%s]: %d adblock rules, %d DNS domains",
            target_name,
            len(rules),
            len(dns_domains),
        )
    return errors
