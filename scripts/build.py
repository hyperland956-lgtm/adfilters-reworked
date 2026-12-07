#!/usr/bin/env python3
"""
adfilters-reworked build CLI.

Usage:
  PYTHONPATH=src python3 scripts/build.py --strict
  PYTHONPATH=src python3 scripts/build.py --targets advanced_tracking_protection --dry-run
  PYTHONPATH=src python3 scripts/build.py --cache-dir .cache
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

# Allow running directly via `python3 scripts/build.py` without manually setting PYTHONPATH
ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from adfilters.config import load_config
from adfilters.fetcher import HttpFetcher
from adfilters.rules import (
    atomic_write_if_changed,
    build_adblock_text,
    build_dns_text,
    deduplicate_rules,
    extract_dns_domains,
    get_network_rules,
    is_unanchored_email_image_rule,
)
from adfilters.sources import SourceRegistry, fetch_adblock_list
from adfilters.validator import ValidationError, validate_target

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("adfilters.build")


def build_all(
    cfg: dict,
    fetcher: HttpFetcher,
    selected_targets: set[str] | None,
    dry_run: bool,
    strict: bool,
) -> dict[str, dict[str, int]]:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sources = cfg["sources"]
    meta = cfg["metadata"]
    adblock_dir = ROOT / cfg["outputs"]["adblock_dir"]
    dns_dir = ROOT / cfg["outputs"]["dns_dir"]

    registry = SourceRegistry(fetcher, cfg)
    summary: dict[str, dict[str, int]] = {}
    all_errors: list[str] = []

    def should_run(name: str) -> bool:
        return selected_targets is None or name in selected_targets

    def emit(stem: str, title: str, description: str, raw_rules: set[str]) -> None:
        clean_rules = deduplicate_rules(raw_rules)
        dns_domains = extract_dns_domains(clean_rules)

        errs = validate_target(stem, clean_rules, dns_domains, cfg)
        if errs:
            all_errors.extend(errs)
            if strict:
                raise ValidationError("\n".join(errs))

        adblock_text = build_adblock_text(
            title=title,
            description=description,
            rules=clean_rules,
            timestamp=timestamp,
            homepage=meta["homepage"],
            license_name=meta["license"],
            expires=meta.get("expires", "1 day"),
        )
        dns_text = build_dns_text(
            title=title,
            domains=dns_domains,
            timestamp=timestamp,
            homepage=meta["homepage"],
            license_name=meta["license"],
        )

        atomic_write_if_changed(adblock_dir / f"{stem}.txt", adblock_text, dry_run=dry_run)
        atomic_write_if_changed(dns_dir / f"{stem}.txt", dns_text, dry_run=dry_run)
        summary[stem] = {"adblock_rules": len(clean_rules), "dns_domains": len(dns_domains)}

    # 1. AdGuard Base without EasyList (Optimized)
    if should_run("2_without_easylist_optimized"):
        logger.info("=== Target: 2_without_easylist_optimized ===")
        base_opt = fetch_adblock_list(fetcher, sources["adg_base_optimized"])
        base_no_el = fetch_adblock_list(fetcher, sources["adg_base_without_easylist"])
        rules = (base_opt & base_no_el) | get_network_rules(base_no_el)
        emit(
            "2_without_easylist_optimized",
            "AdGuard Base Filter - Without EasyList (Optimized)",
            "AdGuard-authored rules from AdGuard Base (without EasyList), preserving all network rules and optimized cosmetic rules. Use alongside EasyList.",
            rules,
        )

    # 2. Advanced Tracking Protection — Complete (recommended)
    if should_run("advanced_tracking_protection"):
        logger.info("=== Target: advanced_tracking_protection (Complete) ===")
        rules = (
            fetch_adblock_list(fetcher, sources["adg_tracking"])
            | fetch_adblock_list(fetcher, sources["easyprivacy"])
            | fetch_adblock_list(fetcher, sources["adg_url_tracking"])
            | fetch_adblock_list(fetcher, sources["adg_mail"])
            | registry.fetch_ddg_rules("complete")
            | registry.fetch_privacy_badger_rules("complete")
            | registry.fetch_ghostery_rules("complete")
            | registry.fetch_disconnect_rules("complete")
        )
        emit(
            "advanced_tracking_protection",
            "Advanced Tracking Protection",
            "AdGuard Tracking Protection, EasyPrivacy, AdGuard URL Tracking ($removeparam), AdGuard Mail Tracking, DDG TDS (core tracking categories), Ghostery Tracker DB (advertising/analytics/pornvertising), Privacy Badger (filtered), Disconnect.me (core tracking).",
            rules,
        )

    # 3. Advanced Tracking Protection — Extended
    if should_run("advanced_tracking_protection_extended"):
        logger.info("=== Target: advanced_tracking_protection_extended ===")
        rules = (
            fetch_adblock_list(fetcher, sources["adg_tracking"])
            | fetch_adblock_list(fetcher, sources["easyprivacy"])
            | fetch_adblock_list(fetcher, sources["adg_url_tracking"])
            | fetch_adblock_list(fetcher, sources["adg_mail"])
            | registry.fetch_ddg_rules("extended")
            | registry.fetch_privacy_badger_rules("extended")
            | registry.fetch_ghostery_rules("extended")
            | registry.fetch_disconnect_rules("extended")
        )
        emit(
            "advanced_tracking_protection_extended",
            "Advanced Tracking Protection (Extended)",
            "Maximum coverage: Complete + DDG Social/Embedded/Badge, Ghostery Social/Customer Interaction, Disconnect FingerprintingGeneral/Social/Email, and lighter Privacy Badger filtering.",
            rules,
        )

    # 4. Advanced Tracking Protection — Optimized (truly compact for mobile/routers/DNS)
    if should_run("advanced_tracking_protection_optimized"):
        logger.info("=== Target: advanced_tracking_protection_optimized ===")
        adg_track_opt = {
            r
            for r in fetch_adblock_list(fetcher, sources["adg_tracking_optimized"])
            if not is_unanchored_email_image_rule(r)
        }
        rules = (
            adg_track_opt
            | fetch_adblock_list(fetcher, sources["easyprivacy_optimized"])
            | fetch_adblock_list(fetcher, sources["adg_url_tracking_optimized"])
            | registry.fetch_ddg_rules("optimized")
        )
        emit(
            "advanced_tracking_protection_optimized",
            "Advanced Tracking Protection (Optimized)",
            "Compact & low-breakage: AdGuard Tracking (optimized, webmail $image pixels stripped), EasyPrivacy (optimized), AdGuard URL Tracking (optimized), DDG TDS (safe categories, >=1% prevalence). Built for mobile, routers, and DNS.",
            rules,
        )

    # 5. EasyList Annoyances (Optimized) targets
    annoyance_targets = [
        ("easylist_social_optimized", "easylist_social", "EasyList Social Widgets (Optimized)"),
        ("easylist_cookies_optimized", "easylist_cookies", "EasyList Cookie List (Optimized)"),
        ("easylist_chat_optimized", "easylist_chat", "EasyList Chat Widgets (Optimized)"),
        ("easylist_notifications_optimized", "easylist_notifications", "EasyList Notifications (Optimized)"),
        ("easylist_newsletters_optimized", "easylist_newsletters", "EasyList Newsletters (Optimized)"),
    ]
    if any(should_run(stem) for stem, _, _ in annoyance_targets):
        adg_ann = fetch_adblock_list(fetcher, sources["adg_annoyances_122_optimized"])
        for stem, src_key, title in annoyance_targets:
            if not should_run(stem):
                continue
            logger.info("=== Target: %s ===", stem)
            el = fetch_adblock_list(fetcher, sources[src_key])
            rules = (adg_ann & el) | get_network_rules(el)
            emit(
                stem,
                title,
                f"Intersection of AdGuard optimized annoyances and {title.replace(' (Optimized)', '')}, preserving all network rules.",
                rules,
            )


    # 6. Malwarebytes Scams & Malware (from latest Mozilla AMO .xpi)
    if should_run("mb_scams"):
        logger.info("=== Target: mb_scams ===")
        rules, mb_version = registry.fetch_mb_scams_rules()
        emit(
            "mb_scams",
            "Malwarebytes Scams & Malware",
            f"Readable scam domains, malware domains, and cloud-hosted malware/phishing URLs extracted automatically from Malwarebytes Browser Guard v{mb_version} (Mozilla AMO).",
            rules,
        )

    if all_errors and not strict:
        logger.warning("Completed with %d validation warning(s).", len(all_errors))

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Build adfilters-reworked filter lists.")
    parser.add_argument("--config", type=Path, default=ROOT / "config.yml", help="Path to config.yml")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Optional disk cache directory for HTTP fetches")
    parser.add_argument("--targets", nargs="*", default=None, help="Specific target stems to build")
    parser.add_argument("--dry-run", action="store_true", help="Run build & validation without writing files")
    parser.add_argument("--strict", action="store_true", help="Fail immediately on any validation error")
    args = parser.parse_args()

    cfg = load_config(args.config)
    http_cfg = cfg["http"]
    fetcher = HttpFetcher(
        user_agent=http_cfg["user_agent"],
        timeout_seconds=int(http_cfg["timeout_seconds"]),
        max_retries=int(http_cfg["max_retries"]),
        backoff_base_seconds=float(http_cfg["backoff_base_seconds"]),
        cache_dir=args.cache_dir,
    )

    selected = set(args.targets) if args.targets else None
    summary = build_all(cfg, fetcher, selected, dry_run=args.dry_run, strict=args.strict)

    logger.info("=== Build Summary ===")
    for stem, counts in summary.items():
        logger.info("  %-40s | adblock: %9s | dns: %8s", stem, f"{counts['adblock_rules']:,}", f"{counts['dns_domains']:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
