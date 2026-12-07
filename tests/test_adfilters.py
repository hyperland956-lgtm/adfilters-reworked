"""Comprehensive unit & regression tests for adfilters-reworked."""

from __future__ import annotations

from pathlib import Path

import pytest

from adfilters.config import load_config
from adfilters.domains import (
    build_ddg_entity_map,
    format_third_party_rule,
    get_registrable_domain,
    is_valid_hostname,
    matches_domain_set,
    matches_risky_pattern,
)
from adfilters.rules import (
    atomic_write_if_changed,
    deduplicate_rules,
    extract_dns_domains,
    is_unanchored_email_image_rule,
    is_valid_adblock_rule,
)
from adfilters.sources import SourceRegistry, ddg_regex_to_path_rule
from adfilters.validator import validate_target


class FakeFetcher:
    """In-memory stub fetcher for deterministic offline unit tests."""

    def __init__(self, texts: dict[str, str] | None = None, jsons: dict[str, object] | None = None):
        self._texts = texts or {}
        self._jsons = jsons or {}

    def fetch_text(self, url: str) -> str:
        return self._texts[url]

    def fetch_json(self, url: str):
        return self._jsons[url]


def _base_cfg() -> dict:
    return load_config(Path(__file__).resolve().parent.parent / "config.yml")


def test_percent_rules_are_preserved():
    """Regression test: '%' rules (YouTube qoe, YouTube scriptlet, URL-encoded paths) must NOT be dropped."""
    yt_qoe = "||youtube.com/api/stats/qoe?*page&ns=yt&fexp=v1%*&event=streamingstats&"
    yt_scriptlet = (
        "www.youtube.com##+js(no-xhr-if, /\\/api\\/stats\\/atr\\?.+?&fexp=v1%[-%0-9C]{300\\,}&/ method:POST)"
    )
    encoded_path = "%2Fevent.gif%3F"
    assert is_valid_adblock_rule(yt_qoe)
    assert is_valid_adblock_rule(yt_scriptlet)
    assert is_valid_adblock_rule(encoded_path)


def test_invalid_rules_are_rejected():
    assert not is_valid_adblock_rule("||^")
    assert not is_valid_adblock_rule("||.^")
    assert not is_valid_adblock_rule("||*^")
    assert not is_valid_adblock_rule("example.com#%#//scriptlet('foo')")
    assert not is_valid_adblock_rule("||tracker.com/analytics/^$third-party")
    assert not is_valid_adblock_rule("||tracker.com/analytics/^")


def test_ddg_regex_to_path_no_broken_caret():
    assert ddg_regex_to_path_rule("example.com", r"/analytics/collect\?id=.*") == "||example.com/analytics/collect"
    assert ddg_regex_to_path_rule("example.com", r"/track/") == "||example.com/track/"
    # Dynamic hashes and tiny prefixes are skipped
    assert ddg_regex_to_path_rule("example.com", r"/a1b2c3d4e5f6/pixel.gif") is None
    assert ddg_regex_to_path_rule("example.com", r"/a/.*") is None


def test_domain_matching_and_multi_part_tlds():
    assert get_registrable_domain("sub.tracker.co.uk") == "tracker.co.uk"
    assert get_registrable_domain("cdn.example.com.au") == "example.com.au"
    assert matches_domain_set("cdn.google.com", {"google.com"})
    assert not matches_domain_set("notgoogle.com", {"google.com"})
    assert matches_risky_pattern("d123.cloudfront.net", [".cloudfront.net"])
    assert matches_risky_pattern("api.stripe.com", ["api."])
    assert not matches_risky_pattern("rapid.example.com", ["api."])
    assert is_valid_hostname("sub.example-1.co.uk")
    assert not is_valid_hostname("bad_host..com")


def test_semantic_deduplication_removes_redundant_3p():
    rules = {
        "||tracker.example^",
        "||tracker.example^$3p",
        "||tracker.example^$third-party",
        "||tracker.example^$third-party,domain=~sister.example",
        "||other.example^$third-party",
        "@@||tracker.example/safe.js",
    }
    deduped = deduplicate_rules(rules)
    assert "||tracker.example^" in deduped
    assert "||tracker.example^$3p" not in deduped
    assert "||tracker.example^$third-party" not in deduped
    assert "||tracker.example^$third-party,domain=~sister.example" not in deduped
    assert "||other.example^$third-party" in deduped
    assert "@@||tracker.example/safe.js" in deduped


def test_ddg_hard_exclusions_and_prevalence_enforced():
    cfg = _base_cfg()
    tds = {
        "entities": {
            "Yandex": {"domains": ["yandex.ru", "ya.ru"]},
            "TrackerCo": {"domains": ["trk1.com", "trk2.com"]},
        },
        "trackers": {
            # Dual-category: Analytics + Online Payment -> MUST be excluded in ALL modes!
            "yandex.ru": {
                "default": "block",
                "prevalence": 0.05,
                "categories": ["Analytics", "Online Payment", "SSO"],
                "rules": [],
            },
            # Low-prevalence tracker -> included in Complete/Extended, skipped in Optimized
            "tinytracker.io": {
                "default": "block",
                "prevalence": 0.002,
                "categories": ["Advertising"],
                "rules": [],
            },
            # High-prevalence tracker with scoped ignore exception
            "trk1.com": {
                "default": "block",
                "prevalence": 0.05,
                "categories": ["Analytics"],
                "rules": [
                    {
                        "rule": r"/safe/widget\.js",
                        "action": "ignore",
                        "exceptions": {"domains": ["news.example.com"]},
                    }
                ],
            },
            # Social tracker -> excluded in Complete/Optimized, included in Extended
            "socialwidget.net": {
                "default": "block",
                "prevalence": 0.02,
                "categories": ["Social - Share"],
                "rules": [],
            },
        },
    }
    fetcher = FakeFetcher(jsons={cfg["sources"]["ddg_tds_url"]: tds})
    reg = SourceRegistry(fetcher, cfg)

    opt = reg.fetch_ddg_rules("optimized")
    comp = reg.fetch_ddg_rules("complete")
    ext = reg.fetch_ddg_rules("extended")

    # yandex.ru (Online Payment + SSO) must NEVER be root-blocked in any mode
    for mode_rules in (opt, comp, ext):
        assert not any("yandex.ru" in r for r in mode_rules)

    # Prevalence threshold enforced in Optimized
    assert not any("tinytracker.io" in r for r in opt)
    assert "||tinytracker.io^$third-party" in comp

    # Entity exclusion + scoped @@ exception emitted properly
    assert "||trk1.com^$third-party,domain=~trk2.com" in comp
    assert "@@||trk1.com/safe/widget.js$third-party,domain=news.example.com" in comp

    # Social - Share excluded in Complete, included in Extended
    assert not any("socialwidget.net" in r for r in comp)
    assert "||socialwidget.net^$third-party" in ext


def test_privacy_badger_risky_patterns_enforced():
    cfg = _base_cfg()
    tds = {"entities": {}, "trackers": {}}
    seed = {
        "action_map": {
            "d1234.cloudfront.net": {"heuristicAction": "block"},
            "api.example.org": {"heuristicAction": "block"},
            "eviltracker.biz": {"heuristicAction": "block"},
        }
    }
    pbconfig = {"yellowlist": [], "sitefixes": {"ignore": {}, "yellowlist": {}}}
    fetcher = FakeFetcher(
        jsons={
            cfg["sources"]["ddg_tds_url"]: tds,
            cfg["sources"]["privacy_badger_seed"]: seed,
            cfg["sources"]["privacy_badger_config"]: pbconfig,
        }
    )
    reg = SourceRegistry(fetcher, cfg)
    comp = reg.fetch_privacy_badger_rules("complete")
    ext = reg.fetch_privacy_badger_rules("extended")

    assert not any("cloudfront.net" in r for r in comp)
    assert not any("cloudfront.net" in r for r in ext)
    # api. is in complete_extra_excluded_patterns -> skipped in complete, allowed in extended
    assert not any("api.example.org" in r for r in comp)
    assert "||api.example.org^$third-party" in ext
    assert "||eviltracker.biz^$third-party" in comp


def test_atomic_write_skips_timestamp_only_changes(tmp_path: Path):
    target = tmp_path / "list.txt"
    v1 = "[Adblock Plus 2.0]\n! Version: 2026-12-06T00:00:00Z\n||tracker.test^\n"
    v2 = "[Adblock Plus 2.0]\n! Version: 2026-12-07T00:00:00Z\n||tracker.test^\n"
    v3 = "[Adblock Plus 2.0]\n! Version: 2026-12-07T00:00:00Z\n||tracker.test^\n||tracker2.test^\n"

    assert atomic_write_if_changed(target, v1) is True
    assert atomic_write_if_changed(target, v2) is False
    assert target.read_text(encoding="utf-8") == v1
    assert atomic_write_if_changed(target, v3) is True
    assert target.read_text(encoding="utf-8") == v3


def test_validator_catches_critical_domain_block():
    cfg = _base_cfg()
    cfg["validation"]["min_rules"]["test_target"] = 1
    errs = validate_target("test_target", ["||youtube.com^$third-party"], ["youtube.com"], cfg)
    assert len(errs) >= 2


def test_unanchored_email_image_detection():
    assert is_unanchored_email_image_rule("email.foo.com$image")
    assert not is_unanchored_email_image_rule("||tracker.com/pixel.gif$image")
    assert not is_unanchored_email_image_rule("/tracking/pixel.png$image")


def test_extract_dns_domains():
    domains = extract_dns_domains([
        "||ads.example.com^",
        "||trk.example.com^$third-party",
        "@@||safe.example.com^",
        "||example.com/path/track.js",
        "||sister.example.com^$third-party,domain=~main.example.com",
    ])
    assert domains == ["ads.example.com", "trk.example.com"]


def test_mb_scams_extraction():
    import io
    import json
    import zipfile
    import zstandard as zstd

    cfg = _base_cfg()
    cctx = zstd.ZstdCompressor()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        scams = [{"trigger": {"if-domain": ["*scam-test.example", "*google.com", "*wormtest.malwarebytes.com"]}}]
        zf.writestr("db/mbgc.db.scams.json.2", cctx.compress(json.dumps(scams).encode("utf-8")))
        mal = [{"trigger": {"if-domain": ["*evil-mal.example"]}}]
        zf.writestr("db/mbgc.db.malware.json.2", cctx.compress(json.dumps(mal).encode("utf-8")))
        mv3 = [{"condition": {"urlFilter": "||seed2.getsession.org^"}}, {"condition": {"urlFilter": "||new-bad.example^"}}]
        zf.writestr("db/mbgc.mv3.malware_1.json", json.dumps(mv3).encode("utf-8"))
        urls = ["evil-mal.example/redundant.exe", "s3.amazonaws.com/bad-bucket/payload.zip"]
        zf.writestr("db/mbgc.db.malware.urls.2", cctx.compress(json.dumps(urls).encode("utf-8")))

    class MbFakeFetcher(FakeFetcher):
        def fetch_bytes(self, url: str) -> bytes:
            return buf.getvalue()

    amo_resp = {"current_version": {"version": "3.3.99", "file": {"url": "https://addons.mozilla.org/test.xpi"}}}
    fetcher = MbFakeFetcher(jsons={cfg["sources"]["mb_amo_api_url"]: amo_resp})
    reg = SourceRegistry(fetcher, cfg)
    rules, ver = reg.fetch_mb_scams_rules()

    assert ver == "3.3.99"
    assert "||scam-test.example^" in rules
    assert "||evil-mal.example^" in rules
    assert "||new-bad.example^" in rules
    assert "||s3.amazonaws.com/bad-bucket/payload.zip" in rules
    # Critical safe domains, skip domains, and redundant URLs covered by domain rules must be excluded
    assert "||google.com^" not in rules
    assert "||wormtest.malwarebytes.com^" not in rules
    assert "||seed2.getsession.org^" not in rules
    assert "||evil-mal.example/redundant.exe" not in rules


def test_mb_scams_edge_cases_streamed_zstd_and_schemes():
    import io
    import json
    import zipfile
    import zstandard as zstd

    cfg = _base_cfg()
    # Stream-compress WITHOUT content size header (would crash plain decompress())
    cctx = zstd.ZstdCompressor()
    def stream_compress(payload: bytes) -> bytes:
        out = io.BytesIO()
        with cctx.stream_writer(out, closefd=False) as w:
            w.write(payload)
        return out.getvalue()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("db/mbgc.db.scams.json.2", stream_compress(json.dumps([]).encode("utf-8")))
        urls = [
            "https://s3.amazonaws.com/bad-bucket/stealer.zip",
            "http://bare-bad-host.example",
            "google.com",
        ]
        zf.writestr("db/mbgc.db.malware.urls.2", stream_compress(json.dumps(urls).encode("utf-8")))

    class MbFakeFetcher(FakeFetcher):
        def fetch_bytes(self, url: str) -> bytes:
            return buf.getvalue()

    amo_resp = {"current_version": {"version": "3.4.0", "file": {"url": "https://addons.mozilla.org/test.xpi"}}}
    fetcher = MbFakeFetcher(jsons={cfg["sources"]["mb_amo_api_url"]: amo_resp})
    reg = SourceRegistry(fetcher, cfg)
    rules, ver = reg.fetch_mb_scams_rules()

    assert ver == "3.4.0"
    assert "||s3.amazonaws.com/bad-bucket/stealer.zip" in rules
    assert "||bare-bad-host.example^" in rules
    assert "||google.com^" not in rules
