# adfilters-reworked

A fully reworked, modular, test-backed, and daily-automated adblock & DNS filter list builder.

Combines **AdGuard Tracking Protection**, **EasyPrivacy**, **AdGuard URL Tracking Protection (`$removeparam`)**, **AdGuard Mail Tracking**, **DuckDuckGo Tracker Data Set (TDS v6)**, **EFF Privacy Badger**, **Ghostery Tracker DB**, and **Disconnect.me** into validated, semantically deduplicated filter lists for uBlock Origin, AdGuard, and DNS resolvers (Pi-hole / AdGuard Home / NextDNS).

## Filter Lists

| Target | Adblock Path | DNS Path | Purpose |
| :--- | :--- | :--- | :--- |
| **Advanced Tracking Protection (Complete)** | `output/adblock/advanced_tracking_protection.txt` | `output/dns/advanced_tracking_protection.txt` | Recommended daily driver: AdGuard #3 + EasyPrivacy #118 + AdGuard URL Tracking #17 + AdGuard Mail #25 + DDG/Ghostery/PB/Disconnect core tracking categories |
| **Advanced Tracking Protection (Extended)** | `output/adblock/advanced_tracking_protection_extended.txt` | `output/dns/advanced_tracking_protection_extended.txt` | Maximum coverage: adds Social, Embedded Content, Customer Interaction, FingerprintingGeneral, and Email tracking categories |
| **Advanced Tracking Protection (Optimized)** | `output/adblock/advanced_tracking_protection_optimized.txt` | `output/dns/advanced_tracking_protection_optimized.txt` | Compact (~4 MB vs ~18 MB): strips 366k+ unanchored webmail `$image` pixel rules, uses AdGuard/EasyPrivacy/URL Tracking optimized builds + DDG safe categories (`>=1%` prevalence) |
| **AdGuard Base — Without EasyList (Optimized)** | `output/adblock/2_without_easylist_optimized.txt` | `output/dns/2_without_easylist_optimized.txt` | AdGuard-authored rules from AdGuard Base (without EasyList) to pair cleanly with EasyList |
| **EasyList Annoyances (Optimized)** | `output/adblock/easylist_{social,cookies,chat,notifications,newsletters}_optimized.txt` | `output/dns/easylist_*_optimized.txt` | Optimized intersections of EasyList annoyance sublists with AdGuard Annoyances |

> **Tip for uBlock Origin users**: Always keep uBO's built-in **uBlock filters** (`Quick fixes`, `Unbreak`, `Ads`, `Privacy`) enabled alongside these lists so fast-moving site breakage (e.g., YouTube/Twitch) is patched immediately.

## What Was Reworked (Key Fixes Over Legacy `adfilters`)

1. **Fixed the `%` rule-deletion bug**: Legacy `is_valid_adblock_rule()` dropped every rule containing `%`, silently deleting valid EasyPrivacy/AdGuard rules (including YouTube's `/api/stats/qoe` and `no-xhr-if` `/api/stats/atr` scriptlet). Validation now preserves `%` and only rejects truly invalid or uBO-incompatible syntax (`#%#`, `||^`, broken `/^`).
2. **Added AdGuard URL Tracking Protection (Filter #17)**: Integrates 2,750+ `$removeparam` rules (`utm_*`, `fbclid`, YouTube `si=`, etc.) into Complete, Extended, and Optimized.
3. **Fixed DDG TDS v6 category mapping & breakage guards**:
   - Uses exact v6 category names (e.g. `Social Network`, `Social - Share`, `Social - Comment`, `Third-Party Analytics Marketing`).
   - Enforces `hard_excluded_categories` (`Content Delivery`, `Online Payment`, `SSO`, `Federated Login`, `Support Chat Widget`) **first** across all modes so dual-tagged domains like `yandex.ru` (Analytics + Online Payment/SSO) are never wholesale root-blocked.
   - Actually enforces `optimized_prevalence_threshold: 0.01` in Optimized mode.
   - Fixes broken `/^` path suffixes and unescapes literal `\.` / `\/` in DDG regex-to-path conversion.
   - Emits `@@` exceptions for DDG `action=ignore` rules **only** when scoped to `exceptions.domains` (never global `@@`).
4. **Activated Privacy Badger safety filters**: `risky_domain_patterns` and `complete_extra_excluded_patterns` in `config.yml` are now actively enforced alongside `yellowlist`, `sitefixes`, and `critical_safe_domains`.
5. **Truly compact Optimized build**: Strips 366k+ unanchored webmail `$image` pixel rules bundled inside AdGuard #3 (`3_optimized.txt`), shrinking `advanced_tracking_protection_optimized.txt` from ~16 MB down to ~4 MB.
6. **Semantic deduplication**: Removes strictly redundant `||domain^$3p` / `$third-party` rules when a broader `||domain^` rule already exists for the same domain.
7. **Resilient fetching, circuit-breaker validation & race-free daily CI**:
   - Single-fetch caching with retries & exponential backoff.
   - Atomic writes (`.tmp` -> `os.replace`) that skip timestamp-only diffs to prevent empty daily commits.
   - Post-build validator blocks any output that drops below minimum rule floors or root-blocks any `critical_safe_domains`.
   - Daily GitHub Actions schedule (`0 4 * * *`) with `concurrency` locking, `pytest` pre-flight, and `git pull --rebase` push safety.

## Local Usage

```bash
pip install -r requirements.txt

# Run unit & safety tests
PYTHONPATH=src pytest -v

# Run full build with strict validation (with optional local HTTP cache)
PYTHONPATH=src python3 scripts/build.py --strict --cache-dir .cache

# Dry-run a single target
PYTHONPATH=src python3 scripts/build.py --targets advanced_tracking_protection --dry-run
```

## Customization Before Publishing

1. Update `metadata.homepage` in `config.yml` with your GitHub repository URL.
2. Push to your `main` branch and ensure **Settings -> Actions -> General -> Workflow permissions** is set to **Read and write permissions**.
3. Trigger the first run manually from the **Actions** tab (`Build Filter Lists -> Run workflow`), or wait for the daily 04:00 UTC schedule.

## License

MIT
