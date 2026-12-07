# adfilters-reworked

A fully reworked, modular, test-backed, and daily-automated adblock & DNS filter list builder.

Combines **AdGuard Tracking Protection**, **EasyPrivacy**, **AdGuard URL Tracking Protection (`$removeparam`)**, **AdGuard Mail Tracking**, **DuckDuckGo Tracker Data Set (TDS v6)**, **EFF Privacy Badger**, **Ghostery Tracker DB**, **Disconnect.me**, and **Malwarebytes Browser Guard** (scam/malware feeds via Mozilla AMO) into validated, semantically deduplicated filter lists for uBlock Origin, AdGuard, and DNS resolvers (Pi-hole / AdGuard Home / NextDNS).

## Filter Lists

### Advanced Tracking Protection

#### Complete (Recommended)
Broad coverage with low breakage risk: AdGuard #3 + EasyPrivacy #118 + AdGuard URL Tracking #17 (`$removeparam`) + AdGuard Mail #25 + DDG, Ghostery, Privacy Badger, and Disconnect core tracking categories.

| Format | URL |
| :--- | :--- |
| Adblock | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/advanced_tracking_protection.txt` |
| DNS / hosts | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/dns/advanced_tracking_protection.txt` |

#### Extended
Maximum coverage: adds DDG Social/Embedded/Badge, Ghostery Social/Customer Interaction, Disconnect FingerprintingGeneral/Social/Email, and lighter Privacy Badger filtering.

| Format | URL |
| :--- | :--- |
| Adblock | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/advanced_tracking_protection_extended.txt` |
| DNS / hosts | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/dns/advanced_tracking_protection_extended.txt` |

#### Optimized
Compact (~4 MB vs ~18 MB): strips 366k+ unanchored webmail `$image` pixel rules, uses AdGuard/EasyPrivacy/URL Tracking optimized builds + DDG safe categories (`>=1%` prevalence). Built for mobile, routers, and DNS.

| Format | URL |
| :--- | :--- |
| Adblock | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/advanced_tracking_protection_optimized.txt` |
| DNS / hosts | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/dns/advanced_tracking_protection_optimized.txt` |

### Malwarebytes Scams & Malware

Automatically fetches the latest Malwarebytes Browser Guard `.xpi` release from Mozilla Add-ons (AMO), extracts its readable scam domains, malware domains, and cloud-hosted malware/phishing URLs (`scams.json.2`, `malware.json.2`, `mv3.malware_1.json`, `malware.urls.2`), and updates whenever the extension updates.

| Format | URL |
| :--- | :--- |
| Adblock | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/mb_scams.txt` |
| DNS / hosts | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/dns/mb_scams.txt` |

### AdGuard Base — Without EasyList (Optimized)

AdGuard-authored rules from AdGuard Base (without EasyList), preserving all network rules and optimized cosmetic rules. Use alongside EasyList.

| Format | URL |
| :--- | :--- |
| Adblock | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/2_without_easylist_optimized.txt` |
| DNS / hosts | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/dns/2_without_easylist_optimized.txt` |

### EasyList Annoyances (Optimized)

Optimized intersections of EasyList annoyance sublists with AdGuard Annoyances, preserving all network rules:

| List | Adblock URL |
| :--- | :--- |
| **Social Widgets** | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/easylist_social_optimized.txt` |
| **Cookie Banners** | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/easylist_cookies_optimized.txt` |
| **Chat Widgets** | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/easylist_chat_optimized.txt` |
| **Notifications** | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/easylist_notifications_optimized.txt` |
| **Newsletters** | `https://raw.githubusercontent.com/hyperland956-lgtm/adfilters-reworked/main/output/adblock/easylist_newsletters_optimized.txt` |

> **Tip for uBlock Origin users**: Always keep uBO's built-in **uBlock filters** (`Quick fixes`, `Unbreak`, `Ads`, `Privacy`) enabled alongside these lists so fast-moving site breakage (e.g., YouTube/Twitch) is patched immediately.

## What Was Reworked

1. **Fixed the `%` rule-deletion bug**: Preserves valid `%`-encoded rules (including YouTube's `/api/stats/qoe` and `no-xhr-if` `/api/stats/atr` scriptlet) and rejects only invalid or uBO-incompatible syntax (`#%#`, `||^`, broken `/^`).
2. **Added AdGuard URL Tracking Protection (Filter #17)**: Integrates 2,700+ `$removeparam` rules (`utm_*`, `fbclid`, YouTube `si=`, etc.) into Complete, Extended, and Optimized.
3. **Added automated Malwarebytes Scams & Malware (`mb_scams.txt`)**: Queries Mozilla AMO's public API for the latest Malwarebytes Browser Guard `.xpi`, decompresses its readable scam/malware databases, and guards against `critical_safe_domains`.
4. **Fixed DDG TDS v6 category mapping & breakage guards**:
   - Uses exact v6 category names and enforces `hard_excluded_categories` (`Content Delivery`, `Online Payment`, `SSO`, `Federated Login`, `Support Chat Widget`) **first** across all modes.
   - Enforces `optimized_prevalence_threshold: 0.01` in Optimized mode.
   - Fixes broken `/^` path suffixes and unescapes literal `\.` / `\/` in DDG regex-to-path conversion.
   - Emits `@@` exceptions for DDG `action=ignore` rules **only** when scoped to `exceptions.domains`.
5. **Activated Privacy Badger safety filters**: `risky_domain_patterns` and `complete_extra_excluded_patterns` in `config.yml` are enforced alongside `yellowlist`, `sitefixes`, and `critical_safe_domains`.
6. **Truly compact Optimized build**: Strips 366k+ unanchored webmail `$image` pixel rules bundled inside AdGuard #3 (`3_optimized.txt`), shrinking `advanced_tracking_protection_optimized.txt` from ~16 MB down to ~4 MB.
7. **Semantic deduplication**: Removes strictly redundant `||domain^$3p` / `$third-party` rules when a broader `||domain^` rule already exists for the same domain.
8. **Resilient fetching, circuit-breaker validation & race-free daily CI**:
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

# Build only mb_scams
PYTHONPATH=src python3 scripts/build.py --targets mb_scams --strict
```

## License

MIT
