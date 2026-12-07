"""Resilient HTTP fetcher with retries, exponential backoff, and caching."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger("adfilters.fetcher")


class FetchError(RuntimeError):
    """Raised when an upstream source cannot be fetched after all retries."""


class HttpFetcher:
    """Thread-safe-style cached HTTP client using stdlib urllib."""

    def __init__(
        self,
        user_agent: str,
        timeout_seconds: int = 60,
        max_retries: int = 3,
        backoff_base_seconds: float = 2.0,
        cache_dir: Path | None = None,
    ) -> None:
        self.headers = {
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.5",
        }
        self.timeout = timeout_seconds
        self.max_retries = max(1, max_retries)
        self.backoff_base = backoff_base_seconds
        self.cache_dir = cache_dir
        if self.cache_dir is not None:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._mem_cache: dict[str, str] = {}
        self._json_cache: dict[str, Any] = {}

    def _cache_path(self, url: str) -> Path | None:
        if self.cache_dir is None:
            return None
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
        return self.cache_dir / f"{digest}.cache"

    def fetch_text(self, url: str) -> str:
        """Fetch raw UTF-8 text from URL with memory/disk caching and retries."""
        if url in self._mem_cache:
            return self._mem_cache[url]

        cpath = self._cache_path(url)
        if cpath is not None and cpath.exists():
            text = cpath.read_text(encoding="utf-8", errors="replace")
            if text:
                logger.info("Cache hit: %s (%d bytes)", url, len(text))
                self._mem_cache[url] = text
                return text

        last_err: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            try:
                logger.info("Fetching [%d/%d]: %s", attempt, self.max_retries, url)
                req = urllib.request.Request(url, headers=self.headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = getattr(resp, "status", 200)
                    if status >= 400:
                        raise FetchError(f"HTTP {status} for {url}")
                    raw = resp.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    raise FetchError(f"Empty response body from {url}")
                self._mem_cache[url] = raw
                if cpath is not None:
                    tmp = cpath.with_suffix(".tmp")
                    tmp.write_text(raw, encoding="utf-8")
                    tmp.replace(cpath)
                return raw
            except (urllib.error.URLError, TimeoutError, OSError, FetchError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    delay = self.backoff_base * (2 ** (attempt - 1))
                    logger.warning(
                        "Fetch failed (%s); retrying in %.1fs...", exc, delay
                    )
                    time.sleep(delay)

        raise FetchError(
            f"Failed to fetch {url} after {self.max_retries} attempts: {last_err}"
        )

    def fetch_json(self, url: str) -> Any:
        """Fetch and parse JSON once per URL."""
        if url in self._json_cache:
            return self._json_cache[url]
        raw = self.fetch_text(url)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FetchError(f"Invalid JSON from {url}: {exc}") from exc
        self._json_cache[url] = parsed
        return parsed
