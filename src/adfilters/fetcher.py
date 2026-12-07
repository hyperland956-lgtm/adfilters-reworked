"""Resilient HTTP fetcher with retries, exponential backoff, Retry-After, and race-free caching."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger("adfilters.fetcher")


class FetchError(RuntimeError):
    """Raised when an upstream source cannot be fetched after all retries."""


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes atomically using a unique temp file in the target directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


class HttpFetcher:
    """Cached HTTP client with retries, backoff, and 429 Retry-After support."""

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

    def _retry_delay(self, exc: Exception, attempt: int) -> float:
        default_delay = self.backoff_base * (2 ** (attempt - 1))
        if isinstance(exc, urllib.error.HTTPError) and exc.code == 429 and exc.headers:
            ra = exc.headers.get("Retry-After")
            if ra and ra.isdigit():
                return min(60.0, max(default_delay, float(ra)))
        return default_delay

    def _download_raw(self, url: str) -> bytes:
        last_err: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            try:
                logger.info("Fetching [%d/%d]: %s", attempt, self.max_retries, url)
                req = urllib.request.Request(url, headers=self.headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = getattr(resp, "status", 200)
                    if status >= 400:
                        raise FetchError(f"HTTP {status} for {url}")
                    raw = resp.read()
                if not raw:
                    raise FetchError(f"Empty response body from {url}")
                return raw
            except (urllib.error.URLError, TimeoutError, OSError, FetchError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    delay = self._retry_delay(exc, attempt)
                    logger.warning("Fetch failed (%s); retrying in %.1fs...", exc, delay)
                    time.sleep(delay)
        raise FetchError(f"Failed to fetch {url} after {self.max_retries} attempts: {last_err}")

    def fetch_bytes(self, url: str) -> bytes:
        """Fetch raw bytes from URL with disk caching and retries."""
        cpath = self._cache_path(url)
        if cpath is not None and cpath.exists():
            raw = cpath.read_bytes()
            if raw:
                logger.info("Cache hit (bytes): %s (%d bytes)", url, len(raw))
                return raw

        raw = self._download_raw(url)
        if cpath is not None:
            _atomic_write_bytes(cpath, raw)
        return raw

    def fetch_text(self, url: str) -> str:
        """Fetch raw UTF-8 text from URL with memory/disk caching and retries."""
        if url in self._mem_cache:
            return self._mem_cache[url]

        raw = self.fetch_bytes(url)
        text = raw.decode("utf-8", errors="replace")
        if not text.strip():
            raise FetchError(f"Blank text response from {url}")
        self._mem_cache[url] = text
        return text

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
