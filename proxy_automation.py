#!/usr/bin/env python3
"""
Proxy Automation Script — Primary target: MegaBasterd; Secondary: JDownloader2.

Based on the architecture of rriordan/Automated-JDownloader2-and-Megabasterd-Proxy-Lists,
with improvements: verified live sources, strict validation, scheme-prefixed output
for MegaBasterd v8.40+, and GitHub Actions-ready.

Usage:
    python proxy_automation.py --proxy-type all
    python proxy_automation.py --proxy-type socks5 --test-mode
"""

import argparse
import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Set, Tuple

import aiohttp
import requests

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Sources — all verified to be actively maintained
# ---------------------------------------------------------------------------
# databay-labs: updated every 5 minutes, strict SSL, no MITM
# proxy-free:   updated every 30 minutes, tested for speed/uptime/anonymity
# xyzs996:      rechecked every 30 minutes, rebuilt from scratch each run
# TheSpeedX:    updated daily
# monosans:     re-checked every hour
SOURCES = {
    "http": [
        "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/http.txt",
        "https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/http.txt",
        "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/http/data.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    ],
    "socks4": [
        "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks4.txt",
        "https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/socks4.txt",
        "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/socks4/data.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
    ],
    "socks5": [
        "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks5.txt",
        "https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/socks5.txt",
        "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/socks5/data.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    ],
}

TEST_SOURCES = {
    "http": ["https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/http.txt"],
    "socks4": ["https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks4.txt"],
    "socks5": ["https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks5.txt"],
}

# Validation endpoint — we verify that the proxy's exit IP matches its own IP
VALIDATION_URL = "https://httpbin.org/ip"
VALIDATION_TIMEOUT = 10  # seconds per proxy
MAX_CONCURRENT_VALIDATIONS = 200


# ---------------------------------------------------------------------------
# Data models (JDownloader2 .jdproxies structure)
# ---------------------------------------------------------------------------
@dataclass
class ProxyPreferences:
    address: str
    port: int
    type: str  # "HTTP", "SOCKS4", "SOCKS5"
    username: Optional[str] = None
    password: Optional[str] = None
    preferNativeImplementation: bool = False
    resolveHostName: bool = False
    connectMethodPreferred: bool = False
    response_time: float = 0.0


@dataclass
class ProxyRecord:
    proxy: ProxyPreferences
    rangeRequestsSupported: bool = True
    filter: Optional[str] = None
    pac: bool = False
    reconnectSupported: bool = False
    enabled: bool = True
    response_time: float = 0.0


# ---------------------------------------------------------------------------
# Core scraper
# ---------------------------------------------------------------------------
class ProxyScraper:
    def __init__(self, proxy_types: List[str], test_mode: bool = False):
        self.proxy_types = proxy_types
        self.sources = TEST_SOURCES if test_mode else SOURCES
        self.proxies: Set[Tuple[str, int, str]] = set()
        self.valid_proxies: List[ProxyRecord] = []
        self.source_health: dict = {}

    # ---- Step 1: Collect ----------------------------------------------------
    def collect(self) -> None:
        logger.info("Step 1: Collecting proxy candidates from live sources...")
        for p_type in self.proxy_types:
            for url in self.sources.get(p_type, []):
                name = url.split('/')[4] if 'github.com' in url else url
                before = len(self.proxies)
                try:
                    resp = requests.get(url, timeout=20)
                    resp.raise_for_status()
                    added = 0
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        # Strip optional scheme prefix (e.g. socks5://)
                        cleaned = re.sub(r'^[a-z0-9]+://', '', line, flags=re.I)
                        match = re.match(
                            r'^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$', cleaned
                        )
                        if match:
                            ip, port_str = match.groups()
                            port = int(port_str)
                            if 1 <= port <= 65535:
                                if (ip, port, p_type) not in self.proxies:
                                    self.proxies.add((ip, port, p_type))
                                    added += 1
                    self.source_health[name] = {
                        "status": "ok",
                        "added": added,
                        "total_after": len(self.proxies),
                    }
                    logger.info(f"  ✓ {name}: +{added} new candidates")
                except Exception as e:
                    self.source_health[name] = {"status": f"failed: {e}", "added": 0}
                    logger.warning(f"  ✗ {name}: {e}")

        logger.info(f"  Collected {len(self.proxies)} unique candidates total.")

    # ---- Step 2: Validate ---------------------------------------------------
    async def _validate_one(
        self, session: aiohttp.ClientSession, proxy_tuple: Tuple[str, int, str]
    ) -> Optional[ProxyRecord]:
        """Validate a proxy and confirm it actually relays traffic."""
        ip, port, p_type = proxy_tuple
        start = time.time()
        try:
            proxy_url = f"{p_type.lower()}://{ip}:{port}"
            async with session.get(
                VALIDATION_URL,
                proxy=proxy_url,
                timeout=aiohttp.ClientTimeout(total=VALIDATION_TIMEOUT),
            ) as response:
                if response.status != 200:
                    return None
                data = await response.json()
                # Strict check: the proxy must expose its own IP, not ours
                origin = data.get("origin", "").split(",")[0].strip()
                if origin != ip:
                    # Proxy is transparent or misbehaving — reject
                    return None

                elapsed = time.time() - start
                prefs = ProxyPreferences(
                    address=ip, port=port, type=p_type.upper(), response_time=elapsed
                )
                return ProxyRecord(proxy=prefs, response_time=elapsed)
        except Exception:
            return None

    async def validate_all(self) -> None:
        logger.info("Step 2: Validating proxies (strict exit-IP check)...")
        connector = aiohttp.TCPConnector(
            limit=MAX_CONCURRENT_VALIDATIONS, force_close=True
        )
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [self._validate_one(session, p) for p in self.proxies]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            self.valid_proxies = [r for r in results if isinstance(r, ProxyRecord)]
        logger.info(f"  {len(self.valid_proxies)} proxies passed strict validation.")

    # ---- Step 3: Export -----------------------------------------------------
    def export(self, output_dir: Path = Path("Output")) -> None:
        logger.info("Step 3: Exporting proxy lists...")
        output_dir.mkdir(exist_ok=True)

        by_type: dict = {"HTTP": [], "SOCKS4": [], "SOCKS5": []}
        for record in self.valid_proxies:
            by_type[record.proxy.type].append(record)

        # ---- MegaBasterd (primary target) ----
        # v8.40+ accepts scheme-prefixed entries. This is also backwards-safe:
        # older versions ignore the prefix if present, but v8.40+ parses it cleanly.
        scheme_map = {"HTTP": "http", "SOCKS4": "socks4", "SOCKS5": "socks5"}

        for p_type, records in by_type.items():
            if not records:
                continue
            scheme = scheme_map[p_type]
            filename = f"megabasterd_{p_type.lower()}.txt"
            with open(output_dir / filename, "w") as f:
                for r in records:
                    f.write(f"{scheme}://{r.proxy.address}:{r.proxy.port}\n")
            logger.info(f"  [MegaBasterd] {filename} ({len(records)} proxies)")

        # Combined MegaBasterd file — primary deliverable
        with open(output_dir / "megabasterd_all.txt", "w") as f:
            for r in self.valid_proxies:
                scheme = scheme_map[r.proxy.type]
                f.write(f"{scheme}://{r.proxy.address}:{r.proxy.port}\n")
        logger.info(
            f"  [MegaBasterd] megabasterd_all.txt ({len(self.valid_proxies)} proxies)"
        )

        # ---- JDownloader2 (secondary) ----
        for p_type, records in by_type.items():
            if not records:
                continue
            jd_data = [asdict(r) for r in records]
            filename = f"jdownloader_{p_type.lower()}.jdproxies"
            with open(output_dir / filename, "w") as f:
                json.dump(jd_data, f, indent=2)
            logger.info(f"  [JDownloader2] {filename} ({len(records)} proxies)")

        with open(output_dir / "jdownloader_all.jdproxies", "w") as f:
            json.dump([asdict(r) for r in self.valid_proxies], f, indent=2)
        logger.info(
            f"  [JDownloader2] jdownloader_all.jdproxies ({len(self.valid_proxies)} proxies)"
        )

        # ---- Report ----
        summary = {
            "timestamp": datetime.utcnow().isoformat(),
            "total_collected": len(self.proxies),
            "total_validated": len(self.valid_proxies),
            "by_protocol": {k: len(v) for k, v in by_type.items()},
            "source_health": self.source_health,
        }
        with open(output_dir / "scraping_report.json", "w") as f:
            json.dump(summary, f, indent=2)
        logger.info("  Wrote scraping_report.json")


async def main():
    parser = argparse.ArgumentParser(
        description="Scrape and validate proxies — primary target: MegaBasterd."
    )
    parser.add_argument(
        "--proxy-type",
        choices=["all", "http", "socks4", "socks5"],
        default="all",
        help="Which proxy protocol(s) to scrape.",
    )
    parser.add_argument(
        "--test-mode",
        action="store_true",
        help="Use a reduced set of sources for a quick test run.",
    )
    args = parser.parse_args()

    proxy_types = (
        ["http", "socks4", "socks5"]
        if args.proxy_type == "all"
        else [args.proxy_type]
    )

    scraper = ProxyScraper(proxy_types, test_mode=args.test_mode)
    scraper.collect()
    await scraper.validate_all()
    scraper.export()


if __name__ == "__main__":
    asyncio.run(main())
