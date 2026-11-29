#!/usr/bin/env python3
"""
Proxy Automation — Primary target: MegaBasterd; Secondary: JDownloader2.

Key fixes over the previous version:
  - Uses httpx[socks] instead of aiohttp. aiohttp cannot speak SOCKS4/SOCKS5,
    so previous SOCKS validation silently discarded 100% of SOCKS candidates.
  - Proxy-tolerant endpoints (checkip.amazonaws.com, ifconfig.me) instead of
    Cloudflare-fronted ones (ipify/icanhazip/httpbin) that block proxies.
  - Tiered validation: Tier 1 = HTTP liveness; Tier 2 = HTTPS CONNECT.
    Tier 2 proves the proxy can carry the TLS traffic MegaBasterd actually
    generates against MEGA.
  - Rejection reasons recorded in Output/scraping_report.json.
  - Concurrency lowered to 50, timeouts to 15s total / 10s connect.
  - "--mode http"  : Tier 1 only. Fast, high yield, suitable when MegaBasterd
                     will perform its own native test on import.
  - "--no-validate": skip validation entirely. Export raw candidates so
                     MegaBasterd's built-in tester does the pruning.
  - MegaBasterd output is primary (scheme-prefixed for v8.40+).
    A tier2-only file (megabasterd_tier2_connect.txt) is written as the
    safest subset for sustained MEGA use.

Install:
    pip install "httpx[socks]" requests

Usage:
    python proxy_automation.py                        # default: full validate, https mode
    python proxy_automation.py --mode http            # Tier 1 only
    python proxy_automation.py --no-validate          # raw export
    python proxy_automation.py --proxy-type socks5 --test-mode
"""

import argparse
import asyncio
import json
import logging
import random
import re
import time
from collections import Counter
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import httpx
import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Sources — verified live (nov 2026)
# ---------------------------------------------------------------------------
SOURCES: Dict[str, List[str]] = {
    "http": [
        "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/http.txt",
        "https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/http.txt",
        "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/http/data.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    ],
    "https": [
        "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/https.txt",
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

TEST_SOURCES: Dict[str, List[str]] = {
    p: [SOURCES[p][0]] for p in SOURCES  # just the first URL per type
}

# ---------------------------------------------------------------------------
# Validation config
# ---------------------------------------------------------------------------
# Proxy-tolerant HTTP endpoints. Avoid Cloudflare-fronted services for
# proxy testing — they block datacenter and known-proxy IPs.
HTTP_TARGETS = [
    "http://checkip.amazonaws.com",
    "http://ifconfig.me/ip",
    "http://httpbin.org/ip",  # last resort only
]
HTTPS_TARGET = "https://checkip.amazonaws.com"

# Maps our stored type → scheme used to dial the proxy itself.
# "HTTPS" proxies are HTTP proxies that support CONNECT for TLS, so scheme is "http".
SCHEME = {"HTTP": "http", "HTTPS": "http", "SOCKS4": "socks4", "SOCKS5": "socks5"}

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DEFAULT_CONCURRENCY = 50
VALIDATION_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


# ---------------------------------------------------------------------------
# Data models (JDownloader2 .jdproxies structure)
# ---------------------------------------------------------------------------
@dataclass
class ProxyPreferences:
    address: str
    port: int
    type: str  # "HTTP", "HTTPS", "SOCKS4", "SOCKS5"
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
# Validation helpers
# ---------------------------------------------------------------------------
def _parse_ip(resp: httpx.Response) -> Optional[str]:
    """Extract an IPv4 from any of the supported endpoint response formats."""
    txt = (resp.text or "").strip()
    if not txt:
        return None
    if txt.startswith("{"):
        try:
            txt = resp.json().get("origin", "").split(",")[0].strip()
        except Exception:
            return None
    else:
        txt = txt.splitlines()[0].strip()
    return txt if IPV4_RE.match(txt) else None


async def _check_proxy(
    ip: str, port: int, ptype: str, mode: str, stats: Counter
) -> dict:
    """
    Returns {"ok": True, "tier": 1|2, "exit_ip": str}
         or {"ok": False, "reason": str}
    """
    ptype_upper = ptype.upper()
    scheme = SCHEME.get(ptype_upper, "http")
    proxy_url = f"{scheme}://{ip}:{port}"

    try:
        async with httpx.AsyncClient(
            proxy=proxy_url,
            verify=False,          # only CONNECT success matters; do not verify TLS cert
            follow_redirects=False,
            timeout=VALIDATION_TIMEOUT,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
        ) as client:
            # ---- Tier 1: HTTP liveness ----
            targets = HTTP_TARGETS[:]
            random.shuffle(targets)
            exit_ip = None

            for target in targets:
                try:
                    r = await client.get(target)
                except httpx.ProxyError:
                    stats["proxy_error"] += 1
                    return {"ok": False, "reason": "proxy_error"}
                except httpx.ConnectTimeout:
                    stats["connect_timeout"] += 1
                    return {"ok": False, "reason": "connect_timeout"}
                except httpx.ConnectError:
                    stats["connect_error"] += 1
                    return {"ok": False, "reason": "connect_error"}
                except (httpx.ReadTimeout, httpx.ReadError):
                    stats["read_timeout"] += 1
                    continue  # try next endpoint
                except Exception as e:
                    stats[f"exc_{type(e).__name__}"] += 1
                    continue

                if r.status_code != 200:
                    stats[f"http_{r.status_code}"] += 1
                    continue

                exit_ip = _parse_ip(r)
                if exit_ip:
                    break

            if not exit_ip:
                stats["tier1_fail"] += 1
                return {"ok": False, "reason": "tier1_fail"}

            stats["tier1_ok"] += 1
            if mode == "http":
                return {"ok": True, "tier": 1, "exit_ip": exit_ip}

            # ---- Tier 2: HTTPS CONNECT ----
            try:
                r = await client.get(HTTPS_TARGET)
                if r.status_code == 200 and _parse_ip(r):
                    stats["tier2_ok"] += 1
                    return {"ok": True, "tier": 2, "exit_ip": exit_ip}
                stats["tier2_fail"] += 1
                return {"ok": False, "reason": "tier2_fail"}
            except httpx.ProxyError:
                stats["connect_unsupported"] += 1
                return {"ok": False, "reason": "connect_unsupported"}
            except Exception as e:
                stats[f"tier2_{type(e).__name__}"] += 1
                return {"ok": False, "reason": "tier2_error"}
    except Exception as e:
        stats[f"client_{type(e).__name__}"] += 1
        return {"ok": False, "reason": "client_error"}


# ---------------------------------------------------------------------------
# Scraper
# ---------------------------------------------------------------------------
class ProxyScraper:
    def __init__(self, proxy_types: List[str], test_mode: bool = False):
        self.proxy_types = proxy_types
        self.sources = TEST_SOURCES if test_mode else SOURCES
        self.proxies: Set[Tuple[str, int, str]] = set()
        self.valid_proxies: List[ProxyRecord] = []
        self.tier_map: Dict[Tuple[str, int, str], int] = {}
        self.source_health: Dict[str, dict] = {}
        self.validation_stats: Dict[str, int] = {}

    # ---- Step 1: Collect ----------------------------------------------------
    def collect(self) -> None:
        logger.info("Step 1: Collecting candidates from live sources...")
        for p_type in self.proxy_types:
            for url in self.sources.get(p_type, []):
                name = url.split("/")[4] if "github.com" in url else url
                try:
                    resp = requests.get(url, timeout=20)
                    resp.raise_for_status()
                    added = 0
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        cleaned = re.sub(
                            r"^[a-z0-9]+://", "", line, flags=re.I
                        )
                        m = re.match(
                            r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", cleaned
                        )
                        if not m:
                            continue
                        ip, port_str = m.groups()
                        port = int(port_str)
                        if not (1 <= port <= 65535):
                            continue
                        if (ip, port, p_type) not in self.proxies:
                            self.proxies.add((ip, port, p_type))
                            added += 1
                    self.source_health[name] = {
                        "status": "ok",
                        "added": added,
                        "total_after": len(self.proxies),
                    }
                    logger.info(f"  ✓ {name}: +{added}")
                except Exception as e:
                    self.source_health[name] = {
                        "status": f"failed: {e}",
                        "added": 0,
                    }
                    logger.warning(f"  ✗ {name}: {e}")
        logger.info(f"  Collected {len(self.proxies)} unique candidates total.")

    # ---- Step 2a: Skip validation (MegaBasterd-native mode) -----------------
    def skip_validation(self) -> None:
        logger.info("Step 2: Validation SKIPPED (--no-validate).")
        logger.info(
            "  Exporting raw candidates. "
            "Let MegaBasterd's built-in tester prune them on import."
        )
        for ip, port, ptype in self.proxies:
            prefs = ProxyPreferences(address=ip, port=port, type=ptype.upper())
            self.valid_proxies.append(ProxyRecord(proxy=prefs))
            self.tier_map[(ip, port, ptype.upper())] = 0
        self.validation_stats = {"mode": "none", "passed": len(self.valid_proxies)}

    # ---- Step 2b: Tiered validation ----------------------------------------
    async def validate_all(self, mode: str = "https", concurrency: int = DEFAULT_CONCURRENCY) -> None:
        logger.info(
            f"Step 2: Validating ({mode.upper()} mode, {concurrency} concurrent)..."
        )
        sem = asyncio.Semaphore(concurrency)
        stats = Counter()
        results: List[Tuple[Tuple[str, int, str], dict]] = []

        async def worker(pt: Tuple[str, int, str]):
            async with sem:
                res = await _check_proxy(pt[0], pt[1], pt[2], mode, stats)
                return pt, res

        outcomes = await asyncio.gather(*(worker(p) for p in self.proxies))

        for (ip, port, ptype), res in outcomes:
            if res.get("ok"):
                prefs = ProxyPreferences(
                    address=ip, port=port, type=ptype.upper()
                )
                self.valid_proxies.append(ProxyRecord(proxy=prefs))
                self.tier_map[(ip, port, ptype.upper())] = res["tier"]
            else:
                stats[f"reason::{res.get('reason', 'unknown')}"] += 1

        tier1 = stats.get("tier1_ok", 0)
        tier2 = stats.get("tier2_ok", 0)
        logger.info(
            f"  {len(self.valid_proxies)} proxies passed "
            f"(Tier 2 CONNECT-capable: {tier2}, Tier 1 only: {tier1 - tier2})"
        )
        logger.info(f"  Rejection reasons: {dict(stats)}")
        self.validation_stats = {
            "mode": mode,
            "passed": len(self.valid_proxies),
            "tier1_ok": tier1,
            "tier2_ok": tier2,
            **{k: v for k, v in stats.items()},
        }

    # ---- Step 3: Export -----------------------------------------------------
    def export(self, output_dir: Path = Path("Output")) -> None:
        logger.info("Step 3: Exporting proxy lists...")
        output_dir.mkdir(exist_ok=True)

        by_type: Dict[str, List[ProxyRecord]] = {
            "HTTP": [], "HTTPS": [], "SOCKS4": [], "SOCKS5": []
        }
        for r in self.valid_proxies:
            by_type.setdefault(r.proxy.type, []).append(r)

        mb_scheme = {
            "HTTP": "http",
            "HTTPS": "http",
            "SOCKS4": "socks4",
            "SOCKS5": "socks5",
        }

        # ---- MegaBasterd (PRIMARY) ----
        for p_type, records in by_type.items():
            if not records:
                continue
            scheme = mb_scheme.get(p_type, "http")
            path = output_dir / f"megabasterd_{p_type.lower()}.txt"
            with open(path, "w") as f:
                for r in records:
                    f.write(f"{scheme}://{r.proxy.address}:{r.proxy.port}\n")
            logger.info(f"  [MegaBasterd] {path.name} ({len(records)})")

        with open(output_dir / "megabasterd_all.txt", "w") as f:
            for r in self.valid_proxies:
                scheme = mb_scheme.get(r.proxy.type, "http")
                f.write(f"{scheme}://{r.proxy.address}:{r.proxy.port}\n")
        logger.info(
            f"  [MegaBasterd] megabasterd_all.txt ({len(self.valid_proxies)})"
        )

        # Tier 2-only subset — safest for sustained MEGA use.
        tier2_records = [
            r
            for r in self.valid_proxies
            if self.tier_map.get(
                (r.proxy.address, r.proxy.port, r.proxy.type), 0
            ) == 2
        ]
        if tier2_records:
            with open(output_dir / "megabasterd_tier2_connect.txt", "w") as f:
                for r in tier2_records:
                    scheme = mb_scheme.get(r.proxy.type, "http")
                    f.write(f"{scheme}://{r.proxy.address}:{r.proxy.port}\n")
            logger.info(
                f"  [MegaBasterd] megabasterd_tier2_connect.txt "
                f"({len(tier2_records)})"
            )

        # ---- JDownloader2 (SECONDARY) ----
        for p_type, records in by_type.items():
            if not records:
                continue
            jd_data = [asdict(r) for r in records]
            path = output_dir / f"jdownloader_{p_type.lower()}.jdproxies"
            with open(path, "w") as f:
                json.dump(jd_data, f, indent=2)
            logger.info(f"  [JDownloader2] {path.name} ({len(records)})")

        with open(output_dir / "jdownloader_all.jdproxies", "w") as f:
            json.dump([asdict(r) for r in self.valid_proxies], f, indent=2)
        logger.info(
            f"  [JDownloader2] jdownloader_all.jdproxies "
            f"({len(self.valid_proxies)})"
        )

        # ---- Report ----
        summary = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_collected": len(self.proxies),
            "total_validated": len(self.valid_proxies),
            "by_protocol": {k: len(v) for k, v in by_type.items()},
            "validation_stats": self.validation_stats,
            "source_health": self.source_health,
        }
        with open(output_dir / "scraping_report.json", "w") as f:
            json.dump(summary, f, indent=2)
        logger.info("  Wrote scraping_report.json")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
async def main():
    parser = argparse.ArgumentParser(
        description="Proxy scraper — primary target MegaBasterd."
    )
    parser.add_argument(
        "--proxy-type",
        choices=["all", "http", "https", "socks4", "socks5"],
        default="all",
    )
    parser.add_argument(
        "--mode",
        choices=["http", "https"],
        default="https",
        help=(
            "Validation depth: 'http' = Tier 1 only (fast, high yield); "
            "'https' = Tier 1 + Tier 2 CONNECT (production-ready for Mega)."
        ),
    )
    parser.add_argument(
        "--no-validate",
        action="store_true",
        help="Skip validation entirely; export raw candidates.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Concurrent validations (default {DEFAULT_CONCURRENCY}).",
    )
    parser.add_argument(
        "--test-mode",
        action="store_true",
        help="One source per protocol for a quick test run.",
    )
    args = parser.parse_args()

    proxy_types = (
        ["http", "https", "socks4", "socks5"]
        if args.proxy_type == "all"
        else [args.proxy_type]
    )

    scraper = ProxyScraper(proxy_types, test_mode=args.test_mode)
    scraper.collect()

    if args.no_validate:
        scraper.skip_validation()
    else:
        await scraper.validate_all(
            mode=args.mode, concurrency=args.concurrency
        )

    scraper.export()


if __name__ == "__main__":
    asyncio.run(main())
