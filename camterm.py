#!/usr/bin/env python3
# language: Python 3.10+
# file: camterm.py
# target: Termux aarch64 / Linux · stdlib only, no pip
"""
camterm — insecam.org listing harvester for Termux.

Walks the public insecam.org country index, extracts every exposed camera
endpoint (ip:port + snapshot path + brand + city/country tag) and writes
txt / json / csv. Optional TCP liveness probe and snapshot grab sit behind
explicit flags.

Rewritten from AngelSecurityTeam/Cam-Hackers + YarBurArt/Cam-API-Enhanced
against the current (2026) card markup, with pagination, dedupe, retries,
backoff, multi-country crawls and parallel workers.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import gzip
import html
import http.cookiejar
import json
import os
import random
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from pathlib import Path

__version__ = "1.1.0"

BASE = "http://www.insecam.org"
COUNTRY_INDEX = BASE + "/en/jsoncountries/"
COUNTRY_PAGE = BASE + "/en/bycountry/{code}/"
CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "camterm"

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
]

QUIET = False
PLAIN = False
COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


# ---------------------------------------------------------------- presentation


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def status(msg: str) -> None:
    """Transient progress line on stderr."""
    if QUIET:
        return
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K" + msg)
        sys.stderr.flush()
    else:
        sys.stderr.write(msg + "\n")


def status_done() -> None:
    if QUIET or not sys.stderr.isatty():
        return
    sys.stderr.write("\r\033[K")
    sys.stderr.flush()


def say(msg: str) -> None:
    if QUIET:
        return
    status_done()
    print(msg, file=sys.stderr if PLAIN else sys.stdout)


BANNER = r"""
  ████  ████   ███  █████ █   █ █   █  ███
  █   █ █   █ █   █    █  █   █ █  █  █   █
  ████  ████  █████   █   █   █ ███   █████
  █   █ █  █  █   █  █    █   █ █  █  █   █
  ████  █   █ █   █ █████  ███  █   █ █   █
"""


def banner() -> None:
    if QUIET:
        return
    out = sys.stderr if PLAIN else sys.stdout
    print(_c("36", BANNER.rstrip()), file=out)
    print(_c("90", f"  insecam harvester · v{__version__} · termux\n"), file=out)


# ---------------------------------------------------------------------- models


def _fill_counter(path: str) -> str:
    """Resolve insecam's `COUNTER` cache-buster placeholder.

    The site ships paths like `/cgi-bin/snapshot.cgi?COUNTER` and
    `/out.jpg?q=30&r=COUNTER` and fills the token client-side. Keep whatever
    separator already precedes it: `?COUNTER` → `?_=<ms>`, `r=COUNTER` → `r=<ms>`.
    """
    stamp = str(int(time.time() * 1000))

    def repl(match: re.Match[str]) -> str:
        prefix = match.group(1) or ""
        if prefix.endswith("="):
            return prefix + stamp
        if prefix in ("?", "&"):
            return prefix + "_=" + stamp
        return stamp

    return re.sub(r"([?&=]?)COUNTER", repl, path)


@dataclasses.dataclass(slots=True)
class Camera:
    ip: str
    port: int
    path: str = "/"
    brand: str = ""
    city: str = ""
    country: str = ""
    cc: str = ""
    alive: bool | None = None
    thumb: str = ""

    @property
    def url(self) -> str:
        path = self.path or "/"
        if "COUNTER" in path:
            path = _fill_counter(path)
        return f"http://{self.ip}:{self.port}{path}"

    @property
    def hostport(self) -> str:
        return f"{self.ip}:{self.port}"

    def key(self) -> tuple[str, int]:
        return (self.ip, self.port)


# ------------------------------------------------------------------------ http


class HttpClient:
    """Cookie-aware, throttled, retrying HTTP client. Global rate limit."""

    def __init__(
        self,
        *,
        delay: float = 1.2,
        timeout: float = 25.0,
        retries: int = 3,
        proxy: str | None = None,
        insecure: bool = False,
    ) -> None:
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        ]
        if proxy:
            handlers.append(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            )
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self.timeout = timeout
        self.retries = retries
        self.delay = max(0.0, delay)
        self._lock = threading.Lock()
        self._next = 0.0
        self.requests = 0
        self.bytes = 0

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
            self._next = time.monotonic() + self.delay

    def _headers(self) -> dict[str, str]:
        return {
            "User-Agent": random.choice(UA_POOL),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,pt-BR;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Referer": BASE + "/",
            "Connection": "keep-alive",
        }

    def get(self, url: str, *, binary: bool = False, retries: int | None = None) -> str | bytes:
        attempts = retries if retries is not None else self.retries
        last: Exception | None = None
        for attempt in range(attempts):
            try:
                self._throttle()
                req = urllib.request.Request(url, headers=self._headers())
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    self.requests += 1
                    self.bytes += len(raw)
                    enc = (resp.headers.get("Content-Encoding") or "").lower()
                    if enc == "gzip":
                        raw = gzip.decompress(raw)
                    elif enc == "deflate":
                        raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                    if binary:
                        return raw
                    charset = resp.headers.get_content_charset() or "utf-8"
                    try:
                        return raw.decode(charset, errors="replace")
                    except LookupError:
                        return raw.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                last = exc
                if exc.code in (429, 500, 502, 503, 504, 522, 524):
                    time.sleep(min(30.0, 2.0 * (2**attempt) + random.random()))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, OSError, gzip.BadGzipFile) as exc:
                last = exc
                time.sleep(min(30.0, 1.5 * (2**attempt) + random.random()))
        raise RuntimeError(f"GET failed after {attempts} attempts: {url} ({last})")


# --------------------------------------------------------------- country index


def load_countries(client: HttpClient, *, refresh: bool = False, ttl: int = 43_200) -> dict:
    """{CODE: {"code","name","count"}} with a 12h disk cache."""
    cache = CACHE_DIR / "countries.json"
    if not refresh and cache.exists() and (time.time() - cache.stat().st_mtime) < ttl:
        try:
            return json.loads(cache.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass

    payload = client.get(COUNTRY_INDEX, retries=4)
    data = json.loads(payload)
    out: dict[str, dict] = {}
    for code, row in (data.get("countries") or {}).items():
        if not re.fullmatch(r"[A-Za-z]{2}", str(code)):
            continue
        try:
            count = int(row.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        out[code.upper()] = {
            "code": code.upper(),
            "name": (row.get("country") or code).strip(),
            "count": count,
        }
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return out


def print_countries(countries: dict, stream=None) -> None:
    out = stream or sys.stdout
    rows = sorted(countries.values(), key=lambda r: r["name"].lower())
    width = shutil.get_terminal_size((80, 24)).columns
    cell = 30
    cols = max(1, min(3, (width - 2) // cell))
    header = f"{'country':<20}{'code':>5}{'devices':>8}"
    print(_c("1", "\n  " + header), file=out)
    print(_c("90", "  " + "─" * min(width - 4, cell * cols)), file=out)
    line = ""
    for i, row in enumerate(rows, 1):
        name = row["name"]
        if len(name) > 19:
            name = name[:18] + "…"
        line += f"{name:<20}{row['code']:>5}{row['count']:>6}  "
        if i % cols == 0:
            print("  " + line.rstrip(), file=out)
            line = ""
    if line:
        print("  " + line.rstrip(), file=out)
    total = sum(r["count"] for r in rows)
    print(_c("90", f"\n  {len(rows)} countries · {total} indexed devices\n"), file=out)


# --------------------------------------------------------------------- parsing


STREAM_RE = re.compile(
    r"https?://((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})((?:/[^\s\"'<>]*)?)", re.I
)
PAGENAV_RE = re.compile(r'pagenavigator\(\s*"[^"]*page="?\s*,\s*(\d+)')
PAGE_LINK_RE = re.compile(r"[?&]page=(\d+)")
CARD_CLASS = "thumbnail-item"
VOID = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}
PRIVATE_NETS = (
    (0, 0), (10, 0), (127, 0), (169, 254),
    (172, 16), (192, 168), (100, 64),
)


def _valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if any(o < 0 or o > 255 for o in octets):
        return False
    a, b = octets[0], octets[1]
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


def _clean(text: str) -> str:
    return " ".join(text.replace("\xa0", " ").split()).strip(" ,")


class _CardParser(HTMLParser):
    """Extracts one record per div.thumbnail-item in the listing page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.cards: list[dict] = []
        self._level = 0
        self._card: dict | None = None
        self._card_level = -1
        self._in_caption = False
        self._caption_buf: list[str] = []

    # -- helpers

    def _open_card(self) -> None:
        self._card = {"stream": "", "img_title": "", "caption": ""}
        self._card_level = self._level
        self._in_caption = False
        self._caption_buf = []

    def _flush_card(self) -> None:
        card, self._card = self._card, None
        self._card_level = -1
        self._in_caption = False
        if not card:
            return
        stream = card["stream"].strip()
        match = STREAM_RE.match(stream)
        if not match:
            return
        card["stream"] = html.unescape(match.group(0))
        card["caption"] = _clean(card["caption"])
        card["img_title"] = _clean(card["img_title"])
        self.cards.append(card)

    # -- html.parser hooks

    def handle_starttag(self, tag: str, attrs) -> None:
        attr = {k: (v or "") for k, v in attrs}
        if tag not in VOID:
            self._level += 1

        if self._card is None and tag == "div":
            if CARD_CLASS in attr.get("class", "").split():
                self._open_card()
                return

        if self._card is None:
            return

        if tag == "img":
            src = attr.get("src", "")
            if src and not self._card["stream"] and STREAM_RE.match(src.strip()):
                self._card["stream"] = src
            title = attr.get("title", "")
            if title and " in " in title:
                self._card["img_title"] = title

        if tag == "p":
            self._in_caption = True
            self._caption_buf = []

    def handle_endtag(self, tag: str) -> None:
        if self._in_caption and tag == "p":
            self._in_caption = False
            if self._card is not None and not self._card["caption"]:
                self._card["caption"] = "".join(self._caption_buf)
            self._caption_buf = []

        if self._card is not None and tag == "div" and self._level == self._card_level:
            self._flush_card()

        if tag not in VOID:
            self._level -= 1

    def handle_data(self, data: str) -> None:
        if self._in_caption:
            self._caption_buf.append(data)


def _split_location(text: str, names: dict[str, str]) -> tuple[str, str, str]:
    """Return (city, country_name, country_code) from a listing location string.

    Handles both "City, Country" and "Country, City" orderings, plus country
    names that contain a comma ("Korea, Republic Of").
    """
    text = _clean(text)
    if not text:
        return "", "", ""
    key = text.lower()
    if key in names:
        return "", names[key][0], names[key][1]

    if "," in text:
        candidates: list[tuple[str, str]] = []
        head, _, tail = text.partition(",")
        candidates.append((head.strip(), tail.strip()))
        left, _, right = text.rpartition(",")
        candidates.append((left.strip(), right.strip()))
        for city, country in candidates:
            ck = country.lower()
            if ck in names and city.lower() not in names:
                code, name = names[ck]
                return city, name, code
        for city, country in candidates:
            lk = city.lower()
            if lk in names:
                code, name = names[lk]
                return country, name, code
        head, _, tail = text.partition(",")
        return head.strip(), _clean(tail), ""

    return text, "", ""


def parse_listing(
    html_text: str, names: dict[str, tuple[str, str]] | None = None
) -> list[Camera]:
    """Parse a country listing page into Camera records, deduped by ip:port."""
    names = names or {}
    parser = _CardParser()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass

    cards = parser.cards
    if not cards:
        cards = _fallback_cards(html_text)

    out: list[Camera] = []
    seen: set[tuple[str, int]] = set()
    for card in cards:
        match = STREAM_RE.match(card["stream"])
        if not match:
            continue
        ip, port = match.group(1), int(match.group(2))
        path = match.group(3) or "/"
        if not _valid_ip(ip) or not (0 < port < 65536):
            continue
        key = (ip, port)
        if key in seen:
            continue
        seen.add(key)

        location = card.get("caption") or ""
        if " in " in location:
            location = location.split(" in ", 1)[1]
        city, country, code = _split_location(location, names)

        brand = ""
        img_title = card.get("img_title") or ""
        if " in " in img_title:
            head = img_title.split(" in ", 1)[0].strip()
            head = re.sub(r"^(live\s+camera|camera|ip\s+camera)\s*", "", head, flags=re.I)
            brand = _clean(head)

        out.append(
            Camera(ip=ip, port=port, path=path, brand=brand, city=city,
                   country=country, cc=code)
        )
    return out


def _fallback_cards(html_text: str) -> list[dict]:
    """Regex sweep for markup drift: stream URL + nearest '... in City, Country'."""
    titles = [
        (m.start(), m.group(1))
        for m in re.finditer(r'title="([^"]{0,160})"', html_text)
    ]
    cards: list[dict] = []
    for match in STREAM_RE.finditer(html_text):
        pos = match.start()
        best = None
        for tpos, text in titles:
            dist = abs(tpos - pos)
            if dist > 2000:
                continue
            if " in " not in text:
                continue
            if best is None or dist < best[0]:
                best = (dist, text)
        cards.append({
            "stream": match.group(0),
            "caption": best[1] if best else "",
            "img_title": best[1] if best else "",
        })
    return cards


def last_page(html_text: str) -> int:
    match = PAGENAV_RE.search(html_text)
    if match:
        return int(match.group(1))
    pages = [int(p) for p in PAGE_LINK_RE.findall(html_text)]
    return max(pages) if pages else 0


def resolve_pages(spec: str | None, last: int) -> list[int]:
    spec = (spec or "all").strip().lower()
    if spec in ("all", "*", ""):
        return list(range(last + 1))
    wanted: list[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            lo = int(lo_s) if lo_s.strip() else 0
            hi = int(hi_s) if hi_s.strip() else last
            wanted.extend(range(max(0, lo), min(last, hi) + 1))
        else:
            page = int(chunk)
            if 0 <= page <= last:
                wanted.append(page)
    return sorted(set(wanted))


# ------------------------------------------------------------------ collection


def collect_country(
    client: HttpClient,
    code: str,
    names: dict[str, tuple[str, str]],
    pages_spec: str | None,
    *,
    total_seen: list[int],
    lock: threading.Lock,
) -> list[Camera]:
    collected: list[Camera] = []
    try:
        first = client.get(COUNTRY_PAGE.format(code=code))
    except Exception as exc:  # noqa: BLE001 - per-country isolation
        status(f"{_c('31', code)} unreachable: {exc}")
        return collected

    last_site = last_page(first)          # site pages are 1-based; base URL == page 1
    last = max(0, last_site - 1)          # our zero-based index range
    pages = resolve_pages(pages_spec, last)
    status(f"{_c('36', code)} pages 1..{last_site} · fetching {len(pages)}")

    for index, page in enumerate(pages):
        if page == 0:
            payload = first
        else:
            try:
                payload = client.get(f"{COUNTRY_PAGE.format(code=code)}?page={page + 1}")
            except Exception as exc:  # noqa: BLE001
                status(f"{code} p{page + 1} failed: {exc}")
                continue
        found = parse_listing(payload, names)
        collected.extend(found)
        with lock:
            total_seen[0] += len(found)
            running = total_seen[0]
        status(
            f"{_c('36', code)} [{index + 1}/{len(pages)}] p{page + 1} "
            f"+{len(found)} → {running} total"
        )

    deduped: dict[tuple[str, int], Camera] = {}
    for cam in collected:
        deduped.setdefault(cam.key(), cam)
    return list(deduped.values())


def check_alive(cam: Camera, timeout: float) -> Camera:
    try:
        with socket.create_connection((cam.ip, cam.port), timeout=timeout):
            cam.alive = True
    except OSError:
        cam.alive = False
    return cam


def _extract_jpeg(blob: bytes) -> bytes:
    """Pull the first complete JPEG out of a raw frame or MJPEG multipart."""
    start = blob.find(b"\xff\xd8\xff")
    if start < 0:
        return b""
    end = blob.find(b"\xff\xd9", start)
    if end < 0:
        return b""
    return blob[start : end + 2]


def grab_thumb(client: HttpClient, cam: Camera, outdir: Path) -> Camera:
    try:
        blob = client.get(cam.url, binary=True, retries=1)
    except Exception:  # noqa: BLE001
        return cam
    if not isinstance(blob, bytes):
        return cam
    jpeg = _extract_jpeg(blob)
    if len(jpeg) < 1024:
        return cam
    folder = outdir / "thumbs" / (cam.cc or "xx")
    folder.mkdir(parents=True, exist_ok=True)
    safe_city = re.sub(r"[^\w\-]+", "_", cam.city)[:24].strip("_")
    name = f"{cam.ip}_{cam.port}" + (f"_{safe_city}" if safe_city else "") + ".jpg"
    target = folder / name
    try:
        target.write_bytes(jpeg)
        cam.thumb = str(target)
    except OSError:
        pass
    return cam


# ---------------------------------------------------------------------- output


def write_outputs(cams: list[Camera], outdir: Path, fmt: str, label: str) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    stem = outdir / f"camterm-{label}-{stamp}"
    written: list[Path] = []
    formats = ["txt", "json", "csv"] if fmt == "all" else [fmt]

    if "txt" in formats:
        path = stem.with_suffix(".txt")
        with path.open("w", encoding="utf-8") as fh:
            for cam in cams:
                fh.write(cam.url + "\n")
        written.append(path)

    if "json" in formats:
        path = stem.with_suffix(".json")
        payload = {
            "tool": "camterm",
            "version": __version__,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "count": len(cams),
            "cameras": [dataclasses.asdict(cam) for cam in cams],
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        written.append(path)

    if "csv" in formats:
        path = stem.with_suffix(".csv")
        fields = ["ip", "port", "path", "url", "brand", "city", "country", "cc", "alive", "thumb"]
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for cam in cams:
                writer.writerow({k: getattr(cam, k) for k in fields})
        written.append(path)

    return written


def _ip_key(ip: str) -> tuple[int, int, int, int]:
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
        return (a, b, c, d)
    except (ValueError, TypeError):
        return (0, 0, 0, 0)


def dump_plain(cams: list[Camera], *, urls: bool) -> None:
    """Bare output: one endpoint per line, nothing else on stdout."""
    out = sys.stdout
    for cam in cams:
        out.write((cam.url if urls else cam.hostport) + "\n")
    out.flush()


def summarize(cams: list[Camera]) -> None:
    if not cams:
        say(_c("33", "  nothing collected"))
        return
    by_country: dict[str, int] = {}
    by_brand: dict[str, int] = {}
    ports: dict[int, int] = {}
    for cam in cams:
        key = cam.cc or cam.country or "??"
        by_country[key] = by_country.get(key, 0) + 1
        if cam.brand:
            by_brand[cam.brand] = by_brand.get(cam.brand, 0) + 1
        ports[cam.port] = ports.get(cam.port, 0) + 1

    say("")
    say(_c("1", f"  {len(cams)} endpoints"))
    top_country = sorted(by_country.items(), key=lambda kv: -kv[1])[:8]
    say("  " + _c("90", "country  ") + "  ".join(f"{k}:{v}" for k, v in top_country))
    if by_brand:
        top_brand = sorted(by_brand.items(), key=lambda kv: -kv[1])[:8]
        say("  " + _c("90", "brand    ") + "  ".join(f"{k}:{v}" for k, v in top_brand))
    top_port = sorted(ports.items(), key=lambda kv: -kv[1])[:8]
    say("  " + _c("90", "port     ") + "  ".join(f"{k}:{v}" for k, v in top_port))


# ------------------------------------------------------------------------- cli


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="camterm",
        description="Harvest exposed camera endpoints listed on insecam.org.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  camterm                                  pick a country, get ip:port lines to paste
  camterm -c BR                            same, straight from the flag
  camterm -c BR 0-2                        shorthand: first three pages
  camterm -c BR,US --plain > ips.txt       bare list into a file
  camterm -c BR --plain --urls             full URLs with the stream path
  camterm -a --port 80,8080 --brand axis   all countries, filtered
  camterm -c US -p 0 --check --thumbs      probe TCP + grab snapshots
  camterm --list-countries                 dump the country index
  camterm --parse-file page.html           debug the parser offline
""",
    )
    p.add_argument("-c", "--countries", help="comma list of ISO codes, or 'all'")
    p.add_argument("-a", "--all-countries", action="store_true", help="crawl every country")
    p.add_argument("-p", "--pages", default="all", help="page spec: 'all', '0-4', '0,2,7-9' (default all)")
    p.add_argument("-n", "--limit", type=int, help="cap the number of endpoints kept")
    p.add_argument("-j", "--jobs", type=int, default=2, help="parallel countries (default 2)")
    p.add_argument("-d", "--delay", type=float, default=1.2, help="seconds between HTTP requests (default 1.2)")
    p.add_argument("-t", "--timeout", type=float, default=25.0, help="request timeout, seconds (default 25)")
    p.add_argument("-f", "--format", choices=["txt", "json", "csv", "all"], default="all", help="output format (default all)")
    p.add_argument("-o", "--out", default="camterm-out", help="output directory (default ./camterm-out)")
    p.add_argument("--plain", action="store_true", help="print only ip:port lines, write no files")
    p.add_argument("--urls", action="store_true", help="print full URLs (stream path included) instead of ip:port")
    p.add_argument("-s", "--save", action="store_true", help="also write files in interactive/plain mode")
    p.add_argument("--port", help="keep only these ports: '80,8080,8000-8100'")
    p.add_argument("--brand", help="case-insensitive brand substring filter")
    p.add_argument("--check", action="store_true", help="TCP-connect probe each endpoint")
    p.add_argument("--check-jobs", type=int, default=24, help="parallel probes (default 24)")
    p.add_argument("--check-timeout", type=float, default=3.0, help="probe timeout, seconds (default 3)")
    p.add_argument("--only-alive", action="store_true", help="drop endpoints that failed the probe")
    p.add_argument("--thumbs", action="store_true", help="download one snapshot per endpoint")
    p.add_argument("--thumb-jobs", type=int, default=8, help="parallel snapshot fetches (default 8)")
    p.add_argument("--proxy", help="http proxy, e.g. http://127.0.0.1:8080")
    p.add_argument("--list-countries", action="store_true", help="print the country index and exit")
    p.add_argument("--refresh-countries", action="store_true", help="ignore the 12h country cache")
    p.add_argument("--parse-file", help=argparse.SUPPRESS)
    p.add_argument("--no-banner", action="store_true", help="skip the banner")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    p.add_argument("-V", "--version", action="version", version=f"camterm {__version__}")
    return p


def parse_port_spec(spec: str | None) -> set[int] | None:
    if not spec:
        return None
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            ports.update(range(int(lo_s), int(hi_s) + 1))
        else:
            ports.add(int(chunk))
    return ports or None


def parse_selection(raw: str, default_pages: str) -> tuple[list[str], str]:
    """Split a selection string into (country codes, page spec).

    `"BR"` → (["BR"], default) · `"BR 0-2"` → (["BR"], "0-2") · `"all"` → (["ALL"], default)
    """
    raw = raw.strip()
    if raw.lower() in ("all", "*"):
        return ["ALL"], default_pages
    codes: list[str] = []
    pages = default_pages
    for token in raw.replace(";", " ").split():
        if token.lower() in ("all", "*"):
            pages = "all"
        elif re.fullmatch(r"\d[\d,\-]*", token):
            pages = token
        else:
            codes.extend(c.strip().upper() for c in token.split(",") if c.strip())
    return codes, pages


def interactive_codes(countries: dict, default_pages: str) -> tuple[list[str], str]:
    print_countries(countries, stream=sys.stderr)
    say(_c("90", "  enter a code · add pages with 'BR 0-2' · enter = quit"))
    sys.stderr.write(_c("1", "  Code(##) : "))
    sys.stderr.flush()
    try:
        raw = input()
    except (EOFError, KeyboardInterrupt):
        return [], default_pages
    return parse_selection(raw, default_pages)


def main(argv: list[str] | None = None) -> int:
    global QUIET, COLOR, PLAIN
    args = build_parser().parse_args(argv)
    QUIET = args.quiet
    if args.no_color:
        COLOR = False

    argv_list = list(argv if argv is not None else sys.argv[1:])
    interactive = (
        not args.countries
        and not args.all_countries
        and not args.list_countries
        and not args.parse_file
    )
    PLAIN = args.plain or interactive
    save_files = args.save or (not interactive and not args.plain)

    if not args.no_banner and not args.quiet:
        banner()

    # offline parser debug
    if args.parse_file:
        html_text = Path(args.parse_file).read_text(encoding="utf-8", errors="replace")
        cams = parse_listing(html_text)
        for cam in cams:
            print(f"{cam.hostport:<22} {cam.cc:<3} {cam.city[:20]:<21} {cam.brand[:14]:<15} {cam.path[:40]}")
        print(f"\n  {len(cams)} parsed · site pages 1..{last_page(html_text)}")
        return 0

    delay_given = any(a in ("-d", "--delay") or a.startswith("--delay=") for a in argv_list)
    effective_delay = args.delay if (delay_given or not PLAIN) else 0.6
    client = HttpClient(delay=effective_delay, timeout=args.timeout, proxy=args.proxy)

    status("loading country index…")
    try:
        countries = load_countries(client, refresh=args.refresh_countries)
    except Exception as exc:  # noqa: BLE001
        status_done()
        print(_c("31", f"  country index unreachable: {exc}"), file=sys.stderr)
        print(_c("90", "  check the connection, or pass --proxy / --delay 3"), file=sys.stderr)
        return 1

    if args.list_countries:
        status_done()
        print_countries(countries)
        return 0

    names = {row["name"].lower(): (row["code"], row["name"]) for row in countries.values()}
    names.update({row["code"].lower(): (row["code"], row["name"]) for row in countries.values()})

    codes: list[str] = []
    pages_spec = args.pages
    if args.all_countries or (args.countries or "").strip().lower() == "all":
        codes = sorted(countries)
    elif args.countries:
        codes, pages_spec = parse_selection(args.countries, args.pages)
    else:
        status_done()
        chosen, pages_spec = interactive_codes(countries, args.pages)
        if not chosen:
            return 1
        codes = sorted(countries) if chosen == ["ALL"] else chosen

    unknown = [c for c in codes if c not in countries]
    if unknown:
        print(_c("33", f"  unknown codes skipped: {', '.join(unknown)}"), file=sys.stderr)
        codes = [c for c in codes if c in countries]
    if not codes:
        print(_c("31", "  no valid country codes"), file=sys.stderr)
        return 1

    status_done()
    if PLAIN:
        say(_c("90", f"  {', '.join(codes)} · {len(codes)} countries · fetching…"))
    else:
        mode = "all pages" if (pages_spec or "all").lower() in ("all", "*") else f"pages {pages_spec}"
        say(f"  {_c('1', str(len(codes)))} countries · {mode} · {args.jobs} worker(s) · {effective_delay}s delay")

    seen_counter = [0]
    lock = threading.Lock()
    collected: list[Camera] = []
    started = time.monotonic()

    try:
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futures = {
                pool.submit(
                    collect_country, client, code, names, pages_spec,
                    total_seen=seen_counter, lock=lock,
                ): code
                for code in codes
            }
            for future in as_completed(futures):
                code = futures[future]
                try:
                    collected.extend(future.result())
                except Exception as exc:  # noqa: BLE001
                    status(f"{code} worker failed: {exc}")
    except KeyboardInterrupt:
        status_done()
        say(_c("33", "\n  interrupted — writing what was collected"))
    finally:
        status_done()

    deduped: dict[tuple[str, int], Camera] = {}
    for cam in collected:
        deduped.setdefault(cam.key(), cam)
    cams = list(deduped.values())

    port_filter = parse_port_spec(args.port)
    if port_filter:
        cams = [c for c in cams if c.port in port_filter]
    if args.brand:
        needle = args.brand.strip().lower()
        cams = [c for c in cams if needle in c.brand.lower()]

    cams.sort(key=lambda c: (c.cc or "zz", c.city.lower(), c.ip))

    outdir = Path(args.out).expanduser()

    if args.check and cams:
        say(f"  probing {len(cams)} endpoints over TCP…")
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, args.check_jobs)) as pool:
            futures = {pool.submit(check_alive, cam, args.check_timeout): cam for cam in cams}
            for future in as_completed(futures):
                cam = future.result()
                done += 1
                if done % 10 == 0 or done == len(cams):
                    alive = sum(1 for c in cams if c.alive)
                    status(f"  probe {done}/{len(cams)} · alive {alive}")
        status_done()
        alive_total = sum(1 for c in cams if c.alive)
        say(f"  {alive_total}/{len(cams)} answered on TCP")
        if args.only_alive:
            cams = [c for c in cams if c.alive]

    if args.thumbs and cams:
        say(f"  grabbing snapshots from {len(cams)} endpoints…")
        thumb_client = HttpClient(delay=0.0, timeout=8.0, retries=1)
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, args.thumb_jobs)) as pool:
            futures = {pool.submit(grab_thumb, thumb_client, cam, outdir): cam for cam in cams}
            for future in as_completed(futures):
                future.result()
                done += 1
                if done % 10 == 0 or done == len(cams):
                    got = sum(1 for c in cams if c.thumb)
                    status(f"  snapshot {done}/{len(cams)} · saved {got}")
        status_done()
        saved = sum(1 for c in cams if c.thumb)
        say(f"  {saved}/{len(cams)} snapshots saved")

    if args.limit and len(cams) > args.limit:
        cams = cams[: args.limit]

    if PLAIN:
        cams.sort(key=lambda c: (_ip_key(c.ip), c.port))
        dump_plain(cams, urls=args.urls)
        if not QUIET:
            print(
                _c("90", f"── {len(cams)} endpoints · {'urls' if args.urls else 'ip:port'}"),
                file=sys.stderr,
            )

    if not save_files:
        return 0

    label = "all" if len(codes) > 4 else "-".join(codes)
    written = write_outputs(cams, outdir, args.format, label)
    elapsed = time.monotonic() - started

    if PLAIN:
        for path in written:
            print(_c("90", f"   saved → {path}"), file=sys.stderr)
        return 0

    summarize(cams)
    say("")
    say("  " + _c("90", f"{client.requests} requests · {client.bytes / 1024:.0f} KB · {elapsed:.1f}s"))
    for path in written:
        say("  " + _c("32", "→ ") + str(path))
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
